//! `/metrics` in the Prometheus text format, and the binary's JSON log lines.

mod common;

use common::*;
use serde_json::{json, Value};
use sharedcontext::service::{Clock, Injected, Service};
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use sharedcontext::work::fixture::PROJECT;

/// The value of the one sample whose series starts with `prefix` (name and labels).
fn sample(text: &str, prefix: &str) -> Option<f64> {
    text.lines()
        .find(|l| l.starts_with(prefix))
        .and_then(|l| l.rsplit_once(' '))
        .and_then(|(_, v)| v.parse().ok())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_count_appends_claims_and_rejects() {
    let t = Tenant::new(&[], false, 0);
    let r = Service::start(t.config(), Injected::new(Clock::manual(T0 * 1000)))
        .await
        .unwrap();
    let addr = r.addr();
    let text = tokio::task::spawn_blocking(move || {
        let keys = sharedcontext::work::fixture::Keyring::fixture();
        let mut mcp = Mcp::new(addr);
        bootstrap(&mut mcp, &keys, T0);
        // a reject: a key no registry knows
        let stranger = sharedcontext::signed::Signer::from_hex(&"22".repeat(32)).unwrap();
        let ev = sharedcontext::signed::EventBuilder::new(
            &stranger.pubkey(),
            T0,
            "project.created",
            PROJECT,
            "stranger-1",
        )
        .content(json!({"name": "x"}))
        .sign(&stranger.secret());
        let (is_err, _) = mcp.call("submit", json!({"event": ev}));
        assert!(is_err);
        let (st, text) = http(addr, "GET", "/metrics", None);
        assert_eq!(st, 200, "{text}");
        text
    })
    .await
    .unwrap();
    let t_label = "tenant=\"tenant-a\"";
    assert_eq!(
        sample(&text, &format!("sharedcontext_ready{{{t_label}}}")),
        Some(1.0),
        "{text}"
    );
    assert_eq!(
        sample(
            &text,
            &format!("sharedcontext_component_ready{{{t_label},component=\"store\"}}")
        ),
        Some(1.0)
    );
    let head = sample(&text, &format!("sharedcontext_head_seq{{{t_label}}}")).unwrap();
    assert!(head >= 2.0, "the bootstrap's two events: {text}");
    let appends = sample(
        &text,
        &format!("sharedcontext_append_duration_seconds_count{{{t_label}}}"),
    )
    .unwrap();
    assert!(appends >= 3.0, "two appends and the refused one: {text}");
    assert_eq!(
        sample(
            &text,
            &format!("sharedcontext_append_duration_seconds_bucket{{{t_label},le=\"+Inf\"}}")
        ),
        Some(appends)
    );
    assert_eq!(
        sample(
            &text,
            &format!("sharedcontext_rejects_total{{{t_label},reason=\"unknown_actor\"}}")
        ),
        Some(1.0),
        "{text}"
    );
    assert_eq!(
        sample(&text, &format!("sharedcontext_store_poisoned{{{t_label}}}")),
        Some(0.0)
    );
    assert!(sample(
        &text,
        &format!("sharedcontext_store_open_seconds{{{t_label}}}")
    )
    .is_some());
    assert!(
        sample(
            &text,
            &format!("sharedcontext_fjall_journal_count{{{t_label}}}")
        )
        .unwrap()
            >= 1.0
    );
    assert!(text.contains("# TYPE sharedcontext_append_duration_seconds histogram"));
    // no product data: no node ids, no pubkeys
    assert!(
        !text.contains(PROJECT) && !text.contains(&"22".repeat(8)),
        "{text}"
    );
    r.shutdown().await;
}

/// A SIGTERM or SIGINT sent the moment `listening` is read is a graceful shutdown, never a
/// kill by the default handler: the handlers are installed before that line is printed.
#[test]
fn a_signal_right_after_listening_shuts_down_gracefully() {
    for (round, sig) in ["-TERM", "-INT", "-TERM", "-INT", "-TERM", "-INT"].into_iter().enumerate() {
        let t = Tenant::new(&[], false, 0);
        let mut child = Command::new(env!("CARGO_BIN_EXE_sharedcontext-service"))
            .args(["--config", t.config_path().to_str().unwrap()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut first = String::new();
        out.read_line(&mut first).unwrap();
        assert!(first.starts_with("listening "), "{first}");
        let st = Command::new("kill")
            .args([sig, &child.id().to_string()])
            .status()
            .unwrap();
        assert!(st.success());
        let o = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(0), "round {round} ({sig}): {:?}\n{err}", o.status);
        assert!(
            err.lines().any(|l| serde_json::from_str::<Value>(l).is_ok_and(|v| v["event"] == "shutdown")),
            "round {round} ({sig}): no shutdown line\n{err}"
        );
    }
}

/// The binary logs one JSON object per line on stderr: the open, the start, the stop; and a
/// refused start is one line naming the refusal.
#[test]
fn the_binary_logs_json_lines() {
    let t = Tenant::new(&[], false, 0);
    let mut child = Command::new(env!("CARGO_BIN_EXE_sharedcontext-service"))
        .args(["--config", t.config_path().to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    out.read_line(&mut first).unwrap();
    assert!(first.starts_with("listening "), "{first}");
    let st = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(st.success());
    let o = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    let lines: Vec<Value> = err
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON ({e}): {l}")))
        .collect();
    let events: Vec<&str> = lines.iter().map(|v| v["event"].as_str().unwrap()).collect();
    for want in ["default_policy", "store_open", "start", "shutdown"] {
        assert!(events.contains(&want), "{want} in {events:?}");
    }
    for v in &lines {
        assert_eq!(v["tenant"].as_str(), Some("tenant-a"), "{v}");
        assert!(
            v["ts_ms"].as_u64().is_some() && v["level"].is_string(),
            "{v}"
        );
    }
    let open = lines.iter().find(|v| v["event"] == "store_open").unwrap();
    assert!(
        open["policy"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:") && d.len() == 71),
        "the policy digest: {open}"
    );
    // nothing secret: the system key's secret never appears
    assert!(!err.contains(&secret_hex(&t.keys.system())));

    // a refused start: one line, the refusal by name, exit 1
    let mut v: Value =
        serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    v["listen"] = "10.9.8.7:7411".into();
    std::fs::write(t.config_path(), v.to_string()).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_sharedcontext-service"))
        .args(["--config", t.config_path().to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    let line: Value = serde_json::from_str(err.trim()).unwrap_or_else(|e| panic!("{e}: {err}"));
    assert_eq!(
        (
            line["event"].as_str(),
            line["level"].as_str(),
            line["error"].as_str()
        ),
        (
            Some("start_refused"),
            Some("error"),
            Some("NonLoopbackListen")
        ),
        "{line}"
    );
}

/// The webhook intake's lines and a caller's headers. GitHub's HMAC covers the body, never
/// `X-GitHub-Event` or `X-GitHub-Delivery`, and the `400` for a missing one is answered before the
/// signature is checked, so anyone who reaches the public route chooses them. The binary, sent 10
/// kB headers: unsigned, its `github_webhook_failed` lines carry no header value (`signed: false`);
/// signed, the delivery is refused `400` (not GitHub's shape) and the line carries at most 64
/// characters of each. Every line stays short.
#[test]
fn the_webhook_intake_logs_no_unbounded_header_value() {
    let secret = "webhook-test-secret";
    let t = Tenant::new(&[], false, 0);
    let d = t.dir.path();
    write_key(&d.join("keys/github.token"), "ghs_test_token");
    write_key(&d.join("keys/github-adapter.hex"), &secret_hex(t.keys.by_pubkey(sharedcontext::work::fixture::ADAPTER).unwrap()));
    write_key(&d.join("keys/webhook.secret"), secret);
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    cfg["adapters"] = json!({
        "github": {"enabled": true, "base_url": "http://127.0.0.1:9", "owner": "example", "repo": "service", "token_file": "keys/github.token", "adapter_key_file": "keys/github-adapter.hex"},
        "github_webhook": {"enabled": true, "secret_file": "keys/webhook.secret"},
        "poll_ms": 3_600_000,
        "reconcile_s": 86_400,
    });
    std::fs::write(t.config_path(), cfg.to_string()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sharedcontext-service"))
        .args(["--config", t.config_path().to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    out.read_line(&mut first).unwrap();
    let addr: std::net::SocketAddr = first.trim().strip_prefix("listening ").unwrap_or_else(|| panic!("{first}")).parse().unwrap();

    let big = "Zq".repeat(5_000); // 10 kB
    let post = |headers: &[(&str, &str)], body: &Value| http_with(addr, "POST", "/webhooks/github", Some(body), headers);
    // unsigned, no X-GitHub-Event: 400, before the signature
    let (status, _, body) = post(&[("X-GitHub-Delivery", &big)], &json!({}));
    assert_eq!(status, 400, "{body}");
    // unsigned, no X-GitHub-Delivery
    let (status, _, body) = post(&[("X-GitHub-Event", &big)], &json!({}));
    assert_eq!(status, 400, "{body}");
    // signed, both 10 kB: past the signature, refused 400 (not GitHub's shape)
    let payload = json!({"zen": "Keep it logically awesome."});
    let sig = sharedcontext::github::inbound::sign_body(secret.as_bytes(), payload.to_string().as_bytes());
    let (status, _, body) = post(&[("X-GitHub-Event", &big), ("X-GitHub-Delivery", &big), ("X-Hub-Signature-256", &sig)], &payload);
    assert_eq!(status, 400, "{body}");

    let st = Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    assert!(st.success());
    let o = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    let run = &big[..65];
    for l in err.lines() {
        assert!(l.len() < 2_048 && !l.contains(run), "an unbounded header value in a line ({} bytes): {}", l.len(), &l[..l.len().min(300)]);
    }
    let failed: Vec<Value> = err.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter(|v| v["event"] == "github_webhook_failed").collect();
    assert_eq!(failed.len(), 3, "{failed:?}");
    for v in &failed[..2] {
        assert_eq!((v["signed"].as_bool(), v["status"].as_u64(), v["level"].as_str()), (Some(false), Some(400), Some("warn")), "{v}");
        assert!(v["github_event"].is_null() && v["delivery"].is_null(), "no header value before the signature: {v}");
    }
    let v = &failed[2];
    assert_eq!((v["signed"].as_bool(), v["status"].as_u64(), v["level"].as_str()), (Some(true), Some(400), Some("warn")), "{v}");
    assert_eq!(v["error"], "X-GitHub-Event must be 1 to 64 characters of [a-z0-9_]", "{v}");
    let capped = format!("{}…", &big[..64]);
    assert_eq!((v["github_event"].as_str(), v["delivery"].as_str()), (Some(capped.as_str()), Some(capped.as_str())), "{v}");
}

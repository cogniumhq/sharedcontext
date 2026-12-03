//! The service under `profile: production`.
//!
//! - its secrets come from environment variables (`*_env`);
//! - the `Host` rule off loopback: `/mcp` answers loopback and `http.allowed_hosts`,
//!   `/healthz`, `/readyz` and `/metrics` loopback and IP literals, nothing answers any other name;
//! - the policy refusal at open: a policy the store's record does not match, or a store
//!   with events and no record, is refused before any derived state is touched; the explicit
//!   override `store.on_policy_mismatch: report` starts and says so under `degraded.store`.

mod common;

use common::*;
use serde_json::{json, Value};
use sharedcontext::service::{Clock, Injected, Service, StartError};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

/// One request with the given `Host`; returns (status, body).
fn with_host(
    addr: SocketAddr,
    method: &str,
    path: &str,
    host: &str,
    body: Option<&Value>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let b = body.map(|v| v.to_string()).unwrap_or_default();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len());
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (
        head.split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0),
        rest.to_string(),
    )
}

fn init() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
}

/// The default policy document, with `sweep_s` set (another value: another digest).
fn policy_doc(sweep_s: u64) -> String {
    let mut v: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    v["claim"]["sweep_s"] = sweep_s.into();
    serde_json::to_string_pretty(&v).unwrap()
}

fn digest(doc: &str) -> String {
    sharedcontext::work::policy::Policy::from_json(doc)
        .unwrap()
        .digest()
}

/// Rewrite the tenant's config.
fn edit(t: &Tenant, f: impl FnOnce(&mut Value)) {
    let mut v: Value =
        serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(t.config_path(), serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

/// A tenant under `production` with its own policy file (`sweep_s` 60).
fn production_tenant() -> Tenant {
    let t = Tenant::new(&[], false, 0);
    std::fs::write(t.dir.path().join("policy.json"), policy_doc(60)).unwrap();
    edit(&t, |v| {
        v["profile"] = "production".into();
        v["policy_file"] = "policy.json".into();
    });
    t
}

async fn start(t: &Tenant) -> Result<sharedcontext::service::Running, StartError> {
    Service::start(t.config(), Injected::new(Clock::manual(T0 * 1000))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_reads_its_secrets_from_the_environment_and_keeps_the_host_rule() {
    let t = production_tenant();
    // the system key from a variable, as `envFrom` sets it; no key file at all
    std::env::set_var("SCS_TEST_PROD_SYSTEM_KEY", secret_hex(&t.keys.system()));
    std::fs::remove_file(t.dir.path().join("keys/system.hex")).unwrap();
    edit(&t, |v| {
        v.as_object_mut().unwrap().remove("system_key_file");
        v["system_key_env"] = "SCS_TEST_PROD_SYSTEM_KEY".into();
        v["http"] = json!({"allowed_hosts": ["sharedcontext.tenant-a.svc"]});
    });
    let r = start(&t).await.unwrap();
    let addr = r.addr();
    let port = addr.port();
    tokio::task::spawn_blocking(move || {
        // /mcp: loopback and the allowed name; never an IP literal or another name
        for host in [
            format!("127.0.0.1:{port}"),
            format!("sharedcontext.tenant-a.svc:{port}"),
            "SHAREDCONTEXT.tenant-a.svc".to_string(),
        ] {
            let (st, body) = with_host(addr, "POST", "/mcp", &host, Some(&init()));
            assert_eq!(st, 200, "/mcp Host {host}: {body}");
        }
        for host in [
            format!("10.1.2.3:{port}"),
            format!("[fd00::5]:{port}"),
            format!("evil.example.org:{port}"),
            format!("sharedcontext.tenant-a.svc.example.org:{port}"),
        ] {
            let (st, body) = with_host(addr, "POST", "/mcp", &host, Some(&init()));
            assert_eq!(st, 403, "/mcp Host {host}: {body}");
        }
        // the ops routes: loopback and IP literals (the kubelet dials the pod IP); never a name,
        // not even the allowed one: ops detail never answers the public name
        for host in [
            format!("127.0.0.1:{port}"),
            format!("10.1.2.3:{port}"),
            format!("[fd00::5]:{port}"),
            "10.1.2.3".to_string(),
        ] {
            let (st, body) = with_host(addr, "GET", "/readyz", &host, None);
            assert_eq!(st, 200, "/readyz Host {host}: {body}");
            assert_eq!(
                with_host(addr, "GET", "/healthz", &host, None).0,
                200,
                "/healthz Host {host}"
            );
        }
        for host in [
            format!("sharedcontext.tenant-a.svc:{port}"),
            format!("evil.example.org:{port}"),
            format!("10.1.2.3.example.org:{port}"),
        ] {
            for path in ["/readyz", "/healthz", "/nope"] {
                let (st, body) = with_host(addr, "GET", path, &host, None);
                assert_eq!(st, 403, "{path} Host {host}: {body}");
                assert!(!body.contains("head_seq"), "{body}");
            }
        }
    })
    .await
    .unwrap();
    r.shutdown().await;
    // the variable unset: the start is refused by name, never with the value
    std::env::remove_var("SCS_TEST_PROD_SYSTEM_KEY");
    let r = sharedcontext::service::config::ServiceConfig::load(&t.config_path());
    assert!(
        matches!(r, Err(sharedcontext::service::config::ConfigError::SecretEnvMissing(n)) if n == "SCS_TEST_PROD_SYSTEM_KEY")
    );
}

/// `/metrics` keeps the ops routes' `Host` rule: a loopback or IP-literal
/// `Host` is served (the scraper dials the pod IP); a name is refused 403, even the name in
/// `http.allowed_hosts`, and the refusal carries no series.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_answers_loopback_and_ip_literals_and_refuses_names() {
    let t = production_tenant();
    edit(&t, |v| {
        v["http"] = json!({"allowed_hosts": ["sharedcontext.tenant-a.svc"]})
    });
    let r = start(&t).await.unwrap();
    let addr = r.addr();
    let port = addr.port();
    tokio::task::spawn_blocking(move || {
        for host in [
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
            format!("10.1.2.3:{port}"),
            format!("[fd00::5]:{port}"),
            "10.1.2.3".to_string(),
        ] {
            let (st, body) = with_host(addr, "GET", "/metrics", &host, None);
            assert_eq!(st, 200, "/metrics Host {host}: {body}");
            assert!(
                body.contains("sharedcontext_ready{"),
                "/metrics Host {host}: {body}"
            );
        }
        for host in [
            format!("sharedcontext.tenant-a.svc:{port}"),
            "sharedcontext.tenant-a.svc".to_string(),
            format!("evil.example.org:{port}"),
            format!("10.1.2.3.example.org:{port}"),
            format!("localhost.evil.test:{port}"),
        ] {
            let (st, body) = with_host(addr, "GET", "/metrics", &host, None);
            assert_eq!(st, 403, "/metrics Host {host}: {body}");
            assert!(
                !body.contains("sharedcontext_"),
                "/metrics Host {host}: {body}"
            );
        }
    })
    .await
    .unwrap();
    r.shutdown().await;
}

/// The policy refusal at open, and its explicit override.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_refuses_a_policy_the_store_does_not_record() {
    let t = production_tenant();
    // the first open of the empty store records the policy
    let r = start(&t).await.unwrap();
    r.shutdown().await;
    // the policy document edited: refused, both digests named
    std::fs::write(t.dir.path().join("policy.json"), policy_doc(61)).unwrap();
    match start(&t).await {
        Err(StartError::PolicyMismatch { recorded, given }) => {
            assert_eq!(
                (recorded, given),
                (digest(&policy_doc(60)), digest(&policy_doc(61)))
            );
        }
        other => panic!("{:?}", other.map(|_| ()).err()),
    }
    // the explicit override starts, and says so under degraded.store (ready stays 200)
    edit(&t, |v| v["store"] = json!({"on_policy_mismatch": "report"}));
    let r = start(&t).await.unwrap();
    let addr = r.addr();
    let (st, body) = tokio::task::spawn_blocking(move || http(addr, "GET", "/readyz", None))
        .await
        .unwrap();
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(st, 200, "{body}");
    assert_eq!(
        (
            v["degraded"]["store"]["policy"].as_str(),
            v["degraded"]["store"]["override"].as_str()
        ),
        (Some("differs"), Some("report")),
        "{body}"
    );
    assert_eq!(
        v["degraded"]["store"]["given"].as_str(),
        Some(digest(&policy_doc(61)).as_str())
    );
    r.shutdown().await;
    // under `test` the same store opens with no refusal and no degraded entry
    edit(&t, |v| {
        v["profile"] = "test".into();
        v.as_object_mut().unwrap().remove("store");
    });
    let r = start(&t).await.unwrap();
    let addr = r.addr();
    let (_, body) = tokio::task::spawn_blocking(move || http(addr, "GET", "/readyz", None))
        .await
        .unwrap();
    assert!(!body.contains("degraded"), "{body}");
    r.shutdown().await;
    // and the original document opens clean under production again
    edit(&t, |v| v["profile"] = "production".into());
    std::fs::write(t.dir.path().join("policy.json"), policy_doc(60)).unwrap();
    start(&t).await.unwrap().shutdown().await;
}

/// A store with events and no recorded policy is refused under production.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_refuses_a_store_with_events_and_no_recorded_policy() {
    let t = production_tenant();
    // events in the log: the steward bootstraps the tenant
    let r = start(&t).await.unwrap();
    let addr = r.addr();
    tokio::task::spawn_blocking(move || {
        bootstrap(
            &mut Mcp::new(addr),
            &sharedcontext::work::fixture::Keyring::fixture(),
            T0,
        )
    })
    .await
    .unwrap();
    r.shutdown().await;
    // the record removed, as in a store created before `meta/policy` existed
    let store_dir = sharedcontext::service::ops::store_dir(&t.config().data_dir);
    {
        let policy = sharedcontext::work::policy::Policy::from_json(&policy_doc(60)).unwrap();
        let s = sharedcontext::store::FjallStore::open(sharedcontext::store::StoreConfig::new(
            &store_dir, policy,
        ))
        .unwrap();
        assert!(s.head() > 0);
        s.keyspaces().meta.remove("policy").unwrap();
        s.close();
    }
    match start(&t).await {
        Err(StartError::PolicyNotRecorded { given }) => assert_eq!(given, digest(&policy_doc(60))),
        other => panic!("{:?}", other.map(|_| ()).err()),
    }
    // the override starts it, and says so
    edit(&t, |v| v["store"] = json!({"on_policy_mismatch": "report"}));
    let r = start(&t).await.unwrap();
    let addr = r.addr();
    let (st, body) = tokio::task::spawn_blocking(move || http(addr, "GET", "/readyz", None))
        .await
        .unwrap();
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("\"not_recorded\""), "{body}");
    r.shutdown().await;
}

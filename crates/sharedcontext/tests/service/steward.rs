//! The steward's tool (docs/runbook.md): `project.created` built from the tenant's policy,
//! signed with the steward's key and accepted by a running service through `/mcp` `submit`; a
//! `draft` body signed and accepted; a key that is not the steward's refused before anything is
//! sent; the binary end to end, with the key only in an environment variable and never printed;
//! `--repos` (sharedcontext/1.1); `policy-set` registering a planner agent after the first start.
//! Test keys only (the public fixture's).

mod common;

use common::*;
use serde_json::{json, Value};
use sharedcontext::service::steward::{self, ProjectArgs, StewardError};
use sharedcontext::service::{Clock, Injected, Service};
use std::process::Command;
use sharedcontext::work::fixture::{Keyring, AGENT_A, AGENT_D, PERSON};
use sharedcontext::work::Policy;

fn args(project_id: &str) -> ProjectArgs {
    ProjectArgs { name: "tenant-a".into(), repo: Some(steward::parse_repo("git.example/acme/service").unwrap()), default_branch: Some("main".into()), repos: None, project_id: project_id.into() }
}

/// `policy` as JSON with `f` applied to it, parsed back.
fn edited(policy: &Policy, f: impl FnOnce(&mut Value)) -> Policy {
    let mut v = policy.to_value();
    f(&mut v);
    Policy::from_json(&v.to_string()).unwrap()
}

/// The default policy with the fixture's `agent-delta` registered as a planner agent, sponsored
/// by the fixture's person: the registry a steward sets after the first start.
fn with_planner(policy: &Policy) -> Policy {
    edited(policy, |v| v["actors"][AGENT_D] = json!({"role": "agent", "label": "planner", "stage": "prod", "owner": PERSON}))
}

#[test]
fn a_key_that_is_not_the_stewards_is_refused() {
    let keys = Keyring::fixture();
    let policy = Policy::default_policy();
    let agent = keys.by_pubkey(AGENT_A).unwrap();
    let r = steward::project_created(agent, &policy, &policy.digest(), &args(&steward::new_project_id().unwrap()), T0);
    assert!(matches!(r, Err(StewardError::NotSteward(_, ref role)) if role == "agent"), "{r:?}");
    let s = keys.by_label("steward").unwrap();
    let r = steward::project_created(s, &policy, &policy.digest(), &ProjectArgs { name: " ".into(), ..args("pj_01ARYZ6S410000000000000000") }, T0);
    assert!(matches!(r, Err(StewardError::Name)), "{r:?}");
    // a policy file that is not the deployed one: refused before the key is checked or anything signed
    let r = steward::project_created(s, &policy, "sha256:0000", &args("pj_01ARYZ6S410000000000000000"), T0);
    assert!(matches!(r, Err(StewardError::PolicyDigest { .. })), "{r:?}");
}

#[test]
fn the_event_carries_only_the_designed_fields() {
    let keys = Keyring::fixture();
    let policy = Policy::default_policy();
    let s = keys.by_label("steward").unwrap();
    let ev = steward::project_created(s, &policy, &policy.digest(), &args("pj_01ARYZ6S410000000000000000"), T0).unwrap();
    let c: Value = serde_json::from_str(&ev.content).unwrap();
    assert_eq!(c, json!({"name": "tenant-a", "repo": {"host": "git.example", "owner": "acme", "name": "service"}, "default_branch": "main", "policy_ref": steward::policy_ref(&policy)}));
    assert_eq!((ev.event_type(), ev.project_id(), ev.pubkey.as_str()), (Some("project.created"), Some("pj_01ARYZ6S410000000000000000"), s.pubkey().as_str()));
    assert!(ev.node_id().is_none());
    use sharedcontext::work::verify::Verifier;
    sharedcontext::work::StaticVerifier.verify(&ev.to_json(), T0).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_created_and_a_signed_draft_are_accepted_through_mcp() {
    let t = Tenant::new(&[], false, 0);
    let running = Service::start(t.config(), Injected::new(Clock::wall())).await.unwrap();
    let url = format!("http://{}/mcp", running.addr());
    let addr = running.addr();
    let store = running.store().clone();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let policy = Policy::default_policy();
        let s = keys.by_label("steward").unwrap();
        let project = steward::new_project_id().unwrap();
        let ev = steward::project_created(s, &policy, &policy.digest(), &args(&project), sharedcontext::signed::wall_clock()).unwrap();
        let r = steward::submit(&url, &ev).unwrap();
        assert_eq!((r["seq"].as_u64(), r["duplicate"].as_bool()), (Some(1), Some(false)), "{r}");
        assert_eq!(store.keyspaces().project_id().as_deref(), Some(project.as_str()));
        // the same event again: the store's idempotency answers with the first seq
        let r = steward::submit(&url, &ev).unwrap();
        assert_eq!((r["seq"].as_u64(), r["duplicate"].as_bool()), (Some(1), Some(true)), "{r}");
        // a second project is refused by the log
        let again = steward::project_created(s, &policy, &policy.digest(), &args(&steward::new_project_id().unwrap()), sharedcontext::signed::wall_clock()).unwrap();
        assert!(matches!(steward::submit(&url, &again), Err(StewardError::Refused(_))));

        // a draft's body, signed by the tool: a node through submit, then a note drafted by /mcp
        let node = "tk_01JBSTEWARD0000000000001";
        let created = s.builder(sharedcontext::signed::wall_clock(), "node.created", &project, "steward-node").node(node).content(json!({"kind": "issue", "title": "first"})).sign(&s.secret());
        steward::submit(&url, &created).unwrap();
        let mut m = Mcp::new(addr);
        let draft = m.ok("draft", json!({"tool": "note", "pubkey": s.pubkey(), "args": {"node": node, "layer": "pinned", "text": "signed by the steward's tool"}}));
        let signed = steward::sign_draft(s, &draft).unwrap();
        let r = steward::submit(&url, &signed).unwrap();
        assert_eq!(r["seq"].as_u64(), Some(3), "{r}");
        // a draft for another key is not signed
        let other = keys.by_pubkey(AGENT_A).unwrap();
        assert!(matches!(steward::sign_draft(other, &draft), Err(StewardError::Draft(_))));
        // nor a project.created body (that goes through project_created and its digest gate)
        let mut pc = draft.clone();
        for t in pc["unsigned"]["tags"].as_array_mut().unwrap() {
            if t[0] == "w" {
                t[1] = json!("project.created");
            }
        }
        assert!(matches!(steward::sign_draft(s, &pc), Err(StewardError::Draft(ref m)) if m.contains("project.created")), "{:?}", steward::sign_draft(s, &pc));
    })
    .await
    .unwrap();
    running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binary_signs_and_submits_with_the_key_in_a_variable_only() {
    let t = Tenant::new(&[], false, 0);
    let running = Service::start(t.config(), Injected::new(Clock::wall())).await.unwrap();
    let url = format!("http://{}/mcp", running.addr());
    let policy_path = t.dir.path().join("policy.json");
    std::fs::write(&policy_path, sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    let store = running.store().clone();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let s = keys.by_label("steward").unwrap();
        let secret = secret_hex(s);
        let bin = env!("CARGO_BIN_EXE_sharedcontext-steward");
        let run = |a: &[&str]| {
            let o = Command::new(bin).args(a).env("TEST_STEWARD_KEY", &secret).output().unwrap();
            let (out, err) = (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string());
            assert!(!out.contains(&secret) && !err.contains(&secret), "the key was printed");
            (o.status.success(), out, err)
        };
        let (ok, out, _) = run(&["pubkey", "--key-env", "TEST_STEWARD_KEY"]);
        assert!(ok);
        assert_eq!(out.trim(), s.pubkey());
        let p = policy_path.to_str().unwrap();
        let digest = sharedcontext::work::Policy::load(&policy_path).unwrap().digest();
        let d = digest.as_str();
        // without --submit: the signed event on stdout, nothing sent
        let (ok, out, err) = run(&["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--policy-digest", d, "--name", "tenant-a", "--repo", "git.example/acme/service", "--default-branch", "main"]);
        assert!(ok, "{err}");
        let ev: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(ev["pubkey"], json!(s.pubkey()));
        assert!(err.contains("signed project.created") && err.contains("\"name\":\"tenant-a\""), "the summary goes to stderr: {err}");
        assert_eq!(store.head(), 0);
        // refusals before anything is signed or sent
        let refused = |a: &[&str], why: &str| {
            let (ok, out, err) = run(a);
            assert!(!ok && out.is_empty() && err.contains(why), "{a:?}: {err}");
        };
        // a policy file that is not the deployed one: both digests named
        refused(&["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--policy-digest", "sha256:0000", "--name", "tenant-a"], &digest);
        refused(&["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--name", "tenant-a"], "--policy-digest");
        // a flag without its value does not swallow the next one; unknown and repeated flags
        refused(&["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--policy-digest", d, "--name", "--submit", &url], "--name needs a value");
        refused(&["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--policy-digest", d, "--name", "tenant-a", "--sumbit", &url], "unknown flag --sumbit");
        refused(&["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--policy-digest", d, "--name", "a", "--name", "b"], "given twice");
        // the key: an unset variable, bad hex, a key that is not the policy's steward
        refused(&["pubkey", "--key-env", "TEST_STEWARD_KEY_UNSET"], "TEST_STEWARD_KEY_UNSET");
        let o = Command::new(bin).args(["pubkey", "--key-env", "BAD_KEY"]).env("BAD_KEY", "zz").output().unwrap();
        assert!(!o.status.success() && !String::from_utf8_lossy(&o.stderr).contains("zz\n"), "{}", String::from_utf8_lossy(&o.stderr));
        let agent = secret_hex(keys.by_pubkey(AGENT_A).unwrap());
        let o = Command::new(bin).args(["project-created", "--key-env", "AGENT_KEY", "--policy", p, "--policy-digest", d, "--name", "tenant-a"]).env("AGENT_KEY", &agent).output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && o.stdout.is_empty() && err.contains("not registered as `steward`") && !err.contains(&agent), "{err}");
        assert_eq!(store.head(), 0);
        // a non-loopback endpoint is refused before anything is sent
        let (ok, _, err) = run(&["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--policy-digest", d, "--name", "tenant-a", "--submit", "http://ticket.example/mcp"]);
        assert!(!ok && err.contains("loopback"), "{err}");
        // with --submit
        let (ok, out, err) = run(&["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--policy-digest", d, "--name", "tenant-a", "--project", "pj_01ARYZ6S410000000000000000", "--submit", &url]);
        assert!(ok, "{err}");
        let r: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!((r["type"].as_str(), r["result"]["seq"].as_u64()), (Some("project.created"), Some(1)), "{r}");
        assert_eq!(store.keyspaces().project_id().as_deref(), Some("pj_01ARYZ6S410000000000000000"));
        // a key file readable by others is refused (the service's own rule)
        let kf = policy_path.with_file_name("steward.hex");
        std::fs::write(&kf, format!("{secret}\n")).unwrap();
        let (ok, _, err) = run(&["pubkey", "--key-file", kf.to_str().unwrap()]);
        assert!(!ok, "{err}");
        write_key(&kf, &secret);
        let (ok, out, _) = run(&["pubkey", "--key-file", kf.to_str().unwrap()]);
        assert!(ok && out.trim() == s.pubkey());
    })
    .await
    .unwrap();
    running.shutdown().await;
}

/// Under profile `production` every `/mcp` request needs a bearer, loopback included:
/// `--submit` without `--bearer-env` gets 401 and says how to fix it, a wrong credential gets 401,
/// and the steward tool's service credential (known to the service by its digest) gets the event
/// in. The credential is read from the environment only and never printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submit_under_production_needs_the_bearer() {
    struct NoJwks;
    impl sharedcontext::service::auth::JwksSource for NoJwks {
        fn fetch(&self) -> Result<Value, String> {
            Ok(json!({"keys": []}))
        }
    }
    const CRED: &str = "svc-steward-tool-credential-3c9e41b7";
    let digest = |c: &str| format!("sha256:{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(c.as_bytes())));
    let t = Tenant::new(&[], false, 0);
    let policy_path = t.dir.path().join("policy.json");
    std::fs::write(&policy_path, sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    v["profile"] = "production".into();
    v["policy_file"] = "policy.json".into();
    v["auth"] = json!({
        "issuer": "https://id.example.org",
        "audience": "https://tickets.example.org/mcp",
        "org": "org_example",
        "agents": {},
        "services": {"steward-tool": {"digest": digest(CRED), "keys": [sharedcontext::work::fixture::STEWARD], "tools": ["submit"]}}
    });
    std::fs::write(t.config_path(), v.to_string()).unwrap();
    let mut inj = Injected::new(Clock::wall());
    inj.jwks = Some(std::sync::Arc::new(NoJwks));
    let running = Service::start(t.config(), inj).await.unwrap();
    let url = format!("http://{}/mcp", running.addr());
    let store = running.store().clone();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let s = keys.by_label("steward").unwrap();
        let secret = secret_hex(s);
        let bin = env!("CARGO_BIN_EXE_sharedcontext-steward");
        let p = policy_path.to_str().unwrap();
        let d = Policy::load(&policy_path).unwrap().digest();
        let run = |extra: &[&str]| {
            let mut a = vec!["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--policy-digest", &d, "--name", "tenant-a", "--project", "pj_01ARYZ6S410000000000000000"];
            a.extend_from_slice(extra);
            let o = Command::new(bin).args(&a).env("TEST_STEWARD_KEY", &secret).env("STEWARD_BEARER", CRED).env("WRONG_BEARER", "svc-not-the-credential-0000").env("SPACED_BEARER", "a b").output().unwrap();
            let (out, err) = (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string());
            for x in [secret.as_str(), CRED, "svc-not-the-credential"] {
                assert!(!out.contains(x) && !err.contains(x), "{extra:?}: a secret was printed: {err}");
            }
            (o.status.success(), out, err)
        };
        // no bearer: 401, and the error names the fix
        let (ok, _, err) = run(&["--submit", &url]);
        assert!(!ok && err.contains("401") && err.contains("--bearer-env"), "{err}");
        // a credential the service does not know: 401, refused
        let (ok, _, err) = run(&["--submit", &url, "--bearer-env", "WRONG_BEARER"]);
        assert!(!ok && err.contains("401") && err.contains("refused"), "{err}");
        // refused before anything is sent: an unset or unusable variable, no --submit
        let (ok, _, err) = run(&["--submit", &url, "--bearer-env", "UNSET_BEARER"]);
        assert!(!ok && err.contains("UNSET_BEARER") && err.contains("not set"), "{err}");
        let (ok, _, err) = run(&["--submit", &url, "--bearer-env", "SPACED_BEARER"]);
        assert!(!ok && err.contains("visible ASCII"), "{err}");
        let (ok, out, err) = run(&["--bearer-env", "STEWARD_BEARER"]);
        assert!(!ok && out.is_empty() && err.contains("--submit only"), "{err}");
        assert_eq!(store.head(), 0, "nothing reached the log");
        // the steward tool's credential: accepted
        let (ok, out, err) = run(&["--submit", &url, "--bearer-env", "STEWARD_BEARER"]);
        assert!(ok, "{err}");
        let r: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!((r["type"].as_str(), r["result"]["seq"].as_u64()), (Some("project.created"), Some(1)), "{r}");
        assert_eq!(store.keyspaces().project_id().as_deref(), Some("pj_01ARYZ6S410000000000000000"));
    })
    .await
    .unwrap();
    running.shutdown().await;
}

/// A throwaway key (never registered anywhere): `prefix` then random hex up to 64 characters.
fn throwaway_key(prefix: &str) -> String {
    let mut r = [0u8; 32];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut r).unwrap();
    let tail: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let k = format!("{prefix}{}", &tail[..64 - prefix.len()]);
    sharedcontext::signed::Signer::from_hex(&k).expect("a valid throwaway key");
    k
}

/// No 8-character window of `key` appears in `text`.
fn no_window(key: &str, text: &str) -> bool {
    (0..=key.len() - 8).all(|i| !text.contains(&key[i..i + 8]))
}

#[test]
fn the_key_file_given_in_place_of_another_file_is_never_echoed() {
    // serde reads a key that starts with decimal digits as a number and quotes it back; a key of
    // decimal digits only parses as JSON (a number) and reaches the draft's shape check
    let dir = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_sharedcontext-steward");
    let policy = dir.path().join("policy.json");
    std::fs::write(&policy, sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    let digest = Policy::default_policy().digest();
    for (i, key) in [throwaway_key("3141592653589793"), "3141592653589793238462643383279502884197169399375105820974944592".to_string(), throwaway_key("")].iter().enumerate() {
        sharedcontext::signed::Signer::from_hex(key).unwrap();
        let kf = dir.path().join(format!("k{i}.hex"));
        write_key(&kf, key);
        let k = kf.to_str().unwrap();
        let p = policy.to_str().unwrap();
        let cases: Vec<(Vec<&str>, Option<&str>, &str)> = vec![
            // the key file as --policy, with the key from the file and from a variable
            (vec!["project-created", "--key-file", k, "--policy", k, "--policy-digest", &digest, "--name", "t"], None, "not a policy document (line 1, column"),
            (vec!["policy-set", "--key-file", k, "--policy", k, "--policy-ref", &digest, "--project", "pj_01ARYZ6S410000000000000000"], None, "not a policy document (line 1, column"),
            (vec!["project-created", "--key-env", "THROWAWAY_KEY", "--policy", k, "--policy-digest", &digest, "--name", "t"], None, "not a policy document (line 1, column"),
            // the key file as --draft, or the key piped to --draft -
            (vec!["sign", "--key-file", k, "--draft", k], None, "draft"),
            (vec!["sign", "--key-env", "THROWAWAY_KEY", "--draft", "-"], Some(key.as_str()), "draft"),
            // the policy file as --draft: not a draft, and nothing of the key either
            (vec!["sign", "--key-file", k, "--draft", p], None, "field(s) besides"),
        ];
        for (args, stdin, why) in cases {
            let mut c = Command::new(bin);
            c.args(&args).env("THROWAWAY_KEY", key).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
            let mut child = c.spawn().unwrap();
            {
                let mut w = child.stdin.take().unwrap();
                if let Some(s) = stdin {
                    std::io::Write::write_all(&mut w, format!("{s}\n").as_bytes()).unwrap();
                }
            }
            let o = child.wait_with_output().unwrap();
            let (out, err) = (String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            assert!(!o.status.success() && out.is_empty() && err.contains(why), "{args:?}: {err}");
            assert!(no_window(key, &out) && no_window(key, &err), "{args:?}: a window of the key was printed: {err}");
        }
    }
}

#[test]
fn near_miss_drafts_are_refused_and_never_quoted() {
    let keys = Keyring::fixture();
    let s = keys.by_label("steward").unwrap();
    let project = "pj_01ARYZ6S410000000000000000";
    let body = |w: &str| serde_json::to_value(s.builder(T0, w, project, "c-1").node("tk_01JBSTEWARD0000000000001").content(json!({"text": "x"})).unsigned().0).unwrap();
    // the plain body signs, byte for byte what the builder signs
    let ok = steward::sign_draft(s, &body("note.added")).unwrap();
    let built = s.builder(T0, "note.added", project, "c-1").node("tk_01JBSTEWARD0000000000001").content(json!({"text": "x"})).sign(&s.secret());
    assert_eq!(serde_json::to_string(&ok).unwrap(), serde_json::to_string(&built).unwrap());
    let refused = |v: &Value, why: &str| match steward::sign_draft(s, v) {
        Err(StewardError::Draft(m)) => assert!(m.contains(why), "{m}"),
        other => panic!("{why}: {other:?}"),
    };
    // two `w` tags, in either order (the log takes the first; the tool takes neither)
    for (a, b) in [("note.added", "project.policy_set"), ("project.policy_set", "note.added")] {
        let mut v = body(a);
        v["tags"].as_array_mut().unwrap().push(json!(["w", b]));
        refused(&v, "more than one `w` tag");
    }
    // two `j` or `c` tags
    for t in ["j", "c"] {
        let mut v = body("note.added");
        v["tags"].as_array_mut().unwrap().push(json!([t, "other"]));
        refused(&v, &format!("more than one `{t}` tag"));
    }
    // extra fields in `unsigned` are refused, not dropped, and not quoted
    for (f, val) in [("sig", json!("00")), ("sneaky", json!("sneaky-value"))] {
        let mut v = body("note.added");
        v[f] = val;
        let m = steward::sign_draft(s, &json!({"tool": "note", "unsigned": v, "hint": "h"})).unwrap_err().to_string();
        assert!(m.contains("1 field(s) besides") && !m.contains("sneaky"), "{m}");
    }
    // a missing field is named; a wrong type is not quoted
    let mut v = body("note.added");
    v.as_object_mut().unwrap().remove("created_at");
    refused(&v, "missing created_at");
    let mut v = body("note.added");
    v["content"] = json!(31415926535897932u64);
    let m = steward::sign_draft(s, &v).unwrap_err().to_string();
    assert!(m.contains("wrong type") && !m.contains("31415926"), "{m}");
    // project.policy_set is refused: it goes through policy-set and its
    // digest gate; and not a JSON object at all
    refused(&body("project.policy_set"), "project.policy_set is not signed from a draft: use policy-set");
    refused(&json!(31415926535897932u64), "not a JSON object");
}

#[test]
fn a_draft_with_a_repeated_key_is_refused_and_never_quoted() {
    let keys = Keyring::fixture();
    let s = keys.by_label("steward").unwrap();
    let project = "pj_01ARYZ6S410000000000000000";
    let body = |w: &str| serde_json::to_string(&s.builder(T0, w, project, "c-1").content(json!({"text": "x"})).unsigned().0).unwrap();
    let (policy_set, note) = (body("project.policy_set"), body("note.added"));
    // the plain body parses
    steward::parse_draft(&note).unwrap();
    let tags = |b: &str| serde_json::from_str::<Value>(b).unwrap()["tags"].to_string();
    // `tags` twice: a `Value` would keep the second and sign note.added
    let twice = format!("{},\"tags\":{}}}", policy_set.trim_end_matches('}'), tags(&note));
    // `pubkey` twice, inside the `unsigned` wrapper, and the wrapper itself twice
    let pk = format!("{},\"pubkey\":\"{}\"}}", note.trim_end_matches('}'), s.pubkey());
    let wrapped = format!("{{\"tool\":\"note\",\"unsigned\":{twice},\"hint\":\"h\"}}");
    let wrapper_twice = format!("{{\"unsigned\":{policy_set},\"unsigned\":{note}}}");
    // a key-shaped key repeated: refused, and not quoted
    let key = throwaway_key("3141592653589793");
    let keyed = format!("{{\"{key}\":1,\"{key}\":2}}");
    for text in [&twice, &pk, &wrapped, &wrapper_twice, &keyed] {
        let e = steward::parse_draft(text).unwrap_err();
        assert!(matches!(e, StewardError::DraftDuplicateKey(_, _)), "{e:?}");
        assert!(no_window(&key, &e.to_string()) && no_window(&key, &format!("{e:?}")), "{e}");
    }
}

/// A secret given where the tool expects a variable name, a path or another value (the slip:
/// `--bearer-env "$TOKEN"` for `--bearer-env TOKEN`) is refused and never printed: no 8-character
/// window of it reaches stdout or stderr.
#[test]
fn a_secret_given_where_a_name_or_path_belongs_is_never_echoed() {
    let keys = Keyring::fixture();
    let s = keys.by_label("steward").unwrap();
    let secret = secret_hex(s);
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.json");
    std::fs::write(&policy, sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    let digest = Policy::default_policy().digest();
    let p = policy.to_str().unwrap();
    let steward_bin = env!("CARGO_BIN_EXE_sharedcontext-steward");
    let service_bin = env!("CARGO_BIN_EXE_sharedcontext-service");
    let token = {
        let mut r = [0u8; 43];
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut r).unwrap();
        let a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        format!("svc-{}", r.iter().map(|b| a[*b as usize % a.len()] as char).collect::<String>())
    };
    let check = |what: &str, v: &str, o: std::process::Output| {
        let (out, err) = (String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(!o.status.success(), "{what}: accepted: {err}");
        assert!(no_window(v, &out) && no_window(v, &err), "{what}: a window of the value was printed: {err}");
        assert!(!out.contains(&secret) && !err.contains(&secret), "{what}: the steward key was printed");
        err.to_string()
    };
    let t = Tenant::new(&[], false, 0);
    let config: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    for v in [throwaway_key("3141592653589793"), throwaway_key("abcdef"), throwaway_key(""), token] {
        let steward = |a: &[&str]| Command::new(steward_bin).args(a).env("TEST_STEWARD_KEY", &secret).stdin(std::process::Stdio::null()).output().unwrap();
        let pc = |extra: &[&str]| {
            let mut a = vec!["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--name", "t"];
            a.extend_from_slice(extra);
            steward(&a)
        };
        // a value where the variable name or key file path belongs
        let err = check("--bearer-env", &v, steward(&["sign", "--key-env", "TEST_STEWARD_KEY", "--draft", "-", "--submit", "http://127.0.0.1:9/mcp", "--bearer-env", &v]));
        assert!(err.contains("--bearer-env") && err.contains("withheld"), "{err}");
        let err = check("--key-env", &v, steward(&["pubkey", "--key-env", &v]));
        assert!(err.contains("withheld"), "{err}");
        let err = check("--key-file", &v, steward(&["pubkey", "--key-file", &v]));
        assert!(err.contains("withheld"), "{err}");
        // other command-line values: a stray argument, an unknown flag, a digest, a project id
        check("stray", &v, steward(&["pubkey", "--key-env", "TEST_STEWARD_KEY", &v]));
        check("flag", &v, steward(&["pubkey", "--key-env", "TEST_STEWARD_KEY", &format!("--{v}"), "x"]));
        check("--policy-digest", &v, pc(&["--policy-digest", &v]));
        check("--project", &v, pc(&["--policy-digest", &digest, "--project", &v]));
        check("--repo", &v, pc(&["--policy-digest", &digest, "--repo", &v]));
        check("--repos", &v, pc(&["--policy-digest", &digest, "--repos", &v]));
        check("--repos entry", &v, pc(&["--policy-digest", &digest, "--repos", &format!("git.example/acme/a,{v}")]));
        let ps = |r: &str, project: &str| steward(&["policy-set", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--policy-ref", r, "--project", project]);
        let err = check("--policy-ref", &v, ps(&v, "pj_01ARYZ6S410000000000000000"));
        assert!(err.contains("--policy-ref") && err.contains("withheld"), "{err}");
        check("policy-set --project", &v, ps(&steward::policy_ref(&Policy::default_policy()), &v));
        check("--draft", &v, steward(&["sign", "--key-env", "TEST_STEWARD_KEY", "--draft", &v]));
        check("--policy", &v, steward(&["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", &v, "--policy-digest", &digest, "--name", "t"]));
        // a URL's password
        let ev = s.builder(T0, "note.added", "pj_01ARYZ6S410000000000000000", "c").sign(&s.secret());
        let e = steward::submit(&format!("http://u:{v}@127.0.0.1:9/mcp"), &ev).unwrap_err();
        assert!(no_window(&v, &e.to_string()) && no_window(&v, &format!("{e:?}")), "{e}");
        // the service: a `*_env` field, `format` and `listen` holding the value; --steward
        let mut cases: Vec<(String, Value)> = Vec::new();
        let mut c = config.clone();
        c.as_object_mut().unwrap().remove("system_key_file");
        c["system_key_env"] = Value::String(v.clone());
        cases.push(("system_key_env".into(), c));
        for f in ["format", "listen", "policy_file", "system_key_file"] {
            let mut c = config.clone();
            c[f] = Value::String(v.clone());
            cases.push((f.into(), c));
        }
        for (i, (f, c)) in cases.iter().enumerate() {
            let path = dir.path().join(format!("c{i}.conf"));
            std::fs::write(&path, c.to_string()).unwrap();
            let pc = path.to_str().unwrap();
            check(f, &v, Command::new(service_bin).args(["--config", pc]).output().unwrap());
            let out = dir.path().join("out.json");
            check(&format!("{f} --init-policy"), &v, Command::new(service_bin).args(["--init-policy", out.to_str().unwrap(), "--steward", &s.pubkey(), "--config", pc]).output().unwrap());
        }
        check("--steward", &v, Command::new(service_bin).args(["--init-policy", dir.path().join("o.json").to_str().unwrap(), "--steward", &format!("{v}z"), "--config", t.config_path().to_str().unwrap()]).output().unwrap());
        check("--config", &v, Command::new(service_bin).args(["--config", &v]).output().unwrap());
    }
}

/// A listener on the submit port that reflects the request (a wrong port-forward, a debugging
/// proxy) does not get the bearer printed back, whatever status it answers.
#[test]
fn a_reflected_bearer_is_not_printed() {
    const VAR: &str = "SC_STEWARD_TEST_REFLECT_BEARER";
    let token = "svc-reflect-Zq8w3Kx0Lm2Np4Rt6Vy9Bc1Df5Gh7Jk3Mn";
    std::env::set_var(VAR, token);
    let bearer = steward::read_bearer(VAR).unwrap();
    assert!(!format!("{bearer:?}").contains(token));
    let keys = Keyring::fixture();
    let s = keys.by_label("steward").unwrap();
    let ev = s.builder(T0, "note.added", "pj_01ARYZ6S410000000000000000", "c").sign(&s.secret());
    for (status, json) in [(403, false), (500, false), (500, true), (502, true)] {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
            let mut buf = vec![0u8; 65536];
            let mut got = Vec::new();
            // read the head and the body (Content-Length)
            loop {
                let n = std::io::Read::read(&mut c, &mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                let t = String::from_utf8_lossy(&got).to_string();
                if let Some((head, body)) = t.split_once("\r\n\r\n") {
                    let len: usize = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap_or(0);
                    if body.len() >= len {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&got).to_string();
            let body = if json { json!({"error": req}).to_string() } else { req };
            let resp = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            std::io::Write::write_all(&mut c, resp.as_bytes()).unwrap();
        });
        let e = steward::submit_with(&format!("http://{addr}/mcp"), Some(&bearer), &ev).unwrap_err();
        h.join().unwrap();
        let (m, d) = (e.to_string(), format!("{e:?}"));
        assert!(matches!(e, StewardError::Http(c, _) if c == status), "{m}");
        assert!(no_window(token, &m) && no_window(token, &d), "{status}: the bearer was printed: {m}");
    }
}

#[test]
fn repos_parse_with_their_branches_and_are_checked() {
    let r = steward::parse_repos("git.example/acme/a:main,Git.Example:8443/acme/b,git.example/acme/c:release/2.x").unwrap();
    let keys: Vec<(String, Option<&str>)> = r.iter().map(|e| (e.repo().key(), e.default_branch.as_deref())).collect();
    assert_eq!(keys, vec![("git.example/acme/a".into(), Some("main")), ("git.example:8443/acme/b".into(), None), ("git.example/acme/c".into(), Some("release/2.x"))]);
    for (bad, why) in [
        ("", "is not"),
        ("git.example/acme/a,", "is not"),
        ("git.example/acme/a,acme/b", "is not"),
        ("git.example/acme/a:", "empty branch"),
        ("git.example/acme/a,GIT.example/Acme/A:dev", "twice"),
    ] {
        match steward::parse_repos(bad) {
            Err(StewardError::Repos(m)) => assert!(m.contains(why), "{bad}: {m}"),
            other => panic!("{bad}: {other:?}"),
        }
    }
}

#[test]
fn project_created_with_repos_carries_the_list_and_keeps_the_logs_rules() {
    let keys = Keyring::fixture();
    let s = keys.by_label("steward").unwrap();
    let policy = Policy::default_policy();
    let two = steward::parse_repos("git.example/acme/a:main,git.example/acme/b:trunk").unwrap();
    let with = |repos: Vec<sharedcontext::work::types::RepoEntry>| ProjectArgs { repo: None, default_branch: None, repos: Some(repos), ..args("pj_01ARYZ6S410000000000000000") };
    // one repository: the 1.1 form, accepted by the log's verifier
    let ev = steward::project_created(s, &policy, &policy.digest(), &with(two[..1].to_vec()), T0).unwrap();
    let c: Value = serde_json::from_str(&ev.content).unwrap();
    assert_eq!(c, json!({"name": "tenant-a", "repos": [{"host": "git.example", "owner": "acme", "name": "a", "default_branch": "main"}], "policy_ref": steward::policy_ref(&policy)}));
    use sharedcontext::work::verify::Verifier;
    sharedcontext::work::StaticVerifier.verify(&ev.to_json(), T0).unwrap();
    // never with --repo or --default-branch (the log: repo or repos, never both)
    let r = steward::project_created(s, &policy, &policy.digest(), &ProjectArgs { repos: Some(two.clone()), ..args("pj_01ARYZ6S410000000000000000") }, T0);
    assert!(matches!(r, Err(StewardError::Args(ref m)) if m.contains("--repos goes without")), "{r:?}");
    // two repositories while an adapter key has no scope: refused before signing
    let r = steward::project_created(s, &policy, &policy.digest(), &with(two.clone()), T0);
    assert!(matches!(r, Err(StewardError::UnscopedAdapters(2, 1))), "{r:?}");
    // with the adapter key scoped, two repositories are signed, the first the primary
    let scoped = edited(&policy, |v| v["actors"][sharedcontext::work::fixture::ADAPTER]["repo"] = json!("git.example/acme/a"));
    let ev = steward::project_created(s, &scoped, &scoped.digest(), &with(two), T0).unwrap();
    let c: Value = serde_json::from_str(&ev.content).unwrap();
    assert_eq!(c["repos"], json!([{"host": "git.example", "owner": "acme", "name": "a", "default_branch": "main"}, {"host": "git.example", "owner": "acme", "name": "b", "default_branch": "trunk"}]));
    assert!(c.get("repo").is_none() && c.get("default_branch").is_none(), "{c}");
}

#[test]
fn policy_set_is_signed_only_behind_its_digest_and_keeps_the_steward() {
    let keys = Keyring::fixture();
    let s = keys.by_label("steward").unwrap();
    let project = "pj_01ARYZ6S410000000000000000";
    let next = with_planner(&Policy::default_policy());
    let r = steward::policy_ref(&next);
    let ev = steward::policy_set(s, &next, &r, project, T0).unwrap();
    // the registry inline, digested by policy_ref as the log recomputes it (PolicyDoc{actors})
    let c: Value = serde_json::from_str(&ev.content).unwrap();
    assert_eq!(c, json!({"policy_ref": r, "actors": next.actors}));
    let doc = sharedcontext::work::types::PolicyDoc { actors: serde_json::from_value(c["actors"].clone()).unwrap(), params: None };
    assert_eq!(doc.policy_ref(), r);
    assert_eq!((ev.event_type(), ev.project_id(), ev.node_id()), (Some("project.policy_set"), Some(project), None));
    assert_eq!(ev.client_id(), Some(steward::policy_set_client_id(&r, T0).as_str()));
    use sharedcontext::work::verify::Verifier;
    sharedcontext::work::StaticVerifier.verify(&ev.to_json(), T0).unwrap();
    // the file's whole-document digest, a stale ref, another file's ref: refused, both digests named
    for wrong in [next.digest(), steward::policy_ref(&Policy::default_policy()), "sha256:00".into()] {
        let e = steward::policy_set(s, &next, &wrong, project, T0).unwrap_err();
        assert!(matches!(e, StewardError::PolicyRef { .. }) && e.to_string().contains(&r), "{e}");
    }
    // a registry that drops the signer as steward, or a key that is not its steward
    let dropped = edited(&next, |v| v["actors"][sharedcontext::work::fixture::STEWARD]["role"] = json!("person"));
    let e = steward::policy_set(s, &dropped, &steward::policy_ref(&dropped), project, T0).unwrap_err();
    assert!(matches!(e, StewardError::StewardDropped(_, ref role) if role == "person"), "{e}");
    let e = steward::policy_set(keys.by_pubkey(AGENT_A).unwrap(), &next, &r, project, T0).unwrap_err();
    assert!(matches!(e, StewardError::StewardDropped(_, ref role) if role == "agent"), "{e}");
    // a role the log does not know, never quoted; a project id that is not one
    let bad = edited(&next, |v| v["actors"][AGENT_D]["role"] = json!("planner-3141592653589793"));
    let e = steward::policy_set(s, &bad, &steward::policy_ref(&bad), project, T0).unwrap_err();
    assert!(matches!(e, StewardError::Role(_)) && !e.to_string().contains("3141592653589793"), "{e}");
    assert!(matches!(steward::policy_set(s, &next, &r, "pj_short", T0), Err(StewardError::ProjectId(_))));
    // the same registry set again later is a new event, not a refused duplicate of the first
    assert_ne!(steward::policy_set_client_id(&r, T0), steward::policy_set_client_id(&r, T0 + 1));
}

#[test]
fn policy_set_carries_params_digested_with_the_registry() {
    let keys = Keyring::fixture();
    let s = keys.by_label("steward").unwrap();
    let project = "pj_01ARYZ6S410000000000000000";
    let next = with_planner(&Policy::default_policy());
    let params = json!({"default_lease_s": 1200, "node_attributes": {"component": {"type": "string"}}});
    let r = steward::policy_ref_with(&next, Some(&params));
    let ev = steward::policy_set_with(s, &next, Some(&params), &r, project, T0).unwrap();
    let c: Value = serde_json::from_str(&ev.content).unwrap();
    assert_eq!(c, json!({"policy_ref": r, "actors": next.actors, "params": params}));
    // the digest the log recomputes: PolicyDoc{actors, params}
    let doc = sharedcontext::work::types::PolicyDoc { actors: next.actors.clone(), params: Some(params.clone()) };
    assert_eq!(doc.policy_ref(), r);
    // the registry's own digest (no params) is refused, naming the right one; and the other way round
    let e = steward::policy_set_with(s, &next, Some(&params), &steward::policy_ref(&next), project, T0).unwrap_err();
    assert!(matches!(e, StewardError::PolicyRef { .. }) && e.to_string().contains(&r), "{e}");
    let e = steward::policy_set(s, &next, &r, project, T0).unwrap_err();
    assert!(matches!(e, StewardError::PolicyRef { .. }) && e.to_string().contains(&steward::policy_ref(&next)), "{e}");
    // without params, exactly the registry-only event of before
    let plain = steward::policy_set_with(s, &next, None, &steward::policy_ref(&next), project, T0).unwrap();
    assert_eq!(plain.content, steward::policy_set(s, &next, &steward::policy_ref(&next), project, T0).unwrap().content);
}

#[test]
fn an_evaluator_is_a_role_only_with_the_route_on() {
    let keys = Keyring::fixture();
    let s = keys.by_label("steward").unwrap();
    let project = "pj_01ARYZ6S410000000000000000";
    let evaluator = |v: &mut Value| v["actors"][AGENT_D] = json!({"role": "evaluator", "label": "evaluator", "owner": PERSON, "repo": "git.example/acme/service", "expires_at": 1_900_000_000_u64, "evaluates": {"run_stages": ["prod"], "fp_schemes": ["fp-v0"]}});
    let off = edited(&Policy::default_policy(), evaluator);
    let e = steward::policy_set(s, &off, &steward::policy_ref(&off), project, T0).unwrap_err();
    assert!(matches!(e, StewardError::Role(ref roles) if !roles.contains("evaluator")), "{e}");
    let on = edited(&Policy::default_policy(), |v| {
        v["evaluator"] = json!({});
        evaluator(v)
    });
    steward::policy_set(s, &on, &steward::policy_ref(&on), project, T0).unwrap();
}

#[test]
fn a_params_file_is_an_object_of_params_and_never_quoted() {
    let dir = tempfile::tempdir().unwrap();
    let key = throwaway_key("3141");
    let cases: [(&str, String, &str); 6] = [
        ("array", "[1, 2]".into(), "not a JSON object of params"),
        ("empty", "{}".into(), "an empty object"),
        ("actors", r#"{"actors": {}}"#.into(), "holds actors, policy_ref or effective_from_seq"),
        ("ref", r#"{"policy_ref": "sha256:00"}"#.into(), "holds actors, policy_ref or effective_from_seq"),
        ("dup", format!(r#"{{"node_attributes": {{}}, "node_attributes": {{"k": "{key}"}}}}"#), "repeats a key in one object"),
        ("key", key.clone(), "not JSON (line 1, column"),
    ];
    for (name, text, want) in cases {
        let f = dir.path().join(format!("{name}.json"));
        std::fs::write(&f, &text).unwrap();
        let e = steward::load_params(&f).unwrap_err().to_string();
        assert!(e.contains(want), "{name}: {e}");
        assert!(no_window(&key, &e), "{name}: the file was quoted: {e}");
    }
    let f = dir.path().join("ok.json");
    std::fs::write(&f, r#"{"default_lease_s": 1200}"#).unwrap();
    assert_eq!(steward::load_params(&f).unwrap(), json!({"default_lease_s": 1200}));
    let e = steward::load_params(&dir.path().join("absent.json")).unwrap_err();
    assert!(matches!(e, StewardError::ParamsRead(..)), "{e}");
}

/// The binary's `policy-set --params` through a running service: the steward changes a fold
/// param of a running tenant, the log records the params with the registry, effective from the
/// next seq.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binary_sets_params_on_a_running_tenant() {
    let t = Tenant::new(&[], false, 0);
    let running = Service::start(t.config(), Injected::new(Clock::wall())).await.unwrap();
    let url = format!("http://{}/mcp", running.addr());
    let next_path = t.dir.path().join("policy-next.json");
    let params_path = t.dir.path().join("params.json");
    let next = Policy::default_policy();
    std::fs::write(&next_path, serde_json::to_string_pretty(&next.to_value()).unwrap()).unwrap();
    let params = json!({"default_lease_s": 1200});
    std::fs::write(&params_path, params.to_string()).unwrap();
    let store = running.store().clone();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let s = keys.by_label("steward").unwrap();
        let secret = secret_hex(s);
        let bin = env!("CARGO_BIN_EXE_sharedcontext-steward");
        let run = |a: &[&str]| {
            let o = Command::new(bin).args(a).env("TEST_STEWARD_KEY", &secret).output().unwrap();
            let (out, err) = (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string());
            assert!(!out.contains(&secret) && !err.contains(&secret), "the key was printed");
            (o.status.success(), out, err)
        };
        let project = "pj_01ARYZ6S410000000000000000";
        let p = Policy::default_policy();
        steward::submit(&url, &steward::project_created(s, &p, &p.digest(), &args(project), sharedcontext::signed::wall_clock()).unwrap()).unwrap();
        let (np, pp) = (next_path.to_str().unwrap(), params_path.to_str().unwrap());
        let r = steward::policy_ref_with(&next, Some(&params));
        // the registry-only digest is refused before anything is sent, naming the one with params
        let head = store.head();
        let (ok, out, err) = run(&["policy-set", "--key-env", "TEST_STEWARD_KEY", "--policy", np, "--params", pp, "--policy-ref", &steward::policy_ref(&next), "--project", project, "--submit", &url]);
        assert!(!ok && out.is_empty() && err.contains(&r), "{err}");
        assert_eq!(store.head(), head, "nothing was sent");
        let (ok, out, err) = run(&["policy-set", "--key-env", "TEST_STEWARD_KEY", "--policy", np, "--params", pp, "--policy-ref", &r, "--project", project, "--submit", &url]);
        assert!(ok, "{err}");
        assert!(err.contains("\"params\":{\"default_lease_s\":1200}"), "the summary shows the params: {err}");
        let res: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(res["result"]["seq"].as_u64(), Some(head + 1), "{res}");
        let info = store.project_info().unwrap().unwrap();
        let rec = info.policy_history.last().unwrap();
        assert_eq!((rec.policy_ref.as_str(), rec.params.as_ref(), rec.effective_seq), (r.as_str(), Some(&params), head + 2));
    })
    .await
    .unwrap();
    running.shutdown().await;
}

/// A planner agent enrolled after the first start, with the steward's tool only — no policy file
/// edited in place and no state touched by hand. Before the steward's `project.policy_set` the
/// planner's writes are refused as an unknown actor; after it they are accepted. The binary end to
/// end, the key only in a variable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_planner_is_registered_after_the_first_start_with_policy_set() {
    let t = Tenant::new(&[], false, 0);
    let running = Service::start(t.config(), Injected::new(Clock::wall())).await.unwrap();
    let url = format!("http://{}/mcp", running.addr());
    let addr = running.addr();
    let next_path = t.dir.path().join("policy-next.json");
    let next = with_planner(&Policy::default_policy());
    std::fs::write(&next_path, serde_json::to_string_pretty(&next.to_value()).unwrap()).unwrap();
    let store = running.store().clone();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let s = keys.by_label("steward").unwrap();
        let planner = keys.by_pubkey(AGENT_D).unwrap();
        let secret = secret_hex(s);
        let bin = env!("CARGO_BIN_EXE_sharedcontext-steward");
        let run = |a: &[&str]| {
            let o = Command::new(bin).args(a).env("TEST_STEWARD_KEY", &secret).output().unwrap();
            let (out, err) = (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string());
            assert!(!out.contains(&secret) && !err.contains(&secret), "the key was printed");
            (o.status.success(), out, err)
        };
        // the first start: project.created with the deployed (default) policy, and one task
        let project = "pj_01ARYZ6S410000000000000000";
        let p = Policy::default_policy();
        steward::submit(&url, &steward::project_created(s, &p, &p.digest(), &args(project), sharedcontext::signed::wall_clock()).unwrap()).unwrap();
        let node = "tk_01JBSTEWARD0000000000001";
        let created = s.builder(sharedcontext::signed::wall_clock(), "node.created", project, "steward-node").node(node).content(json!({"kind": "task", "title": "plan"})).sign(&s.secret());
        steward::submit(&url, &created).unwrap();
        let mut m = Mcp::new(addr);
        let planner_note = |m: &mut Mcp, cid: &str| {
            let d = m.ok("draft", json!({"tool": "note", "pubkey": planner.pubkey(), "args": {"node": node, "layer": "pinned", "text": "planned", "client_id": cid}}));
            let ev = planner.sign_value(&d["unsigned"]).unwrap();
            m.call("submit", json!({"event": ev}))
        };
        let (e, r) = planner_note(&mut m, "planner-note-1");
        assert!(e && r["reason"] == "unknown_actor", "the planner is not registered yet: {r}");

        let np = next_path.to_str().unwrap();
        let r = steward::policy_ref(&next);
        // refused before anything is signed or sent: a wrong ref (both named), no --project
        let (ok, out, err) = run(&["policy-set", "--key-env", "TEST_STEWARD_KEY", "--policy", np, "--policy-ref", &next.digest(), "--project", project, "--submit", &url]);
        assert!(!ok && out.is_empty() && err.contains(&r) && err.contains("--policy-ref"), "{err}");
        let (ok, _, err) = run(&["policy-set", "--key-env", "TEST_STEWARD_KEY", "--policy", np, "--policy-ref", &r, "--submit", &url]);
        assert!(!ok && err.contains("--project"), "{err}");
        let head = store.head();
        // without --submit: the signed event on stdout, the summary on stderr, nothing sent
        let (ok, out, err) = run(&["policy-set", "--key-env", "TEST_STEWARD_KEY", "--policy", np, "--policy-ref", &r, "--project", project]);
        assert!(ok, "{err}");
        let ev: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(ev["tags"].as_array().unwrap().iter().find(|t| t[0] == "w").unwrap()[1], json!("project.policy_set"));
        assert!(err.contains("signed project.policy_set") && err.contains(&r), "{err}");
        assert_eq!(store.head(), head, "nothing was sent");
        // with --submit: the new registry is in the log, effective from the next seq
        let (ok, out, err) = run(&["policy-set", "--key-env", "TEST_STEWARD_KEY", "--policy", np, "--policy-ref", &r, "--project", project, "--submit", &url]);
        assert!(ok, "{err}");
        let res: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!((res["type"].as_str(), res["result"]["seq"].as_u64()), (Some("project.policy_set"), Some(head + 1)), "{res}");
        let (e, r2) = planner_note(&mut m, "planner-note-2");
        assert!(!e && r2["seq"].as_u64() == Some(head + 2), "the planner's write is accepted: {r2}");
    })
    .await
    .unwrap();
    running.shutdown().await;
}

/// The binary's `--repos` (sharedcontext/1.1) through a running service whose policy scopes its
/// adapter key, then a `project.repo_set` drafted by `/mcp` and signed with `sign --draft`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binary_creates_a_multi_repo_project_and_signs_a_repo_set_draft() {
    let t = Tenant::new(&[], false, 0);
    let scoped = edited(&Policy::default_policy(), |v| v["actors"][sharedcontext::work::fixture::ADAPTER]["repo"] = json!("git.example/acme/a"));
    let policy_path = t.dir.path().join("policy.json");
    std::fs::write(&policy_path, scoped.to_value().to_string()).unwrap();
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    v["policy_file"] = "policy.json".into();
    std::fs::write(t.config_path(), v.to_string()).unwrap();
    let running = Service::start(t.config(), Injected::new(Clock::wall())).await.unwrap();
    let url = format!("http://{}/mcp", running.addr());
    let addr = running.addr();
    let store = running.store().clone();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let s = keys.by_label("steward").unwrap();
        let secret = secret_hex(s);
        let bin = env!("CARGO_BIN_EXE_sharedcontext-steward");
        let run = |a: &[&str], stdin: Option<&str>| {
            let mut c = Command::new(bin);
            c.args(a).env("TEST_STEWARD_KEY", &secret).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
            let mut child = c.spawn().unwrap();
            {
                let mut w = child.stdin.take().unwrap();
                if let Some(x) = stdin {
                    std::io::Write::write_all(&mut w, x.as_bytes()).unwrap();
                }
            }
            let o = child.wait_with_output().unwrap();
            let (out, err) = (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string());
            assert!(!out.contains(&secret) && !err.contains(&secret), "the key was printed");
            (o.status.success(), out, err)
        };
        let p = policy_path.to_str().unwrap();
        let d = scoped.digest();
        let project = "pj_01ARYZ6S410000000000000000";
        let pc = |extra: &[&str]| {
            let mut a = vec!["project-created", "--key-env", "TEST_STEWARD_KEY", "--policy", p, "--policy-digest", &d, "--name", "tenant-a", "--project", project];
            a.extend_from_slice(extra);
            run(&a, None)
        };
        // refused before anything is sent: --repos with --repo, a bad entry
        let (ok, _, err) = pc(&["--repos", "git.example/acme/a", "--repo", "git.example/acme/a", "--submit", &url]);
        assert!(!ok && err.contains("--repos goes without"), "{err}");
        let (ok, _, err) = pc(&["--repos", "git.example/acme/a,acme", "--submit", &url]);
        assert!(!ok && err.contains("--repos entry"), "{err}");
        assert_eq!(store.head(), 0);
        let (ok, out, err) = pc(&["--repos", "git.example/acme/a:main,git.example/acme/b:trunk", "--submit", &url]);
        assert!(ok, "{err}");
        let r: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!((r["type"].as_str(), r["result"]["seq"].as_u64()), (Some("project.created"), Some(1)), "{r}");
        // a third repository, drafted by /mcp and signed by the tool: the log takes it once
        // every adapter key is scoped (it is), as the runbook's steps for a second repository say
        let mut m = Mcp::new(addr);
        let draft = m.ok("draft", json!({"tool": "project.repo_set", "pubkey": s.pubkey(), "args": {"content": {"repo": {"host": "git.example", "owner": "acme", "name": "c"}, "default_branch": "main", "state": "active"}}}));
        let (ok, out, err) = run(&["sign", "--key-env", "TEST_STEWARD_KEY", "--draft", "-", "--submit", &url], Some(&draft.to_string()));
        assert!(ok, "{err}");
        let r: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!((r["type"].as_str(), r["result"]["seq"].as_u64()), (Some("project.repo_set"), Some(2)), "{r}");
    })
    .await
    .unwrap();
    running.shutdown().await;
}

//! A fresh tenant with its own keys. The built-in default policy registers only the public test
//! fixture's keys, so a tenant's own system key is in no registry: the start fails with an error
//! that names the fix (`--init-policy`, `policy_file`). `tenant::init_policy` writes the tenant's
//! policy (its steward, system and adapter keys); with it the service starts and the steward
//! bootstraps the project through `/mcp`. The tenant's adapter is GitHub, the core's own tracker;
//! a build that composes another tracker runs the same with that tracker's adapter.

mod common;

use common::*;
use serde_json::{json, Value};
use sharedcontext::service::tenant::{init_policy, InitPolicyError};
use sharedcontext::service::{Clock, Injected, Service, StartError};
use sharedcontext::signed::Signer;

/// A tenant whose system key (and GitHub adapter key) are its own, not the fixture's. GitHub is
/// at a loopback address nothing answers on: no pass runs in these tests (`poll_ms` one hour).
fn own_tenant() -> (Tenant, Signer, Signer) {
    let t = Tenant::new(&[], false, 0);
    let d = t.dir.path();
    let system = Signer::from_seed("tenant-b system key");
    let adapter = Signer::from_seed("tenant-b github adapter key");
    write_key(&d.join("keys/system.hex"), &secret_hex(&system));
    write_key(&d.join("keys/github.token"), "ghs_test_token");
    write_key(&d.join("keys/github-adapter.hex"), &secret_hex(&adapter));
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(d.join("service.json")).unwrap()).unwrap();
    cfg["adapters"] = json!({
        "github": {"enabled": true, "base_url": "http://127.0.0.1:9", "owner": "example", "repo": "service", "token_file": "keys/github.token", "adapter_key_file": "keys/github-adapter.hex"},
        "poll_ms": 3_600_000,
        "reconcile_s": 86_400,
    });
    std::fs::write(d.join("service.json"), serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    (t, system, adapter)
}

fn set_policy_file(t: &Tenant, path: &str) {
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    v["policy_file"] = path.into();
    std::fs::write(t.config_path(), v.to_string()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_tenant_is_told_how_to_bootstrap_and_starts_with_its_own_policy() {
    let (t, system, adapter) = own_tenant();
    let steward = Signer::from_seed("tenant-b steward");
    let clock = Clock::manual(T0 * 1000);

    // no policy_file: the default policy does not know the tenant's system key
    let e = Service::start(t.config(), Injected::new(clock.clone())).await.err().unwrap();
    let msg = e.to_string();
    assert!(matches!(e, StartError::SystemKeyUnregistered(_)), "{e:?}");
    assert!(msg.contains("--init-policy") && msg.contains("policy_file") && msg.contains("public test fixture"), "{msg}");
    assert!(msg.contains(&system.pubkey()[..12]) && !msg.contains(&secret_hex(&system)), "names the key by its pubkey, never the secret: {msg}");

    // the tenant's policy: steward, system and adapter keys, no fixture key
    let text = init_policy(&t.config(), &steward.pubkey()).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let actors = doc["actors"].as_object().unwrap();
    let roles: Vec<(&str, &str, Option<&str>)> = actors.iter().map(|(k, a)| (k.as_str(), a["role"].as_str().unwrap(), a["owner"].as_str())).collect();
    let mut want = vec![(steward.pubkey().as_str(), "steward", None), (system.pubkey().as_str(), "system", Some(steward.pubkey().as_str())), (adapter.pubkey().as_str(), "adapter", Some(steward.pubkey().as_str()))];
    want.sort();
    assert_eq!(roles, want);
    assert_eq!(actors[system.pubkey()]["label"], json!("ticket-service"));
    assert_eq!(actors[adapter.pubkey()]["label"], json!("github-adapter"));
    // everything but the actors is the default policy's
    let mut default: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    let mut mine = doc.clone();
    default.as_object_mut().unwrap().remove("actors");
    mine.as_object_mut().unwrap().remove("actors");
    assert_eq!(mine, default);

    // with it the service starts, and the steward bootstraps through /mcp with its own key
    std::fs::write(t.dir.path().join("policy.json"), &text).unwrap();
    set_policy_file(&t, "policy.json");
    let r = Service::start(t.config(), Injected::new(clock.clone())).await.unwrap();
    let addr = r.addr();
    let head = tokio::task::spawn_blocking(move || {
        let mut m = Mcp::new(addr);
        m.submit(&steward, T0, "project.created", None, "boot-project", json!({"name": "tenant-b"}))["seq"].clone()
    })
    .await
    .unwrap();
    assert_eq!(head, json!(1));
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_file_without_the_system_key_names_the_file() {
    let (t, _, _) = own_tenant();
    // the default policy as the tenant's file: still the fixture's keys
    std::fs::write(t.dir.path().join("policy.json"), sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    set_policy_file(&t, "policy.json");
    let e = Service::start(t.config(), Injected::new(Clock::manual(T0 * 1000))).await.err().unwrap();
    let msg = e.to_string();
    assert!(matches!(e, StartError::SystemKeyUnregistered(_)) && msg.contains("policy.json") && msg.contains("add it to \"actors\" with role \"system\""), "{msg}");
}

#[test]
fn init_policy_refuses_a_bad_steward_and_a_shared_key() {
    let (t, system, _) = own_tenant();
    let bads = ["".to_string(), "abc".to_string(), "g".repeat(64), "a".repeat(63)];
    for bad in &bads {
        assert!(matches!(init_policy(&t.config(), bad), Err(InitPolicyError::Steward(_))), "{bad:?}");
    }
    let e = init_policy(&t.config(), &system.pubkey()).unwrap_err();
    assert!(matches!(&e, InitPolicyError::Keys(m) if m.contains("steward") && m.contains("ticket-service")), "{e}");
    // an upper-case key is the same key
    let s = Signer::from_seed("tenant-b steward");
    let doc: Value = serde_json::from_str(&init_policy(&t.config(), &s.pubkey().to_ascii_uppercase()).unwrap()).unwrap();
    assert_eq!(doc["actors"][&s.pubkey()]["role"], json!("steward"));
}

#[test]
fn the_binary_writes_the_policy_once() {
    let (t, system, _) = own_tenant();
    let steward = Signer::from_seed("tenant-b steward");
    let out = t.dir.path().join("policy.json");
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_sharedcontext-service"))
            .args(["--init-policy", out.to_str().unwrap(), "--steward", &steward.pubkey(), "--config", t.config_path().to_str().unwrap()])
            .output()
            .unwrap()
    };
    let o = run();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("policy_file"));
    // it prints the digest the steward's tool takes as --policy-digest
    let digest = sharedcontext::work::Policy::load(&out).unwrap().digest();
    assert!(String::from_utf8_lossy(&o.stdout).contains(&format!("--policy-digest {digest}")), "{}", String::from_utf8_lossy(&o.stdout));
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(doc["actors"][&system.pubkey()]["role"], json!("system"));
    // never overwrites
    let o = run();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("--init-policy"), "{}", String::from_utf8_lossy(&o.stderr));
}

//! A service reports the profile its log runs under (the policy's `profile` label, which the core
//! does not interpret) and the instance it is: its `sharedcontext_id`, the genesis project id, and
//! its name, the one `project.created` gives. Both `stats` and the MCP server info
//! (`_meta.sharedcontext`, and the name as the server's title) report them; each is null until
//! there is one.

mod common;

use common::*;
use serde_json::{json, Value};
use sharedcontext::service::{Clock, Injected, Service};
use sharedcontext::work::fixture::{Keyring, PROJECT};

fn initialize(addr: std::net::SocketAddr) -> Value {
    Mcp::new(addr).request("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "instance-test", "version": "0"}}))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stats_and_the_server_info_name_the_profile_and_the_instance() {
    let t = Tenant::new(&[], false, 0);
    // the default policy with a profile label: the tenant's own copy
    let mut policy: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    policy["profile"] = "sharedcontext/1.6".into();
    std::fs::write(t.dir.path().join("policy.json"), policy.to_string()).unwrap();
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    cfg["policy_file"] = "policy.json".into();
    std::fs::write(t.config_path(), cfg.to_string()).unwrap();

    let r = Service::start(t.config(), Injected::new(Clock::manual(T0 * 1000))).await.unwrap();
    let addr = r.addr();
    tokio::task::spawn_blocking(move || {
        // before project.created: the profile, and no instance yet
        let s = Mcp::new(addr).ok("stats", json!({}));
        assert_eq!((&s["profile"], &s["sharedcontext_id"], &s["name"]), (&json!("sharedcontext/1.6"), &Value::Null, &Value::Null), "{s}");
        let init = initialize(addr);
        assert_eq!(init["_meta"]["sharedcontext"], json!({"profile": "sharedcontext/1.6", "sharedcontext_id": null, "name": null}), "{init}");
        assert_eq!(init["serverInfo"]["name"], "sharedcontext-service", "{init}");
        assert!(init["serverInfo"].get("title").is_none(), "{init}");

        // after it: the genesis project id and the name it gives
        bootstrap(&mut Mcp::new(addr), &Keyring::fixture(), T0);
        let s = Mcp::new(addr).ok("stats", json!({}));
        assert_eq!((&s["profile"], &s["sharedcontext_id"], &s["name"]), (&json!("sharedcontext/1.6"), &json!(PROJECT), &json!("tenant-a")), "{s}");
        assert_eq!(s["sharedcontext_id"], s["project"], "the instance id is the project id stats already names");
        let init = initialize(addr);
        assert_eq!(init["_meta"]["sharedcontext"], json!({"profile": "sharedcontext/1.6", "sharedcontext_id": PROJECT, "name": "tenant-a"}), "{init}");
        assert_eq!(init["serverInfo"]["title"], "tenant-a", "{init}");
    })
    .await
    .unwrap();
    r.shutdown().await;
}

/// The default policy carries no label: the profile is null.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_label_no_profile() {
    let t = Tenant::new(&[], false, 0);
    let r = Service::start(t.config(), Injected::new(Clock::manual(T0 * 1000))).await.unwrap();
    let addr = r.addr();
    let s = tokio::task::spawn_blocking(move || Mcp::new(addr).ok("stats", json!({}))).await.unwrap();
    assert_eq!(s["profile"], Value::Null, "{s}");
    r.shutdown().await;
}

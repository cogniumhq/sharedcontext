//! The ticket service's `/mcp` serves exactly the work contract's tools: `tools/list` has neither
//! test tool (`emit`, `advance_time`), and a call to either is an unknown tool, so no client of the
//! service can stamp an event or move its clock and sweep. The stdio `ticket-mcp` keeps them
//! behind its explicit test flags (`tests/mcp/store_tools.rs`).

mod common;

use common::*;
use serde_json::{json, Value};
use sharedcontext::service::{Clock, Injected, Service};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_serves_the_contract_tools_and_no_test_tool() {
    let t = Tenant::new(&[], false, 0);
    let clock = Clock::manual(T0 * 1000);
    let r = Service::start(t.config(), Injected::new(clock.clone())).await.unwrap();
    let mut mcp = Mcp::new(r.addr());

    let list = mcp.request("tools/list", json!({}));
    let mut names: Vec<String> = list["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
    names.sort();
    let mut contract: Vec<String> = sharedcontext::mcp::CONTRACT_TOOLS.iter().filter(|t| !sharedcontext::mcp::FEED_TOOLS.contains(t)).map(|s| s.to_string()).collect();
    contract.sort();
    assert_eq!(names, contract, "exactly the contract's tools, `changes` behind feed.changes");
    for tool in sharedcontext::mcp::TEST_TOOLS {
        assert!(!names.iter().any(|n| n == tool), "{tool} is served");
    }

    // a call to a test tool is refused as an unknown tool, and the clock does not move
    for (tool, args) in [("advance_time", json!({"seconds": 3600})), ("emit", json!({"actor": sharedcontext::work::fixture::AGENT_A, "type": "note.added", "content": {}}))] {
        let body = json!({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": tool, "arguments": args}});
        let (status, text) = http(r.addr(), "POST", "/mcp", Some(&body));
        let v: Value = serde_json::from_str(&text).unwrap_or_else(|_| text.lines().filter_map(|l| l.strip_prefix("data:")).filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok()).find(|v| v.get("id").is_some()).unwrap_or(Value::Null));
        assert!(status != 200 || v.get("error").is_some(), "{tool}: {status} {text}");
    }
    assert_eq!(clock.now_ms(), T0 * 1000, "the clock did not move");
    r.shutdown().await;
}

/// The service turns the past bound on by default (`store.past_skew_s` 900 for `agent`). Through
/// `/mcp`'s `submit`: an agent's event at the edge and just inside is accepted, just outside is
/// refused `past_timestamp`; a steward's old event passes; with `past_skew_s: null` there is no
/// lower bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submit_refuses_an_agent_event_signed_before_the_past_bound() {
    use sharedcontext::signed::{EventBuilder, PastSkew};
    use sharedcontext::work::fixture::{AGENT_A, PROJECT};
    const ISSUE: &str = "tk_01JBPASTSKEW00000000000002";
    let note = |s: &sharedcontext::signed::Signer, at: u64, cid: &str| EventBuilder::new(&s.pubkey(), at, "note.added", PROJECT, cid).node(ISSUE).content(json!({"layer": "working", "text": cid})).sign(&s.secret());
    for bound_on in [true, false] {
        let t = Tenant::new(&[], false, 0);
        if !bound_on {
            let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
            cfg["store"] = json!({"past_skew_s": null});
            std::fs::write(t.config_path(), cfg.to_string()).unwrap();
        }
        let clock = Clock::manual(T0 * 1000);
        let r = Service::start(t.config(), Injected::new(clock.clone())).await.unwrap();
        assert_eq!(r.store().past_skew(), bound_on.then(PastSkew::default));
        let mut mcp = Mcp::new(r.addr());
        bootstrap(&mut mcp, &t.keys, T0);
        let steward = t.keys.by_label("steward").unwrap();
        mcp.submit(steward, T0, "node.created", Some(ISSUE), "ps-issue", json!({"kind": "issue", "title": "work"}));
        clock.advance_ms(3_600_000);
        let now = T0 + 3_600;
        let agent = t.keys.by_pubkey(AGENT_A).unwrap();
        mcp.ok("submit", json!({"event": note(agent, now - 900, "ps-edge")}));
        mcp.ok("submit", json!({"event": note(agent, now - 899, "ps-inside")}));
        let (err, v) = mcp.call("submit", json!({"event": note(agent, now - 901, "ps-outside")}));
        if bound_on {
            assert!(err, "{v}");
            assert_eq!(v["reason"], "past_timestamp", "{v}");
        } else {
            assert!(!err, "no lower bound with past_skew_s null: {v}");
        }
        // the steward signed at T0, an hour before receipt: not covered by the default
        mcp.ok("submit", json!({"event": EventBuilder::new(&steward.pubkey(), T0, "note.added", PROJECT, "ps-steward").node(ISSUE).content(json!({"layer": "working", "text": "x"})).sign(&steward.secret())}));
        r.shutdown().await;
    }
}

/// `changes@1`: `/mcp` serves the change feed only with `feed.changes: true`. Off (the default) it
/// is not listed; on, it is listed beside the contract's tools (it is one of them,
/// [`sharedcontext::mcp::CONTRACT_TOOLS`]) and answers a page over the log, the same seqs
/// `subscribe` shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_change_feed_is_served_only_when_switched_on() {
    let t = Tenant::new(&[], false, 0);
    assert!(!t.config().feed.changes, "off by default");
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    cfg["feed"] = json!({"changes": true});
    std::fs::write(t.config_path(), cfg.to_string()).unwrap();
    let clock = Clock::manual(T0 * 1000);
    let r = Service::start(t.config(), Injected::new(clock.clone())).await.unwrap();
    let mut mcp = Mcp::new(r.addr());
    let list = mcp.request("tools/list", json!({}));
    let names: Vec<&str> = list["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"changes"), "{names:?}");
    assert_eq!(names.len(), sharedcontext::mcp::CONTRACT_TOOLS.len());

    let keys = sharedcontext::work::fixture::Keyring::fixture();
    bootstrap(&mut mcp, &keys, T0);
    let sub = mcp.ok("subscribe", json!({"after_seq": 0}));
    let page = mcp.ok("changes", json!({}));
    assert_eq!(page["store"], "work");
    let seqs: Vec<String> = sub["events"].as_array().unwrap().iter().map(|e| e["seq"].as_u64().unwrap().to_string()).collect();
    let cursors: Vec<String> = page["changes"].as_array().unwrap().iter().map(|c| c["cursor"].as_str().unwrap().to_string()).collect();
    assert!(!seqs.is_empty());
    assert_eq!(cursors, seqs);
    assert_eq!(page["head_cursor"], json!(sub["head_seq"].as_u64().unwrap().to_string()));
    let (refused, v) = mcp.call("changes", json!({"after": "x"}));
    assert!(refused);
    assert_eq!(v["refused"], "cursor_invalid");
    r.shutdown().await;
}

/// `/mcp` serves the lineage read only with `reads.lineage: true`. Off (the default) it is not
/// listed; on, it answers by node (and refuses an unknown node `node_not_found`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lineage_read_is_served_only_when_switched_on() {
    let t = Tenant::new(&[], false, 0);
    assert!(!t.config().reads.lineage, "off by default");
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    cfg["reads"] = json!({"lineage": true});
    std::fs::write(t.config_path(), cfg.to_string()).unwrap();
    let clock = Clock::manual(T0 * 1000);
    let r = Service::start(t.config(), Injected::new(clock.clone())).await.unwrap();
    let mut mcp = Mcp::new(r.addr());
    let list = mcp.request("tools/list", json!({}));
    let names: Vec<&str> = list["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"lineage"), "{names:?}");
    assert_eq!(names.len(), sharedcontext::mcp::CONTRACT_TOOLS.len() - sharedcontext::mcp::FEED_TOOLS.len() + sharedcontext::mcp::LINEAGE_TOOLS.len());

    let keys = sharedcontext::work::fixture::Keyring::fixture();
    bootstrap(&mut mcp, &keys, T0);
    let page = mcp.ok("lineage", json!({"by": "run", "value": "no-such-run"}));
    assert_eq!(page["flags"][0]["code"], "not_found");
    assert_eq!(page["query"], json!({"by": "run", "value": "no-such-run"}));
    let (refused, v) = mcp.call("lineage", json!({"by": "node", "value": "tk_NOPE"}));
    assert!(refused);
    assert_eq!(v["reason"], "node_not_found");
    r.shutdown().await;
}

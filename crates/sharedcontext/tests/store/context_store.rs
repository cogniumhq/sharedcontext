//! sharedcontext/1.6 read parity: with `context.provenance` on, the store's `context_at`
//! serves the same 1.6 bundle as the in-memory log, byte for byte (provenance read from the
//! stored events and the registry versions, lessons, budget).

use serde_json::json;
use sharedcontext::store::{FjallStore, SharedContext, StoreConfig};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use sharedcontext::work::fixture::{self, Keyring, ADAPTER, AGENT_A, PERSON, STEWARD};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::PolicyDoc;

#[test]
fn the_store_serves_the_logs_1_6_bundle() {
    let mut policy = Policy::default_policy();
    policy.execution.vocabulary = true;
    policy.context.provenance = true;
    let mut t = fixture::Scenario::new(policy.clone());
    let ok = |t: &mut fixture::Scenario, a: &str, x: &str, n: Option<&str>, c: serde_json::Value| -> String {
        let e = t.ev(a, x, n, c);
        t.ok(e).id().to_string()
    };
    ok(&mut t, STEWARD, "project.created", None, json!({"name": "p"}));
    let epic = t.node_id();
    ok(&mut t, PERSON, "node.created", Some(&epic), json!({"kind": "epic", "title": "Sign-in hardening"}));
    let issue = t.node_id();
    ok(&mut t, ADAPTER, "node.created", Some(&issue), json!({"kind": "issue", "title": "Login fails", "body": "From the tracker.", "parent": epic, "origin": {"source": "adapter", "ref": "TRK-1"}}));
    ok(&mut t, PERSON, "node.updated", Some(&issue), json!({"patch": {"body": "Tidied."}}));
    ok(&mut t, PERSON, "context.pinned", Some(&epic), json!({"text": "Keep the public API."}));
    ok(&mut t, AGENT_A, "note.added", Some(&issue), json!({"layer": "working", "text": "trying the cache"}));
    let lesson = ok(&mut t, AGENT_A, "note.added", Some(&issue), json!({"layer": "lesson", "lesson": {"guidance": "Run the package's tests.", "scope": {"kinds": ["issue"]}}}));
    ok(&mut t, STEWARD, "context.pinned", Some(&epic), json!({"lesson": lesson}));
    let doc = PolicyDoc { actors: t.log.policy.actors.clone(), params: Some(json!({"context": {"max_bytes": 8192}})) };
    let e = t.policy_set(&doc, None);
    t.ok(e);
    // the params apply from the next seq
    ok(&mut t, PERSON, "note.added", Some(&issue), json!({"layer": "working", "text": "after the budget"}));

    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(AtomicU64::new(0));
    let c = clock.clone();
    let mut cfg = StoreConfig::new(tmp.path(), policy).system_signer(Keyring::fixture().system());
    cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
    let store = FjallStore::open(cfg).unwrap();
    for s in &t.log.events {
        clock.store(s.received_at, Ordering::SeqCst);
        assert_eq!(store.append(&serde_json::to_string(&s.event).unwrap()).unwrap().seq, s.seq);
    }
    let now = t.now;
    for n in [&epic, &issue] {
        let want = t.log.context_at(n, now).unwrap();
        let got = store.context_at(n, now).unwrap().unwrap();
        assert_eq!(serde_json::to_string(&got).unwrap(), serde_json::to_string(&want).unwrap(), "{n}");
        assert_eq!(got["budget"]["max_bytes"], 8192);
    }
    let b = store.context_at(&issue, now).unwrap().unwrap();
    assert_eq!(b["lessons"][0]["pinned_by"]["role"], "steward");
    assert_eq!(b["node_provenance"]["title"]["role"], "adapter");
}

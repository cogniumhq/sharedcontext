//! With the evaluator route on, the store's `node_view_at` and `context_at` show `counts` on each
//! run exactly as the in-memory log does (read parity, as `mcp_reads.rs`), in the registry versions
//! the store keeps: a `prod` evaluator's run counts, a `shadow` one's does not, the system's does;
//! off, no `counts`.

use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use sharedcontext::work::fixture::{self, AGENT_D, FP_SCHEME, PERSON, STEWARD, T0};
use sharedcontext::work::policy::{EvaluatorPolicy, Policy};
use sharedcontext::store::{FjallStore, StoreConfig, SharedContext};

fn evaluator(stage: &str) -> sharedcontext::signed::Actor {
    sharedcontext::signed::Actor::new("agent", "evaluator-a").evaluating(&["Build", "Deploy"], &[FP_SCHEME], None).at_stage(stage).scoped_to("*").with_owner(PERSON).with_limits(600, 0).expiring(T0 + 30 * 24 * 3600)
}

fn policy(route: bool, stage: &str) -> Policy {
    let mut p = Policy::default_policy();
    if route {
        p.evaluator = Some(EvaluatorPolicy::default());
        p.actors.insert(AGENT_D.into(), evaluator(stage));
    }
    p
}

/// A scenario in the in-memory log, replayed into a store with the same policy; returns both and
/// the issue id.
fn both(route: bool, stage: &str) -> (fixture::Scenario, FjallStore, String, tempfile::TempDir) {
    both_with(policy(route, stage), route)
}

fn both_with(p: Policy, route: bool) -> (fixture::Scenario, FjallStore, String, tempfile::TempDir) {
    let mut t = fixture::Scenario::new(p.clone());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let issue = t.issue("eval", "high", &["fp:e1"], None, "run-1", "sha-1");
    if route {
        let sha = "sha-main-002";
        let e = t.ev(AGENT_D, "findings.seen", Some(&issue), json!({"run_id": "eval-1", "sha": sha, "seen": [], "gone": [], "fp_scheme": FP_SCHEME}));
        t.ok(e);
        let e = t.ev(AGENT_D, "evidence.attached", Some(&issue), json!({"run_id": "eval-1", "sha": sha, "stage": "Deploy", "coverage": "full", "confidence": "exact", "verdicts": [], "record_digest": format!("sha256:{}", "ab".repeat(32))}));
        t.ok(e);
    }
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(AtomicU64::new(0));
    let c = clock.clone();
    let mut cfg = StoreConfig::new(tmp.path(), p).system_signer(t.keys.system());
    cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
    let store = FjallStore::open(cfg).unwrap();
    for e in &t.log.source.events {
        if store.head() >= e.seq {
            // a reaction the store appended itself on the event before (the system's close)
            continue;
        }
        clock.store(e.received_at, Ordering::SeqCst);
        let a = store.append(&serde_json::to_string(&e.event).unwrap()).unwrap();
        assert_eq!(a.seq, e.seq, "same seq in the store");
    }
    (t, store, issue, tmp)
}

#[test]
fn the_store_shows_counts_as_the_log_does() {
    for (route, stage) in [(true, "prod"), (true, "shadow"), (false, "prod")] {
        let (t, store, issue, _tmp) = both(route, stage);
        let now = t.log.source.state.folded_at;
        let (lv, sv) = (t.log.node_view_at(&issue, now).unwrap(), store.node_view_at(&issue, now).unwrap().unwrap());
        assert_eq!(serde_json::to_string(&sv).unwrap(), serde_json::to_string(&lv).unwrap(), "{route} {stage}: node view");
        let (lc, sc) = (t.log.context_at(&issue, now).unwrap(), store.context_at(&issue, now).unwrap().unwrap());
        assert_eq!(serde_json::to_string(&sc).unwrap(), serde_json::to_string(&lc).unwrap(), "{route} {stage}: context");
        if route {
            assert_eq!(sv["runs"]["eval-1"]["counts"], json!(stage == "prod"), "{stage}");
            assert_eq!(sv["runs"]["run-1"]["counts"], json!(true));
        } else {
            assert!(sv["runs"]["run-1"].get("counts").is_none(), "off: {sv}");
        }
    }
}

/// With 1.6's bundle on too, the store's `context` has `counts` inside the budget
/// (`budget.bytes` is the served size) and equals the log's byte for byte.
#[test]
fn counts_are_inside_the_context_budget_in_the_store() {
    let mut p = policy(true, "prod");
    p.execution.vocabulary = true;
    p.context.provenance = true;
    let (t, store, issue, _tmp) = both_with(p, true);
    let now = t.log.source.state.folded_at;
    let (lc, sc) = (t.log.context_at(&issue, now).unwrap(), store.context_at(&issue, now).unwrap().unwrap());
    assert_eq!(serde_json::to_string(&sc).unwrap(), serde_json::to_string(&lc).unwrap());
    assert_eq!(sc["budget"]["bytes"], json!(sharedcontext::signed::canonical_content(&sc).len() as u64));
    assert_eq!(sc["node"]["runs"]["eval-1"]["counts"], json!(true));
}

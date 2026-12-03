//! Read parity. The committed fixture is replayed into an in-memory `Log` and into the store; for
//! every node the store's `node_view_at` and `context_at` must equal the log's byte for byte,
//! `next` must equal `Log::next` for each fixture viewer, the project header and the per-key open
//! claims must match, and `close_now` must give the same outcome on every issue and change node
//! (the fixture's close cases: closed ones answer their evidence, open ones their unmet condition
//! or a fresh system close).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use sharedcontext::work::fixture::{Keyring, ADAPTER, AGENT_A, AGENT_B, AGENT_C, AGENT_D, AGENT_E, PERSON, STEWARD};
use sharedcontext::work::log::{read_jsonl, Log};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::{unknown_content_fields, KNOWN_TYPES};
use sharedcontext::store::{FjallStore, StoreConfig, SharedContext};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn bytes(v: &serde_json::Value) -> String {
    serde_json::to_string(v).unwrap()
}

struct Both {
    log: Log,
    store: FjallStore,
    clock: Arc<AtomicU64>,
    _tmp: tempfile::TempDir,
}

fn replay(cache_bytes: u64) -> Both {
    let events = read_jsonl(&std::fs::read_to_string(fixtures_dir().join("log-0.2.jsonl")).unwrap());
    let keys = Keyring::fixture();
    let policy = Policy::default_policy();
    let mut log = Log::with_system_key(policy.clone(), keys.system());
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(AtomicU64::new(0));
    let open = |(unknown, fields): (bool, bool)| {
        let c = clock.clone();
        let mut cfg = StoreConfig::new(tmp.path(), policy.clone()).system_signer(keys.system());
        cfg.node_cache_bytes = cache_bytes;
        cfg.accept_unknown_types = unknown;
        cfg.accept_unknown_fields = fields;
        cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
        FjallStore::open(cfg).unwrap()
    };
    let mut store = open((false, false));
    for e in &events {
        log.accept_nothing_unknown();
        log.accept_as_written(&e.event);
        let raw = serde_json::to_string(&e.event).unwrap();
        let a = log.append(&raw, e.received_at).unwrap();
        assert_eq!(a.seq(), e.seq);
        let x = e.event.event_type().unwrap_or("");
        let newer = (!KNOWN_TYPES.contains(&x), !unknown_content_fields(x, &e.event.content).is_empty());
        if newer.0 || newer.1 {
            drop(store);
            store = open(newer);
        }
        clock.store(e.received_at, Ordering::SeqCst);
        assert_eq!(store.append(&raw).unwrap().seq, e.seq);
        if newer.0 || newer.1 {
            drop(store);
            store = open((false, false));
        }
    }
    log.accept_nothing_unknown();
    assert_eq!(store.head(), log.len() as u64);
    Both { log, store, clock, _tmp: tmp }
}

const VIEWERS: [Option<&str>; 9] = [None, Some(AGENT_A), Some(AGENT_B), Some(AGENT_C), Some(AGENT_D), Some(AGENT_E), Some(PERSON), Some(STEWARD), Some(ADAPTER)];

fn parity(cache_bytes: u64) {
    let mut b = replay(cache_bytes);
    let head_at = b.log.state.folded_at;
    let ids: Vec<String> = b.log.state.nodes.keys().cloned().collect();
    assert!(ids.len() > 10, "the fixture has nodes");
    let params = b.log.effective_params();
    assert_eq!(b.store.effective_params().unwrap(), params);
    // `now` at the head, before it (a goal's at_risk moves with the clock) and well after it
    for now in [head_at, head_at.saturating_sub(86_400), head_at + 30 * 86_400] {
        for id in &ids {
            let want = b.log.state.node_view_at(&params, id, now).unwrap();
            let got = b.store.node_view_at(id, now).unwrap().unwrap();
            assert_eq!(bytes(&got), bytes(&want), "node_view_at {id} at {now}");
            let want = b.log.context_at(id, now).unwrap();
            let got = b.store.context_at(id, now).unwrap().unwrap();
            assert_eq!(bytes(&got), bytes(&want), "context_at {id} at {now}");
        }
        for viewer in VIEWERS {
            for kind in [None, Some("issue"), Some("change")] {
                for limit in [1usize, 5, 1000] {
                    let want = b.log.next(kind, limit, viewer, now);
                    let got = b.store.next(kind, limit, viewer, now).unwrap();
                    assert_eq!(bytes(&serde_json::json!(got)), bytes(&serde_json::json!(want)), "next {kind:?} {limit} {viewer:?} at {now}");
                }
            }
        }
    }
    // issues with linked changes (the `changes_for` reverse index) are among the compared nodes
    let linked: Vec<&String> = ids.iter().filter(|id| b.store.context_at(id, head_at).unwrap().unwrap()["linked_changes"].as_array().map(|a| !a.is_empty()).unwrap_or(false)).collect();
    assert!(linked.len() >= 2, "the fixture has issues with linked changes: {linked:?}");
    for id in &linked {
        assert!(!b.store.node_view_at(id, head_at).unwrap().unwrap()["linked_changes"].as_array().unwrap().is_empty());
    }
    assert!(b.store.node_view_at("tk_NOPE", head_at).unwrap().is_none());
    assert!(b.store.context_at("tk_NOPE", head_at).unwrap().is_none());
    // the project header (policy history included) and the per-key open claims
    assert_eq!(b.store.project_info().unwrap(), b.log.state.project);
    for pk in VIEWERS.iter().flatten() {
        let want: Vec<String> = b.log.state.open_claims.get(*pk).map(|s| s.iter().cloned().collect()).unwrap_or_default();
        assert_eq!(b.store.open_claims(pk).unwrap(), want, "open_claims {pk}");
    }
    // close_now on every issue and change, in node order, on both: same outcome (evidence or unmet)
    let at = head_at + 60;
    b.clock.store(at, Ordering::SeqCst);
    let mut closed_now = 0;
    for id in &ids {
        let kind = b.log.state.nodes[id].kind.clone();
        if kind != "issue" && kind != "change" {
            continue;
        }
        let want = b.log.close_now(id, None, at);
        let got = b.store.close_now(id, None, at).unwrap();
        assert_eq!(bytes(&serde_json::to_value(&got).unwrap()), bytes(&serde_json::to_value(&want).unwrap()), "close_now {id}");
        if matches!(want, sharedcontext::work::log::CloseOutcome::Closed { appended: sharedcontext::work::log::Appended::New { .. }, .. }) {
            closed_now += 1;
        }
    }
    // a run id that does not qualify answers the same unmet condition
    let with_runs: Vec<String> = ids.iter().filter(|i| !b.log.state.nodes[*i].runs.is_empty()).take(3).cloned().collect();
    for id in &with_runs {
        let want = b.log.close_now(id, Some("run-that-never-was"), at);
        let got = b.store.close_now(id, Some("run-that-never-was"), at).unwrap();
        assert_eq!(serde_json::to_value(&got).unwrap(), serde_json::to_value(&want).unwrap(), "close_now {id} with a bad run id");
    }
    assert_eq!(b.store.head(), b.log.len() as u64, "{closed_now} system closes on both");
    for (i, e) in b.log.events_after(0, None).iter().enumerate() {
        let r = b.store.record(i as u64 + 1).unwrap().unwrap();
        assert_eq!(r.event["id"], serde_json::json!(e.event.id), "seq {}", e.seq);
    }
    assert!(b.store.check_node_state().unwrap().is_empty());
}

#[test]
fn store_reads_equal_the_log_on_the_fixture() {
    parity(64 << 20);
}

#[test]
fn store_reads_equal_the_log_with_every_read_from_fjall() {
    parity(1);
}

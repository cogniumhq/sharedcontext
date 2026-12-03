//! The committed, really-signed fixture (`fixtures/log-0.2.jsonl`, 222 events, 72 negatives)
//! through the store's own write path: strict BIP-340 verification, the fixture's system key for
//! the reactions, a virtual receipt clock. Core validates against `FjallState` (node_state LRU,
//! idem / event_by_id keyspaces, meta), not against an in-memory log. The store must reproduce the
//! log byte for byte (reactions included), refuse every negative with its reason at its position,
//! and its `node_state` + `meta/project_state` must fold to `expected-state.json`.
//!
//! Run twice: with the default LRU, and with a 1-byte LRU so every read goes to fjall. The store is
//! closed and reopened around each newer-minor event (an unknown type, or the probes' unknown
//! top-level fields: `accept_unknown_types` / `accept_unknown_fields` are store settings), which
//! also exercises the O(meta) reopen in the middle of a live scenario (open claims, gates, registry
//! versions from `policy_set`, linked changes).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use sharedcontext::work::fixture::Keyring;
use sharedcontext::work::fold::{PolicyParams, ProjectState};
use sharedcontext::work::log::read_jsonl;
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::{unknown_content_fields, KNOWN_TYPES};
use sharedcontext::store::record::ProjectMeta;
use sharedcontext::store::{FjallStore, PortError, StoreConfig, SharedContext};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn replay(cache_bytes: u64, past_skew: Option<sharedcontext::work::PastSkew>) {
    let events = read_jsonl(&std::fs::read_to_string(fixtures_dir().join("log-0.2.jsonl")).unwrap());
    let negs: Vec<serde_json::Value> = std::fs::read_to_string(fixtures_dir().join("negative-events.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|v: &serde_json::Value| v.get("event").is_some())
        .collect();
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(AtomicU64::new(0));
    let keys = Keyring::fixture();
    let policy = Policy::default_policy();
    let open = |(unknown, fields): (bool, bool)| {
        let c = clock.clone();
        let mut cfg = StoreConfig::new(tmp.path(), policy.clone()).system_signer(keys.system());
        cfg.node_cache_bytes = cache_bytes;
        cfg.accept_unknown_types = unknown;
        cfg.accept_unknown_fields = fields;
        cfg.past_skew = past_skew.clone();
        cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
        let (store, rep) = FjallStore::open_with_report(cfg).unwrap();
        assert!(!rep.node_state_rebuilt && rep.replayed == 0 && rep.events_read == 0, "reopen is O(meta)");
        store
    };
    let mut store = open((false, false));
    let mut ni = 0usize;
    let mut checked = 0usize;
    let mut try_negs = |store: &FjallStore, upto: u64| {
        while ni < negs.len() && negs[ni]["after_seq"].as_u64().unwrap_or(u64::MAX) <= upto {
            let n = &negs[ni];
            clock.store(n["received_at"].as_u64().unwrap(), Ordering::SeqCst);
            let got = match store.append(&n["event"].to_string()) {
                Ok(a) if !a.new => "duplicate_served".to_string(),
                Ok(_) => "accepted".to_string(),
                Err(PortError::Reject(r)) => r.reason.name(),
                Err(e) => panic!("{e}"),
            };
            let expect = n["expect"].as_str().unwrap();
            if expect == "unknown_type" && got == "duplicate_served" {
                // the store may serve an idempotency hit (stored id == presented id) before the
                // type check; core alone answers `unknown_type` for this resend (fixture rule 31).
                assert_eq!(n["label"], "resend of unknown type hits the type check first");
            } else if expect == "unknown_field" && got == "duplicate_served" {
                // the same for the field check
                assert_eq!(n["label"], "resend of the claim with an extra field hits the field check first");
            } else {
                assert_eq!(got, expect, "negative `{}` after seq {upto}", n["label"]);
            }
            checked += 1;
            ni += 1;
        }
    };
    for e in &events {
        try_negs(&store, e.seq - 1);
        let x = e.event.event_type().unwrap_or("");
        let newer = (!KNOWN_TYPES.contains(&x), !unknown_content_fields(x, &e.event.content).is_empty());
        let unknown = newer.0 || newer.1;
        if unknown {
            drop(store);
            store = open(newer);
        }
        clock.store(e.received_at, Ordering::SeqCst);
        // client events re-create their reactions (signed with the same key, same bytes); the
        // reactions' own lines then come back as idempotent resends at their seq
        let a = store.append(&serde_json::to_string(&e.event).unwrap()).unwrap_or_else(|err| panic!("seq {} {:?}: {err}", e.seq, e.event.event_type()));
        assert_eq!(a.seq, e.seq, "seq {} {:?}", e.seq, e.event.event_type());
        if unknown {
            drop(store);
            store = open((false, false));
        }
    }
    try_negs(&store, u64::MAX);
    assert_eq!(checked, negs.len());

    // the log, byte for byte (event JSON and receipt time)
    assert_eq!(store.head(), events.len() as u64);
    for e in &events {
        let r = store.record(e.seq).unwrap().unwrap();
        assert_eq!(r.event, serde_json::to_value(&e.event).unwrap(), "seq {}", e.seq);
        assert_eq!(r.received_at_ms, e.received_at * 1000);
        assert!(r.verified);
        // the store records the same policy version the in-memory log did
        assert_eq!(r.policy_version, e.policy_version, "policy version of seq {}", e.seq);
    }
    assert!(store.check_node_state().unwrap().is_empty(), "the replay recomputes every recorded policy version");
    // the snapshot from what the store holds: node_state entries + meta/project_state
    let dump = store.node_state_dump().unwrap();
    let pm: ProjectMeta = serde_json::from_slice(&store.keyspaces().meta.get("project_state").unwrap().unwrap()).unwrap();
    // the header holds no cost totals (a cost never rewrites it); they are in `cost_totals`
    assert!(pm.project.as_ref().unwrap().org.costs.is_empty(), "store format 4: no cost totals in meta/project_state");
    let costs = store.cost_totals().unwrap();
    assert!(!costs.is_empty(), "the fixture's org section records costs");
    let mut project = pm.project;
    project.as_mut().unwrap().org.costs = costs;
    let st = ProjectState {
        project,
        nodes: dump.iter().map(|(k, e)| (k.clone(), e.node.clone())).collect(),
        folded_to_seq: store.head(),
        // the log's own clock at the head: the instant a goal's `at_risk` is evaluated at
        folded_at: store.record(store.head()).unwrap().unwrap().received_at_ms / 1000,
        event_count: store.head(),
        skipped: pm.skipped,
        changes_for: dump.iter().filter(|(_, e)| !e.changes_for.is_empty()).map(|(k, e)| (k.clone(), e.changes_for.clone())).collect(),
        open_claims: Default::default(),
    };
    let expected = std::fs::read_to_string(fixtures_dir().join("expected-state.json")).unwrap();
    assert_eq!(st.snapshot_json(&PolicyParams::from_policy(&policy)), expected, "the snapshot through the store (cache {cache_bytes} B)");
    assert_eq!(pm.registries.len(), 6, "four policy_set registry versions (the multi-repo section adds one), an enrolment and a sponsor change persisted");
    // goals from point reads of node_state: the same derived fields as the snapshot, without
    // a scan, and next()'s rank key for every node equal to core's in-memory one
    let snap: serde_json::Value = serde_json::from_str(&expected).unwrap();
    let goal_ids: Vec<String> = dump.iter().filter(|(_, e)| e.node.is_goal()).map(|(k, _)| k.clone()).collect();
    assert_eq!(goal_ids.len(), 2);
    for g in &goal_ids {
        let gs = store.goal_status(g, st.folded_at).unwrap().unwrap();
        for (k, v) in gs.view.as_object().unwrap() {
            assert_eq!(&snap["nodes"][g][k], v, "goal {g} field {k} from the store");
        }
        let served = dump[g].node.served_by.len() as u64;
        eprintln!("goal {g}: served_by {served}, served_work {}, node_state reads {} of {} nodes", gs.view["served_work"].as_array().unwrap().len(), gs.node_reads, dump.len());
        assert!(gs.node_reads < dump.len() as u64, "goal {g}: {} node_state reads for {} nodes (no scan)", gs.node_reads, dump.len());
        assert!(gs.node_reads > served, "goal {g}: reads the goal, its {served} served_by entries and their descendants");
    }
    assert!(store.goal_status(&goal_ids[0], st.folded_at).unwrap().unwrap().node_reads > store.goal_status(&goal_ids[1], st.folded_at).unwrap().unwrap().node_reads, "an epic-wide goal reads its subtree; a narrow goal reads little");
    for (id, e) in &dump {
        assert_eq!(store.rank_key(id).unwrap().unwrap(), sharedcontext::work::goals::rank_key(&st, &e.node), "rank key of {id}");
    }
    assert!(store.goal_status("tk_01JB000000000000000000001", st.folded_at).unwrap().is_none(), "an epic is not a goal");
    assert!(store.check_node_state().unwrap().is_empty());
    let tail = store.rejects_tail(1000).unwrap();
    assert_eq!(tail.len(), negs.len() - 2, "every negative journaled except the two resends the store serves from idem (unknown type, the seq-213 claim)");
    // a cold reopen serves the same state
    drop(store);
    let store = open((false, false));
    assert!(store.check_node_state().unwrap().is_empty());
    assert_eq!(store.node_state_dump().unwrap(), dump);
}

#[test]
fn fixture_through_the_store_default_cache() {
    replay(16 * 1024 * 1024, None);
}

#[test]
fn fixture_through_the_store_one_byte_cache() {
    replay(1, None);
}

/// The same replay with the ticket service's default past bound (900 s for agents). Every fixture
/// event is signed at its receipt, so every event lands at its seq, every negative keeps its reason
/// (the seq-213 claim's resend, signed 9 415 s earlier, is answered before the bound), and the
/// store folds to `expected-state.json`.
#[test]
fn fixture_through_the_store_under_the_past_bound() {
    replay(16 * 1024 * 1024, Some(sharedcontext::work::PastSkew::default()));
}

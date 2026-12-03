//! Lineage read parity: the store's `lineage` (`StoreLineage`, read from the keyspaces) answers
//! as the in-memory log's does, byte for byte, on the committed fixture, for every key kind.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use serde_json::json;
use sharedcontext::work::fixture::Keyring;
use sharedcontext::work::log::{read_jsonl, Log};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::{unknown_content_fields, KNOWN_TYPES};
use sharedcontext::store::{FjallStore, StoreConfig, SharedContext};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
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


#[test]
fn the_store_answers_lineage_as_the_log_does() {
    let b = replay(64 << 20);
    for q in [
        json!({"by": "node", "value": "tk_01JB000000000000000000004"}),
        json!({"by": "node", "value": "tk_01JB000000000000000000009", "history": false}),
        json!({"by": "run", "value": "run-r2", "history": false, "changes": false}),
        json!({"by": "record", "value": "b3:run-r3"}),
        json!({"by": "finding", "value": "fp:a2", "fp_scheme": "fp-v0"}),
        json!({"by": "sha", "value": "sha-main-003"}),
        json!({"by": "finding", "value": "fp:a2", "limit": 1}),
        json!({"by": "run", "value": "no-such-run"}),
    ] {
        let want = sharedcontext::work::lineage::lineage(&b.log, &q).unwrap();
        let got = b.store.lineage(&q).unwrap();
        assert_eq!(serde_json::to_string(&got).unwrap(), serde_json::to_string(&want).unwrap(), "{q}");
    }
    assert_eq!(b.store.lineage(&json!({"by": "node", "value": "tk_NOPE"})).unwrap_err().reason, "node_not_found");
    drop(b.clock);
}

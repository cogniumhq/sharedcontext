//! The past bound on `created_at` through the store. The bound is an admission rule in core, set
//! from `StoreConfig::past_skew` and checked against the store's own receipt clock. Nothing on disk
//! records it: a store written without it (or under another bound) reopens, re-checks, re-verifies
//! and restores from shipped segments identically under it.

use object_store::local::LocalFileSystem;
use object_store::ObjectStore;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use sharedcontext::work::fixture::{Keyring, AGENT_A, PROJECT};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::{EventBuilder, PastSkew, RejectReason};
use sharedcontext::store::{restore, FjallStore, PortError, SharedContext, Shipper, StoreConfig};

const T: u64 = 1_761_400_000;
const ISSUE: &str = "tk_01JBPASTSKEW00000000000001";

fn config(dir: &Path, clock: &Arc<AtomicU64>, bound: Option<PastSkew>) -> StoreConfig {
    let c = clock.clone();
    let mut cfg = StoreConfig::new(dir, Policy::default_policy()).system_signer(Keyring::fixture().system()).past_skew(bound);
    cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
    cfg
}

fn ev(keys: &Keyring, label_or_pubkey: &str, created_at: u64, x: &str, node: Option<&str>, cid: &str, content: Value) -> String {
    let s = keys.by_label(label_or_pubkey).or_else(|| keys.by_pubkey(label_or_pubkey)).unwrap();
    let mut b = EventBuilder::new(&s.pubkey(), created_at, x, PROJECT, cid).content(content);
    if let Some(n) = node {
        b = b.node(n);
    }
    b.sign(&s.secret()).to_json()
}

fn note(keys: &Keyring, created_at: u64, cid: &str) -> String {
    ev(keys, AGENT_A, created_at, "note.added", Some(ISSUE), cid, json!({"layer": "working", "text": cid}))
}

fn bootstrap(store: &FjallStore, keys: &Keyring, clock: &Arc<AtomicU64>) {
    clock.store(T, Ordering::SeqCst);
    store.append(&ev(keys, "steward", T, "project.created", None, "boot-project", json!({"name": "p"}))).unwrap();
    store.append(&ev(keys, "steward", T, "node.created", Some(ISSUE), "boot-issue", json!({"kind": "issue", "title": "work"}))).unwrap();
}

fn reason(r: Result<sharedcontext::store::Appended, PortError>) -> RejectReason {
    match r {
        Err(PortError::Reject(r)) => r.reason,
        other => panic!("expected a reject, got {other:?}"),
    }
}

#[test]
fn the_store_checks_the_bound_against_its_receipt_clock() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Keyring::fixture();
    let clock = Arc::new(AtomicU64::new(T));
    assert!(StoreConfig::new(dir.path(), Policy::default_policy()).past_skew.is_none(), "off by default in the library");
    for bad in [PastSkew::new(0, &["agent"]), PastSkew::new(900, &[]), PastSkew::new(900, &["robot"])] {
        let d = tempfile::tempdir().unwrap();
        assert!(FjallStore::open(config(d.path(), &clock, Some(bad.clone()))).is_err(), "{bad:?} is refused at open");
    }
    let store = FjallStore::open(config(dir.path(), &clock, Some(PastSkew::default()))).unwrap();
    assert_eq!(store.past_skew(), Some(PastSkew::default()));
    bootstrap(&store, &keys, &clock);
    let now = T + 3_600;
    clock.store(now, Ordering::SeqCst);
    assert!(store.append(&note(&keys, now - 900, "edge")).unwrap().new, "at the edge");
    assert!(store.append(&note(&keys, now - 899, "inside")).unwrap().new, "just inside");
    let head = store.head();
    assert_eq!(reason(store.append(&note(&keys, now - 901, "outside"))), RejectReason::PastTimestamp, "just outside");
    assert_eq!(store.head(), head, "nothing appended");
    let tail = store.rejects_tail(1).unwrap();
    assert_eq!(tail[0].1, "past_timestamp", "the reject journal names it");
    assert_eq!(tail[0].2.detail.as_ref().unwrap()["past_skew_s"], 900);
    // a sub-second receipt clock: received_at is whole seconds (ms / 1000), as for every rule
    let c = clock.clone();
    drop(store);
    let mut cfg = config(dir.path(), &clock, Some(PastSkew::default()));
    cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000 + 999));
    let store = FjallStore::open(cfg).unwrap();
    assert!(store.append(&note(&keys, now - 900, "edge-ms")).unwrap().new, "now + 0.999 s is still second `now`");
    // a steward's old event is not covered by the default
    assert!(store.append(&ev(&keys, "steward", T - 86_400, "note.added", Some(ISSUE), "steward-old", json!({"layer": "working", "text": "x"}))).unwrap().new);
}

/// A store written with no bound holds agent events signed long before receipt. Reopened with the
/// bound, it verifies, its derived state re-folds identically, an exact resend of an old event is
/// still a resend, and a restore from its shipped segments into a store with the bound rebuilds the
/// same events and node state. Only new events are checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_store_reopens_and_restores_identically_under_the_bound() {
    let src_dir = tempfile::tempdir().unwrap();
    let obj_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let keys = Keyring::fixture();
    let clock = Arc::new(AtomicU64::new(T));
    let object_store: Arc<dyn ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(obj_dir.path()).unwrap());

    let src = Arc::new(FjallStore::open(config(src_dir.path(), &clock, None)).unwrap());
    bootstrap(&src, &keys, &clock);
    let now = T + 3_600;
    clock.store(now, Ordering::SeqCst);
    let old_claim = ev(&keys, AGENT_A, now - 5_000, "claim.taken", Some(ISSUE), "old-claim", json!({"intent": "fix", "lease_s": 1800}));
    let claim_seq = src.append(&old_claim).unwrap().seq;
    src.append(&note(&keys, now - 3_600, "old-note")).unwrap();
    let head = src.head();
    let dump = src.node_state_dump().unwrap();
    let records: Vec<_> = (1..=head).map(|seq| src.record(seq).unwrap().unwrap()).collect();
    assert!(dump[ISSUE].node.claim.is_some(), "the old claim is live in the fold");
    Shipper::new(src.clone(), object_store.clone(), "tenant-a/log").ship().await.unwrap().expect("a segment");
    assert!(src.close());
    drop(src);

    // reopen with the bound: O(meta) open, history verifies, the fold re-checks identically
    let reopened = FjallStore::open(config(src_dir.path(), &clock, Some(PastSkew::default()))).unwrap();
    assert_eq!(reopened.head(), head);
    assert_eq!(reopened.verify().unwrap(), head);
    assert!(reopened.check_node_state().unwrap().is_empty(), "the stored log re-folds to the stored node state");
    assert_eq!(reopened.node_state_dump().unwrap(), dump);
    // the old claim resent is answered with its seq, not refused
    let r = reopened.append(&old_claim).unwrap();
    assert_eq!((r.seq, r.new), (claim_seq, false));
    // a new stale event is refused, a current one accepted
    assert_eq!(reason(reopened.append(&note(&keys, now - 901, "new-stale"))), RejectReason::PastTimestamp);
    assert!(reopened.append(&note(&keys, now, "new-current")).unwrap().new);
    assert!(reopened.close());
    drop(reopened);

    // restore from the shipped segments into a store with the bound: re-validated, not re-decided
    let (dst, restored) = restore(object_store.clone(), "tenant-a/log", config(dst_dir.path(), &clock, Some(PastSkew::default()))).await.unwrap();
    assert_eq!((restored, dst.head()), (head, head));
    let got: Vec<_> = (1..=head).map(|seq| dst.record(seq).unwrap().unwrap()).collect();
    assert_eq!(got, records, "the same events, receipt times and policy versions");
    assert_eq!(dst.node_state_dump().unwrap(), dump, "the same node state after the restore");
    assert!(dst.check_node_state().unwrap().is_empty());
    assert_eq!(dst.verify().unwrap(), head);
    assert_eq!(reason(dst.append(&note(&keys, now - 901, "dst-stale"))), RejectReason::PastTimestamp);
}

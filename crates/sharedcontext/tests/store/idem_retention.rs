//! `idem` entries are kept 30 days, configurable, with compaction. Through the store's own write
//! path on a virtual receipt clock: the value carries its write time, expiry frees a client id, an
//! exact resend stays a resend, compaction removes only entries expired for longer than the grace,
//! the sweeper runs it once per interval, the window is configurable, values written before entries
//! carried their time are dated at the first open, and a log that reused a client id restores under
//! a longer window.

use object_store::local::LocalFileSystem;
use object_store::ObjectStore;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use sharedcontext::work::envelope::{Event, EventBuilder};
use sharedcontext::work::fixture::{AGENT_A, PROJECT};
use sharedcontext::work::verify::RejectReason;
use sharedcontext::store::record::{decode_idem, id_bytes, idem_key, idem_value};
use sharedcontext::store::testkit::{policy, Gen};
use sharedcontext::store::{restore, Appended, FjallStore, PortError, Shipper, StoreConfig, SharedContext, IDEM_COMPACTION_GRACE_S};

const T0: u64 = 1_761_300_000;
const DAY: u64 = 86_400;
const GRACE: u64 = IDEM_COMPACTION_GRACE_S;

/// A store directory and its receipt clock (seconds).
struct Env {
    dir: tempfile::TempDir,
    clock: Arc<AtomicU64>,
}

impl Env {
    fn new() -> Env {
        Env { dir: tempfile::tempdir().unwrap(), clock: Arc::new(AtomicU64::new(T0)) }
    }
    fn config(&self, days: Option<u32>) -> StoreConfig {
        let c = self.clock.clone();
        let mut cfg = StoreConfig::for_tests(self.dir.path(), policy()).idem_retention_days(days);
        cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
        cfg
    }
    fn open(&self, days: Option<u32>) -> FjallStore {
        FjallStore::open(self.config(days)).unwrap()
    }
    fn set(&self, s: u64) {
        self.clock.store(s, Ordering::SeqCst);
    }
}

/// project + one issue, at the current clock; returns the node id.
fn setup(store: &FjallStore) -> String {
    let mut g = Gen::new("m8");
    store.append(&g.project_created()).unwrap();
    let (node, created) = g.node_created();
    store.append(&created).unwrap();
    node
}

/// A note by agent-alpha with client id `cid`, signed (placeholder) at `created_at`.
fn note(node: &str, cid: &str, text: &str, created_at: u64) -> (String, String) {
    let ev: Event = EventBuilder::new(AGENT_A, created_at, "note.added", PROJECT, cid).node(node).content(json!({"layer": "working", "text": text})).build();
    (serde_json::to_string(&ev).unwrap(), ev.id)
}

fn rejected(r: Result<Appended, PortError>) -> RejectReason {
    match r {
        Err(PortError::Reject(r)) => r.reason,
        other => panic!("expected a reject, got {other:?}"),
    }
}

fn row(store: &FjallStore, cid: &str) -> Option<([u8; 32], Option<u64>)> {
    store.keyspaces().idem.get(idem_key(AGENT_A, cid)).unwrap().and_then(|v| decode_idem(&v))
}

fn idem_len(store: &FjallStore) -> usize {
    store.keyspaces().idem.len().unwrap()
}

#[test]
fn expiry_frees_the_client_id_and_compaction_removes_the_entry() {
    let env = Env::new();
    let s = env.open(Some(1));
    let node = setup(&s);
    let (a, a_id) = note(&node, "cid-x", "first", T0);
    let seq_a = s.append(&a).unwrap().seq;
    assert_eq!(row(&s, "cid-x"), Some((id_bytes(&a_id), Some(T0 * 1000))), "value = id ‖ written_at (ms)");
    assert_eq!(s.keyspaces().idem.get(idem_key(AGENT_A, "cid-x")).unwrap().unwrap().len(), 40);

    // live (one second before expiry): the retention rule
    env.set(T0 + DAY - 1);
    let (b, b_id) = note(&node, "cid-x", "second, same client id", T0 + 5);
    assert_eq!(rejected(s.append(&b)), RejectReason::Duplicate);
    let r = s.append(&a).unwrap();
    assert!(!r.new && r.seq == seq_a, "exact resend inside the window");

    // compaction: nothing has been expired for longer than the grace yet
    let c = s.compact_idem((T0 + DAY + GRACE - 1) * 1000).unwrap();
    assert_eq!((c.scanned, c.expired, c.removed, c.legacy), (3, 0, 0, 0));
    let c = s.compact_idem((T0 + DAY + GRACE) * 1000).unwrap();
    assert_eq!((c.scanned, c.expired, c.removed, c.legacy), (3, 3, 3, 0));
    assert_eq!(idem_len(&s), 0);
    env.set(T0 + DAY + GRACE);
    assert_eq!(s.verify().unwrap(), 3, "an expired entry may be gone");

    // an exact resend is still a resend (found through event_by_id: it was signed a day ago)
    let r = s.append(&a).unwrap();
    assert!(!r.new && r.seq == seq_a);
    assert_eq!(s.head(), 3);
    // and the client id is free for a different event, which takes the entry over
    let rb = s.append(&b).unwrap();
    assert!(rb.new && rb.seq == 4);
    assert_eq!(row(&s, "cid-x"), Some((id_bytes(&b_id), Some((T0 + DAY + GRACE) * 1000))));
    // a's resend after the takeover is a's resend, b's resend is b's
    assert_eq!(s.append(&a).unwrap().seq, seq_a);
    assert_eq!(s.append(&b).unwrap().seq, rb.seq);
    assert_eq!(s.verify().unwrap(), 4);
    assert!(s.check_node_state().unwrap().is_empty());

    // reopen: the window and the rows survive
    drop(s);
    let s = env.open(Some(1));
    assert_eq!(s.idem_retention_s(), Some(DAY));
    assert!(!s.append(&b).unwrap().new);
    let (c, _) = note(&node, "cid-x", "third, inside b's window", T0 + DAY + GRACE);
    assert_eq!(rejected(s.append(&c)), RejectReason::Duplicate);
}

#[test]
fn compaction_keeps_live_entries() {
    let env = Env::new();
    let s = env.open(Some(1));
    let node = setup(&s);
    let (a, _) = note(&node, "cid-old", "old", T0);
    s.append(&a).unwrap();
    env.set(T0 + DAY / 2);
    let (y, y_id) = note(&node, "cid-young", "young", T0 + DAY / 2);
    s.append(&y).unwrap();
    let c = s.compact_idem((T0 + DAY + GRACE) * 1000).unwrap();
    assert_eq!((c.scanned, c.removed), (4, 3), "project, node and the old note go; the young note stays");
    assert!(row(&s, "cid-old").is_none());
    assert_eq!(row(&s, "cid-young"), Some((id_bytes(&y_id), Some((T0 + DAY / 2) * 1000))));
    env.set(T0 + DAY + GRACE);
    let (reuse, _) = note(&node, "cid-young", "reuse inside young's window", T0 + DAY + GRACE);
    assert_eq!(rejected(s.append(&reuse)), RejectReason::Duplicate);
    assert_eq!(s.verify().unwrap(), 4);
}

#[test]
fn the_sweeper_compacts_on_its_first_run_then_once_per_interval() {
    let env = Env::new();
    let s = env.open(Some(1));
    let node = setup(&s);
    let (a, a_id) = note(&node, "cid-x", "first", T0);
    s.append(&a).unwrap();
    let now = T0 + DAY + GRACE + 1;
    env.set(now);
    let noop = |_: &mut Event| {};
    s.sweep(now * 1000, &noop).unwrap();
    assert_eq!(idem_len(&s), 0, "the first sweep after open compacts");
    // an expired row planted now is left alone until the interval (1 h by default) has passed
    s.keyspaces().idem.insert(idem_key(AGENT_A, "planted"), idem_value(&a_id, 0)).unwrap();
    s.sweep((now + 600) * 1000, &noop).unwrap();
    assert_eq!(idem_len(&s), 1, "not due yet");
    s.sweep((now + 3_600) * 1000, &noop).unwrap();
    assert_eq!(idem_len(&s), 0, "due after the interval");
}

#[test]
fn the_window_is_configurable() {
    // None keeps entries forever (compaction is a no-op)
    let env = Env::new();
    let s = env.open(None);
    assert_eq!(s.idem_retention_s(), None);
    let node = setup(&s);
    let (a, _) = note(&node, "cid-x", "first", T0);
    s.append(&a).unwrap();
    env.set(T0 + 3_650 * DAY);
    let (b, _) = note(&node, "cid-x", "ten years later", T0 + 3_650 * DAY);
    assert_eq!(rejected(s.append(&b)), RejectReason::Duplicate);
    assert_eq!(s.compact_idem((T0 + 3_650 * DAY) * 1000).unwrap().removed, 0);
    drop(s);

    // the default is 30 days
    assert_eq!(StoreConfig::new("/nonexistent", policy()).idem_retention_days, Some(30));
    // zero is refused at open
    let env = Env::new();
    assert!(FjallStore::open(env.config(Some(0))).is_err());

    // two days: a reuse after one day is refused, after two accepted
    let s = env.open(Some(2));
    assert_eq!(s.idem_retention_s(), Some(2 * DAY));
    let node = setup(&s);
    let (a, _) = note(&node, "cid-x", "first", T0);
    s.append(&a).unwrap();
    env.set(T0 + DAY);
    let (b, _) = note(&node, "cid-x", "second", T0 + DAY);
    assert_eq!(rejected(s.append(&b)), RejectReason::Duplicate);
    env.set(T0 + 2 * DAY);
    assert!(s.append(&b).unwrap().new);
}

#[test]
fn undated_entries_count_as_written_at_the_first_open() {
    let env = Env::new();
    let s = env.open(Some(30));
    let node = setup(&s);
    let (a, a_id) = note(&node, "cid-x", "first", T0);
    let seq_a = s.append(&a).unwrap().seq;
    // turn it into a store written before idem values carried their time: 32-byte idem values,
    // format v2, no epoch
    let ks = s.keyspaces().clone();
    let rows: Vec<(Vec<u8>, Vec<u8>)> = ks.idem.iter().map(|g| g.into_inner().unwrap()).map(|(k, v)| (k.to_vec(), v[..32].to_vec())).collect();
    for (k, v) in &rows {
        ks.idem.insert(k, v).unwrap();
    }
    ks.meta.insert("format", "sharedcontext-store/2").unwrap();
    ks.meta.remove("idem_epoch").unwrap();
    drop(ks);
    drop(s);

    let t1 = T0 + 10 * DAY;
    env.set(t1);
    let s = env.open(Some(30));
    assert_eq!(&s.keyspaces().meta.get("format").unwrap().unwrap()[..], b"sharedcontext-store/4", "marked v4 (v1–v3 migrate at open)");
    assert_eq!(s.idem_epoch_ms(), t1 * 1000, "the epoch is the first open by a binary that dates idem entries");
    assert_eq!(row(&s, "cid-x"), Some((id_bytes(&a_id), None)), "no rewrite at open: O(meta)");
    let r = s.append(&a).unwrap();
    assert!(!r.new && r.seq == seq_a, "a legacy entry still answers a resend");
    assert_eq!(s.verify().unwrap(), 3);
    // dated at the epoch, not at a's receipt: still live 29 days after the open (39 after a)
    env.set(t1 + 30 * DAY - 1);
    let (b, b_id) = note(&node, "cid-x", "second", t1 + 30 * DAY - 1);
    assert_eq!(rejected(s.append(&b)), RejectReason::Duplicate);
    let c = s.compact_idem((t1 + 30 * DAY + GRACE - 1) * 1000).unwrap();
    assert_eq!((c.legacy, c.removed), (3, 0));
    let c = s.compact_idem((t1 + 30 * DAY + GRACE) * 1000).unwrap();
    assert_eq!((c.legacy, c.removed), (3, 3));
    env.set(t1 + 30 * DAY + GRACE);
    assert!(s.append(&b).unwrap().new);
    assert_eq!(row(&s, "cid-x"), Some((id_bytes(&b_id), Some((t1 + 30 * DAY + GRACE) * 1000))), "new entries carry their time");
    assert_eq!(s.verify().unwrap(), 4);
    // the epoch is kept across opens
    drop(s);
    env.set(t1 + 100 * DAY);
    assert_eq!(env.open(Some(30)).idem_epoch_ms(), t1 * 1000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_with_a_reused_client_id_restores_under_a_longer_window() {
    let src_env = Env::new();
    let src = Arc::new(src_env.open(Some(1)));
    let node = setup(&src);
    let (a, _) = note(&node, "cid-x", "first", T0);
    let seq_a = src.append(&a).unwrap().seq;
    src_env.set(T0 + DAY);
    let (b, b_id) = note(&node, "cid-x", "second, after a's entry expired", T0 + DAY);
    let seq_b = src.append(&b).unwrap().seq;
    let obj_dir = tempfile::tempdir().unwrap();
    let object_store: Arc<dyn ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(obj_dir.path()).unwrap());
    Shipper::new(src.clone(), object_store.clone(), "tenant/log").ship().await.unwrap().expect("shipped");

    // restore re-validates the log; it does not re-decide idempotency under its own (longer) window
    let dst_env = Env::new();
    dst_env.set(T0 + DAY + 10);
    let (dst, head) = restore(object_store, "tenant/log", dst_env.config(Some(30))).await.unwrap();
    assert_eq!(head, src.head());
    assert_eq!(row(&dst, "cid-x"), Some((id_bytes(&b_id), Some((T0 + DAY) * 1000))), "the later event holds the entry, as in the source");
    assert_eq!(row(&dst, "cid-x"), row(&src, "cid-x"));
    assert_eq!(dst.verify().unwrap(), head, "a's row names a later event: a reuse the log admitted");
    assert!(dst.check_node_state().unwrap().is_empty());
    // both resends are answered as resends; a new reuse is judged under the 30-day window
    assert_eq!(dst.append(&a).unwrap().seq, seq_a);
    assert_eq!(dst.append(&b).unwrap().seq, seq_b);
    let (c, _) = note(&node, "cid-x", "third", T0 + DAY + 10);
    assert_eq!(rejected(dst.append(&c)), RejectReason::Duplicate);
}

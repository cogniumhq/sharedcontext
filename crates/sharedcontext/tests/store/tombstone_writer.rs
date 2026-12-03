//! A tombstone is checked and committed on the writer thread. An append queued
//! before it commits first, so a node that got an event since selection is refused (`moved since
//! selection`), never archived while it changes. Before, `tombstone_batch` checked and committed
//! on the caller's thread: an append the writer was still staging landed after the check, and the
//! node was archived with a hot event after its archived ones.

use serde_json::json;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use sharedcontext::work::fixture::{Scenario, STEWARD};
use sharedcontext::work::policy::Policy;
use sharedcontext::store::record::decode_record;
use sharedcontext::store::{FjallStore, SharedContext, StoreConfig, TombstoneBatch};

/// A receipt clock the test can hold: once armed, the next writer batch that reads it reports
/// `entered` and waits until the gate opens.
struct Gate {
    now: AtomicU64,
    armed: AtomicBool,
    open: Mutex<bool>,
    cv: Condvar,
    entered: Mutex<Option<mpsc::Sender<()>>>,
}

impl Gate {
    fn read(&self) -> u64 {
        if self.armed.swap(false, Ordering::SeqCst) {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.cv.wait(open).unwrap();
            }
        }
        self.now.load(Ordering::SeqCst) * 1000
    }
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }
}

fn config(path: &Path, t: &Scenario, gate: &Arc<Gate>) -> StoreConfig {
    let g = gate.clone();
    let mut cfg = StoreConfig::new(path, Policy::default_policy()).system_signer(t.keys.system());
    cfg.clock = Some(Arc::new(move || g.read()));
    cfg
}

fn feed(store: &FjallStore, t: &Scenario, gate: &Gate, before: u64) {
    gate.now.store(t.now, Ordering::SeqCst);
    for raw in t.log.events_after(before, None).iter().map(|e| serde_json::to_string(&e.event).unwrap()).collect::<Vec<_>>() {
        assert!(store.append(&raw).unwrap().new);
    }
}

fn hot_seqs_of(store: &FjallStore, node: &str) -> Vec<u64> {
    let mut out = vec![];
    for g in store.keyspaces().events.iter() {
        let (k, v) = g.into_inner().unwrap();
        if decode_record(&v).unwrap().event.node_id() == Some(node) {
            out.push(u64::from_be_bytes(k[..8].try_into().unwrap()));
        }
    }
    out
}

#[test]
fn a_tombstone_waits_for_the_queued_append_and_refuses_the_node_it_moved() {
    let tmp = tempfile::tempdir().unwrap();
    let mut t = Scenario::new(Policy::default_policy());
    let (entered_tx, entered_rx) = mpsc::channel();
    let gate = Arc::new(Gate { now: AtomicU64::new(t.now), armed: AtomicBool::new(false), open: Mutex::new(false), cv: Condvar::new(), entered: Mutex::new(Some(entered_tx)) });
    let store = Arc::new(FjallStore::open(config(&tmp.path().join("db"), &t, &gate)).unwrap());

    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    let before = t.log.len() as u64;
    t.ok(e);
    feed(&store, &t, &gate, before);
    let before = t.log.len() as u64;
    let a = t.issue("to archive", "high", &["fp:a"], None, "run-1", "sha-1");
    feed(&store, &t, &gate, before);
    t.tick(60);
    let before = t.log.len() as u64;
    t.issue("keeps the head", "low", &["fp:b"], None, "run-2", "sha-2");
    feed(&store, &t, &gate, before);

    // the selection: every hot event of `a`, and `a` as folded now
    let seqs = hot_seqs_of(&store, &a);
    let folded = store.node_state_entry(&a).unwrap().unwrap().folded_to_seq;
    assert!(!seqs.is_empty() && *seqs.last().unwrap() < store.head());

    // an append on `a` reaches the writer, which holds it in its batch (the clock read)
    t.tick(1);
    gate.now.store(t.now, Ordering::SeqCst);
    let note = t.ev(STEWARD, "note.added", Some(&a), json!({"layer": "pinned", "text": "after the selection"}));
    let raw = serde_json::to_string(&note).unwrap();
    gate.armed.store(true, Ordering::SeqCst);
    let appender = {
        let store = store.clone();
        std::thread::spawn(move || store.append(&raw).unwrap())
    };
    entered_rx.recv_timeout(Duration::from_secs(10)).expect("the writer took the append");

    // the tombstone planned before that append
    let (done_tx, done_rx) = mpsc::channel();
    let tomb = {
        let (store, seqs, a) = (store.clone(), seqs.clone(), a.clone());
        std::thread::spawn(move || {
            let r = store.tombstone_batch(&TombstoneBatch { segment: 1, seqs: &seqs, segment_record: b"segment-1", expect_nodes: &[(a, folded)] });
            done_tx.send(r).unwrap();
        })
    };
    // while the append is uncommitted, the tombstone has no answer: it is queued behind the batch
    let early = done_rx.recv_timeout(Duration::from_millis(500)).ok();
    gate.release();
    assert!(appender.join().unwrap().new);
    tomb.join().unwrap();
    assert!(early.is_none(), "the tombstone answered before the queued append committed: {early:?}");
    let r = done_rx.recv().unwrap();
    let err = r.expect_err("a node that moved since selection is not archived").to_string();
    assert!(err.contains("moved since selection"), "{err}");

    // nothing archived: `a` keeps all its events hot, the new one included
    for s in &seqs {
        assert!(!store.is_archived(*s).unwrap(), "seq {s} archived");
    }
    assert_eq!(hot_seqs_of(&store, &a).len(), seqs.len() + 1);

    // re-planned against the node as it is now, the same segment commits through the writer
    let folded = store.node_state_entry(&a).unwrap().unwrap().folded_to_seq;
    let rep = store.tombstone_batch(&TombstoneBatch { segment: 1, seqs: &seqs, segment_record: b"segment-1", expect_nodes: &[(a.clone(), folded)] }).unwrap();
    assert_eq!(rep.events, seqs.len());
    assert!(seqs.iter().all(|s| store.is_archived(*s).unwrap()));

    let store = Arc::try_unwrap(store).ok().expect("no other handle");
    assert!(store.close());
}

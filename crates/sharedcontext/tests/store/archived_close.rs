//! `close_now` on a node whose close event was archived. Core reads the close
//! through `StateSource::event`, which only sees the hot log, so it answers `Closed` with empty
//! evidence. With `StoreConfig::archive` the store reads the close back from the segment on the
//! caller's thread and answers the evidence the hot store answered; without a source, or when the
//! source fails, the answer stays as before (empty evidence, no error).

use serde_json::json;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use sharedcontext::work::fixture::{Scenario, STEWARD};
use sharedcontext::work::log::{Appended, CloseOutcome};
use sharedcontext::work::policy::Policy;
use sharedcontext::store::record::decode_record;
use sharedcontext::store::{ArchivedFrames, FjallStore, SharedContext, StoreConfig, StoreError, TombstoneBatch};

/// The frames of one segment, held in memory (what a sink-backed source returns after its checks).
struct MemFrames(Vec<(u64, Vec<u8>)>);

impl ArchivedFrames for MemFrames {
    fn segment_frames(&self, _segment: u64, _record: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        Ok(self.0.clone())
    }
}

/// A source whose object is gone.
struct Unreachable;

impl ArchivedFrames for Unreachable {
    fn segment_frames(&self, segment: u64, _record: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        Err(StoreError::Other(format!("segment {segment}: object missing")))
    }
}

fn config(path: &Path, t: &Scenario, clock: &Arc<AtomicU64>) -> StoreConfig {
    let c = clock.clone();
    let mut cfg = StoreConfig::new(path, Policy::default_policy()).system_signer(t.keys.system());
    cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
    cfg
}

fn append(store: &FjallStore, t: &mut Scenario, clock: &Arc<AtomicU64>, ev: sharedcontext::work::envelope::Event) {
    clock.store(t.now, Ordering::SeqCst);
    let raw = serde_json::to_string(&ev).unwrap();
    t.ok(ev);
    assert!(store.append(&raw).unwrap().new);
}

fn closed_parts(o: &CloseOutcome) -> (serde_json::Value, u64, String) {
    match o {
        CloseOutcome::Closed { evidence, appended: Appended::Duplicate { seq, id } } => (serde_json::to_value(evidence).unwrap(), *seq, id.clone()),
        other => panic!("expected the node's earlier close, got {other:?}"),
    }
}

#[test]
fn close_now_reads_an_archived_close_through_the_archive_source() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("db");
    let mut t = Scenario::new(Policy::default_policy());
    let clock = Arc::new(AtomicU64::new(t.now));
    let store = FjallStore::open(config(&db, &t, &clock)).unwrap();

    // an issue closed by the service on a qualifying run (node.closed{evidence} as a reaction)
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    append(&store, &mut t, &clock, e);
    let before = t.log.len() as u64;
    let id = t.issue("archived close", "high", &["fp:z1"], None, "run-1", "sha-1");
    for raw in t.log.events_after(before, None).iter().map(|e| serde_json::to_string(&e.event).unwrap()).collect::<Vec<_>>() {
        clock.store(t.now, Ordering::SeqCst);
        assert!(store.append(&raw).unwrap().new);
    }
    t.tick(60);
    let e = t.findings(&id, "run-2", "sha-2", &[], &["fp:z1"]);
    append(&store, &mut t, &clock, e);
    let e = t.evidence(&id, "run-2", "sha-2", "Build", "full", "exact", vec![Scenario::verdict("fp:z1", "pass")]);
    append(&store, &mut t, &clock, e);
    // later work on another node, so the close is not the head frame (the head is never archived)
    t.tick(60);
    let before = t.log.len() as u64;
    let other = t.issue("still open", "low", &["fp:z2"], None, "run-3", "sha-3");
    let tail: Vec<String> = t.log.events_after(before, None).iter().map(|e| serde_json::to_string(&e.event).unwrap()).collect();
    clock.store(t.now, Ordering::SeqCst);
    for raw in tail {
        assert!(store.append(&raw).unwrap().new);
    }

    let hot = store.close_now(&id, None, t.now).unwrap();
    let (want, close_seq, close_id) = closed_parts(&hot);
    assert_eq!(want["run_id"], "run-2", "the hot store answers the run's evidence: {want}");

    // archive every event of the closed node into segment 1, frames kept for the source
    let mut frames = vec![];
    for g in store.keyspaces().events.iter() {
        let (k, v) = g.into_inner().unwrap();
        let seq = u64::from_be_bytes(k[..8].try_into().unwrap());
        if decode_record(&v).unwrap().event.node_id() == Some(id.as_str()) {
            frames.push((seq, v.to_vec()));
        }
    }
    assert!(frames.iter().any(|(s, _)| *s == close_seq) && frames.last().unwrap().0 < store.head());
    let seqs: Vec<u64> = frames.iter().map(|(s, _)| *s).collect();
    store.tombstone_batch(&TombstoneBatch { segment: 1, seqs: &seqs, segment_record: b"segment-1", expect_nodes: &[] }).unwrap();
    assert!(store.record(close_seq).unwrap().is_none(), "the close has no hot frame");

    // no source: core answers the close with empty evidence, as before
    let (got, seq, cid) = closed_parts(&store.close_now(&id, None, t.now).unwrap());
    assert_eq!((got, seq, cid.as_str()), (json!({"run_id": ""}), close_seq, close_id.as_str()));
    assert!(store.close());
    drop(store);

    // with the source: the same answer as before the archive, read from the segment
    let source = Arc::new(MemFrames(frames.clone()));
    let store = FjallStore::open(config(&db, &t, &clock).archive(source.clone())).unwrap();
    let archived = store.close_now(&id, None, t.now).unwrap();
    assert_eq!(serde_json::to_value(&archived).unwrap(), serde_json::to_value(&hot).unwrap());
    // the read itself: an archived seq comes back with its id, a hot one is not archived
    assert_eq!(store.archived_event(close_seq, source.as_ref()).unwrap().map(|e| e.event.id), Some(close_id.clone()));
    assert!(store.archived_event(store.head(), source.as_ref()).unwrap().is_none());
    // a still-open node is unaffected
    assert!(matches!(store.close_now(&other, None, t.now).unwrap(), CloseOutcome::Unmet { .. }));
    assert!(store.close());
    drop(store);

    // a source that serves another event at the close's seq is not believed
    let mut wrong = frames.clone();
    let swap = wrong.iter().position(|(s, _)| *s == close_seq).unwrap();
    wrong[swap].1 = wrong[0].1.clone();
    let store = FjallStore::open(config(&db, &t, &clock).archive(Arc::new(MemFrames(wrong)))).unwrap();
    let (got, ..) = closed_parts(&store.close_now(&id, None, t.now).unwrap());
    assert_eq!(got, json!({"run_id": ""}));
    assert!(store.close());
    drop(store);

    // a source that cannot serve the segment: empty evidence, no error, the writer unaffected
    let store = FjallStore::open(config(&db, &t, &clock).archive(Arc::new(Unreachable))).unwrap();
    let (got, seq, _) = closed_parts(&store.close_now(&id, None, t.now).unwrap());
    assert_eq!((got, seq), (json!({"run_id": ""}), close_seq));
    let e = t.ev(STEWARD, "note.added", Some(&other), json!({"layer": "pinned", "text": "after the archive"}));
    append(&store, &mut t, &clock, e);
    assert!(store.close());
}

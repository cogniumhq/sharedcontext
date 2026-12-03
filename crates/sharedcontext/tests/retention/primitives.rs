//! The store-level primitives in `sharedcontext::store::retention`: tombstone guards and lookups.

use std::sync::Arc;
use sharedcontext::retention::testkit::{append_all, Sim};
use sharedcontext::store::{FjallStore, TombstoneBatch, SharedContext};

fn setup() -> (tempfile::TempDir, Sim, Arc<FjallStore>, String, String) {
    let tmp = tempfile::tempdir().unwrap();
    let mut sim = Sim::new("pr");
    let store = Arc::new(FjallStore::open(sim.store_config(&tmp.path().join("db"))).unwrap());
    let mut raws = vec![sim.project_created()];
    let (a, v) = sim.closed_script(1); // seqs 2..=7
    raws.extend(v);
    let (b, v) = sim.closed_script(1); // seqs 8..=13
    raws.extend(v);
    append_all(&store, raws);
    (tmp, sim, store, a, b)
}

#[test]
fn tombstone_guards() {
    let (_tmp, _sim, store, a, b) = setup();
    let fa = store.node_state_entry(&a).unwrap().unwrap().folded_to_seq;
    let fb = store.node_state_entry(&b).unwrap().unwrap().folded_to_seq;
    let head = store.head();
    assert_eq!(head, 13);
    let tb = |seqs: &'static [u64], seg: u64, nodes: Vec<(String, u64)>| (seqs, seg, nodes);
    for (seqs, seg, nodes, why) in [
        (tb(&[], 1, vec![]), "empty"),
        (tb(&[3, 2], 1, vec![]), "unsorted"),
        (tb(&[1], 1, vec![]), "node-less project event"),
        (tb(&[12, 13], 1, vec![(b.clone(), fb)]), "the highest seq"),
        (tb(&[2, 3], 1, vec![(a.clone(), fa + 1)]), "node moved"),
        (tb(&[99], 1, vec![]), "not in the store"),
    ]
    .into_iter()
    .map(|((s, g, n), w)| (s, g, n, w))
    {
        let r = store.tombstone_batch(&TombstoneBatch { segment: seg, seqs, segment_record: b"{}", expect_nodes: &nodes });
        assert!(r.is_err(), "{why} must be refused");
    }
    assert_eq!(store.archived_segment_records().unwrap(), vec![], "a refused batch writes nothing");
    assert!(store.verify().is_ok());

    let rep = store.tombstone_batch(&TombstoneBatch { segment: 7, seqs: &[2, 3, 4, 6, 8], segment_record: b"rec-7", expect_nodes: &[(a.clone(), fa), (b.clone(), fb)] }).unwrap();
    assert_eq!((rep.events, rep.runs, rep.nodes), (5, 3, 2));
    assert!(store.tombstone_batch(&TombstoneBatch { segment: 7, seqs: &[5], segment_record: b"x", expect_nodes: &[] }).is_err(), "a segment number commits once");
    assert!(store.tombstone_batch(&TombstoneBatch { segment: 8, seqs: &[4], segment_record: b"x", expect_nodes: &[] }).is_err(), "an archived seq is no longer hot");

    // lookups
    for s in [2, 3, 4, 6, 8] {
        assert_eq!(store.archived_segment_of(s).unwrap(), Some(7));
        assert!(store.record(s).unwrap().is_none());
    }
    for s in [1, 5, 7, 9, 13, 14] {
        assert!(!store.is_archived(s).unwrap(), "seq {s}");
    }
    let runs: Vec<(u64, u64)> = store.archived_runs(0, 10).unwrap().iter().map(|r| (r.first, r.last)).collect();
    assert_eq!(runs, vec![(2, 4), (6, 6), (8, 8)]);
    assert_eq!(store.archived_runs(3, 10).unwrap()[0].first, 2, "the run covering from_seq comes first");
    assert_eq!(store.archived_runs(5, 1).unwrap()[0].first, 6);
    assert_eq!(store.archived_node(&a).unwrap(), vec![(7, vec![2, 3, 4, 6])]);
    assert_eq!(store.archived_node(&b).unwrap(), vec![(7, vec![8])]);
    assert_eq!(store.archived_node("tk_pr_0000000").unwrap(), vec![], "exact node prefix");
    assert_eq!(store.archived_segment_record(7).unwrap().as_deref(), Some(&b"rec-7"[..]));
    store.update_archived_segment_record(7, b"rec-7-done").unwrap();
    assert!(store.update_archived_segment_record(9, b"x").is_err());
    assert_eq!(store.archived_segment_records().unwrap(), vec![(7, b"rec-7-done".to_vec())]);
    // idem and node_state are kept; hot indexes are not
    let ev = store.events(0, &Default::default()).unwrap();
    assert_eq!(ev.events.len(), 13 - 5);
    let id5 = ev.events.iter().find(|e| e.seq == 5).unwrap().id().unwrap().to_string();
    assert_eq!(store.archived_id_candidates(&id5).unwrap(), vec![], "a hot id has no archive row");
    assert!(store.node_state_entry(&a).unwrap().is_some());
    // sizes are reported; compaction runs
    store.compact_hot().unwrap();
    let s = store.hot_size().unwrap();
    assert!(s.events > 0 && s.total >= s.log_and_indexes());
}

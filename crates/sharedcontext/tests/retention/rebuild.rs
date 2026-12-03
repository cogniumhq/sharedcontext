//! Open's rebuild of a store that archived. A rebuild (stale `meta/fold`, a `NODE_STATE_VERSION`
//! bump) folds the archived seqs from `StoreConfig::archive` in seq order and leaves the hot
//! keyspaces as the tombstone left them. Without a source the rebuild fails with `seq gap on open`
//! and names the segment. Every test runs once per compiled format.

use std::path::Path;
use std::sync::Arc;
use sharedcontext::retention::testkit::{append_all, Sim};
use sharedcontext::retention::*;
use sharedcontext::store::{FjallStore, StoreError};

struct Archived {
    _tmp: tempfile::TempDir,
    sim: Sim,
    db: std::path::PathBuf,
    sink: Arc<dyn SegmentSink>,
    head: u64,
    archived: u64,
    node_state: std::collections::BTreeMap<String, sharedcontext::store::record::NodeStateEntry>,
}

/// 20 nodes closed at T0 and 5 open; 40 days later 5 closed and 5 open; the 20 old closed nodes
/// archived into one segment of `fmt`; the store closed.
fn archived(fmt: Arc<dyn SegmentFormat>) -> Archived {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("db");
    let mut sim = Sim::new("rb");
    let store = Arc::new(FjallStore::open(sim.store_config(&db)).unwrap());
    let mut raws = vec![sim.project_created()];
    for i in 0..25 {
        if i % 5 == 4 {
            raws.extend(sim.open_script(2).1);
        } else {
            raws.extend(sim.closed_script(3).1);
        }
    }
    append_all(&store, raws);
    sim.advance_days(40);
    let mut raws = vec![];
    for _ in 0..5 {
        raws.extend(sim.closed_script(3).1);
        raws.extend(sim.open_script(1).1);
    }
    append_all(&store, raws);
    let head = store.head();
    store.set_ship_checkpoint(head).unwrap();
    let sink: Arc<dyn SegmentSink> = Arc::new(LocalDirSink::new(tmp.path().join("sink")).unwrap());
    let mut policy = RetentionPolicy::default();
    policy.watermark.min_hot_tail = 5;
    let r = Archiver::new(store.clone(), sink.clone(), policy).with_format(fmt).run(sim.now_ms()).unwrap();
    assert_eq!((r.archived_events, r.segments.len()), (160, 1), "{r:?}");
    let node_state = store.node_state_dump().unwrap();
    assert!(store.close());
    drop(store);
    Archived { _tmp: tmp, sim, db, sink, head, archived: r.archived_events as u64, node_state }
}

/// Make the next open rebuild: the layout marker no longer matches (as a `NODE_STATE_VERSION`
/// bump would), and half the cache is gone.
fn force_rebuild(db: &Path) {
    let db = fjall::Database::builder(db).open().unwrap();
    let meta = db.keyspace("meta", fjall::KeyspaceCreateOptions::default).unwrap();
    meta.insert("node_state_version", 0u32.to_be_bytes()).unwrap();
    let ns = db.keyspace("node_state", fjall::KeyspaceCreateOptions::default).unwrap();
    let keys: Vec<Vec<u8>> = ns.iter().map(|g| g.key().unwrap().to_vec()).collect();
    for k in keys.iter().step_by(2) {
        ns.remove(k.as_slice()).unwrap();
    }
    db.persist(fjall::PersistMode::SyncAll).unwrap();
}

#[test]
fn rebuild_on_open_folds_archived_seqs() {
    for fmt in compiled_formats() {
        rebuild(fmt);
    }
}

fn rebuild(fmt: Arc<dyn SegmentFormat>) {
    let mut w = archived(fmt.clone());
    force_rebuild(&w.db);

    // no source: the rebuild stops at the first archived seq and says where it lives
    let err = FjallStore::open(w.sim.store_config(&w.db)).err().expect("a rebuild without the archive fails");
    let msg = err.to_string();
    assert!(matches!(err, StoreError::Corrupt(_)) && msg.contains("seq gap on open") && msg.contains("archived in segment"), "{}: {msg}", fmt.format());

    // with the source: the full log is folded, archived seqs from the segment
    let source = Arc::new(SegmentFrames::new(w.sink.clone()));
    let (store, rep) = FjallStore::open_with_report(w.sim.store_config(&w.db).archive(source.clone())).unwrap();
    let store = Arc::new(store);
    assert!(rep.node_state_rebuilt);
    assert_eq!((rep.head, rep.replayed, rep.events_read, rep.archived_read), (w.head, w.head, w.head, w.archived), "{}", fmt.format());
    assert_eq!(store.node_state_dump().unwrap(), w.node_state, "{}: node_state after the rebuild", fmt.format());

    // the hot keyspaces are as the tombstone left them: the archive-aware checks pass, and the
    // store's own verify still sees the archived seqs as absent
    let reader = ArchiveReader::new(store.clone(), w.sink.clone());
    assert_eq!(verify_with_archive(&reader).unwrap(), w.head);
    assert_eq!(check_node_state_with_archive(&reader).unwrap(), Vec::<String>::new());
    assert!(store.verify().unwrap_err().contains("seq gap"));
    let run = store.archived_runs(1, 1).unwrap()[0];
    assert!(store.record(run.first).unwrap().is_none(), "no hot frame for an archived seq");

    // the rebuilt store takes writes
    append_all(&store, w.sim.open_script(1).1);
    let head = store.head();
    assert!(head > w.head);
    assert!(store.close());
    drop(reader);
    drop(store);

    // the next open is O(meta): no source needed, nothing read
    let (store, rep) = FjallStore::open_with_report(w.sim.store_config(&w.db)).unwrap();
    assert!(!rep.node_state_rebuilt);
    assert_eq!((rep.head, rep.events_read, rep.archived_read), (head, 0, 0));
    assert!(store.close());
}

#[test]
fn rebuild_refuses_a_source_that_cannot_serve_the_segment() {
    let fmt = compiled_formats().into_iter().next().unwrap();
    let w = archived(fmt);
    force_rebuild(&w.db);
    // a sink without the segment's object: the open fails naming the segment, nothing is guessed
    let empty: Arc<dyn SegmentSink> = Arc::new(LocalDirSink::new(w._tmp.path().join("empty")).unwrap());
    let err = FjallStore::open(w.sim.store_config(&w.db).archive(Arc::new(SegmentFrames::new(empty)))).err().expect("missing segment");
    assert!(err.to_string().contains("archived segment") && err.to_string().contains("missing"), "{err}");
    // the store is left to rebuild again: the right source then succeeds
    let (store, rep) = FjallStore::open_with_report(w.sim.store_config(&w.db).archive(Arc::new(SegmentFrames::new(w.sink.clone())))).unwrap();
    assert!(rep.node_state_rebuilt);
    assert_eq!(store.node_state_dump().unwrap(), w.node_state);
    assert!(store.close());
}

/// The multi-repo `NODE_STATE_VERSION` bump (2 → 3) on an archived store: the rebuild through the
/// archive is what lets the bump reach a store that archived seqs. A v2 store (marker and entries
/// as a binary before multi-repo projects wrote them) refuses to open without the archive, naming
/// the segment and changing nothing; with the archive it migrates once, stamps v3, and the next
/// open is O(meta) with no source at all.
#[test]
fn a_v2_store_that_archived_migrates_to_v3_through_the_archive() {
    let fmt = compiled_formats().into_iter().next().unwrap();
    let w = archived(fmt);
    let marker = |db: &Path| -> u32 {
        let db = fjall::Database::builder(db).open().unwrap();
        let meta = db.keyspace("meta", fjall::KeyspaceCreateOptions::default).unwrap();
        u32::from_be_bytes(meta.get("node_state_version").unwrap().unwrap()[..4].try_into().unwrap())
    };
    {
        let db = fjall::Database::builder(&w.db).open().unwrap();
        let meta = db.keyspace("meta", fjall::KeyspaceCreateOptions::default).unwrap();
        meta.insert("node_state_version", 2u32.to_be_bytes()).unwrap();
        let ns = db.keyspace("node_state", fjall::KeyspaceCreateOptions::default).unwrap();
        let rows: Vec<(Vec<u8>, Vec<u8>)> = ns.iter().map(|g| g.into_inner().unwrap()).map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        for (k, v) in rows {
            let mut e: serde_json::Value = serde_json::from_slice(&v).unwrap();
            e["v"] = 2.into();
            ns.insert(k, serde_json::to_vec(&e).unwrap()).unwrap();
        }
        db.persist(fjall::PersistMode::SyncAll).unwrap();
    }
    assert_eq!(marker(&w.db), 2);
    assert_eq!(sharedcontext::store::record::NODE_STATE_VERSION, 3);

    // without the archive: refused, naming the segment; the store is left as it was (still v2)
    let err = FjallStore::open(w.sim.store_config(&w.db)).err().expect("a v2 archived store needs its archive to migrate");
    assert!(err.to_string().contains("seq gap on open") && err.to_string().contains("archived in segment"), "{err}");

    // with the archive: one rebuild, archived seqs from the segment, every entry v3
    let source = Arc::new(SegmentFrames::new(w.sink.clone()));
    let (store, rep) = FjallStore::open_with_report(w.sim.store_config(&w.db).archive(source)).unwrap();
    assert!(rep.node_state_rebuilt);
    assert_eq!((rep.head, rep.archived_read), (w.head, w.archived));
    let dump = store.node_state_dump().unwrap();
    assert_eq!(dump, w.node_state, "the migrated state is the fold the store had");
    assert!(dump.values().all(|e| e.v == 3));
    assert!(store.close());
    drop(store);
    assert_eq!(marker(&w.db), 3);

    // migrated once: the next open needs no archive and reads nothing
    let (store, rep) = FjallStore::open_with_report(w.sim.store_config(&w.db)).unwrap();
    assert!(!rep.node_state_rebuilt);
    assert_eq!((rep.events_read, rep.archived_read), (0, 0));
    assert!(store.close());
}

//! Store test (d): ship + restore equality. 50K events, shipped in 3 increments to a
//! local-filesystem object store, restored into an empty directory; event-by-event equality of
//! `events` (seq and bytes), identical `node_state` after the rebuild, identical idem/claim
//! indexes, and the restored store keeps accepting events.

use object_store::local::LocalFileSystem;
use object_store::ObjectStore;
use std::sync::Arc;
use std::time::Instant;
use sharedcontext::store::testkit::Gen;
use sharedcontext::store::{restore, FjallStore, Shipper, StoreConfig, SharedContext};

fn dump_events(store: &FjallStore) -> Vec<(u64, Vec<u8>)> {
    store
        .keyspaces()
        .events
        .iter()
        .map(|g| {
            let (k, v) = g.into_inner().unwrap();
            (u64::from_be_bytes(k[..8].try_into().unwrap()), v.to_vec())
        })
        .collect()
}

fn dump(ks: &fjall::Keyspace) -> Vec<(Vec<u8>, Vec<u8>)> {
    ks.iter()
        .map(|g| {
            let (k, v) = g.into_inner().unwrap();
            (k.to_vec(), v.to_vec())
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d_ship_three_increments_restore_equal() {
    const TOTAL: usize = 50_000;
    let src_dir = tempfile::tempdir().unwrap();
    let obj_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let object_store: Arc<dyn ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(obj_dir.path()).unwrap());

    // Buffer durability for the bulk load; the shipper reads a snapshot of committed data either way.
    let src = Arc::new(FjallStore::open(StoreConfig::for_tests(src_dir.path(), sharedcontext::store::testkit::policy()).durability(fjall::PersistMode::Buffer)).unwrap());
    let mut g = Gen::new("d");
    let script = g.script(TOTAL, 7);
    let shipper = Shipper::new(src.clone(), object_store.clone(), "tenant-a/log");
    let t0 = Instant::now();
    let mut shipped = vec![];
    // Ship after thirds of the load: three increments, the last one with a leftover claim live.
    let cut = [TOTAL / 3, 2 * TOTAL / 3, TOTAL];
    let mut done = 0usize;
    let mut t_load = std::time::Duration::ZERO;
    let mut t_ship = std::time::Duration::ZERO;
    for c in cut {
        let t = Instant::now();
        for chunk in script[done..c].chunks(500) {
            let rs = src.append_batch(chunk.to_vec()).unwrap();
            if let Some(e) = rs.iter().find(|r| r.is_err()) {
                panic!("unexpected reject during load: {e:?}");
            }
        }
        done = c;
        t_load += t.elapsed();
        let t = Instant::now();
        let s = shipper.ship().await.unwrap().expect("something to ship");
        t_ship += t.elapsed();
        assert_eq!(s.checkpoint, src.head());
        assert_eq!(src.ship_checkpoint().unwrap(), src.head());
        shipped.push(s);
    }
    assert_eq!(src.head(), TOTAL as u64);
    assert!(shipper.ship().await.unwrap().is_none(), "nothing new → no segment");
    let manifests: Vec<_> = shipped.iter().flat_map(|s| s.manifests.clone()).collect();
    assert_eq!(manifests.len(), 3);
    assert_eq!(manifests[0].first_seq, 1);
    assert_eq!(manifests[2].last_seq, TOTAL as u64);
    assert!(manifests.windows(2).all(|w| w[1].first_seq == w[0].last_seq + 1));
    let raw_bytes: u64 = manifests.iter().map(|m| m.bytes).sum();
    let gz_bytes: u64 = manifests.iter().map(|m| m.compressed_bytes).sum();

    // Restore into an empty directory.
    let t = Instant::now();
    let (dst, head) = restore(object_store.clone(), "tenant-a/log", StoreConfig::for_tests(dst_dir.path(), sharedcontext::store::testkit::policy())).await.unwrap();
    let t_restore = t.elapsed();
    assert_eq!(head, TOTAL as u64);
    assert_eq!(dst.head(), TOTAL as u64);
    assert_eq!(dst.ship_checkpoint().unwrap(), TOTAL as u64, "restored store starts shipping after what it restored");

    // Event-by-event equality (seq and the exact frame bytes, i.e. received_at, verified, JSON).
    let a = dump_events(&src);
    let b = dump_events(&dst);
    assert_eq!(a.len(), TOTAL);
    assert_eq!(a, b, "events differ after restore");
    // node_state identical after the rebuild through the same fold.
    let ns_a = src.node_state_dump().unwrap();
    let ns_b = dst.node_state_dump().unwrap();
    assert_eq!(ns_a.len(), ns_b.len());
    assert_eq!(ns_a, ns_b, "node_state differs after restore");
    assert!(dst.check_node_state().unwrap().is_empty());
    // Every index is a pure function of `events`: byte-identical.
    for name in ["event_by_id", "events_by_node", "events_by_project", "idem", "claims_live", "claim_by_node"] {
        let ka = dump(&src.db().keyspace(name, fjall::KeyspaceCreateOptions::default).unwrap());
        let kb = dump(&dst.db().keyspace(name, fjall::KeyspaceCreateOptions::default).unwrap());
        assert_eq!(ka, kb, "index {name} differs after restore");
    }
    assert_eq!(dst.verify().unwrap(), TOTAL as u64);

    // The restored store is live: it validates against the restored state (claim still held).
    let last_node = ns_a.values().filter(|e| e.node.claim.is_some()).map(|e| e.node.id.clone()).next();
    if let Some(n) = last_node {
        let holder = ns_a[&n].node.claim.as_ref().unwrap().holder.clone();
        let other = if holder == sharedcontext::work::fixture::AGENT_A { sharedcontext::work::fixture::AGENT_B } else { sharedcontext::work::fixture::AGENT_A };
        let mut g2 = Gen::new("d2");
        assert!(matches!(dst.append(&g2.claim(other, &n, 60)), Err(sharedcontext::store::PortError::Reject(_))), "restored state rejects a second claim");
    }
    let mut g3 = Gen::new("d3");
    let a2 = dst.append(&g3.node_script(1)[0]).unwrap();
    assert_eq!(a2.seq, TOTAL as u64 + 1);

    eprintln!(
        "(d) {TOTAL} events: load {:.2?} (Buffer, batch 500), ship 3 increments {:.2?} ({} → {} bytes gz, {:.1}x), restore {:.2?} ({:.0} ev/s), total {:.2?}",
        t_load,
        t_ship,
        raw_bytes,
        gz_bytes,
        raw_bytes as f64 / gz_bytes.max(1) as f64,
        t_restore,
        TOTAL as f64 / t_restore.as_secs_f64(),
        t0.elapsed()
    );
}

#[tokio::test]
async fn d2_restore_refuses_tampered_segment_and_nonempty_target() {
    let src_dir = tempfile::tempdir().unwrap();
    let obj_dir = tempfile::tempdir().unwrap();
    let object_store: Arc<dyn ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(obj_dir.path()).unwrap());
    let src = Arc::new(FjallStore::open(StoreConfig::for_tests(src_dir.path(), sharedcontext::store::testkit::policy())).unwrap());
    let mut g = Gen::new("t");
    src.append_batch(g.script(50, 2)).unwrap();
    Shipper::new(src.clone(), object_store.clone(), "t/log").ship().await.unwrap().unwrap();
    // restoring into the (non-empty) source dir is refused
    drop(src);
    let err = restore(object_store.clone(), "t/log", StoreConfig::for_tests(src_dir.path(), sharedcontext::store::testkit::policy())).await.err().expect("refused");
    assert!(err.to_string().contains("not empty"), "{err}");
    // flip a byte in the segment → digest mismatch
    let seg = std::fs::read_dir(obj_dir.path().join("t/log")).unwrap().flatten().map(|e| e.path()).find(|p| p.extension().map(|x| x == "gz").unwrap_or(false)).unwrap();
    let mut bytes = std::fs::read(&seg).unwrap();
    let i = bytes.len() / 2;
    bytes[i] ^= 0xff;
    std::fs::write(&seg, bytes).unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let err = restore(object_store, "t/log", StoreConfig::for_tests(dst_dir.path(), sharedcontext::store::testkit::policy())).await.err().expect("tampered segment refused");
    let msg = err.to_string();
    assert!(msg.contains("sha256") || msg.contains("corrupt") || msg.contains("invalid") || msg.contains("io"), "{msg}");
}

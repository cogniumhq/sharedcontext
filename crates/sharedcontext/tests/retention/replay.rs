//! Full replay: archive half of a 50K-event log, then rebuild the fold from segments + hot and
//! compare it byte for byte with the fold of the original log. Prints the debug-build metrics
//! `docs/retention.md` quotes (hot size before/after compaction, archive throughput, read-through
//! latency).
//! Runs once per compiled format (`jsonl` v1, and `parquet` v1 with the feature).

use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Instant;
use sharedcontext::retention::testkit::{append_all, Sim};
use sharedcontext::retention::*;
use sharedcontext::store::FjallStore;

fn log_digest(reader: &ArchiveReader) -> (String, u64) {
    let mut h = Sha256::new();
    let mut n = 0u64;
    reader
        .for_each_frame(0, |seq, frame, _| {
            h.update(seq.to_be_bytes());
            h.update((frame.len() as u32).to_be_bytes());
            h.update(frame);
            n += 1;
            Ok(true)
        })
        .unwrap();
    (hex::encode(h.finalize()), n)
}

fn mib(b: u64) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

#[test]
fn archive_half_of_50k_and_replay_byte_for_byte() {
    for fmt in compiled_formats() {
        replay(fmt);
    }
}

fn replay(fmt: Arc<dyn SegmentFormat>) {
    let tmp = tempfile::tempdir().unwrap();
    let mut sim = Sim::new("rp");
    let store = Arc::new(FjallStore::open(sim.store_config(&tmp.path().join("db"))).unwrap());
    let t = Instant::now();
    let mut raws = vec![sim.project_created()];
    let mut closed = vec![];
    for _ in 0..2500 {
        let (id, v) = sim.closed_script(5);
        closed.push(id);
        raws.extend(v);
    }
    append_all(&store, raws);
    sim.advance_days(40);
    let mut raws = vec![];
    for _ in 0..2500 {
        raws.extend(sim.open_script(7).1);
    }
    append_all(&store, raws);
    let head = store.head();
    assert_eq!(head, 50_001);
    let load = t.elapsed();
    store.set_ship_checkpoint(head).unwrap();

    let sink: Arc<dyn SegmentSink> = Arc::new(LocalDirSink::new(tmp.path().join("sink")).unwrap());
    let reader = ArchiveReader::new(store.clone(), sink.clone());
    let (digest_before, n_before) = log_digest(&reader);
    assert_eq!(n_before, head);
    let snapshot_before = snapshot_with_archive(&reader).unwrap();
    let node_state_before = store.node_state_dump().unwrap();
    assert!(store.check_node_state().unwrap().is_empty());
    store.compact_hot().unwrap();
    let size_before = store.hot_size().unwrap();

    let report = Archiver::new(store.clone(), sink.clone(), RetentionPolicy::default()).with_format(fmt.clone()).run(sim.now_ms()).unwrap();
    assert_eq!(report.archived_events, 25_000, "{:?}", report.plan);
    assert_eq!(report.segments.len(), 3);
    assert_eq!(report.plan.eligible_nodes, 2500);

    store.compact_hot().unwrap();
    let size_after = store.hot_size().unwrap();
    assert!(size_after.log_and_indexes() * 10 < size_before.log_and_indexes() * 6, "{size_before:?} → {size_after:?}");

    // byte for byte: the merged log, the fold, the folded cache
    let (digest_after, n_after) = log_digest(&reader);
    assert_eq!((digest_after.as_str(), n_after), (digest_before.as_str(), n_before), "segments + hot = the original log, byte for byte");
    let t_replay = Instant::now();
    let snapshot_after = snapshot_with_archive(&reader).unwrap();
    let replay = t_replay.elapsed();
    assert!(snapshot_after == snapshot_before, "the fold of segments + hot differs from the original fold");
    assert_eq!(store.node_state_dump().unwrap(), node_state_before);
    assert!(check_node_state_with_archive(&reader).unwrap().is_empty());
    assert_eq!(verify_with_archive(&reader).unwrap(), head);

    // read-through latency over archived events
    let ids: Vec<(String, u64)> = closed.iter().step_by(25).take(100).flat_map(|n| reader.events_by_node(n, 0).unwrap().into_iter().take(1)).map(|e| (e.id().unwrap().to_string(), e.seq)).collect();
    assert_eq!(ids.len(), 100);
    let time = |cold: bool| {
        let mut v: Vec<f64> = ids
            .iter()
            .map(|(id, seq)| {
                if cold {
                    reader.clear_cache();
                }
                let t = Instant::now();
                let e = reader.get_event(id).unwrap().unwrap();
                let us = t.elapsed().as_secs_f64() * 1e6;
                assert_eq!(e.seq, *seq);
                us
            })
            .collect();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        (v[v.len() / 2], v[v.len() * 99 / 100])
    };
    let (cold_p50, cold_p99) = time(true);
    let _ = time(false);
    let (warm_p50, warm_p99) = time(false);
    let hot_id = reader.events(head - 10, &Default::default(), ArchivedMode::Skip).unwrap().events[0].id().unwrap().to_string();
    let t = Instant::now();
    for _ in 0..100 {
        reader.get_event(&hot_id).unwrap().unwrap();
    }
    let hot_us = t.elapsed().as_secs_f64() * 1e6 / 100.0;

    let name = fmt.format();
    println!("METRICS [{name}] debug build, 2 vCPU: {head} events loaded in {:.1}s", load.as_secs_f64());
    println!("METRICS [{name}] archive: {} events in {:.2}s ({:.0} ev/s; plan {:.2}s; write {:.2}s, verify {:.2}s, tombstone {:.2}s over {} segments, {:.1} MiB of frames → {:.1} MiB of {name})",
        report.archived_events, report.elapsed.as_secs_f64(), report.events_per_sec(), report.plan_time.as_secs_f64(),
        report.segments.iter().map(|s| s.write.as_secs_f64()).sum::<f64>(), report.segments.iter().map(|s| s.verify.as_secs_f64()).sum::<f64>(),
        report.segments.iter().map(|s| s.tombstone.as_secs_f64()).sum::<f64>(), report.segments.len(), mib(report.frame_bytes), mib(report.segments.iter().map(|s| s.object_bytes).sum()));
    println!("METRICS [{name}] hot size after compaction: log+indexes {:.2} → {:.2} MiB (events {:.2} → {:.2}, event_by_id {:.2} → {:.2}, events_by_node {:.2} → {:.2}, events_by_project {:.2} → {:.2}); idem {:.2}, node_state {:.2}, archived index {:.3} MiB; db total {:.2} → {:.2} MiB",
        mib(size_before.log_and_indexes()), mib(size_after.log_and_indexes()), mib(size_before.events), mib(size_after.events), mib(size_before.event_by_id), mib(size_after.event_by_id),
        mib(size_before.events_by_node), mib(size_after.events_by_node), mib(size_before.events_by_project), mib(size_after.events_by_project), mib(size_after.idem), mib(size_after.node_state), mib(size_after.archived), mib(size_before.total), mib(size_after.total));
    println!("METRICS [{name}] read-through get_event: archived cold (segment fetch + decode) p50 {cold_p50:.0} µs p99 {cold_p99:.0} µs; archived warm p50 {warm_p50:.0} µs p99 {warm_p99:.0} µs; hot {hot_us:.0} µs");
    println!("METRICS [{name}] full replay (segments + hot, fold-only): {head} events in {:.2}s", replay.as_secs_f64());
}

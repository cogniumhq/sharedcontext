//! Archive round trip, read-through, idempotency of archived events, eligibility rules. Every
//! test runs once per compiled format (`jsonl` v1, and `parquet` v1 with the feature).

use std::collections::BTreeMap;
use std::sync::Arc;
use sharedcontext::retention::testkit::{append_all, Sim, AGENTS};
use sharedcontext::retention::*;
use sharedcontext::store::{EventFilter, EventRecord, FjallStore, PortError, SharedContext};

fn policy(min_hot_tail: u64) -> RetentionPolicy {
    let mut p = RetentionPolicy::default();
    p.watermark.min_hot_tail = min_hot_tail;
    p
}

/// Every event of the log, through the store's own pages (before an archive).
fn all_events(store: &FjallStore) -> Vec<EventRecord> {
    let mut out = vec![];
    let mut after = 0;
    loop {
        let page = store.events(after, &EventFilter { limit: Some(1000), ..Default::default() }).unwrap();
        out.extend(page.events);
        if page.next_after_seq >= page.head_seq || page.next_after_seq == after {
            break;
        }
        after = page.next_after_seq;
    }
    out
}

fn all_events_include(reader: &ArchiveReader, limit: usize) -> Vec<EventRecord> {
    let mut out = vec![];
    let mut after = 0;
    loop {
        let page = reader.events(after, &EventFilter { limit: Some(limit), ..Default::default() }, ArchivedMode::Include).unwrap();
        out.extend(page.events);
        if page.next_after_seq >= page.head_seq || page.next_after_seq == after {
            break;
        }
        after = page.next_after_seq;
    }
    out
}

struct World {
    _tmp: tempfile::TempDir,
    sim: Sim,
    store: Arc<FjallStore>,
    old_closed: Vec<String>,
    recent_closed: Vec<String>,
    open: Vec<String>,
}

/// 20 nodes closed at T0, 5 open since T0; 40 days later 5 nodes closed now and 5 more open.
fn world() -> World {
    let tmp = tempfile::tempdir().unwrap();
    let mut sim = Sim::new("rt");
    let store = Arc::new(FjallStore::open(sim.store_config(&tmp.path().join("db"))).unwrap());
    let mut raws = vec![sim.project_created()];
    let (mut old_closed, mut recent_closed, mut open) = (vec![], vec![], vec![]);
    for i in 0..25 {
        if i % 5 == 4 {
            let (id, v) = sim.open_script(2);
            open.push(id);
            raws.extend(v);
        } else {
            let (id, v) = sim.closed_script(3);
            old_closed.push(id);
            raws.extend(v);
        }
    }
    append_all(&store, raws);
    sim.advance_days(40);
    let mut raws = vec![];
    for _ in 0..5 {
        let (id, v) = sim.closed_script(3);
        recent_closed.push(id);
        raws.extend(v);
        let (id, v) = sim.open_script(1);
        open.push(id);
        raws.extend(v);
    }
    append_all(&store, raws);
    World { _tmp: tmp, sim, store, old_closed, recent_closed, open }
}

fn round_trip(sink: Arc<dyn SegmentSink>, fmt: Arc<dyn SegmentFormat>) {
    let w = world();
    let store = w.store.clone();
    let before = all_events(&store);
    let head = store.head();
    let by_node_before: BTreeMap<String, Vec<EventRecord>> = w.old_closed.iter().map(|n| (n.clone(), before.iter().filter(|e| e.node_id() == Some(n)).cloned().collect())).collect();
    let node_state_before = store.node_state_dump().unwrap();

    // require_shipped: nothing shipped → nothing archived
    let a = Archiver::new(store.clone(), sink.clone(), policy(5)).with_format(fmt.clone());
    let r = a.run(w.sim.now_ms()).unwrap();
    assert_eq!((r.archived_events, r.watermark), (0, 0));

    store.set_ship_checkpoint(head).unwrap();
    let plan = a.plan(w.sim.now_ms()).unwrap();
    assert_eq!(plan.stats.eligible_nodes, 20);
    assert_eq!(plan.stats.kept_nodes.get("recent_close"), Some(&5));
    assert_eq!(plan.stats.open_nodes, 10);
    let r = a.run(w.sim.now_ms()).unwrap();
    assert_eq!(r.archived_events, 20 * 8, "{r:?}");
    assert_eq!(r.segments.len(), 1);
    assert!(r.events_per_sec() > 0.0);

    // hot store: archived events gone, node_state untouched
    let reader = ArchiveReader::new(store.clone(), sink.clone());
    for (n, evs) in &by_node_before {
        let hot = store.events(0, &EventFilter { node_id: Some(n.clone()), ..Default::default() }).unwrap();
        assert!(hot.events.is_empty(), "{n} still has hot events");
        for e in evs {
            assert!(store.record(e.seq).unwrap().is_none());
            assert!(store.is_archived(e.seq).unwrap());
            assert_eq!(reader.get_event(e.id().unwrap()).unwrap().as_ref(), Some(e), "get_event read-through");
            assert_eq!(reader.record(e.seq).unwrap().as_ref(), Some(e));
        }
        assert_eq!(&reader.events_by_node(n, 0).unwrap(), evs, "events_by_node read-through");
        let page = reader.events(0, &EventFilter { node_id: Some(n.clone()), ..Default::default() }, ArchivedMode::Include).unwrap();
        assert_eq!(&page.events, evs);
    }
    assert_eq!(store.node_state_dump().unwrap(), node_state_before, "node_state is kept");

    // by-node reads, cold then cached: parquet reads only the node's rows and keeps the object;
    // jsonl decodes and caches the whole segment
    let (n, evs) = by_node_before.iter().next().unwrap();
    reader.clear_cache();
    let c0 = reader.cache_counters();
    assert_eq!(&reader.events_by_node(n, 0).unwrap(), evs);
    let c1 = reader.cache_counters();
    assert_eq!(&reader.events_by_node(n, 0).unwrap(), evs);
    let c2 = reader.cache_counters();
    let page = reader.events(evs[2].seq - 1, &EventFilter { node_id: Some(n.clone()), ..Default::default() }, ArchivedMode::Include).unwrap();
    assert_eq!(page.events, evs[2..].to_vec());
    if fmt.format() == "parquet" {
        assert_eq!((c1.fetches - c0.fetches, c1.node_reads - c0.node_reads, c1.loads - c0.loads), (1, 1, 0), "{c1:?}");
        assert_eq!((c2.fetches - c1.fetches, c2.object_hits - c1.object_hits), (0, 1), "{c2:?}");
    } else {
        assert_eq!((c1.fetches - c0.fetches, c1.loads - c0.loads, c1.node_reads), (1, 1, 0), "{c1:?}");
        assert_eq!((c2.fetches - c1.fetches, c2.hits - c1.hits), (0, 1), "{c2:?}");
    }
    for n in w.recent_closed.iter().chain(&w.open) {
        assert!(!store.events(0, &EventFilter { node_id: Some(n.clone()), ..Default::default() }).unwrap().events.is_empty());
    }

    // events(): Include gives the original log back (any page size); Skip is the hot store
    assert_eq!(all_events_include(&reader, 1000), before);
    assert_eq!(all_events_include(&reader, 7), before);
    let skip = reader.events(0, &EventFilter { limit: Some(1000), ..Default::default() }, ArchivedMode::Skip).unwrap();
    assert_eq!(skip.events.len(), before.len() - 160);
    assert!(skip.events.iter().all(|e| !store.is_archived(e.seq).unwrap()));
    let typed = reader.events(0, &EventFilter { types: vec!["claim.renewed".into()], limit: Some(1000), ..Default::default() }, ArchivedMode::Include).unwrap();
    assert_eq!(typed.events.len(), 25, "every closed node renewed once");

    // checks: the store's own verify sees a gap; the archive-aware ones pass
    assert!(store.verify().unwrap_err().contains("seq gap"));
    assert_eq!(verify_with_archive(&reader).unwrap(), head);
    assert_eq!(check_node_state_with_archive(&reader).unwrap(), Vec::<String>::new());

    // replay safety: an exact resend of an archived event appends nothing (its idem row is kept)
    let archived = &by_node_before[&w.old_closed[0]][0];
    let raw = serde_json::to_string(&archived.event).unwrap();
    let again = store.append(&raw).unwrap();
    assert!(!again.new, "an exact resend of an archived event appends nothing");
    assert_eq!(again.id, archived.id().unwrap());
    assert_eq!(store.head(), head);
    // the archived events are 40 days old, past the 30-day idem window, so their client
    // ids are free again; a different event reusing one meets the next rule (here: the node exists)
    assert!(sharedcontext::work::idem_expired(store.idem_retention_s(), Some(archived.received_at_ms / 1000), w.sim.now_ms() / 1000));
    let ev: sharedcontext::work::envelope::Event = serde_json::from_value(archived.event.clone()).unwrap();
    let other = w.sim.same_client_id(&ev, serde_json::json!({"kind": "issue", "title": "another"}));
    match store.append(&other) {
        Err(PortError::Reject(r)) => assert_eq!(r.reason, sharedcontext::work::verify::RejectReason::DuplicateNode, "{r:?}"),
        other => panic!("expected a duplicate_node reject, got {other:?}"),
    }
    assert_eq!(store.head(), head);

    // the manifest names its format; a second run finds nothing
    let rec = SegmentRecord::decode(&store.archived_segment_record(1).unwrap().unwrap()).unwrap();
    assert_eq!(rec.state, SegmentState::Done);
    let m: ArchiveManifest = serde_json::from_slice(&sink.get(&rec.manifest_key).unwrap().unwrap()).unwrap();
    assert_eq!((m.format.as_str(), m.format_version, m.count, m.verification.as_str()), (fmt.format(), fmt.format_version(), 160, "bip340"));
    assert_eq!((rec.format.as_str(), m.data_key.rsplit('.').next().unwrap()), (fmt.format(), fmt.extension()));
    assert_eq!(m.writer, fmt.writer_settings(), "the manifest repeats the pinned writer settings");
    check_object(fmt.as_ref(), &m, &sink.get(&m.data_key).unwrap().unwrap()).unwrap();
    assert_eq!(m.policy_hash, policy(5).policy_hash());
    assert_eq!(m.nodes.len(), 20);
    assert_eq!(m.seq_ranges.iter().map(|(a, b)| b - a + 1).sum::<u64>(), 160);
    assert_eq!(a.run(w.sim.now_ms()).unwrap().archived_events, 0);

    // reopen: O(meta) open (the head frame stays), reads still go through
    drop(a);
    drop(reader);
    let path = store.path().to_path_buf();
    drop(store);
    drop(w.store);
    let (store, rep) = FjallStore::open_with_report(w.sim.store_config(&path)).unwrap();
    assert!(!rep.node_state_rebuilt, "fast-path open after an archive");
    let store = Arc::new(store);
    let reader = ArchiveReader::new(store.clone(), sink);
    assert_eq!(all_events_include(&reader, 1000), before);
    assert_eq!(verify_with_archive(&reader).unwrap(), head);
    // appends keep working after the archive
    let mut sim = w.sim;
    let (_, v) = sim.open_script(1);
    append_all(&store, v);
    assert_eq!(verify_with_archive(&reader).unwrap(), head + 4);
}

#[test]
fn round_trip_local_dir() {
    for fmt in compiled_formats() {
        let tmp = tempfile::tempdir().unwrap();
        round_trip(Arc::new(LocalDirSink::new(tmp.path()).unwrap()), fmt);
    }
}

#[test]
fn round_trip_object_store() {
    for fmt in compiled_formats() {
        round_trip(Arc::new(ObjectStoreSink::new(Arc::new(object_store::memory::InMemory::new()), "tenant/archive").unwrap()), fmt);
    }
}

/// `(seq, frame, archived)` of every seq of the merged log.
type Frames = Vec<(u64, Vec<u8>, bool)>;

fn frames(reader: &ArchiveReader) -> Frames {
    let mut out = vec![];
    reader
        .for_each_frame(0, |seq, f, src| {
            out.push((seq, f.to_vec(), src != Source::Hot));
            Ok(true)
        })
        .unwrap();
    out
}

/// The same world archived once per format: every format gives the same frames, byte for byte.
#[test]
fn every_format_gives_identical_frames() {
    let mut seen: Vec<(String, Frames)> = vec![];
    for fmt in compiled_formats() {
        let w = world();
        let tmp = tempfile::tempdir().unwrap();
        let sink: Arc<dyn SegmentSink> = Arc::new(LocalDirSink::new(tmp.path()).unwrap());
        w.store.set_ship_checkpoint(w.store.head()).unwrap();
        let r = Archiver::new(w.store.clone(), sink.clone(), policy(5)).with_format(fmt.clone()).run(w.sim.now_ms()).unwrap();
        assert_eq!(r.archived_events, 160);
        let f = frames(&ArchiveReader::new(w.store.clone(), sink));
        assert_eq!(f.iter().filter(|(_, _, archived)| *archived).count(), 160);
        seen.push((fmt.format().to_string(), f));
    }
    for (name, f) in &seen[1..] {
        assert!(f == &seen[0].1, "{name} frames differ from {}", seen[0].0);
    }
}

/// Segments of different formats side by side in one archive (an archive written as jsonl, then
/// continued as parquet): the reader picks each segment's decoder from its record.
#[cfg(feature = "parquet")]
#[test]
fn jsonl_and_parquet_segments_in_one_archive() {
    let w = world();
    let tmp = tempfile::tempdir().unwrap();
    let sink: Arc<dyn SegmentSink> = Arc::new(LocalDirSink::new(tmp.path()).unwrap());
    let before = all_events(&w.store);
    let head = w.store.head();
    w.store.set_ship_checkpoint(head).unwrap();
    let mut p = policy(5);
    p.limits.max_events_per_run = 80;
    let r = Archiver::new(w.store.clone(), sink.clone(), p.clone()).with_format(Arc::new(JsonlFormat)).run(w.sim.now_ms()).unwrap();
    assert_eq!(r.archived_events, 80);
    let r = Archiver::new(w.store.clone(), sink.clone(), p).with_format(Arc::new(ParquetV1)).run(w.sim.now_ms()).unwrap();
    assert_eq!(r.archived_events, 80);
    let formats: Vec<String> = w.store.archived_segment_records().unwrap().iter().map(|(_, b)| SegmentRecord::decode(b).unwrap().format).collect();
    assert_eq!(formats, vec!["jsonl".to_string(), "parquet".to_string()]);
    let reader = ArchiveReader::new(w.store.clone(), sink);
    assert_eq!(all_events_include(&reader, 1000), before);
    assert_eq!(verify_with_archive(&reader).unwrap(), head);
    for n in &w.old_closed {
        assert_eq!(reader.events_by_node(n, 0).unwrap(), before.iter().filter(|e| e.node_id() == Some(n)).cloned().collect::<Vec<_>>());
    }
}

#[test]
fn eligibility_rules() {
    for fmt in compiled_formats() {
        eligibility(fmt);
    }
}

fn eligibility(fmt: Arc<dyn SegmentFormat>) {
    let tmp = tempfile::tempdir().unwrap();
    let mut sim = Sim::new("el");
    let store = Arc::new(FjallStore::open(sim.store_config(&tmp.path().join("db"))).unwrap());
    let mut raws = vec![sim.project_created()];
    // (a) a closed child of an open epic
    let (epic, ev) = sim.node_created("epic", None);
    raws.push(ev);
    let (child, ev) = sim.node_created("issue", Some(&epic));
    raws.push(ev);
    raws.push(sim.close(&child).1);
    // (b) a closed node that blocks an open one
    let (open_y, ev) = sim.node_created("issue", None);
    raws.push(ev);
    let (blocker, ev) = sim.node_created("issue", None);
    raws.push(ev);
    raws.push(sim.link(&blocker, "blocks", &open_y));
    raws.push(sim.close(&blocker).1);
    // (c) a closed node whose claim event an open node references by `e` tag
    let (w_node, ev) = sim.node_created("issue", None);
    raws.push(ev);
    let (claim_id, claim) = sim.claim(AGENTS[1], &w_node);
    raws.push(claim);
    raws.push(sim.renew(AGENTS[1], &w_node, &claim_id));
    raws.push(sim.release(AGENTS[1], &w_node));
    raws.push(sim.close(&w_node).1);
    let (z_node, ev) = sim.node_created("issue", None);
    raws.push(ev);
    raws.push(sim.note_ref(&z_node, &claim_id));
    // (d) a plain closed node (eligible) and (e) one closed long ago but noted recently
    let (plain, v) = sim.closed_script(4);
    raws.extend(v);
    let (noted, v) = sim.closed_script(1);
    raws.extend(v);
    append_all(&store, raws);
    sim.advance_days(31);
    append_all(&store, vec![sim.external_state(&noted)]);
    append_all(&store, sim.open_script(0).1);
    store.set_ship_checkpoint(store.head()).unwrap();

    let tmp_sink = tempfile::tempdir().unwrap();
    let sink: Arc<dyn SegmentSink> = Arc::new(LocalDirSink::new(tmp_sink.path()).unwrap());
    let mut a = Archiver::new(store.clone(), sink.clone(), policy(1)).with_format(fmt);
    let p = a.plan(sim.now_ms()).unwrap();
    assert_eq!(p.stats.kept_nodes.get("referenced_by_open"), Some(&1), "the blocker of an open node: {:?}", p.stats);
    assert_eq!(p.stats.kept_nodes.get("recent_activity"), Some(&1));
    assert_eq!(p.stats.eligible_nodes, 3, "child (an open epic does not pin it), w_node, plain");
    assert_eq!(p.stats.kept_by_e_tag, 1, "w_node's claim event stays: an open node references it");
    let r = a.run(sim.now_ms()).unwrap();
    let hot = |n: &str| sharedcontext::retention::reader::ArchiveReader::new(store.clone(), sink.clone()).node_seqs(n, 0).unwrap().into_iter().filter(|(_, s)| *s == Source::Hot).count();
    assert_eq!(r.archived_events, 2 + 4 + 9, "child, w_node minus its claim, all of plain");
    assert_eq!(hot(&w_node), 1);
    assert_eq!(hot(&plain), 0);
    assert_eq!(hot(&child), 0);
    assert_eq!(hot(&blocker), 3);
    assert_eq!(hot(&epic), 1, "epics are never closed");
    let reader = ArchiveReader::new(store.clone(), sink.clone());
    assert_eq!(reader.get_event(&claim_id).unwrap().unwrap().id(), Some(claim_id.as_str()), "the kept claim is still hot");
    assert_eq!(verify_with_archive(&reader).unwrap(), store.head());
    assert!(check_node_state_with_archive(&reader).unwrap().is_empty());

    // close the referencing nodes; once they are old too, everything closed goes
    let mut raws = vec![sim.close(&open_y).1, sim.close(&z_node).1];
    raws.extend(sim.open_script(0).1);
    append_all(&store, raws);
    sim.advance_days(31);
    append_all(&store, sim.open_script(0).1);
    store.set_ship_checkpoint(store.head()).unwrap();
    // keep the newest 2 events of every closed node
    a.policy.keep_last_events_per_node = 2;
    let r = a.run(sim.now_ms()).unwrap();
    assert!(r.archived_events > 0);
    // keep-last counts hot events: w_node's one hot event (its claim) stays
    assert_eq!(reader.node_seqs(&w_node, 0).unwrap().iter().filter(|(_, s)| *s == Source::Hot).count(), 1);
    for n in [&open_y, &blocker, &z_node, &noted] {
        let seqs = reader.node_seqs(n, 0).unwrap();
        let hot: Vec<u64> = seqs.iter().filter(|(_, s)| *s == Source::Hot).map(|(q, _)| *q).collect();
        let newest: Vec<u64> = seqs.iter().rev().take(2).map(|(q, _)| *q).rev().collect();
        assert_eq!(hot, newest, "{n}: only the newest two stay hot");
    }
    assert_eq!(verify_with_archive(&reader).unwrap(), store.head());
    assert!(check_node_state_with_archive(&reader).unwrap().is_empty());
    // max_seq caps a run
    a.policy.keep_last_events_per_node = 0;
    a.policy.watermark.max_seq = Some(3);
    let p = a.plan(sim.now_ms()).unwrap();
    assert!(p.seqs.iter().all(|s| *s <= 3) && p.watermark == 3);
}

#[test]
fn one_archiver_per_store_and_policy_validation() {
    for fmt in compiled_formats() {
        one_archiver(fmt);
    }
}

fn one_archiver(fmt: Arc<dyn SegmentFormat>) {
    let tmp = tempfile::tempdir().unwrap();
    let mut sim = Sim::new("busy");
    let store = Arc::new(FjallStore::open(sim.store_config(&tmp.path().join("db"))).unwrap());
    append_all(&store, vec![sim.project_created()]);
    let sink: Arc<dyn SegmentSink> = Arc::new(LocalDirSink::new(tmp.path().join("sink")).unwrap());
    let mut a = Archiver::new(store.clone(), sink, RetentionPolicy::default()).with_format(fmt.clone());
    a.policy.keep_open_nodes = false;
    assert!(matches!(a.run(0), Err(RetentionError::Policy(_))));
    a.policy.keep_open_nodes = true;
    // a segment must fit the format (parquet v1: one row group of at most 10 000 rows)
    a.policy.limits.max_events_per_segment = 10_001;
    assert_eq!(matches!(a.run(0), Err(RetentionError::Policy(_))), fmt.writer_settings().is_some());
    a.policy.limits.max_events_per_segment = 10_000;
    assert_eq!(a.recover().unwrap().next_segment, 1);
    assert_eq!(a.run(sim.now_ms()).unwrap().archived_events, 0);
}

#[test]
fn concurrent_reads_and_appends_during_archive() {
    for fmt in compiled_formats() {
        concurrent(fmt);
    }
}

fn concurrent(fmt: Arc<dyn SegmentFormat>) {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let tmp = tempfile::tempdir().unwrap();
    let mut sim = Sim::new("cc");
    let store = Arc::new(FjallStore::open(sim.store_config(&tmp.path().join("db"))).unwrap());
    let mut raws = vec![sim.project_created()];
    for _ in 0..200 {
        raws.extend(sim.closed_script(3).1);
    }
    append_all(&store, raws);
    sim.advance_days(40);
    append_all(&store, sim.open_script(2).1);
    let h0 = store.head();
    store.set_ship_checkpoint(h0).unwrap();
    let sink: Arc<dyn SegmentSink> = Arc::new(LocalDirSink::new(tmp.path().join("sink")).unwrap());
    let prefix_digest = move |reader: &ArchiveReader| {
        let mut h = Sha256::new();
        let mut next = 1u64;
        reader
            .for_each_frame(0, |seq, frame, _| {
                if seq > h0 {
                    return Ok(false);
                }
                assert_eq!(seq, next, "the merged stream has no gap and no repeat");
                next += 1;
                h.update(seq.to_be_bytes());
                h.update(frame);
                Ok(true)
            })
            .unwrap();
        assert_eq!(next, h0 + 1);
        hex::encode(h.finalize())
    };
    let want = prefix_digest(&ArchiveReader::new(store.clone(), sink.clone()));
    let done = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicU64::new(0));
    let reader_t = {
        let (store, sink, done, reads, want) = (store.clone(), sink.clone(), done.clone(), reads.clone(), want.clone());
        std::thread::spawn(move || {
            let reader = ArchiveReader::new(store, sink);
            while !done.load(Ordering::SeqCst) {
                assert_eq!(prefix_digest(&reader), want);
                reads.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    let appender_t = {
        let (store, done) = (store.clone(), done.clone());
        let mut ap = Sim::new("ap");
        ap.set_ms(sim.now_ms());
        std::thread::spawn(move || {
            let mut n = 0;
            while !done.load(Ordering::SeqCst) {
                append_all(&store, ap.open_script(1).1);
                n += 4;
            }
            n
        })
    };
    let mut p = policy(5);
    p.watermark.max_seq = Some(h0);
    p.limits.max_events_per_segment = 50;
    let r = Archiver::new(store.clone(), sink.clone(), p).with_format(fmt).run(sim.now_ms()).unwrap();
    done.store(true, Ordering::SeqCst);
    reader_t.join().unwrap();
    let appended = appender_t.join().unwrap();
    assert_eq!(r.archived_events, 200 * 8);
    assert_eq!(r.segments.len(), 32);
    assert!(reads.load(Ordering::SeqCst) >= 1);
    let reader = ArchiveReader::new(store.clone(), sink);
    assert_eq!(prefix_digest(&reader), want);
    assert_eq!(verify_with_archive(&reader).unwrap(), h0 + appended);
    assert!(check_node_state_with_archive(&reader).unwrap().is_empty());
}

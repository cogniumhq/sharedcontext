//! Retention bench: build an N-event log (half of it closed nodes older than the window), archive
//! it once per compiled format (each into its own fresh store), and print one markdown table that
//! compares them: segment bytes per event, archive throughput, full-segment read, by-node lookups
//! (cold and cached; for `parquet` also the pruned read against the column filter), hot size after
//! the archive, read-through latency, merged scans and replay.
//!
//! `cargo run --release -p sharedcontext --example retention_bench -- [events] [dir]`
//! (default 100000 events, a temporary directory).

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use sharedcontext::retention::testkit::{append_all, Sim};
use sharedcontext::retention::*;
use sharedcontext::store::{EventFilter, FjallStore};

fn mib(b: u64) -> String {
    format!("{:.2} MiB", b as f64 / (1024.0 * 1024.0))
}

fn pct(v: &mut [f64], p: usize) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[(v.len() * p / 100).min(v.len() - 1)]
}

/// `p50 …, p99 …` of microsecond samples, in ms or µs.
fn lat(v: &mut [f64]) -> String {
    let (a, b) = (pct(v, 50), pct(v, 99));
    if a >= 1000.0 {
        format!("p50 {:.2} ms, p99 {:.2} ms", a / 1000.0, b / 1000.0)
    } else {
        format!("p50 {a:.0} µs, p99 {b:.0} µs")
    }
}

fn time_us<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let t = Instant::now();
    let r = f();
    (r, t.elapsed().as_secs_f64() * 1e6)
}

/// One format's run: `(measure, value)` rows, in the same order for every format.
fn bench(fmt: Arc<dyn SegmentFormat>, n: usize, dir: &Path) -> Vec<(&'static str, String)> {
    let mut rows: Vec<(&'static str, String)> = vec![];
    let nodes = n / 20;
    let mut sim = Sim::new("bn");
    let store = Arc::new(FjallStore::open(sim.store_config(&dir.join("db"))).unwrap());
    let t = Instant::now();
    let mut closed = vec![];
    let mut raws = vec![sim.project_created()];
    for _ in 0..nodes {
        let (id, v) = sim.closed_script(5);
        closed.push(id);
        raws.extend(v);
        if raws.len() >= 20_000 {
            append_all(&store, std::mem::take(&mut raws));
        }
    }
    append_all(&store, std::mem::take(&mut raws));
    sim.advance_days(40);
    for _ in 0..nodes {
        raws.extend(sim.open_script(7).1);
        if raws.len() >= 20_000 {
            append_all(&store, std::mem::take(&mut raws));
        }
    }
    append_all(&store, raws);
    let load = t.elapsed();
    let head = store.head();
    store.set_ship_checkpoint(head).unwrap();
    store.compact_hot().unwrap();
    let before = store.hot_size().unwrap();

    let sink: Arc<dyn SegmentSink> = Arc::new(LocalDirSink::new(dir.join("sink")).unwrap());
    let mut policy = RetentionPolicy::default();
    policy.watermark.min_hot_tail = (n as u64 / 10).clamp(1, 10_000);
    let report = Archiver::new(store.clone(), sink.clone(), policy).with_format(fmt.clone()).run(sim.now_ms()).unwrap();
    let t = Instant::now();
    store.compact_hot().unwrap();
    let compact = t.elapsed();
    let after = store.hot_size().unwrap();
    let object_bytes: u64 = report.segments.iter().map(|s| s.object_bytes).sum();
    let seg_sum = |f: &dyn Fn(&SegmentReport) -> f64| report.segments.iter().map(f).sum::<f64>();

    rows.push(("log", format!("{head} events: {nodes} closed nodes × 10 older than the window, {nodes} open × 10; loaded in {:.1} s", load.as_secs_f64())));
    rows.push(("archived", format!("{} events in {} segments", report.archived_events, report.segments.len())));
    rows.push(("segment bytes", format!("{} of frames → {} of {}", mib(report.frame_bytes), mib(object_bytes), fmt.format())));
    rows.push(("**bytes per archived event**", format!("**{:.0} B** (frames {:.0} B)", object_bytes as f64 / report.archived_events as f64, report.frame_bytes as f64 / report.archived_events as f64)));
    rows.push(("**archive throughput**", format!("**{:.0} events/s**: {:.2} s = plan {:.2}, write {:.2}, verify (BIP-340 incl.) {:.2}, tombstone {:.2}", report.events_per_sec(), report.elapsed.as_secs_f64(), report.plan_time.as_secs_f64(), seg_sum(&|s| s.write.as_secs_f64()), seg_sum(&|s| s.verify.as_secs_f64()), seg_sum(&|s| s.tombstone.as_secs_f64()))));
    rows.push(("**hot log + indexes after the archive** (compacted)", format!("**{} → {}** (events {} → {}, event_by_id {} → {})", mib(before.log_and_indexes()), mib(after.log_and_indexes()), mib(before.events), mib(after.events), mib(before.event_by_id), mib(after.event_by_id))));
    rows.push(("database tables, journal excluded", format!("{} → {} (major compaction {:.2} s); idem {}, archive index {}, node_state {}", mib(before.total - before.journal), mib(after.total - after.journal), compact.as_secs_f64(), mib(after.idem), mib(after.archived), mib(after.node_state))));

    let records: Vec<SegmentRecord> = store.archived_segment_records().unwrap().iter().map(|(_, b)| SegmentRecord::decode(b).unwrap()).collect();
    let reader = ArchiveReader::new(store.clone(), sink.clone());

    // full-segment read: fetch + digest + format check + decode of one whole segment, cold
    let mut seg_read = vec![];
    for _ in 0..3 {
        for r in &records {
            reader.clear_cache();
            let (s, us) = time_us(|| reader.segment(r.segment_no).unwrap());
            assert_eq!(s.len() as u64, r.count);
            seg_read.push(us);
        }
    }
    let mut decode_only: Vec<f64> = records.iter().map(|r| {
        let data = sink.get(&r.data_key).unwrap().unwrap();
        time_us(|| fmt.decode(&data).unwrap()).1
    }).collect();
    rows.push(("**full-segment read**, cold: fetch + digest + check + decode (10 000 events)", format!("**{}**", lat(&mut seg_read))));
    rows.push(("decode only, in memory (10 000 events)", lat(&mut decode_only)));

    // by-node lookups through the reader (10 archived events per node, one segment each)
    let sample: Vec<String> = closed.iter().step_by((closed.len() / 200).max(1)).take(200).cloned().collect();
    let (mut node_cold, mut node_cached) = (vec![], vec![]);
    for node in &sample {
        reader.clear_cache();
        let (e, us) = time_us(|| reader.events_by_node(node, 0).unwrap());
        assert_eq!(e.len(), 10);
        node_cold.push(us);
        let (e, us) = time_us(|| reader.events_by_node(node, 0).unwrap());
        assert_eq!(e.len(), 10);
        node_cached.push(us);
    }
    let c = reader.cache_counters();
    let how = if c.node_reads > 0 { "selective read; the cached object skips the fetch and the digest" } else { "whole segment decoded and cached" };
    rows.push(("**by-node lookup, cold** (nothing cached)", format!("**{}**", lat(&mut node_cold))));
    rows.push(("**by-node lookup, cached** (same node again)", format!("**{}** ({how})", lat(&mut node_cached))));

    // by-node read of one segment in memory: decode everything and filter (any format); for
    // parquet also the column filter and the pruned read (statistics + page index)
    let m: ArchiveManifest = serde_json::from_slice(&sink.get(&records[0].manifest_key).unwrap().unwrap()).unwrap();
    let seg_nodes: Vec<&String> = m.nodes.iter().step_by((m.nodes.len() / 50).max(1)).take(50).collect();
    let seg_bytes = bytes::Bytes::from(sink.get(&records[0].data_key).unwrap().unwrap());
    let mut full_filter: Vec<f64> = seg_nodes.iter().map(|node| time_us(|| fmt.decode(&seg_bytes).unwrap().into_iter().filter(|r| r.event.node_id() == Some(node.as_str())).count()).1).collect();
    rows.push(("by-node read of one segment in memory: decode all + filter", lat(&mut full_filter)));
    #[allow(unused_mut)]
    let (mut colf, mut pruned) = ("n/a".to_string(), "n/a".to_string());
    #[cfg(feature = "parquet")]
    if fmt.format() == "parquet" {
        let run = |how: NodeRead| {
            let mut v = vec![];
            let mut pages = (0usize, 0usize);
            for node in &seg_nodes {
                let ((rs, st), us) = time_us(|| ParquetV1.read_node(&seg_bytes, node, how).unwrap());
                assert_eq!(rs.len(), 10);
                pages = (pages.0 + st.node_pages_selected, pages.1 + st.node_pages);
                v.push(us);
            }
            (lat(&mut v), pages)
        };
        let (c, _) = run(NodeRead::ColumnFilter);
        colf = format!("{c} (whole `node` column decoded)");
        let (p, (sel, all)) = run(NodeRead::Pruned);
        pruned = format!("{p} ({:.1} of {:.0} `node` pages selected)", sel as f64 / seg_nodes.len() as f64, all as f64 / seg_nodes.len() as f64);
    }
    rows.push(("… parquet column filter (no statistics, no page index)", colf));
    rows.push(("… parquet pruned (row-group statistics + page index)", pruned));

    // read-through by id, as before
    let ids: Vec<String> = sample.iter().map(|node| reader.events_by_node(node, 0).unwrap()[2].id().unwrap().to_string()).collect();
    let mut cold: Vec<f64> = ids.iter().map(|id| {
        reader.clear_cache();
        time_us(|| reader.get_event(id).unwrap().unwrap()).1
    }).collect();
    let reader = reader.with_cache_segments(64);
    for id in &ids {
        reader.get_event(id).unwrap().unwrap();
    }
    let mut warm: Vec<f64> = ids.iter().map(|id| time_us(|| reader.get_event(id).unwrap().unwrap()).1).collect();
    let mut by_node_warm: Vec<f64> = sample.iter().map(|node| time_us(|| assert_eq!(reader.events_by_node(node, 0).unwrap().len(), 10)).1).collect();
    let hot_page = reader.events(head - 100, &EventFilter::default(), ArchivedMode::Skip).unwrap();
    let mut hot: Vec<f64> = hot_page.events.iter().map(|e| time_us(|| reader.get_event(e.id().unwrap()).unwrap().unwrap()).1).collect();
    rows.push(("get_event archived, cold (whole segment fetched + decoded)", lat(&mut cold)));
    rows.push(("get_event archived, warm (segment cached)", lat(&mut warm)));
    rows.push(("by-node lookup, decoded segment cached", lat(&mut by_node_warm)));
    rows.push(("get_event hot", lat(&mut hot)));
    let scan = |mode: ArchivedMode| {
        let t = Instant::now();
        let (mut after_seq, mut count) = (0u64, 0usize);
        loop {
            let p = reader.events(after_seq, &EventFilter { limit: Some(1000), ..Default::default() }, mode).unwrap();
            count += p.events.len();
            if p.next_after_seq >= p.head_seq || p.next_after_seq == after_seq {
                break;
            }
            after_seq = p.next_after_seq;
        }
        (count, t.elapsed().as_secs_f64())
    };
    let (n_inc, s_inc) = scan(ArchivedMode::Include);
    rows.push(("events() full scan, Include", format!("{n_inc} events in {s_inc:.2} s ({:.0} ev/s)", n_inc as f64 / s_inc)));
    let t = Instant::now();
    let snapshot = snapshot_with_archive(&reader).unwrap();
    let replay = t.elapsed().as_secs_f64();
    assert!(!snapshot.is_empty());
    assert_eq!(verify_with_archive(&reader).unwrap(), head);
    rows.push(("full replay (segments + hot → fold-only snapshot)", format!("{head} events in {replay:.2} s ({:.0} ev/s)", head as f64 / replay)));
    rows
}

fn main() {
    let n: usize = std::env::args().nth(1).map(|s| s.parse().expect("events")).unwrap_or(100_000);
    let tmp = tempfile::tempdir().unwrap();
    let base = std::env::args().nth(2).map(std::path::PathBuf::from).unwrap_or_else(|| tmp.path().to_path_buf());
    let formats = compiled_formats();
    let mut runs = vec![];
    for fmt in &formats {
        let dir = base.join(fmt.format());
        runs.push(bench(fmt.clone(), n, &dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
    println!("| measure | {} |", formats.iter().map(|f| format!("{} v{}", f.format(), f.format_version())).collect::<Vec<_>>().join(" | "));
    println!("|---|{}", "---|".repeat(formats.len()));
    for i in 0..runs[0].len() {
        println!("| {} | {} |", runs[0][i].0, runs.iter().map(|r| r[i].1.clone()).collect::<Vec<_>>().join(" | "));
    }
}

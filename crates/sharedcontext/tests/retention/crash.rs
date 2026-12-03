//! Crash safety: a run that stops after any step of any segment, re-run after a restart, ends in
//! exactly the state of a clean run (same archived seqs, same segments byte for byte, no orphan
//! objects, all checks green).
//!
//! - `injected_failure_between_every_step`: the run returns an error after the step; the store is
//!   closed and reopened (process restart), then the archive is re-run.
//! - `abort_between_every_step`: a child process runs the archive and calls `abort()` right after
//!   the step (no destructor runs, fjall is not closed: a real crash); the parent reopens the
//!   store and re-runs.
//!
//! Both run once per compiled format (`jsonl` v1, and `parquet` v1 with the feature); comparing
//! segment digests with the reference run also proves each format writes reproducible bytes.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sharedcontext::retention::testkit::{append_all, Sim};
use sharedcontext::retention::*;
use sharedcontext::store::FjallStore;

const STEPS: [FailPoint; 4] = [FailPoint::AfterSegment, FailPoint::AfterManifest, FailPoint::AfterVerify, FailPoint::AfterTombstone];

fn policy() -> RetentionPolicy {
    let mut p = RetentionPolicy::default();
    p.watermark.min_hot_tail = 5;
    p.limits.max_events_per_segment = 100;
    p
}

/// 30 nodes closed at T0 (240 events → segments of 100, 100, 40), open work 40 days later,
/// shipped up to the head. Deterministic: the same bytes in every directory.
fn build(dir: &Path) -> Sim {
    let mut sim = Sim::new("cr");
    let store = FjallStore::open(sim.store_config(dir)).unwrap();
    let mut raws = vec![sim.project_created()];
    for i in 0..36 {
        if i % 6 == 5 {
            raws.extend(sim.open_script(2).1);
        } else {
            raws.extend(sim.closed_script(3).1);
        }
    }
    append_all(&store, raws);
    sim.advance_days(40);
    for _ in 0..3 {
        raws = sim.open_script(1).1;
        append_all(&store, raws);
    }
    store.set_ship_checkpoint(store.head()).unwrap();
    store.close();
    sim
}

fn archiver(store: &Arc<FjallStore>, sink_dir: &Path, fmt: &Arc<dyn SegmentFormat>) -> Archiver {
    Archiver::new(store.clone(), Arc::new(LocalDirSink::new(sink_dir).unwrap()), policy()).with_format(fmt.clone())
}

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    archived: BTreeSet<u64>,
    segments: Vec<(u64, SegmentState, u64, String)>,
    sink_keys: Vec<String>,
}

fn outcome(store: &Arc<FjallStore>, sink_dir: &Path) -> Outcome {
    let mut archived = BTreeSet::new();
    for r in store.archived_runs(0, usize::MAX).unwrap() {
        archived.extend(r.first..=r.last);
    }
    let segments = store.archived_segment_records().unwrap().into_iter().map(|(no, b)| {
        let r = SegmentRecord::decode(&b).unwrap();
        (no, r.state, r.count, r.sha256)
    }).collect();
    let sink = LocalDirSink::new(sink_dir).unwrap();
    let reader = ArchiveReader::new(store.clone(), Arc::new(sink));
    assert_eq!(verify_with_archive(&reader).unwrap(), store.head());
    assert!(check_node_state_with_archive(&reader).unwrap().is_empty());
    Outcome { archived, segments, sink_keys: LocalDirSink::new(sink_dir).unwrap().list().unwrap() }
}

fn reference(tmp: &Path, fmt: &Arc<dyn SegmentFormat>) -> (Outcome, u64) {
    let db = tmp.join(format!("ref-db-{}", fmt.format()));
    let sink = tmp.join(format!("ref-sink-{}", fmt.format()));
    let sim = build(&db);
    let store = Arc::new(FjallStore::open(sim.store_config(&db)).unwrap());
    let r = archiver(&store, &sink, fmt).run(sim.now_ms()).unwrap();
    assert_eq!(r.archived_events, 240);
    assert_eq!(r.segments.iter().map(|s| s.count).collect::<Vec<_>>(), vec![100, 100, 40]);
    let out = outcome(&store, &sink);
    assert!(out.sink_keys.iter().all(|k| k.ends_with(".manifest.json") || k.ends_with(&format!(".{}", fmt.extension()))), "{:?}", out.sink_keys);
    (out, sim.now_ms())
}

/// After the crash: what recovery must report, then the converged outcome.
fn rerun_and_check(db: &Path, sink: &Path, sim: &Sim, fmt: &Arc<dyn SegmentFormat>, step: FailPoint, seg: u64, want: &Outcome) {
    let store = Arc::new(FjallStore::open(sim.store_config(db)).unwrap());
    let a = archiver(&store, sink, fmt);
    let rec = a.recover().unwrap();
    match step {
        FailPoint::AfterTombstone => {
            assert_eq!(rec.finished, vec![seg], "{step:?}/{seg}: the tombstoned segment is finished");
            assert!(rec.orphans_deleted.is_empty());
        }
        _ => {
            assert!(rec.finished.is_empty());
            assert!(rec.orphans_deleted.iter().all(|k| k.starts_with(&format!("arc-{seg:010}."))), "{rec:?}");
            assert!(!rec.orphans_deleted.is_empty(), "{step:?}/{seg}: the uncommitted objects are removed");
        }
    }
    assert_eq!(rec.next_segment, if step == FailPoint::AfterTombstone { seg + 1 } else { seg });
    let r = a.run(sim.now_ms()).unwrap();
    let committed_before = if step == FailPoint::AfterTombstone { seg } else { seg - 1 };
    assert_eq!(r.segments.first().map(|s| s.segment_no), if committed_before < 3 { Some(committed_before + 1) } else { None }, "numbers continue without a hole");
    assert_eq!(&outcome(&store, sink), want, "{} {step:?} on segment {seg}", fmt.format());
    assert_eq!(a.run(sim.now_ms()).unwrap().archived_events, 0, "a further run has nothing to do");
}

#[test]
fn injected_failure_between_every_step() {
    for fmt in compiled_formats() {
        injected(&fmt);
    }
}

fn injected(fmt: &Arc<dyn SegmentFormat>) {
    let tmp = tempfile::tempdir().unwrap();
    let (want, _) = reference(tmp.path(), fmt);
    assert_eq!(want.segments.len(), 3);
    assert_eq!(want.sink_keys.len(), 6);
    for step in STEPS {
        for seg in [1u64, 3] {
            let db = tmp.path().join(format!("db-{step:?}-{seg}"));
            let sink = tmp.path().join(format!("sink-{step:?}-{seg}"));
            let sim = build(&db);
            {
                let store = Arc::new(FjallStore::open(sim.store_config(&db)).unwrap());
                let mut a = archiver(&store, &sink, fmt);
                a.fail_at = Some((step, seg));
                match a.run(sim.now_ms()) {
                    Err(RetentionError::Injected(s)) => assert_eq!(s, step),
                    other => panic!("expected the injected failure, got {other:?}"),
                }
                let st = store.archived_segment_record(seg).unwrap().map(|b| SegmentRecord::decode(&b).unwrap().state);
                assert_eq!(st, (step == FailPoint::AfterTombstone).then_some(SegmentState::Tombstoned));
            }
            rerun_and_check(&db, &sink, &sim, fmt, step, seg, &want);
        }
    }
}

const CHILD_ENV: &str = "WG_RETENTION_CRASH_CHILD";

/// The child half of `abort_between_every_step` (does nothing unless the parent spawned it).
#[test]
fn crash_child() {
    let Ok(spec) = std::env::var(CHILD_ENV) else { return };
    let parts: Vec<&str> = spec.split('|').collect();
    let (db, sink, step, seg, now): (PathBuf, PathBuf, usize, u64, u64) = (parts[0].into(), parts[1].into(), parts[2].parse().unwrap(), parts[3].parse().unwrap(), parts[4].parse().unwrap());
    let fmt = Formats::default().get(parts[5], parts[6].parse().unwrap()).expect("a compiled format").clone();
    let sim = Sim::new("cr");
    let store = Arc::new(FjallStore::open(sim.store_config(&db)).unwrap());
    let mut a = archiver(&store, &sink, &fmt);
    a.fail_at = Some((STEPS[step], seg));
    let r = a.run(now);
    assert!(matches!(r, Err(RetentionError::Injected(_))), "{r:?}");
    // a crash right after the step: no destructor, no fjall close, no flush
    std::process::abort();
}

#[test]
fn abort_between_every_step() {
    for fmt in compiled_formats() {
        abort(&fmt);
    }
}

fn abort(fmt: &Arc<dyn SegmentFormat>) {
    let tmp = tempfile::tempdir().unwrap();
    let (want, now) = reference(tmp.path(), fmt);
    let exe = std::env::current_exe().unwrap();
    for (i, step) in STEPS.iter().enumerate() {
        let seg = 2u64;
        let db = tmp.path().join(format!("db-abort-{i}"));
        let sink = tmp.path().join(format!("sink-abort-{i}"));
        let sim = build(&db);
        assert_eq!(sim.now_ms(), now);
        let status = std::process::Command::new(&exe)
            .args(["--exact", "crash_child", "--test-threads", "1", "--nocapture"])
            .env(CHILD_ENV, format!("{}|{}|{i}|{seg}|{now}|{}|{}", db.display(), sink.display(), fmt.format(), fmt.format_version()))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success(), "{step:?}: the child must die in abort()");
        rerun_and_check(&db, &sink, &sim, fmt, *step, seg, &want);
    }
}

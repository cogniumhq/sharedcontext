//! The store's own integrity checks over the whole log. `FjallStore::verify_with` and
//! `FjallStore::check_node_state_with` read the archived seqs back through an `ArchivedFrames`
//! source (the one open's rebuild takes) and agree with this crate's `verify_with_archive` /
//! `check_node_state_with_archive`. Without a source both fail at the first archived seq and name
//! the segment. A source that serves wrong frames is caught. Every passing case runs once per
//! compiled format.

use std::sync::Arc;
use sharedcontext::retention::testkit::{append_all, Sim};
use sharedcontext::retention::*;
use sharedcontext::store::{ArchivedFrames, FjallStore, StoreError};

struct Archived {
    _tmp: tempfile::TempDir,
    sim: Sim,
    store: Arc<FjallStore>,
    sink: Arc<dyn SegmentSink>,
    head: u64,
}

/// 12 nodes closed at T0 and 3 open; 40 days later 3 more closed and 3 open; the old closed
/// nodes archived into one segment of `fmt`.
fn archived(fmt: Arc<dyn SegmentFormat>) -> Archived {
    let tmp = tempfile::tempdir().unwrap();
    let mut sim = Sim::new("sc");
    let store = Arc::new(FjallStore::open(sim.store_config(&tmp.path().join("db"))).unwrap());
    let mut raws = vec![sim.project_created()];
    for i in 0..15 {
        if i % 5 == 4 {
            raws.extend(sim.open_script(2).1);
        } else {
            raws.extend(sim.closed_script(3).1);
        }
    }
    append_all(&store, raws);
    sim.advance_days(40);
    let mut raws = vec![];
    for _ in 0..3 {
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
    assert!(r.archived_events > 0 && r.segments.len() == 1, "{r:?}");
    Archived { _tmp: tmp, sim, store, sink, head }
}

#[test]
fn store_checks_read_archived_seqs_through_the_source() {
    for fmt in compiled_formats() {
        let mut w = archived(fmt.clone());
        let f = fmt.format();
        let source = Arc::new(SegmentFrames::new(w.sink.clone()));

        // the store's checks over the merged log agree with this crate's
        assert_eq!(w.store.verify_with(source.as_ref()).unwrap(), w.head, "{f}");
        assert_eq!(w.store.check_node_state_with(source.clone()).unwrap(), Vec::<String>::new(), "{f}");
        let reader = ArchiveReader::new(w.store.clone(), w.sink.clone());
        assert_eq!(verify_with_archive(&reader).unwrap(), w.head, "{f}");
        assert!(check_node_state_with_archive(&reader).unwrap().is_empty(), "{f}");

        // without a source: both stop at the first archived seq and say where it lives
        let run = w.store.archived_runs(1, 1).unwrap()[0];
        let e = w.store.verify().unwrap_err();
        assert!(e.contains("seq gap") && e.contains(&format!("archived in segment {}", run.segment)), "{f}: {e}");
        let e = w.store.check_node_state().unwrap_err().to_string();
        assert!(e.contains("seq gap") && e.contains(&format!("archived in segment {}", run.segment)), "{f}: {e}");

        // writes after the archive are covered too
        append_all(&w.store, w.sim.open_script(2).1);
        let head = w.store.head();
        assert!(head > w.head);
        assert_eq!(w.store.verify_with(source.as_ref()).unwrap(), head, "{f}");
        assert!(w.store.check_node_state_with(source).unwrap().is_empty(), "{f}");
        drop(reader);
        assert!(w.store.close());
    }
}

/// A source that alters what the sink serves.
struct Tamper {
    inner: SegmentFrames,
    how: How,
}

enum How {
    /// drop the frame at this seq
    Drop(u64),
    /// flip one byte in the frame at this seq
    Flip(u64),
    /// replace the frame at the first seq with the frame at the second (a valid event, wrong place)
    Swap(u64, u64),
}

impl ArchivedFrames for Tamper {
    fn segment_frames(&self, segment: u64, record: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        let mut frames = self.inner.segment_frames(segment, record)?;
        match self.how {
            How::Drop(s) => frames.retain(|(x, _)| *x != s),
            How::Flip(s) => {
                let f = &mut frames.iter_mut().find(|(x, _)| *x == s).unwrap().1;
                let at = f.len() / 2;
                f[at] ^= 0x01;
            }
            How::Swap(a, b) => {
                let fb = frames.iter().find(|(x, _)| *x == b).unwrap().1.clone();
                frames.iter_mut().find(|(x, _)| *x == a).unwrap().1 = fb;
            }
        }
        Ok(frames)
    }
}

#[test]
fn store_checks_refuse_a_source_that_serves_wrong_frames() {
    let fmt = compiled_formats().into_iter().next().unwrap();
    let w = archived(fmt);
    let runs = w.store.archived_runs(1, 1000).unwrap();
    let first = runs[0].first;
    let last = runs.last().unwrap().last;
    assert!(last > first, "the segment holds more than one seq");
    let src = |how| Tamper { inner: SegmentFrames::new(w.sink.clone()), how };

    // a frame the index puts in the segment is missing
    let e = w.store.verify_with(&src(How::Drop(first))).unwrap_err();
    assert!(e.contains(&format!("lacks seq {first}")), "{e}");
    let e = w.store.check_node_state_with(Arc::new(src(How::Drop(first)))).unwrap_err().to_string();
    assert!(e.contains(&format!("lacks seq {first}")), "{e}");

    // a corrupted frame: it no longer decodes or its id no longer recomputes
    assert!(w.store.verify_with(&src(How::Flip(first))).is_err());
    assert!(w.store.check_node_state_with(Arc::new(src(How::Flip(first)))).is_err());

    // a valid event served at the wrong seq: the archive's id index does not point there
    let e = w.store.verify_with(&src(How::Swap(first, last))).unwrap_err();
    assert!(e.contains(&format!("seq {first}")), "{e}");

    // the honest source still passes
    assert_eq!(w.store.verify_with(&SegmentFrames::new(w.sink.clone())).unwrap(), w.head);
    assert!(w.store.close());
}

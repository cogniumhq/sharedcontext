//! The archive run: recover → plan → per segment (write data → write manifest → verify by
//! reading back → tombstone batch → mark done).
//!
//! Crash safety (every step is idempotent; a re-run after a crash anywhere converges):
//!
//! | crash after | on disk | the next run |
//! |---|---|---|
//! | data object written | data object, no manifest, no `m` row | `recover` deletes objects numbered ≥ the next free segment number (never committed), re-plans, rewrites under the same number |
//! | manifest written | data + manifest, no `m` row | same |
//! | verified | same | same |
//! | tombstone batch committed | `m` row `tombstoned`, events gone from the hot keyspaces | `recover` re-checks the object's digest and marks it `done`; the plan no longer sees those events |
//! | marked done | finished | nothing to do for that segment |
//!
//! The tombstone batch is the commit point: one fjall batch (`SyncAll`) removes the events and
//! writes the `m` row together, so "some events tombstoned without a segment record" cannot
//! happen. Segment numbers are allocated as `max(m) + 1`, so an uncommitted number is always
//! reused and an orphan object can never shadow a committed one.

use crate::retention::format::{check_object, ArchivedRecord, SegmentFormat, SegmentInfo};
use crate::retention::manifest::{data_key, manifest_key, ranges, segment_id, segment_no_of_key, ArchiveManifest, SegmentRecord, SegmentState, MANIFEST_VERSION};
use crate::retention::select::{plan, ArchivePlan, PlanStats};
use crate::retention::sink::SegmentSink;
use crate::retention::{RetentionError, RetentionPolicy};
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use crate::work::verify::{StaticVerifier, Verifier};
use crate::store::record::seq_key;
use crate::store::{FjallStore, TombstoneBatch};

/// How every event is checked after the read-back, before its tombstone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyMode {
    /// BIP-340 signature + envelope shape (`StaticVerifier`), id recomputed. Production.
    Signatures,
    /// Id recomputed only (stores whose frames carry placeholder signatures: tests).
    IdOnly,
}

impl VerifyMode {
    pub fn label(&self) -> &'static str {
        match self {
            VerifyMode::Signatures => "bip340",
            VerifyMode::IdOnly => "id_only",
        }
    }
}

/// Test hook: make a run fail right after a step of a given segment, as a crash there would.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailPoint {
    AfterSegment,
    AfterManifest,
    AfterVerify,
    AfterTombstone,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Segments found `tombstoned` and marked `done`.
    pub finished: Vec<u64>,
    /// Sink objects of segments that were never committed, deleted.
    pub orphans_deleted: Vec<String>,
    /// The next free segment number.
    pub next_segment: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SegmentReport {
    pub segment_no: u64,
    pub count: u64,
    /// Sum of the archived frames' sizes in the hot store.
    pub frame_bytes: u64,
    /// Size of the data object.
    pub object_bytes: u64,
    pub sha256: String,
    pub write: Duration,
    pub verify: Duration,
    pub tombstone: Duration,
}

#[derive(Clone, Debug, Default)]
pub struct ArchiveReport {
    pub recovery: Recovery,
    pub plan: PlanStats,
    pub watermark: u64,
    pub segments: Vec<SegmentReport>,
    pub archived_events: u64,
    pub frame_bytes: u64,
    pub plan_time: Duration,
    pub elapsed: Duration,
}

impl ArchiveReport {
    /// Archived events per second over the whole run (plan included).
    pub fn events_per_sec(&self) -> f64 {
        let s = self.elapsed.as_secs_f64();
        if s > 0.0 {
            self.archived_events as f64 / s
        } else {
            0.0
        }
    }
}

static RUNNING: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// One archiver per store directory in this process.
struct RunGuard(PathBuf);

impl RunGuard {
    fn acquire(path: &std::path::Path) -> Result<RunGuard, RetentionError> {
        let p = path.to_path_buf();
        let mut r = RUNNING.lock().unwrap();
        if !r.insert(p.clone()) {
            return Err(RetentionError::Busy(format!("an archive run is already active on {}", p.display())));
        }
        Ok(RunGuard(p))
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.lock().unwrap().remove(&self.0);
    }
}

/// Runs archives of one store into one sink (one sink root/prefix per store).
pub struct Archiver {
    pub store: Arc<FjallStore>,
    pub sink: Arc<dyn SegmentSink>,
    pub format: Arc<dyn SegmentFormat>,
    pub policy: RetentionPolicy,
    pub verify: VerifyMode,
    /// Test hook: fail right after `(step, segment number)` (see [`FailPoint`]); `None` in production.
    pub fail_at: Option<(FailPoint, u64)>,
}

impl Archiver {
    /// The default format (`parquet` v1 with the `parquet` feature, else `jsonl` v1), signature
    /// verification, the given policy.
    pub fn new(store: Arc<FjallStore>, sink: Arc<dyn SegmentSink>, policy: RetentionPolicy) -> Archiver {
        Archiver { store, sink, format: crate::retention::format::default_format(), policy, verify: VerifyMode::Signatures, fail_at: None }
    }

    /// The same archiver writing `format`.
    pub fn with_format(mut self, format: Arc<dyn SegmentFormat>) -> Archiver {
        self.format = format;
        self
    }

    fn fail(&self, at: FailPoint, segment: u64) -> Result<(), RetentionError> {
        if self.fail_at == Some((at, segment)) {
            return Err(RetentionError::Injected(at));
        }
        Ok(())
    }

    /// Dry run: what a run at `now_ms` would take.
    pub fn plan(&self, now_ms: u64) -> Result<ArchivePlan, RetentionError> {
        plan(&self.store, &self.policy, now_ms)
    }

    /// Finish what a crashed run left (see the module table). Runs at the start of every `run`.
    pub fn recover(&self) -> Result<Recovery, RetentionError> {
        let _g = RunGuard::acquire(self.store.path())?;
        self.recover_inner()
    }

    fn recover_inner(&self) -> Result<Recovery, RetentionError> {
        let mut rec = Recovery { next_segment: 1, ..Default::default() };
        for (no, b) in self.store.archived_segment_records()? {
            let mut r = SegmentRecord::decode(&b)?;
            rec.next_segment = rec.next_segment.max(no + 1);
            if r.state == SegmentState::Tombstoned {
                let data = self.sink.get(&r.data_key)?.ok_or_else(|| RetentionError::Corrupt(format!("{}: data object {} is missing from the sink", segment_id(no), r.data_key)))?;
                if self.sink.digest(&data) != r.sha256 || data.len() as u64 != r.bytes {
                    return Err(RetentionError::Corrupt(format!("{}: data object does not match its record", segment_id(no))));
                }
                if self.sink.get(&r.manifest_key)?.is_none() {
                    return Err(RetentionError::Corrupt(format!("{}: manifest {} is missing", segment_id(no), r.manifest_key)));
                }
                r.state = SegmentState::Done;
                self.store.update_archived_segment_record(no, &r.encode())?;
                rec.finished.push(no);
            }
        }
        for key in self.sink.list()? {
            if segment_no_of_key(&key).map(|n| n >= rec.next_segment).unwrap_or(false) {
                self.sink.delete(&key)?;
                rec.orphans_deleted.push(key);
            }
        }
        Ok(rec)
    }

    /// Recover, plan, archive. `now_ms` is the wall clock (tests pass a virtual one).
    pub fn run(&self, now_ms: u64) -> Result<ArchiveReport, RetentionError> {
        self.policy.validate().map_err(RetentionError::Policy)?;
        if let Some(w) = self.format.writer_settings() {
            if self.policy.limits.max_events_per_segment > w.max_rows_per_row_group {
                return Err(RetentionError::Policy(format!("limits.max_events_per_segment {} exceeds the {} rows a {} v{} segment holds", self.policy.limits.max_events_per_segment, w.max_rows_per_row_group, self.format.format(), self.format.format_version())));
            }
        }
        let _g = RunGuard::acquire(self.store.path())?;
        let t0 = Instant::now();
        let recovery = self.recover_inner()?;
        let p = plan(&self.store, &self.policy, now_ms)?;
        let mut report = ArchiveReport { plan: p.stats.clone(), watermark: p.watermark, plan_time: t0.elapsed(), ..Default::default() };
        let mut next = recovery.next_segment;
        report.recovery = recovery;
        for chunk in p.seqs.chunks(self.policy.limits.max_events_per_segment as usize) {
            let s = self.archive_segment(next, chunk, &p, now_ms)?;
            report.archived_events += s.count;
            report.frame_bytes += s.frame_bytes;
            report.segments.push(s);
            next += 1;
        }
        report.elapsed = t0.elapsed();
        Ok(report)
    }

    fn archive_segment(&self, no: u64, seqs: &[u64], p: &ArchivePlan, now_ms: u64) -> Result<SegmentReport, RetentionError> {
        let ks = self.store.keyspaces();
        let t_write = Instant::now();
        let mut frames: Vec<Vec<u8>> = Vec::with_capacity(seqs.len());
        let mut records: Vec<ArchivedRecord> = Vec::with_capacity(seqs.len());
        let mut nodes: BTreeSet<String> = BTreeSet::new();
        let mut project: Option<String> = None;
        for &seq in seqs {
            let frame = ks.events.get(seq_key(seq))?.ok_or_else(|| RetentionError::Changed(format!("seq {seq} left the hot store during the run")))?.to_vec();
            let r = ArchivedRecord::from_frame(seq, &frame)?;
            if r.frame() != frame {
                return Err(RetentionError::Format(format!("seq {seq}: the frame does not round-trip through the record (refusing to archive it)")));
            }
            nodes.insert(r.event.node_id().ok_or_else(|| RetentionError::Changed(format!("seq {seq} has no node")))?.to_string());
            if project.is_none() {
                project = r.event.project_id().map(String::from);
            }
            frames.push(frame);
            records.push(r);
        }
        let expect: Vec<(String, u64)> = nodes.iter().map(|n| p.nodes.get(n).map(|f| (n.clone(), *f)).ok_or_else(|| RetentionError::Changed(format!("node {n} is not in the plan")))).collect::<Result<_, _>>()?;
        let policy_hash = self.policy.policy_hash();
        let data = self.format.encode(&records, &SegmentInfo::of(no, &records, &policy_hash))?;
        let dkey = data_key(no, self.format.extension());
        // 1. data object (durable when put returns)
        let info = self.sink.put(&dkey, &data)?;
        self.fail(FailPoint::AfterSegment, no)?;
        // 2. manifest
        let manifest = ArchiveManifest {
            manifest_version: MANIFEST_VERSION,
            segment_id: segment_id(no),
            segment_no: no,
            format: self.format.format().to_string(),
            format_version: self.format.format_version(),
            writer: self.format.writer_settings(),
            data_key: dkey.clone(),
            sha256: info.sha256.clone(),
            bytes: info.len,
            count: records.len() as u64,
            first_seq: seqs[0],
            last_seq: *seqs.last().unwrap(),
            seq_ranges: ranges(seqs),
            nodes: nodes.iter().cloned().collect(),
            project,
            policy_hash,
            verification: self.verify.label().to_string(),
            created_at_ms: now_ms,
            store_head: p.head,
        };
        self.sink.put(&manifest_key(no), &serde_json::to_vec_pretty(&manifest).expect("manifest serializes"))?;
        self.fail(FailPoint::AfterManifest, no)?;
        let write = t_write.elapsed();
        // 3. verify by reading back
        let t_verify = Instant::now();
        self.verify_segment(&manifest, seqs, &frames)?;
        self.fail(FailPoint::AfterVerify, no)?;
        let verify = t_verify.elapsed();
        // 4. tombstone (the commit point)
        let t_tomb = Instant::now();
        let mut record = SegmentRecord::from_manifest(&manifest, SegmentState::Tombstoned);
        self.store.tombstone_batch(&TombstoneBatch { segment: no, seqs, segment_record: &record.encode(), expect_nodes: &expect }).map_err(|e| RetentionError::Changed(e.to_string()))?;
        self.fail(FailPoint::AfterTombstone, no)?;
        // 5. mark done
        record.state = SegmentState::Done;
        self.store.update_archived_segment_record(no, &record.encode())?;
        Ok(SegmentReport { segment_no: no, count: seqs.len() as u64, frame_bytes: frames.iter().map(|f| f.len() as u64).sum(), object_bytes: info.len, sha256: info.sha256, write, verify, tombstone: t_tomb.elapsed() })
    }

    /// Read the data object back and check it against the manifest and the hot frames: length and
    /// sha256, the object's own metadata and writer settings against the manifest
    /// ([`check_object`]), record count and seq order, every record's frame byte-identical to the
    /// hot one, the format's own columns against the frames ([`SegmentFormat::verify_object`]),
    /// every id recomputed, every signature verified (`VerifyMode::Signatures`).
    fn verify_segment(&self, m: &ArchiveManifest, seqs: &[u64], frames: &[Vec<u8>]) -> Result<(), RetentionError> {
        let id = &m.segment_id;
        let data = self.sink.get(&m.data_key)?.ok_or_else(|| RetentionError::Verify(format!("{id}: data object missing after put")))?;
        if data.len() as u64 != m.bytes || self.sink.digest(&data) != m.sha256 {
            return Err(RetentionError::Verify(format!("{id}: digest or length mismatch on read-back")));
        }
        check_object(self.format.as_ref(), m, &data).map_err(|e| RetentionError::Verify(e.to_string()))?;
        let back = self.format.decode(&data)?;
        if back.len() != seqs.len() {
            return Err(RetentionError::Verify(format!("{id}: {} records read back, {} written", back.len(), seqs.len())));
        }
        self.format.verify_object(&data, &back)?;
        let mut seen: HashSet<u64> = HashSet::with_capacity(seqs.len());
        for ((r, &seq), frame) in back.iter().zip(seqs).zip(frames) {
            if r.seq != seq || !seen.insert(seq) {
                return Err(RetentionError::Verify(format!("{id}: record for seq {} where {seq} was expected", r.seq)));
            }
            if &r.frame() != frame {
                return Err(RetentionError::Verify(format!("{id}: seq {seq} differs from the hot frame")));
            }
            if !r.event.id_matches() {
                return Err(RetentionError::Verify(format!("{id}: seq {seq}: id does not recompute")));
            }
            if self.verify == VerifyMode::Signatures {
                let raw = serde_json::to_string(&r.event).expect("event serializes");
                StaticVerifier.verify(&raw, r.received_at_ms / 1000).map_err(|e| RetentionError::Verify(format!("{id}: seq {seq}: signature check failed: {e}")))?;
            }
        }
        Ok(())
    }
}

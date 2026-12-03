//! Retention-tier primitives (additive). The retention module (`sharedcontext::retention`) selects old events,
//! copies them to a verified segment outside the hot store, and then calls
//! [`FjallStore::tombstone_batch`] to drop them from the hot keyspaces. Nothing here decides what
//! is old: these are the store-level building blocks only.
//!
//! ## What a tombstone removes and keeps
//!
//! Removed per archived seq, in **one** fjall batch committed with `SyncAll`: `events[seq]`,
//! `event_by_id[id]`, `events_by_node[node ‖ seq]`, `events_by_project[project ‖ seq]`.
//!
//! Kept: `node_state` (the folded state stays exact), `idem` (an archived event's
//! `(pubkey, client_id)` is still taken: a different event on it is rejected `duplicate`; an exact
//! resend is answered `new: false` — with `seq: 0`, because core reads the seq from `event_by_id`),
//! `claims_live`, `claim_by_node`, `meta`, `blobs`, `rejects`.
//!
//! ## Keyspace `archived` (created on first use)
//!
//! | key | value | meaning |
//! |---|---|---|
//! | `r` ‖ first_seq (u64 BE) | last_seq (u64 BE) ‖ segment (u64 BE) | a maximal run of consecutive seqs archived in one segment |
//! | `n` ‖ node_id ‖ `0xFF` ‖ segment (u64 BE) | seq (u64 BE) × k | the seqs of one node archived in one segment |
//! | `i` ‖ id\[0..8\] ‖ seq (u64 BE) | — | compact id index: 8-byte id prefix → seq; candidates confirmed against the segment |
//! | `m` ‖ segment (u64 BE) | opaque bytes | the segment record (written by the retention module; the store does not parse it) |
//!
//! `0xFF` never occurs in UTF-8, so `n ‖ node_id ‖ 0xFF` is an exact per-node prefix.
//!
//! ## How the existing checks treat archived seqs (unchanged code)
//!
//! - `FjallStore::verify()` and `FjallStore::check_node_state()` walk `events` only: on a store
//!   that archived they fail with `seq gap` and name the segment. `FjallStore::verify_with` and
//!   `FjallStore::check_node_state_with` take an [`ArchivedFrames`] source and walk hot + archived
//!   seqs (the retention module's `verify_with_archive()` / `check_node_state_with_archive()` do
//!   the same through its reader, plus the segment records' counts).
//! - Open's rebuild path (stale `meta/fold` or a `NODE_STATE_VERSION` bump) streams `events` and
//!   merges the archived seqs back in from [`StoreConfig::archive`](crate::store::StoreConfig) (an
//!   [`ArchivedFrames`] source; the retention module's `SegmentFrames` is one). Without a source,
//!   a store with archived seqs fails the rebuild with `seq gap on open` and names the segment.
//!   The fast path (meta current) reads no event and needs no source: the highest seq is never
//!   tombstoned.
//! - `ship::Shipper` reads `events[checkpoint+1 ..]` and fails on a gap: archive only seqs at or
//!   below the ship checkpoint (the retention policy's `require_shipped`).

use crate::store::record::*;
use crate::store::store::{FjallStore, Keyspaces, StoreError};
use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode};
use std::collections::BTreeMap;

/// The frames of archived segments, for the paths that must see the whole log (open's rebuild).
///
/// The store owns the archive index (`r` runs, `m` segment records) and walks it itself; a source
/// only turns one segment into frames. That keeps the source free of the store (it is handed to
/// the open that builds the store) and keeps the index the one authority for which seq lives
/// where: the store checks that the frames it gets cover each run, seq by seq.
pub trait ArchivedFrames: Send + Sync {
    /// Every frame of segment `segment`, `(seq, frame)` in ascending seq order, byte-identical to
    /// what the hot store held. `record` is the segment record exactly as stored under
    /// `m ‖ segment` (the source checks the object it fetches against it).
    fn segment_frames(&self, segment: u64, record: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, StoreError>;
}

/// The archive index as open sees it, before a `FjallStore` exists. `None` when the store never
/// archived (the keyspace is not created by a read).
pub(crate) fn archived_index(db: &Database) -> Result<Option<Keyspace>, StoreError> {
    if !db.keyspace_exists(ARCHIVED_KEYSPACE) {
        return Ok(None);
    }
    Ok(Some(db.keyspace(ARCHIVED_KEYSPACE, KeyspaceCreateOptions::default)?))
}

/// Every archived run in seq order, from an open `archived` keyspace.
pub(crate) fn all_runs(arch: &Keyspace) -> Result<Vec<ArchivedRun>, StoreError> {
    let mut out = Vec::new();
    for g in arch.range(run_key(0)..=run_key(u64::MAX)) {
        let (k, v) = g.into_inner()?;
        out.push(decode_run(&k, &v)?);
    }
    Ok(out)
}

/// One segment record from an open `archived` keyspace.
pub(crate) fn segment_record_in(arch: &Keyspace, segment: u64) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(arch.get(segment_key(segment))?.map(|v| v.to_vec()))
}

/// A segment's number and its `(seq, frame)`s, ascending.
type LoadedSegment = (u64, Vec<(u64, Vec<u8>)>);

/// Walk the whole log in seq order: `events`, with the archived runs of `index` merged back in
/// through `archive`. Calls `f(seq, frame, segment)` once per seq from 1; `segment` is `Some` for
/// a seq read from an archived segment. Returns the last seq (0 for an empty log).
///
/// The archive index is the authority for which seqs are archived: each run must start exactly at
/// the next expected seq, end before the next hot seq, and be covered frame by frame by what the
/// source returns (a segment's frames are fetched once, for consecutive runs in it). A gap that no
/// run fills fails with `{gap}: expected N, found S`; a gap that a run fills but no source was
/// given fails the same way and names the segment. Frames are passed as stored; callers decode
/// and check them.
pub(crate) fn walk_log(events: &Keyspace, index: Option<&Keyspace>, archive: Option<&dyn ArchivedFrames>, gap: &str, mut f: impl FnMut(u64, &[u8], Option<u64>) -> Result<(), StoreError>) -> Result<u64, StoreError> {
    let mut runs: std::collections::VecDeque<ArchivedRun> = match index {
        Some(a) => all_runs(a)?.into(),
        None => std::collections::VecDeque::new(),
    };
    let mut loaded: Option<LoadedSegment> = None;
    let mut expected = 1u64;
    for g in events.iter() {
        let (k, v) = g.into_inner()?;
        let seq = seq_from_key(&k);
        while expected < seq {
            let run = match runs.front() {
                Some(r) if r.first == expected => *r,
                Some(r) if r.first < expected => {
                    return Err(StoreError::Corrupt(format!("archive index: run {}..={} in segment {} overlaps seqs already read (next seq {expected})", r.first, r.last, r.segment)));
                }
                _ => break,
            };
            runs.pop_front();
            if run.last >= seq {
                return Err(StoreError::Corrupt(format!("archive index: run {}..={} in segment {} overlaps hot seq {seq}", run.first, run.last, run.segment)));
            }
            let source = archive.ok_or_else(|| {
                StoreError::Corrupt(format!(
                    "{gap}: expected {expected}, found {seq}; seqs {}..={} are archived in segment {}: pass an ArchivedFrames source (StoreConfig::archive) or restore from the shipped log",
                    run.first, run.last, run.segment
                ))
            })?;
            if loaded.as_ref().map(|(no, _)| *no) != Some(run.segment) {
                drop(loaded.take()); // one segment held at a time
                let a = index.expect("runs come from the index");
                let record = segment_record_in(a, run.segment)?.ok_or_else(|| StoreError::Corrupt(format!("archive index: segment {} has runs but no record", run.segment)))?;
                let frames = source.segment_frames(run.segment, &record)?;
                if !frames.windows(2).all(|w| w[0].0 < w[1].0) {
                    return Err(StoreError::Corrupt(format!("segment {}: frames not in ascending seq order", run.segment)));
                }
                loaded = Some((run.segment, frames));
            }
            let (no, frames) = loaded.as_ref().expect("loaded above");
            for s in run.first..=run.last {
                let frame = match frames.binary_search_by_key(&s, |(x, _)| *x) {
                    Ok(i) => &frames[i].1,
                    Err(_) => return Err(StoreError::Corrupt(format!("segment {no} lacks seq {s} that its run {}..={} covers", run.first, run.last))),
                };
                f(s, frame, Some(*no))?;
                expected += 1;
            }
        }
        if seq != expected {
            return Err(StoreError::Corrupt(format!("{gap}: expected {expected}, found {seq}")));
        }
        f(seq, &v, None)?;
        expected += 1;
    }
    // the head frame is never tombstoned, so nothing archived follows the last hot seq
    if let Some(r) = runs.front() {
        return Err(StoreError::Corrupt(format!("archive index: run {}..={} in segment {} does not continue the log (next seq {expected})", r.first, r.last, r.segment)));
    }
    Ok(expected - 1)
}

/// Name of the keyspace holding the archive index.
pub const ARCHIVED_KEYSPACE: &str = "archived";

const RUN: u8 = b'r';
const NODE: u8 = b'n';
const ID: u8 = b'i';
const SEGMENT: u8 = b'm';

/// A maximal run `[first, last]` of consecutive seqs archived in `segment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchivedRun {
    pub first: u64,
    pub last: u64,
    pub segment: u64,
}

/// One tombstone commit: the seqs of one segment, removed from the hot keyspaces together with
/// the archive rows that point at the segment.
pub struct TombstoneBatch<'a> {
    /// Segment number (unique; a second commit of the same number is refused).
    pub segment: u64,
    /// Strictly increasing seqs, every one present in `events`, every one carrying an `n` tag,
    /// all below the highest seq on disk.
    pub seqs: &'a [u64],
    /// Stored verbatim under `m ‖ segment`.
    pub segment_record: &'a [u8],
    /// `(node_id, folded_to_seq)` as seen when the seqs were selected: the commit is refused if a
    /// node's `node_state.folded_to_seq` moved since (the node got new events: re-plan).
    pub expect_nodes: &'a [(String, u64)],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TombstoneReport {
    pub events: usize,
    pub runs: usize,
    pub nodes: usize,
}

/// On-disk bytes per keyspace (fjall `disk_space`: tables and blob files; memtables excluded) plus
/// the journal, and the whole database.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HotSize {
    pub events: u64,
    pub event_by_id: u64,
    pub events_by_node: u64,
    pub events_by_project: u64,
    pub idem: u64,
    pub node_state: u64,
    pub archived: u64,
    pub journal: u64,
    pub total: u64,
}

impl HotSize {
    /// The four keyspaces a tombstone shrinks.
    pub fn log_and_indexes(&self) -> u64 {
        self.events + self.event_by_id + self.events_by_node + self.events_by_project
    }
}

fn run_key(first: u64) -> [u8; 9] {
    let mut k = [0u8; 9];
    k[0] = RUN;
    k[1..].copy_from_slice(&first.to_be_bytes());
    k
}

fn node_prefix(node: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(node.len() + 2);
    k.push(NODE);
    k.extend_from_slice(node.as_bytes());
    k.push(0xFF);
    k
}

fn id_prefix(id_hex: &str) -> [u8; 9] {
    let mut k = [0u8; 9];
    k[0] = ID;
    k[1..].copy_from_slice(&id_bytes(id_hex)[..8]);
    k
}

fn segment_key(segment: u64) -> [u8; 9] {
    let mut k = [0u8; 9];
    k[0] = SEGMENT;
    k[1..].copy_from_slice(&segment.to_be_bytes());
    k
}

fn u64_at(b: &[u8], at: usize) -> Result<u64, StoreError> {
    b.get(at..at + 8).map(|s| u64::from_be_bytes(s.try_into().unwrap())).ok_or_else(|| StoreError::Corrupt(format!("archived: short row ({} bytes)", b.len())))
}

fn decode_run(k: &[u8], v: &[u8]) -> Result<ArchivedRun, StoreError> {
    Ok(ArchivedRun { first: u64_at(k, 1)?, last: u64_at(v, 0)?, segment: u64_at(v, 8)? })
}

/// [`TombstoneBatch`] as the writer thread takes it.
pub(crate) struct OwnedTombstoneBatch {
    pub segment: u64,
    pub seqs: Vec<u64>,
    pub segment_record: Vec<u8>,
    pub expect_nodes: Vec<(String, u64)>,
}

/// Why a tombstone did not commit: refused before anything was written, or the commit itself
/// failed (the writer then stops taking writes).
pub(crate) enum TombstoneFailed {
    Refused(StoreError),
    Commit(StoreError),
}

impl From<StoreError> for TombstoneFailed {
    fn from(e: StoreError) -> Self {
        TombstoneFailed::Refused(e)
    }
}

impl From<fjall::Error> for TombstoneFailed {
    fn from(e: fjall::Error) -> Self {
        TombstoneFailed::Refused(e.into())
    }
}

/// The checks and the commit of one tombstone. Called on the writer thread only.
pub(crate) fn tombstone_commit(db: &Database, ks: &Keyspaces, b: &OwnedTombstoneBatch) -> Result<TombstoneReport, TombstoneFailed> {
    let refuse = |m: String| TombstoneFailed::Refused(StoreError::Other(m));
    let arch = db.keyspace(ARCHIVED_KEYSPACE, KeyspaceCreateOptions::default)?;
    let (Some(&lo), Some(&hi)) = (b.seqs.first(), b.seqs.last()) else {
        return Err(refuse("tombstone: no seqs".into()));
    };
    if lo == 0 || !b.seqs.windows(2).all(|w| w[0] < w[1]) {
        return Err(refuse("tombstone: seqs must be strictly increasing and > 0".into()));
    }
    if arch.contains_key(segment_key(b.segment))? {
        return Err(refuse(format!("tombstone: segment {} is already committed", b.segment)));
    }
    let top = ks.head();
    if hi >= top {
        return Err(refuse(format!("tombstone: seq {hi} is not below the highest seq on disk ({top})")));
    }
    for (node, want) in &b.expect_nodes {
        let entry: Option<NodeStateEntry> = match ks.node_state.get(node.as_bytes())? {
            Some(v) => Some(serde_json::from_slice(&v).map_err(|e| StoreError::Corrupt(format!("node_state {node}: {e}")))?),
            None => None,
        };
        match entry {
            Some(e) if e.folded_to_seq == *want => {}
            Some(e) => return Err(refuse(format!("tombstone: node {node} moved since selection (folded_to_seq {} → {})", want, e.folded_to_seq))),
            None => return Err(refuse(format!("tombstone: node {node} has no node_state entry"))),
        }
    }
    let mut wb = db.batch().durability(Some(PersistMode::SyncAll));
    let mut by_node: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for &seq in &b.seqs {
        let rec = ks.get_record(seq)?.ok_or_else(|| refuse(format!("tombstone: seq {seq} is not in the hot store")))?;
        let node = rec.event.node_id().ok_or_else(|| refuse(format!("tombstone: seq {seq} has no node (project-level events stay hot)")))?;
        wb.remove(&ks.events, seq_key(seq));
        wb.remove(&ks.event_by_id, id_bytes(&rec.event.id));
        wb.remove(&ks.events_by_node, composite_key(node, seq));
        if let Some(p) = rec.event.project_id() {
            wb.remove(&ks.events_by_project, composite_key(p, seq));
        }
        let mut ik = id_prefix(&rec.event.id).to_vec();
        ik.extend_from_slice(&seq.to_be_bytes());
        wb.insert(&arch, ik, []);
        by_node.entry(node.to_string()).or_default().push(seq);
    }
    let mut runs = 0usize;
    let mut start = lo;
    let mut prev = lo;
    for &s in &b.seqs[1..] {
        if s != prev + 1 {
            wb.insert(&arch, run_key(start), [prev.to_be_bytes(), b.segment.to_be_bytes()].concat());
            runs += 1;
            start = s;
        }
        prev = s;
    }
    wb.insert(&arch, run_key(start), [prev.to_be_bytes(), b.segment.to_be_bytes()].concat());
    runs += 1;
    for (node, seqs) in &by_node {
        let mut k = node_prefix(node);
        k.extend_from_slice(&b.segment.to_be_bytes());
        let v: Vec<u8> = seqs.iter().flat_map(|s| s.to_be_bytes()).collect();
        wb.insert(&arch, k, v);
    }
    wb.insert(&arch, segment_key(b.segment), b.segment_record.as_slice());
    wb.commit().map_err(|e| TombstoneFailed::Commit(e.into()))?;
    Ok(TombstoneReport { events: b.seqs.len(), runs, nodes: by_node.len() })
}

impl FjallStore {
    /// The `archived` keyspace (opened, or created on first use).
    pub fn archived_keyspace(&self) -> Result<Keyspace, StoreError> {
        Ok(self.db().keyspace(ARCHIVED_KEYSPACE, KeyspaceCreateOptions::default)?)
    }

    /// Remove `b.seqs` from `events`, `event_by_id`, `events_by_node` and `events_by_project` and
    /// write the archive rows (`r`, `n`, `i`, `m`) — one `WriteBatch`, `PersistMode::SyncAll`.
    /// Refused (nothing written) when: the segment number is already committed; `seqs` is empty,
    /// unsorted, or reaches the highest seq on disk (the head frame anchors open's fast path);
    /// a seq is not in `events` or has no node; a node in `expect_nodes` moved.
    ///
    /// Runs on the writer thread, after the append batch queued before it has
    /// committed and before the next one is staged: no append can land between the `expect_nodes`
    /// check and the commit, so a node that got an event since selection is refused, never
    /// archived open. A failed commit (not a refusal) stops the writer like a failed append batch.
    pub fn tombstone_batch(&self, b: &TombstoneBatch) -> Result<TombstoneReport, StoreError> {
        let owned = OwnedTombstoneBatch { segment: b.segment, seqs: b.seqs.to_vec(), segment_record: b.segment_record.to_vec(), expect_nodes: b.expect_nodes.to_vec() };
        self.tombstone_via_writer(owned)
    }

    /// The segment holding archived `seq`, or `None` (hot, or never written).
    pub fn archived_segment_of(&self, seq: u64) -> Result<Option<u64>, StoreError> {
        let arch = self.archived_keyspace()?;
        match arch.range(run_key(0)..=run_key(seq)).next_back() {
            Some(g) => {
                let (k, v) = g.into_inner()?;
                let run = decode_run(&k, &v)?;
                Ok((run.last >= seq).then_some(run.segment))
            }
            None => Ok(None),
        }
    }

    /// The archived event at `seq`, read back through `source`, or `None` when
    /// `seq` is not archived (hot, or never written). Never creates the `archived` keyspace. The
    /// archive index names the segment; the frame must be in the segment's frames, decode, and
    /// match its id, or the read fails `Corrupt`. One segment is fetched per call: for rare reads
    /// (the close evidence of a node closed long ago), not for scans.
    pub fn archived_event(&self, seq: u64, source: &dyn ArchivedFrames) -> Result<Option<crate::work::StoredEvent>, StoreError> {
        let Some(arch) = archived_index(self.db())? else { return Ok(None) };
        let run = match arch.range(run_key(0)..=run_key(seq)).next_back() {
            Some(g) => {
                let (k, v) = g.into_inner()?;
                decode_run(&k, &v)?
            }
            None => return Ok(None),
        };
        if run.last < seq {
            return Ok(None);
        }
        let record = segment_record_in(&arch, run.segment)?.ok_or_else(|| StoreError::Corrupt(format!("archive index: segment {} has runs but no record", run.segment)))?;
        let frames = source.segment_frames(run.segment, &record)?;
        let frame = frames.iter().find(|(s, _)| *s == seq).map(|(_, f)| f).ok_or_else(|| StoreError::Corrupt(format!("segment {} lacks seq {seq} that its run {}..={} covers", run.segment, run.first, run.last)))?;
        let rec = decode_record(frame).map_err(|e| StoreError::Corrupt(format!("segment {} seq {seq}: {e}", run.segment)))?;
        if !rec.event.id_matches() {
            return Err(StoreError::Corrupt(format!("segment {} seq {seq}: id mismatch", run.segment)));
        }
        Ok(Some(rec.stored(seq)))
    }

    /// Whether `seq` was tombstoned into a segment.
    pub fn is_archived(&self, seq: u64) -> Result<bool, StoreError> {
        Ok(self.archived_segment_of(seq)?.is_some())
    }

    /// Up to `limit` archived runs whose `last >= from_seq`, in seq order (the run covering
    /// `from_seq`, if any, first).
    pub fn archived_runs(&self, from_seq: u64, limit: usize) -> Result<Vec<ArchivedRun>, StoreError> {
        let arch = self.archived_keyspace()?;
        let mut start = from_seq;
        if let Some(g) = arch.range(run_key(0)..=run_key(from_seq)).next_back() {
            let (k, v) = g.into_inner()?;
            let run = decode_run(&k, &v)?;
            if run.last >= from_seq {
                start = run.first;
            }
        }
        let mut out = Vec::new();
        for g in arch.range(run_key(start)..=run_key(u64::MAX)) {
            if out.len() >= limit {
                break;
            }
            let (k, v) = g.into_inner()?;
            out.push(decode_run(&k, &v)?);
        }
        Ok(out)
    }

    /// A node's archived seqs: `(segment, seqs)` per segment, segments ascending.
    pub fn archived_node(&self, node: &str) -> Result<Vec<(u64, Vec<u64>)>, StoreError> {
        let arch = self.archived_keyspace()?;
        let p = node_prefix(node);
        let mut out = Vec::new();
        for g in arch.prefix(&p) {
            let (k, v) = g.into_inner()?;
            let segment = u64_at(&k, k.len() - 8)?;
            let seqs = v.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().unwrap())).collect();
            out.push((segment, seqs));
        }
        Ok(out)
    }

    /// Archived events whose id shares the 8-byte prefix of `id_hex`: `(seq, segment)` candidates.
    /// The caller confirms the full id against the segment.
    pub fn archived_id_candidates(&self, id_hex: &str) -> Result<Vec<(u64, u64)>, StoreError> {
        let arch = self.archived_keyspace()?;
        let mut seqs = Vec::new();
        for g in arch.prefix(id_prefix(id_hex)) {
            seqs.push(u64_at(&g.key()?, 9)?);
        }
        let mut out = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let seg = self.archived_segment_of(seq)?.ok_or_else(|| StoreError::Corrupt(format!("archived: id row for seq {seq} without a run")))?;
            out.push((seq, seg));
        }
        Ok(out)
    }

    /// Every committed segment record `(segment, bytes)`, ascending.
    pub fn archived_segment_records(&self) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        let arch = self.archived_keyspace()?;
        let mut out = Vec::new();
        for g in arch.prefix([SEGMENT]) {
            let (k, v) = g.into_inner()?;
            out.push((u64_at(&k, 1)?, v.to_vec()));
        }
        Ok(out)
    }

    /// One segment record.
    pub fn archived_segment_record(&self, segment: u64) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.archived_keyspace()?.get(segment_key(segment))?.map(|v| v.to_vec()))
    }

    /// Replace the record of an already committed segment (e.g. to mark it done), `SyncAll`.
    pub fn update_archived_segment_record(&self, segment: u64, record: &[u8]) -> Result<(), StoreError> {
        let arch = self.archived_keyspace()?;
        if !arch.contains_key(segment_key(segment))? {
            return Err(StoreError::Other(format!("segment {segment} is not committed")));
        }
        let mut wb = self.db().batch().durability(Some(PersistMode::SyncAll));
        wb.insert(&arch, segment_key(segment), record);
        wb.commit()?;
        Ok(())
    }

    /// Flush every keyspace's memtable, then major-compact the keyspaces a tombstone shrinks (and
    /// `archived`), so tombstoned entries leave the disk and `hot_size` measures tables only.
    /// Blocking; an operator / measurement call, not for the hot path. Uses fjall's
    /// `rotate_memtable_and_wait` + `major_compact` (public, doc-hidden in 3.1).
    pub fn compact_hot(&self) -> Result<(), StoreError> {
        let ks = self.keyspaces();
        let arch = self.archived_keyspace()?;
        for k in [&ks.idem, &ks.claims_live, &ks.claim_by_node, &ks.node_state, &ks.blobs, &ks.rejects, &ks.meta] {
            k.rotate_memtable_and_wait()?;
        }
        for k in [&ks.events, &ks.event_by_id, &ks.events_by_node, &ks.events_by_project, &arch] {
            k.rotate_memtable_and_wait()?;
            k.major_compact()?;
        }
        Ok(())
    }

    /// On-disk bytes of the hot keyspaces, the archive index, the journal and the database.
    pub fn hot_size(&self) -> Result<HotSize, StoreError> {
        let ks = self.keyspaces();
        let arch = self.archived_keyspace()?;
        Ok(HotSize {
            events: ks.events.disk_space(),
            event_by_id: ks.event_by_id.disk_space(),
            events_by_node: ks.events_by_node.disk_space(),
            events_by_project: ks.events_by_project.disk_space(),
            idem: ks.idem.disk_space(),
            node_state: ks.node_state.disk_space(),
            archived: arch.disk_space(),
            journal: self.db().journal_disk_space()?,
            total: self.db().disk_space()?,
        })
    }
}

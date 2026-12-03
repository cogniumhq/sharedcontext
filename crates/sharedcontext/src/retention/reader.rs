//! Read-through: the store's reads with archived events served from their segments.
//!
//! - [`ArchiveReader::get_event`], [`ArchiveReader::events_by_node`]: hot first, then the archive
//!   (id index / node rows → segment), transparently.
//! - [`ArchiveReader::events`]: the port's `events(after_seq, filter)` with an [`ArchivedMode`]:
//!   `Skip` is the hot store as is (archived seqs absent — what a live projection tailing new
//!   events wants), `Include` merges archived seqs back in seq order (replays, rebuilds, audits).
//! - [`ArchiveReader::for_each_frame`]: the merged log as store frames, for full replays.
//! - [`SegmentFrames`]: the store's [`ArchivedFrames`] source for open's rebuild: the same
//!   fetch and checks as the reader, without a store (it is handed to the open).
//!
//! Segments are fetched whole from the sink, digest-checked against the store's segment record,
//! checked by the format the record names (`parquet`: the footer against the record and the
//! pinned writer settings), decoded, and kept in a small LRU. A by-node read of a segment that is
//! not cached uses the format's selective read where it has one (`parquet`: statistics and the
//! page index on `node`); the verified object is then kept in a second small LRU, so the next
//! by-node read of that segment skips the fetch and the digest.

use crate::retention::format::{ArchivedRecord, Formats, SegmentFormat, SegmentInfo};
use crate::retention::manifest::SegmentRecord;
use crate::retention::select::hot_node_seqs;
use crate::retention::sink::SegmentSink;
use crate::retention::RetentionError;
use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use crate::store::record::{decode_record, id_bytes, seq_from_key, seq_key, Record};
use crate::store::store::{DEFAULT_PAGE, MAX_PAGE};
use crate::store::{ArchivedFrames, ArchivedRun, EventFilter, EventPage, EventRecord, FjallStore, StoreError};

/// Whether `events` includes archived seqs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchivedMode {
    /// Hot events only (archived seqs are skipped).
    Skip,
    /// Hot and archived events, merged in seq order.
    Include,
}

/// Where a frame came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Hot,
    Archived(u64),
}

/// A decoded segment: records by seq (frames are re-encoded on demand).
pub struct Segment {
    pub no: u64,
    pub record: SegmentRecord,
    records: Vec<ArchivedRecord>,
}

impl Segment {
    pub fn get(&self, seq: u64) -> Option<&ArchivedRecord> {
        self.records.binary_search_by_key(&seq, |r| r.seq).ok().map(|i| &self.records[i])
    }
    /// The store frame of `seq` (byte-identical to what the hot store held).
    pub fn frame(&self, seq: u64) -> Option<Vec<u8>> {
        self.get(seq).map(ArchivedRecord::frame)
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    pub fn seqs(&self) -> impl Iterator<Item = u64> + '_ {
        self.records.iter().map(|r| r.seq)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheCounters {
    /// Whole segments decoded (and cached).
    pub loads: u64,
    /// Reads served by a cached decoded segment.
    pub hits: u64,
    /// Data objects fetched from the sink and checked (digest, length, the format's metadata).
    pub fetches: u64,
    /// By-node reads that decoded only the node's rows (`SegmentFormat::decode_node`).
    pub node_reads: u64,
    /// By-node reads served from a cached data object (no fetch).
    pub object_hits: u64,
}

struct Cache {
    cap: usize,
    items: VecDeque<Arc<Segment>>,
    /// Verified data objects of segments read by node, newest first (same capacity).
    objects: VecDeque<(u64, Bytes)>,
    counters: CacheCounters,
}

pub struct ArchiveReader {
    store: Arc<FjallStore>,
    sink: Arc<dyn SegmentSink>,
    formats: Formats,
    cache: Mutex<Cache>,
}

const RUN_BATCH: usize = 256;

/// Fetch the data object of the segment `rec` describes and check it: length and digest against
/// the record, the object's own metadata by its format.
fn fetch_checked(sink: &dyn SegmentSink, rec: &SegmentRecord, fmt: &dyn SegmentFormat) -> Result<Vec<u8>, RetentionError> {
    let no = rec.segment_no;
    let data = sink.get(&rec.data_key)?.ok_or_else(|| RetentionError::Corrupt(format!("segment {no}: {} missing from {}", rec.data_key, sink.describe())))?;
    if data.len() as u64 != rec.bytes || sink.digest(&data) != rec.sha256 {
        return Err(RetentionError::Corrupt(format!("segment {no}: digest or length mismatch")));
    }
    fmt.check(&data, &SegmentInfo::from_record(rec))?;
    Ok(data)
}

/// Decode a checked data object into records sorted by seq; the count must match the record.
fn decode_checked(rec: &SegmentRecord, fmt: &dyn SegmentFormat, data: &[u8]) -> Result<Vec<ArchivedRecord>, RetentionError> {
    let mut records = fmt.decode(data)?;
    if records.len() as u64 != rec.count {
        return Err(RetentionError::Corrupt(format!("segment {}: {} records, record says {}", rec.segment_no, records.len(), rec.count)));
    }
    records.sort_by_key(|r| r.seq);
    Ok(records)
}

/// The retention tier's [`ArchivedFrames`] source: hand it to `StoreConfig::archive` so that an
/// open which must rebuild the derived state (a stale `meta/fold`, a `NODE_STATE_VERSION` bump)
/// folds the archived seqs too. It reads the segments the store's index names from
/// `sink` with the reader's checks (digest and length against the stored segment record, the
/// format's own metadata, the record count). It holds no store and caches nothing: the store
/// keeps the segment it is folding.
pub struct SegmentFrames {
    sink: Arc<dyn SegmentSink>,
    formats: Formats,
}

impl SegmentFrames {
    /// Reads segments from `sink`, decoding every compiled format.
    pub fn new(sink: Arc<dyn SegmentSink>) -> SegmentFrames {
        SegmentFrames { sink, formats: Formats::default() }
    }
    pub fn with_formats(mut self, formats: Formats) -> Self {
        self.formats = formats;
        self
    }

    fn frames(&self, segment: u64, record: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, RetentionError> {
        let rec = SegmentRecord::decode(record)?;
        if rec.segment_no != segment {
            return Err(RetentionError::Corrupt(format!("segment {segment}: its record names segment {}", rec.segment_no)));
        }
        let fmt = self.formats.get(&rec.format, rec.format_version).ok_or_else(|| RetentionError::Format(format!("segment {segment}: no reader for format {} v{}", rec.format, rec.format_version)))?;
        let data = fetch_checked(self.sink.as_ref(), &rec, fmt.as_ref())?;
        Ok(decode_checked(&rec, fmt.as_ref(), &data)?.iter().map(|r| (r.seq, r.frame())).collect())
    }
}

impl ArchivedFrames for SegmentFrames {
    fn segment_frames(&self, segment: u64, record: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        self.frames(segment, record).map_err(|e| StoreError::Corrupt(format!("archived segment {segment}: {e}")))
    }
}

fn to_event_record(seq: u64, r: &Record) -> EventRecord {
    EventRecord { seq, received_at_ms: r.received_at_ms, verified: r.verified, policy_version: r.policy_version.clone(), event: serde_json::to_value(&r.event).expect("event to value") }
}

impl ArchiveReader {
    /// Reads `store`, fetching archived segments from `sink`; decodes every compiled format;
    /// caches 4 decoded segments (and 4 data objects for by-node reads).
    pub fn new(store: Arc<FjallStore>, sink: Arc<dyn SegmentSink>) -> ArchiveReader {
        ArchiveReader { store, sink, formats: Formats::default(), cache: Mutex::new(Cache { cap: 4, items: VecDeque::new(), objects: VecDeque::new(), counters: CacheCounters::default() }) }
    }
    pub fn with_formats(mut self, formats: Formats) -> Self {
        self.formats = formats;
        self
    }
    pub fn with_cache_segments(self, cap: usize) -> Self {
        self.cache.lock().unwrap().cap = cap.max(1);
        self
    }
    pub fn store(&self) -> &Arc<FjallStore> {
        &self.store
    }
    pub fn cache_counters(&self) -> CacheCounters {
        self.cache.lock().unwrap().counters
    }
    /// Drops every cached segment and data object.
    pub fn clear_cache(&self) {
        let mut c = self.cache.lock().unwrap();
        c.items.clear();
        c.objects.clear();
    }

    fn cached_segment(&self, no: u64) -> Option<Arc<Segment>> {
        let mut c = self.cache.lock().unwrap();
        let i = c.items.iter().position(|s| s.no == no)?;
        let s = c.items.remove(i).unwrap();
        c.items.push_front(s.clone());
        c.counters.hits += 1;
        Some(s)
    }

    fn cached_object(&self, no: u64) -> Option<Bytes> {
        let mut c = self.cache.lock().unwrap();
        let i = c.objects.iter().position(|(n, _)| *n == no)?;
        let o = c.objects.remove(i).unwrap();
        c.objects.push_front(o.clone());
        Some(o.1)
    }

    fn segment_record(&self, no: u64) -> Result<SegmentRecord, RetentionError> {
        SegmentRecord::decode(&self.store.archived_segment_record(no)?.ok_or_else(|| RetentionError::Corrupt(format!("segment {no} has no record")))?)
    }

    fn format_of(&self, rec: &SegmentRecord) -> Result<Arc<dyn SegmentFormat>, RetentionError> {
        self.formats.get(&rec.format, rec.format_version).cloned().ok_or_else(|| RetentionError::Format(format!("segment {}: no reader for format {} v{}", rec.segment_no, rec.format, rec.format_version)))
    }

    /// The data object of segment `no`, fetched and checked: length and digest against the
    /// segment record, the object's own metadata by its format.
    fn fetch_object(&self, rec: &SegmentRecord, fmt: &dyn SegmentFormat) -> Result<Bytes, RetentionError> {
        let data = fetch_checked(self.sink.as_ref(), rec, fmt)?;
        self.cache.lock().unwrap().counters.fetches += 1;
        Ok(Bytes::from(data))
    }

    fn load_segment(&self, rec: SegmentRecord, fmt: &dyn SegmentFormat, data: &[u8]) -> Result<Arc<Segment>, RetentionError> {
        let no = rec.segment_no;
        let records = decode_checked(&rec, fmt, data)?;
        let seg = Arc::new(Segment { no, record: rec, records });
        let mut c = self.cache.lock().unwrap();
        c.counters.loads += 1;
        c.items.push_front(seg.clone());
        while c.items.len() > c.cap {
            c.items.pop_back();
        }
        Ok(seg)
    }

    /// A committed segment, decoded (from the cache, or fetched, checked and decoded).
    pub fn segment(&self, no: u64) -> Result<Arc<Segment>, RetentionError> {
        if let Some(s) = self.cached_segment(no) {
            return Ok(s);
        }
        let rec = self.segment_record(no)?;
        let fmt = self.format_of(&rec)?;
        let data = match self.cached_object(no) {
            Some(d) => d,
            None => self.fetch_object(&rec, fmt.as_ref())?,
        };
        self.load_segment(rec, fmt.as_ref(), &data)
    }

    /// The archived records of `node` in segment `no`. `seqs` are the node's seqs there per the
    /// archive index (all of them, ascending); the records returned are exactly those.
    ///
    /// From the cached decoded segment if there is one; otherwise by the format's selective read
    /// (`decode_node`), from a cached data object or a fresh fetch, keeping the object; otherwise
    /// (no selective read) by loading and caching the whole segment.
    pub fn node_records(&self, no: u64, node: &str, seqs: &[u64]) -> Result<Vec<ArchivedRecord>, RetentionError> {
        let pick = |seg: &Segment| -> Result<Vec<ArchivedRecord>, RetentionError> { seqs.iter().map(|s| seg.get(*s).cloned().ok_or_else(|| RetentionError::Corrupt(format!("segment {no} lacks seq {s} that the index puts there")))).collect() };
        if let Some(seg) = self.cached_segment(no) {
            return pick(&seg);
        }
        let rec = self.segment_record(no)?;
        let fmt = self.format_of(&rec)?;
        let (data, from_cache) = match self.cached_object(no) {
            Some(d) => (d, true),
            None => (self.fetch_object(&rec, fmt.as_ref())?, false),
        };
        match fmt.decode_node(&data, node)? {
            Some(records) => {
                if !records.iter().map(|r| r.seq).eq(seqs.iter().copied()) {
                    return Err(RetentionError::Corrupt(format!("segment {no}: {} rows of {node} in the object, {} seqs in the index", records.len(), seqs.len())));
                }
                let mut c = self.cache.lock().unwrap();
                c.counters.node_reads += 1;
                if from_cache {
                    c.counters.object_hits += 1;
                } else {
                    c.objects.push_front((no, data));
                    while c.objects.len() > c.cap {
                        c.objects.pop_back();
                    }
                }
                Ok(records)
            }
            None => pick(&*self.load_segment(rec, fmt.as_ref(), &data)?),
        }
    }

    /// The record at `seq` from the hot store, or from its segment if it was tombstoned since the
    /// caller saw it hot.
    fn hot_or_archived(&self, seq: u64) -> Result<Option<Record>, RetentionError> {
        if let Some(r) = self.store.keyspaces().get_record(seq)? {
            return Ok(Some(r));
        }
        match self.store.archived_segment_of(seq)? {
            Some(no) => Ok(self.segment(no)?.get(seq).map(ArchivedRecord::record)),
            None => Ok(None),
        }
    }

    /// The frame at `seq`, hot or archived.
    pub fn frame(&self, seq: u64) -> Result<Option<(Vec<u8>, Source)>, RetentionError> {
        if let Some(v) = self.store.keyspaces().events.get(seq_key(seq))? {
            return Ok(Some((v.to_vec(), Source::Hot)));
        }
        match self.store.archived_segment_of(seq)? {
            Some(no) => {
                let seg = self.segment(no)?;
                let f = seg.frame(seq).ok_or_else(|| RetentionError::Corrupt(format!("segment {no} lacks seq {seq} that the index points at")))?;
                Ok(Some((f, Source::Archived(no))))
            }
            None => Ok(None),
        }
    }

    /// The event at `seq`, hot or archived.
    pub fn record(&self, seq: u64) -> Result<Option<EventRecord>, RetentionError> {
        match self.frame(seq)? {
            Some((f, _)) => Ok(Some(to_event_record(seq, &decode_record(&f).map_err(RetentionError::Corrupt)?))),
            None => Ok(None),
        }
    }

    /// An event by id: `event_by_id` for hot events, the archive's id index for archived ones.
    pub fn get_event(&self, id_hex: &str) -> Result<Option<EventRecord>, RetentionError> {
        let ks = self.store.keyspaces();
        if let Some(s) = ks.event_by_id.get(id_bytes(id_hex))? {
            let seq = seq_from_key(&s);
            if let Some(r) = ks.get_record(seq)? {
                return Ok(Some(to_event_record(seq, &r)));
            }
        }
        for (seq, no) in self.store.archived_id_candidates(id_hex)? {
            let seg = self.segment(no)?;
            if let Some(r) = seg.get(seq) {
                if r.event.id == id_hex {
                    return Ok(Some(to_event_record(seq, &r.record())));
                }
            }
        }
        Ok(None)
    }

    /// The seqs of `node` after `after_seq`, hot and archived, ascending.
    pub fn node_seqs(&self, node: &str, after_seq: u64) -> Result<Vec<(u64, Source)>, RetentionError> {
        let mut out: Vec<(u64, Source)> = hot_node_seqs(&self.store, node, after_seq)?.into_iter().map(|s| (s, Source::Hot)).collect();
        for (no, seqs) in self.store.archived_node(node)? {
            out.extend(seqs.into_iter().filter(|s| *s > after_seq).map(|s| (s, Source::Archived(no))));
        }
        out.sort_by_key(|(s, _)| *s);
        Ok(out)
    }

    /// Every event of `node` after `after_seq`, hot and archived, in seq order. Archived events
    /// come through [`ArchiveReader::node_records`], one read per segment.
    pub fn events_by_node(&self, node: &str, after_seq: u64) -> Result<Vec<EventRecord>, RetentionError> {
        let mut out: Vec<(u64, Record)> = vec![];
        for seq in hot_node_seqs(&self.store, node, after_seq)? {
            if let Some(r) = self.hot_or_archived(seq)? {
                out.push((seq, r));
            }
        }
        for (no, seqs) in self.store.archived_node(node)? {
            if seqs.last().map(|s| *s > after_seq).unwrap_or(false) {
                out.extend(self.node_records(no, node, &seqs)?.into_iter().filter(|r| r.seq > after_seq).map(|r| (r.seq, r.record())));
            }
        }
        // a seq tombstoned between the two reads shows up on both sides: keep one (same bytes)
        out.sort_by_key(|(s, _)| *s);
        out.dedup_by_key(|(s, _)| *s);
        Ok(out.into_iter().map(|(s, r)| to_event_record(s, &r)).collect())
    }

    /// The merged log after `after_seq` as store frames, in seq order: `f(seq, frame, source)`
    /// returns `false` to stop.
    ///
    /// Consistent under a concurrent archive run: the hot side reads a database snapshot taken
    /// first, the archive runs are read after it, so a seq tombstoned meanwhile shows up on both
    /// sides (emitted once, from the snapshot — the bytes are identical) and never on neither.
    pub fn for_each_frame<F>(&self, after_seq: u64, mut f: F) -> Result<(), RetentionError>
    where
        F: FnMut(u64, &[u8], Source) -> Result<bool, RetentionError>,
    {
        use fjall::Readable;
        let from = after_seq.saturating_add(1);
        let snap = self.store.db().snapshot();
        let mut hot = snap.range(&self.store.keyspaces().events, seq_key(from)..);
        let mut hot_next = match hot.next() {
            Some(g) => Some(g.into_inner()?),
            None => None,
        };
        let mut runs: VecDeque<ArchivedRun> = self.store.archived_runs(from, RUN_BATCH)?.into();
        let mut runs_more = runs.len() == RUN_BATCH;
        let mut next_run_from = runs.back().map(|r| r.last + 1).unwrap_or(from);
        let mut cur: Option<(ArchivedRun, u64, Arc<Segment>)> = None;
        loop {
            if cur.as_ref().map(|(r, s, _)| *s > r.last).unwrap_or(true) {
                cur = None;
                if runs.is_empty() && runs_more {
                    runs = self.store.archived_runs(next_run_from, RUN_BATCH)?.into();
                    runs_more = runs.len() == RUN_BATCH;
                    next_run_from = runs.back().map(|r| r.last + 1).unwrap_or(next_run_from);
                }
                if let Some(r) = runs.pop_front() {
                    let seg = self.segment(r.segment)?;
                    cur = Some((r, r.first.max(from), seg));
                }
            }
            let a = cur.as_ref().map(|(_, s, _)| *s);
            let h = hot_next.as_ref().map(|(k, _)| seq_from_key(k));
            let take_hot = match (h, a) {
                (None, None) => break,
                (Some(hs), Some(asq)) if hs == asq => {
                    // tombstoned after the snapshot: skip the archived copy, emit the hot one
                    if let Some((_, seq, _)) = cur.as_mut() {
                        *seq += 1;
                    }
                    true
                }
                (Some(hs), Some(asq)) => hs < asq,
                (Some(_), None) => true,
                (None, Some(_)) => false,
            };
            if take_hot {
                let (k, v) = hot_next.take().expect("peeked");
                if !f(seq_from_key(&k), &v[..], Source::Hot)? {
                    return Ok(());
                }
                hot_next = match hot.next() {
                    Some(g) => Some(g.into_inner()?),
                    None => None,
                };
            } else {
                let (_, seq, seg) = cur.as_mut().expect("peeked");
                let s = *seq;
                let frame = seg.frame(s).ok_or_else(|| RetentionError::Corrupt(format!("segment {} lacks seq {s} that its run covers", seg.no)))?;
                if !f(s, &frame, Source::Archived(seg.no))? {
                    return Ok(());
                }
                *seq += 1;
            }
        }
        Ok(())
    }

    /// The port's `events` with archived seqs skipped or merged back. Same paging contract:
    /// `limit` clamped to `1..=MAX_PAGE` (default `DEFAULT_PAGE`), at most `10 × limit` seqs
    /// scanned per page, `next_after_seq` = the last seq scanned.
    pub fn events(&self, after_seq: u64, filter: &EventFilter, mode: ArchivedMode) -> Result<EventPage, RetentionError> {
        use crate::store::SharedContext;
        if mode == ArchivedMode::Skip {
            return Ok(self.store.events(after_seq, filter)?);
        }
        let limit = filter.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
        let scan_cap = limit.saturating_mul(10).max(limit);
        let head = self.store.head();
        let mut page = EventPage { events: vec![], next_after_seq: after_seq, head_seq: head };
        let mut scanned = 0usize;
        let mut push = |seq: u64, rec: Record, page: &mut EventPage| -> bool {
            page.next_after_seq = seq;
            scanned += 1;
            let project_ok = filter.project_id.as_deref().map(|p| rec.event.project_id() == Some(p)).unwrap_or(true);
            let type_ok = filter.types.is_empty() || rec.event.event_type().map(|t| filter.types.iter().any(|x| x == t)).unwrap_or(false);
            if project_ok && type_ok {
                page.events.push(to_event_record(seq, &rec));
            }
            page.events.len() >= limit || scanned >= scan_cap
        };
        if let Some(n) = &filter.node_id {
            // hot first, then the index: a seq tombstoned in between is on both lists (emitted once)
            let mut seqs: Vec<(u64, Source)> = hot_node_seqs(&self.store, n, after_seq)?.into_iter().map(|s| (s, Source::Hot)).collect();
            let index: HashMap<u64, Vec<u64>> = self.store.archived_node(n)?.into_iter().collect();
            for (no, ss) in &index {
                seqs.extend(ss.iter().filter(|s| **s > after_seq).map(|s| (*s, Source::Archived(*no))));
            }
            seqs.sort_by_key(|(s, _)| *s);
            let mut loaded: HashMap<u64, Vec<ArchivedRecord>> = HashMap::new();
            let mut last = None;
            for (seq, src) in seqs {
                if seq > head {
                    break;
                }
                if last == Some(seq) {
                    continue;
                }
                let rec = match src {
                    Source::Hot => self.hot_or_archived(seq)?,
                    Source::Archived(no) => {
                        let rs = match loaded.entry(no) {
                            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                            std::collections::hash_map::Entry::Vacant(e) => e.insert(self.node_records(no, n, &index[&no])?),
                        };
                        rs.binary_search_by_key(&seq, |r| r.seq).ok().map(|i| rs[i].record())
                    }
                };
                let Some(rec) = rec else { continue };
                last = Some(seq);
                if push(seq, rec, &mut page) {
                    break;
                }
            }
        } else {
            self.for_each_frame(after_seq, |seq, frame, _| {
                if seq > head {
                    return Ok(false);
                }
                let rec = decode_record(frame).map_err(RetentionError::Corrupt)?;
                Ok(!push(seq, rec, &mut page))
            })?;
        }
        Ok(page)
    }
}

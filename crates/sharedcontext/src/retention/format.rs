//! Segment record formats. The record format is **`parquet` v1** ([`crate::retention::parquet_v1`], cargo
//! feature `parquet`, on by default): one row per event, extracted columns for queries and
//! pruning, and the exact store frame as the authority, written with pinned settings that every
//! manifest repeats. [`JsonlFormat`] stays for debugging and as the fallback of builds without the
//! feature. A format is a trait, registered with the reader ([`Formats`]); every manifest names
//! the `format` and `format_version` that wrote the segment, so formats can sit side by side.

use crate::retention::manifest::{segment_id, ArchiveManifest, SegmentRecord, WriterSettings};
use crate::retention::RetentionError;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use crate::work::envelope::Event;
use crate::store::record::{decode_record, encode_record, Record};

/// One archived event: the store frame's fields plus its seq. Converting back with
/// [`ArchivedRecord::frame`] gives the exact bytes the hot store held (checked before tombstoning).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedRecord {
    pub seq: u64,
    pub received_at_ms: u64,
    pub verified: bool,
    /// the policy version the event was checked against, when the frame has one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    pub event: Event,
}

impl ArchivedRecord {
    pub fn from_frame(seq: u64, frame: &[u8]) -> Result<ArchivedRecord, RetentionError> {
        let Record { received_at_ms, verified, policy_version, event } = decode_record(frame).map_err(|e| RetentionError::Format(format!("seq {seq}: {e}")))?;
        Ok(ArchivedRecord { seq, received_at_ms, verified, policy_version, event })
    }
    /// The store frame (`received_at ‖ flags ‖ [policy version] ‖ event JSON`).
    pub fn frame(&self) -> Vec<u8> {
        encode_record(self.received_at_ms, self.verified, self.policy_version.as_deref(), &serde_json::to_vec(&self.event).expect("event serializes"))
    }
    pub fn record(&self) -> Record {
        Record { received_at_ms: self.received_at_ms, verified: self.verified, policy_version: self.policy_version.clone(), event: self.event.clone() }
    }
}

/// What the archive says about a segment besides its records: written into the object's own
/// metadata by formats that have some (`parquet`), and checked against it on every read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentInfo {
    /// `arc-0000000042`
    pub segment_id: String,
    pub first_seq: u64,
    pub last_seq: u64,
    pub count: u64,
    pub policy_hash: String,
}

impl SegmentInfo {
    /// The info of `records` (seq order) written as segment `no` under `policy_hash`.
    pub fn of(no: u64, records: &[ArchivedRecord], policy_hash: &str) -> SegmentInfo {
        SegmentInfo {
            segment_id: segment_id(no),
            first_seq: records.first().map(|r| r.seq).unwrap_or(0),
            last_seq: records.last().map(|r| r.seq).unwrap_or(0),
            count: records.len() as u64,
            policy_hash: policy_hash.to_string(),
        }
    }
    pub fn from_manifest(m: &ArchiveManifest) -> SegmentInfo {
        SegmentInfo { segment_id: m.segment_id.clone(), first_seq: m.first_seq, last_seq: m.last_seq, count: m.count, policy_hash: m.policy_hash.clone() }
    }
    pub fn from_record(r: &SegmentRecord) -> SegmentInfo {
        SegmentInfo { segment_id: segment_id(r.segment_no), first_seq: r.first_seq, last_seq: r.last_seq, count: r.count, policy_hash: r.policy_hash.clone() }
    }
}

/// Encodes a segment's records (seq order) to the bytes of one object, and back.
pub trait SegmentFormat: Send + Sync {
    /// Format name written into the manifest, e.g. `parquet`.
    fn format(&self) -> &str;
    /// Version of the encoding under that name.
    fn format_version(&self) -> u32;
    /// File extension of the data object (no dot).
    fn extension(&self) -> &str;
    /// The settings this build writes with, repeated in every manifest (`None`: the format has
    /// none to pin).
    fn writer_settings(&self) -> Option<WriterSettings> {
        None
    }
    /// Encodes `records` (strictly increasing seqs) as the data object of the segment `info`
    /// describes. The same input gives the same bytes.
    fn encode(&self, records: &[ArchivedRecord], info: &SegmentInfo) -> Result<Vec<u8>, RetentionError>;
    fn decode(&self, bytes: &[u8]) -> Result<Vec<ArchivedRecord>, RetentionError>;
    /// Checks the object's own metadata (format, version, segment id, seq range, count, policy
    /// hash, writer settings) against `info` and this build's pinned settings. Formats without
    /// metadata accept everything; the digest in the segment record covers the bytes either way.
    fn check(&self, _bytes: &[u8], _info: &SegmentInfo) -> Result<(), RetentionError> {
        Ok(())
    }
    /// Archive-time check of a read-back object beyond the frames, which the archiver compares
    /// itself: `parquet` checks that every extracted column equals the field of the frame it was
    /// taken from. `records` are the object's decoded records.
    fn verify_object(&self, _bytes: &[u8], _records: &[ArchivedRecord]) -> Result<(), RetentionError> {
        Ok(())
    }
    /// The records of `node` only, read without decoding the whole object. `Ok(None)`: the format
    /// has no such path, and the reader decodes and caches the whole segment instead.
    fn decode_node(&self, _bytes: &bytes::Bytes, _node: &str) -> Result<Option<Vec<ArchivedRecord>>, RetentionError> {
        Ok(None)
    }
}

/// Checks a data object against its manifest: the manifest names this format and version, its
/// writer settings are the ones this build pins, and the object's own metadata agrees with both
/// ([`SegmentFormat::check`]). The archiver runs it on the read-back before every tombstone.
pub fn check_object(format: &dyn SegmentFormat, m: &ArchiveManifest, bytes: &[u8]) -> Result<(), RetentionError> {
    if m.format != format.format() || m.format_version != format.format_version() {
        return Err(RetentionError::Format(format!("{}: manifest names {} v{}, reader is {} v{}", m.segment_id, m.format, m.format_version, format.format(), format.format_version())));
    }
    if m.writer != format.writer_settings() {
        return Err(RetentionError::Format(format!("{}: the manifest's writer settings differ from the pinned set of {} v{}", m.segment_id, m.format, m.format_version)));
    }
    format.check(bytes, &SegmentInfo::from_manifest(m))
}

/// `jsonl` v1: one JSON object per line, `{"seq","received_at_ms","verified","event"}`, seq order,
/// `\n` after every line, no compression. Integrity is the manifest's sha256 over the object
/// bytes. Kept for debugging and as the format of builds without the `parquet` feature.
#[derive(Clone, Copy, Debug, Default)]
pub struct JsonlFormat;

impl SegmentFormat for JsonlFormat {
    fn format(&self) -> &str {
        "jsonl"
    }
    fn format_version(&self) -> u32 {
        1
    }
    fn extension(&self) -> &str {
        "jsonl"
    }
    fn encode(&self, records: &[ArchivedRecord], _info: &SegmentInfo) -> Result<Vec<u8>, RetentionError> {
        let mut out = Vec::with_capacity(records.len() * 640);
        for r in records {
            serde_json::to_writer(&mut out, r).map_err(|e| RetentionError::Format(e.to_string()))?;
            out.push(b'\n');
        }
        Ok(out)
    }
    fn decode(&self, bytes: &[u8]) -> Result<Vec<ArchivedRecord>, RetentionError> {
        let mut out = Vec::new();
        for (i, line) in bytes.split(|b| *b == b'\n').enumerate() {
            if line.is_empty() {
                continue;
            }
            out.push(serde_json::from_slice(line).map_err(|e| RetentionError::Format(format!("jsonl line {}: {e}", i + 1)))?);
        }
        if !bytes.is_empty() && bytes.last() != Some(&b'\n') {
            return Err(RetentionError::Format("jsonl: truncated last line".into()));
        }
        Ok(out)
    }
}

/// The format new segments are written in: `parquet` v1 with the `parquet` feature, else `jsonl` v1.
pub fn default_format() -> Arc<dyn SegmentFormat> {
    #[cfg(feature = "parquet")]
    {
        Arc::new(crate::retention::parquet_v1::ParquetV1)
    }
    #[cfg(not(feature = "parquet"))]
    {
        Arc::new(JsonlFormat)
    }
}

/// Every format this build can write: `jsonl` v1, then `parquet` v1 with the feature. Tests run
/// their suites once per entry.
pub fn compiled_formats() -> Vec<Arc<dyn SegmentFormat>> {
    #[allow(unused_mut)]
    let mut v: Vec<Arc<dyn SegmentFormat>> = vec![Arc::new(JsonlFormat)];
    #[cfg(feature = "parquet")]
    v.push(Arc::new(crate::retention::parquet_v1::ParquetV1));
    v
}

/// The formats a reader can decode, looked up by the manifest's `(format, format_version)`.
/// The default holds every compiled format.
#[derive(Clone)]
pub struct Formats(Vec<Arc<dyn SegmentFormat>>);

impl Default for Formats {
    fn default() -> Self {
        Formats(compiled_formats())
    }
}

impl Formats {
    pub fn with(mut self, f: Arc<dyn SegmentFormat>) -> Self {
        self.0.push(f);
        self
    }
    pub fn get(&self, format: &str, version: u32) -> Option<&Arc<dyn SegmentFormat>> {
        self.0.iter().find(|f| f.format() == format && f.format_version() == version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::work::envelope::EventBuilder;

    fn rec(seq: u64) -> ArchivedRecord {
        let ev = EventBuilder::new(&"ab".repeat(32), 1_761_300_000 + seq, "note.added", "pj_x", &format!("c{seq}")).node("tk_1").content(serde_json::json!({"layer": "working", "text": "line\nbreak \"quoted\" ünïcode"})).build();
        ArchivedRecord { seq, received_at_ms: 1_761_300_000_123 + seq, verified: seq.is_multiple_of(2), policy_version: seq.is_multiple_of(3).then(|| format!("sha256:{}", "cd".repeat(32))), event: ev }
    }

    #[test]
    fn jsonl_round_trip_is_frame_exact() {
        let f = JsonlFormat;
        let rs: Vec<ArchivedRecord> = (1..=5).map(rec).collect();
        let bytes = f.encode(&rs, &SegmentInfo::of(1, &rs, "sha256:x")).unwrap();
        assert_eq!(bytes.iter().filter(|b| **b == b'\n').count(), 5, "one line per record, newlines inside strings escaped");
        let back = f.decode(&bytes).unwrap();
        assert_eq!(back, rs);
        for r in &rs {
            assert_eq!(ArchivedRecord::from_frame(r.seq, &r.frame()).unwrap(), *r);
        }
        assert!(f.decode(&bytes[..bytes.len() - 1]).is_err(), "a truncated last line is refused");
        assert!(f.decode(b"{\"seq\":1}\n").is_err());
        assert_eq!(f.decode(b"").unwrap(), vec![]);
        let formats = Formats::default();
        assert!(formats.get("jsonl", 1).is_some() && formats.get("jsonl", 2).is_none());
        assert_eq!(formats.get("parquet", 1).is_some(), cfg!(feature = "parquet"));
        assert_eq!(default_format().format(), if cfg!(feature = "parquet") { "parquet" } else { "jsonl" });
    }
}

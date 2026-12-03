//! The segment manifest (written next to the data object) and the segment record (kept in the
//! store's `archived` keyspace under `m ‖ segment`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MANIFEST_VERSION: u32 = 1;

/// `arc-0000000042`
pub fn segment_id(no: u64) -> String {
    format!("arc-{no:010}")
}

pub fn data_key(no: u64, extension: &str) -> String {
    format!("{}.{extension}", segment_id(no))
}

pub fn manifest_key(no: u64) -> String {
    format!("{}.manifest.json", segment_id(no))
}

/// The segment number in a sink key written by this crate (`arc-<no>.…`).
pub fn segment_no_of_key(key: &str) -> Option<u64> {
    let name = key.rsplit('/').next()?;
    let rest = name.strip_prefix("arc-")?;
    let digits = rest.split('.').next()?;
    (digits.len() == 10).then(|| digits.parse().ok()).flatten()
}

/// The pinned writer settings of a format that has them (`parquet` v1), as written into every
/// manifest. A reader compares them with the settings its own build pins
/// (`SegmentFormat::writer_settings`) and checks the object's footer against them.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WriterSettings {
    /// Parquet format/writer version: 2 (data page v2).
    pub writer_version: u32,
    /// Codec of every column chunk.
    pub compression: String,
    pub compression_level: i32,
    /// Row groups per segment.
    pub row_groups_per_segment: u32,
    /// Upper bound on the rows of a row group (and so of a segment).
    pub max_rows_per_row_group: u64,
    /// Rows per data page (best effort, checked every `write_batch_size` rows).
    pub data_page_row_limit: u64,
    pub write_batch_size: u64,
    pub data_page_size_limit: u64,
    pub dictionary_page_size_limit: u64,
    /// Columns written with a dictionary; no other column has one.
    pub dictionary_columns: Vec<String>,
    /// Value encoding per column (for a dictionary column: its fallback encoding).
    pub column_encodings: BTreeMap<String, String>,
    /// `page`: chunk and page statistics, with the column index and offset index (page index).
    pub statistics: String,
    pub page_index: bool,
    pub statistics_truncate_length: u64,
    pub column_index_truncate_length: u64,
    pub bloom_filters: bool,
    /// Sort order declared in the row-group metadata (ascending).
    pub sorted_by: Vec<String>,
    /// The footer's `created_by`.
    pub created_by: String,
    /// Whether the Arrow schema is embedded (`ARROW:schema` key-value).
    pub arrow_schema_metadata: bool,
}

/// Describes one segment. Written after the data object (a manifest never names a missing
/// object); format-neutral: every format fills the same fields (`writer` only where it has one).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchiveManifest {
    pub manifest_version: u32,
    pub segment_id: String,
    pub segment_no: u64,
    /// Record format of the data object: `parquet` (v1, the record format) or `jsonl` (v1).
    pub format: String,
    pub format_version: u32,
    /// The writer settings the data object was written with (`parquet`; absent for `jsonl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer: Option<WriterSettings>,
    pub data_key: String,
    /// Hex sha256 of the data object's bytes.
    pub sha256: String,
    pub bytes: u64,
    /// Number of events.
    pub count: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    /// The archived seqs as inclusive ranges, ascending.
    pub seq_ranges: Vec<(u64, u64)>,
    /// Nodes with events in the segment, sorted.
    pub nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// `RetentionPolicy::policy_hash` of the policy that selected the events.
    pub policy_hash: String,
    /// How every event was checked before the tombstone: `bip340` or `id_only`.
    pub verification: String,
    pub created_at_ms: u64,
    /// The store head when the segment was written.
    pub store_head: u64,
}

/// Committed (`tombstoned`) → `done` once the run confirmed it. Recovery finishes `tombstoned`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SegmentState {
    Tombstoned,
    Done,
}

/// What the store keeps about a committed segment: enough to fetch and check it without reading
/// the manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SegmentRecord {
    pub segment_no: u64,
    pub state: SegmentState,
    pub format: String,
    pub format_version: u32,
    pub data_key: String,
    pub manifest_key: String,
    pub sha256: String,
    pub bytes: u64,
    pub count: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub policy_hash: String,
    pub created_at_ms: u64,
}

impl SegmentRecord {
    pub fn from_manifest(m: &ArchiveManifest, state: SegmentState) -> SegmentRecord {
        SegmentRecord {
            segment_no: m.segment_no,
            state,
            format: m.format.clone(),
            format_version: m.format_version,
            data_key: m.data_key.clone(),
            manifest_key: manifest_key(m.segment_no),
            sha256: m.sha256.clone(),
            bytes: m.bytes,
            count: m.count,
            first_seq: m.first_seq,
            last_seq: m.last_seq,
            policy_hash: m.policy_hash.clone(),
            created_at_ms: m.created_at_ms,
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("segment record serializes")
    }
    pub fn decode(b: &[u8]) -> Result<SegmentRecord, crate::retention::RetentionError> {
        serde_json::from_slice(b).map_err(|e| crate::retention::RetentionError::Corrupt(format!("segment record: {e}")))
    }
}

/// Inclusive ranges of a sorted seq list.
pub fn ranges(seqs: &[u64]) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = vec![];
    for &s in seqs {
        match out.last_mut() {
            Some((_, hi)) if *hi + 1 == s => *hi = s,
            _ => out.push((s, s)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_ranges() {
        assert_eq!(data_key(42, "jsonl"), "arc-0000000042.jsonl");
        assert_eq!(manifest_key(42), "arc-0000000042.manifest.json");
        assert_eq!(segment_no_of_key("arc-0000000042.manifest.json"), Some(42));
        assert_eq!(segment_no_of_key("x/arc-0000000007.jsonl"), Some(7));
        assert_eq!(segment_no_of_key("arc-42.jsonl"), None);
        assert_eq!(segment_no_of_key("seg-000000000001-000000000002.json"), None);
        assert_eq!(ranges(&[1, 2, 3, 7, 9, 10]), vec![(1, 3), (7, 7), (9, 10)]);
        assert_eq!(ranges(&[]), vec![]);
    }
}

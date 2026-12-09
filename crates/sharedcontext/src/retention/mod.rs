//! The retention tier for the fjall store (recent history in fjall, older
//! segments to the object store).
//!
//! - [`policy`]: `RetentionPolicy` (data) and the per-node rules
//! - [`select`]: which events a run takes (`plan`)
//! - [`archive`]: `Archiver::run` — write segment → manifest → verify → tombstone → done, crash-safe
//! - [`reader`]: `ArchiveReader` — read-through (`get_event`, `events_by_node`, `events` with
//!   archived seqs skipped or included, the merged frame stream), and `SegmentFrames`, the
//!   store's archived-frames source for a rebuild on open
//! - [`check`]: `verify_with_archive`, `check_node_state_with_archive`, full replay
//! - [`format`](mod@format) / [`sink`] / [`manifest`]: the segment format trait, the storage trait (local
//!   directory, `object_store`), the manifest
//! - `parquet_v1` (feature `parquet`, on by default): `ParquetV1`, the record format — pinned
//!   writer settings, frames as the authority, a by-node read that prunes with statistics and the
//!   page index; without the feature segments are `jsonl` v1
//! - `testkit`: signed-event generators with a virtual receipt clock (tests, the bench example; `test-util`)
//!
//! Store-level primitives (tombstone batch, archive index lookups, compaction, sizes) are in
//! `crate::store::retention`.

pub mod archive;
pub mod check;
pub mod format;
pub mod manifest;
#[cfg(feature = "parquet")]
pub mod parquet_v1;
pub mod policy;
pub mod reader;
pub mod select;
pub mod sink;
/// Test support (not a stable API).
#[doc(hidden)]
#[cfg(any(test, feature = "test-util"))]
pub mod testkit;

pub use archive::{ArchiveReport, Archiver, FailPoint, Recovery, SegmentReport, VerifyMode};
pub use check::{check_node_state_with_archive, fold_with_archive, snapshot_with_archive, verify_with_archive};
pub use format::{check_object, compiled_formats, default_format, ArchivedRecord, Formats, JsonlFormat, SegmentFormat, SegmentInfo};
pub use manifest::{ArchiveManifest, SegmentRecord, SegmentState, WriterSettings};
#[cfg(feature = "parquet")]
pub use parquet_v1::{NodeRead, NodeReadStats, ParquetV1};
pub use policy::{Limits, RetentionPolicy, Verdict, Watermark};
pub use reader::{ArchiveReader, ArchivedMode, CacheCounters, Segment, SegmentFrames, Source};
pub use select::{plan, ArchivePlan, PlanStats};
pub use sink::{LocalDirSink, ObjectInfo, ObjectStoreSink, SegmentSink};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RetentionError {
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    #[error(transparent)]
    Port(#[from] crate::store::PortError),
    #[error("fjall: {0}")]
    Fjall(#[from] fjall::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("sink: {0}")]
    Sink(String),
    #[error("format: {0}")]
    Format(String),
    #[error("corrupt: {0}")]
    Corrupt(String),
    #[error("verify: {0}")]
    Verify(String),
    #[error("policy: {0}")]
    Policy(String),
    #[error("busy: {0}")]
    Busy(String),
    /// The store moved under the run (a node got events, a seq left): re-run.
    #[error("changed: {0}")]
    Changed(String),
    #[error("injected failure after {0:?}")]
    Injected(FailPoint),
}

//! The store: fjall behind the `SharedContext` port. See `docs/store/store.md` in this
//! crate for the layout and the store's decisions.
//!
//! - [`port`]: the `SharedContext` trait and its serde-friendly types (no fjall)
//! - [`record`]: on-disk framing
//! - [`store`]: `FjallStore` — keyspaces, group-committed `SyncAll` appends, O(meta) open (one
//!   streaming rebuild when the derived state is stale), sweeper
//! - [`fjall_state`]: `FjallState` — core's `StateSource` over the keyspaces (`node_state` LRU);
//!   the store is the only full copy of the log
//! - [`ship`]: logical log shipping to an `object_store` backend and restore
//! - `testkit`: valid-event generators for tests and examples (`test-util`)

pub mod fjall_state;
pub mod lineage;
pub mod metrics;
pub mod port;
pub mod record;
pub mod retention;
pub mod ship;
pub mod store;
/// Test support (not a stable API).
#[doc(hidden)]
#[cfg(any(test, feature = "test-util"))]
pub mod testkit;

pub use port::{Appended, Capabilities, EventFilter, EventPage, EventRecord, NodeView, PortError, Reject, SharedContext};
pub use retention::{ArchivedFrames, ArchivedRun, HotSize, TombstoneBatch, TombstoneReport, ARCHIVED_KEYSPACE};
pub use ship::{is_policy_digest, restore, restore_pinned, restore_with_report, Manifest, RestoreReport, ShipError, Shipped, Shipper};
pub use fjall_state::{CacheStats, FjallState};
pub use store::{ClaimSigner, ClaimedNext, CostMap, FjallStore, GoalStatus, GroupCommit, IdemCompaction, NodeStateLookup, OpenReport, StoreConfig, StoreError, StorePolicy, CLOSE_QUIESCE_TIMEOUT, IDEM_COMPACTION_GRACE_S};
pub use store::quiesce_fjall;
pub use crate::work::claim_next::{ClaimFilter, Reservation, DEFAULT_RESERVATION_TTL_MS};

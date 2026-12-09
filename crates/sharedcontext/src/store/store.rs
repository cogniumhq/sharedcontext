//! `FjallStore`: the reference `SharedContext` backend (`docs/store/store.md`).
//!
//! Process model: the tenant ticket service is the **only** process that opens the database.
//! Inside it, one writer thread owns core's `Log` (validation + fold) and commits every append
//! batch as one fjall `WriteBatch` with `PersistMode::SyncAll`; the caller is acked only after
//! the commit returns. A batch that staged only rejects commits without an fsync (nothing acked
//! depends on it; see `commit_durability`). Concurrent callers are group-committed (see
//! `GroupCommit`). Reads go straight to the keyspaces from any thread.
//!
//! The store is the only full copy of the log. Core's `Log` holds no events and no node state: it
//! validates and folds against `FjallState` (`fjall_state.rs`), which reads `node_state` through a
//! bounded LRU, `idem`, `event_by_id`, `events` and `meta`. An append batch is staged into a core
//! `Batch` (overlay), written into one `WriteBatch` (frames, indexes, one `node_state` entry per
//! changed node, `meta/fold`), committed, and only then installed in memory. Open is O(meta) when
//! `meta/fold` says the derived state is current; otherwise the derived state is rebuilt by
//! streaming `events` once through core's fold (`Log::restore_into`). Every secondary index is a
//! pure function of `events` (the restore path uses the same writer).

use crate::store::fjall_state::{CacheStats, FjallState, Frames, META_FOLD, META_PROJECT_STATE};
use crate::store::port::{
    Appended, Capabilities, ClaimView, EventFilter, EventPage, EventRecord, NodeView, PortError, Reject,
    SharedContext,
};
use crate::store::record::*;
use fjall::{Database, Keyspace, KeyspaceCreateOptions, OwnedWriteBatch, PersistMode};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::collections::BTreeSet;
use crate::work::claim_next::{ClaimFilter, Reservation, Reservations, DEFAULT_RESERVATION_TTL_MS};
use crate::work::envelope::{Event, EventBuilder};
use crate::work::fold::{claimable_by, ready_by, NodeState};
use crate::work::goals::RankKey;
use crate::work::log::{Appended as CoreAppended, CloseOutcome, Log, Rejected};
use crate::work::policy::Policy;
use crate::work::fold::PolicyParams;
use crate::work::goals::{self, NodeLookup};
use crate::work::state::{Batch, MemState, NodeRef, StateSource, StateStore};
use crate::work::verify::{AcceptAll, RejectReason, StaticVerifier, Verifier};
#[cfg(any(test, feature = "test-util"))]
use crate::work::verify::IdOnly;
pub use crate::signed::Signer;

/// v2: frames may carry the event's policy version (flags bit 1, `record.rs`).
/// v3: `idem` values carry their write time (id ‖ written_at ms, `record.rs`). A v1 or v2
/// store opens and is marked v3 (its frames and 32-byte idem values decode unchanged; those values
/// are dated `meta/idem_epoch`); an older binary refuses a v3 store instead of misreading its idem.
/// v4: cost totals live in the `cost_totals` keyspace, not in `meta/project_state`. A v1–v3
/// store is migrated at open in one batch (`migrate_to_v4`); an older binary refuses a v4 store
/// (it would read an empty `org.costs` and admit claims over budget).
// The `meta/format` value on disk, `sharedcontext-store/N`: a stored identifier; changing it
// makes every existing store unreadable.
pub const STORE_FORMAT: &str = "sharedcontext-store/4";
/// A format written before 0.2.0: `<name>-store/<N>` under a name other than this one.
fn is_earlier_format(f: &[u8]) -> bool {
    match std::str::from_utf8(f).ok().and_then(|s| s.rsplit_once("-store/")) {
        Some((name, n)) => !name.is_empty() && name != "sharedcontext" && n.parse::<u32>().is_ok(),
        None => false,
    }
}
const STORE_FORMAT_V1: &str = "sharedcontext-store/1";
const STORE_FORMAT_V2: &str = "sharedcontext-store/2";
const STORE_FORMAT_V3: &str = "sharedcontext-store/3";
const META_FORMAT: &[u8] = b"format";
const META_NODE_STATE_VERSION: &[u8] = b"node_state_version";
const META_SHIP_CHECKPOINT: &[u8] = b"ship_checkpoint";
/// `meta/idem_epoch` (u64 BE, ms): the first open by a binary that dates `idem` values; the date of
/// `idem` values written before that (they carry no time).
const META_IDEM_EPOCH: &[u8] = b"idem_epoch";
/// `meta/policy` (JSON, `Policy::to_value`): the policy document the store was created with,
/// recorded when the first open finds no events. The policy version each frame records
/// hashes this document's digest, so a check must fold under it (a checker that opened a scale
/// run's store with the test policy reported every frame). A store created before this key
/// existed has none; nothing guesses it later. Additive: older binaries ignore it.
const META_POLICY: &[u8] = b"policy";
/// Compaction removes an `idem` entry only once it has been expired for this long, so a receipt
/// clock that steps back by less never meets a removed entry validation would still call live.
pub const IDEM_COMPACTION_GRACE_S: u64 = 3_600;
/// Entries per compare-and-delete job sent to the writer (appends interleave between jobs).
const IDEM_DELETE_CHUNK: usize = 4_096;

/// What one `idem` compaction did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdemCompaction {
    /// entries read
    pub scanned: u64,
    /// entries expired (for at least `IDEM_COMPACTION_GRACE_S`) when scanned
    pub expired: u64,
    /// entries removed (an expired entry taken over by a newer event since the scan is kept)
    pub removed: u64,
    /// entries without a write time (written before `idem` values were dated; dated
    /// `meta/idem_epoch`)
    pub legacy: u64,
}

/// `idem` retention settings of an open store.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IdemSettings {
    pub retention_s: Option<u64>,
    pub epoch_ms: u64,
    pub compaction_interval_ms: u64,
}

/// How long `FjallStore::close` waits for fjall's background work to settle before the last
/// `Database` handle drops (see [`quiesce_fjall`]).
pub const CLOSE_QUIESCE_TIMEOUT: Duration = Duration::from_secs(30);

/// Wait until fjall has no background work, at most `timeout`; returns whether it settled.
///
/// **Why.** fjall 3.1.12's `DatabaseInner::drop` stops its workers with
/// `while active_workers > 0 { sender.send(Close); sleep(10 µs) }` on a `flume::bounded(1_000)`
/// queue. While a worker is busy in a flush or a compaction, nothing drains the queue: the loop fills
/// it and the dropping thread blocks in `send`. When the busy worker takes its last `Close` and exits,
/// the dropping thread may re-read the counter before the worker's guard decremented it, send once
/// more into a full queue no thread drains any more, and block forever (worker 0's blocking re-queue
/// of `Compact` deadlocks the same way). fjall 3.1.13 replaces both sends with `try_send`. Until the
/// store moves to it, the store makes sure no worker is busy when the last handle drops, so the
/// workers take their `Close` at once and the queue never fills.
///
/// **Settled** = no sealed memtable in any keyspace (no flush queued or running: a memtable stays
/// sealed until its flush has written the table), no flush task queued, no compaction running, and
/// the completed-compaction counter unchanged over three polls 5 ms apart (the compaction requests a
/// flush queues have been taken). Call it when nothing writes any more (after the writer stopped).
pub fn quiesce_fjall(db: &Database, timeout: Duration) -> bool {
    use fjall::AbstractTree;
    let handles: Vec<Keyspace> = db.list_keyspace_names().iter().filter_map(|n| db.keyspace(n, KeyspaceCreateOptions::default).ok()).collect();
    let deadline = Instant::now() + timeout;
    let (mut stable, mut last) = (0u32, db.compactions_completed());
    loop {
        let busy = db.outstanding_flushes() > 0 || db.active_compactions() > 0 || handles.iter().any(|k| k.tree.sealed_memtable_count() > 0);
        let done = db.compactions_completed();
        if !busy && done == last {
            stable += 1;
            if stable >= 3 {
                return true;
            }
        } else {
            stable = 0;
        }
        last = done;
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Default page size for `events`; `EventFilter::limit` is clamped to `MAX_PAGE`.
pub const DEFAULT_PAGE: usize = 100;
pub const MAX_PAGE: usize = 1000;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    #[error("fjall: {0}")]
    Fjall(#[from] fjall::Error),
    #[error("corrupt log: {0}")]
    Corrupt(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("writer thread is gone (a previous commit failed); reopen the store")]
    WriterGone,
    #[error("{0}")]
    Other(String),
    /// `StoreConfig::refuse_policy_mismatch`: the store records another policy than the one given
    /// (digests). Raised before any derived state is read or rebuilt.
    #[error("policy mismatch: the store records policy {recorded}, the open was given {given}")]
    PolicyMismatch { recorded: String, given: String },
    /// `StoreConfig::refuse_unrecorded_policy`: the store has events but records no policy, so the
    /// open cannot tell which policy its history was validated under. Raised before any derived
    /// state is read or rebuilt.
    #[error("policy not recorded: the store has events but no meta/policy; the open was given {given}")]
    PolicyNotRecorded { given: String },
    /// The store was written by a release before 0.2.0, under an earlier format name, which this
    /// release does not read. Not corruption: start from an empty data directory (and a new ship
    /// prefix), as the 0.2.0 upgrade notes say.
    #[error("store from before 0.2.0 (format {0:?}): this release does not read it; start from an empty data dir and a new ship prefix")]
    EarlierFormat(String),
}

impl From<StoreError> for PortError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::WriterGone => PortError::Unavailable(e.to_string()),
            other => PortError::Backend(other.to_string()),
        }
    }
}

/// Group-commit settings. The writer thread always drains whatever is already queued into one
/// batch (a sequential single writer never waits). When the first drain finds contention (more
/// than one job queued), it keeps collecting for up to `window` or until `max_events`.
///
/// Default `window` is 0: callers are synchronous (each waits for its ack before sending the
/// next event), so the fsync of the previous batch is the natural coalescing window and an
/// extra hold only adds latency (measured: 8 writers, release build, 0.14 ms/event with
/// window 0 vs 0.83 ms/event with 5 ms). A non-zero window (≤ 5 ms, clamped) helps only
/// pipelined clients that submit without waiting.
#[derive(Clone, Debug)]
pub struct GroupCommit {
    pub window: Duration,
    pub max_events: usize,
    /// Capacity of the submission queue; callers block when it is full (backpressure).
    pub queue: usize,
}

impl Default for GroupCommit {
    fn default() -> Self {
        GroupCommit { window: Duration::ZERO, max_events: 512, queue: 4096 }
    }
}

/// How the store verifies signatures (the first step of core's validation).
pub enum Verification {
    /// Production: BIP-340 signatures + envelope shape (`crate::signed::StaticVerifier`).
    Strict,
    /// A caller-supplied verifier (e.g. one with a different skew window).
    Custom(Box<dyn Verifier>),
    /// Tests only (`test-util`): ids and envelope shape are checked, signatures are not. Records
    /// are framed `verified = 0`; system events get placeholder signatures.
    #[cfg(any(test, feature = "test-util"))]
    IdOnlyForTests,
}

pub struct StoreConfig {
    pub path: PathBuf,
    pub policy: Policy,
    pub verification: Verification,
    /// The service's `system` key, handed to core so its reactions (close, regression reopen)
    /// are signed. The sweeper takes its own signer closure (see `FjallStore::sweep`).
    pub system_signer: Option<Signer>,
    pub group_commit: GroupCommit,
    /// Durability of every append batch that accepts an event or changes derived state:
    /// `SyncAll` for a service; tests may lower it. A batch of rejects only commits `Buffer`.
    pub durability: PersistMode,
    pub cache_size_bytes: u64,
    /// fjall `max_memtable_size` for the `events` keyspace (restart cost ≈ 20 µs per unflushed
    /// event; 8–16 MiB keeps reopen under a second).
    pub events_memtable_bytes: u64,
    /// fjall `max_journaling_size` (≥ 64 MiB): when the journals on disk reach it, fjall flushes the
    /// memtables that pin the oldest journal. Bounds what a reopen replays (and with it the RAM held
    /// in memtables): at fjall's default (512 MiB) the index keyspaces — tens of bytes per event,
    /// never filling a 64 MiB memtable — pinned every journal and a 300 K-event reopen replayed
    /// ~0.5 GB of journal.
    pub max_journaling_bytes: u64,
    /// fjall `max_memtable_size` for `node_state`, the keyspace rewritten on every batch (one entry
    /// per changed node). Bounds its memtable's RAM and the journal replayed on reopen.
    pub node_state_memtable_bytes: u64,
    /// Byte bound (serialized size) of the writer's LRU of `node_state` entries that core validates
    /// and folds against. The working set: nodes being worked on, their parents and blockers.
    pub node_cache_bytes: u64,
    /// Append events of a type core does not know (replay of a log written by a newer minor).
    pub accept_unknown_types: bool,
    /// Append events whose content carries top-level fields core does not define (replay of a log
    /// written by a newer minor). Default false: refused `unknown_field`.
    pub accept_unknown_fields: bool,
    /// `idem` retention in days (default 30, configurable). An entry is live for this long after
    /// the receipt of the event that wrote it; then the client id is free for a different event (an
    /// exact resend is still answered as one while the event is hot). `None` keeps entries forever;
    /// `Some(0)` is refused at open.
    pub idem_retention_days: Option<u32>,
    /// The past bound on `created_at`, handed to core (`Log::past_skew`): an event of a covered
    /// role signed more than `skew_s` before its receipt is refused `past_timestamp` at admission.
    /// Restore and rebuild never re-decide it, so a store written without it (or under another
    /// bound) opens, checks and restores as before. Default `None` in the library; the ticket
    /// service sets it (`store.past_skew_s`). An invalid bound (`skew_s` 0, no role, an unknown
    /// role) is refused at open.
    pub past_skew: Option<crate::signed::PastSkew>,
    /// `sharedcontext/1.3`: the service's org, handed to core (`Log::org_binding`); checked
    /// against `project.created.org_id` only when the policy's `join_keys.enabled` is on. An
    /// admission rule like `past_skew`: nothing on disk records it. Default unbound.
    pub org_binding: crate::work::join_keys::OrgBinding,
    /// How often the sweeper (`FjallStore::sweep`) runs the `idem` compaction; the first sweep
    /// after open runs it. Compaction is garbage collection only: validation applies the window
    /// itself, so when it runs changes no outcome. Default 1 h.
    pub idem_compaction_interval: Duration,
    /// The receipt clock (ms since the epoch) stamped on each append batch; `None` = wall clock.
    /// Tests drive a virtual clock with it (fixture replay); a service sets it from its one clock,
    /// so receipt times, the sweeper, the MCP `now` and an in-process part agree.
    pub clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    /// Fold and check under the policy the store records (`meta/policy`) instead of `policy`,
    /// when it records one (an operator's check of a store it did not write). Default false: a
    /// service opens with its own policy, and `OpenReport::policy` says whether the two agree.
    pub policy_from_store: bool,
    /// Refuse the open (`StoreError::PolicyMismatch`, before any derived state is loaded or
    /// rebuilt) when the store records another policy than `policy`. Default false: a differing
    /// policy is warned about on stderr and the open goes on. The store's `check` bin sets it with
    /// `--policy`, so a wrong flag never rebuilds the derived state under the wrong policy.
    pub refuse_policy_mismatch: bool,
    /// Where open's rebuild reads archived seqs. The fast path never reads it.
    /// `None` (the default): a rebuild of a store that archived fails `seq gap on open`, naming
    /// the segment; a store that never archived is unaffected. The retention module's
    /// `SegmentFrames` fetches and checks segments from its sink.
    pub archive: Option<Arc<dyn crate::store::retention::ArchivedFrames>>,
    /// Refuse the open (`StoreError::PolicyNotRecorded`, before any derived state is loaded or
    /// rebuilt) of a store that has events but records no policy. Default false: such a store opens
    /// with the given policy, unchecked (`StorePolicy::NotRecorded`). An empty store records the
    /// given policy either way.
    pub refuse_unrecorded_policy: bool,
}

/// How the policy an open runs under relates to the one the store records (`meta/policy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorePolicy {
    /// The store records none (created before `meta/policy`): the config's policy is used unchecked.
    NotRecorded,
    /// The config's policy is the recorded one (same digest), or a fresh store just recorded it.
    Matches,
    /// The config's policy differs from the recorded one and was used anyway (`policy_from_store` off).
    Differs,
    /// `policy_from_store`: the recorded policy was used in place of the config's.
    FromStore,
}

impl StorePolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            StorePolicy::NotRecorded => "not_recorded",
            StorePolicy::Matches => "matches",
            StorePolicy::Differs => "differs",
            StorePolicy::FromStore => "from_store",
        }
    }
}

impl StoreConfig {
    /// Production defaults: strict verification, `SyncAll`, no system key.
    pub fn new(path: impl Into<PathBuf>, policy: Policy) -> Self {
        StoreConfig {
            path: path.into(),
            policy,
            verification: Verification::Strict,
            system_signer: None,
            group_commit: GroupCommit::default(),
            durability: PersistMode::SyncAll,
            cache_size_bytes: 64 * 1024 * 1024,
            events_memtable_bytes: 16 * 1024 * 1024,
            max_journaling_bytes: 64 * 1024 * 1024,
            node_state_memtable_bytes: 16 * 1024 * 1024,
            node_cache_bytes: 16 * 1024 * 1024,
            accept_unknown_types: false,
            accept_unknown_fields: false,
            idem_retention_days: Some(30),
            past_skew: None,
            org_binding: crate::work::join_keys::OrgBinding::Unbound,
            idem_compaction_interval: Duration::from_secs(3_600),
            clock: None,
            policy_from_store: false,
            refuse_policy_mismatch: false,
            archive: None,
            refuse_unrecorded_policy: false,
        }
    }
    /// Test defaults (`test-util`): placeholder signatures accepted.
    #[cfg(any(test, feature = "test-util"))]
    pub fn for_tests(path: impl Into<PathBuf>, policy: Policy) -> Self {
        Self::new(path, policy).verification(Verification::IdOnlyForTests)
    }
    pub fn verification(mut self, v: Verification) -> Self {
        self.verification = v;
        self
    }
    pub fn system_signer(mut self, s: Signer) -> Self {
        self.system_signer = Some(s);
        self
    }
    pub fn durability(mut self, d: PersistMode) -> Self {
        self.durability = d;
        self
    }
    pub fn group_commit(mut self, g: GroupCommit) -> Self {
        self.group_commit = g;
        self
    }
    pub fn idem_retention_days(mut self, days: Option<u32>) -> Self {
        self.idem_retention_days = days;
        self
    }
    /// The past bound on `created_at` (see `past_skew`; `None`: no lower bound).
    pub fn past_skew(mut self, bound: Option<crate::signed::PastSkew>) -> Self {
        self.past_skew = bound;
        self
    }
    /// The service's org, checked against `project.created.org_id` (see `org_binding`).
    pub fn org_binding(mut self, org: crate::work::join_keys::OrgBinding) -> Self {
        self.org_binding = org;
        self
    }
    /// Use the policy the store records, when it records one (see `policy_from_store`).
    pub fn policy_from_store(mut self) -> Self {
        self.policy_from_store = true;
        self
    }
    /// Refuse a store that records another policy (see `refuse_policy_mismatch`).
    pub fn refuse_policy_mismatch(mut self) -> Self {
        self.refuse_policy_mismatch = true;
        self
    }
    /// Read archived seqs from `source` when open must rebuild (see `archive`).
    pub fn archive(mut self, source: Arc<dyn crate::store::retention::ArchivedFrames>) -> Self {
        self.archive = Some(source);
        self
    }
    /// Refuse a store with events and no recorded policy (see `refuse_unrecorded_policy`).
    pub fn refuse_unrecorded_policy(mut self) -> Self {
        self.refuse_unrecorded_policy = true;
        self
    }
}

/// The policy recorded in `meta/policy`, if any.
fn read_recorded_policy(ks: &Keyspaces) -> Result<Option<Policy>, StoreError> {
    match ks.meta.get(META_POLICY)? {
        None => Ok(None),
        Some(v) => serde_json::from_slice(&v).map(Some).map_err(|e| StoreError::Corrupt(format!("meta/policy: {}", crate::work::policy::describe_error(&String::from_utf8_lossy(&v), &e)))),
    }
}

/// The keyspaces (`docs/store/store.md`, Layout). Cloneable handles, usable from any thread.
#[derive(Clone)]
pub struct Keyspaces {
    pub events: Keyspace,            // seq (u64 BE) → frame                      truth
    pub event_by_id: Keyspace,       // id (32) → seq                             index
    pub events_by_node: Keyspace,    // node_id ‖ seq → ()                        index
    pub events_by_project: Keyspace, // project_id ‖ seq → ()                     index
    pub idem: Keyspace,              // pubkey (32) ‖ client_id → id (32)         index (validation)
    pub claims_live: Keyspace,       // lease_until_ms ‖ node_id → claim id (32)  sweeper index
    pub claim_by_node: Keyspace,     // node_id → lease_until_ms ‖ claim id       index
    pub node_state: Keyspace,        // node_id → NodeStateEntry JSON             cache
    pub blobs: Keyspace,             // digest → bytes                            content
    pub rejects: Keyspace,           // reject counter (u64 BE) → reason ‖ 0 ‖ body
    pub meta: Keyspace,              // format, node_state_version, fold, project_state, ship_checkpoint
    pub cost_totals: Keyspace,       // scope ‖ unit ‖ window → total (i64 BE)  derived
}

impl Keyspaces {
    fn open(db: &Database, events_memtable: u64, node_state_memtable: u64) -> fjall::Result<Self> {
        let ks = |n: &str| db.keyspace(n, KeyspaceCreateOptions::default);
        Ok(Keyspaces {
            events: db.keyspace("events", move || KeyspaceCreateOptions::default().max_memtable_size(events_memtable))?,
            event_by_id: db.keyspace("event_by_id", || KeyspaceCreateOptions::default().expect_point_read_hits(true))?,
            events_by_node: ks("events_by_node")?,
            events_by_project: ks("events_by_project")?,
            idem: ks("idem")?,
            claims_live: ks("claims_live")?,
            claim_by_node: ks("claim_by_node")?,
            node_state: db.keyspace("node_state", move || KeyspaceCreateOptions::default().max_memtable_size(node_state_memtable))?,
            blobs: ks("blobs")?,
            rejects: ks("rejects")?,
            meta: ks("meta")?,
            cost_totals: ks("cost_totals")?,
        })
    }

    pub fn head(&self) -> u64 {
        self.events.last_key_value().and_then(|g| g.key().ok()).map(|k| seq_from_key(&k)).unwrap_or(0)
    }

    pub fn get_record(&self, seq: u64) -> Result<Option<Record>, StoreError> {
        match self.events.get(seq_key(seq))? {
            Some(v) => decode_record(&v).map(Some).map_err(StoreError::Corrupt),
            None => Ok(None),
        }
    }

    pub fn ship_checkpoint(&self) -> Result<u64, StoreError> {
        Ok(self.meta.get(META_SHIP_CHECKPOINT)?.map(|v| seq_from_key(&v)).unwrap_or(0))
    }

    /// The project id, from the first `events_by_project` key (one project per log).
    pub fn project_id(&self) -> Option<String> {
        let k = self.events_by_project.first_key_value()?.key().ok()?;
        if k.len() < 8 {
            return None;
        }
        Some(String::from_utf8_lossy(&k[..k.len() - 8]).to_string())
    }
}

/// Store format 4: move the cost totals of `meta/project_state` (`project.org.costs`) into
/// the `cost_totals` keyspace, rewrite the header without them and mark the format 4 — one batch,
/// `SyncAll`, so a crash leaves either the old format with the old header or the new one. Returns
/// how many totals moved. O(cost totals); no event is read.
pub(crate) fn migrate_to_v4(db: &Database, ks: &Keyspaces) -> Result<u64, StoreError> {
    let mut wb = db.batch().durability(Some(PersistMode::SyncAll));
    let mut moved = 0u64;
    if let Some(v) = ks.meta.get(META_PROJECT_STATE)? {
        let mut pm: ProjectMeta = serde_json::from_slice(&v).map_err(|e| StoreError::Corrupt(format!("meta/project_state: {e}")))?;
        if let Some(pr) = pm.project.as_mut() {
            for (scope, units) in std::mem::take(&mut pr.org.costs) {
                for (unit, windows) in units {
                    for (window, total) in windows {
                        wb.insert(&ks.cost_totals, cost_key(&scope, &unit, &window), cost_value(total));
                        moved += 1;
                    }
                }
            }
        }
        if moved > 0 {
            wb.insert(&ks.meta, META_PROJECT_STATE, serde_json::to_vec(&pm).expect("project meta serializes"));
        }
    }
    wb.insert(&ks.meta, META_FORMAT, STORE_FORMAT);
    wb.commit()?;
    Ok(moved)
}

/// The cost totals in the nested form of `OrgState.costs` (scope → unit → window → total).
pub type CostMap = BTreeMap<String, BTreeMap<String, BTreeMap<String, i64>>>;

fn read_cost_totals(ks: &Keyspaces) -> Result<CostMap, StoreError> {
    let mut out = CostMap::new();
    for g in ks.cost_totals.iter() {
        let (k, v) = g.into_inner()?;
        let (s, u, w) = decode_cost_key(&k).ok_or_else(|| StoreError::Corrupt("cost_totals: undecodable key".into()))?;
        let t = decode_cost_value(&v).ok_or_else(|| StoreError::Corrupt("cost_totals: undecodable value".into()))?;
        out.entry(s).or_default().entry(u).or_default().insert(w, t);
    }
    Ok(out)
}

/// A project header without its cost totals (what a v4 store keeps in `meta/project_state`).
fn header_without_costs(p: Option<&crate::work::fold::ProjectInfo>) -> Option<crate::work::fold::ProjectInfo> {
    p.cloned().map(|mut p| {
        p.org.costs.clear();
        p
    })
}

// ---- the writer-owned core -----------------------------------------------------------------

/// Events folded per chunk when the derived state is rebuilt (bounds the batch held in memory).
const REBUILD_CHUNK: usize = 10_000;

/// Everything only the writer thread touches: core's log over `FjallState`, and the counters.
struct Core {
    db: Database,
    log: Log<FjallState>,
    next_reject: u64,
    durability: PersistMode,
    clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    /// The configuration verifies signatures (`Strict`/`Custom`): frames are written `verified = 1`
    /// and open re-verifies frames that were appended without verification (`verified = 0`).
    verified: bool,
    /// `claim_next` candidates: open, non-goal, unclaimed, ungated nodes in a claimable
    /// state. Built on the first `claim_next`/`reserve_next` by one scan of `node_state`, then kept
    /// current from every committed batch; dropped (rebuilt on demand) when a batch changes the
    /// project header (`project.policy_set` may change `claimable_states`). Blockers and the handoff
    /// grace are checked when a node is picked, not here.
    candidates: Option<BTreeSet<String>>,
    /// Two-phase `claim_next` reservations (in memory, operational, never authority).
    reservations: Reservations,
    idem: IdemSettings,
    /// Archived frames for a rebuild (`StoreConfig::archive`).
    archive: Option<Arc<dyn crate::store::retention::ArchivedFrames>>,
    /// The store's counters; the writer counts its commits here.
    metrics: Arc<crate::store::metrics::StoreMetrics>,
}

/// A `claim_next` candidate before the blocker and viewer checks (see `Core::candidates`).
fn is_candidate(params: &PolicyParams, n: &NodeState) -> bool {
    !n.is_goal() && !n.is_closed() && n.claim.is_none() && n.gate.is_none() && params.claimable_states.iter().any(|s| s == &n.state)
}

/// A rebuild in progress (`Core::rebuild`).
struct RebuildState {
    batch: Batch,
    /// The next seq the fold takes.
    expected: u64,
    /// Frames appended without verification (hot or archived).
    unverified: u64,
    /// Frames read from archived segments.
    archived: u64,
}

/// What `open` did.
#[derive(Clone, Copy, Debug, Default)]
struct OpenStats {
    folded: u64,
    events_read: u64,
    archived_read: u64,
    rebuilt: bool,
}

impl Core {
    fn ks(&self) -> &Keyspaces {
        &self.log.source.ks
    }
    fn head(&self) -> u64 {
        self.log.source.head()
    }

    /// Validate through core and stage one event (plus core's reactions) into `batch`; journal
    /// rejects into `wb`.
    fn stage_append(&mut self, wb: &mut OwnedWriteBatch, batch: &mut Batch, raw: &str, received_at_ms: u64) -> Result<Appended, Reject> {
        // An idempotency hit may be served before verification when the stored id equals the
        // presented id (the stored event was verified when it was appended). A different event on a
        // used client id goes on to core, which rejects it as `duplicate`.
        if let Ok(ev) = serde_json::from_str::<Event>(raw) {
            if let Some(cid) = ev.client_id() {
                let v = self.log.view(batch);
                if let Some(id) = v.idem(&ev.pubkey, cid) {
                    if id == ev.id && ev.id_matches() {
                        if let Some(seq) = v.event_seq(&id) {
                            return Ok(Appended { seq, id, new: false, reactions: vec![], lease_until: None });
                        }
                    }
                }
            }
        }
        let before = batch.events.len();
        let r = self.log.stage(batch, raw, received_at_ms / 1000);
        self.journal_rejects(wb, received_at_ms);
        match r {
            Ok(CoreAppended::New { seq, id, .. }) => {
                let reactions = batch.events[before..]
                    .iter()
                    .filter(|s| s.seq != seq)
                    .map(|s| EventRecord { seq: s.seq, received_at_ms, verified: self.verified, policy_version: s.policy_version.clone(), event: serde_json::to_value(&s.event).expect("event to value") })
                    .collect();
                let lease_until = self.lease_until(batch, before, seq);
                Ok(Appended { seq, id, new: true, reactions, lease_until })
            }
            Ok(CoreAppended::Duplicate { seq, id }) => Ok(Appended { seq, id, new: false, reactions: vec![], lease_until: None }),
            Err(r) => Err(Reject { reason: r.reason, detail: r.detail }),
        }
    }

    /// One `claim_next` inside the writer's critical section: rank (once per batch), pick, ask the
    /// caller's signer for its `claim.taken` on the picked node, validate and stage it.
    #[allow(clippy::too_many_arguments)]
    fn stage_claim_next(&mut self, wb: &mut OwnedWriteBatch, batch: &mut Batch, ranked: &mut Option<Vec<(RankKey, String)>>, pubkey: &str, filter: &ClaimFilter, sign: ClaimSigner, received_at_ms: u64) -> Result<Option<ClaimedNext>, PortError> {
        let list = match ranked.take() {
            Some(l) => l,
            None => self.ranked(batch)?,
        };
        self.reservations.prune(received_at_ms);
        let before = batch.events.len();
        // the caller's code runs on the writer thread: a panic in it must not take the writer down
        let panicked = std::cell::Cell::new(false);
        let guarded = |node: &str| match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sign(node))) {
            Ok(raw) => raw,
            Err(_) => {
                panicked.set(true);
                String::new()
            }
        };
        let r = self.log.claim_next_into(batch, &list, pubkey, filter, &self.reservations, received_at_ms / 1000, received_at_ms, guarded);
        *ranked = Some(list);
        self.journal_rejects(wb, received_at_ms);
        if panicked.get() {
            return Err(PortError::Backend("claim_next: the caller's signer panicked; nothing was appended".into()));
        }
        match r {
            Ok(Some(c)) => {
                let appended = match c.appended {
                    CoreAppended::New { seq, id, .. } => {
                        let reactions = batch.events[before..]
                            .iter()
                            .filter(|s| s.seq != seq)
                            .map(|s| EventRecord { seq: s.seq, received_at_ms, verified: self.verified, policy_version: s.policy_version.clone(), event: serde_json::to_value(&s.event).expect("event to value") })
                            .collect();
                        let lease_until = self.lease_until(batch, before, seq);
                        Appended { seq, id, new: true, reactions, lease_until }
                    }
                    CoreAppended::Duplicate { seq, id } => Appended { seq, id, new: false, reactions: vec![], lease_until: None },
                };
                Ok(Some(ClaimedNext { node: c.node, appended }))
            }
            Ok(None) => Ok(None),
            Err(r) => Err(port_reject(r)),
        }
    }

    /// The lease end (seconds) of the claim the event staged at `seq` (at or after `from` in the batch) took or renewed, read from
    /// the batch's view of the fold; `None` unless it is a `claim.taken` / `claim.renewed` whose
    /// signer holds the node's claim after it.
    fn lease_until(&self, batch: &Batch, from: usize, seq: u64) -> Option<u64> {
        let ev = &batch.events[from..].iter().find(|s| s.seq == seq)?.event;
        if !matches!(ev.event_type(), Some("claim.taken" | "claim.renewed")) {
            return None;
        }
        let node = self.log.view(batch).node(ev.node_id()?)?;
        let claim = node.claim.as_ref()?;
        (claim.holder == ev.pubkey).then_some(claim.lease_until)
    }

    /// Move core's in-memory reject journal (the client's reject, and any refused reaction) into
    /// the `rejects` keyspace, each under its own counter.
    fn journal_rejects(&mut self, wb: &mut OwnedWriteBatch, received_at_ms: u64) {
        for r in std::mem::take(&mut self.log.rejects) {
            let body = RejectBody { received_at_ms, detail: r.detail, raw: r.raw };
            wb.insert(&self.log.source.ks.rejects, seq_key(self.next_reject), encode_reject(&r.reason.to_string(), &body));
            self.next_reject += 1;
        }
    }

    /// Write a staged batch, commit it, then install it in memory. A read error latched while the
    /// batch was staged fails it (validation may have taken an I/O error for "absent").
    fn commit_batch(&mut self, mut wb: OwnedWriteBatch, batch: Batch, frames: Frames) -> Result<(), StoreError> {
        if let Some(e) = self.log.source.take_error() {
            return Err(StoreError::Other(format!("read failed while staging the batch: {e}")));
        }
        // claim_next upkeep, computed before `prepare` consumes the batch, applied after the commit
        let project_changed = batch.project().is_some();
        let candidate_moves: Vec<(String, bool)> = if self.candidates.is_some() && !project_changed {
            let params = self.log.effective_params();
            batch.nodes.iter().map(|(id, n)| (id.clone(), is_candidate(&params, n))).collect()
        } else {
            vec![]
        };
        let spent: Vec<String> = batch.nodes.iter().filter(|(_, n)| n.claim.is_some() || n.is_closed()).map(|(id, _)| id.clone()).collect();
        let prepared = self.log.source.prepare(&mut wb, batch, frames)?;
        if let Some(e) = self.log.source.take_error() {
            return Err(StoreError::Other(format!("read failed while writing the batch: {e}")));
        }
        wb.commit()?;
        self.log.source.install(prepared);
        if project_changed {
            self.candidates = None;
        } else if let Some(set) = self.candidates.as_mut() {
            for (id, yes) in candidate_moves {
                if yes {
                    set.insert(id);
                } else {
                    set.remove(&id);
                }
            }
        }
        for id in spent {
            self.reservations.remove(&id);
        }
        Ok(())
    }

    /// `idem` compaction, writer side: remove each scanned entry whose value is still the scanned
    /// one (an entry taken over by a newer event since the scan is kept). Its own batch, between
    /// append batches; `Buffer` durability (a removal lost in a crash is redone by the next run).
    fn delete_idem(&mut self, entries: &[(Vec<u8>, Vec<u8>)]) -> Result<u64, StoreError> {
        let mut wb = self.db.batch().durability(Some(PersistMode::Buffer));
        let mut n = 0u64;
        for (k, v) in entries {
            if self.ks().idem.get(k)?.is_some_and(|cur| cur[..] == v[..]) {
                wb.remove(&self.ks().idem, k.as_slice());
                n += 1;
            }
        }
        wb.commit()?;
        Ok(n)
    }

    /// The `claim_next` candidate set, built on first use (one scan of `node_state`).
    fn ensure_candidates(&mut self) -> Result<(), StoreError> {
        if self.candidates.is_some() {
            return Ok(());
        }
        let params = self.log.effective_params();
        let mut set = BTreeSet::new();
        for g in self.ks().node_state.iter() {
            let (k, v) = g.into_inner()?;
            let e: NodeStateEntry = serde_json::from_slice(&v).map_err(|e| StoreError::Corrupt(format!("node_state: {e}")))?;
            if is_candidate(&params, &e.node) {
                set.insert(String::from_utf8_lossy(&k).to_string());
            }
        }
        self.candidates = Some(set);
        Ok(())
    }

    /// The candidates ranked in `next()` order as `batch` sees them (once per group-committed batch).
    fn ranked(&mut self, batch: &Batch) -> Result<Vec<(RankKey, String)>, StoreError> {
        self.ensure_candidates()?;
        let ids: Vec<String> = self.candidates.as_ref().map(|s| s.iter().cloned().collect()).unwrap_or_default();
        Ok(self.log.rank_claimable(batch, ids))
    }

    /// Restore path: re-admit shipped frames through core's validation (reactions off: they are in
    /// the log as their own events), keep the frames verbatim (seq, received_at, verified), and
    /// write every index with the live writer. Segments come from outside the pod, so they are
    /// re-verified (signatures under the configured verifier) and re-validated, not trusted.
    fn restore_frames(&mut self, items: &[(u64, Vec<u8>)]) -> Result<(), StoreError> {
        let wb = self.db.batch().durability(Some(PersistMode::Buffer));
        let mut batch = Batch::new();
        let mut frames: HashMap<u64, Vec<u8>> = HashMap::with_capacity(items.len());
        for (seq, frame) in items {
            let rec = decode_record(frame).map_err(StoreError::Corrupt)?;
            if !rec.event.id_matches() {
                return Err(StoreError::Corrupt(format!("restore: id mismatch at seq {seq}")));
            }
            let expected = self.log.view(&batch).head() + 1;
            if *seq != expected {
                return Err(StoreError::Corrupt(format!("restore: expected seq {expected}, got {seq}")));
            }
            let raw = serde_json::to_string(&rec.event).expect("event serializes");
            match self.log.stage_replay(&mut batch, &raw, rec.received_at_ms / 1000) {
                Ok(CoreAppended::New { seq: got, .. }) if got == *seq => {}
                Ok(CoreAppended::New { seq: got, .. }) => return Err(StoreError::Corrupt(format!("restore: seq {seq} landed at {got}"))),
                Ok(CoreAppended::Duplicate { .. }) => return Err(StoreError::Corrupt(format!("restore: seq {seq} is a duplicate of an earlier event"))),
                Err(e) => {
                    self.log.rejects.clear();
                    return Err(StoreError::Corrupt(format!("restore: core rejected seq {seq} ({}): {} {:?} — core version drift or a damaged log", rec.event.event_type().unwrap_or("?"), e.reason, e.detail)));
                }
            }
            frames.insert(*seq, frame.clone());
        }
        self.commit_batch(wb, batch, Frames::Verbatim(&frames))
    }

    /// Bring the derived state (`node_state`, claim indexes, `meta/fold`, `meta/project_state`) in
    /// line with `events`. Fast path: `meta` says it is current → load O(meta + live claims) and
    /// start; no event is read (unless frames appended without verification must be re-verified).
    /// Otherwise rebuild it by streaming `events` once through core's fold.
    fn open_state(&mut self) -> Result<OpenStats, StoreError> {
        let head = self.ks().head();
        let version_ok = self.ks().meta.get(META_NODE_STATE_VERSION)?.map(|v| v.len() == 4 && u32::from_be_bytes(v[..4].try_into().unwrap()) == NODE_STATE_VERSION).unwrap_or(false);
        let fold = FjallState::read_fold_meta(self.ks())?;
        if head == 0 && fold.map(|f| f.folded_to == 0).unwrap_or(true) {
            // fresh store (or one that never appended): stamp the layout, nothing to fold
            self.init_fresh()?;
            return Ok(OpenStats::default());
        }
        if version_ok && fold.map(|f| f.folded_to == head).unwrap_or(false) {
            self.log.source.load()?;
            let mut stats = OpenStats::default();
            if self.verified && self.log.source.fold_meta().unverified_frames > 0 {
                stats.events_read = self.reverify_unverified_frames()?;
            }
            return Ok(stats);
        }
        self.rebuild()
    }

    fn init_fresh(&mut self) -> Result<(), StoreError> {
        let ks = self.ks();
        ks.meta.insert(META_NODE_STATE_VERSION, NODE_STATE_VERSION.to_be_bytes())?;
        ks.meta.insert(META_FOLD, FoldMeta::default().encode())?;
        self.log.source.reset();
        Ok(())
    }

    /// Stream the log once: `events`, with the archived seqs merged back in from
    /// `StoreConfig::archive` in seq order. Recompute every id (torn/corrupt
    /// frames), re-verify frames appended without verification when this configuration verifies,
    /// fold through `Log::restore_into` (no validation: these events were validated when
    /// appended), write the derived state in chunks of `REBUILD_CHUNK` events. A crash
    /// mid-rebuild leaves `meta/fold` behind the head, so the next open rebuilds again.
    ///
    /// Archived frames only feed the fold: `Frames::OnDisk` writes no event index for them, so
    /// the hot keyspaces stay as the tombstone left them. The archive index is the authority for
    /// which seqs are archived: each run must start exactly at the next expected seq, end before
    /// the next hot seq, and be covered frame by frame by what the source returns.
    fn rebuild(&mut self) -> Result<OpenStats, StoreError> {
        {
            let ks = self.ks();
            ks.meta.remove(META_FOLD)?;
            ks.meta.remove(META_PROJECT_STATE)?;
            ks.meta.remove(META_NODE_STATE_VERSION)?;
            self.db.persist(PersistMode::SyncAll)?;
            ks.node_state.clear()?;
            ks.claims_live.clear()?;
            ks.claim_by_node.clear()?;
            ks.cost_totals.clear()?;
        }
        self.log.source.reset();
        let arch = crate::store::retention::archived_index(&self.db)?;
        let source = self.archive.clone();
        let mut st = RebuildState { batch: Batch::new(), expected: 1, unverified: 0, archived: 0 };
        let events = self.ks().events.clone();
        crate::store::retention::walk_log(&events, arch.as_ref(), source.as_deref(), "seq gap on open", |seq, frame, segment| {
            self.rebuild_frame(&mut st, seq, frame)?;
            if segment.is_some() {
                st.archived += 1;
            }
            Ok(())
        })?;
        if !st.batch.events.is_empty() {
            let rest = std::mem::take(&mut st.batch);
            self.commit_batch(self.db.batch().durability(Some(PersistMode::Buffer)), rest, Frames::OnDisk)?;
        }
        let head = st.expected - 1;
        self.log.source.set_unverified_frames(st.unverified);
        let ks = self.ks();
        ks.meta.insert(META_FOLD, self.log.source.fold_meta().encode())?;
        ks.meta.insert(META_NODE_STATE_VERSION, NODE_STATE_VERSION.to_be_bytes())?;
        self.db.persist(PersistMode::SyncAll)?;
        Ok(OpenStats { folded: head, events_read: head, archived_read: st.archived, rebuilt: true })
    }

    /// One frame of a rebuild, hot or archived: check, re-verify if due, fold, commit a full chunk.
    fn rebuild_frame(&mut self, st: &mut RebuildState, seq: u64, frame: &[u8]) -> Result<(), StoreError> {
        let rec = decode_record(frame).map_err(StoreError::Corrupt)?;
        if !rec.event.id_matches() {
            return Err(StoreError::Corrupt(format!("torn/corrupt event at seq {seq}: id mismatch")));
        }
        if !rec.verified {
            st.unverified += 1;
            if self.verified {
                self.verify_frame(seq, &rec)?;
            }
        }
        self.log.restore_into(&mut st.batch, &rec.stored(seq)).map_err(|e| StoreError::Corrupt(format!("rebuild: seq {seq}: {} {:?}", e.reason, e.detail)))?;
        if st.batch.events.len() >= REBUILD_CHUNK {
            let full = std::mem::take(&mut st.batch);
            self.commit_batch(self.db.batch().durability(Some(PersistMode::Buffer)), full, Frames::OnDisk)?;
        }
        st.expected += 1;
        Ok(())
    }

    fn verify_frame(&self, seq: u64, rec: &Record) -> Result<(), StoreError> {
        let raw = serde_json::to_string(&rec.event).expect("event serializes");
        self.log.verifier().verify(&raw, rec.received_at_ms / 1000).map_err(|r| StoreError::Corrupt(format!("seq {seq} was appended without signature verification and does not verify now: {r}")))
    }

    /// Fast-path open of a store holding frames appended without verification, under a
    /// configuration that verifies: re-verify exactly those frames. Returns the frames read.
    fn reverify_unverified_frames(&self) -> Result<u64, StoreError> {
        let mut read = 0u64;
        for g in self.ks().events.iter() {
            let (k, v) = g.into_inner()?;
            read += 1;
            let (_, verified, _) = split_record(&v).map_err(StoreError::Corrupt)?;
            if !verified {
                let rec = decode_record(&v).map_err(StoreError::Corrupt)?;
                self.verify_frame(seq_from_key(&k), &rec)?;
            }
        }
        Ok(read)
    }

    /// History re-verification over the stored log (see `FjallStore::verify_history`).
    fn verify_history(&self) -> Result<Result<usize, (u64, RejectReason)>, StoreError> {
        let mut err = None;
        let events = self.ks().events.iter().map_while(|g| {
            let r = g.into_inner().map_err(StoreError::from).and_then(|(k, v)| decode_record(&v).map(|r| r.stored(seq_from_key(&k))).map_err(StoreError::Corrupt));
            match r {
                Ok(s) => Some(s),
                Err(e) => {
                    err = Some(e);
                    None
                }
            }
        });
        let out = crate::work::log::verify_history(self.log.verifier(), &self.log.policy, self.log.source.registry_versions(), events);
        match err {
            Some(e) => Err(e),
            None => Ok(out),
        }
    }

    /// Operator / test check: fold the whole log afresh (fold-only, no events kept in memory) and
    /// compare every derived artefact with it — each `node_state` entry (node, linked changes,
    /// `folded_to_seq`), the claim indexes, `meta/fold`, `meta/project_state`, the policy version
    /// each frame records, and the writer's in-memory head, project, registry versions and
    /// open-claims index. Empty = consistent.
    /// O(events) time, O(nodes) memory; not for the hot path.
    ///
    /// Archived seqs are folded back in from `archive`; without one, a store
    /// that archived fails with `seq gap` and names the segment instead of reporting every node
    /// with archived events as different.
    fn check_node_state(&self, archive: Option<&dyn crate::store::retention::ArchivedFrames>) -> Result<Vec<String>, StoreError> {
        let policy = &self.log.policy;
        let mut chk = Log::with_source(policy.clone(), Box::new(AcceptAll), None, MemState::fold_only(policy));
        chk.policy_docs = self.log.policy_docs.clone();
        chk.params = self.log.params.clone();
        let mut last: HashMap<String, u64> = HashMap::new();
        let mut head = 0u64;
        let mut policy_bad: Vec<String> = vec![];
        let arch = crate::store::retention::archived_index(&self.db)?;
        crate::store::retention::walk_log(&self.ks().events, arch.as_ref(), archive, "seq gap", |seq, frame, _| {
            let rec = decode_record(frame).map_err(StoreError::Corrupt)?;
            if !rec.event.id_matches() {
                return Err(StoreError::Corrupt(format!("check: torn/corrupt event at seq {seq}: id mismatch")));
            }
            let mut b = Batch::new();
            // a recorded policy version equals the one the replay computes (frames written before
            // frames recorded a policy version carry none)
            let want = chk.policy_version_next(&b);
            if let Some(got) = rec.policy_version.as_deref().filter(|g| *g != want) {
                policy_bad.push(format!("seq {seq}: policy version {got}, the replay computes {want}"));
            }
            chk.restore_into(&mut b, &rec.stored(seq)).map_err(|e| StoreError::Corrupt(format!("check: seq {seq}: {}", e.reason)))?;
            for (n, s) in &b.last_touch {
                last.insert(n.clone(), *s);
            }
            chk.source.apply(b);
            head = seq;
            Ok(())
        })?;
        let st = &chk.source.state;
        let ks = self.ks();
        let mut bad = policy_bad;
        let mut claimed = 0usize;
        for (id, ns) in &st.nodes {
            match ks.node_state.get(id.as_bytes())? {
                Some(v) => match serde_json::from_slice::<NodeStateEntry>(&v) {
                    Ok(e) => {
                        if &e.node != ns {
                            bad.push(format!("{id}: cache differs from fold"));
                        }
                        if e.changes_for != st.changes_for.get(id).cloned().unwrap_or_default() {
                            bad.push(format!("{id}: changes_for differs from fold"));
                        }
                        if Some(e.folded_to_seq) != last.get(id).copied() {
                            bad.push(format!("{id}: folded_to_seq {} but the fold last changed it at {:?}", e.folded_to_seq, last.get(id)));
                        }
                    }
                    Err(e) => bad.push(format!("{id}: undecodable cache entry: {e}")),
                },
                None => bad.push(format!("{id}: missing from cache")),
            }
            let want = ns.claim.as_ref().map(|c| (c.lease_until * 1000, id_bytes(&c.claim_event)));
            let got = ks.claim_by_node.get(id.as_bytes())?.and_then(|v| decode_claim_by_node(&v));
            if want != got {
                bad.push(format!("{id}: claim_by_node {got:?}, fold says {want:?}"));
            }
            if let Some((lu, cid)) = want {
                claimed += 1;
                match ks.claims_live.get(claims_live_key(lu, id))? {
                    Some(v) if v[..] == cid[..] => {}
                    other => bad.push(format!("{id}: claims_live entry {:?}", other.map(|v| hex::encode(&v[..])))),
                }
            }
        }
        let cached = ks.node_state.len()?;
        if cached != st.nodes.len() {
            bad.push(format!("cache has {cached} entries, fold has {}", st.nodes.len()));
        }
        if ks.claim_by_node.len()? != claimed || ks.claims_live.len()? != claimed {
            bad.push(format!("claim indexes have {}/{} entries, fold has {claimed} live claims", ks.claim_by_node.len()?, ks.claims_live.len()?));
        }
        match FjallState::read_fold_meta(ks)? {
            Some(f) if f.folded_to == head && f.nodes == st.nodes.len() as u64 => {}
            other => bad.push(format!("meta/fold {other:?}, fold has head {head} and {} nodes", st.nodes.len())),
        }
        let pm: ProjectMeta = match ks.meta.get(META_PROJECT_STATE)? {
            Some(v) => serde_json::from_slice(&v).map_err(|e| StoreError::Corrupt(e.to_string()))?,
            None => ProjectMeta::default(),
        };
        let want_regs = chk.registry_versions()[1..].to_vec();
        // the header carries no cost totals; they are compared with the keyspace below
        let want_header = header_without_costs(st.project.as_ref());
        if pm.project != want_header || pm.skipped != st.skipped || pm.registries != want_regs {
            bad.push("meta/project_state differs from fold".into());
        }
        let want_costs = st.project.as_ref().map(|p| p.org.costs.clone()).unwrap_or_default();
        let got_costs = read_cost_totals(ks)?;
        if got_costs != want_costs {
            let flat = |m: &CostMap| -> BTreeMap<(String, String, String), i64> { m.iter().flat_map(|(s, u)| u.iter().flat_map(move |(un, w)| w.iter().map(move |(wn, t)| ((s.clone(), un.clone(), wn.clone()), *t)))).collect() };
            let (g, w) = (flat(&got_costs), flat(&want_costs));
            let diff: Vec<String> = w.iter().filter(|(k, t)| g.get(*k) != Some(t)).map(|(k, t)| format!("{k:?}: fold {t}, keyspace {:?}", g.get(k))).chain(g.iter().filter(|(k, _)| !w.contains_key(*k)).map(|(k, t)| format!("{k:?}: keyspace {t}, not in the fold"))).take(5).collect();
            bad.push(format!("cost_totals differ from fold ({} vs {} totals): {}", g.len(), w.len(), diff.join("; ")));
        }
        let src = &self.log.source;
        if src.head() != head || src.project() != want_header.as_ref() || src.skipped() != st.skipped.as_slice() || src.registry_versions()[1..] != want_regs[..] {
            bad.push("writer's in-memory head/project/registries differ from fold".into());
        }
        if src.open_claims_index() != &st.open_claims {
            bad.push(format!("writer's open-claims index {:?} differs from fold {:?}", src.open_claims_index(), st.open_claims));
        }
        Ok(bad)
    }
}

// ---- the writer thread ---------------------------------------------------------------------

enum Job {
    Append { raw: String, reply: mpsc::Sender<Result<Appended, PortError>> },
    Batch { raws: Vec<String>, reply: mpsc::Sender<Result<Vec<Result<Appended, Reject>>, PortError>> },
    CheckNodeState { archive: Option<Arc<dyn crate::store::retention::ArchivedFrames>>, reply: mpsc::Sender<Result<Vec<String>, PortError>> },
    CacheStats { reply: mpsc::Sender<Result<CacheStats, PortError>> },
    VerifyHistory { reply: mpsc::Sender<Result<Result<usize, (u64, RejectReason)>, PortError>> },
    SetCheckpoint { seq: u64, reply: mpsc::Sender<Result<(), PortError>> },
    ClaimNext { pubkey: String, filter: ClaimFilter, sign: ClaimSigner, reply: mpsc::Sender<Result<Option<ClaimedNext>, PortError>> },
    Reserve { pubkey: String, filter: ClaimFilter, ttl_ms: u64, reply: mpsc::Sender<Result<Option<Reservation>, PortError>> },
    /// `idem` compaction: compare-and-delete these scanned `(key, value)` entries.
    IdemDelete { entries: Vec<(Vec<u8>, Vec<u8>)>, reply: mpsc::Sender<Result<u64, PortError>> },
    /// MCP `close(node, run_id?)`: evaluate the close rule now, at `at` (seconds); the system close
    /// (if the rule holds) is staged in the batch and shares its `SyncAll`.
    CloseNow { node: String, run_id: Option<String>, at: u64, reply: mpsc::Sender<Result<CloseOutcome, PortError>> },
    /// Retention: drop archived seqs from the hot keyspaces. Checked and
    /// committed after the batch it arrived with, so no append lands between check and commit.
    Tombstone { batch: crate::store::retention::OwnedTombstoneBatch, reply: mpsc::Sender<Result<crate::store::retention::TombstoneReport, StoreError>> },
    Shutdown,
}

/// The caller's signer for `claim_next`: given the picked node id, return the caller's signed
/// `claim.taken` on it (NIP-01 JSON). Runs on the writer thread, inside its critical section.
pub type ClaimSigner = Box<dyn FnOnce(&str) -> String + Send>;

/// What `FjallStore::claim_next` appended: the node handed to the caller and its `claim.taken`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedNext {
    pub node: String,
    pub appended: Appended,
}

fn port_reject(r: Rejected) -> PortError {
    PortError::Reject(Reject { reason: r.reason, detail: r.detail })
}

fn writer_loop(mut core: Core, rx: Receiver<Job>, gc: GroupCommit, head: Arc<AtomicU64>, poisoned: Arc<AtomicBool>) {
    loop {
        let first = match rx.recv() {
            Ok(j) => j,
            Err(_) => break,
        };
        let mut jobs = vec![first];
        let mut events = 0usize;
        // Drain what is already queued.
        while events < gc.max_events {
            match rx.try_recv() {
                Ok(j) => {
                    events += job_events(&j);
                    jobs.push(j)
                }
                Err(_) => break,
            }
        }
        // Contention seen: hold the window to coalesce arrivals.
        if jobs.len() > 1 && !gc.window.is_zero() {
            let deadline = Instant::now() + gc.window.min(Duration::from_millis(5));
            while events < gc.max_events {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                match rx.recv_timeout(deadline - now) {
                    Ok(j) => {
                        events += job_events(&j);
                        jobs.push(j)
                    }
                    Err(RecvTimeoutError::Timeout) => break,
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        }
        if jobs.iter().any(|j| matches!(j, Job::Shutdown)) {
            // Process what came before the shutdown, then stop.
            let shutdown_at = jobs.iter().position(|j| matches!(j, Job::Shutdown)).unwrap();
            let rest: Vec<Job> = jobs.drain(shutdown_at..).collect();
            run_batch(&mut core, jobs, &head, &poisoned);
            for j in rest {
                fail_job(j, PortError::Unavailable("store closed".into()));
            }
            break;
        }
        run_batch(&mut core, jobs, &head, &poisoned);
        if poisoned.load(Ordering::SeqCst) {
            break;
        }
    }
    // Drain anything still queued so callers do not hang.
    while let Ok(j) = rx.try_recv() {
        fail_job(j, PortError::Unavailable("store closed".into()));
    }
    let _ = core.db.persist(PersistMode::SyncAll);
}

fn job_events(j: &Job) -> usize {
    match j {
        Job::Append { .. } | Job::ClaimNext { .. } | Job::CloseNow { .. } => 1,
        Job::Batch { raws, .. } => raws.len(),
        _ => 0,
    }
}

fn fail_job(j: Job, e: PortError) {
    let msg = e.to_string();
    match j {
        Job::Append { reply, .. } => {
            let _ = reply.send(Err(PortError::Unavailable(msg)));
        }
        Job::Batch { reply, .. } => {
            let _ = reply.send(Err(PortError::Unavailable(msg)));
        }
        Job::CheckNodeState { reply, .. } => {
            let _ = reply.send(Err(PortError::Unavailable(msg)));
        }
        Job::CacheStats { reply } => {
            let _ = reply.send(Err(PortError::Unavailable(msg)));
        }
        Job::VerifyHistory { reply } => {
            let _ = reply.send(Err(PortError::Unavailable(msg)));
        }
        Job::SetCheckpoint { reply, .. } => {
            let _ = reply.send(Err(PortError::Unavailable(msg)));
        }
        Job::ClaimNext { reply, .. } => {
            let _ = reply.send(Err(PortError::Unavailable(msg)));
        }
        Job::Reserve { reply, .. } => {
            let _ = reply.send(Err(PortError::Unavailable(msg)));
        }
        Job::IdemDelete { reply, .. } => {
            let _ = reply.send(Err(PortError::Unavailable(msg)));
        }
        Job::CloseNow { reply, .. } => {
            let _ = reply.send(Err(PortError::Unavailable(msg)));
        }
        Job::Tombstone { reply, .. } => {
            let _ = reply.send(Err(StoreError::Other(format!("tombstone: {msg}"))));
        }
        Job::Shutdown => {}
    }
}

enum Staged {
    Append(mpsc::Sender<Result<Appended, PortError>>, Result<Appended, Reject>),
    Batch(mpsc::Sender<Result<Vec<Result<Appended, Reject>>, PortError>>, Vec<Result<Appended, Reject>>),
    Check(mpsc::Sender<Result<Vec<String>, PortError>>, Option<Arc<dyn crate::store::retention::ArchivedFrames>>),
    Stats(mpsc::Sender<Result<CacheStats, PortError>>),
    History(mpsc::Sender<Result<Result<usize, (u64, RejectReason)>, PortError>>),
    Checkpoint(mpsc::Sender<Result<(), PortError>>),
    ClaimNext(mpsc::Sender<Result<Option<ClaimedNext>, PortError>>, Result<Option<ClaimedNext>, PortError>),
    Reserve(mpsc::Sender<Result<Option<Reservation>, PortError>>, Result<Option<Reservation>, PortError>),
    CloseNow(mpsc::Sender<Result<CloseOutcome, PortError>>, CloseOutcome),
}

/// The durability one writer batch commits with. A batch that staged no accepted
/// event and changed no derived state — only rejects journaled, exact resends answered, claim_next
/// or close-now refusals — acks nothing a crash could lose: rejects are operational (no seq, no
/// ack depends on them) and the rest of the batch rewrites `meta/fold` unchanged. It commits with
/// `PersistMode::Buffer`, so a burst of `already_claimed` costs no fsync on the single writer; the
/// next durable commit (or the writer's exit) syncs it. Anything else keeps `configured`.
fn commit_durability(configured: PersistMode, batch: &Batch, must_sync: bool) -> PersistMode {
    let reject_only = batch.is_empty() && batch.registries.is_empty() && batch.skipped.is_empty() && batch.costs.is_empty() && batch.project().is_none();
    if reject_only && !must_sync {
        PersistMode::Buffer
    } else {
        configured
    }
}

fn run_batch(core: &mut Core, jobs: Vec<Job>, head: &AtomicU64, poisoned: &AtomicBool) {
    let received_at_ms = core.clock.as_ref().map(|c| c()).unwrap_or_else(now_ms);
    let mut wb = core.db.batch().durability(Some(core.durability));
    let mut batch = Batch::new();
    let mut staged = Vec::with_capacity(jobs.len());
    let mut writes = false;
    // a write outside the core batch the caller relies on surviving a crash (the ship checkpoint)
    let mut must_sync = false;
    // claim_next: the ranked candidates, computed once per batch and dropped when another append
    // may have changed which nodes are ready (each pick re-checks its node against the batch)
    let mut ranked: Option<Vec<(RankKey, String)>> = None;
    // idem compactions run after the append batch committed, in their own batches
    let mut idem_jobs: Vec<(Vec<(Vec<u8>, Vec<u8>)>, mpsc::Sender<Result<u64, PortError>>)> = vec![];
    // tombstones too: their `expect_nodes` check sees this batch's appends
    let mut tombstones: Vec<(crate::store::retention::OwnedTombstoneBatch, mpsc::Sender<Result<crate::store::retention::TombstoneReport, StoreError>>)> = vec![];
    for job in jobs {
        match job {
            Job::Append { raw, reply } => {
                let r = core.stage_append(&mut wb, &mut batch, &raw, received_at_ms);
                writes = true;
                ranked = None;
                staged.push(Staged::Append(reply, r));
            }
            Job::Batch { raws, reply } => {
                let rs = raws.iter().map(|raw| core.stage_append(&mut wb, &mut batch, raw, received_at_ms)).collect();
                writes = true;
                ranked = None;
                staged.push(Staged::Batch(reply, rs));
            }
            Job::ClaimNext { pubkey, filter, sign, reply } => {
                let r = core.stage_claim_next(&mut wb, &mut batch, &mut ranked, &pubkey, &filter, sign, received_at_ms);
                writes = true;
                staged.push(Staged::ClaimNext(reply, r));
            }
            Job::Reserve { pubkey, filter, ttl_ms, reply } => {
                let r = match ranked.take().map(Ok).unwrap_or_else(|| core.ranked(&batch)) {
                    Ok(list) => {
                        let r = core.log.reserve_into(&batch, &list, &pubkey, &filter, &mut core.reservations, received_at_ms / 1000, received_at_ms, ttl_ms).map_err(port_reject);
                        ranked = Some(list);
                        r
                    }
                    Err(e) => Err(PortError::from(e)),
                };
                staged.push(Staged::Reserve(reply, r));
            }
            Job::IdemDelete { entries, reply } => idem_jobs.push((entries, reply)),
            Job::Tombstone { batch, reply } => tombstones.push((batch, reply)),
            Job::CloseNow { node, run_id, at, reply } => {
                let r = core.log.close_now_into(&mut batch, &node, run_id.as_deref(), at);
                core.journal_rejects(&mut wb, received_at_ms);
                writes = true;
                ranked = None;
                staged.push(Staged::CloseNow(reply, r));
            }
            Job::CheckNodeState { archive, reply } => staged.push(Staged::Check(reply, archive)),
            Job::CacheStats { reply } => staged.push(Staged::Stats(reply)),
            Job::VerifyHistory { reply } => staged.push(Staged::History(reply)),
            Job::SetCheckpoint { seq, reply } => {
                wb.insert(&core.ks().meta, META_SHIP_CHECKPOINT, seq_key(seq));
                writes = true;
                must_sync = true;
                staged.push(Staged::Checkpoint(reply));
            }
            Job::Shutdown => {}
        }
    }
    let verified = core.verified;
    let committed: Result<(), StoreError> = if writes {
        let durability = commit_durability(core.durability, &batch, must_sync);
        let buffered = durability != core.durability;
        let r = core.commit_batch(wb.durability(Some(durability)), batch, Frames::Live { received_at_ms, verified });
        if r.is_ok() {
            core.metrics.commit(buffered);
        }
        r
    } else {
        Ok(())
    };
    match committed {
        Ok(()) => {
            head.store(core.head(), Ordering::SeqCst);
            for s in staged {
                match s {
                    Staged::Append(reply, r) => {
                        let _ = reply.send(r.map_err(PortError::Reject));
                    }
                    Staged::Batch(reply, rs) => {
                        let _ = reply.send(Ok(rs));
                    }
                    Staged::Check(reply, archive) => {
                        let _ = reply.send(core.check_node_state(archive.as_deref()).map_err(Into::into));
                    }
                    Staged::Stats(reply) => {
                        let _ = reply.send(Ok(core.log.source.cache_stats()));
                    }
                    Staged::History(reply) => {
                        let _ = reply.send(core.verify_history().map_err(Into::into));
                    }
                    Staged::Checkpoint(reply) => {
                        let _ = reply.send(Ok(()));
                    }
                    Staged::ClaimNext(reply, r) => {
                        let _ = reply.send(r);
                    }
                    Staged::Reserve(reply, r) => {
                        let _ = reply.send(r);
                    }
                    Staged::CloseNow(reply, r) => {
                        let _ = reply.send(Ok(r));
                    }
                }
            }
            for (entries, reply) in idem_jobs {
                match core.delete_idem(&entries) {
                    Ok(n) => {
                        let _ = reply.send(Ok(n));
                    }
                    Err(e) => {
                        poisoned.store(true, Ordering::SeqCst);
                        let _ = reply.send(Err(PortError::Unavailable(format!("idem compaction commit failed: {e}"))));
                    }
                }
            }
            for (b, reply) in tombstones {
                if poisoned.load(Ordering::SeqCst) {
                    let _ = reply.send(Err(StoreError::WriterGone));
                    continue;
                }
                match crate::store::retention::tombstone_commit(&core.db, core.ks(), &b) {
                    Ok(rep) => {
                        let _ = reply.send(Ok(rep));
                    }
                    Err(crate::store::retention::TombstoneFailed::Refused(e)) => {
                        let _ = reply.send(Err(e));
                    }
                    Err(crate::store::retention::TombstoneFailed::Commit(e)) => {
                        poisoned.store(true, Ordering::SeqCst);
                        let _ = reply.send(Err(StoreError::Other(format!("tombstone commit failed: {e}"))));
                    }
                }
            }
        }
        Err(e) => {
            // Nothing of the batch reached memory (it is installed only after the commit), but
            // fjall may refuse further writes after a journal failure and a read error may mean a
            // failing disk: stop taking writes. A reopen is consistent (O(meta) when current).
            poisoned.store(true, Ordering::SeqCst);
            let msg = format!("commit failed: {e}");
            for (_, reply) in idem_jobs {
                let _ = reply.send(Err(PortError::Unavailable(msg.clone())));
            }
            for (_, reply) in tombstones {
                let _ = reply.send(Err(StoreError::Other(format!("tombstone: {msg}"))));
            }
            for s in staged {
                match s {
                    Staged::Append(reply, _) => {
                        let _ = reply.send(Err(PortError::Unavailable(msg.clone())));
                    }
                    Staged::Batch(reply, _) => {
                        let _ = reply.send(Err(PortError::Unavailable(msg.clone())));
                    }
                    Staged::Check(reply, _) => {
                        let _ = reply.send(Err(PortError::Unavailable(msg.clone())));
                    }
                    Staged::Stats(reply) => {
                        let _ = reply.send(Err(PortError::Unavailable(msg.clone())));
                    }
                    Staged::History(reply) => {
                        let _ = reply.send(Err(PortError::Unavailable(msg.clone())));
                    }
                    Staged::Checkpoint(reply) => {
                        let _ = reply.send(Err(PortError::Unavailable(msg.clone())));
                    }
                    Staged::ClaimNext(reply, _) => {
                        let _ = reply.send(Err(PortError::Unavailable(msg.clone())));
                    }
                    Staged::Reserve(reply, _) => {
                        let _ = reply.send(Err(PortError::Unavailable(msg.clone())));
                    }
                    Staged::CloseNow(reply, _) => {
                        let _ = reply.send(Err(PortError::Unavailable(msg.clone())));
                    }
                }
            }
        }
    }
}

// ---- the store handle ----------------------------------------------------------------------

/// A handle to the store. Cheap to share behind an `Arc`; dropping the last handle stops the
/// writer thread after it has committed everything queued before the drop.
pub struct FjallStore {
    ks: Keyspaces,
    /// Dropped by `Drop` only when fjall settled at close (a handle dropped while fjall
    /// 3.1.12's workers are deadlocked would block forever; it is left open instead).
    db: std::mem::ManuallyDrop<Database>,
    tx: Mutex<Option<SyncSender<Job>>>,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
    head: Arc<AtomicU64>,
    poisoned: Arc<AtomicBool>,
    policy: Policy,
    path: PathBuf,
    clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    idem: IdemSettings,
    /// the past bound core admits under, for readers of the configuration
    past_skew: Option<crate::signed::PastSkew>,
    /// when the sweeper runs the next `idem` compaction (ms; 0 = the first sweep)
    next_idem_compaction_ms: AtomicU64,
    /// whether fjall settled when the writer was stopped (`close`)
    settled: AtomicBool,
    /// append and claim latency, rejects by reason, since the open
    metrics: Arc<crate::store::metrics::StoreMetrics>,
    /// `StoreConfig::archive`: `close_now` reads an archived close's evidence through it
    /// outside the writer.
    archive: Option<Arc<dyn crate::store::retention::ArchivedFrames>>,
}

pub struct OpenReport {
    pub head: u64,
    /// Events folded on open: 0 when the derived state was current (O(meta) open), `head` when it
    /// was rebuilt.
    pub replayed: u64,
    /// Event frames read on open (a rebuild streams the log once: `events_read == head`, archived
    /// frames included).
    pub events_read: u64,
    /// Of `events_read`, the frames a rebuild read from archived segments (`StoreConfig::archive`).
    pub archived_read: u64,
    pub nodes: usize,
    pub node_state_rebuilt: bool,
    pub open_time: Duration,
    /// The policy this open folds and validates under, against the one the store records.
    pub policy: StorePolicy,
}

impl FjallStore {
    /// Open (or create) the store at `config.path`, replay the log into core, start the writer.
    pub fn open(config: StoreConfig) -> Result<FjallStore, StoreError> {
        let (store, _report) = Self::open_with_report(config)?;
        Ok(store)
    }

    pub fn open_with_report(mut config: StoreConfig) -> Result<(FjallStore, OpenReport), StoreError> {
        let t0 = Instant::now();
        let (mut core, head_atomic, poisoned, gc, policy) = Self::open_core(&mut config, true)?;
        let stats = core.open_state()?;
        let report = OpenReport {
            head: core.head(),
            replayed: stats.folded,
            events_read: stats.events_read,
            archived_read: stats.archived_read,
            nodes: core.log.source.node_count() as usize,
            node_state_rebuilt: stats.rebuilt,
            open_time: t0.elapsed(),
            policy,
        };
        let store = Self::start(core, head_atomic, poisoned, gc, config.policy, config.path);
        Ok((store, report))
    }

    /// `record_policy`: write `meta/policy` when the store has no events and records none (false
    /// for a restore, whose frames come from another store).
    fn open_core(config: &mut StoreConfig, record_policy: bool) -> Result<(Core, Arc<AtomicU64>, Arc<AtomicBool>, GroupCommit, StorePolicy), StoreError> {
        std::fs::create_dir_all(&config.path)?;
        let db = Database::builder(&config.path).cache_size(config.cache_size_bytes).max_journaling_size(config.max_journaling_bytes.max(64 * 1024 * 1024)).open()?;
        let ks = Keyspaces::open(&db, config.events_memtable_bytes, config.node_state_memtable_bytes)?;
        match ks.meta.get(META_FORMAT)? {
            None => ks.meta.insert(META_FORMAT, STORE_FORMAT)?,
            Some(f) if &f[..] == STORE_FORMAT.as_bytes() => {}
            Some(f) if [STORE_FORMAT_V1, STORE_FORMAT_V2, STORE_FORMAT_V3].iter().any(|v| &f[..] == v.as_bytes()) => {
                migrate_to_v4(&db, &ks)?;
            }
            Some(f) if is_earlier_format(&f) => return Err(StoreError::EarlierFormat(String::from_utf8_lossy(&f).into_owned())),
            Some(f) => return Err(StoreError::Corrupt(format!("store format {:?}, expected {STORE_FORMAT}", String::from_utf8_lossy(&f)))),
        }
        // The policy document: recorded by the first open of an empty store, compared (or adopted,
        // `policy_from_store`) by every later one. A store with events but no record is left so.
        let store_policy = match read_recorded_policy(&ks)? {
            Some(recorded) if config.policy_from_store => {
                config.policy = recorded;
                StorePolicy::FromStore
            }
            Some(recorded) if recorded.digest() == config.policy.digest() => StorePolicy::Matches,
            Some(recorded) => {
                let (recorded, given) = (recorded.digest(), config.policy.digest());
                if config.refuse_policy_mismatch {
                    return Err(StoreError::PolicyMismatch { recorded, given });
                }
                eprintln!("sharedcontext-store: warning: {} records policy {recorded}, opened with policy {given}; its check will fail on every frame's policy version", config.path.display());
                StorePolicy::Differs
            }
            None if record_policy && ks.events.is_empty()? => {
                ks.meta.insert(META_POLICY, serde_json::to_vec(&config.policy.to_value()).expect("policy serializes"))?;
                StorePolicy::Matches
            }
            None if config.refuse_unrecorded_policy && record_policy => return Err(StoreError::PolicyNotRecorded { given: config.policy.digest() }),
            None => StorePolicy::NotRecorded,
        };
        #[cfg(any(test, feature = "test-util"))]
        let verified = !matches!(config.verification, Verification::IdOnlyForTests);
        #[cfg(not(any(test, feature = "test-util")))]
        let verified = true;
        let system = config.system_signer.take();
        let next_reject = ks.rejects.last_key_value().and_then(|g| g.key().ok()).map(|k| seq_from_key(&k) + 1).unwrap_or(1);
        let src = FjallState::new(ks, &config.policy, config.node_cache_bytes as usize);
        let policy = config.policy.clone();
        let mut log = match std::mem::replace(&mut config.verification, Verification::Strict) {
            Verification::Strict => Log::with_source(policy, Box::new(StaticVerifier), system, src),
            Verification::Custom(v) => Log::with_source(policy, v, system, src),
            #[cfg(any(test, feature = "test-util"))]
            Verification::IdOnlyForTests => match system {
                Some(sys) => Log::with_source(policy, Box::new(IdOnly), Some(sys), src),
                None => Log::for_tests_over(policy, src),
            },
        };
        log.accept_unknown_types = config.accept_unknown_types;
        log.accept_unknown_fields = config.accept_unknown_fields;
        // the window is a validation rule (core); the epoch dates entries written without a time
        let retention_s = match config.idem_retention_days {
            Some(0) => return Err(StoreError::Other("idem_retention_days must be at least 1 (None keeps entries forever)".into())),
            d => d.map(|d| d as u64 * 86_400),
        };
        log.idem_retention_s = retention_s;
        // the past bound: an admission rule in core, like the idem window; nothing on disk records it
        if let Some(b) = &config.past_skew {
            b.validate().map_err(StoreError::Other)?;
        }
        log.past_skew = config.past_skew.clone();
        log.org_binding = config.org_binding.clone();
        let epoch_ms = match log.source.ks.meta.get(META_IDEM_EPOCH)? {
            Some(v) if v.len() == 8 => u64::from_be_bytes(v[..8].try_into().unwrap()),
            _ => {
                let now = config.clock.as_ref().map(|c| c()).unwrap_or_else(now_ms);
                log.source.ks.meta.insert(META_IDEM_EPOCH, now.to_be_bytes())?;
                now
            }
        };
        log.source.set_idem_epoch(epoch_ms);
        let idem = IdemSettings { retention_s, epoch_ms, compaction_interval_ms: config.idem_compaction_interval.as_millis() as u64 };
        let core = Core { db, log, next_reject, durability: config.durability, clock: config.clock.clone(), verified, candidates: None, reservations: Reservations::new(), idem, archive: config.archive.clone(), metrics: Arc::default() };
        Ok((core, Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)), config.group_commit.clone(), store_policy))
    }

    fn start(core: Core, head: Arc<AtomicU64>, poisoned: Arc<AtomicBool>, gc: GroupCommit, policy: Policy, path: PathBuf) -> FjallStore {
        head.store(core.head(), Ordering::SeqCst);
        let ks = core.ks().clone();
        let db = core.db.clone();
        let (clock, idem, past_skew) = (core.clock.clone(), core.idem, core.log.past_skew.clone());
        let metrics = core.metrics.clone();
        let archive = core.archive.clone();
        let (tx, rx) = mpsc::sync_channel::<Job>(gc.queue);
        let (h, p) = (head.clone(), poisoned.clone());
        let writer = std::thread::Builder::new().name("sharedcontext-store-writer".into()).spawn(move || writer_loop(core, rx, gc, h, p)).expect("spawn writer");
        FjallStore { ks, db: std::mem::ManuallyDrop::new(db), tx: Mutex::new(Some(tx)), writer: Mutex::new(Some(writer)), head, poisoned, policy, path, clock, idem, past_skew, next_idem_compaction_ms: AtomicU64::new(0), settled: AtomicBool::new(false), metrics, archive }
    }

    /// Open an **empty** directory and fill it from shipped segments (see `ship::restore`).
    /// `feed` is called with a sink that takes `(seq, frame)` items in order.
    ///
    /// `recorded`: the source's policy document, when the shipped manifests name one.
    /// The restore then replays under it and records it in `meta/policy`, as the first open of an
    /// empty store does. `None`: the restore records no policy (the shipped frames were written
    /// under the source's, which the segments do not say).
    pub(crate) fn restore_with<F>(mut config: StoreConfig, recorded: Option<Policy>, feed: F) -> Result<FjallStore, StoreError>
    where
        F: FnOnce(&mut dyn FnMut(&[(u64, Vec<u8>)]) -> Result<(), StoreError>) -> Result<(), StoreError>,
    {
        let record = recorded.is_some();
        if let Some(p) = recorded {
            config.policy = p;
            config.policy_from_store = false;
        }
        let (mut core, head, poisoned, gc, policy) = Self::open_core(&mut config, record)?;
        let existing = core.ks().head();
        if existing != 0 {
            return Err(StoreError::Other(format!("restore target is not empty (head {existing})")));
        }
        if record && policy != StorePolicy::Matches {
            return Err(StoreError::Other(format!("restore target already records another policy than the shipped {} ({})", config.policy.digest(), policy.as_str())));
        }
        core.init_fresh()?;
        {
            let mut sink = |items: &[(u64, Vec<u8>)]| core.restore_frames(items);
            feed(&mut sink)?;
        }
        core.ks().meta.insert(META_SHIP_CHECKPOINT, seq_key(core.head()))?;
        core.db.persist(PersistMode::SyncAll)?;
        Ok(Self::start(core, head, poisoned, gc, config.policy, config.path))
    }

    /// The raw keyspaces: writing them bypasses every check of the log. Public only with the
    /// `test-util` feature (tests and the benchmarks).
    #[cfg(feature = "test-util")]
    pub fn keyspaces(&self) -> &Keyspaces {
        &self.ks
    }
    #[cfg(not(feature = "test-util"))]
    pub(crate) fn keyspaces(&self) -> &Keyspaces {
        &self.ks
    }
    /// The log's project id (one project per log), once `project.created` is in.
    pub fn project_id(&self) -> Option<String> {
        self.ks.project_id()
    }
    /// The number of nodes in the node state.
    pub fn node_state_len(&self) -> Result<usize, StoreError> {
        Ok(self.ks.node_state.len()?)
    }
    /// The policy document the store records (`meta/policy`), as stored, if any.
    pub fn recorded_policy_doc(&self) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.ks.meta.get(META_POLICY)?.map(|v| v.to_vec()))
    }
    /// The policy the store records (`meta/policy`), if any.
    pub fn recorded_policy(&self) -> Result<Option<Policy>, StoreError> {
        read_recorded_policy(&self.ks)
    }
    /// The raw fjall database: as `FjallStore::keyspaces`, public only with `test-util`.
    #[cfg(feature = "test-util")]
    pub fn db(&self) -> &Database {
        &self.db
    }
    #[cfg(not(feature = "test-util"))]
    pub(crate) fn db(&self) -> &Database {
        &self.db
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    /// The last committed seq.
    pub fn head(&self) -> u64 {
        self.head.load(Ordering::SeqCst)
    }
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
    }

    /// Append many events in **one** batch (one fsync). Each entry gets its own result; the batch
    /// is still atomic on disk. Use for bulk imports (`findings.seen` bursts) and tests.
    pub fn append_batch(&self, raws: Vec<String>) -> Result<Vec<Result<Appended, Reject>>, PortError> {
        let t0 = Instant::now();
        let claim = raws.iter().any(|r| crate::store::metrics::is_claim(r));
        let (reply, rx) = mpsc::channel();
        self.send(Job::Batch { raws, reply })?;
        let r: Result<Vec<Result<Appended, Reject>>, PortError> = rx.recv().map_err(|_| PortError::from(StoreError::WriterGone))?;
        self.observe_append(t0, claim);
        if let Ok(results) = &r {
            for e in results.iter().filter_map(|x| x.as_ref().err()) {
                self.metrics.reject(&e.reason.name());
            }
        }
        r
    }

    /// The store's counters since it opened.
    pub fn metrics(&self) -> &crate::store::metrics::StoreMetrics {
        &self.metrics
    }

    /// The storage engine's journal, memtables and compactions now.
    pub fn engine_stats(&self) -> crate::store::metrics::EngineStats {
        use fjall::AbstractTree;
        crate::store::metrics::EngineStats {
            journal_count: self.db.journal_count() as u64,
            journal_bytes: self.db.journal_disk_space().unwrap_or(0),
            sealed_memtables: (self.ks.events.tree.sealed_memtable_count() + self.ks.node_state.tree.sealed_memtable_count()) as u64,
            active_compactions: self.db.active_compactions() as u64,
            outstanding_flushes: self.db.outstanding_flushes() as u64,
        }
    }

    fn observe_append(&self, t0: Instant, claim: bool) {
        let d = t0.elapsed();
        self.metrics.append.observe(d);
        if claim {
            self.metrics.claim.observe(d);
        }
    }

    fn observe_reject<T>(&self, r: &Result<T, PortError>) {
        if let Err(PortError::Reject(e)) = r {
            self.metrics.reject(&e.reason.name());
        }
    }

    fn send(&self, job: Job) -> Result<(), PortError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StoreError::WriterGone.into());
        }
        let tx = self.tx.lock().unwrap().clone().ok_or(StoreError::WriterGone)?;
        tx.send(job).map_err(|_| PortError::from(StoreError::WriterGone))
    }

    /// **`claim_next`**: atomically hand `pubkey` the best ready node it may
    /// claim — `next()` order (severity → goal weight → transitive unblock count → age → id),
    /// filtered by `filter`, skipping nodes reserved for other keys — and append the claim the
    /// caller signs for it. `sign(node)` must return the caller's signed `claim.taken` on `node`
    /// (NIP-01 JSON); it runs on the writer thread inside the critical section that picked the
    /// node, so two concurrent callers are never handed the same node. The claim is validated like
    /// any append (and group-committed with it). `Ok(None)`: nothing claimable for this caller (the
    /// signer is not called); `Err(Reject)`: the caller cannot claim (`unknown_actor`,
    /// `too_many_open_claims`, `rate_limited`, …) or the signed event was refused.
    pub fn claim_next<F>(&self, pubkey: &str, filter: &ClaimFilter, sign: F) -> Result<Option<ClaimedNext>, PortError>
    where
        F: FnOnce(&str) -> String + Send + 'static,
    {
        let t0 = Instant::now();
        let (reply, rx) = mpsc::channel();
        self.send(Job::ClaimNext { pubkey: pubkey.to_string(), filter: filter.clone(), sign: Box::new(sign), reply })?;
        let r: Result<Option<ClaimedNext>, PortError> = rx.recv().map_err(|_| PortError::from(StoreError::WriterGone))?;
        self.metrics.claim.observe(t0.elapsed());
        self.observe_reject(&r);
        r
    }

    /// Two-phase `claim_next`, step 1, for callers whose key is not in this process: reserve the
    /// best node for `pubkey` for `ttl` (default 5 s). The caller signs `claim.taken` for
    /// `reservation.node` and `append`s it before `until_ms`; until then other callers'
    /// `claim_next`/`reserve_next` skip the node. A reservation is not authority: the log validates
    /// every `claim.taken` on its own rules. A key's live reservation is returned again on a retry.
    pub fn reserve_next(&self, pubkey: &str, filter: &ClaimFilter, ttl: Option<Duration>) -> Result<Option<Reservation>, PortError> {
        let ttl_ms = ttl.map(|d| d.as_millis() as u64).unwrap_or(DEFAULT_RESERVATION_TTL_MS);
        let (reply, rx) = mpsc::channel();
        self.send(Job::Reserve { pubkey: pubkey.to_string(), filter: filter.clone(), ttl_ms, reply })?;
        rx.recv().map_err(|_| PortError::from(StoreError::WriterGone))?
    }

    /// Re-fold the whole log and compare every derived artefact (`node_state`, claim indexes,
    /// `meta/fold`, `meta/project_state`, the writer's in-memory state) with it; empty = consistent.
    /// O(events): an operator / test check, not for the hot path.
    /// A store that archived fails with `seq gap` (naming the segment): use
    /// [`check_node_state_with`](Self::check_node_state_with).
    pub fn check_node_state(&self) -> Result<Vec<String>, PortError> {
        self.check_node_state_inner(None)
    }

    /// [`check_node_state`](Self::check_node_state) over the whole log: the archived seqs are
    /// folded back in from `archive` (the same source open's rebuild takes; the retention module's
    /// `SegmentFrames` is one), so a store that archived compares its derived state with the full
    /// fold. The archive index decides which seqs come from which segment, as in the rebuild.
    /// Retention: hand a tombstone to the writer thread and wait for its answer.
    pub(crate) fn tombstone_via_writer(&self, batch: crate::store::retention::OwnedTombstoneBatch) -> Result<crate::store::retention::TombstoneReport, StoreError> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(StoreError::WriterGone);
        }
        let tx = self.tx.lock().unwrap().clone().ok_or(StoreError::WriterGone)?;
        let (reply, rx) = mpsc::channel();
        tx.send(Job::Tombstone { batch, reply }).map_err(|_| StoreError::WriterGone)?;
        rx.recv().map_err(|_| StoreError::WriterGone)?
    }

    pub fn check_node_state_with(&self, archive: Arc<dyn crate::store::retention::ArchivedFrames>) -> Result<Vec<String>, PortError> {
        self.check_node_state_inner(Some(archive))
    }

    fn check_node_state_inner(&self, archive: Option<Arc<dyn crate::store::retention::ArchivedFrames>>) -> Result<Vec<String>, PortError> {
        let (reply, rx) = mpsc::channel();
        self.send(Job::CheckNodeState { archive, reply })?;
        rx.recv().map_err(|_| PortError::from(StoreError::WriterGone))?
    }

    /// On demand: re-verify every stored event (signature + shape under the configured verifier,
    /// actor present in the registry version effective at its seq, role allowed). Open never does
    /// this; run it after a key rotation or on an operator's request. Streams `events`; returns the
    /// count or the first failing `(seq, reason)`.
    pub fn verify_history(&self) -> Result<Result<usize, (u64, RejectReason)>, PortError> {
        let (reply, rx) = mpsc::channel();
        self.send(Job::VerifyHistory { reply })?;
        rx.recv().map_err(|_| PortError::from(StoreError::WriterGone))?
    }

    /// The writer's `node_state` LRU counters (entries, bytes, hits, misses).
    pub fn cache_stats(&self) -> Result<CacheStats, PortError> {
        let (reply, rx) = mpsc::channel();
        self.send(Job::CacheStats { reply })?;
        rx.recv().map_err(|_| PortError::from(StoreError::WriterGone))?
    }

    /// Persist the ship checkpoint (through the writer so it is ordered with appends).
    pub fn set_ship_checkpoint(&self, seq: u64) -> Result<(), PortError> {
        let (reply, rx) = mpsc::channel();
        self.send(Job::SetCheckpoint { seq, reply })?;
        rx.recv().map_err(|_| PortError::from(StoreError::WriterGone))?
    }
    pub fn ship_checkpoint(&self) -> Result<u64, StoreError> {
        self.ks.ship_checkpoint()
    }

    /// Every cost total, scope → unit → window → total, from the `cost_totals` keyspace. The
    /// project header (`meta/project_state`) holds none; a full project view is the
    /// header with these as `org.costs`.
    pub fn cost_totals(&self) -> Result<CostMap, StoreError> {
        read_cost_totals(&self.ks)
    }

    /// One cost total (0 when none): a point read of `cost_totals`.
    pub fn cost_total(&self, scope_key: &str, unit: &str, window: &str) -> Result<i64, StoreError> {
        match self.ks.cost_totals.get(cost_key(scope_key, unit, window))? {
            Some(v) => decode_cost_value(&v).ok_or_else(|| StoreError::Corrupt("cost_totals: undecodable value".into())),
            None => Ok(0),
        }
    }

    /// MCP `close(node, run_id?)` = evaluate the close rule now (`Log::close_now_into` on the
    /// writer): appends the system's `node.closed{evidence}` when the rule holds, in the writer's
    /// batch (one `SyncAll` with whatever else it commits). `at` is the service clock in seconds.
    ///
    /// On a node already closed, the answer carries that close's evidence. When the close event
    /// was archived, core cannot read it on the writer and answers with empty evidence; the store
    /// then reads it back through `StoreConfig::archive` here, on the caller's thread, so a slow
    /// archive never holds the writer. Without a source, or when the read
    /// fails (a line on stderr, no event content), the evidence stays empty, as before.
    pub fn close_now(&self, node: &str, run_id: Option<&str>, at: u64) -> Result<CloseOutcome, PortError> {
        let (reply, rx) = mpsc::channel();
        self.send(Job::CloseNow { node: node.to_string(), run_id: run_id.map(String::from), at, reply })?;
        let mut out = rx.recv().map_err(|_| PortError::from(StoreError::WriterGone))??;
        if let (Some(source), CloseOutcome::Closed { evidence, appended: CoreAppended::Duplicate { seq, id } }) = (&self.archive, &mut out) {
            if *evidence == Default::default() && self.ks.events.get(seq_key(*seq)).map(|v| v.is_none()).unwrap_or(false) {
                match self.archived_event(*seq, source.as_ref()) {
                    Ok(Some(e)) if e.event.id == *id => {
                        if let Some(p) = e.event.payload::<crate::work::types::NodeClosed>().ok().and_then(|p| p.evidence) {
                            *evidence = p;
                        }
                    }
                    Ok(Some(_)) => eprintln!("sharedcontext-store: close_now {node}: archived seq {seq} holds another event than the node's close; evidence left empty"),
                    Ok(None) => {}
                    Err(e) => eprintln!("sharedcontext-store: close_now {node}: archived close at seq {seq} unreadable ({e}); evidence left empty"),
                }
            }
        }
        Ok(out)
    }

    /// Stop the writer (commits what is queued) and close the database. Called by `Drop` too.
    /// After the writer has stopped (it persisted with `SyncAll` and dropped its handles), wait for
    /// fjall's flushes and compactions to settle ([`quiesce_fjall`], at most
    /// [`CLOSE_QUIESCE_TIMEOUT`]) so the last `Database` handle never drops under a busy worker —
    /// the fjall 3.1.12 shutdown hang. Returns whether fjall settled (the same
    /// answer on later calls). When it did not (fjall's workers deadlocked on their own queue),
    /// `Drop` leaves the `Database` handle open rather than block forever in fjall's drop: every
    /// acked batch was persisted before, and the handle (and the directory lock) goes with the process.
    pub fn close(&self) -> bool {
        let tx = self.tx.lock().unwrap().take();
        if let Some(tx) = tx {
            let _ = tx.send(Job::Shutdown);
        }
        if let Some(w) = self.writer.lock().unwrap().take() {
            let _ = w.join();
            self.settled.store(quiesce_fjall(&self.db, CLOSE_QUIESCE_TIMEOUT), Ordering::SeqCst);
        }
        self.settled.load(Ordering::SeqCst)
    }

    // ---- reads -------------------------------------------------------------------------------

    pub fn record(&self, seq: u64) -> Result<Option<EventRecord>, StoreError> {
        Ok(self.ks.get_record(seq)?.map(|r| to_event_record(seq, &r)))
    }

    pub fn node_state_entry(&self, node_id: &str) -> Result<Option<NodeStateEntry>, StoreError> {
        match self.ks.node_state.get(node_id.as_bytes())? {
            Some(v) => serde_json::from_slice(&v).map(Some).map_err(|e| StoreError::Corrupt(format!("node_state {node_id}: {e}"))),
            None => Ok(None),
        }
    }

    /// Live claims with `lease_until_ms <= bound_ms`: `(lease_until_ms, node_id, claim id hex)`.
    pub fn expired_claims(&self, bound_ms: u64) -> Result<Vec<(u64, String, String)>, StoreError> {
        let mut out = vec![];
        let hi = bound_ms.saturating_add(1).to_be_bytes();
        for g in self.ks.claims_live.range(..hi) {
            let (k, v) = g.into_inner()?;
            if k.len() < 8 || v.len() < 32 {
                continue;
            }
            out.push((seq_from_key(&k), String::from_utf8_lossy(&k[8..]).to_string(), hex::encode(&v[..32])));
        }
        Ok(out)
    }

    /// The sweeper: one `claim.expired` per lapsed claim, built as a system event, signed by
    /// `signer` (which must set `sig`; `id` is recomputed here if the signer changed the body),
    /// appended through the normal validated path. Returns what was appended. The scan runs
    /// outside the writer, so a claim can change before its expiry is appended; see
    /// [`FjallStore::expire_claims`] for the rejects that mean that and are not errors.
    pub fn sweep(&self, now_ms: u64, signer: &dyn Fn(&mut Event)) -> Result<Vec<Appended>, PortError> {
        let lapsed = self.expired_claims(now_ms).map_err(PortError::from)?;
        let out = self.expire_claims(lapsed, now_ms, signer)?;
        // the sweeper also runs the idem compaction, at most once per interval (the
        // first sweep after open runs it)
        if self.idem.retention_s.is_some() {
            let due = self.next_idem_compaction_ms.load(Ordering::SeqCst);
            if now_ms >= due && self.next_idem_compaction_ms.compare_exchange(due, now_ms.saturating_add(self.idem.compaction_interval_ms), Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                self.compact_idem(now_ms)?;
            }
        }
        Ok(out)
    }

    /// The append half of [`FjallStore::sweep`]: one `claim.expired` per entry of `lapsed` (as
    /// [`FjallStore::expired_claims`] returns them). An entry whose claim changed after the scan
    /// is skipped, not an error: `stale_expiry` (released, renewed, re-claimed or already expired)
    /// and `node_closed` (the node was closed with the claim still on it, which the closed-node
    /// gate refuses before the claim checks run).
    pub fn expire_claims(&self, lapsed: Vec<(u64, String, String)>, now_ms: u64, signer: &dyn Fn(&mut Event)) -> Result<Vec<Appended>, PortError> {
        use crate::work::verify::RejectReason;
        let Some(sys) = self.policy.system_pubkey().map(String::from) else {
            return Err(PortError::Backend("policy has no system actor".into()));
        };
        let Some(project) = self.ks.project_id() else { return Ok(vec![]) };
        let now_s = now_ms / 1000;
        let mut out = vec![];
        for (lease_until_ms, node, claim) in lapsed {
            // client_id ≤ 64 bytes (envelope rule): `expired:` + the first 56 hex chars of the claim id
            // (224 bits) is unique enough to make the sweep idempotent.
            let cid = format!("expired:{}", &claim[..claim.len().min(56)]);
            let mut ev = EventBuilder::new(&sys, now_s, "claim.expired", &project, &cid)
                .node(&node)
                .tag("e", &claim)
                .content(serde_json::json!({"claim": claim, "lease_until": lease_until_ms / 1000, "swept_at": now_s}))
                .build();
            signer(&mut ev);
            if !ev.id_matches() {
                ev.id = ev.compute_id();
            }
            match self.append(&serde_json::to_string(&ev).expect("event serializes")) {
                Ok(a) => out.push(a),
                Err(PortError::Reject(r)) if matches!(r.reason, RejectReason::StaleExpiry | RejectReason::NodeClosed) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// The `idem` retention window in seconds (`None`: entries are kept forever).
    pub fn idem_retention_s(&self) -> Option<u64> {
        self.idem.retention_s
    }

    /// The past bound on `created_at` this store admits under (`None`: no lower bound).
    pub fn past_skew(&self) -> Option<crate::signed::PastSkew> {
        self.past_skew.clone()
    }

    /// The date (ms) given to `idem` values written without a time (`meta/idem_epoch`).
    pub fn idem_epoch_ms(&self) -> u64 {
        self.idem.epoch_ms
    }

    /// **`idem` compaction**: remove the entries that have been expired for at least
    /// `IDEM_COMPACTION_GRACE_S` at `now_ms` (`crate::work::idem_expired`; a value without a time
    /// is dated `meta/idem_epoch`). The scan runs on the calling thread; the removals go to the
    /// writer in chunks as compare-and-delete jobs, so appends interleave and an entry a newer
    /// event took over since the scan is kept. Validation already treats these entries as expired,
    /// so compaction changes no outcome: it only bounds the keyspace. No-op without retention.
    pub fn compact_idem(&self, now_ms: u64) -> Result<IdemCompaction, PortError> {
        let mut out = IdemCompaction::default();
        let Some(r) = self.idem.retention_s else { return Ok(out) };
        let cutoff_s = (now_ms / 1000).saturating_sub(IDEM_COMPACTION_GRACE_S);
        let mut chunk: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let flush = |chunk: &mut Vec<(Vec<u8>, Vec<u8>)>, out: &mut IdemCompaction| -> Result<(), PortError> {
            if chunk.is_empty() {
                return Ok(());
            }
            let (reply, rx) = mpsc::channel();
            self.send(Job::IdemDelete { entries: std::mem::take(chunk), reply })?;
            out.removed += rx.recv().map_err(|_| PortError::from(StoreError::WriterGone))??;
            Ok(())
        };
        for g in self.ks.idem.iter() {
            let (k, v) = g.into_inner().map_err(StoreError::from)?;
            out.scanned += 1;
            let at_ms = match decode_idem(&v) {
                Some((_, Some(t))) => t,
                Some((_, None)) => {
                    out.legacy += 1;
                    self.idem.epoch_ms
                }
                None => return Err(StoreError::Corrupt(format!("idem: undecodable value ({} bytes)", v.len())).into()),
            };
            if crate::work::idem_expired(Some(r), Some(at_ms / 1000), cutoff_s) {
                out.expired += 1;
                chunk.push((k.to_vec(), v.to_vec()));
                if chunk.len() >= IDEM_DELETE_CHUNK {
                    flush(&mut chunk, &mut out)?;
                }
            }
        }
        flush(&mut chunk, &mut out)?;
        Ok(out)
    }

    /// The store's receipt clock (ms): the configured one, else the wall clock.
    fn clock_ms(&self) -> u64 {
        self.clock.as_ref().map(|c| c()).unwrap_or_else(now_ms)
    }

    /// The `idem` row of the event stored at `seq` (the hot log or an archive): present with the
    /// event's id and its frame's receipt time (an older value has no time); **or** taken
    /// over by a later event of the log that reused the client id (admission decided that reuse,
    /// under the window then in force); **or**, once the event's entry has expired at the store's
    /// clock, removed by compaction.
    pub fn check_idem_row(&self, seq: u64, event: &Event, received_at_ms: u64) -> Result<(), String> {
        let expired = crate::work::idem_expired(self.idem.retention_s, Some(received_at_ms / 1000), self.clock_ms() / 1000);
        let row = self.ks.idem.get(idem_key(&event.pubkey, event.client_id().unwrap_or(""))).map_err(|e| e.to_string())?;
        match row {
            Some(v) => match decode_idem(&v) {
                Some((id, at)) if id == id_bytes(&event.id) => match at {
                    Some(t) if t != received_at_ms => Err(format!("idem written_at {t} ms, the frame's receipt is {received_at_ms} ms")),
                    _ => Ok(()),
                },
                Some(_) if expired => Ok(()),
                Some((id, _)) => match self.ks.event_by_id.get(id).map_err(|e| e.to_string())? {
                    Some(s) if seq_from_key(&s) > seq => Ok(()),
                    _ => Err(format!("idem names {} (not a later event) while this event's entry is live", hex::encode(id))),
                },
                None => Err(format!("idem: undecodable value ({} bytes)", v.len())),
            },
            None if expired => Ok(()),
            None => Err("idem missing".into()),
        }
    }

    /// Integrity walk over the keyspaces (no core): contiguous seqs, ids recompute, `event_by_id`
    /// and `idem` agree (`check_idem_row`: an expired entry may be gone), every `claims_live` entry
    /// has its `claim_by_node` twin. Returns the head. A store that archived fails with `seq gap`
    /// and names the segment: use [`verify_with`](Self::verify_with).
    pub fn verify(&self) -> Result<u64, String> {
        self.verify_inner(None)
    }

    /// [`verify`](Self::verify) over the whole log: the archived seqs are read
    /// back from `archive` in seq order, as open's rebuild does. Each archived seq must decode,
    /// recompute its id, carry a node, be absent from the hot indexes (`event_by_id`,
    /// `events_by_node`), be found by the archive's id index in its segment, and agree with
    /// `idem` like a hot seq. The archive index decides which seqs come from which segment.
    pub fn verify_with(&self, archive: &dyn crate::store::retention::ArchivedFrames) -> Result<u64, String> {
        self.verify_inner(Some(archive))
    }

    fn verify_inner(&self, archive: Option<&dyn crate::store::retention::ArchivedFrames>) -> Result<u64, String> {
        let arch = crate::store::retention::archived_index(self.db()).map_err(|e| e.to_string())?;
        let corrupt = StoreError::Corrupt;
        let head = crate::store::retention::walk_log(&self.ks.events, arch.as_ref(), archive, "seq gap", |seq, frame, segment| {
            let rec = decode_record(frame).map_err(corrupt)?;
            if !rec.event.id_matches() {
                return Err(corrupt(format!("torn/corrupt event at seq {seq}: id mismatch")));
            }
            let by_id = self.ks.event_by_id.get(id_bytes(&rec.event.id))?.map(|v| seq_from_key(&v));
            let node = rec.event.node_id();
            let by_node = match node {
                Some(n) => self.ks.events_by_node.contains_key(composite_key(n, seq))?,
                None => false,
            };
            match segment {
                None => {
                    match by_id {
                        None => return Err(corrupt(format!("event_by_id missing for seq {seq}"))),
                        Some(s) if s != seq => return Err(corrupt(format!("event_by_id wrong seq for {seq}"))),
                        Some(_) => {}
                    }
                    if node.is_some() && !by_node {
                        return Err(corrupt(format!("events_by_node missing for {seq}")));
                    }
                }
                Some(no) => {
                    if node.is_none() {
                        return Err(corrupt(format!("seq {seq}: archived in segment {no} but has no node")));
                    }
                    if by_id.is_some() || by_node {
                        return Err(corrupt(format!("seq {seq}: archived in segment {no} but still indexed hot")));
                    }
                    if !self.archived_id_candidates(&rec.event.id)?.contains(&(seq, no)) {
                        return Err(corrupt(format!("seq {seq}: the archive's id index does not point at segment {no}")));
                    }
                }
            }
            self.check_idem_row(seq, &rec.event, rec.received_at_ms).map_err(|e| corrupt(format!("seq {seq}: {e}")))
        })
        .map_err(|e| match e {
            StoreError::Corrupt(m) => m,
            other => other.to_string(),
        })?;
        for g in self.ks.claims_live.iter() {
            let (k, v) = g.into_inner().map_err(|e| e.to_string())?;
            let node = String::from_utf8_lossy(&k[8..]).to_string();
            let twin = self.ks.claim_by_node.get(node.as_bytes()).map_err(|e| e.to_string())?.ok_or_else(|| format!("claim_by_node missing for {node}"))?;
            let (lu, id) = decode_claim_by_node(&twin).ok_or("bad claim_by_node value")?;
            if lu != seq_from_key(&k) || id[..] != v[..32] {
                return Err(format!("claims_live/claim_by_node disagree for {node}"));
            }
        }
        Ok(head)
    }

    /// Materialize the `node_state` cache (for tests: equality after restore).
    pub fn node_state_dump(&self) -> Result<BTreeMap<String, NodeStateEntry>, StoreError> {
        let mut out = BTreeMap::new();
        for g in self.ks.node_state.iter() {
            let (k, v) = g.into_inner()?;
            let e: NodeStateEntry = serde_json::from_slice(&v).map_err(|e| StoreError::Corrupt(e.to_string()))?;
            out.insert(String::from_utf8_lossy(&k).to_string(), e);
        }
        Ok(out)
    }

    /// The store check's flags of the multi-repo migration: every change whose `pr` names another
    /// repository than the one it resolved to (`crate::work::multirepo::pr_repo_flag`), in node id
    /// order. One scan of `node_state`, no event read. A flag is not a derived-state error: the log
    /// accepted the change as it is, and a steward may correct it with `node.updated{repo}` once
    /// that repository is listed.
    pub fn repo_flags(&self) -> Result<Vec<crate::work::multirepo::RepoFlag>, StoreError> {
        let mut out = vec![];
        for g in self.ks.node_state.iter() {
            let (_, v) = g.into_inner()?;
            let e: NodeStateEntry = serde_json::from_slice(&v).map_err(|e| StoreError::Corrupt(format!("node_state: {e}")))?;
            out.extend(crate::work::multirepo::pr_repo_flag(&e.node));
        }
        Ok(out)
    }

    /// The reject journal tail: `(counter, reason, body)`.
    pub fn rejects_tail(&self, n: usize) -> Result<Vec<(u64, String, RejectBody)>, StoreError> {
        let mut out = vec![];
        for g in self.ks.rejects.iter().rev().take(n) {
            let (k, v) = g.into_inner()?;
            let (reason, body) = decode_reject(&v).map_err(StoreError::Corrupt)?;
            out.push((seq_from_key(&k), reason, body));
        }
        out.reverse();
        Ok(out)
    }

    // ---- goals: point reads of `node_state`, never a scan ------------------------------------

    /// A `crate::work::goals::NodeLookup` over `node_state` (point reads, any thread).
    pub fn node_lookup(&self) -> NodeStateLookup<'_> {
        NodeStateLookup { ks: &self.ks, reads: Cell::new(0), error: RefCell::new(None) }
    }

    /// The fold params in force at the head (the policy's, overridden by `project.policy_set{params}`).
    pub fn effective_params(&self) -> Result<PolicyParams, StoreError> {
        let pm: ProjectMeta = match self.ks.meta.get(META_PROJECT_STATE)? {
            Some(v) => serde_json::from_slice(&v).map_err(|e| StoreError::Corrupt(format!("meta/project_state: {e}")))?,
            None => ProjectMeta::default(),
        };
        Ok(crate::work::fold::params_at(pm.project.as_ref(), &PolicyParams::from_policy(&self.policy), self.head()))
    }

    /// A goal's derived fields at `now_s` (`progress`, `served_work`, `measures_status`,
    /// `measures_met`, `horizon_elapsed_permille`, `at_risk`) — the same values the snapshot's
    /// goal view holds — read from the goal's entry, its `served_by` entries and their
    /// descendants. `node_reads` reports how many `node_state` entries that took.
    pub fn goal_status(&self, goal: &str, now_s: u64) -> Result<Option<GoalStatus>, StoreError> {
        let params = self.effective_params()?;
        let l = self.node_lookup();
        let Some(g) = l.lookup(goal).filter(|n| n.is_goal()) else { return l.finish(None) };
        let view: serde_json::Map<String, serde_json::Value> = goals::goal_fields(&l, &params, &g, now_s).into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        let reads = l.reads.get();
        l.finish(Some(GoalStatus { view: serde_json::Value::Object(view), node_reads: reads }))
    }

    /// `next()`'s sort key for one node (severity, goal weight, transitive unblock count, age, id),
    /// from the node, its ancestors, the goals they serve and the nodes downstream over `blocks`.
    pub fn rank_key(&self, node: &str) -> Result<Option<goals::RankKey>, StoreError> {
        let l = self.node_lookup();
        let key = l.lookup(node).map(|n| goals::rank_key(&l, &n));
        l.finish(key)
    }

    // ---- the MCP reads: core's `reads` over `node_state` point reads ----------------------------

    /// MCP `state(node)`: the node with its derived fields at `now_s`, byte for byte what
    /// `ProjectState::node_view_at` answers on the same log (`crate::work::reads::node_view_at`).
    pub fn node_view_at(&self, node: &str, now_s: u64) -> Result<Option<serde_json::Value>, StoreError> {
        let params = self.effective_params()?;
        let l = self.node_lookup();
        let v = crate::work::reads::node_view_at(&l, &params, node, now_s);
        let mut v = l.finish(v)?;
        if let Some(v) = v.as_mut() {
            if self.policy.evaluator.is_some() {
                crate::work::evaluator::annotate_counts(&self.policy, &self.registry_versions()?, v);
            }
        }
        Ok(v)
    }

    /// MCP `context(node)` at `now_s` (`Log::context_at`'s answer); with `context.provenance` on,
    /// the 1.6 bundle, its provenance read from the stored events through [`StoreEvents`].
    pub fn context_at(&self, node: &str, now_s: u64) -> Result<Option<serde_json::Value>, StoreError> {
        let params = self.effective_params()?;
        let l = self.node_lookup();
        // the evaluator's `counts` go in before 1.6's cut to budget, so `budget.bytes` counts them
        let versions = if self.policy.evaluator.is_some() { self.registry_versions()? } else { vec![] };
        let annotate = |v: &mut serde_json::Value| crate::work::evaluator::annotate_context_counts(&self.policy, &versions, v);
        let v = crate::work::reads::context_at_annotated(&l, &params, node, now_s, Some(&StoreEvents(self)), &annotate);
        l.finish(v)
    }

    /// Every event of one node, in seq order (`events_by_node`, as `Log::events_after(0, node)`).
    pub fn node_history(&self, node: &str) -> Result<Vec<crate::work::envelope::StoredEvent>, StoreError> {
        let mut out = vec![];
        let (a, b) = (composite_key(node, 0), composite_key(node, u64::MAX));
        for g in self.ks.events_by_node.range(a..=b) {
            let k = g.key()?;
            // the range also spans ids that extend `node` (`tk_1` → `tk_100000000`): exact length only
            if k.len() != node.len() + 8 {
                continue;
            }
            let seq = seq_from_key(&k[k.len() - 8..]);
            if let Some(rec) = self.ks.get_record(seq)? {
                out.push(rec.stored(seq));
            }
        }
        Ok(out)
    }

    /// A stored event by its id (`Log::event_by_id`); `None` for an id the log does not hold.
    fn stored_by_id(&self, id: &str) -> Result<Option<crate::work::envelope::StoredEvent>, StoreError> {
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let Some(v) = self.ks.event_by_id.get(id_bytes(id))? else { return Ok(None) };
        let seq = seq_from_key(&v);
        Ok(self.ks.get_record(seq)?.filter(|r| r.event.id == id).map(|r| r.stored(seq)))
    }

    /// `claim_state{claim}` over the store (`Log::claim_state`'s answer): the claim's node history
    /// from `events_by_node` and its `node_state` entry; no new keyspace (a run's state stays out
    /// of the node view).
    pub fn claim_state(&self, claim: &str) -> Result<Option<serde_json::Value>, StoreError> {
        let Some(taken) = self.stored_by_id(claim)? else { return Ok(None) };
        let Some(nid) = taken.event.node_id().map(String::from) else { return Ok(None) };
        let Some(entry) = self.node_state_entry(&nid)? else { return Ok(None) };
        let events = self.node_history(&nid)?;
        Ok(crate::work::execution::claim_state(&entry.node, &events, claim))
    }

    /// `run_events{run, after_seq, limit}` over the store (`Log::run_events`'s answer):
    /// the histories of the run's nodes (its root and every node a decision names) merged by
    /// `execution::run_events`. `None` when `run` is not a stored `claim.taken`.
    pub fn run_events(&self, run: &str, after_seq: u64, limit: Option<usize>) -> Result<Option<serde_json::Value>, StoreError> {
        let Some(taken) = self.stored_by_id(run)? else { return Ok(None) };
        if taken.event.event_type() != Some("claim.taken") {
            return Ok(None);
        }
        let Some(root) = taken.event.node_id().map(String::from) else { return Ok(None) };
        let entry = self.node_state_entry(&root)?;
        let r = entry.as_ref().and_then(|e| e.node.exec_runs.get(run));
        let mut nodes: BTreeSet<String> = r.map(|r| r.nodes.clone()).unwrap_or_default();
        nodes.insert(root.clone());
        let histories = nodes.iter().map(|n| self.node_history(n)).collect::<Result<Vec<_>, _>>()?;
        let events = crate::work::execution::run_events(r, run, &histories, after_seq, limit.unwrap_or(100));
        let next = events.last().map(|e| e.seq).unwrap_or(after_seq);
        Ok(Some(serde_json::json!({"run": run, "node": root, "after_seq": after_seq, "head_seq": self.head(), "next_after_seq": next, "events": events})))
    }

    /// MCP `next(kind, limit, viewer)` at `now_s` (`Log::next`'s answer): one scan of `node_state`,
    /// filtered with `claimable_for_by`, ranked with `goals::rank_key`.
    pub fn next(&self, kind: Option<&str>, limit: usize, viewer: Option<&str>, now_s: u64) -> Result<Vec<serde_json::Value>, StoreError> {
        let params = self.effective_params()?;
        let mut nodes = Vec::new();
        for g in self.ks.node_state.iter() {
            let (_, v) = g.into_inner()?;
            let e: NodeStateEntry = serde_json::from_slice(&v).map_err(|e| StoreError::Corrupt(format!("node_state: {e}")))?;
            nodes.push(NodeRef::Shared(Arc::new(e.node)));
        }
        let l = self.node_lookup();
        let v = crate::work::reads::next(&l, nodes, &params, kind, limit, viewer, now_s);
        l.finish(v)
    }

    /// The project header as the fold holds it (`ProjectState::project`): `meta/project_state`
    /// (id, policy history with each `policy_set`'s params, org) with the `cost_totals` keyspace
    /// as `org.costs`. `None` before `project.created`.
    pub fn project_info(&self) -> Result<Option<crate::work::fold::ProjectInfo>, StoreError> {
        let Some(mut p) = self.project_meta()?.project else { return Ok(None) };
        p.org.costs = self.cost_totals()?;
        Ok(Some(p))
    }

    /// `meta/project_state` as stored: the header without cost totals, skipped events, the
    /// registry versions from `project.policy_set`.
    pub fn project_meta(&self) -> Result<ProjectMeta, StoreError> {
        match self.ks.meta.get(META_PROJECT_STATE)? {
            Some(v) => serde_json::from_slice(&v).map_err(|e| StoreError::Corrupt(format!("meta/project_state: {e}"))),
            None => Ok(ProjectMeta::default()),
        }
    }

    /// The registry that applies to the next appended event (`Log::current_registry`): the
    /// configured policy's from seq 1, then the versions `project.policy_set` recorded.
    pub fn current_registry(&self) -> Result<crate::signed::Registry, StoreError> {
        let versions = self.registry_versions()?;
        Ok(crate::work::state::pick_registry(versions.iter(), self.head() + 1).clone())
    }

    /// Every registry version in append order: the configured policy's from seq 1, then the
    /// versions `project.policy_set` recorded (`Log::registry_versions`).
    pub fn registry_versions(&self) -> Result<Vec<(u64, crate::signed::Registry)>, StoreError> {
        let mut versions = vec![(1u64, self.policy.registry())];
        versions.extend(self.project_meta()?.registries);
        Ok(versions)
    }

    /// Nodes on which `pubkey` holds a live claim, in node-id order (the fold's `open_claims`
    /// index): `claim_by_node` plus each claimed node's entry.
    pub fn open_claims(&self, pubkey: &str) -> Result<Vec<String>, StoreError> {
        let mut out = vec![];
        for g in self.ks.claim_by_node.iter() {
            let k = g.key()?;
            let id = String::from_utf8_lossy(&k).to_string();
            if let Some(e) = self.node_state_entry(&id)? {
                if e.node.claim.as_ref().map(|c| c.holder == pubkey).unwrap_or(false) {
                    out.push(id);
                }
            }
        }
        Ok(out)
    }

    fn node_view_from(&self, e: NodeStateEntry) -> Result<NodeView, StoreError> {
        let n = &e.node;
        let params = self.effective_params()?;
        // fail closed: a blocker without a `node_state` entry blocks
        let mut open_blocker = false;
        for b in &n.blocked_by {
            match self.node_state_entry(b)? {
                Some(bn) if bn.node.is_terminal() => {}
                _ => {
                    open_blocker = true;
                    break;
                }
            }
        }
        let ready = ready_by(&params, n, open_blocker);
        let claimable = claimable_by(&params, n, open_blocker);
        Ok(NodeView {
            node_id: n.id.clone(),
            kind: n.kind.clone(),
            project: n.project.clone(),
            title: n.title.clone(),
            state: n.state.clone(),
            claim: n.claim.as_ref().map(|c| ClaimView { holder: c.holder.clone(), claim_event: c.claim_event.clone(), lease_until: c.lease_until, renewals: c.renewals }),
            closed: n.is_closed(),
            ready,
            claimable,
            folded_to_seq: e.folded_to_seq,
            node: serde_json::to_value(n).expect("node state to value"),
        })
    }
}

/// `FjallStore::goal_status`: a goal's derived fields and the `node_state` reads they took.
#[derive(Clone, Debug, PartialEq)]
pub struct GoalStatus {
    pub view: serde_json::Value,
    pub node_reads: u64,
}

/// `goals::NodeLookup` over the `node_state` keyspace: one point read (and decode) per lookup, no
/// cache, usable from any thread. Counts its reads; the first read error is latched and returned
/// by `finish`, so an I/O error is never taken for "absent".
pub struct NodeStateLookup<'a> {
    ks: &'a Keyspaces,
    reads: Cell<u64>,
    error: RefCell<Option<String>>,
}

impl NodeStateLookup<'_> {
    pub fn reads(&self) -> u64 {
        self.reads.get()
    }
    /// `Ok(value)` unless a read failed while computing it.
    pub fn finish<T>(&self, value: T) -> Result<T, StoreError> {
        match self.error.borrow_mut().take() {
            Some(e) => Err(StoreError::Corrupt(e)),
            None => Ok(value),
        }
    }
}

impl NodeStateLookup<'_> {
    fn entry(&self, id: &str) -> Option<NodeStateEntry> {
        self.reads.set(self.reads.get() + 1);
        let fail = |e: String| {
            let mut slot = self.error.borrow_mut();
            if slot.is_none() {
                *slot = Some(format!("node_state {id}: {e}"));
            }
            None
        };
        match self.ks.node_state.get(id.as_bytes()) {
            Ok(Some(v)) => match serde_json::from_slice::<NodeStateEntry>(&v) {
                Ok(e) => Some(e),
                Err(e) => fail(e.to_string()),
            },
            Ok(None) => None,
            Err(e) => fail(e.to_string()),
        }
    }
}

impl goals::NodeLookup for NodeStateLookup<'_> {
    fn changes_for(&self, issue: &str) -> BTreeSet<String> {
        self.entry(issue).map(|e| e.changes_for).unwrap_or_default()
    }
    fn lookup(&self, id: &str) -> Option<NodeRef<'_>> {
        self.entry(id).map(|e| NodeRef::Shared(Arc::new(e.node)))
    }
}

fn to_event_record(seq: u64, r: &Record) -> EventRecord {
    EventRecord { seq, received_at_ms: r.received_at_ms, verified: r.verified, policy_version: r.policy_version.clone(), event: serde_json::to_value(&r.event).expect("event to value") }
}

impl Drop for FjallStore {
    fn drop(&mut self) {
        // `close` waits for fjall to settle; `ks` drops after this returns
        if self.close() {
            // SAFETY: dropped exactly once, here; `db` is not used after this point
            unsafe { std::mem::ManuallyDrop::drop(&mut self.db) };
        } else {
            eprintln!(
                "sharedcontext-store: fjall's background work did not settle within {:?} at close ({}); the database handle is left open instead of blocking in fjall's drop (fjall 3.1.12 worker-queue deadlock); everything acked was persisted",
                CLOSE_QUIESCE_TIMEOUT,
                self.path.display()
            );
        }
    }
}

impl SharedContext for FjallStore {
    fn append(&self, signed_event_json: &str) -> Result<Appended, PortError> {
        let t0 = Instant::now();
        let (reply, rx) = mpsc::channel();
        self.send(Job::Append { raw: signed_event_json.to_string(), reply })?;
        let r: Result<Appended, PortError> = rx.recv().map_err(|_| PortError::from(StoreError::WriterGone))?;
        self.observe_append(t0, crate::store::metrics::is_claim(signed_event_json));
        self.observe_reject(&r);
        r
    }

    fn read(&self, node_id: &str) -> Result<Option<NodeView>, PortError> {
        match self.node_state_entry(node_id)? {
            Some(e) => Ok(Some(self.node_view_from(e)?)),
            None => Ok(None),
        }
    }

    fn events(&self, after_seq: u64, filter: &EventFilter) -> Result<EventPage, PortError> {
        let limit = filter.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
        let scan_cap = limit.saturating_mul(10).max(limit);
        let head = self.head();
        let mut page = EventPage { events: vec![], next_after_seq: after_seq, head_seq: head };
        let lo = after_seq.saturating_add(1);
        let type_ok = |r: &Record| filter.types.is_empty() || r.event.event_type().map(|t| filter.types.iter().any(|x| x == t)).unwrap_or(false);
        let mut scanned = 0usize;
        let mut push = |seq: u64, rec: Record, page: &mut EventPage| -> bool {
            page.next_after_seq = seq;
            scanned += 1;
            if type_ok(&rec) {
                page.events.push(to_event_record(seq, &rec));
            }
            page.events.len() >= limit || scanned >= scan_cap
        };
        let prefixed = |prefix: &str| -> (Vec<u8>, Vec<u8>) { (composite_key(prefix, lo), composite_key(prefix, u64::MAX)) };
        if let Some(n) = &filter.node_id {
            let (a, b) = prefixed(n);
            for g in self.ks.events_by_node.range(a..=b) {
                let k = g.key().map_err(StoreError::from)?;
                // the range also spans ids that extend `n` by 8+ bytes (`tk_1` → `tk_100000000`): exact length only
                if k.len() != n.len() + 8 {
                    continue;
                }
                let seq = seq_from_key(&k[k.len() - 8..]);
                if seq > head {
                    break;
                }
                let Some(rec) = self.ks.get_record(seq)? else { continue };
                if filter.project_id.as_deref().map(|p| rec.event.project_id() != Some(p)).unwrap_or(false) {
                    continue;
                }
                if push(seq, rec, &mut page) {
                    break;
                }
            }
        } else if let Some(p) = &filter.project_id {
            let (a, b) = prefixed(p);
            for g in self.ks.events_by_project.range(a..=b) {
                let k = g.key().map_err(StoreError::from)?;
                if k.len() != p.len() + 8 {
                    continue;
                }
                let seq = seq_from_key(&k[k.len() - 8..]);
                if seq > head {
                    break;
                }
                let Some(rec) = self.ks.get_record(seq)? else { continue };
                if push(seq, rec, &mut page) {
                    break;
                }
            }
        } else {
            for g in self.ks.events.range(seq_key(lo)..) {
                let (k, v) = g.into_inner().map_err(StoreError::from)?;
                let seq = seq_from_key(&k);
                if seq > head {
                    break;
                }
                let rec = decode_record(&v).map_err(StoreError::Corrupt)?;
                if push(seq, rec, &mut page) {
                    break;
                }
            }
        }
        Ok(page)
    }

    fn capabilities(&self) -> Capabilities {
        let mut inbound: Vec<String> = crate::work::types::KNOWN_TYPES.iter().map(|s| s.to_string()).collect();
        inbound.sort();
        let mut fields_owned: Vec<String> = self.policy.field_ownership.iter().filter(|(_, o)| o.as_str() == "native").map(|(f, _)| f.clone()).collect();
        for f in ["state", "claims", "covers", "evidence"] {
            if !fields_owned.iter().any(|x| x == f) {
                fields_owned.push(f.to_string());
            }
        }
        Capabilities {
            backend: "fjall".into(),
            max_depth: 4,
            inbound,
            fields_owned,
            idempotency: "pubkey+client_id".into(),
            gate_kinds: vec!["issue".into(), "change".into()],
            goals: "native".into(),
            goals_as: String::new(),
            tier: "oss".into(),
            projected_kinds: crate::work::types::NODE_KINDS.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// The store's events and registry versions as the 1.6 bundle reads them: an event by
/// id (`event_by_id`) and seq (`events`), and the policy's registry followed by the versions
/// `project.policy_set` recorded. An archived event reads as absent.
pub struct StoreEvents<'a>(pub &'a FjallStore);

impl crate::work::context::EventReader for StoreEvents<'_> {
    fn head(&self) -> u64 {
        self.0.head()
    }
    fn event_seq(&self, id: &str) -> Option<u64> {
        self.0.ks.event_by_id.get(id_bytes(id)).ok()?.map(|v| seq_from_key(&v))
    }
    fn event(&self, seq: u64) -> Option<crate::work::envelope::StoredEvent> {
        self.0.ks.get_record(seq).ok().flatten().map(|r| r.stored(seq))
    }
    fn registry_versions(&self) -> Vec<(u64, crate::signed::Registry)> {
        let mut v = vec![(1u64, self.0.policy.registry())];
        v.extend(self.0.project_meta().map(|m| m.registries).unwrap_or_default());
        v
    }
}

#[cfg(test)]
mod durability_tests {
    use super::*;

    #[test]
    fn reject_only_batch_commits_buffered() {
        assert_eq!(commit_durability(PersistMode::SyncAll, &Batch::new(), false), PersistMode::Buffer);
        assert_eq!(commit_durability(PersistMode::SyncData, &Batch::new(), false), PersistMode::Buffer);
    }

    #[test]
    fn a_write_the_caller_relies_on_keeps_the_configured_durability() {
        assert_eq!(commit_durability(PersistMode::SyncAll, &Batch::new(), true), PersistMode::SyncAll);
        assert_eq!(commit_durability(PersistMode::Buffer, &Batch::new(), true), PersistMode::Buffer);
    }
}

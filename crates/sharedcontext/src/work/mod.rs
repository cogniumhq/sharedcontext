//! The agent-first ticket contract, independent of storage.
//!
//! - `envelope`: the NIP-01 event + server-side fields (re-exported from `crate::signed`)
//! - `types`: the payloads as a typed enum keyed by the `w` tag
//! - `fold`: the pure `apply(policy_params, state, stored_event)` and derived fields
//! - `log`: validation order, idempotency, registry versions, reject journal, reactions, the sweeper,
//!   over a `StateSource` (no events or node state of its own)
//! - `state`: the `StateSource` trait, the batch overlay an append folds into, `MemState` (all in memory)
//! - `policy`: the policy-as-data file
//! - `verify`: the `Verifier` trait boundary (re-exported from `crate::signed`; `AcceptAll`/`IdOnly` for tests, public with `test-util`)
//! - `reads`: the MCP read views (`node_view_at`, `context_at`, `next`) over point reads
//! - `goals`: derived goal views (progress, measures status, at_risk, goal weight, unblock count) over point reads
//! - `org`: the org model: profiles, budgets, cost totals, approvals, scoped rules, the
//!   sponsor cap, claim-admission budget checks and the per-event policy version
//! - `claim_next`: atomic `claim_next` (pick in `next()` order + the claimant's signed claim; reservations for two-phase callers)
//! - `directory_roles`: the directory role → registry role map, the policy section `params.directory_roles`
//! - `evaluator`: the route for an outside evaluator, on when the policy file has an `evaluator` section
//! - `execution`: the execution vocabulary, behind the policy switch `execution.vocabulary`
//! - `join_keys`: sharedcontext/1.3 join keys: `org_id`, a registry entry's member and user ids, a repository's `repo_id`, behind the policy switch `join_keys.enabled`
//! - `multirepo`: sharedcontext/1.1 multi-repo projects: shape checks, repo keys, a new node's repository
//! - `node_fields`: sharedcontext/1.4 `estimate` and `attributes` on nodes, behind the policy switch `node_fields.enabled`
//! - `fixture`: the deterministic, really-signed scenario that generates `fixtures/log-0.2.jsonl`

pub mod claim_next;
pub mod context;
pub mod directory_roles;
pub mod envelope;
pub mod evaluator;
pub mod execution;
/// Test support: the deterministic fixture scenario (not a stable API). Behind `test-util`.
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub mod fixture;
/// The published fixture's throwaway keys and ids, always built (public material).
pub mod keys;
pub mod fold;
pub mod goals;
pub mod lineage;
pub mod join_keys;
pub mod log;
pub mod multirepo;
pub mod node_fields;
pub mod org;
pub mod parse_error;
pub mod policy;
pub mod reads;
pub mod release_lines;
pub mod state;
pub mod types;
pub mod verify;

pub use claim_next::{ClaimFilter, ClaimedNext, Reservation, Reservations, DEFAULT_RESERVATION_TTL_MS};
pub use envelope::{Event, EventBuilder, PastSkew, StoredEvent};
pub use fold::{apply, fold_all, FoldParams, FoldState, NodeState, PolicyParams, ProjectState};
pub use log::{idem_expired, Appended, CloseOutcome, Log, Rejected, DEFAULT_IDEM_RETENTION_S};
pub use policy::Policy;
pub use state::{Batch, IdemEntry, MemState, NodeRef, StateSource, StateStore, View};
pub use crate::signed::{Actor, Limits, Registry, Signer, StaticVerifier};
pub use verify::{RejectReason, Verifier};
#[cfg(feature = "test-util")]
pub use verify::{AcceptAll, IdOnly};

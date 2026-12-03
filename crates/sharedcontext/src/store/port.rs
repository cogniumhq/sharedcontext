//! The `SharedContext` port: the four operations every backend offers.
//!
//! This module has **no fjall dependency** and no dependency on the store internals: only
//! `serde`/`serde_json` and the reject-reason enum from `sharedcontext::work`, so the fjall store
//! and the GitHub adapter implement the same trait.
//!
//! Semantics shared by every implementation:
//! - `append` takes the signed event **as JSON text** (the bytes the client signed over are the
//!   bytes the backend validates), returns the assigned `seq`/`id`, and is idempotent on
//!   `(pubkey, client_id)`: a resend returns the original `seq`/`id` and appends nothing.
//! - `read` returns the folded view of one node, or `None` for an unknown node.
//! - `events` pages the log in `seq` order after `after_seq`, filtered.
//! - `capabilities` describes what the backend can take in (depth, inbound types, owned fields).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use crate::work::verify::RejectReason;

/// Result of a successful `append`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Appended {
    /// Position in the log: the one and only fold order.
    pub seq: u64,
    /// NIP-01 event id (hex sha256).
    pub id: String,
    /// `true` when this call appended the event; `false` when it was an idempotent resend
    /// (same `(pubkey, client_id)`), in which case `seq`/`id` are the original ones.
    #[serde(default = "default_true")]
    pub new: bool,
    /// System events the backend appended because of this one (close reactions, regression
    /// reopens). Empty for backends without reactions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reactions: Vec<EventRecord>,
    /// For a `claim.taken` or `claim.renewed` this call appended: when the claim's lease ends,
    /// **seconds** since the epoch (core's unit: `received_at + lease_s`), as the fold holds it
    /// after the event. `None` for every other type, for an idempotent resend (`new: false`; read
    /// the node), and for backends that do not fold claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_until: Option<u64>,
}

fn default_true() -> bool {
    true
}

/// Why an `append` was refused. `reason` is the named reject reason from core; `detail` is the
/// structured hint core attaches (never free text only).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, thiserror::Error)]
#[error("rejected: {reason} {detail:?}")]
pub struct Reject {
    pub reason: RejectReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

/// Anything that is not a reject: the backend itself failed (I/O, closed, backend-specific).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PortError {
    #[error(transparent)]
    Reject(#[from] Reject),
    #[error("store unavailable: {0}")]
    Unavailable(String),
    #[error("backend error: {0}")]
    Backend(String),
}

/// One event as the log holds it: the signed body plus the server-side fields.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventRecord {
    pub seq: u64,
    /// Server receipt time, **milliseconds** since the epoch (the store frame unit).
    pub received_at_ms: u64,
    /// Whether the signature was verified by the backend at append time.
    pub verified: bool,
    /// The hash of the policy version the event was checked against; absent for events
    /// stored before frames recorded a policy version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    /// The NIP-01 event, as JSON.
    pub event: Value,
}

impl EventRecord {
    pub fn tag(&self, name: &str) -> Option<&str> {
        self.event
            .get("tags")?
            .as_array()?
            .iter()
            .find(|t| t.get(0).and_then(Value::as_str) == Some(name))
            .and_then(|t| t.get(1))
            .and_then(Value::as_str)
    }
    pub fn event_type(&self) -> Option<&str> {
        self.tag(crate::work::envelope::TYPE_TAG)
    }
    pub fn node_id(&self) -> Option<&str> {
        self.tag("n")
    }
    pub fn id(&self) -> Option<&str> {
        self.event.get("id").and_then(Value::as_str)
    }
    pub fn pubkey(&self) -> Option<&str> {
        self.event.get("pubkey").and_then(Value::as_str)
    }
}

/// The live claim on a node, as the fold derives it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimView {
    pub holder: String,
    pub claim_event: String,
    /// Seconds since the epoch (core's unit; derived from `received_at` + lease).
    pub lease_until: u64,
    pub renewals: u32,
}

/// The folded view of one node. `state` holds the backend's full per-node fold as JSON
/// so callers that need more than the summary fields do not need a second call.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeView {
    pub node_id: String,
    pub kind: String,
    pub project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<ClaimView>,
    pub closed: bool,
    /// The work can be picked up (reported apart from `claimable`): open, not a goal, state ∈ the
    /// policy's `claimable_states` (default `ready · in_review · verifying`), no open gate, no open
    /// `blocks` edge inbound (a blocker the store does not know counts as open: fail closed), no
    /// external blocker. A claimed node can be `ready`.
    #[serde(default)]
    pub ready: bool,
    /// `ready` ∧ no live claim (clock-free; a handoff grace still restricts who may claim).
    pub claimable: bool,
    /// The log position this view is folded to.
    pub folded_to_seq: u64,
    /// The full folded node (backend-specific shape; for fjall it is core's `NodeState`).
    pub node: Value,
}

/// Filter for `events`. All fields are conjunctive; `None` means "any".
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// Event types (`x` tag) to include.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    /// Page size; backends clamp it to their maximum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One page of events.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventPage {
    pub events: Vec<EventRecord>,
    /// Pass as `after_seq` to get the next page. Equals the last `seq` the backend *scanned*
    /// (not necessarily returned, when a filter dropped the tail of the scan window).
    pub next_after_seq: u64,
    /// The log head at the time of the read. `next_after_seq < head` means there may be more.
    pub head_seq: u64,
}

/// What a backend can take in (its field ownership and inbound streams).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capabilities {
    /// Backend name, e.g. `fjall`, `github`.
    pub backend: String,
    /// Maximum node depth (epic → issue → task → subtask = 4).
    pub max_depth: u32,
    /// Event types the backend accepts from outside (`append`); a one-way projection lists only
    /// its inbound stream (e.g. `change.pr_event`).
    pub inbound: Vec<String>,
    /// Fields this backend owns (an adapter writing a field it does not own is rejected).
    pub fields_owned: Vec<String>,
    /// How idempotency is keyed, e.g. `pubkey+client_id`.
    pub idempotency: String,
    /// Node kinds whose close is gated by a server-side rule rather than a plain event.
    pub gate_kinds: Vec<String>,
    /// Goal support: `native` (node kind `goal`, the `serves` edge, measures and
    /// observations; progress and `at_risk` derived), `mirror` (goals are rendered onto the items
    /// that serve them, see `goals_as`), or `none`.
    #[serde(default = "default_goals")]
    pub goals: String,
    /// How a `mirror` backend shows goals, e.g. `label:sc:goal:<slug>`; empty otherwise.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub goals_as: String,
    /// The edition or plan of the backend instance (`capabilities().tier`), free-form
    /// because trackers name them differently: e.g. `free` · `standard` · `premium` · `enterprise`,
    /// `community` · `commercial`; `oss` for a backend with one open-source edition (fjall). What a
    /// tier allows (blocking links, levels above epic, custom relations) shows in the other fields.
    /// Empty when unknown (older payloads).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tier: String,
    /// Node kinds this backend holds or renders (a tracker projection lists the human-level layer
    /// only); empty when unknown (older payloads).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projected_kinds: Vec<String>,
}

fn default_goals() -> String {
    "none".into()
}

/// The port. Implementations are `Send + Sync` so a service can share one behind an `Arc`.
pub trait SharedContext: Send + Sync {
    /// Validate and append one signed event (JSON text). Idempotent on `(pubkey, client_id)`.
    fn append(&self, signed_event_json: &str) -> Result<Appended, PortError>;
    /// The folded view of a node.
    fn read(&self, node_id: &str) -> Result<Option<NodeView>, PortError>;
    /// Events after `after_seq`, in `seq` order, filtered.
    fn events(&self, after_seq: u64, filter: &EventFilter) -> Result<EventPage, PortError>;
    /// What this backend can take in.
    fn capabilities(&self) -> Capabilities;
}

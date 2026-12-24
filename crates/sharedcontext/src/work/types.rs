//! Event types and payloads, keyed by the `w` tag (the type tag, formerly `x`).
//!
//! Every payload struct ignores unknown fields when it parses (serde default), so the **fold** of a
//! log written by a schema minor N+1 with one added optional field still works. The **log** refuses
//! such a field on append (unknown top-level fields are rejected, unknown tags ignored):
//! [`content_fields`] is the per-type list of top-level fields, read from these structs through
//! serde, so it cannot drift from them. Enumerated values are kept as strings and validated by the
//! log against the policy, so the policy can grow without a schema change.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const NODE_KINDS: &[&str] = &["epic", "issue", "task", "subtask", "change", "goal"];
pub const EDGES: &[&str] = &[
    "blocks",
    "relates",
    "duplicates",
    "split_from",
    "merged_into",
    "derived_from",
    "serves",
];
/// Node kind `goal`: the outcome work serves. Never claimable, never a parent, never
/// closed by the system.
pub const GOAL_KIND: &str = "goal";
/// Edge `serves`: work → goal, many-to-many. A goal is a sink for it.
pub const SERVES_EDGE: &str = "serves";
/// Outcomes of a goal's `node.closed` (owner or steward, with a reason).
pub const GOAL_OUTCOMES: &[&str] = &["done", "cancelled"];
/// `Measure.direction`: how an observation meets the target (`at_least` when absent).
pub const MEASURE_DIRECTIONS: &[&str] = &["at_least", "at_most"];
pub const NOTE_LAYERS: &[&str] = &["pinned", "working", "summary"];
pub const CLAIM_INTENTS: &[&str] = &["fix", "triage", "review", "verify"];
pub const RELEASE_REASONS: &[&str] = &["done", "blocked", "handoff", "abandoned", "needs_input"];
/// `claim.released{reason: needs_input}`: the fold moves the node to `blocked` with a
/// `human_input` gate whose ref is [`needs_input_gate_ref`] of the ended claim.
pub const NEEDS_INPUT: &str = "needs_input";
/// `claim.released{reason: blocked}`: the fold moves the node to `blocked` with no gate (gate kind
/// none).
pub const RELEASE_BLOCKED: &str = "blocked";

/// Whether a `claim.released` with this reason (`needs_input`, `blocked`) moves the node to
/// `blocked` when the node has no gate and is not `blocked` already. The log checks that move
/// against the transition table at the release.
pub fn release_moves_to_blocked(reason: &str) -> bool {
    reason == NEEDS_INPUT || reason == RELEASE_BLOCKED
}
/// Ref prefix of the gate a `needs_input` release opens: `claim:<claim event id>`.
pub const CLAIM_GATE_PREFIX: &str = "claim:";
/// Ref prefix of a gate an execution gateway opens for a job's wait: `job:<jobId>/<wait name>`.
pub const JOB_GATE_PREFIX: &str = "job:";
/// The one `gate.cleared` reason under which the claimant that opened a `job:` gate may clear it
/// while its claim is live.
pub const WAIT_ENDED: &str = "wait_ended";

/// The ref of the `human_input` gate a `needs_input` release opens: derived from the ended claim's
/// event id, so a replay opens the same gate, and never a `job:` ref.
pub fn needs_input_gate_ref(claim_event: &str) -> String {
    format!("{CLAIM_GATE_PREFIX}{claim_event}")
}

/// `job:<jobId>/<wait name>` with both parts non-empty (an execution gateway's gate refs).
pub fn is_job_gate_ref(r: &str) -> bool {
    r.strip_prefix(JOB_GATE_PREFIX).and_then(|rest| rest.split_once('/')).map(|(job, name)| !job.is_empty() && !name.is_empty()).unwrap_or(false)
}
pub const OUTCOMES: &[&str] = &["done", "cancelled", "duplicate"];
/// sharedcontext/1.11: the `cancel.reason` values an agent may give when it cancels a change it
/// created that has no pull request. Free text goes beside it, in `node.closed.reason`.
pub const OWN_CHANGE_CANCEL_REASONS: &[&str] = &["no_pull_request", "run_failed", "run_cancelled", "superseded"];
pub const REOPEN_CAUSES: &[&str] = &["regression", "override_reversed", "cancel_reversed"];
/// `change.external_event.event` values (formerly `change.pr_event`).
pub const EXTERNAL_EVENTS: &[&str] = &[
    "opened",
    "synchronized",
    "review_requested",
    "approved",
    "merged",
    "closed",
];
/// Kept for readers of the former name.
pub const PR_EVENTS: &[&str] = EXTERNAL_EVENTS;
pub const GATE_KINDS: &[&str] = &["approval", "human_input", "timer", "external_run", "enrol_agent", "budget_override", "decision"];
pub const MAX_BODY_BYTES: usize = 16 * 1024;
/// `node.updated{patch: {covers_add: [fp…]}}`: the one way an open issue's
/// `covers[]` grows. Owned by `system` (policy `field_ownership.covers_add`); issues only.
pub const COVERS_ADD: &str = "covers_add";
/// Bounds of a session reference: `session_id` ≤ 128 bytes, `agent_cli` ≤ 64 bytes.
pub const MAX_SESSION_ID_BYTES: usize = 128;
pub const MAX_AGENT_CLI_BYTES: usize = 64;

/// An optional reference to the agent session that wrote a claim or a note:
/// `{agent_cli?, session_id}`. Recorded by the fold, never interpreted;
/// it links the log to an agent transcript or a tracker's agent-run id.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SessionRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_cli: Option<String>,
    #[serde(default)]
    pub session_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Repo {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub name: String,
}

impl Repo {
    /// The repo key (sharedcontext/1.1): the string `host/owner/name` in ASCII lower case (the
    /// contract's `RepoKey` refuses `A-Z` only). Two
    /// repositories are the same when their keys are equal; the registry, field ownership and the
    /// service config name a repository by it, the payloads keep the object form.
    pub fn key(&self) -> String {
        format!("{}/{}/{}", self.host, self.owner, self.name).to_ascii_lowercase()
    }
    /// Every part given (the contract's `RepoRef`: `host`, `owner`, `name`, each non-empty).
    pub fn is_complete(&self) -> bool {
        !self.host.is_empty() && !self.owner.is_empty() && !self.name.is_empty()
    }
}

/// One entry of `project.created.repos` (sharedcontext/1.1): a repository and its own
/// `default_branch`. The first entry is the primary repository.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RepoEntry {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
}

impl RepoEntry {
    pub fn repo(&self) -> Repo {
        Repo { host: self.host.clone(), owner: self.owner.clone(), name: self.name.clone() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PrRef {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Origin {
    #[serde(default)]
    pub source: String,
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub ref_: Option<String>,
}

/// A lifecycle marker: a sha plus a time, never a key (principles 7).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Marker {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
}

// ---- project -----------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProjectCreated {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<Repo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_ref: Option<String>,
    /// sharedcontext/1.1: the project's repositories, at least one, the first primary; sent
    /// instead of `repo` + `default_branch`, never with them (`invalid_value`). A `repo`-only
    /// project folds as `repos: [{...repo, default_branch}]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repos: Option<Vec<RepoEntry>>,
}

/// The states of a repository in a project (sharedcontext/1.1). A repository is never removed:
/// `archived` means no new node may resolve to it.
pub const REPO_STATES: &[&str] = &["active", "archived"];

/// `project.repo_set{repo, default_branch?, state}` (sharedcontext/1.1): steward-signed, tag
/// `j` and no `n`. Adds a repository, or changes the `default_branch` or `state` of one already
/// listed, keyed by its repo key.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProjectRepoSet {
    #[serde(default)]
    pub repo: Repo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub state: String,
}

/// `project.policy_set{policy_ref, effective_from_seq?, actors?, params?}`: a new registry
/// version and/or new fold params, effective from `max(effective_from_seq, own_seq + 1)`. The
/// registry travels inline (`actors`) or by `policy_ref` digest the log can resolve; otherwise the
/// log rejects with `policy_unresolved`. `policy_ref` = `PolicyDoc{actors, params}.policy_ref()`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProjectPolicySet {
    #[serde(default)]
    pub policy_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_from_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actors: Option<BTreeMap<String, crate::signed::Actor>>,
    /// Partial override of the fold's policy params (`default_lease_s`, `handoff_grace_s`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// The document `policy_ref` digests: the registry and (optionally) the fold params.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PolicyDoc {
    #[serde(default)]
    pub actors: BTreeMap<String, crate::signed::Actor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl PolicyDoc {
    pub fn canonical_json(&self) -> String {
        crate::signed::canonical_content(&serde_json::to_value(self).expect("serializable"))
    }
    /// `sha256:` + hex sha256 of the canonical document. Equals `Registry::policy_ref()` when
    /// `params` is absent.
    pub fn policy_ref(&self) -> String {
        use sha2::{Digest, Sha256};
        format!("sha256:{}", hex::encode(Sha256::digest(self.canonical_json().as_bytes())))
    }
}

// ---- node lifecycle ----------------------------------------------------------------------

/// A goal's horizon `{from, to}` (unix seconds, `from < to`).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Horizon {
    #[serde(default)]
    pub from: u64,
    #[serde(default)]
    pub to: u64,
}

/// One goal measure `{name, target, unit, source, direction?}`. `target` and observed values are
/// integers (the unit carries the scale: `ms`, `basis_points`, `count`) so the folded snapshot
/// stays integer-only. `direction` (`at_least` default · `at_most`) says how an observation meets
/// the target — an addition to the measure's first shape.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Measure {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<i64>,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
}

impl Measure {
    /// `at_most` or `at_least` (the default).
    pub fn direction(&self) -> &str {
        match self.direction.as_deref() {
            Some("at_most") => "at_most",
            _ => "at_least",
        }
    }
    /// Whether `value` meets the target (`None` without a target).
    pub fn met_by(&self, value: i64) -> Option<bool> {
        let t = self.target?;
        Some(if self.direction() == "at_most" { value <= t } else { value >= t })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NodeCreated {
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    // issue
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fp_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened_at: Option<Marker>,
    // change
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<PrRef>,
    #[serde(default, rename = "for", skip_serializing_if = "Vec::is_empty")]
    pub for_: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    // goal: a person principal, the horizon, the policy-bounded weight, the measures
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub horizon: Option<Horizon>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub measures: Vec<Measure>,
    /// sharedcontext/1.1: the node's repository, optional for any kind. A change resolves to
    /// exactly one: `repo`, else its `pr`'s, else the only active one; other kinds to `repo`, else
    /// the parent's, else the primary. Fixed at creation (`NodeState.repo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<Repo>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NodeUpdated {
    #[serde(default)]
    pub patch: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NodeMoved {
    #[serde(default)]
    pub parent: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NodeLinked {
    #[serde(default)]
    pub edge: String,
    #[serde(default)]
    pub to: String,
}

/// One child of `node.split` (children are embedded inline; the fold creates them and
/// adds the `split_from` link — one atomic event, no prior `node.created`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SplitPart {
    #[serde(default)]
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default)]
    pub covers: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NodeSplit {
    #[serde(default)]
    pub into: Vec<SplitPart>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NodeMerged {
    #[serde(default)]
    pub into: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CloseEvidence {
    #[serde(default)]
    pub run_id: String,
    /// Digest of the external evaluator's evaluation record (`record_digest`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covered: Vec<String>,
    /// sharedcontext/1.2: the closing run's `vcs`, for the lineage read (boxed: it is
    /// rare and large, and `CloseOutcome` carries this struct)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcs: Option<Box<crate::work::release_lines::Vcs>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Override {
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub policy_clause: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Cancel {
    #[serde(default)]
    pub reason: String,
}

/// `node.closed{done, unverified}` (mode B): the external system said "done"; policy flag
/// `external.state_changed_mode = done_unverified` must be on. System only.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Unverified {
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub external_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ClosedAt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NodeClosed {
    #[serde(default)]
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CloseEvidence>,
    #[serde(default, rename = "override", skip_serializing_if = "Option::is_none")]
    pub override_: Option<Override>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel: Option<Cancel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unverified: Option<Unverified>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<ClosedAt>,
    /// A goal's close: `node.closed{outcome: done·cancelled, reason}` by its owner or a
    /// steward, without evidence / override / unverified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RegressionEvidence {
    #[serde(default)]
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default)]
    pub seen: Vec<String>,
    /// sharedcontext/1.2: the regressing run's `vcs`, copied for the lineage read
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcs: Option<crate::work::release_lines::Vcs>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NodeReopened {
    #[serde(default)]
    pub cause: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<RegressionEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// ---- goals --------------------------------------------------------------------------------

/// `goal.measures_set{measures[], reason?}`: the goal's owner or a steward replaces the
/// measures (the event is the version).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct GoalMeasuresSet {
    #[serde(default)]
    pub measures: Vec<Measure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `measure.observed{measure, value, at, source_ref}`: system only (an evaluator run or a
/// metrics source relayed by the service key).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct MeasureObserved {
    #[serde(default)]
    pub measure: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default)]
    pub at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
}

// ---- context and notes -------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Blob {
    #[serde(default)]
    pub digest: String,
    #[serde(default)]
    pub media_type: String,
    #[serde(default)]
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NoteAdded {
    #[serde(default)]
    pub layer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    /// optional agent session reference
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ContextPinned {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    /// optional agent session reference
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRef>,
}

// ---- claims and leases -------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ClaimTaken {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_s: Option<u64>,
    #[serde(default)]
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_sha: Option<String>,
    /// optional agent session reference
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ClaimRenewed {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<String>,
    /// optional agent session reference; replaces the claim's (a resumed session)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ClaimReleased {
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// optional agent session reference
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ClaimExpired {
    #[serde(default)]
    pub claim: String,
    #[serde(default)]
    pub lease_until: u64,
    #[serde(default)]
    pub swept_at: u64,
}

// ---- state -------------------------------------------------------------------------------

/// A gate on a `blocked` node: approval · human_input · timer · external_run, with the
/// reference the clearing event must name. Gated nodes are not claimable.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Gate {
    #[serde(default)]
    pub kind: String,
    #[serde(default, rename = "ref")]
    pub ref_: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct StateTransitioned {
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_rule: Option<String>,
    /// Only with `to: blocked`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<Gate>,
}

/// `gate.cleared{ref}`: who adapter · person · system (· steward); and the live claimant for a
/// `job:` gate it opened, with `reason: wait_ended` only.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct GateCleared {
    #[serde(default, rename = "ref")]
    pub ref_: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// ---- evidence and findings ---------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Verdict {
    #[serde(default)]
    pub finding_fp: String,
    #[serde(default)]
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_ref: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EvidenceAttached {
    #[serde(default)]
    pub run_id: String,
    /// Digest of the external evaluator's evaluation record (`record_digest`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub verdicts: Vec<Verdict>,
    #[serde(default)]
    pub coverage: String,
    #[serde(default)]
    pub confidence: String,
    /// sharedcontext/1.2: the run's place in history, only with the policy's
    /// `close.issue.release_lines` (off, a top-level `vcs` is `unknown_field`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcs: Option<crate::work::release_lines::Vcs>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FindingsSeen {
    #[serde(default)]
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default)]
    pub seen: Vec<String>,
    #[serde(default)]
    pub gone: Vec<String>,
    #[serde(default)]
    pub fp_scheme: String,
    /// sharedcontext/1.2, as on `evidence.attached`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcs: Option<crate::work::release_lines::Vcs>,
}

// ---- adapters ----------------------------------------------------------------------------

/// `source.via` values: how the adapter learned of the update — a webhook delivery (re-read after
/// the notification, fetch-after-notify), a poll, or the periodic reconcile.
pub const PROVENANCE_VIA: &[&str] = &["webhook", "poll", "reconcile"];
/// Bounds of the strings in a `source` object and of `external_status` (bytes, UTF-8).
pub const MAX_PROVENANCE_BYTES: usize = 256;
pub const MAX_PROVENANCE_URL_BYTES: usize = 2048;

/// Adapter provenance: **where an external update came from**, the optional `source` object of the
/// three types a tracker reports in through (`external.state_changed`, `change.external_event`,
/// `adapter.synced`). Minimal by design:
///
/// | field | meaning |
/// |---|---|
/// | `system` | the tracker that reported (`github` · `jira` · `plane` · …); equals the payload's `system` |
/// | `via` | `webhook` · `poll` · `reconcile` ([`PROVENANCE_VIA`]) |
/// | `id` | the tracker's id of this report: webhook delivery id, changelog or activity id |
/// | `url` | a link to the external item (or the report) |
/// | `actor` | the tracker account that made the change, raw (the payload's `actor` is the attributed one) |
/// | `delivered_at` | when the adapter received the report (unix seconds, the adapter's clock; informational) |
///
/// The log refuses keys outside this list inside `source` (`invalid_value`); the fold, like for
/// every payload, ignores what it does not know.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Provenance {
    #[serde(default)]
    pub system: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<u64>,
}

/// The keys a `source` object may carry (from [`Provenance`] through serde), sorted.
pub fn provenance_fields() -> &'static [&'static str] {
    use std::sync::OnceLock;
    static F: OnceLock<Vec<&'static str>> = OnceLock::new();
    F.get_or_init(|| {
        let mut v = struct_fields::<Provenance>().expect("Provenance is a plain struct").to_vec();
        v.sort_unstable();
        v
    })
}

/// The keys of the `source` object in `content` that [`Provenance`] does not define, sorted (empty
/// when there is no `source` object).
pub fn unknown_provenance_fields(content: &str) -> Vec<String> {
    let allowed = provenance_fields();
    match serde_json::from_str::<Value>(content) {
        Ok(Value::Object(m)) => match m.get("source") {
            Some(Value::Object(s)) => {
                let mut out: Vec<String> = s.keys().filter(|k| allowed.binary_search(&k.as_str()).is_err()).cloned().collect();
                out.sort();
                out
            }
            _ => vec![],
        },
        _ => vec![],
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RefSet {
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub external_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub fields_owned: Vec<String>,
    /// External items of `system` that block this node and are not imported (fail closed): the
    /// **whole** current list for this system (an empty list clears it; absent leaves it as it
    /// was). While any remain the node is neither `ready` nor claimable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_by: Option<Vec<String>>,
    /// sharedcontext/1.1: required when the signing key is scoped to one repository, and then
    /// equal to the node's resolved repo; a `"*"` key's or a steward's ref carries none (checked
    /// when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<Repo>,
}

/// An external item that blocks a node and is not in the graph (`NodeState.external_blockers`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct ExternalRef {
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AdapterSynced {
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub external_id: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_version: Option<String>,
    /// where the re-read came from (adapter provenance; mostly on `direction: in`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Provenance>,
}

/// `change.external_event{system, event, head_sha?, merge_sha?, at, ref, external_status?, source?}`
/// (formerly `change.pr_event{pr, event, …}`). `system`: github · servicenow · …; `ref`: the
/// external object (PR URL or number, CHG id); `external_status`: the external object's raw status
/// as the tracker names it (a PR's `open` · `closed` · `draft`), `event` being the normalized move.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ChangeExternalEvent {
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub ref_: Option<String>,
    /// Still accepted (ignored by the fold beyond recording) so an older adapter's payload parses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<PrRef>,
    /// the tracker's raw status of the external object (adapter provenance)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_status: Option<String>,
    /// where the report came from (adapter provenance)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Provenance>,
    /// sharedcontext/1.1: required in a project with two or more active repositories and
    /// equal to the node's resolved repo; optional (checked when present) in a single-repo project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<Repo>,
}

/// `external.state_changed{system, from, to, actor, external_status?, source?}`: an
/// adapter relays a state change in the external system; the service reacts with a close
/// evaluation (mode A) or `done(unverified)` (mode B, policy flag). `to` is in the native vocabulary
/// where the adapter can map it; `external_status` is the tracker's raw status name.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ExternalStateChanged {
    #[serde(default)]
    pub system: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default)]
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub ref_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    /// the external system's own reason (GitHub `state_reason`: completed · not_planned · duplicate · reopened)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// the tracker's raw status name (Jira `In Progress`, Plane `Todo`); adapter provenance
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_status: Option<String>,
    /// where the report came from (adapter provenance)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Provenance>,
}

// ---- org model: agents, profiles, budgets, costs, approvals ---------------------------------

/// Gate kinds that are approvals with a quorum rule: `n` of the approvers holding a
/// listed role, each approval a human-signed `gate.approved`; the policy's `org.approvals` gives n.
pub const APPROVAL_GATE_KINDS: &[&str] = &["enrol_agent", "budget_override", "decision"];
/// `Profile.lifecycle` (the directory's member lifecycle).
pub const LIFECYCLES: &[&str] = &["active", "paused", "retired"];
/// `Profile.trust` of an agent.
pub const TRUST_LEVELS: &[&str] = &["standard", "review"];
/// `Profile.kind`: a directory member is a person or an agent.
pub const MEMBER_KINDS: &[&str] = &["person", "agent"];
/// `Budget.scope.kind`.
pub const BUDGET_SCOPES: &[&str] = &["org", "team", "project", "goal", "agent", "session"];
/// `Budget.metric`; also the `unit` of a `cost.recorded`.
pub const BUDGET_METRICS: &[&str] = &["billed_cents", "tokens", "compute_minutes"];
/// `Budget.window`.
pub const BUDGET_WINDOWS: &[&str] = &["calendar_month_utc", "lifetime"];
/// `cost.recorded.billing_type`.
pub const BILLING_TYPES: &[&str] = &["metered", "subscription_included", "subscription_overage"];
/// `Rule.scope.kind`: a policy attaches to an org, a team, an agent or a member.
pub const RULE_SCOPES: &[&str] = &["org", "team", "agent", "member"];
/// `Rule.effect`: a `forbid` at any scope wins.
pub const RULE_EFFECTS: &[&str] = &["permit", "forbid"];
/// Bounds of the org ids carried in payloads (budget, rule, team, org, member ids, sessions, jobs).
pub const MAX_ORG_ID_BYTES: usize = 128;

/// A scope a budget or a rule attaches to: `{kind, id}`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Scope {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub id: String,
}

/// An agent's permission flags: may enrol agents · may create skills · may assign work.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Flags {
    #[serde(default)]
    pub enrol_agents: bool,
    #[serde(default)]
    pub create_skills: bool,
    #[serde(default)]
    pub assign_work: bool,
}

/// The profile fields a `project.profile_set` (or the `profile` of an `actor.enrolled`) carries:
/// the directory facts the log decides on (org, teams, member id: copied from the directory, never
/// mastered here) and, for an agent, its profile proper (role, flags, trust, lifecycle, sponsor).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProfileFields {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub teams: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<Flags>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<String>,
}

/// `actor.enrolled{pubkey, sponsor, label, stage?, limits?, expires_at?, profile?}` on the node
/// whose cleared `enrol_agent` gate (ref `agent:<pubkey>`) approved it: adds
/// the agent to the registry from the next seq, owner = sponsor, and records its first profile.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ActorEnrolled {
    #[serde(default)]
    pub pubkey: String,
    #[serde(default)]
    pub sponsor: String,
    #[serde(default)]
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<crate::signed::Limits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileFields>,
}

/// `project.profile_set{pubkey, kind, sponsor?, …profile fields, reason?}` (steward): replaces the
/// whole profile of a registered person or agent (versioned; rollback = an earlier version re-set).
/// An agent's profile names its sponsor; a new sponsor becomes the registry `owner` from the next seq.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProfileSet {
    #[serde(default)]
    pub pubkey: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor: Option<String>,
    #[serde(flatten)]
    pub fields: ProfileFields,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `project.budget_set{id, scope, metric, window, amount, warn_percent?, hard_stop, unpriced, active?}`
/// (steward): sets or replaces the budget policy `id`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BudgetSet {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default)]
    pub metric: String,
    #[serde(default)]
    pub window: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_percent: Option<u64>,
    #[serde(default)]
    pub hard_stop: bool,
    /// `block` (default) · `allow`: what a billed-cents budget does with usage that has no known price
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpriced: Option<String>,
    /// false withdraws the budget (default true)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `project.rule_set{id, scope, effect, actions[], active?, reason?}` (steward): a scoped
/// authority rule. `permit` grants event types beyond the role's `who` row (only types a person or
/// an agent may sign); `forbid` denies them, and a forbid at any scope wins.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RuleSet {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default)]
    pub effect: String,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `cost.recorded{agent, node?, goal?, job?, session?, provider, biller, billing_type, amount,
/// unit, unpriced?, idempotency_key}` (system) from an LLM gateway's and an execution
/// layer's reports. The `c` tag is derived from `idempotency_key`, so a repeated report dedupes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CostRecorded {
    #[serde(default)]
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    /// the agent session the usage belongs to (session-scoped budgets)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub biller: String,
    #[serde(default)]
    pub billing_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<i64>,
    #[serde(default)]
    pub unit: String,
    /// the reporter could not price this usage (`amount` is in a usage unit, never billed cents)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unpriced: bool,
    #[serde(default)]
    pub idempotency_key: String,
}

/// `project.budget_incident{budget, scope, metric, window, spent, amount, cost, node?, unpriced?}`
/// (system): a cost took a budget to its limit in a window.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BudgetIncident {
    #[serde(default)]
    pub budget: String,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default)]
    pub metric: String,
    #[serde(default)]
    pub window: String,
    #[serde(default)]
    pub spent: i64,
    #[serde(default)]
    pub amount: i64,
    /// the `cost.recorded` event that crossed the limit
    #[serde(default)]
    pub cost: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unpriced: bool,
}

/// `gate.approved{ref, reason?}` (person · steward): one human approval of the open
/// approval gate `ref`. When the approvals meet the quorum, the service clears the gate.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct GateApproved {
    #[serde(default, rename = "ref")]
    pub ref_: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// ---- the typed enum ----------------------------------------------------------------------

/// Every event type, keyed by the `w` tag value. Variants stay unboxed: callers across the
/// workspace match on them by value, and boxing the large ones would change that API.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum Payload {
    ProjectCreated(ProjectCreated),
    ProjectPolicySet(ProjectPolicySet),
    ProjectRepoSet(ProjectRepoSet),
    NodeCreated(NodeCreated),
    NodeUpdated(NodeUpdated),
    NodeMoved(NodeMoved),
    NodeLinked(NodeLinked),
    NodeUnlinked(NodeLinked),
    NodeSplit(NodeSplit),
    NodeMerged(NodeMerged),
    NodeClosed(NodeClosed),
    NodeReopened(NodeReopened),
    NoteAdded(NoteAdded),
    ContextPinned(ContextPinned),
    ClaimTaken(ClaimTaken),
    ClaimRenewed(ClaimRenewed),
    ClaimReleased(ClaimReleased),
    ClaimExpired(ClaimExpired),
    StateTransitioned(StateTransitioned),
    GateCleared(GateCleared),
    EvidenceAttached(EvidenceAttached),
    FindingsSeen(FindingsSeen),
    RefSet(RefSet),
    AdapterSynced(AdapterSynced),
    ChangeExternalEvent(ChangeExternalEvent),
    ExternalStateChanged(ExternalStateChanged),
    GoalMeasuresSet(GoalMeasuresSet),
    MeasureObserved(MeasureObserved),
    ActorEnrolled(ActorEnrolled),
    ProfileSet(ProfileSet),
    BudgetSet(BudgetSet),
    RuleSet(RuleSet),
    BudgetIncident(BudgetIncident),
    CostRecorded(CostRecorded),
    GateApproved(GateApproved),
    /// The execution vocabulary, parsed by `crate::work::execution` and never by
    /// [`parse_payload`]: the log accepts it only with the policy switch on, and the fold reads it.
    Execution(crate::work::execution::ExecPayload),
}

pub const KNOWN_TYPES: &[&str] = &[
    "project.created",
    "project.policy_set",
    "node.created",
    "node.updated",
    "node.moved",
    "node.linked",
    "node.unlinked",
    "node.split",
    "node.merged",
    "node.closed",
    "node.reopened",
    "note.added",
    "context.pinned",
    "claim.taken",
    "claim.renewed",
    "claim.released",
    "claim.expired",
    "state.transitioned",
    "gate.cleared",
    "evidence.attached",
    "findings.seen",
    "ref.set",
    "adapter.synced",
    "change.external_event",
    "external.state_changed",
    "goal.measures_set",
    "measure.observed",
    "actor.enrolled",
    "project.profile_set",
    "project.budget_set",
    "project.rule_set",
    "project.budget_incident",
    "cost.recorded",
    "gate.approved",
    // sharedcontext/1.1, after 1.0's types as the 1.1 delta orders them
    "project.repo_set",
];

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum TypeError {
    #[error("unknown event type `{0}`")]
    UnknownType(String),
    #[error("malformed payload for `{0}`: {1}")]
    Malformed(String, String),
}

/// Parse the content of an event of type `x` (the `w` tag value).
pub fn parse_payload(x: &str, content: &str) -> Result<Payload, TypeError> {
    fn p<T: serde::de::DeserializeOwned>(x: &str, c: &str) -> Result<T, TypeError> {
        serde_json::from_str(c).map_err(|e| TypeError::Malformed(x.to_string(), e.to_string()))
    }
    Ok(match x {
        "project.created" => Payload::ProjectCreated(p(x, content)?),
        "project.policy_set" => Payload::ProjectPolicySet(p(x, content)?),
        "project.repo_set" => Payload::ProjectRepoSet(p(x, content)?),
        "node.created" => Payload::NodeCreated(p(x, content)?),
        "node.updated" => Payload::NodeUpdated(p(x, content)?),
        "node.moved" => Payload::NodeMoved(p(x, content)?),
        "node.linked" => Payload::NodeLinked(p(x, content)?),
        "node.unlinked" => Payload::NodeUnlinked(p(x, content)?),
        "node.split" => Payload::NodeSplit(p(x, content)?),
        "node.merged" => Payload::NodeMerged(p(x, content)?),
        "node.closed" => Payload::NodeClosed(p(x, content)?),
        "node.reopened" => Payload::NodeReopened(p(x, content)?),
        "note.added" => Payload::NoteAdded(p(x, content)?),
        "context.pinned" => Payload::ContextPinned(p(x, content)?),
        "claim.taken" => Payload::ClaimTaken(p(x, content)?),
        "claim.renewed" => Payload::ClaimRenewed(p(x, content)?),
        "claim.released" => Payload::ClaimReleased(p(x, content)?),
        "claim.expired" => Payload::ClaimExpired(p(x, content)?),
        "state.transitioned" => Payload::StateTransitioned(p(x, content)?),
        "gate.cleared" => Payload::GateCleared(p(x, content)?),
        "evidence.attached" => Payload::EvidenceAttached(p(x, content)?),
        "findings.seen" => Payload::FindingsSeen(p(x, content)?),
        "ref.set" => Payload::RefSet(p(x, content)?),
        "adapter.synced" => Payload::AdapterSynced(p(x, content)?),
        "change.external_event" => Payload::ChangeExternalEvent(p(x, content)?),
        "external.state_changed" => Payload::ExternalStateChanged(p(x, content)?),
        "goal.measures_set" => Payload::GoalMeasuresSet(p(x, content)?),
        "measure.observed" => Payload::MeasureObserved(p(x, content)?),
        "actor.enrolled" => Payload::ActorEnrolled(p(x, content)?),
        "project.profile_set" => Payload::ProfileSet(p(x, content)?),
        "project.budget_set" => Payload::BudgetSet(p(x, content)?),
        "project.rule_set" => Payload::RuleSet(p(x, content)?),
        "project.budget_incident" => Payload::BudgetIncident(p(x, content)?),
        "cost.recorded" => Payload::CostRecorded(p(x, content)?),
        "gate.approved" => Payload::GateApproved(p(x, content)?),
        other => return Err(TypeError::UnknownType(other.to_string())),
    })
}

impl Payload {
    pub fn parse(event: &crate::work::envelope::Event) -> Result<Payload, TypeError> {
        let x = event
            .event_type()
            .ok_or_else(|| TypeError::Malformed("?".into(), "missing w tag".into()))?;
        parse_payload(x, &event.content)
    }
}

// ---- strict top-level fields ---------------------------------------------------------------

/// The field names a payload struct deserializes, as serde's derive lists them (renames applied:
/// `for`, `override`, `ref`). A deserializer that records the list `deserialize_struct` is handed
/// and stops. `None` for a struct with a `#[serde(flatten)]` field (serde then asks for a map).
fn struct_fields<T: serde::de::DeserializeOwned>() -> Option<&'static [&'static str]> {
    use serde::de::{Error, Visitor};

    #[derive(Debug)]
    struct Stop;
    impl std::fmt::Display for Stop {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("field probe")
        }
    }
    impl std::error::Error for Stop {}
    impl Error for Stop {
        fn custom<M: std::fmt::Display>(_: M) -> Self {
            Stop
        }
    }
    struct Probe<'a>(&'a mut Option<&'static [&'static str]>);
    impl<'de> serde::Deserializer<'de> for Probe<'_> {
        type Error = Stop;
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Stop> {
            Err(Stop)
        }
        fn deserialize_struct<V: Visitor<'de>>(self, _: &'static str, fields: &'static [&'static str], _: V) -> Result<V::Value, Stop> {
            *self.0 = Some(fields);
            Err(Stop)
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option
            unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier ignored_any
        }
    }
    let mut out = None;
    let _ = T::deserialize(Probe(&mut out));
    out
}

/// `project.profile_set` flattens `ProfileFields` into `ProfileSet`, so serde lists no fields for
/// it: its own fields (kept in step with the struct by `profile_set_fields_match_the_struct`) plus
/// those of `ProfileFields`.
const PROFILE_SET_OWN_FIELDS: &[&str] = &["pubkey", "kind", "sponsor", "reason"];

fn fields_of(x: &str) -> Option<Vec<&'static str>> {
    fn f<T: serde::de::DeserializeOwned>() -> Option<Vec<&'static str>> {
        struct_fields::<T>().map(|s| s.to_vec())
    }
    match x {
        "project.created" => f::<ProjectCreated>(),
        "project.policy_set" => f::<ProjectPolicySet>(),
        "project.repo_set" => f::<ProjectRepoSet>(),
        "node.created" => f::<NodeCreated>(),
        "node.updated" => f::<NodeUpdated>(),
        "node.moved" => f::<NodeMoved>(),
        "node.linked" | "node.unlinked" => f::<NodeLinked>(),
        "node.split" => f::<NodeSplit>(),
        "node.merged" => f::<NodeMerged>(),
        "node.closed" => f::<NodeClosed>(),
        "node.reopened" => f::<NodeReopened>(),
        "note.added" => f::<NoteAdded>(),
        "context.pinned" => f::<ContextPinned>(),
        "claim.taken" => f::<ClaimTaken>(),
        "claim.renewed" => f::<ClaimRenewed>(),
        "claim.released" => f::<ClaimReleased>(),
        "claim.expired" => f::<ClaimExpired>(),
        "state.transitioned" => f::<StateTransitioned>(),
        "gate.cleared" => f::<GateCleared>(),
        // sharedcontext/1.2: `vcs` is a field only with `close.issue.release_lines` set
        // (the log adds it then); the 1.0 table, and `content-fields.json`, stay as they were
        "evidence.attached" => f::<EvidenceAttached>().map(|v| v.into_iter().filter(|k| *k != "vcs").collect()),
        "findings.seen" => f::<FindingsSeen>().map(|v| v.into_iter().filter(|k| *k != "vcs").collect()),
        "ref.set" => f::<RefSet>(),
        "adapter.synced" => f::<AdapterSynced>(),
        "change.external_event" => f::<ChangeExternalEvent>(),
        "external.state_changed" => f::<ExternalStateChanged>(),
        "goal.measures_set" => f::<GoalMeasuresSet>(),
        "measure.observed" => f::<MeasureObserved>(),
        "actor.enrolled" => f::<ActorEnrolled>(),
        "project.profile_set" => f::<ProfileFields>().map(|mut v| {
            v.extend_from_slice(PROFILE_SET_OWN_FIELDS);
            v
        }),
        "project.budget_set" => f::<BudgetSet>(),
        "project.rule_set" => f::<RuleSet>(),
        "project.budget_incident" => f::<BudgetIncident>(),
        "cost.recorded" => f::<CostRecorded>(),
        "gate.approved" => f::<GateApproved>(),
        _ => None,
    }
}

/// The top-level `content` fields defined for event type `x`, sorted bytewise; `None` for a type
/// this reader does not know. Computed once from the payload structs.
pub fn content_fields(x: &str) -> Option<&'static [&'static str]> {
    use std::sync::OnceLock;
    static TABLE: OnceLock<BTreeMap<&'static str, Vec<&'static str>>> = OnceLock::new();
    let t = TABLE.get_or_init(|| {
        KNOWN_TYPES
            .iter()
            .map(|x| {
                let mut v = fields_of(x).unwrap_or_else(|| panic!("no field list for known type {x}"));
                v.sort_unstable();
                v.dedup();
                (*x, v)
            })
            .collect()
    });
    t.get(x).map(|v| v.as_slice())
}

/// The keys of `content` that type `x` does not define, at every level of the payload, sorted
/// (empty for an unknown type, content that is not a JSON object or does not parse as the type,
/// or a payload without unknown fields). A top-level key is given by its name; a nested one by its
/// path from the top: `session.agent`, `measures[1].weight`, `actors.<pubkey>.limits.x` (nested
/// unknown fields are refused too).
///
/// Left open, as the contract defines them: `project.policy_set.params` (free-form policy
/// parameters) and `node.updated.patch` (a map of field → new value, checked per key against
/// the policy's `field_ownership` by the log), both JSON values read whole; the `actors` map's
/// keys (public keys, not fields); and `source`, whose keys are checked in
/// [`unknown_provenance_fields`] (`invalid_value`, so its refusal is unchanged).
pub fn unknown_content_fields(x: &str, content: &str) -> Vec<String> {
    let Some(allowed) = content_fields(x) else { return vec![] };
    let mut out: Vec<String> = match serde_json::from_str::<Value>(content) {
        Ok(Value::Object(m)) => m.keys().filter(|k| allowed.binary_search(&k.as_str()).is_err()).cloned().collect(),
        _ => return vec![],
    };
    out.extend(unknown_nested_fields(x, content));
    out.sort();
    out.dedup();
    out
}

/// The unknown keys below the top level of `content` for type `x`, as paths (see
/// [`unknown_content_fields`]). Read with the payload struct itself, so the nested schema cannot
/// drift from the types: every key the struct's deserializer skips is reported. The structs stay
/// lenient (the fold of a newer minor's log); only the log's admission check refuses.
pub fn unknown_nested_fields(x: &str, content: &str) -> Vec<String> {
    fn walk<T: serde::de::DeserializeOwned>(content: &str) -> Vec<String> {
        let mut out = vec![];
        let mut de = serde_json::Deserializer::from_str(content);
        let parsed: Result<T, _> = serde_ignored::deserialize(&mut de, |p: serde_ignored::Path<'_>| {
            let mut segs = vec![];
            nested_path(&p, &mut segs);
            if segs.len() > 1 && segs[0] != "source" {
                out.push(render_path(&segs));
            }
        });
        if parsed.is_err() {
            return vec![];
        }
        out
    }
    match x {
        "project.created" => walk::<ProjectCreated>(content),
        "project.policy_set" => walk::<ProjectPolicySet>(content),
        "project.repo_set" => walk::<ProjectRepoSet>(content),
        "node.created" => walk::<NodeCreated>(content),
        "node.updated" => walk::<NodeUpdated>(content),
        "node.moved" => walk::<NodeMoved>(content),
        "node.linked" | "node.unlinked" => walk::<NodeLinked>(content),
        "node.split" => walk::<NodeSplit>(content),
        "node.merged" => walk::<NodeMerged>(content),
        "node.closed" => walk::<NodeClosed>(content),
        "node.reopened" => walk::<NodeReopened>(content),
        "note.added" => walk::<NoteAdded>(content),
        "context.pinned" => walk::<ContextPinned>(content),
        "claim.taken" => walk::<ClaimTaken>(content),
        "claim.renewed" => walk::<ClaimRenewed>(content),
        "claim.released" => walk::<ClaimReleased>(content),
        "claim.expired" => walk::<ClaimExpired>(content),
        "state.transitioned" => walk::<StateTransitioned>(content),
        "gate.cleared" => walk::<GateCleared>(content),
        "evidence.attached" => walk::<EvidenceAttached>(content),
        "findings.seen" => walk::<FindingsSeen>(content),
        "ref.set" => walk::<RefSet>(content),
        "adapter.synced" => walk::<AdapterSynced>(content),
        "change.external_event" => walk::<ChangeExternalEvent>(content),
        "external.state_changed" => walk::<ExternalStateChanged>(content),
        "goal.measures_set" => walk::<GoalMeasuresSet>(content),
        "measure.observed" => walk::<MeasureObserved>(content),
        "actor.enrolled" => walk::<ActorEnrolled>(content),
        // `ProfileSet` flattens `ProfileFields`: serde reads the flattened part from a buffer the
        // walk cannot see into, so the nested part is read with `ProfileFields` itself (its own
        // top-level keys, and `ProfileSet`'s, are the top-level check's)
        "project.profile_set" => walk::<ProfileFields>(content),
        "project.budget_set" => walk::<BudgetSet>(content),
        "project.rule_set" => walk::<RuleSet>(content),
        "project.budget_incident" => walk::<BudgetIncident>(content),
        "cost.recorded" => walk::<CostRecorded>(content),
        "gate.approved" => walk::<GateApproved>(content),
        _ => vec![],
    }
}

/// The unknown keys of `content` read as payload struct `T`, top level and nested, as paths,
/// sorted (empty when `content` is not an object or does not parse as `T`). The execution
/// vocabulary's field check (`crate::work::execution`), kept apart from the 1.0 table.
pub(crate) fn unknown_fields_for<T: serde::de::DeserializeOwned>(content: &str) -> Vec<String> {
    let Some(allowed) = struct_fields::<T>() else { return vec![] };
    let mut out: Vec<String> = match serde_json::from_str::<Value>(content) {
        Ok(Value::Object(m)) => m.keys().filter(|k| !allowed.contains(&k.as_str())).cloned().collect(),
        _ => return vec![],
    };
    let mut nested = vec![];
    let mut de = serde_json::Deserializer::from_str(content);
    let parsed: Result<T, _> = serde_ignored::deserialize(&mut de, |p: serde_ignored::Path<'_>| {
        let mut segs = vec![];
        nested_path(&p, &mut segs);
        if segs.len() > 1 {
            nested.push(render_path(&segs));
        }
    });
    if parsed.is_ok() {
        out.extend(nested);
    }
    out.sort();
    out.dedup();
    out
}

/// A path segment: a map key (a field, or an `actors` entry's public key) or a sequence index.
enum Seg {
    Key(String),
    Index(usize),
}

impl PartialEq<&str> for Seg {
    fn eq(&self, other: &&str) -> bool {
        matches!(self, Seg::Key(k) if k == other)
    }
}

fn nested_path(p: &serde_ignored::Path<'_>, out: &mut Vec<Seg>) {
    use serde_ignored::Path;
    match p {
        Path::Root => {}
        Path::Seq { parent, index } => {
            nested_path(parent, out);
            out.push(Seg::Index(*index));
        }
        Path::Map { parent, key } => {
            nested_path(parent, out);
            out.push(Seg::Key(key.to_string()));
        }
        Path::Some { parent } | Path::NewtypeStruct { parent } | Path::NewtypeVariant { parent } => nested_path(parent, out),
    }
}

fn render_path(segs: &[Seg]) -> String {
    let mut s = String::new();
    for (i, seg) in segs.iter().enumerate() {
        match seg {
            Seg::Key(k) if i == 0 => s.push_str(k),
            Seg::Key(k) => {
                s.push('.');
                s.push_str(k);
            }
            Seg::Index(n) => s.push_str(&format!("[{n}]")),
        }
    }
    s
}

#[cfg(test)]
mod field_tests {
    use super::*;

    #[test]
    fn every_known_type_has_a_field_list_with_renames() {
        for x in KNOWN_TYPES {
            assert!(content_fields(x).is_some_and(|f| !f.is_empty()), "{x}");
        }
        assert!(content_fields("node.created").unwrap().contains(&"for"), "rename `for_` → `for`");
        assert!(content_fields("node.closed").unwrap().contains(&"override"));
        assert!(content_fields("gate.cleared").unwrap().contains(&"ref"));
        assert!(!content_fields("node.created").unwrap().contains(&"for_"));
        assert_eq!(content_fields("note.reacted"), None, "unknown type");
        assert_eq!(content_fields("claim.taken").unwrap(), &["intent", "lease_s", "on_sha", "session"]);
    }

    #[test]
    fn provenance_fields_are_defined_on_the_external_types() {
        for x in ["external.state_changed", "change.external_event", "adapter.synced"] {
            assert!(content_fields(x).unwrap().contains(&"source"), "{x}");
        }
        for x in ["external.state_changed", "change.external_event"] {
            assert!(content_fields(x).unwrap().contains(&"external_status"), "{x}");
        }
        assert!(!content_fields("adapter.synced").unwrap().contains(&"external_status"), "a watermark has no status");
        for x in ["node.created", "node.updated", "note.added", "ref.set"] {
            assert!(!content_fields(x).unwrap().contains(&"source"), "{x}: provenance lives on the external events");
        }
        assert_eq!(provenance_fields(), &["actor", "delivered_at", "id", "system", "url", "via"]);
        assert_eq!(unknown_provenance_fields(r#"{"source":{"system":"jira","issue_key":"WG-1"}}"#), vec!["issue_key"]);
        assert!(unknown_provenance_fields(r#"{"source":"jira"}"#).is_empty(), "not an object: the payload parse refuses it");
    }

    #[test]
    fn profile_set_fields_match_the_struct() {
        // a fully populated ProfileSet serializes every field it has (skip rules only drop empties)
        let p = ProfileSet {
            pubkey: "k".into(),
            kind: "agent".into(),
            sponsor: Some("s".into()),
            fields: ProfileFields {
                org: Some("o".into()),
                teams: vec!["t".into()],
                member_id: Some("m".into()),
                role: Some("r".into()),
                flags: Some(Flags::default()),
                trust: Some("standard".into()),
                lifecycle: Some("active".into()),
            },
            reason: Some("why".into()),
        };
        let v = serde_json::to_value(&p).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(keys, content_fields("project.profile_set").unwrap());
    }

    #[test]
    fn unknown_fields_are_found_at_every_level() {
        assert_eq!(unknown_content_fields("claim.taken", r#"{"intent":"fix","priority_hint":3}"#), vec!["priority_hint"]);
        assert_eq!(unknown_content_fields("claim.taken", r#"{"intent":"fix","session":{"extra":1,"session_id":"s"}}"#), vec!["session.extra"], "nested");
        assert_eq!(unknown_content_fields("claim.taken", r#"{"intent":"fix","zz":1,"session":{"extra":1,"session_id":"s"}}"#), vec!["session.extra", "zz"], "both, sorted");
        assert!(unknown_content_fields("note.reacted", r#"{"emoji":"+1"}"#).is_empty(), "unknown type: not this check's");
        assert_eq!(unknown_content_fields("project.profile_set", r#"{"display_name":"x","kind":"agent","pubkey":"k","teams":[]}"#), vec!["display_name"]);
    }
}

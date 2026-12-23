//! The pure fold `state' = apply(policy_params, state, stored_event)` and the derived
//! per-node fields. The fold input is the triple `(seq, received_at, event)`; `received_at` is used
//! for lease arithmetic only. No clock, no verification: unknown optional fields are ignored by the
//! payload types; unknown types under the same major are recorded in `skipped` and otherwise
//! ignored.
//!
//! The policy params the fold needs (`default_lease_s`, `handoff_grace_s`, initial state per kind,
//! claimable states, lapse rule, change-event states) come from the policy document and may be
//! overridden by `project.policy_set{params}` from `max(effective_from_seq, own_seq + 1)` on.
//! The TypeScript fold in `tools-node/fold-ts/` mirrors this file one to one.

use crate::work::envelope::StoredEvent;
use crate::work::types::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The policy numbers the fold reads (bound to `project.policy_set`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PolicyParams {
    pub default_lease_s: u64,
    pub handoff_grace_s: u64,
    pub initial_state: BTreeMap<String, String>,
    pub claimable_states: Vec<String>,
    pub lapse_release_reasons: Vec<String>,
    pub lapse_from_to: BTreeMap<String, String>,
    pub change_event_states: BTreeMap<String, String>,
    /// The `at_risk` margin: a goal is at risk when the elapsed fraction of its horizon exceeds
    /// its progress by more than this (both in permille). Read by the derived view, not the fold.
    pub goal_at_risk_margin_permille: u64,
    /// The evaluator route is on (the policy file has an `evaluator` section): each run
    /// records its signer and the seq that paired it. Off, runs fold as before.
    pub evaluator_route: bool,
    /// sharedcontext/1.3: the policy switch `join_keys.enabled`: the fold reads `org_id` and
    /// the `repo_id`s into the project header. Off, they are ignored as before.
    #[serde(default)]
    pub join_keys: bool,
    /// sharedcontext/1.4: the policy switch `node_fields.enabled`: the fold reads `estimate`
    /// and `attributes` on `node.created` and `node.updated`. Off, they are ignored as before.
    #[serde(default)]
    pub node_fields: bool,
    /// sharedcontext/1.6: the policy's `context.provenance` switch: `context(node)` serves the 1.6
    /// bundle. Read by the derived view, not the fold.
    #[serde(default)]
    pub context_provenance: bool,
    /// sharedcontext/1.6: `project.policy_set{params: {context}}`, the bundle's size budget as
    /// given (`context::Budget::from_param` reads it). Read by the derived view, not the fold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_budget: Option<Value>,
    /// sharedcontext/1.2: the policy's `close.issue.release_lines` and the issue close rule's
    /// stage, coverage and confidence, for the fold's line records; `None`: off
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_lines: Option<crate::work::release_lines::LineParams>,
    /// The policy's `claim.fix_waits_for_linked_changes`; a steward's
    /// `project.policy_set{params}` may turn it on or off. Read by admission and the derived view,
    /// not the fold.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fix_waits_for_linked_changes: bool,
    /// sharedcontext/1.11: the policy's `close.change.creator_cancels_without_pr`; a steward's
    /// `project.policy_set{params}` may turn it on or off. Read by admission only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub creator_cancels_without_pr: bool,
}

/// Former name, kept.
pub type FoldParams = PolicyParams;

impl PolicyParams {
    pub fn from_policy(p: &crate::work::policy::Policy) -> Self {
        PolicyParams {
            default_lease_s: p.claim.default_lease_s,
            handoff_grace_s: p.claim.handoff_grace_s,
            initial_state: p.initial_state.clone(),
            claimable_states: p.claim.claimable_states.clone(),
            lapse_release_reasons: p.claim.lapse.release_reasons.clone(),
            lapse_from_to: p.claim.lapse.from_to.clone(),
            change_event_states: p.external.change_event_states.clone(),
            goal_at_risk_margin_permille: p.goals.at_risk_margin_permille,
            evaluator_route: p.evaluator.is_some(),
            join_keys: p.join_keys.enabled,
            node_fields: p.node_fields.enabled,
            context_provenance: p.context.provenance,
            context_budget: None,
            release_lines: p.close.issue.release_lines.clone().map(|lines| crate::work::release_lines::LineParams { lines, stages: p.close.issue.stages.clone(), coverage: p.close.issue.coverage.clone(), confidence: p.close.issue.confidence.clone() }),
            fix_waits_for_linked_changes: p.claim.fix_waits_for_linked_changes,
            creator_cancels_without_pr: p.close.change.creator_cancels_without_pr,
        }
    }
    /// Apply a partial override (`project.policy_set{params}`): known keys replace, unknown keys are ignored.
    pub fn overridden(&self, over: &Value) -> PolicyParams {
        let mut p = self.clone();
        let Some(o) = over.as_object() else { return p };
        if let Some(v) = o.get("default_lease_s").and_then(|v| v.as_u64()) {
            p.default_lease_s = v;
        }
        if let Some(v) = o.get("handoff_grace_s").and_then(|v| v.as_u64()) {
            p.handoff_grace_s = v;
        }
        if let Some(m) = o.get("initial_state").and_then(|v| v.as_object()) {
            for (k, v) in m {
                if let Some(s) = v.as_str() {
                    p.initial_state.insert(k.clone(), s.to_string());
                }
            }
        }
        if let Some(a) = o.get("claimable_states").and_then(|v| v.as_array()) {
            p.claimable_states = a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
        }
        if let Some(a) = o.get("lapse_release_reasons").and_then(|v| v.as_array()) {
            p.lapse_release_reasons = a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
        }
        if let Some(m) = o.get("lapse_from_to").and_then(|v| v.as_object()) {
            p.lapse_from_to = m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect();
        }
        if let Some(m) = o.get("change_event_states").and_then(|v| v.as_object()) {
            p.change_event_states = m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect();
        }
        if let Some(v) = o.get("goal_at_risk_margin_permille").and_then(|v| v.as_u64()) {
            p.goal_at_risk_margin_permille = v;
        }
        if let Some(v) = o.get("context").filter(|v| v.is_object()) {
            p.context_budget = Some(v.clone());
        }
        if let Some(v) = o.get("fix_waits_for_linked_changes").and_then(|v| v.as_bool()) {
            p.fix_waits_for_linked_changes = v;
        }
        if let Some(v) = o.get("creator_cancels_without_pr").and_then(|v| v.as_bool()) {
            p.creator_cancels_without_pr = v;
        }
        p
    }
    fn initial_state(&self, kind: &str) -> String {
        self.initial_state.get(kind).cloned().unwrap_or_else(|| "backlog".to_string())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PolicyRecord {
    pub seq: u64,
    pub policy_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_from_seq: Option<u64>,
    /// `max(effective_from_seq, seq + 1)`: the first seq this version applies to.
    pub effective_seq: u64,
    #[serde(default)]
    pub has_actors: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// One repository of the project (sharedcontext/1.1): the repository, its own
/// `default_branch` and its `state` (`active` · `archived`). Keyed by the repo key.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RepoState {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    #[serde(default = "active_state")]
    pub state: String,
    /// sharedcontext/1.3: the code host's immutable id for the repository, fixed when it was listed
    /// (JK-c2); omitted when listed without one, so a header that names none is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
}

fn active_state() -> String {
    "active".into()
}

impl RepoState {
    pub fn new(repo: &Repo, default_branch: Option<String>) -> RepoState {
        RepoState { host: repo.host.clone(), owner: repo.owner.clone(), name: repo.name.clone(), default_branch, state: active_state(), repo_id: None }
    }
    pub fn repo(&self) -> Repo {
        Repo { host: self.host.clone(), owner: self.owner.clone(), name: self.name.clone() }
    }
    pub fn key(&self) -> String {
        self.repo().key()
    }
    pub fn is_active(&self) -> bool {
        self.state == "active"
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProjectInfo {
    pub id: String,
    pub name: String,
    /// The primary repository (`repos[0]`), as 1.0 readers know it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<Repo>,
    /// The primary repository's `default_branch`, as 1.0 readers know it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    /// sharedcontext/1.1: every repository of the project, the primary first. A header written
    /// before multi-repo projects has none and reads `repo` as a one-entry list
    /// ([`ProjectInfo::repo_list`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<RepoState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_ref: Option<String>,
    /// sharedcontext/1.3: the org whose log this is, from `project.created.org_id`; omitted
    /// when it names none (the service's configured org binds such a log, JK-a1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    pub created_by: String,
    pub created_seq: u64,
    #[serde(default)]
    pub policy_history: Vec<PolicyRecord>,
    /// the org model: profiles, budgets, rules, cost totals, incidents; omitted while empty
    #[serde(default, skip_serializing_if = "crate::work::org::OrgState::is_empty")]
    pub org: crate::work::org::OrgState,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Claim {
    pub holder: String,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_sha: Option<String>,
    /// event id of the `claim.taken`
    pub claim_event: String,
    pub taken_at: u64,
    pub lease_s: u64,
    pub lease_until: u64,
    pub renewals: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<String>,
    /// the claimant's agent session: from `claim.taken`, replaced by a renewal that names one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimEnd {
    pub claim_event: String,
    pub holder: String,
    /// released · expired · closed · handoff
    pub how: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub at: u64,
    pub seq: u64,
    /// the release's session reference, else the ended claim's
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Handoff {
    pub from: String,
    pub to: String,
    pub released_at: u64,
    pub grace_until: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Edge {
    pub edge: String,
    pub to: String,
    pub event: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Closed {
    pub outcome: String,
    /// evidence · override · cancel · unverified · merged
    pub mode: String,
    pub event: String,
    pub seq: u64,
    pub by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_clause: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<Unverified>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reopen {
    pub cause: String,
    pub event: String,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Note {
    pub layer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<Blob>,
    pub by: String,
    pub event: String,
    pub seq: u64,
    /// true for `context.pinned` (kept apart from `note.added{pinned}` for projections)
    #[serde(default)]
    pub pin: bool,
    #[serde(default)]
    pub superseded: bool,
    /// the writer's agent session
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EvidenceObs {
    pub stage: String,
    pub coverage: String,
    pub confidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    /// digest of the external evaluator's evaluation record
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_digest: Option<String>,
    pub passes: u32,
    pub deviations: u32,
    pub abstains: u32,
    pub event: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RunObs {
    /// seq of the first event that named this run on the node
    #[serde(default)]
    pub first_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fp_scheme: Option<String>,
    #[serde(default)]
    pub seen: BTreeSet<String>,
    #[serde(default)]
    pub gone: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceObs>,
    /// With the evaluator route on: the key that opened this run on the node. Absent
    /// for a run folded with the route off, which only `system` could sign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// With the route on: the seq of the event that completed the pair (`findings.seen` and
    /// `evidence.attached`); whether the run counts is read at this seq.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_seq: Option<u64>,
    /// sharedcontext/1.2, with `close.issue.release_lines` on: the run's `vcs` (the same on
    /// both of its events; admission checks that)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcs: Option<crate::work::release_lines::Vcs>,
}

impl RunObs {
    /// With the evaluator route: record the run's signer (the first key that named it) and, once
    /// both halves are in, the seq that paired them.
    fn mark_signed(&mut self, by: &str, seq: u64) {
        if self.signer.is_none() {
            self.signer = Some(by.to_string());
        }
        if self.paired_seq.is_none() && self.fp_scheme.is_some() && self.evidence.is_some() {
            self.paired_seq = Some(seq);
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Synced {
    pub direction: String,
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_version: Option<String>,
    pub seq: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RefEntry {
    pub external_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub fields_owned: Vec<String>,
    /// the last `adapter.synced` in either direction
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced: Option<Synced>,
    /// the last `adapter.synced{direction: out}` (what the external system was last given)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_out: Option<Synced>,
    /// the last `adapter.synced{direction: in}` (what the log last read from the external system)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_in: Option<Synced>,
}

/// One `change.external_event` as folded (was `PrEventRec`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalEventRec {
    pub system: String,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_sha: Option<String>,
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub ref_: Option<String>,
    /// the tracker's raw status of the external object (read-only, omitted when absent)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_status: Option<String>,
    /// where the report came from (read-only, omitted when absent)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Provenance>,
    pub seq: u64,
}

/// The last `external.state_changed` seen for the node: in mode B the read-only shadow of the
/// tracker's status (`to` in the native vocabulary, `external_status` the tracker's raw name,
/// `source` where the report came from). No event but the relay sets these fields.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalState {
    pub system: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Provenance>,
    pub seq: u64,
}

/// A gate opened by `state.transitioned{to: blocked, gate}` and closed by `gate.cleared{ref}`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateRec {
    pub kind: String,
    #[serde(rename = "ref")]
    pub ref_: String,
    pub opened_seq: u64,
    pub opened_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared_by: Option<String>,
    /// approvals of an approval gate (`gate.approved`), in order; omitted when empty
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvals: Vec<Approval>,
}

/// One human approval of an approval gate (`gate.approved`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Approval {
    pub by: String,
    pub seq: u64,
    pub event: String,
}

impl GateRec {
    /// Distinct approvers so far.
    pub fn approvers(&self) -> usize {
        let mut v: Vec<&str> = self.approvals.iter().map(|a| a.by.as_str()).collect();
        v.sort();
        v.dedup();
        v.len()
    }
}

/// One `goal.measures_set` as folded (the measures themselves replace `NodeState.measures`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeasuresSetRec {
    pub seq: u64,
    pub event: String,
    pub by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The latest `measure.observed` for one measure: greatest `at`, a later seq winning a tie.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Observation {
    pub value: i64,
    pub at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
    pub seq: u64,
    pub event: String,
}

/// The folded state of one node. Everything here is derived from events; nothing is truth.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeState {
    pub id: String,
    pub kind: String,
    pub project: String,
    pub created_seq: u64,
    pub created_event: String,
    pub created_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default)]
    pub children: BTreeSet<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<Claim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_claim_end: Option<ClaimEnd>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<Handoff>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<GateRec>,
    #[serde(default)]
    pub gate_history: Vec<GateRec>,
    #[serde(default)]
    pub edges: Vec<Edge>,
    /// nodes with an open `blocks` edge pointing here (maintained from `node.linked`)
    #[serde(default)]
    pub blocked_by: BTreeSet<String>,
    /// external items that block this node and are not imported (`ref.set{blocked_by}`, fail
    /// closed), sorted; omitted when empty
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_blockers: Vec<ExternalRef>,
    #[serde(default)]
    pub covers: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fp_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened_at: Option<Marker>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<Marker>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<ClosedAt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<Closed>,
    #[serde(default)]
    pub close_history: Vec<Closed>,
    #[serde(default)]
    pub reopens: Vec<Reopen>,
    #[serde(default)]
    pub refs: BTreeMap<String, RefEntry>,
    #[serde(default)]
    pub notes: Vec<Note>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// summaries rolled up from children on their close
    #[serde(default)]
    pub child_summaries: BTreeMap<String, String>,
    #[serde(default)]
    pub runs: BTreeMap<String, RunObs>,
    /// sharedcontext/1.2: line → its record (`fixed` · `affected` · `lost_on_default`),
    /// derived from the runs with `close.issue.release_lines` on; in the canonical projection,
    /// omitted when empty
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lines: BTreeMap<String, crate::work::release_lines::LineRecord>,
    /// The runs this node's claims root (`claim.taken` event id → run), folded from the
    /// execution vocabulary. Derived state for the log's checks and the `claim_state` read, left out
    /// of the node view and so of the canonical snapshot; omitted when empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exec_runs: BTreeMap<String, crate::work::execution::ExecRun>,
    /// The execution vocabulary: run → its root node, for the runs whose decisions named this node
    /// (an attempt here updates the run on its root); left out of the node view; omitted when
    /// empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exec_refs: BTreeMap<String, String>,
    /// sharedcontext/1.6: the last event that wrote the title and the body, for the
    /// bundle's `node_provenance`. Set for nodes created since the build (absent before: the read
    /// then marks title and body untrusted); left out of the node view and the snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writers: Option<crate::work::context::Writers>,
    /// sharedcontext/1.6: the lessons pinned on this node (`context.pinned{lesson}`),
    /// in pin order; an unpin removes one. Left out of the node view and the snapshot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lesson_pins: Vec<crate::work::context::LessonPin>,
    /// sharedcontext/1.1: the repository the node resolved to when it was created (its `repo`, a
    /// change's `pr`, the parent's, the primary); `node.moved` does not change it. Absent in a
    /// project that lists no repository, and in node state folded before multi-repo projects (read
    /// as the primary).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<Repo>,
    /// sharedcontext/1.4: the native estimate, `S` · `M` · `L` · `XL`; omitted when none, so
    /// node state and the snapshot of a log that never sets one are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimate: Option<String>,
    /// sharedcontext/1.4: key → value, the keys the project policy lists; omitted when empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Value>,
    // change
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<PrRef>,
    #[serde(default, rename = "for")]
    pub for_: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_sha: Option<String>,
    /// the last `change.external_event.event` (opened · synchronized · … · merged · closed)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_status: Option<String>,
    #[serde(default)]
    pub external_events: Vec<ExternalEventRec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_state: Option<ExternalState>,
    #[serde(default)]
    pub split_into: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
    // goal; omitted on other kinds (and when empty) so their snapshot is unchanged
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub horizon: Option<Horizon>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub measures: Vec<Measure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub measures_history: Vec<MeasuresSetRec>,
    /// measure name → latest observation
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub observations: BTreeMap<String, Observation>,
    /// nodes with a live `serves` edge to this goal (maintained from `node.linked`, like
    /// `blocked_by`): the reverse index progress walks from, so it never scans the graph
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub served_by: BTreeSet<String>,
    pub event_count: u64,
    pub last_seq: u64,
}

impl NodeState {
    pub fn is_closed(&self) -> bool {
        self.closed.is_some()
    }
    pub fn is_done(&self) -> bool {
        self.closed.as_ref().map(|c| c.outcome == "done").unwrap_or(false)
    }
    pub fn is_terminal(&self) -> bool {
        self.state == "done" || self.state == "cancelled"
    }
    pub fn has_merged(&self) -> bool {
        self.external_events.iter().any(|p| p.event == "merged")
    }
    pub fn is_goal(&self) -> bool {
        self.kind == GOAL_KIND
    }
    /// Live `serves` edges: the goals this node serves directly.
    pub fn serves(&self) -> impl Iterator<Item = &str> {
        self.edges.iter().filter(|e| e.edge == SERVES_EDGE).map(|e| e.to.as_str())
    }
    fn end_claim(&mut self, how: &str, reason: Option<String>, at: u64, seq: u64, claim_event: Option<String>, session: Option<SessionRef>) -> Option<Claim> {
        let c = self.claim.take()?;
        self.last_claim_end = Some(ClaimEnd {
            claim_event: claim_event.unwrap_or_else(|| c.claim_event.clone()),
            holder: c.holder.clone(),
            how: how.into(),
            reason,
            at,
            seq,
            session: session.or_else(|| c.session.clone()),
        });
        Some(c)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Skipped {
    pub seq: u64,
    pub x: String,
    pub reason: String,
}

/// The fold of one project log.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct ProjectState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectInfo>,
    #[serde(default)]
    pub nodes: BTreeMap<String, NodeState>,
    pub folded_to_seq: u64,
    /// `received_at` of the event at `folded_to_seq`: the log's own clock, the instant the
    /// snapshot's time-dependent derived fields (goal `at_risk`) are evaluated at.
    #[serde(default)]
    pub folded_at: u64,
    pub event_count: u64,
    #[serde(default)]
    pub skipped: Vec<Skipped>,
    /// index: issue → change nodes whose `for[]` names it (derived, kept for O(1) close checks)
    #[serde(default)]
    pub changes_for: BTreeMap<String, BTreeSet<String>>,
    /// index: holder pubkey → nodes it currently claims (derived, for the per-key claim cap)
    #[serde(default)]
    pub open_claims: BTreeMap<String, BTreeSet<String>>,
}

impl ProjectInfo {
    /// The project's repositories, the primary first: `repos`, or for a header without it (a
    /// `repo`-form project folded before multi-repo projects) `[{...repo, default_branch, state:
    /// active}]` (nothing is rewritten; the fold reads `repo` as `repos[0]`).
    pub fn repo_list(&self) -> Vec<RepoState> {
        if !self.repos.is_empty() {
            return self.repos.clone();
        }
        self.repo.iter().map(|r| RepoState::new(r, self.default_branch.clone())).collect()
    }
    /// The primary repository (`repos[0]`).
    pub fn primary_repo(&self) -> Option<Repo> {
        self.repo_list().first().map(|r| r.repo())
    }
    /// How many repositories are `active`.
    pub fn active_repo_count(&self) -> usize {
        self.repo_list().iter().filter(|r| r.is_active()).count()
    }
    /// `project.repo_set`: add the repository, or change the `default_branch` (when one is
    /// given) and `state` of the listed one with the same repo key; `repo` and `default_branch`
    /// follow the primary.
    pub fn set_repo(&mut self, p: &ProjectRepoSet) {
        let mut repos = self.repo_list();
        let key = p.repo.key();
        match repos.iter_mut().find(|r| r.key() == key) {
            Some(r) => {
                if p.default_branch.is_some() {
                    r.default_branch = p.default_branch.clone();
                }
                r.state = p.state.clone();
            }
            None => {
                let mut r = RepoState::new(&p.repo, p.default_branch.clone());
                r.state = p.state.clone();
                repos.push(r);
            }
        }
        self.repo = repos.first().map(|r| r.repo());
        self.default_branch = repos.first().and_then(|r| r.default_branch.clone());
        self.repos = repos;
    }
    /// The params in force at `seq`: the base params overridden by the last `project.policy_set{params}`
    /// whose `effective_seq <= seq`.
    pub fn params_at(&self, base: &PolicyParams, seq: u64) -> PolicyParams {
        let mut p = base.clone();
        for rec in &self.policy_history {
            if rec.effective_seq <= seq {
                if let Some(o) = &rec.params {
                    p = p.overridden(o);
                }
            }
        }
        p
    }
    fn has_param_overrides(&self) -> bool {
        self.policy_history.iter().any(|r| r.params.is_some())
    }
}

/// The params in force at `seq` for a project header (base params before `project.created`).
pub fn params_at(project: Option<&ProjectInfo>, base: &PolicyParams, seq: u64) -> PolicyParams {
    match project {
        Some(p) => p.params_at(base, seq),
        None => base.clone(),
    }
}

impl ProjectState {
    /// The params in force at `seq`: the base params overridden by the last `project.policy_set{params}`
    /// whose `effective_seq <= seq`.
    pub fn params_at(&self, base: &PolicyParams, seq: u64) -> PolicyParams {
        params_at(self.project.as_ref(), base, seq)
    }
}

/// What the fold writes to. `ProjectState` (every node in memory) implements it; so does core's
/// batch overlay (`state::Batch`), which loads a node from its `StateSource` the first time the
/// fold touches it. The fold calls nothing else, so both targets end in the same state.
pub trait FoldState {
    /// Called once per event, before anything else (`folded_to_seq`, `event_count`).
    fn begin_event(&mut self, seq: u64);
    fn project(&self) -> Option<&ProjectInfo>;
    fn project_mut(&mut self) -> &mut Option<ProjectInfo>;
    fn has_node(&self, id: &str) -> bool;
    fn node_mut(&mut self, id: &str) -> Option<&mut NodeState>;
    /// Insert a node the fold created (`node.created`, inline split children).
    fn insert_node(&mut self, node: NodeState);
    /// `changes_for[issue] ∪= {change}` (the derived issue → linked changes index).
    fn add_change_for(&mut self, issue: &str, change: &str);
    /// Keep the per-key open-claims index exact for `node` (its live claim's holder, if any).
    fn set_claim_holder(&mut self, node: &str, holder: Option<String>);
    fn push_skipped(&mut self, s: Skipped);
    /// The event's `received_at` (after `begin_event`); `ProjectState` keeps it as `folded_at`.
    fn set_folded_at(&mut self, _received_at: u64) {}
    /// `cost.recorded`: add `delta` to the total of `unit` under `scope_key` in
    /// `window`. The default (the in-memory fold) keeps totals in the project header's
    /// `org.costs`; core's batch overlay keeps them apart (`Batch::costs`), so a cost never
    /// rewrites the header of a store.
    fn add_cost(&mut self, scope_key: &str, unit: &str, window: &str, delta: i64) {
        if let Some(pr) = self.project_mut().as_mut() {
            crate::work::org::add_cost_total(&mut pr.org.costs, scope_key, unit, window, delta);
        }
    }
}

impl FoldState for ProjectState {
    fn begin_event(&mut self, seq: u64) {
        self.folded_to_seq = seq;
        self.event_count += 1;
    }
    fn project(&self) -> Option<&ProjectInfo> {
        self.project.as_ref()
    }
    fn project_mut(&mut self) -> &mut Option<ProjectInfo> {
        &mut self.project
    }
    fn has_node(&self, id: &str) -> bool {
        self.nodes.contains_key(id)
    }
    fn node_mut(&mut self, id: &str) -> Option<&mut NodeState> {
        self.nodes.get_mut(id)
    }
    fn insert_node(&mut self, node: NodeState) {
        self.nodes.insert(node.id.clone(), node);
    }
    fn add_change_for(&mut self, issue: &str, change: &str) {
        self.changes_for.entry(issue.to_string()).or_default().insert(change.to_string());
    }
    fn set_claim_holder(&mut self, node: &str, holder: Option<String>) {
        for set in self.open_claims.values_mut() {
            set.remove(node);
        }
        self.open_claims.retain(|_, set| !set.is_empty());
        if let Some(h) = holder {
            self.open_claims.entry(h).or_default().insert(node.to_string());
        }
    }
    fn push_skipped(&mut self, s: Skipped) {
        self.skipped.push(s);
    }
    fn set_folded_at(&mut self, received_at: u64) {
        self.folded_at = received_at;
    }
}

/// `apply(policy_params, state, stored_event) -> state`, in place. Returns the ids of nodes it
/// touched.
/// `state` is a `ProjectState` (pure fold, fixtures, TS parity) or core's batch overlay over a
/// `StateSource` (the validating log); the fold is the same code for both.
pub fn apply<F: FoldState + ?Sized>(params: &PolicyParams, state: &mut F, ev: &StoredEvent) -> Vec<String> {
    let e = &ev.event;
    state.begin_event(ev.seq);
    state.set_folded_at(ev.received_at);
    let x = match e.event_type() {
        Some(x) => x.to_string(),
        None => {
            state.push_skipped(Skipped { seq: ev.seq, x: "".into(), reason: "missing w tag".into() });
            return vec![];
        }
    };
    let payload = match parse_payload(&x, &e.content) {
        Ok(p) => p,
        // the fold reads the execution vocabulary whenever it is in the log (the log
        // admits it only with the policy switch on)
        Err(_) if crate::work::execution::is_execution_type(&x) => match crate::work::execution::parse(&x, &e.content) {
            Ok(p) => Payload::Execution(p),
            Err(err) => {
                state.push_skipped(Skipped { seq: ev.seq, x: x.clone(), reason: err });
                return vec![];
            }
        },
        Err(err) => {
            state.push_skipped(Skipped { seq: ev.seq, x: x.clone(), reason: err.to_string() });
            return vec![];
        }
    };
    // params in force at this seq (policy_set overrides take effect from effective_seq)
    let over;
    let params: &PolicyParams = match state.project() {
        Some(pr) if pr.has_param_overrides() => {
            over = pr.params_at(params, ev.seq);
            &over
        }
        _ => params,
    };
    let node_id = e.node_id().map(|s| s.to_string());
    let mut touched: Vec<String> = Vec::new();

    macro_rules! node {
        () => {
            match node_id.as_ref().and_then(|n| state.node_mut(n)) {
                Some(n) => n,
                None => {
                    state.push_skipped(Skipped { seq: ev.seq, x: x.clone(), reason: "node not found in fold".into() });
                    return vec![];
                }
            }
        };
    }

    match payload {
        Payload::ProjectCreated(p) => {
            // `repos` (the first primary) or today's `repo` + `default_branch`, read as a
            // one-entry list; both forms fold to the same header
            let repos: Vec<RepoState> = match &p.repos {
                Some(list) if !list.is_empty() => list.iter().map(|r| RepoState::new(&r.repo(), r.default_branch.clone())).collect(),
                _ => p.repo.iter().map(|r| RepoState::new(r, p.default_branch.clone())).collect(),
            };
            *state.project_mut() = Some(ProjectInfo {
                id: e.project_id().unwrap_or("").to_string(),
                name: p.name,
                repo: repos.first().map(|r| r.repo()),
                default_branch: repos.first().and_then(|r| r.default_branch.clone()),
                repos,
                policy_ref: p.policy_ref.clone(),
                org_id: None,
                created_by: e.pubkey.clone(),
                created_seq: ev.seq,
                policy_history: p
                    .policy_ref
                    .map(|r| vec![PolicyRecord { seq: ev.seq, policy_ref: r, effective_from_seq: Some(ev.seq), effective_seq: ev.seq, has_actors: false, params: None }])
                    .unwrap_or_default(),
                org: Default::default(),
            });
            // sharedcontext/1.3: only with the switch on (the log admits the keys only then)
            if params.join_keys {
                if let Some(pr) = state.project_mut().as_mut() {
                    crate::work::join_keys::fold_created(pr, &e.content);
                }
            }
        }
        Payload::ProjectPolicySet(p) => {
            if let Some(pr) = state.project_mut().as_mut() {
                pr.policy_ref = Some(p.policy_ref.clone());
                let effective_seq = p.effective_from_seq.unwrap_or(0).max(ev.seq + 1);
                pr.policy_history.push(PolicyRecord {
                    seq: ev.seq,
                    policy_ref: p.policy_ref,
                    effective_from_seq: p.effective_from_seq,
                    effective_seq,
                    has_actors: p.actors.is_some(),
                    params: p.params,
                });
            }
        }
        Payload::ProjectRepoSet(p) => {
            if REPO_STATES.contains(&p.state.as_str()) && p.repo.is_complete() {
                if let Some(pr) = state.project_mut().as_mut() {
                    let key = p.repo.key();
                    let listed = pr.repo_list().iter().any(|r| r.key() == key);
                    pr.set_repo(&p);
                    // sharedcontext/1.3 (JK-c2): a newly listed repository takes its repo_id; a
                    // listed one keeps the id it was listed with
                    if params.join_keys && !listed {
                        crate::work::join_keys::fold_repo_set(pr, &key, &e.content);
                    }
                }
            }
        }
        Payload::NodeCreated(p) => {
            let id = match node_id.clone() {
                Some(i) => i,
                None => return vec![],
            };
            // the node's repository, fixed now (the log refused what does not resolve; a replayed
            // log written before the rule resolves to the primary)
            let parent_repo = p.parent.as_ref().and_then(|pid| state.node_mut(pid)).and_then(|pn| pn.repo.clone());
            let project = state.project();
            let repo = crate::work::multirepo::resolve_node_repo(project, parent_repo.as_ref(), &p).unwrap_or_else(|_| project.and_then(|pr| pr.primary_repo()));
            let mut st = params.initial_state(&p.kind);
            if p.kind == "change" && p.pr.is_some() {
                st = "in_review".into();
            }
            let n = new_node(&id, &p.kind, e.project_id().unwrap_or(""), ev.seq, &e.id, &e.pubkey, st);
            let mut n = n;
            n.writers = Some(crate::work::context::Writers::created(&e.pubkey, &e.id, ev.seq, p.body.is_some()));
            n.title = p.title;
            n.body = p.body;
            n.labels = p.labels;
            n.severity = p.severity;
            n.priority = p.priority;
            n.declaration_ref = p.declaration_ref;
            n.origin = p.origin;
            n.parent = p.parent.clone();
            n.covers = p.covers.into_iter().collect();
            n.cluster_key = p.cluster_key;
            n.fp_scheme = p.fp_scheme;
            n.opened_at = p.opened_at;
            n.pr = p.pr;
            n.for_ = p.for_.into_iter().collect();
            n.base_sha = p.base_sha;
            n.head_sha = p.head_sha;
            n.repo = repo;
            // sharedcontext/1.4: only with the switch on (the log admits them only then)
            if params.node_fields {
                crate::work::node_fields::fold_created(&mut n, &e.content);
            }
            if p.kind == GOAL_KIND {
                n.owner = p.owner;
                n.horizon = p.horizon;
                n.weight = p.weight;
                n.measures = p.measures;
            }
            if let Some(parent) = p.parent.as_ref().and_then(|pid| state.node_mut(pid)) {
                parent.children.insert(id.clone());
                touched.push(parent.id.clone());
            }
            for f in &n.for_ {
                state.add_change_for(f, &id);
            }
            state.insert_node(n);
        }
        Payload::NodeUpdated(p) => {
            let n = node!();
            if let Some(w) = n.writers.as_mut() {
                w.updated(&p.patch, &e.pubkey, &e.id, ev.seq);
            }
            for (field, v) in p.patch {
                match field.as_str() {
                    "title" => n.title = v.as_str().map(|s| s.to_string()),
                    "body" => n.body = v.as_str().map(|s| s.to_string()),
                    "labels" => n.labels = v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default(),
                    "severity" => n.severity = v.as_str().map(|s| s.to_string()),
                    "priority" => n.priority = v.as_str().map(|s| s.to_string()),
                    "kind" => {
                        if let Some(k) = v.as_str() {
                            n.kind = k.to_string()
                        }
                    }
                    "declaration_ref" => n.declaration_ref = v.as_str().map(|s| s.to_string()),
                    "disposition" => n.disposition = v.as_str().map(|s| s.to_string()),
                    // a system-signed patch grows an open issue's covers (never shrinks them)
                    COVERS_ADD if n.kind == "issue" => {
                        if let Some(a) = v.as_array() {
                            n.covers.extend(a.iter().filter_map(|x| x.as_str().filter(|s| !s.is_empty()).map(|s| s.to_string())));
                        }
                    }
                    // goal fields (reweight / re-horizon / owner transfer); ignored on other kinds
                    "weight" if n.kind == GOAL_KIND => n.weight = v.as_i64(),
                    "horizon" if n.kind == GOAL_KIND => n.horizon = serde_json::from_value(v).ok(),
                    "owner" if n.kind == GOAL_KIND => n.owner = v.as_str().map(|s| s.to_string()),
                    // a person or steward moves a non-change node to another listed repository
                    crate::work::multirepo::REPO_FIELD => {
                        if let Some(r) = crate::work::multirepo::patch_repo(&v) {
                            n.repo = Some(r);
                        }
                    }
                    // sharedcontext/1.4 (NF4): the estimate replaces, attributes merge one level;
                    // only with the switch on (off, a policy that gave either an owner wrote them,
                    // and they were ignored, as here)
                    crate::work::node_fields::ESTIMATE | crate::work::node_fields::ATTRIBUTES if params.node_fields => crate::work::node_fields::fold_patch(n, &field, &v),
                    _ => {} // unknown field: ignored
                }
            }
        }
        Payload::NodeMoved(p) => {
            let id = node_id.clone().unwrap_or_default();
            let old_parent = node!().parent.clone();
            if let Some(op) = old_parent.as_ref().and_then(|o| state.node_mut(o)) {
                op.children.remove(&id);
                touched.push(op.id.clone());
            }
            if let Some(np) = p.parent.as_ref().and_then(|o| state.node_mut(o)) {
                np.children.insert(id.clone());
                touched.push(np.id.clone());
            }
            node!().parent = p.parent;
        }
        Payload::NodeLinked(p) => {
            let id = node_id.clone().unwrap_or_default();
            let n = node!();
            if !n.edges.iter().any(|ed| ed.edge == p.edge && ed.to == p.to) {
                n.edges.push(Edge { edge: p.edge.clone(), to: p.to.clone(), event: e.id.clone() });
            }
            if p.edge == "blocks" {
                if let Some(t) = state.node_mut(&p.to) {
                    t.blocked_by.insert(id);
                    touched.push(t.id.clone());
                }
            } else if p.edge == SERVES_EDGE {
                if let Some(t) = state.node_mut(&p.to) {
                    t.served_by.insert(id);
                    touched.push(t.id.clone());
                }
            }
        }
        Payload::NodeUnlinked(p) => {
            let id = node_id.clone().unwrap_or_default();
            let n = node!();
            n.edges.retain(|ed| !(ed.edge == p.edge && ed.to == p.to));
            if p.edge == "blocks" {
                if let Some(t) = state.node_mut(&p.to) {
                    t.blocked_by.remove(&id);
                    touched.push(t.id.clone());
                }
            } else if p.edge == SERVES_EDGE {
                if let Some(t) = state.node_mut(&p.to) {
                    t.served_by.remove(&id);
                    touched.push(t.id.clone());
                }
            }
        }
        Payload::NodeSplit(p) => {
            // children are embedded; the fold creates them, moves the covers and adds split_from.
            let parent_id = node_id.clone().unwrap_or_default();
            let (kind, project, grandparent, fp_scheme, cluster_key, declaration_ref, severity, serves, repo) = {
                let parent = node!();
                let serves: Vec<String> = parent.serves().map(|s| s.to_string()).collect();
                (parent.kind.clone(), parent.project.clone(), parent.parent.clone(), parent.fp_scheme.clone(), parent.cluster_key.clone(), parent.declaration_ref.clone(), parent.severity.clone(), serves, parent.repo.clone())
            };
            // the children carry on the parent's work, so they serve the parent's goals
            let inherit = |state: &mut F, child: &str, touched: &mut Vec<String>| {
                for g in &serves {
                    if let Some(c) = state.node_mut(child) {
                        if !c.edges.iter().any(|ed| ed.edge == SERVES_EDGE && &ed.to == g) {
                            c.edges.push(Edge { edge: SERVES_EDGE.into(), to: g.clone(), event: e.id.clone() });
                        }
                    }
                    if let Some(gn) = state.node_mut(g) {
                        gn.served_by.insert(child.to_string());
                        touched.push(gn.id.clone());
                    }
                }
            };
            for (k, part) in p.into.iter().enumerate() {
                let moved: BTreeSet<String> = part.covers.iter().cloned().collect();
                {
                    let parent = node!();
                    for fp in &moved {
                        parent.covers.remove(fp);
                    }
                    parent.split_into.push(part.node_id.clone());
                }
                if state.has_node(&part.node_id) {
                    // a pre-created child (the former form): just move the covers and link
                    let child = state.node_mut(&part.node_id).unwrap();
                    child.covers.extend(moved);
                    child.split_from = Some(parent_id.clone());
                    if !child.edges.iter().any(|ed| ed.edge == "split_from" && ed.to == parent_id) {
                        child.edges.push(Edge { edge: "split_from".into(), to: parent_id.clone(), event: e.id.clone() });
                    }
                    touched.push(child.id.clone());
                    inherit(state, &part.node_id, &mut touched);
                    continue;
                }
                let st = params.initial_state(&kind);
                let mut child = new_node(&part.node_id, &kind, &project, ev.seq, &e.id, &e.pubkey, st);
                child.title = part.title.clone();
                child.body = part.body.clone();
                child.severity = part.severity.clone().or_else(|| severity.clone());
                child.parent = grandparent.clone();
                child.covers = moved;
                child.fp_scheme = fp_scheme.clone();
                child.cluster_key = cluster_key.as_ref().map(|c| format!("{}/{}", c, k + 1));
                child.declaration_ref = declaration_ref.clone();
                // a split child carries on the split node's work in the same repository
                child.repo = repo.clone();
                child.origin = Some(Origin { source: "split".into(), ref_: Some(parent_id.clone()) });
                child.split_from = Some(parent_id.clone());
                child.edges.push(Edge { edge: "split_from".into(), to: parent_id.clone(), event: e.id.clone() });
                child.event_count = 1;
                child.last_seq = ev.seq;
                if let Some(gp) = grandparent.as_ref().and_then(|g| state.node_mut(g)) {
                    gp.children.insert(part.node_id.clone());
                    touched.push(gp.id.clone());
                }
                touched.push(part.node_id.clone());
                state.insert_node(child);
                inherit(state, &part.node_id, &mut touched);
            }
        }
        Payload::NodeMerged(p) => {
            let id = node_id.clone().unwrap_or_default();
            let covers = {
                let n = node!();
                let c = std::mem::take(&mut n.covers);
                n.merged_into = Some(p.into.clone());
                if !n.edges.iter().any(|ed| ed.edge == "merged_into" && ed.to == p.into) {
                    n.edges.push(Edge { edge: "merged_into".into(), to: p.into.clone(), event: e.id.clone() });
                }
                n.state = "cancelled".into();
                n.closed = Some(Closed {
                    outcome: "duplicate".into(),
                    mode: "merged".into(),
                    event: e.id.clone(),
                    seq: ev.seq,
                    by: e.pubkey.clone(),
                    run_id: None,
                    reason: Some(format!("merged into {}", p.into)),
                    policy_clause: None,
                    external: None,
                });
                n.end_claim("closed", None, ev.received_at, ev.seq, None, None);
                n.handoff = None;
                c
            };
            if let Some(t) = state.node_mut(&p.into) {
                t.covers.extend(covers);
                if !t.edges.iter().any(|ed| ed.edge == "duplicates" && ed.to == id) {
                    t.edges.push(Edge { edge: "duplicates".into(), to: id.clone(), event: e.id.clone() });
                }
                touched.push(t.id.clone());
            }
        }
        Payload::NodeClosed(p) => {
            let (parent, summary) = {
                let n = node!();
                let mode = if p.evidence.is_some() {
                    "evidence"
                } else if p.override_.is_some() {
                    "override"
                } else if p.unverified.is_some() {
                    "unverified"
                } else if p.cancel.is_some() {
                    "cancel"
                } else {
                    // a goal's close: its owner's or a steward's decision, with a reason
                    "decision"
                };
                n.state = if p.outcome == "done" { "done".into() } else { "cancelled".into() };
                n.closed = Some(Closed {
                    outcome: p.outcome.clone(),
                    mode: mode.into(),
                    event: e.id.clone(),
                    seq: ev.seq,
                    by: e.pubkey.clone(),
                    run_id: p.evidence.as_ref().map(|ev| ev.run_id.clone()),
                    reason: p.override_.as_ref().map(|o| o.reason.clone()).or_else(|| p.cancel.as_ref().map(|c| c.reason.clone())).or_else(|| p.reason.clone()),
                    policy_clause: p.override_.as_ref().map(|o| o.policy_clause.clone()),
                    external: p.unverified.clone(),
                });
                n.closed_at = p.closed_at.clone().or_else(|| Some(ClosedAt { sha: p.evidence.as_ref().and_then(|ev| ev.sha.clone()), at: Some(ev.received_at) }));
                n.end_claim("closed", None, ev.received_at, ev.seq, None, None);
                n.handoff = None;
                (n.parent.clone(), n.summary.clone())
            };
            if let (Some(pid), Some(s)) = (parent, summary) {
                if let Some(pn) = state.node_mut(&pid) {
                    pn.child_summaries.insert(node_id.clone().unwrap_or_default(), s);
                    touched.push(pn.id.clone());
                }
            }
        }
        Payload::NodeReopened(p) => {
            let n = node!();
            if let Some(c) = n.closed.take() {
                n.close_history.push(c);
            }
            n.reopens.push(Reopen {
                cause: p.cause.clone(),
                event: e.id.clone(),
                seq: ev.seq,
                run_id: p.evidence.as_ref().map(|r| r.run_id.clone()),
                seen: p.evidence.as_ref().map(|r| r.seen.clone()).unwrap_or_default(),
            });
            n.state = if n.kind == GOAL_KIND { "in_progress".into() } else { "ready".into() };
            n.closed_at = None;
            if let Some(r) = p.evidence.as_ref() {
                n.last_seen = Some(Marker { sha: r.sha.clone(), run_id: Some(r.run_id.clone()), at: Some(ev.received_at) });
            }
        }
        Payload::NoteAdded(p) => {
            let n = node!();
            if let Some(s) = p.supersedes.as_ref() {
                for old in n.notes.iter_mut() {
                    if &old.event == s {
                        old.superseded = true;
                    }
                }
            }
            if p.layer == "summary" {
                n.summary = p.text.clone();
            }
            n.notes.push(Note { layer: p.layer, text: p.text, blob: p.blob, by: e.pubkey.clone(), event: e.id.clone(), seq: ev.seq, pin: false, superseded: false, session: p.session });
        }
        Payload::ContextPinned(p) => {
            let n = node!();
            // sharedcontext/1.6: a lesson pin or unpin is kept apart from the pinned notes
            if !crate::work::context::fold_lesson_pin(n, &e.content, &e.pubkey, &e.id, ev.seq, p.text.as_deref()) {
                if let Some(s) = p.supersedes.as_ref() {
                    for old in n.notes.iter_mut() {
                        if &old.event == s {
                            old.superseded = true;
                        }
                    }
                }
                n.notes.push(Note { layer: "pinned".into(), text: p.text, blob: p.blob, by: e.pubkey.clone(), event: e.id.clone(), seq: ev.seq, pin: true, superseded: false, session: p.session });
            }
        }
        Payload::ClaimTaken(p) => {
            // the claim is a holder dimension; the state does not change.
            let n = node!();
            let lease_s = p.lease_s.unwrap_or(params.default_lease_s);
            n.claim = Some(Claim {
                holder: e.pubkey.clone(),
                intent: p.intent,
                on_sha: p.on_sha,
                claim_event: e.id.clone(),
                taken_at: ev.received_at,
                lease_s,
                lease_until: ev.received_at + lease_s,
                renewals: 0,
                progress: None,
                session: p.session,
            });
            n.handoff = None;
        }
        Payload::ClaimRenewed(p) => {
            let n = node!();
            if let Some(c) = n.claim.as_mut() {
                if let Some(l) = p.lease_s {
                    c.lease_s = l;
                }
                c.lease_until = ev.received_at + c.lease_s;
                c.renewals += 1;
                if p.progress.is_some() {
                    c.progress = p.progress;
                }
                if p.session.is_some() {
                    c.session = p.session;
                }
            }
        }
        Payload::ClaimReleased(p) => {
            let n = node!();
            let how = if p.reason == "handoff" { "handoff" } else { "released" };
            let ended = n.end_claim(how, Some(p.reason.clone()), ev.received_at, ev.seq, None, p.session.clone());
            if let Some(c) = &ended {
                if p.reason == "handoff" {
                    if let Some(to) = p.to.clone() {
                        n.handoff = Some(Handoff { from: c.holder.clone(), to, released_at: ev.received_at, grace_until: ev.received_at + params.handoff_grace_s });
                    }
                }
            }
            if params.lapse_release_reasons.iter().any(|r| r == &p.reason) {
                if let Some(to) = params.lapse_from_to.get(&n.state) {
                    n.state = to.clone();
                }
            }
            // `blocked` moves the node to `blocked` with no gate (gate kind none). Like
            // `needs_input`: a node that has a gate keeps its state, a node already `blocked` stays
            // as it is, and a closed node, or a release that ended no claim, is left alone. The log
            // checked the move against the transition table.
            if p.reason == RELEASE_BLOCKED && n.gate.is_none() && !n.is_closed() && ended.is_some() {
                n.state = "blocked".into();
            }
            // `needs_input` moves the node to `blocked{gate: human_input}`, the gate's ref derived
            // from the ended claim. A node that already has an open gate keeps it (no second gate,
            // state unchanged); a closed node, or a release that ended no claim, is left as it is.
            // The log checked the move against the transition table (rows T17, T18).
            if p.reason == NEEDS_INPUT && n.gate.is_none() && !n.is_closed() {
                if let Some(c) = ended {
                    n.state = "blocked".into();
                    n.gate = Some(GateRec { kind: "human_input".into(), ref_: needs_input_gate_ref(&c.claim_event), opened_seq: ev.seq, opened_by: e.pubkey.clone(), cleared_seq: None, cleared_by: None, approvals: vec![] });
                }
            }
        }
        Payload::ClaimExpired(p) => {
            let n = node!();
            n.end_claim("expired", None, ev.received_at, ev.seq, if p.claim.is_empty() { None } else { Some(p.claim.clone()) }, None);
            if let Some(to) = params.lapse_from_to.get(&n.state) {
                n.state = to.clone();
            }
        }
        Payload::StateTransitioned(p) => {
            let n = node!();
            n.state = p.to.clone();
            if p.to == "blocked" {
                if let Some(g) = p.gate {
                    n.gate = Some(GateRec { kind: g.kind, ref_: g.ref_, opened_seq: ev.seq, opened_by: e.pubkey.clone(), cleared_seq: None, cleared_by: None, approvals: vec![] });
                }
            }
        }
        Payload::GateCleared(p) => {
            let n = node!();
            if let Some(mut g) = n.gate.take() {
                if g.ref_ == p.ref_ || p.ref_.is_empty() {
                    g.cleared_seq = Some(ev.seq);
                    g.cleared_by = Some(e.pubkey.clone());
                    n.gate_history.push(g);
                } else {
                    n.gate = Some(g);
                }
            }
        }
        Payload::EvidenceAttached(p) => {
            let n = node!();
            let (mut passes, mut deviations, mut abstains) = (0u32, 0u32, 0u32);
            for v in &p.verdicts {
                match v.verdict.as_str() {
                    "pass" => passes += 1,
                    "deviation" => deviations += 1,
                    _ => abstains += 1,
                }
            }
            let run = n.runs.entry(p.run_id.clone()).or_default();
            if run.first_seq == 0 {
                run.first_seq = ev.seq;
            }
            if run.sha.is_none() {
                run.sha = p.sha.clone();
            }
            let was_paired = run.fp_scheme.is_some() && run.evidence.is_some();
            run.evidence = Some(EvidenceObs { stage: p.stage, coverage: p.coverage, confidence: p.confidence, sha: p.sha, record_digest: p.record_digest, passes, deviations, abstains, event: e.id.clone() });
            if params.evaluator_route {
                run.mark_signed(&e.pubkey, ev.seq);
            }
            if let Some(lp) = &params.release_lines {
                if run.vcs.is_none() {
                    run.vcs = p.vcs;
                }
                if !was_paired && run.fp_scheme.is_some() {
                    crate::work::release_lines::on_paired(lp, n, &p.run_id, ev.seq);
                }
            }
        }
        Payload::FindingsSeen(p) => {
            let n = node!();
            let run = n.runs.entry(p.run_id.clone()).or_default();
            if run.first_seq == 0 {
                run.first_seq = ev.seq;
            }
            let was_paired = run.fp_scheme.is_some() && run.evidence.is_some();
            run.sha = p.sha.clone();
            run.fp_scheme = Some(p.fp_scheme);
            run.seen.extend(p.seen);
            run.gone.extend(p.gone);
            if params.evaluator_route {
                run.mark_signed(&e.pubkey, ev.seq);
            }
            if params.release_lines.is_some() && run.vcs.is_none() {
                run.vcs = p.vcs;
            }
            let paired_now = !was_paired && run.evidence.is_some();
            n.last_seen = Some(Marker { sha: p.sha, run_id: Some(p.run_id.clone()), at: Some(ev.received_at) });
            if let (Some(lp), true) = (&params.release_lines, paired_now) {
                crate::work::release_lines::on_paired(lp, n, &p.run_id, ev.seq);
            }
        }
        Payload::RefSet(p) => {
            let n = node!();
            if let Some(ids) = p.blocked_by {
                // replace this system's external blockers with the list given (sorted, distinct)
                n.external_blockers.retain(|b| b.system != p.system);
                n.external_blockers.extend(ids.into_iter().filter(|i| !i.is_empty()).map(|id| ExternalRef { system: p.system.clone(), id }));
                n.external_blockers.sort();
                n.external_blockers.dedup();
            }
            let entry = n.refs.entry(p.system).or_default();
            entry.external_id = p.external_id;
            entry.url = p.url;
            entry.fields_owned = p.fields_owned;
        }
        Payload::AdapterSynced(p) => {
            let n = node!();
            let entry = n.refs.entry(p.system).or_default();
            if entry.external_id.is_empty() {
                entry.external_id = p.external_id;
            }
            let synced = Synced { direction: p.direction.clone(), fields: p.fields, external_version: p.external_version, seq: ev.seq };
            match p.direction.as_str() {
                "out" => entry.synced_out = Some(synced.clone()),
                "in" => entry.synced_in = Some(synced.clone()),
                _ => {}
            }
            entry.synced = Some(synced);
        }
        Payload::ChangeExternalEvent(p) => {
            let n = node!();
            if p.pr.is_some() {
                n.pr = p.pr;
            }
            if p.head_sha.is_some() {
                n.head_sha = p.head_sha.clone();
            }
            if p.merge_sha.is_some() {
                n.merge_sha = p.merge_sha.clone();
            }
            n.pr_status = Some(p.event.clone());
            n.external_events.push(ExternalEventRec { system: p.system, event: p.event.clone(), head_sha: p.head_sha, merge_sha: p.merge_sha, ref_: p.ref_, external_status: p.external_status, source: p.source, seq: ev.seq });
            // policy: event → state; a blocked change only moves on `merged`; terminal never moves
            if !n.is_terminal() {
                if let Some(to) = params.change_event_states.get(&p.event) {
                    if n.state != "blocked" || p.event == "merged" {
                        n.state = to.clone();
                    }
                }
            }
        }
        Payload::ExternalStateChanged(p) => {
            let n = node!();
            n.external_state = Some(ExternalState { system: p.system, from: p.from, to: p.to, actor: p.actor, reason: p.reason, external_status: p.external_status, source: p.source, seq: ev.seq });
        }
        Payload::GoalMeasuresSet(p) => {
            let n = node!();
            n.measures = p.measures;
            n.measures_history.push(MeasuresSetRec { seq: ev.seq, event: e.id.clone(), by: e.pubkey.clone(), reason: p.reason });
        }
        Payload::MeasureObserved(p) => {
            let n = node!();
            let newer = n.observations.get(&p.measure).map(|o| p.at >= o.at).unwrap_or(true);
            if newer {
                n.observations.insert(p.measure, Observation { value: p.value.unwrap_or(0), at: p.at, source_ref: p.source_ref, seq: ev.seq, event: e.id.clone() });
            }
        }
        Payload::GateApproved(p) => {
            let n = node!();
            if let Some(g) = n.gate.as_mut() {
                if g.ref_ == p.ref_ {
                    g.approvals.push(Approval { by: e.pubkey.clone(), seq: ev.seq, event: e.id.clone() });
                }
            }
        }
        // the execution vocabulary: the run's state on its root node; an attempt on a batch node
        // also reaches the root, and an assign naming another node leaves it a pointer to the root
        Payload::Execution(p) => match crate::work::execution::apply(state, ev, p) {
            Ok(t) => {
                let own = node_id.as_deref();
                touched.extend(t.into_iter().filter(|id| Some(id.as_str()) != own));
            }
            Err(reason) => {
                state.push_skipped(Skipped { seq: ev.seq, x: x.clone(), reason: reason.into() });
                return vec![];
            }
        },
        // costs: totals through `add_cost`, never a header rewrite; a cost that names a
        // node also counts as that node's event (below)
        Payload::CostRecorded(ref c) => {
            let deltas = match state.project() {
                Some(pr) => crate::work::org::cost_deltas(&pr.org, &pr.id, c, ev.received_at),
                None => vec![],
            };
            for (k, u, w, d) in deltas {
                state.add_cost(&k, &u, &w, d);
            }
        }
        // the org model: folded into the project header (`org::fold_org`); `actor.enrolled` also
        // counts as its node's event (below)
        ref org_payload @ (Payload::ActorEnrolled(_) | Payload::ProfileSet(_) | Payload::BudgetSet(_) | Payload::RuleSet(_) | Payload::BudgetIncident(_)) => {
            if let Some(pr) = state.project_mut().as_mut() {
                crate::work::org::fold_org(pr, org_payload, ev.seq, ev.received_at, &e.id, &e.pubkey, node_id.as_deref());
            }
        }
    }

    if let Some(n) = node_id.as_ref().and_then(|n| state.node_mut(n)) {
        n.event_count += 1;
        n.last_seq = ev.seq;
        touched.push(n.id.clone());
        let holder = n.claim.as_ref().map(|c| c.holder.clone());
        let nid = n.id.clone();
        // keep the open-claims index exact for this node
        state.set_claim_holder(&nid, holder);
    }
    touched
}

fn new_node(id: &str, kind: &str, project: &str, seq: u64, event: &str, by: &str, state: String) -> NodeState {
    NodeState {
        id: id.to_string(),
        kind: kind.to_string(),
        project: project.to_string(),
        created_seq: seq,
        created_event: event.to_string(),
        created_by: by.to_string(),
        title: None,
        body: None,
        labels: vec![],
        severity: None,
        priority: None,
        declaration_ref: None,
        disposition: None,
        origin: None,
        parent: None,
        children: BTreeSet::new(),
        state,
        claim: None,
        last_claim_end: None,
        handoff: None,
        gate: None,
        gate_history: vec![],
        edges: vec![],
        blocked_by: BTreeSet::new(),
        external_blockers: vec![],
        covers: BTreeSet::new(),
        cluster_key: None,
        fp_scheme: None,
        opened_at: None,
        last_seen: None,
        closed_at: None,
        closed: None,
        close_history: vec![],
        reopens: vec![],
        refs: BTreeMap::new(),
        notes: vec![],
        summary: None,
        child_summaries: BTreeMap::new(),
        runs: BTreeMap::new(),
        lines: BTreeMap::new(),
        exec_runs: BTreeMap::new(),
        exec_refs: BTreeMap::new(),
        writers: None,
        lesson_pins: Vec::new(),
        repo: None,
        estimate: None,
        attributes: BTreeMap::new(),
        pr: None,
        for_: BTreeSet::new(),
        base_sha: None,
        head_sha: None,
        merge_sha: None,
        pr_status: None,
        external_events: vec![],
        external_state: None,
        split_into: vec![],
        split_from: None,
        merged_into: None,
        owner: None,
        horizon: None,
        weight: None,
        measures: vec![],
        measures_history: vec![],
        observations: BTreeMap::new(),
        served_by: BTreeSet::new(),
        event_count: 0,
        last_seq: 0,
    }
}

/// Fold a whole log from empty.
pub fn fold_all<'a>(params: &PolicyParams, events: impl IntoIterator<Item = &'a StoredEvent>) -> ProjectState {
    let mut st = ProjectState::default();
    for ev in events {
        apply(params, &mut st, ev);
    }
    st
}

// ---- derived views ----------------------------------------------------------------------

/// Ancestors of `id`, nearest first, given a parent lookup (shared by `ProjectState` and the
/// store-backed `state::View`, so both answer the depth and cycle checks the same way).
pub fn ancestors_by(id: &str, parent_of: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut out = vec![];
    let mut cur = parent_of(id);
    let mut guard = 0;
    while let Some(p) = cur {
        if guard > 16 || out.contains(&p) {
            break;
        }
        out.push(p.clone());
        cur = parent_of(&p);
        guard += 1;
    }
    out
}

/// `blocked_by` entries that are done/cancelled (`terminal = true`) or still block (`false`).
/// **Fail closed**: an entry whose node the state does not know (not imported,
/// not shadowed, evicted) counts as an open blocker, never as a resolved one.
pub fn blockers_by(n: &NodeState, terminal: bool, is_terminal: impl Fn(&str) -> Option<bool>) -> Vec<String> {
    n.blocked_by.iter().filter(|b| (is_terminal(b.as_str()) == Some(true)) == terminal).cloned().collect()
}

/// `ready` (reported apart from `claimable`): the work itself can be picked up — an open,
/// non-goal node in a claimable state with no open gate, no open blocker (fail closed: unknown
/// blockers count) and no external blocker. Says nothing about holders: a claimed node can be `ready`.
pub fn ready_by(params: &PolicyParams, n: &NodeState, has_open_blocker: bool) -> bool {
    !n.is_goal() && !n.is_closed() && n.gate.is_none() && params.claimable_states.iter().any(|s| s == &n.state) && !has_open_blocker && n.external_blockers.is_empty()
}

/// `claimable` = `ready` ∧ no live claim (clock-free; the handoff grace is per viewer and time).
pub fn claimable_by(params: &PolicyParams, n: &NodeState, has_open_blocker: bool) -> bool {
    ready_by(params, n, has_open_blocker) && n.claim.is_none()
}

/// `claimable(viewer)` at `now`: during `handoff_grace_s` only the handoff target may claim.
pub fn claimable_for_by(params: &PolicyParams, n: &NodeState, has_open_blocker: bool, viewer: Option<&str>, now: u64) -> bool {
    if !claimable_by(params, n, has_open_blocker) {
        return false;
    }
    match &n.handoff {
        Some(h) if now < h.grace_until => viewer == Some(h.to.as_str()),
        _ => true,
    }
}

impl ProjectState {
    pub fn ancestors(&self, id: &str) -> Vec<String> {
        ancestors_by(id, |x| self.nodes.get(x).and_then(|n| n.parent.clone()))
    }
    pub fn depth(&self, id: &str) -> usize {
        self.ancestors(id).len() + 1
    }
    /// Open blockers: nodes with a live `blocks` edge here that are not done/cancelled.
    pub fn open_blockers(&self, n: &NodeState) -> Vec<String> {
        blockers_by(n, false, |b| self.nodes.get(b).map(|bn| bn.is_terminal()))
    }
    pub fn done_blockers(&self, n: &NodeState) -> Vec<String> {
        blockers_by(n, true, |b| self.nodes.get(b).map(|bn| bn.is_terminal()))
    }
    /// `ready` = state ∈ claimable_states ∧ no open gate ∧ no open `blocks` edge inbound (unknown
    /// blockers block) ∧ not closed ∧ not a goal; a claimed node may be ready.
    pub fn ready(&self, params: &PolicyParams, n: &NodeState) -> bool {
        ready_by(params, n, !self.open_blockers(n).is_empty())
    }
    /// `claimable` = `ready` ∧ no live claim. Clock-free; the handoff grace is a
    /// per-viewer, per-time refinement (`claimable_for`).
    pub fn claimable(&self, params: &PolicyParams, n: &NodeState) -> bool {
        claimable_by(params, n, !self.open_blockers(n).is_empty())
    }
    /// `claimable(viewer)`: during `handoff_grace_s` only the handoff target may claim.
    pub fn claimable_for(&self, params: &PolicyParams, n: &NodeState, viewer: Option<&str>, now: u64) -> bool {
        claimable_for_by(params, n, !self.open_blockers(n).is_empty(), viewer, now)
    }
    /// Own pins (not superseded) plus ancestors', nearest ancestor first after own.
    pub fn pinned_context(&self, id: &str) -> Vec<Value> {
        crate::work::reads::pinned_context(self, id)
    }
    /// Linked changes of an issue := change nodes whose `for[]` names the issue.
    pub fn linked_changes(&self, issue: &NodeState) -> Vec<String> {
        crate::work::reads::linked_changes(self, issue)
    }
    /// Epic (or any parent) status derived from children.
    pub fn epic_status(&self, n: &NodeState) -> Option<Value> {
        crate::work::reads::epic_status(self, n)
    }

    /// One node with its derived fields merged in, keys sorted (serde_json's default map).
    /// Time-dependent fields (a goal's `at_risk`) are evaluated at `folded_at`.
    pub fn node_view(&self, params: &PolicyParams, id: &str) -> Option<Value> {
        self.node_view_at(params, id, self.folded_at)
    }

    /// `node_view` with a goal's `at_risk` evaluated at `now` (the service clock); a thin wrapper
    /// over `reads::node_view_at`.
    pub fn node_view_at(&self, params: &PolicyParams, id: &str, now: u64) -> Option<Value> {
        crate::work::reads::node_view_at(self, params, id, now)
    }

    /// The whole folded state with derived fields, keys sorted. This is what `expected-state.json`
    /// holds (canonical form documented in `fixtures/README.md`).
    pub fn snapshot(&self, params: &PolicyParams) -> Value {
        let eff = self.params_at(params, self.folded_to_seq);
        let nodes: serde_json::Map<String, Value> = self.nodes.keys().filter_map(|id| self.node_view(&eff, id).map(|v| (id.clone(), v))).collect();
        json!({
            "schema": "ticket-events/0.2 folded-state",
            "project": self.project,
            "folded_to_seq": self.folded_to_seq,
            "folded_at": self.folded_at,
            "event_count": self.event_count,
            "node_count": self.nodes.len(),
            "skipped": self.skipped,
            "nodes": nodes,
        })
    }

    pub fn snapshot_json(&self, params: &PolicyParams) -> String {
        // keys sorted explicitly, independent of `serde_json/preserve_order`
        let mut s = serde_json::to_string_pretty(&crate::signed::sort_keys(self.snapshot(params))).expect("serializable");
        s.push('\n');
        s
    }
}

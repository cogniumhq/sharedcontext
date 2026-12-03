//! The adapter's read of one folded node: `crate::work::ProjectState::node_view` (a JSON value with
//! the derived fields merged in) parsed into the handful of fields a projection needs.
//!
//! Everything here is a *read* of the fold. Unknown fields are ignored, missing fields default, so a
//! minor of the log that adds or renames derived fields keeps rendering. The adapter never holds a
//! `NodeState` of its own: it is handed views and returns events.

use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct ClaimView {
    #[serde(default)]
    pub holder: String,
    #[serde(default)]
    pub intent: String,
    #[serde(default)]
    pub lease_until: u64,
    #[serde(default)]
    pub taken_at: u64,
    #[serde(default)]
    pub renewals: u32,
    #[serde(default)]
    pub progress: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct HandoffView {
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub grace_until: u64,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct ClosedView {
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub policy_clause: Option<String>,
    #[serde(default)]
    pub by: String,
    #[serde(default)]
    pub seq: u64,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct EvidenceView {
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub coverage: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub sha: Option<String>,
    /// digest of the external evaluator's evaluation record
    #[serde(default)]
    pub record_digest: Option<String>,
    #[serde(default)]
    pub passes: u32,
    #[serde(default)]
    pub deviations: u32,
    #[serde(default)]
    pub abstains: u32,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct RunView {
    #[serde(default)]
    pub sha: Option<String>,
    #[serde(default)]
    pub seen: Vec<String>,
    #[serde(default)]
    pub gone: Vec<String>,
    #[serde(default)]
    pub evidence: Option<EvidenceView>,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct SyncedView {
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub external_version: Option<String>,
    #[serde(default)]
    pub seq: u64,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct RefView {
    #[serde(default)]
    pub external_id: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub fields_owned: Vec<String>,
    #[serde(default)]
    pub synced: Option<SyncedView>,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct EdgeView {
    #[serde(default)]
    pub edge: String,
    #[serde(default)]
    pub to: String,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct PrView {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct PinView {
    #[serde(default)]
    pub node: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub by: String,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct NoteView {
    #[serde(default)]
    pub layer: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub by: String,
    #[serde(default)]
    pub superseded: bool,
    #[serde(default)]
    pub seq: u64,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct GateView {
    #[serde(default)]
    pub kind: String,
    #[serde(default, rename = "ref")]
    pub ref_: String,
    #[serde(default)]
    pub cleared_seq: Option<u64>,
}

/// The last `external.state_changed` the fold saw (a signal, never applied to `state`).
#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct ExternalStateView {
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub seq: u64,
}

/// `external_events[]` (0.2) / `pr_events[]` (0.1) entry.
#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct PrEventView {
    #[serde(default)]
    pub system: Option<String>,
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub merge_sha: Option<String>,
    #[serde(default)]
    pub seq: u64,
}

/// One entry of the derived `goals[]` of a work node: a goal it serves, directly or
/// through an ancestor (`via`).
#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct GoalRefView {
    #[serde(default)]
    pub goal: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub via: String,
    #[serde(default)]
    pub weight: Option<i64>,
}

/// One node as the projection sees it.
#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
pub struct NodeView {
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub priority: Option<String>,
    #[serde(default)]
    pub declaration_ref: Option<String>,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub children: Vec<String>,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub claim: Option<ClaimView>,
    #[serde(default)]
    pub handoff: Option<HandoffView>,
    #[serde(default)]
    pub edges: Vec<EdgeView>,
    #[serde(default)]
    pub open_blockers: Vec<String>,
    #[serde(default)]
    pub done_blockers: Vec<String>,
    #[serde(default)]
    pub dependency_blocked: bool,
    #[serde(default)]
    pub claimable: bool,
    #[serde(default)]
    pub covers: Vec<String>,
    #[serde(default)]
    pub closed: Option<ClosedView>,
    #[serde(default)]
    pub close_history: Vec<ClosedView>,
    #[serde(default)]
    pub refs: BTreeMap<String, RefView>,
    #[serde(default)]
    pub notes: Vec<NoteView>,
    #[serde(default)]
    pub pinned_context: Vec<PinView>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub runs: BTreeMap<String, RunView>,
    #[serde(default)]
    pub linked_changes: Vec<String>,
    /// `state.transitioned{to: blocked, gate{kind, ref}}` (`work`'s `GateRec`).
    #[serde(default)]
    pub gate: Option<GateView>,
    /// Derived `gated` flag (format 0.2); `gate.is_some()` on older views.
    #[serde(default)]
    pub gated: bool,
    #[serde(default)]
    pub external_state: Option<ExternalStateView>,
    // change
    #[serde(default)]
    pub pr: Option<PrView>,
    #[serde(default, rename = "for")]
    pub for_: Vec<String>,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub merge_sha: Option<String>,
    #[serde(default)]
    pub pr_status: Option<String>,
    #[serde(default, alias = "external_events")]
    pub pr_events: Vec<PrEventView>,
    #[serde(default)]
    pub merged_into: Option<String>,
    /// The goals this node serves (derived; empty on goals and on older views)
    #[serde(default)]
    pub goals: Vec<GoalRefView>,
    #[serde(default)]
    pub last_seq: u64,
}

impl NodeView {
    /// Parse one entry of `ProjectState::node_view` / `expected-state.json["nodes"][id]`.
    pub fn from_value(v: &Value) -> Result<NodeView, serde_json::Error> {
        serde_json::from_value(v.clone())
    }

    /// Parse every node of a folded snapshot (`{"nodes": {id: view}}`), sorted by id.
    pub fn all_from_snapshot(snapshot: &Value) -> Result<Vec<NodeView>, serde_json::Error> {
        let mut out = vec![];
        if let Some(nodes) = snapshot.get("nodes").and_then(|n| n.as_object()) {
            for (_, v) in nodes {
                out.push(NodeView::from_value(v)?);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn github_ref(&self) -> Option<&RefView> {
        self.refs.get("github")
    }

    /// Goals are not projected to GitHub (no goal object); they are mirrored as labels.
    pub fn is_goal(&self) -> bool {
        self.kind == "goal"
    }

    pub fn is_terminal(&self) -> bool {
        self.state == "done" || self.state == "cancelled"
    }

    pub fn is_gated(&self) -> bool {
        self.gated || self.gate.as_ref().map(|g| g.cleared_seq.is_none()).unwrap_or(false)
    }

    /// The latest run that carries evidence, if any (highest-seq wins by map order of `run_id`;
    /// the close's `run_id` takes precedence when the node is closed with evidence).
    pub fn evidence_run(&self) -> Option<(&str, &RunView)> {
        if let Some(c) = self.closed.as_ref() {
            if let Some(r) = c.run_id.as_ref() {
                if let Some(run) = self.runs.get(r) {
                    return Some((r.as_str(), run));
                }
            }
        }
        self.runs.iter().rfind(|(_, r)| r.evidence.is_some()).map(|(k, r)| (k.as_str(), r))
    }
}

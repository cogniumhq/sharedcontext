//! Retention policy (data, serde) and the per-node verdict.
//!
//! An event is archived only when **all** of these hold:
//! 1. its node is closed (`node_state.closed` set), has no live claim and no open gate (open
//!    goals are open nodes, so they are never archived);
//! 2. the node's close and its last hot event were received before `now - archive_after_days`;
//! 3. with `keep_referenced_by_open`, no open node references the node and the node references
//!    no open node (every edge kind incl. `serves`/`blocks`, `blocked_by`, `served_by`, a change's
//!    `for[]`, an issue's linked changes, split/merge links). Parent/child is not a reference here:
//!    epics are never closed (their status is derived from the children's folded state, which is
//!    kept), so counting it would pin every epic's children hot forever;
//! 4. it is not among the node's last `keep_last_events_per_node` hot events;
//! 5. no event that stays hot references it through an `e` tag (transitively: an event kept by
//!    rule 5 keeps what it references);
//! 6. its seq is at or below the watermark (`require_shipped` → the ship checkpoint;
//!    `min_hot_tail` newest seqs; `max_seq`).
//!
//! Node-less (project-level) events are never archived.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use crate::work::fold::NodeState;

pub const MS_PER_DAY: u64 = 86_400_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionPolicy {
    /// A closed node's events are archived once its close and its last hot event are this old.
    pub archive_after_days: u32,
    /// Never archive events of open nodes, of nodes with a live claim or an open gate, or of open
    /// goals. Only `true` is supported (`validate` refuses `false`).
    pub keep_open_nodes: bool,
    /// Keep a closed node's newest N hot events hot (the rest is archived).
    pub keep_last_events_per_node: u32,
    /// Keep a closed node hot while an open node references it or it references an open node.
    pub keep_referenced_by_open: bool,
    pub watermark: Watermark,
    pub limits: Limits,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Watermark {
    /// Archive only seqs at or below the ship checkpoint: every archived event is then also in
    /// the disaster-recovery segments, and the shipper never meets a gap.
    pub require_shipped: bool,
    /// The newest N seqs are never archived (≥ 1: the highest seq anchors open's fast path).
    pub min_hot_tail: u64,
    /// Operator cap: never archive above this seq.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_seq: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Events per segment (one segment = one verify + one tombstone batch; bounds memory and
    /// the read-through fetch).
    pub max_events_per_segment: u64,
    /// Events per archive run.
    pub max_events_per_run: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        RetentionPolicy { archive_after_days: 30, keep_open_nodes: true, keep_last_events_per_node: 0, keep_referenced_by_open: true, watermark: Watermark::default(), limits: Limits::default() }
    }
}

impl Default for Watermark {
    fn default() -> Self {
        Watermark { require_shipped: true, min_hot_tail: 10_000, max_seq: None }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_events_per_segment: 10_000, max_events_per_run: 200_000 }
    }
}

impl RetentionPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if !self.keep_open_nodes {
            return Err("keep_open_nodes = false is not supported: open nodes' events stay hot".into());
        }
        if self.watermark.min_hot_tail == 0 {
            return Err("watermark.min_hot_tail must be ≥ 1".into());
        }
        if self.limits.max_events_per_segment == 0 || self.limits.max_events_per_run == 0 {
            return Err("limits must be ≥ 1".into());
        }
        Ok(())
    }

    /// `sha256:` + hex sha256 of the policy's JSON (field order is the struct's): recorded in every
    /// manifest so an archive says which rules selected it.
    pub fn policy_hash(&self) -> String {
        let json = serde_json::to_vec(self).expect("policy serializes");
        format!("sha256:{}", hex::encode(Sha256::digest(&json)))
    }

    /// Receipt times strictly below this are old enough.
    pub fn cutoff_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.archive_after_days as u64 * MS_PER_DAY)
    }

    /// The highest seq an archive may take, given the head and the ship checkpoint (0 = none).
    pub fn watermark_seq(&self, head: u64, ship_checkpoint: u64) -> u64 {
        let mut w = head.saturating_sub(self.watermark.min_hot_tail.max(1));
        if self.watermark.require_shipped {
            w = w.min(ship_checkpoint);
        }
        if let Some(m) = self.watermark.max_seq {
            w = w.min(m);
        }
        w
    }
}

/// Why a closed node stays hot (or `Eligible`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Eligible,
    Open,
    LiveClaim,
    OpenGate,
    ReferencedByOpen,
    ReferencesOpen(String),
    RecentClose,
    RecentActivity,
    AboveWatermark,
    NothingToArchive,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Eligible => "eligible",
            Verdict::Open => "open",
            Verdict::LiveClaim => "live_claim",
            Verdict::OpenGate => "open_gate",
            Verdict::ReferencedByOpen => "referenced_by_open",
            Verdict::ReferencesOpen(_) => "references_open",
            Verdict::RecentClose => "recent_close",
            Verdict::RecentActivity => "recent_activity",
            Verdict::AboveWatermark => "above_watermark",
            Verdict::NothingToArchive => "nothing_to_archive",
        }
    }
}

/// Rule 1 on the node alone: open, live claim, open gate.
pub fn intrinsic_verdict(n: &NodeState) -> Verdict {
    if !n.is_closed() {
        return Verdict::Open;
    }
    if n.claim.is_some() {
        return Verdict::LiveClaim;
    }
    if n.gate.as_ref().map(|g| g.cleared_seq.is_none()).unwrap_or(false) {
        return Verdict::OpenGate;
    }
    Verdict::Eligible
}

/// Every node `n` references, in either direction the fold records (rule 3). Conservative: any
/// link the fold keeps counts, whatever its kind — except parent/child (see the module doc).
pub fn node_refs<'a>(n: &'a NodeState, changes_for: &'a BTreeSet<String>) -> BTreeSet<&'a str> {
    let mut out: BTreeSet<&str> = BTreeSet::new();
    out.extend(n.edges.iter().map(|e| e.to.as_str()));
    out.extend(n.blocked_by.iter().map(String::as_str));
    out.extend(n.served_by.iter().map(String::as_str));
    out.extend(n.for_.iter().map(String::as_str));
    out.extend(changes_for.iter().map(String::as_str));
    out.extend(n.split_into.iter().map(String::as_str));
    out.extend(n.split_from.as_deref());
    out.extend(n.merged_into.as_deref());
    out.remove(n.id.as_str());
    out
}

/// Whether a stored event's JSON may carry an `e` tag (cheap byte search before a parse).
pub fn may_have_e_tag(event_json: &[u8]) -> bool {
    event_json.windows(6).any(|w| w == b"[\"e\",\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(v: serde_json::Value) -> NodeState {
        let mut base = json!({"id": "tk_x", "kind": "issue", "project": "p", "created_seq": 2, "created_event": "e0", "created_by": "a", "state": "done", "event_count": 3, "last_seq": 9});
        base.as_object_mut().unwrap().extend(v.as_object().unwrap().clone());
        serde_json::from_value(base).unwrap()
    }
    fn closed() -> serde_json::Value {
        json!({"outcome": "done", "mode": "override", "event": "e9", "seq": 9, "by": "s"})
    }

    #[test]
    fn defaults_and_hash() {
        let p = RetentionPolicy::default();
        assert_eq!(p.archive_after_days, 30);
        assert!(p.keep_open_nodes && p.keep_referenced_by_open && p.watermark.require_shipped);
        assert_eq!(p.keep_last_events_per_node, 0);
        p.validate().unwrap();
        let q: RetentionPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(p, q, "every field defaults");
        assert_eq!(p.policy_hash(), q.policy_hash());
        let r = RetentionPolicy { archive_after_days: 7, ..p.clone() };
        assert_ne!(p.policy_hash(), r.policy_hash());
        assert!(serde_json::from_str::<RetentionPolicy>(r#"{"archive_after_dayz": 1}"#).is_err(), "unknown fields refused");
        assert!(RetentionPolicy { keep_open_nodes: false, ..p.clone() }.validate().is_err());
        assert!(RetentionPolicy { watermark: Watermark { min_hot_tail: 0, ..Watermark::default() }, ..p }.validate().is_err());
    }

    #[test]
    fn watermark_rules() {
        let mut p = RetentionPolicy::default();
        p.watermark.min_hot_tail = 10;
        assert_eq!(p.watermark_seq(1000, 0), 0, "require_shipped with nothing shipped archives nothing");
        assert_eq!(p.watermark_seq(1000, 500), 500);
        assert_eq!(p.watermark_seq(1000, 995), 990, "the hot tail wins over the checkpoint");
        p.watermark.require_shipped = false;
        assert_eq!(p.watermark_seq(1000, 0), 990);
        p.watermark.max_seq = Some(100);
        assert_eq!(p.watermark_seq(1000, 0), 100);
        assert_eq!(p.watermark_seq(5, 0), 0);
        assert_eq!(p.cutoff_ms(40 * MS_PER_DAY), 10 * MS_PER_DAY);
        assert_eq!(p.cutoff_ms(1), 0);
    }

    #[test]
    fn intrinsic_rules() {
        assert_eq!(intrinsic_verdict(&node(json!({"state": "in_progress"}))), Verdict::Open);
        assert_eq!(intrinsic_verdict(&node(json!({"closed": closed()}))), Verdict::Eligible);
        let claim = json!({"holder": "a", "intent": "fix", "claim_event": "c", "taken_at": 1, "lease_s": 60, "lease_until": 61, "renewals": 0});
        assert_eq!(intrinsic_verdict(&node(json!({"closed": closed(), "claim": claim}))), Verdict::LiveClaim);
        let gate = json!({"kind": "review", "ref": "r", "opened_seq": 5, "opened_by": "a"});
        assert_eq!(intrinsic_verdict(&node(json!({"closed": closed(), "gate": gate}))), Verdict::OpenGate);
        let cleared = json!({"kind": "review", "ref": "r", "opened_seq": 5, "opened_by": "a", "cleared_seq": 6});
        assert_eq!(intrinsic_verdict(&node(json!({"closed": closed(), "gate": cleared}))), Verdict::Eligible);
        // an open goal is an open node
        assert_eq!(intrinsic_verdict(&node(json!({"kind": "goal", "state": "active"}))), Verdict::Open);
    }

    #[test]
    fn refs_cover_every_link() {
        let n = node(json!({
            "parent": "ep", "children": ["c1"], "edges": [{"edge": "serves", "to": "g1", "event": "x"}, {"edge": "relates", "to": "r1", "event": "y"}],
            "blocked_by": ["b1"], "served_by": ["s1"], "for": ["i1"], "split_into": ["k1"], "split_from": "sf", "merged_into": "mi"
        }));
        let cf: BTreeSet<String> = ["ch1".to_string()].into();
        let r: Vec<&str> = node_refs(&n, &cf).into_iter().collect();
        assert_eq!(r, vec!["b1", "ch1", "g1", "i1", "k1", "mi", "r1", "s1", "sf"], "parent/children are not references");
        assert!(may_have_e_tag(br#"{"tags":[["w","claim.renewed"],["e","abc"]]}"#));
        assert!(!may_have_e_tag(br#"{"tags":[["w","note.added"]],"content":"e"}"#));
    }
}

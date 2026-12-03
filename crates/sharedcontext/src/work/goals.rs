//! Goals: the derived views over goal nodes and the `serves` edge.
//!
//! The fold keeps, per goal node, its fields (owner, horizon, weight, measures, the latest
//! observation per measure) and the reverse index `served_by` (the nodes with a live `serves`
//! edge to it), and per work node its outbound `serves` and `blocks` edges. Everything here is a
//! function of point reads through [`NodeLookup`]:
//!
//! | derived | reads |
//! |---|---|
//! | `progress`, `served_work` of a goal | the goal, its `served_by` nodes and their descendants (`children`) |
//! | `measures_status`, `measures_met`, `at_risk` | the goal node (+ `progress`) |
//! | the goals a node serves, its goal weight | the node, its ancestors (≤ 4) and those goals |
//! | `unblock_count` | the node and the nodes reachable over outbound `blocks` edges |
//!
//! So neither `next()` nor a goal's progress scans the graph; a store answers them from its
//! `node_state` cache. Nothing here is stored as truth. The TypeScript fold mirrors this file
//! (`tools-node/fold-ts/fold.ts`).
//!
//! **Definitions**:
//! - *served work* of goal G: the `issue` and `change` nodes that serve G directly or through an
//!   ancestor in the `parent` tree (an epic serving G brings every issue under it), excluding
//!   cancelled ones (`state = cancelled`: cancelled, duplicate, merged).
//! - *closed*: served work closed `done` by system evidence (`mode = evidence`) or a steward
//!   override (`mode = override`). `done(unverified)` (mode B) counts as not closed.
//! - `progress.permille = closed × 1000 ÷ counted` (integer division; 0 when nothing is counted).
//! - `horizon_elapsed_permille` = elapsed fraction of `[from, to]` at `now`, clamped to 0..=1000.
//! - `at_risk` = goal open ∧ `horizon_elapsed_permille > progress.permille + margin` (policy
//!   `goals.at_risk_margin_permille`, a fold param `project.policy_set{params}` may override).
//! - a measure is *met* when its latest observation meets the target (`at_least`: value ≥
//!   target; `at_most`: value ≤ target); `measures_met` = every current measure is met (vacuously
//!   true without measures). The latest observation is the one with the greatest `at` (a later
//!   seq wins a tie).
//! - a node's *goal weight* = the greatest weight among the **open** goals it serves directly or
//!   through an ancestor; 0 when it serves none.
//! - `unblock_count` = the number of distinct non-terminal nodes reachable from the node over
//!   live outbound `blocks` edges (transitively; a terminal node ends its branch).

use crate::work::fold::{ancestors_by, NodeState, PolicyParams, ProjectState};
use crate::work::state::{MemState, NodeRef, StateSource, View};
use crate::work::types::{Horizon, GOAL_KIND, SERVES_EDGE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Kinds a goal's progress counts.
pub const COUNTED_KINDS: &[&str] = &["issue", "change"];

/// A point read of one folded node: what the derived goal views need from any state holder.
/// `changes_for` is the one derived index the node views read besides nodes (an issue's
/// `linked_changes`); a store answers it from the issue's `node_state` entry.
pub trait NodeLookup {
    fn lookup(&self, id: &str) -> Option<NodeRef<'_>>;
    /// Change nodes whose `for[]` names `issue`, sorted.
    fn changes_for(&self, issue: &str) -> BTreeSet<String>;
}

impl NodeLookup for ProjectState {
    fn lookup(&self, id: &str) -> Option<NodeRef<'_>> {
        self.nodes.get(id).map(NodeRef::Borrowed)
    }
    fn changes_for(&self, issue: &str) -> BTreeSet<String> {
        self.changes_for.get(issue).cloned().unwrap_or_default()
    }
}

impl NodeLookup for MemState {
    fn lookup(&self, id: &str) -> Option<NodeRef<'_>> {
        self.state.nodes.get(id).map(NodeRef::Borrowed)
    }
    fn changes_for(&self, issue: &str) -> BTreeSet<String> {
        NodeLookup::changes_for(&self.state, issue)
    }
}

impl NodeLookup for View<'_> {
    fn lookup(&self, id: &str) -> Option<NodeRef<'_>> {
        self.node(id)
    }
    fn changes_for(&self, issue: &str) -> BTreeSet<String> {
        View::changes_for(self, issue)
    }
}

impl NodeLookup for dyn StateSource + '_ {
    fn lookup(&self, id: &str) -> Option<NodeRef<'_>> {
        self.node(id)
    }
    fn changes_for(&self, issue: &str) -> BTreeSet<String> {
        StateSource::changes_for(self, issue)
    }
}

/// `progress` of a goal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    pub closed: u64,
    pub counted: u64,
    pub permille: u64,
}

impl Progress {
    pub fn new(closed: u64, counted: u64) -> Progress {
        Progress { closed, counted, permille: (closed * 1000).checked_div(counted).unwrap_or(0) }
    }
}

/// Closed `done` by system evidence or a steward override (what progress counts as closed).
pub fn closed_by_proof(n: &NodeState) -> bool {
    n.closed.as_ref().map(|c| c.outcome == "done" && (c.mode == "evidence" || c.mode == "override")).unwrap_or(false)
}

/// The served work of `goal`: `(counted, closed)` node ids, sorted (see the module doc).
pub fn served_work<L: NodeLookup + ?Sized>(l: &L, goal: &NodeState) -> (Vec<String>, Vec<String>) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = goal.served_by.iter().rev().cloned().collect();
    let (mut counted, mut closed) = (BTreeSet::new(), BTreeSet::new());
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let Some(n) = l.lookup(&id) else { continue };
        if COUNTED_KINDS.contains(&n.kind.as_str()) && n.state != "cancelled" {
            if closed_by_proof(&n) {
                closed.insert(id.clone());
            }
            counted.insert(id);
        }
        for c in n.children.iter().rev() {
            if !seen.contains(c) {
                stack.push(c.clone());
            }
        }
    }
    (counted.into_iter().collect(), closed.into_iter().collect())
}

pub fn progress<L: NodeLookup + ?Sized>(l: &L, goal: &NodeState) -> Progress {
    let (counted, closed) = served_work(l, goal);
    Progress::new(closed.len() as u64, counted.len() as u64)
}

/// The elapsed fraction of a horizon at `now`, in permille, clamped to 0..=1000.
pub fn elapsed_permille(h: &Horizon, now: u64) -> u64 {
    if now <= h.from {
        0
    } else if now >= h.to || h.to <= h.from {
        1000
    } else {
        (now - h.from) * 1000 / (h.to - h.from)
    }
}

/// `at_risk` (see the module doc): never for a closed goal or one without a horizon.
pub fn at_risk(goal: &NodeState, p: &Progress, now: u64, margin_permille: u64) -> bool {
    if goal.is_closed() {
        return false;
    }
    match &goal.horizon {
        Some(h) => elapsed_permille(h, now) > p.permille + margin_permille,
        None => false,
    }
}

/// Whether each current measure is met by its latest observation (`None`: no observation or no target).
pub fn measure_met(goal: &NodeState, name: &str) -> Option<bool> {
    let m = goal.measures.iter().find(|m| m.name == name)?;
    let o = goal.observations.get(name)?;
    m.met_by(o.value)
}

/// Every current measure met (vacuously true without measures).
pub fn measures_met(goal: &NodeState) -> bool {
    goal.measures.iter().all(|m| measure_met(goal, &m.name) == Some(true))
}

/// The current measures that are not met (no observation, or the latest misses the target).
pub fn unmet_measures(goal: &NodeState) -> Vec<String> {
    goal.measures.iter().filter(|m| measure_met(goal, &m.name) != Some(true)).map(|m| m.name.clone()).collect()
}

/// `measures_status[]`: per current measure, the target, the latest observation and `met`.
pub fn measures_status(goal: &NodeState) -> Value {
    Value::Array(
        goal.measures
            .iter()
            .map(|m| {
                let latest = goal.observations.get(&m.name).map(|o| json!({"value": o.value, "at": o.at, "source_ref": o.source_ref, "seq": o.seq}));
                json!({
                    "name": m.name,
                    "target": m.target,
                    "unit": m.unit,
                    "source": m.source,
                    "direction": m.direction(),
                    "latest": latest,
                    "met": measure_met(goal, &m.name),
                })
            })
            .collect(),
    )
}

/// The derived fields of a goal node, as `node_view` merges them in.
pub fn goal_fields<L: NodeLookup + ?Sized>(l: &L, params: &PolicyParams, goal: &NodeState, now: u64) -> Vec<(&'static str, Value)> {
    let (counted, closed) = served_work(l, goal);
    let p = Progress::new(closed.len() as u64, counted.len() as u64);
    vec![
        ("progress", json!(p)),
        ("served_work", json!(counted)),
        ("measures_status", measures_status(goal)),
        ("measures_met", json!(measures_met(goal))),
        ("horizon_elapsed_permille", json!(goal.horizon.as_ref().map(|h| elapsed_permille(h, now)).unwrap_or(0))),
        ("at_risk", json!(at_risk(goal, &p, now, params.goal_at_risk_margin_permille))),
    ]
}

/// A goal a node serves, and the node (itself or its nearest ancestor) that carries the edge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalLink {
    pub goal: String,
    pub via: String,
}

/// The goals `id` serves directly or through an ancestor, sorted by goal id; `via` is the nearest.
pub fn goals_of<L: NodeLookup + ?Sized>(l: &L, id: &str) -> Vec<GoalLink> {
    let mut chain = vec![id.to_string()];
    chain.extend(ancestors_by(id, |x| l.lookup(x).and_then(|n| n.parent.clone())));
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for nid in chain {
        if let Some(n) = l.lookup(&nid) {
            for g in n.serves() {
                out.entry(g.to_string()).or_insert_with(|| nid.clone());
            }
        }
    }
    out.into_iter().map(|(goal, via)| GoalLink { goal, via }).collect()
}

/// The greatest weight among the open goals `id` serves (0 when none): `next()`'s second key.
pub fn goal_weight<L: NodeLookup + ?Sized>(l: &L, id: &str) -> i64 {
    goals_of(l, id).iter().filter_map(|g| l.lookup(&g.goal).filter(|n| n.is_goal() && !n.is_closed()).map(|n| n.weight.unwrap_or(0))).max().unwrap_or(0)
}

/// A label-safe slug of a goal's title (`sc:goal:<slug>` on GitHub): ASCII letters and digits
/// lowercased, runs of anything else become one `-`, trimmed, at most 40 bytes; the id when empty.
pub fn slug(title: Option<&str>, id: &str) -> String {
    let mut s = String::new();
    for c in title.unwrap_or("").chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c.to_ascii_lowercase());
        } else if !s.is_empty() && !s.ends_with('-') {
            s.push('-');
        }
    }
    if s.len() > 40 {
        s.truncate(40);
    }
    while s.ends_with('-') {
        s.pop();
    }
    if s.is_empty() {
        id.to_string()
    } else {
        s
    }
}

/// `goals[]` of a work node's view: `{goal, slug, state, via, weight}` per goal it serves.
pub fn goals_view<L: NodeLookup + ?Sized>(l: &L, id: &str) -> Value {
    Value::Array(
        goals_of(l, id)
            .into_iter()
            .map(|g| {
                let gn = l.lookup(&g.goal);
                json!({
                    "goal": g.goal,
                    "via": g.via,
                    "slug": slug(gn.as_ref().and_then(|n| n.title.as_deref()), &g.goal),
                    "state": gn.as_ref().map(|n| n.state.clone()),
                    "weight": gn.as_ref().and_then(|n| n.weight),
                })
            })
            .collect(),
    )
}

/// Distinct non-terminal nodes reachable from `id` over live outbound `blocks` edges: `next()`'s
/// third key ("how much finishing this frees downstream").
pub fn unblock_count<L: NodeLookup + ?Sized>(l: &L, id: &str) -> usize {
    let Some(start) = l.lookup(id) else { return 0 };
    let mut stack: Vec<String> = start.edges.iter().filter(|e| e.edge == "blocks").map(|e| e.to.clone()).collect();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    while let Some(t) = stack.pop() {
        if t == id || seen.contains(&t) {
            continue;
        }
        let Some(tn) = l.lookup(&t) else { continue };
        if tn.is_terminal() {
            continue;
        }
        stack.extend(tn.edges.iter().filter(|e| e.edge == "blocks").map(|e| e.to.clone()));
        seen.insert(t);
    }
    seen.len()
}

/// Severity order for `next()` (critical first; unknown last).
pub fn severity_rank(s: Option<&str>) -> u8 {
    match s {
        Some("critical") => 0,
        Some("high") => 1,
        Some("medium") => 2,
        Some("low") => 3,
        _ => 4,
    }
}

/// The `next()` sort key: severity, then goal weight (desc), then transitive unblock count
/// (desc), then age (`created_seq`), then the node id. Total and deterministic.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RankKey {
    pub severity: u8,
    pub neg_goal_weight: i64,
    pub neg_unblock_count: i64,
    pub created_seq: u64,
    pub id: String,
}

impl RankKey {
    pub fn goal_weight(&self) -> i64 {
        -self.neg_goal_weight
    }
    pub fn unblock_count(&self) -> usize {
        (-self.neg_unblock_count) as usize
    }
}

pub fn rank_key<L: NodeLookup + ?Sized>(l: &L, n: &NodeState) -> RankKey {
    RankKey {
        severity: severity_rank(n.severity.as_deref()),
        neg_goal_weight: -goal_weight(l, &n.id),
        neg_unblock_count: -(unblock_count(l, &n.id) as i64),
        created_seq: n.created_seq,
        id: n.id.clone(),
    }
}

/// One goal as the MCP `next` / `context` reads present it (the goal's own pins included).
pub fn goal_summary<L: NodeLookup + ?Sized>(l: &L, params: &PolicyParams, goal: &NodeState, now: u64) -> Value {
    let p = progress(l, goal);
    json!({
        "goal": goal.id,
        "title": goal.title,
        "owner": goal.owner,
        "state": goal.state,
        "weight": goal.weight,
        "horizon": goal.horizon,
        "progress": p,
        "at_risk": at_risk(goal, &p, now, params.goal_at_risk_margin_permille),
        "measures_status": measures_status(goal),
        "measures_met": measures_met(goal),
    })
}

pub fn is_goal_kind(kind: &str) -> bool {
    kind == GOAL_KIND
}

pub fn is_serves(edge: &str) -> bool {
    edge == SERVES_EDGE
}

//! The MCP read views (`state`, `context`, `next`) as functions of point reads through
//! [`NodeLookup`], so the in-memory state and a store answer them byte for byte.
//!
//! `ProjectState::node_view_at`, `Log::context_at` and `Log::next` are thin wrappers over these.
//! Nothing here changes the fold or the snapshot (`NODE_STATE_VERSION` is unchanged).

use crate::work::fold::{ancestors_by, blockers_by, claimable_by, claimable_for_by, ready_by, NodeState, PolicyParams};
use crate::work::goals::{self, NodeLookup};
use crate::work::state::NodeRef;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Ancestors of `id`, nearest first.
pub fn ancestors<L: NodeLookup + ?Sized>(l: &L, id: &str) -> Vec<String> {
    ancestors_by(id, |x| l.lookup(x).and_then(|n| n.parent.clone()))
}

pub fn depth<L: NodeLookup + ?Sized>(l: &L, id: &str) -> usize {
    ancestors(l, id).len() + 1
}

fn is_terminal<L: NodeLookup + ?Sized>(l: &L, id: &str) -> Option<bool> {
    l.lookup(id).map(|n| n.is_terminal())
}

/// Open blockers (fail closed: a blocker the state does not know counts as open).
pub fn open_blockers<L: NodeLookup + ?Sized>(l: &L, n: &NodeState) -> Vec<String> {
    blockers_by(n, false, |b| is_terminal(l, b))
}

pub fn done_blockers<L: NodeLookup + ?Sized>(l: &L, n: &NodeState) -> Vec<String> {
    blockers_by(n, true, |b| is_terminal(l, b))
}

/// `claimable(viewer)` at `now` (`fold::claimable_for_by`).
pub fn claimable_for<L: NodeLookup + ?Sized>(l: &L, params: &PolicyParams, n: &NodeState, viewer: Option<&str>, now: u64) -> bool {
    claimable_for_by(params, n, !open_blockers(l, n).is_empty(), viewer, now)
}

/// Own pins (not superseded) plus ancestors', nearest ancestor first after own.
pub fn pinned_context<L: NodeLookup + ?Sized>(l: &L, id: &str) -> Vec<Value> {
    let mut out = vec![];
    let mut chain = vec![id.to_string()];
    chain.extend(ancestors(l, id));
    for nid in chain {
        if let Some(n) = l.lookup(&nid) {
            for note in n.notes.iter().filter(|x| x.layer == "pinned" && !x.superseded) {
                out.push(json!({"node": nid, "text": note.text, "blob": note.blob, "by": note.by, "event": note.event, "pin": note.pin}));
            }
        }
    }
    out
}

/// Linked changes of an issue := change nodes whose `for[]` names the issue, sorted.
pub fn linked_changes<L: NodeLookup + ?Sized>(l: &L, issue: &NodeState) -> Vec<String> {
    l.changes_for(&issue.id).into_iter().collect()
}

/// Linked changes of an issue that are neither `done` nor `cancelled` (fail closed: a change the
/// state does not know counts as open).
pub fn open_linked_changes<L: NodeLookup + ?Sized>(l: &L, issue: &NodeState) -> Vec<String> {
    linked_changes(l, issue).into_iter().filter(|c| is_terminal(l, c) != Some(true)).collect()
}

/// The open linked changes that make an issue not claimable for `fix` (a fix waits for them);
/// empty unless `fix_waits_for_linked_changes` is on. Derived, with no write.
pub fn fix_waits_on<L: NodeLookup + ?Sized>(l: &L, params: &PolicyParams, n: &NodeState) -> Vec<String> {
    if !params.fix_waits_for_linked_changes || n.kind != "issue" {
        return vec![];
    }
    open_linked_changes(l, n)
}

/// Epic (or any parent) status derived from children.
pub fn epic_status<L: NodeLookup + ?Sized>(l: &L, n: &NodeState) -> Option<Value> {
    if n.children.is_empty() {
        return if n.kind == "epic" { Some(json!({"status": "empty", "children": 0})) } else { None };
    }
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for c in &n.children {
        if let Some(cn) = l.lookup(c) {
            *counts.entry(cn.state.clone()).or_default() += 1;
        }
    }
    let total: u32 = counts.values().sum();
    let done = counts.get("done").copied().unwrap_or(0);
    let cancelled = counts.get("cancelled").copied().unwrap_or(0);
    let status = if n.closed.as_ref().map(|c| c.outcome == "cancelled").unwrap_or(false) {
        "cancelled"
    } else if done + cancelled == total {
        "done"
    } else if counts.keys().any(|k| matches!(k.as_str(), "in_progress" | "in_review" | "verifying" | "blocked")) {
        "in_progress"
    } else {
        "open"
    };
    Some(json!({"status": status, "children": total, "by_state": counts}))
}

/// One node with its derived fields merged in, keys sorted; a goal's time-dependent fields at `now`.
pub fn node_view_at<L: NodeLookup + ?Sized>(l: &L, params: &PolicyParams, id: &str, now: u64) -> Option<Value> {
    let n = l.lookup(id)?;
    let mut v = serde_json::to_value(&*n).ok()?;
    let o = v.as_object_mut()?;
    // the execution vocabulary: a run's folded state is a derived view (`claim_state`), not part of
    // the node view or the canonical snapshot
    o.remove("exec_runs");
    o.remove("exec_refs");
    // sharedcontext/1.6: provenance inputs, read by the bundle only
    o.remove("writers");
    o.remove("lesson_pins");
    let open = open_blockers(l, &n);
    o.insert("ready".into(), json!(ready_by(params, &n, !open.is_empty())));
    o.insert("claimable".into(), json!(claimable_by(params, &n, !open.is_empty())));
    o.insert("gated".into(), json!(n.gate.is_some()));
    o.insert("dependency_blocked".into(), json!(!open.is_empty() || !n.external_blockers.is_empty()));
    o.insert("open_blockers".into(), json!(open));
    o.insert("done_blockers".into(), json!(done_blockers(l, &n)));
    o.insert("pinned_context".into(), json!(pinned_context(l, id)));
    o.insert("depth".into(), json!(depth(l, id)));
    if n.kind == "issue" {
        o.insert("linked_changes".into(), json!(linked_changes(l, &n)));
        // only with `fix_waits_for_linked_changes` on, and omitted while empty
        let waits = fix_waits_on(l, params, &n);
        if !waits.is_empty() {
            o.insert("open_linked_changes".into(), json!(waits));
        }
    }
    if let Some(es) = epic_status(l, &n) {
        o.insert("epic_status".into(), es);
    }
    if n.is_goal() {
        for (k, val) in goals::goal_fields(l, params, &n, now) {
            o.insert(k.into(), val);
        }
    } else {
        o.insert("goals".into(), goals::goals_view(l, id));
        o.insert("unblock_count".into(), json!(goals::unblock_count(l, id)));
    }
    Some(v)
}

/// `context(node)`: the context bundle, plus the goals the node serves directly or through
/// an ancestor — each with its own pinned context, measures status, progress and `at_risk` at
/// `now` — and, for a goal, its served work.
pub fn context_at<L: NodeLookup + ?Sized>(l: &L, params: &PolicyParams, nid: &str, now: u64) -> Option<Value> {
    let n = l.lookup(nid)?;
    let ancestors = ancestors(l, nid);
    let children: Vec<Value> = n.children.iter().filter_map(|c| l.lookup(c)).map(|c| json!({"node": c.id, "kind": c.kind, "title": c.title, "state": c.state, "summary": c.summary})).collect();
    let evidence: Vec<Value> = n
        .runs
        .iter()
        .filter_map(|(r, o)| o.evidence.as_ref().map(|e| json!({"run_id": r, "sha": e.sha, "stage": e.stage, "coverage": e.coverage, "confidence": e.confidence, "record_digest": e.record_digest, "deviations": e.deviations})))
        .collect();
    let goal_ctx: Vec<Value> = goals::goals_of(l, nid)
        .into_iter()
        .filter_map(|g| {
            let gn = l.lookup(&g.goal)?;
            let mut s = goals::goal_summary(l, params, &gn, now);
            s["via"] = json!(g.via);
            s["pinned"] = json!(pinned_context(l, &g.goal));
            s["measures"] = json!(gn.measures);
            Some(s)
        })
        .collect();
    Some(json!({
        "node": node_view_at(l, params, nid, now),
        "goals": goal_ctx,
        "ancestors": ancestors,
        "pinned": pinned_context(l, nid),
        "working_notes": n.notes.iter().filter(|x| x.layer == "working" && !x.superseded).map(|x| json!({"text": x.text, "by": x.by, "seq": x.seq})).collect::<Vec<_>>(),
        "children_summaries": children,
        "done_blockers": done_blockers(l, &n),
        "open_blockers": open_blockers(l, &n),
        "gate": n.gate,
        "evidence_slice": evidence,
        "declaration_ref": n.declaration_ref,
        "linked_changes": if n.kind == "issue" { json!(linked_changes(l, &n)) } else { Value::Null },
    }))
}

/// `context(node)` as the policy serves it: with `context.provenance` on (sharedcontext/1.6)
/// and the log's events at hand, the 1.6 bundle (`context::bundle`: provenance, lessons, attempts,
/// budget); otherwise [`context_at`]'s 1.0 bundle.
pub fn context_at_with<L: NodeLookup + ?Sized>(l: &L, params: &PolicyParams, nid: &str, now: u64, src: Option<&dyn crate::work::context::EventReader>) -> Option<Value> {
    match src {
        Some(s) if params.context_provenance => crate::work::context::bundle(l, params, nid, now, s),
        _ => context_at(l, params, nid, now),
    }
}

/// [`context_at_with`] with `annotate` applied to the answer; under 1.6 inside the bundle, before
/// its cut to budget (`context::bundle_with`), so `budget.bytes` counts what it adds.
pub fn context_at_annotated<L: NodeLookup + ?Sized>(l: &L, params: &PolicyParams, nid: &str, now: u64, src: Option<&dyn crate::work::context::EventReader>, annotate: &dyn Fn(&mut Value)) -> Option<Value> {
    match src {
        Some(s) if params.context_provenance => crate::work::context::bundle_with(l, params, nid, now, s, annotate),
        _ => {
            let mut v = context_at(l, params, nid, now)?;
            annotate(&mut v);
            Some(v)
        }
    }
}

/// `next(filters, viewer)` over `nodes` (every node the caller holds, in any order): claimable
/// nodes for `viewer` at `now`, ordered by `goals::rank_key` (severity, goal weight, transitive
/// unblock count, age, id), each with its goal context.
pub fn next<'n, L: NodeLookup + ?Sized>(l: &L, nodes: impl IntoIterator<Item = NodeRef<'n>>, params: &PolicyParams, kind: Option<&str>, limit: usize, viewer: Option<&str>, now: u64) -> Vec<Value> {
    let mut v: Vec<(goals::RankKey, NodeRef<'n>)> = nodes.into_iter().filter(|n| claimable_for(l, params, n, viewer, now) && kind.map(|k| n.kind == k).unwrap_or(true)).map(|n| (goals::rank_key(l, &n), n)).collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    let mut summaries: BTreeMap<String, Value> = BTreeMap::new();
    v.into_iter()
        .take(limit)
        .map(|(k, n)| {
            let gs: Vec<Value> = goals::goals_of(l, &n.id)
                .into_iter()
                .filter_map(|g| {
                    let gn = l.lookup(&g.goal)?;
                    let s = summaries.entry(g.goal.clone()).or_insert_with(|| goals::goal_summary(l, params, &gn, now));
                    Some(json!({"goal": g.goal, "via": g.via, "title": gn.title, "state": gn.state, "weight": gn.weight, "progress": s["progress"], "at_risk": s["at_risk"]}))
                })
                .collect();
            let mut entry = json!({"node": n.id, "kind": n.kind, "title": n.title, "severity": n.severity, "state": n.state, "covers": n.covers.len(), "handoff": n.handoff, "blocks": n.edges.iter().filter(|e| e.edge == "blocks").map(|e| e.to.clone()).collect::<Vec<_>>(), "goal_weight": k.goal_weight(), "unblock_count": k.unblock_count(), "goals": gs});
            // sharedcontext/1.4: the node's estimate and attributes, each only when it has one;
            // the order above is unchanged
            crate::work::node_fields::entry_fields(&n, &mut entry);
            // a fix waiting on linked changes: ranked as before, since other intents may claim it
            let waits = fix_waits_on(l, params, &n);
            if !waits.is_empty() {
                entry["open_linked_changes"] = json!(waits);
            }
            entry
        })
        .collect()
}

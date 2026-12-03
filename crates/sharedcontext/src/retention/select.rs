//! Selecting the events an archive run takes (the rules are in `policy.rs`).
//!
//! Three passes, none of which holds the log in memory:
//! 1. `node_state` (O(nodes)): open nodes and what they reference; closed nodes that still have
//!    hot events, with their hot seqs from `events_by_node`.
//! 2. per closed node: the verdict (claim, gate, graph references, close/activity age, keep-last,
//!    watermark); eligible seqs become candidates, capped at `max_events_per_run` in seq order.
//! 3. `events` (O(hot events), a byte search per frame, a parse only when an `e` tag may be
//!    present): the ids every staying event references; a candidate referenced by a staying event
//!    stays, and what it references stays (fixpoint). Candidates beyond the cap count as staying.

use crate::retention::policy::{intrinsic_verdict, may_have_e_tag, node_refs, RetentionPolicy, Verdict};
use crate::retention::RetentionError;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use crate::store::record::{composite_key, decode_record, id_bytes, seq_from_key, split_record, NodeStateEntry};
use crate::store::FjallStore;

/// What one run will archive.
#[derive(Clone, Debug, Default)]
pub struct ArchivePlan {
    pub head: u64,
    pub ship_checkpoint: u64,
    pub watermark: u64,
    pub cutoff_ms: u64,
    /// Seqs to archive, ascending.
    pub seqs: Vec<u64>,
    /// `node → node_state.folded_to_seq` at selection, for every node with a seq in `seqs`.
    pub nodes: BTreeMap<String, u64>,
    pub stats: PlanStats,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanStats {
    pub nodes_scanned: u64,
    pub open_nodes: u64,
    pub closed_with_hot_events: u64,
    pub eligible_nodes: u64,
    /// Closed nodes with hot events that stay hot, by reason.
    pub kept_nodes: BTreeMap<String, u64>,
    pub candidates: u64,
    pub beyond_run_cap: u64,
    pub kept_by_e_tag: u64,
    pub hot_events_scanned: u64,
}

/// The hot seqs of `node` (exact node match: `events_by_node` keys are `node ‖ seq`, and a range
/// over one id also spans longer ids sharing it as a prefix).
pub(crate) fn hot_node_seqs(store: &FjallStore, node: &str, after_seq: u64) -> Result<Vec<u64>, RetentionError> {
    let ks = store.keyspaces();
    let mut out = vec![];
    for g in ks.events_by_node.range(composite_key(node, after_seq.saturating_add(1))..=composite_key(node, u64::MAX)) {
        let k = g.key()?;
        if k.len() == node.len() + 8 && &k[..node.len()] == node.as_bytes() {
            out.push(seq_from_key(&k[node.len()..]));
        }
    }
    Ok(out)
}

struct ClosedNode {
    id: String,
    folded_to_seq: u64,
    verdict: Verdict,
    closed_seq: u64,
    refs: Vec<String>,
    hot: Vec<u64>,
}

/// Only the tags of an event (a cheaper parse than `Event` for the reference scan).
#[derive(Deserialize)]
struct LiteEvent {
    #[serde(default)]
    tags: Vec<Vec<String>>,
}

impl LiteEvent {
    fn e_targets(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.tags.iter().filter(|t| t.first().map(String::as_str) == Some("e")).filter_map(|t| t.get(1)).map(|id| id_bytes(id))
    }
}

fn received_at(store: &FjallStore, seq: u64) -> Result<Option<u64>, RetentionError> {
    Ok(store.keyspaces().events.get(crate::store::record::seq_key(seq))?.map(|v| split_record(&v).map(|(t, _, _)| t)).transpose().map_err(RetentionError::Corrupt)?)
}

/// Select what a run at `now_ms` archives under `policy`.
pub fn plan(store: &FjallStore, policy: &RetentionPolicy, now_ms: u64) -> Result<ArchivePlan, RetentionError> {
    policy.validate().map_err(RetentionError::Policy)?;
    let ks = store.keyspaces();
    let head = store.head();
    let ship_checkpoint = store.ship_checkpoint()?;
    let watermark = policy.watermark_seq(head, ship_checkpoint);
    let cutoff_ms = policy.cutoff_ms(now_ms);
    let mut p = ArchivePlan { head, ship_checkpoint, watermark, cutoff_ms, ..Default::default() };
    if watermark == 0 {
        return Ok(p);
    }

    // 1. node_state
    let mut open: HashSet<String> = HashSet::new();
    let mut referenced_by_open: HashSet<String> = HashSet::new();
    let mut closed: Vec<ClosedNode> = vec![];
    for g in ks.node_state.iter() {
        let (k, v) = g.into_inner()?;
        let id = String::from_utf8_lossy(&k).to_string();
        let e: NodeStateEntry = serde_json::from_slice(&v).map_err(|e| RetentionError::Corrupt(format!("node_state {id}: {e}")))?;
        p.stats.nodes_scanned += 1;
        let n = &e.node;
        if !n.is_closed() {
            p.stats.open_nodes += 1;
            if policy.keep_referenced_by_open {
                referenced_by_open.extend(node_refs(n, &e.changes_for).into_iter().map(String::from));
            }
            open.insert(id);
            continue;
        }
        let hot = hot_node_seqs(store, &id, 0)?;
        if hot.is_empty() {
            continue;
        }
        p.stats.closed_with_hot_events += 1;
        closed.push(ClosedNode {
            verdict: intrinsic_verdict(n),
            closed_seq: n.closed.as_ref().map(|c| c.seq).unwrap_or(0),
            refs: node_refs(n, &e.changes_for).into_iter().map(String::from).collect(),
            folded_to_seq: e.folded_to_seq,
            id,
            hot,
        });
    }

    // 2. verdicts
    let keep_last = policy.keep_last_events_per_node as usize;
    let mut candidates: Vec<u64> = vec![];
    let mut cand_node: HashMap<String, u64> = HashMap::new();
    for c in closed {
        let mut v = c.verdict.clone();
        if v == Verdict::Eligible && policy.keep_referenced_by_open {
            if referenced_by_open.contains(&c.id) {
                v = Verdict::ReferencedByOpen;
            } else if let Some(r) = c.refs.iter().find(|r| open.contains(*r)) {
                v = Verdict::ReferencesOpen(r.clone());
            }
        }
        if v == Verdict::Eligible {
            // a close event no longer hot was archived by an earlier run: it is old
            if received_at(store, c.closed_seq)?.map(|t| t >= cutoff_ms).unwrap_or(false) {
                v = Verdict::RecentClose;
            } else if received_at(store, *c.hot.last().expect("non-empty"))?.map(|t| t >= cutoff_ms).unwrap_or(true) {
                v = Verdict::RecentActivity;
            }
        }
        let take = c.hot.len().saturating_sub(keep_last);
        if v == Verdict::Eligible {
            if take == 0 {
                v = Verdict::NothingToArchive;
            } else if c.hot[take - 1] > watermark {
                v = Verdict::AboveWatermark;
            }
        }
        if v != Verdict::Eligible {
            *p.stats.kept_nodes.entry(v.label().to_string()).or_default() += 1;
            continue;
        }
        p.stats.eligible_nodes += 1;
        candidates.extend_from_slice(&c.hot[..take]);
        cand_node.insert(c.id, c.folded_to_seq);
    }
    candidates.sort_unstable();
    p.stats.candidates = candidates.len() as u64;
    let cap = policy.limits.max_events_per_run as usize;
    if candidates.len() > cap {
        p.stats.beyond_run_cap = (candidates.len() - cap) as u64;
        candidates.truncate(cap);
    }
    if candidates.is_empty() {
        return Ok(p);
    }

    // 3. e-tag references from every event that stays hot
    let run_set: HashSet<u64> = candidates.iter().copied().collect();
    let mut referenced: HashSet<[u8; 32]> = HashSet::new();
    let mut id_to_seq: HashMap<[u8; 32], u64> = HashMap::with_capacity(candidates.len());
    let mut targets_of: HashMap<u64, Vec<[u8; 32]>> = HashMap::new();
    let mut node_of: HashMap<u64, String> = HashMap::with_capacity(candidates.len());
    for g in ks.events.iter() {
        let (k, v) = g.into_inner()?;
        let seq = seq_from_key(&k);
        p.stats.hot_events_scanned += 1;
        let (_, _, json) = split_record(&v).map_err(RetentionError::Corrupt)?;
        if run_set.contains(&seq) {
            let rec = decode_record(&v).map_err(RetentionError::Corrupt)?;
            id_to_seq.insert(id_bytes(&rec.event.id), seq);
            let t: Vec<[u8; 32]> = rec.event.tags_named("e").into_iter().map(id_bytes).collect();
            if !t.is_empty() {
                targets_of.insert(seq, t);
            }
            node_of.insert(seq, rec.event.node_id().unwrap_or_default().to_string());
        } else if may_have_e_tag(json) {
            let lite: LiteEvent = serde_json::from_slice(json).map_err(|e| RetentionError::Corrupt(format!("seq {seq}: {e}")))?;
            referenced.extend(lite.e_targets());
        }
    }
    let mut kept: HashSet<u64> = HashSet::new();
    let mut work: Vec<u64> = id_to_seq.iter().filter(|(id, _)| referenced.contains(*id)).map(|(_, s)| *s).collect();
    while let Some(s) = work.pop() {
        if !kept.insert(s) {
            continue;
        }
        for t in targets_of.get(&s).into_iter().flatten() {
            if let Some(&ts) = id_to_seq.get(t) {
                if !kept.contains(&ts) {
                    work.push(ts);
                }
            }
        }
    }
    p.stats.kept_by_e_tag = kept.len() as u64;
    p.seqs = candidates.into_iter().filter(|s| !kept.contains(s)).collect();
    for s in &p.seqs {
        if let Some(n) = node_of.get(s) {
            if let Some(f) = cand_node.get(n) {
                p.nodes.insert(n.clone(), *f);
            }
        }
    }
    Ok(p)
}

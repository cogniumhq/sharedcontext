//! Where the validating log reads state from.
//!
//! `Log` keeps no events and no node state of its own. Validation, the fold and the service
//! reactions read through a [`StateSource`]: the folded state of the nodes they touch, the
//! idempotency and id indexes, the project header (policy history), the per-key open-claims count
//! and the registry versions. Two implementations:
//!
//! - [`MemState`]: everything in memory (`ProjectState` + the event vector). Unit tests, the
//!   fixture generator, `verify-fixture`, the TS-parity test and the MCP demo server use it; their
//!   outputs are byte-identical to those of the earlier all-in-memory log.
//! - `crate::store::FjallState`: the fjall keyspaces (`node_state` read through a bounded LRU,
//!   `idem`, `event_by_id`, `events`, `meta`). The store is then the only full copy of the log.
//!
//! An append does not write to the source. It folds into a [`Batch`] — an overlay holding the
//! events it accepted (the client event and the system reactions it caused), the final state of
//! every node it changed, the issues whose linked-change set grew, new registry versions and
//! skipped entries. Later appends of the same batch read through the overlay ([`View`]), so a
//! group-committed batch validates exactly as if each event had been committed alone. The holder of
//! the source then persists the batch and applies it ([`StateStore::apply`]); if persisting fails,
//! the batch is dropped and nothing in memory moved.

use crate::work::envelope::StoredEvent;
use crate::work::fold::{ancestors_by, blockers_by, claimable_for_by, ready_by, FoldState, NodeState, PolicyParams, ProjectInfo, ProjectState, Skipped};
use crate::work::policy::Policy;
use crate::signed::Registry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Deref;
use std::sync::Arc;

/// A folded node as a source hands it out: borrowed (in-memory state, the batch overlay) or shared
/// (a store's cache entry). Derefs to `NodeState`.
#[derive(Clone, Debug)]
pub enum NodeRef<'a> {
    Borrowed(&'a NodeState),
    Shared(Arc<NodeState>),
}

impl Deref for NodeRef<'_> {
    type Target = NodeState;
    fn deref(&self) -> &NodeState {
        match self {
            NodeRef::Borrowed(n) => n,
            NodeRef::Shared(n) => n,
        }
    }
}

impl NodeRef<'_> {
    pub fn into_owned(self) -> NodeState {
        match self {
            NodeRef::Borrowed(n) => n.clone(),
            NodeRef::Shared(a) => Arc::try_unwrap(a).unwrap_or_else(|a| (*a).clone()),
        }
    }
}

/// A cost-total key `(scope key, unit, window)`.
pub type CostKey = (String, String, String);

/// Set the given totals in the in-memory form `OrgState.costs`.
pub fn apply_cost_totals(costs: &BTreeMap<CostKey, i64>, org: &mut crate::work::org::OrgState) {
    for ((k, u, w), total) in costs {
        *org.costs.entry(k.clone()).or_default().entry(u.clone()).or_default().entry(w.clone()).or_default() = *total;
    }
}

/// One idempotency entry (the `idem` keyspace): the event id stored under `(pubkey, client_id)` and
/// when it was written — the `received_at` (seconds) of the event that wrote it; `None` when the
/// source cannot date it (the entry then counts as live). Module 8: entries are kept for a
/// retention window (`Log::idem_retention_s`, default 30 days).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdemEntry {
    pub id: String,
    pub written_at: Option<u64>,
}

/// What validation, the fold and the reactions read. Synchronous and
/// object-safe; core only ever holds it as `&dyn StateSource`.
///
/// Every method answers for the **committed** state (`seq ≤ head()`). Reads are infallible: a
/// source backed by I/O must latch a read error itself and refuse to persist the batch that was
/// staged while it happened (the fjall source does), so an I/O error is never taken for "absent".
pub trait StateSource {
    /// The last committed seq (0 = empty log).
    fn head(&self) -> u64;
    /// The project header (`None` before `project.created`): id, policy history (fold params).
    fn project(&self) -> Option<&ProjectInfo>;
    /// The folded state of one node.
    fn node(&self, id: &str) -> Option<NodeRef<'_>>;
    fn has_node(&self, id: &str) -> bool {
        self.node(id).is_some()
    }
    /// Change nodes whose `for[]` names `issue` (the derived `linked_changes`).
    fn changes_for(&self, issue: &str) -> BTreeSet<String>;
    /// Live claims held by `pubkey` (the registry's `open_claims` cap; derived from the nodes'
    /// claims).
    fn open_claims(&self, pubkey: &str) -> usize;
    /// Every node with a live claim, in node-id order (the lease sweeper).
    fn claimed_nodes(&self) -> Vec<String>;
    /// The event id stored under `(pubkey, client_id)` (idempotency).
    fn idem(&self, pubkey: &str, client_id: &str) -> Option<String>;
    /// The entry under `(pubkey, client_id)` with its write time (idempotency retention). The
    /// default dates it by the stored event's `received_at` (`None` when that event is not
    /// readable); a source that stores the time with the entry answers from it.
    fn idem_entry(&self, pubkey: &str, client_id: &str) -> Option<IdemEntry> {
        let id = self.idem(pubkey, client_id)?;
        let written_at = self.event_seq(&id).and_then(|s| self.event(s)).map(|e| e.received_at);
        Some(IdemEntry { id, written_at })
    }
    /// The seq of an event id.
    fn event_seq(&self, id: &str) -> Option<u64>;
    /// The stored event at `seq` (`close(node)` on a closed node returns its close's evidence).
    fn event(&self, seq: u64) -> Option<StoredEvent>;
    /// Registry versions `(first seq it applies to, registry)` in append order; the first entry is
    /// the policy's registry from seq 1.
    fn registry_versions(&self) -> &[(u64, Registry)];
    /// The cost total of `unit` under `scope_key` in `window`. The default reads the
    /// project header's `org.costs` (the in-memory form); a store that keeps totals in their own
    /// keyspace answers from it.
    fn cost_total(&self, scope_key: &str, unit: &str, window: &str) -> i64 {
        self.project().map(|p| p.org.spent(scope_key, unit, window)).unwrap_or(0)
    }
}

/// A source the log may commit to directly (`Log::append`, `sweep`, `close_now`, `restore`).
/// The fjall store does not implement it: it persists the batch first and applies it after the
/// commit returned.
pub trait StateStore: StateSource {
    fn apply(&mut self, batch: Batch);
}

/// The registry version effective at `seq` from versions in append order: the last one whose first
/// seq is `<= seq`, scanning in order and stopping at the first that starts later.
pub fn pick_registry<'r>(mut versions: impl Iterator<Item = &'r (u64, Registry)>, seq: u64) -> &'r Registry {
    let first = versions.next().expect("a registry version from seq 1");
    let mut cur = &first.1;
    if first.0 > seq {
        return cur;
    }
    for (from, reg) in versions {
        if *from <= seq {
            cur = reg;
        } else {
            break;
        }
    }
    cur
}

/// The versions [`pick_registry`] does not pick at `seq` and that come after the one it picks, in
/// append order: the walk stops at the first version that starts later, so everything from there on
/// is still to take effect.
pub fn pending_registries<'r>(versions: impl Iterator<Item = &'r (u64, Registry)>, seq: u64) -> Vec<&'r Registry> {
    let all: Vec<&'r (u64, Registry)> = versions.collect();
    let mut in_force = 0;
    for (i, (from, _)) in all.iter().enumerate().skip(1) {
        if *from <= seq {
            in_force = i;
        } else {
            break;
        }
    }
    all.into_iter().skip(in_force + 1).map(|(_, r)| r).collect()
}

// ---- the batch overlay ---------------------------------------------------------------------

/// What one or more appends produced, not yet committed to the source: the stored events in seq
/// order (client events and the reactions they caused), the final folded state of every node they
/// changed, the full linked-change set of every issue whose set grew, the seq that last changed
/// each of those, new registry versions and skipped entries.
#[derive(Clone, Debug, Default)]
pub struct Batch {
    pub events: Vec<StoredEvent>,
    pub nodes: BTreeMap<String, NodeState>,
    pub changes_for: BTreeMap<String, BTreeSet<String>>,
    /// node id → seq of the last event in this batch that changed the node (its own events, a
    /// side effect such as a parent's `children`, or its `changes_for` set).
    pub last_touch: BTreeMap<String, u64>,
    pub registries: Vec<(u64, Registry)>,
    pub skipped: Vec<Skipped>,
    /// Cost totals this batch changed: the total **after** the batch for every touched
    /// `(scope key, unit, window)`. Kept apart from the project header, so a cost never rewrites
    /// it; a source persists them where it keeps totals ([`Batch::apply_costs`] for the in-memory
    /// form).
    pub costs: BTreeMap<CostKey, i64>,
    project: Option<Option<ProjectInfo>>,
    orig_holders: HashMap<String, Option<String>>,
    /// `(pubkey, client_id)` → (event id, `received_at` of that event)
    idem: HashMap<(String, String), (String, u64)>,
    ids: HashMap<String, u64>,
}

impl Batch {
    pub fn new() -> Batch {
        Batch::default()
    }
    pub fn is_empty(&self) -> bool {
        self.events.is_empty() && self.nodes.is_empty() && self.changes_for.is_empty()
    }
    /// The project header, when this batch changed it (`project.created`, `project.policy_set`).
    pub fn project(&self) -> Option<&ProjectInfo> {
        self.project.as_ref().and_then(|p| p.as_ref())
    }
    /// Write this batch's cost totals into the in-memory form `OrgState.costs` (for sources that
    /// keep totals in the project header: `MemState`, test sources).
    pub fn apply_costs(&self, org: &mut crate::work::org::OrgState) {
        apply_cost_totals(&self.costs, org);
    }
    /// Every node id whose cached entry this batch changes (`nodes` ∪ `changes_for`).
    pub fn dirty(&self) -> BTreeSet<&str> {
        self.nodes.keys().chain(self.changes_for.keys()).map(|s| s.as_str()).collect()
    }
    /// `(node, holder before the batch, holder after)` for every changed node whose live claim
    /// changed hands (taken, released, expired, closed). Keeps a source's open-claims index exact.
    pub fn claim_moves(&self) -> Vec<(&str, Option<&str>, Option<&str>)> {
        self.nodes
            .iter()
            .filter_map(|(id, n)| {
                let before = self.orig_holders.get(id).and_then(|h| h.as_deref());
                let after = n.claim.as_ref().map(|c| c.holder.as_str());
                (before != after).then_some((id.as_str(), before, after))
            })
            .collect()
    }
    pub(crate) fn push_event(&mut self, stored: StoredEvent) {
        let ev = &stored.event;
        self.idem.insert((ev.pubkey.clone(), ev.client_id().unwrap_or("").to_string()), (ev.id.clone(), stored.received_at));
        self.ids.insert(ev.id.clone(), stored.seq);
        self.events.push(stored);
    }
}

/// The committed state plus a batch: what the next append of the batch validates against.
#[derive(Clone, Copy)]
pub struct View<'a> {
    pub base: &'a dyn StateSource,
    pub batch: &'a Batch,
}

impl<'a> View<'a> {
    pub fn new(base: &'a dyn StateSource, batch: &'a Batch) -> View<'a> {
        View { base, batch }
    }
    pub fn head(&self) -> u64 {
        self.base.head() + self.batch.events.len() as u64
    }
    pub fn project(&self) -> Option<&'a ProjectInfo> {
        match &self.batch.project {
            Some(p) => p.as_ref(),
            None => self.base.project(),
        }
    }
    pub fn project_id(&self) -> Option<&'a str> {
        self.project().map(|p| p.id.as_str())
    }
    pub fn node(&self, id: &str) -> Option<NodeRef<'a>> {
        match self.batch.nodes.get(id) {
            Some(n) => Some(NodeRef::Borrowed(n)),
            None => self.base.node(id),
        }
    }
    pub fn has_node(&self, id: &str) -> bool {
        self.batch.nodes.contains_key(id) || self.base.has_node(id)
    }
    pub fn is_terminal(&self, id: &str) -> Option<bool> {
        self.node(id).map(|n| n.is_terminal())
    }
    pub fn changes_for(&self, issue: &str) -> BTreeSet<String> {
        match self.batch.changes_for.get(issue) {
            Some(s) => s.clone(),
            None => self.base.changes_for(issue),
        }
    }
    /// Linked changes of an issue := change nodes whose `for[]` names it, sorted.
    pub fn linked_changes(&self, issue: &NodeState) -> Vec<String> {
        self.changes_for(&issue.id).into_iter().collect()
    }
    pub fn open_claims(&self, pubkey: &str) -> usize {
        let mut n = self.base.open_claims(pubkey) as i64;
        for (before, after) in self.batch.claim_moves().into_iter().map(|(_, b, a)| (b, a)) {
            if before == Some(pubkey) {
                n -= 1;
            }
            if after == Some(pubkey) {
                n += 1;
            }
        }
        n.max(0) as usize
    }
    pub fn claimed_nodes(&self) -> Vec<String> {
        let mut set: BTreeSet<String> = self.base.claimed_nodes().into_iter().collect();
        for (id, n) in &self.batch.nodes {
            if n.claim.is_some() {
                set.insert(id.clone());
            } else {
                set.remove(id);
            }
        }
        set.into_iter().collect()
    }
    pub fn idem(&self, pubkey: &str, client_id: &str) -> Option<String> {
        match self.batch.idem.get(&(pubkey.to_string(), client_id.to_string())) {
            Some((id, _)) => Some(id.clone()),
            None => self.base.idem(pubkey, client_id),
        }
    }
    pub fn idem_entry(&self, pubkey: &str, client_id: &str) -> Option<IdemEntry> {
        match self.batch.idem.get(&(pubkey.to_string(), client_id.to_string())) {
            Some((id, at)) => Some(IdemEntry { id: id.clone(), written_at: Some(*at) }),
            None => self.base.idem_entry(pubkey, client_id),
        }
    }
    pub fn event_seq(&self, id: &str) -> Option<u64> {
        self.batch.ids.get(id).copied().or_else(|| self.base.event_seq(id))
    }
    pub fn event(&self, seq: u64) -> Option<StoredEvent> {
        let base = self.base.head();
        if seq > base {
            self.batch.events.get((seq - base - 1) as usize).cloned()
        } else {
            self.base.event(seq)
        }
    }
    /// A cost total as this view sees it: the batch's total for the key, else the source's.
    pub fn cost_total(&self, scope_key: &str, unit: &str, window: &str) -> i64 {
        match self.batch.costs.get(&(scope_key.to_string(), unit.to_string(), window.to_string())) {
            Some(t) => *t,
            None => self.base.cost_total(scope_key, unit, window),
        }
    }
    /// The registry version effective at `seq` (`max(effective_from_seq, own_seq + 1)`).
    pub fn registry_at(&self, seq: u64) -> &'a Registry {
        pick_registry(self.base.registry_versions().iter().chain(self.batch.registries.iter()), seq)
    }
    /// The registry versions not yet in force at `seq`: every version appended after the one
    /// [`pick_registry`] picks, in append order, whatever its first seq. A version appended behind a
    /// later-scheduled one starts no earlier than that one under `pick_registry`'s walk, so it is
    /// pending even when its own first seq is already `<= seq` (the guard on a second active
    /// repository reads them all).
    pub fn registries_pending(&self, seq: u64) -> Vec<&'a Registry> {
        pending_registries(self.base.registry_versions().iter().chain(self.batch.registries.iter()), seq)
    }
    pub fn ancestors(&self, id: &str) -> Vec<String> {
        ancestors_by(id, |x| self.node(x).and_then(|n| n.parent.clone()))
    }
    pub fn depth(&self, id: &str) -> usize {
        self.ancestors(id).len() + 1
    }
    /// Open blockers: nodes with a live `blocks` edge here that are not done/cancelled (a blocker
    /// the state does not know counts as open: fail closed).
    pub fn open_blockers(&self, n: &NodeState) -> Vec<String> {
        blockers_by(n, false, |b| self.is_terminal(b))
    }
    /// `ready` as this view sees it (`fold::ready_by`).
    pub fn ready(&self, params: &PolicyParams, n: &NodeState) -> bool {
        ready_by(params, n, !self.open_blockers(n).is_empty())
    }
    /// `claimable(viewer)` at `now` as this view sees it (`fold::claimable_for_by`).
    pub fn claimable_for(&self, params: &PolicyParams, n: &NodeState, viewer: Option<&str>, now: u64) -> bool {
        claimable_for_by(params, n, !self.open_blockers(n).is_empty(), viewer, now)
    }
}

/// The fold's write side over a batch: a node is copied out of the source the first time the fold
/// touches it and lives in `batch.nodes` from then on.
pub(crate) struct BatchFold<'a> {
    pub base: &'a dyn StateSource,
    pub batch: &'a mut Batch,
    pub seq: u64,
}

impl BatchFold<'_> {
    fn touch(&mut self, id: &str) {
        match self.batch.last_touch.get_mut(id) {
            Some(s) => *s = self.seq,
            None => {
                self.batch.last_touch.insert(id.to_string(), self.seq);
            }
        }
    }
}

impl FoldState for BatchFold<'_> {
    fn begin_event(&mut self, _seq: u64) {}
    fn project(&self) -> Option<&ProjectInfo> {
        match &self.batch.project {
            Some(p) => p.as_ref(),
            None => self.base.project(),
        }
    }
    fn project_mut(&mut self) -> &mut Option<ProjectInfo> {
        if self.batch.project.is_none() {
            self.batch.project = Some(self.base.project().cloned());
        }
        self.batch.project.as_mut().expect("loaded above")
    }
    fn has_node(&self, id: &str) -> bool {
        self.batch.nodes.contains_key(id) || self.base.has_node(id)
    }
    fn node_mut(&mut self, id: &str) -> Option<&mut NodeState> {
        if !self.batch.nodes.contains_key(id) {
            let n = self.base.node(id)?.into_owned();
            self.batch.orig_holders.insert(id.to_string(), n.claim.as_ref().map(|c| c.holder.clone()));
            self.batch.nodes.insert(id.to_string(), n);
        }
        self.touch(id);
        self.batch.nodes.get_mut(id)
    }
    fn insert_node(&mut self, node: NodeState) {
        let id = node.id.clone();
        if !self.batch.nodes.contains_key(&id) && !self.batch.orig_holders.contains_key(&id) {
            // a fresh id has no holder; a replaced one (fold-only replay of an invalid log) keeps its own
            let orig = if self.base.has_node(&id) { self.base.node(&id).and_then(|n| n.claim.as_ref().map(|c| c.holder.clone())) } else { None };
            self.batch.orig_holders.insert(id.clone(), orig);
        }
        self.touch(&id);
        self.batch.nodes.insert(id, node);
    }
    fn add_change_for(&mut self, issue: &str, change: &str) {
        if !self.batch.changes_for.contains_key(issue) {
            let s = self.base.changes_for(issue);
            self.batch.changes_for.insert(issue.to_string(), s);
        }
        self.batch.changes_for.get_mut(issue).expect("loaded above").insert(change.to_string());
        self.touch(issue);
    }
    /// The open-claims index is derived from the nodes' claims when the batch is read or applied
    /// (`Batch::claim_moves`), so there is nothing to keep here.
    fn set_claim_holder(&mut self, _node: &str, _holder: Option<String>) {}
    fn push_skipped(&mut self, s: Skipped) {
        self.batch.skipped.push(s);
    }
    /// Totals go to the batch's cost overlay, never into the project header.
    fn add_cost(&mut self, scope_key: &str, unit: &str, window: &str, delta: i64) {
        let key = (scope_key.to_string(), unit.to_string(), window.to_string());
        let cur = match self.batch.costs.get(&key) {
            Some(t) => *t,
            None => self.base.cost_total(scope_key, unit, window),
        };
        self.batch.costs.insert(key, cur + delta);
    }
}

impl crate::work::org::CostTotals for View<'_> {
    fn cost_total(&self, scope_key: &str, unit: &str, window: &str) -> i64 {
        View::cost_total(self, scope_key, unit, window)
    }
}

// ---- the in-memory source ------------------------------------------------------------------

/// Everything in memory: the whole folded state and every event. What `Log` once held in its own
/// fields; `Log<MemState>` derefs to it, so `log.state`, `log.events` read as before.
#[derive(Clone, Debug)]
pub struct MemState {
    pub state: ProjectState,
    pub events: Vec<StoredEvent>,
    by_id: HashMap<String, u64>,
    /// `(pubkey, client_id)` → (event id, `received_at` of that event)
    idem: HashMap<(String, String), (String, u64)>,
    /// (first seq the registry applies to, registry), in append order (registry versions).
    registries: Vec<(u64, Registry)>,
    head: u64,
    keep_events: bool,
}

impl MemState {
    /// An empty log whose seq-1 registry is the policy's.
    pub fn new(policy: &Policy) -> MemState {
        MemState { state: ProjectState::default(), events: vec![], by_id: HashMap::new(), idem: HashMap::new(), registries: vec![(1, policy.registry())], head: 0, keep_events: true }
    }
    /// The folded state and registry versions only: events, ids and idempotency keys are not kept
    /// (`idem`, `event_seq`, `event` answer `None`). Feed it with `Log::restore_into` (a fold of a
    /// log you trust, e.g. a store's consistency check); validation against it would miss duplicates.
    pub fn fold_only(policy: &Policy) -> MemState {
        MemState { keep_events: false, ..MemState::new(policy) }
    }
    pub fn event_by_id(&self, id: &str) -> Option<&StoredEvent> {
        self.by_id.get(id).and_then(|s| self.events.get(*s as usize - 1))
    }
    /// Drop the `idem` entries expired at `now` under `retention_s` (the in-memory
    /// counterpart of the store's compaction). Validation already treats them as expired, so this
    /// changes no outcome: an exact resend is still found through the event index. Returns how many
    /// were dropped.
    pub fn drop_expired_idem(&mut self, retention_s: Option<u64>, now: u64) -> usize {
        let before = self.idem.len();
        self.idem.retain(|_, (_, at)| !crate::work::log::idem_expired(retention_s, Some(*at), now));
        before - self.idem.len()
    }
    /// Number of `idem` entries held.
    pub fn idem_len(&self) -> usize {
        self.idem.len()
    }
}

impl StateSource for MemState {
    fn head(&self) -> u64 {
        self.head
    }
    fn project(&self) -> Option<&ProjectInfo> {
        self.state.project.as_ref()
    }
    fn node(&self, id: &str) -> Option<NodeRef<'_>> {
        self.state.nodes.get(id).map(NodeRef::Borrowed)
    }
    fn has_node(&self, id: &str) -> bool {
        self.state.nodes.contains_key(id)
    }
    fn changes_for(&self, issue: &str) -> BTreeSet<String> {
        self.state.changes_for.get(issue).cloned().unwrap_or_default()
    }
    fn open_claims(&self, pubkey: &str) -> usize {
        self.state.open_claims.get(pubkey).map(|s| s.len()).unwrap_or(0)
    }
    fn claimed_nodes(&self) -> Vec<String> {
        self.state.nodes.values().filter(|n| n.claim.is_some()).map(|n| n.id.clone()).collect()
    }
    fn idem(&self, pubkey: &str, client_id: &str) -> Option<String> {
        self.idem.get(&(pubkey.to_string(), client_id.to_string())).map(|(id, _)| id.clone())
    }
    fn idem_entry(&self, pubkey: &str, client_id: &str) -> Option<IdemEntry> {
        self.idem.get(&(pubkey.to_string(), client_id.to_string())).map(|(id, at)| IdemEntry { id: id.clone(), written_at: Some(*at) })
    }
    fn event_seq(&self, id: &str) -> Option<u64> {
        self.by_id.get(id).copied()
    }
    fn event(&self, seq: u64) -> Option<StoredEvent> {
        if seq == 0 {
            return None;
        }
        self.events.get(seq as usize - 1).cloned()
    }
    fn registry_versions(&self) -> &[(u64, Registry)] {
        &self.registries
    }
}

impl StateStore for MemState {
    fn apply(&mut self, mut b: Batch) {
        let moves: Vec<(String, Option<String>)> = b.nodes.iter().map(|(id, n)| (id.clone(), n.claim.as_ref().map(|c| c.holder.clone()))).collect();
        let costs = std::mem::take(&mut b.costs);
        if self.keep_events {
            for (k, id) in b.idem {
                self.idem.insert(k, id);
            }
            for (id, seq) in b.ids {
                self.by_id.insert(id, seq);
            }
        }
        for ev in b.events {
            self.state.begin_event(ev.seq);
            self.state.folded_at = ev.received_at;
            self.head = ev.seq;
            if self.keep_events {
                self.events.push(ev);
            }
        }
        for (id, n) in b.nodes {
            self.state.nodes.insert(id, n);
        }
        for (issue, set) in b.changes_for {
            self.state.changes_for.insert(issue, set);
        }
        if let Some(p) = b.project {
            self.state.project = p;
        }
        // the in-memory form keeps cost totals in the header (after it was replaced, if it was)
        if let Some(pr) = self.state.project.as_mut() {
            apply_cost_totals(&costs, &mut pr.org);
        }
        self.state.skipped.extend(b.skipped);
        self.registries.extend(b.registries);
        for (id, holder) in moves {
            self.state.set_claim_holder(&id, holder);
        }
    }
}

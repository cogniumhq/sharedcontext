//! `FjallState`: the log's `StateSource` (`work`) over the store's keyspaces. With it the fjall store is the
//! only full copy of the log; the `work` log keeps no events and no node state.
//!
//! What it serves, and from where:
//!
//! | the log reads | from |
//! |---|---|
//! | `node(id)`, `changes_for(issue)` | `node_state` (`{node, changes_for}`), read through a byte-bounded LRU |
//! | `idem(pubkey, c)`, `idem_entry` | `idem` keyspace (id ‖ written_at ms; an older value without a time is dated `meta/idem_epoch`) |
//! | `event_seq(id)` | `event_by_id` keyspace |
//! | `event(seq)` | `events` keyspace |
//! | `head`, `project`, registry versions | memory, loaded from `meta/fold` + `meta/project_state` on open |
//! | `cost_total(scope, unit, window)` | `cost_totals` keyspace (never the project header) |
//! | `open_claims(key)`, `claimed_nodes` | memory (holder → nodes), loaded on open from `claim_by_node` + the claimed nodes' entries |
//!
//! Resident memory is therefore the LRU (`node_cache_bytes`), the project header and registry
//! versions, one entry per live claim, and the batch being staged — not a function of the number
//! of events.
//!
//! Writes go through `FjallState::prepare` (stage a `work` `Batch` into a fjall `WriteBatch`:
//! frames, the event indexes, one `node_state` entry and the claim indexes per changed node, one
//! `cost_totals` entry per changed total, `meta/fold`, `meta/project_state` when it changed — a
//! cost never changes it) and, only after the commit returned,
//! `FjallState::install` (head, project, open claims, LRU). A failed commit drops the prepared
//! batch: memory never runs ahead of disk.
//!
//! Reads cannot return errors through the trait. The first read error (I/O, an undecodable entry)
//! is latched; the writer checks it before committing and fails the whole batch, so an error is
//! never taken for "node absent".

use crate::store::record::*;
use crate::store::store::{Keyspaces, StoreError};
use fjall::OwnedWriteBatch;
use crate::signed::Registry;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use crate::work::envelope::StoredEvent;
use crate::work::fold::{NodeState, ProjectInfo, Skipped};
use crate::work::policy::Policy;
use crate::work::state::{Batch, IdemEntry, NodeRef, StateSource};

pub const META_FOLD: &[u8] = b"fold";
pub const META_PROJECT_STATE: &[u8] = b"project_state";

/// One `node_state` entry as the LRU holds it. `weight` = its serialized size (an estimate of
/// what it costs in memory).
pub(crate) struct CachedNode {
    pub node: Arc<NodeState>,
    pub changes_for: BTreeSet<String>,
    pub weight: usize,
}

/// A small LRU keyed by node id, bounded by the sum of entry weights.
struct NodeCache {
    map: HashMap<String, (Arc<CachedNode>, u64)>,
    order: BTreeMap<u64, String>,
    bytes: usize,
    cap: usize,
    tick: u64,
    hits: u64,
    misses: u64,
}

impl NodeCache {
    fn new(cap: usize) -> NodeCache {
        NodeCache { map: HashMap::new(), order: BTreeMap::new(), bytes: 0, cap, tick: 0, hits: 0, misses: 0 }
    }
    fn get(&mut self, id: &str) -> Option<Arc<CachedNode>> {
        self.tick += 1;
        let t = self.tick;
        match self.map.get_mut(id) {
            Some((e, at)) => {
                self.order.remove(at);
                *at = t;
                self.order.insert(t, id.to_string());
                self.hits += 1;
                Some(e.clone())
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }
    fn contains(&self, id: &str) -> bool {
        self.map.contains_key(id)
    }
    fn put(&mut self, id: String, e: Arc<CachedNode>) {
        self.tick += 1;
        let t = self.tick;
        self.bytes += e.weight;
        if let Some((old, at)) = self.map.insert(id.clone(), (e, t)) {
            self.bytes -= old.weight;
            self.order.remove(&at);
        }
        self.order.insert(t, id);
        // keep at least the entry just put, however large
        while self.bytes > self.cap && self.order.len() > 1 {
            let (_, victim) = self.order.pop_first().expect("non-empty");
            if let Some((old, _)) = self.map.remove(&victim) {
                self.bytes -= old.weight;
            }
        }
    }
    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.bytes = 0;
    }
}

/// Cache counters (for reports and tests).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub bytes: usize,
    pub cap: usize,
    pub hits: u64,
    pub misses: u64,
    /// Batches since open that rewrote `meta/project_state` (costs never do).
    pub project_writes: u64,
}

/// Where the frames of a prepared batch come from.
pub(crate) enum Frames<'a> {
    /// Live appends: frame each event with the batch's receipt time and verification flag.
    Live { received_at_ms: u64, verified: bool },
    /// Restore from shipped segments: the exact frames, by seq.
    Verbatim(&'a HashMap<u64, Vec<u8>>),
    /// Rebuild of the derived state: frames and event indexes are already on disk.
    OnDisk,
}

/// A batch written into a `WriteBatch`, waiting for its commit before it is installed.
pub(crate) struct Prepared {
    head: u64,
    fold: FoldMeta,
    entries: Vec<(String, Arc<CachedNode>)>,
    claim_moves: Vec<(String, Option<String>, Option<String>)>,
    project: Option<ProjectInfo>,
    skipped: Vec<Skipped>,
    registries: Vec<(u64, Registry)>,
    wrote_project: bool,
}

pub struct FjallState {
    pub(crate) ks: Keyspaces,
    head: u64,
    project: Option<ProjectInfo>,
    skipped: Vec<Skipped>,
    /// `[(1, configured policy's registry), …versions from project.policy_set]`.
    registries: Vec<(u64, Registry)>,
    /// holder pubkey → nodes it holds a live claim on.
    open_claims: BTreeMap<String, BTreeSet<String>>,
    fold: FoldMeta,
    cache: RefCell<NodeCache>,
    error: RefCell<Option<String>>,
    /// The date (ms) of `idem` values written without a time (32 bytes): `meta/idem_epoch`, the
    /// first open by a binary that writes the time ("treated as written at store open").
    idem_epoch_ms: u64,
    /// Batches since open that rewrote `meta/project_state`.
    project_writes: u64,
}

impl FjallState {
    /// An empty state (head 0) over `ks`; call `load` for a store whose derived state is current.
    pub(crate) fn new(ks: Keyspaces, policy: &Policy, cache_bytes: usize) -> FjallState {
        FjallState {
            ks,
            head: 0,
            project: None,
            skipped: vec![],
            registries: vec![(1, policy.registry())],
            open_claims: BTreeMap::new(),
            fold: FoldMeta::default(),
            cache: RefCell::new(NodeCache::new(cache_bytes)),
            error: RefCell::new(None),
            idem_epoch_ms: 0,
            project_writes: 0,
        }
    }

    pub(crate) fn set_idem_epoch(&mut self, ms: u64) {
        self.idem_epoch_ms = ms;
    }

    pub(crate) fn read_fold_meta(ks: &Keyspaces) -> Result<Option<FoldMeta>, StoreError> {
        Ok(ks.meta.get(META_FOLD)?.and_then(|v| FoldMeta::decode(&v)))
    }

    /// Load the project-level state from `meta` and the open-claims index from `claim_by_node`
    /// (one `node_state` read per live claim). O(meta + live claims), no event is read.
    pub(crate) fn load(&mut self) -> Result<(), StoreError> {
        let fold = Self::read_fold_meta(&self.ks)?.ok_or_else(|| StoreError::Corrupt("meta/fold missing".into()))?;
        let pm: ProjectMeta = match self.ks.meta.get(META_PROJECT_STATE)? {
            Some(v) => serde_json::from_slice(&v).map_err(|e| StoreError::Corrupt(format!("meta/project_state: {e}")))?,
            None => ProjectMeta::default(),
        };
        self.head = fold.folded_to;
        self.fold = fold;
        self.project = pm.project;
        self.skipped = pm.skipped;
        self.registries.truncate(1);
        self.registries.extend(pm.registries);
        self.open_claims.clear();
        let mut claimed = vec![];
        for g in self.ks.claim_by_node.iter() {
            let k = g.key()?;
            claimed.push(String::from_utf8_lossy(&k).to_string());
        }
        for id in claimed {
            let e = self.entry(&id).ok_or_else(|| StoreError::Corrupt(format!("claim_by_node names {id}, which has no node_state entry")))?;
            match &e.node.claim {
                Some(c) => {
                    self.open_claims.entry(c.holder.clone()).or_default().insert(id);
                }
                None => return Err(StoreError::Corrupt(format!("claim_by_node names {id}, whose folded state has no live claim"))),
            }
        }
        if let Some(e) = self.take_error() {
            return Err(StoreError::Corrupt(e));
        }
        Ok(())
    }

    /// Back to an empty fold (the rebuild streams the log into it).
    pub(crate) fn reset(&mut self) {
        self.head = 0;
        self.project = None;
        self.skipped.clear();
        self.registries.truncate(1);
        self.open_claims.clear();
        self.fold = FoldMeta::default();
        self.cache.borrow_mut().clear();
        self.error.replace(None);
    }

    pub(crate) fn fold_meta(&self) -> FoldMeta {
        self.fold
    }
    pub(crate) fn set_unverified_frames(&mut self, n: u64) {
        self.fold.unverified_frames = n;
    }
    pub fn node_count(&self) -> u64 {
        self.fold.nodes
    }
    pub fn skipped(&self) -> &[Skipped] {
        &self.skipped
    }
    pub fn open_claims_index(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.open_claims
    }
    pub fn cache_stats(&self) -> CacheStats {
        let c = self.cache.borrow();
        CacheStats { entries: c.map.len(), bytes: c.bytes, cap: c.cap, hits: c.hits, misses: c.misses, project_writes: self.project_writes }
    }

    /// The first read error since the last call (the writer fails the batch staged under it).
    pub(crate) fn take_error(&self) -> Option<String> {
        self.error.borrow_mut().take()
    }
    fn fail(&self, msg: String) {
        let mut e = self.error.borrow_mut();
        if e.is_none() {
            *e = Some(msg);
        }
    }

    /// The cache entry for `id`, reading `node_state` on a miss.
    fn entry(&self, id: &str) -> Option<Arc<CachedNode>> {
        if let Some(e) = self.cache.borrow_mut().get(id) {
            return Some(e);
        }
        match self.ks.node_state.get(id.as_bytes()) {
            Ok(Some(v)) => match serde_json::from_slice::<NodeStateEntry>(&v) {
                Ok(e) => {
                    let c = Arc::new(CachedNode { node: Arc::new(e.node), changes_for: e.changes_for, weight: v.len() });
                    self.cache.borrow_mut().put(id.to_string(), c.clone());
                    Some(c)
                }
                Err(e) => {
                    self.fail(format!("node_state {id}: {e}"));
                    None
                }
            },
            Ok(None) => None,
            Err(e) => {
                self.fail(format!("node_state {id}: {e}"));
                None
            }
        }
    }

    /// Stage a `work` batch into `wb`: frames + event indexes (unless `Frames::OnDisk`), then per
    /// changed node its `node_state` entry and claim indexes (derived from the folded claim, so they
    /// cannot disagree with the fold), then `meta/fold` and, if it changed, `meta/project_state`.
    pub(crate) fn prepare(&self, wb: &mut OwnedWriteBatch, mut batch: Batch, frames: Frames) -> Result<Prepared, StoreError> {
        let ks = &self.ks;
        let mut unverified = 0u64;
        // one write per idem key, the last event wins: a restore chunk may hold an event and a later
        // one that reused its client id after the entry expired (`idem` retention)
        let mut idem: BTreeMap<Vec<u8>, [u8; IDEM_VALUE_BYTES]> = BTreeMap::new();
        for stored in &batch.events {
            let ev = &stored.event;
            let seq = stored.seq;
            let written_at_ms = match &frames {
                Frames::Live { received_at_ms, verified } => {
                    let json = serde_json::to_vec(ev).expect("event serializes");
                    wb.insert(&ks.events, seq_key(seq), encode_record(*received_at_ms, *verified, stored.policy_version.as_deref(), &json));
                    if !*verified {
                        unverified += 1;
                    }
                    *received_at_ms
                }
                Frames::Verbatim(map) => {
                    let f = map.get(&seq).ok_or_else(|| StoreError::Corrupt(format!("restore: no frame for seq {seq}")))?;
                    let (received_at_ms, verified, _) = split_record(f).map_err(StoreError::Corrupt)?;
                    wb.insert(&ks.events, seq_key(seq), f.as_slice());
                    if !verified {
                        unverified += 1;
                    }
                    received_at_ms
                }
                Frames::OnDisk => continue,
            };
            wb.insert(&ks.event_by_id, id_bytes(&ev.id), seq_key(seq));
            if let Some(n) = ev.node_id() {
                wb.insert(&ks.events_by_node, composite_key(n, seq), []);
            }
            if let Some(p) = ev.project_id() {
                wb.insert(&ks.events_by_project, composite_key(p, seq), []);
            }
            idem.insert(idem_key(&ev.pubkey, ev.client_id().unwrap_or("")), idem_value(&ev.id, written_at_ms));
        }
        for (k, v) in idem {
            wb.insert(&ks.idem, k, v);
        }
        // cost totals in their own keyspace (the batch holds each changed total's new value)
        for ((scope, unit, window), total) in &batch.costs {
            wb.insert(&ks.cost_totals, cost_key(scope, unit, window), cost_value(*total));
        }

        let head = self.head + batch.events.len() as u64;
        let claim_moves: Vec<(String, Option<String>, Option<String>)> = batch.claim_moves().into_iter().map(|(n, b, a)| (n.to_string(), b.map(String::from), a.map(String::from))).collect();
        let dirty: Vec<String> = batch.dirty().into_iter().map(String::from).collect();
        let mut entries = Vec::with_capacity(dirty.len());
        let mut new_nodes = 0u64;
        for id in dirty {
            let existed = self.has_node(&id);
            let node: Arc<NodeState> = match batch.nodes.remove(&id) {
                Some(n) => Arc::new(n),
                None => match self.entry(&id) {
                    Some(e) => e.node.clone(),
                    None => continue, // `changes_for` naming a node that does not exist (fold-only replay of an invalid log)
                },
            };
            let changes_for = match batch.changes_for.remove(&id) {
                Some(s) => s,
                None => self.entry(&id).map(|e| e.changes_for.clone()).unwrap_or_default(),
            };
            if !existed {
                new_nodes += 1;
            }
            let new = node.claim.as_ref().map(|c| (c.lease_until * 1000, id_bytes(&c.claim_event)));
            let old = ks.claim_by_node.get(id.as_bytes())?.and_then(|v| decode_claim_by_node(&v));
            if old != new {
                if let Some((lu, _)) = old {
                    wb.remove(&ks.claims_live, claims_live_key(lu, &id));
                }
                match new {
                    Some((lu, cid)) => {
                        wb.insert(&ks.claims_live, claims_live_key(lu, &id), cid);
                        wb.insert(&ks.claim_by_node, id.as_bytes(), claim_by_node_value(lu, &cid));
                    }
                    None => wb.remove(&ks.claim_by_node, id.as_bytes()),
                }
            }
            let folded_to_seq = batch.last_touch.get(&id).copied().unwrap_or(head);
            let json = serde_json::to_vec(&NodeStateEntryRef { v: NODE_STATE_VERSION, folded_to_seq, node: &node, changes_for: &changes_for }).expect("node state serializes");
            wb.insert(&ks.node_state, id.as_bytes(), &json);
            entries.push((id, Arc::new(CachedNode { node, changes_for, weight: json.len() })));
        }

        let project = batch.project().cloned();
        let fold = FoldMeta { folded_to: head, nodes: self.fold.nodes + new_nodes, unverified_frames: self.fold.unverified_frames + unverified };
        wb.insert(&ks.meta, META_FOLD, fold.encode());
        let wrote_project = project.is_some() || !batch.skipped.is_empty() || !batch.registries.is_empty();
        if wrote_project {
            let pm = ProjectMeta {
                project: project.clone().or_else(|| self.project.clone()),
                skipped: self.skipped.iter().chain(batch.skipped.iter()).cloned().collect(),
                registries: self.registries[1..].iter().chain(batch.registries.iter()).cloned().collect(),
            };
            wb.insert(&ks.meta, META_PROJECT_STATE, serde_json::to_vec(&pm).expect("project meta serializes"));
        }
        Ok(Prepared { head, fold, entries, claim_moves, project, skipped: std::mem::take(&mut batch.skipped), registries: std::mem::take(&mut batch.registries), wrote_project })
    }

    /// Apply a prepared batch to memory after its commit returned.
    pub(crate) fn install(&mut self, p: Prepared) {
        self.head = p.head;
        self.fold = p.fold;
        if p.wrote_project {
            self.project_writes += 1;
        }
        if let Some(pr) = p.project {
            self.project = Some(pr);
        }
        self.skipped.extend(p.skipped);
        self.registries.extend(p.registries);
        for (node, before, after) in p.claim_moves {
            if let Some(b) = before {
                if let Some(set) = self.open_claims.get_mut(&b) {
                    set.remove(&node);
                    if set.is_empty() {
                        self.open_claims.remove(&b);
                    }
                }
            }
            if let Some(a) = after {
                self.open_claims.entry(a).or_default().insert(node);
            }
        }
        let mut c = self.cache.borrow_mut();
        for (id, e) in p.entries {
            c.put(id, e);
        }
    }
}

impl StateSource for FjallState {
    fn head(&self) -> u64 {
        self.head
    }
    fn project(&self) -> Option<&ProjectInfo> {
        self.project.as_ref()
    }
    fn node(&self, id: &str) -> Option<NodeRef<'_>> {
        self.entry(id).map(|e| NodeRef::Shared(e.node.clone()))
    }
    fn has_node(&self, id: &str) -> bool {
        if self.cache.borrow().contains(id) {
            return true;
        }
        match self.ks.node_state.contains_key(id.as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                self.fail(format!("node_state {id}: {e}"));
                false
            }
        }
    }
    fn changes_for(&self, issue: &str) -> BTreeSet<String> {
        self.entry(issue).map(|e| e.changes_for.clone()).unwrap_or_default()
    }
    fn open_claims(&self, pubkey: &str) -> usize {
        self.open_claims.get(pubkey).map(|s| s.len()).unwrap_or(0)
    }
    fn claimed_nodes(&self) -> Vec<String> {
        let set: BTreeSet<&String> = self.open_claims.values().flatten().collect();
        set.into_iter().cloned().collect()
    }
    fn idem(&self, pubkey: &str, client_id: &str) -> Option<String> {
        self.idem_entry(pubkey, client_id).map(|e| e.id)
    }
    fn idem_entry(&self, pubkey: &str, client_id: &str) -> Option<IdemEntry> {
        match self.ks.idem.get(idem_key(pubkey, client_id)) {
            Ok(None) => None,
            Ok(Some(v)) => match decode_idem(&v) {
                Some((id, at)) => Some(IdemEntry { id: hex::encode(id), written_at: Some(at.unwrap_or(self.idem_epoch_ms) / 1000) }),
                None => {
                    self.fail(format!("idem: undecodable value ({} bytes)", v.len()));
                    None
                }
            },
            Err(e) => {
                self.fail(format!("idem: {e}"));
                None
            }
        }
    }
    fn event_seq(&self, id: &str) -> Option<u64> {
        match self.ks.event_by_id.get(id_bytes(id)) {
            Ok(v) => v.map(|s| seq_from_key(&s)),
            Err(e) => {
                self.fail(format!("event_by_id: {e}"));
                None
            }
        }
    }
    fn event(&self, seq: u64) -> Option<StoredEvent> {
        match self.ks.get_record(seq) {
            Ok(r) => r.map(|r| r.stored(seq)),
            Err(e) => {
                self.fail(format!("events {seq}: {e}"));
                None
            }
        }
    }
    fn registry_versions(&self) -> &[(u64, Registry)] {
        &self.registries
    }
    /// One point read of `cost_totals` (absent = 0); a read error is latched like any other.
    fn cost_total(&self, scope_key: &str, unit: &str, window: &str) -> i64 {
        match self.ks.cost_totals.get(cost_key(scope_key, unit, window)) {
            Ok(None) => 0,
            Ok(Some(v)) => decode_cost_value(&v).unwrap_or_else(|| {
                self.fail(format!("cost_totals: undecodable value ({} bytes)", v.len()));
                0
            }),
            Err(e) => {
                self.fail(format!("cost_totals: {e}"));
                0
            }
        }
    }
}

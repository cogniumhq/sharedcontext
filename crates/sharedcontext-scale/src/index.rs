//! The ready index (the read model `next()` serves) and the log tailer that maintains it.
//!
//! The store has no claimable-nodes index (`next()` exists only on the in-memory log), so the
//! harness builds the one a store-backed MCP server would need, through the public API only: a
//! tailer follows `events(after_seq)`, re-reads every node an event can make (un)claimable with
//! `read(node)` (`NodeView.claimable` = ready ∧ no live claim ∧ no open blocker ∧ not a goal) and
//! ranks newly claimable nodes with `rank_key(node)` (the `next()` order: severity → goal weight →
//! transitive unblock count → age → id).
//!
//! Each entry carries a version (`NodeView.folded_to_seq`, or the seq of a claim the claim_next
//! coordinator just committed); an older view never overwrites a newer one. The same tailer also
//! derives the log-level metrics: time to first claim, sweeper lag, closes, expiries and the
//! log-level double-claim check.

use crate::metrics::Metrics;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sharedcontext::work::goals::RankKey;
use sharedcontext::store::{EventFilter, FjallStore, SharedContext};

struct Entry {
    version: u64,
    /// Some while the node is in the ready set.
    rank: Option<RankKey>,
}

/// A claim_next reservation: operational, not authority (no event); lapses at `until_ms`.
struct Resv {
    id: u64,
    until_ms: u64,
}

/// What became of the reservations (claim_next only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResvStats {
    pub made: u64,
    /// the reserver's claim was acked within the TTL
    pub converted: u64,
    /// the reserver's claim was refused within the TTL
    pub rejected: u64,
    /// the TTL passed before the reserver's claim was acked (taken over, acked late, or abandoned)
    pub lapsed: u64,
    /// lapsed, yet the reserver's claim landed afterwards
    pub lapsed_then_claimed: u64,
    /// the caller dropped the reservation on purpose (a simulated client lost between the steps)
    pub dropped: u64,
    /// still within the TTL when the run ended
    pub open_at_end: u64,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<String, Entry>,
    ready: BTreeSet<RankKey>,
    reserved: HashMap<String, Resv>,
    next_resv: u64,
    resv: ResvStats,
}

impl Inner {
    fn apply(&mut self, node: &str, version: u64, claimable: bool, rank: Option<RankKey>) -> bool {
        let Inner { entries, ready, .. } = self;
        let e = entries.entry(node.to_string()).or_insert(Entry { version: 0, rank: None });
        if version < e.version {
            return false;
        }
        e.version = version;
        let new = if claimable { rank.or_else(|| e.rank.clone()) } else { None };
        if new != e.rank {
            if let Some(old) = e.rank.take() {
                ready.remove(&old);
            }
            if let Some(r) = &new {
                ready.insert(r.clone());
            }
            e.rank = new;
        }
        true
    }

    fn unready(&mut self, node: &str) {
        let Inner { entries, ready, .. } = self;
        if let Some(e) = entries.get_mut(node) {
            if let Some(r) = e.rank.take() {
                ready.remove(&r);
            }
        }
    }
}

/// How a reserved node's claim ended.
pub enum Settle {
    Acked(u64),
    /// refused; `true` when for a node reason (the node is not claimable any more)
    Refused(bool),
}

#[derive(Default)]
pub struct ReadyIndex {
    inner: Mutex<Inner>,
}

impl ReadyIndex {
    pub fn new() -> ReadyIndex {
        ReadyIndex::default()
    }

    /// Apply a fresh view of `node`. When `claimable`, `rank` (or the rank the node already has in
    /// the ready set) places it. Ignored when older than what the index holds (equal versions
    /// apply: a blocker's close changes claimability without changing the dependent's
    /// `folded_to_seq`). Returns whether it applied.
    pub fn apply(&self, node: &str, version: u64, claimable: bool, rank: Option<RankKey>) -> bool {
        self.inner.lock().unwrap().apply(node, version, claimable, rank)
    }

    /// The node is closed: forget it.
    pub fn remove(&self, node: &str) {
        let mut g = self.inner.lock().unwrap();
        if let Some(e) = g.entries.remove(node) {
            if let Some(r) = e.rank {
                g.ready.remove(&r);
            }
        }
    }

    /// A claim on `node` was committed at `seq` (claim_next knows before the tailer does).
    pub fn mark_claimed(&self, node: &str, seq: u64) {
        self.apply(node, seq, false, None);
    }

    /// A claim on `node` was refused for a node reason: drop it from the ready set until the
    /// tailer re-reads it (the event that changed it will make it do so).
    pub fn mark_stale(&self, node: &str) {
        self.inner.lock().unwrap().unready(node);
    }

    /// claim_next step 1: reserve the best ready node that no live reservation holds, for
    /// `ttl_ms`. Atomic under the index lock, so two concurrent callers never get the same node.
    /// Returns `(node, reservation id, until_ms)`.
    pub fn reserve(&self, now_ms: u64, ttl_ms: u64) -> Option<(String, u64, u64)> {
        let mut g = self.inner.lock().unwrap();
        let Inner { ready, reserved, next_resv, resv, .. } = &mut *g;
        let mut pick = None;
        for r in ready.iter() {
            match reserved.get(&r.id) {
                Some(x) if x.until_ms > now_ms => continue,
                Some(_) => {
                    resv.lapsed += 1; // an expired reservation, taken over now
                    pick = Some(r.id.clone());
                    break;
                }
                None => {
                    pick = Some(r.id.clone());
                    break;
                }
            }
        }
        let node = pick?;
        *next_resv += 1;
        let id = *next_resv;
        let until_ms = now_ms + ttl_ms;
        reserved.insert(node.clone(), Resv { id, until_ms });
        resv.made += 1;
        Some((node, id, until_ms))
    }

    /// claim_next step 2 ended: the reservation turns into the claim (acked within the TTL),
    /// lapses (acked after it), or the claim was refused.
    pub fn settle(&self, node: &str, id: u64, outcome: Settle, ack_ms: u64) {
        let mut g = self.inner.lock().unwrap();
        let mine = g.reserved.get(node).map(|x| (x.id == id, x.until_ms));
        let in_time = match mine {
            Some((true, until)) => {
                g.reserved.remove(node);
                Some(ack_ms <= until)
            }
            _ => None, // taken over after it lapsed (already counted)
        };
        match (&outcome, in_time) {
            (Settle::Acked(_), Some(true)) => g.resv.converted += 1,
            (Settle::Acked(_), Some(false)) => {
                g.resv.lapsed += 1;
                g.resv.lapsed_then_claimed += 1;
            }
            (Settle::Acked(_), None) => g.resv.lapsed_then_claimed += 1,
            (Settle::Refused(_), Some(true)) => g.resv.rejected += 1,
            (Settle::Refused(_), Some(false)) => g.resv.lapsed += 1,
            (Settle::Refused(_), None) => {}
        }
        // in the same critical section as the reservation's removal: otherwise another caller
        // could reserve the node in between, while the index still lists it as ready
        match outcome {
            Settle::Acked(seq) => {
                g.apply(node, seq, false, None);
            }
            Settle::Refused(true) => g.unready(node),
            Settle::Refused(false) => {}
        }
    }

    /// The caller abandons a reservation without claiming (it will lapse).
    pub fn note_dropped(&self) {
        self.inner.lock().unwrap().resv.dropped += 1;
    }

    /// Final reservation counts: reservations still held count as lapsed when expired at `now_ms`,
    /// else as open.
    pub fn resv_stats(&self, now_ms: u64) -> ResvStats {
        let g = self.inner.lock().unwrap();
        let mut s = g.resv;
        for r in g.reserved.values() {
            if r.until_ms <= now_ms {
                s.lapsed += 1;
            } else {
                s.open_at_end += 1;
            }
        }
        s
    }

    pub fn is_ready(&self, node: &str) -> bool {
        self.inner.lock().unwrap().entries.get(node).map(|e| e.rank.is_some()).unwrap_or(false)
    }

    /// The first `k` ready nodes in `next()` order, skipping `exclude`.
    pub fn top(&self, k: usize, exclude: &HashSet<String>) -> Vec<String> {
        let g = self.inner.lock().unwrap();
        g.ready.iter().filter(|r| !exclude.contains(&r.id)).take(k).map(|r| r.id.clone()).collect()
    }

    pub fn ready_len(&self) -> usize {
        self.inner.lock().unwrap().ready.len()
    }

    pub fn entries_len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }
}

/// Counters the tailer derives from the log.
#[derive(Default)]
pub struct LogStats {
    /// last seq the tailer has applied
    pub applied: AtomicU64,
    pub closes: AtomicU64,
    pub claims_taken: AtomicU64,
    pub claims_expired: AtomicU64,
    /// a `claim.taken` appended while the log's own live claim on the node had not ended
    pub double_claims_log: AtomicU64,
}

pub struct Tailer {
    pub stats: Arc<LogStats>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Tailer {
    pub fn start(store: Arc<FjallStore>, index: Arc<ReadyIndex>, metrics: Arc<Metrics>) -> Tailer {
        let stats = Arc::new(LogStats::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (s, st) = (stats.clone(), stop.clone());
        let handle = std::thread::Builder::new().name("scale-tailer".into()).spawn(move || TailState::default().run(&store, &index, &metrics, &s, &st)).expect("spawn tailer");
        Tailer { stats, stop, handle: Some(handle) }
    }

    /// Wait until the tailer has applied `head` (or `timeout`), then stop it.
    pub fn finish(mut self, head: u64, timeout: Duration) -> Arc<LogStats> {
        let t = Instant::now();
        while self.stats.applied.load(Ordering::SeqCst) < head && t.elapsed() < timeout {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.stats.clone()
    }
}

impl Drop for Tailer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Default)]
struct TailState {
    /// blocker → nodes it blocks (a blocker's close can make them claimable)
    dependents: HashMap<String, Vec<String>>,
    /// nodes created unblocked whose first claim has not been seen: node → created receipt ms
    unclaimed_since: HashMap<String, u64>,
    /// the log's live claim per node (claim event id)
    live: HashMap<String, String>,
}

impl TailState {
    fn run(&mut self, store: &FjallStore, index: &ReadyIndex, metrics: &Metrics, stats: &LogStats, stop: &AtomicBool) {
        let mut after = 0u64;
        let filter = EventFilter { limit: Some(1000), ..Default::default() };
        while !stop.load(Ordering::SeqCst) {
            let page = match store.events(after, &filter) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("tailer: events({after}): {e}");
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            if page.events.is_empty() {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            }
            let mut touched: Vec<String> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            let mut touch = |n: &str, touched: &mut Vec<String>| {
                if seen.insert(n.to_string()) {
                    touched.push(n.to_string());
                }
            };
            for rec in &page.events {
                let Some(x) = rec.event_type() else { continue };
                let Some(n) = rec.node_id().map(String::from) else { continue };
                let content = || -> serde_json::Value { rec.event.get("content").and_then(|c| c.as_str()).and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default() };
                match x {
                    "node.created" => {
                        self.unclaimed_since.insert(n.clone(), rec.received_at_ms);
                        touch(&n, &mut touched);
                    }
                    "node.linked" => {
                        let c = content();
                        if c["edge"] == "blocks" {
                            if let Some(to) = c["to"].as_str() {
                                self.dependents.entry(n.clone()).or_default().push(to.to_string());
                                self.unclaimed_since.remove(to);
                                touch(to, &mut touched);
                            }
                        }
                        touch(&n, &mut touched);
                    }
                    "claim.taken" => {
                        stats.claims_taken.fetch_add(1, Ordering::Relaxed);
                        if let Some(t0) = self.unclaimed_since.remove(&n) {
                            metrics.ttfc_ms.record(rec.received_at_ms.saturating_sub(t0));
                        }
                        if self.live.insert(n.clone(), rec.id().unwrap_or("").to_string()).is_some() {
                            stats.double_claims_log.fetch_add(1, Ordering::Relaxed);
                        }
                        touch(&n, &mut touched);
                    }
                    "claim.released" => {
                        self.live.remove(&n);
                        touch(&n, &mut touched);
                    }
                    "claim.expired" => {
                        stats.claims_expired.fetch_add(1, Ordering::Relaxed);
                        let c = content();
                        if let Some(lu) = c["lease_until"].as_u64() {
                            metrics.sweeper_lag_ms.record(rec.received_at_ms.saturating_sub(lu * 1000));
                        }
                        if self.live.get(&n).map(|id| c["claim"].as_str() == Some(id.as_str())).unwrap_or(false) {
                            self.live.remove(&n);
                        }
                        touch(&n, &mut touched);
                    }
                    "node.closed" => {
                        stats.closes.fetch_add(1, Ordering::Relaxed);
                        self.live.remove(&n);
                        self.unclaimed_since.remove(&n);
                        touch(&n, &mut touched);
                        for d in self.dependents.remove(&n).unwrap_or_default() {
                            touch(&d, &mut touched);
                        }
                    }
                    _ => {}
                }
            }
            for n in touched {
                match store.read(&n) {
                    Ok(Some(v)) if v.closed => index.remove(&n),
                    Ok(Some(v)) => {
                        // rank once, when the node enters the ready set (point reads of its goals and downstream)
                        let rank = if v.claimable && !index.is_ready(&n) { store.rank_key(&n).ok().flatten() } else { None };
                        index.apply(&n, v.folded_to_seq, v.claimable, rank);
                    }
                    Ok(None) => {}
                    Err(e) => eprintln!("tailer: read({n}): {e}"),
                }
            }
            let now = crate::actors::now_ms();
            for rec in &page.events {
                metrics.index_lag_ms.record(now.saturating_sub(rec.received_at_ms));
            }
            after = page.next_after_seq;
            stats.applied.store(after, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rk(id: &str, sev: u8, seq: u64) -> RankKey {
        RankKey { severity: sev, neg_goal_weight: 0, neg_unblock_count: 0, created_seq: seq, id: id.into() }
    }

    #[test]
    fn versions_order_and_staleness() {
        let ix = ReadyIndex::new();
        assert!(ix.apply("a", 5, true, Some(rk("a", 2, 5))));
        assert!(ix.apply("b", 6, true, Some(rk("b", 1, 6))));
        assert!(ix.apply("c", 7, true, Some(rk("c", 2, 7))));
        assert_eq!(ix.top(10, &HashSet::new()), vec!["b", "a", "c"], "severity first, then age");
        ix.mark_claimed("b", 9);
        assert!(!ix.apply("b", 8, true, Some(rk("b", 1, 6))), "an older view never resurrects a newer claim");
        assert_eq!(ix.top(10, &HashSet::new()), vec!["a", "c"]);
        assert!(ix.apply("b", 9, true, Some(rk("b", 1, 6))), "an equal version applies (blocker closed)");
        let ex: HashSet<String> = ["b".to_string()].into();
        assert_eq!(ix.top(1, &ex), vec!["a"]);
        ix.mark_stale("a");
        assert_eq!(ix.ready_len(), 2);
        ix.remove("c");
        assert_eq!((ix.ready_len(), ix.entries_len()), (1, 2));
        assert!(ix.apply("b", 9, true, None), "claimable without a new rank keeps the old one");
        assert_eq!(ix.ready_len(), 1);
    }

    #[test]
    fn reservations_hand_out_distinct_nodes_and_lapse() {
        let ix = ReadyIndex::new();
        for (i, n) in ["a", "b", "c"].iter().enumerate() {
            ix.apply(n, 1, true, Some(rk(n, 2, i as u64)));
        }
        let (n1, r1, _) = ix.reserve(1000, 5000).unwrap();
        let (n2, r2, _) = ix.reserve(1000, 5000).unwrap();
        let (n3, r3, _) = ix.reserve(1001, 5000).unwrap();
        assert_eq!((n1.as_str(), n2.as_str(), n3.as_str()), ("a", "b", "c"), "best first, never the same node twice");
        assert!(ix.reserve(1002, 5000).is_none(), "everything ready is reserved");
        ix.settle(&n1, r1, Settle::Acked(10), 2000);
        assert!(!ix.is_ready("a"));
        // b's reserver vanished: after the TTL the node is handed out again
        let (n4, r4, _) = ix.reserve(7000, 5000).unwrap();
        assert_eq!(n4, "b");
        ix.settle(&n3, r3, Settle::Refused(true), 3000);
        assert!(!ix.is_ready("c"));
        ix.settle(&n2, r2, Settle::Refused(true), 7100); // the old reserver comes back late
        ix.settle(&n4, r4, Settle::Acked(11), 7200);
        let s = ix.resv_stats(8000);
        assert_eq!(s, ResvStats { made: 4, converted: 2, rejected: 1, lapsed: 1, lapsed_then_claimed: 0, dropped: 0, open_at_end: 0 });
    }
}

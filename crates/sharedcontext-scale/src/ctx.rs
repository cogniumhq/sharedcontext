//! State shared by every actor of one run, and the timed append path they all use.

use crate::actors::{now_ms, KeyRing};
use crate::config::Scenario;
use crate::index::ReadyIndex;
use crate::metrics::Metrics;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use sharedcontext::store::{Appended, FjallStore, PortError, Reject, SharedContext};

/// Which agent the harness believes holds a node, and until when (ms, conservative: from the
/// request's send time rounded down to the second, so it is never later than the store's
/// `lease_until`).
struct Holder {
    agent: usize,
    believed_until_ms: u64,
}

pub struct Ctx {
    pub cfg: Scenario,
    pub store: Arc<FjallStore>,
    pub index: Arc<ReadyIndex>,
    pub keys: Arc<KeyRing>,
    pub metrics: Arc<Metrics>,
    agent_cids: Vec<AtomicU64>,
    system_cid: AtomicU64,
    producer_cid: AtomicU64,
    holders: Mutex<HashMap<String, Holder>>,
    pub stop: AtomicBool,
    fatal: Mutex<Option<String>>,
}

/// Reject reasons that mean "the node is not claimable (any more)" — contention or a stale read.
pub fn is_node_conflict(reason: &str) -> bool {
    matches!(reason, "already_claimed" | "not_claimable" | "node_closed" | "handoff_pending" | "gate_open" | "node_not_found")
}

impl Ctx {
    pub fn new(cfg: Scenario, store: Arc<FjallStore>, index: Arc<ReadyIndex>, keys: Arc<KeyRing>, metrics: Arc<Metrics>) -> Ctx {
        let n = keys.agents.len();
        Ctx {
            cfg,
            store,
            index,
            keys,
            metrics,
            agent_cids: (0..n).map(|_| AtomicU64::new(0)).collect(),
            system_cid: AtomicU64::new(0),
            producer_cid: AtomicU64::new(0),
            holders: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
            fatal: Mutex::new(None),
        }
    }

    pub fn agent_cid(&self, agent: usize) -> String {
        format!("a{agent}-{}", self.agent_cids[agent].fetch_add(1, Ordering::Relaxed))
    }
    pub fn system_cid(&self) -> String {
        format!("sys-{}", self.system_cid.fetch_add(1, Ordering::Relaxed))
    }
    pub fn producer_cid(&self) -> String {
        format!("prod-{}", self.producer_cid.fetch_add(1, Ordering::Relaxed))
    }

    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// A store failure that ends the run (writer gone, I/O): recorded once, stops everyone.
    pub fn fail(&self, what: &str, e: &PortError) {
        let mut f = self.fatal.lock().unwrap();
        if f.is_none() {
            *f = Some(format!("{what}: {e}"));
        }
        self.stop.store(true, Ordering::SeqCst);
    }
    pub fn fatal(&self) -> Option<String> {
        self.fatal.lock().unwrap().clone()
    }

    pub(crate) fn note_acked(&self, a: &Appended) {
        if a.new {
            self.metrics.acked(a.seq, &a.id);
            for r in &a.reactions {
                if let Some(id) = r.id() {
                    self.metrics.acked(r.seq, id);
                }
            }
        } else {
            self.metrics.duplicates.inc();
        }
    }

    /// One append, timed; acked events recorded for the loss check; rejects counted under `what`.
    pub fn append(&self, what: &str, raw: &str) -> Result<Appended, PortError> {
        let t = Instant::now();
        let r = self.store.append(raw);
        self.metrics.append_us.record_dur(t.elapsed());
        match &r {
            Ok(a) => self.note_acked(a),
            Err(PortError::Reject(rj)) => self.metrics.reject(what, &rj.reason.to_string()),
            Err(e) => self.fail(what, e),
        }
        r
    }

    /// One `append_batch` (one group-commit entry), timed once per call.
    pub fn append_batch(&self, what: &str, raws: Vec<String>) -> Result<Vec<Result<Appended, Reject>>, PortError> {
        let t = Instant::now();
        let r = self.store.append_batch(raws);
        let el = t.elapsed();
        match &r {
            Ok(rs) => {
                for x in rs {
                    self.metrics.append_us.record_dur(el);
                    match x {
                        Ok(a) => self.note_acked(a),
                        Err(rj) => self.metrics.reject(what, &rj.reason.to_string()),
                    }
                }
            }
            Err(e) => {
                self.metrics.append_us.record_dur(el);
                self.fail(what, e)
            }
        }
        r
    }

    // ---- the client-side double-claim check (each agent a different item) -------------------

    /// A claim on `node` was acked to `agent` (request sent at `sent_ms`). If another agent's own
    /// lease on the node is still live by the harness's conservative bound, the store handed one
    /// node to two agents at once: count it.
    pub fn claim_acked(&self, agent: usize, node: &str, sent_ms: u64) {
        let ack = now_ms();
        let mut h = self.holders.lock().unwrap();
        if let Some(prev) = h.get(node) {
            if prev.agent != agent && prev.believed_until_ms > ack {
                self.metrics.double_claims_client.inc();
            }
        }
        h.insert(node.to_string(), Holder { agent, believed_until_ms: self.lease_bound(sent_ms) });
    }

    /// A renewal by `agent` was acked (sent at `sent_ms`).
    pub fn renew_acked(&self, agent: usize, node: &str, sent_ms: u64) {
        let until = self.lease_bound(sent_ms);
        if let Some(prev) = self.holders.lock().unwrap().get_mut(node) {
            if prev.agent == agent {
                prev.believed_until_ms = until;
            }
        }
    }

    /// `agent` no longer holds `node` (closed, released, lost, crashed).
    pub fn hold_ended(&self, agent: usize, node: &str) {
        let mut h = self.holders.lock().unwrap();
        if h.get(node).map(|p| p.agent == agent).unwrap_or(false) {
            h.remove(node);
        }
    }

    fn lease_bound(&self, sent_ms: u64) -> u64 {
        (sent_ms / 1000) * 1000 + self.cfg.lease_s * 1000
    }
}

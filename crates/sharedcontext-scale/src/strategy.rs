//! How an agent gets work: the `ClaimStrategy` trait and its two implementations.
//!
//! - [`Naive`]: what an agent does with today's API. Read the ready list (`next()` order, from the
//!   read model), pick, append `claim.taken`, and on a conflict reject try the next one.
//! - [`ClaimNextStrategy`]: core's `claim_next` shape behind the [`AtomicClaimer`] seam — an atomic
//!   reservation of the best ready, claimable node (operational, TTL, never the same node to two
//!   concurrent callers), then the claimant's own signed `claim.taken`. Neither core nor the store
//!   had it when this harness was written, so [`Reserver`] emulates it through the public API;
//!   [`StoreClaimer`] now calls core's `claim_next` and is the default.

use crate::actors::now_ms;
use crate::ctx::{is_node_conflict, Ctx};
use crate::index::Settle;
use crate::rng::Rng;
use std::collections::HashSet;
use std::sync::Arc;
use sharedcontext::store::{ClaimFilter, PortError};

/// A claim the store acked.
#[derive(Clone, Debug)]
pub struct Claimed {
    pub node: String,
    /// id of the `claim.taken` event (renewals name it in their `e` tag)
    pub claim_id: String,
    pub seq: u64,
    /// claim appends this request took (1 = no conflict)
    pub attempts: u32,
    /// when the claim was sent (wall ms): the harness's conservative lease bound starts here
    pub sent_ms: u64,
}

/// One claim attempt cycle for one agent. Blocking (store appends wait for their group commit).
pub trait ClaimStrategy: Send + Sync {
    fn name(&self) -> &'static str;
    /// `Ok(Some)` = claimed, `Ok(None)` = nothing claimable (or gave up), `Err` = the store failed.
    fn claim(&self, agent: usize, salt: u64) -> Result<Option<Claimed>, PortError>;
}

// ---- naive ----------------------------------------------------------------------------------

pub struct Naive {
    ctx: Arc<Ctx>,
}

impl Naive {
    pub fn new(ctx: Arc<Ctx>) -> Naive {
        Naive { ctx }
    }
}

impl ClaimStrategy for Naive {
    fn name(&self) -> &'static str {
        "naive"
    }

    fn claim(&self, agent: usize, salt: u64) -> Result<Option<Claimed>, PortError> {
        let c = &self.ctx;
        let mut rng = Rng::new(salt);
        let mut tried: HashSet<String> = HashSet::new();
        for attempt in 1..=c.cfg.naive_attempts {
            let cands = c.index.top(c.cfg.naive_spread, &tried);
            if cands.is_empty() {
                if attempt > 1 {
                    c.metrics.claim_gave_up.inc();
                }
                return Ok(None);
            }
            let node = cands[rng.below(cands.len() as u64) as usize].clone();
            let sent_ms = now_ms();
            let raw = c.keys.claim(agent, &c.agent_cid(agent), &node, c.cfg.lease_s);
            c.metrics.claim_attempts.inc();
            match c.append("claim", &raw) {
                Ok(a) => return Ok(Some(Claimed { node, claim_id: a.id, seq: a.seq, attempts: attempt, sent_ms })),
                Err(PortError::Reject(r)) => {
                    let reason = r.reason.to_string();
                    if is_node_conflict(&reason) {
                        c.metrics.claim_conflicts.inc();
                        tried.insert(node);
                    } else {
                        // a reason about the agent (rate limit, open-claims cap): stop this poll
                        c.metrics.claim_gave_up.inc();
                        return Ok(None);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        c.metrics.claim_gave_up.inc();
        Ok(None)
    }
}

// ---- atomic claim_next ----------------------------------------------------------------------

/// The seam for core's `claim_next` (two steps, claims stay signed by the claimant):
/// 1. the server atomically reserves the best ready, claimable node (`next()` order) for the
///    caller — operational, not authority, with a TTL; never the same node to two concurrent
///    callers;
/// 2. the caller signs `claim.taken` for that node (`sign(node)`; `None` = the caller gives up)
///    and appends it; within the TTL the reservation turns into the claim, after it it lapses.
///
/// `Ok(None)` = nothing claimable (or the caller gave up).
pub trait AtomicClaimer: Send + Sync {
    /// `drop_it` = this caller is lost between the two steps (the harness's lapse path): it
    /// reserves and never claims, so its reservation lapses.
    fn claim_next(&self, agent: usize, drop_it: bool) -> Result<Option<Claimed>, PortError>;
}

/// Core's `claim_next` ([`StoreClaimer`]) by default; `--claim-next-impl emulated` selects the
/// in-crate emulation ([`Reserver`]) that predates it, for comparison.
pub fn atomic_claimer(ctx: Arc<Ctx>) -> Arc<dyn AtomicClaimer> {
    if ctx.cfg.claim_next_impl == "emulated" {
        Arc::new(Reserver::new(ctx))
    } else {
        Arc::new(StoreClaimer::new(ctx))
    }
}

/// Core's `claim_next` (store): pick by `next()` order, the agent's own signature and the
/// append happen inside one writer critical section, so concurrent callers never get the same node.
/// The drop path calls `reserve_next` and abandons the reservation, so core's lapse path runs too.
pub struct StoreClaimer {
    ctx: Arc<Ctx>,
}

impl StoreClaimer {
    pub fn new(ctx: Arc<Ctx>) -> StoreClaimer {
        StoreClaimer { ctx }
    }
}

impl AtomicClaimer for StoreClaimer {
    fn claim_next(&self, agent: usize, drop_it: bool) -> Result<Option<Claimed>, PortError> {
        let c = &self.ctx;
        let pk = c.keys.agents[agent].pubkey().clone();
        let filter = ClaimFilter::default();
        if drop_it {
            let r = c.store.reserve_next(&pk, &filter, Some(std::time::Duration::from_millis(c.cfg.reserve_ttl_ms)))?;
            if r.is_some() {
                c.index.note_dropped();
            }
            return Ok(None);
        }
        let keys = c.keys.clone();
        let cid = c.agent_cid(agent);
        let lease_s = c.cfg.lease_s;
        let sent_ms = now_ms();
        c.metrics.claim_attempts.inc();
        let t = std::time::Instant::now();
        let r = c.store.claim_next(&pk, &filter, move |node: &str| keys.claim(agent, &cid, node, lease_s));
        c.metrics.append_us.record_dur(t.elapsed());
        match r {
            Ok(Some(cn)) => {
                c.note_acked(&cn.appended);
                Ok(Some(Claimed { node: cn.node, claim_id: cn.appended.id, seq: cn.appended.seq, attempts: 1, sent_ms }))
            }
            Ok(None) => Ok(None),
            Err(PortError::Reject(rj)) => {
                let reason = rj.reason.to_string();
                c.metrics.reject("claim", &reason);
                if is_node_conflict(&reason) {
                    c.metrics.claim_conflicts.inc();
                } else {
                    c.metrics.claim_gave_up.inc();
                }
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

pub struct ClaimNextStrategy {
    ctx: Arc<Ctx>,
    claimer: Arc<dyn AtomicClaimer>,
}

impl ClaimNextStrategy {
    pub fn new(ctx: Arc<Ctx>) -> ClaimNextStrategy {
        ClaimNextStrategy { claimer: atomic_claimer(ctx.clone()), ctx }
    }
}

impl ClaimStrategy for ClaimNextStrategy {
    fn name(&self) -> &'static str {
        "claim_next"
    }
    fn claim(&self, agent: usize, salt: u64) -> Result<Option<Claimed>, PortError> {
        let c = &self.ctx;
        // a client lost between the two steps: its reservation lapses
        let drop_it = Rng::new(salt).chance(c.cfg.reserve_drop_rate);
        self.claimer.claim_next(agent, drop_it)
    }
}

/// In-crate emulation of core's `claim_next` through the store's public API: step 1 is
/// [`ReadyIndex::reserve`](crate::index::ReadyIndex::reserve) (atomic under the index lock, TTL
/// `reserve_ttl_ms`), step 2 the agent's signed `claim.taken` through the normal append path
/// (group-committed with everything else). Core's in-process variant does both inside one writer
/// critical section; here the reservation is what keeps concurrent callers apart.
pub struct Reserver {
    ctx: Arc<Ctx>,
}

impl Reserver {
    pub fn new(ctx: Arc<Ctx>) -> Reserver {
        Reserver { ctx }
    }
}

const CLAIM_NEXT_ATTEMPTS: u32 = 3;

impl AtomicClaimer for Reserver {
    fn claim_next(&self, agent: usize, drop_it: bool) -> Result<Option<Claimed>, PortError> {
        let c = &self.ctx;
        // the agent's own key signs the claim for the node the reservation picked
        let sign = |node: &str| -> Option<String> {
            if drop_it {
                return None;
            }
            Some(c.keys.claim(agent, &c.agent_cid(agent), node, c.cfg.lease_s))
        };
        for attempt in 1..=CLAIM_NEXT_ATTEMPTS {
            let Some((node, rid, _until)) = c.index.reserve(now_ms(), c.cfg.reserve_ttl_ms) else {
                if attempt > 1 {
                    c.metrics.claim_gave_up.inc();
                }
                return Ok(None);
            };
            let sent_ms = now_ms();
            let Some(raw) = sign(&node) else {
                c.index.note_dropped();
                return Ok(None);
            };
            c.metrics.claim_attempts.inc();
            match c.append("claim", &raw) {
                Ok(a) => {
                    c.index.settle(&node, rid, Settle::Acked(a.seq), now_ms());
                    return Ok(Some(Claimed { node, claim_id: a.id, seq: a.seq, attempts: attempt, sent_ms }));
                }
                Err(PortError::Reject(r)) => {
                    let conflict = is_node_conflict(&r.reason.to_string());
                    c.index.settle(&node, rid, Settle::Refused(conflict), now_ms());
                    if conflict {
                        c.metrics.claim_conflicts.inc();
                    } else {
                        c.metrics.claim_gave_up.inc();
                        return Ok(None);
                    }
                }
                Err(e) => {
                    c.index.settle(&node, rid, Settle::Refused(false), now_ms());
                    return Err(e);
                }
            }
        }
        c.metrics.claim_gave_up.inc();
        Ok(None)
    }
}

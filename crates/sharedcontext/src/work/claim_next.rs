//! `claim_next`: an atomic server-side "give me the best ready item"
//! that hands each concurrent caller a different node.
//!
//! **Claims stay signed by the claimant.** The service never signs a `claim.taken` for an agent, so
//! `claim_next` is built from two pieces:
//!
//! 1. **Pick.** The best node that is ready and claimable for the caller now, in `next()` order
//!    (severity → goal weight → transitive unblock count → age → id, `goals::rank_key`), filtered by
//!    the caller's [`ClaimFilter`], skipping nodes another key has reserved.
//! 2. **Claim.** The caller's signed `claim.taken` for that node, validated and appended like any
//!    other event.
//!
//! In-process callers that hold their own signer (an agent-side MCP server, a load harness) do both
//! inside **one critical section** of the log's single writer ([`Log::claim_next_into`]): the pick,
//! the caller's signing closure and the append happen before any other append is validated, so two
//! callers can never be handed the same node and no reservation is needed.
//!
//! Callers whose key lives elsewhere use the two-phase form: [`Log::reserve_into`] records an
//! operational **reservation** `{node, pubkey, until_ms}` (default TTL 5 s, in memory, never in the
//! log), the caller signs `claim.taken` for the reserved node and appends it before `until_ms`. Other
//! callers' picks skip the reserved node; when any `claim.taken` on it commits, or the TTL passes,
//! the reservation is gone. A reservation is **not authority**: a `claim.taken` from another key on a
//! reserved node is validated by the log rules alone and accepted when they hold.

use crate::work::envelope::Event;
use crate::work::fold::{params_at, NodeState, PolicyParams};
use crate::work::goals::{self, NodeLookup, RankKey};
use crate::work::log::{rej, Appended, Log, Rejected};
use crate::work::org::{self, OrgState};
use crate::work::types::Payload;
use crate::work::state::{Batch, MemState, StateSource, StateStore};
use crate::work::verify::RejectReason;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

/// How long a reservation holds a node for its caller unless a claim turns it into a claim first.
pub const DEFAULT_RESERVATION_TTL_MS: u64 = 5_000;

/// Which nodes a caller wants (all fields conjunctive; empty = any).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimFilter {
    /// The node's project (one project per log today, so this only guards a misrouted caller).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Node kinds to accept (`issue`, `change`, …).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    /// Labels the node must all carry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// A goal the node must serve, directly or through an ancestor (`goals::goals_of`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    /// The intent the caller will sign (`fix` when absent, the tool's default): a `fix` pick skips
    /// an issue that waits for its linked changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
}

impl ClaimFilter {
    pub fn matches<L: NodeLookup + ?Sized>(&self, l: &L, n: &NodeState) -> bool {
        self.project.as_deref().map(|p| n.project == p).unwrap_or(true)
            && (self.kinds.is_empty() || self.kinds.iter().any(|k| k == &n.kind))
            && self.labels.iter().all(|x| n.labels.contains(x))
            && self.goal.as_deref().map(|g| goals::goals_of(l, &n.id).iter().any(|gl| gl.goal == g)).unwrap_or(true)
    }
}

/// An operational hold on a node for one key until `until_ms` (milliseconds since the epoch). Not
/// an event, not authority: only `claim_next` reads it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reservation {
    pub node: String,
    pub pubkey: String,
    pub until_ms: u64,
}

/// The live reservations of one service (in memory; a restart drops them, which only means a few
/// seconds in which two two-phase callers could race for the same node and one gets
/// `already_claimed`).
#[derive(Clone, Debug, Default)]
pub struct Reservations {
    by_node: BTreeMap<String, Reservation>,
}

impl Reservations {
    pub fn new() -> Reservations {
        Reservations::default()
    }
    pub fn len(&self) -> usize {
        self.by_node.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_node.is_empty()
    }
    pub fn get(&self, node: &str) -> Option<&Reservation> {
        self.by_node.get(node)
    }
    /// Drop every reservation whose TTL has passed.
    pub fn prune(&mut self, now_ms: u64) {
        self.by_node.retain(|_, r| r.until_ms > now_ms);
    }
    /// `node` is held for a key other than `pubkey` at `now_ms`.
    pub fn held_by_other(&self, node: &str, pubkey: &str, now_ms: u64) -> bool {
        self.by_node.get(node).map(|r| r.pubkey != pubkey && r.until_ms > now_ms).unwrap_or(false)
    }
    /// The live reservation `pubkey` holds (the first by node id), if any.
    pub fn held_by(&self, pubkey: &str, now_ms: u64) -> Option<&Reservation> {
        self.by_node.values().find(|r| r.pubkey == pubkey && r.until_ms > now_ms)
    }
    pub fn reserve(&mut self, node: &str, pubkey: &str, until_ms: u64) -> Reservation {
        let r = Reservation { node: node.to_string(), pubkey: pubkey.to_string(), until_ms };
        self.by_node.insert(node.to_string(), r.clone());
        r
    }
    /// The node was claimed (by anyone) or left the candidates: its reservation is spent.
    pub fn remove(&mut self, node: &str) -> Option<Reservation> {
        self.by_node.remove(node)
    }
}

/// What a successful `claim_next` appended: the node and the caller's `claim.taken`.
#[derive(Clone, Debug, PartialEq)]
pub struct ClaimedNext {
    pub node: String,
    pub appended: Appended,
}

/// The budget check at the pick: a node whose covering hard-stop budget is exhausted for
/// this claimant is skipped (its `claim.taken` would be refused `budget_exhausted`).
fn budget_allows(v: &crate::work::state::View, pubkey: &str, n: &NodeState, now_s: u64) -> bool {
    v.project().map(|pr| org::budget_admission(v, &pr.org, &pr.id, pubkey, n, None, now_s).is_ok()).unwrap_or(true)
}

/// The linked-change wait at the pick: a `fix` caller skips an issue whose `claim.taken{fix}`
/// would be refused `not_claimable` (`open_linked_changes`).
fn intent_allows(v: &crate::work::state::View, params: &PolicyParams, filter: &ClaimFilter, n: &NodeState) -> bool {
    filter.intent.as_deref().unwrap_or("fix") != "fix" || crate::work::reads::fix_waits_on(v, params, n).is_empty()
}

/// The signer must return a `claim.taken` on the picked node, signed by the caller's key.
fn check_signed_claim(raw: &str, pubkey: &str, node: &str) -> Result<(), Rejected> {
    let ev = Event::parse(raw).map_err(|r| rej(r, json!("claim_next: the signer did not return a NIP-01 event")))?;
    if ev.event_type() != Some("claim.taken") || ev.node_id() != Some(node) || ev.pubkey != pubkey {
        return Err(rej(
            RejectReason::InvalidValue,
            json!({"hint": "claim_next: sign a claim.taken on the picked node with the caller's key", "picked": node, "got": {"w": ev.event_type(), "n": ev.node_id(), "pubkey": ev.pubkey}}),
        ));
    }
    Ok(())
}

impl<S: StateSource> Log<S> {
    fn params_next(&self, batch: &Batch) -> PolicyParams {
        let v = self.view(batch);
        params_at(v.project(), &self.params, v.head() + 1)
    }

    /// The `candidates` that are ready and unclaimed in the view of `batch`, sorted by the `next()`
    /// key. A store computes this once per group-committed batch and hands it to every
    /// `claim_next` of the batch ([`Log::pick_ranked`] re-checks each entry against the batch).
    pub fn rank_claimable(&self, batch: &Batch, candidates: impl IntoIterator<Item = String>) -> Vec<(RankKey, String)> {
        let v = self.view(batch);
        let params = self.params_next(batch);
        let mut out: Vec<(RankKey, String)> = candidates
            .into_iter()
            .filter_map(|id| {
                let n = v.node(&id)?;
                (v.ready(&params, &n) && n.claim.is_none()).then(|| (goals::rank_key(&v, &n), id))
            })
            .collect();
        out.sort();
        out
    }

    /// The first entry of `ranked` that `pubkey` may claim now: still claimable for this viewer in
    /// the view of `batch` (a node claimed earlier in the batch is skipped; the handoff grace
    /// applies), matching `filter`, and not reserved for another key.
    #[allow(clippy::too_many_arguments)]
    pub fn pick_ranked(&self, batch: &Batch, ranked: &[(RankKey, String)], pubkey: &str, filter: &ClaimFilter, reservations: &Reservations, now_s: u64, now_ms: u64) -> Option<String> {
        let v = self.view(batch);
        let params = self.params_next(batch);
        ranked
            .iter()
            .find(|(_, id)| {
                !reservations.held_by_other(id, pubkey, now_ms)
                    && v.node(id).map(|n| v.claimable_for(&params, &n, Some(pubkey), now_s) && filter.matches(&v, &n) && intent_allows(&v, &params, filter, &n) && budget_allows(&v, pubkey, &n, now_s)).unwrap_or(false)
            })
            .map(|(_, id)| id.clone())
    }

    /// Whether `pubkey` could append a `claim.taken` at all at `received_at`: registered at the
    /// next seq, not expired, allowed to claim, a rate token left, under its open-claims cap. Checked
    /// before a caller is asked to sign, with the reject reasons `claim.taken` would get.
    pub fn claim_precheck(&self, batch: &Batch, pubkey: &str, received_at: u64) -> Result<(), Rejected> {
        let v = self.view(batch);
        let actor = v.registry_at(v.head() + 1).get(pubkey).cloned().ok_or_else(|| rej(RejectReason::UnknownActor, json!({"pubkey": pubkey})))?;
        let actor = crate::work::join_keys::capped_actor(self.policy.join_keys.enabled, v.registry_at(v.head() + 1), actor);
        if let Some(exp) = actor.expires_at {
            if received_at >= exp {
                return Err(rej(RejectReason::ActorExpired, json!({"pubkey": pubkey, "expires_at": exp})));
            }
        }
        // the role step with the org model: lifecycle, scoped rules, the sponsor cap
        let empty_org = OrgState::default();
        let org = v.project().map(|p| &p.org).unwrap_or(&empty_org);
        org::authorize(&self.policy, org, v.registry_at(v.head() + 1), pubkey, &actor, "claim.taken", &Payload::ClaimTaken(Default::default()), received_at)?;
        if !self.rate_ok(pubkey, &actor, received_at) {
            return Err(rej(RejectReason::RateLimited, json!({"events_per_min": actor.limits.events_per_min})));
        }
        let held = v.open_claims(pubkey);
        if held >= actor.limits.open_claims as usize {
            return Err(rej(RejectReason::TooManyOpenClaims, json!({"open": held, "max": actor.limits.open_claims})));
        }
        Ok(())
    }

    /// The one-call `claim_next` into `batch` (in-process callers, one writer critical section):
    /// precheck the caller, pick from `ranked`, ask `sign(node)` for the caller's signed
    /// `claim.taken` on it, validate and stage it. `Ok(None)` = nothing claimable for this caller
    /// (`sign` is not called). A reject of the signed claim is returned as is (and journaled).
    #[allow(clippy::too_many_arguments)]
    pub fn claim_next_into(
        &mut self,
        batch: &mut Batch,
        ranked: &[(RankKey, String)],
        pubkey: &str,
        filter: &ClaimFilter,
        reservations: &Reservations,
        received_at: u64,
        now_ms: u64,
        sign: impl FnOnce(&str) -> String,
    ) -> Result<Option<ClaimedNext>, Rejected> {
        self.claim_precheck(batch, pubkey, received_at)?;
        let Some(node) = self.pick_ranked(batch, ranked, pubkey, filter, reservations, received_at, now_ms) else { return Ok(None) };
        let raw = sign(&node);
        check_signed_claim(&raw, pubkey, &node)?;
        let appended = self.stage(batch, &raw, received_at)?;
        Ok(Some(ClaimedNext { node, appended }))
    }

    /// The two-phase form, step 1: reserve the best node for `pubkey` until `now_ms + ttl_ms`. A
    /// key that already holds a live reservation still claimable for it (and matching `filter`)
    /// gets that one back (a retried call does not hoard nodes). `Ok(None)` = nothing claimable.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_into(
        &self,
        batch: &Batch,
        ranked: &[(RankKey, String)],
        pubkey: &str,
        filter: &ClaimFilter,
        reservations: &mut Reservations,
        received_at: u64,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<Option<Reservation>, Rejected> {
        reservations.prune(now_ms);
        self.claim_precheck(batch, pubkey, received_at)?;
        let v = self.view(batch);
        let params = self.params_next(batch);
        if let Some(r) = reservations.held_by(pubkey, now_ms).cloned() {
            let still = v.node(&r.node).map(|n| v.claimable_for(&params, &n, Some(pubkey), received_at) && filter.matches(&v, &n) && intent_allows(&v, &params, filter, &n) && budget_allows(&v, pubkey, &n, received_at)).unwrap_or(false);
            if still {
                return Ok(Some(r));
            }
            reservations.remove(&r.node);
        }
        Ok(self.pick_ranked(batch, ranked, pubkey, filter, reservations, received_at, now_ms).map(|node| reservations.reserve(&node, pubkey, now_ms + ttl_ms)))
    }
}

/// The in-memory log: every node is a candidate (the MCP demo server, tests).
impl Log<MemState> {
    fn all_node_ids(&self) -> Vec<String> {
        self.source.state.nodes.keys().cloned().collect()
    }

    /// One-call `claim_next` at `now` (seconds): pick, `sign(node)`, append — atomic because the
    /// caller holds the log exclusively. Reservations of other keys are honoured.
    pub fn claim_next(&mut self, pubkey: &str, filter: &ClaimFilter, reservations: &Reservations, now: u64, sign: impl FnOnce(&str) -> String) -> Result<Option<ClaimedNext>, Rejected> {
        let mut b = Batch::new();
        let ranked = self.rank_claimable(&b, self.all_node_ids());
        let r = self.claim_next_into(&mut b, &ranked, pubkey, filter, reservations, now, now.saturating_mul(1000), sign);
        self.source.apply(b);
        r
    }

    /// Two-phase `claim_next`, step 1, at `now` (seconds): see [`Log::reserve_into`].
    pub fn reserve_next(&self, pubkey: &str, filter: &ClaimFilter, reservations: &mut Reservations, now: u64, ttl_ms: u64) -> Result<Option<Reservation>, Rejected> {
        let b = Batch::new();
        let ranked = self.rank_claimable(&b, self.all_node_ids());
        self.reserve_into(&b, &ranked, pubkey, filter, reservations, now, now.saturating_mul(1000), ttl_ms)
    }
}

/// `claim_next` over any committing source with an explicit candidate list (tests of other sources).
impl<S: StateStore> Log<S> {
    pub fn claim_next_among(&mut self, candidates: Vec<String>, pubkey: &str, filter: &ClaimFilter, reservations: &Reservations, now: u64, sign: impl FnOnce(&str) -> String) -> Result<Option<ClaimedNext>, Rejected> {
        let mut b = Batch::new();
        let ranked = self.rank_claimable(&b, candidates);
        let r = self.claim_next_into(&mut b, &ranked, pubkey, filter, reservations, now, now.saturating_mul(1000), sign);
        self.source.apply(b);
        r
    }
}

//! Actor registry: `pubkey → {role, label, stage, limits, owner, expires_at, repo?}` (`repo`:
//! sharedcontext/1.1), its canonical digest (`policy_ref`), and the per-key token bucket. Roles are
//! plain strings so the policy's `who` table (`crate::work::policy`) can grow without a schema
//! change.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::signed::verifier::RejectReason;

pub const ROLES: &[&str] = &["agent", "person", "steward", "system", "adapter"];
pub const STAGES: &[&str] = &["shadow", "nonprod", "prod"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Token bucket: capacity and refill per minute (clock = `received_at`).
    pub events_per_min: u32,
    /// Cap on simultaneously live claims per key, counted from the fold.
    pub open_claims: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self { events_per_min: 60, open_claims: 3 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub role: String,
    #[serde(default)]
    pub label: String,
    /// shadow · nonprod · prod
    #[serde(default = "default_stage")]
    pub stage: String,
    #[serde(default)]
    pub limits: Limits,
    /// The person or steward key this actor acts for (registry-first ownership; never a per-event tag).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// After this `received_at` the key is `ActorExpired`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// The scope of an `adapter`-role key (sharedcontext/1.1): a repo key (lower-case
    /// `host/owner/name`) or `"*"` (project-wide, an issue tracker). Absent serializes as before, so
    /// every existing registry digest (`policy_ref`) is unchanged; an absent value reads as `"*"`
    /// while the project has one active repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// The scope of an `evaluator`-role key (sharedcontext/1.2): the run stages and fingerprint
    /// schemes it may report, and optionally the node kinds. Strict, as an authority. Absent
    /// serializes as before, so every existing registry digest (`policy_ref`) is unchanged; the log
    /// admits it only with the evaluator route on, and only on an evaluator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluates: Option<Evaluates>,
    /// sharedcontext/1.3: the directory member this key belongs to (none for the system
    /// key and adapter keys). The three join keys are omitted while absent, so every existing
    /// registry digest (`policy_ref`) is unchanged; the log admits them only with the policy switch
    /// `join_keys.enabled` (`crate::work::join_keys`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    /// sharedcontext/1.3: the directory user behind `member_id` (it holds the member's keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// sharedcontext/1.3: the member id of `owner`, the sponsor; it keeps the sponsor when
    /// `owner`'s key is rotated out of the registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_member_id: Option<String>,
}

/// The role of an outside evaluator's key, admitted only when the policy file has an
/// `evaluator` section; not in [`ROLES`], which stays the 1.0 list.
pub const EVALUATOR_ROLE: &str = "evaluator";

/// What an evaluator key may report: `evidence.attached.stage` values,
/// `findings.seen.fp_scheme` values, and node kinds (absent: issue and change).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evaluates {
    pub run_stages: Vec<String>,
    pub fp_schemes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<String>>,
}

fn default_stage() -> String {
    "nonprod".to_string()
}

impl Actor {
    pub fn new(role: &str, label: &str) -> Actor {
        Actor { role: role.into(), label: label.into(), stage: default_stage(), limits: Limits::default(), owner: None, expires_at: None, repo: None, evaluates: None, member_id: None, user_id: None, owner_member_id: None }
    }
    pub fn with_limits(mut self, events_per_min: u32, open_claims: u32) -> Actor {
        self.limits = Limits { events_per_min, open_claims };
        self
    }
    pub fn with_owner(mut self, owner: &str) -> Actor {
        self.owner = Some(owner.into());
        self
    }
    pub fn expiring(mut self, at: u64) -> Actor {
        self.expires_at = Some(at);
        self
    }
    /// Make this an evaluator key with its scope.
    pub fn evaluating(mut self, run_stages: &[&str], fp_schemes: &[&str], kinds: Option<&[&str]>) -> Actor {
        self.role = EVALUATOR_ROLE.into();
        self.evaluates = Some(Evaluates { run_stages: run_stages.iter().map(|s| s.to_string()).collect(), fp_schemes: fp_schemes.iter().map(|s| s.to_string()).collect(), kinds: kinds.map(|k| k.iter().map(|s| s.to_string()).collect()) });
        self
    }
    pub fn at_stage(mut self, stage: &str) -> Actor {
        self.stage = stage.into();
        self
    }
    /// Scope an adapter key to one repository (a repo key) or project-wide (`"*"`).
    pub fn scoped_to(mut self, repo: &str) -> Actor {
        self.repo = Some(repo.into());
        self
    }
}

/// The registry as carried in a policy document or inline in `project.policy_set`: hex pubkey → actor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registry {
    pub actors: BTreeMap<String, Actor>,
}

impl Registry {
    pub fn get(&self, pubkey: &str) -> Option<&Actor> {
        self.actors.get(pubkey)
    }
    pub fn insert(&mut self, pubkey: impl Into<String>, actor: Actor) {
        self.actors.insert(pubkey.into(), actor);
    }
    pub fn remove(&mut self, pubkey: &str) {
        self.actors.remove(pubkey);
    }
    pub fn role_of(&self, pubkey: &str) -> Option<&str> {
        self.actors.get(pubkey).map(|a| a.role.as_str())
    }
    pub fn pubkeys_with_role(&self, role: &str) -> Vec<String> {
        self.actors.iter().filter(|(_, a)| a.role == role).map(|(k, _)| k.clone()).collect()
    }
    /// Canonical JSON of the registry (sorted keys, compact), the document `policy_ref` digests.
    pub fn canonical_json(&self) -> String {
        crate::signed::event::canonical_content(&serde_json::to_value(self).expect("registry serializes"))
    }
    /// `policy_ref` = `sha256:` + hex sha256 of the canonical registry document.
    pub fn policy_ref(&self) -> String {
        use sha2::{Digest, Sha256};
        format!("sha256:{}", hex::encode(Sha256::digest(self.canonical_json().as_bytes())))
    }
}

/// Per-key token bucket in event units. Capacity = `events_per_min`, refill `events_per_min / 60`
/// per second, clock = `received_at` (the log's receipt time, so a replay reproduces the decisions).
#[derive(Debug, Clone, PartialEq)]
pub struct TokenBucket {
    capacity: f64,
    refill_per_s: f64,
    tokens: f64,
    last: u64,
}

impl TokenBucket {
    pub fn new(events_per_min: u32, now: u64) -> Self {
        let c = events_per_min.max(1) as f64;
        Self { capacity: c, refill_per_s: c / 60.0, tokens: c, last: now }
    }
    fn refill(&mut self, now: u64) {
        let dt = now.saturating_sub(self.last) as f64;
        self.tokens = (self.tokens + dt * self.refill_per_s).min(self.capacity);
        self.last = now.max(self.last);
    }
    /// Would a take at `now` succeed? (no state change)
    pub fn peek(&self, now: u64) -> bool {
        let mut b = self.clone();
        b.refill(now);
        b.tokens >= 1.0
    }
    pub fn try_take(&mut self, now: u64) -> Result<(), RejectReason> {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            Err(RejectReason::RateLimited)
        }
    }
    pub fn tokens(&self) -> f64 {
        self.tokens
    }
}

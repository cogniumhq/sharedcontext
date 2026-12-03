//! The org model: people and agents, profiles, budgets, cost events, approvals and scoped
//! authority rules, as signed events folded into the project header, and the Rust policy-as-data
//! checks the log applies (Cedar is the deferred target).
//!
//! - **State** ([`OrgState`], `ProjectInfo.org`): profiles (directory facts copied from the
//!   directory — org, teams, member id — and an agent's profile proper: role, flags, trust,
//!   lifecycle, sponsor, enrolment), budget policies, scoped rules, cost totals per scope, unit and
//!   window, and budget incidents. Omitted from the snapshot while empty.
//! - **Cost totals** are folded through `FoldState::add_cost`, never by rewriting the
//!   project header: the in-memory fold keeps them in `OrgState.costs` (so the snapshot is
//!   unchanged), the batch overlay in `Batch::costs`, and a store in its own keyspace. Every read
//!   goes through [`CostTotals`].
//! - **Authority** ([`authorize`]): lifecycle (`paused` forbids `org.paused_forbids`, `retired`
//!   forbids everything), trust `review` (`org.review_forbids`), scoped rules (a `forbid` at any of
//!   the org, team, agent or member scopes wins; a `permit` grants a type beyond the role's `who`
//!   row), and the sponsor cap: an agent may never do what its sponsor may not do.
//! - **Budgets** ([`budget_admission`]): no `claim.taken` while a covering budget with
//!   `hard_stop` is exhausted in its window, unless the node holds a
//!   cleared `budget_override` approval for that budget and window.
//! - **Policy version** ([`policy_version`]): the hash every stored event records.

use crate::work::fold::{ProjectInfo, NodeState};
use crate::work::goals::{self, NodeLookup};
use crate::work::log::{rej, Rejected};
use crate::work::policy::Policy;
use crate::work::types::*;
use crate::work::verify::RejectReason;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use crate::signed::{Actor, Registry};
use std::collections::BTreeMap;

/// Format tag of the policy-version hash input. Stored identifier: hashed into every stored
/// event's `policy_version`: changing it changes every stored event's policy version.
pub const POLICY_VERSION_FORMAT: &str = "sharedcontext-policy-version/1";
/// The window key of a lifetime budget.
pub const LIFETIME: &str = "lifetime";
/// The unit under which a scope's count of unpriced cost reports is kept.
pub const UNPRICED: &str = "unpriced";

// ---- state ---------------------------------------------------------------------------------

/// How an agent entered the registry: the `actor.enrolled` event, the node whose `enrol_agent`
/// gate approved it, and the registry entry it added.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Enrolment {
    pub seq: u64,
    pub event: String,
    pub node: String,
    pub by: String,
    pub actor: Actor,
}

/// One member's profile as folded: the directory facts and, for an agent, its profile.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Profile {
    /// `person` · `agent`
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    /// sorted, distinct
    #[serde(default)]
    pub teams: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// agents only
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<Flags>,
    /// agents only: `standard` · `review`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<String>,
    /// `active` · `paused` · `retired`
    pub lifecycle: String,
    /// agents only: the human sponsor (= the registry `owner`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled: Option<Enrolment>,
    /// the event that set this version, its seq, its signer, and the version number (1, 2, …)
    pub seq: u64,
    pub event: String,
    pub by: String,
    pub version: u32,
}

impl Profile {
    pub fn is_agent(&self) -> bool {
        self.kind == "agent"
    }
    pub fn in_team(&self, team: &str) -> bool {
        self.teams.iter().any(|t| t == team)
    }
}

/// A budget policy as folded.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BudgetRec {
    pub id: String,
    pub scope: Scope,
    pub metric: String,
    pub window: String,
    pub amount: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_percent: Option<u64>,
    pub hard_stop: bool,
    /// `block` · `allow`
    pub unpriced: String,
    pub active: bool,
    pub seq: u64,
    pub event: String,
    pub by: String,
    pub version: u32,
}

/// A scoped authority rule as folded.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleRec {
    pub id: String,
    pub scope: Scope,
    /// `permit` · `forbid`
    pub effect: String,
    /// event types (sorted, distinct); `*` (forbid only) = every type
    pub actions: Vec<String>,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub seq: u64,
    pub event: String,
    pub by: String,
    pub version: u32,
}

/// A `project.budget_incident` as folded.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Incident {
    pub budget: String,
    pub scope: Scope,
    pub metric: String,
    pub window: String,
    pub spent: i64,
    pub amount: i64,
    pub cost: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unpriced: bool,
    pub seq: u64,
    pub event: String,
}

/// The org part of a project's fold. Everything here is derived from events.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct OrgState {
    /// pubkey → profile
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, Profile>,
    /// budget id → budget
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub budgets: BTreeMap<String, BudgetRec>,
    /// rule id → rule
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<String, RuleRec>,
    /// scope key (`agent:<pubkey>` · `team:<id>` · `goal:<node>` · `session:<id>` ·
    /// `project:<id>`) → unit (`billed_cents` · `tokens` · `compute_minutes` · `unpriced`, the
    /// count of unpriced reports) → window (`lifetime` · `YYYY-MM` UTC) → total
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub costs: BTreeMap<String, BTreeMap<String, BTreeMap<String, i64>>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incidents: Vec<Incident>,
    /// the seq and id of the last event that changed the org policy (profiles, budgets, rules):
    /// the key of the org part of the policy version
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_event: Option<String>,
}

impl OrgState {
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty() && self.budgets.is_empty() && self.rules.is_empty() && self.costs.is_empty() && self.incidents.is_empty() && self.policy_seq.is_none()
    }
    pub fn profile(&self, pubkey: &str) -> Option<&Profile> {
        self.profiles.get(pubkey)
    }
    /// The total of `unit` under `scope_key` in `window`.
    pub fn spent(&self, scope_key: &str, unit: &str, window: &str) -> i64 {
        self.costs.get(scope_key).and_then(|u| u.get(unit)).and_then(|w| w.get(window)).copied().unwrap_or(0)
    }
    /// Digest of the policy part (profiles, budgets, rules): the `org` part of the policy version.
    pub fn policy_digest(&self) -> String {
        let v = json!({"budgets": self.budgets, "profiles": self.profiles, "rules": self.rules});
        format!("sha256:{}", hex::encode(Sha256::digest(crate::signed::canonical_content(&v).as_bytes())))
    }
    fn touch_policy(&mut self, seq: u64, event: &str) {
        self.policy_seq = Some(seq);
        self.policy_event = Some(event.to_string());
    }
}

/// Where cost totals are read from: the folded `OrgState.costs` in memory, a store's own
/// keyspace, or a batch overlay over either (`state::View`).
pub trait CostTotals {
    /// The total of `unit` under `scope_key` in `window` (0 when none).
    fn cost_total(&self, scope_key: &str, unit: &str, window: &str) -> i64;
}

impl CostTotals for OrgState {
    fn cost_total(&self, scope_key: &str, unit: &str, window: &str) -> i64 {
        self.spent(scope_key, unit, window)
    }
}

impl CostTotals for crate::work::fold::ProjectState {
    fn cost_total(&self, scope_key: &str, unit: &str, window: &str) -> i64 {
        self.project.as_ref().map(|p| p.org.spent(scope_key, unit, window)).unwrap_or(0)
    }
}

/// What one `cost.recorded` adds: `(scope key, unit, window, delta)` for its agent, the
/// agent's teams (profile at fold time), the goal and the session it names and the project, each
/// in the `lifetime` window and the calendar month (UTC) of `received_at`; an unpriced report also
/// counts 1 under the unit `unpriced`.
pub fn cost_deltas(org: &OrgState, project_id: &str, c: &CostRecorded, received_at: u64) -> Vec<(String, String, String, i64)> {
    let amount = c.amount.unwrap_or(0);
    let month = month_utc(received_at);
    let mut out = vec![];
    for key in cost_scope_keys(org, project_id, c) {
        for (unit, add) in [(c.unit.as_str(), amount)].into_iter().chain(c.unpriced.then_some((UNPRICED, 1))) {
            out.push((key.clone(), unit.to_string(), LIFETIME.to_string(), add));
            out.push((key.clone(), unit.to_string(), month.clone(), add));
        }
    }
    out
}

/// Add one total to a nested cost map (the in-memory form `OrgState.costs`).
pub fn add_cost_total(costs: &mut BTreeMap<String, BTreeMap<String, BTreeMap<String, i64>>>, scope_key: &str, unit: &str, window: &str, delta: i64) {
    *costs.entry(scope_key.to_string()).or_default().entry(unit.to_string()).or_default().entry(window.to_string()).or_default() += delta;
}

// ---- windows and scope keys ------------------------------------------------------------------

/// `YYYY-MM` of a unix time in UTC (proleptic Gregorian; days → civil date, H. Hinnant).
pub fn month_utc(t: u64) -> String {
    let z = (t / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}")
}

/// The window key a budget with `window` reads at time `t` (the log's `received_at`).
pub fn window_key(window: &str, t: u64) -> String {
    if window == "calendar_month_utc" {
        month_utc(t)
    } else {
        LIFETIME.to_string()
    }
}

/// The cost-total key a budget scope reads. An `org` budget reads this log's project total: one
/// log sees one project of the org (an org-wide cap across projects is an LLM gateway's).
pub fn budget_scope_key(scope: &Scope, project_id: &str) -> String {
    match scope.kind.as_str() {
        "org" => format!("project:{project_id}"),
        k => format!("{k}:{}", scope.id),
    }
}

/// The scope keys a cost is totalled under: its agent, the agent's teams (profile at fold time),
/// the goal and the session it names, and the project.
pub fn cost_scope_keys(org: &OrgState, project_id: &str, c: &CostRecorded) -> Vec<String> {
    let mut keys = vec![format!("agent:{}", c.agent)];
    if let Some(p) = org.profile(&c.agent) {
        keys.extend(p.teams.iter().map(|t| format!("team:{t}")));
    }
    if let Some(g) = &c.goal {
        keys.push(format!("goal:{g}"));
    }
    if let Some(s) = &c.session {
        keys.push(format!("session:{s}"));
    }
    keys.push(format!("project:{project_id}"));
    keys
}

/// The `c` tag a `cost.recorded` must carry: `cost:` + 40 hex of sha256(`idempotency_key`), so the
/// log's (pubkey, client id) index dedupes a repeated report.
pub fn cost_client_id(idempotency_key: &str) -> String {
    format!("cost:{}", &hex::encode(Sha256::digest(idempotency_key.as_bytes()))[..40])
}

/// A deterministic client id for a service reaction: `<prefix>:` + 40 hex of sha256(`parts`).
pub fn reaction_client_id(prefix: &str, parts: &[&str]) -> String {
    format!("{prefix}:{}", &hex::encode(Sha256::digest(parts.join("|").as_bytes()))[..40])
}

/// The gate ref of a budget override for one budget and window.
pub fn override_ref(budget: &str, window: &str) -> String {
    format!("budget:{budget}:{window}")
}

/// The gate ref of an agent's enrolment approval.
pub fn enrol_ref(pubkey: &str) -> String {
    format!("agent:{pubkey}")
}

pub fn is_hex_key(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ---- fold ------------------------------------------------------------------------------------

fn sorted_distinct(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = v.iter().filter(|s| !s.is_empty()).cloned().collect();
    out.sort();
    out.dedup();
    out
}

#[allow(clippy::too_many_arguments)]
fn profile_from(kind: &str, sponsor: Option<String>, f: &ProfileFields, enrolled: Option<Enrolment>, seq: u64, event: &str, by: &str, version: u32) -> Profile {
    let agent = kind == "agent";
    Profile {
        kind: kind.to_string(),
        org: f.org.clone(),
        teams: sorted_distinct(&f.teams),
        member_id: f.member_id.clone(),
        role: f.role.clone(),
        flags: if agent { Some(f.flags.unwrap_or_default()) } else { None },
        trust: if agent { Some(f.trust.clone().unwrap_or_else(|| "standard".into())) } else { None },
        lifecycle: f.lifecycle.clone().unwrap_or_else(|| "active".into()),
        sponsor: if agent { sponsor } else { None },
        enrolled,
        seq,
        event: event.to_string(),
        by: by.to_string(),
        version,
    }
}

/// The registry entry an `actor.enrolled` adds: role `agent`, owner = the sponsor.
pub fn enrolled_actor(p: &ActorEnrolled) -> Actor {
    Actor {
        role: "agent".into(),
        label: p.label.clone(),
        stage: p.stage.clone().unwrap_or_else(|| Actor::new("agent", "").stage),
        limits: p.limits.clone().unwrap_or_default(),
        owner: Some(p.sponsor.clone()),
        expires_at: p.expires_at,
        repo: None,
        evaluates: None,
        member_id: None,
        user_id: None,
        owner_member_id: None,
    }
}

/// Fold one org event into the project header (called by `fold::apply`). `node` is the event's
/// `n` tag (the enrolment's request node). Returns false for payloads that are not org events.
pub fn fold_org(pr: &mut ProjectInfo, payload: &Payload, seq: u64, received_at: u64, event: &str, by: &str, node: Option<&str>) -> bool {
    let project_id = pr.id.clone();
    let org = &mut pr.org;
    match payload {
        Payload::ActorEnrolled(p) => {
            let enrolment = Enrolment { seq, event: event.to_string(), node: node.unwrap_or("").to_string(), by: by.to_string(), actor: enrolled_actor(p) };
            let version = org.profiles.get(&p.pubkey).map(|x| x.version + 1).unwrap_or(1);
            let f = p.profile.clone().unwrap_or_default();
            org.profiles.insert(p.pubkey.clone(), profile_from("agent", Some(p.sponsor.clone()), &f, Some(enrolment), seq, event, by, version));
            org.touch_policy(seq, event);
        }
        Payload::ProfileSet(p) => {
            let prev = org.profiles.get(&p.pubkey);
            let version = prev.map(|x| x.version + 1).unwrap_or(1);
            let enrolled = prev.and_then(|x| x.enrolled.clone());
            org.profiles.insert(p.pubkey.clone(), profile_from(&p.kind, p.sponsor.clone(), &p.fields, enrolled, seq, event, by, version));
            org.touch_policy(seq, event);
        }
        Payload::BudgetSet(p) => {
            let version = org.budgets.get(&p.id).map(|x| x.version + 1).unwrap_or(1);
            org.budgets.insert(
                p.id.clone(),
                BudgetRec {
                    id: p.id.clone(),
                    scope: p.scope.clone(),
                    metric: p.metric.clone(),
                    window: p.window.clone(),
                    amount: p.amount.unwrap_or(0),
                    warn_percent: p.warn_percent.filter(|w| *w > 0),
                    hard_stop: p.hard_stop,
                    unpriced: p.unpriced.clone().unwrap_or_else(|| "block".into()),
                    active: p.active.unwrap_or(true),
                    seq,
                    event: event.to_string(),
                    by: by.to_string(),
                    version,
                },
            );
            org.touch_policy(seq, event);
        }
        Payload::RuleSet(p) => {
            let version = org.rules.get(&p.id).map(|x| x.version + 1).unwrap_or(1);
            org.rules.insert(
                p.id.clone(),
                RuleRec { id: p.id.clone(), scope: p.scope.clone(), effect: p.effect.clone(), actions: sorted_distinct(&p.actions), active: p.active.unwrap_or(true), reason: p.reason.clone(), seq, event: event.to_string(), by: by.to_string(), version },
            );
            org.touch_policy(seq, event);
        }
        Payload::BudgetIncident(p) => {
            org.incidents.push(Incident { budget: p.budget.clone(), scope: p.scope.clone(), metric: p.metric.clone(), window: p.window.clone(), spent: p.spent, amount: p.amount, cost: p.cost.clone(), node: p.node.clone(), unpriced: p.unpriced, seq, event: event.to_string() });
        }
        // costs are not folded into the header; `fold::apply` adds `cost_deltas` through
        // `FoldState::add_cost` (this arm keeps a direct caller on the in-memory form working)
        Payload::CostRecorded(c) => {
            for (k, u, w, d) in cost_deltas(org, &project_id, c, received_at) {
                add_cost_total(&mut org.costs, &k, &u, &w, d);
            }
        }
        _ => return false,
    }
    true
}

// ---- authority -------------------------------------------------------------------------------

/// Whether `rule` covers principal `pubkey` (registry role `role`, profile `profile`).
fn rule_covers(rule: &RuleRec, pubkey: &str, role: &str, profile: Option<&Profile>) -> bool {
    match rule.scope.kind.as_str() {
        "org" => true,
        "team" => profile.map(|p| p.in_team(&rule.scope.id)).unwrap_or(false),
        "agent" => role == "agent" && pubkey == rule.scope.id,
        "member" => pubkey == rule.scope.id,
        _ => false,
    }
}

/// The active rules covering a principal for event type `x`: `(forbids, permits)` rule ids.
/// Rules never apply to the `system` key (its powers are the `who` table's) nor to
/// `project.rule_set` itself (a rule cannot lock out its own repeal).
pub fn rules_for(org: &OrgState, pubkey: &str, role: &str, profile: Option<&Profile>, x: &str) -> (Vec<String>, Vec<String>) {
    let (mut forbid, mut permit) = (vec![], vec![]);
    if role == "system" || x == "project.rule_set" {
        return (forbid, permit);
    }
    for r in org.rules.values().filter(|r| r.active && rule_covers(r, pubkey, role, profile)) {
        let names = r.actions.iter().any(|a| a == x);
        match r.effect.as_str() {
            "forbid" if names || r.actions.iter().any(|a| a == "*") => forbid.push(r.id.clone()),
            // permits never cover an outside evaluator's key; forbids do
            "permit" if names && role != crate::signed::EVALUATOR_ROLE => permit.push(r.id.clone()),
            _ => {}
        }
    }
    (forbid, permit)
}

/// `type` or `type:qualifier` entries (`node.closed:override`) naming `x` with qualifier `q`.
fn listed(list: &[String], x: &str, q: Option<&str>) -> bool {
    list.iter().any(|e| match e.split_once(':') {
        Some((t, s)) => t == x && q == Some(s),
        None => e == x,
    })
}

/// Lifecycle of one principal: `retired` forbids everything, `paused` the `org.paused_forbids`.
fn lifecycle_allows(policy: &Policy, profile: Option<&Profile>, x: &str) -> Result<(), &'static str> {
    match profile.map(|p| p.lifecycle.as_str()) {
        Some("retired") => Err("retired"),
        Some("paused") if listed(&policy.org.paused_forbids, x, None) => Err("paused"),
        // with `org.directory_rules`: a paused person or steward may only wind down
        Some("paused") if policy.org.directory_rules && profile.is_some_and(|p| !p.is_agent()) && person_paused_forbids(policy, x) => Err("paused"),
        _ => Ok(()),
    }
}

/// What a paused person may still sign when the policy names no list.
pub const PERSON_WIND_DOWN: &[&str] = &["claim.released", "note.added"];

/// Whether a paused person may not sign `x`: the policy's `org.paused_forbids_person`, or
/// everything but [`PERSON_WIND_DOWN`].
fn person_paused_forbids(policy: &Policy, x: &str) -> bool {
    match &policy.org.paused_forbids_person {
        Some(list) => listed(list, x, None),
        None => !PERSON_WIND_DOWN.contains(&x),
    }
}

/// The usable stewards of `registry` at `at`: steward keys not past their
/// `expires_at` that the org model lets sign `project.policy_set` (`principal_may`: the profile's
/// lifecycle, a scoped forbid, the `who` row), under `org` (the profiles and rules as they stand).
pub fn usable_stewards(policy: &Policy, org: &OrgState, registry: &Registry, at: u64) -> Vec<String> {
    registry
        .actors
        .iter()
        .filter(|(_, a)| a.role == "steward" && a.expires_at.is_none_or(|e| at < e))
        .filter(|(pk, a)| principal_may(policy, org, pk, &a.role, "project.policy_set", None).is_ok())
        .map(|(pk, _)| pk.clone())
        .collect()
}

/// The close mode of a `node.closed` payload (the qualifier of `node.closed:<mode>` entries).
pub fn close_mode(p: &Payload) -> Option<&'static str> {
    match p {
        Payload::NodeClosed(c) if c.evidence.is_some() => Some("evidence"),
        Payload::NodeClosed(c) if c.override_.is_some() => Some("override"),
        Payload::NodeClosed(c) if c.unverified.is_some() => Some("unverified"),
        Payload::NodeClosed(c) if c.cancel.is_some() => Some("cancel"),
        Payload::NodeClosed(_) => Some("decision"),
        _ => None,
    }
}

/// The qualifier of a payload for `type:<qualifier>` entries and the role step: a close mode, or
/// `wait_ended` for a `gate.cleared` with that reason.
pub fn qualifier(p: &Payload) -> Option<&'static str> {
    match p {
        Payload::GateCleared(g) if g.reason.as_deref() == Some(WAIT_ENDED) => Some(WAIT_ENDED),
        _ => close_mode(p),
    }
}

/// The general authority to sign `x`: the `who` row of the role, or a scoped permit for a
/// grantable type. A signer without it may still sign `gate.cleared{reason: wait_ended}` under the
/// claimant's narrow rule (`claimant_clear`), which the log checks at the kind step.
pub fn may_sign_generally(policy: &Policy, org: &OrgState, pubkey: &str, role: &str, x: &str) -> bool {
    if policy.may_sign(x, role) {
        return true;
    }
    let (_, permit) = rules_for(org, pubkey, role, org.profile(pubkey), x);
    !permit.is_empty() && policy.grantable(x)
}

/// A role that may hold a claim (`who["claim.taken"]`) passes the role step for
/// `gate.cleared{reason: wait_ended}`; the kind step then requires the live claimant and a `job:`
/// gate it opened.
fn claimant_clear(policy: &Policy, role: &str, x: &str, qualifier: Option<&str>) -> bool {
    x == "gate.cleared" && qualifier == Some(WAIT_ENDED) && policy.may_sign("claim.taken", role)
}

/// What one principal may sign, from its role, profile and the scoped rules: `Ok(())`, or the
/// reject reason with its detail. No sponsor cap here (see [`authorize`]).
fn principal_may(policy: &Policy, org: &OrgState, pubkey: &str, role: &str, x: &str, qualifier: Option<&str>) -> Result<(), (RejectReason, serde_json::Value)> {
    let profile = org.profile(pubkey);
    if role != "system" {
        if let Err(state) = lifecycle_allows(policy, profile, x) {
            return Err((RejectReason::ActorInactive, json!({"pubkey": pubkey, "lifecycle": state, "type": x, "hint": "a steward sets the profile active (and a new sponsor for an agent)"})));
        }
        if profile.map(|p| p.is_agent() && p.trust.as_deref() == Some("review")).unwrap_or(false) && listed(&policy.org.review_forbids, x, qualifier) {
            return Err((RejectReason::PolicyForbids, json!({"pubkey": pubkey, "trust": "review", "type": x, "mode": qualifier, "rule": "org.review_forbids"})));
        }
    }
    let (forbid, permit) = rules_for(org, pubkey, role, profile, x);
    if !forbid.is_empty() {
        return Err((RejectReason::PolicyForbids, json!({"pubkey": pubkey, "type": x, "forbidden_by": forbid, "hint": "a forbid at any scope wins"})));
    }
    if !(policy.may_sign(x, role) || (!permit.is_empty() && policy.grantable(x)) || claimant_clear(policy, role, x, qualifier)) {
        return Err((RejectReason::RoleNotAllowed, json!({"type": x, "role": role})));
    }
    Ok(())
}

/// The role step with the org model: the signer's own authority, then — for an agent — its
/// sponsor's (authority = own grant ∩ sponsor's). Returns the sponsor's role for an agent
/// (the field-ownership and transition-row checks apply it too).
#[allow(clippy::too_many_arguments)]
pub fn authorize(policy: &Policy, org: &OrgState, registry: &Registry, pubkey: &str, actor: &Actor, x: &str, payload: &Payload, received_at: u64) -> Result<Option<String>, Rejected> {
    let q = qualifier(payload);
    principal_may(policy, org, pubkey, &actor.role, x, q).map_err(|(r, d)| rej(r, d))?;
    if actor.role != "agent" {
        return Ok(None);
    }
    let deny = |why: &str, detail: serde_json::Value| rej(RejectReason::SponsorNotAllowed, json!({"agent": pubkey, "sponsor": actor.owner, "why": why, "detail": detail, "hint": "an agent may not do what its sponsor may not do"}));
    // sharedcontext/1.3 (JK-b3 in `join_keys`), with `join_keys.enabled`: when `owner`'s key is
    // gone (a rotation), the sponsor is `owner`'s member through `owner_member_id`: every person
    // or steward key of that member in force, the agent capped by each of them (the narrowest
    // role and expiry)
    // The member path is also taken when `owner` is absent (not only gone): `check_registry` ties
    // `owner_member_id` to `owner`'s member, so an entry with no `owner` and an `owner_member_id`
    // can only name the member whose keys sponsor it (JK-b2); the stage, limits and expiry cap is
    // `join_keys::capped_actor`, applied where the log reads the agent's own entry
    if policy.join_keys.enabled && actor.owner.as_deref().is_none_or(|o| registry.get(o).is_none()) && actor.owner_member_id.is_some() {
        let s = crate::work::join_keys::sponsor_of(registry, actor).map_err(|why| deny(why, json!({"owner_member_id": actor.owner_member_id})))?;
        if let Some(exp) = s.expires_at {
            if received_at >= exp {
                return Err(deny("sponsor_expired", json!({"expires_at": exp})));
            }
        }
        for k in &s.keys {
            let role = registry.get(k).map(|a| a.role.clone()).unwrap_or_default();
            principal_may(policy, org, k, &role, x, q).map_err(|(r, d)| deny("sponsor_may_not", json!({"sponsor_key": k, "reason": r.name(), "detail": d})))?;
        }
        return Ok(Some(s.role));
    }
    let sponsor = actor.owner.as_deref().ok_or_else(|| deny("no_sponsor", json!("every agent has exactly one human sponsor (the registry owner)")))?;
    let s = registry.get(sponsor).ok_or_else(|| deny("sponsor_unregistered", serde_json::Value::Null))?;
    if !matches!(s.role.as_str(), "person" | "steward") {
        return Err(deny("sponsor_not_human", json!({"role": s.role})));
    }
    if let Some(exp) = s.expires_at {
        if received_at >= exp {
            return Err(deny("sponsor_expired", json!({"expires_at": exp})));
        }
    }
    principal_may(policy, org, sponsor, &s.role, x, q).map_err(|(r, d)| deny("sponsor_may_not", json!({"reason": r.name(), "detail": d})))?;
    Ok(Some(s.role.clone()))
}

// ---- budgets ---------------------------------------------------------------------------------

/// Whether budget `b` covers a claim by `claimant` (profile `profile`) on `node` with `session`.
fn budget_covers_claim<L: NodeLookup + ?Sized>(l: &L, b: &BudgetRec, project_id: &str, claimant: &str, profile: Option<&Profile>, node: &NodeState, session: Option<&str>) -> bool {
    match b.scope.kind.as_str() {
        "org" => true,
        "project" => b.scope.id == project_id,
        "agent" => b.scope.id == claimant,
        "team" => profile.map(|p| p.in_team(&b.scope.id)).unwrap_or(false),
        "session" => session == Some(b.scope.id.as_str()),
        "goal" => goals::goals_of(l, &node.id).iter().any(|g| g.goal == b.scope.id),
        _ => false,
    }
}

/// `(spent, unpriced reports)` of budget `b` in its window at `t`.
pub fn budget_spent<C: CostTotals + ?Sized>(costs: &C, b: &BudgetRec, project_id: &str, t: u64) -> (i64, i64) {
    let key = budget_scope_key(&b.scope, project_id);
    let w = window_key(&b.window, t);
    (costs.cost_total(&key, &b.metric, &w), costs.cost_total(&key, UNPRICED, &w))
}

/// Whether `b` is exhausted at `t`: spent ≥ amount, or (billed cents, `unpriced: block`) any
/// unpriced usage in the window.
pub fn budget_exhausted<C: CostTotals + ?Sized>(costs: &C, b: &BudgetRec, project_id: &str, t: u64) -> bool {
    let (spent, unpriced) = budget_spent(costs, b, project_id, t);
    spent >= b.amount || (b.metric == "billed_cents" && b.unpriced == "block" && unpriced > 0)
}

/// Claim admission: refused while a covering budget with `hard_stop`
/// is exhausted in its window at `t` (`received_at`), unless `node` holds a cleared
/// `budget_override` approval for that budget and window.
#[allow(clippy::too_many_arguments)]
pub fn budget_admission<L: NodeLookup + CostTotals + ?Sized>(l: &L, org: &OrgState, project_id: &str, claimant: &str, node: &NodeState, session: Option<&str>, t: u64) -> Result<(), Rejected> {
    let profile = org.profile(claimant);
    for b in org.budgets.values().filter(|b| b.active && b.hard_stop) {
        if !budget_covers_claim(l, b, project_id, claimant, profile, node, session) || !budget_exhausted(l, b, project_id, t) {
            continue;
        }
        let w = window_key(&b.window, t);
        let oref = override_ref(&b.id, &w);
        if node.gate_history.iter().any(|g| g.kind == "budget_override" && g.ref_ == oref && g.cleared_seq.is_some()) {
            continue;
        }
        let (spent, unpriced) = budget_spent(l, b, project_id, t);
        return Err(rej(
            RejectReason::BudgetExhausted,
            json!({"budget": b.id, "scope": b.scope, "metric": b.metric, "window": w, "spent": spent, "amount": b.amount, "unpriced": unpriced, "override_ref": oref, "hint": "a budget_override approval on this node, a raised budget, or the next window"}),
        ));
    }
    Ok(())
}

/// The tightest covering budget for a job of `agent` on `node` in `metric` at `t` (the job's
/// `budget` comes from the tightest covering policy): `(budget id, remaining)`, remaining
/// floored at 0. Hard and soft budgets alike; `None` when no active budget covers.
#[allow(clippy::too_many_arguments)]
pub fn tightest_budget<L: NodeLookup + CostTotals + ?Sized>(l: &L, org: &OrgState, project_id: &str, agent: &str, node: &NodeState, session: Option<&str>, metric: &str, t: u64) -> Option<(String, i64)> {
    let profile = org.profile(agent);
    org.budgets
        .values()
        .filter(|b| b.active && b.metric == metric && budget_covers_claim(l, b, project_id, agent, profile, node, session))
        .map(|b| (b.id.clone(), (b.amount - budget_spent(l, b, project_id, t).0).max(0)))
        .min_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)))
}

/// What one cost did to the budgets it counts toward, after it was folded: `(budget, window,
/// before, after)` for every active budget whose scope and metric the cost counts toward, plus
/// `(budget, window, unpriced reports before, after)` for billed-cents budgets that block
/// unpriced usage when the cost is unpriced.
pub struct Crossing<'a> {
    pub budget: &'a BudgetRec,
    pub window: String,
    pub before: i64,
    pub after: i64,
    pub unpriced: bool,
}

pub fn crossings<'a, C: CostTotals + ?Sized>(org: &'a OrgState, costs: &C, project_id: &str, c: &CostRecorded, t: u64) -> Vec<Crossing<'a>> {
    let keys = cost_scope_keys(org, project_id, c);
    let amount = c.amount.unwrap_or(0);
    let mut out = vec![];
    for b in org.budgets.values().filter(|b| b.active) {
        let key = budget_scope_key(&b.scope, project_id);
        if !keys.contains(&key) {
            continue;
        }
        let w = window_key(&b.window, t);
        if b.metric == c.unit {
            let after = costs.cost_total(&key, &b.metric, &w);
            out.push(Crossing { budget: b, window: w.clone(), before: after - amount, after, unpriced: false });
        }
        if c.unpriced && b.metric == "billed_cents" && b.unpriced == "block" {
            let after = costs.cost_total(&key, UNPRICED, &w);
            out.push(Crossing { budget: b, window: w, before: after - 1, after, unpriced: true });
        }
    }
    out
}

// ---- policy version --------------------------------------------------------------------------

/// The hash of the policy version an event at `seq` is checked against: sha256 over the canonical
/// JSON `{doc, format, org, sets}` where `doc` is the policy document's digest (who table,
/// transitions, close rules, field ownership, the seq-1 registry, quorums), `sets` the
/// `policy_ref`s of the `project.created` / `project.policy_set` records in force at `seq` (the
/// registry and fold-param versions, in order), and `org` the digest of the org policy (profiles
/// incl. enrolments and sponsors, budgets, rules) folded before `seq` (`none` while there is none).
pub fn policy_version(doc_digest: &str, project: Option<&ProjectInfo>, seq: u64, org_digest: &str) -> String {
    let sets: Vec<&str> = project.map(|p| p.policy_history.iter().filter(|r| r.effective_seq <= seq).map(|r| r.policy_ref.as_str()).collect()).unwrap_or_default();
    let v = json!({"doc": doc_digest, "format": POLICY_VERSION_FORMAT, "org": org_digest, "sets": sets});
    format!("sha256:{}", hex::encode(Sha256::digest(crate::signed::canonical_content(&v).as_bytes())))
}

/// The `org` part of the policy version for a project header (`none` without org policy).
pub fn org_digest(project: Option<&ProjectInfo>) -> String {
    match project.map(|p| &p.org) {
        Some(o) if o.policy_seq.is_some() => o.policy_digest(),
        _ => "none".to_string(),
    }
}

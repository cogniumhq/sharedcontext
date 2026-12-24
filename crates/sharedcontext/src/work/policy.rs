//! Policy as data: the transition table, close rules, lease params, gates and external-system
//! rules, who-may-sign, field ownership and the initial actor registry. Loaded from JSON. The
//! subset the fold needs is `PolicyParams` (`fold.rs`), which `project.policy_set{params}` may
//! override from a seq on.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use crate::signed::{Actor, Registry};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TransitionRow {
    pub id: String,
    /// node kind or `*`
    pub kind: String,
    pub from: String,
    pub to: String,
    pub roles: Vec<String>,
    /// when true and a claim is live, only the claimant may sign; without a claim the row is unusable
    #[serde(default)]
    pub claimant_only: bool,
    /// goal rows: a signer whose role is not in `goals.manage_roles` must be the goal's owner
    #[serde(default)]
    pub owner_only: bool,
}

/// What happens to the state when a claim lapses (`claim.expired`) or is released with one of
/// `release_reasons`: `from_to[state]` if present, else unchanged.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LapsePolicy {
    #[serde(default = "default_lapse_reasons")]
    pub release_reasons: Vec<String>,
    #[serde(default = "default_lapse_from_to")]
    pub from_to: BTreeMap<String, String>,
}
fn default_lapse_reasons() -> Vec<String> {
    vec!["abandoned".into()]
}
fn default_lapse_from_to() -> BTreeMap<String, String> {
    [("in_progress".to_string(), "ready".to_string())].into_iter().collect()
}
impl Default for LapsePolicy {
    fn default() -> Self {
        LapsePolicy { release_reasons: default_lapse_reasons(), from_to: default_lapse_from_to() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClaimPolicy {
    pub default_lease_s: u64,
    pub max_lease_s: u64,
    /// Total time a key may hold one claim, from `claim.taken`'s `received_at` (replaces `max_renewals`).
    #[serde(default = "default_max_hold_s")]
    pub max_hold_s: u64,
    /// Optional second bound: number of renewals.
    #[serde(default)]
    pub max_renewals: Option<u32>,
    pub sweep_s: u64,
    pub handoff_grace_s: u64,
    /// States a claim may be taken in (claimable additionally needs no live claim, no open blocker, no gate).
    pub claimable_states: Vec<String>,
    #[serde(default)]
    pub lapse: LapsePolicy,
    /// An issue with a linked change neither `done` nor `cancelled` is not claimable for `fix`. Off
    /// by default, and omitted while off, so a policy without it digests as before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fix_waits_for_linked_changes: bool,
}
fn default_max_hold_s() -> u64 {
    8 * 3600
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GatePolicy {
    pub kinds: Vec<String>,
}
impl Default for GatePolicy {
    fn default() -> Self {
        GatePolicy { kinds: crate::work::types::GATE_KINDS.iter().map(|s| s.to_string()).collect() }
    }
}

/// How the service reacts to adapter events from external systems.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExternalPolicy {
    /// `evaluate` (mode A: `external.state_changed` triggers a close evaluation) or
    /// `done_unverified` (mode B: a `to` in `done_states` closes the node `done(unverified)`).
    #[serde(default = "default_mode")]
    pub state_changed_mode: String,
    #[serde(default)]
    pub done_states: Vec<String>,
    /// `change.external_event.event` → change state set by the fold (`merged` → `verifying`, …).
    #[serde(default)]
    pub change_event_states: BTreeMap<String, String>,
    /// `change.external_event.event` values that cancel an unmerged change (system reaction).
    #[serde(default)]
    pub cancel_on: Vec<String>,
}
fn default_mode() -> String {
    "evaluate".into()
}
impl Default for ExternalPolicy {
    fn default() -> Self {
        ExternalPolicy {
            state_changed_mode: default_mode(),
            done_states: vec!["closed".into(), "done".into(), "resolved".into()],
            change_event_states: [("opened", "in_review"), ("synchronized", "in_review"), ("review_requested", "in_review"), ("approved", "in_review"), ("merged", "verifying")]
                .into_iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
            cancel_on: vec!["closed".into()],
        }
    }
}

/// Goals: who may act on a goal, the weight bounds, the at-risk margin and the
/// optional close gate. Governance beyond "owner + steward" is org policy that has not landed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GoalPolicy {
    /// inclusive bounds of `weight`
    #[serde(default = "default_weight_min")]
    pub weight_min: i64,
    #[serde(default = "default_weight_max")]
    pub weight_max: i64,
    /// `at_risk` = elapsed horizon (‰) > progress (‰) + this margin (a fold param; overridable
    /// by `project.policy_set{params: {goal_at_risk_margin_permille}}`)
    #[serde(default = "default_at_risk_margin")]
    pub at_risk_margin_permille: u64,
    /// when true, `node.closed{outcome: done}` on a goal needs every current measure met
    #[serde(default)]
    pub goal_close_requires_measures_met: bool,
    /// registry roles a goal's `owner` may have (a person principal)
    #[serde(default = "default_goal_owner_roles")]
    pub owner_roles: Vec<String>,
    /// roles that may create, reweight, set measures on, move and close **any** goal; everyone
    /// else must be the goal's owner (and hold a role the `who` row allows)
    #[serde(default = "default_goal_manage_roles")]
    pub manage_roles: Vec<String>,
}
fn default_weight_min() -> i64 {
    0
}
fn default_weight_max() -> i64 {
    100
}
fn default_at_risk_margin() -> u64 {
    200
}
fn default_goal_owner_roles() -> Vec<String> {
    vec!["person".into(), "steward".into()]
}
fn default_goal_manage_roles() -> Vec<String> {
    vec!["steward".into()]
}
impl Default for GoalPolicy {
    fn default() -> Self {
        GoalPolicy {
            weight_min: default_weight_min(),
            weight_max: default_weight_max(),
            at_risk_margin_permille: default_at_risk_margin(),
            goal_close_requires_measures_met: false,
            owner_roles: default_goal_owner_roles(),
            manage_roles: default_goal_manage_roles(),
        }
    }
}

/// One approval gate's quorum: `n` distinct approvers holding one of `roles`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct QuorumRule {
    pub n: u32,
    pub roles: Vec<String>,
}

/// The org model's rules that are data: approval quorums per gate kind, what a paused
/// actor may not sign, and what an agent at trust `review` may not sign. Scoped rules, budgets and
/// profiles are events in the log (`project.rule_set`, `project.budget_set`, `project.profile_set`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OrgPolicy {
    /// approval gate kind (`enrol_agent` · `budget_override` · `decision`) → quorum
    #[serde(default = "default_approvals")]
    pub approvals: BTreeMap<String, QuorumRule>,
    /// event types a `paused` actor (and an agent whose sponsor is paused) may not sign
    #[serde(default = "default_paused_forbids")]
    pub paused_forbids: Vec<String>,
    /// event types an agent at trust `review` may not sign; `node.closed:override` scopes a type
    /// to a close mode (a reviewed agent never signs an override close)
    #[serde(default = "default_review_forbids")]
    pub review_forbids: Vec<String>,
    /// The rules for people from the directory (off by default; omitted while off, so the default
    /// policy digests as before): the `last_steward` reject on `project.policy_set` and
    /// `project.profile_set`, the shape of `params.directory_roles` (`invalid_value`), and the
    /// person pause list below.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub directory_rules: bool,
    /// With `directory_rules` on: what a `paused` person or steward may not sign. Absent: every
    /// type but the wind-down ones (`claim.released`, `note.added`). Agents keep `paused_forbids`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_forbids_person: Option<Vec<String>>,
}
fn default_approvals() -> BTreeMap<String, QuorumRule> {
    [
        ("budget_override", QuorumRule { n: 1, roles: vec!["steward".into()] }),
        ("decision", QuorumRule { n: 2, roles: vec!["person".into(), "steward".into()] }),
        ("enrol_agent", QuorumRule { n: 1, roles: vec!["steward".into()] }),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}
fn default_paused_forbids() -> Vec<String> {
    vec!["actor.enrolled".into(), "claim.renewed".into(), "claim.taken".into()]
}
fn default_review_forbids() -> Vec<String> {
    vec!["node.closed:override".into()]
}
impl Default for OrgPolicy {
    fn default() -> Self {
        OrgPolicy { approvals: default_approvals(), paused_forbids: default_paused_forbids(), review_forbids: default_review_forbids(), directory_rules: false, paused_forbids_person: None }
    }
}

/// The execution vocabulary (a sharedcontext/1 minor; `crate::work::execution`): the switch that
/// turns it on for a log. Off by default: the four execution types are then refused
/// `unknown_type`, the `lesson` layer `invalid_value` and the `lesson` and `visibility` fields
/// `unknown_field`, exactly as before the build. Omitted while off, so a policy without it digests
/// as before (the fixture's policy versions are unchanged).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPolicy {
    /// accept `run.planned`, `run.decided`, `attempt.started`, `attempt.ended`, the `lesson` note
    /// layer and the `visibility` mark, under the log rules of `crate::work::execution`
    #[serde(default)]
    pub vocabulary: bool,
}
impl ExecutionPolicy {
    pub fn is_off(&self) -> bool {
        !self.vocabulary
    }
}

/// Context provenance and lessons (sharedcontext/1.6; `crate::work::context`): the switch that
/// turns it on for a log. Off by default: `context.pinned{lesson, unpin}` is then refused
/// `unknown_field` and `context(node)` answers the 1.0 bundle, exactly as before the build.
/// Omitted while off, so a policy without it digests as before. Stacked on the execution
/// vocabulary: on needs `execution.vocabulary` on (a load error otherwise).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContextPolicy {
    /// accept lesson pins (`context.pinned{lesson, unpin}`, a person or steward only) and the
    /// `params.context` budget, and serve the 1.6 bundle (provenance, lessons, attempts, budget)
    #[serde(default)]
    pub provenance: bool,
}
impl ContextPolicy {
    pub fn is_off(&self) -> bool {
        !self.provenance
    }
}

/// The evaluator route (sharedcontext/1.2): **its presence is the switch.** A policy file without
/// an `evaluator` section (the default policy) keeps the route off and the log answers as before
/// the build; with it, a steward may register `evaluator` keys whose runs a close can count.
/// Omitted while absent, so the default policy's digest is unchanged.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EvaluatorPolicy {
    /// the longest an evaluator key may be registered for, after the `policy_set` that registers it
    #[serde(default = "default_evaluator_ttl")]
    pub max_ttl_s: u64,
    /// the longest an old key may overlap its replacement on a rotation (the steward's practice;
    /// recorded here as the contract has it, not checked by the log)
    #[serde(default = "default_rotation_overlap")]
    pub rotation_overlap_s: u64,
    /// the registry stages whose evaluator runs count toward a close or a reopen (`shadow` never)
    #[serde(default = "default_counting_stages")]
    pub counting_stages: Vec<String>,
}
fn default_evaluator_ttl() -> u64 {
    90 * 24 * 3600
}
fn default_rotation_overlap() -> u64 {
    24 * 3600
}
fn default_counting_stages() -> Vec<String> {
    vec!["prod".into()]
}
impl Default for EvaluatorPolicy {
    fn default() -> Self {
        EvaluatorPolicy { max_ttl_s: default_evaluator_ttl(), rotation_overlap_s: default_rotation_overlap(), counting_stages: default_counting_stages() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IssueCloseRule {
    pub stages: Vec<String>,
    pub coverage: Vec<String>,
    pub confidence: Vec<String>,
    pub require_linked_changes_done: bool,
    /// sharedcontext/1.2: closing on release and hotfix branches; the switch. Absent (the
    /// default): no branch is checked and `vcs` is an unknown field, as before the build
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_lines: Option<crate::work::release_lines::ReleaseLines>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ChangeCloseRule {
    pub require_merged: bool,
    pub require_evidence_on_head_or_merge_sha: bool,
    pub forbid_verdicts: Vec<String>,
    /// sharedcontext/1.11: the agent key that created a change may close it `cancelled` while the
    /// change has no pull request, with one of `types::OWN_CHANGE_CANCEL_REASONS`. Off by default,
    /// and omitted while off, so a policy without it digests as before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub creator_cancels_without_pr: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClosePolicy {
    pub issue: IssueCloseRule,
    pub change: ChangeCloseRule,
    /// who may sign `node.closed{cancel}`
    pub cancel_roles: Vec<String>,
    /// who may sign `node.closed{override}`
    pub override_roles: Vec<String>,
    /// who may sign `node.closed{unverified}` (mode B)
    #[serde(default = "default_unverified_roles")]
    pub unverified_roles: Vec<String>,
    /// who may sign a `done` close for task/subtask
    pub task_done_roles: Vec<String>,
}
fn default_unverified_roles() -> Vec<String> {
    vec!["system".into()]
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// The profile this log runs under: a label such as `sharedcontext/1.6` (1 to 64 printable
    /// characters). The core reports it (`stats`, the MCP server info) and does not interpret it: a
    /// profile only names switches the policy already sets. Omitted while absent, so a policy
    /// without it digests as before.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "profile_label")]
    pub profile: Option<String>,
    pub version: String,
    pub kind: u32,
    pub schema_major: String,
    pub states: Vec<String>,
    pub initial_state: BTreeMap<String, String>,
    pub transitions: Vec<TransitionRow>,
    pub claim: ClaimPolicy,
    #[serde(default)]
    pub gates: GatePolicy,
    #[serde(default)]
    pub external: ExternalPolicy,
    pub close: ClosePolicy,
    #[serde(default)]
    pub goals: GoalPolicy,
    /// the org model: approval quorums, paused and review forbids
    #[serde(default)]
    pub org: OrgPolicy,
    /// event type → roles that may sign it (coarse row; finer rules live in the log)
    pub who: BTreeMap<String, Vec<String>>,
    /// event types accepted on a closed node; `note.added:summary` scopes a type to a layer
    pub allowed_on_closed: Vec<String>,
    /// field → owner name
    pub field_ownership: BTreeMap<String, String>,
    /// owner name → roles that may write it
    pub owner_roles: BTreeMap<String, Vec<String>>,
    /// sharedcontext/1.1: repo key → {field → owner name}, overriding single fields of
    /// `field_ownership` for the nodes of one repository. The native-only fields
    /// (`multirepo::NATIVE_ONLY_FIELDS`) cannot be overridden (a policy load error). Omitted while
    /// empty, so a policy without it digests as before.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub field_ownership_by_repo: BTreeMap<String, BTreeMap<String, String>>,
    /// a sharedcontext/1 minor, the execution vocabulary: off unless the file turns it on;
    /// omitted while off, so a policy without it digests as before.
    #[serde(default, skip_serializing_if = "ExecutionPolicy::is_off")]
    pub execution: ExecutionPolicy,
    /// sharedcontext/1.6, context provenance and lessons: off unless the file turns it on;
    /// omitted while off, so a policy without it digests as before.
    #[serde(default, skip_serializing_if = "ContextPolicy::is_off")]
    pub context: ContextPolicy,
    /// sharedcontext/1.2, an outside evaluator: the route is on when this section is present;
    /// omitted while absent, so a policy without it digests as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluator: Option<EvaluatorPolicy>,
    /// sharedcontext/1.3, the join keys (`crate::work::join_keys`): off unless the file turns it
    /// on; omitted while off, so a policy without it digests as before.
    #[serde(default, skip_serializing_if = "crate::work::join_keys::JoinKeysPolicy::is_off")]
    pub join_keys: crate::work::join_keys::JoinKeysPolicy,
    /// sharedcontext/1.4, estimate and attributes (`crate::work::node_fields`): off unless the file
    /// turns it on; omitted while off, so a policy without it digests as before.
    #[serde(default, skip_serializing_if = "crate::work::node_fields::NodeFieldsPolicy::is_off")]
    pub node_fields: crate::work::node_fields::NodeFieldsPolicy,
    /// sharedcontext/1.4: the keys a node's `attributes` may use, each with its type and an
    /// optional closed list of values; only with `node_fields.enabled` (a load error otherwise). A
    /// running tenant changes them with a steward's `project.policy_set{params.node_attributes}`,
    /// which replaces this list whole. Omitted while empty, so a policy without it digests as before.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub node_attributes: crate::work::node_fields::AttributeSpecs,
    /// pubkey → actor: the registry version in force from seq 1; later versions come from
    /// `project.policy_set` events. Read strictly: a misspelled `expires_at` or `limits` would
    /// otherwise leave the key without an expiry or on the default limits.
    #[serde(deserialize_with = "strict_actors")]
    pub actors: BTreeMap<String, Actor>,
}

/// The longest profile label.
pub const MAX_PROFILE_LEN: usize = 64;

/// `profile`, read strictly: 1 to [`MAX_PROFILE_LEN`] characters, none a control character, no
/// space at either end. The error quotes nothing from the file.
fn profile_label<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let s = String::deserialize(d)?;
    if s.is_empty() || s.chars().count() > MAX_PROFILE_LEN || s.chars().any(char::is_control) || s.trim() != s {
        return Err(serde::de::Error::custom(format!("profile: a label of 1 to {MAX_PROFILE_LEN} printable characters with no space at either end, such as \"sharedcontext/1.6\"")));
    }
    Ok(Some(s))
}

/// The fields of a registry entry (`crate::signed::Actor`) and of its `limits`. `Actor` itself stays
/// lenient because it is also read back from the log; the policy file is checked against these.
const ACTOR_FIELDS: &[&str] = &["role", "label", "stage", "limits", "owner", "expires_at", "repo", "evaluates", "member_id", "user_id", "owner_member_id"];
const LIMITS_FIELDS: &[&str] = &["events_per_min", "open_claims"];
/// The refusal of an actor public key given twice in `actors` (no text from the file).
const DUPLICATE_ACTOR: &str = "an actor public key is given twice in `actors`";

/// `actors`, read strictly: an unknown key or a key given twice, in an entry or in its `limits`,
/// is refused, and so is a public key given twice. A plain map would keep the last of two
/// `expires_at` (the one a reviewer of the file may not see) and ignore a misspelled one.
fn strict_actors<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Actor>, D::Error> {
    struct Actors;
    impl<'de> serde::de::Visitor<'de> for Actors {
        type Value = BTreeMap<String, Actor>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a map of public key to registry entry")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
            use serde::de::Error;
            let mut out = BTreeMap::new();
            while let Some(pubkey) = m.next_key::<String>()? {
                if out.contains_key(&pubkey) {
                    return Err(A::Error::custom(DUPLICATE_ACTOR));
                }
                let entry = m.next_value_seed(Strict(ACTOR_FIELDS))?;
                let actor = serde_json::from_value::<Actor>(entry).map_err(A::Error::custom)?;
                out.insert(pubkey, actor);
            }
            Ok(out)
        }
    }
    d.deserialize_map(Actors)
}

/// A JSON value whose object form may hold only `fields`, each at most once (`limits` inside an
/// actor entry is read the same way). Any other form is returned as is, for `Actor`'s own type
/// check.
struct Strict(&'static [&'static str]);

impl<'de> serde::de::DeserializeSeed<'de> for Strict {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Strict {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a registry entry")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Value, A::Error> {
        use serde::de::Error;
        let mut out = serde_json::Map::new();
        while let Some(k) = m.next_key::<String>()? {
            let Some(field) = self.0.iter().find(|f| **f == k) else {
                return Err(A::Error::unknown_field(&k, self.0));
            };
            if out.contains_key(*field) {
                return Err(A::Error::duplicate_field(field));
            }
            let v = if self.0 == ACTOR_FIELDS && *field == "limits" { m.next_value_seed(Strict(LIMITS_FIELDS))? } else { m.next_value::<Value>()? };
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut s: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = s.next_element::<Value>()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}

/// The field names serde's derive gives a struct, read from the derive itself (so the lists below
/// cannot drift from the structs).
fn fields_of<T: serde::de::DeserializeOwned>() -> &'static [&'static str] {
    use serde::de::{value::Error, Error as _, Visitor};
    struct Fields<'a>(&'a mut &'static [&'static str]);
    impl<'de> serde::Deserializer<'de> for Fields<'_> {
        type Error = Error;
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> {
            Err(Error::custom("not a struct"))
        }
        fn deserialize_struct<V: Visitor<'de>>(self, _: &'static str, fields: &'static [&'static str], _: V) -> Result<V::Value, Error> {
            *self.0 = fields;
            Err(Error::custom("fields read"))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option
            unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier ignored_any
        }
    }
    let mut fields: &'static [&'static str] = &[];
    let _ = T::deserialize(Fields(&mut fields));
    fields
}

/// Every object of a policy document that is read as a struct: where it is (`*` = each entry of
/// an array or map) and the keys it may hold.
fn policy_places() -> [(&'static str, &'static [&'static str]); 19] {
    [
        ("", fields_of::<Policy>()),
        ("transitions.*", fields_of::<TransitionRow>()),
        ("claim", fields_of::<ClaimPolicy>()),
        ("claim.lapse", fields_of::<LapsePolicy>()),
        ("gates", fields_of::<GatePolicy>()),
        ("external", fields_of::<ExternalPolicy>()),
        ("execution", fields_of::<ExecutionPolicy>()),
        ("evaluator", fields_of::<EvaluatorPolicy>()),
        ("join_keys", fields_of::<crate::work::join_keys::JoinKeysPolicy>()),
        ("node_fields", fields_of::<crate::work::node_fields::NodeFieldsPolicy>()),
        ("node_attributes.*", fields_of::<crate::work::node_fields::AttributeSpec>()),
        ("goals", fields_of::<GoalPolicy>()),
        ("org", fields_of::<OrgPolicy>()),
        ("org.approvals.*", fields_of::<QuorumRule>()),
        ("close", fields_of::<ClosePolicy>()),
        ("close.issue", fields_of::<IssueCloseRule>()),
        ("close.change", fields_of::<ChangeCloseRule>()),
        ("actors.*", ACTOR_FIELDS),
        ("actors.*.limits", LIMITS_FIELDS),
    ]
}

/// The objects of `doc` at `place` (see [`policy_places`]).
fn objects_at<'a>(doc: &'a Value, place: &str) -> Vec<&'a serde_json::Map<String, Value>> {
    let mut at = vec![doc];
    for part in place.split('.').filter(|p| !p.is_empty()) {
        at = at
            .into_iter()
            .flat_map(|v| -> Vec<&Value> {
                match (part, v) {
                    ("*", Value::Array(a)) => a.iter().collect(),
                    ("*", Value::Object(o)) => o.values().collect(),
                    (k, Value::Object(o)) => o.get(k).into_iter().collect(),
                    _ => vec![],
                }
            })
            .collect();
    }
    at.into_iter().filter_map(Value::as_object).collect()
}

/// The name serde's unknown-field error refuses: the text after the `unknown field` prefix, up
/// to the *last* backtick-comma-"expected" (the schema's list after it holds no such text), so a
/// name that itself contains that text or a backtick is taken whole.
fn unknown_field_name(msg: &str) -> Option<&str> {
    let rest = msg.strip_prefix("unknown field `")?;
    let end = rest.rfind("`, expected ").or_else(|| rest.rfind("`, there are no fields"))?;
    Some(&rest[..end])
}

/// Whether an unknown key's name may be printed: it has the shape of a policy key, lowercase
/// letters and `_`, starting with a letter, at most 64 characters, and each `_`-separated part at
/// most 16 (the schema's longest part is 8). A hex, decimal, mixed-case or base64 key and a single
/// run of more than 16 letters are withheld. Limit: a passphrase of lowercase words of at most 16
/// letters joined by `_` (`correct_horse_battery_staple`) still has this shape and is printed.
fn nameable(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        && name.split('_').all(|part| part.len() <= 16)
}

/// The unknown key a policy parse error refuses: `Some(Some(name))` when `nameable` allows
/// printing it, `Some(None)` when its name is withheld, `None` when the error is not an unknown
/// key.
pub fn unknown_key(e: &serde_json::Error) -> Option<Option<String>> {
    let full = e.to_string();
    let name = unknown_field_name(position_stripped(&full, e))?;
    Some(nameable(name).then(|| name.to_string()))
}

fn position_stripped<'a>(full: &'a str, e: &serde_json::Error) -> &'a str {
    full.strip_suffix(format!(" at line {} column {}", e.line(), e.column()).as_str()).unwrap_or(full)
}

/// A policy parse error worded so that nothing from the input is quoted, for any reader of a
/// policy document (`text` is the document the error is about):
///
/// - an unknown key: its name when `nameable`, else withheld; where it is (`claim.lapse`,
///   `actors.*`) and the keys allowed there, both taken from the schema, not from serde's text;
/// - a key given twice: its name, which is a schema field name (anything else is not printed);
/// - an actor public key given twice;
/// - anything else (a wrong type, a syntax error, a missing field): "not a policy document" and
///   the position only, since serde's text quotes the value it found.
///
/// `(line L, column C)` ends every message.
pub fn describe_error(text: &str, e: &serde_json::Error) -> String {
    let full = e.to_string();
    let msg = position_stripped(&full, e);
    let at = format!("line {}, column {}", e.line(), e.column());
    if let Some(name) = unknown_field_name(msg) {
        let what = if nameable(name) { format!("unknown policy key `{name}`") } else { "unknown policy key (its name is withheld: it does not look like a policy key)".to_string() };
        let doc = serde_json::from_str::<Value>(text).ok();
        let place = doc.as_ref().and_then(|doc| {
            policy_places().into_iter().find(|(place, fields)| !fields.contains(&name) && objects_at(doc, place).iter().any(|o| o.contains_key(name)))
        });
        return match place {
            Some((place, fields)) => {
                let place = if place.is_empty() { "at the top level".to_string() } else { format!("in `{place}`") };
                let fields = fields.iter().map(|f| format!("`{f}`")).collect::<Vec<_>>().join(", ");
                format!("{what} {place}; expected one of {fields} ({at})")
            }
            None => format!("{what} ({at})"),
        };
    }
    if let Some(name) = msg.strip_prefix("duplicate field `").and_then(|r| r.strip_suffix('`')) {
        if policy_places().iter().any(|(_, fields)| fields.contains(&name)) {
            return format!("policy key `{name}` is given twice ({at})");
        }
    }
    if msg == DUPLICATE_ACTOR {
        return format!("{DUPLICATE_ACTOR} ({at})");
    }
    if let Some(m) = msg.strip_prefix(MULTI_REPO_ERROR) {
        return m.to_string();
    }
    if let Some(m) = msg.strip_prefix(JOIN_KEYS_ERROR) {
        return m.to_string();
    }
    if let Some(m) = msg.strip_prefix(NODE_FIELDS_ERROR) {
        return m.to_string();
    }
    if let Some(m) = msg.strip_prefix(RELEASE_LINES_ERROR) {
        return m.to_string();
    }
    format!("not a policy document ({at}; the parser's detail is withheld, it could quote the file)")
}

/// The prefix of a policy error about `field_ownership_by_repo` or a registry scope: its
/// text names only schema words, never input, so [`describe_error`] prints it.
const MULTI_REPO_ERROR: &str = "multi-repo policy: ";

/// The prefix of a policy error about the join keys (sharedcontext/1.3): its text names schema
/// words only, never input (no key, no id), so [`describe_error`] prints it.
const JOIN_KEYS_ERROR: &str = "join keys policy: ";
/// The prefix of a policy error about `node_fields` or `node_attributes` (sharedcontext/1.4): its
/// text names only schema words, never input, so [`describe_error`] prints it.
const NODE_FIELDS_ERROR: &str = "node fields policy: ";
/// The prefix of a policy error about `close.issue.release_lines` (sharedcontext/1.2): schema words
/// only, never input, so [`describe_error`] prints it.
const RELEASE_LINES_ERROR: &str = "release lines policy: ";

impl Policy {
    pub fn from_json(s: &str) -> Result<Policy, serde_json::Error> {
        let p: Policy = serde_json::from_str(s)?;
        p.check_multi_repo().map_err(|m| <serde_json::Error as serde::de::Error>::custom(format!("{MULTI_REPO_ERROR}{m}")))?;
        p.check_evaluator().map_err(<serde_json::Error as serde::de::Error>::custom)?;
        p.check_join_keys().map_err(|m| <serde_json::Error as serde::de::Error>::custom(format!("{JOIN_KEYS_ERROR}{m}")))?;
        p.check_node_fields().map_err(|m| <serde_json::Error as serde::de::Error>::custom(format!("{NODE_FIELDS_ERROR}{m}")))?;
        p.check_context().map_err(|m| <serde_json::Error as serde::de::Error>::custom(format!("{MULTI_REPO_ERROR}{m}")))?;
        if let Some(r) = &p.close.issue.release_lines {
            r.check().map_err(|m| <serde_json::Error as serde::de::Error>::custom(format!("{RELEASE_LINES_ERROR}{m}")))?;
        }
        Ok(p)
    }
    /// sharedcontext/1.3: a registry entry's `member_id`, `user_id` and `owner_member_id` only with
    /// the switch on (off, they are refused as they were before the build); with it on, their
    /// shapes and JK-b1, JK-b2 (`join_keys`) over `actors`. The message quotes no input.
    pub fn check_join_keys(&self) -> Result<(), String> {
        let keyed = self.actors.values().any(|a| a.member_id.is_some() || a.user_id.is_some() || a.owner_member_id.is_some());
        if !self.join_keys.enabled {
            return if keyed { Err("an actor's `member_id`, `user_id` or `owner_member_id` needs the switch `join_keys.enabled` (sharedcontext/1.3)".into()) } else { Ok(()) };
        }
        crate::work::join_keys::check_registry(&self.actors).map_err(|_| "`actors`: an entry's member_id, user_id or owner_member_id breaks a join-key rule (one user per member; owner_member_id is the owner's member_id and never the entry's own; ids of 1 to 128 of A-Z a-z 0-9 _ -)".to_string())
    }
    /// `who["context.pinned:lesson"]` names person and steward only, whatever the switch (no
    /// policy widens the lesson pin), and the switch needs the execution vocabulary. The message
    /// quotes no input.
    pub fn check_context(&self) -> Result<(), String> {
        if let Some(roles) = self.who.get(crate::work::context::LESSON_PIN) {
            if roles.iter().any(|r| !crate::work::context::LESSON_PIN_ROLES.contains(&r.as_str())) {
                return Err("who[\"context.pinned:lesson\"] names a role other than person or steward: only a person or a steward pins a lesson".into());
            }
        }
        if self.context.provenance && !self.execution.vocabulary {
            return Err("context.provenance needs execution.vocabulary (sharedcontext/1.6 is stacked on 1.5)".into());
        }
        Ok(())
    }
    /// The roles that may pin or unpin a lesson (`who["context.pinned:lesson"]`, else person and
    /// steward; never wider, `check_context`).
    pub fn lesson_pin_roles(&self) -> Vec<String> {
        match self.who.get(crate::work::context::LESSON_PIN) {
            Some(r) => r.clone(),
            None => crate::work::context::LESSON_PIN_ROLES.iter().map(|s| s.to_string()).collect(),
        }
    }
    /// sharedcontext/1.4 (NF5 in `node_fields`): `node_attributes` only with the switch on; with it
    /// on, the key list's rules and neither native-only field given an owner. The message quotes no
    /// input.
    pub fn check_node_fields(&self) -> Result<(), String> {
        if !self.node_fields.enabled {
            if !self.node_attributes.is_empty() {
                return Err("`node_attributes` needs the switch `node_fields.enabled` (sharedcontext/1.4)".into());
            }
            return Ok(());
        }
        crate::work::node_fields::check_specs(&self.node_attributes)?;
        crate::work::node_fields::check_ownership(&self.field_ownership, &self.field_ownership_by_repo)
    }
    /// With the evaluator route on: `evaluator` only in the two evidence rows of `who`, counting
    /// stages from `nonprod` and `prod` (at least one), and an expiry cap of at least an hour.
    pub fn check_evaluator(&self) -> Result<(), String> {
        let Some(e) = &self.evaluator else { return Ok(()) };
        for (x, roles) in &self.who {
            if roles.iter().any(|r| r == crate::signed::EVALUATOR_ROLE) && !crate::work::evaluator::EVIDENCE_TYPES.contains(&x.as_str()) {
                return Err(format!("the evaluator role may sign only findings.seen and evidence.attached, not {x}"));
            }
        }
        if e.counting_stages.is_empty() || e.counting_stages.iter().any(|s| s != "nonprod" && s != "prod") {
            return Err("evaluator.counting_stages: one or more of nonprod, prod (shadow never counts)".into());
        }
        if e.max_ttl_s < 3600 {
            return Err("evaluator.max_ttl_s: at least 3600".into());
        }
        Ok(())
    }
    /// The sharedcontext/1.1 rules of a policy document: every key of
    /// `field_ownership_by_repo` is a repo key, no override names a native-only field, and every
    /// registry scope (`actors.*.repo`) is a repo key or `"*"`. The message quotes no input.
    pub fn check_multi_repo(&self) -> Result<(), String> {
        use crate::work::multirepo::{is_repo_key, ANY_REPO, NATIVE_ONLY_FIELDS, NOT_OVERRIDABLE_PER_REPO};
        for (key, fields) in &self.field_ownership_by_repo {
            if key == ANY_REPO || !is_repo_key(key) {
                return Err("a key of `field_ownership_by_repo` is not a repo key (lower-case host/owner/name)".into());
            }
            if let Some(f) = NATIVE_ONLY_FIELDS.iter().chain(NOT_OVERRIDABLE_PER_REPO).find(|f| fields.contains_key(**f)) {
                return Err(format!("`field_ownership_by_repo` overrides `{f}`, which is native only and cannot be overridden per repository"));
            }
        }
        if self.actors.values().any(|a| a.repo.as_deref().map(|k| !is_repo_key(k)).unwrap_or(false)) {
            return Err("an actor's `repo` is neither \"*\" nor a repo key (lower-case host/owner/name)".into());
        }
        Ok(())
    }
    /// Read and parse a policy file. A parse error gives the line and column only, never serde's
    /// message: that quotes what it found, and the file may be a key given in the wrong place (a
    /// hex key that starts with decimal digits parses as a number and would be printed back).
    /// An unknown key or one given twice is named when that quotes nothing ([`describe_error`]).
    pub fn load(path: &std::path::Path) -> Result<Policy, String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        Policy::from_json(&s).map_err(|e| format!("{}: {}", path.display(), describe_error(&s, &e)))
    }
    /// The policy shipped with the workspace (`policy/default-policy.json`, embedded).
    pub fn default_policy() -> Policy {
        Policy::from_json(DEFAULT_POLICY_JSON).expect("embedded default policy parses")
    }
    /// Former name, kept.
    pub fn default_spike() -> Policy {
        Policy::default_policy()
    }
    /// The initial registry as a `crate::signed::Registry`.
    pub fn registry(&self) -> Registry {
        Registry { actors: self.actors.clone() }
    }
    pub fn role_of(&self, pubkey: &str) -> Option<&str> {
        self.actors.get(pubkey).map(|a| a.role.as_str())
    }
    pub fn system_pubkey(&self) -> Option<&str> {
        self.actors.iter().find(|(_, a)| a.role == "system").map(|(k, _)| k.as_str())
    }
    pub fn initial_state_for(&self, kind: &str) -> String {
        self.initial_state.get(kind).cloned().unwrap_or_else(|| "backlog".to_string())
    }
    /// Whether a row applies to `kind`: its own kind, or `*` — except for goals, which only move
    /// by their own rows (the work rows are not a goal's lifecycle).
    fn row_applies(r: &TransitionRow, kind: &str) -> bool {
        r.kind == kind || (r.kind == "*" && kind != crate::work::types::GOAL_KIND)
    }
    pub fn transition_row(&self, kind: &str, from: &str, to: &str, role: &str) -> Option<&TransitionRow> {
        // kind-specific rows win over `*`
        self.transitions
            .iter()
            .filter(|r| Self::row_applies(r, kind) && r.from == from && r.to == to && r.roles.iter().any(|x| x == role))
            .min_by_key(|r| if r.kind == "*" { 1 } else { 0 })
    }
    /// Any row for (kind, from, to) regardless of role (to tell `no_policy_row` from `role_not_allowed`).
    pub fn transition_exists(&self, kind: &str, from: &str, to: &str) -> bool {
        self.transitions.iter().any(|r| Self::row_applies(r, kind) && r.from == from && r.to == to)
    }
    /// The roles that may sign `x`: its `who` row, or for `project.repo_set` without a row the
    /// built-in steward row (`multirepo::REPO_SET_ROLES`).
    pub fn who_roles(&self, x: &str) -> Option<Vec<String>> {
        let mut roles = match self.who.get(x) {
            Some(r) => Some(r.clone()),
            None if x == "project.repo_set" => Some(crate::work::multirepo::REPO_SET_ROLES.iter().map(|s| s.to_string()).collect()),
            // the execution vocabulary: the four types default to agent, person and steward (a
            // built-in row, so the default policy and its digest are unchanged); only with the
            // switch on
            None if self.execution.vocabulary && crate::work::execution::is_execution_type(x) => Some(crate::work::execution::EXECUTION_ROLES.iter().map(|s| s.to_string()).collect()),
            None => None,
        };
        // with the evaluator route on, an evaluator signs the two evidence types and
        // nothing else (a built-in addition to their rows, so the default policy is unchanged)
        if self.evaluator.is_some() && crate::work::evaluator::EVIDENCE_TYPES.contains(&x) {
            let r = roles.get_or_insert_with(Vec::new);
            if !r.iter().any(|x| x == crate::signed::EVALUATOR_ROLE) {
                r.push(crate::signed::EVALUATOR_ROLE.into());
            }
        }
        roles
    }
    /// Whether the evaluator route is on (the policy file has an `evaluator` section).
    pub fn evaluator_route(&self) -> bool {
        self.evaluator.is_some()
    }
    pub fn may_sign(&self, x: &str, role: &str) -> bool {
        self.who_roles(x).map(|roles| roles.iter().any(|r| r == role)).unwrap_or(false)
    }
    pub fn field_owner_roles(&self, field: &str) -> Option<&Vec<String>> {
        let owner = self.field_ownership.get(field)?;
        self.owner_roles.get(owner)
    }
    /// The roles that may write `field` on a node of repository `repo_key`: the field
    /// owner `field_ownership_by_repo[repo_key]` names, else `field_ownership`'s; for `repo` without an
    /// owner in either, person and steward (`multirepo::REPO_FIELD_OWNER_ROLES`).
    pub fn field_owner_roles_in(&self, field: &str, repo_key: Option<&str>) -> Option<Vec<String>> {
        let by_repo = repo_key.and_then(|k| self.field_ownership_by_repo.get(k)).and_then(|m| m.get(field));
        match by_repo.or_else(|| self.field_ownership.get(field)) {
            Some(owner) => self.owner_roles.get(owner).cloned(),
            None if field == crate::work::multirepo::REPO_FIELD => Some(crate::work::multirepo::REPO_FIELD_OWNER_ROLES.iter().map(|s| s.to_string()).collect()),
            // sharedcontext/1.4 (NF1): `estimate` and `attributes` are native-only, written by the
            // `native` owner's roles (a policy cannot name another owner: a load error)
            None if self.node_fields.enabled && crate::work::node_fields::FIELDS.contains(&field) => self.owner_roles.get(crate::work::node_fields::NATIVE_OWNER).cloned(),
            None => None,
        }
    }
    /// `scope` is the note layer (`note.added:summary`) or the edge (`node.linked:serves`).
    pub fn allowed_on_closed(&self, x: &str, layer: Option<&str>) -> bool {
        self.allowed_on_closed.iter().any(|a| if let Some((t, l)) = a.split_once(':') { t == x && layer == Some(l) } else { a == x })
            // the execution vocabulary: a job can end, and a lesson be learnt, after the node
            // closed (built-in rows, with the switch on)
            || (self.execution.vocabulary && crate::work::execution::allowed_on_closed(x, layer))
    }
    pub fn actor_pubkeys_with_role(&self, role: &str) -> BTreeSet<String> {
        self.actors.iter().filter(|(_, a)| a.role == role).map(|(k, _)| k.clone()).collect()
    }
    pub fn gate_kind_ok(&self, kind: &str) -> bool {
        self.gates.kinds.iter().any(|k| k == kind)
    }
    /// A role that may act on any goal (`goals.manage_roles`).
    pub fn goal_manager(&self, role: &str) -> bool {
        self.goals.manage_roles.iter().any(|r| r == role)
    }
    pub fn mode_b(&self) -> bool {
        self.external.state_changed_mode == "done_unverified"
    }
    /// The quorum of an approval gate kind (`None`: not an approval gate; `gate.cleared` clears it).
    pub fn quorum(&self, gate_kind: &str) -> Option<&QuorumRule> {
        self.org.approvals.get(gate_kind)
    }
    /// Whether a scoped permit may grant event type `x`: only types a person or an agent may
    /// sign by the `who` table (a policy grant never confers system, steward or adapter powers),
    /// never the rule event itself.
    pub fn grantable(&self, x: &str) -> bool {
        // the lesson pin is outside permits, whatever the row of `context.pinned` says
        x != "project.rule_set" && x != crate::work::context::LESSON_PIN && self.who_roles(x).map(|roles| roles.iter().any(|r| r == "agent" || r == "person")).unwrap_or(false)
    }
    /// The digest of this policy document (canonical JSON, sorted keys): the `doc` part of every
    /// event's policy version.
    pub fn digest(&self) -> String {
        use sha2::{Digest, Sha256};
        format!("sha256:{}", hex::encode(Sha256::digest(crate::signed::canonical_content(&self.to_value()).as_bytes())))
    }
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("serializable")
    }
}

pub const DEFAULT_POLICY_JSON: &str = include_str!("../../policy/default-policy.json");

#[cfg(test)]
mod tests {
    use super::{ACTOR_FIELDS, LIMITS_FIELDS};
    use crate::signed::{Actor, Limits};

    /// The profile label is optional and absent from the default policy, so its digest does
    /// not change; set, it is part of the document (and its digest); a bad one is refused by name.
    #[test]
    fn the_profile_label() {
        let default = super::Policy::default_policy();
        assert_eq!(default.profile, None);
        assert!(default.to_value().get("profile").is_none(), "omitted while absent");
        let mut v: serde_json::Value = serde_json::from_str(super::DEFAULT_POLICY_JSON).unwrap();
        v["profile"] = "sharedcontext/1.6".into();
        let labelled = super::Policy::from_json(&v.to_string()).unwrap();
        assert_eq!(labelled.profile.as_deref(), Some("sharedcontext/1.6"));
        assert_ne!(labelled.digest(), default.digest(), "the label is part of the document");
        v.as_object_mut().unwrap().remove("profile");
        assert_eq!(super::Policy::from_json(&v.to_string()).unwrap().digest(), default.digest());
        for bad in [serde_json::json!(""), serde_json::json!(" sharedcontext/1.6"), serde_json::json!("a\tb"), serde_json::json!("x".repeat(65)), serde_json::json!(16), serde_json::Value::Null] {
            v["profile"] = bad.clone();
            let e = super::Policy::from_json(&v.to_string()).unwrap_err().to_string();
            assert!(e.contains("profile") || e.contains("invalid type"), "{bad}: {e}");
        }
        v["profile"] = serde_json::json!("x".repeat(64));
        assert!(super::Policy::from_json(&v.to_string()).is_ok(), "64 characters are allowed");
    }

    /// The strict field lists follow `crate::signed::Actor`: a field added there must be added here,
    /// or a policy that sets it is refused.
    #[test]
    fn the_strict_actor_fields_match_the_registry_entry() {
        let a = Actor { role: "agent".into(), label: "l".into(), stage: "prod".into(), limits: Limits::default(), owner: Some("o".into()), expires_at: Some(1), repo: Some("*".into()), evaluates: Some(crate::signed::Evaluates { run_stages: vec!["Build".into()], fp_schemes: vec!["s".into()], kinds: None }), member_id: Some("m".into()), user_id: Some("u".into()), owner_member_id: Some("o".into()) };
        let v = serde_json::to_value(&a).unwrap();
        let keys = |o: &serde_json::Value| {
            let mut k: Vec<String> = o.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        let sorted = |f: &[&str]| {
            let mut k: Vec<String> = f.iter().map(|s| s.to_string()).collect();
            k.sort();
            k
        };
        assert_eq!(keys(&v), sorted(ACTOR_FIELDS));
        assert_eq!(keys(&v["limits"]), sorted(LIMITS_FIELDS));
    }
}

//! `sharedcontext/1.3`, the join keys, behind the policy switch `join_keys.enabled` (off by
//! default).
//!
//! | Key | Field | Shape |
//! |---|---|---|
//! | (a) org | `project.created.org_id` | `^[A-Za-z0-9_-]{1,64}$` (one safe path segment), or null |
//! | (b) member | `member_id`, `user_id`, `owner_member_id` on a registry entry; `actor.enrolled.user_id` | `^[A-Za-z0-9_-]{1,128}$`, or null on an entry |
//! | (c) repository | `repo_id` in `project.created.repo`, each `project.created.repos` entry and `project.repo_set.repo` | 1–128 characters, no whitespace (the code host's immutable id; a numeric one in decimal) |
//!
//! References (`node.created.repo`, `change.external_event.repo`, `ref.set.repo`, `pr`) keep naming
//! a repository by its key: `repo_id` binds a listed key to the code host, it never routes.
//!
//! The log rules, checked at admission and never again on a replay; no new reject name:
//!
//! | # | Rule | Refusal |
//! |---|---|---|
//! | JK-a1 | a present `org_id` other than the service's org ([`OrgBinding`]); a missing one on a host with a per-log org. A single-org service accepts a missing one (an old writer); an unbound service accepts any | `invalid_value` |
//! | JK-b1 | in one registry, entries with one `member_id` carry one `user_id` | `invalid_value` |
//! | JK-b2 | `owner_member_id` equals the `member_id` of `owner`'s entry when that is listed with one; never the agent's own `member_id` | `invalid_value` |
//! | JK-b3 | the sponsor cap's sponsor: `owner`'s entry in force as today; when it is gone and the agent has `owner_member_id`, every `person` or `steward` entry in force with that member id, capped at the narrowest of them ([`sponsor_of`]) | `sponsor_not_allowed` |
//! | JK-b4 | `actor.enrolled`: the new entry takes `member_id` = `profile.member_id`, `user_id`, and `owner_member_id` = the sponsor's entry's member id; refused when the agent's member is its sponsor's, or a member the registry gives another user | `invalid_value` |
//! | JK-b5 | `project.profile_set`: a `member_id` other than the registry entry's for the same key | `invalid_value` |
//! | JK-c1 | no two active entries of the project's repository list share a `repo_id` | `invalid_value` |
//! | JK-c2 | `project.repo_set` on a listed key: another `repo_id` is refused; a `repo_id` for an entry listed without one is refused (fixed at listing); none leaves the listed id | `invalid_value` |
//!
//! The fold (switch on) gives the project header `org_id` and each repository entry its
//! `repo_id`, each omitted when absent, so the snapshot of a log that names neither is unchanged;
//! registry entries keep their three keys. Node state does not change: no `NODE_STATE_VERSION` bump.
//!
//! **Off** (the default), the log answers exactly as before the build: `org_id` and
//! `actor.enrolled.user_id` are `unknown_field`, and so are `repo.repo_id`, `repos[i].repo_id` and a
//! registry entry's three keys (unknown nested fields are refused like top-level ones); a policy
//! document whose `actors` carry them is a load error; the sponsor cap reads `owner` only; the fold
//! reads neither key. Not built here: a pooled host's per-log org and the intake of a repository
//! rename by `repo_id`; the service binds `auth.org` as the single org.

use crate::work::fold::{ProjectInfo, RepoState};
use crate::work::log::{rej, Rejected};
use crate::work::types::{ActorEnrolled, ProfileSet};
use crate::work::verify::RejectReason;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use crate::signed::{Actor, Limits, Registry};
use std::collections::BTreeMap;

pub const ORG_ID: &str = "org_id";
pub const REPO_ID: &str = "repo_id";
pub const USER_ID: &str = "user_id";
/// A registry entry's three keys.
pub const ACTOR_KEYS: &[&str] = &["member_id", "user_id", "owner_member_id"];
const HUMAN: &[&str] = &["person", "steward"];
const STAGE_ORDER: &[&str] = &["shadow", "nonprod", "prod"];

/// The policy switch (`join_keys` in the policy document). Off by default: omitted while off, so a
/// policy without it digests as before.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JoinKeysPolicy {
    /// accept the join keys under the rules of this module
    #[serde(default)]
    pub enabled: bool,
}

impl JoinKeysPolicy {
    pub fn is_off(&self) -> bool {
        !self.enabled
    }
}

/// The service's org, against which JK-a1 checks `project.created.org_id`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum OrgBinding {
    /// no org configured (development, tests): any `org_id` is accepted
    #[default]
    Unbound,
    /// a single-org service (`auth.org`): another org is refused, none accepted
    Single(String),
    /// a host with a per-log org (pooled hosting, not built): another org and none are refused
    PerLog(String),
}

fn id_chars(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `OrgId`: `^[A-Za-z0-9_-]{1,64}$`
pub fn org_id_ok(s: &str) -> bool {
    id_chars(s, 64)
}

/// `MemberId` and `UserId`: `^[A-Za-z0-9_-]{1,128}$`
pub fn member_id_ok(s: &str) -> bool {
    id_chars(s, 128)
}

/// `RepoId`: 1–128 characters, no whitespace.
pub fn repo_id_ok(s: &str) -> bool {
    let n = s.chars().count();
    (1..=128).contains(&n) && !s.chars().any(char::is_whitespace)
}

fn bad(detail: Value) -> Rejected {
    rej(RejectReason::InvalidValue, detail)
}

// ---- shapes (the contract schema), admission only -----------------------------------------------

fn check_repo_id(field: &str, v: Option<&Value>) -> Result<(), Rejected> {
    match v {
        None => Ok(()),
        Some(Value::String(s)) if repo_id_ok(s) => Ok(()),
        Some(_) => Err(bad(json!({"field": field, "hint": "the code host's repository id: a string of 1 to 128 characters with no whitespace (a numeric id in decimal)"}))),
    }
}

/// The shape of `org_id` and the `repo_id`s of a `project.created` content.
pub fn check_created_shape(content: &str) -> Result<(), Rejected> {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(content) else { return Ok(()) };
    match m.get(ORG_ID) {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if org_id_ok(s) => {}
        Some(_) => return Err(bad(json!({"field": ORG_ID, "hint": "the directory's org id: 1 to 64 of A-Z a-z 0-9 _ -, or null"}))),
    }
    check_repo_id("repo.repo_id", m.get("repo").and_then(|r| r.get(REPO_ID)))?;
    if let Some(list) = m.get("repos").and_then(Value::as_array) {
        for (i, r) in list.iter().enumerate() {
            check_repo_id(&format!("repos[{i}].repo_id"), r.get(REPO_ID))?;
        }
    }
    Ok(())
}

/// The shape of `project.repo_set.repo.repo_id`.
pub fn check_repo_set_shape(content: &str) -> Result<(), Rejected> {
    let Ok(v) = serde_json::from_str::<Value>(content) else { return Ok(()) };
    check_repo_id("repo.repo_id", v.get("repo").and_then(|r| r.get(REPO_ID)))
}

/// The shape of `actor.enrolled.user_id`.
pub fn check_enrolled_shape(content: &str) -> Result<(), Rejected> {
    let Ok(v) = serde_json::from_str::<Value>(content) else { return Ok(()) };
    match v.get(USER_ID) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) if member_id_ok(s) => Ok(()),
        Some(_) => Err(bad(json!({"field": USER_ID, "hint": "the directory's user id: 1 to 128 of A-Z a-z 0-9 _ -"}))),
    }
}

/// The shape of a registry entry's three keys (each optional).
pub fn check_actor_shape(pubkey: &str, a: &Actor) -> Result<(), String> {
    for (k, v) in [("member_id", &a.member_id), ("user_id", &a.user_id), ("owner_member_id", &a.owner_member_id)] {
        if v.as_deref().is_some_and(|s| !member_id_ok(s)) {
            return Err(format!("{pubkey}: `{k}` is not 1 to 128 of A-Z a-z 0-9 _ -"));
        }
    }
    Ok(())
}

// ---- the unknown-field checks, with the switch on or off ----------------------------------------

fn is_repo_id_path(f: &str) -> bool {
    f == "repo.repo_id" || f.strip_prefix("repos[").and_then(|r| r.split_once("].")).is_some_and(|(i, rest)| rest == REPO_ID && !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit()))
}

/// The unknown fields of a `project.created` content with the switch on: the 1.0 check's list
/// without `org_id` and the `repo_id`s.
pub fn created_unknown_fields(content: &str) -> Vec<String> {
    crate::work::types::unknown_content_fields("project.created", content).into_iter().filter(|f| f != ORG_ID && !is_repo_id_path(f)).collect()
}

/// The unknown fields of a `project.repo_set` content with the switch on (without `repo.repo_id`).
pub fn repo_set_unknown_fields(content: &str) -> Vec<String> {
    crate::work::types::unknown_content_fields("project.repo_set", content).into_iter().filter(|f| f != "repo.repo_id").collect()
}

/// The unknown fields of an `actor.enrolled` content with the switch on (without `user_id`).
pub fn enrolled_unknown_fields(content: &str) -> Vec<String> {
    crate::work::types::unknown_content_fields("actor.enrolled", content).into_iter().filter(|f| f != USER_ID).collect()
}

/// With the switch off: the paths of a registry entry's join keys in a `project.policy_set`
/// content (`actors.<pubkey>.member_id`, ...), which the log refuses `unknown_field` as it did
/// before the build (the registry type now reads them, so the nested check no longer sees them).
pub fn actor_key_paths(content: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<Value>(content) else { return vec![] };
    let mut out = vec![];
    if let Some(actors) = v.get("actors").and_then(Value::as_object) {
        for (pk, a) in actors {
            for k in ACTOR_KEYS {
                if a.get(*k).is_some() {
                    out.push(format!("actors.{pk}.{k}"));
                }
            }
        }
    }
    out
}

// ---- log rules ----------------------------------------------------------------------------------

/// JK-a1: `org_id` (absent or null: `None`) against the service's org.
pub fn check_org(binding: &OrgBinding, org_id: Option<&str>) -> Result<(), Rejected> {
    match (binding, org_id) {
        (OrgBinding::Single(want) | OrgBinding::PerLog(want), Some(got)) if got != want => Err(bad(json!({"field": ORG_ID, "org_id": got, "hint": "another org than this service's: one log per org"}))),
        (OrgBinding::PerLog(_), None) => Err(bad(json!({"field": ORG_ID, "hint": "required on a host with a per-log org"}))),
        _ => Ok(()),
    }
}

/// A `project.created` content's `org_id` (absent or null: `None`).
pub fn created_org_id(content: &str) -> Option<String> {
    serde_json::from_str::<Value>(content).ok()?.get(ORG_ID)?.as_str().map(String::from)
}

/// A `project.created` content's `repo_id`s, in the order its repositories are listed.
pub fn created_repo_ids(content: &str) -> Vec<Option<String>> {
    let Ok(v) = serde_json::from_str::<Value>(content) else { return vec![] };
    let id = |r: &Value| r.get(REPO_ID).and_then(Value::as_str).map(String::from);
    match v.get("repos").and_then(Value::as_array) {
        Some(list) if !list.is_empty() => list.iter().map(id).collect(),
        _ => v.get("repo").filter(|r| r.is_object()).map(|r| vec![id(r)]).unwrap_or_default(),
    }
}

/// A `project.repo_set` content's `repo.repo_id`.
pub fn repo_set_repo_id(content: &str) -> Option<String> {
    serde_json::from_str::<Value>(content).ok()?.get("repo")?.get(REPO_ID)?.as_str().map(String::from)
}

/// JK-c1 at `project.created`: no two listed repositories with one `repo_id`.
pub fn check_created_listing(ids: &[Option<String>]) -> Result<(), Rejected> {
    let mut seen = std::collections::BTreeSet::new();
    for id in ids.iter().flatten() {
        if !seen.insert(id) {
            return Err(bad(json!({"field": REPO_ID, "repo_id": id, "hint": "two repositories with one repo_id"})));
        }
    }
    Ok(())
}

/// JK-c1 and JK-c2 at `project.repo_set{repo: key, repo_id?, state}` against the listed entries.
pub fn check_repo_set(listed: &[RepoState], key: &str, id: Option<&str>, state: &str) -> Result<(), Rejected> {
    let shared_active = |id: Option<&str>| id.is_some_and(|id| listed.iter().any(|e| e.state == "active" && e.repo_id.as_deref() == Some(id) && e.key() != key));
    let shared = || bad(json!({"field": REPO_ID, "repo_id": id, "hint": "an active repository of the project has this repo_id"}));
    match listed.iter().find(|e| e.key() == key) {
        Some(e) => {
            match (id, e.repo_id.as_deref()) {
                (Some(i), Some(l)) if i != l => return Err(bad(json!({"field": REPO_ID, "repo_id": i, "listed": l, "hint": "another repository now holds this name: the id is the listed entry's"}))),
                (Some(_), None) => return Err(bad(json!({"field": REPO_ID, "repo_id": id, "hint": "the repo_id is fixed at listing: this entry was listed without one"}))),
                _ => {}
            }
            if state == "active" && shared_active(e.repo_id.as_deref()) {
                return Err(shared());
            }
        }
        None => {
            if state == "active" && shared_active(id) {
                return Err(shared());
            }
        }
    }
    Ok(())
}

/// JK-b1 and JK-b2 on one registry. The message names keys and ids (event content, not secrets).
pub fn check_registry(actors: &BTreeMap<String, Actor>) -> Result<(), String> {
    let mut user_of: BTreeMap<&str, &str> = BTreeMap::new();
    for (pk, a) in actors {
        check_actor_shape(pk, a)?;
        if let (Some(m), Some(u)) = (a.member_id.as_deref(), a.user_id.as_deref()) {
            if user_of.get(m).is_some_and(|x| *x != u) {
                return Err(format!("member {m} has two user ids ({pk})"));
            }
            user_of.insert(m, u);
        }
    }
    for (pk, a) in actors {
        let Some(om) = a.owner_member_id.as_deref() else { continue };
        if a.member_id.as_deref() == Some(om) {
            return Err(format!("{pk} is its own sponsor (owner_member_id is its member_id)"));
        }
        let owner_member = a.owner.as_deref().and_then(|o| actors.get(o)).and_then(|o| o.member_id.as_deref());
        if owner_member.is_some_and(|m| m != om) {
            return Err(format!("{pk}: owner_member_id is not its owner's member_id"));
        }
    }
    Ok(())
}

/// The sponsor of an agent for the sponsor cap (JK-b3): the keys whose authority bounds it, and
/// the narrowest role, stage, limits and expiry among them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sponsor {
    pub keys: Vec<String>,
    pub role: String,
    pub stage: String,
    pub expires_at: Option<u64>,
    pub limits: Option<Limits>,
}

fn narrowest(entries: &[(&String, &Actor)]) -> Sponsor {
    let role = if entries.iter().any(|(_, e)| e.role == "person") { "person" } else { "steward" };
    let stage = entries.iter().filter_map(|(_, e)| STAGE_ORDER.iter().position(|s| *s == e.stage)).min().map(|i| STAGE_ORDER[i]).unwrap_or("nonprod");
    let limits = entries.iter().map(|(_, e)| &e.limits).fold(None, |acc: Option<Limits>, l| match acc {
        None => Some(l.clone()),
        Some(a) => Some(Limits { events_per_min: a.events_per_min.min(l.events_per_min), open_claims: a.open_claims.min(l.open_claims) }),
    });
    Sponsor { keys: entries.iter().map(|(k, _)| (*k).clone()).collect(), role: role.into(), stage: stage.into(), expires_at: entries.iter().filter_map(|(_, e)| e.expires_at).min(), limits }
}

/// JK-b3: the sponsor of `agent` in `registry` (the registry in force). `Err` names why there is
/// none (the cap then refuses `sponsor_not_allowed`, as without the minor).
pub fn sponsor_of(registry: &Registry, agent: &Actor) -> Result<Sponsor, &'static str> {
    if let Some(owner) = agent.owner.as_deref() {
        if let Some((k, e)) = registry.actors.get_key_value(owner) {
            return if HUMAN.contains(&e.role.as_str()) { Ok(narrowest(&[(k, e)])) } else { Err("sponsor_not_human") };
        }
    }
    let Some(om) = agent.owner_member_id.as_deref() else {
        return Err(if agent.owner.is_some() { "sponsor_unregistered" } else { "no_sponsor" });
    };
    let keys: Vec<(&String, &Actor)> = registry.actors.iter().filter(|(_, e)| e.member_id.as_deref() == Some(om) && HUMAN.contains(&e.role.as_str())).collect();
    if keys.is_empty() {
        return Err("sponsor_member_unregistered");
    }
    Ok(narrowest(&keys))
}

/// JK-b3, with `join_keys.enabled`: the agent's own entry as the log enforces it on the
/// member path (its `owner` is not in the registry in force and it names `owner_member_id`):
/// capped at the narrowest `stage` and `limits` (the lower of each) of the member's person and
/// steward keys, so that after a rotation the agent never holds more than its sponsor. The role,
/// the earliest `expires_at` (refused `sponsor_not_allowed`, `sponsor_expired`) and each key's own
/// grants are capped in `org::authorize`. Any other entry (switch off, not an agent, `owner` still
/// listed, no `owner_member_id`, no sponsor key) is returned as it is: the `owner` path stays as
/// before, and a missing sponsor is refused `sponsor_not_allowed` by `org::authorize`.
pub fn capped_actor(on: bool, registry: &Registry, mut actor: Actor) -> Actor {
    if !on || actor.role != "agent" || actor.owner_member_id.is_none() || actor.owner.as_deref().is_some_and(|o| registry.get(o).is_some()) {
        return actor;
    }
    let Ok(s) = sponsor_of(registry, &actor) else { return actor };
    if let Some(l) = s.limits {
        actor.limits.events_per_min = actor.limits.events_per_min.min(l.events_per_min);
        actor.limits.open_claims = actor.limits.open_claims.min(l.open_claims);
    }
    let rank = |st: &str| STAGE_ORDER.iter().position(|x| *x == st);
    if let (Some(own), Some(cap)) = (rank(&actor.stage), rank(&s.stage)) {
        if cap < own {
            actor.stage = s.stage.clone();
        }
    } else if rank(&actor.stage).is_none() {
        // an unknown own stage is read as the sponsor's (never wider than it)
        actor.stage = s.stage.clone();
    }
    actor
}

/// JK-b4: an `actor.enrolled` against the registry in force (`user_id` from the content).
pub fn check_enrolled(registry: &Registry, p: &ActorEnrolled, user_id: Option<&str>) -> Result<(), Rejected> {
    let member = p.profile.as_ref().and_then(|f| f.member_id.as_deref());
    let owner_member = registry.get(&p.sponsor).and_then(|s| s.member_id.as_deref());
    if member.is_some() && member == owner_member {
        return Err(bad(json!({"field": "profile.member_id", "hint": "an agent is never its own sponsor: its member is its sponsor's"})));
    }
    if let (Some(m), Some(u)) = (member, user_id) {
        if registry.actors.values().any(|e| e.member_id.as_deref() == Some(m) && e.user_id.as_deref().is_some_and(|x| x != u)) {
            return Err(bad(json!({"field": USER_ID, "member_id": m, "hint": "the registry gives this member another user id"})));
        }
    }
    Ok(())
}

/// JK-b4: the join keys of the registry entry an `actor.enrolled` adds.
pub fn enrolled_entry(mut entry: Actor, registry: &Registry, p: &ActorEnrolled, user_id: Option<&str>) -> Actor {
    entry.member_id = p.profile.as_ref().and_then(|f| f.member_id.clone());
    entry.user_id = user_id.map(String::from);
    entry.owner_member_id = registry.get(&p.sponsor).and_then(|s| s.member_id.clone());
    entry
}

/// An `actor.enrolled` content's `user_id`.
pub fn enrolled_user_id(content: &str) -> Option<String> {
    serde_json::from_str::<Value>(content).ok()?.get(USER_ID)?.as_str().map(String::from)
}

/// JK-b5: a `project.profile_set`'s `member_id` against the registry entry of its key.
pub fn check_profile(registry: &Registry, p: &ProfileSet) -> Result<(), Rejected> {
    let listed = registry.get(&p.pubkey).and_then(|a| a.member_id.as_deref());
    match (listed, p.fields.member_id.as_deref()) {
        (Some(l), Some(m)) if l != m => Err(bad(json!({"field": "member_id", "member_id": m, "listed": l, "hint": "the registry entry of this key names another member"}))),
        _ => Ok(()),
    }
}

// ---- the fold (with the switch on) --------------------------------------------------------------

/// `project.created`: the header's `org_id` and each listed repository's `repo_id`.
pub fn fold_created(pr: &mut ProjectInfo, content: &str) {
    pr.org_id = created_org_id(content);
    for (r, id) in pr.repos.iter_mut().zip(created_repo_ids(content)) {
        r.repo_id = id;
    }
}

/// `project.repo_set` on a key the project did not list before: the new entry's `repo_id`. A listed
/// entry keeps the id it was listed with (JK-c2).
pub fn fold_repo_set(pr: &mut ProjectInfo, key: &str, content: &str) {
    if let Some(e) = pr.repos.iter_mut().find(|e| e.key() == key) {
        e.repo_id = repo_set_repo_id(content);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_follow_their_patterns() {
        assert!(org_id_ok("org_fixture") && org_id_ok(&"a".repeat(64)) && !org_id_ok(&"a".repeat(65)) && !org_id_ok("") && !org_id_ok("a b") && !org_id_ok("a/b"));
        assert!(member_id_ok(&"m".repeat(128)) && !member_id_ok(&"m".repeat(129)) && !member_id_ok("mem ber"));
        assert!(repo_id_ok("123456") && repo_id_ok("R_kgDOabc") && !repo_id_ok("") && !repo_id_ok("1 2") && !repo_id_ok(&"9".repeat(129)));
        assert!(is_repo_id_path("repo.repo_id") && is_repo_id_path("repos[0].repo_id") && is_repo_id_path("repos[12].repo_id"));
        assert!(!is_repo_id_path("repos[].repo_id") && !is_repo_id_path("repos[0].repo_idx") && !is_repo_id_path("pr.repo_id"));
    }
}

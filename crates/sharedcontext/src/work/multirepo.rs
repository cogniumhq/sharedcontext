//! Multi-repo projects (the contract `sharedcontext/1.1`, whose content schema is under
//! `tools-node/contracts/`).
//!
//! One log stays one project; the project lists its repositories (`project.created.repos`, or
//! today's `repo` read as a one-entry list), `project.repo_set` adds one or changes its
//! `default_branch` or `state`, and every node resolves to one repository when it is created
//! (`NodeState.repo`). This module holds the rules that do not need the log: the shape checks the
//! JSON Schema states (non-empty repository parts, `repo` or `repos`, the state enum, the registry's
//! repo key pattern) and the resolution of a new node's repository. The log (`log.rs`) applies them
//! with the state it reads; the fold (`fold.rs`) uses the same resolution, so both agree.

use crate::work::fold::{ProjectInfo, RepoState};
use crate::work::log::{rej, Rejected};
use crate::work::types::*;
use crate::work::verify::RejectReason;
use serde_json::{json, Value};
use crate::signed::{Actor, Registry};
use std::collections::BTreeSet;

/// A registry actor's scope for the whole project (an issue tracker that is not a code host).
pub const ANY_REPO: &str = "*";

/// The fields `field_ownership_by_repo` may not override (the "native only, both modes" list:
/// state as truth, claims, covers, evidence, keys).
pub const NATIVE_ONLY_FIELDS: &[&str] = &["state", "claims", "covers", "evidence", "keys"];

/// Event field names that write a native-only field, or that move a node between repositories,
/// and so may not be overridden per repository either: `covers_add` (the write path of
/// `covers`) and `repo` (a node's own repository; an owner that depends on the repository it
/// leaves is not well defined). Refused at policy load like [`NATIVE_ONLY_FIELDS`].
pub const NOT_OVERRIDABLE_PER_REPO: &[&str] = &["covers_add", "repo"];

/// The node field a person or steward may change on a non-change node (`node.updated{repo}`).
/// Owned by [`REPO_FIELD_OWNER_ROLES`] unless the policy names an owner for it.
pub const REPO_FIELD: &str = "repo";

/// The roles that may write `repo` when the policy's `field_ownership` does not name it: person and
/// steward (the roles of the existing `goal` owner, never agents). Built in so the default
/// policy document, whose digest every stored event's policy version carries, is unchanged.
pub const REPO_FIELD_OWNER_ROLES: &[&str] = &["person", "steward"];

/// The roles that may sign `project.repo_set` when the policy's `who` table has no row for it
/// (steward-signed). Built in for the same reason as [`REPO_FIELD_OWNER_ROLES`].
pub const REPO_SET_ROLES: &[&str] = &["steward"];

/// A registry scope (`Actor.repo`, the contract's `RepoKey`): `"*"` or a lower-case
/// `host/owner/name` with three non-empty parts, no `/` inside a part, no upper case and no
/// whitespace (`^(\*|[^/A-Z\s]+/[^/A-Z\s]+/[^/A-Z\s]+)$`).
pub fn is_repo_key(s: &str) -> bool {
    if s == ANY_REPO {
        return true;
    }
    let parts: Vec<&str> = s.split('/').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && !p.chars().any(|c| c.is_ascii_uppercase() || c.is_whitespace()))
}

/// A `node.updated{patch: {repo}}` value: an object with exactly `host`, `owner` and `name`, each a
/// non-empty string (the patch map is open, so its value is checked here; after cab2bae's
/// `patch_repo`).
pub fn patch_repo(v: &Value) -> Option<Repo> {
    let o = v.as_object()?;
    if o.len() != 3 {
        return None;
    }
    let part = |k: &str| o.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    Some(Repo { host: part("host")?, owner: part("owner")?, name: part("name")? })
}

fn incomplete(what: &str, r: &Repo) -> Rejected {
    rej(RejectReason::InvalidValue, json!({"field": what, "repo": r, "hint": "a repository is {host, owner, name}, each non-empty"}))
}

fn check_repo(what: &str, r: Option<&Repo>) -> Result<(), Rejected> {
    match r {
        Some(r) if !r.is_complete() => Err(incomplete(what, r)),
        _ => Ok(()),
    }
}

/// The shape rules of sharedcontext/1.1 that the log checks before any state (what the contract's
/// schema states and serde's lenient structs do not): `repo` or `repos` but not
/// both, `repos` non-empty with complete entries and no repo key twice, a complete `repo` wherever
/// one is given, and `project.repo_set`'s `state`. `invalid_value`. Types without a multi-repo
/// field pass.
pub fn check_shape(payload: &Payload) -> Result<(), Rejected> {
    match payload {
        Payload::ProjectCreated(p) => {
            if let Some(list) = &p.repos {
                if p.repo.is_some() {
                    return Err(rej(RejectReason::InvalidValue, json!({"fields": ["repo", "repos"], "hint": "repo (one repository) or repos, never both"})));
                }
                if list.is_empty() {
                    return Err(rej(RejectReason::InvalidValue, json!({"field": "repos", "hint": "at least one repository; the first is the primary"})));
                }
                let mut seen = BTreeSet::new();
                for e in list {
                    let r = e.repo();
                    if !r.is_complete() {
                        return Err(incomplete("repos", &r));
                    }
                    if !seen.insert(r.key()) {
                        return Err(rej(RejectReason::InvalidValue, json!({"field": "repos", "repo_key": r.key(), "hint": "a repository is listed once (repo keys compare lower-case)"})));
                    }
                }
            }
            Ok(())
        }
        Payload::ProjectRepoSet(p) => {
            if !p.repo.is_complete() {
                return Err(incomplete("repo", &p.repo));
            }
            if !REPO_STATES.contains(&p.state.as_str()) {
                return Err(rej(RejectReason::InvalidValue, json!({"field": "state", "state": p.state, "states": REPO_STATES, "hint": "a repository is never removed, only archived"})));
            }
            Ok(())
        }
        Payload::NodeCreated(p) => check_repo("repo", p.repo.as_ref()),
        Payload::ChangeExternalEvent(p) => check_repo("repo", p.repo.as_ref()),
        Payload::RefSet(p) => check_repo("repo", p.repo.as_ref()),
        _ => Ok(()),
    }
}

/// The registry's scopes are repo keys or `"*"` (`project.policy_set` and the policy file).
pub fn check_registry_scopes(actors: &std::collections::BTreeMap<String, Actor>) -> Result<(), Rejected> {
    for (pk, a) in actors {
        if let Some(k) = &a.repo {
            if !is_repo_key(k) {
                return Err(rej(RejectReason::InvalidValue, json!({"actor": pk, "repo": k, "hint": "an actor's repo is \"*\" or a lower-case repo key host/owner/name"})));
            }
        }
    }
    Ok(())
}

/// The adapter keys of `registry` with no `repo` value, sorted.
pub fn unscoped_adapter_keys(registry: &Registry) -> Vec<String> {
    registry.actors.iter().filter(|(_, a)| a.role == "adapter" && a.repo.is_none()).map(|(k, _)| k.clone()).collect()
}

/// The guard on a second active repository: while `active` repositories would be two
/// or more, every `adapter` key in `registry` must carry an explicit `repo`. Reads only the
/// registry, no history. `invalid_value`, the detail lists the keys.
pub fn guard_second_repo(active: usize, registry: &Registry) -> Result<(), Rejected> {
    if active < 2 {
        return Ok(());
    }
    let keys = unscoped_adapter_keys(registry);
    if keys.is_empty() {
        return Ok(());
    }
    Err(rej(
        RejectReason::InvalidValue,
        json!({"adapter_keys_without_repo": keys, "active_repos": active, "hint": "before a second active repository, a steward's project.policy_set gives every adapter key a repo: its repo key, or \"*\" for an issue tracker"}),
    ))
}

/// The scope of the signing key for repo checks: `Some(repo key)` for an `adapter` key
/// scoped to one repository; `None` for a `"*"` key, an adapter key without `repo` (read as `"*"`;
/// the guard keeps such keys out of a project with two or more active repositories), and every
/// other role.
pub fn key_scope(actor: &Actor) -> Option<&str> {
    match (actor.role.as_str(), actor.repo.as_deref()) {
        // an outside evaluator's key is scoped the same way
        ("adapter" | "evaluator", Some(k)) if k != ANY_REPO => Some(k),
        _ => None,
    }
}

/// `repo_out_of_scope` for a key scoped to `key_repo` writing on a node whose resolved
/// repository is `node_repo` (`None`: the node has none).
pub fn out_of_scope(key_repo: &str, node_repo: Option<&Repo>) -> Result<(), Rejected> {
    match node_repo {
        Some(r) if r.key() == key_repo => Ok(()),
        _ => Err(rej(
            RejectReason::RepoOutOfScope,
            json!({"key_repo": key_repo, "node_repo": node_repo.map(|r| r.key()), "hint": "an adapter key scoped to one repository writes only on nodes of that repository"}),
        )),
    }
}

fn listed<'a>(repos: &'a [RepoState], key: &str) -> Option<&'a RepoState> {
    repos.iter().find(|r| r.key() == key)
}

fn archived(r: &RepoState) -> Value {
    json!({"repo": r.repo(), "state": r.state, "hint": "no new node may resolve to an archived repository"})
}

/// The repository a new node resolves to, fixed at creation:
///
/// - a `repo` given: it must be listed and active, and for a change it must agree with its `pr`;
/// - a change without `repo`: its `pr`'s repository when listed (and active), else, with one
///   active repository, that one (also when the `pr` names a repository the project does not list:
///   such a change resolves to the primary of a single-repo log); with two or more active
///   repositories a change with neither is refused (`repo required`);
/// - another kind: its parent's resolved repository, else the primary; either must be active.
///
/// `Ok(None)` for a project that lists no repository (and a node naming none). `Err(detail)` is
/// the log's `invalid_value`; the fold, which never refuses, falls back to the primary.
pub fn resolve_node_repo(project: Option<&ProjectInfo>, parent_repo: Option<&Repo>, p: &NodeCreated) -> Result<Option<Repo>, Value> {
    let repos = project.map(|pr| pr.repo_list()).unwrap_or_default();
    if repos.is_empty() {
        return match &p.repo {
            Some(r) => Err(json!({"repo": r, "hint": "the project lists no repository"})),
            None => Ok(None),
        };
    }
    let active: Vec<&RepoState> = repos.iter().filter(|r| r.is_active()).collect();
    let pr_key = p.pr.as_ref().filter(|_| p.kind == "change").map(|pr| Repo { host: pr.host.clone(), owner: pr.owner.clone(), name: pr.repo.clone() }.key());
    if let Some(r) = &p.repo {
        let entry = listed(&repos, &r.key()).ok_or_else(|| json!({"repo": r, "repos": repos.iter().map(|r| r.key()).collect::<Vec<_>>(), "hint": "the repository is not listed in the project (project.repo_set adds it)"}))?;
        if let Some(k) = &pr_key {
            if *k != r.key() {
                return Err(json!({"repo": r.key(), "pr_repo": k, "hint": "a change's repo and its pr name the same repository"}));
            }
        }
        if !entry.is_active() {
            return Err(archived(entry));
        }
        return Ok(Some(entry.repo()));
    }
    if p.kind == "change" {
        if let Some(entry) = pr_key.as_deref().and_then(|k| listed(&repos, k)) {
            if !entry.is_active() {
                return Err(archived(entry));
            }
            return Ok(Some(entry.repo()));
        }
        return match active.as_slice() {
            [only] => Ok(Some(only.repo())),
            [] => Err(json!({"hint": "the project has no active repository"})),
            _ => Err(json!({"detail": "repo required", "active_repos": active.iter().map(|r| r.key()).collect::<Vec<_>>(), "pr_repo": pr_key, "hint": "in a project with two or more active repositories a change names its repo (or a pr of a listed repository)"})),
        };
    }
    let inherited = parent_repo.and_then(|r| listed(&repos, &r.key())).unwrap_or(&repos[0]);
    if !inherited.is_active() {
        return Err(archived(inherited));
    }
    Ok(Some(inherited.repo()))
}

/// A change whose `pr` names another repository than the one the change resolved to. In a log
/// written before multi-repo projects, a change whose pull request lives in a repository the
/// single-repo project does not list resolved to the primary repository, so the repo scope
/// check always has a repository to compare. The store check flags it, and a steward may correct
/// it with `node.updated{repo}` once the `pr`'s repository is listed (the one case where a change's
/// repository may change). A flag, not an inconsistency: the log accepted the change as it is.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RepoFlag {
    pub node: String,
    /// the repo key the change resolved to (`NodeState.repo`)
    pub repo: String,
    /// the repo key its `pr` names
    pub pr_repo: String,
}

/// The repo key of a change's `pr`. `PrRef`'s fields are optional in 1.0: a `pr` without a host
/// is on `github.com` (as the GitHub adapter reads it), and one without an owner or a repository
/// names none, so it is never flagged.
pub fn pr_key(pr: &crate::work::types::PrRef) -> Option<String> {
    let host = if pr.host.trim().is_empty() { DEFAULT_PR_HOST } else { pr.host.as_str() };
    (!pr.owner.trim().is_empty() && !pr.repo.trim().is_empty()).then(|| Repo { host: host.into(), owner: pr.owner.clone(), name: pr.repo.clone() }.key())
}

/// The host of a `pr` that names none (the GitHub adapter's default).
pub const DEFAULT_PR_HOST: &str = "github.com";

/// The [`RepoFlag`] of `node`, if it is a change whose `pr` names another repository than its
/// resolved one. Nodes without a resolved repository (a project that lists none) are not flagged.
pub fn pr_repo_flag(node: &crate::work::fold::NodeState) -> Option<RepoFlag> {
    if node.kind != "change" {
        return None;
    }
    let (repo, pr) = (node.repo.as_ref()?, node.pr.as_ref()?);
    let pr_repo = pr_key(pr)?;
    (pr_repo != repo.key()).then(|| RepoFlag { node: node.id.clone(), repo: repo.key(), pr_repo })
}

#[cfg(test)]
mod pr_key_tests {
    use super::pr_key;
    use crate::work::types::PrRef;

    fn pr(host: &str, owner: &str, repo: &str) -> PrRef {
        PrRef { host: host.into(), owner: owner.into(), repo: repo.into(), number: 7 }
    }

    #[test]
    fn a_host_less_pr_is_on_github_com_and_an_incomplete_one_names_no_repository() {
        assert_eq!(pr_key(&pr("", "Example", "API")).as_deref(), Some("github.com/example/api"));
        assert_eq!(pr_key(&pr("git.example.test", "example", "api")).as_deref(), Some("git.example.test/example/api"));
        assert_eq!(pr_key(&pr("github.com", "", "api")), None);
        assert_eq!(pr_key(&pr("github.com", "example", "")), None);
    }
}

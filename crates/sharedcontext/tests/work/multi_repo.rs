//! Multi-repo projects (`sharedcontext/1.1`; the contract's schema and its cases in
//! `cases/multi-repo.cases.jsonl` are in `tools-node/contracts/sharedcontext-1/`):
//! `repos[]` on `project.created`, `project.repo_set`, a repository on every node and on
//! `change.external_event` / `ref.set`, the registry scope and `repo_out_of_scope`, field ownership
//! per repository, `next()` unchanged. One test per rule. The fixture parity half is
//! `acceptance.rs` (the regenerated `expected-state.json`, the fixture log and negatives byte for
//! byte as before) and `npm test` (the TypeScript fold).

use serde_json::{json, Value};
use sharedcontext::work::claim_next::{ClaimFilter, Reservations};
use sharedcontext::work::fixture::{Scenario, ADAPTER, AGENT_A, PERSON, PROJECT, STEWARD, STRANGER, SYSTEM};
use sharedcontext::work::fold::{ProjectInfo, RepoState};
use sharedcontext::work::multirepo::{self, check_registry_scopes, check_shape, out_of_scope};
use sharedcontext::work::policy::{describe_error, Policy};
use sharedcontext::work::types::{parse_payload, unknown_content_fields, PolicyDoc, Repo};
use sharedcontext::work::verify::RejectReason;
use sharedcontext::work::{Actor, Appended};

const API: &str = "git.example.test/acme-fixture/api";
const WEB: &str = "git.example.test/acme-fixture/web";
const DOCS: &str = "git.example.test/acme-fixture/docs";

fn repo(name: &str) -> Value {
    json!({"host": "git.example.test", "owner": "acme-fixture", "name": name})
}
fn key_of(n: &sharedcontext::work::NodeState) -> Option<String> {
    n.repo.as_ref().map(|r| r.key())
}

/// The default policy with the code-host adapter key scoped to `api` and the stranger's key
/// registered as a project-wide (`"*"`) adapter, an issue tracker.
fn scoped_policy() -> Policy {
    let mut p = Policy::default_policy();
    p.actors.get_mut(ADAPTER).unwrap().repo = Some(API.into());
    p.actors.insert(STRANGER.into(), Actor::new("adapter", "tracker").scoped_to("*"));
    p
}

/// A project over `api` (primary, branch main) and `web` (branch trunk).
fn two_repos(p: Policy) -> Scenario {
    let mut t = Scenario::new(p);
    let mut a = repo("api");
    a["default_branch"] = json!("main");
    let mut w = repo("web");
    w["default_branch"] = json!("trunk");
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repos": [a, w]}));
    t.ok(e);
    t
}

fn create(t: &mut Scenario, who: &str, content: Value) -> (String, Result<Appended, sharedcontext::work::Rejected>) {
    let id = t.node_id();
    let e = t.ev(who, "node.created", Some(&id), content);
    let now = t.now;
    let r = t.log.append_event(&e, now);
    t.tick(1);
    (id, r)
}

fn created(t: &mut Scenario, who: &str, content: Value) -> String {
    let (id, r) = create(t, who, content);
    r.unwrap_or_else(|e| panic!("node.created refused: {e:?}"));
    id
}

fn refused(t: &mut Scenario, who: &str, content: Value) -> RejectReason {
    create(t, who, content).1.expect_err("expected a refusal").reason
}

fn reason(t: &mut Scenario, who: &str, x: &str, node: Option<&str>, content: Value) -> Result<(), RejectReason> {
    let e = t.ev(who, x, node, content);
    let now = t.now;
    let r = t.log.append_event(&e, now).map(|_| ()).map_err(|r| r.reason);
    t.tick(1);
    r
}

fn project(t: &Scenario) -> &ProjectInfo {
    t.log.state.project.as_ref().unwrap()
}

// ---- the contract's 1.1 cases (cases/multi-repo.cases.jsonl), against the code ---------------

/// The cases (the repository's tools-node/ beside crates/; the crate alone, as packaged, has none,
/// and the test fails there rather than skip).
fn cases() -> Vec<Value> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools-node/contracts/sharedcontext-1/cases/multi-repo.cases.jsonl");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (this test needs the repository's tools-node/ beside crates/)", path.display()));
    text.lines().filter(|l| !l.trim().is_empty()).skip(1).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// What the log decides on an event's content before any state: unknown fields (nested paths
/// included), the payload parse, and the 1.1 shape rules (`multirepo::check_shape`).
fn admits(x: &str, value: &Value) -> Result<(), String> {
    let content = serde_json::to_string(value).unwrap();
    let unknown = unknown_content_fields(x, &content);
    if !unknown.is_empty() {
        return Err(format!("unknown_field {unknown:?}"));
    }
    let p = parse_payload(x, &content).map_err(|e| format!("bad_payload {e}"))?;
    check_shape(&p).map_err(|r| format!("{} {:?}", r.reason, r.detail))
}

#[test]
fn every_contract_case_is_answered_by_the_code_as_the_contract_expects() {
    let cases = cases();
    assert_eq!(cases.len(), 33, "the contract's 33 cases");
    let mut by_schema = std::collections::BTreeMap::<String, usize>::new();
    for c in &cases {
        let (label, schema, valid, value) = (c["label"].as_str().unwrap(), c["schema"].as_str().unwrap(), c["expect"] == "valid", &c["value"]);
        let got: Result<(), String> = match schema {
            "project.created" | "project.repo_set" | "node.created" | "change.external_event" | "ref.set" => admits(schema, value),
            "Actor" => serde_json::from_value::<Actor>(value.clone())
                .map_err(|e| e.to_string())
                .and_then(|a| check_registry_scopes(&[("k".to_string(), a)].into_iter().collect()).map_err(|r| r.reason.name())),
            // the contract renamed the two shapes that are not event content when 1.1 moved into
            // content.schema.json (the type generators read a dotted name as an event type)
            "RejectRepoOutOfScope" => {
                // the code's refusal carries {key_repo, node_repo}; a refusal without them is the
                // contract's negative and never what the log writes
                let r = out_of_scope(API, Some(&serde_json::from_value::<Repo>(repo("web")).unwrap())).unwrap_err();
                let v = serde_json::to_value(&r).unwrap();
                assert_eq!(v["reason"], "repo_out_of_scope");
                assert_eq!((&v["detail"]["key_repo"], &v["detail"]["node_repo"]), (&json!(API), &json!(WEB)));
                if valid {
                    assert_eq!(value["detail"]["key_repo"], v["detail"]["key_repo"], "{label}");
                    assert_eq!(value["detail"]["node_repo"], v["detail"]["node_repo"], "{label}");
                    Ok(())
                } else {
                    assert!(value.get("detail").is_none() && v.get("detail").is_some(), "{label}");
                    Err("no detail".into())
                }
            }
            "PolicyFieldOwnershipByRepo" => {
                let mut doc: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
                doc["field_ownership_by_repo"] = value.clone();
                Policy::from_json(&doc.to_string()).map(|_| ()).map_err(|e| e.to_string())
            }
            other => panic!("{label}: a case for {other}, which this runner does not know"),
        };
        assert_eq!(got.is_ok(), valid, "{label}: the code answered {got:?}");
        *by_schema.entry(schema.to_string()).or_default() += 1;
    }
    assert_eq!(by_schema.len(), 8, "{by_schema:?}");
}

// ---- project.created with repos --------------------------------------------------------------

#[test]
fn a_two_repo_project_folds_to_two_repos_the_first_primary() {
    let t = two_repos(scoped_policy());
    let pr = project(&t);
    assert_eq!(pr.repos.iter().map(|r| (r.key(), r.default_branch.as_deref(), r.state.as_str())).collect::<Vec<_>>(), vec![(API.to_string(), Some("main"), "active"), (WEB.to_string(), Some("trunk"), "active")]);
    assert_eq!((pr.repo.as_ref().map(|r| r.key()), pr.default_branch.as_deref()), (Some(API.to_string()), Some("main")), "repo and default_branch follow the primary");
}

#[test]
fn both_forms_of_one_repository_fold_to_the_same_project_state() {
    let mut a = Scenario::new(Policy::default_policy());
    let e = a.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": repo("api"), "default_branch": "main"}));
    a.ok(e);
    let mut b = Scenario::new(Policy::default_policy());
    let mut r = repo("api");
    r["default_branch"] = json!("main");
    let e = b.ev(STEWARD, "project.created", None, json!({"name": "p", "repos": [r]}));
    b.ok(e);
    assert_eq!(project(&a), project(&b));
    assert_eq!(project(&a).repos.len(), 1);
}

#[test]
fn repo_and_repos_together_empty_repos_incomplete_and_duplicate_keys_are_refused() {
    for (label, content) in [
        ("both", json!({"name": "p", "repo": repo("api"), "repos": [repo("api")]})),
        ("empty", json!({"name": "p", "repos": []})),
        ("no name", json!({"name": "p", "repos": [{"host": "git.example.test", "owner": "acme-fixture"}]})),
        ("duplicate keys, case aside", json!({"name": "p", "repos": [repo("api"), {"host": "Git.Example.Test", "owner": "ACME-fixture", "name": "API"}]})),
    ] {
        let mut t = Scenario::new(scoped_policy());
        let e = t.ev(STEWARD, "project.created", None, content);
        t.no(label, e, RejectReason::InvalidValue);
    }
}

// ---- project.repo_set ------------------------------------------------------------------------

#[test]
fn repo_set_adds_archives_and_reactivates_a_repository() {
    let mut t = two_repos(scoped_policy());
    let mut d = json!({"repo": repo("docs"), "default_branch": "gh-pages", "state": "active"});
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, d.clone()), Ok(()));
    assert_eq!(project(&t).repos.iter().map(|r| r.key()).collect::<Vec<_>>(), vec![API, WEB, DOCS], "added last; the primary stays first");
    d["state"] = json!("archived");
    d.as_object_mut().unwrap().remove("default_branch");
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, d.clone()), Ok(()));
    let docs = project(&t).repos[2].clone();
    assert_eq!((docs.state.as_str(), docs.default_branch.as_deref()), ("archived", Some("gh-pages")), "no default_branch given: unchanged");
    assert_eq!(refused(&mut t, PERSON, json!({"kind": "issue", "title": "i", "repo": repo("docs")})), RejectReason::InvalidValue, "no new node on an archived repository");
    d["state"] = json!("active");
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, d), Ok(()));
    let id = created(&mut t, PERSON, json!({"kind": "issue", "title": "i", "repo": repo("docs")}));
    assert_eq!(key_of(t.log.node(&id).unwrap()).as_deref(), Some(DOCS));
    // the primary's default_branch follows into the 1.0 fields
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("api"), "default_branch": "release", "state": "active"})), Ok(()));
    assert_eq!(project(&t).default_branch.as_deref(), Some("release"));
}

#[test]
fn repo_set_is_a_stewards_event_and_never_leaves_no_active_repository() {
    let mut t = two_repos(scoped_policy());
    for who in [PERSON, AGENT_A, ADAPTER, SYSTEM] {
        assert_eq!(reason(&mut t, who, "project.repo_set", None, json!({"repo": repo("docs"), "state": "active"})), Err(RejectReason::RoleNotAllowed), "{who}");
    }
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("web"), "state": "archived"})), Ok(()));
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("api"), "state": "archived"})), Err(RejectReason::InvalidValue), "the only active repository");
    // a new issue without repo resolves to the primary, which is still active
    let id = created(&mut t, PERSON, json!({"kind": "issue", "title": "i"}));
    assert_eq!(key_of(t.log.node(&id).unwrap()).as_deref(), Some(API));
    // and a repo_set on a single-repo project from today's form
    let mut s = Scenario::new(Policy::default_policy());
    let e = s.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": repo("api"), "default_branch": "main"}));
    s.ok(e);
    assert_eq!(reason(&mut s, STEWARD, "project.repo_set", None, json!({"repo": repo("api"), "state": "archived"})), Err(RejectReason::InvalidValue));
    for (label, c) in [("removed", json!({"repo": repo("web"), "state": "removed"})), ("no state", json!({"repo": repo("web")})), ("no repo", json!({"state": "active"}))] {
        assert_eq!(reason(&mut s, STEWARD, "project.repo_set", None, c), Err(RejectReason::InvalidValue), "{label}");
    }
}

// ---- a node's repository ---------------------------------------------------------------------

#[test]
fn a_change_names_one_repository_in_a_two_repo_project() {
    let mut t = two_repos(scoped_policy());
    assert_eq!(refused(&mut t, PERSON, json!({"kind": "change", "title": "c"})), RejectReason::InvalidValue, "neither repo nor pr");
    let pr_web = json!({"host": "git.example.test", "owner": "acme-fixture", "repo": "web", "number": 7});
    assert_eq!(refused(&mut t, PERSON, json!({"kind": "change", "title": "c", "repo": repo("api"), "pr": pr_web})), RejectReason::InvalidValue, "repo and pr disagree");
    let pr_other = json!({"host": "git.example.test", "owner": "acme-fixture", "repo": "elsewhere", "number": 1});
    assert_eq!(refused(&mut t, PERSON, json!({"kind": "change", "title": "c", "pr": pr_other})), RejectReason::InvalidValue, "a pr of an unlisted repository");
    assert_eq!(refused(&mut t, PERSON, json!({"kind": "change", "title": "c", "repo": repo("elsewhere")})), RejectReason::InvalidValue, "an unlisted repository");
    let by_pr = created(&mut t, PERSON, json!({"kind": "change", "title": "c", "pr": pr_web}));
    let by_repo = created(&mut t, PERSON, json!({"kind": "change", "title": "c", "repo": {"host": "GIT.example.test", "owner": "acme-fixture", "name": "Api"}}));
    assert_eq!(key_of(t.log.node(&by_pr).unwrap()).as_deref(), Some(WEB));
    assert_eq!(key_of(t.log.node(&by_repo).unwrap()).as_deref(), Some(API), "repo keys compare lower-case");
}

#[test]
fn other_kinds_take_their_parents_repository_then_the_primary_and_keep_it() {
    let mut t = two_repos(scoped_policy());
    let epic = created(&mut t, PERSON, json!({"kind": "epic", "title": "e", "repo": repo("web")}));
    let child = created(&mut t, PERSON, json!({"kind": "issue", "title": "i", "parent": epic}));
    let top = created(&mut t, PERSON, json!({"kind": "issue", "title": "j"}));
    let goal = created(&mut t, STEWARD, json!({"kind": "goal", "title": "g", "owner": PERSON, "weight": 10, "horizon": {"from": 1, "to": 2_000_000_000}}));
    assert_eq!(key_of(t.log.node(&child).unwrap()).as_deref(), Some(WEB), "the parent's");
    assert_eq!(key_of(t.log.node(&top).unwrap()).as_deref(), Some(API), "the primary");
    assert_eq!(key_of(t.log.node(&goal).unwrap()).as_deref(), Some(API), "a goal's own repo only decides where its projection lives");
    // node.moved does not change it
    assert_eq!(reason(&mut t, PERSON, "node.moved", Some(&top), json!({"parent": epic})), Ok(()));
    assert_eq!(key_of(t.log.node(&top).unwrap()).as_deref(), Some(API));
    // a split child stays in the split node's repository
    let issue = created(&mut t, SYSTEM, json!({"kind": "issue", "title": "s", "repo": repo("web"), "fp_scheme": "fp-v0", "covers": ["fp:a", "fp:b"]}));
    let (a, b) = (t.node_id(), t.node_id());
    let into = json!({"into": [{"node_id": a, "covers": ["fp:a"], "title": "a"}, {"node_id": b, "covers": ["fp:b"], "title": "b"}]});
    assert_eq!(reason(&mut t, PERSON, "node.split", Some(&issue), into), Ok(()));
    assert_eq!(key_of(t.log.node(&a).unwrap()).as_deref(), Some(WEB));
}

#[test]
fn a_node_in_a_project_without_repositories_has_none_and_may_name_none() {
    let mut t = Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = created(&mut t, PERSON, json!({"kind": "change", "title": "c"}));
    assert_eq!(t.log.node(&id).unwrap().repo, None);
    assert_eq!(refused(&mut t, PERSON, json!({"kind": "issue", "title": "i", "repo": repo("api")})), RejectReason::InvalidValue);
}

// ---- single-repo logs keep working -----------------------------------------------------------

#[test]
fn a_single_repo_project_resolves_every_node_to_its_repository_and_needs_no_repo_anywhere() {
    let mut t = Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": repo("api"), "default_branch": "main"}));
    t.ok(e);
    let change = created(&mut t, PERSON, json!({"kind": "change", "title": "c"}));
    // a change whose pr names another repository resolves to the primary, as today
    let other = created(&mut t, PERSON, json!({"kind": "change", "title": "c", "pr": {"host": "git.example.test", "owner": "someone", "repo": "fork", "number": 3}}));
    for id in [&change, &other] {
        assert_eq!(key_of(t.log.node(id).unwrap()).as_deref(), Some(API));
    }
    // the unscoped adapter key reads as "*": no repo on its writes, as today
    assert_eq!(reason(&mut t, ADAPTER, "ref.set", Some(&change), json!({"system": "github", "external_id": "1"})), Ok(()));
    assert_eq!(reason(&mut t, ADAPTER, "change.external_event", Some(&change), json!({"system": "github", "event": "opened"})), Ok(()));
    // a repo, when given, is checked
    assert_eq!(reason(&mut t, ADAPTER, "change.external_event", Some(&change), json!({"system": "github", "event": "synchronized", "repo": repo("api")})), Ok(()));
    assert_eq!(reason(&mut t, ADAPTER, "change.external_event", Some(&change), json!({"system": "github", "event": "synchronized", "repo": repo("web")})), Err(RejectReason::InvalidValue));
    assert_eq!(reason(&mut t, ADAPTER, "ref.set", Some(&change), json!({"system": "github", "external_id": "1", "repo": repo("web")})), Err(RejectReason::InvalidValue));
}

#[test]
fn a_header_folded_before_multi_repo_reads_its_repo_as_a_one_entry_list() {
    let old = ProjectInfo { repo: Some(serde_json::from_value(repo("api")).unwrap()), default_branch: Some("main".into()), ..ProjectInfo::default() };
    assert!(old.repos.is_empty());
    assert_eq!(old.repo_list(), vec![RepoState { host: "git.example.test".into(), owner: "acme-fixture".into(), name: "api".into(), default_branch: Some("main".into()), state: "active".into(), repo_id: None }]);
    assert_eq!((old.active_repo_count(), old.primary_repo().map(|r| r.key())), (1, Some(API.to_string())));
    // and a header without repos serializes as before
    let v = serde_json::to_value(&old).unwrap();
    assert!(v.get("repos").is_none());
}

// ---- the registry scope and repo_out_of_scope ------------------------------------------------

#[test]
fn a_repo_scoped_key_writes_only_on_its_own_repositorys_nodes() {
    let mut t = two_repos(scoped_policy());
    let api_c = created(&mut t, PERSON, json!({"kind": "change", "title": "a", "repo": repo("api")}));
    let web_c = created(&mut t, PERSON, json!({"kind": "change", "title": "w", "repo": repo("web")}));
    let writes: Vec<(&str, Value)> = vec![
        ("ref.set", json!({"system": "github", "external_id": "1", "repo": repo("web")})),
        ("adapter.synced", json!({"system": "github", "external_id": "1", "direction": "out", "fields": ["title"]})),
        ("change.external_event", json!({"system": "github", "event": "opened", "repo": repo("web")})),
        ("external.state_changed", json!({"system": "github", "to": "closed"})),
        ("gate.cleared", json!({"ref": "APR-1"})),
        ("node.updated", json!({"patch": {"labels": ["x"]}})),
    ];
    for (x, c) in &writes {
        assert_eq!(reason(&mut t, ADAPTER, x, Some(&web_c), c.clone()), Err(RejectReason::RepoOutOfScope), "{x} on another repository's node");
    }
    let e = t.ev(ADAPTER, "ref.set", Some(&web_c), json!({"system": "github", "external_id": "1", "repo": repo("web")}));
    let r = t.log.append_event(&e, t.now).unwrap_err();
    assert_eq!(r.detail.as_ref().map(|d| (d["key_repo"].clone(), d["node_repo"].clone())), Some((json!(API), json!(WEB))));
    // on its own repository: accepted
    assert_eq!(reason(&mut t, ADAPTER, "ref.set", Some(&api_c), json!({"system": "github", "external_id": "2", "repo": repo("api")})), Ok(()));
    assert_eq!(reason(&mut t, ADAPTER, "change.external_event", Some(&api_c), json!({"system": "github", "event": "opened", "repo": repo("api")})), Ok(()));
    assert_eq!(reason(&mut t, ADAPTER, "node.updated", Some(&api_c), json!({"patch": {"labels": ["x"]}})), Ok(()));
    // a node.created resolving elsewhere
    assert_eq!(refused(&mut t, ADAPTER, json!({"kind": "issue", "title": "i", "repo": repo("web"), "origin": {"source": "adapter", "ref": "gh#9"}})), RejectReason::RepoOutOfScope);
    created(&mut t, ADAPTER, json!({"kind": "issue", "title": "i", "origin": {"source": "adapter", "ref": "gh#9"}}));
    // the scope is checked before the field rule: a native field on another repository's node
    assert_eq!(reason(&mut t, ADAPTER, "node.updated", Some(&web_c), json!({"patch": {"title": "t"}})), Err(RejectReason::RepoOutOfScope));
    assert_eq!(reason(&mut t, ADAPTER, "node.updated", Some(&api_c), json!({"patch": {"title": "t"}})), Err(RejectReason::FieldNotOwned));
}

#[test]
fn a_scoped_keys_ref_names_its_repo_and_a_project_wide_keys_needs_none() {
    let mut t = two_repos(scoped_policy());
    let api_c = created(&mut t, PERSON, json!({"kind": "change", "title": "a", "repo": repo("api")}));
    let web_c = created(&mut t, PERSON, json!({"kind": "change", "title": "w", "repo": repo("web")}));
    assert_eq!(reason(&mut t, ADAPTER, "ref.set", Some(&api_c), json!({"system": "github", "external_id": "1"})), Err(RejectReason::InvalidValue), "repo required");
    for id in [&api_c, &web_c] {
        assert_eq!(reason(&mut t, STRANGER, "ref.set", Some(id), json!({"system": "tracker", "external_id": "PRJ-7"})), Ok(()), "\"*\": no repo");
    }
    assert_eq!(reason(&mut t, STRANGER, "ref.set", Some(&web_c), json!({"system": "tracker", "external_id": "PRJ-7", "repo": repo("api")})), Err(RejectReason::InvalidValue), "checked when present");
    assert_eq!(reason(&mut t, STEWARD, "ref.set", Some(&web_c), json!({"system": "tracker", "external_id": "PRJ-8"})), Ok(()), "a steward's ref carries none");
    // change.external_event: required with two active repositories, equal to the node's
    assert_eq!(reason(&mut t, ADAPTER, "change.external_event", Some(&api_c), json!({"system": "github", "event": "opened"})), Err(RejectReason::InvalidValue));
    assert_eq!(reason(&mut t, STRANGER, "change.external_event", Some(&web_c), json!({"system": "github", "event": "opened", "repo": repo("api")})), Err(RejectReason::InvalidValue));
    assert_eq!(reason(&mut t, STRANGER, "change.external_event", Some(&web_c), json!({"system": "github", "event": "opened", "repo": repo("web")})), Ok(()));
}

#[test]
fn a_registry_scope_is_a_repo_key_or_a_star() {
    for bad in ["git.example.test/Acme-Fixture/api", "acme-fixture/api", "a/b/c/d", "", "git.example.test/ x/api"] {
        assert!(!multirepo::is_repo_key(bad), "{bad}");
        let mut t = Scenario::new(Policy::default_policy());
        let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": repo("api")}));
        t.ok(e);
        let mut doc = PolicyDoc { actors: Policy::default_policy().actors, params: None };
        doc.actors.get_mut(ADAPTER).unwrap().repo = Some(bad.into());
        let e = t.policy_set(&doc, None);
        t.no("a bad scope", e, RejectReason::InvalidValue);
    }
    for good in ["*", API] {
        assert!(multirepo::is_repo_key(good));
    }
}

// ---- the guard on a second active repository -------------------------------------------------

#[test]
fn a_second_active_repository_needs_every_adapter_key_scoped() {
    // today's registry: the code-host key has no repo
    let mut t = Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": repo("api"), "default_branch": "main"}));
    t.ok(e);
    let e = t.ev(STEWARD, "project.repo_set", None, json!({"repo": repo("web"), "state": "active"}));
    let r = t.log.append_event(&e, t.now).unwrap_err();
    assert_eq!(r.reason, RejectReason::InvalidValue);
    assert_eq!(r.detail.unwrap()["adapter_keys_without_repo"], json!([ADAPTER]), "the detail lists the keys");
    t.tick(1);
    // an archived second repository is no second active one
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("web"), "state": "archived"})), Ok(()));
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("web"), "state": "active"})), Err(RejectReason::InvalidValue));
    // one policy_set scopes the code-host key; then the second repository is accepted
    let mut doc = PolicyDoc { actors: Policy::default_policy().actors, params: None };
    doc.actors.get_mut(ADAPTER).unwrap().repo = Some(API.into());
    let e = t.policy_set(&doc, None);
    t.ok(e);
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("web"), "state": "active"})), Ok(()));
    // while two are active, a registry that unscopes an adapter key is refused
    let doc = PolicyDoc { actors: Policy::default_policy().actors, params: None };
    let e = t.policy_set(&doc, None);
    t.no("unscoping with two active repositories", e, RejectReason::InvalidValue);
    // and a two-repo project.created under today's registry
    let mut s = Scenario::new(Policy::default_policy());
    let e = s.ev(STEWARD, "project.created", None, json!({"name": "p", "repos": [repo("api"), repo("web")]}));
    s.no("two repos, an unscoped adapter key", e, RejectReason::InvalidValue);
}

#[test]
fn an_unscoped_registry_digests_as_before() {
    let p = Policy::default_policy();
    let before = PolicyDoc { actors: p.actors.clone(), params: None }.policy_ref();
    let json = serde_json::to_string(&p.actors).unwrap();
    assert!(!json.contains("\"repo\""), "an absent repo is not serialized");
    let mut scoped = p.actors.clone();
    scoped.get_mut(ADAPTER).unwrap().repo = Some(API.into());
    assert_ne!(PolicyDoc { actors: scoped, params: None }.policy_ref(), before);
    assert!(!p.to_value().as_object().unwrap().contains_key("field_ownership_by_repo"), "the policy document digests as before");
}

// ---- field ownership per repository ----------------------------------------------------------

#[test]
fn field_ownership_by_repo_overrides_one_field_for_one_repository() {
    let mut p = scoped_policy();
    p.field_ownership_by_repo.insert(WEB.into(), [("labels".to_string(), "native".to_string())].into_iter().collect());
    let mut t = two_repos(p);
    let api_i = created(&mut t, PERSON, json!({"kind": "issue", "title": "a"}));
    let web_i = created(&mut t, PERSON, json!({"kind": "issue", "title": "w", "repo": repo("web")}));
    let labels = json!({"patch": {"labels": ["x"]}});
    // api: the project's map (labels → the code host: adapter, steward)
    assert_eq!(reason(&mut t, STRANGER, "node.updated", Some(&api_i), labels.clone()), Ok(()));
    assert_eq!(reason(&mut t, PERSON, "node.updated", Some(&api_i), labels.clone()), Err(RejectReason::FieldNotOwned));
    // web: overridden to native (agent, person, steward)
    assert_eq!(reason(&mut t, STRANGER, "node.updated", Some(&web_i), labels.clone()), Err(RejectReason::FieldNotOwned));
    assert_eq!(reason(&mut t, PERSON, "node.updated", Some(&web_i), labels), Ok(()));
}

#[test]
fn a_native_only_field_cannot_be_overridden_per_repository() {
    let mut doc: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    for f in multirepo::NATIVE_ONLY_FIELDS.iter().chain(multirepo::NOT_OVERRIDABLE_PER_REPO) {
        doc["field_ownership_by_repo"] = json!({WEB: {*f: "github"}});
        let text = serde_json::to_string_pretty(&doc).unwrap();
        let e = Policy::from_json(&text).expect_err(f);
        let msg = describe_error(&text, &e);
        assert!(msg.contains(&format!("overrides `{f}`")) && msg.contains("native only"), "{msg}");
    }
    doc["field_ownership_by_repo"] = json!({"Git.Example.Test/acme/api": {"labels": "native"}});
    let text = doc.to_string();
    let msg = describe_error(&text, &Policy::from_json(&text).unwrap_err());
    assert!(msg.contains("not a repo key") && !msg.contains("Git.Example"), "the key is not quoted: {msg}");
    doc["field_ownership_by_repo"] = json!({});
    doc["actors"][ADAPTER]["repo"] = json!("Upper/Case/Key");
    let text = doc.to_string();
    let msg = describe_error(&text, &Policy::from_json(&text).unwrap_err());
    assert!(msg.contains("actor's `repo`") && !msg.contains("Upper"), "{msg}");
    doc["actors"][ADAPTER]["repo"] = json!(API);
    assert!(Policy::from_json(&doc.to_string()).is_ok(), "a scoped registry entry in the policy file");
}

// ---- node.updated{repo} ---------------------------------------------------------------------

#[test]
fn a_person_or_steward_moves_a_non_change_node_to_another_active_repository() {
    let mut t = two_repos(scoped_policy());
    let issue = created(&mut t, PERSON, json!({"kind": "issue", "title": "i"}));
    let change = created(&mut t, PERSON, json!({"kind": "change", "title": "c", "repo": repo("api")}));
    let to_web = json!({"patch": {"repo": repo("web")}});
    assert_eq!(reason(&mut t, AGENT_A, "node.updated", Some(&issue), to_web.clone()), Err(RejectReason::FieldNotOwned), "not agents");
    assert_eq!(reason(&mut t, PERSON, "node.updated", Some(&issue), to_web.clone()), Ok(()));
    assert_eq!(key_of(t.log.node(&issue).unwrap()).as_deref(), Some(WEB));
    assert_eq!(reason(&mut t, STEWARD, "node.updated", Some(&change), to_web.clone()), Err(RejectReason::InvalidValue), "a change's repository never changes");
    assert_eq!(reason(&mut t, PERSON, "node.updated", Some(&issue), json!({"patch": {"repo": repo("nowhere")}})), Err(RejectReason::InvalidValue));
    assert_eq!(reason(&mut t, PERSON, "node.updated", Some(&issue), json!({"patch": {"repo": "git.example.test/acme-fixture/api"}})), Err(RejectReason::InvalidValue));
    let mut extra = repo("api");
    extra["default_branch"] = json!("main");
    assert_eq!(reason(&mut t, PERSON, "node.updated", Some(&issue), json!({"patch": {"repo": extra}})), Err(RejectReason::InvalidValue), "exactly host, owner, name");
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("docs"), "state": "archived"})), Ok(()));
    assert_eq!(reason(&mut t, PERSON, "node.updated", Some(&issue), json!({"patch": {"repo": repo("docs")}})), Err(RejectReason::InvalidValue), "archived");
}

#[test]
fn a_steward_corrects_a_migrated_change_to_its_prs_repository() {
    // in a single-repo log a change whose pr names another repository resolved to the primary
    let mut t = Scenario::new(scoped_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": repo("api")}));
    t.ok(e);
    let change = created(&mut t, PERSON, json!({"kind": "change", "title": "c", "pr": {"host": "git.example.test", "owner": "acme-fixture", "repo": "web", "number": 4}}));
    assert_eq!(key_of(t.log.node(&change).unwrap()).as_deref(), Some(API));
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("web"), "state": "active"})), Ok(()));
    assert_eq!(reason(&mut t, PERSON, "node.updated", Some(&change), json!({"patch": {"repo": repo("web")}})), Err(RejectReason::InvalidValue), "a steward only");
    assert_eq!(reason(&mut t, STEWARD, "node.updated", Some(&change), json!({"patch": {"repo": repo("docs")}})), Err(RejectReason::InvalidValue), "to the pr's only");
    assert_eq!(reason(&mut t, STEWARD, "node.updated", Some(&change), json!({"patch": {"repo": repo("web")}})), Ok(()));
    assert_eq!(key_of(t.log.node(&change).unwrap()).as_deref(), Some(WEB));
    assert_eq!(reason(&mut t, STEWARD, "node.updated", Some(&change), json!({"patch": {"repo": repo("api")}})), Err(RejectReason::InvalidValue), "corrected: fixed again");
}

// ---- next() and claim_next unchanged ---------------------------------------------------------

fn ranked(two: bool) -> (Vec<String>, String) {
    let mut t = if two { two_repos(scoped_policy()) } else {
        let mut t = Scenario::new(scoped_policy());
        let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": repo("api")}));
        t.ok(e);
        t
    };
    for (i, sev) in ["low", "critical", "medium", "high", "critical", "low"].iter().enumerate() {
        let r = if two && i % 2 == 1 { repo("web") } else { repo("api") };
        let id = t.node_id();
        let e = t.ev(SYSTEM, "node.created", Some(&id), json!({"kind": "issue", "title": format!("i{i}"), "severity": sev, "repo": r}));
        t.ok(e);
    }
    let now = t.now;
    let order: Vec<String> = t.log.next(None, 100, None, now).iter().map(|v| v["node"].as_str().unwrap().to_string()).collect();
    let signer = t.keys.by_pubkey(AGENT_A).unwrap().clone();
    let got = t
        .log
        .claim_next(AGENT_A, &ClaimFilter::default(), &Reservations::new(), now, |n| serde_json::to_string(&signer.builder(now, "claim.taken", PROJECT, "cn-1").node(n).content(json!({"intent": "fix"})).sign(&signer.secret())).unwrap())
        .unwrap()
        .unwrap();
    (order, got.node)
}

#[test]
fn next_and_claim_next_rank_a_two_repo_project_as_the_same_nodes_in_one() {
    let (one, one_pick) = ranked(false);
    let (two, two_pick) = ranked(true);
    assert_eq!(one.len(), 6);
    assert_eq!(one, two, "the repository is no ranking input and no filter");
    assert_eq!((one_pick.as_str(), two_pick.as_str()), (one[0].as_str(), one[0].as_str()));
}

#[test]
fn the_guard_also_reads_registry_versions_scheduled_for_later() {
    // a scoped registry in force, and an unscoped one scheduled (effective_from_seq far ahead)
    // while one repository is active: the policy_set is accepted then, the second repository is not
    let mut t = Scenario::new(scoped_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": repo("api")}));
    t.ok(e);
    let doc = PolicyDoc { actors: Policy::default_policy().actors, params: None };
    let e = t.policy_set(&doc, Some(1_000));
    t.ok(e);
    assert_eq!(reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("web"), "state": "active"})), Err(RejectReason::InvalidValue));
}

#[test]
fn an_unscoped_registry_hidden_behind_a_later_scheduled_one_is_guarded() {
    let mut t = Scenario::new(scoped_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": repo("api")}));
    t.ok(e);
    let scoped = PolicyDoc { actors: scoped_policy().actors, params: None };
    let e = t.policy_set(&scoped, Some(1_000));
    t.ok(e);
    let unscoped = PolicyDoc { actors: Policy::default_policy().actors, params: None };
    let e = t.policy_set(&unscoped, None);
    t.ok(e);
    assert_eq!(
        reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("web"), "state": "active"})),
        Err(RejectReason::InvalidValue),
    );
}

#[test]
fn scoped_versions_queued_behind_a_later_one_still_admit_a_second_repo() {
    let mut t = Scenario::new(scoped_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": repo("api")}));
    t.ok(e);
    let scoped = PolicyDoc { actors: scoped_policy().actors, params: None };
    let e = t.policy_set(&scoped, Some(1_000));
    t.ok(e);
    let e = t.policy_set(&scoped, None);
    t.ok(e);
    assert_eq!(
        reason(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("web"), "state": "active"})),
        Ok(()),
    );
}

//! The migration of a single-repo log. `multi_repo_rebuild.rs` shows the `NODE_STATE_VERSION` bump
//! rebuilds a store from before it and every node gains the primary repository; this file adds the
//! store check. A change whose `pr` names another repository than the project's single one resolves
//! to the primary (so the repo scope check always has a repository to compare) and is flagged by
//! `FjallStore::repo_flags` (and `sharedcontext-store-check`'s `repo_flags`), before and after the
//! rebuild alike; a change on the project's repository is not. Once a steward lists the `pr`'s
//! repository and corrects the change with `node.updated{repo}`, the flag is gone.

use serde_json::{json, Value};
use sharedcontext::store::testkit::Gen;
use sharedcontext::store::{FjallStore, StoreConfig};
use sharedcontext::work::fixture::{PERSON, STEWARD};
use sharedcontext::work::multirepo::RepoFlag;
use sharedcontext::work::types::PolicyDoc;

const API: &str = "git.example.test/acme-fixture/api";
const FORK: &str = "git.example.test/someone/fork";

fn config(dir: &std::path::Path) -> StoreConfig {
    StoreConfig::for_tests(dir, sharedcontext::store::testkit::policy())
}

fn repo(owner: &str, name: &str) -> Value {
    json!({"host": "git.example.test", "owner": owner, "name": name})
}

fn pr(owner: &str, name: &str, number: u64) -> Value {
    json!({"host": "git.example.test", "owner": owner, "repo": name, "number": number})
}

/// What a binary without multi-repo support left: node state without `repo`, the marker at 2.
fn downgrade_to_v2(dir: &std::path::Path) {
    let db = fjall::Database::builder(dir).open().unwrap();
    let meta = db.keyspace("meta", fjall::KeyspaceCreateOptions::default).unwrap();
    meta.insert("node_state_version", 2u32.to_be_bytes()).unwrap();
    let ns = db.keyspace("node_state", fjall::KeyspaceCreateOptions::default).unwrap();
    let entries: Vec<(Vec<u8>, Vec<u8>)> = ns.iter().map(|g| { let (k, v) = g.into_inner().unwrap(); (k.to_vec(), v.to_vec()) }).collect();
    for (k, v) in entries {
        let mut e: Value = serde_json::from_slice(&v).unwrap();
        e["node"].as_object_mut().unwrap().remove("repo");
        e["v"] = json!(2);
        ns.insert(k, serde_json::to_vec(&e).unwrap()).unwrap();
    }
    db.persist(fjall::PersistMode::SyncAll).unwrap();
}

fn append(store: &FjallStore, evs: Vec<String>) {
    let rs = store.append_batch(evs).unwrap();
    assert!(rs.iter().all(|r| r.is_ok()), "{:?}", rs.iter().find(|r| r.is_err()));
}

#[test]
fn a_change_whose_pr_names_another_repository_resolves_to_the_primary_and_is_flagged() {
    let tmp = tempfile::tempdir().unwrap();
    let store = FjallStore::open(config(tmp.path())).unwrap();
    let mut g = Gen::new("mr11");
    let mut evs = vec![g.project_created_with(json!({"repo": repo("acme-fixture", "api")}))];
    let on_api = g.node_id();
    evs.push(g.event(PERSON, "node.created", Some(&on_api), json!({"kind": "change", "title": "on the project's repository", "pr": pr("acme-fixture", "api", 1)})));
    let on_fork = g.node_id();
    evs.push(g.event(PERSON, "node.created", Some(&on_fork), json!({"kind": "change", "title": "on a fork", "pr": pr("someone", "fork", 2)})));
    let no_pr = g.node_id();
    evs.push(g.event(PERSON, "node.created", Some(&no_pr), json!({"kind": "change", "title": "no pull request yet"})));
    for _ in 0..5 {
        evs.extend(g.node_script(1));
    }
    append(&store, evs);
    let flag = RepoFlag { node: on_fork.clone(), repo: API.into(), pr_repo: FORK.into() };
    let primary = |s: &FjallStore| s.node_state_dump().unwrap().values().all(|e| e.node.repo.as_ref().map(|r| r.key()).as_deref() == Some(API));
    assert!(primary(&store), "every node resolves to the primary, the fork's change too");
    assert_eq!(store.repo_flags().unwrap(), vec![flag.clone()], "only the change whose pr names another repository");
    drop(store);

    // the bump's rebuild (part A) reaches the same resolution, and the check flags the same change
    downgrade_to_v2(tmp.path());
    let (store, report) = FjallStore::open_with_report(config(tmp.path())).unwrap();
    assert!(report.node_state_rebuilt);
    assert!(primary(&store));
    assert_eq!(store.repo_flags().unwrap(), vec![flag]);
    assert!(store.check_node_state().unwrap().is_empty(), "a flag is not a derived-state difference");
    let head = store.head();
    assert!(store.close());
    drop(store);

    // the operator's check reports it, and still passes
    // the store was written with placeholder signatures (`StoreConfig::for_tests`)
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sharedcontext-store-check")).arg(tmp.path()).arg(head.to_string()).arg("--placeholder-signatures").output().unwrap();
    let line: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)));
    assert_eq!(out.status.code(), Some(0), "{line}");
    assert_eq!((&line["pass"], &line["repo_flags"]), (&json!(true), &json!(1)), "{line}");
    assert_eq!(line["first_repo_flags"], json!([{"node": on_fork, "repo": API, "pr_repo": FORK}]));
    let store = FjallStore::open(config(tmp.path())).unwrap();

    // the steward's correction: scope the adapter keys (the guard on a second active
    // repository), list the fork, move the change to its pr's repository; the flag is gone
    let mut actors = store.current_registry().unwrap().actors;
    for a in actors.values_mut().filter(|a| a.role == "adapter") {
        a.repo = Some(API.into());
    }
    let doc = PolicyDoc { actors, params: None };
    let evs = vec![
        g.event(STEWARD, "project.policy_set", None, json!({"policy_ref": doc.policy_ref(), "actors": doc.actors})),
        g.event(STEWARD, "project.repo_set", None, json!({"repo": repo("someone", "fork"), "state": "active"})),
        g.event(STEWARD, "node.updated", Some(&on_fork), json!({"patch": {"repo": repo("someone", "fork")}})),
    ];
    append(&store, evs);
    assert_eq!(store.node_state_dump().unwrap()[&on_fork].node.repo.as_ref().unwrap().key(), FORK);
    assert_eq!(store.repo_flags().unwrap(), vec![], "corrected");
    assert!(store.check_node_state().unwrap().is_empty());
}

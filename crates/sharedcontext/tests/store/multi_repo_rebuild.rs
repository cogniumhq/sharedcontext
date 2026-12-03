//! `NODE_STATE_VERSION` 3 adds `NodeState.repo`. A store written before it (node state without
//! `repo`, the version marker at 2) rebuilds on its first open, and every node gains the project's
//! primary repository; a clean reopen does not rebuild again.

use serde_json::{json, Value};
use sharedcontext::store::record::NODE_STATE_VERSION;
use sharedcontext::store::testkit::Gen;
use sharedcontext::store::{FjallStore, StoreConfig};

const API: &str = "git.example.test/acme-fixture/api";

fn config(dir: &std::path::Path) -> StoreConfig {
    StoreConfig::for_tests(dir, sharedcontext::store::testkit::policy())
}

#[test]
fn a_store_from_before_the_bump_rebuilds_and_every_node_gains_the_primary_repo() {
    assert_eq!(NODE_STATE_VERSION, 3);
    let tmp = tempfile::tempdir().unwrap();
    let store = FjallStore::open(config(tmp.path())).unwrap();
    let mut g = Gen::new("t28");
    let mut evs = vec![g.project_created_with(json!({"repo": {"host": "git.example.test", "owner": "acme-fixture", "name": "api"}}))];
    for _ in 0..20 {
        evs.extend(g.node_script(2));
    }
    let rs = store.append_batch(evs).unwrap();
    assert!(rs.iter().all(|r| r.is_ok()), "{:?}", rs.iter().find(|r| r.is_err()));
    let now = store.node_state_dump().unwrap();
    assert!(now.len() >= 20 && now.values().all(|e| e.node.repo.as_ref().map(|r| r.key()).as_deref() == Some(API)), "folded now: every node has the primary");
    drop(store);

    // what a binary before multi-repo support left: node state without `repo`, the marker at 2
    {
        let db = fjall::Database::builder(tmp.path()).open().unwrap();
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

    let (store, report) = FjallStore::open_with_report(config(tmp.path())).unwrap();
    assert!(report.node_state_rebuilt, "the version marker forces the rebuild");
    let rebuilt = store.node_state_dump().unwrap();
    assert_eq!(rebuilt.len(), now.len());
    for (k, e) in &now {
        assert_eq!(&rebuilt[k].node, &e.node, "node {k}: as folded now, repo included");
    }
    assert!(store.check_node_state().unwrap().is_empty());
    drop(store);
    let (_store, report) = FjallStore::open_with_report(config(tmp.path())).unwrap();
    assert!(!report.node_state_rebuilt, "a clean reopen does not rebuild");
}

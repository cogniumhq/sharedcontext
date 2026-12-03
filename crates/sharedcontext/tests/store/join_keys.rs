//! sharedcontext/1.3 org binding through the store: the service's org (`StoreConfig::org_binding`,
//! set by the ticket service from its `auth.org`) reaches core's admission and checks
//! `project.created.org_id` when the policy's `join_keys.enabled` is on; off, `org_id` is an
//! unknown field as before. Nothing on disk records the binding.

use serde_json::{json, Value};
use std::path::Path;
use sharedcontext::work::fixture::{Keyring, PROJECT};
use sharedcontext::work::join_keys::OrgBinding;
use sharedcontext::work::policy::Policy;
use sharedcontext::work::{EventBuilder, RejectReason};
use sharedcontext::store::{FjallStore, PortError, SharedContext, StoreConfig};

const T: u64 = 1_761_400_000;

fn policy(on: bool) -> Policy {
    let mut doc: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    if on {
        doc["join_keys"] = json!({"enabled": true});
    }
    Policy::from_json(&doc.to_string()).unwrap()
}

fn created(keys: &Keyring, content: Value) -> String {
    let s = keys.by_label("steward").unwrap();
    EventBuilder::new(&s.pubkey(), T, "project.created", PROJECT, "boot-project").content(content).sign(&s.secret()).to_json()
}

fn open(dir: &Path, on: bool, org: OrgBinding) -> FjallStore {
    FjallStore::open(StoreConfig::new(dir, policy(on)).system_signer(Keyring::fixture().system()).org_binding(org)).unwrap()
}

fn reason(r: Result<sharedcontext::store::Appended, PortError>) -> RejectReason {
    match r {
        Err(PortError::Reject(r)) => r.reason,
        other => panic!("expected a reject, got {other:?}"),
    }
}

#[test]
fn the_services_org_binds_the_log() {
    let keys = Keyring::fixture();
    assert_eq!(StoreConfig::new(Path::new("/nonexistent"), Policy::default_policy()).org_binding, OrgBinding::Unbound, "unbound by default in the library");
    // a single-org service: another org refused, its own and none accepted
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), true, OrgBinding::Single("org_a".into()));
    assert_eq!(reason(s.append(&created(&keys, json!({"name": "p", "org_id": "org_b"})))), RejectReason::InvalidValue);
    s.append(&created(&keys, json!({"name": "p", "org_id": "org_a"}))).unwrap();
    assert_eq!(s.project_info().unwrap().unwrap().org_id.as_deref(), Some("org_a"));
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), true, OrgBinding::Single("org_a".into()));
    s.append(&created(&keys, json!({"name": "p"}))).unwrap();
    assert_eq!(s.project_info().unwrap().unwrap().org_id, None, "an old writer: bound by the config");
    // off: org_id is unknown, whatever the binding
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path(), false, OrgBinding::Single("org_a".into()));
    assert_eq!(reason(s.append(&created(&keys, json!({"name": "p", "org_id": "org_a"})))), RejectReason::UnknownField);
}

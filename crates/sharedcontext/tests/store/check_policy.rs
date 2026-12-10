//! The store records the policy it was created with (`meta/policy`), and
//! `sharedcontext-store-check` folds under it. Before, the checker always folded under the test
//! policy, so a store written under any other policy (a scale run's: its own actor registry) failed
//! on every frame's recorded policy version and was reported as `node_state_ok: false`, although
//! its derived state was consistent.

use serde_json::Value;
use std::path::Path;
use std::process::Command;
use sharedcontext::store::testkit::{policy as test_policy, Gen};
use sharedcontext::store::{FjallStore, ShipError, StoreConfig, StorePolicy};

/// Not the test policy: its registry has one more actor and other rate limits (as a scale run's
/// registry differs), so its document digest, and every policy version, differs.
fn other_policy() -> sharedcontext::work::policy::Policy {
    let mut p = test_policy();
    let some = p.actors.values().next().unwrap().clone();
    p.actors.insert("ab".repeat(32), some);
    for a in p.actors.values_mut() {
        a.limits.events_per_min = 9_000_000;
    }
    assert_ne!(p.digest(), test_policy().digest());
    p
}

/// A store written under `policy`; returns its head.
fn write_store(dir: &Path, policy: sharedcontext::work::policy::Policy) -> u64 {
    let store = FjallStore::open(StoreConfig::for_tests(dir, policy)).unwrap();
    for r in store.append_batch(Gen::new("chk").script(60, 2)).unwrap() {
        assert!(r.is_ok(), "{r:?}");
    }
    let head = store.head();
    drop(store);
    head
}

fn check(dir: &Path, head: u64, extra: &[&str]) -> (i32, Value) {
    // the stores here are written with placeholder signatures (`StoreConfig::for_tests`)
    let out = Command::new(env!("CARGO_BIN_EXE_sharedcontext-store-check")).arg(dir).arg(head.to_string()).arg("--placeholder-signatures").args(extra).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    (out.status.code().unwrap(), serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}")))
}

fn write_policy(dir: &Path, name: &str, p: &sharedcontext::work::policy::Policy) -> String {
    let f = dir.join(name);
    std::fs::write(&f, serde_json::to_vec(&p.to_value()).unwrap()).unwrap();
    f.to_string_lossy().into_owned()
}

#[test]
fn a_store_written_under_a_non_test_policy_checks_clean() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("store");
    let head = write_store(&dir, other_policy());
    assert!(head >= 60, "{head}");
    let (code, r) = check(&dir, head, &[]);
    assert_eq!(code, 0, "{r}");
    assert_eq!((r["pass"].as_bool(), r["node_state_ok"].as_bool(), r["policy_ok"].as_bool()), (Some(true), Some(true), Some(true)), "{r}");
    assert_eq!((r["policy"].as_str(), r["store_policy"].as_str(), r["policy_issues"].as_u64()), (Some("recorded"), Some("from_store"), Some(0)));
    // the test policy's store, as the crash and power-loss writers make, checks clean the same way
    let dir2 = tmp.path().join("test-store");
    let head2 = write_store(&dir2, test_policy());
    let (code, r) = check(&dir2, head2, &[]);
    assert_eq!((code, r["policy"].as_str()), (0, Some("recorded")), "{r}");
}

#[test]
fn a_policy_mismatch_is_reported_as_such_not_as_a_node_state_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("store");
    let head = write_store(&dir, other_policy());
    let wrong = write_policy(tmp.path(), "test-policy.json", &test_policy());
    let right = write_policy(tmp.path(), "other-policy.json", &other_policy());

    // --policy that is not the recorded one: a mismatch, exit 3, refused before the derived state
    // is loaded or rebuilt. With `meta/fold` gone the store needs a rebuild: the refused run must
    // not do it (under the wrong policy), so the next, right run is the one that rebuilds.
    {
        let store = FjallStore::open(StoreConfig::for_tests(&dir, other_policy())).unwrap();
        store.keyspaces().meta.remove("fold").unwrap();
        drop(store);
    }
    let (code, r) = check(&dir, head, &["--policy", &wrong]);
    assert_eq!(code, 3, "{r}");
    assert_eq!((r["pass"].as_bool(), r["policy_ok"].as_bool(), r["store_policy"].as_str()), (Some(false), Some(false), Some("differs")), "{r}");
    assert!(r["node_state_ok"].is_null(), "{r}");
    assert_eq!((r["recorded_policy"].as_str(), r["given_policy"].as_str()), (Some(other_policy().digest().as_str()), Some(test_policy().digest().as_str())));
    assert!(r["hint"].as_str().unwrap().contains("--policy"));
    let (code, r) = check(&dir, head, &["--policy", &right]);
    assert_eq!((code, r["store_policy"].as_str(), r["policy"].as_str()), (0, Some("matches"), Some("flag")), "{r}");
    assert_eq!(r["rebuilt"].as_bool(), Some(true), "the refused run left the rebuild to this one: {r}");

    // a store created before `meta/policy` existed: the checker falls back to the test policy and
    // every frame's policy version differs: a mismatch (as a scale run's store reported), clean
    // with --policy
    {
        let store = FjallStore::open(StoreConfig::for_tests(&dir, other_policy())).unwrap();
        store.keyspaces().meta.remove("policy").unwrap();
        drop(store);
    }
    let (code, r) = check(&dir, head, &[]);
    assert_eq!(code, 3, "{r}");
    assert_eq!((r["policy"].as_str(), r["store_policy"].as_str(), r["policy_issues"].as_u64()), (Some("testkit"), Some("not_recorded"), Some(head)), "{r}");
    assert!(r["node_state_ok"].is_null());
    assert!(r["first_issues"][0].as_str().unwrap().starts_with("seq 1: policy version "), "{r}");
    let (code, r) = check(&dir, head, &["--policy", &right]);
    assert_eq!((code, r["node_state_ok"].as_bool(), r["store_policy"].as_str()), (0, Some(true), Some("not_recorded")), "{r}");
    // a checker never records a policy into a store that has events
    let (_, r) = check(&dir, head, &[]);
    assert_eq!(r["store_policy"].as_str(), Some("not_recorded"));
}

#[test]
fn open_reports_how_its_policy_relates_to_the_recorded_one() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("store");
    let (store, rep) = FjallStore::open_with_report(StoreConfig::for_tests(&dir, other_policy())).unwrap();
    assert_eq!(rep.policy, StorePolicy::Matches, "a fresh store records the opener's policy");
    store.append_batch(Gen::new("rep").script(5, 1)).unwrap();
    drop(store);
    let (store, rep) = FjallStore::open_with_report(StoreConfig::for_tests(&dir, other_policy())).unwrap();
    assert_eq!(rep.policy, StorePolicy::Matches);
    drop(store);
    let (store, rep) = FjallStore::open_with_report(StoreConfig::for_tests(&dir, test_policy())).unwrap();
    assert_eq!(rep.policy, StorePolicy::Differs, "opened under another policy: said, not refused");
    assert!(!store.check_node_state().unwrap().is_empty(), "and its check fails on the policy versions");
    drop(store);
    let (store, rep) = FjallStore::open_with_report(StoreConfig::for_tests(&dir, test_policy()).policy_from_store()).unwrap();
    assert_eq!(rep.policy, StorePolicy::FromStore);
    assert_eq!(store.policy().digest(), other_policy().digest(), "the recorded policy, not the config's");
    assert!(store.check_node_state().unwrap().is_empty());
    drop(store);
}

/// The two opt-in refusals a production service uses. Both come before any derived state
/// is read, and neither changes the store: without the flags the same store opens as before.
#[test]
fn the_policy_refusals_are_opt_in_and_change_nothing() {
    use sharedcontext::store::StoreError;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("store");
    let strict = |p: sharedcontext::work::policy::Policy| StoreConfig::for_tests(&dir, p).refuse_policy_mismatch().refuse_unrecorded_policy();
    // an empty store records the opener's policy even with the flags
    let (store, rep) = FjallStore::open_with_report(strict(other_policy())).unwrap();
    assert_eq!(rep.policy, StorePolicy::Matches);
    store.append_batch(Gen::new("ref").script(5, 1)).unwrap();
    drop(store);
    match FjallStore::open(strict(test_policy())) {
        Err(StoreError::PolicyMismatch { recorded, given }) => assert_eq!((recorded, given), (other_policy().digest(), test_policy().digest())),
        other => panic!("{:?}", other.map(|_| ())),
    }
    // a store with events and no record
    {
        let store = FjallStore::open(StoreConfig::for_tests(&dir, other_policy())).unwrap();
        store.keyspaces().meta.remove("policy").unwrap();
        drop(store);
    }
    match FjallStore::open(strict(other_policy())) {
        Err(StoreError::PolicyNotRecorded { given }) => assert_eq!(given, other_policy().digest()),
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert!(FjallStore::open(StoreConfig::for_tests(&dir, other_policy()).refuse_unrecorded_policy()).is_err());
    let (store, rep) = FjallStore::open_with_report(StoreConfig::for_tests(&dir, other_policy())).unwrap();
    assert_eq!(rep.policy, StorePolicy::NotRecorded, "without the flag: unchecked, as before");
    assert!(store.keyspaces().meta.get("policy").unwrap().is_none(), "and the refused opens recorded nothing");
    drop(store);
}

/// A restore from manifests that name no policy records none. Its frames were written under the
/// source's policy, which those segments do not carry, so recording the restorer's would make the
/// checker fail a correct restore. It checks as a store that records none: clean with `--policy`.
/// (Manifests that name one record it: `a_restored_store_records_the_shipped_policy`.)
#[tokio::test]
async fn a_restored_store_records_no_policy() {
    use object_store::local::LocalFileSystem;
    use object_store::ObjectStore;
    use std::sync::Arc;
    let tmp = tempfile::tempdir().unwrap();
    let (src_dir, obj_dir, dst_dir) = (tmp.path().join("src"), tmp.path().join("obj"), tmp.path().join("dst"));
    std::fs::create_dir_all(&obj_dir).unwrap();
    let objects: Arc<dyn ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(&obj_dir).unwrap());
    let src = Arc::new(FjallStore::open(StoreConfig::for_tests(&src_dir, other_policy())).unwrap());
    src.append_batch(Gen::new("rst").script(40, 2)).unwrap();
    let head = src.head();
    sharedcontext::store::Shipper::new(src.clone(), objects.clone(), "t/log").ship().await.unwrap().unwrap();
    drop(src);
    // manifests as an older shipper wrote them: no policy digest, no policy document
    for e in std::fs::read_dir(obj_dir.join("t/log")).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_str().unwrap().to_string();
        if name.starts_with("policy-") {
            std::fs::remove_file(&p).unwrap();
        } else if name.starts_with("seg-") && name.ends_with(".json") {
            let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            assert!(m.as_object_mut().unwrap().remove("policy_digest").is_some(), "the shipper names the digest");
            std::fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
        }
    }
    // restored by a side holding another policy (the test one)
    let (dst, rep) = sharedcontext::store::restore_with_report(objects, "t/log", StoreConfig::for_tests(&dst_dir, test_policy())).await.unwrap();
    assert_eq!((rep.head, rep.policy_digest.as_deref()), (head, None));
    assert!(dst.keyspaces().meta.get("policy").unwrap().is_none(), "the restorer's policy is not recorded");
    drop(dst);
    let (code, r) = check(&dst_dir, head, &[]);
    assert_eq!((code, r["store_policy"].as_str(), r["policy"].as_str()), (3, Some("not_recorded"), Some("testkit")), "{r}");
    let right = write_policy(tmp.path(), "other-policy.json", &other_policy());
    let (code, r) = check(&dst_dir, head, &["--policy", &right]);
    assert_eq!((code, r["node_state_ok"].as_bool()), (0, Some(true)), "{r}");
    // and a later open still records nothing: the store has events
    let (store, rep) = FjallStore::open_with_report(StoreConfig::for_tests(&dst_dir, other_policy())).unwrap();
    assert_eq!(rep.policy, StorePolicy::NotRecorded);
    drop(store);
}

/// The shipper writes the store's policy document beside the segments, once per digest,
/// and names its digest in every manifest; a restore replays under it and records it, so the
/// restored store checks clean with no `--policy`, whatever policy the restoring side holds.
#[tokio::test]
async fn a_restored_store_records_the_shipped_policy() {
    use object_store::local::LocalFileSystem;
    use object_store::ObjectStore;
    use std::sync::Arc;
    let tmp = tempfile::tempdir().unwrap();
    let (src_dir, obj_dir, dst_dir) = (tmp.path().join("src"), tmp.path().join("obj"), tmp.path().join("dst"));
    std::fs::create_dir_all(&obj_dir).unwrap();
    let objects: Arc<dyn ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(&obj_dir).unwrap());
    let src = Arc::new(FjallStore::open(StoreConfig::for_tests(&src_dir, other_policy())).unwrap());
    let shipper = sharedcontext::store::Shipper::new(src.clone(), objects.clone(), "t/log");
    let mut g = Gen::new("rsp");
    let script = g.script(60, 2);
    src.append_batch(script[..30].to_vec()).unwrap();
    shipper.ship().await.unwrap().unwrap();
    src.append_batch(script[30..].to_vec()).unwrap();
    let shipped = shipper.ship().await.unwrap().unwrap();
    let head = src.head();
    drop(shipper);
    drop(src);
    let digest = other_policy().digest();
    assert_eq!(shipped.manifests[0].policy_digest.as_deref(), Some(digest.as_str()));
    let docs: Vec<String> = std::fs::read_dir(obj_dir.join("t/log")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.starts_with("policy-")).collect();
    assert_eq!(docs, vec![format!("policy-{}.json", digest.strip_prefix("sha256:").unwrap())], "one document per digest");
    // the restorer holds another policy (the test one): refused by default, before any directory
    // is opened (the bucket does not supply the trust root), and refused under a wrong pin
    let refused = sharedcontext::store::restore_with_report(objects.clone(), "t/log", StoreConfig::for_tests(&dst_dir, test_policy())).await.err().expect("refused without a pin");
    assert!(matches!(&refused, ShipError::PolicyNotPinned { shipped, given } if *shipped == digest && *given == test_policy().digest()), "{refused}");
    assert!(!dst_dir.exists(), "nothing opened");
    let wrong = test_policy().digest();
    let refused = sharedcontext::store::restore_pinned(objects.clone(), "t/log", StoreConfig::for_tests(&dst_dir, test_policy()), Some(&wrong)).await.err().expect("refused under a wrong pin");
    assert!(matches!(&refused, ShipError::PolicyPinMismatch { pin, shipped } if *pin == wrong && shipped.as_deref() == Some(digest.as_str())), "{refused}");
    assert!(!dst_dir.exists(), "nothing opened");
    // accepted only under the exact pin
    let (dst, rep) = sharedcontext::store::restore_pinned(objects.clone(), "t/log", StoreConfig::for_tests(&dst_dir, test_policy()), Some(&digest)).await.unwrap();
    assert_eq!((rep.head, rep.last_manifest_seq, rep.policy_digest.as_deref(), rep.given_policy_differs), (head, head, Some(digest.as_str()), true));
    assert_eq!(dst.recorded_policy().unwrap().map(|p| p.digest()), Some(digest.clone()), "the shipped policy is recorded");
    assert!(dst.check_node_state().unwrap().is_empty());
    drop(dst);
    let (code, r) = check(&dst_dir, head, &[]);
    assert_eq!((code, r["node_state_ok"].as_bool()), (0, Some(true)), "{r}");
    // a tampered policy document is refused
    let p = obj_dir.join("t/log").join(&docs[0]);
    std::fs::write(&p, serde_json::to_vec(&test_policy().to_value()).unwrap()).unwrap();
    let err = sharedcontext::store::restore_pinned(objects, "t/log", StoreConfig::for_tests(tmp.path().join("dst2"), test_policy()), Some(&digest)).await.err().expect("refused");
    assert!(err.to_string().contains("digest"), "{err}");
}

/// Ship a log under `other_policy()` into `<tmp>/obj` under `t/log`; returns the manifest paths.
async fn shipped_log(tmp: &std::path::Path) -> (std::sync::Arc<dyn object_store::ObjectStore>, Vec<std::path::PathBuf>) {
    use object_store::local::LocalFileSystem;
    use std::sync::Arc;
    let obj_dir = tmp.join("obj");
    std::fs::create_dir_all(&obj_dir).unwrap();
    let objects: Arc<dyn object_store::ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(&obj_dir).unwrap());
    let src = Arc::new(FjallStore::open(StoreConfig::for_tests(tmp.join("src"), other_policy())).unwrap());
    let shipper = sharedcontext::store::Shipper::new(src.clone(), objects.clone(), "t/log");
    let script = Gen::new("sub").script(40, 2);
    src.append_batch(script[..20].to_vec()).unwrap();
    shipper.ship().await.unwrap().unwrap();
    src.append_batch(script[20..].to_vec()).unwrap();
    shipper.ship().await.unwrap().unwrap();
    drop(shipper);
    drop(src);
    let mut manifests: Vec<_> = std::fs::read_dir(obj_dir.join("t/log")).unwrap().map(|e| e.unwrap().path()).filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with("seg-") && p.extension().is_some_and(|x| x == "json")).collect();
    manifests.sort();
    assert!(manifests.len() >= 2, "two ships, two manifests");
    (objects, manifests)
}

fn set_manifest_digest(p: &std::path::Path, digest: &str) {
    let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    m["policy_digest"] = serde_json::json!(digest);
    std::fs::write(p, serde_json::to_vec(&m).unwrap()).unwrap();
}

/// Whoever can write the prefix can replace the manifests and the policy document together (a
/// registry of their own from seq 1). A restorer holding its own policy refuses that pair by
/// default; only a pin of the exact shipped digest lets it through.
#[tokio::test]
async fn a_substituted_manifest_and_policy_pair_is_refused_unless_pinned() {
    let tmp = tempfile::tempdir().unwrap();
    let (objects, _) = shipped_log(tmp.path()).await;
    let (shipped, mine) = (other_policy().digest(), test_policy().digest());
    // the restorer's own policy is test_policy(): the bucket's pair (other_policy) is a substitute
    let dst = tmp.path().join("dst");
    let err = sharedcontext::store::restore(objects.clone(), "t/log", StoreConfig::for_tests(&dst, test_policy())).await.err().expect("refused by default");
    assert!(matches!(&err, ShipError::PolicyNotPinned { shipped: s, given: g } if *s == shipped && *g == mine), "{err}");
    assert!(!dst.exists(), "refused before any directory is opened");
    let err = sharedcontext::store::restore_pinned(objects.clone(), "t/log", StoreConfig::for_tests(&dst, test_policy()), Some(&mine)).await.err().expect("a wrong pin is refused");
    assert!(matches!(err, ShipError::PolicyPinMismatch { .. }), "{err}");
    let (store, rep) = sharedcontext::store::restore_pinned(objects.clone(), "t/log", StoreConfig::for_tests(&dst, test_policy()), Some(&shipped)).await.unwrap();
    assert!(rep.given_policy_differs && rep.policy_digest.as_deref() == Some(shipped.as_str()));
    drop(store);
    // the restorer that holds the shipped policy needs no pin
    let (store, rep) = sharedcontext::store::restore_with_report(objects, "t/log", StoreConfig::for_tests(tmp.path().join("dst-same"), other_policy())).await.unwrap();
    assert!(!rep.given_policy_differs);
    drop(store);
}

/// Manifests naming two policy digests are refused (one store records one policy), and so is a
/// `policy_digest` that is not `sha256:<64 hex>`, before it is used in an object path.
#[tokio::test]
async fn manifests_naming_two_digests_or_a_malformed_one_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (objects, manifests) = shipped_log(tmp.path()).await;
    let shipped = other_policy().digest();
    let second = test_policy().digest();
    set_manifest_digest(&manifests[1], &second);
    for pin in [None, Some(shipped.as_str()), Some(second.as_str())] {
        let err = sharedcontext::store::restore_pinned(objects.clone(), "t/log", StoreConfig::for_tests(tmp.path().join("dst"), other_policy()), pin).await.err().expect("two digests refused");
        assert!(err.to_string().contains("2 policy digests"), "{err}");
    }
    let (long, upper) = (format!("{shipped}0"), shipped.to_uppercase());
    for bad in ["sha256:../../escape", "sha256:ABCDEF", long.as_str(), upper.as_str(), "md5:00"] {
        set_manifest_digest(&manifests[1], bad);
        let err = sharedcontext::store::restore_pinned(objects.clone(), "t/log", StoreConfig::for_tests(tmp.path().join("dst"), other_policy()), Some(&shipped)).await.err().expect("malformed digest refused");
        assert!(err.to_string().contains("policy_digest is not sha256:<64 lowercase hex>"), "{bad}: {err}");
        assert!(!err.to_string().contains(bad), "the bad value is not echoed: {err}");
    }
    assert!(!tmp.path().join("dst").exists());
}

//! Shipping in the service.
//!
//! - a service-shipped log restores to a store whose `check_node_state()` is empty and whose
//!   policy is recorded (the shipped one), with the same events;
//! - a planned stop (SIGTERM) loses nothing: ship → wipe → `--restore` → the same digest;
//! - after a SIGKILL a restore loses at most one interval (what came after the last ship);
//! - `--ship-once` ships a store that never shipped;
//! - `/readyz`: the shipper is degraded detail after 3 × `interval_s` without a good ship, with
//!   its lag, and never a 503;
//! - the bucket is not the restore's trust root: a shipped policy other than the config's is
//!   refused unless `--accept-policy` pins its exact digest;
//! - a failed or interrupted restore never leaves a partial `store`.

mod common;

use common::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sharedcontext::service::{Clock, Injected, Service};
use sharedcontext::store::{EventFilter, FjallStore, SharedContext, StoreConfig};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use sharedcontext::work::fixture::Keyring;
use sharedcontext::work::policy::Policy;

const NODE: &str = "tk_01JBSHIP00000000000000001";

/// Add a `ship` section (a local directory `objects` as the object store) to the tenant's config.
fn with_ship(t: &Tenant, enabled: bool, interval_s: u64) {
    let p = t.config_path();
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    cfg["ship"] = json!({"enabled": enabled, "target": {"kind": "local", "dir": "objects"}, "interval_s": interval_s});
    std::fs::write(&p, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
}

fn log_dir(t: &Tenant) -> std::path::PathBuf {
    t.dir.path().join("objects/tenants/tenant-a/log")
}

/// The steward's bootstrap, a node, and `n` notes; returns the last seq.
fn write_events(
    m: &mut Mcp,
    keys: &Keyring,
    now: u64,
    n: usize,
    tag: &str,
    bootstrap_first: bool,
) -> u64 {
    let steward = keys.by_label("steward").unwrap();
    if bootstrap_first {
        bootstrap(m, keys, now);
        m.submit(
            steward,
            now,
            "node.created",
            Some(NODE),
            "ship-node",
            json!({"kind": "issue", "title": "shipped"}),
        );
    }
    let mut last = 0;
    for i in 0..n {
        let r = m.submit(
            steward,
            now,
            "note.added",
            Some(NODE),
            &format!("{tag}-{i}"),
            json!({"layer": "working", "text": format!("note {tag} {i}")}),
        );
        last = r["seq"].as_u64().unwrap();
    }
    last
}

/// Open a store directory under the policy it records, with no writer of its own running.
fn open(dir: &Path) -> FjallStore {
    let mut cfg = StoreConfig::new(dir, Policy::default_policy()).policy_from_store();
    cfg.system_signer = Some(Keyring::fixture().system());
    FjallStore::open(cfg).unwrap()
}

/// A digest of the events `1 ..= upto` (seq, receipt time, policy version, event): equal digests
/// mean the same log, byte for byte in what a reader sees.
fn events_digest(store: &FjallStore, upto: u64) -> String {
    let mut h = Sha256::new();
    let mut after = 0;
    loop {
        let page = store.events(after, &EventFilter::default()).unwrap();
        for e in page.events.iter().filter(|e| e.seq <= upto) {
            h.update(serde_json::to_vec(e).unwrap());
        }
        if page.events.is_empty() || page.next_after_seq >= upto.min(page.head_seq) {
            break;
        }
        after = page.next_after_seq;
    }
    hex::encode(h.finalize())
}

fn spawn(config: &Path) -> (Child, SocketAddr) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sharedcontext-service"))
        .args(["--config", config.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr: SocketAddr = line
        .trim()
        .strip_prefix("listening ")
        .unwrap_or_else(|| panic!("unexpected stdout {line:?}"))
        .parse()
        .unwrap();
    (child, addr)
}

fn wait_ready(addr: SocketAddr) {
    let t0 = Instant::now();
    loop {
        if std::net::TcpStream::connect(addr).is_ok() && http(addr, "GET", "/readyz", None).0 == 200
        {
            return;
        }
        assert!(t0.elapsed() < Duration::from_secs(60), "never ready");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `sharedcontext-service <flag> --config <file>`: (success, stdout, stderr).
fn command(flag: &str, config: &Path) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sharedcontext-service"))
        .args([flag, "--config", config.to_str().unwrap()])
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn shipped_checkpoint(t: &Tenant) -> u64 {
    std::fs::read_to_string(log_dir(t).join("CHECKPOINT"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_shipped_log_restores_with_its_policy_recorded_and_a_clean_check() {
    let t = Tenant::new(&[], false, 0);
    with_ship(&t, true, 3600);
    let now = sharedcontext::signed::wall_clock();
    let running = Service::start(t.config(), Injected::new(Clock::wall()))
        .await
        .unwrap();
    let addr = running.addr();
    let keys = Keyring::fixture();
    let head = tokio::task::spawn_blocking(move || {
        write_events(&mut Mcp::new(addr), &keys, now, 10, "a", true)
    })
    .await
    .unwrap();
    let first = running
        .ship_now()
        .await
        .expect("enabled")
        .unwrap()
        .expect("something to ship");
    assert_eq!(first.checkpoint, head);
    let digest = Policy::default_policy().digest();
    assert!(
        first
            .manifests
            .iter()
            .all(|m| m.policy_digest.as_deref() == Some(digest.as_str())),
        "each manifest names the policy digest"
    );
    let keys = Keyring::fixture();
    let head = tokio::task::spawn_blocking(move || {
        write_events(&mut Mcp::new(addr), &keys, now, 5, "b", false)
    })
    .await
    .unwrap();
    assert!(running.shutdown().await, "store settled");
    let policy_docs: Vec<String> = std::fs::read_dir(log_dir(&t))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("policy-"))
        .collect();
    assert_eq!(
        policy_docs,
        vec![format!(
            "policy-{}.json",
            digest.strip_prefix("sha256:").unwrap()
        )],
        "the policy document, once"
    );
    assert_eq!(
        shipped_checkpoint(&t),
        head,
        "the last ship at shutdown shipped the rest"
    );

    // restore into another data_dir from the same objects (`ship::restore`, as `--restore` runs it)
    let mut cfg = t.config();
    cfg.data_dir = t.dir.path().join("restored");
    let out = sharedcontext::service::ship::restore(&cfg, None, None)
        .await
        .unwrap();
    assert_eq!(
        (
            out.report.head,
            out.report.last_manifest_seq,
            out.report.policy_digest.as_deref(),
            out.report.given_policy_differs
        ),
        (head, head, Some(digest.as_str()), false)
    );
    let src = open(&t.dir.path().join("data/store"));
    let (want, src_head) = (events_digest(&src, head), src.head());
    src.close();
    let dst = open(&t.dir.path().join("restored/store"));
    assert_eq!(src_head, head);
    assert!(
        dst.check_node_state().unwrap().is_empty(),
        "the restored store's derived state equals a fresh fold"
    );
    assert_eq!(
        dst.recorded_policy().unwrap().map(|p| p.digest()),
        Some(digest),
        "its policy is recorded"
    );
    assert_eq!(events_digest(&dst, head), want, "the same log");
    dst.close();
    // a second restore into the same (now non-empty) directory is refused
    let err = sharedcontext::service::ship::restore(&cfg, None, None)
        .await
        .expect_err("refused");
    assert!(
        matches!(
            err,
            sharedcontext::service::ship::ShipCommandError::TargetNotEmpty(_)
        ),
        "{err}"
    );
}

/// A planned stop loses nothing: SIGTERM ships the rest; ship → wipe → `--restore` → the same
/// digest.
#[test]
fn sigterm_ships_the_rest_and_restore_gives_the_same_log() {
    let t = Tenant::new(&[], false, 0);
    with_ship(&t, true, 3600); // no timer ship during the test: only the last one at shutdown
    let (mut child, addr) = spawn(&t.config_path());
    wait_ready(addr);
    let now = sharedcontext::signed::wall_clock();
    let head = write_events(&mut Mcp::new(addr), &t.keys, now, 12, "term", true);
    assert_eq!(shipped_checkpoint(&t), 0, "nothing shipped before the stop");
    assert!(Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap()
        .success());
    assert!(child.wait().unwrap().success(), "graceful exit on SIGTERM");
    assert_eq!(
        shipped_checkpoint(&t),
        head,
        "the last ship shipped everything"
    );

    let data = t.dir.path().join("data");
    let src = open(&data.join("store"));
    let want = events_digest(&src, head);
    src.close();
    std::fs::remove_dir_all(&data).unwrap(); // the volume is gone
    let (ok, stdout, stderr) = command("--restore", &t.config_path());
    assert!(ok, "--restore: {stdout} {stderr}");
    assert!(
        stdout.contains(&format!("head {head}, last manifest last_seq {head}"))
            && stdout.contains(&Policy::default_policy().digest()),
        "{stdout}"
    );
    let dst = open(&data.join("store"));
    assert_eq!(dst.head(), head);
    assert_eq!(
        events_digest(&dst, head),
        want,
        "the same digest after ship → wipe → --restore"
    );
    assert!(dst.check_node_state().unwrap().is_empty());
    dst.close();
    drop(dst);
    // and the service starts on the restored store
    let (mut child, addr) = spawn(&t.config_path());
    wait_ready(addr);
    child.kill().unwrap();
    child.wait().unwrap();
}

/// After a SIGKILL, a restore loses at most one interval: everything up to the last completed
/// ship is there, nothing more than the source had.
#[test]
fn after_sigkill_a_restore_loses_at_most_one_interval() {
    let t = Tenant::new(&[], false, 0);
    with_ship(&t, true, 1);
    let (mut child, addr) = spawn(&t.config_path());
    wait_ready(addr);
    let now = sharedcontext::signed::wall_clock();
    let mut m = Mcp::new(addr);
    let shipped = write_events(&mut m, &t.keys, now, 15, "kill", true);
    let t0 = Instant::now();
    while shipped_checkpoint(&t) < shipped {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "the timer never shipped seq {shipped}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let shipped = shipped_checkpoint(&t);
    let last = write_events(&mut m, &t.keys, now, 5, "late", false);
    child.kill().unwrap(); // SIGKILL: no last ship
    child.wait().unwrap();

    let data = t.dir.path().join("data");
    let src = open(&data.join("store"));
    assert_eq!(src.head(), last, "every ack was fsynced locally");
    let src_digest = |upto| events_digest(&src, upto);
    let restored_dir = t.dir.path().join("restored");
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    cfg["data_dir"] = json!("restored");
    let cfg_path = t.dir.path().join("restore.json");
    std::fs::write(&cfg_path, cfg.to_string()).unwrap();
    let (ok, stdout, stderr) = command("--restore", &cfg_path);
    assert!(ok, "--restore: {stdout} {stderr}");
    let dst = open(&restored_dir.join("store"));
    let h = dst.head();
    assert!(
        h >= shipped && h <= last,
        "restored head {h}: at least the last ship ({shipped}), at most the source's head ({last})"
    );
    assert_eq!(
        events_digest(&dst, h),
        src_digest(h),
        "a prefix of the source's log"
    );
    assert!(dst.check_node_state().unwrap().is_empty());
    dst.close();
    src.close();
}

/// `--ship-once`: a store that never shipped (shipping off) ships its whole log once, and restores
/// from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ship_once_ships_a_store_that_never_shipped() {
    let t = Tenant::new(&[], false, 0);
    with_ship(&t, false, 10);
    let now = sharedcontext::signed::wall_clock();
    let running = Service::start(t.config(), Injected::new(Clock::wall()))
        .await
        .unwrap();
    assert!(
        running.ship_now().await.is_none(),
        "shipping off: no shipper"
    );
    let addr = running.addr();
    let keys = Keyring::fixture();
    let head = tokio::task::spawn_blocking(move || {
        write_events(&mut Mcp::new(addr), &keys, now, 8, "once", true)
    })
    .await
    .unwrap();
    running.shutdown().await;
    assert!(!log_dir(&t).exists(), "nothing shipped with shipping off");
    let (ok, stdout, stderr) = tokio::task::spawn_blocking({
        let p = t.config_path();
        move || command("--ship-once", &p)
    })
    .await
    .unwrap();
    assert!(ok, "--ship-once: {stdout} {stderr}");
    assert!(stdout.contains(&format!("head {head}")), "{stdout}");
    assert_eq!(shipped_checkpoint(&t), head);
    let mut cfg = t.config();
    cfg.data_dir = t.dir.path().join("restored");
    let out = sharedcontext::service::ship::restore(&cfg, None, None)
        .await
        .unwrap();
    assert_eq!(out.report.head, head);
    // without a `ship` section both commands refuse, naming the section
    let mut v: Value =
        serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("ship");
    std::fs::write(t.config_path(), v.to_string()).unwrap();
    let (ok, _, stderr) = command("--ship-once", &t.config_path());
    assert!(!ok && stderr.contains("`ship` section"), "{stderr}");
}

/// The shipper in `/readyz`: ok while its last good ship is recent; after 3 × `interval_s` without
/// one, `degraded.shipper` with its lag and the error, and still 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readyz_lists_a_stale_shipper_as_degraded_never_503() {
    let t = Tenant::new(&[], false, 0);
    with_ship(&t, true, 10);
    // the object store's directory is in the way of the prefix: every ship fails
    let objects = t.dir.path().join("broken");
    std::fs::create_dir_all(&objects).unwrap();
    std::fs::write(objects.join("tenants"), "not a directory").unwrap();
    let clock = Clock::manual(T0 * 1000);
    let mut inj = Injected::new(clock.clone());
    inj.ship_objects = Some(std::sync::Arc::new(
        object_store::local::LocalFileSystem::new_with_prefix(&objects).unwrap(),
    ));
    let running = Service::start(t.config(), inj).await.unwrap();
    let addr = running.addr();
    let keys = Keyring::fixture();
    let head = tokio::task::spawn_blocking(move || {
        write_events(&mut Mcp::new(addr), &keys, T0, 3, "rz", true)
    })
    .await
    .unwrap();
    let (ready, body) = running.health().readiness();
    assert!(ready, "{body}");
    assert_eq!(body["components"]["shipper"], "ok", "{body}");
    assert!(running.ship_now().await.unwrap().is_err(), "the ship fails");
    clock.advance_ms(31_000);
    running.sweep_now(&t.keys.system()).await; // keep the sweeper fresh: only the shipper is stale
    let (status, text) = http(addr, "GET", "/readyz", None);
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(status, 200, "the shipper never makes a 503: {body}");
    assert_eq!(body["components"]["shipper"], "degraded", "{body}");
    let d = &body["degraded"]["shipper"];
    assert_eq!(d["lag"].as_u64(), Some(head), "{body}");
    assert!(d["error"].as_str().is_some_and(|e| !e.is_empty()), "{body}");
    running.shutdown().await;
}

/// Ship a log of `n` notes through a service with shipping on, and stop it (the last ship ships
/// everything); returns the head.
async fn shipped_service_log(t: &Tenant, n: usize) -> u64 {
    with_ship(t, true, 3600);
    let now = sharedcontext::signed::wall_clock();
    let running = Service::start(t.config(), Injected::new(Clock::wall()))
        .await
        .unwrap();
    let addr = running.addr();
    let keys = Keyring::fixture();
    let head = tokio::task::spawn_blocking(move || {
        write_events(&mut Mcp::new(addr), &keys, now, n, "r", true)
    })
    .await
    .unwrap();
    assert!(running.shutdown().await);
    assert_eq!(shipped_checkpoint(t), head);
    head
}

/// Not the default policy: the same actors with other rate limits, so the shipped events still
/// replay under it, but its digest differs.
fn substitute_policy() -> Policy {
    let mut p = Policy::default_policy();
    for a in p.actors.values_mut() {
        a.limits.events_per_min = 9_000_000;
    }
    assert_ne!(p.digest(), Policy::default_policy().digest());
    p
}

/// What someone who can write the bucket prefix can do: replace the policy document and point
/// every manifest at it. Returns the substitute's digest.
fn substitute_bucket_policy(t: &Tenant) -> String {
    let p = substitute_policy();
    let digest = p.digest();
    for e in std::fs::read_dir(log_dir(t)).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if name.starts_with("policy-") {
            std::fs::remove_file(&path).unwrap();
        } else if name.starts_with("seg-") && name.ends_with(".json") {
            let mut m: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            m["policy_digest"] = json!(digest);
            std::fs::write(&path, serde_json::to_vec(&m).unwrap()).unwrap();
        }
    }
    std::fs::write(
        log_dir(t).join(format!(
            "policy-{}.json",
            digest.strip_prefix("sha256:").unwrap()
        )),
        serde_json::to_vec(&p.to_value()).unwrap(),
    )
    .unwrap();
    digest
}

/// A config file like the tenant's, with `data_dir` set to `dir` (relative to the tenant).
fn config_with_data_dir(t: &Tenant, dir: &str) -> std::path::PathBuf {
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    cfg["data_dir"] = json!(dir);
    let p = t.dir.path().join(format!("{dir}.json"));
    std::fs::write(&p, cfg.to_string()).unwrap();
    p
}

/// The bucket does not supply the restore's trust root.
///
/// - A restorer whose config holds another policy than the shipped one is refused by default,
///   with a non-zero exit and a named error; a wrong or malformed `--accept-policy` is refused;
///   only the exact pin restores, and the restored store records the pinned policy.
/// - A substituted manifest + policy pair in the bucket is refused the same way (the restorer
///   holds the genuine policy), before anything is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_refuses_a_policy_other_than_the_configs_unless_pinned() {
    let t = Tenant::new(&[], false, 0);
    let head = shipped_service_log(&t, 6).await;
    let shipped = Policy::default_policy().digest();
    let other = substitute_policy();
    std::fs::write(
        t.dir.path().join("other-policy.json"),
        serde_json::to_vec(&other.to_value()).unwrap(),
    )
    .unwrap();
    let mut v: Value =
        serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    v["data_dir"] = json!("restored");
    v["policy_file"] = json!("other-policy.json");
    let cfg_path = t.dir.path().join("restore-other.json");
    std::fs::write(&cfg_path, v.to_string()).unwrap();
    let store_dir = t.dir.path().join("restored/store");
    let run = |cfg_path: &Path, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sharedcontext-service"))
            .args(args)
            .args(["--config", cfg_path.to_str().unwrap()])
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, _, stderr) = tokio::task::block_in_place(|| run(&cfg_path, &["--restore"]));
    assert_ne!(code, Some(0), "refused by default: {stderr}");
    assert!(
        stderr.contains(&format!(
            "the shipped policy {shipped} is not the config's policy {}",
            other.digest()
        )) && stderr.contains("--accept-policy"),
        "{stderr}"
    );
    assert!(!store_dir.exists(), "nothing restored");
    let wrong = other.digest();
    let (code, _, stderr) =
        tokio::task::block_in_place(|| run(&cfg_path, &["--restore", "--accept-policy", &wrong]));
    assert_ne!(code, Some(0), "a wrong pin is refused: {stderr}");
    assert!(
        stderr.contains(&format!(
            "--accept-policy {wrong} is not the shipped policy ({shipped})"
        )),
        "{stderr}"
    );
    let (code, _, stderr) = tokio::task::block_in_place(|| {
        run(&cfg_path, &["--restore", "--accept-policy", "sha256:nothex"])
    });
    assert_ne!(code, Some(0), "a malformed pin is refused: {stderr}");
    assert!(
        stderr.contains("--accept-policy takes sha256:<64 lowercase hex>"),
        "{stderr}"
    );
    assert!(!store_dir.exists(), "nothing restored");
    let (code, stdout, stderr) = tokio::task::block_in_place(|| {
        run(&cfg_path, &["--restore", "--accept-policy", &shipped])
    });
    assert_eq!(code, Some(0), "the exact pin restores: {stdout} {stderr}");
    assert!(
        stdout.contains(&format!("head {head}")) && stdout.contains(&shipped),
        "{stdout}"
    );
    assert!(stderr.contains("accepted by --accept-policy"), "{stderr}");
    let dst = open(&store_dir);
    assert_eq!(
        dst.recorded_policy().unwrap().map(|p| p.digest()),
        Some(shipped.clone())
    );
    assert!(dst.check_node_state().unwrap().is_empty());
    dst.close();
    drop(dst);

    // a substituted manifest + policy pair in the bucket; the restorer holds the genuine policy
    let substitute = substitute_bucket_policy(&t);
    let cfg_path = config_with_data_dir(&t, "restored-sub");
    let (code, _, stderr) = tokio::task::block_in_place(|| run(&cfg_path, &["--restore"]));
    assert_ne!(code, Some(0), "refused by default: {stderr}");
    assert!(
        stderr.contains(&format!(
            "the shipped policy {substitute} is not the config's policy {shipped}"
        )),
        "{stderr}"
    );
    assert!(!t.dir.path().join("restored-sub/store").exists());
    let mut cfg = t.config();
    cfg.data_dir = t.dir.path().join("restored-lib");
    let err = sharedcontext::service::ship::restore(&cfg, None, None)
        .await
        .expect_err("refused");
    assert!(
        matches!(
            &err,
            sharedcontext::service::ship::ShipCommandError::PolicyNotAccepted { shipped: s, config: c } if *s == substitute && *c == shipped
        ),
        "{err}"
    );
}

/// A restore runs in `store.restoring` and only a checked store becomes
/// `store`. A failed restore (a corrupt segment), a failed check, and a leftover from an
/// interrupted restore never leave a partial `store` behind; a failed `--restore` exits non-zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_or_interrupted_restore_leaves_no_store() {
    use sharedcontext::service::ship::{restore, restore_checked, restoring_dir, ShipCommandError};
    let t = Tenant::new(&[], false, 0);
    let head = shipped_service_log(&t, 6).await;
    let data = t.dir.path().join("restored");
    let mut cfg = t.config();
    cfg.data_dir = data.clone();
    let store_dir = data.join("store");

    // the check fails: no `store`, no staging dir; the attempt is kept aside for inspection
    let err = restore_checked(&cfg, None, None, |_| Ok(vec!["injected issue".into()]))
        .await
        .expect_err("a failed check is an error");
    assert!(
        matches!(&err, ShipCommandError::Check(m) if m.contains("injected issue") && m.contains("kept aside")),
        "{err}"
    );
    assert!(!store_dir.exists() && !restoring_dir(&data).exists(), "no partial store");
    let aside: Vec<_> = std::fs::read_dir(&data)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("store.restore-failed-"))
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");

    // an interrupted restore left a partial staging dir: it is removed, never started on
    std::fs::create_dir_all(restoring_dir(&data).join("junk")).unwrap();
    std::fs::write(restoring_dir(&data).join("junk/partial"), b"half a store").unwrap();
    // and the restore itself fails (a corrupt segment): still no `store`, no staging dir
    let seg = std::fs::read_dir(log_dir(&t))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_str().unwrap().ends_with(".evlog.gz"))
        .unwrap();
    let good = std::fs::read(&seg).unwrap();
    std::fs::write(&seg, b"not the shipped bytes").unwrap();
    let err = restore(&cfg, None, None).await.expect_err("a corrupt segment fails");
    assert!(matches!(err, ShipCommandError::Ship(_)), "{err}");
    assert!(!store_dir.exists() && !restoring_dir(&data).exists(), "no partial store");
    let cfg_path = config_with_data_dir(&t, "restored");
    let (ok, _, stderr) = tokio::task::block_in_place(|| command("--restore", &cfg_path));
    assert!(!ok, "a failed --restore exits non-zero: {stderr}");
    assert!(!store_dir.exists() && !restoring_dir(&data).exists(), "no partial store");

    // an empty `store` directory is fine; an unreadable one is refused
    std::fs::write(&seg, good).unwrap();
    std::fs::create_dir_all(&store_dir).unwrap();
    let out = restore(&cfg, None, None).await.unwrap();
    assert_eq!(out.report.head, head);
    assert!(!restoring_dir(&data).exists());
    let dst = open(&store_dir);
    assert_eq!(dst.head(), head);
    assert!(dst.check_node_state().unwrap().is_empty());
    dst.close();
    drop(dst);
    let mut cfg2 = t.config();
    cfg2.data_dir = t.dir.path().join("unreadable");
    std::fs::create_dir_all(cfg2.data_dir.join("store")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            cfg2.data_dir.join("store"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
    }
    let unreadable = std::fs::read_dir(cfg2.data_dir.join("store")).is_err(); // root reads it
    let r = restore(&cfg2, None, None).await;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            cfg2.data_dir.join("store"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    if unreadable {
        assert!(
            matches!(r, Err(ShipCommandError::TargetUnreadable(..))),
            "{:?}",
            r.err()
        );
    }
}

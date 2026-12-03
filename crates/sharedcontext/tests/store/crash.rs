//! Store test (c): kill -9 durability. A child process appends with `SyncAll` per batch and prints
//! `ACK <seq>` after each append returns; it is SIGKILLed mid-run three times on the same
//! directory. After each kill the store is reopened and checked: every acked seq is present, no
//! torn event (ids recompute), indexes agree with `events`, and the derived state (`node_state`,
//! claim indexes, `meta`, the writer's memory) equals a fresh fold of the log (m4). The third
//! reopen also appends again to prove the log is writable (claiming with a key the killed child
//! never used, so claims it left open cannot hit the open-claims cap).

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sharedcontext::store::testkit::Gen;
use sharedcontext::store::{FjallStore, StoreConfig, SharedContext};

#[test]
fn c_sigkill_three_times_no_acked_loss_no_torn_events() {
    let exe = env!("CARGO_BIN_EXE_sharedcontext-store-crashwriter");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let run_ms = [900u64, 1400, 700];
    let t_all = Instant::now();
    let mut summary = vec![];
    for (run, ms) in run_ms.iter().enumerate() {
        let mut child = Command::new(exe)
            .arg(&dir)
            .arg(format!("r{run}"))
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn crash writer");
        let stdout = child.stdout.take().unwrap();
        let last_ack = Arc::new(AtomicU64::new(0));
        let acks = Arc::new(AtomicU64::new(0));
        let (la, ac) = (last_ack.clone(), acks.clone());
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some(s) = line.strip_prefix("ACK ") {
                    la.store(s.trim().parse().unwrap(), Ordering::SeqCst);
                    ac.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        // Reopen (O(meta), or a rebuild after an older store version) can take longer than the kill
        // window on a loaded machine, so wait for the first ACK before the window starts.
        let t0 = Instant::now();
        while acks.load(Ordering::SeqCst) == 0 {
            assert!(t0.elapsed() < Duration::from_secs(30), "run {run}: child produced no ACK in 30 s");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(*ms));
        let acked_at_kill = last_ack.load(Ordering::SeqCst);
        child.kill().expect("SIGKILL"); // SIGKILL on Unix
        child.wait().unwrap();
        reader.join().unwrap();
        let acked_after = last_ack.load(Ordering::SeqCst); // acks already in the pipe when killed
        assert!(acked_after > 0, "child acked nothing in {ms} ms");

        let t = Instant::now();
        let (store, report) = FjallStore::open_with_report(StoreConfig::for_tests(&dir, sharedcontext::store::testkit::policy())).unwrap();
        let reopen = t.elapsed();
        let recovered = store.head();
        assert!(recovered >= acked_after, "run {run}: acked {acked_after} but recovered only {recovered}");
        let verified = store.verify().unwrap_or_else(|e| panic!("run {run}: integrity: {e}"));
        assert_eq!(verified, recovered);
        assert!(store.check_node_state().unwrap().is_empty(), "run {run}: node_state cache differs from fold");
        summary.push(format!(
            "run {run}: killed after {ms} ms, acked {acked_at_kill} (+{} in pipe), recovered {recovered} (unacked-but-committed {}), reopen {:.0?} (replayed {}, {} nodes)",
            acked_after - acked_at_kill,
            recovered - acked_after,
            reopen,
            report.replayed,
            report.nodes
        ));
        drop(store);
    }
    // Writable after the crashes.
    let store = FjallStore::open(StoreConfig::for_tests(&dir, sharedcontext::store::testkit::policy())).unwrap();
    let before = store.head();
    // The post-crash node is claimed by a key the killed child never used. Its scripts claim
    // with AGENT_A, B and C in turn; a kill between a claim and its release leaves that claim
    // open, so after three kills one of them can sit at its open-claims cap (3) and a further
    // claim would be refused `too_many_open_claims`. That is the store enforcing its limit, not
    // a durability failure. AGENT_CHATTY is registered (role agent) and unused until here.
    let mut g = Gen::new("after");
    let (id, created) = g.node_created();
    let fresh = sharedcontext::work::fixture::AGENT_CHATTY;
    assert!(!sharedcontext::store::testkit::AGENTS.contains(&fresh), "a key the killed scripts never used");
    let script = vec![created, g.claim(fresh, &id, 1800), g.note(&id, 0), g.note(&id, 1), g.release(fresh, &id)];
    for raw in script {
        store.append(&raw).unwrap();
    }
    assert_eq!(store.head(), before + 5);
    assert_eq!(store.verify().unwrap(), before + 5);
    eprintln!("(c) kill -9 x3 on one directory, total {:.2?}", t_all.elapsed());
    for l in summary {
        eprintln!("(c) {l}");
    }
}

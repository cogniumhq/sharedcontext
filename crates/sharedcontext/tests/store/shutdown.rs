//! The fjall shutdown hang. fjall 3.1.12's `Database` drop could block forever when a worker was
//! still flushing or compacting (`examples/store_fjall_drop_hang.rs` reproduces it with fjall
//! alone). `FjallStore::close` now waits for fjall's background work to settle (`quiesce_fjall`)
//! before the last handle drops. These tests open, write a burst into small memtables (so flushes
//! and compactions are in flight at close) and close, many times, each cycle under a watchdog: a
//! hang fails the test instead of hanging it.

use serde_json::json;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use sharedcontext::work::envelope::EventBuilder;
use sharedcontext::work::fixture::{AGENT_A, PROJECT, STEWARD};
use sharedcontext::store::testkit::policy;
use sharedcontext::store::{quiesce_fjall, FjallStore, StoreConfig, SharedContext};

const CYCLES: usize = 12;

fn config(dir: &std::path::Path) -> StoreConfig {
    let mut c = StoreConfig::for_tests(dir, policy()).durability(fjall::PersistMode::Buffer);
    // tiny memtables: every burst rotates and flushes several times, and compactions follow
    c.events_memtable_bytes = 64 * 1024;
    c.node_state_memtable_bytes = 64 * 1024;
    c
}

/// One open → burst → close cycle on its own thread; `Err` when it did not finish in `limit`.
fn cycle(dir: std::path::PathBuf, round: usize, limit: Duration) -> Result<(bool, Duration), String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let store = FjallStore::open(config(&dir)).expect("open");
        let at = 1_761_300_000 + round as u64;
        if store.head() == 0 {
            let ev = EventBuilder::new(STEWARD, at, "project.created", PROJECT, "p").content(json!({"name": "shutdown"})).build();
            store.append(&serde_json::to_string(&ev).unwrap()).unwrap();
        }
        let node = format!("tk_sd_{round:020}");
        let created = EventBuilder::new(AGENT_A, at, "node.created", PROJECT, &format!("n{round}")).node(&node).content(json!({"kind": "issue", "title": node})).build();
        store.append(&serde_json::to_string(&created).unwrap()).unwrap();
        for chunk in 0..8 {
            let raws: Vec<String> = (0..250)
                .map(|i| {
                    let text = format!("round {round} chunk {chunk} note {i} {}", "x".repeat(200));
                    let ev = EventBuilder::new(AGENT_A, at, "note.added", PROJECT, &format!("r{round}-{chunk}-{i}")).node(&node).content(json!({"layer": "working", "text": text})).build();
                    serde_json::to_string(&ev).unwrap()
                })
                .collect();
            assert!(store.append_batch(raws).unwrap().iter().all(|r| r.is_ok()));
        }
        let t = Instant::now();
        let settled = store.close();
        // after close: nothing in flight, so the drop below meets idle workers
        let idle = store.db().outstanding_flushes() == 0 && store.db().active_compactions() == 0;
        drop(store);
        let _ = tx.send((settled && idle, t.elapsed()));
    });
    rx.recv_timeout(limit).map_err(|_| format!("round {round}: open → burst → close did not finish within {limit:?} (shutdown hang)"))
}

#[test]
fn close_lets_fjall_settle_before_the_database_drops() {
    let tmp = tempfile::tempdir().unwrap();
    let mut slowest = Duration::ZERO;
    for round in 0..CYCLES {
        let (settled, took) = cycle(tmp.path().join("db"), round, Duration::from_secs(120)).unwrap();
        assert!(settled, "round {round}: fjall had background work in flight after close");
        slowest = slowest.max(took);
    }
    eprintln!("{CYCLES} cycles, slowest close {slowest:?}");
    // the store is intact after all the cycles
    let store = FjallStore::open(config(&tmp.path().join("db"))).unwrap();
    assert_eq!(store.head(), 1 + CYCLES as u64 * (1 + 8 * 250));
    assert!(store.check_node_state().unwrap().is_empty());
}

#[test]
fn quiesce_returns_quickly_on_an_idle_database_and_close_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let store = FjallStore::open(config(tmp.path())).unwrap();
    let t = Instant::now();
    assert!(quiesce_fjall(store.db(), Duration::from_secs(10)));
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert!(store.close());
    assert!(store.close(), "a second close gives the same answer");
}

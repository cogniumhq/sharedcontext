//! m1 (memory bound) and m2 (open time) on a 300K-event store.
//!
//! One store is built once, by the `sharedcontext-store-membound` child process (300K events =
//! `node.created` + 8 `note.added` per node, 4 writers, `SyncAll` per batch, group commit), so the
//! child's peak RSS (VmHWM) is the store's, not this test harness's. m1 asserts it stays under
//! 400 MiB; m2 reopens the same directory: without replay when `node_state` is current (< 1 s), and
//! with a forced rebuild that streams the log exactly once.
//! `SHAREDCONTEXT_SCALE_EVENTS` overrides the event count (default 300000).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use sharedcontext::store::{FjallStore, StoreConfig, SharedContext};

struct Built {
    dir: std::path::PathBuf,
    report: serde_json::Value,
    events: u64,
}

static BUILT: OnceLock<Built> = OnceLock::new();
static USERS: AtomicUsize = AtomicUsize::new(2);

fn events() -> u64 {
    std::env::var("SHAREDCONTEXT_SCALE_EVENTS").ok().and_then(|v| v.parse().ok()).unwrap_or(300_000)
}

fn built() -> &'static Built {
    BUILT.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap().keep();
        let n = events();
        let t = std::time::Instant::now();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sharedcontext-store-membound"))
            .arg(&dir)
            .args(["--events", &n.to_string(), "--writers", "4"])
            .output()
            .expect("spawn membound");
        if !out.status.success() {
            let _ = std::fs::remove_dir_all(&dir);
            panic!("membound failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        let report: serde_json::Value = serde_json::from_slice(out.stdout.trim_ascii()).expect("membound prints one JSON line");
        eprintln!("(m1) child report after {:.1?}: {report}", t.elapsed());
        Built { dir, report, events: n }
    })
}

/// Held by each test; the second one dropped (also when a test panics) removes the shared store.
struct Release;

impl Drop for Release {
    fn drop(&mut self) {
        if USERS.fetch_sub(1, Ordering::SeqCst) == 1 {
            if let Some(b) = BUILT.get() {
                let _ = std::fs::remove_dir_all(&b.dir);
            }
        }
    }
}

#[test]
fn m1_peak_rss_300k_events_4_writers_under_400_mib() {
    let release = Release;
    let b = built();
    let peak = b.report["peak_rss_mib"].as_u64().unwrap();
    let head = b.report["head"].as_u64().unwrap();
    drop(release);
    assert_eq!(head, b.events + 1, "every event acked (+ project.created)");
    eprintln!("(m1) {} events, 4 writers, SyncAll: peak RSS {peak} MiB, {} ev/s, node cache {} entries / {} B", b.events, b.report["ev_per_s"], b.report["cache_entries"], b.report["cache_bytes"]);
    assert!(peak < 400, "peak RSS {peak} MiB >= 400 MiB");
}

#[test]
fn m2_reopen_without_replay_and_a_forced_rebuild_streams_once() {
    let _release = Release;
    let b = built();
    let policy = sharedcontext::store::testkit::policy();
    let head = b.events + 1;

    // node_state current: O(meta) open, no event read
    let (store, rep) = FjallStore::open_with_report(StoreConfig::for_tests(&b.dir, policy.clone())).unwrap();
    eprintln!("(m2) reopen of {head} events: {:?} (replayed {}, events read {}, {} nodes)", rep.open_time, rep.replayed, rep.events_read, rep.nodes);
    assert_eq!(rep.head, head);
    assert!(!rep.node_state_rebuilt);
    assert_eq!((rep.replayed, rep.events_read), (0, 0), "no replay when node_state is current");
    assert!(rep.open_time < Duration::from_secs(1), "reopen took {:?}", rep.open_time);
    assert!(rep.nodes > 0);
    let before = store.node_state_dump().unwrap();
    assert_eq!(before.len(), rep.nodes);
    // validation reads through the store after a cold open: a resend is served from `idem`,
    // the next note folds onto the node read back from `node_state`
    let last = store.record(head).unwrap().unwrap();
    let node = last.node_id().unwrap().to_string();
    let again = store.append(&last.event.to_string()).unwrap();
    assert!(!again.new && again.seq == head);
    let mut g = sharedcontext::store::testkit::Gen::new("m2");
    let a = store.append(&g.note(&node, 0)).unwrap();
    assert_eq!(a.seq, head + 1);
    assert_eq!(store.read(&node).unwrap().unwrap().folded_to_seq, head + 1);
    drop(store);

    // forced rebuild: poison the layout version → one streaming pass over `events`
    {
        let db = fjall::Database::builder(&b.dir).open().unwrap();
        let meta = db.keyspace("meta", fjall::KeyspaceCreateOptions::default).unwrap();
        meta.insert("node_state_version", 0u32.to_be_bytes()).unwrap();
        db.persist(fjall::PersistMode::SyncAll).unwrap();
    }
    let (store, rep) = FjallStore::open_with_report(StoreConfig::for_tests(&b.dir, policy.clone())).unwrap();
    eprintln!("(m2) forced rebuild of {} events: {:?} ({:.0} ev/s), events read {}", rep.head, rep.open_time, rep.head as f64 / rep.open_time.as_secs_f64(), rep.events_read);
    assert!(rep.node_state_rebuilt);
    assert_eq!(rep.replayed, head + 1);
    assert_eq!(rep.events_read, head + 1, "the rebuild streams the log exactly once");
    let after = store.node_state_dump().unwrap();
    assert_eq!(after.len(), before.len());
    for (k, e) in &before {
        let r = &after[k];
        if k == &node {
            assert_eq!(r.node.event_count, e.node.event_count + 1);
            continue;
        }
        assert_eq!(r, e, "node {k} after rebuild");
    }
    assert!(store.check_node_state().unwrap().is_empty(), "m4: derived state consistent after the rebuild");
    drop(store);
    // and the next open is O(meta) again
    let (_store, rep) = FjallStore::open_with_report(StoreConfig::for_tests(&b.dir, policy)).unwrap();
    assert!(!rep.node_state_rebuilt && rep.events_read == 0);
}

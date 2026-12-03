//! Minimal repro of the fjall 3.1.12 shutdown hang.
//!
//! `DatabaseInner::drop` (fjall 3.1.12, `src/db.rs`) stops its workers with
//!
//! ```text
//! while active_thread_counter > 0 {
//!     worker_pool.sender.send(WorkerMessage::Close);   // flume::bounded(1_000): blocks when full
//!     sleep(10 µs);
//! }
//! ```
//!
//! While a worker is busy in a flush or a compaction, nothing drains the queue and the loop fills it
//! with `Close` messages (about 1,000 × the loop's period ≈ 60–100 ms). The dropping thread then
//! blocks in `send`. The busy worker finishes, takes one `Close` (a slot frees, the blocked `send`
//! completes) and exits; if the dropping thread re-reads the counter before the worker's guard has
//! decremented it — the worker preempted between its last `recv` and its exit — it sends once more
//! into a full queue that no thread will ever drain again, and blocks forever. (A second blocking
//! send, worker 0 re-queueing `Compact` in `worker_tick`, deadlocks the same way.) fjall 3.1.13
//! replaces both with `try_send` and drains the queue inside the loop.
//!
//! The same blocking sends also deadlock the workers **without any drop** when the queue fills
//! during writes: a flood of single-key inserts past a small memtable's limit queues one
//! `RotateMemtable` per insert (`try_send`); a worker rotating then parks in `inner_rotate_memtable`'s
//! blocking `send(Flush)` and worker 0 in its blocking re-queue of `Compact`, and nothing drains the
//! queue any more (`flood`). The store commits in batches (one rotation request per commit), so it
//! does not flood this way; fjall 3.1.13's `try_send` in worker 0 lets the queue drain again.
//!
//! The repro writes enough into small memtables that flushes and compactions are running, then drops
//! the database at once, under CPU pressure (spinning threads), in a loop; a drop that does not return
//! within 30 s is reported as a hang (`HANG`, exit 2). `quiesce` runs the store's workaround first
//! (`sharedcontext::store::quiesce_fjall`: wait until no flush is queued or running and no compaction
//! runs), so the drop meets idle workers and the queue never fills; workers that never settle are
//! reported as `STUCK` (exit 3, the flood variant). `store` is `FjallStore`'s close exactly: quiesce
//! (5 s here), and when the workers never settle, leave the handle open (`mem::forget`) instead of
//! dropping it into the deadlock; it counts those. Writes are `batched` (200 per write batch, as the
//! store commits) or a `flood` of single inserts.
//!
//! ```text
//! cargo run -p sharedcontext --example store_fjall_drop_hang -- [iterations=300] [raw|quiesce|store] [spinners=4] [batched|flood]
//! ```
//!
//! Measured on 2 vCPU (debug build, deps at opt-level 2): on fjall 3.1.12 a `raw` drop after a
//! `flood` hung within 16 to 69 iterations, `quiesce` after a `flood` met workers that never
//! settled after about 140, and `batched` writes ran 400 iterations without a hang; on fjall 3.1.13
//! a `raw` drop after a `flood` ran 300 iterations without a hang.

use fjall::{Database, KeyspaceCreateOptions};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(300);
    let mode = args.get(2).cloned().unwrap_or_else(|| "raw".into());
    let spinners: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(4);
    let writes = args.get(4).cloned().unwrap_or_else(|| "batched".into());
    assert!(mode == "raw" || mode == "quiesce" || mode == "store", "mode: raw | quiesce | store");
    let mut left_open = 0usize;
    assert!(writes == "batched" || writes == "flood", "writes: batched | flood");
    // CPU pressure: the hang needs the last worker preempted between its final recv and its exit
    let stop = Arc::new(AtomicBool::new(false));
    let spin: Vec<_> = (0..spinners)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut x = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                    std::hint::black_box(x);
                }
            })
        })
        .collect();
    let value = vec![0x5au8; 512];
    let (mut slowest, mut busy_at_drop) = (Duration::ZERO, 0usize);
    for i in 0..iterations {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::builder(dir.path()).worker_threads(2).open().expect("open");
        let ks = db.keyspace("k", || KeyspaceCreateOptions::default().max_memtable_size(256 * 1024)).expect("keyspace");
        if writes == "flood" {
            for j in 0u64..24_000 {
                ks.insert(j.to_be_bytes(), &value).expect("insert");
            }
        } else {
            for chunk in 0u64..120 {
                let mut b = db.batch();
                for j in chunk * 200..(chunk + 1) * 200 {
                    b.insert(&ks, j.to_be_bytes(), &value);
                }
                b.commit().expect("commit");
            }
        }
        if mode == "quiesce" && !sharedcontext::store::quiesce_fjall(&db, Duration::from_secs(30)) {
            // the same queue deadlock without a drop: both workers parked in a blocking send
            eprintln!("STUCK: iteration {i} (quiesce): fjall's workers did not settle within 30 s (no drop yet); pid {}", std::process::id());
            if let Some(n) = std::env::var("HANG_PAUSE_S").ok().and_then(|v| v.parse().ok()) {
                std::thread::sleep(Duration::from_secs(n));
            }
            std::process::exit(3);
        }
        if mode == "store" && !sharedcontext::store::quiesce_fjall(&db, Duration::from_secs(5)) {
            // FjallStore's Drop: never drop a handle whose workers did not settle
            left_open += 1;
            std::mem::forget(ks);
            std::mem::forget(db);
            continue;
        }
        if db.outstanding_flushes() > 0 || db.active_compactions() > 0 {
            busy_at_drop += 1;
        }
        let (tx, rx) = mpsc::channel();
        let t = Instant::now();
        std::thread::spawn(move || {
            drop(ks);
            drop(db);
            let _ = tx.send(());
        });
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(()) => slowest = slowest.max(t.elapsed()),
            Err(_) => {
                eprintln!("HANG: iteration {i} ({mode}): Database drop did not return within 30 s (busy at drop so far: {busy_at_drop}); pid {}", std::process::id());
                // HANG_PAUSE_S=N keeps the process alive N s for a debugger (`gdb -p <pid>`)
                if let Some(n) = std::env::var("HANG_PAUSE_S").ok().and_then(|v| v.parse().ok()) {
                    std::thread::sleep(Duration::from_secs(n));
                }
                std::process::exit(2);
            }
        }
        drop(dir);
        if (i + 1) % 50 == 0 {
            eprintln!("{} iterations ({mode}, {writes}), slowest drop {slowest:?}, busy at drop {busy_at_drop}", i + 1);
        }
    }
    stop.store(true, Ordering::Relaxed);
    for s in spin {
        let _ = s.join();
    }
    println!("OK: {iterations} iterations ({mode}, {writes}, {spinners} spinners), slowest drop {slowest:?}, workers busy at {busy_at_drop} drops, {left_open} handles left open (workers deadlocked before the drop)");
}

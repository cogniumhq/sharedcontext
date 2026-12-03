//! Memory-bound workload: appends `--events` events from `--writers` threads through the
//! production path (`SyncAll` per batch, group commit), generating each writer's events on the fly
//! (testkit `Gen`: `node.created` + `--notes` `note.added` per node, no claims), so the process
//! peak RSS measures the store, not a pre-generated script. Prints one JSON line with the peak RSS
//! (VmHWM from /proc/self/status), throughput, the writer's node cache counters and the head.
//! Usage: sharedcontext-store-membound <dir> [--events N] [--writers W] [--notes K] [--cache-mib M]
use std::sync::Arc;
use std::time::Instant;
use sharedcontext::store::testkit::Gen;
use sharedcontext::store::{FjallStore, StoreConfig, SharedContext};

fn arg(args: &[String], k: &str, d: u64) -> u64 {
    args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).map(|v| v.parse().expect(k)).unwrap_or(d)
}

fn status_kib(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| t.lines().find(|l| l.starts_with(field)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()))
        .unwrap_or(0)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = args.first().expect("usage: sharedcontext-store-membound <dir> [--events N] [--writers W] [--notes K] [--cache-mib M]").clone();
    let events = arg(&args, "--events", 300_000) as usize;
    let writers = arg(&args, "--writers", 4) as usize;
    let notes = arg(&args, "--notes", 8) as usize;
    let mut cfg = StoreConfig::for_tests(&dir, sharedcontext::store::testkit::policy());
    if args.iter().any(|a| a == "--cache-mib") {
        cfg.node_cache_bytes = arg(&args, "--cache-mib", 16) * 1024 * 1024;
    }
    let t_open = Instant::now();
    let store = Arc::new(FjallStore::open(cfg).expect("open"));
    let open_ms = t_open.elapsed().as_millis();
    if store.head() == 0 {
        store.append(&Gen::new("mb0").project_created()).expect("project.created");
    }
    let start_head = store.head();
    let per = events / writers;
    let t0 = Instant::now();
    let hs: Vec<_> = (0..writers)
        .map(|w| {
            let st = store.clone();
            std::thread::spawn(move || {
                let mut g = Gen::new(&format!("mb{w}x{start_head}"));
                // distinct created_at ranges per writer, all in the past (future_timestamp skew is 900 s)
                g.now += 1_000_000 * w as u64;
                let mut n = 0usize;
                let mut max_us = 0u128;
                while n < per {
                    let (node, created) = g.node_created();
                    let mut batch = vec![created];
                    for i in 0..notes {
                        batch.push(g.note(&node, i));
                    }
                    for raw in batch {
                        if n == per {
                            break;
                        }
                        let s = Instant::now();
                        st.append(&raw).expect("append");
                        max_us = max_us.max(s.elapsed().as_micros());
                        n += 1;
                    }
                }
                max_us
            })
        })
        .collect();
    let max_us = hs.into_iter().map(|h| h.join().unwrap()).max().unwrap_or(0);
    let wall = t0.elapsed();
    let cache = store.cache_stats().expect("cache stats");
    let head = store.head();
    store.close();
    println!(
        "{{\"events\":{},\"writers\":{writers},\"notes\":{notes},\"peak_rss_mib\":{},\"rss_end_mib\":{},\"wall_s\":{:.2},\"ev_per_s\":{:.0},\"max_append_us\":{max_us},\"open_ms\":{open_ms},\"head\":{head},\"cache_entries\":{},\"cache_bytes\":{},\"cache_cap\":{},\"cache_hits\":{},\"cache_misses\":{}}}",
        per * writers,
        status_kib("VmHWM:") / 1024,
        status_kib("VmRSS:") / 1024,
        wall.as_secs_f64(),
        (per * writers) as f64 / wall.as_secs_f64(),
        cache.entries,
        cache.bytes,
        cache.cap,
        cache.hits,
        cache.misses
    );
}

//! Write-latency test on a real pod shape: appends `--events` events from `--writers` threads with
//! the service's durability (`SyncAll` per batch, group commit), and reports per-append latency
//! percentiles, the max, the slowest 10 appends with their time offset, and throughput.
//! Usage: sharedcontext-store-latency <dir> [--events N] [--writers W] [--window-ms MS] [--memtable-mib M] [--notes K] [--rate EV_PER_S_PER_WRITER]
//! `--rate` paces each writer (0 = as fast as possible) to test a realistic load; the report adds
//! the process peak RSS (VmHWM) so memory pressure can be told apart from disk stalls.
use std::sync::Arc;
use std::time::{Duration, Instant};
use sharedcontext::store::testkit::Gen;
use sharedcontext::store::{FjallStore, GroupCommit, StoreConfig, SharedContext};

fn arg(args: &[String], k: &str, d: u64) -> u64 {
    args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).map(|v| v.parse().expect(k)).unwrap_or(d)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = args.first().expect("usage: sharedcontext-store-latency <dir> [--events N] [--writers W] [--window-ms MS] [--memtable-mib M] [--notes K]").clone();
    let events = arg(&args, "--events", 200_000) as usize;
    let writers = arg(&args, "--writers", 4) as usize;
    let window = Duration::from_millis(arg(&args, "--window-ms", 0));
    let memtable = arg(&args, "--memtable-mib", 16) * 1024 * 1024;
    let notes = arg(&args, "--notes", 8) as usize;
    let rate = arg(&args, "--rate", 0);
    let mut cfg = StoreConfig::for_tests(&dir, sharedcontext::store::testkit::policy()).group_commit(GroupCommit { window, max_events: 512, queue: 4096 });
    cfg.events_memtable_bytes = memtable;
    let store = Arc::new(FjallStore::open(cfg).expect("open"));
    let mut g0 = Gen::new("lat0");
    if store.head() == 0 {
        store.append(&g0.project_created()).expect("project.created");
    }
    let per = events / writers;
    let mut scripts = vec![];
    for w in 0..writers {
        let mut g = Gen::new(&format!("lat{w}"));
        // Distinct created_at ranges per writer, all in the past: the envelope rejects created_at more
        // than 900 s after receipt (`future_timestamp`). The old 10_000_000 s step put writers ≥ 4 in
        // 2026-11+ and failed every 8-writer run.
        g.now += 1_000_000 * w as u64;
        assert!(g.now + per as u64 + 900 < std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(), "writer {w} would sign in the future");
        let mut v = Vec::with_capacity(per + 32);
        // Creates + notes only: no claims, so writers never contend on the per-key open-claims cap.
        while v.len() < per {
            let (node, created) = g.node_created();
            v.push(created);
            for i in 0..notes {
                v.push(g.note(&node, i));
            }
        }
        v.truncate(per);
        scripts.push(v);
    }
    eprintln!("generated {} events for {writers} writers; appending", per * writers);
    let t0 = Instant::now();
    let hs: Vec<_> = scripts
        .into_iter()
        .map(|raws| {
            let st = store.clone();
            std::thread::spawn(move || {
                let mut lat = Vec::with_capacity(raws.len());
                let start = Instant::now();
                for (i, r) in raws.into_iter().enumerate() {
                    if let Some(offset_us) = (i as u64 * 1_000_000).checked_div(rate) {
                        let due = start + Duration::from_micros(offset_us);
                        let now = Instant::now();
                        if due > now {
                            std::thread::sleep(due - now);
                        }
                    }
                    let s = Instant::now();
                    st.append(&r).expect("append");
                    lat.push((s.duration_since(t0).as_micros() as u64, s.elapsed().as_micros() as u64));
                }
                lat
            })
        })
        .collect();
    let mut all: Vec<(u64, u64)> = hs.into_iter().flat_map(|h| h.join().unwrap()).collect();
    let wall = t0.elapsed();
    let mut l: Vec<u64> = all.iter().map(|x| x.1).collect();
    l.sort_unstable();
    let p = |q: f64| l[((l.len() as f64 - 1.0) * q).round() as usize];
    all.sort_by_key(|&(_, us)| std::cmp::Reverse(us));
    let slow: Vec<String> = all.iter().take(10).map(|(at, us)| format!("{{\"at_ms\":{},\"us\":{us}}}", at / 1000)).collect();
    let over = |ms: u64| l.iter().filter(|&&x| x > ms * 1000).count();
    println!(
        "{{\"events\":{},\"rate_per_writer\":{rate},\"peak_rss_mib\":{},\"writers\":{writers},\"window_ms\":{},\"memtable_mib\":{},\"wall_s\":{:.2},\"ev_per_s\":{:.0},\"p50_us\":{},\"p90_us\":{},\"p99_us\":{},\"p999_us\":{},\"max_us\":{},\"over_50ms\":{},\"over_250ms\":{},\"over_1s\":{},\"slowest\":[{}],\"head\":{}}}",
        l.len(), peak_rss_mib(), window.as_millis(), memtable / 1024 / 1024, wall.as_secs_f64(), l.len() as f64 / wall.as_secs_f64(),
        p(0.50), p(0.90), p(0.99), p(0.999), l[l.len() - 1], over(50), over(250), over(1000), slow.join(","), store.head()
    );
}

fn peak_rss_mib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| t.lines().find(|l| l.starts_with("VmHWM:")).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()))
        .map(|kb| kb / 1024)
        .unwrap_or(0)
}

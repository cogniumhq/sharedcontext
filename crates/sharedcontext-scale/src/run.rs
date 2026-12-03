//! One scenario run: open the store, start the actors, measure, stop, reopen, check, report.

use crate::actors::{now_ms, now_s, severity, KeyRing};
use crate::config::{Scenario, StrategyKind};
use crate::ctx::Ctx;
use crate::index::{LogStats, ReadyIndex, Tailer};
use crate::metrics::{dir_bytes, peak_rss_mib, reset_peak_rss, rss_mib, Metrics};
use crate::rng::Rng;
use crate::strategy::{ClaimNextStrategy, ClaimStrategy, Claimed, Naive};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use sharedcontext::store::store::Verification;
use sharedcontext::store::{FjallStore, PortError, StoreConfig, SharedContext};

/// The outcome of one run: the JSON line, and whether the integrity checks passed.
pub struct Outcome {
    pub report: Value,
    pub integrity_ok: bool,
}

pub fn store_dir(cfg: &Scenario, strategy: StrategyKind) -> PathBuf {
    cfg.dir.join(format!("{}-{}", cfg.preset, strategy.name()))
}

fn config(dir: &std::path::Path, keys: &KeyRing, cfg: &Scenario) -> StoreConfig {
    let policy = keys.policy(cfg.agent_events_per_min);
    let v = if cfg.crypto { Verification::Strict } else { Verification::IdOnlyForTests };
    StoreConfig::new(dir, policy).verification(v).system_signer(keys.system.clone())
}

pub fn run(cfg: &Scenario, strategy: StrategyKind) -> Result<Outcome, String> {
    let dir = store_dir(cfg, strategy);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("remove {}: {e}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let t_keys = Instant::now();
    let keys = Arc::new(KeyRing::generate(cfg.agents, cfg.seed, cfg.crypto));
    eprintln!("[{} {}] {} agent keys in {:.1?}; store {}", cfg.preset, strategy.name(), cfg.agents, t_keys.elapsed(), dir.display());
    let store = Arc::new(FjallStore::open(config(&dir, &keys, cfg)).map_err(|e| format!("open store: {e}"))?);
    let metrics = Arc::new(Metrics::new());
    let index = Arc::new(ReadyIndex::new());
    let ctx = Arc::new(Ctx::new(cfg.clone(), store.clone(), index.clone(), keys.clone(), metrics.clone()));

    // setup: the steward creates the project and the goals
    ctx.append("setup", &keys.project_created()).map_err(|e| format!("project.created: {e}"))?;
    let goals: Vec<String> = (0..cfg.goals)
        .map(|g| {
            let (id, raw) = keys.goal_created(g, now_s());
            ctx.append("setup", &raw).map(|_| id).map_err(|e| format!("goal {g}: {e}"))
        })
        .collect::<Result<_, _>>()?;
    let head0 = store.head();

    let tailer = Tailer::start(store.clone(), index.clone(), metrics.clone());
    let strat: Arc<dyn ClaimStrategy> = match strategy {
        StrategyKind::Naive => Arc::new(Naive::new(ctx.clone())),
        StrategyKind::ClaimNext => Arc::new(ClaimNextStrategy::new(ctx.clone())),
    };
    let rss_reset = reset_peak_rss();
    let workers = if cfg.workers > 0 { cfg.workers } else { std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2) };
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(workers).max_blocking_threads(1024).enable_all().build().map_err(|e| format!("runtime: {e}"))?;
    let (stop_tx, stop_rx) = watch::channel(false);

    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(cfg.duration_s);
    let producer = {
        let (ctx, goals) = (ctx.clone(), goals.clone());
        std::thread::Builder::new().name("scale-producer".into()).spawn(move || producer_loop(&ctx, &goals, t0)).expect("spawn producer")
    };
    let sweeper = {
        let ctx = ctx.clone();
        std::thread::Builder::new().name("scale-sweeper".into()).spawn(move || sweeper_loop(&ctx)).expect("spawn sweeper")
    };
    let agents: Vec<_> = (0..cfg.agents).map(|i| rt.spawn(agent_loop(i, ctx.clone(), strat.clone(), stop_rx.clone()))).collect();

    // the run: until the deadline, a burst drained, or a store failure
    let mut samples: Vec<(f64, u64)> = vec![(0.0, head0)];
    let mut last_progress = Instant::now();
    let mut drained_at: Option<f64> = None;
    loop {
        std::thread::sleep(Duration::from_millis(200));
        let el = t0.elapsed().as_secs_f64();
        if samples.last().map(|s| el - s.0 >= 1.0).unwrap_or(true) {
            samples.push((el, store.head()));
        }
        if cfg.progress_s > 0 && last_progress.elapsed() >= Duration::from_secs(cfg.progress_s) {
            last_progress = Instant::now();
            let n = samples.len();
            let rate = if n >= 2 { (samples[n - 1].1 - samples[n.saturating_sub(11)].1) as f64 / (samples[n - 1].0 - samples[n.saturating_sub(11)].0).max(0.001) } else { 0.0 };
            // the interval's tail (appends and claims since the previous line) and fjall's
            // journal and compaction state, so a stall can be placed next to a flush or compaction
            let (aw, cw) = (metrics.append_us.take_window(), metrics.claim_us.take_window());
            let db = store.db();
            eprintln!(
                "[{} {}] t={el:.0}s head={} ev/s={rate:.0} ready={} claims={} conflicts={} closed={} expired={} rss={}MiB win_appends={} win_append_p99_ms={:.1} win_append_max_ms={:.0} win_append_over_1s={} win_claim_p99_ms={:.1} win_claim_max_ms={:.0} journals={} journal_mib={:.1} flushes_pending={} compactions_active={} compactions_done={} compacting_s={:.1} write_buffer_mib={:.1}",
                cfg.preset,
                strategy.name(),
                store.head(),
                index.ready_len(),
                metrics.claims_ok.get(),
                metrics.claim_conflicts.get(),
                tailer.stats.closes.load(Ordering::Relaxed),
                tailer.stats.claims_expired.load(Ordering::Relaxed),
                rss_mib(),
                aw.count,
                aw.p99_ms,
                aw.max_ms,
                aw.over_1s,
                cw.p99_ms,
                cw.max_ms,
                db.journal_count(),
                db.journal_disk_space().unwrap_or(0) as f64 / 1_048_576.0,
                db.outstanding_flushes(),
                db.active_compactions(),
                db.compactions_completed(),
                db.time_compacting().as_secs_f64(),
                db.write_buffer_size() as f64 / 1_048_576.0,
            );
        }
        if cfg.burst > 0 && cfg.rate == 0.0 && tailer.stats.closes.load(Ordering::Relaxed) >= cfg.burst as u64 {
            drained_at = Some(el);
            break;
        }
        if Instant::now() >= deadline || ctx.fatal().is_some() {
            break;
        }
    }
    let wall = t0.elapsed().as_secs_f64();
    ctx.stop.store(true, Ordering::SeqCst);
    let _ = stop_tx.send(true);
    rt.block_on(async {
        for a in agents {
            let _ = a.await;
        }
    });
    rt.shutdown_timeout(Duration::from_secs(10));
    let _ = producer.join();
    let _ = sweeper.join();
    drop(strat);
    let head = store.head();
    samples.push((wall, head));
    let stats: Arc<LogStats> = tailer.finish(head, Duration::from_secs(60));
    let peak = peak_rss_mib();
    let ready_left = index.ready_len();
    let cache = store.cache_stats().ok();
    // a goal's `served_by` grows with every node that serves it; its entry is rewritten on each link
    let goal_entry_max = goals.iter().filter_map(|g| store.node_state_entry(g).ok().flatten()).map(|e| serde_json::to_vec(&e).map(|v| v.len()).unwrap_or(0)).max().unwrap_or(0);
    let resv = index.resv_stats(now_ms());
    let rejects_journal = store.keyspaces().rejects.last_key_value().and_then(|g| g.key().ok()).map(|k| u64::from_be_bytes(k[..8].try_into().unwrap_or([0; 8]))).unwrap_or(0);
    let fatal = ctx.fatal();
    drop(ctx);
    drop(index);
    let (store_bytes, store_disk_bytes) = dir_bytes(&dir);

    // close, reopen, check
    let acked = metrics.take_acked();
    let max_acked = acked.iter().map(|a| a.0).max().unwrap_or(0);
    drop(Arc::try_unwrap(store).map_err(|_| "store still shared at the end of the run".to_string())?);
    let check = reopen_and_check(&dir, &keys, cfg, &acked);
    drop(acked);
    if !cfg.keep_store {
        let _ = std::fs::remove_dir_all(&dir);
    }

    let m = &metrics;
    let (ev_mean, ev_min10, ev_max10) = rates(&samples);
    let violations = m.double_claims_client.get() + stats.double_claims_log.load(Ordering::Relaxed);
    let check_pass = check["pass"].as_bool().unwrap_or(false);
    let acked_missing = check["acked_missing"].as_u64().unwrap_or(u64::MAX);
    let integrity_ok = check_pass && acked_missing == 0 && violations == 0 && fatal.is_none();
    let claim_p99 = m.claim_us.quantile_ms(0.99);
    let bar_applies = cfg.preset.starts_with("s1") && strategy == StrategyKind::ClaimNext;
    let report = json!({
        "preset": cfg.preset,
        "strategy": strategy.name(),
        "claim_next_impl": cfg.claim_next_impl,
        "params": {
            "agents": cfg.agents, "duration_s": cfg.duration_s, "rate": cfg.rate, "burst": cfg.burst, "lease_s": cfg.lease_s,
            "think_ms": cfg.think.spec(), "fail_rate": cfg.fail_rate, "crash_rate": cfg.crash_rate, "notes": [cfg.notes.0, cfg.notes.1],
            "poll_ms": cfg.poll_ms, "sweep_ms": cfg.sweep_ms, "block_rate": cfg.block_rate, "goal_rate": cfg.goal_rate, "goals": cfg.goals,
            "naive_attempts": cfg.naive_attempts, "naive_spread": cfg.naive_spread, "reserve_ttl_ms": cfg.reserve_ttl_ms, "reserve_drop_rate": cfg.reserve_drop_rate, "crypto": cfg.crypto, "seed": cfg.seed, "workers": workers,
            "cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        },
        "wall_s": round1(wall),
        "drained_s": drained_at.map(round1),
        "claims": {
            "ok": m.claims_ok.get(), "attempts": m.claim_attempts.get(), "conflicts": m.claim_conflicts.get(), "gave_up": m.claim_gave_up.get(),
            "empty_polls": m.empty_polls.get(), "conflicts_per_claim": round3(m.claim_conflicts.get() as f64 / m.claims_ok.get().max(1) as f64),
            "per_s": round1(m.claims_ok.get() as f64 / wall.max(0.001)),
        },
        "reservations": {
            "made": resv.made, "converted": resv.converted, "rejected": resv.rejected, "lapsed": resv.lapsed,
            "lapsed_then_claimed": resv.lapsed_then_claimed, "dropped": resv.dropped, "open_at_end": resv.open_at_end,
            "lapse_rate": round3(resv.lapsed as f64 / resv.made.max(1) as f64),
            "lapse_rate_excl_dropped": round3(resv.lapsed.saturating_sub(resv.dropped) as f64 / resv.made.max(1) as f64),
        },
        "claim_latency_us": m.claim_us.json(),
        "ttfc_ms": m.ttfc_ms.json(),
        "append_latency_us": m.append_us.json(),
        "sweeper_lag_ms": m.sweeper_lag_ms.json(),
        "index_lag_ms": m.index_lag_ms.json(),
        "work": {
            "nodes_created": m.nodes_created.get(), "tasks_ok": m.tasks_ok.get(), "tasks_failed": m.tasks_failed.get(), "agent_crashes": m.crashes.get(),
            "renewals": m.renewals.get(), "claims_lost": m.claims_lost.get(), "notes": m.notes.get(), "close_missing": m.close_missing.get(),
            "closes_in_log": stats.closes.load(Ordering::Relaxed), "claims_in_log": stats.claims_taken.load(Ordering::Relaxed),
            "claims_expired": stats.claims_expired.load(Ordering::Relaxed), "sweeps": m.sweeps.get(), "ready_left": ready_left,
        },
        "events": {"head": head, "run": head - head0, "per_s_mean": round1(ev_mean), "per_s_min_10s": round1(ev_min10), "per_s_max_10s": round1(ev_max10)},
        "rejects": m.rejects(),
        "rejects_journal": rejects_journal,
        "duplicates": m.duplicates.get(),
        "double_claims_client": m.double_claims_client.get(),
        "double_claims_log": stats.double_claims_log.load(Ordering::Relaxed),
        "claim_violations": violations,
        "node_cache": cache.map(|c| json!({"entries": c.entries, "bytes": c.bytes, "cap": c.cap, "hits": c.hits, "misses": c.misses, "hit_rate": round3(c.hits as f64 / (c.hits + c.misses).max(1) as f64)})),
        "goal_entry_bytes_max": goal_entry_max,
        "peak_rss_mib": peak,
        "peak_rss_reset": rss_reset,
        "store_bytes": store_bytes,
        "store_disk_bytes": store_disk_bytes,
        "store_dir": dir.display().to_string(),
        "max_acked_seq": max_acked,
        "check": check,
        "fatal": fatal,
        "integrity_ok": integrity_ok,
        "pass_bar": {
            "applies": bar_applies,
            "claim_p99_ms": round3(claim_p99),
            "claim_p99_lt_50ms": claim_p99 < 50.0,
            "zero_acked_loss": acked_missing == 0,
            "check_clean": check_pass,
            "zero_double_claims": violations == 0,
            "pass": claim_p99 < 50.0 && integrity_ok,
        },
    });
    Ok(Outcome { report, integrity_ok })
}

/// Reopen the closed store (timed), run the integrity walk and the full derived-state check (the
/// logic of the store's `check` bin, through its API), and confirm every acked event is at its seq.
fn reopen_and_check(dir: &std::path::Path, keys: &KeyRing, cfg: &Scenario, acked: &[(u64, u64)]) -> Value {
    let mut last_err = String::new();
    for _ in 0..20 {
        match FjallStore::open_with_report(config(dir, keys, cfg)) {
            Ok((store, rep)) => {
                let head = store.head();
                let t = Instant::now();
                let verify = store.verify();
                let issues = store.check_node_state();
                let mut missing = 0u64;
                for (seq, idp) in acked {
                    match store.keyspaces().get_record(*seq) {
                        Ok(Some(r)) if crate::metrics::id_prefix(&r.event.id) == *idp => {}
                        _ => missing += 1,
                    }
                }
                let verified = verify.as_ref().map(|v| *v == head).unwrap_or(false);
                let issues_n = issues.as_ref().map(|v| v.len()).unwrap_or(usize::MAX);
                let pass = verified && issues_n == 0 && missing == 0;
                return json!({
                    "pass": pass,
                    "reopen_ms": rep.open_time.as_millis() as u64,
                    "reopen_events_read": rep.events_read,
                    "rebuilt": rep.node_state_rebuilt,
                    "nodes": rep.nodes,
                    "head": head,
                    "verify": match &verify { Ok(v) => format!("ok:{v}"), Err(e) => e.clone() },
                    "node_state_issues": issues_n,
                    "node_state_first_issues": issues.map(|v| v.into_iter().take(5).collect::<Vec<_>>()).unwrap_or_else(|e| vec![e.to_string()]),
                    "acked": acked.len(),
                    "acked_missing": missing,
                    "check_ms": t.elapsed().as_millis() as u64,
                });
            }
            Err(e) => {
                last_err = e.to_string();
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
    json!({"pass": false, "error": format!("reopen: {last_err}"), "acked": acked.len()})
}

/// Events/s over the run (mean) and the slowest and fastest ~10 s window of the head samples.
pub fn rates(samples: &[(f64, u64)]) -> (f64, f64, f64) {
    let (Some(first), Some(last)) = (samples.first(), samples.last()) else { return (0.0, 0.0, 0.0) };
    let mean = (last.1 - first.1) as f64 / (last.0 - first.0).max(0.001);
    let mut min = f64::MAX;
    let mut max: f64 = 0.0;
    let mut j = 0;
    for i in 0..samples.len() {
        while samples[i].0 - samples[j].0 > 10.0 {
            j += 1;
        }
        let span = samples[i].0 - samples[j].0;
        if span >= 8.0 {
            let r = (samples[i].1 - samples[j].1) as f64 / span;
            min = min.min(r);
            max = max.max(r);
        }
    }
    if min == f64::MAX {
        (mean, mean, mean)
    } else {
        (mean, min, max)
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}
fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

// ---- the actors -------------------------------------------------------------------------------

/// The producer: an optional burst at t = 0, then `rate` nodes per second until the stop (open
/// loop: a slow store does not slow the arrivals; the producer catches up). Each node is its
/// `node.created`, plus a `blocks` link from a recent open node (`block_rate`) and a `serves` link
/// to a goal (`goal_rate`), in one `append_batch` (a burst batches 250 nodes per call).
fn producer_loop(ctx: &Ctx, goals: &[String], t0: Instant) {
    let cfg = &ctx.cfg;
    let mut rng = Rng::stream(cfg.seed, u64::MAX);
    let mut recent: VecDeque<String> = VecDeque::with_capacity(64);
    let mut idx = 0u64;
    // a blocker must still be open (or not committed yet: created earlier in the same batch)
    let open = |n: &str| match ctx.store.read(n) {
        Ok(Some(v)) => !v.closed,
        Ok(None) => true,
        Err(_) => false,
    };
    let mut make = |raws: &mut Vec<String>, creates: &mut Vec<usize>| {
        idx += 1;
        let id = crate::actors::node_id(idx);
        creates.push(raws.len());
        raws.push(ctx.keys.issue_created(&ctx.producer_cid(), idx, severity(&mut rng)));
        if !recent.is_empty() && rng.chance(cfg.block_rate) {
            let from = (0..3).map(|_| recent[rng.below(recent.len() as u64) as usize].clone()).find(|f| open(f));
            if let Some(from) = from {
                raws.push(ctx.keys.blocks(&ctx.producer_cid(), &from, &id));
            }
        }
        if !goals.is_empty() && rng.chance(cfg.goal_rate) {
            raws.push(ctx.keys.serves(&ctx.producer_cid(), &id, &goals[rng.below(goals.len() as u64) as usize]));
        }
        if recent.len() == 64 {
            recent.pop_front();
        }
        recent.push_back(id);
    };
    let submit = |raws: Vec<String>, creates: &[usize]| -> bool {
        match ctx.append_batch("produce", raws) {
            Ok(rs) => {
                ctx.metrics.nodes_created.add(creates.iter().filter(|i| rs.get(**i).map(|r| r.is_ok()).unwrap_or(false)).count() as u64);
                true
            }
            Err(_) => false,
        }
    };
    // the burst, in batches of 250 nodes
    let mut left = cfg.burst;
    while left > 0 && !ctx.stopped() {
        let n = left.min(250);
        let (mut raws, mut creates) = (vec![], vec![]);
        for _ in 0..n {
            make(&mut raws, &mut creates);
        }
        if !submit(raws, &creates) {
            return;
        }
        left -= n;
    }
    if cfg.rate <= 0.0 {
        return;
    }
    let start = Instant::now().max(t0);
    let mut i = 0u64;
    while !ctx.stopped() {
        let due = start + Duration::from_secs_f64(i as f64 / cfg.rate);
        let now = Instant::now();
        if due > now {
            std::thread::sleep((due - now).min(Duration::from_millis(100)));
            continue;
        }
        let (mut raws, mut creates) = (vec![], vec![]);
        make(&mut raws, &mut creates);
        if !submit(raws, &creates) {
            return;
        }
        i += 1;
    }
}

/// The sweeper with the system key, every `sweep_ms`.
fn sweeper_loop(ctx: &Ctx) {
    let signer = |ev: &mut sharedcontext::work::envelope::Event| ctx.keys.sign_system(ev);
    let period = Duration::from_millis(ctx.cfg.sweep_ms.max(10));
    let mut next = Instant::now() + period;
    while !ctx.stopped() {
        let now = Instant::now();
        if now < next {
            std::thread::sleep((next - now).min(Duration::from_millis(100)));
            continue;
        }
        next += period;
        let t = Instant::now();
        match ctx.store.sweep(now_ms(), &signer) {
            Ok(out) => {
                ctx.metrics.sweeps.inc();
                ctx.metrics.swept.add(out.len() as u64);
                for a in &out {
                    ctx.metrics.append_us.record_dur(t.elapsed());
                    ctx.metrics.acked(a.seq, &a.id);
                }
            }
            Err(e) => {
                ctx.fail("sweep", &e);
                return;
            }
        }
    }
}

enum End {
    Done,
    Fail,
    Crash,
}

/// Sleep `d`, or return false at once when the run stops.
async fn nap(d: Duration, stop: &mut watch::Receiver<bool>) -> bool {
    if *stop.borrow() {
        return false;
    }
    tokio::select! {
        _ = tokio::time::sleep(d) => !*stop.borrow(),
        _ = stop.changed() => false,
    }
}

/// Run a blocking store call off the async workers.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(f).await.ok()
}

/// One agent: find work → claim → renew every `lease_s / 3` while working → 1–3 notes → evidence
/// close (system) | release (failure) | stop renewing (crash, then a restart delay) → again.
async fn agent_loop(id: usize, ctx: Arc<Ctx>, strat: Arc<dyn ClaimStrategy>, mut stop: watch::Receiver<bool>) {
    let cfg = ctx.cfg.clone();
    let mut rng = Rng::stream(cfg.seed, id as u64);
    if !nap(Duration::from_millis(rng.below(cfg.stagger_ms.max(1))), &mut stop).await {
        return;
    }
    loop {
        if ctx.stopped() {
            return;
        }
        let t = Instant::now();
        let (s, salt) = (strat.clone(), rng.next_u64());
        let claimed = match blocking(move || s.claim(id, salt)).await {
            Some(Ok(c)) => c,
            Some(Err(e)) => {
                ctx.fail("claim", &e);
                return;
            }
            None => return,
        };
        let Some(c) = claimed else {
            ctx.metrics.empty_polls.inc();
            let jitter = rng.range(0.5, 1.5);
            if !nap(Duration::from_millis((cfg.poll_ms as f64 * jitter) as u64), &mut stop).await {
                return;
            }
            continue;
        };
        ctx.metrics.claim_us.record_dur(t.elapsed());
        ctx.metrics.claims_ok.inc();
        ctx.claim_acked(id, &c.node, c.sent_ms);
        if !work(id, &ctx, &cfg, &mut rng, &c, &mut stop).await {
            return;
        }
    }
}

/// The work on one claim. Returns false when the run stopped.
async fn work(id: usize, ctx: &Arc<Ctx>, cfg: &Scenario, rng: &mut Rng, c: &Claimed, stop: &mut watch::Receiver<bool>) -> bool {
    let think = cfg.think.sample(rng).clamp(cfg.think_min_ms, cfg.think_max_ms.max(cfg.think_min_ms));
    let outcome = if rng.chance(cfg.crash_rate) {
        End::Crash
    } else if rng.chance(cfg.fail_rate) {
        End::Fail
    } else {
        End::Done
    };
    let work_ms = match outcome {
        End::Crash => think * rng.f64(),
        _ => think,
    };
    let n_notes = cfg.notes.0 + rng.below((cfg.notes.1 - cfg.notes.0 + 1) as u64) as u32;
    let start = Instant::now();
    let end = start + Duration::from_secs_f64(work_ms / 1000.0);
    let renew_every = Duration::from_millis(cfg.lease_s * 1000 / 3);
    let mut next_renew = start + renew_every;
    let note_at: Vec<Instant> = (1..=n_notes).map(|k| start + Duration::from_secs_f64(think / 1000.0 * k as f64 / (n_notes + 1) as f64)).collect();
    let mut notes_done = 0usize;
    let mut step = 0u32;
    loop {
        // notes after a crash point are never written; renewals stop at the end of the work
        let next_note = note_at.get(notes_done).copied().filter(|t| *t < end);
        let renew_due = Some(next_renew).filter(|t| *t < end);
        let next = [Some(end), renew_due, next_note].into_iter().flatten().min().unwrap_or(end);
        let now = Instant::now();
        if next > now && !nap(next - now, stop).await {
            return false;
        }
        if next_note == Some(next) {
            notes_done += 1;
            let raw = ctx.keys.note(id, &ctx.agent_cid(id), &c.node, notes_done as u32);
            let cx = ctx.clone();
            match blocking(move || cx.append("note", &raw)).await {
                Some(Ok(_)) => ctx.metrics.notes.inc(),
                Some(Err(PortError::Reject(_))) => {}
                _ => return false,
            }
        } else if renew_due == Some(next) {
            next_renew += renew_every;
            step += 1;
            let sent = now_ms();
            let raw = ctx.keys.renew(id, &ctx.agent_cid(id), &c.node, &c.claim_id, step);
            let cx = ctx.clone();
            match blocking(move || cx.append("renew", &raw)).await {
                Some(Ok(_)) => {
                    ctx.metrics.renewals.inc();
                    ctx.renew_acked(id, &c.node, sent);
                }
                Some(Err(PortError::Reject(_))) => {
                    // the claim is gone (expired under a stall, or the node closed): drop the work
                    ctx.metrics.claims_lost.inc();
                    ctx.hold_ended(id, &c.node);
                    return true;
                }
                _ => return false,
            }
        } else {
            break;
        }
    }
    match outcome {
        End::Crash => {
            ctx.metrics.crashes.inc();
            ctx.hold_ended(id, &c.node);
            nap(Duration::from_millis(cfg.restart_ms), stop).await
        }
        End::Fail => {
            // the agent stops holding before it releases (else a claim acked to another agent
            // between the release's commit and this task seeing its ack would look like a double claim)
            ctx.hold_ended(id, &c.node);
            let raw = ctx.keys.release(id, &ctx.agent_cid(id), &c.node);
            let cx = ctx.clone();
            let r = blocking(move || cx.append("release", &raw)).await;
            match r {
                Some(Ok(_)) => {
                    ctx.metrics.tasks_failed.inc();
                    true
                }
                Some(Err(PortError::Reject(_))) => true,
                _ => false,
            }
        }
        End::Done => {
            // the evaluator's run for this claim (system key); the close reaction closes the node
            let run_id = format!("run-{}-{}", c.node, c.seq);
            let raws = ctx.keys.evidence(&ctx.system_cid(), &c.node, &run_id);
            ctx.hold_ended(id, &c.node);
            let cx = ctx.clone();
            let r = blocking(move || cx.append_batch("evidence", raws)).await;
            match r {
                Some(Ok(rs)) => {
                    let closed = rs.last().and_then(|x| x.as_ref().ok()).map(|a| a.reactions.iter().any(|e| e.event_type() == Some("node.closed"))).unwrap_or(false);
                    if closed {
                        ctx.metrics.tasks_ok.inc();
                    } else {
                        ctx.metrics.close_missing.inc();
                    }
                    true
                }
                _ => false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rates_find_the_slow_window() {
        // 1.2 s samples; 100 ev/s, then 10 s at 10 ev/s, then 100 ev/s again
        let mut samples = vec![];
        let (mut t, mut h) = (0.0f64, 0u64);
        while t < 60.0 {
            samples.push((t, h));
            let r = if (20.0..30.0).contains(&t) { 10.0 } else { 100.0 };
            t += 1.2;
            h += (r * 1.2) as u64;
        }
        let (mean, min, max) = super::rates(&samples);
        assert!(mean > 70.0 && mean < 90.0, "{mean}");
        assert!(min < 25.0, "{min}");
        assert!((max - 100.0).abs() < 1.0, "{max}");
    }
}

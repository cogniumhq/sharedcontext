//! `scale`: run one preset (or a custom scenario) for one or both claim strategies. One JSON line
//! per strategy on stdout, a human summary on stderr. See `scale --help` and README.md.

use sharedcontext_scale::config::{Scenario, HELP};
use sharedcontext_scale::run;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{HELP}");
        return;
    }
    let preset = args.iter().position(|a| a == "--preset").and_then(|i| args.get(i + 1)).cloned().unwrap_or_else(|| "smoke".into());
    let mut cfg = match Scenario::preset(&preset) {
        Ok(c) => c,
        Err(e) => usage(&e),
    };
    let print_policy = args.iter().any(|a| a == "--print-policy");
    let args: Vec<String> = args.into_iter().filter(|a| a != "--print-policy").collect();
    let strategies = match cfg.apply_flags(&args) {
        Ok(s) => s,
        Err(e) => usage(&e),
    };
    if print_policy {
        // the policy `run` opens the store with (the same keys for the same agents and seed)
        let keys = sharedcontext_scale::actors::KeyRing::generate(cfg.agents, cfg.seed, cfg.crypto);
        println!("{}", serde_json::to_string_pretty(&keys.policy(cfg.agent_events_per_min).to_value()).expect("policy serializes"));
        return;
    }
    let mut all_ok = true;
    for s in strategies {
        match run::run(&cfg, s) {
            Ok(o) => {
                println!("{}", o.report);
                summary(&o.report);
                all_ok &= o.integrity_ok;
            }
            Err(e) => {
                eprintln!("[{} {}] setup failed: {e}", cfg.preset, s.name());
                println!("{}", serde_json::json!({"preset": cfg.preset, "strategy": s.name(), "error": e, "integrity_ok": false}));
                std::process::exit(2);
            }
        }
    }
    std::process::exit(if all_ok { 0 } else { 1 });
}

fn usage(e: &str) -> ! {
    eprintln!("scale: {e}\n\n{HELP}");
    std::process::exit(2);
}

fn summary(r: &serde_json::Value) {
    let ms = |v: &serde_json::Value, k: &str| v[k].as_f64().map(|x| x / 1000.0).unwrap_or(0.0);
    let cl = &r["claim_latency_us"];
    let ap = &r["append_latency_us"];
    eprintln!(
        "== {} / {}: {} agents, {:.0} s, {} events ({:.0}/s mean, {:.0}/s min 10 s)\n   claims {} ok, {} conflicts ({} per claim), {} gave up, {} empty polls\n   claim latency p50 {:.2} ms  p99 {:.2} ms  max {:.1} ms | append p50 {:.2} ms  p99 {:.2} ms  max {:.1} ms (> 1 s: {})\n   time to first claim p50 {} ms  p99 {} ms | sweeper lag p50 {} ms  p99 {} ms  max {} ms | read-model lag p99 {} ms\n   tasks ok {} failed {} crashed {} | expired {} | double claims {} | rejects journal {}\n   peak RSS {} MiB, store {:.1} MiB on disk, reopen {} ms, check pass={} acked {} missing {}\n   pass bar (claim p99 < 50 ms, no acked loss, check clean, no double claim): {}{}",
        r["preset"].as_str().unwrap_or(""),
        r["strategy"].as_str().unwrap_or(""),
        r["params"]["agents"],
        r["wall_s"].as_f64().unwrap_or(0.0),
        r["events"]["run"],
        r["events"]["per_s_mean"].as_f64().unwrap_or(0.0),
        r["events"]["per_s_min_10s"].as_f64().unwrap_or(0.0),
        r["claims"]["ok"],
        r["claims"]["conflicts"],
        r["claims"]["conflicts_per_claim"],
        r["claims"]["gave_up"],
        r["claims"]["empty_polls"],
        ms(cl, "p50"),
        ms(cl, "p99"),
        ms(cl, "max"),
        ms(ap, "p50"),
        ms(ap, "p99"),
        ms(ap, "max"),
        ap["over_1s"],
        r["ttfc_ms"]["p50"],
        r["ttfc_ms"]["p99"],
        r["sweeper_lag_ms"]["p50"],
        r["sweeper_lag_ms"]["p99"],
        r["sweeper_lag_ms"]["max"],
        r["index_lag_ms"]["p99"],
        r["work"]["tasks_ok"],
        r["work"]["tasks_failed"],
        r["work"]["agent_crashes"],
        r["work"]["claims_expired"],
        r["claim_violations"],
        r["rejects_journal"],
        r["peak_rss_mib"],
        r["store_disk_bytes"].as_f64().unwrap_or(0.0) / 1048576.0,
        r["check"]["reopen_ms"],
        r["check"]["pass"],
        r["check"]["acked"],
        r["check"]["acked_missing"],
        if r["pass_bar"]["pass"].as_bool().unwrap_or(false) { "PASS" } else { "FAIL" },
        if r["pass_bar"]["applies"].as_bool().unwrap_or(false) { " (applies: s1 with claim_next)" } else { " (informational for this run)" },
    );
    if let Some(f) = r["fatal"].as_str() {
        eprintln!("   FATAL: {f}");
    }
}

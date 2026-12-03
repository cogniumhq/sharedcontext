//! End-to-end runs of the harness at toy scale, both strategies: every run must reopen clean
//! (integrity walk + full derived-state check), lose no acked event and never hand one node to two
//! agents at once.

use sharedcontext_scale::config::{Scenario, StrategyKind};
use sharedcontext_scale::run;

fn toy(dir: &std::path::Path, extra: &str) -> Scenario {
    let mut s = Scenario::preset("smoke").unwrap();
    let args: Vec<String> = format!("--agents 12 --duration-s 6 --rate 6 --lease-s 3 --think exp:500 --restart-ms 1500 --poll-ms 150 --sweep-ms 300 --stagger-ms 200 --progress-s 0 --dir {} {extra}", dir.display())
        .split_whitespace()
        .map(String::from)
        .collect();
    s.apply_flags(&args).unwrap();
    s
}

fn assert_clean(r: &serde_json::Value) {
    let tag = format!("{} {}", r["preset"], r["strategy"]);
    assert!(r["fatal"].is_null(), "{tag}: fatal {}", r["fatal"]);
    assert_eq!(r["check"]["pass"], true, "{tag}: check {}", r["check"]);
    assert_eq!(r["check"]["acked_missing"], 0, "{tag}");
    assert_eq!(r["check"]["reopen_events_read"], 0, "{tag}: reopen is O(meta)");
    assert_eq!(r["claim_violations"], 0, "{tag}: a node was handed to two agents");
    assert_eq!(r["duplicates"], 0, "{tag}");
    assert!(r["claims"]["ok"].as_u64().unwrap() > 0, "{tag}: no claim");
    assert!(r["work"]["tasks_ok"].as_u64().unwrap() > 0, "{tag}: no evidence close");
    assert_eq!(r["work"]["close_missing"], 0, "{tag}: an evidence run did not close its node");
    assert_eq!(r["work"]["closes_in_log"], r["work"]["tasks_ok"], "{tag}: closes in the log = evidence closes acked");
    assert_eq!(r["integrity_ok"], true, "{tag}");
}

#[test]
fn steady_both_strategies_with_failures_and_crashes() {
    let dir = tempfile::tempdir().unwrap();
    // claim_next: one reservation in five abandoned between reserve and claim, TTL 800 ms
    let flags = "--crash-rate 0.15 --fail-rate 0.15 --reserve-drop-rate 0.2 --reserve-ttl-ms 800";
    for (s, imp) in [(StrategyKind::ClaimNext, "core"), (StrategyKind::ClaimNext, "emulated"), (StrategyKind::Naive, "core")] {
        let cfg = toy(dir.path(), &format!("{flags} --claim-next-impl {imp}"));
        let o = run::run(&cfg, s).unwrap();
        eprintln!("{}", o.report);
        assert_clean(&o.report);
        assert_eq!(o.report["claim_next_impl"], imp);
        assert!(o.report["work"]["nodes_created"].as_u64().unwrap() >= 20);
        assert!(!run::store_dir(&cfg, s).exists(), "the store is removed unless --keep-store");
        let r = &o.report["reservations"];
        match (s, imp) {
            (StrategyKind::ClaimNext, "emulated") => {
                let (made, conv, lapsed, dropped) = (r["made"].as_u64().unwrap(), r["converted"].as_u64().unwrap(), r["lapsed"].as_u64().unwrap(), r["dropped"].as_u64().unwrap());
                assert!(dropped > 0 && lapsed >= dropped.saturating_sub(r["open_at_end"].as_u64().unwrap()), "abandoned reservations lapse: {r}");
                assert_eq!(conv + r["lapsed_then_claimed"].as_u64().unwrap(), o.report["claims"]["ok"].as_u64().unwrap(), "every claim came through a reservation: {r}");
                assert_eq!(made, conv + r["rejected"].as_u64().unwrap() + lapsed + r["open_at_end"].as_u64().unwrap(), "{r}");
            }
            (StrategyKind::ClaimNext, _) => {
                // core: pick + the agent's signature + append in one writer step; the drop path
                // reserves in the store (reserve_next) and abandons the reservation
                assert!(r["dropped"].as_u64().unwrap() > 0, "abandoned core reservations were made: {r}");
                assert!(o.report["claims"]["ok"].as_u64().unwrap() > 0);
                assert_eq!(o.report["claims"]["conflicts"], 0, "core claim_next never conflicts");
            }
            _ => assert_eq!(r["made"], 0),
        }
    }
}

#[test]
fn burst_drains_and_claim_next_never_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let flags = "--agents 30 --rate 0 --burst 150 --duration-s 60 --think fixed:200 --crash-rate 0 --fail-rate 0 --reserve-drop-rate 0 --keep-store";
    for imp in ["core", "emulated"] {
        let sub = dir.path().join(imp);
        std::fs::create_dir_all(&sub).unwrap();
        let cfg = toy(&sub, &format!("{flags} --claim-next-impl {imp}"));
        let o = run::run(&cfg, StrategyKind::ClaimNext).unwrap();
        eprintln!("{}", o.report);
        assert_clean(&o.report);
        assert!(o.report["drained_s"].as_f64().is_some(), "the burst drained before the cap");
        assert_eq!(o.report["work"]["closes_in_log"], 150);
        assert_eq!(o.report["claims"]["conflicts"], 0, "claim_next hands each agent a different item ({imp})");
        assert_eq!(o.report["claims"]["ok"], 150);
        if imp == "emulated" {
            assert_eq!(o.report["reservations"]["lapsed"], 0);
            assert_eq!(o.report["reservations"]["converted"], 150);
        }
        assert!(run::store_dir(&cfg, StrategyKind::ClaimNext).exists(), "--keep-store keeps it");
    }
    let cfg = toy(dir.path(), flags);

    let o = run::run(&cfg, StrategyKind::Naive).unwrap();
    eprintln!("{}", o.report);
    assert_clean(&o.report);
    assert_eq!(o.report["work"]["closes_in_log"], 150);
}

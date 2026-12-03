//! Scenarios: presets plus flag overrides.

use crate::rng::Dist;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrategyKind {
    Naive,
    ClaimNext,
}

impl StrategyKind {
    pub fn name(&self) -> &'static str {
        match self {
            StrategyKind::Naive => "naive",
            StrategyKind::ClaimNext => "claim_next",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Scenario {
    pub preset: String,
    /// Simulated agents (each its own registered key).
    pub agents: usize,
    /// Wall-clock length of the run (a burst run ends earlier once drained).
    pub duration_s: u64,
    /// Producer rate, nodes per second, after the burst (0 = none).
    pub rate: f64,
    /// Nodes created at t = 0 (one producer, as fast as the store takes them).
    pub burst: usize,
    /// `claim.taken{lease_s}`; agents renew every `lease_s / 3`.
    pub lease_s: u64,
    /// Simulated work time per claim, in ms.
    pub think: Dist,
    pub think_min_ms: f64,
    pub think_max_ms: f64,
    /// Fraction of claims that end in `claim.released{abandoned}` instead of an evidence close.
    pub fail_rate: f64,
    /// Fraction of claims whose agent crashes mid-work (stops renewing, never releases).
    pub crash_rate: f64,
    /// How long a crashed agent stays down before it starts looking for work again.
    pub restart_ms: u64,
    /// Notes per claim, inclusive range.
    pub notes: (u32, u32),
    /// Idle agents poll for work every `poll_ms` (± 50 % jitter).
    pub poll_ms: u64,
    /// Sweeper period.
    pub sweep_ms: u64,
    /// Fraction of new nodes created with a `blocked_by` edge (a recent open node `blocks` it).
    pub block_rate: f64,
    /// Fraction of new nodes that `serve` a goal.
    pub goal_rate: f64,
    /// Goals the steward creates at setup.
    pub goals: usize,
    /// claim_next: reservation TTL (core: 5 s).
    pub reserve_ttl_ms: u64,
    /// claim_next: fraction of reservations the caller abandons before signing its claim (a
    /// client lost between the two steps); exercises the lapse path.
    pub reserve_drop_rate: f64,
    /// claim_next: `core` = the store's `claim_next` (default); `emulated` = the in-crate
    /// reservation table that predates it (kept for comparison).
    pub claim_next_impl: String,
    /// Naive strategy: claim attempts per poll before giving up.
    pub naive_attempts: u32,
    /// Naive strategy: pick uniformly among the first K of the ready list (1 = always the best).
    pub naive_spread: usize,
    /// Registry `limits.events_per_min` for each agent key.
    pub agent_events_per_min: u32,
    /// Real BIP-340 signatures and `Verification::Strict` (false: placeholder signatures, ids only).
    pub crypto: bool,
    pub seed: u64,
    /// Parent directory; each run uses `<dir>/<preset>-<strategy>`.
    pub dir: PathBuf,
    pub keep_store: bool,
    /// Agents start spread uniformly over this window.
    pub stagger_ms: u64,
    /// Tokio worker threads (0 = available parallelism).
    pub workers: usize,
    /// Print a progress line every this many seconds (0 = never).
    pub progress_s: u64,
}

pub const PRESETS: &[&str] = &["smoke", "s1", "s1short", "s2", "s3"];

impl Scenario {
    /// The named preset. s1 is the pass-bar test: 1,000 agents for one hour.
    pub fn preset(name: &str) -> Result<Scenario, String> {
        let base = Scenario {
            preset: name.to_string(),
            agents: 1000,
            duration_s: 600,
            rate: 50.0,
            burst: 0,
            lease_s: 30,
            think: Dist::Exp(10_000.0),
            think_min_ms: 200.0,
            think_max_ms: 120_000.0,
            fail_rate: 0.05,
            crash_rate: 0.02,
            restart_ms: 30_000,
            notes: (1, 3),
            poll_ms: 1000,
            sweep_ms: 1000,
            block_rate: 0.10,
            goal_rate: 0.10,
            goals: 5,
            reserve_ttl_ms: 5000,
            reserve_drop_rate: 0.005,
            claim_next_impl: "core".into(),
            naive_attempts: 10,
            naive_spread: 1,
            agent_events_per_min: 600,
            crypto: true,
            seed: 1,
            dir: std::env::temp_dir().join("sharedcontext-scale"),
            keep_store: false,
            stagger_ms: 2000,
            workers: 0,
            progress_s: 10,
        };
        Ok(match name {
            "smoke" => Scenario { agents: 50, duration_s: 20, rate: 10.0, lease_s: 6, think: Dist::Exp(2000.0), think_max_ms: 15_000.0, restart_ms: 6000, poll_ms: 500, stagger_ms: 1000, progress_s: 5, ..base },
            "s1" => Scenario { duration_s: 3600, progress_s: 60, ..base },
            "s1short" => Scenario { duration_s: 600, progress_s: 30, ..base },
            "s2" => Scenario { duration_s: 600, rate: 0.0, burst: 5000, think: Dist::Exp(5000.0), progress_s: 10, ..base },
            "s3" => Scenario { agents: 10_000, duration_s: 180, stagger_ms: 5000, progress_s: 15, ..base },
            other => return Err(format!("unknown preset {other:?}; one of {PRESETS:?}")),
        })
    }

    /// Apply `--flag value` overrides. Returns the strategies to run.
    pub fn apply_flags(&mut self, args: &[String]) -> Result<Vec<StrategyKind>, String> {
        let mut strategies = vec![StrategyKind::ClaimNext, StrategyKind::Naive];
        let mut i = 0;
        while i < args.len() {
            let k = args[i].as_str();
            let flag_only = matches!(k, "--keep-store" | "--no-crypto");
            let v = if flag_only {
                ""
            } else {
                i += 1;
                args.get(i).map(|s| s.as_str()).ok_or_else(|| format!("{k} needs a value"))?
            };
            let num = |v: &str| v.parse::<f64>().map_err(|e| format!("{k} {v}: {e}"));
            let int = |v: &str| v.parse::<u64>().map_err(|e| format!("{k} {v}: {e}"));
            match k {
                "--preset" => {}
                "--strategy" => {
                    strategies = match v {
                        "naive" => vec![StrategyKind::Naive],
                        "claim_next" | "claim-next" => vec![StrategyKind::ClaimNext],
                        "both" => vec![StrategyKind::ClaimNext, StrategyKind::Naive],
                        other => return Err(format!("--strategy {other:?}: naive | claim_next | both")),
                    }
                }
                "--agents" => self.agents = int(v)? as usize,
                "--duration-s" => self.duration_s = int(v)?,
                "--rate" => self.rate = num(v)?,
                "--burst" => self.burst = int(v)? as usize,
                "--lease-s" => self.lease_s = int(v)?,
                "--think" => self.think = Dist::parse(v)?,
                "--think-min-ms" => self.think_min_ms = num(v)?,
                "--think-max-ms" => self.think_max_ms = num(v)?,
                "--fail-rate" => self.fail_rate = num(v)?,
                "--crash-rate" => self.crash_rate = num(v)?,
                "--restart-ms" => self.restart_ms = int(v)?,
                "--notes" => {
                    let (a, b) = v.split_once(':').unwrap_or((v, v));
                    self.notes = (int(a)? as u32, int(b)? as u32);
                }
                "--poll-ms" => self.poll_ms = int(v)?,
                "--sweep-ms" => self.sweep_ms = int(v)?,
                "--block-rate" => self.block_rate = num(v)?,
                "--goal-rate" => self.goal_rate = num(v)?,
                "--goals" => self.goals = int(v)? as usize,
                "--reserve-ttl-ms" => self.reserve_ttl_ms = int(v)?,
                "--reserve-drop-rate" => self.reserve_drop_rate = num(v)?,
                "--claim-next-impl" => {
                    if v != "core" && v != "emulated" {
                        return Err(format!("--claim-next-impl: core or emulated, got {v}"));
                    }
                    self.claim_next_impl = v.to_string()
                }
                "--naive-attempts" => self.naive_attempts = int(v)? as u32,
                "--naive-spread" => self.naive_spread = int(v)? as usize,
                "--agent-events-per-min" => self.agent_events_per_min = int(v)? as u32,
                "--seed" => self.seed = int(v)?,
                "--dir" => self.dir = PathBuf::from(v),
                "--stagger-ms" => self.stagger_ms = int(v)?,
                "--workers" => self.workers = int(v)? as usize,
                "--progress-s" => self.progress_s = int(v)?,
                "--keep-store" => self.keep_store = true,
                "--no-crypto" => self.crypto = false,
                other => return Err(format!("unknown flag {other:?} (see --help)")),
            }
            i += 1;
        }
        self.validate()?;
        Ok(strategies)
    }

    pub fn validate(&self) -> Result<(), String> {
        let frac = |n: &str, v: f64| if (0.0..=1.0).contains(&v) { Ok(()) } else { Err(format!("{n} {v} not in [0, 1]")) };
        frac("--fail-rate", self.fail_rate)?;
        frac("--crash-rate", self.crash_rate)?;
        frac("--block-rate", self.block_rate)?;
        frac("--goal-rate", self.goal_rate)?;
        frac("--reserve-drop-rate", self.reserve_drop_rate)?;
        if self.reserve_ttl_ms == 0 {
            return Err("--reserve-ttl-ms must be > 0".into());
        }
        if self.agents == 0 {
            return Err("--agents must be > 0".into());
        }
        if self.lease_s < 3 || self.lease_s > 3600 {
            return Err(format!("--lease-s {} not in [3, 3600] (renewal every lease/3 needs whole seconds; policy max_lease_s 3600)", self.lease_s));
        }
        if self.notes.0 > self.notes.1 {
            return Err("--notes MIN:MAX with MIN <= MAX".into());
        }
        if self.naive_attempts == 0 || self.naive_spread == 0 {
            return Err("--naive-attempts and --naive-spread must be > 0".into());
        }
        if self.goal_rate > 0.0 && self.goals == 0 {
            return Err("--goal-rate > 0 needs --goals > 0".into());
        }
        if self.rate < 0.0 {
            return Err("--rate must be >= 0".into());
        }
        Ok(())
    }
}

pub const HELP: &str = "scale — N simulated agents against one in-process sharedcontext store (load test)

usage: scale [--preset smoke|s1|s1short|s2|s3] [--strategy naive|claim_next|both] [--dir DIR] [--seed N] [overrides]

presets (all overridable):
  smoke    50 agents x 20 s, 10 nodes/s, lease 6 s, think exp:2000      (cloud check, < 1 min per strategy)
  s1       1,000 agents x 60 min, 50 nodes/s, lease 30 s, think exp:10000 (the pass-bar test)
  s1short  as s1, 10 min
  s2       burst: 5,000 nodes at t=0, 1,000 agents drain it (ends when drained, cap 600 s), think exp:5000
  s3       10,000 agents x 3 min, 50 nodes/s

overrides:
  --agents N --duration-s S --rate NODES_PER_S --burst N --lease-s S
  --think fixed:MS|uniform:MIN:MAX|exp:MEAN|lognormal:MEDIAN:SIGMA --think-min-ms MS --think-max-ms MS
  --fail-rate F --crash-rate F --restart-ms MS --notes MIN:MAX --poll-ms MS --sweep-ms MS
  --block-rate F --goal-rate F --goals N --naive-attempts N --naive-spread K
  --reserve-ttl-ms MS --reserve-drop-rate F                     (claim_next reservation TTL, abandon rate)
  --agent-events-per-min N --stagger-ms MS --workers N --progress-s S --keep-store --no-crypto

  --print-policy   print the run's policy (the registry of its actors) as JSON and exit; a store
                   kept before stores recorded their policy is checked with it:
                   sharedcontext-store-check <store> <acked> --policy <file>

output: one JSON line per strategy on stdout, a human summary on stderr.
exit: 0 = every run passed its integrity checks (check clean, no acked loss, no double claim); 1 = a run failed them; 2 = usage or setup error.
";

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn presets_and_overrides() {
        for p in PRESETS {
            Scenario::preset(p).unwrap().validate().unwrap();
        }
        let s1 = Scenario::preset("s1").unwrap();
        assert_eq!((s1.agents, s1.duration_s, s1.rate), (1000, 3600, 50.0), "s1 is the one-hour 1,000-agent test");
        assert_eq!(Scenario::preset("s1short").unwrap().duration_s, 600);
        assert_eq!(Scenario::preset("s2").unwrap().burst, 5000);
        assert_eq!(Scenario::preset("s3").unwrap().agents, 10_000);
        let mut s = Scenario::preset("smoke").unwrap();
        let st = s.apply_flags(&args("--preset smoke --strategy naive --agents 7 --think uniform:10:20 --notes 2:2 --keep-store --no-crypto")).unwrap();
        assert_eq!(st, vec![StrategyKind::Naive]);
        assert_eq!((s.agents, s.notes, s.keep_store, s.crypto), (7, (2, 2), true, false));
        assert_eq!(s.think, Dist::Uniform(10.0, 20.0));
        assert!(Scenario::preset("s9").is_err());
        assert!(Scenario::preset("smoke").unwrap().apply_flags(&args("--fail-rate 2")).is_err());
        assert!(Scenario::preset("smoke").unwrap().apply_flags(&args("--lease-s 1")).is_err());
        assert!(Scenario::preset("smoke").unwrap().apply_flags(&args("--bogus 1")).is_err());
        assert_eq!(Scenario::preset("smoke").unwrap().apply_flags(&[]).unwrap(), vec![StrategyKind::ClaimNext, StrategyKind::Naive]);
    }
}

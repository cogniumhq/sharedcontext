//! sharedcontext-scale — the load harness: N simulated agents, a producer, a steward and the system
//! key (sweeper + evidence close) against ONE in-process fjall store (one service per tenant), with
//! two claim strategies: naive (read the ready list, claim, retry on conflict) and an atomic
//! `claim_next`. See README.md.
//!
//! - [`config`]: scenarios (presets smoke · s1 · s1short · s2 · s3) and flags
//! - [`actors`]: deterministic keys, the registry, the signed events each actor writes
//! - [`index`]: the ready index (read model for `next()`) and the log tailer that keeps it
//! - [`strategy`]: `ClaimStrategy`, `Naive`, `AtomicClaimer` and the in-crate `Coordinator`
//! - [`ctx`]: shared run state, the timed append path, the client-side double-claim check
//! - [`run`]: one run end to end — actors, measurement, reopen, check, the JSON report
//! - [`metrics`]: HDR histograms, counters, peak RSS, store size
//! - [`rng`]: SplitMix64 and the think-time distributions

pub mod actors;
pub mod config;
pub mod ctx;
pub mod index;
pub mod metrics;
pub mod rng;
pub mod run;
pub mod strategy;

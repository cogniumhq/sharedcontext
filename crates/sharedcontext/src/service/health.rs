//! Health and readiness.
//!
//! - `/healthz`: `200 {"status":"up"}` while the process serves HTTP; touches nothing else.
//! - `/readyz`: `200` only when the store is open and not poisoned, the writer answers a head read,
//!   the sweeper's last pass succeeded within 2 × `sweep_s`, the in-process part (when enabled;
//!   reported under its section's name) finished a tick without a failure within 3 × `tick_ms`, and
//!   no enabled adapter's last pass failed; else `503`, with a short reason per component. An
//!   adapter's parked nodes are listed under `degraded` and do not fail readiness. Neither does the
//!   directory loop: its drift or its failure is listed under `degraded.directory`, since a
//!   directory outage must not stop the work log. Nor does the shipper: when its last good ship is
//!   older than 3 × `ship.interval_s` it is listed under `degraded.shipper` with its lag in events,
//!   since acks are local and a 503 on the only replica would stop all work.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use crate::mcp::Clock;
use crate::store::FjallStore;

/// The readiness inputs every part of the service reports into.
pub struct Health {
    clock: Clock,
    store: OnceLock<Arc<FjallStore>>,
    sweep_s: u64,
    s: Mutex<State>,
    /// the config's `tenant`, a label on every metric
    tenant: OnceLock<String>,
}

/// What the store's open reported (`OpenReport`), for `/metrics`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenStats {
    pub open_s: f64,
    pub replayed: u64,
    pub rebuilt: bool,
}

/// Counters behind `/metrics` that are not readiness, since the process started.
#[derive(Clone, Debug, Default)]
pub struct Counters {
    pub open: Option<OpenStats>,
    /// claims the sweeper expired
    pub sweep_expired: u64,
    pub sweep_failures: u64,
    /// ticks of the in-process part that failed
    pub part_tick_failures: u64,
    /// adapter → node failures (each failed attempt), and passes that failed outright
    pub adapter_failures: BTreeMap<String, u64>,
    /// adapter → nodes being retried after the last pass
    pub adapter_retrying: BTreeMap<String, u64>,
    pub directory_passes: u64,
    pub directory_failures: u64,
    /// consecutive passes whose drift summary did not change while the log and the directory
    /// disagreed (0 when in step)
    pub directory_drift_unchanged: u64,
    /// `Some` when `/mcp` auth is configured: refusals by reason
    pub auth_refused: Option<BTreeMap<String, u64>>,
    /// the GitHub webhook intake: deliveries dropped since start, by reason
    pub webhook_dropped: BTreeMap<String, u64>,
}

#[derive(Default)]
struct State {
    counters: Counters,
    /// last successful sweep (ms)
    sweep_ok_ms: Option<u64>,
    sweep_err: Option<String>,
    /// `Some((its section's name, tick_ms))` when the in-process part is enabled
    part_tick: Option<(&'static str, u64)>,
    /// the part's last tick that finished without a failure (ms)
    part_ok_ms: Option<u64>,
    part_err: Option<String>,
    /// adapter → last pass error (`None` = the last pass succeeded or none ran yet)
    adapters: BTreeMap<String, Option<String>>,
    /// adapter → parked nodes: degraded detail, not a 503
    parked: BTreeMap<String, Vec<String>>,
    /// `Some` when the directory loop is enabled: degraded detail, never a 503
    directory: Option<DirectoryHealth>,
    /// `Some` when the shipper runs: degraded detail, never a 503
    shipper: Option<ShipperHealth>,
    /// the store opened under `production` with `store.on_policy_mismatch: report`
    /// although its policy differs or is not recorded: degraded detail, never a 503
    store_policy: Option<Value>,
}

struct ShipperHealth {
    interval_s: u64,
    /// when the shipper started (its first ship is due one interval later)
    since_ms: u64,
    /// last ship that finished without a failure (ms), and the checkpoint it left
    last_ok_ms: Option<u64>,
    checkpoint: u64,
    err: Option<String>,
}

#[derive(Default)]
struct DirectoryHealth {
    /// last pass that read the directory and the store without failing (ms)
    last_ok_ms: Option<u64>,
    /// the last pass's drift summary when the log and the directory disagree, or it failed
    drift: Option<Value>,
}

impl Health {
    pub fn new(clock: Clock, sweep_s: u64) -> Arc<Health> {
        Arc::new(Health { clock, store: OnceLock::new(), sweep_s, s: Mutex::new(State::default()), tenant: OnceLock::new() })
    }
    pub fn set_tenant(&self, t: &str) {
        let _ = self.tenant.set(t.to_string());
    }
    pub fn tenant(&self) -> &str {
        self.tenant.get().map(String::as_str).unwrap_or("")
    }
    pub fn clock(&self) -> &Clock {
        &self.clock
    }
    /// The store, once its open finished.
    pub fn store(&self) -> Option<&Arc<FjallStore>> {
        self.store.get()
    }
    pub fn sweep_s(&self) -> u64 {
        self.sweep_s
    }
    pub fn store_open_report(&self, s: OpenStats) {
        self.s.lock().unwrap().counters.open = Some(s);
    }
    /// The sweeper's pass expired `n` claims.
    /// `/mcp` auth is configured: `mcp_auth_refused_total` is rendered from now on.
    pub fn auth_enabled(&self) {
        let mut s = self.s.lock().unwrap();
        s.counters.auth_refused.get_or_insert_with(BTreeMap::new);
    }
    /// One `/mcp` request refused by auth, by reason.
    pub fn auth_refused(&self, reason: &str) {
        let mut s = self.s.lock().unwrap();
        *s.counters.auth_refused.get_or_insert_with(BTreeMap::new).entry(reason.to_string()).or_default() += 1;
    }
    /// The GitHub webhook intake's dropped deliveries, by reason: degraded detail on `/readyz`,
    /// never a 503 (a delivery no lane takes is dropped and counted).
    pub fn webhook_dropped(&self, by_reason: &BTreeMap<String, u64>) {
        self.s.lock().unwrap().counters.webhook_dropped = by_reason.clone();
    }
    pub fn sweep_expired(&self, n: usize) {
        self.s.lock().unwrap().counters.sweep_expired += n as u64;
    }
    /// An adapter pass's node failures and its nodes still retrying.
    pub fn adapter_counts(&self, name: &str, failures: usize, retrying: usize) {
        let mut s = self.s.lock().unwrap();
        *s.counters.adapter_failures.entry(name.to_string()).or_insert(0) += failures as u64;
        s.counters.adapter_retrying.insert(name.to_string(), retrying as u64);
    }
    /// The counters, the times readiness reads, and the per-adapter parked counts: one read.
    pub fn counters(&self) -> (Counters, Ages) {
        let now = self.clock.now_ms();
        let s = self.s.lock().unwrap();
        let age = |t: Option<u64>| t.map(|t| now.saturating_sub(t) as f64 / 1000.0);
        let ages = Ages {
            sweep_s: age(s.sweep_ok_ms),
            part_tick_s: s.part_tick.map(|(name, _)| (name, age(s.part_ok_ms))),
            directory: s.directory.as_ref().map(|d| (age(d.last_ok_ms), d.drift.is_some())),
            parked: s.parked.iter().map(|(k, v)| (k.clone(), v.len() as u64)).collect(),
        };
        (s.counters.clone(), ages)
    }
    /// The store open finished (`OpenReport`): readiness can turn 200 from now on.
    pub fn store_opened(&self, store: Arc<FjallStore>) {
        let _ = self.store.set(store);
    }
    pub fn sweep_ok(&self) {
        let mut s = self.s.lock().unwrap();
        s.sweep_ok_ms = Some(self.clock.now_ms());
        s.sweep_err = None;
    }
    pub fn sweep_failed(&self, e: String) {
        let mut s = self.s.lock().unwrap();
        s.sweep_err = Some(e);
        s.counters.sweep_failures += 1;
    }
    /// The in-process part is enabled and ticks every `tick_ms`; `/readyz` and `/metrics` report
    /// it under `name`, its section's name ([`crate::service::part::Part::section`]).
    pub fn part_enabled(&self, name: &'static str, tick_ms: u64) {
        self.s.lock().unwrap().part_tick = Some((name, tick_ms));
    }
    pub fn part_ok(&self) {
        let mut s = self.s.lock().unwrap();
        s.part_ok_ms = Some(self.clock.now_ms());
        s.part_err = None;
    }
    pub fn part_failed(&self, e: String) {
        let mut s = self.s.lock().unwrap();
        s.part_err = Some(e);
        s.counters.part_tick_failures += 1;
    }
    pub fn adapter_enabled(&self, name: &str) {
        self.s.lock().unwrap().adapters.entry(name.to_string()).or_insert(None);
    }
    pub fn adapter_pass(&self, name: &str, err: Option<String>) {
        self.s.lock().unwrap().adapters.insert(name.to_string(), err);
    }
    /// A pass that failed outright (not one node): counted as an adapter failure.
    pub fn adapter_pass_failed(&self, name: &str) {
        *self.s.lock().unwrap().counters.adapter_failures.entry(name.to_string()).or_insert(0) += 1;
    }
    /// The adapter's parked nodes.
    pub fn adapter_parked(&self, name: &str, nodes: Vec<String>) {
        self.s.lock().unwrap().parked.insert(name.to_string(), nodes);
    }
    /// The store opened under the policy override: `state` is `differs` or
    /// `not_recorded`, `given` the digest of the policy in force.
    pub fn store_policy_override(&self, state: &str, given: &str) {
        self.s.lock().unwrap().store_policy = Some(json!({"policy": state, "given": given, "override": "report"}));
    }
    pub fn directory_enabled(&self) {
        self.s.lock().unwrap().directory.get_or_insert_with(DirectoryHealth::default);
    }
    /// A directory pass finished: `ok` when it read the directory and the store; `drift` is its
    /// summary when the log and the directory are not in step (`None` when they are).
    pub fn directory_pass(&self, ok: bool, drift: Option<Value>) {
        let now = self.clock.now_ms();
        let mut s = self.s.lock().unwrap();
        let st = &mut *s;
        st.counters.directory_passes += 1;
        if !ok {
            st.counters.directory_failures += 1;
        }
        let d = st.directory.get_or_insert_with(DirectoryHealth::default);
        st.counters.directory_drift_unchanged = match (&drift, &d.drift) {
            (None, _) => 0,
            (Some(new), Some(old)) if strip_times(new) == strip_times(old) => st.counters.directory_drift_unchanged + 1,
            (Some(_), _) => 1,
        };
        if ok {
            d.last_ok_ms = Some(now);
        }
        d.drift = drift;
    }

    /// The shipper started; `checkpoint` is the store's last shipped seq.
    pub fn shipper_enabled(&self, interval_s: u64, checkpoint: u64) {
        let now = self.clock.now_ms();
        self.s.lock().unwrap().shipper = Some(ShipperHealth { interval_s, since_ms: now, last_ok_ms: None, checkpoint, err: None });
    }
    /// A ship finished; `checkpoint` is the last shipped seq.
    pub fn ship_ok(&self, checkpoint: u64) {
        let now = self.clock.now_ms();
        if let Some(sh) = self.s.lock().unwrap().shipper.as_mut() {
            sh.last_ok_ms = Some(now);
            sh.checkpoint = checkpoint;
            sh.err = None;
        }
    }
    pub fn ship_failed(&self, e: String) {
        if let Some(sh) = self.s.lock().unwrap().shipper.as_mut() {
            sh.err = Some(e);
        }
    }

    /// `(ready, body)` for `/readyz`.
    pub fn readiness(&self) -> (bool, Value) {
        let now = self.clock.now_ms();
        let mut comps = Map::new();
        let mut ready = true;
        let mut put = |name: &str, r: Result<(), String>| {
            match r {
                Ok(()) => comps.insert(name.into(), json!("ok")),
                Err(e) => {
                    ready = false;
                    comps.insert(name.into(), json!(e))
                }
            };
        };
        let head = match self.store.get() {
            None => {
                put("store", Err("opening".into()));
                None
            }
            Some(st) if st.is_poisoned() => {
                put("store", Err("poisoned".into()));
                None
            }
            Some(st) => {
                // the writer answers: a head read through the keyspaces and the writer's own head
                let disk = st.keyspaces().head();
                let mem = st.head();
                if disk < mem {
                    put("store", Err(format!("head {disk} on disk behind {mem}")));
                } else {
                    put("store", Ok(()));
                }
                Some(mem)
            }
        };
        let s = self.s.lock().unwrap();
        let sweep_window = 2 * self.sweep_s.max(1) * 1000;
        put(
            "sweeper",
            match (&s.sweep_err, s.sweep_ok_ms) {
                (Some(e), _) => Err(format!("last pass failed: {e}")),
                (None, Some(t)) if now.saturating_sub(t) <= sweep_window => Ok(()),
                (None, Some(t)) => Err(format!("no pass for {} ms", now.saturating_sub(t))),
                (None, None) => Err("no pass yet".into()),
            },
        );
        if let Some((name, tick_ms)) = s.part_tick {
            let window = 3 * tick_ms.max(1);
            put(
                name,
                match s.part_ok_ms {
                    Some(t) if now.saturating_sub(t) <= window => Ok(()),
                    Some(t) => Err(format!("no good tick for {} ms: {}", now.saturating_sub(t), s.part_err.clone().unwrap_or_default())),
                    None => Err(s.part_err.clone().unwrap_or_else(|| "no tick yet".into())),
                },
            );
        }
        for (name, err) in &s.adapters {
            put(name, err.clone().map(|e| Err(format!("last pass failed: {e}"))).unwrap_or(Ok(())));
        }
        // parked nodes: degraded detail on a component that is otherwise ok
        let mut degraded = Map::new();
        for (name, nodes) in s.parked.iter().filter(|(_, n)| !n.is_empty()) {
            degraded.insert(name.clone(), json!({"parked": nodes}));
        }
        if !s.counters.webhook_dropped.is_empty() {
            degraded.insert("github_webhook".into(), json!({"dropped": s.counters.webhook_dropped}));
        }
        // the directory loop's drift or failure: degraded detail, never a 503
        if let Some(d) = s.directory.as_ref() {
            if let Some(drift) = &d.drift {
                let mut v = drift.clone();
                v["last_ok_ms"] = json!(d.last_ok_ms);
                degraded.insert("directory".into(), v);
            }
        }
        // the shipper: degraded when its last good ship is older than 3 × interval_s
        if let Some(sh) = s.shipper.as_ref() {
            let since = sh.last_ok_ms.unwrap_or(sh.since_ms);
            let stale = now.saturating_sub(since) > 3 * sh.interval_s.max(1) * 1000;
            if stale {
                let lag = head.map(|h| h.saturating_sub(sh.checkpoint));
                degraded.insert("shipper".into(), json!({"last_ok_ms": sh.last_ok_ms, "checkpoint": sh.checkpoint, "lag": lag, "error": sh.err}));
            }
            comps.insert("shipper".into(), json!(if stale { "degraded" } else { "ok" }));
        }
        if let Some(p) = &s.store_policy {
            degraded.insert("store".into(), p.clone());
        }
        let mut body = json!({"ready": ready, "head_seq": head, "components": comps});
        if !degraded.is_empty() {
            body["degraded"] = Value::Object(degraded);
        }
        (ready, body)
    }
}

/// Ages (seconds) behind `/metrics`; `None` when the thing never happened.
#[derive(Clone, Debug, Default)]
pub struct Ages {
    pub sweep_s: Option<f64>,
    /// `Some((the part's section name, its last good tick's age))` when the in-process part is enabled
    pub part_tick_s: Option<(&'static str, Option<f64>)>,
    /// `Some((last ok pass age, drift))` when the directory loop is enabled
    pub directory: Option<(Option<f64>, bool)>,
    pub parked: BTreeMap<String, u64>,
}

/// A drift summary without the fields that change on every pass, for "unchanged".
fn strip_times(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        o.retain(|k, _| !k.ends_with("_ms") && !k.ends_with("_at"));
    }
    v
}

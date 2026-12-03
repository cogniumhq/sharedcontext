//! HDR histograms, counters and the per-run report pieces.

use hdrhistogram::Histogram;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// A histogram behind a mutex. Values are recorded in `unit`s (µs or ms); range 1 unit … 1 hour.
/// A second histogram holds the values since the last [`Hist::take_window`] (the progress line's
/// per-interval p99 / max / over-1-s count: tail stalls located in time).
pub struct Hist {
    h: Mutex<Histogram<u64>>,
    w: Mutex<Histogram<u64>>,
    unit: &'static str,
}

/// One progress interval of a [`Hist`], in milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Window {
    pub count: u64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub over_1s: u64,
}

impl Hist {
    fn with(max: u64, unit: &'static str) -> Hist {
        let new = || Mutex::new(Histogram::new_with_bounds(1, max, 3).expect("bounds"));
        Hist { h: new(), w: new(), unit }
    }
    pub fn us() -> Hist {
        Hist::with(3_600_000_000, "us")
    }
    pub fn ms() -> Hist {
        Hist::with(3_600_000, "ms")
    }
    pub fn record(&self, v: u64) {
        self.h.lock().unwrap().saturating_record(v.max(1));
        self.w.lock().unwrap().saturating_record(v.max(1));
    }
    /// The values recorded since the previous call (count, p99, max, over 1 s), then reset.
    pub fn take_window(&self) -> Window {
        let mut w = self.w.lock().unwrap();
        let ms = if self.unit == "us" { 1000.0 } else { 1.0 };
        let out = if w.is_empty() {
            Window::default()
        } else {
            Window { count: w.len(), p99_ms: w.value_at_quantile(0.99) as f64 / ms, max_ms: w.max() as f64 / ms, over_1s: w.count_between((1000.0 * ms) as u64 + 1, u64::MAX) }
        };
        w.reset();
        out
    }
    pub fn record_dur(&self, d: Duration) {
        let v = if self.unit == "us" { d.as_micros() as u64 } else { d.as_millis() as u64 };
        self.record(v);
    }
    pub fn count(&self) -> u64 {
        self.h.lock().unwrap().len()
    }
    /// The quantile in milliseconds (for pass bars and summaries).
    pub fn quantile_ms(&self, q: f64) -> f64 {
        let h = self.h.lock().unwrap();
        if h.is_empty() {
            return 0.0;
        }
        let v = h.value_at_quantile(q) as f64;
        if self.unit == "us" {
            v / 1000.0
        } else {
            v
        }
    }
    /// `{unit, count, mean, p50, p90, p99, p999, max, over_50ms, over_250ms, over_1s}`.
    pub fn json(&self) -> Value {
        let h = self.h.lock().unwrap();
        let ms = if self.unit == "us" { 1000 } else { 1 };
        let over = |t_ms: u64| if h.is_empty() { 0 } else { h.count_between(t_ms * ms + 1, u64::MAX) };
        if h.is_empty() {
            return json!({"unit": self.unit, "count": 0});
        }
        json!({
            "unit": self.unit,
            "count": h.len(),
            "mean": (h.mean() * 10.0).round() / 10.0,
            "p50": h.value_at_quantile(0.50),
            "p90": h.value_at_quantile(0.90),
            "p99": h.value_at_quantile(0.99),
            "p999": h.value_at_quantile(0.999),
            "max": h.max(),
            "over_50ms": over(50),
            "over_250ms": over(250),
            "over_1s": over(1000),
        })
    }
}

#[derive(Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Everything the agents, producer, sweeper and tailer report into.
pub struct Metrics {
    /// claim request → claim acked (includes the ready read and every retry), successful claims only
    pub claim_us: Hist,
    /// every append / append_batch call: request → ack (rejects included)
    pub append_us: Hist,
    /// log-derived: `node.created` receipt → first `claim.taken` receipt, for nodes created unblocked
    pub ttfc_ms: Hist,
    /// log-derived: `lease_until` → `claim.expired` receipt
    pub sweeper_lag_ms: Hist,
    /// the read model's staleness: receipt time → tailer applied it to the ready index
    pub index_lag_ms: Hist,
    pub claims_ok: Counter,
    pub claim_attempts: Counter,
    /// claim rejects on the node (`already_claimed`, `not_claimable`, …): the contention
    pub claim_conflicts: Counter,
    /// polls that saw work but ended without a claim
    pub claim_gave_up: Counter,
    /// polls that found nothing to claim
    pub empty_polls: Counter,
    pub tasks_ok: Counter,
    pub tasks_failed: Counter,
    pub crashes: Counter,
    pub renewals: Counter,
    /// renewals refused because the claim was gone (`lease_lapsed`, `no_live_claim`, …)
    pub claims_lost: Counter,
    pub notes: Counter,
    /// evidence batches whose reaction did not close the node
    pub close_missing: Counter,
    pub nodes_created: Counter,
    pub sweeps: Counter,
    pub swept: Counter,
    /// acked appends answered as an idempotent resend (never expected here)
    pub duplicates: Counter,
    /// a claim acked to one agent while another agent's own lease on the node was still live
    pub double_claims_client: Counter,
    rejects: Mutex<BTreeMap<String, u64>>,
    /// every acked new event: (seq, first 64 bits of its id) — the acked-loss check after reopen
    acked: Mutex<Vec<(u64, u64)>>,
}

impl Metrics {
    pub fn new() -> Metrics {
        Metrics {
            claim_us: Hist::us(),
            append_us: Hist::us(),
            ttfc_ms: Hist::ms(),
            sweeper_lag_ms: Hist::ms(),
            index_lag_ms: Hist::ms(),
            claims_ok: Counter::default(),
            claim_attempts: Counter::default(),
            claim_conflicts: Counter::default(),
            claim_gave_up: Counter::default(),
            empty_polls: Counter::default(),
            tasks_ok: Counter::default(),
            tasks_failed: Counter::default(),
            crashes: Counter::default(),
            renewals: Counter::default(),
            claims_lost: Counter::default(),
            notes: Counter::default(),
            close_missing: Counter::default(),
            nodes_created: Counter::default(),
            sweeps: Counter::default(),
            swept: Counter::default(),
            duplicates: Counter::default(),
            double_claims_client: Counter::default(),
            rejects: Mutex::new(BTreeMap::new()),
            acked: Mutex::new(Vec::new()),
        }
    }
    /// Count a reject under `<what>:<reason>`.
    pub fn reject(&self, what: &str, reason: &str) {
        *self.rejects.lock().unwrap().entry(format!("{what}:{reason}")).or_insert(0) += 1;
    }
    pub fn rejects(&self) -> BTreeMap<String, u64> {
        self.rejects.lock().unwrap().clone()
    }
    pub fn acked(&self, seq: u64, id: &str) {
        self.acked.lock().unwrap().push((seq, id_prefix(id)));
    }
    pub fn take_acked(&self) -> Vec<(u64, u64)> {
        std::mem::take(&mut *self.acked.lock().unwrap())
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

/// First 64 bits of a hex event id.
pub fn id_prefix(id: &str) -> u64 {
    u64::from_str_radix(id.get(..16).unwrap_or("0"), 16).unwrap_or(0)
}

/// Peak resident set (VmHWM) of this process, MiB.
pub fn peak_rss_mib() -> u64 {
    proc_status_kb("VmHWM:") / 1024
}

pub fn rss_mib() -> u64 {
    proc_status_kb("VmRSS:") / 1024
}

fn proc_status_kb(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| t.lines().find(|l| l.starts_with(key)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()))
        .unwrap_or(0)
}

/// Reset VmHWM to the current RSS (Linux `clear_refs` 5), so each run in one process reports its
/// own peak. Returns false where the kernel refuses it (the peak is then the process's).
pub fn reset_peak_rss() -> bool {
    std::fs::write("/proc/self/clear_refs", "5").is_ok()
}

/// Size of the files under `dir`: (apparent bytes, allocated bytes). fjall preallocates its
/// journal, so the apparent size of a small store is mostly journal; the allocated size is what
/// the disk holds.
pub fn dir_bytes(dir: &std::path::Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let (mut apparent, mut allocated) = (0, 0);
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => {
                    let (a, b) = dir_bytes(&e.path());
                    apparent += a;
                    allocated += b;
                }
                Ok(m) => {
                    apparent += m.len();
                    allocated += m.blocks() * 512;
                }
                Err(_) => {}
            }
        }
    }
    (apparent, allocated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_json_and_thresholds() {
        let h = Hist::us();
        for v in [100, 200, 60_000, 300_000, 2_000_000] {
            h.record(v);
        }
        let j = h.json();
        assert_eq!(j["count"], 5);
        assert_eq!(j["over_50ms"], 3);
        assert_eq!(j["over_250ms"], 2);
        assert_eq!(j["over_1s"], 1);
        // the window holds what came since the last take, the cumulative histogram everything
        let w = h.take_window();
        assert_eq!((w.count, w.over_1s), (j["count"].as_u64().unwrap(), 1));
        assert!(w.max_ms >= 1000.0);
        assert_eq!(h.take_window(), Window::default(), "reset");
        h.record(2_000);
        assert_eq!(h.take_window().count, 1);
        assert_eq!(h.json()["count"].as_u64().unwrap(), j["count"].as_u64().unwrap() + 1);
        assert!(h.quantile_ms(1.0) >= 1999.0);
        assert_eq!(Hist::ms().json()["count"], 0);
        assert_eq!(id_prefix("00000000000000ffabc"), 255);
    }
}

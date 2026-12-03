//! In-process counters a service exports: the latency of appends and of claims as the
//! caller sees them (queue, validation, fsync), and the rejects by reason, since the store opened.
//! Lock-free on the hot path except the reject map (a reject is the slow path already). Nothing
//! here is persisted; a restart starts from zero, as Prometheus counters expect.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Upper bounds (seconds) of the latency buckets: 1 ms to 5 s, the range the scale runs measured
/// (claim p99 16.5 ms on a local disk; stalls over 1 s past ~1 GiB).
pub const LATENCY_BUCKETS_S: [f64; 12] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

/// A fixed-bucket latency histogram (Prometheus semantics: cumulative on read).
#[derive(Default)]
pub struct Histogram {
    /// per-bucket counts (not cumulative); the last slot is `+Inf`
    buckets: [AtomicU64; LATENCY_BUCKETS_S.len() + 1],
    count: AtomicU64,
    sum_us: AtomicU64,
}

/// A read of a [`Histogram`].
#[derive(Clone, Debug, PartialEq)]
pub struct HistogramSnapshot {
    /// `(upper bound in seconds, cumulative count)`, then `(+Inf, count)`
    pub buckets: Vec<(f64, u64)>,
    pub count: u64,
    pub sum_s: f64,
}

impl Histogram {
    pub fn observe(&self, d: Duration) {
        let s = d.as_secs_f64();
        let i = LATENCY_BUCKETS_S
            .iter()
            .position(|b| s <= *b)
            .unwrap_or(LATENCY_BUCKETS_S.len());
        self.buckets[i].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(
            d.as_micros().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }

    pub fn snapshot(&self) -> HistogramSnapshot {
        let mut acc = 0;
        let mut buckets = Vec::with_capacity(LATENCY_BUCKETS_S.len() + 1);
        for (i, b) in LATENCY_BUCKETS_S.iter().enumerate() {
            acc += self.buckets[i].load(Ordering::Relaxed);
            buckets.push((*b, acc));
        }
        acc += self.buckets[LATENCY_BUCKETS_S.len()].load(Ordering::Relaxed);
        buckets.push((f64::INFINITY, acc));
        HistogramSnapshot {
            buckets,
            count: acc,
            sum_s: self.sum_us.load(Ordering::Relaxed) as f64 / 1e6,
        }
    }
}

/// The store's counters since it opened.
#[derive(Default)]
pub struct StoreMetrics {
    /// one observation per `append` or `append_batch` call
    pub append: Histogram,
    /// one observation per `claim_next` call, and per `append` / `append_batch` call carrying a
    /// `claim.taken`
    pub claim: Histogram,
    rejects: Mutex<BTreeMap<String, u64>>,
    /// writer batches committed with the configured durability (`StoreConfig::durability`)
    commits_durable: AtomicU64,
    /// writer batches that staged nothing but rejects (and resend answers), committed with
    /// `PersistMode::Buffer` instead of a stricter configured durability: no fsync, synced by
    /// the next durable commit
    commits_buffered: AtomicU64,
}

impl StoreMetrics {
    pub fn reject(&self, reason: &str) {
        *self
            .rejects
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(reason.to_string())
            .or_insert(0) += 1;
    }
    /// Rejects by reason name (`RejectReason::name`) since the store opened.
    pub fn rejects(&self) -> BTreeMap<String, u64> {
        self.rejects
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    /// Count one committed writer batch; `buffered` when it was committed without an fsync.
    pub(crate) fn commit(&self, buffered: bool) {
        let c = if buffered { &self.commits_buffered } else { &self.commits_durable };
        c.fetch_add(1, Ordering::Relaxed);
    }
    /// `(durable, buffered)` writer batch commits since the store opened.
    pub fn commits(&self) -> (u64, u64) {
        (self.commits_durable.load(Ordering::Relaxed), self.commits_buffered.load(Ordering::Relaxed))
    }
}

/// The storage engine's state, as the progress line of the scale harness (`sharedcontext-scale`)
/// reads it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineStats {
    pub journal_count: u64,
    pub journal_bytes: u64,
    /// sealed memtables of `events` and `node_state` waiting for a flush
    pub sealed_memtables: u64,
    pub active_compactions: u64,
    pub outstanding_flushes: u64,
}

/// Whether a signed event (NIP-01 JSON) is a `claim.taken`: its `w` tag, read without parsing the
/// content. A raw that does not parse is not a claim (the log rejects it anyway).
pub fn is_claim(raw: &str) -> bool {
    #[derive(serde::Deserialize)]
    struct Tags {
        #[serde(default)]
        tags: Vec<Vec<String>>,
    }
    if !raw.contains("claim.taken") {
        return false;
    }
    serde_json::from_str::<Tags>(raw)
        .map(|t| {
            t.tags.iter().any(|x| {
                x.first().map(String::as_str) == Some("w")
                    && x.get(1).map(String::as_str) == Some("claim.taken")
            })
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_cumulative() {
        let h = Histogram::default();
        for ms in [0, 1, 3, 40, 40, 7_000] {
            h.observe(Duration::from_millis(ms));
        }
        let s = h.snapshot();
        assert_eq!(s.count, 6);
        assert_eq!(s.buckets[0], (0.001, 2));
        assert_eq!(s.buckets[2], (0.005, 3));
        assert_eq!(s.buckets[5], (0.05, 5));
        assert_eq!(s.buckets.last().unwrap().1, 6);
        assert!(s.buckets.last().unwrap().0.is_infinite());
        assert!((s.sum_s - 7.084).abs() < 1e-9, "{}", s.sum_s);
    }

    #[test]
    fn a_claim_is_read_from_its_type_tag() {
        assert!(is_claim(
            r#"{"kind":7411,"tags":[["w","claim.taken"],["n","N1"]],"content":"{}"}"#
        ));
        assert!(!is_claim(
            r#"{"kind":7411,"tags":[["w","note.added"]],"content":"claim.taken"}"#
        ));
        assert!(!is_claim("not json claim.taken"));
    }
}

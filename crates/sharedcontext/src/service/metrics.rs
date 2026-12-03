//! `GET /metrics`: the Prometheus text format (version 0.0.4), for a scraper that dials
//! the pod. Every series carries `tenant` (the config's), which alerts route by. Product data
//! stays out: counters, ages, sizes and reject reasons only, no ids and no ticket content.
//!
//! The series (all prefixed `sharedcontext_`):
//! - `head_seq`, `ready`, `component_ready{component}` (the `/readyz` components), `store_poisoned`;
//! - `append_duration_seconds`, `claim_duration_seconds` (histograms, as the caller sees an
//!   append or a claim: queue, validation and fsync), `rejects_total{reason}`;
//! - `sweeper_last_pass_age_seconds`, `sweeper_expired_total`, `sweeper_failures_total`;
//! - `adapter_failures_total{adapter}`, `adapter_retrying{adapter}`, `adapter_parked{adapter}`;
//! - `directory_drift`, `directory_last_pass_age_seconds`, `directory_drift_unchanged_passes`,
//!   `directory_failures_total`;
//! - `store_open_seconds`, `store_open_replayed_events`, `store_open_rebuilt`;
//! - `fjall_journal_count`, `fjall_journal_bytes`, `fjall_sealed_memtables`,
//!   `fjall_active_compactions`, `fjall_outstanding_flushes` (the storage engine's state);
//! - with an in-process part, named by its section (`<section>_…`):
//!   `<section>_last_tick_age_seconds`, `<section>_tick_failures_total`;
//! - with `/mcp` auth: `mcp_auth_refused_total{reason}` (the reasons are `auth::Refusal::reason`).
//!
//! The shipper's lag and the policy override are not exported yet.

use crate::service::health::Health;
use crate::store::metrics::HistogramSnapshot;
use std::fmt::Write;

/// The content type of the text format.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// A label value, escaped (`\`, `"`, newline).
fn esc(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

struct Out {
    text: String,
    tenant: String,
}

impl Out {
    fn head(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.text, "# HELP sharedcontext_{name} {help}");
        let _ = writeln!(self.text, "# TYPE sharedcontext_{name} {kind}");
    }
    fn sample(&mut self, name: &str, labels: &[(&str, &str)], v: f64) {
        let mut l = format!("tenant=\"{}\"", esc(&self.tenant));
        for (k, x) in labels {
            let _ = write!(l, ",{k}=\"{}\"", esc(x));
        }
        let _ = writeln!(self.text, "sharedcontext_{name}{{{l}}} {}", num(v));
    }
    fn gauge(&mut self, name: &str, help: &str, v: f64) {
        self.head(name, "gauge", help);
        self.sample(name, &[], v);
    }
    fn counter(&mut self, name: &str, help: &str, v: f64) {
        self.head(name, "counter", help);
        self.sample(name, &[], v);
    }
    fn histogram(&mut self, name: &str, help: &str, h: &HistogramSnapshot) {
        self.head(name, "histogram", help);
        for (le, n) in &h.buckets {
            let le = if le.is_infinite() {
                "+Inf".to_string()
            } else {
                num(*le)
            };
            self.sample(&format!("{name}_bucket"), &[("le", &le)], *n as f64);
        }
        self.sample(&format!("{name}_sum"), &[], h.sum_s);
        self.sample(&format!("{name}_count"), &[], h.count as f64);
    }
}

fn num(v: f64) -> String {
    if v.is_nan() {
        "NaN".into()
    } else if v == v.trunc() && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

/// The `/metrics` body.
pub fn render(health: &Health) -> String {
    let mut o = Out {
        text: String::new(),
        tenant: health.tenant().to_string(),
    };
    let (ready, body) = health.readiness();
    let (c, ages) = health.counters();

    o.gauge(
        "ready",
        "1 when /readyz is 200",
        if ready { 1.0 } else { 0.0 },
    );
    o.head(
        "component_ready",
        "gauge",
        "1 when the /readyz component is ok",
    );
    if let Some(comps) = body["components"].as_object() {
        for (name, v) in comps {
            o.sample(
                "component_ready",
                &[("component", name)],
                if v == "ok" { 1.0 } else { 0.0 },
            );
        }
    }

    if let Some(store) = health.store() {
        o.gauge(
            "head_seq",
            "the log's head sequence number",
            store.head() as f64,
        );
        o.gauge(
            "store_poisoned",
            "1 when a commit failed and the store refuses writes until restored",
            if store.is_poisoned() { 1.0 } else { 0.0 },
        );
        let m = store.metrics();
        o.histogram(
            "append_duration_seconds",
            "append and append-batch latency as the caller sees it (queue, validation, fsync)",
            &m.append.snapshot(),
        );
        o.histogram(
            "claim_duration_seconds",
            "claim latency (claim_next, and appends carrying a claim.taken)",
            &m.claim.snapshot(),
        );
        o.head(
            "rejects_total",
            "counter",
            "events the log refused, by reason, since the process started",
        );
        for (reason, n) in m.rejects() {
            o.sample("rejects_total", &[("reason", &reason)], n as f64);
        }
        let e = store.engine_stats();
        o.gauge(
            "fjall_journal_count",
            "the storage engine's journal files",
            e.journal_count as f64,
        );
        o.gauge(
            "fjall_journal_bytes",
            "the storage engine's journal size on disk",
            e.journal_bytes as f64,
        );
        o.gauge(
            "fjall_sealed_memtables",
            "sealed memtables waiting for a flush (events and node_state)",
            e.sealed_memtables as f64,
        );
        o.gauge(
            "fjall_active_compactions",
            "compactions running",
            e.active_compactions as f64,
        );
        o.gauge(
            "fjall_outstanding_flushes",
            "flushes queued",
            e.outstanding_flushes as f64,
        );
    }
    if let Some(open) = c.open {
        o.gauge(
            "store_open_seconds",
            "how long the store's open took at start",
            open.open_s,
        );
        o.gauge(
            "store_open_replayed_events",
            "events folded at the open (0 when the derived state was current)",
            open.replayed as f64,
        );
        o.gauge(
            "store_open_rebuilt",
            "1 when the open rebuilt the derived state",
            if open.rebuilt { 1.0 } else { 0.0 },
        );
    }

    if let Some(age) = ages.sweep_s {
        o.gauge(
            "sweeper_last_pass_age_seconds",
            "seconds since the sweeper's last good pass",
            age,
        );
    }
    o.counter(
        "sweeper_expired_total",
        "claims the sweeper expired",
        c.sweep_expired as f64,
    );
    o.counter(
        "sweeper_failures_total",
        "sweeper passes that failed",
        c.sweep_failures as f64,
    );

    if !c.adapter_failures.is_empty() || !ages.parked.is_empty() {
        o.head(
            "adapter_failures_total",
            "counter",
            "failed node projections and failed passes, per adapter",
        );
        for (a, n) in &c.adapter_failures {
            o.sample("adapter_failures_total", &[("adapter", a)], *n as f64);
        }
        o.head(
            "adapter_retrying",
            "gauge",
            "nodes being retried after the adapter's last pass",
        );
        for (a, n) in &c.adapter_retrying {
            o.sample("adapter_retrying", &[("adapter", a)], *n as f64);
        }
        o.head("adapter_parked", "gauge", "nodes the adapter parked");
        for (a, n) in &ages.parked {
            o.sample("adapter_parked", &[("adapter", a)], *n as f64);
        }
    }

    if let Some((last_ok, drift)) = ages.directory {
        o.gauge(
            "directory_drift",
            "1 when the log and the directory disagree, or the last pass failed",
            if drift { 1.0 } else { 0.0 },
        );
        if let Some(a) = last_ok {
            o.gauge(
                "directory_last_pass_age_seconds",
                "seconds since the directory loop's last good pass",
                a,
            );
        }
        o.gauge(
            "directory_drift_unchanged_passes",
            "consecutive passes with the same drift",
            c.directory_drift_unchanged as f64,
        );
        o.counter(
            "directory_failures_total",
            "directory passes that failed",
            c.directory_failures as f64,
        );
    }

    if let Some((name, age)) = ages.part_tick_s {
        if let Some(a) = age {
            o.gauge(
                &format!("{name}_last_tick_age_seconds"),
                &format!("seconds since the {name}'s last tick without a failure"),
                a,
            );
        }
        o.counter(
            &format!("{name}_tick_failures_total"),
            &format!("{name} ticks that failed"),
            c.part_tick_failures as f64,
        );
    }
    if let Some(refused) = &c.auth_refused {
        o.head(
            "mcp_auth_refused_total",
            "counter",
            "/mcp requests auth refused (401 or 403), by reason, since the process started",
        );
        for (reason, n) in refused {
            o.sample("mcp_auth_refused_total", &[("reason", reason)], *n as f64);
        }
    }
    o.text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::Clock;

    #[test]
    fn the_text_format_before_the_store_opens() {
        let h = Health::new(Clock::manual(1_000_000), 60);
        h.set_tenant("tenant \"a\"");
        h.sweep_expired(3);
        h.adapter_counts("jira", 2, 1);
        let t = render(&h);
        assert!(t.contains("# TYPE sharedcontext_ready gauge\nsharedcontext_ready{tenant=\"tenant \\\"a\\\"\"} 0\n"), "{t}");
        assert!(
            t.contains(
                "sharedcontext_component_ready{tenant=\"tenant \\\"a\\\"\",component=\"store\"} 0"
            ),
            "{t}"
        );
        assert!(
            t.contains("sharedcontext_sweeper_expired_total{tenant=\"tenant \\\"a\\\"\"} 3"),
            "{t}"
        );
        assert!(t.contains("sharedcontext_adapter_failures_total{tenant=\"tenant \\\"a\\\"\",adapter=\"jira\"} 2"), "{t}");
        assert!(!t.contains("head_seq"), "no store yet: {t}");
        // every sample line is `name{labels} value`
        for l in t.lines().filter(|l| !l.starts_with('#')) {
            let (series, v) = l.rsplit_once(' ').unwrap();
            assert!(
                series.starts_with("sharedcontext_") && series.ends_with('}'),
                "{l}"
            );
            assert!(v.parse::<f64>().is_ok(), "{l}");
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(
            (num(3.0), num(0.25), num(f64::NAN)),
            ("3".to_string(), "0.25".to_string(), "NaN".to_string())
        );
    }
}

/// The example alerts (`deploy/vmrule.example.yaml`) name only series this module renders.
#[cfg(test)]
mod vmrule {
    const RULES: &str = include_str!("../../deploy/vmrule.example.yaml");
    const SOURCE: &str = include_str!("metrics.rs");

    #[test]
    fn the_example_alerts_use_rendered_series() {
        let mut names = vec![];
        for line in RULES.lines().filter(|l| !l.trim_start().starts_with('#')) {
            let mut rest = line;
            while let Some(i) = rest.find("sharedcontext_") {
                let tail = &rest[i + "sharedcontext_".len()..];
                let end = tail
                    .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
                    .unwrap_or(tail.len());
                let name = tail[..end].trim_end_matches("_bucket").to_string();
                if !name.is_empty() {
                    names.push(name);
                }
                rest = &tail[end..];
            }
        }
        assert!(names.len() >= 7, "{names:?}");
        for n in names {
            assert!(
                SOURCE.contains(&format!("\"{n}\"")),
                "the rules use sharedcontext_{n}, which /metrics does not render"
            );
        }
    }
}

//! JSON log lines: one JSON object per line on stderr, for the cluster's log collector.
//!
//! Each line has `ts_ms` (wall clock, ms since the epoch), `level` (`info`, `warn`, `error`),
//! `event` (a fixed name: `start`, `store_open`, `start_refused`, `sweep`, `adapter_pass`,
//! `directory_drift`, `shutdown`, …; an in-process part logs its own), `service` and, once the
//! config is read, `tenant`; then the event's own fields. A line never carries a secret, a token
//! or a key, and no ticket content beyond ids: callers pass counts, ids, digests and error names.
//! Stdout keeps its one line for tools (`listening <addr>`).

use serde_json::{json, Map, Value};
use std::sync::OnceLock;

static TENANT: OnceLock<String> = OnceLock::new();

/// Name the tenant on every later line (first call wins).
pub fn set_tenant(t: &str) {
    let _ = TENANT.set(t.to_string());
}

/// The line for an event (without the trailing newline). `fields` must be an object (anything
/// else is put under `detail`).
pub fn line(level: &str, event: &str, fields: Value) -> String {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut m = Map::new();
    m.insert("ts_ms".into(), json!(ts_ms));
    m.insert("level".into(), json!(level));
    m.insert("event".into(), json!(event));
    m.insert("service".into(), json!("sharedcontext-service"));
    if let Some(t) = TENANT.get() {
        m.insert("tenant".into(), json!(t));
    }
    match fields {
        Value::Object(f) => {
            for (k, v) in f {
                m.entry(k).or_insert(v);
            }
        }
        Value::Null => {}
        other => {
            m.insert("detail".into(), other);
        }
    }
    Value::Object(m).to_string()
}

pub fn info(event: &str, fields: Value) {
    eprintln!("{}", line("info", event, fields));
}

pub fn warn(event: &str, fields: Value) {
    eprintln!("{}", line("warn", event, fields));
}

pub fn error(event: &str, fields: Value) {
    eprintln!("{}", line("error", event, fields));
}

/// The most characters [`cause`] keeps.
pub const CAUSE_MAX: usize = 300;

/// The cause of a failure, for a log line (never a secret, and no ticket content beyond ids). A
/// GitHub answer (`github returned <status> on <call>: <body>`) keeps its status and call and, of a
/// JSON body, GitHub's own `message`; anything else keeps its first line. At most [`CAUSE_MAX`]
/// characters, cut at a character boundary.
pub fn cause(err: &str) -> String {
    let mut out = err.lines().next().unwrap_or("").trim().to_string();
    if let Some(at) = err.find("github returned ") {
        if let Some(sep) = err[at..].find(": ") {
            let (head, body) = (&err[at..at + sep], &err[at + sep + 2..]);
            let message = serde_json::from_str::<Value>(body.trim()).ok().and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string));
            if let Some(m) = message {
                out = format!("{}{head}: {m}", &err[..at]);
            }
        }
    }
    match out.char_indices().nth(CAUSE_MAX) {
        Some((i, _)) => format!("{}…", &out[..i]),
        None => out,
    }
}

/// The most characters [`header_value`] keeps.
pub const HEADER_VALUE_MAX: usize = 64;

/// A request header's value for a log line: control characters replaced by `?`, at most
/// [`HEADER_VALUE_MAX`] characters (cut with `…`). A header is the caller's to choose: GitHub's
/// HMAC covers a webhook's body, never its headers, so `X-GitHub-Event` and `X-GitHub-Delivery`
/// are bounded on every line, signed delivery or not (GitHub's are an event name and a GUID).
pub fn header_value(v: &str) -> String {
    let clean: String = v.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
    match clean.char_indices().nth(HEADER_VALUE_MAX) {
        Some((i, _)) => format!("{}…", &clean[..i]),
        None => clean,
    }
}

/// The variant name of an error enum (`PartNotInBuild`, `KeyFileMissing`, …) from its `Debug`
/// form: the refusal by name, for log lines and alerts.
pub fn error_name(e: &dyn std::fmt::Debug) -> String {
    let d = format!("{e:?}");
    let end = d
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(d.len());
    d[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    #[allow(dead_code)]
    enum E {
        Unit,
        Tuple(String),
        Named { a: u32 },
    }

    #[test]
    fn a_line_is_one_json_object() {
        let l = line(
            "info",
            "store_open",
            json!({"head": 3, "event": "not overwritten"}),
        );
        assert!(!l.contains('\n'));
        let v: Value = serde_json::from_str(&l).unwrap();
        assert_eq!(
            (v["level"].as_str(), v["event"].as_str(), v["head"].as_u64()),
            (Some("info"), Some("store_open"), Some(3))
        );
        assert!(v["ts_ms"].as_u64().unwrap() > 1_700_000_000_000);
        let v: Value = serde_json::from_str(&line("warn", "x", json!("text"))).unwrap();
        assert_eq!(v["detail"].as_str(), Some("text"));
    }

    /// Seen on a deployment: a parked change node's cause was GitHub's 403 on the PR comment; the
    /// line keeps the status, the call and GitHub's message, not the documentation link or more.
    #[test]
    fn a_cause_keeps_githubs_status_call_and_message() {
        let e = r#"github returned 403 on POST /repos/o/r/issues/7/comments: {"message":"Resource not accessible by integration","documentation_url":"https://docs.github.com/rest/issues/comments#create-an-issue-comment","status":"403"}"#;
        assert_eq!(cause(e), "github returned 403 on POST /repos/o/r/issues/7/comments: Resource not accessible by integration");
        // a body that is not JSON (or empty) is kept as is
        assert_eq!(cause("github returned 404 on GET /repos/o/r/pulls/7: "), "github returned 404 on GET /repos/o/r/pulls/7:");
        // a prefix before the GitHub part stays
        assert_eq!(cause(r#"reconcile: github returned 401 on GET /repos/o/r/issues/1: {"message":"Bad credentials"}"#), "reconcile: github returned 401 on GET /repos/o/r/issues/1: Bad credentials");
        // anything else: the first line, bounded
        assert_eq!(cause("rejected: {\"reason\":\"field_not_owned\"}\nmore"), "rejected: {\"reason\":\"field_not_owned\"}");
        let long = "é".repeat(CAUSE_MAX + 10);
        assert_eq!(cause(&long), format!("{}…", "é".repeat(CAUSE_MAX)));
    }

    /// A header value is the caller's; a line carries at most 64 characters of it, with no control
    /// character.
    #[test]
    fn a_header_value_is_bounded_and_has_no_control_characters() {
        assert_eq!(header_value("72d3162e-cc78-11e3-81ab-4c9367dc0958"), "72d3162e-cc78-11e3-81ab-4c9367dc0958");
        assert_eq!(header_value("pull_request\r\n{\"level\":\"error\"}\t"), "pull_request??{\"level\":\"error\"}?");
        let long = "x".repeat(10_000);
        assert_eq!(header_value(&long), format!("{}…", "x".repeat(HEADER_VALUE_MAX)));
        assert_eq!(header_value(&"é".repeat(100)).chars().count(), HEADER_VALUE_MAX + 1);
    }

    #[test]
    fn error_names_are_variant_names() {
        assert_eq!(error_name(&E::Unit), "Unit");
        assert_eq!(error_name(&E::Tuple("secret path".into())), "Tuple");
        assert_eq!(error_name(&E::Named { a: 1 }), "Named");
    }
}

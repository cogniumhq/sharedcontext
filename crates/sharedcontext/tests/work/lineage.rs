//! The lineage read (`sharedcontext::work::lineage`), over the committed fixture log.
//!
//! - The contract's examples built from the fixture (`tests/work/lineage/cases.jsonl`) are what the read
//!   answers on it, value for value, at today's head: by node (with history, history off), by run,
//!   by record and an unknown finding. One difference from the cases is recorded below
//!   (`the_override_example`).
//! - The argument cases get the answer they record (valid parses, invalid is `bad_arguments`).
//! - Refusals: `node_not_found` for by node; `not_found` is a flag for every other key.
//! - Paging: `limit`, `next`, `truncated`, and a cursor of another head refused.
//!
//! The answers are committed (`tests/work/lineage/answers.jsonl`) and checked against the contract's
//! `LineageResult` by tools-node (`npm run contract`). Regenerate with
//! `UPDATE_LINEAGE_ANSWERS=1 cargo test -p sharedcontext --test work_lineage`.

use serde_json::{json, Value};
use sharedcontext::work::fixture::Keyring;
use sharedcontext::work::lineage::{lineage, parse_args};
use sharedcontext::work::log::{read_jsonl, Log};
use sharedcontext::work::policy::Policy;

const CASES: &str = include_str!("lineage/cases.jsonl");
const ANSWERS: &str = include_str!("lineage/answers.jsonl");

fn fixture_log() -> Log {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/log-0.2.jsonl")).unwrap();
    let mut log = Log::with_system_key(Policy::default_policy(), Keyring::fixture().system());
    for e in read_jsonl(&text) {
        log.accept_nothing_unknown();
        log.accept_as_written(&e.event);
        let a = log.append(&serde_json::to_string(&e.event).unwrap(), e.received_at).unwrap();
        assert_eq!(a.seq(), e.seq);
    }
    log.accept_nothing_unknown();
    log
}

fn cases() -> Vec<Value> {
    CASES.lines().skip(1).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn case(label_prefix: &str) -> Value {
    cases().into_iter().find(|c| c["label"].as_str().unwrap().starts_with(label_prefix)).unwrap_or_else(|| panic!("{label_prefix}"))
}

/// The case's answer at today's head. The cases were written at seq 373, before the fixture's
/// project got its repository: since then the log is longer (`as_of_seq`) and each node resolves
/// to that repository (`repo`). Nothing else of these nodes changed.
fn at_head(mut want: Value, log: &Log) -> Value {
    want["as_of_seq"] = json!(log.len());
    if let Some(ns) = want["nodes"].as_array_mut() {
        for n in ns {
            n["repo"] = json!("github.com/example/service");
        }
    }
    want
}

fn diff(path: &str, a: &Value, b: &Value, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for k in x.keys().chain(y.keys()).collect::<std::collections::BTreeSet<_>>() {
                diff(&format!("{path}.{k}"), x.get(k).unwrap_or(&Value::Null), y.get(k).unwrap_or(&Value::Null), out);
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (p, q)) in x.iter().zip(y).enumerate() {
                diff(&format!("{path}[{i}]"), p, q, out);
            }
        }
        _ if a != b => out.push(format!("{path}: got {a}, want {b}")),
        _ => {}
    }
}

fn assert_same(label: &str, got: &Value, want: &Value) {
    let mut d = vec![];
    diff("", got, want, &mut d);
    assert!(d.is_empty(), "{label}:\n{}", d.join("\n"));
}

#[test]
fn the_fixture_examples_are_what_the_read_answers() {
    let log = fixture_log();
    for label in [
        "by node: an issue closed, reopened on regression, closed again",
        "by node, history off",
        "by run: the nodes run-r2 touched",
        "by record handle: the change closed on b3:run-r3",
        "by finding: a fingerprint this log has never seen",
    ] {
        let c = case(label);
        let want = at_head(c["value"].clone(), &log);
        let got = lineage(&log, &want["query"]).unwrap_or_else(|r| panic!("{label}: {r:?}"));
        assert_same(label, &got, &want);
    }
}

/// The override example (node `tk_…0009`) differs from the case in one flag: the case lists no
/// `signer_not_evaluator` for the reopen's run-r6, while the main example lists one for its
/// reopen's run-r4. The read treats both runs alike (each is system-signed), so it raises the
/// flag for run-r6 too. Everything else is the case's.
#[test]
fn the_override_example() {
    let log = fixture_log();
    let c = case("by node: a steward override, then a regression reopen");
    let mut want = at_head(c["value"].clone(), &log);
    let flags = want["nodes"][0]["flags"].as_array_mut().unwrap();
    flags.insert(1, json!({"code": "signer_not_evaluator", "node": "tk_01JB000000000000000000009", "run_id": "run-r6", "fp": null, "detail": sharedcontext::work::lineage::NOT_EVALUATOR}));
    let got = lineage(&log, &want["query"]).unwrap();
    assert_same("override", &got, &want);
}

#[test]
fn the_argument_cases() {
    let mut n = 0;
    for c in cases().into_iter().filter(|c| c["schema"] == "LineageArgs") {
        let got = parse_args(&c["value"]);
        match c["expect"].as_str().unwrap() {
            "valid" => assert!(got.is_ok(), "{}: {got:?}", c["label"]),
            _ => assert_eq!(got.map(|_| ()).unwrap_err().reason, "bad_arguments", "{}", c["label"]),
        }
        n += 1;
    }
    assert_eq!(n, 11);
}

#[test]
fn refusals_and_flags() {
    let log = fixture_log();
    let c = case("by node: a node this log does not hold");
    let r = lineage(&log, &c["value"]["arguments"]).unwrap_err();
    assert_eq!(r.reason, c["value"]["result"]["reason"].as_str().unwrap());
    for by in ["run", "record", "sha"] {
        let a = lineage(&log, &json!({"by": by, "value": "nothing-here"})).unwrap();
        assert_eq!(a["flags"][0]["code"], "not_found", "{by}");
        assert!(a["nodes"].as_array().unwrap().is_empty());
    }
    assert_eq!(lineage(&log, &json!({"by": "node", "value": "x", "extra": 1})).unwrap_err().reason, "bad_arguments");
}

#[test]
fn by_finding_and_sha_lead_to_their_nodes_and_runs() {
    let log = fixture_log();
    let a = lineage(&log, &json!({"by": "finding", "value": "fp:a2", "fp_scheme": "fp-v0"})).unwrap();
    let nodes: Vec<&str> = a["nodes"].as_array().unwrap().iter().map(|n| n["node"].as_str().unwrap()).collect();
    assert!(nodes.contains(&"tk_01JB000000000000000000004"), "{nodes:?}");
    let runs: Vec<&str> = a["runs"].as_array().unwrap().iter().map(|r| r["run_id"].as_str().unwrap()).collect();
    for r in ["run-r1", "run-r2", "run-r4", "run-r5"] {
        assert!(runs.contains(&r), "{r} in {runs:?}");
    }
    let s = lineage(&log, &json!({"by": "sha", "value": "sha-main-003"})).unwrap();
    assert!(s["nodes"].as_array().unwrap().iter().any(|n| n["node"] == "tk_01JB000000000000000000018"));
}

#[test]
fn paging_holds_one_head() {
    let log = fixture_log();
    let all = lineage(&log, &json!({"by": "finding", "value": "fp:a2"})).unwrap();
    let total = all["nodes"].as_array().unwrap().len();
    if total < 2 {
        return;
    }
    let p1 = lineage(&log, &json!({"by": "finding", "value": "fp:a2", "limit": 1})).unwrap();
    assert_eq!(p1["nodes"].as_array().unwrap().len(), 1);
    assert!(p1["flags"].as_array().unwrap().iter().any(|f| f["code"] == "truncated"));
    let next = p1["next"].as_str().unwrap().to_string();
    let p2 = lineage(&log, &json!({"by": "finding", "value": "fp:a2", "limit": 1, "after": next})).unwrap();
    assert_ne!(p1["nodes"][0]["node"], p2["nodes"][0]["node"]);
    assert_eq!(lineage(&log, &json!({"by": "finding", "value": "fp:a2", "after": "o:1:1"})).unwrap_err().reason, "bad_arguments");
}

#[test]
fn the_committed_answers_are_what_the_read_serves() {
    let log = fixture_log();
    let queries = [
        json!({"by": "node", "value": "tk_01JB000000000000000000004"}),
        json!({"by": "node", "value": "tk_01JB000000000000000000009"}),
        json!({"by": "run", "value": "run-r2"}),
        json!({"by": "record", "value": "b3:run-r3"}),
        json!({"by": "finding", "value": "fp:a2", "fp_scheme": "fp-v0"}),
        json!({"by": "sha", "value": "sha-main-003"}),
        json!({"by": "finding", "value": "fp:zz9"}),
    ];
    let mut text = String::from("{\"_fixture\":\"lineage answers on fixtures/log-0.2.jsonl, served by sharedcontext::work::lineage; checked against the contract's LineageResult by tools-node contract-check\"}\n");
    for q in queries {
        text.push_str(&sharedcontext::signed::canonical_content(&lineage(&log, &q).unwrap()));
        text.push('\n');
    }
    if std::env::var("UPDATE_LINEAGE_ANSWERS").is_ok() {
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/work/lineage/answers.jsonl"), &text).unwrap();
        return;
    }
    assert_eq!(ANSWERS, text, "regenerate with UPDATE_LINEAGE_ANSWERS=1");
}

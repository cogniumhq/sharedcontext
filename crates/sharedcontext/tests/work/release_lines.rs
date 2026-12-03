//! Closing on release and hotfix branches (`sharedcontext/1.2`;
//! `sharedcontext::work::release_lines`), behind the policy's `close.issue.release_lines`: the
//! acceptance tests of mode `await_merge_back` (a provisional mode is not built), and the switch
//! off.

use serde_json::{json, Value};
use sharedcontext::work::fixture::{self, FP_SCHEME, STEWARD, SYSTEM};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::release_lines::ReleaseLines;
use sharedcontext::work::verify::RejectReason;

const MAIN_HEAD: &str = "dddddddddddddddddddddddddddddddddddddddd";
const FORK: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn lines(reopen_scope: &str, ended: &[&str]) -> ReleaseLines {
    ReleaseLines {
        mode: "await_merge_back".into(),
        line_refs: vec!["refs/heads/release/**".into()],
        line_tag_kinds: vec!["none".into(), "rc".into(), "release".into()],
        close_requires_on_default: true,
        reopen_scope: reopen_scope.into(),
        merge_back_days: None,
        lines_ended: ended.iter().map(|s| s.to_string()).collect(),
    }
}

fn policy(rl: Option<ReleaseLines>) -> Policy {
    let mut p = Policy::default_policy();
    p.close.issue.release_lines = rl;
    // the scenario's issues link no change
    p.close.issue.require_linked_changes_done = false;
    p
}

/// A run's place in history: `on_default` with `merge_base` = the run's sha, or a fork point.
fn vcs(r: &str, line: Option<&str>, tag: Option<(&str, &str)>, on_default: bool, sha: &str, contains: Value) -> Value {
    json!({
        "ref": r, "line": line, "tag": tag.map(|t| t.0), "tag_kind": tag.map(|t| t.1),
        "default_branch": "main", "default_head": MAIN_HEAD,
        "merge_base": if on_default { sha } else { FORK }, "on_default": on_default,
        "contains": contains,
    })
}

struct T {
    t: fixture::Scenario,
    issue: String,
}

impl T {
    fn new(rl: Option<ReleaseLines>) -> T {
        let mut t = fixture::Scenario::new(policy(rl));
        let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": {"host": "github.com", "owner": "example", "name": "service"}, "default_branch": "main"}));
        t.ok(e);
        let issue = t.issue("rl", "high", &["fp:r1"], None, "run-0", "0000000");
        T { t, issue }
    }
    fn seen_ev(&mut self, run: &str, sha: &str, seen: bool, v: Option<&Value>) -> sharedcontext::work::Event {
        let issue = self.issue.clone();
        let mut c = json!({"run_id": run, "sha": sha, "seen": if seen { json!(["fp:r1"]) } else { json!([]) }, "gone": if seen { json!([]) } else { json!(["fp:r1"]) }, "fp_scheme": FP_SCHEME});
        if let Some(v) = v {
            c["vcs"] = v.clone();
        }
        self.t.ev(SYSTEM, "findings.seen", Some(&issue), c)
    }
    fn evidence_ev(&mut self, run: &str, sha: &str, stage: &str, v: Option<&Value>) -> sharedcontext::work::Event {
        let issue = self.issue.clone();
        let mut c = json!({"run_id": run, "sha": sha, "stage": stage, "coverage": "full", "confidence": "exact", "verdicts": [], "record_digest": format!("sha256:{}", "ab".repeat(32))});
        if let Some(v) = v {
            c["vcs"] = v.clone();
        }
        self.t.ev(SYSTEM, "evidence.attached", Some(&issue), c)
    }
    /// One run: `findings.seen` then `evidence.attached`, both accepted.
    fn run(&mut self, run: &str, sha: &str, seen: bool, stage: &str, v: Option<Value>) {
        let e = self.seen_ev(run, sha, seen, v.as_ref());
        self.t.ok(e);
        let e = self.evidence_ev(run, sha, stage, v.as_ref());
        self.t.ok(e);
    }
    fn node(&self) -> sharedcontext::work::fold::NodeState {
        self.t.log.node(&self.issue).unwrap().clone()
    }
    fn unmet(&self, run: &str) -> Value {
        let n = self.node();
        self.t.log.evaluate_close(&n, run).unwrap_err()["unmet"].clone()
    }
    fn line(&self, l: &str) -> Value {
        serde_json::to_value(self.node().lines.get(l)).unwrap()
    }
}

fn sha(c: char) -> String {
    std::iter::repeat_n(c, 40).collect()
}

// ---- the switch -------------------------------------------------------------------------------

#[test]
fn off_by_default_nothing_changes() {
    let p = Policy::default_policy();
    assert!(p.close.issue.release_lines.is_none(), "off by default");
    assert!(!p.to_value()["close"]["issue"].as_object().unwrap().contains_key("release_lines"), "omitted: the default digest is unchanged");
    let mut t = T::new(None);
    let s = sha('1');
    let v = vcs("refs/heads/main", None, None, true, &s, json!([]));
    let e = t.seen_ev("r1", &s, false, Some(&v));
    t.t.no("vcs with the switch off", e, RejectReason::UnknownField);
    // a run anywhere closes, as in 1.0 (no branch is checked)
    t.run("r1", &s, false, "Build", None);
    assert!(t.node().is_done());
    assert!(t.node().lines.is_empty());
}

#[test]
fn the_policy_section_is_checked_at_load() {
    let doc = |rl: Value| {
        let mut v = Policy::default_policy().to_value();
        v["close"]["issue"]["release_lines"] = rl;
        Policy::from_json(&v.to_string())
    };
    assert!(doc(json!({"mode": "await_merge_back"})).is_ok());
    let p = doc(json!({"mode": "await_merge_back"})).unwrap();
    let rl = p.close.issue.release_lines.unwrap();
    assert_eq!((rl.line_refs, rl.close_requires_on_default, rl.reopen_scope.as_str()), (vec!["refs/heads/release/**".to_string()], true, "any"), "defaults");
    for bad in [json!({"mode": "provisional"}), json!({"mode": "await_merge_back", "merge_back_days": 7}), json!({"mode": "anywhere"}), json!({"mode": "await_merge_back", "line_refs": ["release/*"]}), json!({"mode": "await_merge_back", "line_tag_kinds": ["beta"]}), json!({"mode": "await_merge_back", "colour": 1})] {
        assert!(doc(bad.clone()).is_err(), "{bad}");
    }
}

// ---- the acceptance tests ------------------------------------------------------------------------

#[test]
fn only_the_default_branch_closes() {
    for r in ["refs/heads/fix/login", "refs/heads/hotfix/1.2.5"] {
        let mut t = T::new(Some(lines("any", &[])));
        let s = sha('1');
        t.run("r1", &s, false, "Build", Some(vcs(r, None, None, false, &s, json!([]))));
        assert!(!t.node().is_closed(), "{r}");
        assert_eq!(t.unmet("r1"), json!("not_on_default"), "{r}: a topic head is not on the default branch");
        let mut t = T::new(Some(ReleaseLines { close_requires_on_default: false, ..lines("any", &[]) }));
        t.run("r1", &s, false, "Build", Some(vcs(r, None, None, false, &s, json!([]))));
        assert_eq!(t.unmet("r1"), json!("ref_not_qualifying"), "{r}");
    }
    let mut t = T::new(Some(lines("any", &[])));
    let s = sha('2');
    t.run("d1", &s, false, "Build", Some(vcs("refs/heads/main", None, None, true, &s, json!([]))));
    let n = t.node();
    assert!(n.is_done(), "a default-branch run closes");
    assert_eq!(n.closed.as_ref().unwrap().by, SYSTEM);
}

#[test]
fn a_release_branch_run_records_the_line_and_does_not_close() {
    for tag in [None, Some(("refs/tags/v1.2.4-rc.1", "rc")), Some(("refs/tags/v1.2.4", "release"))] {
        let mut t = T::new(Some(lines("any", &[])));
        let s = sha('3');
        t.run("l1", &s, false, "Build", Some(vcs("refs/heads/release/1.2", Some("1.2"), tag, true, &s, json!([]))));
        assert!(!t.node().is_closed(), "{tag:?}");
        assert_eq!(t.unmet("l1"), json!("line_fixed_awaiting_merge_back"));
        let l = t.line("1.2");
        assert_eq!((l["status"].clone(), l["run_id"].clone(), l["ref"].clone(), l["tag_kind"].clone()), (json!("fixed"), json!("l1"), json!("refs/heads/release/1.2"), json!(tag.map(|t| t.1))));
    }
}

#[test]
fn a_release_build_not_on_default_records_the_line_and_does_not_close() {
    let mut t = T::new(Some(lines("any", &[])));
    let s = sha('4');
    t.run("l1", &s, false, "Deploy", Some(vcs("refs/heads/release/1.2", Some("1.2"), Some(("refs/tags/v1.2.4", "release")), false, &s, json!([]))));
    assert_eq!(t.unmet("l1"), json!("not_on_default"));
    assert_eq!(t.line("1.2")["status"], json!("fixed"));
    assert_eq!(t.line("1.2")["stage"], json!("Deploy"));
}

#[test]
fn a_bad_vcs_is_invalid_value() {
    let mut t = T::new(Some(lines("any", &[])));
    let s = sha('5');
    let a = vcs("refs/heads/main", None, None, true, &s, json!([]));
    let e = t.seen_ev("r1", &s, false, Some(&a));
    t.t.ok(e);
    let b = vcs("refs/heads/release/1.2", Some("1.2"), None, true, &s, json!([]));
    let e = t.evidence_ev("r1", &s, "Build", Some(&b));
    t.t.no("a different vcs on the run's other event", e, RejectReason::InvalidValue);
    let e = t.evidence_ev("r1", &s, "Build", None);
    t.t.no("the other event without vcs", e, RejectReason::InvalidValue);
    // on_default true with merge_base ≠ sha
    let mut c = vcs("refs/heads/main", None, None, true, &s, json!([]));
    c["merge_base"] = json!(FORK);
    let e = t.seen_ev("r2", &s, false, Some(&c));
    t.t.no("on_default against merge_base", e, RejectReason::InvalidValue);
    // the project's default branch is main
    let mut c = vcs("refs/heads/develop", None, None, true, &s, json!([]));
    c["default_branch"] = json!("develop");
    let e = t.seen_ev("r3", &s, false, Some(&c));
    t.t.no("default_branch", e, RejectReason::InvalidValue);
    // shape: a short ref, an unknown field
    let mut c = vcs("refs/heads/main", None, None, true, &s, json!([]));
    c["ref"] = json!("main");
    let e = t.seen_ev("r4", &s, false, Some(&c));
    t.t.no("vcs.ref a full ref", e, RejectReason::InvalidValue);
    let mut c = vcs("refs/heads/main", None, None, true, &s, json!([]));
    c["colour"] = json!("red");
    let e = t.seen_ev("r5", &s, false, Some(&c));
    t.t.no("vcs.colour", e, RejectReason::UnknownField);
}

#[test]
fn the_merge_back_closes_and_the_close_carries_vcs() {
    let mut t = T::new(Some(lines("any", &[])));
    let fix = sha('6');
    t.run("l1", &fix, false, "Build", Some(vcs("refs/heads/release/1.2", Some("1.2"), None, false, &fix, json!([]))));
    let d = sha('7');
    let contains = json!([{"sha": fix, "line": "1.2", "by": "ancestry"}]);
    t.run("d1", &d, false, "Build", Some(vcs("refs/heads/main", None, None, true, &d, contains.clone())));
    let n = t.node();
    assert!(n.is_done());
    let closed = t.t.log.events.iter().rev().find(|e| e.event.event_type() == Some("node.closed")).unwrap();
    let c: Value = serde_json::from_str(&closed.event.content).unwrap();
    assert_eq!(c["evidence"]["vcs"]["contains"], contains, "node.closed.evidence.vcs names what it contains");
    assert_eq!(c["evidence"]["run_id"], json!("d1"));
}

#[test]
fn a_merge_back_that_lost_the_fix_marks_the_line_and_stays_open() {
    let mut t = T::new(Some(lines("any", &[])));
    let fix = sha('8');
    t.run("l1", &fix, false, "Build", Some(vcs("refs/heads/release/1.2", Some("1.2"), None, false, &fix, json!([]))));
    let d = sha('9');
    t.run("d1", &d, true, "Build", Some(vcs("refs/heads/main", None, None, true, &d, json!([{"sha": fix, "line": "1.2", "by": "ancestry"}]))));
    assert!(!t.node().is_closed(), "never closed, so it stays open");
    assert_eq!(t.line("1.2")["status"], json!("lost_on_default"));
}

#[test]
fn a_backport_after_the_close_records_the_line_and_the_issue_stays_closed() {
    let mut t = T::new(Some(lines("default_and_fixed_lines", &[])));
    let d = sha('a');
    t.run("d1", &d, false, "Build", Some(vcs("refs/heads/main", None, None, true, &d, json!([]))));
    assert!(t.node().is_done());
    let b = sha('c');
    t.run("l11", &b, false, "Build", Some(vcs("refs/heads/release/1.1", Some("1.1"), None, false, &b, json!([{"sha": d, "line": null, "by": "patch_id"}]))));
    assert!(t.node().is_done(), "stays closed");
    assert_eq!(t.line("1.1")["status"], json!("fixed"));
}

#[test]
fn the_reopen_scope_decides_which_lines_reopen() {
    for (scope, reopens) in [("default_and_fixed_lines", false), ("any", true)] {
        let mut t = T::new(Some(lines(scope, &[])));
        let d = sha('a');
        t.run("d1", &d, false, "Build", Some(vcs("refs/heads/main", None, None, true, &d, json!([]))));
        assert!(t.node().is_done());
        let b = sha('e');
        t.run("l11", &b, true, "Build", Some(vcs("refs/heads/release/1.1", Some("1.1"), None, false, &b, json!([]))));
        assert_eq!(t.node().is_done(), !reopens, "{scope}: a 1.1 run that never had the fix");
        assert_eq!(t.line("1.1")["status"], json!("affected"), "{scope}");
    }
    // a line whose record was fixed, seen again: a regression in a shipped product reopens
    let mut t = T::new(Some(lines("default_and_fixed_lines", &[])));
    let d = sha('a');
    t.run("d1", &d, false, "Build", Some(vcs("refs/heads/main", None, None, true, &d, json!([]))));
    let b = sha('f');
    t.run("l12", &b, false, "Build", Some(vcs("refs/heads/release/1.2", Some("1.2"), None, false, &b, json!([]))));
    assert_eq!(t.line("1.2")["status"], json!("fixed"));
    let b2 = sha('0');
    t.run("l12b", &b2, true, "Build", Some(vcs("refs/heads/release/1.2", Some("1.2"), None, false, &b2, json!([]))));
    let n = t.node();
    assert!(!n.is_closed(), "the fixed line regressed: reopened");
    assert_eq!(n.reopens.last().unwrap().cause, "regression");
    let reopened = t.t.log.events.iter().rev().find(|e| e.event.event_type() == Some("node.reopened")).unwrap();
    let c: Value = serde_json::from_str(&reopened.event.content).unwrap();
    assert_eq!(c["evidence"]["vcs"]["line"], json!("1.2"), "the regression evidence carries the run's vcs");
}

#[test]
fn without_vcs_no_close_once_release_lines_is_set() {
    let mut t = T::new(Some(lines("any", &[])));
    t.run("r1", &sha('1'), false, "Build", None);
    assert!(!t.node().is_closed());
    assert_eq!(t.unmet("r1"), json!("no_vcs"));
}

#[test]
fn an_ended_line_changes_nothing() {
    let mut t = T::new(Some(lines("default_and_fixed_lines", &["1.0"])));
    let s = sha('2');
    t.run("l10", &s, false, "Build", Some(vcs("refs/heads/release/1.0", Some("1.0"), None, true, &s, json!([]))));
    assert!(t.node().lines.is_empty());
    assert_eq!(t.unmet("l10"), json!("ref_not_qualifying"));
}

#[test]
fn a_run_that_predates_the_last_reopen_counts_for_nothing() {
    let mut t = T::new(Some(lines("any", &[])));
    let d = sha('a');
    t.run("d1", &d, false, "Build", Some(vcs("refs/heads/main", None, None, true, &d, json!([]))));
    assert!(t.node().is_done());
    // a line run's first half, then a default run that reopens, then the line run's second half
    let l = sha('3');
    let lv = vcs("refs/heads/release/1.2", Some("1.2"), None, false, &l, json!([]));
    let e = t.seen_ev("l1", &l, false, Some(&lv));
    t.t.ok(e);
    let d2 = sha('4');
    let dv = vcs("refs/heads/main", None, None, true, &d2, json!([]));
    let e = t.seen_ev("d2", &d2, true, Some(&dv));
    t.t.ok(e);
    assert!(!t.node().is_closed(), "reopened");
    let e = t.evidence_ev("l1", &l, "Build", Some(&lv));
    t.t.ok(e);
    assert!(t.node().lines.is_empty(), "the line run predates the reopen");
}

#[test]
fn a_fresh_fold_gives_the_same_lines() {
    let mut t = T::new(Some(lines("default_and_fixed_lines", &[])));
    let fix = sha('6');
    t.run("l1", &fix, false, "Build", Some(vcs("refs/heads/release/1.2", Some("1.2"), None, false, &fix, json!([]))));
    let d = sha('9');
    t.run("d1", &d, true, "Build", Some(vcs("refs/heads/main", None, None, true, &d, json!([{"sha": fix, "line": "1.2", "by": "ancestry"}]))));
    let params = PolicyParams::from_policy(&t.t.log.policy);
    let snap = t.t.log.snapshot_json();
    assert!(snap.contains("\"lines\"") && snap.contains("lost_on_default"), "lines{{}} is in the canonical projection");
    assert_eq!(fold_all(&params, &t.t.log.events).snapshot_json(&params), snap);
}

// ---- the fixture the TypeScript fold checks (a second fold agrees on `lines{}`) ---------------

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/work/release_lines");

/// Every line status and the `vcs` copies: 1.2 fixed, then lost in a merge-back, then the issue
/// closed by a default run that contains the fix (the close carries `vcs`); a 1.1 run that never
/// had the fix marks 1.1 affected without a reopen; 1.3 fixed, then seen again, which reopens
/// (the record was fixed) and leaves 1.3 affected.
fn fixture_scenario() -> T {
    let mut t = T::new(Some(lines("default_and_fixed_lines", &["1.0"])));
    let fix = sha('6');
    t.run("l1", &fix, false, "Build", Some(vcs("refs/heads/release/1.2", Some("1.2"), Some(("refs/tags/v1.2.4-rc.1", "rc")), false, &fix, json!([]))));
    let d1 = sha('9');
    t.run("d1", &d1, true, "Build", Some(vcs("refs/heads/main", None, None, true, &d1, json!([{"sha": fix, "line": "1.2", "by": "ancestry"}]))));
    let d2 = sha('a');
    t.run("d2", &d2, false, "Build", Some(vcs("refs/heads/main", None, None, true, &d2, json!([{"sha": fix, "line": "1.2", "by": "patch_id"}]))));
    assert!(t.node().is_done());
    let b = sha('e');
    t.run("l11", &b, true, "Build", Some(vcs("refs/heads/release/1.1", Some("1.1"), None, false, &b, json!([]))));
    assert!(t.node().is_done());
    let f2 = sha('f');
    t.run("l13", &f2, false, "Deploy", Some(vcs("refs/heads/release/1.3", Some("1.3"), Some(("refs/tags/v1.3.0", "release")), false, &f2, json!([]))));
    let f3 = sha('0');
    t.run("l13b", &f3, true, "Build", Some(vcs("refs/heads/release/1.3", Some("1.3"), None, false, &f3, json!([]))));
    assert!(!t.node().is_closed(), "reopened");
    t
}

/// `tests/work/release_lines/{log.jsonl, expected-state.json, policy.json}`: the log, its folded state
/// and the policy it was written under. The TypeScript fold folds the log to the same bytes
/// (`tools-node/fold-ts/test-release-lines.ts`, in `npm test`). Rewrite them with
/// `SHAREDCONTEXT_WRITE_RELEASE_LINES_FIXTURE=1 cargo test -p sharedcontext --test work_release_lines`.
#[test]
fn the_fixture_is_current() {
    let t = fixture_scenario().t;
    let mut log = String::new();
    log.push_str(&serde_json::to_string(&json!({"_fixture": "sharedcontext/1.2 release lines: a log written with close.issue.release_lines; its folded state is expected-state.json, under policy.json", "events": t.log.len()})).unwrap());
    log.push('\n');
    for e in &t.log.events {
        log.push_str(&serde_json::to_string(e).unwrap());
        log.push('\n');
    }
    let state = t.log.snapshot_json();
    let mut pol = serde_json::to_string_pretty(&sharedcontext::signed::sort_keys(t.log.policy.to_value())).unwrap();
    pol.push('\n');
    let files = [("log.jsonl", log), ("expected-state.json", state), ("policy.json", pol)];
    if std::env::var_os("SHAREDCONTEXT_WRITE_RELEASE_LINES_FIXTURE").is_some() {
        std::fs::create_dir_all(FIXTURE_DIR).unwrap();
        for (name, text) in &files {
            std::fs::write(format!("{FIXTURE_DIR}/{name}"), text).unwrap();
        }
    }
    for (name, text) in &files {
        let committed = std::fs::read_to_string(format!("{FIXTURE_DIR}/{name}")).unwrap_or_default();
        assert!(committed == *text, "tests/work/release_lines/{name} is not current: rerun with SHAREDCONTEXT_WRITE_RELEASE_LINES_FIXTURE=1");
    }
    for s in ["\"fixed\"", "\"affected\"", "\"lost_on_default\"", "\"vcs\"", "\"previous\""] {
        assert!(files[1].1.contains(s), "the state carries {s}");
    }
    assert!(Policy::from_json(&files[2].1).unwrap().close.issue.release_lines.is_some());
}

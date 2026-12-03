//! A route for an outside evaluator (`sharedcontext/1.2`; `sharedcontext::work::evaluator`), on when
//! the policy file has an `evaluator` section: its acceptance tests, and the contract's registry
//! cases (`tests/work/evaluator/evaluator-cases.jsonl`).

use serde_json::{json, Value};
use std::collections::BTreeMap;
use sharedcontext::work::evaluator::check_registry_shape;
use sharedcontext::work::fixture::{self, AGENT_A, AGENT_D, AGENT_E, FP_SCHEME, PERSON, STEWARD, SYSTEM, T0};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::policy::{EvaluatorPolicy, Policy};
use sharedcontext::work::types::PolicyDoc;
use sharedcontext::work::verify::RejectReason;

const CASES: &str = include_str!("evaluator/evaluator-cases.jsonl");
const DAY: u64 = 24 * 3600;
const SHA: &str = "sha-main-002";

/// An evaluator key (AGENT_D's) at `stage`, scoped to Build and Deploy and the fixture's scheme.
fn evaluator(stage: &str) -> sharedcontext::signed::Actor {
    sharedcontext::signed::Actor::new("agent", "evaluator-a").evaluating(&["Build", "Deploy"], &[FP_SCHEME], None).at_stage(stage).scoped_to("*").with_owner(PERSON).with_limits(600, 0).expiring(T0 + 30 * DAY)
}

fn policy(route: bool, stage: &str) -> Policy {
    let mut p = Policy::default_policy();
    if route {
        p.evaluator = Some(EvaluatorPolicy::default());
        p.actors.insert(AGENT_D.into(), evaluator(stage));
    }
    p
}

struct T {
    t: fixture::Scenario,
    issue: String,
}

impl T {
    fn new(route: bool, stage: &str) -> T {
        let mut t = fixture::Scenario::new(policy(route, stage));
        let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
        t.ok(e);
        let issue = t.issue("eval", "high", &["fp:e1"], None, "run-1", "sha-1");
        T { t, issue }
    }
    fn seen(&mut self, by: &str, run: &str, gone: &[&str]) -> sharedcontext::work::Event {
        let issue = self.issue.clone();
        self.t.ev(by, "findings.seen", Some(&issue), json!({"run_id": run, "sha": SHA, "seen": [], "gone": gone, "fp_scheme": FP_SCHEME}))
    }
    fn evidence(&mut self, by: &str, run: &str, stage: &str) -> sharedcontext::work::Event {
        let issue = self.issue.clone();
        self.t.ev(by, "evidence.attached", Some(&issue), json!({"run_id": run, "sha": SHA, "stage": stage, "coverage": "full", "confidence": "exact", "verdicts": [], "record_digest": format!("sha256:{}", "ab".repeat(32))}))
    }
}

// ---- off by default ---------------------------------------------------------------------------

#[test]
fn off_by_default_nothing_changes() {
    let p = Policy::default_policy();
    assert!(p.evaluator.is_none() && !p.evaluator_route(), "off by default");
    assert!(!p.to_value().as_object().unwrap().contains_key("evaluator"), "omitted while off: the default policy digests as before");
    assert!(!p.may_sign("findings.seen", "evaluator"));
    // a registry naming the role is refused as before, and so is an `evaluates` field
    let mut t = T::new(false, "prod");
    let mut doc = PolicyDoc { actors: Policy::default_policy().actors, params: None };
    doc.actors.insert(AGENT_D.into(), evaluator("prod"));
    let e = t.t.policy_set(&doc, None);
    t.t.no("evaluator role with the route off", e, RejectReason::InvalidValue);
    let mut doc = PolicyDoc { actors: Policy::default_policy().actors, params: None };
    let mut a = evaluator("prod");
    a.role = "agent".into();
    doc.actors.insert(AGENT_D.into(), a);
    let e = t.t.policy_set(&doc, None);
    t.t.no("evaluates with the route off", e, RejectReason::UnknownField);
    // runs fold as before: no signer recorded, the fixture snapshot shape unchanged
    assert!(t.t.log.node(&t.issue).unwrap().runs.values().all(|r| r.signer.is_none() && r.paired_seq.is_none()));
}

// ---- a counting run closes, a shadow run is kept and closes nothing ---------------------------

#[test]
fn a_prod_evaluator_in_scope_closes_an_issue_through_the_systems_reaction() {
    let mut t = T::new(true, "prod");
    let e = t.seen(AGENT_D, "eval-1", &["fp:e1"]);
    t.t.ok(e);
    let e = t.evidence(AGENT_D, "eval-1", "Deploy");
    let a = t.t.ok(e);
    let n = t.t.log.node(&t.issue).unwrap();
    assert!(n.is_done(), "closed done by the reaction: {:?}", n.closed);
    assert_eq!(n.closed.as_ref().unwrap().by, SYSTEM, "the close stays the system's");
    assert_eq!(a.reactions().len(), 1);
    let r = &n.runs["eval-1"];
    assert_eq!((r.signer.as_deref(), r.paired_seq.is_some()), (Some(AGENT_D), true));
    assert_eq!(n.runs["run-1"].signer.as_deref(), Some(SYSTEM));
    // a fresh fold gives the same state (the new fields included)
    let params = PolicyParams::from_policy(&policy(true, "prod"));
    assert_eq!(fold_all(&params, &t.t.log.events).snapshot_json(&params), t.t.log.snapshot_json());
}

#[test]
fn a_shadow_evaluators_run_is_kept_and_closes_nothing() {
    for stage in ["shadow", "nonprod"] {
        let mut t = T::new(true, stage);
        let e = t.seen(AGENT_D, "eval-1", &["fp:e1"]);
        t.t.ok(e);
        let e = t.evidence(AGENT_D, "eval-1", "Deploy");
        let a = t.t.ok(e);
        assert!(a.reactions().is_empty(), "{stage}: no close");
        let n = t.t.log.node(&t.issue).unwrap();
        assert!(!n.is_closed() && n.runs.contains_key("eval-1"), "{stage}: in state, not acted on");
        assert_eq!(t.t.log.evaluate_close(n, "eval-1").unwrap_err()["unmet"], json!("run_does_not_count"));
    }
}

#[test]
fn only_a_counting_run_reopens() {
    // the system closes the issue; a shadow evaluator then sees the covered finding again
    let mut t = T::new(true, "shadow");
    let e = t.seen(SYSTEM, "run-2", &["fp:e1"]);
    t.t.ok(e);
    let e = t.evidence(SYSTEM, "run-2", "Deploy");
    t.t.ok(e);
    assert!(t.t.log.node(&t.issue).unwrap().is_done());
    let issue = t.issue.clone();
    let e = t.t.ev(AGENT_D, "findings.seen", Some(&issue), json!({"run_id": "eval-9", "sha": SHA, "seen": ["fp:e1"], "gone": [], "fp_scheme": FP_SCHEME}));
    let a = t.t.ok(e);
    assert!(a.reactions().is_empty() && t.t.log.node(&issue).unwrap().is_done(), "a shadow run does not reopen");
    let e = t.t.ev(SYSTEM, "findings.seen", Some(&issue), json!({"run_id": "run-3", "sha": SHA, "seen": ["fp:e1"], "gone": [], "fp_scheme": FP_SCHEME}));
    let a = t.t.ok(e);
    assert_eq!(a.reactions().len(), 1, "a system run reopens as before");
}

// ---- out-of-scope writes ----------------------------------------------------------------------

#[test]
fn each_out_of_scope_write_gets_its_reject() {
    let mut t = T::new(true, "prod");
    let issue = t.issue.clone();
    // only the two evidence types
    let e = t.t.claim(AGENT_D, &issue, "fix", None);
    t.t.no("an evaluator's claim", e, RejectReason::RoleNotAllowed);
    let e = t.t.ev(AGENT_D, "note.added", Some(&issue), json!({"layer": "working", "text": "x"}));
    t.t.no("an evaluator's note", e, RejectReason::RoleNotAllowed);
    // a run stage outside its scope
    let e = t.evidence(AGENT_D, "eval-1", "Operate");
    let r = t.t.no("a run stage out of scope", e, RejectReason::EvaluatorOutOfScope);
    assert_eq!(r.detail.unwrap()["what"], json!("run_stage"));
    // a fingerprint scheme outside its scope
    let e = t.t.ev(AGENT_D, "findings.seen", Some(&issue), json!({"run_id": "eval-1", "sha": SHA, "seen": [], "gone": [], "fp_scheme": "fp-v9"}));
    let r = t.t.no("a fingerprint scheme out of scope", e, RejectReason::EvaluatorOutOfScope);
    assert_eq!(r.detail.unwrap()["what"], json!("fp_scheme"));
    // a run that names no commit
    let e = t.t.ev(AGENT_D, "findings.seen", Some(&issue), json!({"run_id": "eval-1", "seen": [], "gone": [], "fp_scheme": FP_SCHEME}));
    t.t.no("a run with no sha", e, RejectReason::InvalidValue);
    // a kind outside its scope (an epic)
    let epic = t.t.node_id();
    let e = t.t.ev(STEWARD, "node.created", Some(&epic), json!({"kind": "epic", "title": "E"}));
    t.t.ok(e);
    let e = t.t.ev(AGENT_D, "findings.seen", Some(&epic), json!({"run_id": "eval-1", "sha": SHA, "seen": [], "gone": [], "fp_scheme": FP_SCHEME}));
    let r = t.t.no("a kind out of scope", e, RejectReason::EvaluatorOutOfScope);
    assert_eq!(r.detail.unwrap()["what"], json!("kind"));
}

#[test]
fn a_key_scoped_to_one_repository_writes_only_there() {
    let mut p = policy(true, "prod");
    p.actors.insert(AGENT_D.into(), evaluator("prod").scoped_to("github.com/example/other"));
    let mut t = fixture::Scenario::new(p);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repo": {"host": "github.com", "owner": "example", "name": "service"}}));
    t.ok(e);
    let issue = t.issue("eval", "high", &["fp:e1"], None, "run-1", "sha-1");
    let e = t.ev(AGENT_D, "findings.seen", Some(&issue), json!({"run_id": "eval-1", "sha": SHA, "seen": [], "gone": ["fp:e1"], "fp_scheme": FP_SCHEME}));
    t.no("another repository", e, RejectReason::RepoOutOfScope);
}

// ---- one signer per run -----------------------------------------------------------------------

#[test]
fn no_key_completes_another_keys_run_system_included() {
    let mut t = T::new(true, "prod");
    let e = t.seen(AGENT_D, "eval-1", &["fp:e1"]);
    t.t.ok(e);
    let e = t.evidence(SYSTEM, "eval-1", "Deploy");
    let r = t.t.no("system completing an evaluator's run", e, RejectReason::RunSignerMismatch);
    assert_eq!(r.detail.unwrap()["run_signer"], json!(AGENT_D));
    let e = t.evidence(AGENT_D, "run-1", "Deploy");
    t.t.no("an evaluator completing the system's run", e, RejectReason::RunSignerMismatch);
}

// ---- rotation, expiry and revocation ----------------------------------------------------------

#[test]
fn rotation_and_revocation_refuse_the_old_key_from_the_next_seq() {
    let mut t = T::new(true, "prod");
    let e = t.seen(AGENT_D, "eval-1", &[]);
    let old = t.t.ok(e).id().to_string();
    let old_ev = t.t.log.event_by_id(&old).unwrap().event.clone();
    // rotation: the new key (AGENT_E) with the same scope; the old one expires at the overlap's end
    let mut doc = PolicyDoc { actors: t.t.log.current_registry().actors.clone(), params: None };
    doc.actors.insert(AGENT_E.into(), evaluator("prod"));
    doc.actors.get_mut(AGENT_D).unwrap().expires_at = Some(t.t.now + 3600);
    let e = t.t.policy_set(&doc, None);
    t.t.ok(e);
    let e = t.evidence(AGENT_D, "eval-1", "Deploy");
    t.t.ok(e); // the run started under the old key completes under it during the overlap
    t.t.tick(3601);
    let e = t.seen(AGENT_D, "eval-2", &[]);
    t.t.no("old key after its expiry", e, RejectReason::ActorExpired);
    let e = t.seen(AGENT_E, "eval-2", &[]);
    t.t.ok(e);
    // revocation: drop the old key; its earlier events stay valid and answer a resend
    let mut doc = PolicyDoc { actors: t.t.log.current_registry().actors.clone(), params: None };
    doc.actors.remove(AGENT_D);
    let e = t.t.policy_set(&doc, None);
    t.t.ok(e);
    let e = t.seen(AGENT_D, "eval-3", &[]);
    t.t.no("dropped key", e, RejectReason::UnknownActor);
    t.t.resend("the dropped key's old event is still idempotent", &old_ev);
}

#[test]
fn the_registry_rules_owner_and_expiry_cap() {
    let mut t = T::new(true, "prod");
    let mut doc = PolicyDoc { actors: t.t.log.current_registry().actors.clone(), params: None };
    doc.actors.insert(AGENT_E.into(), evaluator("prod").with_owner(AGENT_A));
    let e = t.t.policy_set(&doc, None);
    t.t.no("an owner that is not a person or steward", e, RejectReason::InvalidValue);
    let mut doc = PolicyDoc { actors: t.t.log.current_registry().actors.clone(), params: None };
    doc.actors.insert(AGENT_E.into(), evaluator("prod").expiring(t.t.now + 91 * DAY));
    let e = t.t.policy_set(&doc, None);
    t.t.no("an expiry past max_ttl_s", e, RejectReason::InvalidValue);
    let mut doc = PolicyDoc { actors: t.t.log.current_registry().actors.clone(), params: None };
    let mut a = evaluator("prod");
    a.role = "agent".into();
    doc.actors.insert(AGENT_E.into(), a);
    let e = t.t.policy_set(&doc, None);
    t.t.no("evaluates on another role", e, RejectReason::InvalidValue);
}

// ---- permits never cover an evaluator; forbids do ---------------------------------------------

#[test]
fn permits_never_cover_an_evaluator_and_forbids_do() {
    let mut t = T::new(true, "prod");
    let issue = t.issue.clone();
    for (id, scope) in [("p-org", ("org", "org-a")), ("p-member", ("member", AGENT_D))] {
        let e = t.t.rule(id, scope, "permit", &["claim.taken", "note.added"]);
        t.t.ok(e);
        let e = t.t.claim(AGENT_D, &issue, "fix", None);
        t.t.no(&format!("{id}: claim under a permit"), e, RejectReason::RoleNotAllowed);
        let e = t.t.ev(AGENT_D, "note.added", Some(&issue), json!({"layer": "working", "text": "x"}));
        t.t.no(&format!("{id}: note under a permit"), e, RejectReason::RoleNotAllowed);
    }
    let e = t.t.rule("f-org", ("org", "org-a"), "forbid", &["findings.seen"]);
    t.t.ok(e);
    let e = t.seen(AGENT_D, "eval-1", &[]);
    t.t.no("a forbid covers the evaluator", e, RejectReason::PolicyForbids);
}

// ---- the policy file ----------------------------------------------------------------------------

#[test]
fn the_policy_file_section_is_checked_at_load() {
    let mut v = Policy::default_policy().to_value();
    v["evaluator"] = json!({});
    let p = Policy::from_json(&v.to_string()).unwrap();
    assert_eq!(p.evaluator, Some(EvaluatorPolicy::default()));
    assert!(p.may_sign("findings.seen", "evaluator") && p.may_sign("evidence.attached", "evaluator") && !p.may_sign("claim.taken", "evaluator"));
    for (label, mutate) in [
        ("counting shadow", json!({"counting_stages": ["shadow"]})),
        ("a TTL under an hour", json!({"max_ttl_s": 60})),
        ("an unknown field", json!({"quorum": 2})),
    ] {
        let mut v = Policy::default_policy().to_value();
        v["evaluator"] = mutate;
        assert!(Policy::from_json(&v.to_string()).is_err(), "{label}");
    }
    let mut v = Policy::default_policy().to_value();
    v["evaluator"] = json!({});
    v["who"]["claim.taken"] = json!(["agent", "evaluator"]);
    assert!(Policy::from_json(&v.to_string()).is_err(), "evaluator in another who row");
}

// ---- the contract's registry cases --------------------------------------------------------------

#[test]
fn the_contracts_registry_cases_get_the_answer_they_record() {
    let mut checked = 0;
    for line in CASES.lines().skip(1) {
        let c: Value = serde_json::from_str(line).unwrap();
        let label = c["label"].as_str().unwrap();
        let actors: Value = match c["schema"].as_str().unwrap() {
            "project.policy_set" => c["value"]["actors"].clone(),
            "Actor" => json!({"0".repeat(64): c["value"]}),
            _ => continue,
        };
        let parsed: Result<BTreeMap<String, sharedcontext::signed::Actor>, _> = serde_json::from_value(actors);
        let roles_ok = |m: &BTreeMap<String, sharedcontext::signed::Actor>| m.values().all(|a| sharedcontext::signed::ROLES.contains(&a.role.as_str()) || a.role == "evaluator");
        let scopes_ok = |m: &BTreeMap<String, sharedcontext::signed::Actor>| sharedcontext::work::multirepo::check_registry_scopes(m).is_ok();
        let got = parsed.as_ref().map(|m| roles_ok(m) && scopes_ok(m) && check_registry_shape(m, true).is_ok()).unwrap_or(false);
        assert_eq!(got, c["expect"] == "valid", "{label}");
        if c["older"] == "refused" {
            let off = parsed.as_ref().map(|m| m.values().all(|a| sharedcontext::signed::ROLES.contains(&a.role.as_str())) && check_registry_shape(m, false).is_ok()).unwrap_or(false);
            assert!(!off, "{label}: the route off refuses it");
        }
        checked += 1;
    }
    assert_eq!(checked, 21, "the policy_set and Actor cases");
}

// ---- counts in the node view: each run records its signer and whether it counts ---------------

/// With the route on, each run in the node view and in `context`'s evidence slice shows `counts`,
/// read in the registry at the seq that paired it: `true` for a `prod` evaluator and for
/// `system`, `false` for a `shadow` or `nonprod` one. Off, the view has no `counts` (unchanged).
/// The folded state and its snapshot keep their shape: `counts` is a read over the fold.
#[test]
fn the_node_view_shows_whether_each_run_counts() {
    for (stage, want) in [("prod", true), ("shadow", false), ("nonprod", false)] {
        let mut t = T::new(true, stage);
        let e = t.seen(AGENT_D, "eval-1", &[]);
        t.t.ok(e);
        let e = t.evidence(AGENT_D, "eval-1", "Deploy");
        t.t.ok(e);
        let now = t.t.log.source.state.folded_at;
        let v = t.t.log.node_view_at(&t.issue, now).unwrap();
        assert_eq!(v["runs"]["eval-1"]["counts"], json!(want), "{stage}: {}", v["runs"]["eval-1"]);
        assert_eq!(v["runs"]["eval-1"]["signer"], json!(AGENT_D));
        assert_eq!(v["runs"]["run-1"]["counts"], json!(true), "the system's run counts");
        let c = t.t.log.context_at(&t.issue, now).unwrap();
        assert_eq!(c["node"]["runs"]["eval-1"]["counts"], json!(want));
        let slice: Vec<&Value> = c["evidence_slice"].as_array().unwrap().iter().filter(|e| e["run_id"] == "eval-1").collect();
        assert_eq!(slice.len(), 1);
        assert_eq!(slice[0]["counts"], json!(want), "{stage}: evidence slice");
        // a read only: the folded node and the snapshot carry no `counts`
        assert!(!t.t.log.snapshot_json().contains("\"counts\""), "{stage}: counts leaked into the snapshot");
    }
    // a stage change after the pair does not move it: counts is read at the pairing seq
    let mut t = T::new(true, "shadow");
    let e = t.seen(AGENT_D, "eval-1", &[]);
    t.t.ok(e);
    let e = t.evidence(AGENT_D, "eval-1", "Deploy");
    t.t.ok(e);
    let mut doc = PolicyDoc { actors: policy(true, "prod").actors, params: None };
    doc.actors.insert(AGENT_D.into(), evaluator("prod"));
    let e = t.t.policy_set(&doc, None);
    t.t.ok(e);
    let now = t.t.log.source.state.folded_at;
    assert_eq!(t.t.log.node_view_at(&t.issue, now).unwrap()["runs"]["eval-1"]["counts"], json!(false), "paired at shadow");
    // off: no counts anywhere
    let t = T::new(false, "prod");
    let now = t.t.log.source.state.folded_at;
    let v = t.t.log.node_view_at(&t.issue, now).unwrap();
    assert!(v["runs"]["run-1"].get("counts").is_none(), "{v}");
    assert!(t.t.log.context_at(&t.issue, now).unwrap()["evidence_slice"].as_array().unwrap().iter().all(|e| e.get("counts").is_none()));
}

// ---- the route's fixture: a log, its state, its policy, its negatives and the views ------------

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/work/evaluator");

/// The fixture scenario under the route: a `shadow` evaluator's run is kept and closes nothing
/// (`counts: false`); an out-of-scope stage is refused `evaluator_out_of_scope`; the system
/// completing the shadow key's run is refused `run_signer_mismatch`; a `prod` evaluator's run
/// closes the issue through the system's reaction (`counts: true`).
fn fixture_scenario() -> fixture::Scenario {
    let mut p = policy(true, "prod");
    p.actors.insert(AGENT_E.into(), sharedcontext::signed::Actor::new("agent", "evaluator-shadow").evaluating(&["Build", "Deploy"], &[FP_SCHEME], None).at_stage("shadow").scoped_to("*").with_owner(PERSON).with_limits(600, 0).expiring(T0 + 30 * DAY));
    let mut t = fixture::Scenario::new(p);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "evaluator-route"}));
    t.ok(e);
    let issue = t.issue("eval", "high", &["fp:e1"], None, "run-1", "sha-1");
    let seen = |t: &mut fixture::Scenario, by: &str, run: &str| t.ev(by, "findings.seen", Some(&issue), json!({"run_id": run, "sha": SHA, "seen": [], "gone": ["fp:e1"], "fp_scheme": FP_SCHEME}));
    let evidence = |t: &mut fixture::Scenario, by: &str, run: &str, stage: &str| t.ev(by, "evidence.attached", Some(&issue), json!({"run_id": run, "sha": SHA, "stage": stage, "coverage": "full", "confidence": "exact", "verdicts": [], "record_digest": format!("sha256:{}", "ab".repeat(32))}));
    let e = seen(&mut t, AGENT_E, "eval-shadow");
    t.ok(e);
    let e = evidence(&mut t, AGENT_E, "eval-shadow", "Deploy");
    let a = t.ok(e);
    assert!(a.reactions().is_empty(), "a shadow run closes nothing");
    let e = evidence(&mut t, AGENT_D, "eval-operate", "Operate");
    t.no("evaluator: a run stage outside the key's evaluates", e, RejectReason::EvaluatorOutOfScope);
    let e = evidence(&mut t, SYSTEM, "eval-shadow", "Deploy");
    t.no("evaluator: the system completes another key's run", e, RejectReason::RunSignerMismatch);
    let e = seen(&mut t, AGENT_D, "eval-prod");
    t.ok(e);
    let e = evidence(&mut t, AGENT_D, "eval-prod", "Deploy");
    let a = t.ok(e);
    assert_eq!(a.reactions().len(), 1, "a prod run closes through the system's reaction");
    t
}

/// `tests/work/evaluator/{log.jsonl, expected-state.json, policy.json, negative-events.jsonl,
/// views.json}`: the route's fixture, in the main fixture's line formats. `views.json` holds the
/// issue's node view and context, where each run shows `counts`. Rewrite them with
/// `SHAREDCONTEXT_WRITE_EVALUATOR_FIXTURE=1 cargo test -p sharedcontext --test work_evaluator`. The main
/// fixture (`fixtures/log-0.2.jsonl`, `negative-events.jsonl`) is written under the default policy,
/// which has no `evaluator` section, so the route's rejects cannot be appended there.
#[test]
fn the_route_fixture_is_current() {
    let t = fixture_scenario();
    let mut log = String::new();
    log.push_str(&serde_json::to_string(&json!({"_fixture": "sharedcontext/1.2 evaluator route: a log written with the policy's evaluator section; its folded state is expected-state.json, under policy.json", "events": t.log.len()})).unwrap());
    log.push('\n');
    for e in &t.log.events {
        log.push_str(&serde_json::to_string(e).unwrap());
        log.push('\n');
    }
    let mut neg = String::new();
    neg.push_str(&serde_json::to_string(&json!({"_fixture": "sharedcontext/1.2 evaluator route negative events", "note": "each line was refused by the log with `expect` when tried after `after_seq` positives of log.jsonl, under policy.json", "count": t.negatives.len()})).unwrap());
    neg.push('\n');
    for n in &t.negatives {
        neg.push_str(&serde_json::to_string(&json!({"label": n.label, "expect": n.expected.name(), "crypto_valid": n.crypto_valid, "after_seq": n.after_seq, "received_at": n.received_at, "detail": n.detail, "event": n.event})).unwrap());
        neg.push('\n');
    }
    let issue = t.log.events.iter().find(|e| e.event.event_type() == Some("node.created")).unwrap().event.node_id().unwrap().to_string();
    let now = t.log.source.state.folded_at;
    let views = json!({"node": issue, "at": now, "node_view": t.log.node_view_at(&issue, now), "context": t.log.context_at(&issue, now)});
    let mut views = serde_json::to_string_pretty(&views).unwrap();
    views.push('\n');
    let mut policy = serde_json::to_string_pretty(&sharedcontext::signed::sort_keys(t.log.policy.to_value())).unwrap();
    policy.push('\n');
    let files = [("log.jsonl", log), ("expected-state.json", t.log.snapshot_json()), ("policy.json", policy), ("negative-events.jsonl", neg), ("views.json", views)];
    if std::env::var_os("SHAREDCONTEXT_WRITE_EVALUATOR_FIXTURE").is_some() {
        for (name, text) in &files {
            std::fs::write(format!("{FIXTURE_DIR}/{name}"), text).unwrap();
        }
    }
    for (name, text) in &files {
        let committed = std::fs::read_to_string(format!("{FIXTURE_DIR}/{name}")).unwrap_or_default();
        assert!(committed == *text, "tests/work/evaluator/{name} is not current: rerun with SHAREDCONTEXT_WRITE_EVALUATOR_FIXTURE=1");
    }
    // the fixture shows both rejects and both answers of counts
    let expects: Vec<String> = t.negatives.iter().map(|n| n.expected.name()).collect();
    assert_eq!(expects, ["evaluator_out_of_scope", "run_signer_mismatch"]);
    let v = t.log.node_view_at(&issue, now).unwrap();
    assert_eq!((v["runs"]["eval-shadow"]["counts"].clone(), v["runs"]["eval-prod"]["counts"].clone()), (json!(false), json!(true)));
    assert!(Policy::from_json(&files[2].1).unwrap().evaluator.is_some());
}

/// With the evaluator route and 1.6's bundle both on (`context.provenance`), the
/// `counts` go in before the cut to budget, so `budget.bytes` is the served bundle's canonical size
/// and the cut stays within `max_bytes` unless `over`; with the default budget and with one that
/// cuts.
#[test]
fn counts_are_inside_the_context_budget() {
    for max in [None, Some(4_096u64)] {
        let mut p = policy(true, "prod");
        p.execution.vocabulary = true;
        p.context.provenance = true;
        let mut t = fixture::Scenario::new(p.clone());
        let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
        t.ok(e);
        let issue = t.issue("eval", "high", &["fp:e1"], None, "run-1", "sha-1");
        for i in 0..40 {
            let e = t.ev(AGENT_A, "note.added", Some(&issue), json!({"layer": "working", "text": format!("working note {i} {}", "x".repeat(160))}));
            t.ok(e);
        }
        let e = t.ev(AGENT_D, "findings.seen", Some(&issue), json!({"run_id": "eval-1", "sha": SHA, "seen": ["fp:e1"], "gone": [], "fp_scheme": FP_SCHEME}));
        t.ok(e);
        let e = t.ev(AGENT_D, "evidence.attached", Some(&issue), json!({"run_id": "eval-1", "sha": SHA, "stage": "Deploy", "coverage": "full", "confidence": "exact", "verdicts": [], "record_digest": format!("sha256:{}", "ab".repeat(32))}));
        t.ok(e);
        if let Some(m) = max {
            let doc = PolicyDoc { actors: p.actors.clone(), params: Some(json!({"context": {"max_bytes": m}})) };
            let e = t.policy_set(&doc, None);
            t.ok(e);
            // the params apply from the next seq
            let e = t.ev(AGENT_A, "note.added", Some(&issue), json!({"layer": "working", "text": "after the budget"}));
            t.ok(e);
        }
        let now = t.log.source.state.folded_at;
        let b = t.log.context_at(&issue, now).unwrap();
        let size = sharedcontext::signed::canonical_content(&b).len() as u64;
        assert_eq!(b["budget"]["bytes"], json!(size), "{max:?}: budget.bytes is the served size");
        if b["budget"]["over"] == json!(false) {
            assert!(size <= b["budget"]["max_bytes"].as_u64().unwrap(), "{max:?}: within max_bytes");
        }
        assert_eq!(b["node"]["runs"]["eval-1"]["counts"], json!(true), "{max:?}: counts in the bundle");
        for e in b["evidence_slice"].as_array().unwrap() {
            assert!(e.get("counts").is_some(), "{max:?}: {e}");
        }
        if max.is_some() {
            assert!(!b["budget"]["cut"].as_array().unwrap().is_empty(), "the small budget cuts: {}", b["budget"]);
        }
    }
}

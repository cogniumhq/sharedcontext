//! An agent cancels its own change that has no pull request (`sharedcontext/1.11`), behind
//! `close.change.creator_cancels_without_pr`. Off (the default), nothing changes: the policy digest,
//! and every agent close of a change is refused. On, only the key that created the change, only
//! while no pull request was reported on it, and only with a reason of the closed set.

use serde_json::{json, Value};
use sharedcontext::work::fixture::{self, ADAPTER, AGENT_A, AGENT_B, PERSON, STEWARD};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::{PolicyDoc, OWN_CHANGE_CANCEL_REASONS};
use sharedcontext::work::verify::RejectReason;
use sharedcontext::work::Event;

fn policy_on() -> Policy {
    let mut p = Policy::default_policy();
    p.close.change.creator_cancels_without_pr = true;
    p
}

/// A project with one change created by `AGENT_A`, with `extra` merged into its content.
fn with_change(policy: Policy, extra: Value) -> (fixture::Scenario, String) {
    let mut t = fixture::Scenario::new(policy);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let ch = change(&mut t, extra);
    (t, ch)
}

fn change(t: &mut fixture::Scenario, extra: Value) -> String {
    let ch = t.node_id();
    let mut c = json!({"kind": "change", "title": "batch 1", "origin": {"source": "agent", "ref": "run-1:b1"}});
    c.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    let e = t.ev(AGENT_A, "node.created", Some(&ch), c);
    t.ok(e);
    ch
}

fn cancel(t: &mut fixture::Scenario, who: &str, ch: &str, reason: &str) -> Event {
    t.ev(who, "node.closed", Some(ch), json!({"outcome": "cancelled", "cancel": {"reason": reason}}))
}

fn unmet(r: &sharedcontext::work::log::Rejected) -> Value {
    r.detail.as_ref().unwrap()["unmet"].clone()
}

#[test]
fn off_by_default_and_left_out_of_the_policy_document() {
    let p = Policy::default_policy();
    assert!(!p.close.change.creator_cancels_without_pr);
    assert!(p.to_value()["close"]["change"].get("creator_cancels_without_pr").is_none(), "omitted while false");
    let on = policy_on();
    assert_ne!(on.digest(), p.digest());
    let text = serde_json::to_string(&on.to_value()).unwrap();
    assert!(Policy::from_json(&text).unwrap().close.change.creator_cancels_without_pr);
    assert!(serde_json::to_value(PolicyParams::from_policy(&p)).unwrap().get("creator_cancels_without_pr").is_none());
}

#[test]
fn off_the_creator_is_refused() {
    let (mut t, ch) = with_change(Policy::default_policy(), json!({}));
    let e = cancel(&mut t, AGENT_A, &ch, "run_failed");
    t.no("the switch is off", e, RejectReason::RoleNotAllowed);
    assert_eq!(t.state_of(&ch), "backlog");
}

#[test]
fn on_the_creator_cancels_with_each_reason_and_free_text() {
    let (mut t, first) = with_change(policy_on(), json!({}));
    let mut ch = first;
    for reason in OWN_CHANGE_CANCEL_REASONS {
        let e = t.ev(AGENT_A, "node.closed", Some(&ch), json!({"outcome": "cancelled", "cancel": {"reason": reason}, "reason": "the submit was refused"}));
        t.ok(e);
        assert_eq!(t.state_of(&ch), "cancelled");
        let closed = t.log.node(&ch).unwrap().closed.clone().unwrap();
        assert_eq!(closed.reason.as_deref(), Some(*reason), "the projection carries the code");
        ch = change(&mut t, json!({}));
    }
    // a change moved to in_review without a pull request is still the creator's to cancel
    let e = t.mv(AGENT_A, &ch, "backlog", "in_review", "C01");
    t.ok(e);
    let e = cancel(&mut t, AGENT_A, &ch, "no_pull_request");
    t.ok(e);
    // the pure fold agrees with the log
    let folded = fold_all(&PolicyParams::from_policy(&policy_on()), &t.log.events);
    assert_eq!(folded.nodes[&ch].state, "cancelled");
}

#[test]
fn on_a_reason_outside_the_set_is_refused() {
    let (mut t, ch) = with_change(policy_on(), json!({}));
    for bad in ["", "changed my mind", "Run_failed"] {
        let e = cancel(&mut t, AGENT_A, &ch, bad);
        t.no("reason outside the closed set", e, RejectReason::InvalidValue);
    }
    // the steward's and the system's closes keep their free reason
    let e = cancel(&mut t, STEWARD, &ch, "changed my mind");
    t.ok(e);
}

#[test]
fn on_a_change_with_a_pull_request_is_refused() {
    // named when the change was created
    let (mut t, ch) = with_change(policy_on(), json!({"pr": {"host": "github.com", "owner": "example", "repo": "service", "number": 7}}));
    let e = cancel(&mut t, AGENT_A, &ch, "superseded");
    let r = t.no("pr at creation", e, RejectReason::RoleNotAllowed);
    assert_eq!(unmet(&r), json!("change_has_pull_request"));
    // reported later by the adapter, with and without the `pr` field
    let ch = change(&mut t, json!({}));
    let e = t.ev(ADAPTER, "change.external_event", Some(&ch), json!({"system": "github", "event": "opened", "head_sha": "sha-h", "at": t.now, "pr": {"host": "github.com", "owner": "example", "repo": "service", "number": 8}}));
    t.ok(e);
    let e = cancel(&mut t, AGENT_A, &ch, "superseded");
    let r = t.no("pr reported", e, RejectReason::RoleNotAllowed);
    assert_eq!(unmet(&r), json!("change_has_pull_request"));
    let ch = change(&mut t, json!({}));
    let e = t.external(&ch, "opened", "sha-h", None, 9);
    t.ok(e);
    assert!(t.log.node(&ch).unwrap().pr.is_none());
    let e = cancel(&mut t, AGENT_A, &ch, "superseded");
    let r = t.no("an external event without pr", e, RejectReason::RoleNotAllowed);
    assert_eq!(unmet(&r), json!("change_has_pull_request"));
    // the steward still may
    let e = cancel(&mut t, STEWARD, &ch, "stale");
    t.ok(e);
}

#[test]
fn on_a_change_another_key_created_is_refused() {
    let (mut t, ch) = with_change(policy_on(), json!({}));
    let e = cancel(&mut t, AGENT_B, &ch, "run_failed");
    let r = t.no("another agent's change", e, RejectReason::RoleNotAllowed);
    assert_eq!(unmet(&r), json!("not_the_creator"));
    // the switch is for agents: a person is refused as before, their own change included
    let e = cancel(&mut t, PERSON, &ch, "run_failed");
    t.no("a person", e, RejectReason::RoleNotAllowed);
}

#[test]
fn on_only_cancelled_never_duplicate_or_done() {
    let (mut t, ch) = with_change(policy_on(), json!({}));
    let e = t.ev(AGENT_A, "node.closed", Some(&ch), json!({"outcome": "duplicate", "cancel": {"reason": "superseded"}}));
    t.no("duplicate", e, RejectReason::RoleNotAllowed);
    let e = t.ev(AGENT_A, "node.closed", Some(&ch), json!({"outcome": "done", "evidence": {"run_id": "r", "record_digest": "b3:r"}}));
    t.no("done", e, RejectReason::DoneRequiresEvidence);
}

/// A running tenant turns it on and off with a steward's `project.policy_set{params}`; each value
/// holds from the next seq, and the log replays under both.
#[test]
fn a_policy_set_param_turns_it_on_and_off() {
    let (mut t, ch) = with_change(Policy::default_policy(), json!({}));
    let set = |t: &mut fixture::Scenario, v: Value| {
        let doc = PolicyDoc { actors: t.log.policy.actors.clone(), params: Some(json!({"creator_cancels_without_pr": v})) };
        let e = t.policy_set(&doc, None);
        t.ok(e);
    };
    let e = cancel(&mut t, AGENT_A, &ch, "run_failed");
    t.no("off", e, RejectReason::RoleNotAllowed);
    set(&mut t, json!(true));
    let e = cancel(&mut t, AGENT_A, &ch, "run_failed");
    t.ok(e);
    let ch = change(&mut t, json!({}));
    set(&mut t, json!(false));
    let e = cancel(&mut t, AGENT_A, &ch, "run_failed");
    t.no("off again", e, RejectReason::RoleNotAllowed);
    let base = PolicyParams::from_policy(&Policy::default_policy());
    assert!(!base.overridden(&json!({"creator_cancels_without_pr": "yes"})).creator_cancels_without_pr, "a non-boolean is ignored");
}

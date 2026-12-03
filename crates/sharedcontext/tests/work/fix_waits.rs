//! Fix waits for linked changes: with `claim.fix_waits_for_linked_changes` on, an issue whose
//! linked changes are not all `done` or `cancelled` is not claimable for `fix`. Off (the default),
//! nothing changes: the policy digest, the view and admission are as before.

use serde_json::json;
use sharedcontext::work::claim_next::{ClaimFilter, Reservations};
use sharedcontext::work::fixture::{self, Keyring, AGENT_A, AGENT_B, PERSON, STEWARD};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::verify::RejectReason;
use sharedcontext::work::EventBuilder;

fn waiting_policy() -> Policy {
    let mut p = Policy::default_policy();
    p.claim.fix_waits_for_linked_changes = true;
    p
}

/// An issue with one change for it, the change moved to `in_review` (a runner's open pull request).
fn issue_with_open_change(policy: Policy) -> (fixture::Scenario, String, String) {
    let mut t = fixture::Scenario::new(policy);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = t.issue("probe", "high", &["fp:z1"], None, "run-1", "sha-1");
    let ch = t.node_id();
    let e = t.ev(AGENT_A, "node.created", Some(&ch), json!({"kind": "change", "title": "batch 1", "for": [id], "origin": {"source": "agent", "ref": "run-1:b1"}}));
    t.ok(e);
    let e = t.mv(AGENT_A, &ch, "backlog", "in_review", "C01");
    t.ok(e);
    (t, id, ch)
}

#[test]
fn off_by_default_and_left_out_of_the_policy_document() {
    let p = Policy::default_policy();
    assert!(!p.claim.fix_waits_for_linked_changes);
    assert!(p.to_value()["claim"].get("fix_waits_for_linked_changes").is_none(), "omitted while false");
    let on = waiting_policy();
    assert_eq!(on.to_value()["claim"]["fix_waits_for_linked_changes"], json!(true));
    assert_ne!(on.digest(), p.digest());
    // the file round-trips with the key present
    let text = serde_json::to_string(&on.to_value()).unwrap();
    assert!(Policy::from_json(&text).unwrap().claim.fix_waits_for_linked_changes);
    // the params are serialized without the key while off
    let params = PolicyParams::from_policy(&p);
    assert!(serde_json::to_value(&params).unwrap().get("fix_waits_for_linked_changes").is_none());
}

#[test]
fn off_a_fix_claim_is_taken_and_the_view_is_unchanged() {
    let (mut t, id, _) = issue_with_open_change(Policy::default_policy());
    let params = PolicyParams::from_policy(&Policy::default_policy());
    let v = t.log.state.node_view(&params, &id).unwrap();
    assert!(v.get("open_linked_changes").is_none());
    assert_eq!(v["claimable"], json!(true));
    let c = t.claim(AGENT_B, &id, "fix", None);
    t.ok(c);
}

#[test]
fn on_fix_is_refused_and_verify_is_taken() {
    let (mut t, id, ch) = issue_with_open_change(waiting_policy());
    let c = t.claim(AGENT_B, &id, "fix", None);
    let r = t.no("fix while a linked change is in review", c, RejectReason::NotClaimable);
    assert_eq!(r.detail.as_ref().unwrap()["open_linked_changes"], json!([ch]), "{:?}", r.detail);
    // the other intents are unaffected
    let c = t.claim(PERSON, &id, "verify", None);
    t.ok(c);
}

#[test]
fn on_the_view_and_next_carry_open_linked_changes() {
    let (t, id, ch) = issue_with_open_change(waiting_policy());
    let params = PolicyParams::from_policy(&waiting_policy());
    let v = t.log.state.node_view(&params, &id).unwrap();
    assert_eq!(v["open_linked_changes"], json!([ch]));
    assert_eq!(v["linked_changes"], json!([ch]));
    // still ranked by next(), since other intents may claim it
    let next = t.log.next(Some("issue"), 10, None, t.now);
    let e = next.iter().find(|e| e["node"] == json!(id)).expect("still in next()");
    assert_eq!(e["open_linked_changes"], json!([ch]));
    // the pure fold's view agrees
    let folded = fold_all(&params, &t.log.events);
    assert_eq!(folded.node_view(&params, &id).unwrap()["open_linked_changes"], json!([ch]));
}

#[test]
fn on_a_cancelled_change_frees_the_issue() {
    let (mut t, id, ch) = issue_with_open_change(waiting_policy());
    let e = t.ev(STEWARD, "node.closed", Some(&ch), json!({"outcome": "cancelled", "cancel": {"reason": "forgotten in review"}}));
    t.ok(e);
    let params = PolicyParams::from_policy(&waiting_policy());
    assert!(t.log.state.node_view(&params, &id).unwrap().get("open_linked_changes").is_none());
    let c = t.claim(AGENT_B, &id, "fix", None);
    t.ok(c);
}

#[test]
fn on_claim_next_for_fix_skips_the_issue_and_for_verify_takes_it() {
    let (mut t, id, _) = issue_with_open_change(waiting_policy());
    let res = Reservations::new();
    let keys = Keyring::fixture();
    let sign = |who: &str, node: &str, intent: &str, cid: &str, at: u64| serde_json::to_string(&keys.sign(EventBuilder::new(who, at, "claim.taken", fixture::PROJECT, cid).node(node).content(json!({"intent": intent})).build())).unwrap();
    let now = t.now;
    let issues = ClaimFilter { kinds: vec!["issue".into()], ..Default::default() };
    let r = t.log.claim_next(AGENT_B, &issues, &res, now, |_| panic!("fix (the default intent) skips the waiting issue")).unwrap();
    assert!(r.is_none());
    let fix = ClaimFilter { intent: Some("fix".into()), ..issues.clone() };
    assert!(t.log.claim_next(AGENT_B, &fix, &res, now, |_| panic!("fix skips it")).unwrap().is_none());
    let verify = ClaimFilter { intent: Some("verify".into()), ..issues };
    let got = t.log.claim_next(PERSON, &verify, &res, now, |n| sign(PERSON, n, "verify", "cv-1", now)).unwrap().unwrap();
    assert_eq!(got.node, id);
}

#[test]
fn a_policy_set_param_turns_it_on_and_off() {
    let base = PolicyParams::from_policy(&Policy::default_policy());
    let on = base.overridden(&json!({"fix_waits_for_linked_changes": true}));
    assert!(on.fix_waits_for_linked_changes);
    assert!(!on.overridden(&json!({"fix_waits_for_linked_changes": false})).fix_waits_for_linked_changes);
    assert!(on.overridden(&json!({"fix_waits_for_linked_changes": "yes"})).fix_waits_for_linked_changes, "a non-boolean is ignored");
}

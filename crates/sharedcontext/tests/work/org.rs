//! The org model: the sponsor cap, enrolment through a quorum approval, quorum gates, profiles and
//! lifecycle, scoped rules with forbid-wins precedence, budgets with the hard stop at claim
//! admission, `cost.recorded` folding and its incidents, and the policy version every event
//! records. Every event is really signed (fixture keys) and goes through the log.

use serde_json::{json, Value};
use sharedcontext::work::claim_next::{ClaimFilter, Reservations};
use sharedcontext::work::fixture::{self, Scenario, AGENT_A, AGENT_B, AGENT_C, AGENT_E, AGENT_Z, PERSON, PERSON_C, STEWARD, SYSTEM};
use sharedcontext::work::log::{verify_policy_versions, Appended};
use sharedcontext::work::org::{self, month_utc};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::PolicyDoc;
use sharedcontext::work::verify::RejectReason;
use sharedcontext::work::Actor;

const DAY: u64 = 86_400;

/// The default policy plus a second person (`person-c`) in the seq-1 registry.
fn policy() -> Policy {
    let mut p = Policy::default_policy();
    p.actors.insert(PERSON_C.into(), Actor::new("person", "person-c").with_limits(600, 3));
    p
}

fn bed_with(p: Policy) -> Scenario {
    let mut t = Scenario::new(p);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    t
}

fn bed() -> Scenario {
    bed_with(policy())
}

fn issue(t: &mut Scenario, name: &str) -> String {
    t.issue(name, "high", &[&format!("fp:{name}")], None, &format!("run-{name}"), "sha-1")
}

fn types_of(a: &Appended) -> Vec<String> {
    a.reactions().iter().map(|e| e.event.event_type().unwrap_or("?").to_string()).collect()
}

fn org(t: &Scenario) -> org::OrgState {
    t.log.state.project.as_ref().unwrap().org.clone()
}

/// A task node with an open approval gate of `kind`/`gref`, opened by `actor`.
fn gated_task(t: &mut Scenario, actor: &str, title: &str, kind: &str, gref: &str) -> String {
    let id = t.node_id();
    let e = t.ev(actor, "node.created", Some(&id), json!({"kind": "task", "title": title, "origin": {"source": "person", "ref": "request"}}));
    t.ok(e);
    let e = t.mv(actor, &id, "backlog", "ready", "T01");
    t.ok(e);
    let e = t.gate(actor, &id, "ready", kind, gref, "T05");
    t.ok(e);
    id
}

/// Enrol `pubkey` sponsored by `sponsor` through an `enrol_agent` approval by the steward.
fn enrol(t: &mut Scenario, signer: &str, pubkey: &str, sponsor: &str, label: &str, profile: Value) -> String {
    let gref = org::enrol_ref(pubkey);
    let node = gated_task(t, sponsor, &format!("enrol {label}"), "enrol_agent", &gref);
    let e = t.approve(STEWARD, &node, &gref);
    let a = t.ok(e);
    assert_eq!(types_of(&a), vec!["gate.cleared"], "quorum 1/1 clears the gate");
    let e = t.enrol(signer, &node, pubkey, sponsor, label, profile);
    t.ok(e);
    node
}

// ---- the sponsor cap (authority = own grant ∩ sponsor's) ----------------------------------------

#[test]
fn sponsor_cap_an_agent_never_does_what_its_sponsor_may_not() {
    let mut t = bed();
    let i1 = issue(&mut t, "one");
    let e = t.gate(PERSON, &i1, "ready", "approval", "APR-1", "T05");
    t.ok(e);
    // the who row lets persons clear a gate, not agents
    let e = t.ev(AGENT_A, "gate.cleared", Some(&i1), json!({"ref": "APR-1"}));
    t.no("agent clears a gate", e, RejectReason::RoleNotAllowed);
    // an agent-scope permit grants it to agent-alpha (sponsor: the person reviewer-b)
    let e = t.rule("permit-alpha-clear", ("agent", AGENT_A), "permit", &["gate.cleared"]);
    t.ok(e);
    // ... but the sponsor is forbidden at member scope: the agent may not exceed it
    let e = t.rule("forbid-sponsor-clear", ("member", PERSON), "forbid", &["gate.cleared"]);
    t.ok(e);
    let e = t.ev(AGENT_A, "gate.cleared", Some(&i1), json!({"ref": "APR-1"}));
    let r = t.no("agent above its sponsor", e, RejectReason::SponsorNotAllowed);
    assert_eq!(r.detail.as_ref().unwrap()["why"], "sponsor_may_not");
    let e = t.ev(PERSON, "gate.cleared", Some(&i1), json!({"ref": "APR-1"}));
    t.no("the sponsor itself", e, RejectReason::PolicyForbids);
    // agent-beta has the same sponsor and no permit: refused by its own row first
    let e = t.ev(AGENT_B, "gate.cleared", Some(&i1), json!({"ref": "APR-1"}));
    t.no("agent without the permit", e, RejectReason::RoleNotAllowed);
    // lift the sponsor's forbid: the permit now works
    let e = t.ev(STEWARD, "project.rule_set", None, json!({"id": "forbid-sponsor-clear", "scope": {"kind": "member", "id": PERSON}, "effect": "forbid", "actions": ["gate.cleared"], "active": false}));
    t.ok(e);
    let e = t.ev(AGENT_A, "gate.cleared", Some(&i1), json!({"ref": "APR-1"}));
    t.ok(e);
    assert!(t.log.node(&i1).unwrap().gate.is_none());
}

#[test]
fn sponsor_cap_applies_to_field_ownership_and_transition_rows() {
    // a policy where people may not write titles or make the backlog → ready move, agents may
    let mut p = policy();
    p.owner_roles.insert("native".into(), vec!["agent".into(), "steward".into()]);
    for r in p.transitions.iter_mut().filter(|r| r.id == "T01") {
        r.roles = vec!["agent".into(), "steward".into(), "system".into()];
    }
    let mut t = bed_with(p);
    let i1 = issue(&mut t, "one");
    // agent-alpha's sponsor is a person: the title is not the sponsor's to write
    let e = t.ev(AGENT_A, "node.updated", Some(&i1), json!({"patch": {"title": "renamed"}}));
    t.no("field its sponsor does not own", e, RejectReason::SponsorNotAllowed);
    // agent-gamma's sponsor is the steward: allowed
    let e = t.ev(AGENT_C, "node.updated", Some(&i1), json!({"patch": {"title": "renamed"}}));
    t.ok(e);
    let task = t.node_id();
    let e = t.ev(AGENT_A, "node.created", Some(&task), json!({"kind": "task", "title": "t", "origin": {"source": "agent", "ref": "agent-alpha"}}));
    t.ok(e);
    let e = t.mv(AGENT_A, &task, "backlog", "ready", "T01");
    t.no("move its sponsor may not make", e, RejectReason::SponsorNotAllowed);
    let e = t.mv(AGENT_C, &task, "backlog", "ready", "T01");
    t.ok(e);
}

#[test]
fn a_retired_or_unregistered_sponsor_refuses_the_agents_claims() {
    let mut t = bed();
    let i1 = issue(&mut t, "one");
    let i2 = issue(&mut t, "two");
    // agent-epsilon is enrolled with person-c as its sponsor
    enrol(&mut t, PERSON_C, AGENT_E, PERSON_C, "agent-epsilon", json!({"org": "org-a", "teams": ["team-a"]}));
    assert_eq!(t.log.current_registry().get(AGENT_E).unwrap().owner.as_deref(), Some(PERSON_C));
    // the directory says person-c left: the steward retires the profile
    let e = t.profile(PERSON_C, "person", None, json!({"org": "org-a", "lifecycle": "retired"}));
    t.ok(e);
    let e = t.claim(AGENT_E, &i1, "fix", None);
    let r = t.no("agent of a retired sponsor claims", e, RejectReason::SponsorNotAllowed);
    assert_eq!(r.detail.as_ref().unwrap()["detail"]["reason"], "actor_inactive");
    let e = t.claim(PERSON_C, &i1, "fix", None);
    t.no("retired person claims", e, RejectReason::ActorInactive);
    // claim_next refuses before asking the agent to sign
    let pre = t.log.claim_next(AGENT_E, &ClaimFilter::default(), &Reservations::new(), t.now, |_| unreachable!("never asked to sign"));
    assert_eq!(pre.unwrap_err().reason, RejectReason::SponsorNotAllowed);
    // a steward sets a new sponsor: the registry owner follows from the next seq
    let e = t.profile(AGENT_E, "agent", Some(PERSON), json!({"org": "org-a", "teams": ["team-a"], "lifecycle": "active"}));
    t.ok(e);
    assert_eq!(t.log.current_registry().get(AGENT_E).unwrap().owner.as_deref(), Some(PERSON));
    let e = t.claim(AGENT_E, &i1, "fix", None);
    t.ok(e);

    // a sponsor removed from the registry (a registry version without it)
    let mut doc = PolicyDoc { actors: t.log.current_registry().actors.clone(), params: None };
    doc.actors.remove(PERSON);
    let e = t.policy_set(&doc, None);
    t.ok(e);
    let e = t.claim(AGENT_A, &i2, "fix", None);
    let r = t.no("agent of an unregistered sponsor", e, RejectReason::SponsorNotAllowed);
    assert_eq!(r.detail.as_ref().unwrap()["why"], "sponsor_unregistered");
    // without a registered sponsor an agent can do nothing at all, not even release (fail closed:
    // the sweeper ends its claims); agent-epsilon's new sponsor was the removed key
    let e = t.ev(AGENT_E, "claim.released", Some(&i1), json!({"reason": "abandoned"}));
    t.no("every act of an agent without a sponsor", e, RejectReason::SponsorNotAllowed);
}

#[test]
fn agents_without_a_human_sponsor_and_expired_sponsors_are_refused() {
    let mut p = policy();
    p.actors.get_mut(AGENT_A).unwrap().owner = None;
    p.actors.get_mut(AGENT_B).unwrap().owner = Some(fixture::ADAPTER.into());
    p.actors.get_mut(PERSON_C).unwrap().expires_at = Some(fixture::T0 + 100);
    p.actors.get_mut(AGENT_C).unwrap().owner = Some(PERSON_C.into());
    let mut t = bed_with(p);
    let i1 = issue(&mut t, "one");
    let e = t.claim(AGENT_A, &i1, "fix", None);
    assert_eq!(t.no("no sponsor", e, RejectReason::SponsorNotAllowed).detail.unwrap()["why"], "no_sponsor");
    let e = t.claim(AGENT_B, &i1, "fix", None);
    assert_eq!(t.no("adapter as sponsor", e, RejectReason::SponsorNotAllowed).detail.unwrap()["why"], "sponsor_not_human");
    let e = t.claim(AGENT_C, &i1, "fix", None);
    t.ok(e); // person-c still valid
    t.tick(200);
    let e = t.ev(AGENT_C, "note.added", Some(&i1), json!({"layer": "working", "text": "x"}));
    assert_eq!(t.no("expired sponsor", e, RejectReason::SponsorNotAllowed).detail.unwrap()["why"], "sponsor_expired");
}

#[test]
fn a_paused_agent_may_not_claim_or_renew_but_may_release() {
    let mut t = bed();
    let i1 = issue(&mut t, "one");
    let i2 = issue(&mut t, "two");
    let e = t.claim(AGENT_A, &i1, "fix", None);
    t.ok(e);
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({"lifecycle": "paused", "reason": "sponsor changed in the directory"}));
    t.ok(e);
    let e = t.claim(AGENT_A, &i2, "fix", None);
    t.no("paused claims", e, RejectReason::ActorInactive);
    let e = t.ev(AGENT_A, "claim.renewed", Some(&i1), json!({"lease_s": 1800}));
    t.no("paused renews", e, RejectReason::ActorInactive);
    let e = t.ev(AGENT_A, "note.added", Some(&i1), json!({"layer": "working", "text": "handing back"}));
    t.ok(e);
    let e = t.ev(AGENT_A, "claim.released", Some(&i1), json!({"reason": "abandoned"}));
    t.ok(e);
    // retired: nothing at all
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({"lifecycle": "retired"}));
    t.ok(e);
    let e = t.ev(AGENT_A, "note.added", Some(&i1), json!({"layer": "working", "text": "still here"}));
    t.no("retired agent writes", e, RejectReason::ActorInactive);
    // profile versions are kept; rollback = an earlier version re-set
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({}));
    t.ok(e);
    let p = org(&t).profiles[AGENT_A].clone();
    assert_eq!((p.lifecycle.as_str(), p.version, p.trust.as_deref()), ("active", 3, Some("standard")));
    let e = t.claim(AGENT_A, &i2, "fix", None);
    t.ok(e);
}

#[test]
fn profile_set_validation() {
    let mut t = bed();
    let e = t.profile(AGENT_A, "person", None, json!({}));
    t.no("kind does not match the registry role", e, RejectReason::InvalidValue);
    let e = t.profile(AGENT_A, "agent", None, json!({}));
    t.no("agent profile without a sponsor", e, RejectReason::InvalidValue);
    let e = t.profile(AGENT_A, "agent", Some(fixture::ADAPTER), json!({}));
    t.no("non-human sponsor", e, RejectReason::InvalidValue);
    let e = t.profile(PERSON, "person", Some(STEWARD), json!({}));
    t.no("a person has no sponsor", e, RejectReason::InvalidValue);
    let e = t.profile(PERSON, "person", None, json!({"trust": "review"}));
    t.no("trust on a person", e, RejectReason::InvalidValue);
    let e = t.profile(SYSTEM, "person", None, json!({}));
    t.no("the system key is not a member", e, RejectReason::InvalidValue);
    let e = t.profile(fixture::STRANGER, "person", None, json!({}));
    t.no("unregistered key", e, RejectReason::InvalidValue);
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({"lifecycle": "sleeping"}));
    t.no("unknown lifecycle", e, RejectReason::InvalidValue);
    let e = t.ev(PERSON, "project.profile_set", None, json!({"pubkey": AGENT_A, "kind": "agent", "sponsor": PERSON}));
    t.no("profiles are steward events", e, RejectReason::RoleNotAllowed);
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({"teams": ["team-b", "team-a", "team-a"], "role": "triage", "flags": {"assign_work": true}, "trust": "review", "member_id": "m-1", "org": "org-a"}));
    t.ok(e);
    let p = org(&t).profiles[AGENT_A].clone();
    assert_eq!(p.teams, vec!["team-a", "team-b"], "sorted, distinct");
    assert!(p.flags.unwrap().assign_work);
    assert!(!p.flags.unwrap().enrol_agents);
}

#[test]
fn trust_review_agent_never_signs_an_override() {
    let mut p = policy();
    p.close.override_roles.push("agent".into());
    let mut t = bed_with(p);
    let i1 = issue(&mut t, "one");
    let i2 = issue(&mut t, "two");
    let close = json!({"outcome": "done", "override": {"reason": "known false positive", "policy_clause": "P-7"}});
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({"trust": "review"}));
    t.ok(e);
    let e = t.ev(AGENT_A, "node.closed", Some(&i1), close.clone());
    let r = t.no("review agent overrides", e, RejectReason::PolicyForbids);
    assert_eq!(r.detail.unwrap()["rule"], "org.review_forbids");
    // a standard agent whose sponsor is a person: override is not the sponsor's (steward · agent here)
    let e = t.ev(AGENT_B, "node.closed", Some(&i2), close.clone());
    t.no("override its sponsor may not sign", e, RejectReason::SponsorNotAllowed);
    // a standard agent sponsored by the steward may
    let e = t.ev(AGENT_C, "node.closed", Some(&i2), close);
    t.ok(e);
}

// ---- enrolment and quorum gates ----------------------------------------------------------------

#[test]
fn enrolment_needs_a_cleared_enrol_agent_approval() {
    let mut t = bed();
    let gref = org::enrol_ref(AGENT_E);
    let node = gated_task(&mut t, PERSON_C, "enrol agent-epsilon", "enrol_agent", &gref);
    let e = t.ev(AGENT_E, "note.added", Some(&node), json!({"layer": "working", "text": "hello"}));
    t.no("not enrolled yet", e, RejectReason::UnknownActor);
    let e = t.enrol(PERSON_C, &node, AGENT_E, PERSON_C, "agent-epsilon", json!({}));
    t.no("enrolment before the approval", e, RejectReason::ApprovalRequired);
    let e = t.ev(STEWARD, "gate.cleared", Some(&node), json!({"ref": gref}));
    t.no("clearing an approval gate below quorum", e, RejectReason::ApprovalRequired);
    let e = t.approve(PERSON_C, &node, &gref);
    t.no("approver without the quorum role", e, RejectReason::RoleNotAllowed);
    let e = t.approve(AGENT_A, &node, &gref);
    t.no("an agent approves", e, RejectReason::RoleNotAllowed);
    let e = t.approve(STEWARD, &node, "agent:other");
    t.no("approval of another gate", e, RejectReason::GateMismatch);
    let e = t.approve(STEWARD, &node, &gref);
    let a = t.ok(e);
    assert_eq!(types_of(&a), vec!["gate.cleared"]);
    let g = t.log.node(&node).unwrap().gate_history.last().unwrap().clone();
    assert_eq!((g.kind.as_str(), g.approvals.len(), g.cleared_by.as_deref()), ("enrol_agent", 1, Some(SYSTEM)));
    let e = t.approve(STEWARD, &node, &gref);
    t.no("approval after the gate cleared", e, RejectReason::GateMismatch);
    // who may enrol: a steward, the sponsor itself, or an agent of the sponsor's with the flag
    let e = t.enrol(PERSON, &node, AGENT_E, PERSON_C, "agent-epsilon", json!({}));
    t.no("a person enrols for another sponsor", e, RejectReason::RoleNotAllowed);
    let e = t.enrol(AGENT_A, &node, AGENT_E, PERSON, "agent-epsilon", json!({}));
    t.no("an agent without the enrol_agents flag", e, RejectReason::RoleNotAllowed);
    let e = t.enrol(PERSON_C, &node, AGENT_E, fixture::ADAPTER, "agent-epsilon", json!({}));
    t.no("a non-human sponsor", e, RejectReason::InvalidValue);
    let e = t.enrol(PERSON_C, &node, AGENT_Z, PERSON_C, "agent-zeta", json!({}));
    t.no("a different key than the approval names", e, RejectReason::ApprovalRequired);
    let e = t.enrol(PERSON_C, &node, AGENT_E, PERSON_C, "agent-epsilon", json!({"teams": ["team-a"], "role": "fixer"}));
    t.ok(e);
    let reg = t.log.current_registry().get(AGENT_E).unwrap().clone();
    assert_eq!((reg.role.as_str(), reg.owner.as_deref(), reg.label.as_str()), ("agent", Some(PERSON_C), "agent-epsilon"));
    let p = org(&t).profiles[AGENT_E].clone();
    assert_eq!((p.kind.as_str(), p.sponsor.as_deref(), p.enrolled.as_ref().map(|x| x.node.as_str())), ("agent", Some(PERSON_C), Some(node.as_str())));
    let e = t.enrol(PERSON_C, &node, AGENT_E, PERSON_C, "agent-epsilon", json!({}));
    t.no("enrolled twice", e, RejectReason::InvalidValue);
    let i1 = issue(&mut t, "one");
    let e = t.claim(AGENT_E, &i1, "fix", None);
    t.ok(e);

    // an agent with the enrol_agents flag enrols for its own sponsor (person-c)
    let e = t.profile(AGENT_E, "agent", Some(PERSON_C), json!({"flags": {"enrol_agents": true}, "teams": ["team-a"]}));
    t.ok(e);
    let zref = org::enrol_ref(AGENT_Z);
    let node2 = gated_task(&mut t, PERSON_C, "enrol agent-zeta", "enrol_agent", &zref);
    let e = t.approve(STEWARD, &node2, &zref);
    t.ok(e);
    let e = t.enrol(AGENT_E, &node2, AGENT_Z, PERSON, "agent-zeta", json!({}));
    t.no("flagged agent enrols for another sponsor", e, RejectReason::RoleNotAllowed);
    let e = t.enrol(AGENT_E, &node2, AGENT_Z, PERSON_C, "agent-zeta", json!({}));
    t.ok(e);
    assert_eq!(t.log.current_registry().get(AGENT_Z).unwrap().owner.as_deref(), Some(PERSON_C));
}

#[test]
fn quorum_gate_needs_n_distinct_approvers_holding_a_role() {
    let mut t = bed();
    let i1 = issue(&mut t, "one");
    let e = t.gate(PERSON, &i1, "ready", "decision", "DEC-1", "T05");
    t.ok(e);
    // decision: 2 of the approvers with role person or steward
    let e = t.approve(PERSON, &i1, "DEC-1");
    let a = t.ok(e);
    assert!(types_of(&a).is_empty(), "1/2: still open");
    assert!(t.log.node(&i1).unwrap().gate.is_some());
    let e = t.approve(PERSON, &i1, "DEC-1");
    t.no("the same approver twice", e, RejectReason::InvalidValue);
    let e = t.claim(AGENT_A, &i1, "fix", None);
    t.no("a gated node is not claimable", e, RejectReason::GateOpen);
    let e = t.ev(PERSON, "gate.cleared", Some(&i1), json!({"ref": "DEC-1"}));
    t.no("clear below quorum", e, RejectReason::ApprovalRequired);
    let e = t.approve(PERSON_C, &i1, "DEC-1");
    let a = t.ok(e);
    assert_eq!(types_of(&a), vec!["gate.cleared"], "2/2: the service clears the gate");
    let g = t.log.node(&i1).unwrap().gate_history.last().unwrap().clone();
    assert_eq!(g.approvals.iter().map(|x| x.by.as_str()).collect::<Vec<_>>(), vec![PERSON, PERSON_C]);
    // gate.approved on a non-approval gate
    let e = t.mv(PERSON, &i1, "blocked", "ready", "T06");
    t.ok(e);
    let e = t.gate(PERSON, &i1, "ready", "approval", "APR-2", "T05");
    t.ok(e);
    let e = t.approve(STEWARD, &i1, "APR-2");
    t.no("approve a plain approval gate", e, RejectReason::InvalidValue);
    let e = t.ev(PERSON, "gate.cleared", Some(&i1), json!({"ref": "APR-2"}));
    t.ok(e); // a plain gate clears as before
    // an enrol_agent gate's ref names a key
    let e = t.mv(PERSON, &i1, "blocked", "ready", "T06");
    t.ok(e);
    let e = t.gate(PERSON, &i1, "ready", "enrol_agent", "someone", "T05");
    t.no("enrol_agent ref without a key", e, RejectReason::InvalidValue);
}

#[test]
fn a_quorum_policy_is_data() {
    let mut p = policy();
    p.org.approvals.get_mut("decision").unwrap().n = 1;
    p.org.approvals.get_mut("decision").unwrap().roles = vec!["steward".into()];
    let mut t = bed_with(p);
    let i1 = issue(&mut t, "one");
    let e = t.gate(PERSON, &i1, "ready", "decision", "DEC-1", "T05");
    t.ok(e);
    let e = t.approve(PERSON, &i1, "DEC-1");
    t.no("persons are not approvers under this policy", e, RejectReason::RoleNotAllowed);
    let e = t.approve(STEWARD, &i1, "DEC-1");
    assert_eq!(types_of(&t.ok(e)), vec!["gate.cleared"]);
}

// ---- scoped rules: org, team, agent, member; a forbid at any scope wins --------------------------

#[test]
fn rules_attach_at_four_scopes_and_a_forbid_anywhere_wins() {
    let mut t = bed();
    let ids: Vec<String> = (0..6).map(|k| issue(&mut t, &format!("n{k}"))).collect();
    for (pk, kind, sponsor, team) in [(AGENT_A, "agent", Some(PERSON), "team-a"), (AGENT_B, "agent", Some(PERSON), "team-b"), (PERSON, "person", None, "team-a")] {
        let e = t.profile(pk, kind, sponsor, json!({"org": "org-a", "teams": [team]}));
        t.ok(e);
    }
    // team: team-b may not claim
    let e = t.rule("team-b-no-claims", ("team", "team-b"), "forbid", &["claim.taken"]);
    t.ok(e);
    let e = t.claim(AGENT_B, &ids[0], "fix", None);
    assert_eq!(t.no("team forbid", e, RejectReason::PolicyForbids).detail.unwrap()["forbidden_by"], json!(["team-b-no-claims"]));
    let e = t.claim(AGENT_A, &ids[0], "fix", None);
    t.ok(e);
    // member: one member may not write notes; others may
    let e = t.rule("alpha-quiet", ("member", AGENT_A), "forbid", &["note.added"]);
    t.ok(e);
    let e = t.ev(AGENT_A, "note.added", Some(&ids[0]), json!({"layer": "working", "text": "x"}));
    t.no("member forbid", e, RejectReason::PolicyForbids);
    let e = t.ev(PERSON, "note.added", Some(&ids[0]), json!({"layer": "working", "text": "x"}));
    t.ok(e);
    // agent scope covers only an agent key: naming a person there does nothing
    let e = t.rule("agent-scope-on-a-person", ("agent", PERSON), "forbid", &["note.added"]);
    t.ok(e);
    let e = t.ev(PERSON, "note.added", Some(&ids[0]), json!({"layer": "working", "text": "y"}));
    t.ok(e);
    // agent permit + org forbid: the forbid wins
    let e = t.gate(PERSON, &ids[1], "ready", "approval", "APR-9", "T05");
    t.ok(e);
    let e = t.rule("alpha-may-clear", ("agent", AGENT_A), "permit", &["gate.cleared"]);
    t.ok(e);
    let e = t.rule("nobody-clears", ("org", "org-a"), "forbid", &["gate.cleared"]);
    t.ok(e);
    let e = t.ev(AGENT_A, "gate.cleared", Some(&ids[1]), json!({"ref": "APR-9"}));
    let r = t.no("org forbid over agent permit", e, RejectReason::PolicyForbids);
    assert_eq!(r.detail.unwrap()["forbidden_by"], json!(["nobody-clears"]));
    let e = t.ev(STEWARD, "gate.cleared", Some(&ids[1]), json!({"ref": "APR-9"}));
    t.no("org scope covers the steward too", e, RejectReason::PolicyForbids);
    // rules never bind the system key
    let e = t.rule("no-findings", ("org", "org-a"), "forbid", &["findings.seen"]);
    t.ok(e);
    let e = t.findings(&ids[2], "run-x", "sha-2", &["fp:n2"], &[]);
    t.ok(e);
    // an org-wide freeze cannot lock out its own repeal
    let e = t.rule("freeze", ("org", "org-a"), "forbid", &["*"]);
    t.ok(e);
    let e = t.ev(STEWARD, "note.added", Some(&ids[2]), json!({"layer": "working", "text": "frozen?"}));
    t.no("frozen", e, RejectReason::PolicyForbids);
    let e = t.ev(STEWARD, "project.rule_set", None, json!({"id": "freeze", "scope": {"kind": "org", "id": "org-a"}, "effect": "forbid", "actions": ["*"], "active": false}));
    t.ok(e);
    let e = t.ev(STEWARD, "note.added", Some(&ids[2]), json!({"layer": "working", "text": "thawed"}));
    t.ok(e);
    // permits never confer system, steward or adapter powers; `*` only in a forbid
    for (id, actions) in [("p1", vec!["evidence.attached"]), ("p2", vec!["project.policy_set"]), ("p3", vec!["*"]), ("p4", vec!["no.such_type"]), ("p5", vec![])] {
        let e = t.rule(id, ("agent", AGENT_A), "permit", &actions);
        t.no("permit beyond grantable types", e, RejectReason::InvalidValue);
    }
    let e = t.rule("bad-scope", ("galaxy", "x"), "forbid", &["note.added"]);
    t.no("unknown scope", e, RejectReason::InvalidValue);
    let rules = org(&t).rules;
    assert_eq!(rules["freeze"].version, 2);
    assert!(!rules["freeze"].active);
}

// ---- budgets, costs, incidents -----------------------------------------------------------------

#[test]
fn cost_recorded_folds_per_agent_team_goal_session_and_project_by_window() {
    let mut t = bed();
    let i1 = issue(&mut t, "one");
    let g = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&g), json!({"kind": "goal", "title": "G", "owner": PERSON, "horizon": {"from": t.now, "to": t.now + 30 * DAY}, "weight": 10, "origin": {"source": "person", "ref": "x"}}));
    t.ok(e);
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({"teams": ["team-a", "team-b"]}));
    t.ok(e);
    let month0 = month_utc(t.now);
    let e = t.cost(AGENT_A, Some(&i1), Some(&g), 300, "billed_cents", "job-1/call-1", json!({"session": "s-1", "job": "job-1"}));
    t.ok(e.clone());
    // a repeated report dedupes (same c tag, same event); a different event on the key is refused
    t.resend("same cost twice", &e);
    let e2 = t.cost(AGENT_A, Some(&i1), Some(&g), 999, "billed_cents", "job-1/call-1", json!({}));
    t.no("another cost on a used idempotency key", e2, RejectReason::Duplicate);
    // a cost may name no node; usage in tokens counts in its own unit
    let e = t.cost(AGENT_A, None, None, 1200, "tokens", "job-2/call-1", json!({"billing_type": "subscription_included"}));
    t.ok(e);
    t.tick(40 * DAY);
    let month1 = month_utc(t.now);
    assert_ne!(month0, month1);
    let e = t.cost(AGENT_A, Some(&i1), None, 50, "billed_cents", "job-3/call-1", json!({}));
    t.ok(e);
    let o = org(&t);
    let pid = fixture::PROJECT;
    assert_eq!(o.spent(&format!("agent:{AGENT_A}"), "billed_cents", "lifetime"), 350);
    assert_eq!(o.spent(&format!("agent:{AGENT_A}"), "billed_cents", &month0), 300);
    assert_eq!(o.spent(&format!("agent:{AGENT_A}"), "billed_cents", &month1), 50);
    assert_eq!(o.spent(&format!("agent:{AGENT_A}"), "tokens", "lifetime"), 1200);
    assert_eq!(o.spent("team:team-a", "billed_cents", "lifetime"), 350);
    assert_eq!(o.spent("team:team-b", "tokens", &month0), 1200);
    assert_eq!(o.spent(&format!("goal:{g}"), "billed_cents", "lifetime"), 300);
    assert_eq!(o.spent("session:s-1", "billed_cents", "lifetime"), 300);
    assert_eq!(o.spent(&format!("project:{pid}"), "billed_cents", "lifetime"), 350);
    assert_eq!(t.log.node(&i1).unwrap().event_count, 2 + 2, "issue events plus the two costs that name it");
    // validation
    let bad = |t: &mut Scenario, label: &str, agent: &str, node: Option<&str>, amount: i64, unit: &str, extra: Value| {
        let e = t.cost(agent, node, None, amount, unit, &format!("bad/{label}"), extra);
        t.no(label, e, RejectReason::InvalidValue);
    };
    bad(&mut t, "negative amount", AGENT_A, None, -1, "billed_cents", json!({}));
    bad(&mut t, "unknown unit", AGENT_A, None, 1, "dollars", json!({}));
    bad(&mut t, "unknown billing type", AGENT_A, None, 1, "tokens", json!({"billing_type": "gift"}));
    bad(&mut t, "unpriced cents", AGENT_A, None, 1, "billed_cents", json!({"unpriced": true}));
    bad(&mut t, "agent not a key", "agent-a", None, 1, "tokens", json!({}));
    bad(&mut t, "goal not a goal", AGENT_A, None, 1, "tokens", json!({"goal": i1}));
    let e = t.ev_cid(SYSTEM, "cost.recorded", None, json!({"agent": AGENT_A, "provider": "p", "biller": "b", "billing_type": "metered", "amount": 1, "unit": "tokens", "idempotency_key": "k-9"}), "c-made-up");
    t.no("c tag not derived from the idempotency key", e, RejectReason::InvalidValue);
    let e = t.ev_cid(SYSTEM, "cost.recorded", Some(&i1), json!({"agent": AGENT_A, "provider": "p", "biller": "b", "billing_type": "metered", "amount": 1, "unit": "tokens", "idempotency_key": "k-10"}), &org::cost_client_id("k-10"));
    t.no("n tag without the node field", e, RejectReason::InvalidValue);
    let e = t.cost(AGENT_A, None, None, 1, "tokens", "k-11", json!({}));
    let mut forged = e.clone();
    forged.pubkey = AGENT_A.into();
    let forged = t.keys.sign(forged);
    t.no("a cost signed by an agent", forged, RejectReason::RoleNotAllowed);
    // late reports land on closed nodes too
    let e = t.ev(STEWARD, "node.closed", Some(&i1), json!({"outcome": "done", "override": {"reason": "fixed elsewhere", "policy_clause": "P-1"}}));
    t.ok(e);
    let e = t.cost(AGENT_A, Some(&i1), None, 5, "billed_cents", "job-4/late", json!({}));
    t.ok(e);
}

#[test]
fn hard_stop_budget_refuses_claims_and_an_override_reopens_one_node() {
    let mut t = bed();
    let n: Vec<String> = (0..4).map(|k| issue(&mut t, &format!("b{k}"))).collect();
    let month = "calendar_month_utc";
    let e = t.budget("agent-a-cents", ("agent", AGENT_A), "billed_cents", month, 500, Some(80), true);
    t.ok(e);
    let e = t.claim(AGENT_A, &n[0], "fix", None);
    t.ok(e);
    let e = t.cost(AGENT_A, Some(&n[0]), None, 300, "billed_cents", "c1", json!({}));
    assert!(types_of(&t.ok(e)).is_empty());
    let e = t.cost(AGENT_A, Some(&n[0]), None, 120, "billed_cents", "c2", json!({}));
    let a = t.ok(e);
    assert_eq!(types_of(&a), vec!["note.added"], "420 ≥ 80% of 500: one warning note on the cost's node");
    assert!(a.reactions()[0].event.content.contains("80% warning"));
    let e = t.cost(AGENT_A, Some(&n[0]), None, 30, "billed_cents", "c3", json!({}));
    assert!(types_of(&t.ok(e)).is_empty(), "one warning per window");
    let e = t.cost(AGENT_A, Some(&n[0]), None, 100, "billed_cents", "c4", json!({}));
    let a = t.ok(e);
    assert_eq!(types_of(&a), vec!["project.budget_incident", "state.transitioned"], "550 ≥ 500: an incident and a budget_override gate on the work");
    let inc = org(&t).incidents[0].clone();
    assert_eq!((inc.budget.as_str(), inc.spent, inc.amount, inc.node.as_deref()), ("agent-a-cents", 550, 500, Some(n[0].as_str())));
    let w = month_utc(t.now);
    let gref = org::override_ref("agent-a-cents", &w);
    assert_eq!(t.log.node(&n[0]).unwrap().gate.as_ref().map(|g| (g.kind.clone(), g.ref_.clone())), Some(("budget_override".to_string(), gref.clone())));
    // the hard stop at claim admission
    let e = t.claim(AGENT_A, &n[1], "fix", None);
    let r = t.no("claim over an exhausted hard-stop budget", e, RejectReason::BudgetExhausted);
    assert_eq!((r.detail.as_ref().unwrap()["spent"].as_i64(), r.detail.as_ref().unwrap()["amount"].as_i64()), (Some(550), Some(500)));
    // other claimants are not covered by an agent budget
    let e = t.claim(AGENT_B, &n[1], "fix", None);
    t.ok(e);
    // claim_next skips what the budget blocks: nothing for agent-alpha
    let got = t.log.claim_next(AGENT_A, &ClaimFilter::default(), &Reservations::new(), t.now, |_| unreachable!("never asked to sign"));
    assert!(got.unwrap().is_none());
    // an override approval on the gated node lets that node (only) be claimed again
    let e = t.ev(AGENT_A, "claim.released", Some(&n[0]), json!({"reason": "abandoned"}));
    t.ok(e);
    let e = t.approve(STEWARD, &n[0], &gref);
    assert_eq!(types_of(&t.ok(e)), vec!["gate.cleared"]);
    let e = t.mv(PERSON, &n[0], "blocked", "ready", "T06");
    t.ok(e);
    let e = t.claim(AGENT_A, &n[2], "fix", None);
    t.no("still exhausted elsewhere", e, RejectReason::BudgetExhausted);
    let e = t.claim(AGENT_A, &n[0], "fix", None);
    t.ok(e);
    // the next calendar month starts a fresh window
    t.tick(35 * DAY);
    t.log.sweep(t.now);
    let e = t.claim(AGENT_A, &n[2], "fix", None);
    t.ok(e);
    // budget validation
    let e = t.budget("x", ("agent", "nobody"), "billed_cents", month, 1, None, true);
    t.no("agent budget naming no key", e, RejectReason::InvalidValue);
    let e = t.budget("x", ("project", "pj_other"), "billed_cents", month, 1, None, true);
    t.no("project budget for another project", e, RejectReason::InvalidValue);
    let e = t.budget("x", ("goal", &n[3]), "billed_cents", month, 1, None, true);
    t.no("goal budget on an issue", e, RejectReason::InvalidValue);
    let e = t.budget("x", ("team", "t"), "dollars", month, 1, None, true);
    t.no("unknown metric", e, RejectReason::InvalidValue);
    let e = t.budget("x", ("team", "t"), "tokens", "weekly", 1, None, true);
    t.no("unknown window", e, RejectReason::InvalidValue);
    let e = t.budget("x", ("team", "t"), "tokens", month, -5, None, true);
    t.no("negative amount", e, RejectReason::InvalidValue);
    let e = t.budget("x", ("team", "t"), "tokens", month, 5, Some(120), true);
    t.no("warn above 100%", e, RejectReason::InvalidValue);
}

#[test]
fn soft_goal_team_session_and_unpriced_budgets() {
    let mut t = bed();
    let n: Vec<String> = (0..6).map(|k| issue(&mut t, &format!("s{k}"))).collect();
    let g = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&g), json!({"kind": "goal", "title": "G", "owner": PERSON, "horizon": {"from": t.now, "to": t.now + 30 * DAY}, "weight": 10, "origin": {"source": "person", "ref": "x"}}));
    t.ok(e);
    let e = t.ev(PERSON, "node.linked", Some(&n[0]), json!({"edge": "serves", "to": g}));
    t.ok(e);
    let e = t.profile(AGENT_B, "agent", Some(PERSON), json!({"teams": ["team-b"]}));
    t.ok(e);
    // a soft budget exhausted does not stop claims
    let e = t.budget("soft", ("agent", AGENT_C), "billed_cents", "lifetime", 10, None, false);
    t.ok(e);
    let e = t.cost(AGENT_C, None, None, 50, "billed_cents", "soft-1", json!({}));
    let a = t.ok(e);
    assert_eq!(types_of(&a), vec!["project.budget_incident"], "an incident, no gate (no node, soft)");
    let e = t.claim(AGENT_C, &n[5], "fix", None);
    t.ok(e);
    // a goal budget covers the work serving the goal (here through a direct serves edge)
    let e = t.budget("goal-g", ("goal", &g), "billed_cents", "lifetime", 100, None, true);
    t.ok(e);
    let e = t.cost(AGENT_A, None, Some(&g), 150, "billed_cents", "goal-1", json!({}));
    t.ok(e);
    let e = t.claim(AGENT_B, &n[0], "fix", None);
    t.no("work serving an exhausted goal budget", e, RejectReason::BudgetExhausted);
    let e = t.claim(AGENT_B, &n[1], "fix", None);
    t.ok(e);
    // a team budget in tokens covers its members' claims
    let e = t.budget("team-b-tokens", ("team", "team-b"), "tokens", "lifetime", 1000, None, true);
    t.ok(e);
    let e = t.cost(AGENT_B, Some(&n[1]), None, 1000, "tokens", "team-1", json!({}));
    let a = t.ok(e);
    assert_eq!(types_of(&a), vec!["project.budget_incident", "state.transitioned"], "the cost's node is ready (claims do not move state): the system gates it (T05)");
    let e = t.claim(AGENT_B, &n[2], "fix", None);
    t.no("team budget exhausted", e, RejectReason::BudgetExhausted);
    // a session budget covers claims made in that session only
    let e = t.budget("session-s9", ("session", "s-9"), "compute_minutes", "lifetime", 5, None, true);
    t.ok(e);
    let e = t.cost(AGENT_A, None, None, 5, "compute_minutes", "sess-1", json!({"session": "s-9"}));
    t.ok(e);
    let e = t.ev(AGENT_A, "claim.taken", Some(&n[3]), json!({"intent": "fix", "session": {"session_id": "s-9"}}));
    t.no("claim in an exhausted session", e, RejectReason::BudgetExhausted);
    let e = t.ev(AGENT_A, "claim.taken", Some(&n[3]), json!({"intent": "fix", "session": {"session_id": "s-10"}}));
    t.ok(e);
    // unpriced usage blocks a billed-cents budget that says `block`, not one that says `allow`
    let e = t.ev(STEWARD, "project.budget_set", None, json!({"id": "c-cents", "scope": {"kind": "agent", "id": AGENT_C}, "metric": "billed_cents", "window": "lifetime", "amount": 1000, "hard_stop": true, "unpriced": "block"}));
    t.ok(e);
    let e = t.cost(AGENT_C, None, None, 7, "tokens", "unpriced-1", json!({"unpriced": true}));
    let a = t.ok(e);
    assert_eq!(types_of(&a), vec!["project.budget_incident", "project.budget_incident"], "both of agent-gamma's billed-cents budgets block unpriced usage (`block` is the default)");
    assert!(org(&t).incidents.iter().rev().take(2).all(|i| i.unpriced));
    let e = t.ev(AGENT_C, "claim.released", Some(&n[5]), json!({"reason": "abandoned"}));
    t.ok(e);
    let e = t.claim(AGENT_C, &n[4], "fix", None);
    assert_eq!(t.no("unpriced usage under `block`", e, RejectReason::BudgetExhausted).detail.unwrap()["unpriced"], 1);
    let e = t.ev(STEWARD, "project.budget_set", None, json!({"id": "c-cents", "scope": {"kind": "agent", "id": AGENT_C}, "metric": "billed_cents", "window": "lifetime", "amount": 1000, "hard_stop": true, "unpriced": "allow"}));
    t.ok(e);
    let e = t.claim(AGENT_C, &n[4], "fix", None);
    t.ok(e);
    // the tightest covering budget (the execution job's budget)
    let st = &t.log.state;
    let pr = st.project.as_ref().unwrap();
    let tight = org::tightest_budget(st, &pr.org, &pr.id, AGENT_C, st.nodes.get(&n[4]).unwrap(), None, "billed_cents", t.now);
    assert_eq!(tight, Some(("soft".to_string(), 0)));
    // withdrawing a budget lifts its stop
    let e = t.ev(STEWARD, "project.budget_set", None, json!({"id": "team-b-tokens", "scope": {"kind": "team", "id": "team-b"}, "metric": "tokens", "window": "lifetime", "amount": 1000, "hard_stop": true, "active": false}));
    t.ok(e);
    let e = t.claim(AGENT_B, &n[2], "fix", None);
    t.ok(e);
}

#[test]
fn month_windows_are_utc_calendar_months() {
    assert_eq!(month_utc(0), "1970-01");
    assert_eq!(month_utc(fixture::T0), "2025-10");
    assert_eq!(month_utc(951_782_400), "2000-02"); // 2000-02-29 00:00
    assert_eq!(month_utc(1_709_251_199), "2024-02"); // 2024-02-29 23:59:59
    assert_eq!(month_utc(1_709_251_200), "2024-03");
    assert_eq!(month_utc(1_735_689_599), "2024-12");
    assert_eq!(month_utc(1_735_689_600), "2025-01");
    assert_eq!(org::window_key("lifetime", 123), "lifetime");
}

// ---- the policy version on every event ---------------------------------------------------------

#[test]
fn every_event_records_its_policy_version_and_a_replay_verifies_it() {
    let mut t = bed();
    let i1 = issue(&mut t, "one");
    let v0 = t.log.events.last().unwrap().policy_version.clone().unwrap();
    let e = t.ev(AGENT_A, "note.added", Some(&i1), json!({"layer": "working", "text": "x"}));
    t.ok(e);
    assert_eq!(t.log.events.last().unwrap().policy_version.as_deref(), Some(v0.as_str()), "ordinary events do not change the version");
    // org policy events change the version from the next seq on; costs do not
    let e = t.budget("b", ("agent", AGENT_A), "billed_cents", "lifetime", 10, None, true);
    t.ok(e);
    assert_eq!(t.log.events.last().unwrap().policy_version.as_deref(), Some(v0.as_str()), "checked against the version before it");
    let e = t.cost(AGENT_A, Some(&i1), None, 1, "billed_cents", "k1", json!({}));
    t.ok(e);
    let v1 = t.log.events.last().unwrap().policy_version.clone().unwrap();
    assert_ne!(v0, v1);
    let e = t.cost(AGENT_A, Some(&i1), None, 1, "billed_cents", "k2", json!({}));
    t.ok(e);
    assert_eq!(t.log.events.last().unwrap().policy_version.as_deref(), Some(v1.as_str()));
    let e = t.rule("r", ("member", AGENT_B), "forbid", &["note.added"]);
    t.ok(e);
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({"teams": ["t"]}));
    t.ok(e);
    let doc = PolicyDoc { actors: t.log.current_registry().actors.clone(), params: Some(json!({"default_lease_s": 900})) };
    let e = t.policy_set(&doc, None);
    t.ok(e);
    let e = t.ev(AGENT_A, "note.added", Some(&i1), json!({"layer": "working", "text": "y"}));
    t.ok(e);
    let versions: std::collections::BTreeSet<String> = t.log.events.iter().map(|e| e.policy_version.clone().expect("every event records one")).collect();
    assert!(versions.len() >= 5, "{versions:?}");
    assert_eq!(t.log.verify_policy_versions(), Ok(t.log.len()));
    // reactions record it too
    assert!(t.log.events.iter().filter(|e| e.event.pubkey == SYSTEM).all(|e| e.policy_version.is_some()));
    // a tampered record is caught at its seq
    let mut evs = t.log.events.clone();
    assert_eq!(evs[5].policy_version.as_deref(), Some(v1.as_str()), "seq 6 is the first cost, after the budget");
    evs[5].policy_version = Some(v0.clone());
    let err = verify_policy_versions(&t.log.policy, &Default::default(), evs.iter(), false).unwrap_err();
    assert_eq!(err.seq, 6);
    let mut evs = t.log.events.clone();
    evs[3].policy_version = None;
    assert_eq!(verify_policy_versions(&t.log.policy, &Default::default(), evs.iter(), false).unwrap_err().seq, 4);
    assert!(verify_policy_versions(&t.log.policy, &Default::default(), evs.iter(), true).is_ok(), "a log stored before events recorded a policy version passes with allow_missing");
    // the same events under another policy document record other versions
    let mut other = policy();
    other.goals.weight_max = 99;
    let err = verify_policy_versions(&other, &Default::default(), t.log.events.iter(), false).unwrap_err();
    assert_eq!(err.seq, 1, "the document is part of every version");
}

#[test]
fn group_commit_and_one_by_one_record_the_same_versions() {
    // the fixture scenario (incl. its org section) staged into batches of several sizes
    let s = fixture::build(Policy::default_policy());
    let keys = fixture::Keyring::fixture();
    for size in [1usize, 3, 50] {
        let mut log = sharedcontext::work::Log::with_system_key(Policy::default_policy(), keys.system());
        let mut b = sharedcontext::work::Batch::new();
        for (i, e) in s.log.events.iter().enumerate() {
            log.accept_as_written(&e.event);
            log.stage(&mut b, &serde_json::to_string(&e.event).unwrap(), e.received_at).unwrap();
            if (i + 1) % size == 0 {
                use sharedcontext::work::StateStore;
                log.source.apply(std::mem::take(&mut b));
            }
        }
        use sharedcontext::work::StateStore;
        log.source.apply(b);
        assert_eq!(log.events, s.log.events, "batch size {size}");
    }
}

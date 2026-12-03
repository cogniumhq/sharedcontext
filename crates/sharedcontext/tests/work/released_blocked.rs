//! `claim.released{reason: blocked}` moves the node to `blocked` with no gate. The log checks the
//! move against the transition table at the release, as it does for `needs_input`; a node that has
//! a gate, or is `blocked` already, is not moved. The fixture carries the same rule
//! (`fixture::released_blocked_scenario`); these tests state each part on its own.

use serde_json::json;
use sharedcontext::work::fixture::{self, AGENT_A, PERSON, STEWARD};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::{release_moves_to_blocked, RELEASE_BLOCKED};
use sharedcontext::work::verify::RejectReason;

fn probe(policy: Policy) -> (fixture::Scenario, String) {
    let mut t = fixture::Scenario::new(policy);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = t.issue("probe", "high", &["fp:z1"], None, "run-1", "sha-1");
    (t, id)
}

fn claim(t: &mut fixture::Scenario, who: &str, id: &str) {
    let c = t.claim(who, id, "fix", None);
    t.ok(c);
}

#[test]
fn only_blocked_and_needs_input_releases_move_the_node() {
    for r in [RELEASE_BLOCKED, "needs_input"] {
        assert!(release_moves_to_blocked(r), "{r}");
    }
    for r in ["done", "handoff", "abandoned", ""] {
        assert!(!release_moves_to_blocked(r), "{r}");
    }
}

#[test]
fn blocked_moves_the_node_to_blocked_with_no_gate_from_every_state_a_claimed_node_can_be_in() {
    let cases: &[(&str, &[(&str, &str, &str, &str)], &str)] = &[
        ("ready", &[], "T05"),
        ("in_progress", &[(AGENT_A, "ready", "in_progress", "T03")], "T04"),
        ("in_review", &[(AGENT_A, "ready", "in_progress", "T03"), (AGENT_A, "in_progress", "in_review", "T08")], "T15"),
        ("verifying", &[(AGENT_A, "ready", "in_progress", "T03"), (AGENT_A, "in_progress", "verifying", "T12")], "T17"),
        ("backlog", &[(PERSON, "ready", "backlog", "T02")], "T18"),
    ];
    for (state, moves, row) in cases {
        let (mut t, id) = probe(Policy::default_policy());
        claim(&mut t, AGENT_A, &id);
        for (who, from, to, rule) in moves.iter() {
            let e = t.mv(who, &id, from, to, rule);
            t.ok(e);
        }
        assert_eq!(t.state_of(&id), *state);
        assert_eq!(Policy::default_policy().transition_row("issue", state, "blocked", "agent").map(|r| r.id.as_str()), Some(*row));
        let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "blocked"}));
        t.ok(e);
        let n = t.log.node(&id).unwrap();
        assert_eq!((n.state.as_str(), n.gate.is_none()), ("blocked", true), "{state} → blocked ({row}), no gate");
        assert!(n.claim.is_none() && n.last_claim_end.as_ref().unwrap().reason.as_deref() == Some("blocked"));
        assert!(n.gate_history.is_empty());
        let params = t.log.effective_params();
        assert!(!t.log.state.claimable(&params, n) && !t.log.state.ready(&params, n), "{state}: neither ready nor claimable");
        let e = t.claim(PERSON, &id, "fix", None);
        t.no("claim on a node a blocked release moved", e, RejectReason::NotClaimable);
        // anyone moves it back out (T06); it is claimable again
        let e = t.mv(PERSON, &id, "blocked", "ready", "T06");
        t.ok(e);
        assert!(t.log.state.claimable(&params, t.log.node(&id).unwrap()), "{state}: claimable again");
    }
}

#[test]
fn the_move_needs_a_policy_row_for_the_claimant_and_its_sponsor() {
    // no in_progress → blocked row: no_policy_row; the claim stays live and another reason works
    let mut p = Policy::default_policy();
    p.transitions.retain(|r| r.id != "T04");
    let (mut t, id) = probe(p);
    claim(&mut t, AGENT_A, &id);
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.ok(e);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "blocked"}));
    t.no("blocked with no in_progress → blocked row", e, RejectReason::NoPolicyRow);
    assert!(t.log.node(&id).unwrap().claim.is_some(), "a refused release leaves the claim live");
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "abandoned"}));
    t.ok(e);
    assert_eq!(t.state_of(&id), "ready", "abandoned: the lapse rule, in_progress → ready");

    // a row for other roles only: role_not_allowed
    let mut p = Policy::default_policy();
    for r in p.transitions.iter_mut().filter(|r| r.id == "T05") {
        r.roles = vec!["person".into(), "steward".into(), "system".into()];
    }
    let (mut t, id) = probe(p);
    claim(&mut t, AGENT_A, &id);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "blocked"}));
    t.no("blocked where agents may not block", e, RejectReason::RoleNotAllowed);

    // a row for agents but not for the agent's sponsor (a person): sponsor_not_allowed
    let mut p = Policy::default_policy();
    for r in p.transitions.iter_mut().filter(|r| r.id == "T05") {
        r.roles = vec!["agent".into(), "steward".into(), "system".into()];
    }
    let (mut t, id) = probe(p);
    claim(&mut t, AGENT_A, &id);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "blocked"}));
    t.no("blocked where the sponsor may not block", e, RejectReason::SponsorNotAllowed);
}

#[test]
fn a_gated_or_already_blocked_node_is_not_moved_and_needs_no_row() {
    // gated (the claimant's T05 with a gate), with no row to blocked at all: the release is accepted
    // and changes nothing
    let mut p = Policy::default_policy();
    p.transitions.retain(|r| r.to != "blocked" || r.id == "T05");
    let (mut t, id) = probe(p.clone());
    claim(&mut t, AGENT_A, &id);
    let e = t.gate(AGENT_A, &id, "ready", "approval", "APR-1", "T05");
    let gate_seq = t.ok(e).seq();
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "blocked"}));
    t.ok(e);
    let n = t.log.node(&id).unwrap();
    assert_eq!((n.state.as_str(), n.gate.as_ref().map(|g| (g.ref_.as_str(), g.opened_seq))), ("blocked", Some(("APR-1", gate_seq))), "the gate stays as it was");

    // blocked without a gate (the claimant's own T05): unchanged, and no gate is added
    let (mut t, id) = probe(p);
    claim(&mut t, AGENT_A, &id);
    let e = t.mv(AGENT_A, &id, "ready", "blocked", "T05");
    t.ok(e);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "blocked"}));
    t.ok(e);
    let n = t.log.node(&id).unwrap();
    assert_eq!((n.state.as_str(), n.gate.is_none(), n.claim.is_none()), ("blocked", true, true));

    // a fresh fold of the same log gives the same bytes
    let params = t.log.effective_params();
    let a = fold_all(&params, &t.log.events).snapshot_json(&params);
    assert_eq!(a, t.log.snapshot_json());
}

#[test]
fn a_policy_that_lapses_blocked_releases_still_ends_blocked() {
    // the lapse rule runs first (in_progress → ready), then the release's move: the node ends
    // `blocked`; the log checked the claimant's move from the state it saw (T04)
    let mut p = Policy::default_policy();
    p.claim.lapse.release_reasons.push("blocked".into());
    let (mut t, id) = probe(p.clone());
    claim(&mut t, AGENT_A, &id);
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.ok(e);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "blocked"}));
    t.ok(e);
    assert_eq!(t.state_of(&id), "blocked");
    let params = PolicyParams::from_policy(&p);
    assert_eq!(fold_all(&params, &t.log.events).snapshot_json(&params), t.log.snapshot_json());
}

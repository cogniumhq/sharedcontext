//! `claim.released{reason: needs_input}` moves the node to `blocked` with a `human_input` gate —
//! for any claimant, not only an execution gateway — and the claimant that opened a `job:` gate
//! may clear that gate with `gate.cleared{ref, reason: wait_ended}` while its claim is live; and
//! the claimant moves the node back out of `blocked` to `verifying` (row T19) or `in_review` (row
//! T20) once the gate is cleared. The fixture carries the same rules
//! (`fixture::{needs_input_scenario, return_rows_scenario}`); these tests state each one on its
//! own.

use serde_json::json;
use sharedcontext::work::fixture::{self, AGENT_A, AGENT_B, PERSON, STEWARD};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::{is_job_gate_ref, needs_input_gate_ref, WAIT_ENDED};
use sharedcontext::work::verify::RejectReason;

fn probe(policy: Policy) -> (fixture::Scenario, String) {
    let mut t = fixture::Scenario::new(policy);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = t.issue("probe", "high", &["fp:z1"], None, "run-1", "sha-1");
    (t, id)
}

/// Claim `id` as `who` and return the claim id.
fn claim(t: &mut fixture::Scenario, who: &str, id: &str) -> String {
    let c = t.claim(who, id, "fix", None);
    let cid = c.id.clone();
    t.ok(c);
    cid
}

// ---- the fold gates the node ------------------------------------------------------------------

#[test]
fn needs_input_gates_the_node_human_input_from_every_state_a_claimed_node_can_be_in() {
    // (state the node is in at the release, the moves that bring it there, the row that makes the move legal)
    let cases: &[(&str, &[(&str, &str, &str, &str)], &str)] = &[
        ("ready", &[], "T05"),
        ("in_progress", &[(AGENT_A, "ready", "in_progress", "T03")], "T04"),
        ("in_review", &[(AGENT_A, "ready", "in_progress", "T03"), (AGENT_A, "in_progress", "in_review", "T08")], "T15"),
        ("verifying", &[(AGENT_A, "ready", "in_progress", "T03"), (AGENT_A, "in_progress", "verifying", "T12")], "T17"),
        ("backlog", &[(PERSON, "ready", "backlog", "T02")], "T18"),
    ];
    for (state, moves, row) in cases {
        let (mut t, id) = probe(Policy::default_policy());
        let cid = claim(&mut t, AGENT_A, &id);
        for (who, from, to, rule) in moves.iter() {
            let e = t.mv(who, &id, from, to, rule);
            t.ok(e);
        }
        assert_eq!(t.state_of(&id), *state);
        assert!(Policy::default_policy().transition_row("issue", state, "blocked", "agent").map(|r| r.id.as_str()) == Some(*row));
        let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "needs_input"}));
        let seq = t.ok(e).seq();
        let n = t.log.node(&id).unwrap();
        let g = n.gate.as_ref().unwrap_or_else(|| panic!("{state}: no gate"));
        assert_eq!(n.state, "blocked", "{state} → blocked ({row})");
        assert_eq!((g.kind.as_str(), g.ref_.as_str(), g.opened_by.as_str(), g.opened_seq), ("human_input", needs_input_gate_ref(&cid).as_str(), AGENT_A, seq), "{state}");
        assert!(n.claim.is_none() && n.last_claim_end.as_ref().unwrap().reason.as_deref() == Some("needs_input"));
        let params = t.log.effective_params();
        assert!(!t.log.state.claimable(&params, n) && !t.log.state.ready(&params, n), "{state}: gated, neither ready nor claimable");
        // the gate is answered like any other: a person clears it, then blocked → ready
        let e = t.ev(PERSON, "gate.cleared", Some(&id), json!({"ref": needs_input_gate_ref(&cid), "reason": "use the shared form library"}));
        t.ok(e);
        let e = t.mv(PERSON, &id, "blocked", "ready", "T06");
        t.ok(e);
        assert!(t.log.state.claimable(&params, t.log.node(&id).unwrap()), "{state}: claimable again");
    }
}

#[test]
fn the_gate_ref_is_derived_from_the_claim_and_never_a_job_ref() {
    let r = needs_input_gate_ref("8e0dbe8d7dcb");
    assert_eq!(r, "claim:8e0dbe8d7dcb");
    assert!(!is_job_gate_ref(&r));
    assert!(is_job_gate_ref("job:job-1/review") && is_job_gate_ref("job:j/ask:step/1"));
    assert!(!is_job_gate_ref("job:") && !is_job_gate_ref("job:j") && !is_job_gate_ref("job:/x") && !is_job_gate_ref("job:j/") && !is_job_gate_ref("APR-17"));
}

#[test]
fn a_node_already_gated_keeps_its_gate_and_the_fold_stays_deterministic() {
    // the pre-gate of an older execution gateway gated the node: gate first, then the release
    let (mut t, id) = probe(Policy::default_policy());
    claim(&mut t, AGENT_A, &id);
    let pre = "job:job-0001/needs_input";
    let e = t.gate(AGENT_A, &id, "ready", "human_input", pre, "T05");
    let gate_seq = t.ok(e).seq();
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "needs_input"}));
    t.ok(e);
    let n = t.log.node(&id).unwrap();
    assert_eq!(n.state, "blocked");
    assert_eq!(n.gate.as_ref().map(|g| (g.ref_.as_str(), g.opened_seq)), Some((pre, gate_seq)), "no second gate: the open one stays as it was");
    assert!(n.gate_history.is_empty());
    // a fresh fold of the same log (store rebuild, a second implementation) gives the same bytes
    let params = PolicyParams::from_policy(&Policy::default_policy());
    let a = fold_all(&params, &t.log.events).snapshot_json(&params);
    let b = fold_all(&params, &t.log.events).snapshot_json(&params);
    assert_eq!(a, b);
    assert_eq!(a, t.log.snapshot_json());
}

#[test]
fn a_blocked_node_without_a_gate_only_gains_one() {
    // the claimant blocked the node without a gate (T05), then releases for input: no move, a gate
    let (mut t, id) = probe(Policy::default_policy());
    let cid = claim(&mut t, AGENT_A, &id);
    let e = t.mv(AGENT_A, &id, "ready", "blocked", "T05");
    t.ok(e);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "needs_input"}));
    t.ok(e);
    let n = t.log.node(&id).unwrap();
    assert_eq!((n.state.as_str(), n.gate.as_ref().map(|g| g.ref_.clone())), ("blocked", Some(needs_input_gate_ref(&cid))));
}

#[test]
fn other_release_reasons_do_not_gate() {
    // `blocked` moves the node with no gate (`tests/work/released_blocked.rs`)
    for reason in ["done", "abandoned"] {
        let (mut t, id) = probe(Policy::default_policy());
        claim(&mut t, AGENT_A, &id);
        let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": reason}));
        t.ok(e);
        let n = t.log.node(&id).unwrap();
        assert!(n.gate.is_none() && n.state == "ready", "{reason}");
    }
}

#[test]
fn the_move_needs_a_policy_row_for_the_claimant_and_its_sponsor() {
    // without T17 the release from verifying is refused like the claimant's own transition would be
    let mut p = Policy::default_policy();
    p.transitions.retain(|r| r.id != "T17");
    let (mut t, id) = probe(p);
    claim(&mut t, AGENT_A, &id);
    for (from, to, rule) in [("ready", "in_progress", "T03"), ("in_progress", "verifying", "T12")] {
        let e = t.mv(AGENT_A, &id, from, to, rule);
        t.ok(e);
    }
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "needs_input"}));
    t.no("needs_input with no verifying → blocked row", e, RejectReason::NoPolicyRow);
    // the claimant can still release for another reason
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "abandoned"}));
    t.ok(e);
    assert_eq!(t.state_of(&id), "verifying");

    // a row for other roles only: role_not_allowed
    let mut p = Policy::default_policy();
    for r in p.transitions.iter_mut().filter(|r| r.id == "T05") {
        r.roles = vec!["person".into(), "steward".into(), "system".into()];
    }
    let (mut t, id) = probe(p);
    claim(&mut t, AGENT_A, &id);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "needs_input"}));
    t.no("needs_input where agents may not block", e, RejectReason::RoleNotAllowed);

    // a row for agents but not for the agent's sponsor (a person): sponsor_not_allowed
    let mut p = Policy::default_policy();
    for r in p.transitions.iter_mut().filter(|r| r.id == "T05") {
        r.roles = vec!["agent".into(), "steward".into(), "system".into()];
    }
    let (mut t, id) = probe(p);
    claim(&mut t, AGENT_A, &id);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "needs_input"}));
    t.no("needs_input where the sponsor may not block", e, RejectReason::SponsorNotAllowed);

    // an already gated node is not moved, so no row is needed
    let mut p = Policy::default_policy();
    p.transitions.retain(|r| r.id != "T17");
    let (mut t, id) = probe(p);
    claim(&mut t, AGENT_A, &id);
    let e = t.gate(AGENT_A, &id, "ready", "approval", "job:job-9/review", "T05");
    t.ok(e);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "needs_input"}));
    t.ok(e);
}

// ---- the claimant clears its own job gate -------------------------------------------------------

/// A claimed node in progress with a `job:` gate the claimant opened.
fn job_gated() -> (fixture::Scenario, String, &'static str) {
    let (mut t, id) = probe(Policy::default_policy());
    claim(&mut t, AGENT_A, &id);
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.ok(e);
    let jg = "job:job-0007/review";
    let e = t.gate(AGENT_A, &id, "in_progress", "approval", jg, "T04");
    t.ok(e);
    (t, id, jg)
}

#[test]
fn the_claimant_clears_a_job_gate_it_opened_with_wait_ended() {
    let (mut t, id, jg) = job_gated();
    let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": jg, "reason": WAIT_ENDED}));
    t.ok(e);
    let n = t.log.node(&id).unwrap();
    assert!(n.gate.is_none());
    let g = n.gate_history.last().unwrap();
    assert_eq!((g.ref_.as_str(), g.cleared_by.as_deref()), (jg, Some(AGENT_A)));
    assert_eq!(n.state, "blocked", "gate.cleared leaves the node blocked until moved");
    let e = t.mv(AGENT_A, &id, "blocked", "in_progress", "T07");
    t.ok(e);
}

#[test]
fn the_narrow_rule_refuses_everything_else() {
    // another reason, or none: the agent role may not sign gate.cleared
    let (mut t, id, jg) = job_gated();
    let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": jg, "reason": "approved"}));
    t.no("own job gate, another reason", e, RejectReason::RoleNotAllowed);
    let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": jg}));
    t.no("own job gate, no reason", e, RejectReason::RoleNotAllowed);
    // another agent, wait_ended: not the claimant
    let e = t.ev(AGENT_B, "gate.cleared", Some(&id), json!({"ref": jg, "reason": WAIT_ENDED}));
    t.no("another agent", e, RejectReason::NotClaimant);
    // the wrong ref is still a mismatch
    let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": "job:job-0007/other", "reason": WAIT_ENDED}));
    t.no("wrong ref", e, RejectReason::GateMismatch);
    // no live claim: the claim ended (released with the gate still open)
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "abandoned"}));
    t.ok(e);
    let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": jg, "reason": WAIT_ENDED}));
    t.no("no live claim", e, RejectReason::NoLiveClaim);

    // a gate the claimant opened that is not a job: gate
    let (mut t, id) = probe(Policy::default_policy());
    claim(&mut t, AGENT_A, &id);
    let e = t.gate(AGENT_A, &id, "ready", "human_input", "INPUT-1", "T05");
    t.ok(e);
    let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": "INPUT-1", "reason": WAIT_ENDED}));
    t.no("not a job gate", e, RejectReason::RoleNotAllowed);

    // someone else's job: gate on the claimed node (a person gated it, T05)
    let (mut t, id) = probe(Policy::default_policy());
    claim(&mut t, AGENT_A, &id);
    let e = t.gate(PERSON, &id, "ready", "approval", "job:job-0008/review", "T05");
    t.ok(e);
    let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": "job:job-0008/review", "reason": WAIT_ENDED}));
    t.no("someone else's job gate", e, RejectReason::RoleNotAllowed);

    // the needs_input gate (claim:<id>) is never the claimant's to clear
    let (mut t, id) = probe(Policy::default_policy());
    let cid = claim(&mut t, AGENT_A, &id);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "needs_input"}));
    t.ok(e);
    let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": needs_input_gate_ref(&cid), "reason": WAIT_ENDED}));
    t.no("the needs_input gate after the release", e, RejectReason::NoLiveClaim);
}

#[test]
fn general_authority_is_unchanged() {
    // a person or a steward clears any gate, wait_ended or not
    let (mut t, id, jg) = job_gated();
    let e = t.ev(PERSON, "gate.cleared", Some(&id), json!({"ref": jg, "reason": WAIT_ENDED}));
    t.ok(e);
    let (mut t, id) = probe(Policy::default_policy());
    claim(&mut t, AGENT_A, &id);
    let e = t.gate(PERSON, &id, "ready", "approval", "APR-1", "T05");
    t.ok(e);
    let e = t.ev(STEWARD, "gate.cleared", Some(&id), json!({"ref": "APR-1", "reason": WAIT_ENDED}));
    t.ok(e);
}

#[test]
fn a_scoped_forbid_or_a_qualified_policy_entry_still_wins() {
    // `gate.cleared:wait_ended` is a qualifier like `node.closed:override`: a review-trust agent
    // refused it by `org.review_forbids` gets policy_forbids, not the narrow rule
    let mut p = Policy::default_policy();
    p.org.review_forbids.push("gate.cleared:wait_ended".into());
    let (mut t, id) = probe(p);
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({"org": "org-a", "teams": ["team-a"], "trust": "review"}));
    t.ok(e);
    claim(&mut t, AGENT_A, &id);
    let e = t.gate(AGENT_A, &id, "ready", "approval", "job:job-0009/review", "T05");
    t.ok(e);
    let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": "job:job-0009/review", "reason": WAIT_ENDED}));
    t.no("review trust, qualified forbid", e, RejectReason::PolicyForbids);
    // a scoped forbid on gate.cleared for the agent wins too
    let (mut t, id) = probe(Policy::default_policy());
    let e = t.rule("no-clears", ("agent", AGENT_A), "forbid", &["gate.cleared"]);
    t.ok(e);
    claim(&mut t, AGENT_A, &id);
    let e = t.gate(AGENT_A, &id, "ready", "approval", "job:job-0010/review", "T05");
    t.ok(e);
    let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": "job:job-0010/review", "reason": WAIT_ENDED}));
    t.no("scoped forbid", e, RejectReason::PolicyForbids);
}

// ---- return rows T19, T20 ----------------------------------------------------------------------

#[test]
fn the_claimant_moves_the_node_back_to_verifying_or_in_review_and_no_one_else_may() {
    // (state the gate was opened from, the moves that bring the node there, the row out, the row back)
    let cases: &[(&str, &[(&str, &str, &str)], &str, &str)] = &[
        ("verifying", &[("ready", "in_progress", "T03"), ("in_progress", "verifying", "T12")], "T17", "T19"),
        ("in_review", &[("ready", "in_progress", "T03"), ("in_progress", "in_review", "T08")], "T15", "T20"),
    ];
    let p = Policy::default_policy();
    for (state, moves, out, back) in cases {
        for role in ["agent", "person", "steward"] {
            let r = p.transition_row("issue", "blocked", state, role).unwrap_or_else(|| panic!("{state}: no row for {role}"));
            assert_eq!((r.id.as_str(), r.claimant_only), (*back, true), "{state}, {role}");
        }
        assert!(p.transition_row("issue", "blocked", state, "system").is_none() && p.transition_row("issue", "blocked", state, "adapter").is_none());
        let (mut t, id) = probe(Policy::default_policy());
        claim(&mut t, AGENT_A, &id);
        for (from, to, rule) in moves.iter() {
            let e = t.mv(AGENT_A, &id, from, to, rule);
            t.ok(e);
        }
        let jg = "job:job-0011/review";
        let e = t.gate(AGENT_A, &id, state, "approval", jg, out);
        t.ok(e);
        let e = t.mv(AGENT_A, &id, "blocked", state, back);
        t.no("back while the gate is open", e, RejectReason::GateOpen);
        let e = t.ev(AGENT_A, "gate.cleared", Some(&id), json!({"ref": jg, "reason": WAIT_ENDED}));
        t.ok(e);
        let e = t.mv(AGENT_B, &id, "blocked", state, back);
        t.no("another agent moves it back", e, RejectReason::NotClaimant);
        let e = t.mv(PERSON, &id, "blocked", state, back);
        t.no("a person without the claim moves it back", e, RejectReason::NotClaimant);
        let e = t.mv(AGENT_A, &id, "blocked", state, back);
        t.ok(e);
        let n = t.log.node(&id).unwrap();
        assert_eq!((n.state.as_str(), n.gate.is_none(), n.claim.as_ref().map(|c| c.holder.as_str())), (*state, true, Some(AGENT_A)), "{back}");

        // once the claim has ended, nobody returns the node this way; blocked → ready (T06) remains
        let (mut t, id) = probe(Policy::default_policy());
        claim(&mut t, AGENT_A, &id);
        for (from, to, rule) in moves.iter() {
            let e = t.mv(AGENT_A, &id, from, to, rule);
            t.ok(e);
        }
        let e = t.mv(AGENT_A, &id, state, "blocked", out);
        t.ok(e);
        let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "blocked"}));
        t.ok(e);
        let e = t.mv(AGENT_A, &id, "blocked", state, back);
        t.no("the former claimant", e, RejectReason::NoLiveClaim);
        let e = t.mv(PERSON, &id, "blocked", "ready", "T06");
        t.ok(e);
    }
    // a change keeps its own row back to in_review (kind-specific rows win over `*`)
    for role in ["agent", "person", "steward", "adapter", "system"] {
        assert_eq!(p.transition_row("change", "blocked", "in_review", role).map(|r| r.id.as_str()), Some("C04"), "{role}");
    }
}

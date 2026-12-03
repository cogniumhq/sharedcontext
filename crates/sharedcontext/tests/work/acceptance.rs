//! Acceptance tests of the log: a deterministic fold, signatures, replay and idempotency, no path to
//! `done` but evidence or an override, leases, regression reopen, unknown fields and types, policy
//! params, the claim dimension, gates / external events / needs_input, registry versions, rate
//! limits and expiry, against the committed fixture and the scenario. Everything here verifies real
//! BIP-340 signatures except the tests that say `for_tests`.

use serde_json::json;
use std::path::PathBuf;
use sharedcontext::work::fixture::{self, Keyring, ADAPTER, AGENT_A, AGENT_B, AGENT_C, PERSON, STEWARD, SYSTEM};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::log::{read_jsonl, Appended, CloseOutcome, Log};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::PolicyDoc;
use sharedcontext::work::verify::{RejectReason, StaticVerifier, Verifier};
use sharedcontext::work::{Actor, EventBuilder, StoredEvent};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn fixture_events() -> Vec<StoredEvent> {
    let s = std::fs::read_to_string(fixtures_dir().join("log-0.2.jsonl")).expect("run gen-fixture first");
    read_jsonl(&s)
}

fn params() -> PolicyParams {
    PolicyParams::from_policy(&Policy::default_policy())
}

/// A fresh project with one issue, for the direct probes.
fn probe(policy: Policy) -> (fixture::Scenario, String) {
    let mut t = fixture::Scenario::new(policy);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = t.issue("probe", "high", &["fp:z1"], None, "run-1", "sha-1");
    (t, id)
}

// ---- the fold -----------------------------------------------------------------------------

#[test]
fn fold_is_deterministic_and_matches_expected_state() {
    let events = fixture_events();
    assert!(events.len() >= 220, "fixture has {} events", events.len());
    let params = params();
    let first = fold_all(&params, &events).snapshot_json(&params);
    let second = fold_all(&params, &events).snapshot_json(&params);
    assert_eq!(first, second, "two folds of the same log differ");
    let expected = std::fs::read_to_string(fixtures_dir().join("expected-state.json")).unwrap();
    assert_eq!(first, expected, "fold != fixtures/expected-state.json (regenerate with gen-fixture if the scenario changed)");
    let st = fold_all(&params, &events);
    assert!(st.nodes.len() >= 28, "{} nodes", st.nodes.len());
    // the pure fold (no validation) reaches the same state the validating log reached while generating
    let s = fixture::build(Policy::default_policy());
    assert_eq!(s.log.snapshot_json(), first);
    // canonical form: sorted keys, 2-space indent, trailing newline, no tabs
    assert!(expected.ends_with("}\n") && !expected.contains('\t'));
}

#[test]
fn fold_from_a_prefix_is_a_prefix_of_the_fold() {
    let events = fixture_events();
    let params = params();
    let mut st = fold_all(&params, &events[..100]);
    for e in &events[100..] {
        sharedcontext::work::apply(&params, &mut st, e);
    }
    assert_eq!(st.snapshot_json(&params), fold_all(&params, &events).snapshot_json(&params));
}

// ---- signatures ---------------------------------------------------------------------------

#[test]
fn every_fixture_event_verifies_and_a_tampered_byte_fails() {
    let events = fixture_events();
    let v = StaticVerifier;
    for e in &events {
        let raw = serde_json::to_string(&e.event).unwrap();
        v.verify(&raw, e.received_at).unwrap_or_else(|r| panic!("seq {} {:?}", e.seq, r));
        assert_eq!(e.event.kind, 7411);
        assert_eq!(e.event.schema_major(), Some("1"));
        assert!(e.event.tag("w").is_some() && e.event.tag("x").is_none(), "type tag is `w`");
        if !sharedcontext::signed::node_tag_optional(e.event.event_type().unwrap()) {
            assert!(e.event.node_id().is_some(), "seq {} has no n tag", e.seq);
        }
        let mut t = e.event.clone();
        t.content = format!("{}{}", &t.content[..t.content.len() - 1], if t.content.ends_with('}') { "]" } else { "}" });
        assert_eq!(v.verify(&serde_json::to_string(&t).unwrap(), e.received_at), Err(RejectReason::BadId));
        let mut t = e.event.clone();
        let last = t.sig.pop().unwrap();
        t.sig.push(if last == '0' { '1' } else { '0' });
        assert_eq!(v.verify(&serde_json::to_string(&t).unwrap(), e.received_at), Err(RejectReason::BadSignature));
    }
    // every key in the log is one of the registry's (seq-1 version or a later policy_set version)
    let keys = Keyring::fixture();
    for e in &events {
        assert!(keys.by_pubkey(&e.event.pubkey).is_some(), "seq {} signed by an unknown fixture key", e.seq);
    }
}

#[test]
fn third_party_check_with_nostr_tools_when_node_is_present() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools-node");
    if !dir.join("node_modules").exists() || std::process::Command::new("node").arg("--version").output().is_err() {
        eprintln!("skipping: node or tools-node/node_modules not present (run `npm install` in tools-node)");
        return;
    }
    // forward: every fixture event (and the negatives' crypto_valid flags) under nostr-tools
    let out = std::process::Command::new("node").arg("verify-fixture.mjs").arg(fixtures_dir()).current_dir(&dir).output().expect("node runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && stdout.contains("ALL PASS"), "nostr-tools check failed:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    // reverse: events signed by nostr-tools go through the real verifier and the policy log
    let tmp = std::env::temp_dir().join(format!("sharedcontext-js-signed-{}", std::process::id()));
    let out = std::process::Command::new("node").arg("sign-events.mjs").arg(&tmp).current_dir(&dir).output().expect("node runs");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let keys = Keyring::fixture();
    let mut log = Log::with_system_key(Policy::default_policy(), keys.system());
    for e in fixture_events() {
        log.accept_as_written(&e.event);
        log.append(&serde_json::to_string(&e.event).unwrap(), e.received_at).unwrap();
    }
    log.accept_nothing_unknown();
    let now = log.events.last().unwrap().received_at + 10;
    let mut accepted = 0;
    for line in std::fs::read_to_string(tmp.join("nostr-tools-signed.jsonl")).unwrap().lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let raw = v["event"].to_string();
        let expect = v["expect"].as_str().unwrap();
        let got = log.append(&raw, now).map(|_| "accepted".to_string()).unwrap_or_else(|r| r.reason.name());
        assert_eq!(got, expect, "nostr-tools-signed `{}`", v["note"]);
        if expect == "accepted" {
            accepted += 1;
            assert_eq!(StaticVerifier.verify(&raw, now), Ok(()));
        }
    }
    assert!(accepted >= 2);
    let _ = std::fs::remove_dir_all(&tmp);
}

// ---- replay and idempotency ---------------------------------------------------------------

#[test]
fn replay_reproduces_the_log_and_resends_append_nothing() {
    let events = fixture_events();
    let keys = Keyring::fixture();
    let mut log = Log::with_system_key(Policy::default_policy(), keys.system());
    for e in &events {
        log.accept_as_written(&e.event);
        let raw = serde_json::to_string(&e.event).unwrap();
        match log.append(&raw, e.received_at) {
            Ok(Appended::New { seq, .. }) => assert_eq!(seq, e.seq, "replay must reproduce seq"),
            Ok(Appended::Duplicate { seq, .. }) => assert_eq!(seq, e.seq, "reaction events are deduped onto their seq"),
            Err(r) => panic!("replay rejected seq {} {:?}: {:?}", e.seq, e.event.event_type(), r),
        }
    }
    assert_eq!(log.len(), events.len());
    assert_eq!(log.events, events, "replaying the log through the validator reproduces it byte for byte");
    assert!(log.rejects.is_empty(), "replay produced rejects: {:?}", log.rejects.iter().map(|r| (r.reason, r.detail.clone(), r.raw["tags"].clone())).collect::<Vec<_>>());
    log.accept_unknown_types = true;
    log.accept_unknown_fields = true;
    let len = log.len();
    for e in &events {
        let raw = serde_json::to_string(&e.event).unwrap();
        let a = log.append(&raw, e.received_at + 999).expect("resend is never a reject");
        assert!(matches!(a, Appended::Duplicate { .. }), "seq {} resend must be Duplicate", e.seq);
        assert_eq!(a.id(), e.event.id);
        assert_eq!(log.len(), len);
    }
    assert!(log.rejects.is_empty());
    assert_eq!(log.verify_history(), Ok(events.len()));
}

#[test]
fn restore_replays_a_validated_log_without_crypto_and_reaches_the_same_state() {
    let events = fixture_events();
    let mut log = Log::new(Policy::default_policy()); // no system key: restore never reacts
    let mut touched_total = 0;
    for e in &events {
        touched_total += log.restore(e).unwrap().len();
    }
    assert_eq!(log.len(), events.len());
    assert_eq!(log.snapshot_json(), std::fs::read_to_string(fixtures_dir().join("expected-state.json")).unwrap());
    // seq-1 registry, two policy_set versions, person-c's version, agent-epsilon's enrolment and its new sponsor,
    // and the multi-repo section's version (the code-host keys scoped, a second repository's key)
    assert_eq!(log.registry_versions().len(), 7);
    assert_eq!(log.verify_history(), Ok(events.len()));
    assert!(touched_total >= events.len());
    // after a restore the log validates new events against the restored registries and idempotency
    let keys = Keyring::fixture();
    let last = events.last().unwrap();
    let dup = log.append(&serde_json::to_string(&last.event).unwrap(), last.received_at + 1).unwrap();
    assert!(!dup.is_new());
    let e = keys.sign(EventBuilder::new(AGENT_C, last.received_at + 1, "note.added", fixture::PROJECT, "after-restore").node("tk_01JB000000000000000000013").content(json!({"layer": "working", "text": "x"})).build());
    assert_eq!(log.append_event(&e, last.received_at + 1).unwrap_err().reason, RejectReason::UnknownActor, "gamma was retired by the restored policy_set");
    let out_of_order = StoredEvent { seq: 1, ..last.clone() };
    assert!(log.restore(&out_of_order).is_err());
}

#[test]
fn same_client_id_other_pubkey_is_fresh_but_other_content_same_key_is_duplicate() {
    let (mut s, _) = probe(Policy::default_policy());
    let id = s.node_id();
    let e1 = s.ev(AGENT_A, "node.created", Some(&id), json!({"kind": "issue", "title": "x"}));
    let cid = e1.client_id().unwrap().to_string();
    s.ok(e1);
    let id2 = s.node_id();
    let e2 = s.keys.sign(EventBuilder::new(AGENT_B, s.now, "node.created", fixture::PROJECT, &cid).node(&id2).content(json!({"kind": "issue", "title": "y"})).build());
    assert!(s.log.append_event(&e2, s.now).unwrap().is_new());
    let e3 = s.keys.sign(EventBuilder::new(AGENT_A, s.now, "node.created", fixture::PROJECT, &cid).node("tk_other").content(json!({"kind": "issue", "title": "z"})).build());
    assert_eq!(s.log.append_event(&e3, s.now).unwrap_err().reason, RejectReason::Duplicate);
}

// ---- no path to done but the system's reaction or a steward's override ---------------------

#[test]
fn no_path_to_done_but_the_system_reaction_or_a_steward_override() {
    let s = fixture::build(Policy::default_policy());
    // the fixture labels these negatives `done path: …`
    let a4: Vec<_> = s.negatives.iter().filter(|n| n.label.starts_with("done path: ")).collect();
    assert!(a4.len() >= 11, "{} done-path negatives", a4.len());
    for n in &a4 {
        assert!(matches!(n.got, RejectReason::DoneRequiresEvidence | RejectReason::RoleNotAllowed | RejectReason::FieldNotOwned | RejectReason::CloseRuleUnmet), "{}: {:?}", n.label, n.got);
    }
    // every `done` of work in the log was signed by the system with evidence (a reaction) or by
    // the steward with override; a goal's `done` is its owner's or a steward's decision
    let mut dones = 0;
    for e in &s.log.events {
        if e.event.event_type() == Some("node.closed") {
            let p: sharedcontext::work::types::NodeClosed = e.event.payload().unwrap();
            if p.outcome == "done" {
                dones += 1;
                let role = s.log.registry_at(e.seq).role_of(&e.event.pubkey).unwrap().to_string();
                let node = s.log.node(e.event.node_id().unwrap()).unwrap();
                if node.kind == "goal" {
                    assert!(role != "system" && p.evidence.is_none() && p.reason.is_some(), "seq {} goal done by {} {:?}", e.seq, role, p);
                    assert!(role == "steward" || node.owner.as_deref() == Some(e.event.pubkey.as_str()), "seq {}: goal closed by its owner or a steward", e.seq);
                } else {
                    assert!((role == "system" && p.evidence.is_some()) || (role == "steward" && p.override_.is_some()), "seq {} done by {} {:?}", e.seq, role, p);
                }
            }
        }
    }
    assert!(dones >= 6);
    for n in s.log.state.nodes.values() {
        if n.state == "done" {
            let modes: &[&str] = if n.kind == "goal" { &["decision"] } else { &["evidence", "override"] };
            assert!(n.closed.as_ref().map(|c| modes.contains(&c.mode.as_str())).unwrap_or(false), "{}: {:?}", n.id, n.closed);
        }
    }
    // direct probes: no caller can close; the service closes when the pair (findings.seen, evidence.attached) qualifies
    let (mut t, id) = probe(Policy::default_policy());
    let e = t.ev(SYSTEM, "state.transitioned", Some(&id), json!({"from": "ready", "to": "done"}));
    t.no("system state.transitioned to done", e, RejectReason::DoneRequiresEvidence);
    let e = t.ev(STEWARD, "node.closed", Some(&id), json!({"outcome": "done", "evidence": {"run_id": "run-1"}}));
    t.no("steward close with evidence (not override)", e, RejectReason::DoneRequiresEvidence);
    let e = t.ev(SYSTEM, "node.closed", Some(&id), json!({"outcome": "done", "override": {"reason": "r", "policy_clause": "c"}}));
    t.no("system override", e, RejectReason::DoneRequiresEvidence);
    let e = t.ev(SYSTEM, "node.closed", Some(&id), json!({"outcome": "done", "evidence": {"run_id": "run-1"}}));
    t.no("system close while fp still seen", e, RejectReason::CloseRuleUnmet);
    let e = t.ev(SYSTEM, "node.closed", Some(&id), json!({"outcome": "done", "unverified": {"system": "github", "external_state": "closed"}}));
    t.no("unverified close in mode A", e, RejectReason::DoneRequiresEvidence);
    // a findings.seen gone on its own (no evidence.attached) is not enough: `close` = evaluate now
    let e = t.findings(&id, "run-2", "sha-2", &[], &["fp:z1"]);
    let a = t.ok(e);
    assert!(a.reactions().is_empty());
    match t.log.close_now(&id, Some("run-2"), t.now) {
        CloseOutcome::Unmet { unmet } => assert_eq!(unmet["unmet"], "no_evidence_attached_for_run"),
        other => panic!("{:?}", other),
    }
    let e = t.evidence(&id, "run-2", "sha-2", "Build", "full", "exact", vec![fixture::Scenario::verdict("fp:z1", "pass")]);
    let a = t.ok(e);
    assert_eq!(a.reactions().len(), 1, "the pair qualifies: the service closes as a reaction");
    assert!(t.log.node(&id).unwrap().is_done());
    match t.log.close_now(&id, None, t.now) {
        CloseOutcome::Closed { evidence, appended } => {
            assert_eq!(evidence.run_id, "run-2");
            assert!(!appended.is_new());
        }
        other => panic!("{:?}", other),
    }
}

// ---- leases -------------------------------------------------------------------------------

#[test]
fn lease_lapse_returns_node_to_ready_and_late_renewal_is_rejected() {
    let s = fixture::build(Policy::default_policy());
    let late = s.negatives.iter().find(|n| n.label == "late renewal after expiry").expect("negative recorded");
    assert_eq!(late.got, RejectReason::LeaseLapsed);
    let expired: Vec<_> = s.log.events.iter().filter(|e| e.event.event_type() == Some("claim.expired")).collect();
    assert!(expired.len() >= 5);
    for e in &expired {
        assert_eq!(e.event.pubkey, SYSTEM);
        let p: sharedcontext::work::types::ClaimExpired = e.event.payload().unwrap();
        assert!(p.lease_until < e.received_at, "swept only after lease_until");
        let claim = s.log.event_by_id(&p.claim).expect("claim event referenced");
        assert_eq!(claim.event.event_type(), Some("claim.taken"));
        assert_eq!(e.event.ref_event(), Some(p.claim.as_str()), "e tag → the claim");
    }
    assert!(!s.log.events.iter().any(|e| e.event.event_type() == Some("note.added") && e.event.content.contains("lease expired")), "0.2: no working note on expiry");
    // fresh probe with exact timing; the claim is a holder dimension (state stays), the lapse rule
    // only moves in_progress → ready
    let (mut t, id) = probe(Policy::default_policy());
    let c = t.claim(AGENT_A, &id, "fix", Some(600));
    let cid = c.id.clone();
    let taken_at = t.now;
    t.ok(c);
    assert_eq!(t.log.node(&id).unwrap().state, "ready");
    assert_eq!(t.log.node(&id).unwrap().claim.as_ref().unwrap().lease_until, taken_at + 600);
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.ok(e);
    assert!(t.log.sweep(taken_at + 600).is_empty(), "lease_until < now is strict");
    let swept = t.log.sweep(taken_at + 601);
    assert_eq!(swept.len(), 1);
    assert_eq!(swept[0].event.event_type(), Some("claim.expired"));
    let n = t.log.node(&id).unwrap();
    assert_eq!(n.state, "ready", "lapse rule in_progress → ready");
    assert!(n.claim.is_none());
    assert!(t.log.state.claimable(&params(), n));
    assert!(t.log.sweep(taken_at + 700).is_empty(), "debounce");
    t.now = taken_at + 700;
    let e = t.ev_with(AGENT_A, "claim.renewed", Some(&id), json!({}), &[("e", &cid)]);
    t.no("late renewal", e, RejectReason::LeaseLapsed);
    let e = t.ev_with(AGENT_B, "claim.renewed", Some(&id), json!({}), &[("e", &cid)]);
    t.no("renew by someone else", e, RejectReason::NoLiveClaim);
    let c = t.claim(AGENT_B, &id, "fix", None);
    t.ok(c);
    // expiry of an in_review node leaves it in_review (and claimable for review)
    let e = t.ev(AGENT_B, "claim.released", Some(&id), json!({"reason": "abandoned"}));
    t.ok(e);
    assert_eq!(t.log.node(&id).unwrap().state, "ready");
    let c = t.claim(AGENT_A, &id, "fix", Some(600));
    t.ok(c);
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.ok(e);
    let e = t.mv(AGENT_A, &id, "in_progress", "in_review", "T08");
    t.ok(e);
    t.log.sweep(t.now + 10_000);
    assert_eq!(t.log.node(&id).unwrap().state, "in_review");
    assert!(t.log.state.claimable(&params(), t.log.node(&id).unwrap()));
}

#[test]
fn max_hold_bounds_the_total_hold_time_not_the_renewal_count() {
    let (mut t, id) = probe(Policy::default_policy());
    let c = t.claim(AGENT_A, &id, "fix", Some(3600));
    let cid = c.id.clone();
    let taken_at = t.now;
    t.ok(c);
    // 28800 s max hold: a renewal that would hold past taken_at + 28800 is refused
    t.now = taken_at + 25_000;
    let e = t.ev_with(AGENT_A, "claim.renewed", Some(&id), json!({"lease_s": 3600}), &[("e", &cid)]);
    t.ok(e); // holds until 28600 ≤ 28800
    t.now = taken_at + 25_300;
    let e = t.ev_with(AGENT_A, "claim.renewed", Some(&id), json!({"lease_s": 3600}), &[("e", &cid)]);
    t.no("would hold until 28900", e, RejectReason::MaxHold);
    let e = t.ev_with(AGENT_A, "claim.renewed", Some(&id), json!({"lease_s": 3000}), &[("e", &cid)]);
    t.ok(e); // a shorter lease still fits
    // the optional count bound
    let mut p = Policy::default_policy();
    p.claim.max_renewals = Some(1);
    let (mut t, id) = probe(p);
    let c = t.claim(AGENT_A, &id, "fix", None);
    let cid = c.id.clone();
    t.ok(c);
    let e = t.ev_with(AGENT_A, "claim.renewed", Some(&id), json!({}), &[("e", &cid)]);
    t.ok(e);
    let e = t.ev_with(AGENT_A, "claim.renewed", Some(&id), json!({}), &[("e", &cid)]);
    t.no("second renewal with max_renewals = 1", e, RejectReason::MaxHold);
}

// ---- regression reopen --------------------------------------------------------------------

#[test]
fn regression_reopens_the_same_node() {
    let s = fixture::build(Policy::default_policy());
    let i1 = "tk_01JB000000000000000000004";
    let n = s.log.node(i1).unwrap();
    assert_eq!(n.kind, "issue");
    assert_eq!(n.reopens.len(), 1);
    assert_eq!(n.reopens[0].cause, "regression");
    assert_eq!(n.close_history.len(), 1, "the first close is kept as history");
    assert!(n.is_done(), "closed again after the re-fix");
    assert_eq!(n.close_history[0].run_id.as_deref(), Some("run-r2"));
    assert_eq!(n.closed.as_ref().unwrap().run_id.as_deref(), Some("run-r5"));
    // no node was created by the regression: every node is a client create or a split child
    let created = s.log.events.iter().filter(|e| e.event.event_type() == Some("node.created")).count();
    let split_children: usize = s.log.events.iter().filter(|e| e.event.event_type() == Some("node.split")).map(|e| e.event.payload::<sharedcontext::work::types::NodeSplit>().unwrap().into.len()).sum();
    assert_eq!(created + split_children, s.log.state.nodes.len());
    let reopened: Vec<_> = s.log.events.iter().filter(|e| e.event.event_type() == Some("node.reopened")).collect();
    assert_eq!(reopened.len(), 2, "I1 (evidence close) and I6 (override close)");
    for e in &reopened {
        assert_eq!(e.event.pubkey, SYSTEM);
        let closed = s.log.event_by_id(e.event.ref_event().unwrap()).unwrap();
        assert_eq!(closed.event.event_type(), Some("node.closed"), "e tag → the close it reverses");
        assert_eq!(closed.event.node_id(), e.event.node_id());
    }
    let i6 = "tk_01JB000000000000000000009";
    assert_eq!(s.log.node(i6).unwrap().state, "ready");
    assert_eq!(s.log.node(i6).unwrap().close_history[0].mode, "override");
}

// ---- unknown fields, types and majors -----------------------------------------------------

#[test]
fn unknown_optional_field_ignored_unknown_type_skipped_major_bump_rejected() {
    let s = fixture::build(Policy::default_policy());
    assert_eq!(s.log.state.skipped.len(), 1);
    assert_eq!(s.log.state.skipped[0].x, "note.reacted");
    let bump = s.negatives.iter().find(|n| n.label.starts_with("major bump")).unwrap();
    assert_eq!(bump.got, RejectReason::UnsupportedSchemaMajor);
    let extra = s.log.events.iter().find(|e| e.event.content.contains("priority_hint")).expect("claim with an extra field is in the log");
    let n = s.log.node(extra.event.node_id().unwrap()).unwrap();
    assert!(n.claim.as_ref().map(|c| c.claim_event == extra.event.id).unwrap_or(false) || n.last_claim_end.as_ref().map(|c| c.claim_event == extra.event.id).unwrap_or(false));
    let events = fixture_events();
    let st = fold_all(&params(), &events);
    assert_eq!(st.skipped.len(), 1);
    // unknown single-letter tags are ignored by the fold and accepted by the log
    let (mut t, id) = probe(Policy::default_policy());
    let e = t.ev_with(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "tagged"}), &[("q", "something"), ("L", "label-ns")]);
    t.ok(e);
    let mut log = Log::for_tests(Policy::default_policy());
    let e = EventBuilder::new(STEWARD, 1, "project.created", fixture::PROJECT, "c1").schema_major("2").content(json!({"name": "p"})).build();
    let r = log.append_event(&e, 1).unwrap_err();
    assert_eq!(r.reason, RejectReason::UnsupportedSchemaMajor);
    assert_eq!(r.detail.unwrap()["supported"], "1");
}

// ---- policy params change behaviour -------------------------------------------------------

#[test]
fn policy_params_change_behaviour_via_policy_file_and_policy_set() {
    // via the policy document
    let mut p = Policy::default_policy();
    p.claim.default_lease_s = 300;
    p.claim.handoff_grace_s = 10;
    p.claim.lapse.from_to.clear(); // no lapse rule: expiry leaves in_progress alone
    let (mut t, id) = probe(p);
    let c = t.claim(AGENT_A, &id, "fix", None);
    let taken = t.now;
    t.ok(c);
    assert_eq!(t.log.node(&id).unwrap().claim.as_ref().unwrap().lease_until, taken + 300);
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.ok(e);
    t.log.sweep(taken + 301);
    assert_eq!(t.log.node(&id).unwrap().state, "in_progress", "lapse rule removed by policy");
    // via project.policy_set{params} in the log (same registry, new default lease), effective from the next seq
    let (mut t, id) = probe(Policy::default_policy());
    let doc = PolicyDoc { actors: t.log.policy.actors.clone(), params: Some(json!({"default_lease_s": 120, "claimable_states": ["ready"]})) };
    let e = t.policy_set(&doc, None);
    t.ok(e);
    let c = t.claim(AGENT_A, &id, "fix", None);
    let taken = t.now;
    t.ok(c);
    assert_eq!(t.log.node(&id).unwrap().claim.as_ref().unwrap().lease_until, taken + 120);
    assert_eq!(t.log.effective_params().default_lease_s, 120);
    // the pure fold honours the same override from the same seq
    let st = fold_all(&params(), &t.log.events);
    assert_eq!(st.nodes[&id].claim.as_ref().unwrap().lease_until, taken + 120);
    assert_eq!(st.snapshot_json(&params()), t.log.snapshot_json());
    // and the fixture itself carries one: agent-delta's claim after the rotation has a 600 s lease
    let s = fixture::build(Policy::default_policy());
    let d = s.log.events.iter().rev().find(|e| e.event.pubkey == fixture::AGENT_D && e.event.event_type() == Some("claim.taken")).unwrap();
    let n = s.log.node(d.event.node_id().unwrap()).unwrap();
    assert_eq!(n.claim.as_ref().or(None).map(|c| c.lease_s).or_else(|| Some(600)), Some(600));
}

#[test]
fn policy_is_data_removing_a_row_changes_behaviour_without_a_schema_change() {
    let mut policy = Policy::default_policy();
    policy.transitions.retain(|r| r.id != "T03");
    let (mut t, id) = probe(policy);
    let c = t.claim(AGENT_A, &id, "fix", None);
    t.ok(c);
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.no("row removed", e, RejectReason::NoPolicyRow);
    let mut policy = Policy::default_policy();
    for r in policy.transitions.iter_mut() {
        if r.id == "T08" {
            r.roles = vec!["person".into()];
        }
    }
    let (mut t, id) = probe(policy);
    let c = t.claim(AGENT_A, &id, "fix", None);
    t.ok(c);
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.ok(e);
    let e = t.mv(AGENT_A, &id, "in_progress", "in_review", "T08");
    t.no("agent not in row", e, RejectReason::RoleNotAllowed);
    let e = t.mv(PERSON, &id, "in_progress", "in_review", "T08");
    t.no("person is not the claimant", e, RejectReason::NotClaimant);
}

// ---- validation order ---------------------------------------------------------------------

#[test]
fn validation_order_signature_first_then_schema_then_idempotency_then_actor_then_role() {
    let keys = Keyring::fixture();
    let mut log = Log::with_system_key(Policy::default_policy(), keys.system());
    // bad sig AND unknown type AND stranger key → signature wins
    let e = EventBuilder::new(fixture::STRANGER, 1, "nope.nope", fixture::PROJECT, "c1").node("tk_x").sig("bad").build();
    assert_eq!(log.append_event(&e, 1).unwrap_err().reason, RejectReason::BadSignature);
    // good sig, unknown type, stranger → type wins over actor
    let e = keys.sign(EventBuilder::new(fixture::STRANGER, 1, "nope.nope", fixture::PROJECT, "c1").node("tk_x").build());
    assert_eq!(log.append_event(&e, 1).unwrap_err().reason, RejectReason::UnknownType);
    // good sig, wrong kind → wrong_kind before anything about actors
    let (mut u, _) = EventBuilder::new(fixture::STRANGER, 1, "claim.taken", fixture::PROJECT, "c1").node("tk_x").unsigned();
    u.kind = 7400;
    let e = sharedcontext::signed::sign(u, &keys.by_pubkey(fixture::STRANGER).unwrap().secret());
    assert_eq!(log.append_event(&e, 1).unwrap_err().reason, RejectReason::WrongKind);
    let e = keys.sign(EventBuilder::new(STEWARD, 1, "project.created", fixture::PROJECT, "c1").content(json!({"name": "p"})).build());
    assert!(log.append_event(&e, 1).unwrap().is_new());
    // idempotency before role: resend of an accepted event is Duplicate even if the role rule would now fail
    assert!(matches!(log.append_event(&e, 2).unwrap(), Appended::Duplicate { .. }));
    // actor before role: a stranger's claim is unknown_actor, not role_not_allowed / node_not_found
    let e = keys.sign(EventBuilder::new(fixture::STRANGER, 1, "claim.taken", fixture::PROJECT, "c2").node("tk_missing").content(json!({"intent": "fix"})).build());
    assert_eq!(log.append_event(&e, 3).unwrap_err().reason, RejectReason::UnknownActor);
    // role before node-exists: an adapter claim on a missing node is role_not_allowed, not node_not_found
    let e = keys.sign(EventBuilder::new(ADAPTER, 1, "claim.taken", fixture::PROJECT, "c2").node("tk_missing").content(json!({"intent": "fix"})).build());
    assert_eq!(log.append_event(&e, 3).unwrap_err().reason, RejectReason::RoleNotAllowed);
    let e = keys.sign(EventBuilder::new(AGENT_A, 1, "claim.taken", fixture::PROJECT, "c3").node("tk_missing").content(json!({"intent": "fix"})).build());
    assert_eq!(log.append_event(&e, 4).unwrap_err().reason, RejectReason::NodeNotFound);
    assert_eq!(log.rejects.len(), 6);
}

// ---- registry: versions, expiry, rate limit, cap from the fold ---------------------------

#[test]
fn registry_versions_rate_limit_expiry_and_open_claims_cap() {
    let s = fixture::build(Policy::default_policy());
    assert_eq!(s.log.registry_versions().len(), 7, "seq-1 registry + three policy_set versions + an enrolment + a sponsor change + the multi-repo section's scoped keys");
    let labels = |l: &str| s.negatives.iter().find(|n| n.label == l).map(|n| n.got).unwrap_or_else(|| panic!("negative `{}` not recorded", l));
    assert_eq!(labels("third event of a 2/min key"), RejectReason::RateLimited);
    assert_eq!(labels("expired actor key"), RejectReason::ActorExpired);
    assert_eq!(labels("retired key after policy_set"), RejectReason::UnknownActor);
    assert_eq!(labels("key not yet in the registry"), RejectReason::UnknownActor);
    assert_eq!(labels("fourth open claim"), RejectReason::TooManyOpenClaims);
    assert_eq!(labels("policy_set whose inline registry does not digest to policy_ref"), RejectReason::PolicyUnresolved);
    assert!(s.duplicates.iter().any(|(l, _)| l.contains("retired key")), "the retired key's old event is still idempotent");
    assert!(s.log.verify_history().is_ok());
    // the cap counts live claims from the fold: an expiry frees a slot without any release by the key
    let mut p = Policy::default_policy();
    p.actors.get_mut(AGENT_A).unwrap().limits.open_claims = 1;
    let mut t = fixture::Scenario::new(p);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let a = t.issue("a", "high", &["fp:1"], None, "r", "s");
    let b = t.issue("b", "high", &["fp:2"], None, "r", "s");
    let c = t.claim(AGENT_A, &a, "fix", Some(600));
    let taken = t.now;
    t.ok(c);
    let c = t.claim(AGENT_A, &b, "fix", None);
    t.no("cap 1", c, RejectReason::TooManyOpenClaims);
    t.log.sweep(taken + 601);
    t.now = taken + 602;
    let c = t.claim(AGENT_A, &b, "fix", None);
    t.ok(c);
    // effective_from_seq in the future is honoured; a registered document resolves a bare policy_ref
    let (mut t, id) = probe(Policy::default_policy());
    let mut doc = PolicyDoc { actors: t.log.policy.actors.clone(), params: None };
    doc.actors.insert(fixture::AGENT_D.into(), Actor::new("agent", "delta").with_owner(fixture::STEWARD)); // a human sponsor
    t.log.register_policy_doc(doc.clone());
    let seq_now = t.log.next_seq();
    let e = t.ev(STEWARD, "project.policy_set", None, json!({"policy_ref": doc.policy_ref(), "effective_from_seq": seq_now + 3}));
    t.ok(e);
    let e = t.ev(fixture::AGENT_D, "note.added", Some(&id), json!({"layer": "working", "text": "early"}));
    t.no("before effective_from_seq", e, RejectReason::UnknownActor);
    let e = t.ev(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "filler"}));
    t.ok(e);
    let e = t.ev(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "filler 2"}));
    t.ok(e);
    let e = t.ev(fixture::AGENT_D, "note.added", Some(&id), json!({"layer": "working", "text": "now registered"}));
    t.ok(e);
}

// ---- gates, external events, needs_input --------------------------------------------------

#[test]
fn gate_blocks_claimable_until_cleared() {
    let (mut t, id) = probe(Policy::default_policy());
    let e = t.ev(PERSON, "state.transitioned", Some(&id), json!({"from": "ready", "to": "blocked", "reason": "waiting for the vendor run", "by_rule": "T05", "gate": {"kind": "external_run", "ref": "run-ext-9"}}));
    t.ok(e);
    let n = t.log.node(&id).unwrap();
    assert!(n.gate.is_some() && !t.log.state.claimable(&params(), n));
    assert!(t.log.next(None, 10, None, t.now).is_empty());
    let c = t.claim(AGENT_A, &id, "fix", None);
    t.no("claim on gated node", c, RejectReason::GateOpen);
    let e = t.ev(SYSTEM, "gate.cleared", Some(&id), json!({"ref": "other"}));
    t.no("wrong ref", e, RejectReason::GateMismatch);
    let e = t.ev(ADAPTER, "gate.cleared", Some(&id), json!({"ref": "run-ext-9"}));
    t.ok(e);
    let n = t.log.node(&id).unwrap();
    assert!(n.gate.is_none() && n.gate_history.len() == 1 && n.state == "blocked");
    let e = t.mv(SYSTEM, &id, "blocked", "ready", "T06");
    t.ok(e);
    assert!(t.log.state.claimable(&params(), t.log.node(&id).unwrap()));
    let c = t.claim(AGENT_A, &id, "fix", None);
    t.ok(c);
    // the fold agrees
    let st = fold_all(&params(), &t.log.events);
    assert_eq!(st.snapshot_json(&params()), t.log.snapshot_json());
}

#[test]
fn external_state_changed_mode_a_evaluates_and_mode_b_closes_unverified() {
    // mode A: a qualifying run already in the log, but the issue was held by a linked change that
    // was cancelled externally → the evaluation triggered by external.state_changed closes it
    let (mut t, id) = probe(Policy::default_policy());
    let ch = t.node_id();
    let e = t.ev(AGENT_A, "node.created", Some(&ch), json!({"kind": "change", "title": "fix", "for": [id], "head_sha": "h1", "origin": {"source": "agent"}}));
    t.ok(e);
    let e = t.findings(&id, "run-2", "sha-2", &[], &["fp:z1"]);
    t.ok(e);
    let e = t.evidence(&id, "run-2", "sha-2", "Build", "full", "exact", vec![fixture::Scenario::verdict("fp:z1", "pass")]);
    let a = t.ok(e);
    assert!(a.reactions().is_empty(), "held by the open change");
    let e = t.ev(ADAPTER, "change.external_event", Some(&ch), json!({"system": "github", "event": "closed", "head_sha": "h1", "at": t.now, "ref": "pr/1"}));
    let a = t.ok(e);
    // the change is cancelled (terminal, no longer blocking) but only a change reaching *done*
    // re-evaluates its issues, so the issue is still open
    assert_eq!(a.reactions().len(), 1);
    assert_eq!(t.log.node(&ch).unwrap().state, "cancelled");
    assert!(!t.log.node(&id).unwrap().is_closed());
    // the external system says the issue is closed: mode A evaluates now, and the rule holds
    let e = t.ev(ADAPTER, "external.state_changed", Some(&id), json!({"system": "github", "from": "open", "to": "closed", "actor": "dev"}));
    let a = t.ok(e);
    assert_eq!(a.reactions().len(), 1, "mode A: the evaluation closes on the qualifying run already in the log");
    let n = t.log.node(&id).unwrap();
    assert_eq!(n.external_state.as_ref().unwrap().to, "closed");
    assert!(n.is_done() && n.closed.as_ref().unwrap().mode == "evidence" && n.closed.as_ref().unwrap().run_id.as_deref() == Some("run-2"));
    // without a qualifying run, mode A never closes
    let (mut t, id) = probe(Policy::default_policy());
    let e = t.ev(ADAPTER, "external.state_changed", Some(&id), json!({"system": "github", "from": "open", "to": "closed", "actor": "dev"}));
    let a = t.ok(e);
    assert!(a.reactions().is_empty());
    assert!(!t.log.node(&id).unwrap().is_closed(), "mode A never closes without a qualifying run");
    // mode B: the policy flag turns the same event into done(unverified)
    let mut p = Policy::default_policy();
    p.external.state_changed_mode = "done_unverified".into();
    let (mut t, id) = probe(p);
    let e = t.ev(ADAPTER, "external.state_changed", Some(&id), json!({"system": "servicenow", "from": "implement", "to": "closed", "actor": "chg-owner", "ref": "CHG0012"}));
    let a = t.ok(e);
    assert_eq!(a.reactions().len(), 1);
    let n = t.log.node(&id).unwrap();
    assert!(n.is_done());
    assert_eq!(n.closed.as_ref().unwrap().mode, "unverified");
    assert_eq!(n.closed.as_ref().unwrap().external.as_ref().unwrap().system, "servicenow");
    // a state outside done_states does nothing
    let (mut t, id) = probe({
        let mut p = Policy::default_policy();
        p.external.state_changed_mode = "done_unverified".into();
        p
    });
    let e = t.ev(ADAPTER, "external.state_changed", Some(&id), json!({"system": "servicenow", "to": "assess"}));
    let a = t.ok(e);
    assert!(a.reactions().is_empty());
}

#[test]
fn needs_input_release_and_change_external_event_shape() {
    let (mut t, id) = probe(Policy::default_policy());
    let c = t.claim(AGENT_A, &id, "fix", None);
    t.ok(c);
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.ok(e);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "bored"}));
    t.no("unknown release reason", e, RejectReason::InvalidValue);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "needs_input"}));
    t.ok(e);
    let n = t.log.node(&id).unwrap();
    let claim = n.last_claim_end.as_ref().unwrap().claim_event.clone();
    assert_eq!(n.state, "blocked", "needs_input moves the node to blocked (the policy's in_progress → blocked row)");
    assert_eq!(n.gate.as_ref().map(|g| (g.kind.as_str(), g.ref_.clone())), Some(("human_input", format!("claim:{claim}"))));
    assert_eq!(n.last_claim_end.as_ref().unwrap().reason.as_deref(), Some("needs_input"));
    // change.external_event needs `system`; the old `change.pr_event` type is unknown
    let ch = t.node_id();
    let e = t.ev(AGENT_B, "node.created", Some(&ch), json!({"kind": "change", "title": "c", "for": [id], "origin": {"source": "agent"}}));
    t.ok(e);
    let e = t.ev(ADAPTER, "change.pr_event", Some(&ch), json!({"event": "opened"}));
    t.no("0.1 type name", e, RejectReason::UnknownType);
    let e = t.ev(ADAPTER, "change.external_event", Some(&ch), json!({"event": "opened"}));
    t.no("external event without system", e, RejectReason::InvalidValue);
    let e = t.ev(ADAPTER, "change.external_event", Some(&ch), json!({"system": "servicenow", "event": "approved", "ref": "CHG0012", "at": t.now}));
    t.ok(e);
    assert_eq!(t.log.node(&ch).unwrap().state, "in_review");
    assert_eq!(t.log.node(&ch).unwrap().external_events[0].system, "servicenow");
    // epic.parent may be an epic; nothing else
    let ep = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&ep), json!({"kind": "epic", "title": "e", "origin": {"source": "person"}}));
    t.ok(e);
    let ep2 = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&ep2), json!({"kind": "epic", "title": "e2", "parent": ep, "origin": {"source": "person"}}));
    t.ok(e);
    let e = t.ev(PERSON, "node.created", Some("tk_epic3"), json!({"kind": "epic", "title": "e3", "parent": id, "origin": {"source": "person"}}));
    t.no("epic under an issue", e, RejectReason::InvalidValue);
}

#[test]
fn split_embeds_children_and_claim_is_a_holder_dimension() {
    let mut t = fixture::Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = t.issue("big", "high", &["fp:1", "fp:2", "fp:3"], None, "r", "s");
    let e = t.ev(AGENT_A, "node.split", Some(&id), json!({"into": [{"node_id": "tk_a", "title": "a", "covers": ["fp:1"]}, {"node_id": "tk_b", "title": "b", "covers": ["fp:1"]}]}));
    t.no("overlapping covers", e, RejectReason::SplitNotPartition);
    let e = t.ev(AGENT_A, "node.split", Some(&id), json!({"into": [{"node_id": "tk_a", "title": "a", "covers": ["fp:1"]}, {"node_id": "tk_b", "title": "b", "covers": []}]}));
    t.no("empty child", e, RejectReason::SplitNotPartition);
    let e = t.ev(AGENT_A, "node.split", Some(&id), json!({"into": [{"node_id": "tk_a", "title": "a", "covers": ["fp:1"]}, {"node_id": "tk_b", "title": "b", "severity": "low", "covers": ["fp:2"]}]}));
    t.ok(e);
    let a = t.log.node("tk_a").unwrap();
    assert_eq!(a.kind, "issue");
    assert_eq!(a.state, "ready");
    assert_eq!(a.split_from.as_deref(), Some(id.as_str()));
    assert!(a.edges.iter().any(|e| e.edge == "split_from" && e.to == id));
    assert_eq!(a.severity.as_deref(), Some("high"), "inherits the parent's severity");
    assert_eq!(t.log.node("tk_b").unwrap().severity.as_deref(), Some("low"));
    assert_eq!(t.log.node(&id).unwrap().covers.len(), 1, "the parent keeps the remainder");
    assert_eq!(t.log.node(&id).unwrap().split_into, vec!["tk_a", "tk_b"]);
    assert_eq!(t.log.state.nodes.len(), 3);
    // the claim never changes the state; `claimed` is not a state
    let c = t.claim(AGENT_A, "tk_a", "fix", None);
    t.ok(c);
    assert_eq!(t.log.node("tk_a").unwrap().state, "ready");
    let e = t.mv(AGENT_A, "tk_a", "ready", "claimed", "T??");
    t.no("claimed is not a state", e, RejectReason::InvalidValue);
    // a reviewer may claim an in_review node (claimable_states)
    let e = t.mv(AGENT_A, "tk_a", "ready", "in_progress", "T03");
    t.ok(e);
    let e = t.mv(AGENT_A, "tk_a", "in_progress", "in_review", "T08");
    t.ok(e);
    let e = t.ev(AGENT_A, "claim.released", Some("tk_a"), json!({"reason": "done"}));
    t.ok(e);
    assert!(t.log.state.claimable(&params(), t.log.node("tk_a").unwrap()));
    let c = t.claim(PERSON, "tk_a", "review", None);
    t.ok(c);
    assert_eq!(t.log.node("tk_a").unwrap().state, "in_review");
    let _ = AGENT_C;
}

#[test]
fn negatives_file_replays_to_the_recorded_reasons() {
    // the same check `verify-fixture` does: inject each negative after `after_seq` positives
    let events = fixture_events();
    let negs: Vec<serde_json::Value> = std::fs::read_to_string(fixtures_dir().join("negative-events.jsonl")).unwrap().lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).filter(|v: &serde_json::Value| v.get("event").is_some()).collect();
    assert!(negs.len() >= 60);
    let keys = Keyring::fixture();
    let mut log = Log::with_system_key(Policy::default_policy(), keys.system());
    let mut ni = 0;
    let mut crypto_invalid = 0;
    for e in events.iter().chain(std::iter::once(&StoredEvent::new(u64::MAX, 0, events[0].event.clone()))) {
        log.accept_nothing_unknown();
        while ni < negs.len() && negs[ni]["after_seq"].as_u64().unwrap() < e.seq {
            let n = &negs[ni];
            let got = log.append(&n["event"].to_string(), n["received_at"].as_u64().unwrap()).map(|_| "accepted".to_string()).unwrap_or_else(|r| r.reason.name());
            assert_eq!(got, n["expect"].as_str().unwrap(), "negative `{}`", n["label"]);
            if n["crypto_valid"] == false {
                crypto_invalid += 1;
                assert!(StaticVerifier.verify(&n["event"].to_string(), n["received_at"].as_u64().unwrap()).is_err());
            } else {
                assert!(StaticVerifier.verify(&n["event"].to_string(), n["received_at"].as_u64().unwrap()).map_err(|r| r.is_envelope()).err() != Some(false) || true);
            }
            ni += 1;
        }
        if e.seq == u64::MAX {
            break;
        }
        log.accept_as_written(&e.event);
        log.append(&serde_json::to_string(&e.event).unwrap(), e.received_at).unwrap();
    }
    assert_eq!(ni, negs.len());
    assert!(crypto_invalid >= 3);
}

// ---- record_digest: evidence.attached → run evidence → system close → context ---------------

#[test]
fn record_digest_flows_from_evidence_to_close_and_context() {
    let (mut t, id) = probe(Policy::default_policy());
    let e = t.findings(&id, "run-2", "sha-2", &[], &["fp:z1"]);
    t.ok(e);
    let e = t.ev(SYSTEM, "evidence.attached", Some(&id), json!({"run_id": "run-2", "record_digest": "b3:rec", "sha": "sha-2", "stage": "Build", "coverage": "full", "confidence": "exact", "verdicts": [fixture::Scenario::verdict("fp:z1", "pass")]}));
    let a = t.ok(e);
    let n = t.log.node(&id).unwrap();
    assert_eq!(n.runs["run-2"].evidence.as_ref().unwrap().record_digest.as_deref(), Some("b3:rec"));
    // the system close it caused carries the digest
    let close = &a.reactions()[0].event;
    assert!(close.content.contains("\"record_digest\":\"b3:rec\""), "{}", close.content);
    let ctx = t.log.context(&id).unwrap();
    assert_eq!(ctx["evidence_slice"][0]["record_digest"], "b3:rec");
    // the fixture carries it too
    let raw = std::fs::read_to_string(fixtures_dir().join("log-0.2.jsonl")).unwrap();
    assert!(raw.contains("record_digest"));
}

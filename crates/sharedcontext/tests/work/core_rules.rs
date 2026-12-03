//! The core rules of the log (closing, claimable states, sync watermarks, covers), readiness and
//! blockers, session references, and `claim_next` over the in-memory log. The fixture carries the
//! same rules (`fixture::core_rules_scenario`); these tests state each rule on its own.

use serde_json::json;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use sharedcontext::work::claim_next::{ClaimFilter, Reservations, DEFAULT_RESERVATION_TTL_MS};
use sharedcontext::work::fixture::{self, Keyring, ADAPTER, AGENT_A, AGENT_B, PERSON, STEWARD, SYSTEM};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::log::{CloseOutcome, Log};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::verify::RejectReason;
use sharedcontext::work::{Actor, EventBuilder, Signer};

fn params() -> PolicyParams {
    PolicyParams::from_policy(&Policy::default_policy())
}

fn probe() -> (fixture::Scenario, String) {
    let mut t = fixture::Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = t.issue("probe", "high", &["fp:z1"], None, "run-1", "sha-1");
    (t, id)
}

fn close_run(t: &mut fixture::Scenario, id: &str, run: &str, seen: &[&str], gone: &[&str]) -> usize {
    let e = t.findings(id, run, &format!("sha-{run}"), seen, gone);
    t.ok(e);
    let verdicts = gone.iter().map(|fp| fixture::Scenario::verdict(fp, "pass")).collect();
    let e = t.evidence(id, run, &format!("sha-{run}"), "Build", "full", "exact", verdicts);
    t.ok(e).reactions().len()
}

// ---- closing, claimable states, sync watermarks, covers -------------------------------------

#[test]
fn a_run_observed_before_the_last_reopen_cannot_close_the_issue_again() {
    let (mut t, id) = probe();
    assert_eq!(close_run(&mut t, &id, "run-2", &[], &["fp:z1"]), 1, "run-2 closes by reaction");
    let e = t.findings(&id, "run-3", "sha-run-3", &["fp:z1"], &[]);
    let a = t.ok(e);
    assert_eq!(a.reactions().len(), 1, "regression reopen");
    let n = t.log.node(&id).unwrap().clone();
    assert!(!n.is_closed() && n.reopens.len() == 1);
    // run-2 still lists every cover gone, but it predates the reopen
    let unmet = t.log.evaluate_close(&n, "run-2").unwrap_err();
    assert_eq!(unmet["unmet"], "run_predates_reopen", "{unmet}");
    // a late evidence.attached for run-2 re-triggers the evaluation: nothing closes
    let e = t.evidence(&id, "run-2", "sha-run-2", "Build", "full", "exact", vec![fixture::Scenario::verdict("fp:z1", "pass")]);
    assert!(t.ok(e).reactions().is_empty());
    assert!(matches!(t.log.close_now(&id, None, t.now), CloseOutcome::Unmet { .. }));
    // a run after the reopen closes it
    assert_eq!(close_run(&mut t, &id, "run-4", &[], &["fp:z1"]), 1);
    assert_eq!(t.log.node(&id).unwrap().closed.as_ref().unwrap().run_id.as_deref(), Some("run-4"));
}

#[test]
fn claimable_states_are_ready_in_review_and_verifying() {
    assert_eq!(Policy::default_policy().claim.claimable_states, vec!["ready", "in_review", "verifying"]);
    let (mut t, id) = probe();
    let c = t.claim(AGENT_A, &id, "fix", None);
    t.ok(c);
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.ok(e);
    assert!(!t.log.state.claimable(&params(), t.log.node(&id).unwrap()));
    let e = t.mv(AGENT_A, &id, "in_progress", "verifying", "T12");
    t.ok(e);
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "done"}));
    t.ok(e);
    let n = t.log.node(&id).unwrap();
    assert_eq!(n.state, "verifying");
    assert!(t.log.state.claimable(&params(), n), "a verifier may claim a verifying node without moving it");
    let c = t.claim(PERSON, &id, "verify", None);
    t.ok(c);
    assert_eq!(t.log.node(&id).unwrap().state, "verifying", "the claim is a holder dimension");
}

#[test]
fn external_state_changed_reason_and_separate_sync_watermarks_are_folded() {
    let (mut t, id) = probe();
    let e = t.ev(ADAPTER, "external.state_changed", Some(&id), json!({"system": "github", "from": "open", "to": "closed", "actor": "dev", "reason": "not_planned"}));
    t.ok(e);
    let es = t.log.node(&id).unwrap().external_state.clone().unwrap();
    assert_eq!((es.to.as_str(), es.reason.as_deref()), ("closed", Some("not_planned")));
    for (dir, version) in [("out", "v1"), ("in", "v2"), ("out", "v3")] {
        let e = t.ev(ADAPTER, "adapter.synced", Some(&id), json!({"system": "jira", "external_id": "WG-1", "direction": dir, "fields": ["title"], "external_version": version}));
        t.ok(e);
    }
    let r = &t.log.node(&id).unwrap().refs["jira"];
    assert_eq!(r.synced_out.as_ref().unwrap().external_version.as_deref(), Some("v3"));
    assert_eq!(r.synced_in.as_ref().unwrap().external_version.as_deref(), Some("v2"), "the inbound watermark survives an outbound sync");
    assert_eq!(r.synced.as_ref().unwrap().external_version.as_deref(), Some("v3"));
}

#[test]
fn a_system_patch_grows_an_open_issues_covers_and_nothing_else_can() {
    let (mut t, id) = probe();
    let e = t.ev(SYSTEM, "node.updated", Some(&id), json!({"patch": {"covers_add": ["fp:z2", "fp:z1"]}, "reason": "joined"}));
    t.ok(e);
    assert_eq!(t.log.node(&id).unwrap().covers.iter().cloned().collect::<Vec<_>>(), vec!["fp:z1", "fp:z2"], "fp:z1 was covered already: a no-op");
    // the close now needs both gone
    assert_eq!(close_run(&mut t, &id, "run-2", &[], &["fp:z1"]), 0);
    assert_eq!(t.log.evaluate_close(t.log.node(&id).unwrap(), "run-2").unwrap_err()["unmet"], "covers_not_all_gone");
    for (who, label) in [(AGENT_A, "agent"), (ADAPTER, "adapter"), (STEWARD, "steward")] {
        let e = t.ev(who, "node.updated", Some(&id), json!({"patch": {"covers_add": ["fp:z3"]}}));
        t.no(label, e, RejectReason::FieldNotOwned);
    }
    let e = t.ev(SYSTEM, "node.updated", Some(&id), json!({"patch": {"covers_add": "fp:z3"}}));
    t.no("not a list", e, RejectReason::InvalidValue);
    let e = t.ev(SYSTEM, "node.updated", Some(&id), json!({"patch": {"covers_add": ["fp:z3"], "title": "renamed"}}));
    t.no("system does not own the title", e, RejectReason::FieldNotOwned);
    let ch = t.node_id();
    let e = t.ev(AGENT_A, "node.created", Some(&ch), json!({"kind": "change", "title": "c", "for": [id], "origin": {"source": "agent"}}));
    t.ok(e);
    let e = t.ev(SYSTEM, "node.updated", Some(&ch), json!({"patch": {"covers_add": ["fp:z3"]}}));
    t.no("change", e, RejectReason::WrongNodeKind);
    assert_eq!(close_run(&mut t, &id, "run-3", &[], &["fp:z1", "fp:z2"]), 0, "held by the open change");
    let e = t.ev(STEWARD, "node.closed", Some(&ch), json!({"outcome": "cancelled", "cancel": {"reason": "superseded"}}));
    t.ok(e);
    // a cancelled linked change does not hold the close; the next evaluation closes on run-3
    assert!(matches!(t.log.close_now(&id, None, t.now), CloseOutcome::Closed { .. }));
    let e = t.ev(SYSTEM, "node.updated", Some(&id), json!({"patch": {"covers_add": ["fp:z3"]}}));
    t.no("closed issue", e, RejectReason::NodeClosed);
    // the pure fold agrees
    assert_eq!(fold_all(&params(), &t.log.events).snapshot_json(&params()), t.log.snapshot_json());
}

// ---- readiness, blockers, session references -----------------------------------------------

#[test]
fn ready_is_reported_apart_from_claimable() {
    let (mut t, id) = probe();
    let v = t.log.state.node_view(&params(), &id).unwrap();
    assert_eq!((v["ready"].clone(), v["claimable"].clone()), (json!(true), json!(true)));
    let c = t.claim(AGENT_A, &id, "fix", None);
    t.ok(c);
    let v = t.log.state.node_view(&params(), &id).unwrap();
    assert_eq!((v["ready"].clone(), v["claimable"].clone()), (json!(true), json!(false)), "claimed: the work is ready, the node is not claimable");
    let e = t.mv(AGENT_A, &id, "ready", "in_progress", "T03");
    t.ok(e);
    let v = t.log.state.node_view(&params(), &id).unwrap();
    assert_eq!((v["ready"].clone(), v["claimable"].clone()), (json!(false), json!(false)));
}

#[test]
fn an_unknown_blocker_blocks_fail_closed() {
    let (mut t, id) = probe();
    let other = t.issue("other", "low", &["fp:o1"], None, "run-1", "sha-1");
    // a blocker the state does not know (not imported, evicted): open, never resolved
    t.log.source.state.nodes.get_mut(&id).unwrap().blocked_by.insert("tk_not_imported".into());
    let n = t.log.node(&id).unwrap();
    assert_eq!(t.log.state.open_blockers(n), vec!["tk_not_imported"]);
    assert!(t.log.state.done_blockers(n).is_empty());
    assert!(!t.log.state.ready(&params(), n) && !t.log.state.claimable(&params(), n));
    let v = t.log.state.node_view(&params(), &id).unwrap();
    assert_eq!(v["dependency_blocked"], true);
    let c = t.claim(AGENT_A, &id, "fix", None);
    let r = t.no("unknown blocker", c, RejectReason::NotClaimable);
    assert_eq!(r.detail.unwrap()["dependency_blocked_by"], json!(["tk_not_imported"]));
    assert!(t.log.next(None, 10, None, t.now).iter().all(|e| e["node"] != json!(id)));
    assert!(t.log.next(None, 10, None, t.now).iter().any(|e| e["node"] == json!(other)));
}

#[test]
fn external_blockers_from_ref_set_hold_the_node_until_the_list_is_empty() {
    let (mut t, id) = probe();
    let e = t.ev(ADAPTER, "ref.set", Some(&id), json!({"system": "jira", "external_id": "WG-9", "fields_owned": [], "blocked_by": ["WG-2", "WG-1", "WG-2"]}));
    t.ok(e);
    let n = t.log.node(&id).unwrap();
    assert_eq!(n.external_blockers.iter().map(|b| (b.system.as_str(), b.id.as_str())).collect::<Vec<_>>(), vec![("jira", "WG-1"), ("jira", "WG-2")]);
    assert!(!t.log.state.ready(&params(), n));
    let c = t.claim(AGENT_A, &id, "fix", None);
    t.no("external blocker", c, RejectReason::NotClaimable);
    // another system's list and a ref.set without blocked_by leave jira's list alone
    let e = t.ev(ADAPTER, "ref.set", Some(&id), json!({"system": "plane", "external_id": "P-3", "fields_owned": [], "blocked_by": ["P-1"]}));
    t.ok(e);
    let e = t.ev(ADAPTER, "ref.set", Some(&id), json!({"system": "jira", "external_id": "WG-9", "fields_owned": []}));
    t.ok(e);
    assert_eq!(t.log.node(&id).unwrap().external_blockers.len(), 3);
    for sys in ["jira", "plane"] {
        let e = t.ev(ADAPTER, "ref.set", Some(&id), json!({"system": sys, "external_id": "X", "fields_owned": [], "blocked_by": []}));
        t.ok(e);
    }
    assert!(t.log.state.claimable(&params(), t.log.node(&id).unwrap()));
    let e = t.ev(ADAPTER, "ref.set", Some(&id), json!({"system": "", "external_id": "X", "fields_owned": []}));
    t.no("no system", e, RejectReason::InvalidValue);
    assert_eq!(fold_all(&params(), &t.log.events).snapshot_json(&params()), t.log.snapshot_json());
}

#[test]
fn session_references_on_claims_and_notes() {
    let (mut t, id) = probe();
    let s1 = json!({"agent_cli": "cli-x", "session_id": "s-1"});
    let e = t.ev(AGENT_A, "claim.taken", Some(&id), json!({"intent": "fix", "session": s1}));
    let claim = e.id.clone();
    t.ok(e);
    assert_eq!(t.log.node(&id).unwrap().claim.as_ref().unwrap().session.as_ref().unwrap().session_id, "s-1");
    let e = t.ev_with(AGENT_A, "claim.renewed", Some(&id), json!({"session": {"session_id": "s-2"}}), &[("e", &claim)]);
    t.ok(e);
    let e = t.ev_with(AGENT_A, "claim.renewed", Some(&id), json!({}), &[("e", &claim)]);
    t.ok(e);
    assert_eq!(t.log.node(&id).unwrap().claim.as_ref().unwrap().session.as_ref().unwrap().session_id, "s-2", "a renewal without a session keeps the last one");
    let e = t.ev(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "t", "session": {"session_id": "s-2"}}));
    t.ok(e);
    let e = t.ev(AGENT_A, "context.pinned", Some(&id), json!({"text": "p", "session": {"session_id": "s-2"}}));
    t.ok(e);
    assert!(t.log.node(&id).unwrap().notes.iter().all(|n| n.session.as_ref().map(|s| s.session_id == "s-2").unwrap_or(false)));
    let long = "x".repeat(129);
    for (label, bad) in [("empty id", json!({"session_id": ""})), ("long id", json!({"session_id": long})), ("empty cli", json!({"agent_cli": "", "session_id": "s"}))] {
        let e = t.ev(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "t", "session": bad}));
        t.no(label, e, RejectReason::InvalidValue);
    }
    let e = t.ev(AGENT_A, "claim.released", Some(&id), json!({"reason": "abandoned"}));
    t.ok(e);
    assert_eq!(t.log.node(&id).unwrap().last_claim_end.as_ref().unwrap().session.as_ref().unwrap().session_id, "s-2", "a release without a session records the claim's");
    assert_eq!(fold_all(&params(), &t.log.events).snapshot_json(&params()), t.log.snapshot_json());
}

// ---- claim_next over the in-memory log -------------------------------------------------------

/// A project with `nodes` ready issues (severity cycling) and `agents` registered agent keys.
struct Bed {
    log: Log,
    keys: Keyring,
    agents: Vec<Signer>,
    nodes: Vec<String>,
    now: u64,
    cid: u64,
}

impl Bed {
    fn new(nodes: usize, agents: usize, open_claims: u32) -> Bed {
        let mut p = Policy::default_policy();
        let signers: Vec<Signer> = (0..agents).map(|i| Signer::from_seed(&format!("wg-test-agent-{i:02}"))).collect();
        for (i, s) in signers.iter().enumerate() {
            p.actors.insert(s.pubkey().clone(), Actor::new("agent", &format!("agent-{i:02}")).with_limits(600, open_claims).with_owner(STEWARD)); // every agent has a human sponsor
        }
        let keys = Keyring::fixture();
        let mut b = Bed { log: Log::with_system_key(p, keys.system()), keys, agents: signers, nodes: vec![], now: fixture::T0, cid: 0 };
        let e = b.keys.sign(EventBuilder::new(STEWARD, b.now, "project.created", fixture::PROJECT, "p").content(json!({"name": "p"})).build());
        b.log.append_event(&e, b.now).unwrap();
        for k in 0..nodes {
            let id = format!("tk_bed_{k:04}");
            let sev = ["low", "medium", "high", "critical"][k % 4];
            let e = b.keys.sign(EventBuilder::new(SYSTEM, b.now, "node.created", fixture::PROJECT, &format!("n{k}")).node(&id).content(json!({"kind": "issue", "title": id, "severity": sev, "labels": if k % 2 == 0 { json!(["even"]) } else { json!(["odd"]) }, "fp_scheme": "fp-v0", "covers": [format!("fp:{k}")]})).build());
            b.log.append_event(&e, b.now).unwrap();
            b.nodes.push(id);
        }
        b
    }
    fn claim_raw(agent: &Signer, cid: &str, node: &str, at: u64) -> String {
        serde_json::to_string(&agent.builder(at, "claim.taken", fixture::PROJECT, cid).node(node).content(json!({"intent": "fix"})).sign(&agent.secret())).unwrap()
    }
    fn next_cid(&mut self) -> String {
        self.cid += 1;
        format!("cn-{}", self.cid)
    }
}

#[test]
fn claim_next_picks_in_next_order_filters_and_never_signs_when_nothing_fits() {
    let mut b = Bed::new(8, 2, 3);
    let (a0, a1) = (b.agents[0].clone(), b.agents[1].clone());
    let none = ClaimFilter::default();
    let res = Reservations::new();
    let now = b.now;
    // severity first: the two criticals (k = 3, 7), oldest first
    let cid = b.next_cid();
    let got = b.log.claim_next(&a0.pubkey(), &none, &res, now, |n| Bed::claim_raw(&a0, &cid, n, now)).unwrap().unwrap();
    assert_eq!(got.node, "tk_bed_0003");
    assert!(got.appended.is_new());
    assert_eq!(b.log.node("tk_bed_0003").unwrap().claim.as_ref().unwrap().holder, *a0.pubkey());
    // a filter: labels and kinds
    let even = ClaimFilter { labels: vec!["even".into()], kinds: vec!["issue".into()], ..Default::default() };
    let cid = b.next_cid();
    let got = b.log.claim_next(&a1.pubkey(), &even, &res, now, |n| Bed::claim_raw(&a1, &cid, n, now)).unwrap().unwrap();
    assert_eq!(got.node, "tk_bed_0002", "no even node is critical: the oldest even high one (k = 2)");
    let wrong_kind = ClaimFilter { kinds: vec!["change".into()], ..Default::default() };
    let r = b.log.claim_next(&a1.pubkey(), &wrong_kind, &res, now, |_| panic!("nothing fits: the signer is never called")).unwrap();
    assert!(r.is_none());
    // the signer must return a claim.taken on the picked node by the caller's key
    let cid = b.next_cid();
    let r = b.log.claim_next(&a1.pubkey(), &none, &res, now, |_| Bed::claim_raw(&a1, &cid, "tk_bed_0000", now)).unwrap_err();
    assert_eq!(r.reason, RejectReason::InvalidValue);
    // the open-claims cap is checked before the caller is asked to sign
    let mut capped = Bed::new(4, 1, 1);
    let a = capped.agents[0].clone();
    let t = capped.now;
    let cid = capped.next_cid();
    capped.log.claim_next(&a.pubkey(), &none, &res, t, |n| Bed::claim_raw(&a, &cid, n, t)).unwrap().unwrap();
    let r = capped.log.claim_next(&a.pubkey(), &none, &res, t, |_| panic!("over the cap: never asked to sign")).unwrap_err();
    assert_eq!(r.reason, RejectReason::TooManyOpenClaims);
    let r = capped.log.claim_next(fixture::STRANGER, &none, &res, t, |_| panic!("unknown key")).unwrap_err();
    assert_eq!(r.reason, RejectReason::UnknownActor);
}

#[test]
fn claim_next_by_goal_and_handoff_grace() {
    let mut t = fixture::Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let a = t.issue("a", "critical", &["fp:a"], None, "r", "s");
    let b = t.issue("b", "low", &["fp:b"], None, "r", "s");
    let g = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&g), json!({"kind": "goal", "title": "g", "owner": PERSON, "horizon": {"from": t.now, "to": t.now + 1000}, "weight": 10}));
    t.ok(e);
    let e = t.ev(AGENT_A, "node.linked", Some(&b), json!({"edge": "serves", "to": g}));
    t.ok(e);
    let res = Reservations::new();
    let keys = Keyring::fixture();
    let sign = |who: &str, node: &str, cid: &str, at: u64| serde_json::to_string(&keys.sign(EventBuilder::new(who, at, "claim.taken", fixture::PROJECT, cid).node(node).content(json!({"intent": "fix"})).build())).unwrap();
    let now = t.now;
    let by_goal = ClaimFilter { goal: Some(g.clone()), ..Default::default() };
    let got = t.log.claim_next(AGENT_A, &by_goal, &res, now, |n| sign(AGENT_A, n, "cg-1", now)).unwrap().unwrap();
    assert_eq!(got.node, b, "only b serves the goal, though a ranks first");
    // a handoff to B: A cannot be handed the node during the grace, B can
    let e = t.ev_with(AGENT_A, "claim.released", Some(&b), json!({"reason": "handoff", "to": AGENT_B}), &[("p", AGENT_B)]);
    t.ok(e);
    let now = t.now;
    let r = t.log.claim_next(PERSON, &by_goal, &res, now, |_| panic!("in B's grace")).unwrap();
    assert!(r.is_none());
    let got = t.log.claim_next(AGENT_B, &by_goal, &res, now, |n| sign(AGENT_B, n, "cg-2", now)).unwrap().unwrap();
    assert_eq!(got.node, b);
    let _ = a;
}

#[test]
fn reservations_hold_a_node_for_one_key_until_claimed_or_lapsed_and_are_not_authority() {
    let mut b = Bed::new(3, 3, 3);
    let (x, y, z) = (b.agents[0].clone(), b.agents[1].clone(), b.agents[2].clone());
    let f = ClaimFilter::default();
    let mut res = Reservations::new();
    let now = b.now;
    let rx = b.log.reserve_next(&x.pubkey(), &f, &mut res, now, DEFAULT_RESERVATION_TTL_MS).unwrap().unwrap();
    assert_eq!((rx.node.as_str(), rx.until_ms), ("tk_bed_0002", now * 1000 + 5000), "the best node (high), 5 s");
    let again = b.log.reserve_next(&x.pubkey(), &f, &mut res, now, DEFAULT_RESERVATION_TTL_MS).unwrap().unwrap();
    assert_eq!(again, rx, "a retried reserve returns the same reservation");
    let ry = b.log.reserve_next(&y.pubkey(), &f, &mut res, now, DEFAULT_RESERVATION_TTL_MS).unwrap().unwrap();
    assert_eq!(ry.node, "tk_bed_0001", "y skips x's reserved node");
    // y's one-call claim_next skips x's reservation but not its own
    let cid = b.next_cid();
    let got = b.log.claim_next(&y.pubkey(), &f, &res, now, |n| Bed::claim_raw(&y, &cid, n, now)).unwrap().unwrap();
    assert_eq!(got.node, "tk_bed_0001", "its own reservation is not skipped");
    res.remove(&got.node);
    // not authority: z's direct claim.taken on x's reserved node is accepted by the log rules
    let raw = Bed::claim_raw(&z, "direct", "tk_bed_0002", now);
    b.log.append(&raw, now).unwrap();
    // x's reservation now names a claimed node: reserving again finds the next free one
    let rx2 = b.log.reserve_next(&x.pubkey(), &f, &mut res, now, DEFAULT_RESERVATION_TTL_MS).unwrap().unwrap();
    assert_eq!(rx2.node, "tk_bed_0000");
    // after the TTL another key may take it
    let later = now + 6;
    let rz = b.log.reserve_next(&z.pubkey(), &f, &mut res, later, DEFAULT_RESERVATION_TTL_MS).unwrap().unwrap();
    assert_eq!(rz.node, "tk_bed_0000", "x's reservation lapsed");
}

#[test]
fn concurrent_claim_next_hands_each_caller_a_different_node() {
    // 64 callers, 32 ready nodes, one shared log behind a mutex (the MCP server's shape)
    let b = Bed::new(32, 64, 3);
    let agents = b.agents.clone();
    let now = b.now;
    let log = Arc::new(Mutex::new(b.log));
    let handles: Vec<_> = agents
        .into_iter()
        .enumerate()
        .map(|(i, a)| {
            let log = log.clone();
            std::thread::spawn(move || {
                let res = Reservations::new();
                let mut l = log.lock().unwrap();
                l.claim_next(&a.pubkey(), &ClaimFilter::default(), &res, now, |n| Bed::claim_raw(&a, &format!("t{i}"), n, now)).unwrap().map(|c| (c.node, a.pubkey().clone()))
            })
        })
        .collect();
    let got: Vec<(String, String)> = handles.into_iter().filter_map(|h| h.join().unwrap()).collect();
    assert_eq!(got.len(), 32, "exactly one claim per ready node");
    let nodes: BTreeSet<&String> = got.iter().map(|(n, _)| n).collect();
    assert_eq!(nodes.len(), 32, "no node handed out twice");
    let l = log.lock().unwrap();
    for (n, holder) in &got {
        assert_eq!(&l.node(n).unwrap().claim.as_ref().unwrap().holder, holder);
    }
    assert!(l.rejects.is_empty(), "no claim was refused: {:?}", l.rejects);
}

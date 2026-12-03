//! The past bound on `created_at`. Off by default in core; with a `PastSkew` the log refuses a
//! covered role's event signed more than `skew_s` before its receipt (`past_timestamp`), at
//! admission only: after idempotency and the actor lookup, never on a replay of a persisted log,
//! so an old log folds identically under any bound.

use serde_json::json;
use sharedcontext::work::envelope::{Event, EventBuilder, PastSkew};
use sharedcontext::work::fixture::{self, AGENT_A, PROJECT, STEWARD};
use sharedcontext::work::log::Appended;
use sharedcontext::work::policy::Policy;
use sharedcontext::work::state::Batch;
use sharedcontext::work::verify::RejectReason;
use sharedcontext::work::{Log, StateStore};

fn probe() -> (fixture::Scenario, String) {
    let mut t = fixture::Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = t.node_id();
    let e = t.ev(STEWARD, "node.created", Some(&id), json!({"kind": "issue", "title": "work"}));
    t.ok(e);
    (t, id)
}

/// `actor`'s event signed at `created_at` (the scenario's clock is untouched).
fn signed_at(t: &mut fixture::Scenario, actor: &str, created_at: u64, x: &str, node: Option<&str>, cid: &str, content: serde_json::Value) -> Event {
    let mut b = EventBuilder::new(actor, created_at, x, PROJECT, cid).content(content);
    if let Some(n) = node {
        b = b.node(n);
    }
    t.keys.sign(b.build())
}

fn note_at(t: &mut fixture::Scenario, actor: &str, node: &str, created_at: u64, cid: &str) -> Event {
    signed_at(t, actor, created_at, "note.added", Some(node), cid, json!({"layer": "working", "text": cid}))
}

fn append(t: &mut fixture::Scenario, ev: &Event, received_at: u64) -> Result<Appended, RejectReason> {
    t.log.append_event(ev, received_at).map_err(|r| r.reason)
}

#[test]
fn core_has_no_lower_bound_by_default() {
    let (mut t, id) = probe();
    assert!(t.log.past_skew.is_none(), "off unless a log is given one; the ticket service turns it on");
    let now = t.now;
    let e = note_at(&mut t, AGENT_A, &id, now - 100_000, "old-note");
    assert!(append(&mut t, &e, now).unwrap().is_new(), "an agent event signed a day earlier is accepted, as before");
}

#[test]
fn an_agent_event_at_the_edge_inside_and_outside_the_bound() {
    let (mut t, id) = probe();
    t.log.past_skew = Some(PastSkew::default());
    let now = t.now;
    let edge = note_at(&mut t, AGENT_A, &id, now - 900, "edge");
    assert!(append(&mut t, &edge, now).unwrap().is_new(), "created_at = received_at − 900 is accepted");
    let inside = note_at(&mut t, AGENT_A, &id, now - 899, "inside");
    assert!(append(&mut t, &inside, now).unwrap().is_new(), "just inside");
    let head = t.log.len();
    let outside = note_at(&mut t, AGENT_A, &id, now - 901, "outside");
    let raw = serde_json::to_string(&outside).unwrap();
    assert_eq!(t.log.check(&raw, now).unwrap_err().reason, RejectReason::PastTimestamp, "the dry run says the same");
    let r = t.log.append_event(&outside, now).unwrap_err();
    assert_eq!(r.reason, RejectReason::PastTimestamp);
    assert_eq!(r.reason.name(), "past_timestamp");
    let d = r.detail.unwrap();
    assert_eq!((d["created_at"].as_u64(), d["received_at"].as_u64(), d["past_skew_s"].as_u64(), d["role"].as_str()), (Some(now - 901), Some(now), Some(900), Some("agent")));
    assert_eq!(t.log.len(), head, "nothing appended");
    assert_eq!(t.log.rejects.last().unwrap().reason, RejectReason::PastTimestamp, "journaled like any reject");
    // the same act signed again with a current created_at and the same client id is accepted
    let again = note_at(&mut t, AGENT_A, &id, now, "outside");
    assert!(append(&mut t, &again, now).unwrap().is_new(), "the client id may stay");
    // a configured bound of another size
    t.log.past_skew = Some(PastSkew::new(60, &["agent"]));
    let a = note_at(&mut t, AGENT_A, &id, now - 60, "sixty");
    assert!(append(&mut t, &a, now).is_ok());
    let b = note_at(&mut t, AGENT_A, &id, now - 61, "sixty-one");
    assert_eq!(append(&mut t, &b, now).unwrap_err(), RejectReason::PastTimestamp);
}

#[test]
fn only_the_covered_roles_are_bounded() {
    let (mut t, id) = probe();
    t.log.past_skew = Some(PastSkew::default());
    let now = t.now;
    // a steward's backfill (an import signs with historic times, e.g. the Beads importer) passes
    let st = note_at(&mut t, STEWARD, &id, now - 30 * 86_400, "steward-old");
    assert!(append(&mut t, &st, now).unwrap().is_new(), "stewards are not covered by default");
    // listed, it is bounded too
    t.log.past_skew = Some(PastSkew::new(900, &["agent", "steward"]));
    let st2 = note_at(&mut t, STEWARD, &id, now - 901, "steward-listed");
    assert_eq!(append(&mut t, &st2, now).unwrap_err(), RejectReason::PastTimestamp);
}

#[test]
fn idempotency_and_the_actor_lookup_come_first() {
    let (mut t, id) = probe();
    t.log.past_skew = Some(PastSkew::default());
    let t0 = t.now;
    let first = note_at(&mut t, AGENT_A, &id, t0, "cid-1");
    let seq = append(&mut t, &first, t0).unwrap().seq();
    let later = t0 + 5_000;
    // an exact resend long after it was signed still returns its seq (idempotency first)
    match append(&mut t, &first, later).unwrap() {
        Appended::Duplicate { seq: s, id: i } => assert_eq!((s, i), (seq, first.id.clone())),
        other => panic!("expected the resend's original seq, got {other:?}"),
    }
    // a different, stale event on the same live client id is `duplicate`, as before
    let other = note_at(&mut t, AGENT_A, &id, t0 - 10, "cid-1");
    assert_eq!(append(&mut t, &other, later).unwrap_err(), RejectReason::Duplicate);
    // a stranger's stale event is `unknown_actor`: it learns nothing about the bound
    let stranger = sharedcontext::signed::Signer::from_seed("stranger");
    let ev = EventBuilder::new(&stranger.pubkey(), t0 - 5_000, "note.added", PROJECT, "s-1").node(&id).content(json!({"layer": "working", "text": "x"})).sign(&stranger.secret());
    assert_eq!(append(&mut t, &ev, later).unwrap_err(), RejectReason::UnknownActor);
}

/// A log written without the bound (or before it existed) holds agent events signed long before
/// their receipt. Replayed into a log that has the bound, through `stage_replay` (restore from
/// shipped segments) or `restore_into` (a cache rebuild), every event lands at its seq and the
/// folded state is byte-identical; history still verifies; only new events are checked.
#[test]
fn an_old_log_replays_and_folds_identically_under_the_bound() {
    let (mut t, id) = probe();
    let now = t.now;
    // written with no bound: a claim, a note and a renewal, each signed well before receipt
    let claim = signed_at(&mut t, AGENT_A, now - 5_000, "claim.taken", Some(&id), "old-claim", json!({"intent": "fix", "lease_s": 1800}));
    let claim_id = claim.id.clone();
    assert!(append(&mut t, &claim, now).unwrap().is_new());
    let note = note_at(&mut t, AGENT_A, &id, now - 3_600, "old-note");
    assert!(append(&mut t, &note, now + 1).unwrap().is_new());
    let renew = EventBuilder::new(AGENT_A, now - 2_000, "claim.renewed", PROJECT, "old-renew").node(&id).content(json!({"lease_s": 1800})).tag("e", &claim_id);
    let renew = t.keys.sign(renew.build());
    assert!(append(&mut t, &renew, now + 2).unwrap().is_new());
    let events = t.log.events.clone();
    let want = t.log.snapshot_json();
    assert!(events.iter().filter(|s| s.event.pubkey == AGENT_A).all(|s| s.event.created_at + 900 < s.received_at), "the log holds agent events outside the bound");

    // restore path: re-validated, reactions off, the past bound not re-decided
    let mut fresh = Log::with_system_key(Policy::default_policy(), t.keys.system());
    fresh.past_skew = Some(PastSkew::default());
    let mut b = Batch::new();
    for s in &events {
        fresh.accept_as_written(&s.event);
        let a = fresh.stage_replay(&mut b, &serde_json::to_string(&s.event).unwrap(), s.received_at).unwrap_or_else(|r| panic!("seq {}: {r:?}", s.seq));
        assert_eq!(a.seq(), s.seq);
    }
    fresh.accept_nothing_unknown();
    fresh.source.apply(b);
    assert_eq!(fresh.snapshot_json(), want, "the same fold, byte for byte");
    assert_eq!(fresh.verify_history().unwrap(), events.len(), "history re-verification does not see the bound");

    // cache-rebuild path: no validation at all
    let mut rebuilt = Log::with_system_key(Policy::default_policy(), t.keys.system());
    rebuilt.past_skew = Some(PastSkew::new(1, &["agent", "person", "steward", "adapter", "system"]));
    for s in &events {
        let mut b = Batch::new();
        rebuilt.restore_into(&mut b, s).unwrap();
        rebuilt.source.apply(b);
    }
    assert_eq!(rebuilt.snapshot_json(), want);

    // a new event is checked: the same stale shape is now refused live, a current one accepted
    let at = now + 10;
    let stale = note_at(&mut t, AGENT_A, &id, at - 901, "new-stale");
    assert_eq!(fresh.append_event(&stale, at).unwrap_err().reason, RejectReason::PastTimestamp);
    let fresh_note = note_at(&mut t, AGENT_A, &id, at, "new-current");
    assert!(fresh.append_event(&fresh_note, at).unwrap().is_new());
}

/// The committed fixture scenario, built and replayed under the bound: its events are signed at
/// receipt, so the bound changes nothing, and a `stage_replay` of the whole log folds to the same
/// snapshot.
#[test]
fn the_fixture_folds_the_same_under_the_bound() {
    let s = fixture::build(Policy::default_policy());
    let events = s.log.events.clone();
    let want = s.log.snapshot_json();
    let mut fresh = Log::with_system_key(Policy::default_policy(), s.keys.system());
    fresh.policy_docs = s.log.policy_docs.clone();
    fresh.past_skew = Some(PastSkew::default());
    let mut b = Batch::new();
    for e in &events {
        fresh.accept_as_written(&e.event);
        let a = fresh.stage_replay(&mut b, &serde_json::to_string(&e.event).unwrap(), e.received_at).unwrap_or_else(|r| panic!("seq {}: {r:?}", e.seq));
        assert_eq!(a.seq(), e.seq);
    }
    fresh.source.apply(b);
    assert_eq!(fresh.snapshot_json(), want);
    // and every fixture event is within the bound at its own receipt (signed at receipt)
    let bound = PastSkew::default();
    for e in &events {
        let role = s.log.registry_at(e.seq).role_of(&e.event.pubkey).unwrap_or("").to_string();
        assert_eq!(bound.check(&role, e.event.created_at, e.received_at), Ok(()), "seq {}", e.seq);
    }
}

//! Unknown top-level fields are refused at the log, unknown tags stay ignored, and `idem` entries
//! expire after the retention window. The fixture's `unknown_fields_scenario` carries the same rules;
//! these tests state each one on its own.

use serde_json::json;
use sharedcontext::work::fixture::{self, AGENT_A, PERSON, STEWARD};
use sharedcontext::work::log::Appended;
use sharedcontext::work::policy::Policy;
use sharedcontext::work::state::Batch;
use sharedcontext::work::types::{content_fields, unknown_content_fields, KNOWN_TYPES};
use sharedcontext::work::verify::RejectReason;

fn probe() -> (fixture::Scenario, String) {
    let mut t = fixture::Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = t.issue("probe", "high", &["fp:z1"], None, "run-1", "sha-1");
    (t, id)
}

fn reason(t: &mut fixture::Scenario, ev: &sharedcontext::work::envelope::Event) -> Result<Appended, RejectReason> {
    let now = t.now;
    t.log.append_event(ev, now).map_err(|r| r.reason)
}

// ---- strict top-level fields -------------------------------------------------------------------

#[test]
fn an_unknown_top_level_field_is_refused_with_its_name() {
    let (mut t, id) = probe();
    let e = t.ev(AGENT_A, "claim.taken", Some(&id), json!({"intent": "fix", "priority_hint": 3, "zz": true}));
    let r = t.log.append_event(&e, t.now).unwrap_err();
    assert_eq!(r.reason, RejectReason::UnknownField);
    assert_eq!(r.reason.name(), "unknown_field");
    let d = r.detail.unwrap();
    assert_eq!(d["type"], "claim.taken");
    assert_eq!(d["fields"], json!(["priority_hint", "zz"]), "every unknown field, sorted");
    assert!(t.log.node(&id).unwrap().claim.is_none(), "nothing appended");
    assert_eq!(t.log.rejects.last().unwrap().reason, RejectReason::UnknownField, "journaled like any reject");
    // the same claim without the fields is accepted
    let e = t.ev(AGENT_A, "claim.taken", Some(&id), json!({"intent": "fix"}));
    assert!(reason(&mut t, &e).is_ok());
}

#[test]
fn every_known_type_refuses_an_extra_top_level_field() {
    for x in KNOWN_TYPES {
        let allowed = content_fields(x).unwrap();
        let mut c = serde_json::Map::new();
        c.insert("zz_not_in_the_contract".into(), json!(1));
        assert_eq!(unknown_content_fields(x, &serde_json::Value::Object(c).to_string()), vec!["zz_not_in_the_contract"], "{x}");
        // and none of its own fields is unknown
        let own: serde_json::Map<String, serde_json::Value> = allowed.iter().map(|f| (f.to_string(), json!(null))).collect();
        assert!(unknown_content_fields(x, &serde_json::Value::Object(own).to_string()).is_empty(), "{x}");
    }
}

#[test]
fn unknown_tags_are_ignored_and_the_fold_does_not_see_them() {
    let (mut t, id) = probe();
    let plain = t.ev(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "same note"}));
    let tagged = t.ev_with(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "same note"}), &[("t", "triage"), ("q", "anything"), ("t", "second")]);
    let a = t.ok(plain);
    let b = t.ok(tagged);
    assert!(a.is_new() && b.is_new());
    let n = t.log.node(&id).unwrap();
    let (x, y) = (&n.notes[n.notes.len() - 2], &n.notes[n.notes.len() - 1]);
    assert_eq!((x.text.as_deref(), &x.layer, &x.by), (y.text.as_deref(), &y.layer, &y.by), "the tags change nothing the fold records");
}

#[test]
fn nested_objects_are_checked_too() {
    // the rule covers nested objects as well as top-level fields (`tests/work/nested_fields.rs`): a
    // session reference with an extra key is refused, by its path
    let (mut t, id) = probe();
    let e = t.ev(AGENT_A, "claim.taken", Some(&id), json!({"intent": "fix", "session": {"session_id": "s-1", "agent_cli": "cli", "resumed_from": "s-0"}}));
    let r = t.log.append_event(&e, t.now).unwrap_err();
    assert_eq!(r.reason, RejectReason::UnknownField);
    assert_eq!(r.detail.unwrap()["fields"], json!(["session.resumed_from"]));
    let e = t.ev(AGENT_A, "claim.taken", Some(&id), json!({"intent": "fix", "session": {"session_id": "s-1", "agent_cli": "cli"}}));
    assert!(reason(&mut t, &e).is_ok());
    assert_eq!(t.log.node(&id).unwrap().claim.as_ref().unwrap().session.as_ref().unwrap().session_id, "s-1");
}

#[test]
fn the_field_check_precedes_idempotency_and_the_actor_lookup() {
    let (mut t, id) = probe();
    // a newer minor accepted it; this reader's service does not, not even as a resend
    let e = t.ev(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "x", "weight": 1}));
    t.log.accept_unknown_fields = true;
    t.ok(e.clone());
    t.log.accept_unknown_fields = false;
    assert_eq!(reason(&mut t, &e).unwrap_err(), RejectReason::UnknownField, "resend: schema step first, like an unknown type");
    t.log.accept_unknown_fields = true;
    assert!(matches!(reason(&mut t, &e), Ok(Appended::Duplicate { .. })), "with the newer minor's setting it is a resend");
    t.log.accept_unknown_fields = false;
    // a stranger learns nothing beyond the schema
    let stranger = t.keys.by_label("stranger").unwrap().clone();
    let e = t.keys.sign(stranger.builder(t.now, "note.added", fixture::PROJECT, "s-1").node(&id).content(json!({"layer": "working", "text": "x", "weight": 1})).build());
    assert_eq!(reason(&mut t, &e).unwrap_err(), RejectReason::UnknownField);
}

#[test]
fn a_bad_payload_is_reported_before_unknown_fields() {
    let (mut t, id) = probe();
    let e = t.ev(AGENT_A, "claim.taken", Some(&id), json!({"intent": 7, "zz": 1}));
    assert_eq!(reason(&mut t, &e).unwrap_err(), RejectReason::BadPayload);
}

#[test]
fn the_newer_minor_setting_admits_the_field_and_the_fold_ignores_it() {
    let (mut t, id) = probe();
    let e = t.ev(AGENT_A, "claim.taken", Some(&id), json!({"intent": "fix", "lease_s": 600, "priority_hint": 3}));
    t.log.accept_as_written(&e);
    assert!(t.log.accept_unknown_fields && !t.log.accept_unknown_types);
    t.ok(e);
    t.log.accept_nothing_unknown();
    let c = t.log.node(&id).unwrap().claim.clone().unwrap();
    assert_eq!((c.holder.as_str(), c.lease_s), (AGENT_A, 600));
}

#[test]
fn a_persisted_log_replays_without_the_admission_check() {
    // restore (`stage_replay`) re-validates a persisted log; an event admitted before this check (or
    // by a newer minor) carries fields this reader refuses on a live append, and still replays
    let (mut t, id) = probe();
    let e = t.ev(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "old", "meta": {"k": 1}}));
    t.log.accept_unknown_fields = true;
    t.ok(e);
    t.log.accept_unknown_fields = false;
    let events = t.log.events.clone();
    let mut fresh = sharedcontext::work::Log::with_system_key(Policy::default_policy(), t.keys.system());
    let mut b = Batch::new();
    for s in &events {
        let a = fresh.stage_replay(&mut b, &serde_json::to_string(&s.event).unwrap(), s.received_at).unwrap();
        assert_eq!(a.seq(), s.seq);
    }
    // a live append of the same kind of event is refused
    let live = t.ev(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "new", "meta": {"k": 1}}));
    assert_eq!(fresh.check(&serde_json::to_string(&live).unwrap(), t.now).unwrap_err().reason, RejectReason::UnknownField);
}

/// `tools-node/content-fields.json` is the TypeScript side's copy of the field table (its
/// `verify-fixture.mjs` checks the fixture against it); it must equal the Rust table, which is read
/// from the payload structs. On a mismatch the expected file content is printed.
#[test]
fn the_typescript_field_table_equals_the_rust_one() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools-node/content-fields.json");
    let types: serde_json::Map<String, serde_json::Value> = KNOWN_TYPES.iter().map(|x| (x.to_string(), json!(content_fields(x).unwrap()))).collect();
    let want = json!({
        "_note": "Top-level content fields per event type (unknown top-level fields are refused at the log, unknown tags ignored), and the keys of the `source` provenance object (refused inside `source` with invalid_value). The TypeScript copy of sharedcontext::work::types::content_fields and provenance_fields; cargo test (tests/work/unknown_fields.rs) fails when the two differ.",
        "source_fields": sharedcontext::work::types::provenance_fields(),
        "types": types,
    });
    let want_text = format!("{}\n", serde_json::to_string_pretty(&sharedcontext::signed::sort_keys(want.clone())).unwrap());
    // No skip: a missing tools-node/ (moved or renamed) must fail here, not pass unchecked
    let got = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (this test needs the repository's tools-node/ beside crates/)", path.display()));
    assert!(got == want_text, "{} differs from the Rust table; expected content:\n{want_text}", path.display());
}

#[test]
fn a_flattened_payload_is_checked_with_its_flattened_fields() {
    let (mut t, _) = probe();
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({"org": "org-a", "teams": ["team-a"], "role": "fixer"}));
    assert!(reason(&mut t, &e).is_ok(), "every field of ProfileSet and ProfileFields is known");
    let e = t.profile(AGENT_A, "agent", Some(PERSON), json!({"org": "org-a", "display_name": "alpha"}));
    assert_eq!(reason(&mut t, &e).unwrap_err(), RejectReason::UnknownField);
}

// ---- idem retention -----------------------------------------------------------------------------

const R: u64 = 1_000;

/// A note by agent-alpha on `node` with client id `cid` at the scenario clock.
fn note(t: &mut fixture::Scenario, node: &str, cid: &str, text: &str) -> sharedcontext::work::envelope::Event {
    t.ev_cid(AGENT_A, "note.added", Some(node), json!({"layer": "working", "text": text}), cid)
}

fn at(t: &mut fixture::Scenario, now: u64, ev: &sharedcontext::work::envelope::Event) -> Result<Appended, sharedcontext::work::log::Rejected> {
    t.now = now;
    t.log.append_event(ev, now)
}

#[test]
fn the_default_window_is_thirty_days_and_the_rule_is_monotone() {
    assert_eq!(sharedcontext::work::DEFAULT_IDEM_RETENTION_S, 30 * 86_400);
    assert_eq!(sharedcontext::work::Log::new(Policy::default_policy()).idem_retention_s, Some(30 * 86_400));
    use sharedcontext::work::idem_expired;
    assert!(!idem_expired(Some(R), Some(100), 100 + R - 1), "live one second before");
    assert!(idem_expired(Some(R), Some(100), 100 + R), "expired at written_at + retention");
    assert!(idem_expired(Some(R), Some(100), 100 + R + 10_000));
    assert!(!idem_expired(None, Some(100), u64::MAX), "no retention: never");
    assert!(!idem_expired(Some(R), None, u64::MAX), "undated: never");
}

#[test]
fn live_entries_keep_the_stored_id_rule() {
    // the idempotency shortcut only when the stored id equals the presented id; a
    // different event reusing a live client id is `duplicate`
    let (mut t, id) = probe();
    t.log.idem_retention_s = Some(R);
    let t0 = t.now;
    let a = note(&mut t, &id, "cid-x", "first");
    let first = at(&mut t, t0, &a).unwrap();
    let seq_a = first.seq();
    assert!(first.is_new());
    let resend = at(&mut t, t0 + R - 1, &a).unwrap();
    assert!(matches!(resend, Appended::Duplicate { seq, .. } if seq == seq_a), "exact resend inside the window");
    t.now = t0 + 5;
    let b = note(&mut t, &id, "cid-x", "second, same client id");
    let r = at(&mut t, t0 + R - 1, &b).unwrap_err();
    assert_eq!(r.reason, RejectReason::Duplicate);
    let d = r.detail.unwrap();
    assert_eq!((d["existing"].as_str(), d["seq"].as_u64()), (Some(a.id.as_str()), Some(seq_a)));
}

#[test]
fn after_expiry_a_different_event_may_reuse_the_client_id() {
    let (mut t, id) = probe();
    t.log.idem_retention_s = Some(R);
    let t0 = t.now;
    let a = note(&mut t, &id, "cid-x", "first");
    let seq_a = at(&mut t, t0, &a).unwrap().seq();
    t.now = t0 + 10;
    let b = note(&mut t, &id, "cid-x", "second, same client id");
    assert_eq!(at(&mut t, t0 + R - 1, &b).unwrap_err().reason, RejectReason::Duplicate, "one second before expiry");
    let ok = at(&mut t, t0 + R, &b).unwrap();
    assert!(ok.is_new(), "expired: the client id is free for a different event");
    let seq_b = ok.seq();
    assert!(seq_b > seq_a);
    // the entry now belongs to b, live from b's receipt
    let e = sharedcontext::work::StateSource::idem_entry(&t.log.source, AGENT_A, "cid-x").unwrap();
    assert_eq!((e.id.as_str(), e.written_at), (b.id.as_str(), Some(t0 + R)));
    assert!(matches!(at(&mut t, t0 + R + 1, &b).unwrap(), Appended::Duplicate { seq, .. } if seq == seq_b));
    // an exact resend of a (the earlier holder) is still a resend of a, not `duplicate`
    assert!(matches!(at(&mut t, t0 + R + 2, &a).unwrap(), Appended::Duplicate { seq, .. } if seq == seq_a));
    // a third event inside b's window is refused against b
    t.now = t0 + R + 3;
    let c = note(&mut t, &id, "cid-x", "third");
    let r = at(&mut t, t0 + R + 3, &c).unwrap_err();
    assert_eq!((r.reason, r.detail.unwrap()["existing"].as_str().map(String::from)), (RejectReason::Duplicate, Some(b.id.clone())));
}

#[test]
fn an_exact_resend_after_expiry_and_compaction_is_still_a_resend() {
    let (mut t, id) = probe();
    t.log.idem_retention_s = Some(R);
    let t0 = t.now;
    let a = note(&mut t, &id, "cid-x", "first");
    let seq_a = at(&mut t, t0, &a).unwrap().seq();
    let entries = t.log.source.idem_len();
    // expired but not compacted: the entry still names a
    assert!(matches!(at(&mut t, t0 + R + 5, &a).unwrap(), Appended::Duplicate { seq, .. } if seq == seq_a));
    // compacted: no entry; a was signed long enough ago that the log looks its id up
    let dropped = t.log.source.drop_expired_idem(Some(R), t0 + R + 5);
    assert!(dropped >= 1 && t.log.source.idem_len() == entries - dropped);
    let len = t.log.len();
    assert!(matches!(at(&mut t, t0 + R + 6, &a).unwrap(), Appended::Duplicate { seq, .. } if seq == seq_a), "found through the event index");
    assert_eq!(t.log.len(), len, "nothing appended");
    // and the client id is free for a different event
    t.now = t0 + R + 7;
    let b = note(&mut t, &id, "cid-x", "second");
    assert!(at(&mut t, t0 + R + 7, &b).unwrap().is_new());
}

#[test]
fn compaction_drops_only_expired_entries_and_changes_no_outcome() {
    let (mut t, id) = probe();
    t.log.idem_retention_s = Some(R);
    let t0 = t.now;
    let old = note(&mut t, &id, "cid-old", "old");
    at(&mut t, t0, &old).unwrap();
    t.now = t0 + R / 2;
    let young = note(&mut t, &id, "cid-young", "young");
    at(&mut t, t0 + R / 2, &young).unwrap();
    let before = t.log.source.idem_len();
    // at t0 + R: everything written before t0 (the probe's events) and `old` expire, `young` does not
    let dropped = t.log.source.drop_expired_idem(Some(R), t0 + R);
    assert_eq!(t.log.source.idem_len(), before - dropped);
    assert!(sharedcontext::work::StateSource::idem_entry(&t.log.source, AGENT_A, "cid-old").is_none());
    assert!(sharedcontext::work::StateSource::idem_entry(&t.log.source, AGENT_A, "cid-young").is_some(), "a live entry survives");
    t.now = t0 + R + 1;
    let reuse = note(&mut t, &id, "cid-young", "reuse inside young's window");
    assert_eq!(at(&mut t, t0 + R + 1, &reuse).unwrap_err().reason, RejectReason::Duplicate);
    assert_eq!(t.log.source.drop_expired_idem(None, u64::MAX), 0, "no retention: nothing expires");
}

#[test]
fn the_window_is_configurable_and_none_keeps_entries_forever() {
    let (mut t, id) = probe();
    t.log.idem_retention_s = None;
    let t0 = t.now;
    let a = note(&mut t, &id, "cid-x", "first");
    at(&mut t, t0, &a).unwrap();
    t.now = t0 + 10 * 365 * 86_400;
    let b = note(&mut t, &id, "cid-x", "ten years later");
    assert_eq!(at(&mut t, t0 + 10 * 365 * 86_400, &b).unwrap_err().reason, RejectReason::Duplicate);
    // a shorter window on the same log frees it
    t.log.idem_retention_s = Some(86_400);
    assert!(at(&mut t, t0 + 10 * 365 * 86_400, &b).unwrap().is_new());
}

#[test]
fn a_persisted_reuse_replays_under_any_window() {
    // a log that reused a client id after expiry restores under a longer window: replay does not
    // re-decide idempotency (it was decided at admission)
    let (mut t, id) = probe();
    t.log.idem_retention_s = Some(R);
    let t0 = t.now;
    let a = note(&mut t, &id, "cid-x", "first");
    at(&mut t, t0, &a).unwrap();
    t.now = t0 + R;
    let b = note(&mut t, &id, "cid-x", "second");
    at(&mut t, t0 + R, &b).unwrap();
    let events = t.log.events.clone();
    let mut fresh = sharedcontext::work::Log::with_system_key(Policy::default_policy(), t.keys.system());
    fresh.idem_retention_s = Some(100 * R);
    let mut batch = Batch::new();
    for s in &events {
        assert_eq!(fresh.stage_replay(&mut batch, &serde_json::to_string(&s.event).unwrap(), s.received_at).unwrap().seq(), s.seq);
    }
    use sharedcontext::work::StateStore;
    fresh.source.apply(batch);
    // a live append under the longer window is refused against b
    t.now = t0 + R + 1;
    let c = note(&mut t, &id, "cid-x", "third");
    assert_eq!(fresh.check(&serde_json::to_string(&c).unwrap(), t0 + R + 1).unwrap_err().reason, RejectReason::Duplicate);
}

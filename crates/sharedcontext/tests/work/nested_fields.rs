//! Unknown nested fields: the log refuses an unknown key at every level of a payload, named by its
//! path from the top, as it refuses an unknown top-level key. The payload structs stay lenient, so
//! a stored log written before the rule, or by a newer minor, still replays.

use serde_json::{json, Value};
use sharedcontext::work::fixture::{self, AGENT_A, STEWARD};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::state::Batch;
use sharedcontext::work::types::{parse_payload, unknown_content_fields, unknown_nested_fields};
use sharedcontext::work::verify::RejectReason;

const PK: &str = "b6167fe507e58693832d9b76036ae811f8d466e4154598231da25d777adfee53";

/// One case per nested struct of the contract: (type, content with `zz` added at one nested level,
/// the path the check must name).
fn cases() -> Vec<(&'static str, Value, String)> {
    let actor = json!({"role": "agent", "label": "a", "limits": {"events_per_min": 60, "open_claims": 3}});
    let mut with_zz = actor.clone();
    with_zz["zz"] = json!(1);
    let mut limits_zz = actor.clone();
    limits_zz["limits"]["zz"] = json!(1);
    let session = json!({"session_id": "s", "zz": 1});
    vec![
        ("project.created", json!({"name": "p", "repo": {"host": "h", "owner": "o", "name": "n", "zz": 1}}), "repo.zz".into()),
        ("project.policy_set", json!({"policy_ref": "sha256:x", "actors": {PK: with_zz}}), format!("actors.{PK}.zz")),
        ("project.policy_set", json!({"policy_ref": "sha256:x", "actors": {PK: limits_zz}}), format!("actors.{PK}.limits.zz")),
        ("node.created", json!({"kind": "issue", "origin": {"source": "s", "zz": 1}}), "origin.zz".into()),
        ("node.created", json!({"kind": "issue", "opened_at": {"sha": "s", "zz": 1}}), "opened_at.zz".into()),
        ("node.created", json!({"kind": "change", "pr": {"number": 1, "zz": 1}}), "pr.zz".into()),
        ("node.created", json!({"kind": "goal", "horizon": {"from": 1, "to": 2, "zz": 1}}), "horizon.zz".into()),
        ("node.created", json!({"kind": "goal", "measures": [{"name": "a"}, {"name": "b", "zz": 1}]}), "measures[1].zz".into()),
        ("node.split", json!({"into": [{"node_id": "n", "zz": 1}]}), "into[0].zz".into()),
        ("node.closed", json!({"outcome": "done", "evidence": {"run_id": "r", "zz": 1}}), "evidence.zz".into()),
        ("node.closed", json!({"outcome": "done", "override": {"reason": "r", "policy_clause": "c", "zz": 1}}), "override.zz".into()),
        ("node.closed", json!({"outcome": "cancelled", "cancel": {"reason": "r", "zz": 1}}), "cancel.zz".into()),
        ("node.closed", json!({"outcome": "done", "unverified": {"system": "s", "external_state": "x", "zz": 1}}), "unverified.zz".into()),
        ("node.closed", json!({"outcome": "done", "closed_at": {"at": 1, "zz": 1}}), "closed_at.zz".into()),
        ("node.reopened", json!({"cause": "regression", "evidence": {"run_id": "r", "zz": 1}}), "evidence.zz".into()),
        ("goal.measures_set", json!({"measures": [{"name": "a", "zz": 1}]}), "measures[0].zz".into()),
        ("note.added", json!({"layer": "working", "blob": {"digest": "d", "zz": 1}}), "blob.zz".into()),
        ("note.added", json!({"layer": "working", "text": "t", "session": session}), "session.zz".into()),
        ("context.pinned", json!({"blob": {"digest": "d", "zz": 1}}), "blob.zz".into()),
        ("context.pinned", json!({"text": "t", "session": session}), "session.zz".into()),
        ("claim.taken", json!({"intent": "fix", "session": session}), "session.zz".into()),
        ("claim.renewed", json!({"session": session}), "session.zz".into()),
        ("claim.released", json!({"reason": "done", "session": session}), "session.zz".into()),
        ("state.transitioned", json!({"from": "a", "to": "b", "gate": {"kind": "approval", "ref": "r", "zz": 1}}), "gate.zz".into()),
        ("evidence.attached", json!({"run_id": "r", "verdicts": [{"finding_fp": "f", "verdict": "v", "zz": 1}]}), "verdicts[0].zz".into()),
        ("change.external_event", json!({"system": "github", "event": "merged", "pr": {"number": 1, "zz": 1}}), "pr.zz".into()),
        ("actor.enrolled", json!({"pubkey": PK, "limits": {"events_per_min": 1, "open_claims": 1, "zz": 1}}), "limits.zz".into()),
        ("actor.enrolled", json!({"pubkey": PK, "profile": {"org": "o", "zz": 1}}), "profile.zz".into()),
        ("actor.enrolled", json!({"pubkey": PK, "profile": {"flags": {"assign_work": true, "zz": 1}}}), "profile.flags.zz".into()),
        ("project.profile_set", json!({"pubkey": PK, "kind": "agent", "flags": {"assign_work": true, "zz": 1}}), "flags.zz".into()),
        ("project.budget_set", json!({"id": "b", "scope": {"kind": "org", "id": "o", "zz": 1}}), "scope.zz".into()),
        ("project.rule_set", json!({"id": "r", "scope": {"kind": "org", "id": "o", "zz": 1}}), "scope.zz".into()),
        ("project.budget_incident", json!({"budget": "b", "scope": {"kind": "org", "id": "o", "zz": 1}}), "scope.zz".into()),
    ]
}

#[test]
fn an_unknown_key_is_found_at_every_nested_level_by_its_path() {
    for (x, content, path) in cases() {
        let c = content.to_string();
        assert!(parse_payload(x, &c).is_ok(), "{x}: the case parses (the structs stay lenient)");
        assert_eq!(unknown_content_fields(x, &c), vec![path.clone()], "{x}");
        assert_eq!(unknown_nested_fields(x, &c), vec![path.clone()], "{x}");
        // and without the extra key, nothing is unknown
        let clean = c.replace(",\"zz\":1", "").replace("\"zz\":1,", "").replace("{\"zz\":1}", "{}");
        assert!(!clean.contains("zz"), "{x}: {clean}");
        assert!(unknown_content_fields(x, &clean).is_empty(), "{x}: {clean}");
    }
}

#[test]
fn every_unknown_key_is_named_sorted_top_level_and_nested_together() {
    let c = json!({"intent": "fix", "zz_top": 1, "session": {"session_id": "s", "b": 1, "a": {"deep": 1}}}).to_string();
    assert_eq!(unknown_content_fields("claim.taken", &c), vec!["session.a", "session.b", "zz_top"]);
}

#[test]
fn the_contract_s_open_fields_stay_open() {
    // project.policy_set.params: free-form policy parameters
    let c = json!({"policy_ref": "sha256:x", "params": {"anything": {"at": ["any", {"depth": 1}]}}}).to_string();
    assert!(unknown_content_fields("project.policy_set", &c).is_empty());
    // node.updated.patch: field → value, checked per key against field_ownership by the log
    let c = json!({"patch": {"title": "t", "covers_add": ["fp:1"], "custom": {"x": 1}}}).to_string();
    assert!(unknown_content_fields("node.updated", &c).is_empty());
    // the actors map is keyed by public key, not by field
    let c = json!({"policy_ref": "sha256:x", "actors": {PK: {"role": "agent"}, "another-key": {"role": "person"}}}).to_string();
    assert!(unknown_content_fields("project.policy_set", &c).is_empty());
    // `source` keys stay the provenance check's (invalid_value), not this check's
    let c = json!({"system": "jira", "external_id": "1", "direction": "in", "fields": [], "source": {"system": "jira", "issue_key": "WG-1"}}).to_string();
    assert!(unknown_content_fields("adapter.synced", &c).is_empty());
}

#[test]
fn content_that_does_not_parse_reports_nothing_nested() {
    // the payload parse refuses it first (bad_payload); the field check names nothing below the top
    let c = json!({"intent": "fix", "session": "not an object"}).to_string();
    assert!(parse_payload("claim.taken", &c).is_err());
    assert!(unknown_nested_fields("claim.taken", &c).is_empty());
    assert!(unknown_nested_fields("note.reacted", "{}").is_empty(), "unknown type");
}

fn probe() -> (fixture::Scenario, String) {
    let mut t = fixture::Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = t.issue("probe", "high", &["fp:z1"], None, "run-1", "sha-1");
    (t, id)
}

#[test]
fn the_log_refuses_an_unknown_nested_field_naming_its_path() {
    let (mut t, id) = probe();
    let e = t.ev(AGENT_A, "claim.taken", Some(&id), json!({"intent": "fix", "session": {"session_id": "s-1", "agent": "x"}}));
    let r = t.log.append_event(&e, t.now).unwrap_err();
    assert_eq!(r.reason, RejectReason::UnknownField);
    let d = r.detail.unwrap();
    assert_eq!(d["type"], "claim.taken");
    assert_eq!(d["fields"], json!(["session.agent"]));
    assert!(t.log.node(&id).unwrap().claim.is_none(), "nothing appended");
    // the same claim with a contract session is accepted
    let e = t.ev(AGENT_A, "claim.taken", Some(&id), json!({"intent": "fix", "session": {"session_id": "s-1", "agent_cli": "x"}}));
    t.ok(e);
}

#[test]
fn a_stored_event_with_a_nested_extra_still_replays() {
    // a log admitted before the rule (or by a newer minor) carries a nested extra: the fold stays
    // lenient, restore re-validates without the admission check, and a replay as written admits it
    let (mut t, id) = probe();
    let content = json!({"layer": "working", "text": "old", "session": {"session_id": "s", "extra": 1}});
    let e = t.ev(AGENT_A, "note.added", Some(&id), content.clone());
    t.log.accept_as_written(&e);
    t.ok(e.clone());
    t.log.accept_nothing_unknown();
    let events = t.log.events.clone();
    let mut fresh = sharedcontext::work::Log::with_system_key(Policy::default_policy(), t.keys.system());
    let mut b = Batch::new();
    for s in &events {
        let a = fresh.stage_replay(&mut b, &serde_json::to_string(&s.event).unwrap(), s.received_at).unwrap();
        assert_eq!(a.seq(), s.seq);
    }
    // a live append of the same shape is refused
    let live = t.ev(AGENT_A, "note.added", Some(&id), content);
    assert_eq!(t.log.check(&serde_json::to_string(&live).unwrap(), t.now).unwrap_err().reason, RejectReason::UnknownField);
}

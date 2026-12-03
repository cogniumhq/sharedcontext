//! Adapter provenance: `external_status` (the tracker's raw status) and a `source` object (where an
//! update came from) are defined fields on the external event types. The log validates them; the
//! fold records them read-only on the node's `external_state` and `external_events[]`; malformed
//! provenance is refused. The fixture's provenance section carries the same rules; these tests
//! state each one on its own. The adapter → log → fold round trip lives in the tracker adapters'
//! own tests.

use serde_json::{json, Value};
use sharedcontext::work::fixture::{self, ADAPTER, AGENT_A, STEWARD};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::log::Appended;
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::{content_fields, Provenance};
use sharedcontext::work::verify::RejectReason;

fn probe() -> (fixture::Scenario, String) {
    let mut t = fixture::Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let id = t.issue("probe", "high", &["fp:p1"], None, "run-1", "sha-1");
    (t, id)
}

fn append(t: &mut fixture::Scenario, x: &str, node: &str, content: Value) -> Result<Appended, (RejectReason, Option<Value>)> {
    let e = t.ev(ADAPTER, x, Some(node), content);
    let now = t.now;
    t.tick(1);
    t.log.append_event(&e, now).map_err(|r| (r.reason, r.detail))
}

fn src(now: u64) -> Value {
    json!({"system": "jira", "via": "webhook", "id": "10931", "url": "https://tracker.example/browse/WG-9", "actor": "acct-5b10", "delivered_at": now})
}

#[test]
fn the_fields_are_part_of_the_contract() {
    for x in ["external.state_changed", "change.external_event"] {
        let f = content_fields(x).unwrap();
        assert!(f.contains(&"external_status") && f.contains(&"source"), "{x}");
    }
    assert!(content_fields("adapter.synced").unwrap().contains(&"source"));
    assert!(!content_fields("adapter.synced").unwrap().contains(&"external_status"));
}

#[test]
fn a_tracker_report_with_provenance_is_accepted_and_recorded_read_only() {
    let (mut t, id) = probe();
    let now = t.now;
    append(&mut t, "external.state_changed", &id, json!({"system": "jira", "from": "ready", "to": "in_progress", "actor": "person-c", "external_status": "In Progress", "source": src(now)})).unwrap();
    let n = t.log.node(&id).unwrap();
    let es = n.external_state.as_ref().unwrap();
    assert_eq!(es.to, "in_progress", "the native vocabulary");
    assert_eq!(es.external_status.as_deref(), Some("In Progress"), "the tracker's raw status");
    let want: Provenance = serde_json::from_value(src(now)).unwrap();
    assert_eq!(es.source.as_ref(), Some(&want));
    assert_eq!(n.state, "ready", "a relay never moves state");
    // the watermark carries a source too (the fold keeps the watermark, the log keeps the source)
    append(&mut t, "adapter.synced", &id, json!({"system": "jira", "external_id": "10009", "direction": "in", "fields": ["status"], "external_version": "v2", "source": {"system": "jira", "url": "https://tracker.example/browse/WG-9"}})).unwrap();
    assert_eq!(t.log.node(&id).unwrap().refs["jira"].synced_in.as_ref().unwrap().external_version.as_deref(), Some("v2"));
    // a later report without provenance replaces the shadow, fields absent
    append(&mut t, "external.state_changed", &id, json!({"system": "jira", "to": "ready"})).unwrap();
    let es = t.log.node(&id).unwrap().external_state.clone().unwrap();
    assert_eq!((es.external_status, es.source), (None, None));
    // node.updated cannot touch them: they are not mutable fields
    let e = t.ev(STEWARD, "node.updated", Some(&id), json!({"patch": {"external_status": "Done"}}));
    let now = t.now;
    assert!(t.log.append_event(&e, now).is_err(), "external_status is not a patchable field");
}

#[test]
fn a_change_event_records_status_and_source_per_event() {
    let (mut t, issue) = probe();
    let c = t.node_id();
    let e = t.ev(AGENT_A, "node.created", Some(&c), json!({"kind": "change", "title": "c", "for": [issue], "pr": {"host": "github.com", "owner": "example", "repo": "service", "number": 9}, "head_sha": "h1"}));
    t.ok(e);
    let s = json!({"system": "github", "via": "webhook", "id": "gh-d-1", "url": "https://github.com/example/service/pull/9", "actor": "octo"});
    append(&mut t, "change.external_event", &c, json!({"system": "github", "event": "synchronized", "head_sha": "h2", "external_status": "open", "source": s})).unwrap();
    append(&mut t, "change.external_event", &c, json!({"system": "github", "event": "approved"})).unwrap();
    let n = t.log.node(&c).unwrap();
    assert_eq!(n.external_events.len(), 2);
    assert_eq!(n.external_events[0].external_status.as_deref(), Some("open"));
    assert_eq!(n.external_events[0].source.as_ref().unwrap().id.as_deref(), Some("gh-d-1"));
    assert_eq!((n.external_events[1].external_status.as_ref(), n.external_events[1].source.as_ref()), (None, None));
    let v = serde_json::to_value(&n.external_events[1]).unwrap();
    assert!(v.get("source").is_none() && v.get("external_status").is_none(), "omitted when absent: a log without provenance folds byte-identically");
}

#[test]
fn malformed_provenance_is_refused() {
    let (mut t, id) = probe();
    let now = t.now;
    let cases: Vec<(&str, &str, Value, RejectReason)> = vec![
        ("system mismatch", "external.state_changed", json!({"system": "jira", "to": "done", "source": {"system": "github"}}), RejectReason::InvalidValue),
        ("empty source system", "external.state_changed", json!({"system": "jira", "to": "done", "source": {"system": ""}}), RejectReason::InvalidValue),
        ("unknown source key", "external.state_changed", json!({"system": "jira", "to": "done", "source": {"system": "jira", "issue_key": "WG-9"}}), RejectReason::InvalidValue),
        ("source not an object", "external.state_changed", json!({"system": "jira", "to": "done", "source": "jira"}), RejectReason::BadPayload),
        ("delivered_at not an integer", "external.state_changed", json!({"system": "jira", "to": "done", "source": {"system": "jira", "delivered_at": "yesterday"}}), RejectReason::BadPayload),
        ("external_status not a string", "external.state_changed", json!({"system": "jira", "to": "done", "external_status": 3}), RejectReason::BadPayload),
        ("empty external_status", "external.state_changed", json!({"system": "jira", "to": "done", "external_status": ""}), RejectReason::InvalidValue),
        ("oversize external_status", "external.state_changed", json!({"system": "jira", "to": "done", "external_status": "x".repeat(257)}), RejectReason::InvalidValue),
        ("unknown via", "external.state_changed", json!({"system": "jira", "to": "done", "source": {"system": "jira", "via": "email"}}), RejectReason::InvalidValue),
        ("empty id", "external.state_changed", json!({"system": "jira", "to": "done", "source": {"system": "jira", "id": ""}}), RejectReason::InvalidValue),
        ("oversize url", "external.state_changed", json!({"system": "jira", "to": "done", "source": {"system": "jira", "url": format!("https://x/{}", "u".repeat(2048))}}), RejectReason::InvalidValue),
        ("delivered in the future", "external.state_changed", json!({"system": "jira", "to": "done", "source": {"system": "jira", "delivered_at": now + 3_600}}), RejectReason::InvalidValue),
        ("status on a watermark", "adapter.synced", json!({"system": "jira", "external_id": "1", "direction": "in", "fields": [], "external_status": "Done"}), RejectReason::UnknownField),
        ("bad source on a watermark", "adapter.synced", json!({"system": "jira", "external_id": "1", "direction": "in", "fields": [], "source": {"system": "plane"}}), RejectReason::InvalidValue),
    ];
    for (label, x, content, want) in cases {
        let (got, detail) = append(&mut t, x, &id, content).expect_err(label);
        assert_eq!(got, want, "{label}: {detail:?}");
    }
    // the unknown nested key is named
    let (_, d) = append(&mut t, "external.state_changed", &id, json!({"system": "jira", "to": "done", "source": {"system": "jira", "zz": 1, "aa": 2}})).unwrap_err();
    assert_eq!(d.unwrap()["source"]["unknown_fields"], json!(["aa", "zz"]));
    // provenance is defined on the external types only
    let e = t.ev(AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "t", "source": {"system": "jira"}}));
    let now = t.now;
    assert_eq!(t.log.append_event(&e, now).unwrap_err().reason, RejectReason::UnknownField);
    // the boundaries are accepted: delivered within the skew, 256-byte status
    append(&mut t, "external.state_changed", &id, json!({"system": "jira", "to": "in_progress", "external_status": "s".repeat(256), "source": {"system": "jira", "delivered_at": now + 900}})).unwrap();
    assert!(t.log.node(&id).unwrap().external_state.is_some());
}

#[test]
fn the_fold_ignores_a_newer_minors_source_keys() {
    // a log written by a newer minor (a `source` key this reader does not define) still folds;
    // the unknown key is dropped from the recorded provenance
    let (mut t, id) = probe();
    t.log.accept_unknown_fields = true; // admission of a newer minor's top-level fields only
    let e = t.ev(ADAPTER, "external.state_changed", Some(&id), json!({"system": "jira", "to": "in_progress", "source": {"system": "jira", "id": "1"}}));
    t.ok(e);
    let mut events: Vec<_> = t.log.events.clone();
    // rewrite the stored event as a newer minor would have written it (fold input, not validated)
    let last = events.last_mut().unwrap();
    last.event.content = r#"{"source":{"id":"1","system":"jira","zz_newer":true},"system":"jira","to":"in_progress"}"#.into();
    let st = fold_all(&PolicyParams::from_policy(&t.log.policy), events.iter());
    let s = st.nodes[&id].external_state.as_ref().unwrap().source.as_ref().unwrap();
    assert_eq!((s.system.as_str(), s.id.as_deref()), ("jira", Some("1")));
    let v = serde_json::to_value(s).unwrap();
    assert!(v.get("zz_newer").is_none());
}

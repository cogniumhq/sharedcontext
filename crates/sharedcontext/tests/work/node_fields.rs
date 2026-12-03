//! `estimate` and `attributes` on nodes (`sharedcontext/1.4`; `sharedcontext::work::node_fields`),
//! behind the policy switch `node_fields.enabled`.
//!
//! - every case of the contract's `node-fields.cases.jsonl` (copied into
//!   `tests/work/node_fields/cases.jsonl`) against the built log: the 27 log rules through a real,
//!   signing log (each write case under its policy, its node created first and its key list then
//!   set by a steward's `project.policy_set{params.node_attributes}`), the shape cases through
//!   admission, the policy cases through `Policy::from_json` and, for a key list, through
//!   `project.policy_set` params; and the 1.0 answers (`older`) with the switch off;
//! - off by default: the default policy is unchanged and each addition is refused as
//!   an older service refuses it; a log written while off folds as before;
//! - the fold, in the log and replayed, and the fixture `tests/work/node_fields/` that the
//!   TypeScript fold must fold byte-equal (`tools-node/fold-ts/test-node-fields.ts`);
//! - the key list in force follows `project.policy_set{params.node_attributes}`;
//! - `state`, `context` and `next` carry the fields; `next()` order is unchanged.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use sharedcontext::work::fixture::{self, ADAPTER, AGENT_A, AGENT_B, PERSON, STEWARD, SYSTEM};
use sharedcontext::work::fold::fold_all;
use sharedcontext::work::node_fields::{self, AttributeSpecs};
use sharedcontext::work::policy::{describe_error, Policy};
use sharedcontext::work::types::{unknown_content_fields, PolicyDoc};
use sharedcontext::work::verify::RejectReason;

const CASES: &str = include_str!("node_fields/cases.jsonl");
const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/work/node_fields");

fn cases() -> Vec<Value> {
    CASES.lines().skip(1).filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// The default policy with the switch set and `node_attributes` from `specs`.
fn policy_with(on: bool, specs: &Value) -> Policy {
    let mut doc: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    if on {
        doc["node_fields"] = json!({"enabled": true});
        if specs.as_object().is_some_and(|o| !o.is_empty()) {
            doc["node_attributes"] = specs.clone();
        }
    }
    Policy::from_json(&doc.to_string()).expect("policy loads")
}

fn key_of(role: &str) -> &'static str {
    match role {
        "agent" => AGENT_A,
        "person" => PERSON,
        "steward" => STEWARD,
        "adapter" => ADAPTER,
        "system" => SYSTEM,
        r => panic!("no fixture key for role {r}"),
    }
}

/// A spec that admits `v` (for a node's starting attributes the case policy does not list).
fn spec_for(v: &Value) -> Value {
    match v {
        Value::String(_) => json!({"type": "string"}),
        Value::Bool(_) => json!({"type": "boolean"}),
        Value::Array(_) => json!({"type": "string_list"}),
        _ => json!({"type": "integer"}),
    }
}

/// A steward's `project.policy_set` carrying `params` with the registry unchanged.
fn set_params(t: &mut fixture::Scenario, params: Value) -> sharedcontext::work::Event {
    let doc = PolicyDoc { actors: t.log.policy.actors.clone(), params: Some(params) };
    t.policy_set(&doc, None)
}

/// The node's (estimate, attributes) as the case's `result` writes them.
fn result_of(t: &fixture::Scenario, node: &str) -> Value {
    let n = t.log.node(node).expect("node");
    json!({"estimate": n.estimate, "attributes": n.attributes})
}

/// One `write` case through a real log. Returns the reject name, or "accepted" (and checks the
/// result).
fn run_write(c: &Value) -> String {
    let log = &c["log"];
    let ctx = &log["context"];
    let case_specs = ctx["policy"].get("node_attributes").cloned().unwrap_or(json!({}));
    let start = ctx.get("node").cloned().unwrap_or(json!(null));
    // the document lists the case's keys plus any key the starting node holds, so the node can be
    // made; a policy_set then narrows the list to the case's (the params path)
    let mut doc_specs = case_specs.as_object().cloned().unwrap_or_default();
    if let Some(a) = start.get("attributes").and_then(Value::as_object) {
        for (k, v) in a {
            doc_specs.entry(k.clone()).or_insert_with(|| spec_for(v));
        }
    }
    let mut t = fixture::Scenario::new(policy_with(true, &Value::Object(doc_specs)));
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let node = t.node_id();
    let value = &c["value"];
    let update = value.get("patch").is_some();
    if update {
        let mut content = json!({"kind": "task", "title": "t"});
        if let Some(e) = start.get("estimate") {
            content["estimate"] = e.clone();
        }
        if let Some(a) = start.get("attributes") {
            content["attributes"] = a.clone();
        }
        let e = t.ev(STEWARD, "node.created", Some(&node), content);
        t.ok(e);
    }
    let e = set_params(&mut t, json!({"node_attributes": case_specs}));
    t.ok(e);
    let role = ctx["role"].as_str().unwrap_or("agent");
    let x = if update { "node.updated" } else { "node.created" };
    let ev = t.ev(key_of(role), x, Some(&node), value.clone());
    let now = t.now;
    match t.log.append_event(&ev, now) {
        Ok(_) => {
            if let Some(r) = log.get("result") {
                let want = json!({"estimate": r["estimate"], "attributes": r["attributes"]});
                assert_eq!(result_of(&t, &node), want, "{}", c["label"]);
            }
            "accepted".into()
        }
        Err(r) => r.reason.name(),
    }
}

/// One `policy` case: the document with the case's params, `Ok(keys)` or the load error.
fn run_policy_doc(value: &Value) -> Result<Vec<String>, String> {
    let mut doc: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    doc["node_fields"] = json!({"enabled": true});
    if let Some(s) = value.get("node_attributes") {
        doc["node_attributes"] = s.clone();
    }
    if let Some(fo) = value.get("field_ownership").and_then(Value::as_object) {
        for (k, v) in fo {
            doc["field_ownership"][k] = v.clone();
        }
    }
    if let Some(m) = value.get("field_ownership_by_repo") {
        doc["field_ownership_by_repo"] = m.clone();
    }
    let text = serde_json::to_string_pretty(&doc).unwrap();
    match Policy::from_json(&text) {
        Ok(p) => Ok(p.node_attributes.keys().cloned().collect()),
        Err(e) => Err(describe_error(&text, &e)),
    }
}

/// A key list as a `project.policy_set` section in a log with the switch on.
fn run_policy_params(section: &Value) -> Result<(), RejectReason> {
    let mut t = fixture::Scenario::new(policy_with(true, &json!({})));
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let e = set_params(&mut t, json!({"node_attributes": section}));
    let now = t.now;
    t.log.append_event(&e, now).map(|_| ()).map_err(|r| r.reason)
}

/// The shape answer of the admission check for a `node.created` or `node.updated` value.
fn shape(schema: &str, value: &Value, on: bool) -> Result<(), String> {
    let content = sharedcontext::signed::canonical_content(value);
    if schema == "node.created" {
        let unknown = if on { node_fields::created_unknown_fields(&content) } else { unknown_content_fields("node.created", &content) };
        if !unknown.is_empty() {
            return Err(format!("unknown_field {unknown:?}"));
        }
        if on {
            node_fields::check_created_shape(&content).map_err(|r| r.reason.name())?;
        }
        return Ok(());
    }
    let p: sharedcontext::work::types::NodeUpdated = serde_json::from_value(value.clone()).map_err(|e| format!("bad_payload {e}"))?;
    if on {
        node_fields::check_patch_shape(&p.patch).map_err(|r| r.reason.name())?;
    }
    Ok(())
}

// ---- the contract's cases -----------------------------------------------------------------------

#[test]
fn every_case_gets_the_answer_it_records() {
    let (mut log_rules, mut refusals, mut shapes, mut older, mut policy_docs, mut entries) = (0, 0, 0, 0, 0, 0);
    for c in cases() {
        let label = c["label"].as_str().unwrap();
        let schema = c["schema"].as_str().unwrap();
        let valid = c["expect"] == "valid";
        match schema {
            "node.created" | "node.updated" => {
                let got = shape(schema, &c["value"], true);
                assert_eq!(got.is_ok(), valid, "{label}: shape {got:?}");
                shapes += 1;
                if let Some(o) = c["older"].as_str() {
                    let off = shape(schema, &c["value"], false);
                    assert_eq!(off.is_ok(), o == "valid", "{label}: switch off (the 1.0 answer) {off:?}");
                    older += 1;
                }
            }
            "policy.params" => {
                let got = run_policy_doc(&c["value"]);
                let load_ok = c["log"]["expect"] != "policy_load_error";
                assert_eq!(got.is_ok(), valid && load_ok, "{label}: {got:?}");
                // a node fields load error names its rule (schema words only); a shape error (a missing
                // `type`) is serde's, worded as every other policy parse error
                if let (Err(m), true) = (&got, c["log"]["expect"] == "policy_load_error") {
                    assert!(!m.contains("withheld"), "{label}: a node fields error is printed whole: {m}");
                }
                if let Some(keys) = c["log"]["result"]["keys"].as_array() {
                    let want: Vec<String> = keys.iter().map(|k| k.as_str().unwrap().to_string()).collect();
                    assert_eq!(got.clone().unwrap(), want, "{label}");
                }
                // a key list is also checked where a steward changes it: project.policy_set params
                if let Some(section) = c["value"].get("node_attributes") {
                    let r = run_policy_params(section);
                    // the section alone decides there (a field-ownership error is the document's)
                    let want_ok = run_policy_doc(&json!({"node_attributes": section})).is_ok();
                    assert!(want_ok || !(valid && load_ok), "{label}");
                    assert_eq!(r.is_ok(), want_ok, "{label}: as params {r:?}");
                    if !want_ok {
                        assert_eq!(r, Err(RejectReason::InvalidValue), "{label}");
                    }
                }
                policy_docs += 1;
            }
            "next.entry" => {
                entries += 1; // the shape of an answer, not of an event: the reads below
            }
            s => panic!("{label}: unknown schema {s}"),
        }
        if c["log"]["rule"] == "write" {
            let got = run_write(&c);
            assert_eq!(got, c["log"]["expect"].as_str().unwrap(), "{label}");
            log_rules += 1;
            if got != "accepted" {
                refusals += 1;
            }
        } else if c["log"]["rule"] == "policy" {
            log_rules += 1;
            if c["log"]["expect"] != "accepted" {
                refusals += 1;
            }
        }
    }
    assert_eq!((log_rules, refusals), (27, 16), "the header's 27 log-rule cases, 16 refusals");
    assert_eq!((shapes, older, policy_docs, entries), (36, 6, 10, 3), "25 creates and 11 updates, 6 with a 1.0 answer; 10 policy cases; 3 next entries");
}

// ---- off by default -----------------------------------------------------------------------------

#[test]
fn off_by_default_the_default_policy_is_unchanged() {
    let p = Policy::default_policy();
    assert!(!p.node_fields.enabled);
    let v = p.to_value();
    assert!(v.get("node_fields").is_none() && v.get("node_attributes").is_none(), "omitted while off: the digest is as before");
    // and the fixture's state carries neither field
    let state = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/expected-state.json")).unwrap();
    assert!(!state.contains("\"estimate\"") && !state.contains("\"attributes\""));
}

#[test]
fn off_an_older_service_answers_each_addition_as_before() {
    let mut t = fixture::Scenario::new(policy_with(false, &json!({})));
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let n = t.node_id();
    let e = t.ev(AGENT_A, "node.created", Some(&n), json!({"kind": "task", "title": "t", "estimate": "M"}));
    t.no("estimate on a create, off", e, RejectReason::UnknownField);
    let e = t.ev(AGENT_A, "node.created", Some(&n), json!({"kind": "task", "title": "t", "attributes": {}}));
    t.no("attributes on a create, off", e, RejectReason::UnknownField);
    let e = t.ev(AGENT_A, "node.created", Some(&n), json!({"kind": "task", "title": "t"}));
    t.ok(e);
    let e = t.ev(AGENT_A, "node.updated", Some(&n), json!({"patch": {"estimate": "M"}}));
    t.no("estimate in a patch, off", e, RejectReason::FieldNotOwned);
    let e = t.ev(AGENT_A, "node.updated", Some(&n), json!({"patch": {"attributes": {"component": "x"}}}));
    t.no("attributes in a patch, off", e, RejectReason::FieldNotOwned);
    // params.node_attributes is a param the fold does not read: ignored, even malformed
    let e = set_params(&mut t, json!({"node_attributes": {"Bad Key": {"type": "float"}}}));
    t.ok(e);
    // node_attributes in the document needs the switch
    let mut doc: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    doc["node_attributes"] = json!({"component": {"type": "string"}});
    let text = doc.to_string();
    let err = Policy::from_json(&text).unwrap_err();
    assert!(describe_error(&text, &err).contains("node_fields.enabled"), "{}", describe_error(&text, &err));
}

#[test]
fn off_a_log_whose_policy_gave_estimate_an_owner_folds_as_before() {
    let mut doc: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    doc["field_ownership"]["estimate"] = json!("native");
    let mut t = fixture::Scenario::new(Policy::from_json(&doc.to_string()).unwrap());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let n = t.node_id();
    let e = t.ev(AGENT_A, "node.created", Some(&n), json!({"kind": "task", "title": "t"}));
    t.ok(e);
    // admitted (the policy gives it an owner, as any field name could before this minor) ...
    let e = t.ev(AGENT_A, "node.updated", Some(&n), json!({"patch": {"estimate": "anything"}}));
    t.ok(e);
    // ... and ignored by the fold, which reads the field only with the switch on
    assert_eq!(t.log.node(&n).unwrap().estimate, None);
    assert!(!t.log.snapshot_json().contains("\"estimate\""));
    // with the switch on the same owner entry is a load error
    doc["node_fields"] = json!({"enabled": true});
    assert!(Policy::from_json(&doc.to_string()).is_err());
}

// ---- the rules beyond the cases ------------------------------------------------------------------

fn on_scenario(specs: Value) -> (fixture::Scenario, String) {
    let mut t = fixture::Scenario::new(policy_with(true, &specs));
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let n = t.node_id();
    (t, n)
}

#[test]
fn the_system_key_and_an_adapter_never_write_them() {
    let (mut t, n) = on_scenario(json!({"component": {"type": "string"}}));
    let e = t.ev(SYSTEM, "node.created", Some(&n), json!({"kind": "issue", "title": "t", "estimate": null}));
    t.no("system, estimate null", e, RejectReason::FieldNotOwned);
    let e = t.ev(ADAPTER, "node.created", Some(&n), json!({"kind": "issue", "title": "t", "origin": {"source": "adapter", "ref": "X-1"}, "attributes": {}}));
    t.ok(e); // `{}` is no attribute (only a non-empty map counts)
    let e = t.ev(SYSTEM, "node.updated", Some(&n), json!({"patch": {"estimate": "S"}}));
    t.no("system, estimate patch", e, RejectReason::FieldNotOwned);
}

#[test]
fn a_key_list_set_by_project_policy_set_replaces_the_documents() {
    let (mut t, n) = on_scenario(json!({"component": {"type": "string"}}));
    let e = t.ev(AGENT_A, "node.created", Some(&n), json!({"kind": "task", "title": "t", "attributes": {"component": "search"}}));
    t.ok(e);
    // a key the document does not list is refused ...
    let e = t.ev(AGENT_A, "node.updated", Some(&n), json!({"patch": {"attributes": {"points": 3}}}));
    t.no("unlisted key", e, RejectReason::InvalidValue);
    // ... until a steward lists it; the new section replaces the whole list
    let e = set_params(&mut t, json!({"node_attributes": {"points": {"type": "integer"}}}));
    t.ok(e);
    let e = t.ev(AGENT_A, "node.updated", Some(&n), json!({"patch": {"attributes": {"points": 3}}}));
    t.ok(e);
    let e = t.ev(AGENT_A, "node.updated", Some(&n), json!({"patch": {"attributes": {"component": "web"}}}));
    t.no("a key the new section dropped", e, RejectReason::InvalidValue);
    // removing a dropped key is allowed, and leaves the others
    let e = t.ev(AGENT_A, "node.updated", Some(&n), json!({"patch": {"attributes": {"component": null}}}));
    t.ok(e);
    assert_eq!(t.log.node(&n).unwrap().attributes, BTreeMap::from([("points".to_string(), json!(3))]));
    // a bad section is refused at its policy_set (at admission)
    let e = set_params(&mut t, json!({"node_attributes": {"points": {"type": "integer", "values": ["1"]}}}));
    t.no("values on an integer key, as params", e, RejectReason::InvalidValue);
    let e = set_params(&mut t, json!({"node_attributes": {"points": {"type": "integer", "required": true}}}));
    t.no("an unknown option, as params", e, RejectReason::InvalidValue);
    // a params override without node_attributes leaves the list in force
    let e = set_params(&mut t, json!({"default_lease_s": 1200}));
    t.ok(e);
    let e = t.ev(AGENT_A, "node.updated", Some(&n), json!({"patch": {"attributes": {"points": 5}}}));
    t.ok(e);
}

#[test]
fn an_agent_whose_sponsor_may_not_write_them_may_not_either() {
    // native maps to agent and steward only: a person may not, so a person-sponsored agent may not
    let mut doc: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    doc["node_fields"] = json!({"enabled": true});
    doc["owner_roles"]["native"] = json!(["agent", "steward"]);
    let mut t = fixture::Scenario::new(Policy::from_json(&doc.to_string()).unwrap());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let n = t.node_id();
    // AGENT_A's sponsor is a person
    let e = t.ev(AGENT_A, "node.created", Some(&n), json!({"kind": "task", "title": "t", "estimate": "S"}));
    t.no("sponsor may not", e, RejectReason::SponsorNotAllowed);
    let e = t.ev(PERSON, "node.created", Some(&n), json!({"kind": "task", "title": "t", "estimate": "S"}));
    t.no("person outside native", e, RejectReason::FieldNotOwned);
}

#[test]
fn a_closed_node_is_not_updated() {
    let (mut t, n) = on_scenario(json!({}));
    let e = t.ev(STEWARD, "node.created", Some(&n), json!({"kind": "task", "title": "t", "estimate": "S"}));
    t.ok(e);
    let e = t.ev(STEWARD, "node.closed", Some(&n), json!({"outcome": "cancelled", "cancel": {"reason": "duplicate"}}));
    t.ok(e);
    let e = t.ev(STEWARD, "node.updated", Some(&n), json!({"patch": {"estimate": "M"}}));
    t.no("closed", e, RejectReason::NodeClosed);
}

#[test]
fn split_children_start_without_them() {
    let (mut t, n) = on_scenario(json!({"component": {"type": "string"}}));
    let e = t.ev(AGENT_A, "node.created", Some(&n), json!({"kind": "issue", "title": "t", "fp_scheme": "fp-v0", "covers": ["fp:a", "fp:b"], "estimate": "XL", "attributes": {"component": "search"}}));
    t.ok(e);
    let (a, b) = (t.node_id(), t.node_id());
    let e = t.ev(AGENT_A, "node.split", Some(&n), json!({"into": [{"node_id": a, "title": "a", "covers": ["fp:a"]}, {"node_id": b, "title": "b", "covers": ["fp:b"]}]}));
    t.ok(e);
    for c in [&a, &b] {
        let s = t.log.node(c).unwrap();
        assert_eq!((s.estimate.as_deref(), s.attributes.len()), (None, 0), "a child starts without either");
    }
    assert_eq!(t.log.node(&n).unwrap().estimate.as_deref(), Some("XL"), "the parent keeps its own");
}

// ---- reads ---------------------------------------------------------------------------------------

#[test]
fn state_context_and_next_carry_them_and_next_order_is_unchanged() {
    let specs = json!({"classes": {"type": "string_list"}});
    let build = |with: bool| {
        let (mut t, _) = on_scenario(specs.clone());
        let mut ids = vec![];
        for (i, sev) in ["low", "high", "medium"].iter().enumerate() {
            let n = t.node_id();
            let mut c = json!({"kind": "issue", "title": format!("i{i}"), "severity": sev});
            if with {
                c["estimate"] = json!(["S", "M", "L"][i]);
                c["attributes"] = json!({"classes": [format!("c{i}")]});
            }
            let e = t.ev(AGENT_B, "node.created", Some(&n), c);
            t.ok(e);
            assert_eq!(t.state_of(&n), "ready", "an issue starts ready");
            ids.push(n);
        }
        (t, ids)
    };
    let (t, ids) = build(true);
    let now = t.now;
    let next = t.log.next(None, 10, None, now);
    let order: Vec<&str> = next.iter().map(|e| e["node"].as_str().unwrap()).collect();
    let (t0, _) = build(false);
    let next0 = t0.log.next(None, 10, None, now);
    let order0: Vec<&str> = next0.iter().map(|e| e["node"].as_str().unwrap()).collect();
    assert_eq!(order, order0, "next() order is the same with and without the fields");
    for e in &next {
        assert!(e["estimate"].is_string() && e["attributes"]["classes"].is_array(), "{e}");
    }
    for e in &next0 {
        assert!(e.get("estimate").is_none() && e.get("attributes").is_none(), "omitted when none: {e}");
    }
    let ctx = t.log.context(&ids[0]).unwrap();
    assert_eq!(ctx["node"]["estimate"], json!("S"));
    assert_eq!(ctx["node"]["attributes"], json!({"classes": ["c0"]}));
    let view = t.log.state.node_view(&t.log.effective_params(), &ids[1]).unwrap();
    assert_eq!(view["estimate"], json!("M"));
}

// ---- the fold, and the fixture the TypeScript fold checks ----------------------------------------

/// The fixture scenario: every value type set on a create, then merged, replaced, cleared and
/// removed by updates, a key list replaced by a steward, and a split.
fn fixture_scenario() -> fixture::Scenario {
    let specs = json!({
        "component": {"type": "string"},
        "customer_impact": {"type": "boolean"},
        "points": {"type": "integer"},
        "classes": {"type": "string_list", "values": ["deps-bump", "lint", "flaky"]},
        "tier": {"type": "string", "values": ["gold", "silver"]}
    });
    let mut t = fixture::Scenario::new(policy_with(true, &specs));
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "node-fields"}));
    t.ok(e);
    let a = t.node_id();
    let e = t.ev(AGENT_A, "node.created", Some(&a), json!({"kind": "issue", "title": "slow search", "severity": "high", "estimate": "M", "attributes": {"component": "search", "customer_impact": true, "points": -9007199254740991_i64, "classes": ["deps-bump", "lint"], "tier": "gold"}}));
    t.ok(e);
    let b = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&b), json!({"kind": "task", "title": "plain", "estimate": null, "attributes": {}}));
    t.ok(e);
    let c = t.node_id();
    let e = t.ev(AGENT_B, "node.created", Some(&c), json!({"kind": "task", "title": "größer", "parent": a, "attributes": {"component": "ü".repeat(256), "points": 9007199254740991_i64}}));
    t.ok(e);
    let e = t.ev(AGENT_A, "node.updated", Some(&a), json!({"patch": {"estimate": "XL", "attributes": {"points": null, "classes": [], "tier": "silver"}}, "reason": "triage"}));
    t.ok(e);
    let e = t.ev(PERSON, "node.updated", Some(&b), json!({"patch": {"estimate": "S", "attributes": {"customer_impact": false}}}));
    t.ok(e);
    let e = t.ev(PERSON, "node.updated", Some(&b), json!({"patch": {"estimate": null, "attributes": {"tier": null}}}));
    t.ok(e);
    // the steward narrows the list; a dropped key is cleaned, a new one set
    let e = set_params(&mut t, json!({"node_attributes": {"points": {"type": "integer"}, "owner_team": {"type": "string"}}}));
    t.ok(e);
    let e = t.ev(AGENT_B, "node.updated", Some(&c), json!({"patch": {"attributes": {"component": null, "owner_team": "core"}}}));
    t.ok(e);
    let e = t.ev(STEWARD, "node.updated", Some(&b), json!({"patch": {"attributes": {"customer_impact": null}, "title": "plain, cleaned"}}));
    t.ok(e);
    let d = t.node_id();
    let e = t.ev(AGENT_B, "node.created", Some(&d), json!({"kind": "issue", "title": "to split", "fp_scheme": "fp-v0", "covers": ["fp:1", "fp:2"], "estimate": "L", "attributes": {"points": 8}}));
    t.ok(e);
    let (s1, s2) = (t.node_id(), t.node_id());
    let e = t.ev(AGENT_B, "node.split", Some(&d), json!({"into": [{"node_id": s1, "title": "s1", "covers": ["fp:1"]}, {"node_id": s2, "title": "s2", "covers": ["fp:2"]}]}));
    t.ok(e);
    let e = t.ev(AGENT_A, "node.updated", Some(&s1), json!({"patch": {"estimate": "S", "attributes": {"points": 1}}}));
    t.ok(e);
    t
}

#[test]
fn the_fold_is_the_same_in_the_log_and_replayed() {
    let t = fixture_scenario();
    let a = t.log.events.iter().find(|e| e.event.event_type() == Some("node.created")).unwrap().event.node_id().unwrap().to_string();
    let n = t.log.node(&a).unwrap();
    assert_eq!(n.estimate.as_deref(), Some("XL"));
    assert_eq!(serde_json::to_value(&n.attributes).unwrap(), json!({"component": "search", "customer_impact": true, "classes": [], "tier": "silver"}));
    let params = sharedcontext::work::PolicyParams::from_policy(&t.log.policy);
    let replayed = fold_all(&params, t.log.events.iter());
    assert_eq!(replayed.snapshot_json(&params), t.log.snapshot_json());
    // off, the same events fold to nodes without either field
    let off = fold_all(&sharedcontext::work::PolicyParams { node_fields: false, ..params.clone() }, t.log.events.iter());
    assert!(!off.snapshot_json(&params).contains("\"estimate\""));
}

/// `tests/work/node_fields/{log.jsonl, expected-state.json, policy.json}`: the log, its folded state
/// and the policy it was written under. The TypeScript fold folds the log to the same bytes
/// (`tools-node/fold-ts/test-node-fields.ts`, in `npm test`). Rewrite them with
/// `SHAREDCONTEXT_WRITE_NODE_FIELDS_FIXTURE=1 cargo test -p sharedcontext --test work_node_fields`.
#[test]
fn the_fixture_is_current() {
    let t = fixture_scenario();
    let mut log = String::new();
    log.push_str(&serde_json::to_string(&json!({"_fixture": "sharedcontext/1.4 estimate and attributes: a log written with node_fields.enabled; its folded state is expected-state.json, under policy.json", "events": t.log.len()})).unwrap());
    log.push('\n');
    for e in &t.log.events {
        log.push_str(&serde_json::to_string(e).unwrap());
        log.push('\n');
    }
    let state = t.log.snapshot_json();
    let mut policy = serde_json::to_string_pretty(&sharedcontext::signed::sort_keys(t.log.policy.to_value())).unwrap();
    policy.push('\n');
    let files = [("log.jsonl", log), ("expected-state.json", state), ("policy.json", policy)];
    if std::env::var_os("SHAREDCONTEXT_WRITE_NODE_FIELDS_FIXTURE").is_some() {
        for (name, text) in &files {
            std::fs::write(format!("{FIXTURE_DIR}/{name}"), text).unwrap();
        }
    }
    for (name, text) in &files {
        let committed = std::fs::read_to_string(format!("{FIXTURE_DIR}/{name}")).unwrap_or_default();
        assert!(committed == *text, "tests/work/node_fields/{name} is not current: rerun with SHAREDCONTEXT_WRITE_NODE_FIELDS_FIXTURE=1");
    }
    // the committed policy is the one the log was written under
    let p = Policy::from_json(&files[2].1).unwrap();
    assert!(p.node_fields.enabled);
    let specs: AttributeSpecs = p.node_attributes.clone();
    assert_eq!(specs.len(), 5);
}

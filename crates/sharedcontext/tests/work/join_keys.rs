//! The join keys (`sharedcontext/1.3`; `sharedcontext::work::join_keys`), behind the policy switch
//! `join_keys.enabled`.
//!
//! - every case of the contract's `join-keys.cases.jsonl` (copied into
//!   `tests/work/join_keys/cases.jsonl`) against the built log: the 35 log-rule cases through a real,
//!   signing log (the cases' placeholder keys mapped to fixture keys), the shape cases through
//!   admission (and the registry entry's type);
//! - off by default: the default policy and the fixture are unchanged, and each addition is
//!   refused as by an older log;
//! - the org binding on an unbound, a single-org and a per-log host;
//! - a sponsor's rotation by one `project.policy_set` leaves the agent sponsored through
//!   `owner_member_id`, with no other event;
//! - the fold, in the log and replayed, and the fixture `tests/work/join_keys/` that the TypeScript fold
//!   folds byte-equal (`tools-node/fold-ts/test-join-keys.ts`).

use serde_json::{json, Value};
use sharedcontext::work::fixture::{self, AGENT_D, AGENT_E, AGENT_Z, PERSON, PERSON_C, STEWARD, SYSTEM};
use sharedcontext::work::fold::fold_all;
use sharedcontext::work::join_keys::{self, OrgBinding};
use sharedcontext::work::policy::{describe_error, Policy};
use sharedcontext::work::types::{unknown_content_fields, PolicyDoc};
use sharedcontext::work::verify::RejectReason;

const CASES: &str = include_str!("join_keys/cases.jsonl");
const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/work/join_keys");

fn cases() -> Vec<Value> {
    CASES.lines().skip(1).filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// The cases' placeholder keys → fixture keys this test can sign with.
const KEYS: [(&str, &str); 6] = [("1", PERSON), ("2", PERSON_C), ("3", STEWARD), ("4", AGENT_E), ("6", AGENT_Z), ("7", AGENT_D)];

fn map_keys(v: &Value) -> Value {
    let mut s = v.to_string();
    for (d, k) in KEYS {
        s = s.replace(&d.repeat(64), k);
    }
    serde_json::from_str(&s).unwrap()
}

/// The default policy with the switch set and `actors` = `actors` plus the steward and the system
/// key when they are not in it.
fn policy_with(on: bool, actors: &Value) -> Policy {
    let mut doc: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    if on {
        doc["join_keys"] = json!({"enabled": true});
    }
    let mut a = actors.as_object().cloned().unwrap_or_default();
    a.entry(STEWARD.to_string()).or_insert(json!({"role": "steward", "label": "steward"}));
    a.entry(SYSTEM.to_string()).or_insert(json!({"role": "system", "label": "ticket-service", "owner": STEWARD}));
    doc["actors"] = Value::Object(a);
    Policy::from_json(&doc.to_string()).unwrap_or_else(|e| panic!("policy: {}", describe_error(&doc.to_string(), &e)))
}

fn reject(r: Result<sharedcontext::work::Appended, sharedcontext::work::Rejected>) -> String {
    match r {
        Ok(_) => "accepted".into(),
        Err(e) => e.reason.name(),
    }
}

fn append(t: &mut fixture::Scenario, signer: &str, x: &str, node: Option<&str>, content: Value) -> String {
    let e = t.ev(signer, x, node, content);
    let now = t.now;
    let r = t.log.append_event(&e, now);
    t.tick(1);
    reject(r)
}

fn create_project(t: &mut fixture::Scenario, content: Value) -> String {
    append(t, STEWARD, "project.created", None, content)
}

const PRIMARY: &str = "git.example.test/acme-fixture/zz-primary";

/// One `org` case: a log bound as its context says, the case's `project.created`.
fn run_org(c: &Value) -> String {
    let ctx = &c["log"]["context"];
    let mut t = fixture::Scenario::new(policy_with(true, &json!({})));
    t.log.org_binding = match (ctx["per_log_org"].as_str(), ctx["auth_org"].as_str()) {
        (Some(o), _) => OrgBinding::PerLog(o.into()),
        (None, Some(o)) => OrgBinding::Single(o.into()),
        _ => OrgBinding::Unbound,
    };
    let got = create_project(&mut t, c["value"].clone());
    if got == "accepted" {
        let want = c["log"]["result"]["org_id"].as_str().map(String::from).or_else(|| c["value"]["org_id"].as_str().map(String::from));
        assert_eq!(t.log.state.project.as_ref().unwrap().org_id, want, "{}", c["label"]);
    }
    got
}

/// One `listing` case: `project.created` as given, or the context's listing created (behind a
/// primary that carries no id, the archived entries archived) and then the case's
/// `project.repo_set`.
fn run_listing(c: &Value) -> String {
    let mut t = fixture::Scenario::new(policy_with(true, &json!({})));
    let label = c["label"].as_str().unwrap();
    if c["schema"] == "project.created" {
        let got = create_project(&mut t, c["value"].clone());
        if got == "accepted" {
            let ids: Vec<Option<String>> = t.log.state.project.as_ref().unwrap().repo_list().into_iter().map(|r| r.repo_id).collect();
            let want: Vec<Option<String>> = c["log"]["result"]["repo_ids"].as_array().unwrap().iter().map(|v| v.as_str().map(String::from)).collect();
            assert_eq!(ids, want, "{label}");
        }
        return got;
    }
    let listing = c["log"]["context"]["listing"].as_array().unwrap();
    let repo = |key: &str| {
        let p: Vec<&str> = key.split('/').collect();
        json!({"host": p[0], "owner": p[1], "name": p[2]})
    };
    let mut repos = vec![repo(PRIMARY)];
    for e in listing {
        let mut r = repo(e["key"].as_str().unwrap());
        if let Some(id) = e["repo_id"].as_str() {
            r["repo_id"] = json!(id);
        }
        repos.push(r);
    }
    assert_eq!(create_project(&mut t, json!({"name": "p", "repos": repos})), "accepted", "{label}: the listing");
    for e in listing.iter().filter(|e| e["state"] == "archived") {
        assert_eq!(append(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo(e["key"].as_str().unwrap()), "state": "archived"})), "accepted");
    }
    let got = append(&mut t, STEWARD, "project.repo_set", None, c["value"].clone());
    if got == "accepted" {
        let key = sharedcontext::work::types::Repo { host: c["value"]["repo"]["host"].as_str().unwrap().into(), owner: c["value"]["repo"]["owner"].as_str().unwrap().into(), name: c["value"]["repo"]["name"].as_str().unwrap().into() }.key();
        let e = t.log.state.project.as_ref().unwrap().repo_list().into_iter().find(|r| r.key() == key).unwrap();
        assert_eq!(e.repo_id.as_deref(), c["log"]["result"]["repo_id"].as_str(), "{label}");
    }
    got
}

/// One `registry` case: the registry carried by a steward's `project.policy_set`.
fn run_registry(c: &Value) -> String {
    let mut t = fixture::Scenario::new(policy_with(true, &json!({})));
    create_project(&mut t, json!({"name": "p"}));
    let mut actors: serde_json::Map<String, Value> = map_keys(&c["value"]).as_object().unwrap().clone();
    actors.entry(STEWARD.to_string()).or_insert(json!({"role": "steward"}));
    let doc = PolicyDoc { actors: serde_json::from_value(Value::Object(actors)).unwrap(), params: None };
    let e = t.policy_set(&doc, None);
    let now = t.now;
    reject(t.log.append_event(&e, now))
}

/// One `sponsor` case: the registry in the policy document, its agent writing a task (the sponsor
/// cap decides), and `join_keys::sponsor_of` for the derived sponsor.
fn run_sponsor(c: &Value) -> String {
    let actors = map_keys(&c["value"]);
    let agent = map_keys(&c["log"]["context"]["agent"]).as_str().unwrap().to_string();
    let p = policy_with(true, &actors);
    let mut t = fixture::Scenario::new(p.clone());
    create_project(&mut t, json!({"name": "p"}));
    let n = t.node_id();
    let got = append(&mut t, &agent, "node.created", Some(&n), json!({"kind": "task", "title": "t"}));
    let reg = p.registry();
    let s = join_keys::sponsor_of(&reg, reg.get(&agent).unwrap());
    assert_eq!(s.is_ok(), got == "accepted", "{}: sponsor_of {s:?}", c["label"]);
    if let (Ok(s), Some(r)) = (s, c["log"].get("result")) {
        let keys: Vec<String> = map_keys(&r["sponsor_keys"]).as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_string()).collect();
        let mut got_keys = s.keys.clone();
        got_keys.sort();
        let mut want_keys = keys;
        want_keys.sort();
        assert_eq!((got_keys, s.role.as_str()), (want_keys, r["sponsor_role"].as_str().unwrap()), "{}", c["label"]);
        if let Some(st) = r.get("sponsor_stage") {
            assert_eq!(Some(s.stage.as_str()), st.as_str());
            assert_eq!(s.expires_at, r["sponsor_expires_at"].as_u64());
            assert_eq!(serde_json::to_value(&s.limits).unwrap(), r["sponsor_limits"]);
        }
    }
    got
}

/// One `enrolled` case: the context's registry in the policy, an `enrol_agent` approval on a task
/// the sponsor opens, then the case's `actor.enrolled` signed by the steward.
fn run_enrolled(c: &Value) -> String {
    let reg = map_keys(&c["log"]["context"]["registry"]);
    let mut t = fixture::Scenario::new(policy_with(true, &reg));
    create_project(&mut t, json!({"name": "p"}));
    let mut v = map_keys(&c["value"]);
    // sharedcontext's 1.0 rule asks a label (1..=128 bytes) that two of the contract's examples
    // leave out; the case is about the join keys
    if v.get("label").is_none() {
        v["label"] = json!("agent");
    }
    let (pubkey, sponsor) = (v["pubkey"].as_str().unwrap().to_string(), v["sponsor"].as_str().unwrap().to_string());
    let gref = sharedcontext::work::org::enrol_ref(&pubkey);
    let node = t.node_id();
    assert_eq!(append(&mut t, &sponsor, "node.created", Some(&node), json!({"kind": "task", "title": "enrol", "origin": {"source": "person", "ref": "request"}})), "accepted");
    let e = t.mv(&sponsor, &node, "backlog", "ready", "T01");
    t.ok(e);
    let e = t.gate(&sponsor, &node, "ready", "enrol_agent", &gref, "T05");
    t.ok(e);
    let e = t.approve(STEWARD, &node, &gref);
    t.ok(e);
    let got = append(&mut t, STEWARD, "actor.enrolled", Some(&node), v);
    if let (true, Some(r)) = (got == "accepted", c["log"].get("result")) {
        let head = t.log.len() as u64;
        let a = t.log.registry_at(head + 1).get(&pubkey).unwrap().clone();
        assert_eq!(json!({"member_id": a.member_id, "user_id": a.user_id, "owner_member_id": a.owner_member_id}), *r, "{}", c["label"]);
    }
    got
}

/// One `profile` case: the context's registry in the policy, the case's `project.profile_set`.
fn run_profile(c: &Value) -> String {
    let mut reg = map_keys(&c["log"]["context"]["registry"]);
    let mut v = map_keys(&c["value"]);
    // sharedcontext's 1.0 rule: an agent's profile names its human sponsor, which one example
    // leaves out; the case is about the member id
    if v["kind"] == "agent" && v.get("sponsor").is_none() {
        v["sponsor"] = json!(PERSON_C);
        reg[PERSON_C] = json!({"role": "person", "label": "sponsor"});
    }
    let mut t = fixture::Scenario::new(policy_with(true, &reg));
    create_project(&mut t, json!({"name": "p"}));
    append(&mut t, STEWARD, "project.profile_set", None, v)
}

/// The shape answer of admission (switch `on`) for a case value of an event type, or of the
/// registry entry's type for `Actor`.
fn shape(schema: &str, value: &Value, on: bool) -> Result<(), String> {
    let content = sharedcontext::signed::canonical_content(value);
    let unknown = |x: &str| -> Vec<String> {
        if !on {
            return unknown_content_fields(x, &content);
        }
        match x {
            "project.created" => join_keys::created_unknown_fields(&content),
            "project.repo_set" => join_keys::repo_set_unknown_fields(&content),
            "actor.enrolled" => join_keys::enrolled_unknown_fields(&content),
            _ => unknown_content_fields(x, &content),
        }
    };
    match schema {
        "Actor" => {
            let a: sharedcontext::signed::Actor = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
            join_keys::check_actor_shape("k", &a)
        }
        x => {
            let u = unknown(x);
            if !u.is_empty() {
                return Err(format!("unknown_field {u:?}"));
            }
            if on {
                let r = match x {
                    "project.created" => join_keys::check_created_shape(&content),
                    "project.repo_set" => join_keys::check_repo_set_shape(&content),
                    "actor.enrolled" => join_keys::check_enrolled_shape(&content),
                    _ => Ok(()),
                };
                r.map_err(|e| e.reason.name())?;
            }
            Ok(())
        }
    }
}

// ---- the contract's cases -------------------------------------------------------------------------

#[test]
fn every_case_gets_the_answer_it_records() {
    let (mut rules, mut refusals, mut shapes) = (0, 0, 0);
    for c in cases() {
        let label = c["label"].as_str().unwrap();
        let schema = c["schema"].as_str().unwrap();
        if schema != "Registry" {
            let got = shape(schema, &c["value"], true);
            assert_eq!(got.is_ok(), c["expect"] == "valid", "{label}: shape {got:?}");
            shapes += 1;
        }
        let Some(rule) = c["log"]["rule"].as_str() else { continue };
        let got = match rule {
            "org" => run_org(&c),
            "listing" => run_listing(&c),
            "registry" => run_registry(&c),
            "sponsor" => run_sponsor(&c),
            "enrolled" => run_enrolled(&c),
            "profile" => run_profile(&c),
            r => panic!("{label}: unknown rule {r}"),
        };
        assert_eq!(got, c["log"]["expect"].as_str().unwrap(), "{label}");
        rules += 1;
        if got != "accepted" {
            refusals += 1;
        }
    }
    assert_eq!((rules, refusals, shapes), (35, 16, 45), "the header's 35 log-rule cases (16 refused); 45 event and entry shapes");
}

/// With the switch off, every join key is refused as by an older log. sharedcontext's 1.0 and 1.1
/// log also refuse an unknown nested field, so `repo_id` inside `repo` is refused here too, where
/// the contract's lenient 1.0 shape answers `valid`.
#[test]
fn off_each_addition_is_refused_as_before() {
    for c in cases() {
        let schema = c["schema"].as_str().unwrap();
        if !matches!(schema, "project.created" | "project.repo_set" | "actor.enrolled" | "project.profile_set") || c["expect"] != "valid" {
            continue;
        }
        let text = c["value"].to_string();
        let names_a_key = text.contains("\"org_id\"") || text.contains("\"repo_id\"") || (schema == "actor.enrolled" && c["value"].get("user_id").is_some());
        let off = shape(schema, &c["value"], false);
        assert_eq!(off.is_ok(), !names_a_key, "{}: off {off:?}", c["label"]);
    }
    // the documented divergence from the contract's 1.0 shape
    let c = cases().into_iter().find(|c| c["label"] == "repo_id alone inside today's repo form").unwrap();
    assert_eq!((c["older"].as_str(), shape("project.created", &c["value"], false).is_ok()), (Some("valid"), false));
}

#[test]
fn off_by_default_the_default_policy_and_the_fixture_are_unchanged() {
    let p = Policy::default_policy();
    assert!(!p.join_keys.enabled && p.to_value().get("join_keys").is_none());
    let state = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/expected-state.json")).unwrap();
    assert!(!state.contains("\"org_id\"") && !state.contains("\"repo_id\""));
}

#[test]
fn off_the_log_refuses_the_join_keys_as_before() {
    let mut t = fixture::Scenario::new(policy_with(false, &json!({})));
    assert_eq!(create_project(&mut t, json!({"name": "p", "org_id": "org_a"})), "unknown_field");
    assert_eq!(create_project(&mut t, json!({"name": "p", "repo": {"host": "h", "owner": "o", "name": "n", "repo_id": "1"}})), "unknown_field");
    assert_eq!(create_project(&mut t, json!({"name": "p"})), "accepted");
    // a registry entry's keys: unknown nested fields, as before (not policy_unresolved: the
    // nested check runs first)
    let mut actors = t.log.policy.actors.clone();
    let mut a = sharedcontext::signed::Actor::new("person", "c");
    a.member_id = Some("mem_c".into());
    actors.insert(PERSON_C.into(), a);
    let e = t.policy_set(&PolicyDoc { actors, params: None }, None);
    let now = t.now;
    let r = t.log.append_event(&e, now).unwrap_err();
    assert_eq!(r.reason, RejectReason::UnknownField);
    assert!(r.detail.unwrap().to_string().contains(&format!("actors.{PERSON_C}.member_id")));
    // the policy document: a load error without the switch
    let mut doc: Value = serde_json::from_str(sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    doc["actors"][PERSON]["member_id"] = json!("mem_p");
    let text = doc.to_string();
    let e = Policy::from_json(&text).unwrap_err();
    assert!(describe_error(&text, &e).contains("join_keys.enabled"), "{}", describe_error(&text, &e));
}

// ---- the org binding, a sponsor's rotation ---------------------------------------------------------

#[test]
fn org_binding_on_unbound_single_and_per_log_hosts() {
    let run = |b: OrgBinding, content: Value| {
        let mut t = fixture::Scenario::new(policy_with(true, &json!({})));
        t.log.org_binding = b;
        create_project(&mut t, content)
    };
    let (own, other, none) = (json!({"name": "p", "org_id": "org_a"}), json!({"name": "p", "org_id": "org_b"}), json!({"name": "p"}));
    for (b, want) in [
        (OrgBinding::Unbound, ["accepted", "accepted", "accepted"]),
        (OrgBinding::Single("org_a".into()), ["accepted", "invalid_value", "accepted"]),
        (OrgBinding::PerLog("org_a".into()), ["accepted", "invalid_value", "invalid_value"]),
    ] {
        let got = [run(b.clone(), own.clone()), run(b.clone(), other.clone()), run(b.clone(), none.clone())];
        assert_eq!(got, want.map(String::from), "{b:?}");
    }
}

#[test]
fn a_sponsors_rotation_keeps_the_agent_sponsored_through_its_member() {
    // the sponsor PERSON (mem_s) and its agent AGENT_E, with owner_member_id
    let actors = json!({
        PERSON: {"role": "person", "label": "sponsor", "member_id": "mem_s", "user_id": "usr_s"},
        AGENT_E: {"role": "agent", "label": "agent", "owner": PERSON, "member_id": "mem_e", "user_id": "usr_e", "owner_member_id": "mem_s"},
        AGENT_D: {"role": "agent", "label": "stranded", "owner": PERSON}
    });
    let p = policy_with(true, &actors);
    let mut t = fixture::Scenario::new(p.clone());
    create_project(&mut t, json!({"name": "p"}));
    let n = t.node_id();
    assert_eq!(append(&mut t, AGENT_E, "node.created", Some(&n), json!({"kind": "task", "title": "before"})), "accepted");
    // one policy_set: the member's new key PERSON_C replaces PERSON
    let mut next = p.actors.clone();
    next.remove(PERSON);
    let mut new_key = sharedcontext::signed::Actor::new("person", "sponsor, rotated");
    new_key.member_id = Some("mem_s".into());
    new_key.user_id = Some("usr_s".into());
    next.insert(PERSON_C.into(), new_key);
    let e = t.policy_set(&PolicyDoc { actors: next, params: None }, None);
    t.ok(e);
    // AGENT_E keeps its sponsor through mem_s; AGENT_D (no owner_member_id) is stranded as before
    let (a, b) = (t.node_id(), t.node_id());
    assert_eq!(append(&mut t, AGENT_E, "node.created", Some(&a), json!({"kind": "task", "title": "after"})), "accepted");
    assert_eq!(append(&mut t, AGENT_D, "node.created", Some(&b), json!({"kind": "task", "title": "after"})), "sponsor_not_allowed");
}

#[test]
fn after_a_rotation_the_agent_is_capped_at_its_members_narrowest_stage_and_limits() {
    // the member's new key carries a lower open-claims cap and a narrower stage than
    // the agent's own entry; on the member path the agent is held to them
    let actors = json!({
        PERSON: {"role": "person", "label": "sponsor", "member_id": "mem_s", "user_id": "usr_s"},
        AGENT_E: {"role": "agent", "label": "agent", "owner": PERSON, "stage": "prod", "limits": {"events_per_min": 600, "open_claims": 5}, "member_id": "mem_e", "user_id": "usr_e", "owner_member_id": "mem_s"}
    });
    let p = policy_with(true, &actors);
    let mut t = fixture::Scenario::new(p.clone());
    create_project(&mut t, json!({"name": "p"}));
    let nodes: Vec<String> = (0..4).map(|_| t.node_id()).collect();
    for n in &nodes {
        assert_eq!(append(&mut t, PERSON, "node.created", Some(n), json!({"kind": "issue", "title": "work", "severity": "medium"})), "accepted");
    }
    // the `owner` path is as today: the agent's own limits (two claims held)
    assert_eq!(append(&mut t, AGENT_E, "claim.taken", Some(&nodes[0]), json!({"intent": "fix"})), "accepted");
    assert_eq!(append(&mut t, AGENT_E, "claim.taken", Some(&nodes[1]), json!({"intent": "fix"})), "accepted");
    let mut next = p.actors.clone();
    next.remove(PERSON);
    let mut new_key = sharedcontext::signed::Actor::new("person", "sponsor, rotated").with_limits(600, 2);
    new_key.stage = "shadow".into();
    new_key.member_id = Some("mem_s".into());
    new_key.user_id = Some("usr_s".into());
    next.insert(PERSON_C.into(), new_key);
    let e = t.policy_set(&PolicyDoc { actors: next.clone(), params: None }, None);
    t.ok(e);
    // the member path: open claims capped at the new key's 2 (two held), stage at shadow
    assert_eq!(append(&mut t, AGENT_E, "claim.taken", Some(&nodes[2]), json!({"intent": "fix"})), "too_many_open_claims");
    let reg = sharedcontext::signed::Registry { actors: next.clone() };
    let capped = join_keys::capped_actor(true, &reg, next[AGENT_E].clone());
    assert_eq!((capped.stage.as_str(), capped.limits.open_claims, capped.limits.events_per_min), ("shadow", 2, 600));
    // off, or with the `owner` still listed, the entry is returned as it is
    assert_eq!(join_keys::capped_actor(false, &reg, next[AGENT_E].clone()).limits.open_claims, 5);
    let listed = sharedcontext::signed::Registry { actors: p.actors.clone() };
    assert_eq!(join_keys::capped_actor(true, &listed, p.actors[AGENT_E].clone()).stage, "prod");
}

// ---- the fold, and the fixture the TypeScript fold checks ------------------------------------------

fn fixture_scenario() -> fixture::Scenario {
    let actors = json!({PERSON: {"role": "person", "label": "reviewer", "member_id": "mem_person", "user_id": "usr_person"}});
    let mut t = fixture::Scenario::new(policy_with(true, &actors));
    t.log.org_binding = OrgBinding::Single("org_fixture".into());
    let content = json!({"name": "join-keys", "org_id": "org_fixture", "repos": [
        {"host": "git.example.test", "owner": "acme-fixture", "name": "api", "default_branch": "main", "repo_id": "1001"},
        {"host": "git.example.test", "owner": "acme-fixture", "name": "docs"}
    ]});
    assert_eq!(create_project(&mut t, content), "accepted");
    let repo = |name: &str, id: Option<&str>| {
        let mut r = json!({"host": "git.example.test", "owner": "acme-fixture", "name": name});
        if let Some(i) = id {
            r["repo_id"] = json!(i);
        }
        r
    };
    assert_eq!(append(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("web", Some("1003")), "default_branch": "trunk", "state": "active"})), "accepted");
    assert_eq!(append(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("api", Some("1001")), "default_branch": "release", "state": "active"})), "accepted");
    assert_eq!(append(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("docs", None), "state": "archived"})), "accepted");
    assert_eq!(append(&mut t, STEWARD, "project.repo_set", None, json!({"repo": repo("docs-new", Some("1004")), "state": "active"})), "accepted");
    let n = t.node_id();
    assert_eq!(append(&mut t, PERSON, "node.created", Some(&n), json!({"kind": "task", "title": "on web", "repo": repo("web", None)})), "accepted");
    t
}

#[test]
fn the_fold_is_the_same_in_the_log_and_replayed() {
    let t = fixture_scenario();
    let pr = t.log.state.project.as_ref().unwrap();
    assert_eq!(pr.org_id.as_deref(), Some("org_fixture"));
    let ids: Vec<(String, Option<String>)> = pr.repo_list().into_iter().map(|r| (r.name, r.repo_id)).collect();
    assert_eq!(ids, vec![("api".into(), Some("1001".into())), ("docs".into(), None), ("web".into(), Some("1003".into())), ("docs-new".into(), Some("1004".into()))]);
    let params = sharedcontext::work::PolicyParams::from_policy(&t.log.policy);
    assert_eq!(fold_all(&params, t.log.events.iter()).snapshot_json(&params), t.log.snapshot_json());
    let off = sharedcontext::work::PolicyParams { join_keys: false, ..params.clone() };
    let s = fold_all(&off, t.log.events.iter()).snapshot_json(&off);
    assert!(!s.contains("\"org_id\"") && !s.contains("\"repo_id\""));
}

/// `tests/work/join_keys/{log.jsonl, expected-state.json, policy.json}`. Rewrite them with
/// `SHAREDCONTEXT_WRITE_JOIN_KEYS_FIXTURE=1 cargo test -p sharedcontext --test work_join_keys`.
#[test]
fn the_fixture_is_current() {
    let t = fixture_scenario();
    let mut log = String::new();
    log.push_str(&serde_json::to_string(&json!({"_fixture": "sharedcontext/1.3 join keys: a log written with join_keys.enabled; its folded state is expected-state.json, under policy.json", "events": t.log.len()})).unwrap());
    log.push('\n');
    for e in &t.log.events {
        log.push_str(&serde_json::to_string(e).unwrap());
        log.push('\n');
    }
    let mut policy = serde_json::to_string_pretty(&sharedcontext::signed::sort_keys(t.log.policy.to_value())).unwrap();
    policy.push('\n');
    let files = [("log.jsonl", log), ("expected-state.json", t.log.snapshot_json()), ("policy.json", policy)];
    if std::env::var_os("SHAREDCONTEXT_WRITE_JOIN_KEYS_FIXTURE").is_some() {
        for (name, text) in &files {
            std::fs::write(format!("{FIXTURE_DIR}/{name}"), text).unwrap();
        }
    }
    for (name, text) in &files {
        let committed = std::fs::read_to_string(format!("{FIXTURE_DIR}/{name}")).unwrap_or_default();
        assert!(committed == *text, "tests/work/join_keys/{name} is not current: rerun with SHAREDCONTEXT_WRITE_JOIN_KEYS_FIXTURE=1");
    }
    assert!(Policy::from_json(&files[2].1).unwrap().join_keys.enabled);
}

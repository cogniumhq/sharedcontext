//! The log's rules for people from the directory, behind the policy's `org.directory_rules` (off by
//! default): the `last_steward` reject on `project.policy_set` and `project.profile_set`, the
//! person pause list, and the shape of `params.directory_roles`, with the contract's role-mapping
//! cases (`tests/work/directory_rules/role-mapping.cases.jsonl`).

use serde_json::{json, Value};
use sharedcontext::work::directory_roles::DirectoryRoles;
use sharedcontext::work::fixture::{self, AGENT_A, PERSON, PERSON_C, STEWARD};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::PolicyDoc;
use sharedcontext::work::verify::RejectReason;

const CASES: &str = include_str!("directory_rules/role-mapping.cases.jsonl");

fn policy(on: bool) -> Policy {
    let mut p = Policy::default_policy();
    p.org.directory_rules = on;
    p.actors.insert(PERSON_C.into(), sharedcontext::signed::Actor::new("person", "person-c").with_limits(600, 3));
    p
}

fn scenario(on: bool) -> fixture::Scenario {
    let mut t = fixture::Scenario::new(policy(on));
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    t
}

fn doc(t: &fixture::Scenario) -> PolicyDoc {
    PolicyDoc { actors: t.log.current_registry().actors.clone(), params: None }
}

fn profile(t: &mut fixture::Scenario, pk: &str, lifecycle: &str) -> sharedcontext::work::Event {
    t.ev(STEWARD, "project.profile_set", None, json!({"pubkey": pk, "kind": "person", "lifecycle": lifecycle, "teams": []}))
}

#[test]
fn off_by_default_nothing_changes() {
    let p = Policy::default_policy();
    assert!(!p.org.directory_rules && p.org.paused_forbids_person.is_none());
    assert!(!p.to_value()["org"].as_object().unwrap().contains_key("directory_rules"), "omitted while off: the default policy digests as before");
    let mut t = scenario(false);
    // the only steward demotes themself: accepted as before
    let mut d = doc(&t);
    d.actors.get_mut(STEWARD).unwrap().role = "person".into();
    d.params = Some(json!({"directory_roles": {"map": {"owner": "none"}}}));
    let e = t.policy_set(&d, None);
    t.ok(e);
}

#[test]
fn the_log_keeps_its_last_usable_steward_through_the_registry() {
    let mut t = scenario(true);
    let mut d = doc(&t);
    d.actors.get_mut(STEWARD).unwrap().role = "person".into();
    let e = t.policy_set(&d, None);
    let r = t.no("the only steward demoted", e, RejectReason::LastSteward);
    assert_eq!(r.detail.unwrap()["type"], json!("project.policy_set"));
    let mut d = doc(&t);
    d.actors.remove(STEWARD);
    let e = t.policy_set(&d, None);
    t.no("the only steward removed", e, RejectReason::LastSteward);
    let mut d = doc(&t);
    d.actors.get_mut(STEWARD).unwrap().expires_at = Some(t.now);
    let e = t.policy_set(&d, None);
    t.no("the only steward expired", e, RejectReason::LastSteward);
    // with a second steward, the first may go
    let mut d = doc(&t);
    d.actors.get_mut(PERSON).unwrap().role = "steward".into();
    let e = t.policy_set(&d, None);
    t.ok(e);
    let mut d = doc(&t);
    d.actors.get_mut(STEWARD).unwrap().role = "person".into();
    let e = t.policy_set(&d, None);
    t.ok(e);
}

#[test]
fn the_log_keeps_its_last_usable_steward_through_lifecycle() {
    let mut t = scenario(true);
    let e = profile(&mut t, STEWARD, "retired");
    let r = t.no("the only steward retired", e, RejectReason::LastSteward);
    assert_eq!(r.detail.unwrap()["type"], json!("project.profile_set"));
    // a paused steward may not sign a policy: pausing the only one is refused too
    let e = profile(&mut t, STEWARD, "paused");
    t.no("the only steward paused", e, RejectReason::LastSteward);
    let e = profile(&mut t, PERSON, "retired");
    t.ok(e); // not a steward
    let e = profile(&mut t, STEWARD, "active");
    t.ok(e);
}

#[test]
fn a_paused_person_may_only_wind_down() {
    let mut t = scenario(true);
    let issue = t.issue("i", "high", &["fp:1"], None, "run-1", "sha-1");
    let e = t.claim(PERSON_C, &issue, "fix", None);
    t.ok(e);
    let e = profile(&mut t, PERSON_C, "paused");
    t.ok(e);
    let e = t.ev(PERSON_C, "note.added", Some(&issue), json!({"layer": "working", "text": "handing over"}));
    t.ok(e);
    let e = t.mv(PERSON_C, &issue, "ready", "in_progress", "T03");
    t.no("a paused person moves work", e, RejectReason::ActorInactive);
    let e = t.ev(PERSON_C, "claim.released", Some(&issue), json!({"reason": "abandoned"}));
    t.ok(e);
    // an agent keeps `paused_forbids` (claims, renewals, enrolment only)
    let e = t.ev(STEWARD, "project.profile_set", None, json!({"pubkey": AGENT_A, "kind": "agent", "sponsor": PERSON, "lifecycle": "paused", "teams": []}));
    t.ok(e);
    let e = t.ev(AGENT_A, "note.added", Some(&issue), json!({"layer": "working", "text": "x"}));
    t.ok(e);
    // the policy may name its own list
    let mut p = policy(true);
    p.org.paused_forbids_person = Some(vec!["claim.taken".into()]);
    let mut t = fixture::Scenario::new(p);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let issue = t.issue("i", "high", &["fp:1"], None, "run-1", "sha-1");
    let e = profile(&mut t, PERSON_C, "paused");
    t.ok(e);
    let e = t.ev(PERSON_C, "node.updated", Some(&issue), json!({"patch": {"priority": "p1"}}));
    assert_ne!(t.log.append_event(&e, t.now).err().map(|r| r.reason), Some(RejectReason::ActorInactive), "not on the named list");
}

#[test]
fn a_malformed_role_map_is_refused_with_the_rules_on() {
    let mut t = scenario(true);
    let mut d = doc(&t);
    d.params = Some(json!({"directory_roles": {"map": {"owner": "none"}}}));
    let e = t.policy_set(&d, None);
    t.no("owner mapped to none", e, RejectReason::InvalidValue);
    d.params = Some(json!({"directory_roles": {"map": {"auditor": "person"}, "unmapped": "none"}, "default_lease_s": 600}));
    let e = t.policy_set(&d, None);
    t.ok(e);
    let pr = t.log.state.project.clone().unwrap();
    let map = DirectoryRoles::in_force(&pr, t.log.len() as u64 + 1).unwrap();
    assert_eq!(map.registry_role("auditor"), (Some("person"), vec![]));
    assert_eq!(map.registry_role("contractor"), (None, vec!["contractor".to_string()]), "unmapped fails closed in this section");
    assert_eq!(map.registry_role("member,owner"), (Some("steward"), vec![]), "the highest of several roles");
}

#[test]
fn the_contracts_role_map_cases_get_the_answer_they_record() {
    let mut n = 0;
    for line in CASES.lines().skip(1) {
        let c: Value = serde_json::from_str(line).unwrap();
        let section = match c["schema"].as_str().unwrap() {
            "params.directory_roles" => Some(c["value"].clone()),
            "project.policy_set" => c["value"].get("params").and_then(|p| p.get("directory_roles")).cloned(),
            _ => continue,
        };
        let label = c["label"].as_str().unwrap();
        if label.contains("unknown top-level field") {
            continue; // the log's unknown-field check, not the section's
        }
        let ok = section.map(|s| DirectoryRoles::parse(&s).is_ok()).unwrap_or(true);
        assert_eq!(ok, c["expect"] == "valid", "{label}");
        n += 1;
    }
    assert_eq!(n, 21);
}

// ---- scheduled changes, scoped rules, malformed sections --------------------------------------

/// A registry change scheduled for later is part of "after". Stewards A and B; a policy that
/// demotes B from seq+5 is taken (A is usable in it); then retiring or pausing A is refused,
/// because from seq+5 no usable steward would be left.
#[test]
fn a_scheduled_registry_change_does_not_get_past_the_last_steward_guard() {
    for lifecycle in ["retired", "paused"] {
        let mut t = scenario(true);
        let mut d = doc(&t);
        d.actors.get_mut(PERSON).unwrap().role = "steward".into(); // B
        let e = t.policy_set(&d, None);
        t.ok(e);
        let mut d = doc(&t);
        d.actors.get_mut(PERSON).unwrap().role = "person".into(); // B demoted, later
        let at = t.log.len() as u64 + 5;
        let e = t.policy_set(&d, Some(at));
        t.ok(e);
        let e = profile(&mut t, STEWARD, lifecycle); // A
        let r = t.no(&format!("A {lifecycle} while B's demotion is scheduled"), e, RejectReason::LastSteward);
        assert_eq!(r.detail.unwrap()["registry"], json!("scheduled"), "{lifecycle}");
        // the same change with no demotion scheduled is taken (B stays usable)
        let mut t2 = scenario(true);
        let mut d = doc(&t2);
        d.actors.get_mut(PERSON).unwrap().role = "steward".into();
        let e = t2.policy_set(&d, None);
        t2.ok(e);
        let e = profile(&mut t2, STEWARD, lifecycle);
        t2.ok(e);
    }
}

/// A scoped rule that forbids `project.policy_set` to the last steward is a loss
/// of that steward too (`principal_may`), refused at the `project.rule_set`.
#[test]
fn a_scoped_forbid_on_the_last_steward_is_refused() {
    let mut t = scenario(true);
    let e = t.rule("no-policy", ("member", STEWARD), "forbid", &["project.policy_set"]);
    let r = t.no("a forbid that leaves no usable steward", e, RejectReason::LastSteward);
    assert_eq!(r.detail.unwrap()["type"], json!("project.rule_set"));
    let e = t.rule("no-claims", ("member", STEWARD), "forbid", &["claim.taken"]);
    t.ok(e); // a forbid on something else
    // with the rules off, as before
    let mut t = scenario(false);
    let e = t.rule("no-policy", ("member", STEWARD), "forbid", &["project.policy_set"]);
    t.ok(e);
}

/// A section signed while the rules were off is never checked; the one in force is
/// then an error, not the defaults.
#[test]
fn a_malformed_section_in_force_is_an_error_not_the_defaults() {
    let mut t = scenario(false);
    let mut d = doc(&t);
    d.params = Some(json!({"directory_roles": {"unmapped": "none", "typo": 1}}));
    let e = t.policy_set(&d, None);
    t.ok(e);
    let pr = t.log.state.project.clone().unwrap();
    assert!(DirectoryRoles::in_force(&pr, t.log.len() as u64 + 1).is_err());
    assert_eq!(DirectoryRoles::in_force(&pr, 1).unwrap(), DirectoryRoles::default(), "before it took effect: the defaults");
}

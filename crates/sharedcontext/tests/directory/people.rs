//! People from the directory, on the directory's side: reading with an org-scoped member-read
//! credential, the role map's registry drafts, reconcile's three gaps and the orphan-key report,
//! the door's per-write check on a person's key, and which keys get a window and where it ends. The
//! registry drafts are signed by the fixture steward and appended to a real log.

use serde_json::json;
use sharedcontext::directory::window::{self, log_stop, parse_time_ms};
use sharedcontext::directory::{reconcile, reconcile_with, registry_drafts, ActiveMark, DirectoryMember, DoorRefusal, DraftKind, MemberKey, MemberView, ReconcileOptions, WindowStart};
use sharedcontext::work::directory_roles::DirectoryRoles;
use sharedcontext::work::fixture::{self, AGENT_A, PERSON, PERSON_C, STEWARD};
use sharedcontext::work::org::OrgState;
use sharedcontext::work::policy::Policy;
use sharedcontext::work::verify::RejectReason;

const NEW_KEY: &str = "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f";

fn person(id: &str, role: &str, pk: Option<&str>, lifecycle: &str) -> DirectoryMember {
    let mut m = DirectoryMember::new(id, "org-a", "person");
    m.user_id = format!("u-{id}");
    m.role = role.into();
    m.lifecycle = lifecycle.into();
    m.keys = pk.map(|p| vec![MemberKey::new(p, "self")]).unwrap_or_default();
    m
}

fn scenario() -> fixture::Scenario {
    let mut p = Policy::default_policy();
    p.org.directory_rules = true;
    let mut t = fixture::Scenario::new(p);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    t
}

#[test]
fn the_role_map_drafts_narrowings_and_widenings_apart_and_a_steward_signs_them() {
    let mut t = scenario();
    let registry = t.log.current_registry().clone();
    let map = DirectoryRoles::default();
    let members = vec![
        person("m-owner", "owner", Some(STEWARD), "active"),
        person("m-admin", "admin", Some(PERSON), "active"),          // person already: no change
        person("m-new", "member,auditor", Some(PERSON_C), "active"), // a new key, a custom role
        person("m-gone", "owner", Some(NEW_KEY), "paused"),        // not active: never drafted
        person("m-nokey", "member", None, "active"),
    ];
    let r = registry_drafts(&members, &registry, &map, &OrgState::default(), &t.log.policy, t.now);
    assert_eq!(r.report.no_key, vec!["m-nokey".to_string()]);
    assert_eq!(r.report.unmapped_role, vec![("m-new".to_string(), "auditor".to_string())]);
    assert!(r.report.narrowed.is_empty());
    assert_eq!(r.report.widened, vec![(PERSON_C.to_string(), "none".to_string(), "person".to_string())]);
    assert_eq!(r.drafts.iter().map(|d| d.kind).collect::<Vec<_>>(), vec![DraftKind::RegistryWiden]);
    let e = t.ev(STEWARD, "project.policy_set", None, r.drafts[0].content.clone());
    t.ok(e);
    let a = t.log.current_registry().get(PERSON_C).unwrap().clone();
    assert_eq!((a.role.as_str(), a.label.as_str()), ("person", "member:m-new"));

    // owner demoted to admin while a second steward exists; the admin promoted to owner
    let registry = t.log.current_registry().clone();
    let members = vec![person("m-owner", "admin", Some(STEWARD), "active"), person("m-admin", "owner", Some(PERSON), "active"), person("m-new", "auditor", Some(PERSON_C), "active")];
    let map = DirectoryRoles::parse(&json!({"map": {"auditor": "none"}})).unwrap();
    let r = registry_drafts(&members, &registry, &map, &OrgState::default(), &t.log.policy, t.now);
    // in member-id order: m-new, then m-owner
    assert_eq!(r.report.narrowed, vec![(PERSON_C.to_string(), "person".to_string(), "none".to_string()), (STEWARD.to_string(), "steward".to_string(), "person".to_string())]);
    assert_eq!(r.report.widened, vec![(PERSON.to_string(), "person".to_string(), "steward".to_string())]);
    // the narrowing alone would leave no steward before the widening lands: withheld, reported
    assert!(r.report.last_steward);
    assert_eq!(r.drafts.iter().map(|d| d.kind).collect::<Vec<_>>(), vec![DraftKind::RegistryWiden]);
    let e = t.ev(STEWARD, "project.policy_set", None, r.drafts[0].content.clone());
    t.ok(e);
    // once the new steward is in, the narrowing is drafted first and lands
    let registry = t.log.current_registry().clone();
    let r = registry_drafts(&members, &registry, &map, &OrgState::default(), &t.log.policy, t.now);
    assert!(!r.report.last_steward);
    assert_eq!(r.drafts.iter().map(|d| d.kind).collect::<Vec<_>>(), vec![DraftKind::RegistryNarrow]);
    let e = t.ev(PERSON, "project.policy_set", None, r.drafts[0].content.clone());
    t.ok(e);
    assert!(t.log.current_registry().get(PERSON_C).is_none() && t.log.current_registry().get(STEWARD).unwrap().role == "person");
}

#[test]
fn a_narrowing_that_keeps_a_steward_is_drafted_and_lands() {
    let mut t = scenario();
    let mut d = sharedcontext::work::types::PolicyDoc { actors: t.log.current_registry().actors.clone(), params: None };
    d.actors.get_mut(PERSON).unwrap().role = "steward".into();
    let e = t.policy_set(&d, None);
    t.ok(e);
    let registry = t.log.current_registry().clone();
    let members = vec![person("m-owner", "owner", Some(STEWARD), "active"), person("m-p", "member", Some(PERSON), "active")];
    let r = registry_drafts(&members, &registry, &DirectoryRoles::default(), &OrgState::default(), &t.log.policy, t.now);
    assert_eq!(r.report.narrowed, vec![(PERSON.to_string(), "steward".to_string(), "person".to_string())]);
    assert!(!r.report.last_steward);
    let e = t.ev(STEWARD, "project.policy_set", None, r.drafts[0].content.clone());
    t.ok(e);
    assert_eq!(t.log.current_registry().get(PERSON).unwrap().role, "person");
    // agents and operator keys are never touched
    assert_eq!(t.log.current_registry().get(AGENT_A).unwrap().role, "agent");
    // and the log itself refuses a hand-made narrowing that leaves no steward
    let mut d = sharedcontext::work::types::PolicyDoc { actors: t.log.current_registry().actors.clone(), params: None };
    d.actors.remove(STEWARD);
    let e = t.policy_set(&d, None);
    t.no("no usable steward left", e, RejectReason::LastSteward);
}

#[test]
fn reconcile_closes_its_three_gaps_only_when_asked() {
    let t = scenario();
    let registry = t.log.current_registry().clone();
    let org = OrgState::default(); // nobody profiled yet: every hand-registered person
    // STEWARD is listed; PERSON is gone; a revoked key for m-r, who stays
    let mut m_r = person("m-r", "member", None, "active");
    m_r.keys.push(MemberKey::new(PERSON_C, "self").revoked("2026-11-14T00:00:00Z"));
    let mut registry_c = registry.clone();
    registry_c.insert(PERSON_C, sharedcontext::signed::Actor::new("person", "person-c"));
    let members = vec![person("m-owner", "owner", Some(STEWARD), "active"), m_r];
    let base = reconcile(&members, &org, &registry_c);
    assert!(base.drafts.iter().all(|d| d.kind != DraftKind::Retire) && base.orphans.is_empty(), "off: as before");
    assert_eq!(reconcile_with(&members, &org, &registry_c, ReconcileOptions::default()), base);
    let r = reconcile_with(&members, &org, &registry_c, ReconcileOptions { close_gaps: true });
    let retires: Vec<(&str, Option<&str>)> = r.drafts.iter().filter(|d| d.kind == DraftKind::Retire).map(|d| (d.pubkey.as_str(), d.member_id.as_deref())).collect();
    assert!(retires.contains(&(PERSON, None)), "(i) a registered, unprofiled person gone from the directory");
    assert!(retires.contains(&(PERSON_C, Some("m-r"))), "(iii) a revoked key, its member still listed");
    assert_eq!(r.orphans, vec![PERSON.to_string()], "(ii) a person key that matches no member");
    let first_agent = r.drafts.iter().position(|d| registry_c.get(&d.pubkey).is_some_and(|a| a.role == "agent"));
    let last_person = r.drafts.iter().rposition(|d| registry_c.get(&d.pubkey).is_some_and(|a| a.role != "agent"));
    if let (Some(a), Some(p)) = (first_agent, last_person) {
        assert!(p < a, "person and steward drafts first");
    }
}

#[test]
fn the_door_refuses_a_removed_paused_revoked_or_orphan_person_key() {
    let mut revoked = person("m-r", "member", None, "active");
    revoked.keys.push(MemberKey::new(PERSON_C, "self").revoked("t"));
    let view = MemberView::from_members(&[person("m-owner", "owner", Some(STEWARD), "active"), person("m-p", "member", Some(PERSON), "paused"), revoked]);
    assert_eq!(view.check(Some("steward"), STEWARD), Ok(()));
    assert_eq!(view.check(Some("person"), PERSON), Err(DoorRefusal::Inactive { member_id: "m-p".into(), lifecycle: "paused".into() }));
    assert_eq!(view.check(Some("person"), PERSON_C), Err(DoorRefusal::Revoked { member_id: "m-r".into() }));
    assert_eq!(view.check(Some("steward"), NEW_KEY), Err(DoorRefusal::Orphan), "a fresh steward key that matches no member");
    assert_eq!(view.check(Some("agent"), AGENT_A), Ok(()), "agents are their key holder's");
    assert_eq!(view.check(None, NEW_KEY), Ok(()), "an unregistered key is the log's (unknown_actor)");
}

/// One key under two members (the directory should not allow it) keeps the refusing entry, whatever
/// the listing's order.
#[test]
fn a_key_listed_twice_keeps_the_refusing_entry() {
    let active = person("m-a", "member", Some(PERSON), "active");
    let paused = person("m-b", "member", Some(PERSON), "paused");
    let mut revoked = person("m-c", "member", None, "active");
    revoked.keys.push(MemberKey::new(PERSON, "self").revoked("t"));
    for order in [vec![active.clone(), paused.clone()], vec![paused.clone(), active.clone()]] {
        assert_eq!(MemberView::from_members(&order).check(Some("person"), PERSON), Err(DoorRefusal::Inactive { member_id: "m-b".into(), lifecycle: "paused".into() }));
    }
    for order in [vec![active.clone(), paused.clone(), revoked.clone()], vec![revoked.clone(), paused, active]] {
        assert_eq!(MemberView::from_members(&order).check(Some("person"), PERSON), Err(DoorRefusal::Revoked { member_id: "m-c".into() }));
    }
}

/// The registry's person and steward keys split by the view (agents never), where a
/// window starts (the last pass that saw the key active, else a revoked key's `revokedAt`, else
/// the start of the log), and the log's stop: none until a steward signs the lifecycle, then that
/// profile's seq (a paused key's stop is a `paused` or `retired` profile; any other's, `retired`).
#[test]
fn the_window_list_splits_the_keys_and_finds_the_logs_stop() {
    let mut t = scenario();
    let mut registry = t.log.current_registry().clone();
    registry.insert(PERSON_C, sharedcontext::signed::Actor::new("person", "person-c"));
    let mut m_r = person("m-r", "member", None, "active");
    m_r.keys.push(MemberKey::new(PERSON_C, "self").revoked("2026-11-14T00:00:00Z"));
    let view = MemberView::from_members(&[person("m-owner", "owner", Some(STEWARD), "active"), person("m-p", "member", Some(PERSON), "paused"), m_r]);
    let split = window::split(&view, &registry);
    assert!(split.contains(&Ok(STEWARD.to_string())));
    assert!(split.contains(&Err((PERSON.to_string(), "person".to_string(), DoorRefusal::Inactive { member_id: "m-p".into(), lifecycle: "paused".into() }))));
    assert!(split.contains(&Err((PERSON_C.to_string(), "person".to_string(), DoorRefusal::Revoked { member_id: "m-r".into() }))));
    assert!(split.iter().all(|x| !matches!(x, Ok(k) | Err((k, _, _)) if k == AGENT_A)), "agents are their key holder's");
    assert_eq!(view.revoked_at(PERSON_C), Some("2026-11-14T00:00:00Z"));

    let mark = ActiveMark { at_ms: 5_000, head: 3 };
    assert_eq!(WindowStart::of(Some(&mark), &view, PERSON_C), WindowStart::Pass { at_ms: 5_000, head: 3 }, "a pass on record wins");
    assert_eq!(WindowStart::of(None, &view, PERSON_C), WindowStart::RevokedAt { at_ms: parse_time_ms("2026-11-14T00:00:00Z").unwrap() });
    assert_eq!(WindowStart::of(None, &view, PERSON), WindowStart::Unknown);

    let org = |t: &fixture::Scenario| t.log.state.project.as_ref().unwrap().org.clone();
    let paused = DoorRefusal::Inactive { member_id: "m-p".into(), lifecycle: "paused".into() };
    let gone = DoorRefusal::Orphan;
    assert_eq!(log_stop(&org(&t), PERSON, &paused), None, "no profile yet: the window is open");
    let e = t.ev(STEWARD, "project.profile_set", None, json!({"pubkey": PERSON, "kind": "person", "lifecycle": "paused", "teams": []}));
    let seq = t.ok(e).seq();
    assert_eq!(log_stop(&org(&t), PERSON, &paused), Some(seq), "a steward signed the pause");
    assert_eq!(log_stop(&org(&t), PERSON, &gone), None, "a removal is stopped only by retired");
    let e = t.ev(STEWARD, "project.profile_set", None, json!({"pubkey": PERSON, "kind": "person", "lifecycle": "retired", "teams": []}));
    let seq = t.ok(e).seq();
    assert_eq!((log_stop(&org(&t), PERSON, &gone), log_stop(&org(&t), PERSON, &paused)), (Some(seq), Some(seq)));
}

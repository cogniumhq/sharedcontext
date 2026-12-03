//! The directory port: the static directory, reconcile drafts, and the drafts signed by the fixture
//! steward and appended to a real log (the effect on claims), plus an enrolment drafted from the
//! directory.

use serde_json::json;
use sharedcontext::work::fixture::{self, Scenario, AGENT_A, AGENT_B, AGENT_E, PERSON, PERSON_C, STEWARD};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::verify::RejectReason;
use sharedcontext::work::Actor;
use sharedcontext::directory::{enrolment, reconcile, Directory, DirectoryMember, DraftKind, MemberKey, StaticDirectory};

fn key(pk: &str) -> MemberKey {
    MemberKey::new(pk, "self")
}

fn member(id: &str, kind: &str, pk: Option<&str>, sponsor: Option<&str>, teams: &[&str]) -> DirectoryMember {
    let mut m = DirectoryMember::new(id, "org-a", kind);
    m.user_id = format!("u-{id}");
    m.role = "member".into();
    m.sponsor_member_id = sponsor.map(String::from);
    m.teams = teams.iter().map(|t| t.to_string()).collect();
    m.keys = pk.map(|p| vec![key(p)]).unwrap_or_default();
    m
}

#[test]
fn static_directory_reads_by_org_and_user() {
    let mut other_org = member("m-9", "person", None, None, &[]);
    other_org.org_id = "org-b".into();
    let d = StaticDirectory::from_json(&serde_json::to_string(&vec![member("m-1", "person", Some(PERSON), None, &["team-a"]), other_org]).unwrap()).unwrap();
    assert_eq!(d.members("org-a").unwrap().len(), 1);
    assert_eq!(d.memberships("u-m-9").unwrap()[0].org_id, "org-b");
    assert!(StaticDirectory::from_json("{").is_err());
}

/// A log with person-c registered, agent-alpha and agent-beta sponsored by reviewer-b (`PERSON`).
fn log_bed() -> Scenario {
    let mut p = Policy::default_policy();
    p.actors.insert(PERSON_C.into(), Actor::new("person", "person-c").with_limits(600, 3));
    let mut t = Scenario::new(p);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    t
}

fn apply_drafts(t: &mut Scenario, drafts: &[sharedcontext::directory::Draft], kinds: &[DraftKind]) -> usize {
    let mut n = 0;
    for d in drafts.iter().filter(|d| kinds.contains(&d.kind)) {
        let e = t.ev(STEWARD, &d.event_type, None, d.content.clone());
        t.ok(e);
        n += 1;
    }
    n
}

fn org(t: &Scenario) -> sharedcontext::work::org::OrgState {
    t.log.state.project.as_ref().unwrap().org.clone()
}

#[test]
fn reconcile_drafts_profiles_pauses_new_sponsors_and_retirements_and_the_log_takes_them() {
    let mut t = log_bed();
    let i1 = t.issue("one", "high", &["fp:1"], None, "run-1", "sha-1");
    let i2 = t.issue("two", "high", &["fp:2"], None, "run-1", "sha-1");
    let mut dir = vec![
        member("m-b", "person", Some(PERSON), None, &["team-a"]),
        member("m-c", "person", Some(PERSON_C), None, &["team-a"]),
        member("m-alpha", "agent", Some(AGENT_A), Some("m-b"), &["team-a"]),
        member("m-beta", "agent", Some(AGENT_B), Some("m-b"), &["team-b"]),
        member("m-new", "agent", Some(AGENT_E), Some("m-c"), &[]),
        member("m-nokey", "person", None, None, &[]),
    ];
    let r = reconcile(&dir, &org(&t), t.log.current_registry());
    assert_eq!(r.unmapped, vec!["m-nokey"]);
    assert_eq!(r.unregistered, vec![("m-new".to_string(), AGENT_E.to_string())], "an agent is enrolled, never profiled into existence");
    assert_eq!(r.drafts.iter().map(|d| (d.kind, d.member_id.clone().unwrap())).collect::<Vec<_>>(), vec![(DraftKind::Profile, "m-alpha".into()), (DraftKind::Profile, "m-b".into()), (DraftKind::Profile, "m-beta".into()), (DraftKind::Profile, "m-c".into())]);
    assert_eq!(apply_drafts(&mut t, &r.drafts, &[DraftKind::Profile]), 4);
    assert_eq!(org(&t).profiles[AGENT_B].teams, vec!["team-b"]);
    // nothing changed: nothing drafted (idempotent)
    assert!(reconcile(&dir, &org(&t), t.log.current_registry()).drafts.is_empty());

    // agent-alpha's sponsor becomes person-c in the directory: pause now, the new sponsor is a decision
    dir[2].sponsor_member_id = Some("m-c".into());
    // agent-beta's sponsor leaves the directory's active set
    dir[0].lifecycle = "paused".into();
    let r = reconcile(&dir, &org(&t), t.log.current_registry());
    let kinds: Vec<(DraftKind, String)> = r.drafts.iter().map(|d| (d.kind, d.member_id.clone().unwrap())).collect();
    assert_eq!(kinds, vec![(DraftKind::Pause, "m-alpha".into()), (DraftKind::NewSponsor, "m-alpha".into()), (DraftKind::Profile, "m-b".into()), (DraftKind::Pause, "m-beta".into())]);
    assert_eq!(r.drafts[0].content["sponsor"], PERSON, "the pause keeps the registry owner");
    assert_eq!(r.drafts[1].content["sponsor"], PERSON_C);
    apply_drafts(&mut t, &r.drafts, &[DraftKind::Pause, DraftKind::Profile]);
    let e = t.claim(AGENT_A, &i1, "fix", None);
    t.no("paused by the directory", e, RejectReason::ActorInactive);
    let e = t.claim(AGENT_B, &i1, "fix", None);
    t.no("its sponsor paused", e, RejectReason::ActorInactive);
    let e = t.claim(PERSON, &i1, "fix", None);
    t.no("a paused person", e, RejectReason::ActorInactive);
    // the steward decides the new sponsor: the registry owner follows
    apply_drafts(&mut t, &r.drafts, &[DraftKind::NewSponsor]);
    assert_eq!(t.log.current_registry().get(AGENT_A).unwrap().owner.as_deref(), Some(PERSON_C));
    let e = t.claim(AGENT_A, &i1, "fix", None);
    t.ok(e);
    // reviewer-b back; agent-beta resumes; person-c leaves the directory altogether: retired, and
    // agent-alpha (now person-c's) paused
    dir[0].lifecycle = "active".into();
    dir.remove(1);
    let r = reconcile(&dir, &org(&t), t.log.current_registry());
    let kinds: Vec<(DraftKind, String)> = r.drafts.iter().map(|d| (d.kind, d.member_id.clone().unwrap())).collect();
    assert_eq!(kinds, vec![(DraftKind::Pause, "m-alpha".into()), (DraftKind::Profile, "m-b".into()), (DraftKind::Profile, "m-beta".into()), (DraftKind::Retire, "m-c".into())]);
    apply_drafts(&mut t, &r.drafts, &[DraftKind::Pause, DraftKind::Profile, DraftKind::Retire]);
    assert_eq!(org(&t).profiles[PERSON_C].lifecycle, "retired");
    let e = t.claim(AGENT_B, &i2, "fix", None);
    t.ok(e);
    let e = t.claim(AGENT_A, &i2, "fix", None);
    t.no("its sponsor retired", e, RejectReason::ActorInactive);
    assert!(reconcile(&dir, &org(&t), t.log.current_registry()).drafts.is_empty(), "in step");
}

#[test]
fn an_enrolment_drafted_from_the_directory_lands_after_its_approval() {
    let mut t = log_bed();
    let sponsor = member("m-c", "person", Some(PERSON_C), None, &["team-a"]);
    let agent = member("m-new", "agent", Some(AGENT_E), Some("m-c"), &["team-a"]);
    assert!(enrolment::actor_enrolled(&sponsor, &sponsor, "x", "nonprod", None).is_err(), "a person is not enrolled");
    let orphan = member("m-orphan", "agent", Some(AGENT_E), None, &[]);
    assert!(enrolment::actor_enrolled(&orphan, &sponsor, "x", "nonprod", None).is_err());
    let body = enrolment::actor_enrolled(&agent, &sponsor, "agent-epsilon", "nonprod", Some(sharedcontext::signed::Limits { events_per_min: 120, open_claims: 2 })).unwrap();
    let gref = enrolment::gate_ref(AGENT_E);
    let req = t.node_id();
    let e = t.ev(PERSON_C, "node.created", Some(&req), json!({"kind": "task", "title": "enrol", "origin": {"source": "person", "ref": "directory"}}));
    t.ok(e);
    let e = t.mv(PERSON_C, &req, "backlog", "ready", "T01");
    t.ok(e);
    let e = t.gate(PERSON_C, &req, "ready", "enrol_agent", &gref, "T05");
    t.ok(e);
    let e = t.ev(PERSON_C, "actor.enrolled", Some(&req), body.clone());
    t.no("before the approval", e, RejectReason::ApprovalRequired);
    let e = t.approve(STEWARD, &req, &gref);
    t.ok(e);
    let e = t.ev(PERSON_C, "actor.enrolled", Some(&req), body);
    t.ok(e);
    let a = t.log.current_registry().get(AGENT_E).unwrap().clone();
    assert_eq!((a.owner.as_deref(), a.limits.open_claims), (Some(PERSON_C), 2));
    let p = org(&t).profiles[AGENT_E].clone();
    assert_eq!((p.member_id.as_deref(), p.org.as_deref(), p.teams.clone()), (Some("m-new"), Some("org-a"), vec!["team-a".to_string()]));
    // and the reconcile sees it in step
    let r = reconcile(&[sponsor, agent], &org(&t), t.log.current_registry());
    assert_eq!(r.drafts.iter().filter(|d| d.pubkey == AGENT_E).count(), 0, "{:?}", r.drafts);
    let _ = fixture::T0;
}

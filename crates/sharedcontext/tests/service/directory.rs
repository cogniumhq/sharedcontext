//! The directory → log loop in the service, against a fake directory. Each pass reads the members,
//! computes the `project.profile_set` drafts with the directory crate's `reconcile`, and hands them
//! to the configured signer:
//! - `hold` (the default) signs nothing and queues the drafts in `ops/directory.pending`; a steward
//!   signs them with their own key;
//! - `steward_key_file` (tests only, cargo feature `dev-signer`) signs the kinds it lists, never
//!   `new_sponsor`; the log then refuses a paused agent at once (`actor_inactive`);
//! - whatever the signer, the loop never hands it a `new_sponsor` draft;
//! - a draft the log refuses is not sent again against the same log state, except a transient
//!   `rate_limited` refusal, which is sent again next pass;
//! - a directory outage is degraded detail in `/readyz`, never a 503.

mod common;

use common::*;
use serde_json::{json, Value};
use sharedcontext::signed::Signer;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use sharedcontext::work::fixture::{Keyring, AGENT_A, AGENT_B, PERSON, PERSON_C, PROJECT, STEWARD};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::PolicyDoc;
use sharedcontext::work::Actor;
use sharedcontext::directory::{Directory, DirectoryError, DirectoryMember, Draft, DraftKind, MemberKey, Membership, CUSTODY_DIRECTORY, CUSTODY_SELF};
use sharedcontext::service::directory::{read_pending, read_state, DraftSigner, Fixed, Signed};
#[cfg(feature = "dev-signer")]
use sharedcontext::service::StartError;
use sharedcontext::service::{Clock, Injected, Running, Service};
use sharedcontext::store::{EventFilter, SharedContext};

const ORG: &str = "org-a";
const ISSUE: &str = "tk_01JBDIRECTORY0000000000001";

/// A directory the test edits between passes; it can be made unreachable.
#[derive(Default)]
struct FakeDirectory {
    members: Mutex<Vec<DirectoryMember>>,
    down: AtomicBool,
    reads: AtomicUsize,
}

impl Directory for FakeDirectory {
    fn members(&self, org_id: &str) -> Result<Vec<DirectoryMember>, DirectoryError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(DirectoryError::Transport("connection refused".into()));
        }
        Ok(self.members.lock().unwrap().iter().filter(|m| m.org_id == org_id).cloned().collect())
    }
    fn memberships(&self, _: &str) -> Result<Vec<Membership>, DirectoryError> {
        Ok(vec![])
    }
}

impl FakeDirectory {
    fn edit(&self, id: &str, f: impl FnOnce(&mut DirectoryMember)) {
        let mut ms = self.members.lock().unwrap();
        f(ms.iter_mut().find(|m| m.member_id == id).unwrap());
    }
    /// The directory pauses (or resumes) a sponsor together with its agents.
    #[cfg_attr(not(feature = "dev-signer"), allow(dead_code))]
    fn set_sponsor(&self, sponsor: &str, lifecycle: &str) {
        let mut ms = self.members.lock().unwrap();
        for m in ms.iter_mut() {
            if m.member_id == sponsor || m.sponsor_member_id.as_deref() == Some(sponsor) {
                m.lifecycle = lifecycle.into();
            }
            if m.sponsor_member_id.as_deref() == Some(sponsor) {
                m.sponsor_active = Some(lifecycle == "active");
            }
        }
    }
}

fn member(id: &str, kind: &str, pk: &str, sponsor: Option<&str>, teams: &[&str]) -> DirectoryMember {
    let mut m = DirectoryMember::new(id, ORG, kind);
    m.user_id = format!("u-{id}");
    m.role = "member".into();
    m.sponsor_member_id = sponsor.map(String::from);
    m.teams = teams.iter().map(|t| t.to_string()).collect();
    m.keys = vec![MemberKey::new(pk, if kind == "agent" { CUSTODY_DIRECTORY } else { CUSTODY_SELF })];
    m.sponsor_active = sponsor.map(|_| true);
    m
}

/// reviewer-b (`PERSON`) sponsors agent-alpha and agent-beta, as the default policy registers them.
fn fake() -> Arc<FakeDirectory> {
    let d = FakeDirectory::default();
    *d.members.lock().unwrap() = vec![member("m-b", "person", PERSON, None, &["team-a"]), member("m-alpha", "agent", AGENT_A, Some("m-b"), &["team-a"]), member("m-beta", "agent", AGENT_B, Some("m-b"), &["team-b"])];
    Arc::new(d)
}

/// The tenant with a `directory` section (credential file 0600) and `signer`.
fn tenant(signer: Value) -> Tenant {
    let t = Tenant::new(&[], false, 0);
    let d = t.dir.path();
    write_key(&d.join("keys/directory.token"), "directory-read-token");
    write_key(&d.join("keys/steward.hex"), &secret_hex(t.keys.by_label("steward").unwrap()));
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(d.join("service.json")).unwrap()).unwrap();
    cfg["directory"] = json!({"enabled": true, "base_url": "http://127.0.0.1:9", "org_id": ORG, "credential_file": "keys/directory.token", "interval_s": 86_400, "signer": signer});
    std::fs::write(d.join("service.json"), serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    t
}

#[cfg(feature = "dev-signer")]
fn steward_signer(kinds: &[&str]) -> Value {
    json!({"kind": "steward_key_file", "key_file": "keys/steward.hex", "sign_kinds": kinds})
}

async fn start(t: &Tenant, clock: &Clock, dir: &Arc<FakeDirectory>, signer: Option<Arc<dyn DraftSigner>>) -> Running {
    let mut inj = Injected::new(clock.clone());
    inj.directory = Some(Fixed::client(dir.clone()));
    inj.directory_signer = signer;
    Service::start(t.config(), inj).await.unwrap()
}

/// The steward bootstraps (the default policy's registry, plus `extra` people) and makes an issue.
async fn boot(r: &Running, extra: &[&str]) {
    let actors = extra.iter().enumerate().map(|(i, pk)| (pk.to_string(), Actor::new("person", &format!("person-{i}")).with_limits(600, 3))).collect();
    boot_with(r, actors).await
}

/// The steward bootstraps with the default policy's registry plus `extra` actors, and makes an issue.
async fn boot_with(r: &Running, extra: Vec<(String, Actor)>) {
    let addr = r.addr();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let steward = keys.by_label("steward").unwrap();
        let mut m = Mcp::new(addr);
        m.submit(steward, T0, "project.created", None, "boot-project", json!({"name": "tenant-a"}));
        let mut actors = Policy::default_policy().actors;
        actors.extend(extra);
        let doc = PolicyDoc { actors, params: None };
        m.submit(steward, T0, "project.policy_set", None, "boot-policy", json!({"policy_ref": doc.policy_ref(), "actors": doc.actors, "params": doc.params}));
        m.submit(steward, T0, "node.created", Some(ISSUE), "boot-issue", json!({"kind": "issue", "title": "work", "body": "do it"}));
    })
    .await
    .unwrap();
}

/// The agent's `claim` through `/mcp`: `Ok(())` or the refusal's reason.
async fn claim(r: &Running, agent: &str) -> Result<(), String> {
    let (addr, agent) = (r.addr(), agent.to_string());
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let s = keys.by_pubkey(&agent).unwrap();
        let mut m = Mcp::new(addr);
        let d = m.ok("draft", json!({"tool": "claim", "pubkey": s.pubkey(), "args": {"node": ISSUE, "intent": "fix"}}));
        let ev = s.sign_value(&d["unsigned"]).unwrap();
        let (err, v) = m.call("claim", json!({"event": ev}));
        if err {
            return Err(v["reason"].as_str().unwrap_or("?").to_string());
        }
        // give the work back, so the next claim can take it
        m.signed("release", s, json!({"node": ISSUE, "reason": "abandoned"}));
        Ok(())
    })
    .await
    .unwrap()
}

fn readyz(r: &Running) -> (u16, Value) {
    let (status, body) = http(r.addr(), "GET", "/readyz", None);
    (status, serde_json::from_str(&body).unwrap())
}

/// `project.profile_set` events in the log: (signer, profile pubkey, lifecycle).
fn profile_events(r: &Running) -> Vec<(String, String, String)> {
    let page = r.store().events(0, &EventFilter { limit: Some(10_000), ..Default::default() }).unwrap();
    page.events
        .iter()
        .filter(|e| e.event_type() == Some("project.profile_set"))
        .map(|e| {
            let c: Value = serde_json::from_str(e.event["content"].as_str().unwrap()).unwrap();
            (e.pubkey().unwrap().to_string(), c["pubkey"].as_str().unwrap().to_string(), c["lifecycle"].as_str().unwrap().to_string())
        })
        .collect()
}

fn lifecycle(r: &Running, pk: &str) -> Option<String> {
    r.store().project_info().unwrap().unwrap().org.profiles.get(pk).map(|p| p.lifecycle.clone())
}

/// Option (a): the `hold` signer signs nothing; the drafts wait in `ops/directory.pending` and in
/// `/readyz`'s degraded detail; once the steward signs them with their own key, the next pass is
/// in step and the queue is empty. Before the project exists a pass reads nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hold_signer_queues_the_drafts_for_a_steward() {
    let t = tenant(json!({"kind": "hold"}));
    let clock = Clock::manual(T0 * 1000);
    let dir = fake();
    let r = start(&t, &clock, &dir, None).await;

    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.waiting && rep.drift() == 0, "{rep:?}");
    assert_eq!(dir.reads.load(Ordering::SeqCst), 0, "nothing is read before project.created");

    boot(&r, &[]).await;
    let head = r.store().head();
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.members, rep.drift(), rep.appended, rep.held.len()), (3, 3, 0, 3), "{rep:?}");
    assert_eq!(rep.drafts.get("profile"), Some(&3));
    assert_eq!(r.store().head(), head, "hold signs nothing");
    let pending = read_pending(r.data_dir()).unwrap();
    assert_eq!(pending.project.as_deref(), Some(PROJECT));
    assert_eq!(pending.drafts.iter().map(|p| p.draft.member_id.clone().unwrap()).collect::<Vec<_>>(), ["m-alpha", "m-b", "m-beta"]);
    assert!(pending.drafts.iter().all(|p| p.client_id.starts_with("dir-") && p.held.contains("hold") && p.draft.event_type == "project.profile_set"));
    let (status, body) = readyz(&r);
    assert_eq!(status, 200, "drift never fails readiness: {body}");
    assert_eq!((body["degraded"]["directory"]["drift"].as_u64(), body["degraded"]["directory"]["held"].as_u64()), (Some(3), Some(3)), "{body}");

    // a second pass against the same log state: the same queue, the same client ids
    let again = r.directory_pass_now().await.unwrap();
    assert_eq!(again.held.len(), 3);
    assert_eq!(read_pending(r.data_dir()).unwrap(), pending, "the queue file is not rewritten when nothing changed");

    // the steward signs the queue with their own key (option (a)), under the suggested client ids
    let drafts = pending.drafts.clone();
    let addr = r.addr();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let steward = keys.by_label("steward").unwrap();
        let mut m = Mcp::new(addr);
        for p in drafts {
            m.submit(steward, T0, &p.draft.event_type, None, &p.client_id, p.draft.content.clone());
        }
    })
    .await
    .unwrap();
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.in_step() && rep.held.is_empty(), "{rep:?}");
    assert!(read_pending(r.data_dir()).unwrap().drafts.is_empty());
    let (status, body) = readyz(&r);
    assert!(status == 200 && body.get("degraded").is_none(), "{body}");
    assert!(profile_events(&r).iter().all(|(signer, _, _)| signer == STEWARD));
    r.shutdown().await;
}

/// The test-only signer (`steward_key_file`, feature `dev-signer`, all three kinds): the
/// directory's facts reach the log within one pass. The directory pauses the sponsor and its agents
/// → the agents' `pause` and the sponsor's paused profile land, and the log refuses the agent's
/// claim at once; a resume lands too. A restart on the same data directory writes nothing.
#[cfg(feature = "dev-signer")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_steward_key_file_signer_brings_a_pause_into_the_log() {
    let t = tenant(steward_signer(&["pause", "retire", "profile"]));
    let clock = Clock::manual(T0 * 1000);
    let dir = fake();
    let r = start(&t, &clock, &dir, None).await;
    boot(&r, &[]).await;

    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.drift(), rep.appended, rep.held.len()), (3, 3, 0), "{rep:?}");
    assert!(profile_events(&r).iter().all(|(signer, _, l)| signer == STEWARD && l == "active"));
    assert_eq!(claim(&r, AGENT_A).await, Ok(()));
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.in_step() && rep.appended == 0, "in step: {rep:?}");

    // the directory pauses the sponsor, and its agents with it
    dir.set_sponsor("m-b", "paused");
    clock.set_ms((T0 + 60) * 1000);
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!(rep.drafts, [("pause".to_string(), 2), ("profile".to_string(), 1)].into_iter().collect(), "{rep:?}");
    assert_eq!(rep.appended, 3);
    assert!(rep.sponsor_active_disagree.is_empty(), "the directory's flag agrees: {rep:?}");
    assert_eq!((lifecycle(&r, AGENT_A).as_deref(), lifecycle(&r, AGENT_B).as_deref(), lifecycle(&r, PERSON).as_deref()), (Some("paused"), Some("paused"), Some("paused")));
    assert_eq!(claim(&r, AGENT_A).await, Err("actor_inactive".into()), "the log refuses the paused agent");

    // resumed in the directory: the active profiles land and the agent may claim again
    dir.set_sponsor("m-b", "active");
    clock.set_ms((T0 + 120) * 1000);
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.drafts.get("profile"), rep.appended), (Some(&3), 3), "{rep:?}");
    assert_eq!(claim(&r, AGENT_A).await, Ok(()));

    // a restart on the same data directory: in step, nothing written
    let head = r.store().head();
    r.shutdown().await;
    let r = start(&t, &clock, &dir, None).await;
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.in_step() && rep.appended == 0, "{rep:?}");
    assert_eq!(r.store().head(), head);
    assert!(r.store().check_node_state().unwrap().is_empty());
    r.shutdown().await;
}

/// The signer's default kinds are `pause` and `retire`: profiles are held, and a new sponsor is
/// always held, while the agent's pause lands. The directory's `sponsorActive`, when it disagrees
/// with the sponsor's own entry, is reported as drift.
#[cfg(feature = "dev-signer")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn by_default_only_pauses_and_retirements_are_signed_and_a_new_sponsor_never() {
    let t = tenant(json!({"kind": "steward_key_file", "key_file": "keys/steward.hex"}));
    let clock = Clock::manual(T0 * 1000);
    let dir = fake();
    dir.members.lock().unwrap().push(member("m-c", "person", PERSON_C, None, &["team-a"]));
    let r = start(&t, &clock, &dir, None).await;
    boot(&r, &[PERSON_C]).await;

    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.drafts.get("profile"), rep.appended, rep.held.len()), (Some(&4), 0, 4), "{rep:?}");

    // the directory moves agent-alpha to person-c: the pause is signed, the new sponsor held
    dir.edit("m-alpha", |m| m.sponsor_member_id = Some("m-c".into()));
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.drafts.get("pause"), rep.drafts.get("new_sponsor"), rep.appended), (Some(&1), Some(&1), 1), "{rep:?}");
    assert!(rep.held.contains(&"new_sponsor:m-alpha".to_string()), "{:?}", rep.held);
    assert_eq!(lifecycle(&r, AGENT_A).as_deref(), Some("paused"));
    assert_eq!(r.store().current_registry().unwrap().get(AGENT_A).unwrap().owner.as_deref(), Some(PERSON), "the registry owner stays until a steward decides");
    let pending = read_pending(r.data_dir()).unwrap();
    let ns = pending.drafts.iter().find(|p| p.draft.kind == sharedcontext::directory::DraftKind::NewSponsor).unwrap();
    assert!(ns.held.contains("steward's decision") && ns.draft.content["sponsor"] == json!(PERSON_C), "{ns:?}");
    assert_eq!(claim(&r, AGENT_A).await, Err("actor_inactive".into()));

    // the directory's own flag disagrees with the sponsor's entry: drift, not a draft
    dir.edit("m-beta", |m| m.sponsor_active = Some(false));
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!(rep.sponsor_active_disagree, ["m-beta"]);
    assert_eq!(rep.appended, 0);
    let (_, body) = readyz(&r);
    assert_eq!(body["degraded"]["directory"]["sponsor_active_disagree"], json!(["m-beta"]), "{body}");
    r.shutdown().await;
}

/// A directory outage: the pass reports the error, `/readyz` stays 200 with the error under
/// `degraded.directory`, nothing is written, and the next good pass clears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_outage_is_degraded_not_unready() {
    let t = tenant(json!({"kind": "hold"}));
    let clock = Clock::manual(T0 * 1000);
    let dir = fake();
    let r = start(&t, &clock, &dir, None).await;
    boot(&r, &[]).await;
    let first = r.directory_pass_now().await.unwrap();
    assert!(first.error.is_none());

    dir.down.store(true, Ordering::SeqCst);
    let head = r.store().head();
    clock.set_ms((T0 + 30) * 1000);
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.error.as_deref().unwrap_or("").contains("connection refused"), "{rep:?}");
    assert_eq!(r.store().head(), head);
    let (status, body) = readyz(&r);
    assert_eq!(status, 200, "{body}");
    assert!(body["degraded"]["directory"]["error"].as_str().unwrap().contains("unreachable"), "{body}");
    assert_eq!(body["degraded"]["directory"]["last_ok_ms"], json!(T0 * 1000), "the last good pass: {body}");
    assert_eq!(read_pending(r.data_dir()).unwrap().drafts.len(), 3, "the queue from the last good pass stays");

    dir.down.store(false, Ordering::SeqCst);
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.error.is_none());
    let (_, body) = readyz(&r);
    assert!(body["degraded"]["directory"].get("error").is_none(), "{body}");
    r.shutdown().await;
}

/// A pluggable signer that signs with a key the log does not let sign profiles.
struct WrongKey(Signer);

impl DraftSigner for WrongKey {
    fn name(&self) -> &str {
        "wrong-key"
    }
    fn pubkey(&self) -> Option<String> {
        Some(self.0.pubkey().clone())
    }
    fn sign(&self, d: &Draft, project: &str, now_s: u64, client_id: &str) -> Signed {
        Signed::Event(sharedcontext::signed::EventBuilder::new(&self.0.pubkey(), now_s, &d.event_type, project, client_id).content(d.content.clone()).sign(&self.0.secret()))
    }
}

/// The signer is pluggable, and a draft the log refuses is remembered by client id: it is
/// not sent again against the same log state, so the store's reject journal stays bounded; a
/// changed draft is a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_draft_is_not_sent_again() {
    let t = tenant(json!({"kind": "hold"}));
    let clock = Clock::manual(T0 * 1000);
    let dir = fake();
    let person = Keyring::fixture().by_pubkey(PERSON).unwrap().clone();
    let r = start(&t, &clock, &dir, Some(Arc::new(WrongKey(person)))).await;
    boot(&r, &[]).await;
    let journal = |r: &Running| r.store().rejects_tail(1_000_000).unwrap().len();
    let j0 = journal(&r);

    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.refused.len(), rep.appended), (3, 0), "{rep:?}");
    assert!(rep.refused.iter().all(|(_, why)| why.starts_with("role_not_allowed")), "{:?}", rep.refused);
    assert_eq!(journal(&r), j0 + 3);
    assert_eq!(read_state(r.data_dir()).unwrap().refused.len(), 3);

    for _ in 0..3 {
        let rep = r.directory_pass_now().await.unwrap();
        assert_eq!((rep.refused.len(), rep.still_refused.len()), (0, 3), "{rep:?}");
    }
    assert_eq!(journal(&r), j0 + 3, "not sent again");

    // the directory changes one member: that draft is new, and is refused once; the old one is
    // forgotten
    dir.edit("m-b", |m| m.teams.push("team-c".into()));
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.refused.len(), rep.still_refused.len()), (1, 2), "{rep:?}");
    assert_eq!(journal(&r), j0 + 4);
    assert_eq!(read_state(r.data_dir()).unwrap().refused.len(), 3);
    let (status, body) = readyz(&r);
    assert_eq!(status, 200);
    assert_eq!(body["degraded"]["directory"]["still_refused"], json!(2), "{body}");
    r.shutdown().await;
}

/// At start, the steward key file signer's key must hold the `steward` role in force and be
/// none of the service's other keys; the listener and the store are released after a refusal.
#[cfg(feature = "dev-signer")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_steward_signer_key_is_checked_at_start() {
    let t = tenant(steward_signer(&["pause"]));
    let dir = fake();
    let clock = Clock::manual(T0 * 1000);
    for (pk, what) in [(PERSON, "role"), (sharedcontext::work::fixture::SYSTEM, "system key")] {
        write_key(&t.dir.path().join("keys/steward.hex"), &secret_hex(t.keys.by_pubkey(pk).unwrap()));
        let mut inj = Injected::new(clock.clone());
        inj.directory = Some(Fixed::client(dir.clone()));
        let r = Service::start(t.config(), inj).await;
        assert!(matches!(&r, Err(StartError::KeyRole(m)) if m.contains(what)), "{pk}: {:?}", r.err());
    }
    write_key(&t.dir.path().join("keys/steward.hex"), &secret_hex(t.keys.by_label("steward").unwrap()));
    start(&t, &clock, &dir, None).await.shutdown().await;
}

/// A signer that signs whatever it is handed with one key, and records the kinds it was handed:
/// a stand-in for any other signer a deployment might inject.
struct SignAll {
    key: Signer,
    asked: Mutex<Vec<DraftKind>>,
}

impl DraftSigner for SignAll {
    fn name(&self) -> &str {
        "sign-all"
    }
    fn pubkey(&self) -> Option<String> {
        Some(self.key.pubkey().clone())
    }
    fn sign(&self, d: &Draft, project: &str, now_s: u64, client_id: &str) -> Signed {
        self.asked.lock().unwrap().push(d.kind);
        Signed::Event(sharedcontext::signed::EventBuilder::new(&self.key.pubkey(), now_s, &d.event_type, project, client_id).content(d.content.clone()).sign(&self.key.secret()))
    }
}

/// Whatever the signer, the loop holds a `new_sponsor` draft before any signer is asked, while the
/// agent's pause is signed and lands. The directory's `sponsorActive`, when it disagrees with the
/// sponsor's own entry, is reported as drift, never drafted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_sponsor_is_held_whatever_the_signer() {
    let t = tenant(json!({"kind": "hold"}));
    let clock = Clock::manual(T0 * 1000);
    let dir = fake();
    dir.members.lock().unwrap().push(member("m-c", "person", PERSON_C, None, &["team-a"]));
    let signer = Arc::new(SignAll { key: Keyring::fixture().by_label("steward").unwrap().clone(), asked: Mutex::new(vec![]) });
    let r = start(&t, &clock, &dir, Some(signer.clone() as Arc<dyn DraftSigner>)).await;
    boot(&r, &[PERSON_C]).await;
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.drafts.get("profile"), rep.appended), (Some(&4), 4), "{rep:?}");

    // the directory moves agent-alpha to person-c: the pause lands, the new sponsor is held
    dir.edit("m-alpha", |m| m.sponsor_member_id = Some("m-c".into()));
    signer.asked.lock().unwrap().clear();
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.drafts.get("pause"), rep.drafts.get("new_sponsor"), rep.appended), (Some(&1), Some(&1), 1), "{rep:?}");
    assert_eq!(*signer.asked.lock().unwrap(), [DraftKind::Pause], "the signer never sees the new sponsor");
    assert_eq!(rep.held, ["new_sponsor:m-alpha"]);
    assert_eq!(lifecycle(&r, AGENT_A).as_deref(), Some("paused"));
    assert_eq!(r.store().current_registry().unwrap().get(AGENT_A).unwrap().owner.as_deref(), Some(PERSON), "the registry owner stays until a steward decides");
    let pending = read_pending(r.data_dir()).unwrap();
    assert_eq!(pending.drafts.len(), 1);
    assert!(pending.drafts[0].held.contains("steward's decision") && pending.drafts[0].draft.content["sponsor"] == json!(PERSON_C), "{:?}", pending.drafts[0]);
    assert_eq!(claim(&r, AGENT_A).await, Err("actor_inactive".into()));

    // the directory's own flag disagrees with the sponsor's entry: drift, not a draft
    dir.edit("m-beta", |m| m.sponsor_active = Some(false));
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!(rep.sponsor_active_disagree, ["m-beta"]);
    assert_eq!(rep.appended, 0);
    let (status, body) = readyz(&r);
    assert_eq!(status, 200);
    assert_eq!(body["degraded"]["directory"]["sponsor_active_disagree"], json!(["m-beta"]), "{body}");
    r.shutdown().await;
}

/// A `rate_limited` refusal is transient: it is reported as failed, not remembered, and the draft
/// is sent again on the next pass, until the log is in step.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rate_limited_draft_is_sent_again_next_pass() {
    let t = tenant(json!({"kind": "hold"}));
    let clock = Clock::manual(T0 * 1000);
    let dir = fake();
    // a second steward allowed one event a minute signs the drafts
    let slow = Keyring::fixture().by_pubkey(PERSON_C).unwrap().clone();
    let r = start(&t, &clock, &dir, Some(Arc::new(SignAll { key: slow, asked: Mutex::new(vec![]) }))).await;
    boot_with(&r, vec![(PERSON_C.to_string(), Actor::new("steward", "steward-slow").with_limits(1, 3))]).await;

    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.appended, rep.failed.len(), rep.refused.len()), (1, 2, 0), "{rep:?}");
    assert!(rep.failed.iter().all(|(_, e)| e.starts_with("rejected: rate_limited")), "{:?}", rep.failed);
    assert!(read_state(r.data_dir()).unwrap().refused.is_empty(), "not remembered");

    // within the minute: still limited, still not remembered
    clock.set_ms((T0 + 10) * 1000);
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!((rep.appended, rep.failed.len(), rep.still_refused.len()), (0, 2, 0), "{rep:?}");

    // a token a minute: the rest land on the next passes
    for (i, left) in [(1u64, 1usize), (2, 0)] {
        clock.set_ms((T0 + 10 + 61 * i) * 1000);
        let rep = r.directory_pass_now().await.unwrap();
        assert_eq!((rep.appended, rep.failed.len()), (1, left), "pass {i}: {rep:?}");
    }
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.in_step(), "{rep:?}");
    assert!(profile_events(&r).iter().all(|(signer, _, _)| signer == PERSON_C));
    r.shutdown().await;
}

// ---- the member-read credential, in a loop-level run --------------------------------------------

/// The tenant with `member_read` on and `credential` in the credential file.
fn tenant_member_read(credential: &str) -> Tenant {
    let t = tenant(json!({"kind": "hold"}));
    let d = t.dir.path();
    write_key(&d.join("keys/directory.token"), credential);
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(d.join("service.json")).unwrap()).unwrap();
    cfg["directory"]["member_read"] = true.into();
    std::fs::write(d.join("service.json"), serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    t
}

/// `member_read` on (the client vouches for the credential: a directory client's own check is
/// tested with that client): the pass drafts the role map's registry changes and holds them for a
/// steward; the door's view is fresh after a good read, for `DOOR_VIEW_MAX_PASSES` passes of an
/// outage, then stale: the door keeps checking against it; a malformed role-map section in force
/// drafts nothing and is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_read_drafts_role_changes_and_keeps_a_bounded_door_view() {
    use sharedcontext::service::directory::{DoorView, DOOR_VIEW_MAX_PASSES};
    let clock = Clock::manual(T0 * 1000);
    let dir = fake();
    let t = tenant_member_read(&format!("obmr_{}", "a1".repeat(18)));
    let r = start(&t, &clock, &dir, None).await;
    assert_eq!(r.directory_door_view(), Some(DoorView::Unavailable), "no read yet: refuse");
    boot(&r, &[]).await;
    // the steward is an owner; PERSON_C is a new member: a widening, held
    dir.members.lock().unwrap().push(member("m-s", "person", STEWARD, None, &[]));
    dir.edit("m-s", |m| m.role = "owner".into());
    dir.members.lock().unwrap().push(member("m-c", "person", PERSON_C, None, &[]));
    let head = r.store().head();
    let rep = r.directory_pass_now().await.unwrap();
    let roles = rep.roles.clone().unwrap();
    assert_eq!(roles.widened, vec![(PERSON_C.to_string(), "none".to_string(), "person".to_string())], "{rep:?}");
    assert!(rep.orphans.is_empty(), "{rep:?}");
    assert_eq!(r.store().head(), head, "nothing signed");
    let pending = read_pending(r.data_dir()).unwrap();
    let reg: Vec<_> = pending.drafts.iter().filter(|p| p.draft.kind == DraftKind::RegistryWiden).collect();
    assert_eq!(reg.len(), 1);
    assert!(reg[0].held.contains("steward's signature") && reg[0].draft.event_type == "project.policy_set");
    match r.directory_door_view() {
        Some(DoorView::Fresh(v)) => {
            assert!(v.check(Some("person"), PERSON).is_ok() && v.check(Some("steward"), STEWARD).is_ok());
            assert!(v.check(Some("person"), "ab".repeat(32).as_str()).is_err(), "an orphan key");
        }
        other => panic!("{other:?}"),
    }

    // the directory down: the last good view is fresh for the bound, then stale, and still the
    // view the door checks (the door keeps the last view and drift is reported)
    dir.down.store(true, Ordering::SeqCst);
    clock.set_ms((T0 + 86_400) * 1000);
    assert!(r.directory_pass_now().await.unwrap().error.is_some());
    let fresh = match r.directory_door_view() {
        Some(DoorView::Fresh(v)) => v,
        other => panic!("within the bound: {other:?}"),
    };
    clock.set_ms((T0 + DOOR_VIEW_MAX_PASSES * 86_400 + 1) * 1000);
    assert!(r.directory_pass_now().await.unwrap().error.is_some());
    assert_eq!(r.directory_door_view(), Some(DoorView::Stale(fresh)), "past the bound: the last view, stale");
    dir.down.store(false, Ordering::SeqCst);

    // a malformed section signed while the log's rules are off: no role draft, reported
    let addr = r.addr();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let steward = keys.by_label("steward").unwrap();
        let mut m = Mcp::new(addr);
        let doc = PolicyDoc { actors: Policy::default_policy().actors, params: Some(json!({"directory_roles": {"unmapped": "none", "typo": 1}})) };
        m.submit(steward, T0, "project.policy_set", None, "bad-map", json!({"policy_ref": doc.policy_ref(), "actors": doc.actors, "params": doc.params}));
    })
    .await
    .unwrap();
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.roles.as_ref().unwrap().section_invalid.is_some(), "{rep:?}");
    assert!(!rep.in_step() && read_pending(r.data_dir()).unwrap().drafts.iter().all(|p| !matches!(p.draft.kind, DraftKind::RegistryWiden | DraftKind::RegistryNarrow)));
    assert!(matches!(r.directory_door_view(), Some(DoorView::Fresh(_))), "a good read again");
    r.shutdown().await;
}

/// With `member_read` off (the default) the door's view is off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_member_read_the_door_view_is_off() {
    let t = tenant(json!({"kind": "hold"}));
    let clock = Clock::manual(T0 * 1000);
    let dir = fake();
    let r = start(&t, &clock, &dir, None).await;
    boot(&r, &[]).await;
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.roles.is_none() && rep.orphans.is_empty());
    assert_eq!(r.directory_door_view(), Some(sharedcontext::service::directory::DoorView::Off));
    r.shutdown().await;
}

// ---- the door's check at /mcp and the window list -----------------------------------------------

/// A surface's service credential: until a person's exchanged token exists, a surface carries a
/// person's write under its own credential, whose `keys` name that person.
const SURFACE_CRED: &str = "svc-surface-credential-3b9e";

fn sha256_digest(cred: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{}", hex::encode(Sha256::digest(cred.as_bytes())))
}

/// `member_read` on with `edit` applied to the config (the door, the window list, auth).
fn tenant_door(edit: impl FnOnce(&mut Value)) -> Tenant {
    let t = tenant_member_read(&format!("obmr_{}", "a1".repeat(18)));
    let p = t.dir.path().join("service.json");
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    edit(&mut cfg);
    std::fs::write(&p, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    t
}

/// The surface's credential may carry the person's, the steward's and agent-alpha's writes.
fn surface_auth() -> Value {
    json!({"services": {"surface": {"digest": sha256_digest(SURFACE_CRED), "keys": [PERSON, PERSON_C, STEWARD, AGENT_A], "tools": ["submit", "note", "stats"]}}})
}

/// The directory of `fake()` with the steward as an owner (m-s), so the steward is no orphan.
fn fake_with_steward() -> Arc<FakeDirectory> {
    let dir = fake();
    dir.members.lock().unwrap().push(member("m-s", "person", STEWARD, None, &[]));
    dir.edit("m-s", |m| m.role = "owner".into());
    dir
}

/// A `note.added` on the issue signed by `pk`, posted through the surface's credential: the
/// HTTP status and the refusal's reason (none when taken).
async fn surface_note(r: &Running, pk: &str, cid: &str) -> (u16, Option<String>) {
    surface_submit(r, pk, "note.added", Some(ISSUE), cid, json!({"layer": "working", "text": cid})).await
}

/// An event signed by `pk`, submitted through the surface's credential: the HTTP status and the
/// refusal's reason (none when taken; a log refusal fails the test).
async fn surface_submit(r: &Running, pk: &str, x: &str, node: Option<&str>, cid: &str, content: Value) -> (u16, Option<String>) {
    let (addr, pk, x, node, cid) = (r.addr(), pk.to_string(), x.to_string(), node.map(String::from), cid.to_string());
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let s = keys.by_pubkey(&pk).unwrap();
        let mut b = sharedcontext::signed::EventBuilder::new(&s.pubkey(), T0, &x, PROJECT, &cid).content(content);
        if let Some(n) = &node {
            b = b.node(n);
        }
        let ev = b.sign(&s.secret());
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "submit", "arguments": {"event": ev}}});
        let auth = format!("Bearer {SURFACE_CRED}");
        let (st, _, text) = http_with(addr, "POST", "/mcp", Some(&body), &[("Authorization", auth.as_str())]);
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if st == 200 {
            assert!(v["result"]["isError"].as_bool() != Some(true), "the log refused it: {v}");
        }
        (st, v["reason"].as_str().map(String::from))
    })
    .await
    .unwrap()
}

/// The reject journal's size (`stats`), read over loopback.
async fn rejects(r: &Running) -> u64 {
    let addr = r.addr();
    tokio::task::spawn_blocking(move || Mcp::new(addr).ok("stats", json!({}))["rejects"].as_u64().unwrap()).await.unwrap()
}

/// Sign every held profile draft with the steward's key, under its client id.
async fn steward_signs_profiles(r: &Running) {
    let drafts: Vec<_> = read_pending(r.data_dir()).unwrap().drafts.into_iter().filter(|p| p.draft.event_type == "project.profile_set").collect();
    let addr = r.addr();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let steward = keys.by_label("steward").unwrap();
        let mut m = Mcp::new(addr);
        for p in drafts {
            m.submit(steward, T0, &p.draft.event_type, None, &p.client_id, p.draft.content.clone());
        }
    })
    .await
    .unwrap();
}

const OK: (u16, Option<String>) = (200, None);
fn refused() -> (u16, Option<String>) {
    (403, Some("signer_not_caller".to_string()))
}

/// The door at `/mcp` (`directory.door`): a write signed by a `person` or `steward` key is taken
/// only while the loop's latest pass lists the key, unrevoked, for an `active` member, whatever
/// bearer carries it (here a surface's service credential, the interim path until a person's
/// exchanged token exists). Before the first pass it is refused; one pass after the directory
/// pauses, revokes or drops the person it is refused `403 signer_not_caller` before the log sees it
/// (no reject row); a resume lets it through again. Agents are not this check's. With the directory
/// down past the fresh bound, the door keeps the last view.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_door_stops_a_paused_revoked_or_removed_person_within_one_pass() {
    use sharedcontext::service::directory::{DoorView, DOOR_VIEW_MAX_PASSES};
    let t = tenant_door(|c| {
        c["directory"]["door"] = true.into();
        c["auth"] = surface_auth();
    });
    let clock = Clock::manual(T0 * 1000);
    let dir = fake_with_steward();
    let r = start(&t, &clock, &dir, None).await;
    boot(&r, &[PERSON_C]).await; // PERSON_C: a person a steward registered by hand

    // no pass yet: no view, every person or steward write is refused; an agent's goes on
    assert_eq!(surface_note(&r, PERSON, "before-any-pass").await, refused());
    assert_eq!(surface_note(&r, AGENT_A, "agent-before-any-pass").await, OK);
    let before = rejects(&r).await;

    r.directory_pass_now().await.unwrap();
    assert_eq!(surface_note(&r, PERSON, "active").await, OK);
    assert_eq!(surface_note(&r, STEWARD, "steward-active").await, OK);
    assert_eq!(surface_note(&r, PERSON_C, "orphan").await, refused(), "a registered person key the directory lists for no member");

    // the directory pauses the person: taken until the next pass, refused after it
    dir.edit("m-b", |m| m.lifecycle = "paused".into());
    assert_eq!(surface_note(&r, PERSON, "paused-before-the-pass").await, OK, "the bound is one pass");
    r.directory_pass_now().await.unwrap();
    assert_eq!(surface_note(&r, PERSON, "paused").await, refused());
    assert_eq!(surface_note(&r, AGENT_A, "agent-of-a-paused-sponsor").await, OK, "agents are their key holder's and the log's");
    // and the directory resumes them: through again at the next pass
    dir.edit("m-b", |m| m.lifecycle = "active".into());
    r.directory_pass_now().await.unwrap();
    assert_eq!(surface_note(&r, PERSON, "resumed").await, OK);
    // a revoked key, the member still active
    dir.edit("m-b", |m| m.keys[0].revoked_at = Some("2026-11-17T09:00:00Z".into()));
    r.directory_pass_now().await.unwrap();
    assert_eq!(surface_note(&r, PERSON, "revoked").await, refused());
    // removed: gone from the listing
    dir.members.lock().unwrap().retain(|m| m.member_id != "m-b");
    r.directory_pass_now().await.unwrap();
    assert_eq!(surface_note(&r, PERSON, "removed").await, refused());
    assert_eq!(rejects(&r).await, before, "nothing the door refused reached the log");

    // the directory down past the fresh bound: the door keeps the last view
    dir.down.store(true, Ordering::SeqCst);
    clock.set_ms((T0 + DOOR_VIEW_MAX_PASSES * 86_400 + 1) * 1000);
    assert!(r.directory_pass_now().await.unwrap().error.is_some());
    assert!(matches!(r.directory_door_view(), Some(DoorView::Stale(_))), "{:?}", r.directory_door_view());
    assert_eq!(surface_note(&r, PERSON, "removed-stale").await, refused());
    assert_eq!(surface_note(&r, STEWARD, "steward-stale").await, OK);
    let (_, body) = readyz(&r);
    assert!(body["degraded"]["directory"]["error"].is_string(), "the outage is reported: {body}");
    r.shutdown().await;
}

/// With `member_read` on and `directory.door` off (the default, and production's config today)
/// the door binds the caller's keys only, as before: a paused person's write is still taken, and
/// the window list is off too (no `windows`, nothing new in `ops/directory.state`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_switches_member_read_changes_nothing_at_the_door() {
    let t = tenant_door(|c| c["auth"] = surface_auth());
    let clock = Clock::manual(T0 * 1000);
    let dir = fake_with_steward();
    let r = start(&t, &clock, &dir, None).await;
    boot(&r, &[]).await;
    assert_eq!(surface_note(&r, PERSON, "no-pass").await, OK);
    dir.edit("m-b", |m| m.lifecycle = "paused".into());
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!(surface_note(&r, PERSON, "paused-door-off").await, OK);
    assert!(rep.windows.is_empty() && read_state(r.data_dir()).unwrap().active.is_empty());
    let pending = read_pending(r.data_dir()).unwrap();
    assert!(pending.windows.is_empty() && pending.drafts.iter().all(|p| p.window.is_none()));
    let text = std::fs::read_to_string(r.data_dir().join("ops").join(sharedcontext::service::directory::PENDING)).unwrap();
    assert!(!text.contains("\"window"), "the queue file's shape is unchanged: {text}");
    r.shutdown().await;
}

/// The window list (`directory.window_list`): what a paused person signed between the last pass
/// that saw them active and the log's stop is listed in the report and next to their draft, with
/// the quorum their approval entered. The list grows until a steward signs the stop; then it is
/// closed at the stop's seq (later events are not in it) and kept on its own in the queue file. The
/// last pass that saw each key active is kept in `ops/directory.state`, so a restart lists the same
/// window. A resume ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_window_list_names_what_a_paused_person_signed_until_the_stop() {
    let t = tenant_door(|c| c["directory"]["window_list"] = true.into());
    let clock = Clock::manual(T0 * 1000);
    let dir = fake_with_steward();
    let r = start(&t, &clock, &dir, None).await;
    boot(&r, &[]).await;
    let person = |r: &Running, x: &'static str, cid: &'static str, content: Value| {
        let addr = r.addr();
        tokio::task::spawn_blocking(move || {
            let keys = Keyring::fixture();
            let mut m = Mcp::new(addr);
            m.submit(keys.by_pubkey(PERSON).unwrap(), T0, x, Some(ISSUE), cid, content)["seq"].as_u64().unwrap()
        })
    };
    // the profiles land; the issue waits on a decision (quorum 2 of person · steward)
    r.directory_pass_now().await.unwrap();
    steward_signs_profiles(&r).await;
    let addr = r.addr();
    tokio::task::spawn_blocking(move || {
        let keys = Keyring::fixture();
        let steward = keys.by_label("steward").unwrap();
        let mut m = Mcp::new(addr);
        m.submit(steward, T0, "state.transitioned", Some(ISSUE), "to-gate", json!({"from": "ready", "to": "blocked", "reason": "decide", "by_rule": "T05", "gate": {"kind": "decision", "ref": "decision:ship"}}));
    })
    .await
    .unwrap();
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.windows.is_empty(), "everyone active: {rep:?}");
    let mark = read_state(r.data_dir()).unwrap().active.get(PERSON).copied().unwrap();
    assert_eq!(mark.head, r.store().head(), "the head before the pass read the directory");

    // the directory pauses the person; before any steward acts they sign a note and an approval
    dir.edit("m-b", |m| m.lifecycle = "paused".into());
    let n1 = person(&r, "note.added", "w-note", json!({"layer": "working", "text": "in the window"})).await.unwrap();
    let a1 = person(&r, "gate.approved", "w-approve", json!({"ref": "decision:ship", "reason": "ok"})).await.unwrap();
    let rep = r.directory_pass_now().await.unwrap();
    assert_eq!(rep.windows.len(), 1, "{rep:?}");
    let w = &rep.windows[0];
    assert_eq!((w.pubkey.as_str(), w.role.as_str(), w.member_id.as_deref(), w.why.as_str(), w.stop_seq), (PERSON, "person", Some("m-b"), "paused", None));
    assert_eq!(w.start, sharedcontext::directory::WindowStart::Pass { at_ms: mark.at_ms, head: mark.head });
    assert_eq!(w.events.iter().map(|e| (e.seq, e.event_type.as_str())).collect::<Vec<_>>(), vec![(n1, "note.added"), (a1, "gate.approved")]);
    let quorum = sharedcontext::directory::Quorum { node: ISSUE.into(), ref_: "decision:ship".into() };
    assert_eq!((w.events[1].quorum.as_ref(), w.quorums.clone()), (Some(&quorum), vec![quorum.clone()]), "the approval still counts: its quorum is named");
    let pending = read_pending(r.data_dir()).unwrap();
    let held = pending.drafts.iter().find(|p| p.draft.pubkey == PERSON).expect("the pause draft");
    assert_eq!((held.draft.content["lifecycle"].as_str(), held.window.as_ref()), (Some("paused"), Some(w)), "the window next to its draft");
    assert!(pending.windows.is_empty());
    let (_, body) = readyz(&r);
    assert_eq!((body["degraded"]["directory"]["windows"].as_u64(), body["degraded"]["directory"]["window_events"].as_u64()), (Some(1), Some(2)), "{body}");

    // it grows until the stop; the steward signs the pause, after which the person's note is not
    // in the window (a paused person may still add notes; the stop bounds the list)
    let n2 = person(&r, "note.added", "w-note-2", json!({"layer": "working", "text": "still in it"})).await.unwrap();
    assert_eq!(r.directory_pass_now().await.unwrap().windows[0].total, 3);
    steward_signs_profiles(&r).await;
    let stop = r.store().project_info().unwrap().unwrap().org.profiles.get(PERSON).map(|p| (p.lifecycle.clone(), p.seq)).unwrap();
    assert_eq!(stop.0, "paused");
    let stop = stop.1;
    let after = person(&r, "note.added", "w-after-stop", json!({"layer": "working", "text": "after the stop"})).await.unwrap();
    assert!(after > stop);
    let rep = r.directory_pass_now().await.unwrap();
    let w = rep.windows[0].clone();
    assert_eq!((w.stop_seq, w.events.iter().map(|e| e.seq).collect::<Vec<_>>()), (Some(stop), vec![n1, a1, n2]));
    let pending = read_pending(r.data_dir()).unwrap();
    assert!(pending.drafts.iter().all(|p| p.draft.pubkey != PERSON), "the stop landed: no draft");
    assert_eq!(pending.windows, vec![w.clone()], "kept on its own for review");

    // a restart lists the same window: the start was kept in ops/directory.state
    r.shutdown().await;
    let r = start(&t, &clock, &dir, None).await;
    assert_eq!(r.directory_pass_now().await.unwrap().windows, vec![w]);
    // the directory resumes the person: the window ends
    dir.edit("m-b", |m| m.lifecycle = "active".into());
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.windows.is_empty() && read_pending(r.data_dir()).unwrap().windows.is_empty(), "{rep:?}");
    r.shutdown().await;
}

/// With `directory.door` on from an empty store, the steward's `project.created` is a write the
/// door checks (the steward key is `steward` in the configured registry from seq 1), so a pass
/// before `project.created` reads the members for the door's view alone (no reconcile, no drafts).
/// Before that first pass the steward's write is refused; after it, taken; a new tenant copied from
/// a door-on config waits one pass. A failed read then shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_door_on_a_new_tenant_takes_project_created_after_one_pass() {
    let t = tenant_door(|c| {
        c["directory"]["door"] = true.into();
        c["auth"] = surface_auth();
    });
    let clock = Clock::manual(T0 * 1000);
    let dir = fake_with_steward();
    let r = start(&t, &clock, &dir, None).await;
    let created = || json!({"name": "tenant-a"});
    assert_eq!(surface_submit(&r, STEWARD, "project.created", None, "boot-project", created()).await, refused(), "no view yet");
    assert!(r.store().project_info().unwrap().is_none());

    // the directory down: the waiting pass reports the failed read, and the door still refuses
    dir.down.store(true, Ordering::SeqCst);
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.waiting && rep.error.is_some(), "{rep:?}");
    let (_, body) = readyz(&r);
    assert!(body["degraded"]["directory"]["error"].is_string(), "{body}");
    assert_eq!(surface_submit(&r, STEWARD, "project.created", None, "boot-project", created()).await, refused());
    dir.down.store(false, Ordering::SeqCst);

    let head = r.store().head();
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.waiting && rep.error.is_none() && rep.members == 4 && rep.drafts.is_empty() && rep.held.is_empty(), "the view only: {rep:?}");
    assert_eq!(r.store().head(), head, "nothing drafted or appended");
    assert!(read_pending(r.data_dir()).unwrap().drafts.is_empty());
    assert!(matches!(r.directory_door_view(), Some(sharedcontext::service::directory::DoorView::Fresh(_))));
    assert_eq!(surface_submit(&r, STEWARD, "project.created", None, "boot-project", created()).await, OK, "taken after one pass");
    assert!(r.store().project_info().unwrap().is_some());
    r.shutdown().await;
}

// ---- the core's generic client: `kind` `http` ------------------------------------------------------

/// With no composed client, a section with `kind` `http` (and its token as `token_file`) is read by
/// the core's generic client of `sharedcontext-directory/1`: the reference binary's composition
/// runs the loop against a directory that serves the contract; a page that fails is an outage
/// (degraded), never a short listing that would retire members.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_core_reads_a_contract_directory_with_no_composed_client() {
    use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let members = fake().members.lock().unwrap().clone();
    let members_path = "/sharedcontext-directory/v1/orgs/org-a/members";
    let bearer = "Bearer directory-read-token";
    Mock::given(method("GET")).and(path(members_path)).and(query_param_is_missing("cursor")).and(header("authorization", bearer)).respond_with(ResponseTemplate::new(200).set_body_json(json!({"members": members[..2], "next_cursor": "p2"}))).mount(&server).await;
    Mock::given(method("GET")).and(path(members_path)).and(query_param("cursor", "p2")).and(header("authorization", bearer)).respond_with(ResponseTemplate::new(200).set_body_json(json!({"members": members[2..], "next_cursor": null}))).mount(&server).await;

    let t = tenant(json!({"kind": "hold"}));
    let d = t.dir.path();
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(d.join("service.json")).unwrap()).unwrap();
    let dir = cfg["directory"].as_object_mut().unwrap();
    dir.remove("credential_file");
    dir.insert("token_file".into(), "keys/directory.token".into());
    dir.insert("kind".into(), "http".into());
    dir.insert("base_url".into(), format!("{}/sharedcontext-directory/v1", server.uri()).into());
    dir.insert("page_size".into(), 2.into());
    std::fs::write(d.join("service.json"), serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let clock = Clock::manual(T0 * 1000);
    let r = Service::start(t.config(), Injected::new(clock.clone())).await.unwrap();
    boot(&r, &[]).await;
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.error.is_none(), "{rep:?}");
    assert_eq!((rep.members, rep.drift(), rep.held.len()), (3, 3, 3), "both pages read: {rep:?}");

    // page 2 fails: the pass is an outage, and nothing is drafted from page 1 alone
    server.reset().await;
    Mock::given(method("GET")).and(path(members_path)).and(query_param_is_missing("cursor")).respond_with(ResponseTemplate::new(200).set_body_json(json!({"members": members[..2], "next_cursor": "p2"}))).mount(&server).await;
    Mock::given(method("GET")).and(path(members_path)).and(query_param("cursor", "p2")).respond_with(ResponseTemplate::new(503)).mount(&server).await;
    let head = r.store().head();
    clock.set_ms((T0 + 30) * 1000);
    let rep = r.directory_pass_now().await.unwrap();
    assert!(rep.error.as_deref().unwrap_or("").contains("503"), "{rep:?}");
    assert_eq!(rep.drift(), 0, "no drafts from a partial read: {rep:?}");
    assert_eq!(r.store().head(), head);
    assert_eq!(read_pending(r.data_dir()).unwrap().drafts.len(), 3, "the queue from the last good pass stays");
    r.shutdown().await;
}

/// Without `kind` and with no composed client, an enabled section is still refused at the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_kind_http_the_core_alone_refuses_an_enabled_directory() {
    let t = tenant(json!({"kind": "hold"}));
    let err = Service::start(t.config(), Injected::new(Clock::manual(T0 * 1000))).await.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(err.contains("no directory client"), "{err}");
}

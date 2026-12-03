//! One GitHub adapter instance and key per repository. Two instances, each with a key the registry
//! scopes to its repository, sit behind one webhook intake (`Instances<WebhookHandler>`) for a
//! project that lists three repositories. A merged pull request on each instance's repository is
//! relayed into the right change node (both pull requests carry the same number), signed by that
//! instance's key, stamped with its `repo`, and accepted by the log. A delivery from a listed
//! repository no instance holds, and one from a repository the project does not list, are dropped
//! and counted. An instance never maps another repository's delivery, and the log refuses a write
//! by one instance's key on another repository's node (`repo_out_of_scope`).

mod common;

use common::{content, fixture_json, SECRET};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use sharedcontext::github::events::{change_event_type, EventAuthor};
use sharedcontext::github::inbound::{sign_body, InboundOutcome};
use sharedcontext::github::{project_repos, Delivery, Instances, SnapshotResolver, Unrouted, WebhookHandler};
use sharedcontext::work::fixture::{Scenario, ADAPTER, PERSON, PROJECT, STEWARD, STRANGER};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::Repo;
use sharedcontext::work::{Actor, Event, RejectReason};

const SERVICE: &str = "github.com/example/service";
const WEB: &str = "github.com/example/web";
const DOCS: &str = "github.com/example/docs";

fn repo(name: &str) -> Repo {
    Repo { host: "github.com".into(), owner: "example".into(), name: name.into() }
}

/// The default policy with the fixture's GitHub adapter key scoped to `service` and a second
/// adapter key (the keyring's stranger) scoped to `web`: one key per repository.
fn policy() -> Policy {
    let mut p = Policy::default_policy();
    p.actors.get_mut(ADAPTER).unwrap().repo = Some(SERVICE.into());
    p.actors.insert(STRANGER.into(), Actor::new("adapter", "github-web").scoped_to(WEB));
    p
}

struct World {
    t: Scenario,
    clock: Arc<AtomicU64>,
    change_service: String,
    change_web: String,
    intake: Instances<WebhookHandler>,
}

fn author(t: &Scenario, clock: &Arc<AtomicU64>, pubkey: &str, r: Repo) -> EventAuthor {
    let signer = t.keys.by_pubkey(pubkey).unwrap().clone();
    let clock = clock.clone();
    EventAuthor {
        pubkey: pubkey.into(),
        project_id: PROJECT.into(),
        signer: Arc::new(move |e: &Event| Ok(signer.sign(e.unsigned()).sig)),
        clock: Arc::new(move || clock.load(Ordering::SeqCst)),
        repo: Some(r),
    }
}

fn world() -> World {
    let mut t = Scenario::new(policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p", "repos": [repo("service"), repo("web"), repo("docs")]}));
    t.ok(e);
    let pr = |name: &str| json!({"host": "github.com", "owner": "example", "repo": name, "number": 41});
    let change_service = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&change_service), json!({"kind": "change", "title": "service change", "pr": pr("service")}));
    t.ok(e);
    let change_web = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&change_web), json!({"kind": "change", "title": "web change", "pr": pr("web")}));
    t.ok(e);
    assert_eq!(t.log.node(&change_service).unwrap().repo.as_ref().map(Repo::key).as_deref(), Some(SERVICE));
    assert_eq!(t.log.node(&change_web).unwrap().repo.as_ref().map(Repo::key).as_deref(), Some(WEB));

    let mut resolver = SnapshotResolver::default();
    resolver.add_pr("example", "service", 41, &change_service);
    resolver.add_pr("example", "web", 41, &change_web);
    let resolver = Arc::new(resolver);
    let clock = Arc::new(AtomicU64::new(t.now));
    let header = serde_json::to_value(t.log.state.project.as_ref().unwrap()).unwrap();
    let mut intake = Instances::new(project_repos(&header));
    assert_eq!(intake.listed(), [SERVICE, WEB, DOCS]);
    // one app installation serves every repository, so one webhook secret; one key per repository
    intake.insert(SERVICE, WebhookHandler::new(SECRET, author(&t, &clock, ADAPTER, repo("service")), resolver.clone())).unwrap();
    intake.insert(WEB, WebhookHandler::new(SECRET, author(&t, &clock, STRANGER, repo("web")), resolver)).unwrap();
    World { t, clock, change_service, change_web, intake }
}

/// The recorded merged-PR delivery, moved to `full_name` (owner/name).
fn merged_delivery(full_name: &str) -> Vec<u8> {
    let mut v: Value = fixture_json("webhooks/pull_request.closed_merged.json");
    let (owner, name) = full_name.split_once('/').unwrap();
    v["repository"]["full_name"] = json!(full_name);
    v["repository"]["name"] = json!(name);
    v["repository"]["owner"]["login"] = json!(owner);
    v["pull_request"]["html_url"] = json!(format!("https://github.com/{full_name}/pull/41"));
    serde_json::to_vec(&v).unwrap()
}

fn deliver(w: &World, id: &str, body: &[u8]) -> InboundOutcome {
    w.clock.store(w.t.now, Ordering::SeqCst);
    let sig = sign_body(SECRET, body);
    w.intake.handle("github.com", &Delivery { event: "pull_request", delivery_id: id, signature: Some(&sig), body }).unwrap()
}

fn append(w: &mut World, e: &Event) -> Result<(), RejectReason> {
    let now = w.t.now;
    let r = w.t.log.append_event(e, now).map(|_| ()).map_err(|r| r.reason);
    w.t.tick(1);
    r
}

#[test]
fn two_instances_relay_a_merged_pull_request_each_into_the_right_change_node() {
    let mut w = world();
    let (cs, cw) = (w.change_service.clone(), w.change_web.clone());

    // example/service#41 merged: the service instance, its key, the service change
    let out = deliver(&w, "d-service", &merged_delivery("example/service"));
    assert_eq!(out.ignored, None);
    assert_eq!(out.events.len(), 1);
    let e = out.events[0].clone();
    assert_eq!((e.event_type(), e.node_id(), e.pubkey.as_str()), (Some(change_event_type()), Some(cs.as_str()), ADAPTER));
    assert_eq!(content(&e)["repo"], json!({"host": "github.com", "owner": "example", "name": "service"}));
    assert_eq!(content(&e)["event"], "merged");
    append(&mut w, &e).expect("the service key relays on the service change");
    assert!(w.t.log.node(&cs).unwrap().has_merged());
    assert!(!w.t.log.node(&cw).unwrap().has_merged(), "the same PR number on web is another change");

    // example/web#41 merged: the web instance, its own key, the web change
    let out = deliver(&w, "d-web", &merged_delivery("example/web"));
    assert_eq!(out.events.len(), 1);
    let e = out.events[0].clone();
    assert_eq!((e.node_id(), e.pubkey.as_str()), (Some(cw.as_str()), STRANGER));
    assert_eq!(content(&e)["repo"]["name"], "web");
    append(&mut w, &e).expect("the web key relays on the web change");
    assert!(w.t.log.node(&cw).unwrap().has_merged());
    assert_eq!(w.intake.dropped(), (0, 0), "nothing dropped so far");
}

#[test]
fn a_delivery_from_a_repository_no_instance_holds_is_dropped_and_counted() {
    let w = world();
    // listed by the project, but no instance holds it
    let out = deliver(&w, "d-docs", &merged_delivery("example/docs"));
    assert!(out.events.is_empty() && out.rereads.is_empty());
    assert_eq!(out.ignored.as_deref(), Some(format!("dropped: {}", Unrouted::NoInstance(DOCS.into())).as_str()));
    assert_eq!(w.intake.dropped(), (0, 1));
    // not listed by the project at all (a repository the installation also reaches)
    let out = deliver(&w, "d-other", &merged_delivery("someone/fork"));
    assert!(out.events.is_empty());
    assert!(out.ignored.as_deref().unwrap().starts_with("dropped: repository github.com/someone/fork is not listed"), "{:?}", out.ignored);
    assert_eq!(w.intake.dropped(), (1, 1));
    // every drop counts, a repeat too; a routed delivery does not
    deliver(&w, "d-other-2", &merged_delivery("someone/fork"));
    deliver(&w, "d-service", &merged_delivery("example/service"));
    assert_eq!(w.intake.dropped(), (2, 1));
}

#[test]
fn an_instance_never_maps_or_writes_another_repositorys_node() {
    let mut w = world();
    let cw = w.change_web.clone();
    let service = w.intake.route(SERVICE).unwrap();

    // handed a web delivery directly, the service instance maps nothing
    let body = merged_delivery("example/web");
    let sig = sign_body(SECRET, &body);
    let out = service.handle(&Delivery { event: "pull_request", delivery_id: "d-x", signature: Some(&sig), body: &body }).unwrap();
    assert!(out.events.is_empty());
    assert_eq!(out.ignored.as_deref(), Some(format!("delivery for repository {WEB}; this instance holds {SERVICE}").as_str()));
    let author = service.author.clone();

    // and what its key signs on the web change is refused by the log
    let signal = sharedcontext::github::events::PrSignal {
        owner: "example".into(),
        repo: "web".into(),
        number: 41,
        event: "merged".into(),
        head_sha: None,
        merge_sha: None,
        at: None,
        ref_: "d-x".into(),
        external_status: None,
        source: None,
    };
    w.clock.store(w.t.now, Ordering::SeqCst);
    let forged = author.change_event(&cw, &signal).unwrap();
    assert_eq!(append(&mut w, &forged), Err(RejectReason::RepoOutOfScope));
    w.clock.store(w.t.now, Ordering::SeqCst);
    let forged = author.ref_set(&cw, "example/web#41", "https://github.com/example/web/pull/41", &[]).unwrap();
    assert_eq!(append(&mut w, &forged), Err(RejectReason::RepoOutOfScope));
    assert!(!w.t.log.node(&cw).unwrap().has_merged());
}

//! The projection loop against GitHub (GitHub sync is in the core), plus a stub tracker plug-in
//! that drives the loop's own machinery for every other tracker: checkpoints, retry with backoff,
//! parking, the reject journal's bound, unparking and health. The committed fixture is replayed
//! into the tenant's store, the steward registers one `adapter` key per lane (each tracker signs
//! with its own key, of role `adapter`), and the service starts with GitHub at a wiremock server
//! on loopback (a stateful fake of the REST calls the adapter makes). The same scenarios against
//! other trackers run where those trackers' plug-ins are built.
//!
//! - One pass projects every human-level fixture node (epic, issue, change) to GitHub: one remote
//!   item per node, `ref.set` appended, signed by the adapter's key.
//! - A second pass, a reconcile, a restart and a restart with the checkpoint deleted create
//!   nothing (marker-first create).
//! - Agent-level nodes and goals are not projected.
//! - An adapter's event touching a field it does not own is rejected (`field_not_owned`).

mod common;

use common::{secret_hex, write_key};
use serde_json::{json, Value};
use sharedcontext::signed::{EventBuilder, Signer};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sharedcontext::work::fixture::{Keyring, ADAPTER, PERSON, PROJECT, STEWARD};
use sharedcontext::work::log::read_jsonl;
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::{unknown_content_fields, PolicyDoc, KNOWN_TYPES};
use sharedcontext::work::verify::RejectReason;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use sharedcontext::service::projection::{append_events, checkpoint_name, PassReport, HUMAN_KINDS};
use sharedcontext::service::config::{ConfigError, TrackerSection};
use sharedcontext::service::trackers::{LaneContext, TrackerClient, TrackerLane, TrackerPlugin, Trackers};
use sharedcontext::service::{Clock, Injected, Running, Service};
use sharedcontext::store::{EventFilter, FjallStore, PortError, StoreConfig, SharedContext};

#[path = "../common/test_rsa.rs"]
mod test_rsa;

const OWNER: &str = "example";
const REPO: &str = "service";
fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// What the committed fixture says the projection should do, so the expected counts follow the
/// fixture instead of being written down (a fixture that gains nodes changes them).
struct Census {
    /// the human-level nodes (epic, issue, change)
    human: BTreeSet<String>,
    /// agent-level nodes and goals
    other: BTreeSet<String>,
    /// human-level change nodes (one sticky PR comment each on GitHub)
    changes: BTreeSet<String>,
    /// human-level nodes the fixture already links on GitHub
    known: BTreeMap<&'static str, BTreeSet<String>>,
    /// the GitHub issue numbers the fixture's refs name (seeded on the fake)
    gh_numbers: Vec<u64>,
    /// cancelled human-level nodes
    cancelled: BTreeSet<String>,
}

impl Census {
    fn load() -> Census {
        let snap: Value = serde_json::from_str(&std::fs::read_to_string(fixtures_dir().join("expected-state.json")).unwrap()).unwrap();
        let mut c = Census { human: BTreeSet::new(), other: BTreeSet::new(), changes: BTreeSet::new(), known: BTreeMap::new(), gh_numbers: vec![], cancelled: BTreeSet::new() };
        for (id, v) in snap["nodes"].as_object().unwrap() {
            let kind = v["kind"].as_str().unwrap();
            if !HUMAN_KINDS.contains(&kind) {
                c.other.insert(id.clone());
                continue;
            }
            c.human.insert(id.clone());
            if kind == "change" {
                assert_eq!((v["pr"]["owner"].as_str(), v["pr"]["repo"].as_str()), (Some(OWNER), Some(REPO)), "{id}: a change's PR is in the projected repo");
                c.changes.insert(id.clone());
            }
            if v["state"] == "cancelled" {
                c.cancelled.insert(id.clone());
            }
            if let Some(ext) = v["refs"]["github"]["external_id"].as_str() {
                c.known.entry("github").or_default().insert(id.clone());
                c.gh_numbers.push(ext.rsplit('#').next().unwrap().parse().unwrap());
            }
        }
        c
    }
    fn known(&self, sys: &str) -> usize {
        self.known.get(sys).map(|s| s.len()).unwrap_or(0)
    }
    /// GitHub issues created: every epic and issue without a fixture ref
    fn gh_new_issues(&self) -> usize {
        self.human.iter().filter(|id| !self.changes.contains(*id) && !self.known.get("github").is_some_and(|k| k.contains(*id))).count()
    }
}

/// The stub tracker's key (its lane is `jira`: a tracker section the config names)
fn stub_key() -> Signer {
    Signer::from_seed("sharedcontext-service test stub tracker adapter")
}
/// A second GitHub instance's key (one key per repository)
fn gh_web_key() -> Signer {
    Signer::from_seed("sharedcontext-service test github web adapter")
}

// ---- the store: the fixture replayed, then the adapters registered ---------------------------

fn store_config(dir: &Path, clock: Arc<AtomicU64>, keys: &Keyring, unknown: (bool, bool)) -> StoreConfig {
    let mut cfg = StoreConfig::new(dir, Policy::default_policy()).system_signer(keys.system());
    cfg.accept_unknown_types = unknown.0;
    cfg.accept_unknown_fields = unknown.1;
    cfg.clock = Some(Arc::new(move || clock.load(Ordering::SeqCst) * 1000));
    cfg
}

/// Replay the committed fixture into `<data_dir>/store` and register the stub tracker's and a second GitHub
/// keys (the fixture's own adapter key is the GitHub one). Returns the last receipt time (s).
fn seed_store(data_dir: &Path, keys: &Keyring) -> u64 {
    let events = read_jsonl(&std::fs::read_to_string(fixtures_dir().join("log-0.2.jsonl")).unwrap());
    let dir = data_dir.join("store");
    let clock = Arc::new(AtomicU64::new(0));
    let open = |u| FjallStore::open(store_config(&dir, clock.clone(), keys, u)).unwrap();
    let mut store = open((false, false));
    let mut last_policy: Option<Value> = None;
    let mut t = 0;
    for e in &events {
        let x = e.event.event_type().unwrap_or("");
        let newer = (!KNOWN_TYPES.contains(&x), !unknown_content_fields(x, &e.event.content).is_empty());
        if newer.0 || newer.1 {
            drop(store);
            store = open(newer);
        }
        clock.store(e.received_at, Ordering::SeqCst);
        let raw = serde_json::to_string(&e.event).unwrap();
        assert_eq!(store.append(&raw).unwrap().seq, e.seq);
        if newer.0 || newer.1 {
            drop(store);
            store = open((false, false));
        }
        if x == "project.policy_set" {
            last_policy = Some(serde_json::from_str(&e.event.content).unwrap());
        }
        t = e.received_at;
    }
    // the steward adds one adapter key per tracker to the registry in force
    let mut actors: BTreeMap<String, sharedcontext::signed::Actor> = serde_json::from_value(last_policy.unwrap()["actors"].clone()).unwrap();
    assert_eq!(actors[ADAPTER].role, "adapter", "the fixture's adapter key is the GitHub adapter");
    for (k, label) in [(stub_key(), "jira-adapter"), (gh_web_key(), "github-web-adapter")] {
        actors.insert(k.pubkey().clone(), serde_json::from_value(json!({"role": "adapter", "label": label, "stage": "prod", "limits": {"events_per_min": 6000, "open_claims": 0}})).unwrap());
    }
    let doc = PolicyDoc { actors, params: None };
    let steward = keys.by_pubkey(STEWARD).unwrap();
    t += 10;
    clock.store(t, Ordering::SeqCst);
    let ev = EventBuilder::new(&steward.pubkey(), t, "project.policy_set", PROJECT, "s6-adapter-keys").content(json!({"policy_ref": doc.policy_ref(), "actors": doc.actors})).sign(&steward.secret());
    store.append(&serde_json::to_string(&ev).unwrap()).unwrap();
    assert!(store.close());
    t
}

// ---- the GitHub fake: wiremock with state ----------------------------------------------------

#[derive(Default)]
struct GhState {
    issues: BTreeMap<u64, Value>,
    comments: BTreeMap<u64, Vec<Value>>,
    next_number: u64,
    next_comment: u64,
    tick: u64,
    creates: usize,
    comment_creates: usize,
    /// every PATCH and relation POST (writes that are not creates)
    other_writes: usize,
    /// the repository the fake serves (one fake per repository); `None` is `REPO`
    repo: Option<String>,
    /// an App with Issues: Read and write and Pull requests: Read (as on 0.1.1): GitHub
    /// checks the issue-comment endpoints on a pull request's number against the Pull requests
    /// permission, so reading the comments works and writing one answers 403
    comments_forbidden: bool,
}

/// GitHub's answer to a write the installation's permissions do not cover.
fn not_accessible() -> ResponseTemplate {
    ResponseTemplate::new(403).set_body_json(json!({"message": "Resource not accessible by integration", "documentation_url": "https://docs.github.com/rest/issues/comments#create-an-issue-comment", "status": "403"}))
}

#[derive(Clone, Default)]
struct GhFake(Arc<Mutex<GhState>>);

fn gh_time(n: u64) -> String {
    format!("2026-10-27T{:02}:{:02}:{:02}Z", (n / 3600) % 24, (n / 60) % 60, n % 60)
}

fn issue_json(number: u64, title: &str, body: &str, labels: &[String], updated: &str) -> Value {
    json!({
        "number": number, "id": 2_000_000 + number, "node_id": format!("I_{number}"),
        "title": title, "body": body, "state": "open", "state_reason": null,
        "labels": labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
        "html_url": format!("https://github.com/{OWNER}/{REPO}/issues/{number}"),
        "updated_at": updated,
    })
}

impl GhFake {
    fn seeded() -> GhFake {
        let f = GhFake::default();
        {
            let mut s = f.0.lock().unwrap();
            s.next_number = 200;
            s.next_comment = 9_000;
            for n in Census::load().gh_numbers {
                s.issues.insert(n, issue_json(n, "seeded", "an issue made before the service ran", &[], &gh_time(0)));
            }
        }
        f
    }
    /// An empty fake of another repository of `OWNER`.
    fn for_repo(repo: &str) -> GhFake {
        let f = GhFake::default();
        {
            let mut s = f.0.lock().unwrap();
            (s.next_number, s.next_comment, s.repo) = (500, 19_000, Some(repo.to_string()));
        }
        f
    }
    fn issue_count(&self) -> usize {
        self.0.lock().unwrap().issues.len()
    }
    fn other_writes(&self) -> usize {
        self.0.lock().unwrap().other_writes
    }
    fn creates(&self) -> (usize, usize) {
        let s = self.0.lock().unwrap();
        (s.creates, s.comment_creates)
    }
    /// The issue (or PR, for a change) whose body or comment carries the node's marker.
    fn items_for(&self, node: &str) -> usize {
        let node = &sharedcontext::github::render::marker(node);
        let s = self.0.lock().unwrap();
        let in_issues = s.issues.values().filter(|i| i["body"].as_str().unwrap_or("").contains(node)).count();
        let in_comments = s.comments.values().flatten().filter(|c| c["body"].as_str().unwrap_or("").contains(node)).count();
        in_issues + in_comments
    }
}

impl Respond for GhFake {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let mut s = self.0.lock().unwrap();
        s.tick += 1;
        let now = gh_time(s.tick);
        let path = req.url.path().to_string();
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let prefix = format!("/repos/{OWNER}/{}/issues", s.repo.as_deref().unwrap_or(REPO));
        let method = req.method.as_str().to_string();
        if method == "PATCH" || (method == "POST" && (path.ends_with("/sub_issues") || path.ends_with("/blocked_by"))) {
            s.other_writes += 1;
        }
        if method == "GET" && path == "/search/issues" {
            let q = req.url.query_pairs().find(|(k, _)| k == "q").map(|(_, v)| v.to_string()).unwrap_or_default();
            let node = q.split('"').nth(1).unwrap_or("").to_string();
            let items: Vec<Value> = s.issues.values().filter(|i| !node.is_empty() && i["body"].as_str().unwrap_or("").contains(&node)).cloned().collect();
            return ResponseTemplate::new(200).set_body_json(json!({"total_count": items.len(), "incomplete_results": false, "items": items}));
        }
        let Some(rest) = path.strip_prefix(&prefix) else { return ResponseTemplate::new(404) };
        let parts: Vec<&str> = rest.trim_start_matches('/').split('/').filter(|p| !p.is_empty()).collect();
        let labels = |b: &Value| -> Vec<String> { b["labels"].as_array().map(|a| a.iter().filter_map(|l| l.as_str().map(String::from)).collect()).unwrap_or_default() };
        match (method.as_str(), parts.as_slice()) {
            ("POST", []) => {
                let n = s.next_number;
                s.next_number += 1;
                s.creates += 1;
                let i = issue_json(n, body["title"].as_str().unwrap_or(""), body["body"].as_str().unwrap_or(""), &labels(&body), &now);
                s.issues.insert(n, i.clone());
                ResponseTemplate::new(201).set_body_json(i)
            }
            ("GET", [n]) => match n.parse::<u64>().ok().and_then(|n| s.issues.get(&n).cloned()) {
                Some(i) => ResponseTemplate::new(200).set_body_json(i),
                None => ResponseTemplate::new(404).set_body_json(json!({"message": "Not Found"})),
            },
            ("PATCH", ["comments", _]) | ("POST", [_, "comments"]) if s.comments_forbidden => not_accessible(),
            ("PATCH", ["comments", id]) => {
                let id: u64 = id.parse().unwrap_or(0);
                for c in s.comments.values_mut().flatten() {
                    if c["id"] == json!(id) {
                        c["body"] = body["body"].clone();
                        c["updated_at"] = json!(now);
                        return ResponseTemplate::new(200).set_body_json(c.clone());
                    }
                }
                ResponseTemplate::new(404)
            }
            ("PATCH", [n]) => {
                let n: u64 = n.parse().unwrap_or(0);
                match s.issues.get(&n).cloned() {
                    None => ResponseTemplate::new(404),
                    Some(old) => {
                        let mut i = issue_json(n, body["title"].as_str().unwrap_or(""), body["body"].as_str().unwrap_or(""), &labels(&body), &now);
                        i["state"] = old["state"].clone();
                        s.issues.insert(n, i.clone());
                        ResponseTemplate::new(200).set_body_json(i)
                    }
                }
            }
            ("GET", [n, "comments"]) => {
                let n: u64 = n.parse().unwrap_or(0);
                ResponseTemplate::new(200).set_body_json(Value::Array(s.comments.get(&n).cloned().unwrap_or_default()))
            }
            ("POST", [n, "comments"]) => {
                let n: u64 = n.parse().unwrap_or(0);
                let id = s.next_comment;
                s.next_comment += 1;
                s.comment_creates += 1;
                let c = json!({"id": id, "body": body["body"], "updated_at": now, "html_url": format!("https://github.com/{OWNER}/{REPO}/pull/{n}#issuecomment-{id}")});
                s.comments.entry(n).or_default().push(c.clone());
                ResponseTemplate::new(201).set_body_json(c)
            }
            ("POST", [_, "sub_issues"]) | ("POST", [_, "dependencies", "blocked_by"]) => ResponseTemplate::new(201).set_body_json(json!({})),
            _ => ResponseTemplate::new(404),
        }
    }
}

// ---- the tenant -------------------------------------------------------------------------------

struct World {
    dir: tempfile::TempDir,
    keys: Keyring,
    gh: GhFake,
    _server: MockServer,
    /// the stub tracker, when the config enables it (`World::with_stub`)
    stub: Option<Arc<Stub>>,
    clock: Clock,
}

impl World {
    /// GitHub only.
    async fn new() -> World {
        World::build(false).await
    }

    /// GitHub and the stub tracker (section `jira`).
    async fn with_stub() -> World {
        World::build(true).await
    }

    async fn build(stub: bool) -> World {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keyring::fixture();
        let d = dir.path();
        let t = seed_store(&d.join("data"), &keys);
        let gh = GhFake::seeded();
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any()).respond_with(gh.clone()).mount(&server).await;
        write_key(&d.join("keys/system.hex"), &secret_hex(&keys.system()));
        write_key(&d.join("keys/github.token"), "ghs_test_token");
        write_key(&d.join("keys/github-adapter.hex"), &secret_hex(keys.by_pubkey(ADAPTER).unwrap()));
        write_key(&d.join("keys/stub-adapter.hex"), &secret_hex(&stub_key()));
        let mut cfg = json!({
            "format": "sharedcontext-service/1",
            "tenant": "tenant-a",
            "data_dir": "data",
            "system_key_file": "keys/system.hex",
            "listen": "127.0.0.1:0",
            "adapters": {
                "github": {"enabled": true, "base_url": server.uri(), "owner": OWNER, "repo": REPO, "token_file": "keys/github.token", "adapter_key_file": "keys/github-adapter.hex", "writes_per_minute": 100000},
                "reconcile_s": 86400,
                "poll_ms": 3600000
            }
        });
        if stub {
            cfg["adapters"]["jira"] = json!({"enabled": true, "api": "fake", "config": {}, "adapter_key_file": "keys/stub-adapter.hex"});
        }
        std::fs::write(d.join("service.json"), serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        World { dir, keys, gh, _server: server, stub: stub.then(|| Arc::new(Stub::default())), clock: Clock::manual((t + 60) * 1000) }
    }

    fn stub(&self) -> &Arc<Stub> {
        self.stub.as_ref().expect("a World with the stub")
    }

    fn trackers(&self) -> Trackers {
        match &self.stub {
            Some(s) => Trackers::new(vec![Arc::new(StubPlugin(s.clone()))]),
            None => Trackers::none(),
        }
    }

    /// Edit `service.json` in place.
    fn edit_config(&self, f: impl FnOnce(&mut Value)) {
        let p = self.dir.path().join("service.json");
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        f(&mut v);
        std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    }

    /// Every GitHub write so far: creates and other writes.
    fn remote_writes(&self) -> usize {
        let (i, c) = self.gh.creates();
        i + c + self.gh.other_writes()
    }

    fn config(&self) -> sharedcontext::service::config::ServiceConfig {
        let c = sharedcontext::service::Composition::new().with_trackers(self.trackers());
        sharedcontext::service::config::ServiceConfig::load_with(&self.dir.path().join("service.json"), &c).unwrap()
    }

    fn injected(&self) -> Injected {
        let mut inj = Injected::new(self.clock.clone());
        inj.trackers = self.trackers();
        inj
    }

    async fn start(&self) -> Running {
        Service::start(self.config(), self.injected()).await.unwrap()
    }
}

// ---- the stub tracker: the loop's machinery without a tracker's own I/O ---------------------

/// What the stub lane does, set by the test.
#[derive(Default)]
struct Stub {
    /// node ids whose next attempt fails, once each
    fail_once: Mutex<BTreeSet<String>>,
    /// node ids that always fail
    fail_always: Mutex<BTreeSet<String>>,
    /// node ids projected without a failure, in order
    projected: Mutex<Vec<String>>,
    /// emit one `ref.set{system: jira}` per node projected (else nothing)
    emit: AtomicBool,
    /// the lane reconciles (else `None`, as for a tracker without a reconcile)
    reconciles: AtomicBool,
}

struct StubPlugin(Arc<Stub>);

struct StubLane {
    stub: Arc<Stub>,
    ctx: LaneContext,
}

impl TrackerPlugin for StubPlugin {
    fn name(&self) -> &'static str {
        "jira"
    }
    fn check_config(&self, _: &TrackerSection) -> Result<String, ConfigError> {
        Ok(String::new())
    }
    fn build(&self, ctx: LaneContext, _: &TrackerSection, client: &mut Option<TrackerClient>) -> Result<Arc<dyn TrackerLane>, String> {
        client.get_or_insert_with(|| Arc::new(()));
        Ok(Arc::new(StubLane { stub: self.0.clone(), ctx }))
    }
}

impl StubLane {
    fn one(&self, view: &Value) -> Result<Vec<sharedcontext::work::Event>, String> {
        let id = view["id"].as_str().expect("a node view has its id").to_string();
        if self.stub.fail_always.lock().unwrap().contains(&id) {
            return Err(format!("stub: {id} always fails"));
        }
        if self.stub.fail_once.lock().unwrap().remove(&id) {
            return Err(format!("stub: {id} fails once"));
        }
        self.stub.projected.lock().unwrap().push(id.clone());
        if !self.stub.emit.load(Ordering::SeqCst) {
            return Ok(vec![]);
        }
        let k = stub_key();
        assert_eq!(*k.pubkey(), self.ctx.pubkey, "the lane is built with its section's key");
        let content = json!({"system": "jira", "external_id": format!("STUB-{id}"), "url": format!("https://stub.example.test/{id}"), "fields_owned": []});
        Ok(vec![EventBuilder::new(&k.pubkey(), (self.ctx.created_at)(), "ref.set", &self.ctx.project_id, &format!("stub-ref-{id}")).node(&id).content(content).sign(&k.secret())])
    }
}

impl TrackerLane for StubLane {
    fn project(&self, view: &Value, _now_ms: u64) -> Result<Vec<sharedcontext::work::Event>, String> {
        self.one(view)
    }
    fn reconcile(&self, views: &[Value]) -> Option<Vec<(String, Result<Vec<sharedcontext::work::Event>, String>)>> {
        if !self.stub.reconciles.load(Ordering::SeqCst) {
            return None;
        }
        Some(views.iter().map(|v| (v["id"].as_str().unwrap_or_default().to_string(), self.one(v))).collect())
    }
}

fn assert_clean(r: &PassReport) {
    for (name, a) in r {
        assert!(a.failed.is_empty(), "{name}: {:?}", a.failed);
    }
}

/// node id → (kind, refs object) for every node of the store.
fn nodes(r: &Running) -> BTreeMap<String, (String, Value)> {
    let now = r.clock().now_s();
    let st = r.store();
    st.node_state_dump()
        .unwrap()
        .keys()
        .map(|id| {
            let v = st.node_view_at(id, now).unwrap().unwrap();
            (id.clone(), (v["kind"].as_str().unwrap().to_string(), v.get("refs").cloned().unwrap_or(json!({}))))
        })
        .collect()
}

/// Every `ref.set` in the log after `after`: (node, system, signer).
fn ref_sets(r: &Running, after: u64) -> Vec<(String, String, String)> {
    let page = r.store().events(after, &EventFilter { types: vec!["ref.set".into()], limit: Some(10_000), ..Default::default() }).unwrap();
    page.events
        .iter()
        .map(|e| {
            let c: Value = serde_json::from_str(e.event["content"].as_str().unwrap()).unwrap();
            (e.node_id().unwrap().to_string(), c["system"].as_str().unwrap().to_string(), e.pubkey().unwrap().to_string())
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_pass_projects_the_human_layer_to_github_and_nothing_twice() {
    let w = World::new().await;
    let r = w.start().await;
    let head_before = r.store().head();

    // ---- one pass
    let rep = r.project_now().await;
    assert_clean(&rep);
    assert_eq!(rep.keys().cloned().collect::<Vec<_>>(), vec!["github"]);
    let a = &rep["github"];
    assert!(a.appended > 0, "appended nothing: {a:?}");
    assert_eq!(a.checkpoint, sharedcontext::service::ops::read_checkpoint(r.data_dir(), &checkpoint_name("github")).unwrap(), "the checkpoint is persisted");
    let (ready, body) = r.health().readiness();
    assert!(ready, "{body}");
    assert_eq!(body["components"]["github"], "ok", "{body}");
    let all = nodes(&r);
    let human: BTreeSet<String> = all.iter().filter(|(_, (k, _))| HUMAN_KINDS.contains(&k.as_str())).map(|(id, _)| id.clone()).collect();
    let other: BTreeSet<String> = all.keys().filter(|id| !human.contains(*id)).cloned().collect();
    let census = Census::load();
    assert_eq!(human, census.human, "the store's human-level nodes are the fixture's");
    assert_eq!(other, census.other, "agent-level nodes and goals");
    assert!(!census.human.is_empty() && !census.changes.is_empty() && !census.other.is_empty(), "the fixture exercises every case");

    // every human-level node has a GitHub ref and one remote item
    let fixture_refs = census.known.get("github").cloned().unwrap_or_default();
    for id in &human {
        assert!(all[id].1.get("github").is_some(), "{id} has no github ref: {}", all[id].1);
        if !fixture_refs.contains(id) {
            assert_eq!(w.gh.items_for(id), 1, "{id}: one GitHub issue or PR comment carries its marker");
        }
    }
    // the remote counts, from the fixture: an issue per epic and issue it does not link yet, one
    // comment per change
    let first = w.gh.creates();
    assert_eq!(first, (census.gh_new_issues(), census.changes.len()));
    assert_eq!(w.gh.issue_count(), census.gh_new_issues() + census.gh_numbers.len());

    // each ref.set is signed by the adapter's key
    let rs = ref_sets(&r, head_before);
    for (node, sys, pk) in &rs {
        assert_eq!((sys.as_str(), pk.as_str()), ("github", ADAPTER), "{node}");
        assert!(human.contains(node), "{node} is not human-level");
    }
    assert_eq!(rs.len(), census.human.len() - census.known("github"), "one ref.set per node GitHub did not know");

    // agent-level nodes and goals: nothing projected, no ref, no remote item
    for id in &other {
        assert!(all[id].1.get("github").is_none(), "{id} ({}) got a github ref", all[id].0);
        assert_eq!(w.gh.items_for(id), 0, "{id} on GitHub");
    }

    // ---- a second pass, then a reconcile: nothing created, nothing new in the log but syncs
    let head1 = r.store().head();
    let writes1 = w.remote_writes();
    let rep2 = r.project_now().await;
    assert_clean(&rep2);
    assert_eq!(w.gh.creates(), first, "a second pass creates nothing");
    // the second pass may still complete a relation whose other end got its ref later in the
    // first pass; from then on nothing is written
    assert!(w.remote_writes() - writes1 <= 2, "{writes1} -> {}", w.remote_writes());
    assert!(ref_sets(&r, head1).is_empty(), "a second pass sets no ref");
    let rec = r.reconcile_now().await;
    assert_clean(&rec);
    assert_eq!(rec.keys().cloned().collect::<Vec<_>>(), vec!["github"]);
    assert_eq!(w.gh.creates(), first, "a reconcile creates nothing");
    assert!(ref_sets(&r, head1).is_empty());
    let writes2 = w.remote_writes();
    let quiet = r.project_now().await;
    assert_clean(&quiet);
    assert_eq!(w.remote_writes(), writes2, "a quiet pass writes nothing remote");
    assert_eq!(quiet["github"].appended, 0, "the loop settles ({:?})", quiet["github"]);

    // ---- an adapter touching a field it does not own is rejected
    let ev = {
        let k = w.keys.by_pubkey(ADAPTER).unwrap();
        EventBuilder::new(&k.pubkey(), r.clock().now_s(), "node.updated", PROJECT, "s6-not-owned").node("tk_01JB000000000000000000008").content(json!({"patch": {"title": "renamed by the tracker"}})).sign(&k.secret())
    };
    let st = r.store().clone();
    let res = tokio::task::spawn_blocking(move || append_events(&st, &[ev])).await.unwrap();
    match res {
        Err(PortError::Reject(rj)) => assert_eq!(rj.reason, RejectReason::FieldNotOwned, "{rj:?}"),
        other => panic!("expected field_not_owned, got {other:?}"),
    }
    let head2 = r.store().head();
    assert!(r.shutdown().await);

    // ---- a restart: nothing created
    let r = w.start().await;
    let writes3 = w.remote_writes();
    assert_clean(&r.project_now().await);
    assert_eq!(w.remote_writes(), writes3, "a pass after a restart writes nothing remote");
    assert_clean(&r.reconcile_now().await);
    assert_eq!(w.gh.creates(), first, "a restart creates nothing");
    assert!(ref_sets(&r, head2).is_empty());
    assert!(r.shutdown().await);

    // ---- a restart with the checkpoint gone (a stale checkpoint only replays)
    std::fs::remove_file(sharedcontext::service::ops::ops_dir(&w.dir.path().join("data")).join(checkpoint_name("github"))).unwrap();
    let r = w.start().await;
    let rep4 = r.project_now().await;
    assert_clean(&rep4);
    assert!(rep4["github"].nodes >= census.human.len(), "the whole log replays ({:?})", rep4["github"]);
    assert_eq!(w.gh.creates(), first, "a replay from seq 0 creates nothing");
    assert!(ref_sets(&r, head2).is_empty());
    assert!(r.store().check_node_state().unwrap().is_empty());
    assert!(r.shutdown().await);
}

/// A tracker's key must be `adapter`, its own, and not the system key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adapter_key_without_the_adapter_role_or_shared_is_refused_at_start() {
    let w = World::with_stub().await;
    // the stub tracker given an agent's key: its role is `agent`, not `adapter`
    let agent = w.keys.by_pubkey(sharedcontext::work::fixture::AGENT_A).unwrap();
    write_key(&w.dir.path().join("keys/stub-adapter.hex"), &secret_hex(agent));
    let err = Service::start(w.config(), w.injected()).await.err().expect("refused");
    assert!(matches!(&err, sharedcontext::service::StartError::KeyRole(m) if m.contains("jira adapter key") && m.contains("\"agent\"")), "{err}");
    // the tracker and GitHub sharing one key
    write_key(&w.dir.path().join("keys/stub-adapter.hex"), &secret_hex(w.keys.by_pubkey(ADAPTER).unwrap()));
    let err = Service::start(w.config(), w.injected()).await.err().expect("refused");
    assert!(matches!(&err, sharedcontext::service::StartError::KeyRole(m) if m.contains("share one key")), "{err}");
    // an adapter given the system key
    write_key(&w.dir.path().join("keys/stub-adapter.hex"), &secret_hex(&w.keys.system()));
    let err = Service::start(w.config(), w.injected()).await.err().expect("refused");
    assert!(matches!(&err, sharedcontext::service::StartError::KeyRole(m) if m.contains("system key")), "{err}");
}

/// A failed projection holds the lane's checkpoint behind the first event that touched
/// the failing node, readiness reports it, and the next pass retries and settles; the other lanes
/// move on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_node_holds_the_checkpoint_and_the_next_pass_retries_it() {
    let w = World::with_stub().await;
    let node = Census::load().human.into_iter().next().unwrap();
    w.stub().fail_once.lock().unwrap().insert(node.clone());
    let r = w.start().await;
    let rep = r.project_now().await;
    let j = &rep["jira"];
    assert_eq!(j.failed.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(), vec![node.clone()], "{j:?}");
    assert!(j.checkpoint < r.store().head(), "the checkpoint stays behind the failing node: {j:?}");
    assert!(rep["github"].failed.is_empty(), "the other lanes move on");
    assert_eq!(j.retrying.len(), 1, "{j:?}");
    let (ready, body) = r.health().readiness();
    assert!(!ready && body["components"]["jira"].as_str().unwrap().contains("last pass failed"), "{body}");
    // inside the backoff the node is not attempted, and still holds the checkpoint
    let rep = r.project_now().await;
    assert_eq!(rep["jira"].deferred.len(), 1, "{:?}", rep["jira"]);
    assert!(rep["jira"].failed.is_empty() && rep["jira"].checkpoint == j.checkpoint, "{:?}", rep["jira"]);
    w.clock.advance_ms(60_000);
    let rep = r.project_now().await;
    assert_clean(&rep);
    assert!(rep["jira"].retrying.is_empty() && rep["jira"].parked.is_empty(), "{:?}", rep["jira"]);
    assert!(r.health().readiness().0);
    assert!(w.stub().projected.lock().unwrap().contains(&node), "the retry projected it");
    assert!(r.shutdown().await);
}

/// A node that always fails is retried with backoff, then parked; the checkpoint moves
/// past it, `/readyz` stays 200 and lists it, and later nodes project.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_that_always_fails_is_parked_and_the_checkpoint_moves_on() {
    let w = World::with_stub().await;
    w.edit_config(|v| v["adapters"]["retry"] = json!({"max_attempts": 3, "backoff_base_ms": 1000, "backoff_max_ms": 4000}));
    let poison = Census::load().cancelled;
    assert!(!poison.is_empty(), "the fixture has cancelled human-level nodes");
    *w.stub().fail_always.lock().unwrap() = poison.clone();
    let r = w.start().await;

    // attempt 1: they fail, hold the checkpoint, readiness 503
    let rep = r.project_now().await;
    let p = &rep["jira"];
    assert_eq!(p.failed.iter().map(|(n, _)| n.clone()).collect::<BTreeSet<_>>(), poison, "{p:?}");
    assert!(p.failed.iter().all(|(_, e)| e.contains("always fails")), "{p:?}");
    assert_eq!(p.retrying.iter().cloned().collect::<BTreeSet<_>>(), poison);
    assert!(p.checkpoint < r.store().head());
    assert!(rep["github"].failed.is_empty());
    assert!(!r.health().readiness().0);
    // attempts 2 and 3 (after each backoff), then parked
    for attempt in 2..=3 {
        w.clock.advance_ms(10_000);
        let rep = r.project_now().await;
        assert_eq!(rep["jira"].failed.len(), poison.len(), "attempt {attempt}: {:?}", rep["jira"]);
    }
    let head = r.store().head();
    let rep = &r.project_now().await["jira"].clone();
    assert!(rep.failed.is_empty() && rep.nodes == 0, "parked nodes are not attempted again: {rep:?}");
    assert_eq!(rep.parked.iter().cloned().collect::<BTreeSet<_>>(), poison);
    assert!(rep.retrying.is_empty());
    assert!(rep.checkpoint >= head, "the checkpoint moved past the parked nodes: {rep:?}");
    // the lane was rebuilt after each failing pass, over the same client
    assert!(rep.projector_builds >= 3 && rep.client_builds == 1, "{rep:?}");
    let parked = sharedcontext::service::projection::read_parked(r.data_dir(), "jira").unwrap();
    assert_eq!(parked.keys().cloned().collect::<BTreeSet<_>>(), poison);
    for e in parked.values() {
        assert_eq!((e.reason.as_str(), e.attempts), ("failed", 3));
        assert!(e.last_error.contains("always fails"), "{e:?}");
    }
    let (ready, body) = r.health().readiness();
    assert!(ready, "parked nodes do not fail readiness: {body}");
    assert_eq!(body["components"]["jira"], "ok", "{body}");
    assert_eq!(body["degraded"]["jira"]["parked"].as_array().unwrap().len(), poison.len(), "{body}");

    // the next nodes project
    let steward = w.keys.by_pubkey(STEWARD).unwrap();
    let node = "tk_01JBSERVICES6NEW000000001";
    let ev = EventBuilder::new(&steward.pubkey(), r.clock().now_s(), "node.created", PROJECT, "s6-after-park").node(node).content(json!({"kind": "issue", "title": "after the parked nodes"})).sign(&steward.secret());
    r.store().append(&serde_json::to_string(&ev).unwrap()).unwrap();
    let rep = r.project_now().await;
    assert_clean(&rep);
    assert!(w.stub().projected.lock().unwrap().iter().any(|n| n == node), "the new node was projected");
    assert!(rep["jira"].checkpoint > head);
    assert_eq!(rep["jira"].parked.len(), poison.len());
    assert!(r.health().readiness().0);
    assert!(r.shutdown().await);
}

/// The stub's key moved to `role` by a steward's `project.policy_set`.
fn set_stub_role(w: &World, r: &Running, role: &str, cid: &str) {
    let steward = w.keys.by_pubkey(STEWARD).unwrap();
    let mut actors = r.store().current_registry().unwrap().actors;
    actors.get_mut(stub_key().pubkey()).unwrap().role = role.into();
    let doc = PolicyDoc { actors, params: None };
    let ev = EventBuilder::new(&steward.pubkey(), r.clock().now_s(), "project.policy_set", PROJECT, cid).content(json!({"policy_ref": doc.policy_ref(), "actors": doc.actors})).sign(&steward.secret());
    r.store().append(&serde_json::to_string(&ev).unwrap()).unwrap();
}

/// Parking for a rejected append, through the loop: the steward demotes the tracker's key (role
/// `agent`), so the log refuses every event its lane returns. Each refusal is one failed attempt;
/// the node is parked after `max_attempts`, so the store's reject journal grows by at most
/// `max_attempts` rows per node and then stops growing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_append_is_retried_then_parked_and_the_reject_journal_is_bounded() {
    let n = Census::load().human.len();
    let w = World::with_stub().await;
    w.edit_config(|v| v["adapters"]["retry"] = json!({"max_attempts": 2, "backoff_base_ms": 1000}));
    w.stub().emit.store(true, Ordering::SeqCst);
    let r = w.start().await;
    // demote the key after the start checks passed
    set_stub_role(&w, &r, "agent", "s6-demote-stub");
    let journal = |r: &Running| r.store().rejects_tail(1_000_000).unwrap().len();
    let j0 = journal(&r);

    let rep = r.project_now().await;
    assert!(rep["github"].failed.is_empty(), "the other lanes move on");
    let p = &rep["jira"];
    assert_eq!(p.failed.len(), n, "{:?}", p.failed.first());
    assert!(p.failed.iter().all(|(_, e)| e.starts_with("rejected:") && e.contains("role_not_allowed")), "{:?}", p.failed.first());
    let j1 = journal(&r);
    assert!(j1 > j0 && j1 - j0 <= n, "one journal row per node and attempt: {}", j1 - j0);
    assert!(!r.health().readiness().0);

    w.clock.advance_ms(10_000);
    let rep = r.project_now().await;
    assert_eq!(rep["jira"].newly_parked.len(), n, "{:?}", rep["jira"]);
    let j2 = journal(&r);
    assert!(j2 - j1 > 0 && j2 - j0 <= n * 2, "bounded by max_attempts per node: {}", j2 - j0);
    let parked = sharedcontext::service::projection::read_parked(r.data_dir(), "jira").unwrap();
    assert!(parked.values().all(|e| e.reason == "rejected" && e.attempts == 2), "{:?}", parked.values().next());

    // further passes neither retry nor journal; readiness is back, with the nodes listed
    for _ in 0..3 {
        w.clock.advance_ms(60_000);
        let rep = r.project_now().await;
        assert_eq!((rep["jira"].nodes, rep["jira"].failed.len()), (0, 0), "{:?}", rep["jira"]);
    }
    assert_eq!(journal(&r), j2, "the reject journal stopped growing");
    r.sweep_now(&w.keys.system()).await; // the manual clock moved past the sweeper's window
    let (ready, body) = r.health().readiness();
    assert!(ready, "{body}");
    assert_eq!(body["degraded"]["jira"]["parked"].as_array().unwrap().len(), n);
    assert!(r.shutdown().await);
}

/// The two ways out of the parked list: a newer event on a parked node that then projects,
/// and a reconcile that succeeds on it. The key is demoted so every node parks at once
/// (`max_attempts` 1), then restored. A lane without a reconcile keeps its nodes parked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_node_leaves_the_list_on_a_newer_event_or_a_reconcile() {
    let n = Census::load().human.len();
    let w = World::with_stub().await;
    w.edit_config(|v| v["adapters"]["retry"] = json!({"max_attempts": 1}));
    w.stub().emit.store(true, Ordering::SeqCst);
    let r = w.start().await;
    let steward = w.keys.by_pubkey(STEWARD).unwrap();
    set_stub_role(&w, &r, "agent", "s6-demote");
    let rep = r.project_now().await;
    assert_eq!(rep["jira"].newly_parked.len(), n, "{:?}", rep["jira"].failed.first());
    assert!(rep["github"].failed.is_empty());
    set_stub_role(&w, &r, "adapter", "s6-restore");

    // a pass with nothing new touching them leaves them parked
    let rep = r.project_now().await;
    assert_eq!((rep["jira"].parked.len(), rep["jira"].nodes), (n, 0), "{:?}", rep["jira"]);

    // 1. a newer event on one parked node: it is attempted again, projects, and leaves the list
    let node = "tk_01JB000000000000000000008";
    let ev = EventBuilder::new(&steward.pubkey(), r.clock().now_s(), "node.updated", PROJECT, "s6-touch").node(node).content(json!({"patch": {"title": "touched after it was parked"}})).sign(&steward.secret());
    r.store().append(&serde_json::to_string(&ev).unwrap()).unwrap();
    let rep = r.project_now().await;
    assert_clean(&rep);
    assert_eq!(rep["jira"].unparked, vec![node.to_string()], "{:?}", rep["jira"]);
    assert_eq!(rep["jira"].parked.len(), n - 1);
    assert!(!sharedcontext::service::projection::read_parked(r.data_dir(), "jira").unwrap().contains_key(node));
    let v = r.store().node_view_at(node, r.clock().now_s()).unwrap().unwrap();
    assert!(v["refs"]["jira"].is_object(), "healed: the ref the log refused is in now: {v}");

    // 2. a reconcile: with no reconcile in the lane the nodes stay parked; with one that succeeds
    //    on every parked node, the list empties
    let rec = r.reconcile_now().await;
    assert!(!rec.contains_key("jira"), "{:?}", rec.keys().collect::<Vec<_>>());
    assert_eq!(sharedcontext::service::projection::read_parked(r.data_dir(), "jira").unwrap().len(), n - 1);
    w.stub().reconciles.store(true, Ordering::SeqCst);
    let rec = r.reconcile_now().await;
    assert_clean(&rec);
    assert!(sharedcontext::service::projection::read_parked(r.data_dir(), "jira").unwrap().is_empty());
    let (ready, body) = r.health().readiness();
    assert!(ready, "{body}");
    assert!(body["degraded"].get("jira").is_none(), "{body}");
    assert!(r.shutdown().await);
}

/// The change node's projection, as service 0.1.1 met it: the App had Issues: Read and write and
/// Pull requests: Read. GitHub checks the issue-comment endpoints on a pull request's number
/// against the Pull requests permission, so listing the PR's comments works and the sticky
/// comment's `POST …/issues/<pr>/comments` answers 403 "Resource not accessible by integration".
/// Each change node is retried, then parked, and its cause (status, call, GitHub's message) is in
/// the pass report, the parked entry and the `adapter_pass` line, which 0.1.1 wrote with
/// `"error": null`; a reconcile that fails on it logs the same cause. With the permission
/// granted, the next reconcile writes the comments and unparks the nodes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pr_comment_refused_403_parks_the_change_with_its_cause_logged() {
    use sharedcontext::service::projection::{adapter_pass_line, adapter_reconcile_line, read_parked};
    let changes = Census::load().changes;
    assert!(!changes.is_empty(), "the fixture has change nodes");
    let w = World::new().await;
    w.edit_config(|v| v["adapters"]["retry"] = json!({"max_attempts": 3, "backoff_base_ms": 1000, "backoff_max_ms": 4000}));
    w.gh.0.lock().unwrap().comments_forbidden = true;
    let r = w.start().await;
    let refused = |e: &str| e.starts_with("github returned 403 on POST /repos/example/service/issues/") && e.contains("/comments: ") && e.contains("Resource not accessible by integration");
    let logged = |line: &Value| {
        let first = line["failed"][0].as_str().unwrap().to_string();
        let error = line["error"].as_str().unwrap_or_else(|| panic!("the cause is logged: {line}"));
        assert!(error.starts_with(&format!("{first}: ")) && refused(&error[first.len() + 2..]), "{line}");
        let errors = line["errors"].as_object().unwrap();
        assert_eq!(errors.keys().cloned().collect::<BTreeSet<_>>(), changes, "{line}");
        for e in errors.values() {
            let e = e.as_str().unwrap();
            assert!(refused(e) && !e.contains("documentation_url"), "GitHub's message only: {e}");
        }
    };
    for attempt in 1..=3 {
        if attempt > 1 {
            w.clock.advance_ms(10_000);
        }
        let rep = r.project_now().await;
        let g = &rep["github"];
        assert_eq!(g.failed.iter().map(|(n, _)| n.clone()).collect::<BTreeSet<_>>(), changes, "attempt {attempt}: only the changes fail: {g:?}");
        assert!(g.failed.iter().all(|(_, e)| refused(e)), "{:?}", g.failed);
        logged(&adapter_pass_line("github", g).expect("a failing pass is a line"));
        if attempt == 3 {
            assert_eq!(g.newly_parked.iter().cloned().collect::<BTreeSet<_>>(), changes, "{g:?}");
        }
    }
    assert_eq!(w.gh.creates().1, 0, "no comment was written");
    let parked = read_parked(r.data_dir(), "github").unwrap();
    assert_eq!(parked.keys().cloned().collect::<BTreeSet<_>>(), changes);
    assert!(parked.values().all(|p| p.reason == "failed" && p.attempts == 3 && refused(&p.last_error)), "{:?}", parked.values().next());

    // a reconcile retries them and logs the same cause
    let rec = r.reconcile_now().await;
    let g = &rec["github"];
    assert_eq!(g.failed.iter().map(|(n, _)| n.clone()).collect::<BTreeSet<_>>(), changes, "{g:?}");
    logged(&adapter_reconcile_line("github", g).expect("a failing reconcile is a line"));
    assert_eq!(read_parked(r.data_dir(), "github").unwrap().len(), changes.len());

    // the App is granted Pull requests: Read and write: the next reconcile writes and unparks
    w.gh.0.lock().unwrap().comments_forbidden = false;
    let rec = r.reconcile_now().await;
    assert_clean(&rec);
    assert_eq!(w.gh.creates().1, changes.len(), "one sticky comment per change");
    assert!(read_parked(r.data_dir(), "github").unwrap().is_empty());
    let line = adapter_reconcile_line("github", &rec["github"]).expect("a reconcile that appended is a line");
    assert_eq!((line["error"].clone(), line["errors"].clone()), (Value::Null, json!({})), "{line}");
    assert!(r.health().readiness().0);
    assert!(r.shutdown().await);
}

/// One GitHub instance and key per repository. The fixture's project lists `example/service`
/// (`project.created.repo`, read as `repos[0]`) and, archived since its multi-repo section,
/// `example/web`. Configured with two GitHub entries, the first (the listed repository) keeps the
/// lane name `github` and its checkpoint and projects as before; the second (`example/docs`, which
/// the project does not list) is refused on every pass, by name, and never signs; the other
/// adapters are unaffected. Two entries sharing one adapter key are refused at start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_github_instance_per_repository_and_an_unlisted_repository_is_refused() {
    let w = World::new().await;
    write_key(&w.dir.path().join("keys/github-web.hex"), &secret_hex(&gh_web_key()));
    w.edit_config(|v| {
        let first = v["adapters"]["github"].clone();
        let mut web = first.clone();
        web["repo"] = "docs".into();
        web["adapter_key_file"] = "keys/github-web.hex".into();
        v["adapters"]["github"] = json!([first, web]);
    });
    let r = w.start().await;
    let rep = r.project_now().await;
    assert_eq!(rep.keys().cloned().collect::<Vec<_>>(), vec!["github", "github~example~docs"]);
    for name in ["github"] {
        assert!(rep[name].failed.is_empty() && rep[name].appended > 0, "{name}: {:?}", rep[name]);
    }
    assert_eq!(rep["github"].other_repo, 0, "every fixture node resolves to the one listed repository");
    let web = &rep["github~example~docs"];
    assert_eq!(web.appended, 0);
    assert!(web.failed.iter().any(|(n, e)| n == "-" && e.contains("repository github.com/example/docs is not listed by the project")), "{web:?}");
    let (ready, body) = r.health().readiness();
    assert!(!ready, "a configured repository the project does not list fails readiness: {body}");
    assert_eq!(body["components"]["github"], "ok", "{body}");
    assert!(body["components"]["github~example~docs"].as_str().unwrap().contains("not listed"), "{body}");
    let signers: BTreeSet<String> = ref_sets(&r, 0).into_iter().map(|(_, _, k)| k).collect();
    assert!(!signers.contains(gh_web_key().pubkey()), "the unlisted instance never signs");
    assert!(signers.contains(ADAPTER), "the listed instance signs with its own key");
    // the second pass refuses it again; reconcile runs only the built instance
    assert!(!r.project_now().await["github~example~docs"].failed.is_empty());
    let rec = r.reconcile_now().await;
    assert!(rec.contains_key("github") && !rec.contains_key("github~example~docs"), "{:?}", rec.keys().collect::<Vec<_>>());
    r.shutdown().await;

    // two GitHub instances sharing one key (one key per repository)
    write_key(&w.dir.path().join("keys/github-web.hex"), &secret_hex(w.keys.by_pubkey(ADAPTER).unwrap()));
    let err = Service::start(w.config(), w.injected()).await.err().expect("refused");
    assert!(matches!(&err, sharedcontext::service::StartError::KeyRole(m) if m.contains("share one key") && m.contains("github~example~docs")), "{err}");
}

/// Two GitHub instances against two listed repositories project only their own nodes (the
/// projection half). The steward follows the migration order for a single-repo project: one
/// `project.policy_set` scopes every adapter key (the fixture's GitHub key to `example/service`, a
/// second key to `example/web`, any other adapter key to `"*"`), then `project.repo_set` lists
/// `example/web`, and a person creates an issue and a change on it. One pass: the `example/service`
/// instance projects the fixture's nodes as before and leaves the two web nodes; the `example/web`
/// instance, against its own fake, projects exactly those two and nothing else. Every GitHub
/// `ref.set` is signed by its repository's key and stamped with that repository; the log accepts
/// them all (`repo_out_of_scope` would refuse a crossed one).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_github_instances_project_only_their_own_repositorys_nodes() {
    let w = World::new().await;
    let web_fake = GhFake::for_repo("web");
    let web_server = MockServer::start().await;
    Mock::given(wiremock::matchers::any()).respond_with(web_fake.clone()).mount(&web_server).await;
    write_key(&w.dir.path().join("keys/github-web.hex"), &secret_hex(&gh_web_key()));
    w.edit_config(|v| {
        let mut web = v["adapters"]["github"].clone();
        web["repo"] = "web".into();
        web["base_url"] = web_server.uri().into();
        web["adapter_key_file"] = "keys/github-web.hex".into();
        v["adapters"]["github"] = json!([v["adapters"]["github"].clone(), web]);
    });
    let r = w.start().await;
    let (service_key, web_key) = (ADAPTER.to_string(), gh_web_key().pubkey().clone());

    // the steward's migration steps, then two nodes on the second repository
    let now = r.clock().now_s();
    let sign = |pk: &str, x: &str, node: Option<&str>, cid: &str, content: Value| {
        let k = w.keys.by_pubkey(pk).unwrap();
        let mut b = EventBuilder::new(&k.pubkey(), now, x, PROJECT, cid).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        serde_json::to_string(&b.sign(&k.secret())).unwrap()
    };
    let mut actors = r.store().current_registry().unwrap().actors;
    for (pk, a) in actors.iter_mut().filter(|(_, a)| a.role == "adapter") {
        a.repo = Some(if *pk == service_key { "github.com/example/service".into() } else if *pk == web_key { "github.com/example/web".into() } else { "*".into() });
    }
    let doc = PolicyDoc { actors, params: None };
    let web = json!({"host": "github.com", "owner": OWNER, "name": "web"});
    let (web_issue, web_change) = ("tk_01JBT28WEB0000000000000001", "tk_01JBT28WEB0000000000000002");
    for raw in [
        sign(STEWARD, "project.policy_set", None, "t28-scope", json!({"policy_ref": doc.policy_ref(), "actors": doc.actors})),
        sign(STEWARD, "project.repo_set", None, "t28-web", json!({"repo": web, "state": "active"})),
        sign(PERSON, "node.created", Some(web_issue), "t28-web-issue", json!({"kind": "issue", "title": "web issue", "severity": "medium", "repo": web})),
        sign(PERSON, "node.created", Some(web_change), "t28-web-change", json!({"kind": "change", "title": "web change", "pr": {"host": "github.com", "owner": OWNER, "repo": "web", "number": 5}})),
    ] {
        r.store().append(&raw).unwrap_or_else(|e| panic!("{e:?}: {raw}"));
    }
    let head_before = r.store().head();

    let rep = r.project_now().await;
    assert_clean(&rep);
    assert_eq!(rep.keys().cloned().collect::<Vec<_>>(), vec!["github", "github~example~web"]);
    let census = Census::load();
    let (gh, gw) = (&rep["github"], &rep["github~example~web"]);
    assert_eq!(gh.other_repo, 2, "the service instance leaves the two web nodes: {gh:?}");
    assert_eq!(gw.other_repo, census.human.len(), "the web instance leaves every fixture node: {gw:?}");
    assert!(gh.appended > 0 && gw.appended > 0, "{rep:?}");
    let (ready, body) = r.health().readiness();
    assert!(ready, "{body}");
    assert_eq!((&body["components"]["github"], &body["components"]["github~example~web"]), (&json!("ok"), &json!("ok")), "{body}");

    // each fake holds only its own repository's nodes
    assert_eq!(web_fake.creates(), (1, 1), "one issue (the web issue) and one PR comment (the web change)");
    assert_eq!((web_fake.items_for(web_issue), web_fake.items_for(web_change)), (1, 1));
    assert_eq!((w.gh.items_for(web_issue), w.gh.items_for(web_change)), (0, 0));
    assert_eq!(w.gh.creates(), (census.gh_new_issues(), census.changes.len()), "the service instance projects the fixture as before");

    // every GitHub ref.set: signed by its repository's key and stamped with that repository
    let page = r.store().events(head_before, &EventFilter { types: vec!["ref.set".into()], limit: Some(10_000), ..Default::default() }).unwrap();
    let mut by_key: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for e in &page.events {
        let c: Value = serde_json::from_str(e.event["content"].as_str().unwrap()).unwrap();
        if c["system"] != "github" {
            assert!(c.get("repo").is_none(), "a \"*\" key's ref carries no repo: {c}");
            continue;
        }
        let (node, pk) = (e.node_id().unwrap().to_string(), e.pubkey().unwrap().to_string());
        let expect = if [web_issue, web_change].contains(&node.as_str()) { (&web_key, "web") } else { (&service_key, REPO) };
        assert_eq!((&pk, c["repo"]["name"].as_str()), (expect.0, Some(expect.1)), "{node}: {c}");
        by_key.entry(pk).or_default().insert(node);
    }
    assert_eq!(by_key[&web_key], [web_issue, web_change].iter().map(|s| s.to_string()).collect::<BTreeSet<_>>());
    assert_eq!(by_key[&service_key].len(), census.human.len() - census.known("github"));
    assert!(r.shutdown().await);
}

/// sharedcontext/1.3 (the start half of the repository-id binding), with `join_keys.enabled`: a
/// steward lists `example/docs` with the code host's repository id `2001` (a new listing:
/// `example/web` is listed without one by the fixture's multi-repo section, and an entry's id is
/// fixed when it is listed; archived, so the guard on a second active repository does not apply). A
/// `adapters.github` entry for it that names another `repo_id` fails the start, with both ids in
/// the reason; one that names `2001` starts. (A listing that changes after start is met by the
/// pass, which holds the lane.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_whose_repo_id_differs_from_the_listed_one_fails_the_start() {
    let w = World::new().await;
    let mut pol = Policy::default_policy().to_value();
    pol["join_keys"] = json!({"enabled": true});
    write_key(&w.dir.path().join("policy.json"), &pol.to_string());
    w.edit_config(|v| {
        v["policy_file"] = "policy.json".into();
        v["store"] = json!({"on_policy_mismatch": "report"});
    });
    let r = w.start().await;
    let k = w.keys.by_pubkey(STEWARD).unwrap();
    let ev = EventBuilder::new(&k.pubkey(), r.clock().now_s(), "project.repo_set", PROJECT, "jk7-docs")
        .content(json!({"repo": {"host": "github.com", "owner": OWNER, "name": "docs", "repo_id": "2001"}, "state": "archived"}))
        .sign(&k.secret());
    r.store().append(&serde_json::to_string(&ev).unwrap()).unwrap_or_else(|e| panic!("{e:?}"));
    r.shutdown().await;

    write_key(&w.dir.path().join("keys/github-web.hex"), &secret_hex(&gh_web_key()));
    let with_web = |id: &str| {
        let id = id.to_string();
        w.edit_config(move |v| {
            let first = v["adapters"]["github"].as_array().map(|a| a[0].clone()).unwrap_or_else(|| v["adapters"]["github"].clone());
            let mut web = first.clone();
            web["repo"] = "docs".into();
            web["adapter_key_file"] = "keys/github-web.hex".into();
            web["repo_id"] = id.into();
            v["adapters"]["github"] = json!([first, web]);
        });
    };
    with_web("9999");
    let err = Service::start(w.config(), w.injected()).await.err().expect("refused");
    let m = err.to_string();
    assert!(m.contains("another repository") && m.contains("9999") && m.contains("2001") && m.contains("github.com/example/docs"), "{m}");
    with_web("2001");
    let r = w.start().await;
    r.shutdown().await;
}

/// A GitHub lane's checkpoint names its repository. The first pass records it
/// (`ops/adapter-github.repo`); after the entry is changed to another repository (as a reordered
/// `adapters.github` would do to the lane `github`), the lane is held with the reason, appends
/// nothing and leaves its checkpoint; put back, it runs again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_github_checkpoint_names_its_repository_and_a_moved_entry_is_held() {
    let w = World::new().await;
    let r = w.start().await;
    let rep = r.project_now().await;
    assert!(rep["github"].failed.is_empty() && rep["github"].appended > 0, "{:?}", rep["github"]);
    let cp = rep["github"].checkpoint;
    r.shutdown().await;
    let rec = w.dir.path().join("data/ops/adapter-github.repo");
    assert_eq!(serde_json::from_slice::<String>(&std::fs::read(&rec).unwrap()).unwrap(), "github.com/example/service");

    w.edit_config(|v| v["adapters"]["github"]["repo"] = "web".into());
    let r = w.start().await;
    let rep = r.project_now().await;
    let gh = &rep["github"];
    assert_eq!(gh.appended, 0);
    assert!(gh.failed.iter().any(|(n, e)| n == "-" && e.contains("belongs to repository github.com/example/service") && e.contains("github.com/example/web")), "{gh:?}");
    let (ready, body) = r.health().readiness();
    assert!(!ready && body["components"]["github"].as_str().unwrap().contains("belongs to repository"), "{body}");
    r.shutdown().await;

    w.edit_config(|v| v["adapters"]["github"]["repo"] = REPO.into());
    let r = w.start().await;
    let rep = r.project_now().await;
    assert!(rep["github"].failed.is_empty() && rep["github"].checkpoint >= cp, "{:?}", rep["github"]);
    r.shutdown().await;
}

/// The GitHub webhook intake (sharedcontext/1.3 for the repository-id check), on with
/// `adapters.github_webhook.enabled`. Off (the default), `/webhooks/github` is not found. On:
/// a delivery signed with the intake's secret for a fixture PR (example/service#77, in review)
/// reporting a merge appends `change.external_event{merged}` signed by the repository's adapter
/// key; a bad signature is 401 and appends nothing; a delivery for a repository the project does
/// not list, and one whose repository id is not the entry's `repo_id`, are dropped (202), counted
/// by reason and shown as degraded detail on `/readyz`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_github_webhook_intake_routes_verifies_and_appends() {
    let secret = "webhook-test-secret";
    let mut payload: Value = serde_json::from_str(include_str!("../github/fixtures/webhooks/pull_request.closed_merged.json")).unwrap();
    payload["number"] = json!(77);
    payload["pull_request"]["number"] = json!(77);
    payload["pull_request"]["html_url"] = json!("https://github.com/example/service/pull/77");
    payload["pull_request"]["head"]["sha"] = json!("sha-pr77-002");
    payload["pull_request"]["merge_commit_sha"] = json!("sha-merge-077");
    let post = |addr, body: &Value, sig: &str, delivery: &str| {
        common::http_with(addr, "POST", "/webhooks/github", Some(body), &[("X-GitHub-Event", "pull_request"), ("X-GitHub-Delivery", delivery), ("X-Hub-Signature-256", sig)])
    };
    let sign = |v: &Value| sharedcontext::github::inbound::sign_body(secret.as_bytes(), v.to_string().as_bytes());

    // off (the default): not found
    let w = World::new().await;
    let r = w.start().await;
    let (status, _, _) = post(r.addr(), &payload, &sign(&payload), "d-off");
    assert_eq!(status, 404);
    r.shutdown().await;

    // on
    write_key(&w.dir.path().join("keys/webhook.secret"), secret);
    w.edit_config(|v| v["adapters"]["github_webhook"] = json!({"enabled": true, "secret_file": "keys/webhook.secret"}));
    let r = w.start().await;
    r.project_now().await;
    let head = r.store().head();
    let (status, _, body) = post(r.addr(), &payload, "sha256=00", "d-bad");
    assert_eq!(status, 401, "{body}");
    assert_eq!(r.store().head(), head, "a bad signature appends nothing");
    let (status, _, body) = post(r.addr(), &payload, &sign(&payload), "d-merged");
    assert_eq!(status, 202, "{body}");
    let b: Value = serde_json::from_str(&body).unwrap();
    assert_eq!((b["lane"].as_str(), b["appended"].as_u64()), (Some("github"), Some(1)), "{b}");
    let page = r.store().events(head, &EventFilter { types: vec!["change.external_event".into()], limit: Some(10), ..Default::default() }).unwrap();
    let e = page.events.last().expect("the merge is in the log");
    assert_eq!((e.node_id(), e.pubkey()), (Some("tk_01JB000000000000000000037"), Some(ADAPTER)));
    let c: Value = serde_json::from_str(e.event["content"].as_str().unwrap()).unwrap();
    assert_eq!(c["event"], "merged", "{c}");
    // the same delivery again is a duplicate, not a second event
    let (status, _, body) = post(r.addr(), &payload, &sign(&payload), "d-merged");
    assert_eq!(status, 202, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["appended"], 0, "{body}");

    // a repository the project does not list: dropped and counted
    let mut other = payload.clone();
    other["repository"]["full_name"] = json!("example/other");
    let (status, _, body) = post(r.addr(), &other, &sign(&other), "d-other");
    assert_eq!(status, 202, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["dropped"], "not_listed", "{body}");
    let (_, ready) = r.health().readiness();
    assert_eq!(ready["degraded"]["github_webhook"]["dropped"], json!({"bad_signature": 1, "not_listed": 1}), "{ready}");
    r.shutdown().await;

    // an entry bound to another repository id drops the delivery
    w.edit_config(|v| v["adapters"]["github"]["repo_id"] = json!("999"));
    let r = w.start().await;
    r.project_now().await;
    let (status, _, body) = post(r.addr(), &payload, &sign(&payload), "d-id");
    assert_eq!(status, 202, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["dropped"], "id_mismatch", "{body}");
    r.shutdown().await;
}

/// Found on service 0.1.1 in a hosted run: a redelivery from GitHub's "Recent Deliveries" carries
/// the same `X-GitHub-Delivery` (the GUID is constant across redeliveries) and the same signed
/// body, but it arrives minutes later. The adapter signs its `change.external_event` again with
/// that later `created_at`, so the event's id differs while its client id (type, node, event, head,
/// delivery) is the same, and the log refuses it `duplicate`. That is the delivery already taken:
/// `202 {"appended": 0, "duplicates": 1}` and one event in the log. v0.1.1 answered `500` and wrote
/// no log line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redelivery_minutes_later_is_a_duplicate_not_a_500() {
    let secret = "webhook-test-secret";
    let mut payload: Value = serde_json::from_str(include_str!("../github/fixtures/webhooks/pull_request.closed_merged.json")).unwrap();
    payload["number"] = json!(77);
    payload["pull_request"]["number"] = json!(77);
    payload["pull_request"]["html_url"] = json!("https://github.com/example/service/pull/77");
    payload["pull_request"]["head"]["sha"] = json!("sha-pr77-002");
    payload["pull_request"]["merge_commit_sha"] = json!("sha-merge-077");
    let sig = sharedcontext::github::inbound::sign_body(secret.as_bytes(), payload.to_string().as_bytes());
    let post = |addr| common::http_with(addr, "POST", "/webhooks/github", Some(&payload), &[("X-GitHub-Event", "pull_request"), ("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958"), ("X-Hub-Signature-256", sig.as_str())]);

    let w = World::new().await;
    write_key(&w.dir.path().join("keys/webhook.secret"), secret);
    w.edit_config(|v| v["adapters"]["github_webhook"] = json!({"enabled": true, "secret_file": "keys/webhook.secret"}));
    let r = w.start().await;
    r.project_now().await;
    let head = r.store().head();
    let (status, _, body) = post(r.addr());
    assert_eq!(status, 202, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["appended"], 1, "{body}");

    // the redelivery, five minutes later on the service's clock
    w.clock.advance_ms(5 * 60_000);
    let (status, _, body) = post(r.addr());
    assert_eq!(status, 202, "a redelivery of a delivery the log holds is taken: {body}");
    let b: Value = serde_json::from_str(&body).unwrap();
    assert_eq!((b["appended"].as_u64(), b["duplicates"].as_u64()), (Some(0), Some(1)), "{b}");
    let page = r.store().events(head, &EventFilter { types: vec!["change.external_event".into()], limit: Some(10), ..Default::default() }).unwrap();
    assert_eq!(page.events.len(), 1, "one merge in the log, not two");
    r.shutdown().await;
}

/// GitHub's HMAC covers a delivery's body, never its headers, and the delivery id becomes the
/// `ref`, the provenance `source.id` and part of the client id of the change event it yields. So
/// after the signature, a delivery whose `X-GitHub-Delivery` is not 1–64 characters of
/// `[A-Za-z0-9-]` (GitHub's are UUIDs), or whose `X-GitHub-Event` is not 1–64 of `[a-z0-9_]`, is
/// refused `400` and appends nothing, even with a valid signature; GitHub's own shapes go through,
/// a `projects_v2_item` (a digit) as an ignored event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_delivery_with_a_header_not_of_githubs_shape_is_refused_and_appends_nothing() {
    let secret = "webhook-test-secret";
    let mut payload: Value = serde_json::from_str(include_str!("../github/fixtures/webhooks/pull_request.closed_merged.json")).unwrap();
    payload["number"] = json!(77);
    payload["pull_request"]["number"] = json!(77);
    payload["pull_request"]["html_url"] = json!("https://github.com/example/service/pull/77");
    payload["pull_request"]["head"]["sha"] = json!("sha-pr77-002");
    payload["pull_request"]["merge_commit_sha"] = json!("sha-merge-077");
    let sig = sharedcontext::github::inbound::sign_body(secret.as_bytes(), payload.to_string().as_bytes());
    let post = |addr, event: &str, delivery: &str| common::http_with(addr, "POST", "/webhooks/github", Some(&payload), &[("X-GitHub-Event", event), ("X-GitHub-Delivery", delivery), ("X-Hub-Signature-256", sig.as_str())]);

    let w = World::new().await;
    write_key(&w.dir.path().join("keys/webhook.secret"), secret);
    w.edit_config(|v| v["adapters"]["github_webhook"] = json!({"enabled": true, "secret_file": "keys/webhook.secret"}));
    let r = w.start().await;
    r.project_now().await;
    let head = r.store().head();
    let long_delivery = "a".repeat(65);
    let long_event = "e".repeat(65);
    for (event, delivery, refused) in [
        ("pull_request", long_delivery.as_str(), "X-GitHub-Delivery"),
        ("pull_request", "d_1", "X-GitHub-Delivery"),
        ("pull_request", "72d3162e.cc78", "X-GitHub-Delivery"),
        ("pull_request", "d 1 {\"x\":1}", "X-GitHub-Delivery"),
        (long_event.as_str(), "d-1", "X-GitHub-Event"),
        ("Pull_Request", "d-1", "X-GitHub-Event"),
        ("pull-request", "d-1", "X-GitHub-Event"),
        ("projects-v2", "d-1", "X-GitHub-Event"),
    ] {
        let (status, _, body) = post(r.addr(), event, delivery);
        assert_eq!(status, 400, "{event:?} {delivery:?}: {body}");
        let b: Value = serde_json::from_str(&body).unwrap();
        assert!(b["error"].as_str().unwrap().starts_with(refused), "{b}");
        assert_eq!(r.store().head(), head, "{event:?} {delivery:?}: nothing appended");
    }
    // GitHub's own shapes: an event with a digit is taken and ignored (not 400), a merge appended
    let (status, _, body) = post(r.addr(), "projects_v2_item", "0b8c6f2a-cc78-11e3-81ab-4c9367dc0958");
    assert_eq!(status, 202, "{body}");
    let b: Value = serde_json::from_str(&body).unwrap();
    assert_eq!((b["appended"].as_u64(), b["ignored"].as_str()), (Some(0), Some("event projects_v2_item not handled")), "{b}");
    assert_eq!(r.store().head(), head);
    let (status, _, body) = post(r.addr(), "pull_request", "72d3162e-cc78-11e3-81ab-4c9367dc0958");
    assert_eq!(status, 202, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["appended"], 1, "{body}");
    r.shutdown().await;
}

/// Outbound with a GitHub App: with `adapters.github[].app` in place of a static token, the service
/// reads the app's private key, mints the installation token once (`POST /app/installations/{id}/
/// access_tokens` with the app's JWT) and sends that token on every REST call of the pass; the
/// static token is not used. The key is a throwaway key made for this test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_entry_mints_the_installation_token_and_sends_it() {
    let w = World::new().await;
    write_key(&w.dir.path().join("keys/github-app.pem"), test_rsa::generate().pem.trim());
    Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/app/installations/7890/access_tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"token": "ghs_minted_by_app"})))
        .with_priority(1)
        .mount(&w._server)
        .await;
    w.edit_config(|v| {
        let g = v["adapters"]["github"].as_object_mut().unwrap();
        g.remove("token_file");
        g.insert("app".into(), json!({"app_id": "123456", "installation_id": "7890", "private_key_file": "keys/github-app.pem"}));
    });
    let r = w.start().await;
    let rep = r.project_now().await;
    assert!(rep["github"].failed.is_empty() && rep["github"].appended > 0, "{:?}", rep["github"]);
    let reqs = w._server.received_requests().await.unwrap();
    let mints: Vec<_> = reqs.iter().filter(|q| q.url.path() == "/app/installations/7890/access_tokens").collect();
    assert_eq!(mints.len(), 1, "minted once and kept for the pass");
    let jwt = mints[0].headers.get("authorization").unwrap().to_str().unwrap();
    assert!(jwt.starts_with("Bearer ey") && jwt.matches('.').count() == 2, "the app JWT is the bearer of the mint");
    let rest: Vec<_> = reqs.iter().filter(|q| q.url.path() != "/app/installations/7890/access_tokens").collect();
    assert!(!rest.is_empty());
    for q in rest {
        assert_eq!(q.headers.get("authorization").unwrap().to_str().unwrap(), "Bearer ghs_minted_by_app", "{} {}", q.method, q.url.path());
    }
    r.shutdown().await;

    // the token and the app together are refused at load
    w.edit_config(|v| v["adapters"]["github"]["token_file"] = "keys/github.token".into());
    let err = sharedcontext::service::config::ServiceConfig::load(&w.dir.path().join("service.json")).err().expect("refused");
    assert!(err.to_string().contains("not both"), "{err}");
}

/// With `body_sections` on, who opened an issue is read from the signer of its GitHub ref. The
/// fixture's refs are signed by this lane's own key, so their issues are still rendered whole (no
/// section); a node with no GitHub ref has no signer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_sections_reads_the_origin_from_the_refs_signer() {
    let w = World::new().await;
    w.edit_config(|c| c["adapters"]["github"]["body_sections"] = json!(true));
    let r = w.start().await;
    let census = Census::load();
    let linked = census.known.get("github").cloned().unwrap_or_default();
    assert!(!linked.is_empty(), "the fixture links issues to GitHub");
    for id in &linked {
        assert_eq!(sharedcontext::service::projection::github_ref_signer(r.store(), id).as_deref(), Some(ADAPTER), "{id}");
    }
    let unlinked = census.human.iter().find(|id| !linked.contains(*id)).unwrap();
    assert_eq!(sharedcontext::service::projection::github_ref_signer(r.store(), unlinked), None);
    // the lane's own last ref is read per signer, with the issue it names and what it owns.
    for id in &linked {
        let own = sharedcontext::service::projection::own_github_ref(r.store(), id, ADAPTER).unwrap_or_else(|| panic!("{id}: the lane's own ref"));
        assert!(!own.external_id.is_empty(), "{id}: {own:?}");
        assert_eq!(sharedcontext::service::projection::own_github_ref(r.store(), id, &"0e".repeat(32)), None, "{id}: no ref by another key");
    }
    assert_eq!(sharedcontext::service::projection::own_github_ref(r.store(), unlinked, ADAPTER), None);

    assert_clean(&r.project_now().await);
    let section = sharedcontext::github::render::SECTION_OPEN_PREFIX;
    for id in linked.iter().filter(|id| !census.changes.contains(*id)) {
        assert_eq!(w.gh.items_for(id), 1, "{id}: rendered whole, as an issue the projector opened");
    }
    let s = w.gh.0.lock().unwrap();
    assert!(s.issues.values().all(|i| !i["body"].as_str().unwrap_or("").contains(section)), "no section on an issue the projector's own key linked");
}

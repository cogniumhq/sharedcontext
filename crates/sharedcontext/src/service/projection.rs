//! The projection loop: outbound projection and periodic reconcile of the human-level layer to
//! GitHub and to the trackers a composing binary plugs in. Under profile `test` they run only
//! against fakes or a loopback GitHub.
//!
//! - **One loop over `events(after_seq)`, one checkpoint per adapter**
//!   (`<data_dir>/ops/adapter-<name>`). A pass reads the events after the adapter's checkpoint,
//!   maps each event's node to the human-level node it shows on (`epic`, `issue`, `change`;
//!   agent-level work rolls up to its nearest human-level ancestor, goals are mirrored and never
//!   projected), projects each such node once, and appends the signed events the projector returns
//!   in `ProjectOutcome.events` (`ref.set`, `adapter.synced`, …). `Duplicate` (an idempotent
//!   resend) counts as done.
//! - An event the adapter's own key signed does not trigger that adapter again (it records the
//!   adapter's own sync); the other adapters' events do, and project to a no-op.
//! - **A failed node is retried with backoff, then parked**. While it is retried it holds the
//!   checkpoint just behind the first event that touched it (the nodes after it re-project as
//!   no-ops); between attempts it waits `backoff_base_ms` · 2^(n-1), at most `backoff_max_ms`,
//!   without being attempted. A rejected append (e.g. `field_not_owned`) counts as a failed
//!   attempt, so the store's reject journal gains at most `max_attempts` rows per node. After
//!   `max_attempts` the node is parked in `<data_dir>/ops/adapter-<name>.parked` (reason, last
//!   error, attempts) and the checkpoint moves past it; `/readyz` lists parked nodes as degraded
//!   detail and stays 200. A parked node is attempted again only when a newer event touches it, or
//!   by a reconcile (GitHub, and the trackers that reconcile); a success unparks it. The retry
//!   state is `<data_dir>/ops/adapter-<name>.retry`.
//! - **One store-backed port per adapter**, each read from `node_view_at`: GitHub's `RefIndex`
//!   (`issue_number` from the node's `ref.set{system: github}`); a tracker plug-in brings its own
//!   (`crate::service::trackers`).
//! - **Trackers other than GitHub are plug-ins** (`crate::service::trackers`), each with its
//!   section `adapters.<name>`: the binary that composes the service registers them; this loop
//!   keeps their checkpoints, retries, parking and health exactly as for GitHub, and calls a
//!   plug-in only to build, project and reconcile.
//! - **Each adapter signs with its own `adapter` key**; the start checks each key's role and that
//!   no two adapters, the system key or a part's key share one.
//! - **Reconcile** every `reconcile_s` for GitHub and for the tracker lanes that reconcile
//!   ([`crate::service::trackers::TrackerLane::reconcile`]); only `ProjectOutcome.events` is
//!   honoured.
//!
//! - **One GitHub instance per repository**: `adapters.github` lists one entry per repository, each
//!   with its own client, adapter key, checkpoint and lane. The first entry's lane keeps the name
//!   `github` (so a single-repo deployment keeps its checkpoint and parked list); every other
//!   entry's lane is `github~<owner>~<repo>`. A lane projects only the nodes that resolve to its
//!   repository (the node's `repo`, else a change's `pr`, else the project's primary repository)
//!   and counts the others in `AdapterReport::other_repo`. A lane whose repository the project does
//!   not list (`project.created`, `project.repo_set`) is not built: each pass fails it with that
//!   reason until the log lists the repository. An instance whose key the registry scopes to its
//!   repository stamps that `repo` on `ref.set` and `change.external_event`; an unscoped key writes
//!   today's shape and is held once the project has two active repositories.
//!
//! The loop runs as one task. It owns the projectors; tests drive it through [`ProjectionHandle`].

use crate::service::config::{read_secret, read_secret_signer, AdaptersSection, ConfigError, RetrySection};
use crate::service::health::Health;
use crate::service::ops;
use crate::service::trackers::{LaneContext, SignFn, TrackerClient, TrackerLane, Trackers};
use serde_json::{json, Value};
use crate::signed::Signer as KeySigner;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use crate::work::{Event, RejectReason};
use crate::mcp::Clock;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use crate::github as gh;
use crate::store::{EventFilter, FjallStore, PortError, SharedContext};

/// The human-level layer, the only kinds a tracker shows as items.
pub const HUMAN_KINDS: &[&str] = &["epic", "issue", "change"];
/// Events read per page of `events(after_seq)`.
const PAGE: usize = 1000;
/// How far a node's parent chain is walked to find its human-level ancestor.
const MAX_DEPTH: usize = 16;

/// The adapters' names, in pass order (GitHub's first lane; further GitHub lanes follow it).

/// The lane name of the `index`-th entry of `adapters.github`: `github` for the first,
/// `github~<owner>~<repo>` (lower case) for the others. `~` cannot occur in a GitHub owner or
/// repository name, so two repositories never share a lane name.
pub fn github_lane(index: usize, g: &crate::service::config::GithubSection) -> String {
    if index == 0 {
        "github".into()
    } else {
        format!("github~{}~{}", g.owner, g.repo).to_lowercase()
    }
}

/// The enabled GitHub entries with their lane names, in config order.
pub fn github_lanes(a: &AdaptersSection) -> Vec<(String, &crate::service::config::GithubSection)> {
    a.github.iter().enumerate().filter(|(_, g)| g.enabled).map(|(i, g)| (github_lane(i, g), g)).collect()
}

/// The adapter keys the config names, read and checked for shape (role checks happen at start).
#[derive(Clone, Default)]
pub struct AdapterKeys {
    /// lane name → key: one per GitHub repository, one per enabled tracker section
    pub keys: BTreeMap<String, KeySigner>,
}

impl AdapterKeys {
    /// Read the key file of every enabled adapter (one per GitHub repository).
    pub fn read(a: &AdaptersSection) -> Result<AdapterKeys, ConfigError> {
        let mut keys = BTreeMap::new();
        for (lane, g) in github_lanes(a) {
            keys.insert(lane, read_secret_signer(g.adapter_key()?)?);
        }
        for (name, t) in a.trackers.iter().filter(|(_, t)| t.enabled) {
            keys.insert(name.clone(), read_secret_signer(t.adapter_key()?)?);
        }
        Ok(AdapterKeys { keys })
    }
}

/// The outcome of one pass (or reconcile) of one adapter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdapterReport {
    /// Nodes projected (or reconciled) in this pass.
    pub nodes: usize,
    /// Events the log took as new.
    pub appended: usize,
    /// Events the log already had (`Duplicate`): done.
    pub duplicates: usize,
    /// Nodes that failed in this pass, with the error (retried later, or parked).
    pub failed: Vec<(String, String)>,
    /// Nodes waiting out their backoff: not attempted in this pass; they hold the checkpoint.
    pub deferred: Vec<String>,
    /// Nodes still being retried after this pass (they hold the checkpoint).
    pub retrying: Vec<String>,
    /// Every parked node of the adapter after this pass.
    pub parked: Vec<String>,
    /// Nodes parked by this pass.
    pub newly_parked: Vec<String>,
    /// Parked nodes that projected again and left the parked list.
    pub unparked: Vec<String>,
    /// The adapter's checkpoint after the pass.
    pub checkpoint: u64,
    /// How often the adapter's client (and its rate limiter) was built since start: 1, however
    /// often the projector was rebuilt.
    pub client_builds: usize,
    /// How often the adapter's projector was built since start (rebuilt after a failure).
    pub projector_builds: usize,
    /// GitHub lanes: touched nodes that resolve to another repository than the lane's,
    /// left to that repository's lane (or to none, when no instance holds it).
    pub other_repo: usize,
}

/// A node being retried (`ops/adapter-<name>.retry`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RetryEntry {
    pub attempts: u32,
    /// The first event that touched the node: the checkpoint stays just behind it.
    pub first_seq: u64,
    pub next_at_ms: u64,
    pub last_error: String,
}

/// A parked node (`ops/adapter-<name>.parked`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ParkedEntry {
    /// `rejected` (the log refused an event the adapter returned) or `failed` (the projection
    /// itself failed: the tracker, the projector, a store read)
    pub reason: String,
    pub last_error: String,
    pub attempts: u32,
    pub first_seq: u64,
    /// The newest event on the node that was attempted; only a newer one retries it.
    pub seen_seq: u64,
    pub parked_at_ms: u64,
}

pub fn retry_name(adapter: &str) -> String {
    format!("adapter-{adapter}.retry")
}
pub fn parked_name(adapter: &str) -> String {
    format!("adapter-{adapter}.parked")
}
/// The file that records which repository a GitHub lane's checkpoint, retry and parked files
/// belong to (its repo key): written on the lane's first pass, checked on every pass after.
pub fn repo_name(adapter: &str) -> String {
    format!("adapter-{adapter}.repo")
}

/// The parked list of one adapter, as written under `<data_dir>/ops/`.
pub fn read_parked(data_dir: &std::path::Path, adapter: &str) -> std::io::Result<BTreeMap<String, ParkedEntry>> {
    ops::read_json(data_dir, &parked_name(adapter))
}

fn is_reject(e: &str) -> bool {
    e.starts_with("rejected:")
}

/// The most failed nodes whose causes one log line carries (the ids are all in `failed`).
pub const LOGGED_CAUSES: usize = 20;

/// A report's failures for a log line: `error` is the pass's own failure, else the first failed
/// node's (`<node>: <cause>`); `errors` maps each failed node to its cause (at most
/// [`LOGGED_CAUSES`]). Each cause is [`crate::service::log::cause`]: a GitHub refusal keeps its status,
/// call and message.
fn logged_causes(r: &AdapterReport) -> (Option<String>, serde_json::Map<String, Value>) {
    let pass = r.failed.iter().find(|(n, _)| n == "-").map(|(_, e)| crate::service::log::cause(e));
    let nodes: Vec<&(String, String)> = r.failed.iter().filter(|(n, _)| n != "-").collect();
    let first = nodes.first().map(|(n, e)| format!("{n}: {}", crate::service::log::cause(e)));
    let errors = nodes.iter().take(LOGGED_CAUSES).map(|(n, e)| (n.clone(), json!(crate::service::log::cause(e)))).collect();
    (pass.or(first), errors)
}

/// The `adapter_pass` line of a pass that appended, failed, parked or unparked; `None` for a
/// quiet pass. Its `error` and `errors` carry the causes (`logged_causes`), so a node that
/// failed and parked is logged with its cause, not with `"error": null`.
pub fn adapter_pass_line(name: &str, r: &AdapterReport) -> Option<Value> {
    if r.appended == 0 && r.failed.is_empty() && r.newly_parked.is_empty() && r.unparked.is_empty() {
        return None;
    }
    let failed: Vec<&str> = r.failed.iter().map(|(n, _)| n.as_str()).collect();
    let (error, errors) = logged_causes(r);
    Some(json!({"adapter": name, "nodes": r.nodes, "appended": r.appended, "duplicates": r.duplicates, "failed": failed, "retrying": r.retrying.len(), "newly_parked": r.newly_parked, "unparked": r.unparked, "parked": r.parked.len(), "checkpoint": r.checkpoint, "error": error, "errors": errors}))
}

/// The `adapter_reconcile` line of a reconcile that appended or failed; `None` for a quiet one. A
/// parked node is retried by a reconcile, so its cause is logged here too.
pub fn adapter_reconcile_line(name: &str, r: &AdapterReport) -> Option<Value> {
    if r.appended == 0 && r.failed.is_empty() {
        return None;
    }
    let failed: Vec<&str> = r.failed.iter().map(|(n, _)| n.as_str()).collect();
    let (error, errors) = logged_causes(r);
    Some(json!({"adapter": name, "nodes": r.nodes, "appended": r.appended, "duplicates": r.duplicates, "failed": failed, "error": error, "errors": errors}))
}

/// One report per enabled adapter.
pub type PassReport = BTreeMap<String, AdapterReport>;

/// Append an adapter's events in order. Returns `(new, duplicates)`.
///
/// `Duplicate` (an exact resend) is done, and so is a `duplicate` reject: the log already holds an
/// event of this key under the event's client id. The adapters' client ids are deterministic per
/// fact (type, node, external id, version or delivery id), and a resend signed later differs from
/// the first only in `created_at` (the clock at signing): a GitHub redelivery, which carries the
/// first delivery's id minutes or days later, or a re-read of the same version. Its event id
/// differs, so core refuses it `duplicate` instead of answering `Duplicate`, and the redelivery
/// must not be answered 500. It is counted as a duplicate; the store journals the reject, one row
/// per such resend. Any other reject stops at that event.
pub fn append_events(store: &FjallStore, events: &[Event]) -> Result<(usize, usize), PortError> {
    let (mut new, mut dup) = (0, 0);
    for e in events {
        let raw = serde_json::to_string(e).map_err(|e| PortError::Backend(e.to_string()))?;
        match store.append(&raw) {
            Ok(a) if a.new => new += 1,
            Ok(_) => dup += 1,
            Err(PortError::Reject(r)) if r.reason == RejectReason::Duplicate => dup += 1,
            Err(e) => return Err(e),
        }
    }
    Ok((new, dup))
}

/// The human-level node an event on `node` shows on: itself, or its nearest human-level
/// ancestor (agent-level work rolls up). Goals and unknown nodes: none.
fn human_target(store: &FjallStore, node: &str) -> Option<String> {
    let mut id = node.to_string();
    for _ in 0..MAX_DEPTH {
        let e = store.node_state_entry(&id).ok()??;
        if e.node.kind == "goal" {
            return None;
        }
        if HUMAN_KINDS.contains(&e.node.kind.as_str()) {
            return Some(id);
        }
        id = e.node.parent.clone()?;
    }
    None
}

/// The human-level nodes touched after `after` by any key but `own`: node → (the first seq, the
/// last seq) that touched it. Also returns the last seq scanned.
/// node → (first seq, last seq) that touched it.
type Touched = BTreeMap<String, (u64, u64)>;

fn changed_nodes(store: &FjallStore, after: u64, own: &str) -> Result<(Touched, u64), String> {
    let mut out: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut at = after;
    loop {
        let page = store.events(at, &EventFilter { limit: Some(PAGE), ..Default::default() }).map_err(|e| e.to_string())?;
        for r in &page.events {
            if r.pubkey() == Some(own) {
                continue;
            }
            // agent-level work (the execution vocabulary, a lesson, an event marked `agent`)
            // re-renders nothing. Such events reach the log only with the policy switch
            // `execution.vocabulary` on
            let content = r.event.get("content").and_then(Value::as_str).unwrap_or("");
            if r.event_type().is_some_and(|x| crate::work::execution::is_agent_level(x, content)) {
                continue;
            }
            if let Some(t) = r.node_id().and_then(|n| human_target(store, n)) {
                out.entry(t).or_insert((r.seq, r.seq)).1 = r.seq;
            }
        }
        let progressed = page.next_after_seq > at;
        at = page.next_after_seq.max(at);
        if page.events.is_empty() || at >= page.head_seq || !progressed {
            return Ok((out, at));
        }
    }
}

/// Every human-level node (for reconcile), by id.
fn human_nodes(store: &FjallStore) -> Result<Vec<String>, String> {
    let dump = store.node_state_dump().map_err(|e| e.to_string())?;
    Ok(dump.into_iter().filter(|(_, e)| HUMAN_KINDS.contains(&e.node.kind.as_str())).map(|(id, _)| id).collect())
}

fn view_value(store: &FjallStore, node: &str, now_s: u64) -> Result<Option<Value>, String> {
    store.node_view_at(node, now_s).map_err(|e| e.to_string())
}

fn signer_for(key: &KeySigner) -> SignFn {
    let key = key.clone();
    Arc::new(move |e: &Event| {
        if e.pubkey != *key.pubkey() {
            return Err(format!("event pubkey {} is not the adapter key", e.pubkey));
        }
        Ok(key.sign(e.unsigned()).sig)
    })
}

// ---- the store-backed ports -----------------------------------------------------------------

/// GitHub's `RefIndex`: a node's issue number from its folded `ref.set{system: github}`.
struct StoreRefIndex {
    store: Arc<FjallStore>,
    clock: Clock,
    slug: String,
}

impl gh::outbound::RefIndex for StoreRefIndex {
    fn issue_number(&self, node_id: &str) -> Option<u64> {
        let v = view_value(&self.store, node_id, self.clock.now_s()).ok()??;
        let view = gh::NodeView::from_value(&v).ok()?;
        let (o, r, n) = gh::client::parse_external_id(&view.github_ref()?.external_id)?;
        (format!("{o}/{r}") == self.slug).then_some(n)
    }
}

/// GitHub's `RefSigners`: the key that signed a node's last
/// `ref.set{system: github}`, from the node's events.
struct StoreRefSigners {
    store: Arc<FjallStore>,
}

impl gh::outbound::RefSigners for StoreRefSigners {
    fn github_ref_signer(&self, node_id: &str) -> Option<String> {
        github_ref_signer(&self.store, node_id)
    }

    fn own_github_ref(&self, node_id: &str, pubkey: &str) -> Option<gh::outbound::OwnGithubRef> {
        own_github_ref(&self.store, node_id, pubkey)
    }
}

/// The last stored `ref.set{system: github}` for `node_id` signed by `pubkey`: the
/// projector's own claim on the node's issue, which a later ref.set from another signer does not
/// change.
pub fn own_github_ref(store: &FjallStore, node_id: &str, pubkey: &str) -> Option<gh::outbound::OwnGithubRef> {
    let events = store.node_history(node_id).ok()?;
    events.into_iter().rev().map(|s| s.event).filter(|e| e.pubkey == pubkey && e.event_type() == Some("ref.set")).find_map(|e| {
        let c = serde_json::from_str::<Value>(&e.content).ok()?;
        if c.get("system").and_then(Value::as_str) != Some("github") {
            return None;
        }
        Some(gh::outbound::OwnGithubRef {
            external_id: c.get("external_id").and_then(Value::as_str).unwrap_or_default().to_string(),
            fields_owned: c
                .get("fields_owned")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default(),
        })
    })
}

/// The pubkey of `node_id`'s last stored `ref.set{system: github}` (the one the fold keeps), if any.
pub fn github_ref_signer(store: &FjallStore, node_id: &str) -> Option<String> {
    let events = store.node_history(node_id).ok()?;
    events.into_iter().rev().map(|s| s.event).find(|e| {
        e.event_type() == Some("ref.set")
            && serde_json::from_str::<Value>(&e.content).ok().is_some_and(|c| c.get("system").and_then(Value::as_str) == Some("github"))
    }).map(|e| e.pubkey)
}

// ---- the lanes --------------------------------------------------------------------------------

struct GithubLane {
    projector: Arc<gh::Projector>,
    /// the lane's author and client, for the webhook intake: a delivery's events are signed
    /// by the lane's own adapter key, and its re-reads go through the lane's own client
    author: gh::EventAuthor,
    client: Arc<gh::GitHubClient>,
    /// the repo key of the lane's repository
    repo_key: String,
    /// whether its author stamps `repo` (its key is scoped to the repository)
    stamps_repo: bool,
    /// a single-repo tenant's one lane: projects every node, as a single-repo deployment always did
    all_nodes: bool,
}

/// What one `adapters.github` entry is built against: its repository and whether it projects every
/// node. A single-repo tenant (one entry, at most one listed repository) keeps the single-repo
/// behaviour, so its config does not change: the lane is built whatever the header lists (a project
/// created without `repo` lists none) and projects every node, and an entry without `host` takes
/// the host of `project.created.repo` (a tenant on another host). Otherwise the entry's own
/// repository, which the project must list.
pub(crate) struct LanePlan {
    pub repo: crate::work::types::Repo,
    pub all_nodes: bool,
}

pub(crate) fn lane_plan(entries: usize, listed: &[crate::work::types::Repo], g: &crate::service::config::GithubSection) -> LanePlan {
    let mut repo = g.repo();
    let single = entries == 1 && listed.len() <= 1;
    if single && g.host.is_none() {
        if let Some(h) = listed.first().map(|r| r.host.clone()).filter(|h| !h.is_empty()) {
            repo.host = h;
        }
    }
    LanePlan { repo, all_nodes: single }
}

/// sharedcontext/1.3, the start check: each enabled `adapters.github` entry with a `repo_id`
/// whose repository the project lists with another `repo_id`, with the reason. The service refuses
/// to start on any (another repository now holds that name). An entry or a listing without an id
/// is checked by key only. A listing that changes after start (a steward's `project.repo_set`) is
/// met by the projection pass, which holds that lane with the same reason.
pub(crate) fn repo_id_mismatches(a: &AdaptersSection, info: &crate::work::fold::ProjectInfo) -> Vec<String> {
    let listed: Vec<crate::work::types::Repo> = info.repo_list().iter().map(|r| r.repo()).collect();
    let lanes = github_lanes(a);
    let entries = lanes.len();
    let mut out = Vec::new();
    for (lane, g) in lanes {
        let Some(c) = g.repo_id.as_deref() else { continue };
        let repo_key = lane_plan(entries, &listed, g).repo.key();
        if let Some(l) = info.repo_list().iter().find(|r| r.key() == repo_key).and_then(|r| r.repo_id.clone()) {
            if l != c {
                out.push(format!("the {lane} entry's repo_id {c} is not the repo_id {l} the project lists for {repo_key}: another repository now holds that name (sharedcontext/1.3)"));
            }
        }
    }
    out
}

/// What a lane needs before its projector can be built (the project id comes from the log).
struct Pending {
    adapters: AdaptersSection,
    keys: AdapterKeys,
    /// the tracker plug-ins the binary registered (`crate::service::trackers`)
    trackers: Trackers,
    /// lane → the GitHub token of that entry (entries without `app`)
    github_tokens: BTreeMap<String, String>,
    /// lane → the entry's app installation, which mints and refreshes its token
    github_apps: BTreeMap<String, Arc<gh::app_auth::AppInstallation>>,
}

/// The projection loop's state: built lazily, once the log has a project.
pub struct Projection {
    store: Arc<FjallStore>,
    clock: Clock,
    data_dir: PathBuf,
    health: Arc<Health>,
    spec: Pending,
    /// every enabled lane has a projector (a lane is dropped and rebuilt after a failure)
    built: bool,
    keys: AdapterKeys,
    retry: RetrySection,
    /// The adapters' clients and limiters, built once and kept across projector rebuilds:
    /// GitHub's write budget; a tracker plug-in keeps its own client (and limiter).
    clients: Clients,
    /// lane → GitHub instance, one per repository
    github: BTreeMap<String, GithubLane>,
    /// GitHub lanes not built because the project does not list their repository: lane → reason
    unlisted: BTreeMap<String, String>,
    /// the project's repo keys, primary first (`repos`, or `repo` read as `repos[0]`)
    repos: Vec<String>,
    /// lane → a built tracker lane (`adapters.<name>`), from its plug-in
    tracker_lanes: BTreeMap<String, Arc<dyn TrackerLane>>,
    /// the GitHub webhook intake's secret (`adapters.github_webhook`); `None`: off
    webhook_secret: Option<Vec<u8>>,
    /// webhook deliveries dropped since start, by reason (`not_listed`, `no_instance`,
    /// `id_mismatch`, `bad_signature`, …); `/readyz` shows them under the `github_webhook` component
    webhook_dropped: BTreeMap<String, u64>,
}

#[derive(Default)]
struct Clients {
    github: BTreeMap<String, Arc<gh::GitHubClient>>,
    /// a tracker lane's client, kept across its lane's rebuilds (its plug-in alone knows the type)
    trackers: BTreeMap<String, Option<TrackerClient>>,
    /// adapter → (client builds, projector builds) since start
    builds: BTreeMap<String, (usize, usize)>,
}

impl Clients {
    fn built(&mut self, name: &str, client: bool) {
        let e = self.builds.entry(name.to_string()).or_default();
        if client {
            e.0 += 1;
        }
        e.1 += 1;
    }
}

/// Check (or, on a lane's first pass, record) that the lane's ops state belongs to `repo_key`.
/// State written by a single-repo service has no record: it is the single entry's, and is adopted.
fn own_repo(data_dir: &std::path::Path, lane: &str, repo_key: &str) -> Result<(), String> {
    let file = repo_name(lane);
    match ops::read_json::<Option<String>>(data_dir, &file).map_err(|e| format!("ops state: {e}"))? {
        Some(k) if k == repo_key => Ok(()),
        Some(k) => Err(format!(
            "the {lane} lane's checkpoint belongs to repository {k}, but its entry names {repo_key}: \
             was adapters.github reordered? Put {k} back in that place, or remove ops/adapter-{lane}.* to replay from the start"
        )),
        None => ops::write_json(data_dir, &file, &Some(repo_key)).map_err(|e| format!("ops state: {e}")),
    }
}

/// The checkpoint file of one adapter under `<data_dir>/ops/`.
pub fn checkpoint_name(adapter: &str) -> String {
    format!("adapter-{adapter}")
}

impl Projection {
    /// `None` when no adapter is enabled.
    pub fn new(store: Arc<FjallStore>, clock: Clock, data_dir: PathBuf, health: Arc<Health>, adapters: &AdaptersSection, trackers: Trackers) -> Result<Option<Projection>, ConfigError> {
        let keys = AdapterKeys::read(adapters)?;
        if keys.keys.is_empty() {
            return Ok(None);
        }
        let mut github_tokens = BTreeMap::new();
        let mut github_apps = BTreeMap::new();
        for (lane, g) in github_lanes(adapters) {
            match &g.app {
                None => {
                    github_tokens.insert(lane, read_secret(g.token()?)?);
                }
                Some(a) => {
                    let pem = read_secret(a.private_key()?)?;
                    let c = clock.clone();
                    let app = gh::app_auth::AppInstallation::new(&g.base_url, &a.app_id, &a.installation_id, &pem)
                        .map_err(|e| ConfigError::Invalid(format!("adapters.github.app ({}/{}): {e}", g.owner, g.repo)))?
                        .with_clock(Arc::new(move || c.now_s()));
                    github_apps.insert(lane, Arc::new(app));
                }
            }
        }
        let webhook_secret = match adapters.github_webhook.as_ref().filter(|w| w.enabled) {
            Some(w) => Some(read_secret(w.secret()?)?.into_bytes()),
            None => None,
        };
        for name in keys.keys.keys() {
            health.adapter_enabled(name);
        }
        Ok(Some(Projection {
            store,
            clock,
            data_dir,
            health,
            spec: Pending { adapters: adapters.clone(), keys: keys.clone(), trackers, github_tokens, github_apps },
            built: false,
            keys,
            retry: adapters.retry.clone(),
            clients: Clients::default(),
            github: BTreeMap::new(),
            unlisted: BTreeMap::new(),
            repos: vec![],
            tracker_lanes: BTreeMap::new(),
            webhook_secret,
            webhook_dropped: BTreeMap::new(),
        }))
    }

    /// Build the projectors once the log has a project (an empty `data_dir` has none until the
    /// steward bootstraps it). Returns whether they are built.
    fn ensure_built(&mut self) -> Result<bool, String> {
        let Some(info) = self.store.project_info().map_err(|e| e.to_string())? else { return Ok(false) };
        // the GitHub lanes are looked at on every pass (two cheap `meta` reads): a lane waits
        // while the project does not list its repository, and a lane whose key's registry scope
        // changed since it was built (a steward's `project.policy_set`) is built again,
        // so it stamps `repo` exactly when its key is scoped
        let registry = self.store.current_registry().map_err(|e| e.to_string())?;
        self.build_github(&info, &registry)?;
        if self.built {
            return Ok(true);
        }
        let p = &self.spec;
        let project_id = info.id.clone();
        let clock = self.clock.clone();
        let created_at: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(move || clock.now_s());
        for (name, t) in &p.adapters.trackers {
            let (Some(t), Some(key)) = (Some(t).filter(|t| t.enabled), p.keys.keys.get(name)) else { continue };
            if self.tracker_lanes.contains_key(name) {
                continue;
            }
            let plugin = p.trackers.get(name).ok_or_else(|| format!("no {name} plug-in in this build"))?.clone();
            let ctx = LaneContext {
                store: self.store.clone(),
                clock: self.clock.clone(),
                project_id: project_id.clone(),
                pubkey: key.pubkey().clone(),
                sign: signer_for(key),
                created_at: created_at.clone(),
            };
            let slot = self.clients.trackers.entry(name.to_string()).or_default();
            let had = slot.is_some();
            let lane = plugin.build(ctx, t, slot)?;
            let new_client = !had && slot.is_some();
            self.clients.built(name, new_client);
            self.tracker_lanes.insert(name.to_string(), lane);
        }
        self.built = true;
        Ok(true)
    }

    /// The GitHub lanes, one per `adapters.github` entry: built for a repository the project lists
    /// (`project.created`, `project.repo_set`; a single `repo` is read as `repos[0]`; a single-repo
    /// tenant's one entry is built as before, see [`lane_plan`]), else held in `unlisted` with the
    /// reason, which each pass reports as that lane's failure. A lane's key decides what it stamps:
    /// a key the registry scopes to the entry's repository stamps `repo` on `ref.set` and
    /// `change.external_event`; a key scoped to another repository is refused; an unscoped (or
    /// `"*"`) key writes today's shape while the project has one active repository and is refused
    /// once it has two.
    fn build_github(&mut self, info: &crate::work::fold::ProjectInfo, registry: &crate::signed::Registry) -> Result<(), String> {
        self.repos = info.repo_list().iter().map(|r| r.key()).collect();
        let active = info.active_repo_count();
        self.unlisted.clear();
        let p = &self.spec;
        let listed: Vec<crate::work::types::Repo> = info.repo_list().iter().map(|r| r.repo()).collect();
        let lanes = github_lanes(&p.adapters);
        let entries = lanes.len();
        for (lane, g) in lanes {
            let Some(key) = p.keys.keys.get(&lane) else { continue };
            let plan = lane_plan(entries, &listed, g);
            let repo_key = plan.repo.key();
            let scope = registry.actors.get(key.pubkey()).and_then(|a| a.repo.clone()).filter(|k| k != crate::work::multirepo::ANY_REPO);
            let refused = if !plan.all_nodes && !self.repos.contains(&repo_key) {
                // one instance per listed repository: refused until the log lists it
                Some(format!("{}; the project lists {:?} (project.created, project.repo_set)", gh::Unrouted::NotListed(repo_key.clone()), self.repos))
            } else {
                match &scope {
                    Some(k) if *k != repo_key => Some(format!("the {lane} adapter key is scoped to repository {k} in the registry, but its entry names {repo_key}")),
                    None if active > 1 => Some(format!("the {lane} adapter key has no repository scope in the registry and the project has {active} active repositories: a steward's project.policy_set gives it repo {repo_key}")),
                    _ => None,
                }
            };
            // sharedcontext/1.3: an entry bound to a repo_id runs only on the repository listed
            // with that id; one listed without an id, or an entry without one, is checked by key only
            let listed_id = info.repo_list().iter().find(|r| r.key() == repo_key).and_then(|r| r.repo_id.clone());
            let refused = refused.or_else(|| match (g.repo_id.as_deref(), listed_id.as_deref()) {
                (Some(c), Some(l)) if c != l => Some(format!("the {lane} entry's repo_id {c} is not the repo_id {l} the project lists for {repo_key}: another repository now holds that name")),
                _ => None,
            });
            if let Some(why) = refused {
                self.github.remove(&lane);
                self.unlisted.insert(lane, why);
                continue;
            }
            let stamp = scope.is_some();
            if self.github.get(&lane).is_some_and(|l| l.stamps_repo == stamp && l.all_nodes == plan.all_nodes && l.repo_key == repo_key) {
                continue;
            }
            let new_client = !self.clients.github.contains_key(&lane);
            if new_client {
                let mut cc = gh::ClientConfig::new(&g.base_url, p.github_tokens.get(&lane).map(String::as_str).unwrap_or_default(), &g.owner, &g.repo);
                if let Some(w) = g.writes_per_minute {
                    cc.limits.writes_per_window = w.max(1);
                }
                let clock = self.clock.clone();
                let mut c = gh::GitHubClient::new(cc).map_err(|e| e.to_string())?.with_clock(Arc::new(move || clock.now_s()));
                if let Some(app) = p.github_apps.get(&lane) {
                    c = c.with_app(app.clone());
                }
                let c = Arc::new(c);
                self.clients.github.insert(lane.clone(), c);
            }
            self.clients.built(&lane, new_client);
            let client = self.clients.github.get(&lane).cloned().expect("built above");
            let slug = client.repo_slug();
            let sign = signer_for(key);
            let clock = self.clock.clone();
            let author = gh::EventAuthor {
                pubkey: key.pubkey().clone(),
                project_id: info.id.clone(),
                signer: Arc::new(move |e: &Event| sign(e).map_err(gh::events::SignError)),
                clock: Arc::new(move || clock.now_s()),
                repo: stamp.then(|| plan.repo.clone()),
            };
            let index = Arc::new(StoreRefIndex { store: self.store.clone(), clock: self.clock.clone(), slug });
            let mut projector = gh::Projector::new(client.clone(), gh::RenderConfig::default(), author.clone(), index);
            if g.body_sections {
                projector = projector.with_body_sections(Arc::new(StoreRefSigners { store: self.store.clone() }));
            }
            self.github.insert(lane, GithubLane { projector: Arc::new(projector), author, client, repo_key, stamps_repo: stamp, all_nodes: plan.all_nodes });
        }
        Ok(())
    }

    /// One GitHub webhook delivery. Routed by the repository it names to the lane of that
    /// repository (by repo key; with sharedcontext/1.3, a lane whose entry has a `repo_id` takes
    /// only that repository id), verified against the intake's secret, mapped by the
    /// adapter's handler and appended, signed by the lane's adapter key. Returns the answer and
    /// the re-reads to run after it. A delivery no lane takes is dropped and counted. An answer
    /// that takes nothing for a fault on this side is a log line ([`webhook_failure_line`]).
    pub async fn deliver(&mut self, d: WebhookDelivery) -> (WebhookAnswer, Vec<(String, gh::ReReadJob)>) {
        let (event, delivery) = (d.event.clone(), d.delivery_id.clone());
        let mut signed = false;
        let (answer, jobs) = self.deliver_one(d, &mut signed).await;
        if let Some((level, fields)) = webhook_failure_line(&event, &delivery, signed, &answer) {
            if level == "error" {
                crate::service::log::error("github_webhook_failed", fields)
            } else {
                crate::service::log::warn("github_webhook_failed", fields)
            }
        }
        (answer, jobs)
    }

    /// `signed` is set once the body's signature is verified: a line written before then carries no
    /// header value.
    async fn deliver_one(&mut self, d: WebhookDelivery, signed: &mut bool) -> (WebhookAnswer, Vec<(String, gh::ReReadJob)>) {
        let Some(secret) = self.webhook_secret.clone() else {
            return (WebhookAnswer { status: 404, body: json!({"error": "not found"}) }, vec![]);
        };
        let accepted = |body: Value| WebhookAnswer { status: 202, body };
        if d.delivery_id.is_empty() || d.event.is_empty() {
            return (WebhookAnswer { status: 400, body: json!({"error": "X-GitHub-Event and X-GitHub-Delivery are required"}) }, vec![]);
        }
        // the signature first: nothing about an unsigned body is read or counted by repository
        let Some(sig) = d.signature.as_deref() else {
            self.drop_delivery("bad_signature");
            return (WebhookAnswer { status: 401, body: json!({"error": "missing X-Hub-Signature-256"}) }, vec![]);
        };
        if gh::inbound::verify_signature(&secret, &d.body, sig).is_err() {
            self.drop_delivery("bad_signature");
            return (WebhookAnswer { status: 401, body: json!({"error": "bad signature"}) }, vec![]);
        }
        *signed = true;
        // the signature covers the body, not the headers: GitHub's shapes only, so neither header
        // can carry anything else into an event's `ref`, `source.id` or client id
        if let Some(why) = header_refusal(&d.event, &d.delivery_id) {
            return (WebhookAnswer { status: 400, body: json!({"error": why}) }, vec![]);
        }
        let payload: Value = match serde_json::from_slice(&d.body) {
            Ok(v) => v,
            Err(_) => return (WebhookAnswer { status: 400, body: json!({"error": "the body is not JSON"}) }, vec![]),
        };
        if d.event == "ping" {
            return (accepted(json!({"ignored": "ping"})), vec![]);
        }
        match self.ensure_built() {
            Ok(true) => {}
            Ok(false) => return (WebhookAnswer::unavailable("the log has no project yet"), vec![]),
            Err(e) => return (WebhookAnswer::unavailable(&e), vec![]),
        }
        // route: by repo key, with each entry's repo_id bound
        let mut inst: gh::Instances<String> = gh::Instances::new(self.repos.clone());
        let entries: Vec<(String, crate::service::config::GithubSection)> = github_lanes(&self.spec.adapters).into_iter().map(|(l, g)| (l, g.clone())).collect();
        for (lane, l) in &self.github {
            let _ = inst.insert(&l.repo_key, lane.clone());
            if let Some(id) = entries.iter().find(|(n, _)| n == lane).and_then(|(_, g)| g.repo_id.clone()) {
                inst.bind_repo_id(&l.repo_key, &id);
            }
        }
        let host = entries.first().map(|(_, g)| g.repo().host).unwrap_or_else(|| gh::repos::DEFAULT_HOST.to_string());
        let lane = match inst.route_delivery(&host, &payload) {
            Ok(l) => l.clone(),
            Err(why) => {
                let reason = match &why {
                    gh::Unrouted::NotListed(_) => "not_listed",
                    gh::Unrouted::NoInstance(_) => "no_instance",
                    gh::Unrouted::IdMismatch(..) => "id_mismatch",
                };
                self.drop_delivery(reason);
                return (accepted(json!({"dropped": reason, "why": why.to_string()})), vec![]);
            }
        };
        let Some(l) = self.github.get(&lane) else { return (WebhookAnswer::unavailable("lane not built"), vec![]) };
        let (author, store, now_s) = (l.author.clone(), self.store.clone(), self.clock.now_s());
        let views = match tokio::task::spawn_blocking(move || -> Result<Vec<gh::NodeView>, String> {
            let mut out = vec![];
            for id in human_nodes(&store)? {
                if let Some(v) = view_value(&store, &id, now_s)? {
                    if let Ok(nv) = gh::NodeView::from_value(&v) {
                        out.push(nv);
                    }
                }
            }
            Ok(out)
        })
        .await
        {
            Ok(Ok(v)) => v,
            _ => return (WebhookAnswer::unavailable("reading the log failed"), vec![]),
        };
        let resolver = Arc::new(gh::SnapshotResolver::from_views(views.iter()));
        let handler = gh::WebhookHandler::new(secret, author, resolver);
        let delivery = gh::Delivery { event: &d.event, delivery_id: &d.delivery_id, signature: Some(sig), body: &d.body };
        let out = match handler.handle(&delivery) {
            Ok(o) => o,
            Err(gh::inbound::InboundError::BadSignature | gh::inbound::InboundError::MissingHeader(_)) => {
                self.drop_delivery("bad_signature");
                return (WebhookAnswer { status: 401, body: json!({"error": "bad signature"}) }, vec![]);
            }
            Err(gh::inbound::InboundError::BadJson(_)) => return (WebhookAnswer { status: 400, body: json!({"error": "the body is not JSON"}) }, vec![]),
            Err(e) => return (WebhookAnswer { status: 500, body: json!({"error": e.to_string()}) }, vec![]),
        };
        let (store, events) = (self.store.clone(), out.events.clone());
        let appended = tokio::task::spawn_blocking(move || append_events(&store, &events)).await;
        let (new, dup) = match appended {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return (WebhookAnswer { status: 500, body: json!({"error": format!("append: {e}")}) }, vec![]),
            Err(e) => return (WebhookAnswer { status: 500, body: json!({"error": e.to_string()}) }, vec![]),
        };
        crate::service::log::info("github_webhook", json!({"lane": lane, "github_event": crate::service::log::header_value(&d.event), "delivery": crate::service::log::header_value(&d.delivery_id), "appended": new, "duplicates": dup, "rereads": out.rereads.len(), "ignored": out.ignored}));
        let jobs = out.rereads.into_iter().map(|j| (lane.clone(), j)).collect();
        (accepted(json!({"lane": lane, "appended": new, "duplicates": dup, "ignored": out.ignored})), jobs)
    }

    fn drop_delivery(&mut self, reason: &str) {
        *self.webhook_dropped.entry(reason.to_string()).or_default() += 1;
        crate::service::log::warn("github_webhook_dropped", json!({"reason": reason}));
        self.health.webhook_dropped(&self.webhook_dropped);
    }

    /// Fetch after notify: re-read each entity a delivery named, through its lane's client,
    /// and append what the re-read returns (`adapter.synced{in}`, a corrective
    /// `change.external_event`). A failed re-read is logged; the next reconcile heals it.
    pub async fn run_rereads(&mut self, jobs: Vec<(String, gh::ReReadJob)>) {
        for (lane, job) in jobs {
            let Some(l) = self.github.get(&lane) else { continue };
            let (client, author) = (l.client.clone(), l.author.clone());
            let (store, id, now_s) = (self.store.clone(), job.node_id.clone(), self.clock.now_s());
            let v = tokio::task::spawn_blocking(move || view_value(&store, &id, now_s)).await.ok().and_then(|r| r.ok()).flatten();
            let known = v.as_ref().and_then(|v| gh::NodeView::from_value(v).ok()).map(|nv| gh::inbound::Known {
                external_version: nv.refs.get("github").and_then(|r| r.synced.as_ref()).and_then(|s| s.external_version.clone()),
                head_sha: nv.head_sha.clone(),
                pr_status: nv.pr_status.clone(),
            }).unwrap_or_default();
            match gh::inbound::reread(&client, &author, &job, &known).await {
                Ok(o) if !o.events.is_empty() => {
                    let store = self.store.clone();
                    if let Ok(Err(e)) = tokio::task::spawn_blocking(move || append_events(&store, &o.events)).await {
                        crate::service::log::warn("github_webhook_reread", json!({"lane": lane, "node": job.node_id, "error": crate::service::log::cause(&format!("append: {e}"))}));
                    }
                }
                Ok(_) => {}
                Err(e) => crate::service::log::warn("github_webhook_reread", json!({"lane": lane, "node": job.node_id, "error": crate::service::log::cause(&e.to_string())})),
            }
        }
    }

    fn own_key(&self, name: &str) -> String {
        self.keys.keys.get(name).map(|k| k.pubkey().clone()).unwrap_or_default()
    }

    /// Lane names in pass order: the GitHub lanes (config order), then the tracker lanes (name order).
    fn lanes(&self) -> Vec<String> {
        let mut out: Vec<String> = github_lanes(&self.spec.adapters).into_iter().map(|(l, _)| l).collect();
        out.extend(self.spec.adapters.trackers.keys().cloned());
        out.retain(|n| self.keys.keys.contains_key(n));
        out
    }

    /// One pass of every enabled adapter: the GitHub lanes, then the tracker lanes in name order.
    pub async fn pass(&mut self) -> PassReport {
        let mut out = PassReport::new();
        match self.ensure_built() {
            Ok(true) => {}
            Ok(false) => return out,
            Err(e) => {
                for name in self.keys.keys.keys() {
                    self.health.adapter_pass(name, Some(e.clone()));
                }
                return out;
            }
        }
        for name in self.lanes() {
            let r = match self.unlisted.get(&name) {
                Some(why) => AdapterReport { failed: vec![("-".into(), why.clone())], ..Default::default() },
                None => self.pass_one(&name).await,
            };
            self.report_health(&name, &r);
            out.insert(name, r);
        }
        out
    }

    /// Readiness from a pass: 503 while a node is being retried (or the pass itself failed);
    /// parked nodes are degraded detail only.
    fn report_health(&self, name: &str, r: &AdapterReport) {
        let pass_err = r.failed.iter().find(|(n, _)| n == "-").map(|(_, e)| e.clone());
        let retry_err = r.retrying.first().map(|n| {
            let e = r.failed.iter().find(|(m, _)| m == n).map(|(_, e)| e.as_str()).unwrap_or("waiting out its backoff");
            format!("{} node(s) retrying; {n}: {e}", r.retrying.len())
        });
        let failed_nodes = r.failed.iter().filter(|(n, _)| n != "-").count();
        if pass_err.is_some() {
            self.health.adapter_pass_failed(name);
        }
        self.health.adapter_counts(name, failed_nodes, r.retrying.len());
        // a pass that did something, or failed, is a log line (ids, counts and causes)
        if let Some(fields) = adapter_pass_line(name, r) {
            if r.failed.is_empty() { crate::service::log::info("adapter_pass", fields) } else { crate::service::log::warn("adapter_pass", fields) }
        }
        self.health.adapter_pass(name, pass_err.or(retry_err));
        self.health.adapter_parked(name, r.parked.clone());
    }

    async fn pass_one(&mut self, name: &str) -> AdapterReport {
        let mut rep = AdapterReport::default();
        let data_dir = self.data_dir.clone();
        // a GitHub lane's ops state follows its lane name, and the first
        // entry is always `github`; a reordered `adapters.github` would hand one repository's
        // checkpoint to another. The state names its repository; a mismatch holds the lane.
        if let Some(lane) = self.github.get(name) {
            if let Err(e) = own_repo(&data_dir, name, &lane.repo_key) {
                rep.failed.push(("-".into(), e));
                return rep;
            }
        }
        let cp_name = checkpoint_name(name);
        let state = (ops::read_checkpoint(&data_dir, &cp_name), ops::read_json::<BTreeMap<String, RetryEntry>>(&data_dir, &retry_name(name)), ops::read_json::<BTreeMap<String, ParkedEntry>>(&data_dir, &parked_name(name)));
        let (after, mut retry, mut parked) = match state {
            (Ok(c), Ok(r), Ok(p)) => (c, r, p),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                rep.failed.push(("-".into(), format!("ops state: {e}")));
                return rep;
            }
        };
        let (retry0, parked0) = (retry.clone(), parked.clone());
        rep.checkpoint = after;
        let (store, own) = (self.store.clone(), self.own_key(name));
        let scan = tokio::task::spawn_blocking(move || changed_nodes(&store, after, &own)).await;
        let (mut nodes, scanned) = match scan {
            Ok(Ok(x)) => x,
            Ok(Err(e)) => {
                rep.failed.push(("-".into(), e));
                return rep;
            }
            Err(e) => {
                rep.failed.push(("-".into(), e.to_string()));
                return rep;
            }
        };
        // nodes still being retried come back even when no new event touches them
        for (n, r) in &retry {
            let e = nodes.entry(n.clone()).or_insert((r.first_seq, r.first_seq));
            e.0 = e.0.min(r.first_seq);
        }
        let now = self.clock.now_ms();
        let max = self.retry.max_attempts.max(1);
        for (node, (first, last)) in &nodes {
            if let Some(p) = parked.get(node) {
                if *last <= p.seen_seq {
                    continue; // parked, and nothing newer touched it
                }
            }
            if let Some(r) = retry.get(node) {
                if now < r.next_at_ms {
                    rep.deferred.push(node.clone());
                    continue;
                }
            }
            rep.nodes += 1;
            match self.project_node(name, node).await {
                Ok(None) => {
                    // another repository's node: not this lane's, nothing to hold. One moved here
                    // from this lane's repository (the move is an event on it) leaves this lane's
                    // retry and parked lists too.
                    rep.nodes -= 1;
                    rep.other_repo += 1;
                    retry.remove(node);
                    if parked.remove(node).is_some() {
                        rep.unparked.push(node.clone());
                    }
                }
                Ok(Some((n, d))) => {
                    rep.appended += n;
                    rep.duplicates += d;
                    retry.remove(node);
                    if parked.remove(node).is_some() {
                        rep.unparked.push(node.clone());
                    }
                }
                Err(e) => {
                    rep.failed.push((node.clone(), e.clone()));
                    if let Some(p) = parked.get_mut(node) {
                        // a newer event did not help: stays parked, does not hold the checkpoint
                        p.attempts += 1;
                        p.last_error = e;
                        p.seen_seq = *last;
                        continue;
                    }
                    let r = retry.entry(node.clone()).or_insert(RetryEntry { attempts: 0, first_seq: *first, next_at_ms: 0, last_error: String::new() });
                    r.first_seq = r.first_seq.min(*first);
                    r.attempts += 1;
                    r.next_at_ms = now + self.retry.backoff_ms(r.attempts);
                    r.last_error = e;
                    if r.attempts >= max {
                        let r = retry.remove(node).expect("just inserted");
                        let reason = if is_reject(&r.last_error) { "rejected" } else { "failed" };
                        parked.insert(node.clone(), ParkedEntry { reason: reason.into(), last_error: r.last_error, attempts: r.attempts, first_seq: r.first_seq, seen_seq: *last, parked_at_ms: now });
                        rep.newly_parked.push(node.clone());
                    }
                }
            }
        }
        if !rep.failed.is_empty() {
            // A failed node may have half-happened: e.g. the remote item was created but the log
            // refused the `ref.set`. The projector remembers what it did and would not return the
            // events again, so the lane is rebuilt from the log (marker-first: it heals).
            self.drop_lane(name);
        }
        let hold = retry.values().map(|r| r.first_seq).min();
        let next = hold.map(|s| s.saturating_sub(1).max(after)).unwrap_or(scanned.max(after));
        let mut io = vec![];
        if retry != retry0 {
            io.push(ops::write_json(&data_dir, &retry_name(name), &retry));
        }
        if parked != parked0 {
            io.push(ops::write_json(&data_dir, &parked_name(name), &parked));
        }
        if next != after {
            io.push(ops::write_checkpoint(&data_dir, &cp_name, next));
        }
        if let Some(Err(e)) = io.into_iter().find(|r| r.is_err()) {
            rep.failed.push(("-".into(), format!("ops state: {e}")));
            return rep;
        }
        rep.checkpoint = next;
        (rep.client_builds, rep.projector_builds) = self.clients.builds.get(name).copied().unwrap_or_default();
        rep.retrying = retry.keys().cloned().collect();
        rep.parked = parked.keys().cloned().collect();
        rep
    }

    /// Forget a lane's projector (its in-memory created/written state); the next pass or
    /// reconcile builds it again, over the same client and limiter.
    fn drop_lane(&mut self, name: &str) {
        if self.tracker_lanes.remove(name).is_none() {
            self.github.remove(name);
        }
        self.built = false;
    }

    /// Reconcile succeeded for `ok` nodes: unpark them.
    fn unpark(&self, name: &str, ok: &[String]) {
        if let Ok(mut p) = read_parked(&self.data_dir, name) {
            let before = p.len();
            p.retain(|n, _| !ok.contains(n));
            if p.len() != before {
                let _ = ops::write_json(&self.data_dir, &parked_name(name), &p);
            }
            self.health.adapter_parked(name, p.keys().cloned().collect());
        }
    }

    /// The repository a node's view resolves to.
    fn node_repo(&self, v: &Value) -> Option<String> {
        gh::resolve_node_repo(v, self.repos.first().map(String::as_str), &self.repos)
    }

    /// Project one node through one adapter and append what it returns. `None`: a GitHub lane's
    /// node of another repository, not projected by this lane.
    async fn project_node(&self, name: &str, node: &str) -> Result<Option<(usize, usize)>, String> {
        let now_s = self.clock.now_s();
        let (store, id) = (self.store.clone(), node.to_string());
        let v = tokio::task::spawn_blocking(move || view_value(&store, &id, now_s)).await.map_err(|e| e.to_string())??;
        let Some(v) = v else { return Ok(Some((0, 0))) };
        let events = match name {
            tracker if self.spec.adapters.trackers.contains_key(tracker) => {
                let lane = self.tracker_lanes.get(tracker).ok_or_else(|| format!("{tracker} lane not built"))?.clone();
                let now_ms = self.clock.now_ms();
                tokio::task::spawn_blocking(move || lane.project(&v, now_ms)).await.map_err(|e| e.to_string())??
            }
            lane => {
                let lane = self.github.get(lane).ok_or_else(|| format!("{lane} lane not built"))?;
                if !lane.all_nodes && self.node_repo(&v).as_deref() != Some(lane.repo_key.as_str()) {
                    return Ok(None);
                }
                let view = gh::NodeView::from_value(&v).map_err(|e| e.to_string())?;
                lane.projector.project(&view).await.map_err(|e| e.to_string())?.events
            }
        };
        self.append(events).await.map(Some)
    }

    async fn append(&self, events: Vec<Event>) -> Result<(usize, usize), String> {
        if events.is_empty() {
            return Ok((0, 0));
        }
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || append_events(&store, &events)).await.map_err(|e| e.to_string())?.map_err(|e| match e {
            PortError::Reject(r) => format!("rejected: {}", serde_json::to_value(&r).map(|v| v.to_string()).unwrap_or_else(|_| r.to_string())),
            other => other.to_string(),
        })
    }

    /// A reconcile's failures do not fail readiness for nodes that are parked (they stay
    /// degraded detail); any other failing node does, until the next pass or reconcile succeeds.
    fn reconcile_health(&self, name: &str, rep: &AdapterReport) {
        if let Some(fields) = adapter_reconcile_line(name, rep) {
            if rep.failed.is_empty() { crate::service::log::info("adapter_reconcile", fields) } else { crate::service::log::warn("adapter_reconcile", fields) }
        }
        let parked = read_parked(&self.data_dir, name).unwrap_or_default();
        let err = rep.failed.iter().find(|(n, _)| !parked.contains_key(n)).map(|(n, e)| format!("reconcile {n}: {e}"));
        self.health.adapter_pass(name, err);
    }

    /// Reconcile every human-level node for GitHub and for the tracker lanes that reconcile.
    pub async fn reconcile(&mut self) -> PassReport {
        let mut out = PassReport::new();
        if !matches!(self.ensure_built(), Ok(true)) {
            return out;
        }
        let store = self.store.clone();
        let ids = match tokio::task::spawn_blocking(move || human_nodes(&store)).await {
            Ok(Ok(ids)) => ids,
            _ => return out,
        };
        let now_s = self.clock.now_s();
        let mut views = vec![];
        for id in &ids {
            let (store, id) = (self.store.clone(), id.clone());
            if let Ok(Ok(Some(v))) = tokio::task::spawn_blocking(move || view_value(&store, &id, now_s)).await {
                views.push(v);
            }
        }
        for (name, lane) in &self.github {
            let mut rep = AdapterReport::default();
            // each instance reconciles only its own repository's nodes
            let (mine, others): (Vec<&Value>, Vec<&Value>) = views.iter().partition(|v| lane.all_nodes || self.node_repo(v).as_deref() == Some(lane.repo_key.as_str()));
            rep.other_repo = others.len();
            let gviews: Vec<gh::NodeView> = mine.into_iter().filter_map(|v| gh::NodeView::from_value(v).ok()).collect();
            let mut ok = vec![];
            for v in &gviews {
                rep.nodes += 1;
                let nr = gh::reconcile::reconcile_one(&lane.projector, v).await;
                if let gh::reconcile::Verdict::Failed(e) = &nr.verdict {
                    rep.failed.push((nr.node_id.clone(), e.clone()));
                    continue;
                }
                match self.append(nr.events).await {
                    Ok((n, d)) => {
                        rep.appended += n;
                        rep.duplicates += d;
                        ok.push(nr.node_id.clone());
                    }
                    Err(e) => rep.failed.push((nr.node_id.clone(), e)),
                }
            }
            self.unpark(name, &ok);
            self.reconcile_health(name, &rep);
            out.insert(name.clone(), rep);
        }
        let trackers: Vec<String> = self.spec.adapters.trackers.keys().cloned().collect();
        for name in &trackers {
            let Some(lane) = self.tracker_lanes.get(name).cloned() else { continue };
            let all = views.clone();
            let results = match tokio::task::spawn_blocking(move || lane.reconcile(&all)).await {
                Ok(None) => continue,
                Ok(Some(r)) => r,
                Err(_) => vec![],
            };
            let mut rep = AdapterReport::default();
            let mut ok = vec![];
            for (id, r) in results {
                rep.nodes += 1;
                match r {
                    Err(e) => rep.failed.push((id, e)),
                    Ok(events) => match self.append(events).await {
                        Ok((n, d)) => {
                            rep.appended += n;
                            rep.duplicates += d;
                            ok.push(id);
                        }
                        Err(e) => rep.failed.push((id, e)),
                    },
                }
            }
            self.unpark(name, &ok);
            self.reconcile_health(name, &rep);
            out.insert(name.to_string(), rep);
        }
        out
    }
}

// ---- the task -----------------------------------------------------------------------------------

enum Cmd {
    Pass(oneshot::Sender<PassReport>),
    Reconcile(oneshot::Sender<PassReport>),
    Deliver(WebhookDelivery, oneshot::Sender<WebhookAnswer>),
}

/// One GitHub webhook delivery as received on `POST /webhooks/github`: the three headers
/// and the raw body (the signature is over these exact bytes).
#[derive(Clone, Debug)]
pub struct WebhookDelivery {
    pub event: String,
    pub delivery_id: String,
    pub signature: Option<String>,
    pub body: Vec<u8>,
}

/// What `POST /webhooks/github` answers. `202` for a delivery taken or dropped (GitHub does not
/// redeliver on its own, and a dropped one is counted); `401` for a missing or bad signature; `400`
/// for a body that is not JSON or names no delivery, or (after the signature) an `X-GitHub-Event`
/// or `X-GitHub-Delivery` not of GitHub's shape ([`header_refusal`]); `503` while the lanes are not
/// built; `500` when the log refuses the delivery's events (a redelivery of one already taken is
/// not that: it is `202` with `"duplicates"`). The body names no secret and quotes no payload.
#[derive(Clone, Debug, PartialEq)]
pub struct WebhookAnswer {
    pub status: u16,
    pub body: Value,
}

impl WebhookAnswer {
    fn unavailable(why: &str) -> WebhookAnswer {
        WebhookAnswer { status: 503, body: json!({"error": why}) }
    }
}

/// The most characters `X-GitHub-Event` and `X-GitHub-Delivery` may have.
pub const WEBHOOK_HEADER_MAX: usize = 64;

/// Why a delivery's `X-GitHub-Event` or `X-GitHub-Delivery` is refused, if it is: GitHub's event
/// names are `[a-z0-9_]` (`projects_v2_item` has a digit) and its delivery ids are UUIDs
/// (`[A-Za-z0-9-]`), each at most [`WEBHOOK_HEADER_MAX`] characters here. Checked after the
/// signature: the HMAC covers the body only, so a replayed signed body could carry any headers, and
/// the delivery id becomes the `ref`, the provenance `source.id` and part of the client id of the
/// events it yields. A refusal is a `400` (logged by [`webhook_failure_line`], capped).
pub fn header_refusal(event: &str, delivery: &str) -> Option<&'static str> {
    let ok = |v: &str, allowed: fn(char) -> bool| !v.is_empty() && v.len() <= WEBHOOK_HEADER_MAX && v.chars().all(allowed);
    if !ok(event, |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        return Some("X-GitHub-Event must be 1 to 64 characters of [a-z0-9_]");
    }
    if !ok(delivery, |c| c.is_ascii_alphanumeric() || c == '-') {
        return Some("X-GitHub-Delivery must be 1 to 64 characters of [A-Za-z0-9-]");
    }
    None
}

/// The `github_webhook_failed` line for an answer that took nothing: level `error` for a `5xx` (the
/// delivery is GitHub's to redeliver), `warn` for a `400`. `None` for the answers that have a line
/// of their own or need none: `2XX` (`github_webhook`, `github_webhook_dropped`), `401`
/// (`github_webhook_dropped`, reason `bad_signature`) and `404` (the intake is off). The fields are
/// `signed`, the delivery's `github_event` and id, the status and the answer's `error` (ids only;
/// it quotes no payload). Before the body's signature is verified (`signed: false`, the `400` for a
/// missing `X-GitHub-Event` or `X-GitHub-Delivery`) anyone can send the headers, so the line
/// carries neither (`null`); after it, each is [`crate::service::log::header_value`], since the
/// signature does not cover headers.
pub fn webhook_failure_line(event: &str, delivery: &str, signed: bool, a: &WebhookAnswer) -> Option<(&'static str, Value)> {
    let level = match a.status {
        500..=599 => "error",
        400 => "warn",
        _ => return None,
    };
    let header = |v: &str| if signed { json!(crate::service::log::header_value(v)) } else { Value::Null };
    Some((level, json!({"signed": signed, "github_event": header(event), "delivery": header(delivery), "status": a.status, "error": a.body.get("error").cloned().unwrap_or(Value::Null)})))
}

/// The HTTP route's handle on the projection loop: a delivery is handled in the loop, in
/// turn with the passes, so it never races a projector.
#[derive(Clone)]
pub struct WebhookSink {
    tx: mpsc::Sender<Cmd>,
}

impl WebhookSink {
    pub async fn deliver(&self, d: WebhookDelivery) -> WebhookAnswer {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Deliver(d, tx)).await.is_err() {
            return WebhookAnswer::unavailable("the projection loop has stopped");
        }
        rx.await.unwrap_or_else(|_| WebhookAnswer::unavailable("the projection loop has stopped"))
    }
}

/// The running loop: one task that owns the projectors.
pub struct ProjectionHandle {
    tx: mpsc::Sender<Cmd>,
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ProjectionHandle {
    /// Start the loop: a pass every `poll_ms`, a reconcile every `reconcile_s` (first ones after
    /// one period each; tests drive them with [`Self::pass`] and [`Self::reconcile`]).
    pub fn spawn(mut p: Projection, poll_ms: u64, reconcile_s: u64) -> ProjectionHandle {
        let (tx, mut rx) = mpsc::channel::<Cmd>(8);
        let cancel = CancellationToken::new();
        let c = cancel.clone();
        let task = tokio::spawn(async move {
            let mut poll = tokio::time::interval(Duration::from_millis(poll_ms.max(1)));
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            poll.tick().await;
            let mut rec = tokio::time::interval(Duration::from_secs(reconcile_s.max(1)));
            rec.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            rec.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = c.cancelled() => break,
                    cmd = rx.recv() => match cmd {
                        Some(Cmd::Pass(reply)) => { let _ = reply.send(p.pass().await); }
                        Some(Cmd::Reconcile(reply)) => { let _ = reply.send(p.reconcile().await); }
                        // answer GitHub first, then fetch after notify (the re-reads)
                        Some(Cmd::Deliver(d, reply)) => {
                            let (answer, jobs) = p.deliver(d).await;
                            let _ = reply.send(answer);
                            p.run_rereads(jobs).await;
                        }
                        None => break,
                    },
                    _ = poll.tick() => { p.pass().await; }
                    _ = rec.tick() => { p.reconcile().await; }
                }
            }
        });
        ProjectionHandle { tx, cancel, task: Some(task) }
    }

    /// Run one pass now and return its report.
    pub async fn pass(&self) -> PassReport {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Pass(tx)).await.is_err() {
            return PassReport::new();
        }
        rx.await.unwrap_or_default()
    }

    /// The webhook intake's handle on this loop, for the HTTP route.
    pub fn webhook_sink(&self) -> WebhookSink {
        WebhookSink { tx: self.tx.clone() }
    }

    /// Hand one GitHub webhook delivery to the loop and return the answer for GitHub. Its
    /// re-reads run after the answer, in the loop.
    pub async fn deliver(&self, d: WebhookDelivery) -> WebhookAnswer {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Deliver(d, tx)).await.is_err() {
            return WebhookAnswer::unavailable("the projection loop has stopped");
        }
        rx.await.unwrap_or_else(|_| WebhookAnswer::unavailable("the projection loop has stopped"))
    }

    /// Run one reconcile now and return its report.
    pub async fn reconcile(&self) -> PassReport {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Reconcile(tx)).await.is_err() {
            return PassReport::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Stop after the pass in flight (a pass is never cut inside an append).
    pub async fn stop(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

#[cfg(test)]
mod lane_plan_tests {
    use super::lane_plan;
    use crate::service::config::GithubSection;
    use crate::work::types::Repo;

    fn entry(host: Option<&str>, repo: &str) -> GithubSection {
        let mut v = serde_json::json!({"enabled": true, "base_url": "https://api.example.test", "owner": "example", "repo": repo});
        if let Some(h) = host {
            v["host"] = h.into();
        }
        serde_json::from_value(v).unwrap()
    }
    fn repo(host: &str, name: &str) -> Repo {
        Repo { host: host.into(), owner: "example".into(), name: name.into() }
    }

    /// Case B: a project created without `repo` lists none; the one entry
    /// is built as before and projects every node.
    #[test]
    fn a_single_entry_on_a_repo_less_project_is_built_and_projects_every_node() {
        let p = lane_plan(1, &[], &entry(None, "service"));
        assert!(p.all_nodes);
        assert_eq!(p.repo.key(), "github.com/example/service");
    }

    /// Case A: a tenant on another host whose config has no `host` takes the
    /// header's host, so its key matches the listed repository and nothing is held.
    #[test]
    fn a_host_less_entry_takes_the_host_of_project_created_repo() {
        let p = lane_plan(1, &[repo("git.example.test", "service")], &entry(None, "service"));
        assert!(p.all_nodes);
        assert_eq!(p.repo.key(), "git.example.test/example/service");
        // an explicit host is kept
        let p = lane_plan(1, &[repo("git.example.test", "service")], &entry(Some("github.com"), "service"));
        assert_eq!(p.repo.key(), "github.com/example/service");
        // a header without a host keeps the default
        let p = lane_plan(1, &[repo("", "service")], &entry(None, "service"));
        assert_eq!(p.repo.key(), "github.com/example/service");
    }

    /// Two entries, or two listed repositories: every entry names its own repository.
    #[test]
    fn two_entries_or_two_listed_repositories_check_each_entry() {
        let listed = [repo("git.example.test", "service")];
        let p = lane_plan(2, &listed, &entry(None, "service"));
        assert!(!p.all_nodes);
        assert_eq!(p.repo.key(), "github.com/example/service", "no host taken from the header");
        let p = lane_plan(1, &[repo("github.com", "service"), repo("github.com", "web")], &entry(None, "web"));
        assert!(!p.all_nodes);
        assert_eq!(p.repo.key(), "github.com/example/web");
        assert!(!lane_plan(2, &[], &entry(None, "service")).all_nodes);
    }
}

#[cfg(test)]
mod webhook_line_tests {
    use super::{webhook_failure_line, WebhookAnswer};
    use serde_json::json;

    /// A redelivery's 500 once wrote no line. Every answer that takes nothing for a fault on this
    /// side is a line, with the delivery and the cause; the answers that have their own line
    /// (taken, dropped, bad signature) or need none (intake off) get none here.
    #[test]
    fn every_failed_answer_is_a_line_with_its_cause() {
        let a = WebhookAnswer { status: 500, body: json!({"error": "append: backend error: closed"}) };
        let (level, f) = webhook_failure_line("pull_request", "d-1", true, &a).expect("a 500 is a line");
        assert_eq!(level, "error");
        assert_eq!(f, json!({"signed": true, "github_event": "pull_request", "delivery": "d-1", "status": 500, "error": "append: backend error: closed"}));
        let a = WebhookAnswer { status: 503, body: json!({"error": "the log has no project yet"}) };
        assert_eq!(webhook_failure_line("issues", "d-2", true, &a).unwrap().0, "error");
        let a = WebhookAnswer { status: 400, body: json!({"error": "the body is not JSON"}) };
        let (level, f) = webhook_failure_line("issues", "d-3", true, &a).unwrap();
        assert_eq!((level, f["error"].as_str()), ("warn", Some("the body is not JSON")));
        for status in [202, 401, 404] {
            assert!(webhook_failure_line("issues", "d-4", true, &WebhookAnswer { status, body: json!({}) }).is_none(), "{status}");
        }
        // before the signature is verified, no header value; after it, bounded
        let a = WebhookAnswer { status: 400, body: json!({"error": "X-GitHub-Event and X-GitHub-Delivery are required"}) };
        let big = "d".repeat(10_000);
        let (_, f) = webhook_failure_line("", &big, false, &a).unwrap();
        assert_eq!((f["signed"].as_bool(), f["github_event"].is_null(), f["delivery"].is_null()), (Some(false), true, true), "{f}");
        let (_, f) = webhook_failure_line("issues\r\nforged", &big, true, &a).unwrap();
        assert!(f["delivery"].as_str().unwrap().len() < 200);
        assert_eq!(f["github_event"], "issues??forged");
        assert_eq!(f["delivery"].as_str().unwrap().chars().count(), crate::service::log::HEADER_VALUE_MAX + 1);
    }
}

#[cfg(test)]
mod header_refusal_tests {
    use super::{header_refusal, WEBHOOK_HEADER_MAX};

    /// GitHub's shapes pass; anything else is refused, the event first.
    #[test]
    fn only_githubs_event_names_and_delivery_ids_pass() {
        // GitHub's `projects_v2*` events have a digit
        for (event, delivery) in [("pull_request", "72d3162e-cc78-11e3-81ab-4c9367dc0958"), ("pull_request_review", "d-merged"), ("ping", "D-1"), ("projects_v2", "d-2"), ("projects_v2_item", "d-3"), ("projects_v2_status_update", "d-4")] {
            assert_eq!(header_refusal(event, delivery), None, "{event} {delivery}");
        }
        let max = "a".repeat(WEBHOOK_HEADER_MAX);
        assert_eq!(header_refusal(&"e".repeat(WEBHOOK_HEADER_MAX), &max), None, "64 is the edge, accepted");
        let event_refused = Some("X-GitHub-Event must be 1 to 64 characters of [a-z0-9_]");
        for bad in ["", "Pull_request", "pull-request", "projects-v2", "issues ", "issues;x", "é"] {
            assert_eq!(header_refusal(bad, "d-1"), event_refused, "{bad:?}");
        }
        assert_eq!(header_refusal(&"e".repeat(WEBHOOK_HEADER_MAX + 1), "d-1"), event_refused);
        let delivery_refused = Some("X-GitHub-Delivery must be 1 to 64 characters of [A-Za-z0-9-]");
        for bad in ["", "d_1", "d.1", "d 1", "d/1", "d:1", "é"] {
            assert_eq!(header_refusal("issues", bad), delivery_refused, "{bad:?}");
        }
        assert_eq!(header_refusal("issues", &format!("{max}a")), delivery_refused);
    }
}

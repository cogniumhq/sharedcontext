//! The store-backed tenant service: one process per tenant, around the one `FjallStore` it alone
//! opens.
//!
//! It composes:
//!
//! - the MCP tools (`crate::mcp::TicketServer`) over streamable HTTP at `/mcp`;
//! - the sweeper on a timer every `policy.claim.sweep_s`, signing with the system key;
//! - the part a composing binary runs in-process ([`part`]), when its section is enabled;
//! - `/healthz` and `/readyz`;
//! - the projection loop to GitHub and the trackers a composing binary plugs in (`projection`,
//!   `trackers`), under profile `test` against fakes or a loopback GitHub only;
//! - the directory → log loop (`directory`): every `directory.interval_s` it reads the org's
//!   members from the directory, computes the `project.profile_set` drafts with
//!   `crate::directory::reconcile`, and hands them to a pluggable signer (`hold`, the default,
//!   signs nothing and queues them for a steward; the steward key file signer exists only with the
//!   test-only feature `dev-signer`).
//!
//! - with `ship.enabled`, the shipper (`ship`): the log to object storage every
//!   `ship.interval_s`, and once more at shutdown; `--ship-once` and `--restore`.
//!
//! The other modules: `config` (the config file), `ops` (checkpoint files), `projection` (the
//! adapters' loop), `directory` (the directory loop), `ship` (shipping and restore), `cli` (the
//! command line every composing binary runs), and the plug points `trackers`, `directory` and
//! `part`, which a [`Composition`] fills.
//!
//! Under profile `test` the service runs every outside party as a fake and binds loopback only;
//! profile `production` lifts that (see `config`).
//!
//! **Start order**: the listener first (`/readyz` 503 while the store opens), then the store, then
//! the in-process part's first tick (its recovery tick), then the first sweep, then `/mcp`, and
//! last the adapters; so after a crash the part sees its claims before a sweep can expire one and
//! before an agent can claim again. The directory loop starts after the adapters, the shipper last.
//! **Shutdown** stops the listener, then the timers, the projection loop and the directory loop
//! (each after its pass in flight, a sweep on the blocking pool included), persists the
//! checkpoints, ships once more (every writer has stopped, so a last ship that completes within
//! `ship.last_ship_timeout_s` leaves nothing unshipped; when that bound is hit the service logs
//! what stayed unshipped) and closes the store; a SIGKILL relies on ack-after-`SyncAll` and replay,
//! and loses from the shipped copy at most one interval.

pub mod auth;
pub mod cli;
pub mod config;
#[cfg(feature = "conformance")]
pub mod conformance;
pub mod directory;
pub mod health;
pub mod http;
pub mod log;
pub mod metrics;
pub mod ops;
pub mod part;
pub mod projection;
pub mod ship;
pub mod steward;
pub mod tenant;
pub mod trackers;

use config::{read_secret, read_secret_signer, ConfigError, Secret, ServiceConfig};
use health::Health;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use crate::work::Policy;
pub use crate::mcp::Clock;
use crate::mcp::{sign_in_place, TicketServer, ToolOptions};
use crate::store::{FjallStore, GroupCommit, StoreConfig};

/// `#[non_exhaustive]`: a failure added later breaks no composer's `match`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("policy: {0}")]
    Policy(String),
    #[error("listen {0}: {1}")]
    Listen(String, std::io::Error),
    #[error("store: {0}")]
    Store(String),
    /// The open's policy differs from the store's record (`store.on_policy_mismatch`
    /// `refuse`, `production`'s default). Refused before any derived state is touched.
    #[error("policy mismatch: the store records policy {recorded}, the config gives {given}; revert the policy document, or change the policy through a steward-signed project.policy_set")]
    PolicyMismatch { recorded: String, given: String },
    /// The store has events and records no policy (`refuse`).
    #[error("policy not recorded: the store has events but records no policy, so policy {given} cannot be checked against its history; restore it from a shipped log that carries its policy, or set store.on_policy_mismatch to report")]
    PolicyNotRecorded { given: String },
    /// The in-process part refused the start ([`part`]); `name` is its refusal's name.
    #[error("{message}")]
    Composed { name: String, message: String },
    /// A key file's pubkey does not have the role the service needs it in.
    #[error("bootstrap: {0}")]
    KeyRole(String),
    /// The system key is in no registry in force: on a fresh tenant, the policy does not know the
    /// tenant's own keys. The message names the fix.
    #[error("bootstrap: {0}")]
    SystemKeyUnregistered(String),
}

impl StartError {
    /// The refusal by name: the config error's variant for a config refusal
    /// (`PartNotInBuild`, `KeyFileReadable`, …), else this enum's.
    pub fn name(&self) -> String {
        match self {
            StartError::Config(c) => log::error_name(c),
            StartError::Composed { name, .. } => name.clone(),
            other => log::error_name(other),
        }
    }
}

/// What the caller injects: the clock and the fakes, nothing else. Built with [`Injected::new`] or
/// [`Injected::composed`], then its fields set (`#[non_exhaustive]`, so a field added later breaks no
/// composer).
#[derive(Clone)]
#[non_exhaustive]
pub struct Injected {
    pub clock: Clock,
    /// Called on the blocking pool just before `FjallStore::open`: a test holds it to
    /// observe `/readyz` 503 while the store opens.
    pub before_open: Option<Arc<dyn Fn() + Send + Sync>>,
    /// The tracker plug-ins this binary registers. An enabled tracker section with no plug-in is
    /// refused at the start. GitHub is in the core, reached at the config's `base_url` (a loopback
    /// wiremock server in the tests).
    pub trackers: trackers::Trackers,
    /// The directory client this binary registers (the directory plug point); tests register
    /// [`directory::Fixed`] over a fake. None: a `directory` section with `kind` `http` is read by
    /// the core's generic client ([`directory::HttpClient`]); any other enabled one is refused at
    /// the start (`DirectoryNotInBuild`).
    pub directory: Option<Arc<dyn directory::DirectoryClient>>,
    /// A signer for the directory loop's drafts instead of the config's (tests, or a production
    /// signer the composing binary provides). The start's steward-role check applies to the
    /// config's `steward_key_file` signer only.
    pub directory_signer: Option<Arc<dyn directory::DraftSigner>>,
    /// The part this binary runs in-process ([`part`]). None: every part section is refused
    /// (`PartNotInBuild`).
    pub part: Option<Arc<dyn part::Part>>,
    /// The object store the shipper writes to instead of the config's `ship.target` (a fake);
    /// used only when `ship.enabled`.
    pub ship_objects: Option<Arc<dyn object_store::ObjectStore>>,
    /// The JWKS `/mcp` auth verifies exchanged tokens against instead of the issuer's over HTTP.
    pub jwks: Option<Arc<dyn auth::JwksSource>>,
}

impl Injected {
    pub fn new(clock: Clock) -> Injected {
        Injected {
            clock,
            before_open: None,
            trackers: trackers::Trackers::none(),
            directory: None,
            directory_signer: None,
            part: None,
            ship_objects: None,
            jwks: None,
        }
    }
}

/// A started service.
pub struct Running {
    addr: SocketAddr,
    store: Arc<FjallStore>,
    health: Arc<Health>,
    routes: Arc<http::Routes>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    listener: Option<tokio::task::JoinHandle<()>>,
    projection: Option<projection::ProjectionHandle>,
    /// the in-process part's stop, run at shutdown ([`part`])
    part_stop: Option<Box<dyn FnOnce() + Send>>,
    directory: Option<Arc<Mutex<directory::DirectoryLoop>>>,
    shipper: Option<Arc<ship::ShipLoop>>,
    /// Held by a sweep for as long as its blocking work runs (shutdown waits on it)
    sweeping: Arc<tokio::sync::Mutex<()>>,
    /// Held by a part's tick for as long as it runs on the blocking pool (shutdown waits on it
    /// before the part's `stop`)
    ticking: Arc<tokio::sync::Mutex<()>>,
    clock: Clock,
    data_dir: PathBuf,
}

/// Load the policy document (absent: the default policy).
pub fn load_policy(cfg: &ServiceConfig) -> Result<Policy, StartError> {
    match cfg.policy_source()? {
        Some(Secret::File(p)) => Policy::load(p).map_err(|e| StartError::Policy(e.to_string())),
        // the document in a variable; a parse error names the variable, never the text
        Some(s @ Secret::Env(n)) => Policy::from_json(&read_secret(s)?).map_err(|_| StartError::Policy(format!("environment variable {} does not hold a valid policy document", crate::service::config::shown(n)))),
        None => Ok(Policy::default_policy()),
    }
}

/// What a binary composes into the service: its tracker plug-ins, its directory client and its
/// in-process part. The core's own binary composes none (`Composition::new()`).
///
/// Built with [`Composition::new`] and the `with_*` methods: outside this crate it cannot be
/// written as a struct literal (`#[non_exhaustive]`), so a plug point added later breaks no
/// composer.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct Composition {
    pub trackers: trackers::Trackers,
    pub directory: Option<Arc<dyn directory::DirectoryClient>>,
    /// the part it runs in-process ([`part`])
    pub part: Option<Arc<dyn part::Part>>,
}

impl Composition {
    /// Nothing composed: the reference binary's composition.
    pub fn new() -> Composition {
        Composition::default()
    }

    /// These tracker plug-ins (replacing any set before).
    pub fn with_trackers(mut self, trackers: trackers::Trackers) -> Composition {
        self.trackers = trackers;
        self
    }

    /// This directory client.
    pub fn with_directory(mut self, directory: Arc<dyn directory::DirectoryClient>) -> Composition {
        self.directory = Some(directory);
        self
    }

    /// This in-process part.
    pub fn with_part(mut self, part: Arc<dyn part::Part>) -> Composition {
        self.part = Some(part);
        self
    }
}

impl Injected {
    /// [`Injected::new`] with a binary's [`Composition`].
    pub fn composed(clock: Clock, c: Composition) -> Injected {
        let mut inj = Injected::new(clock);
        inj.trackers = c.trackers;
        inj.directory = c.directory;
        inj.part = c.part;
        inj
    }
}

pub struct Service;

impl Service {
    /// Start the service (see the start order in the crate docs). `cfg` must have been checked
    /// (`ServiceConfig::load`); the refusals are checked again here.
    pub async fn start(cfg: ServiceConfig, inj: Injected) -> Result<Running, StartError> {
        cfg.check_with(&Composition { trackers: inj.trackers.clone(), directory: inj.directory.clone(), part: inj.part.clone() })?;
        let clock = inj.clock.clone();
        let policy = load_policy(&cfg)?;
        let system = read_secret_signer(cfg.system_key()?)?;
        let sweep_s = policy.claim.sweep_s.max(1);
        let health = Health::new(clock.clone(), sweep_s);
        health.set_tenant(&cfg.tenant);
        log::set_tenant(&cfg.tenant);
        // the shipper's object store, before anything starts: a bad target fails the start
        let ship_objects = match cfg.ship.as_ref().filter(|s| s.enabled) {
            Some(s) => Some(match inj.ship_objects.clone() {
                Some(o) => o,
                None => ship::object_store(&s.target)?,
            }),
            None => None,
        };

        // 1. the listener, before the store opens
        let addr: SocketAddr = cfg.listen.parse().map_err(|_| ConfigError::Invalid(format!("listen {:?}", cfg.listen)))?;
        let listener = http::bind(addr).await.map_err(|e| StartError::Listen(cfg.listen.clone(), e))?;
        let addr = listener.local_addr().map_err(|e| StartError::Listen(cfg.listen.clone(), e))?;
        // `/mcp` auth, checked before rmcp sees a request
        let auth = cfg.auth.as_ref().map(|a| Arc::new(auth::Auth::new(a, cfg.profile, inj.jwks.clone())));
        let routes = http::Routes::new(health.clone(), cfg.cors.origins()?, cfg.http.hosts()?, auth);
        let listen_task = tokio::spawn(http::serve(listener, routes.clone()));

        // 2. the store (on the blocking pool: the open may replay)
        let data_dir = cfg.data_dir.clone();
        let mut sc = StoreConfig::new(ops::store_dir(&data_dir), policy.clone()).system_signer(system.clone()).idem_retention_days(cfg.store.idem_retention_days).past_skew(cfg.store.past_skew());
        // sharedcontext/1.3: a single-org service binds the log to its `auth.org`
        if let Some(org) = cfg.auth.as_ref().and_then(|a| a.org.clone()) {
            sc = sc.org_binding(crate::work::join_keys::OrgBinding::Single(org));
        }
        sc = sc.group_commit(GroupCommit { window: Duration::from_millis(cfg.store.group_commit_ms), ..GroupCommit::default() });
        sc.clock = Some(clock.as_store_clock());
        // refuse a policy the store's record does not know, before any derived state
        let refuse = cfg.on_policy_mismatch() == config::OnPolicyMismatch::Refuse;
        if refuse {
            sc = sc.refuse_policy_mismatch().refuse_unrecorded_policy();
        }
        let hook = inj.before_open.clone();
        let opened = tokio::task::spawn_blocking(move || {
            if let Some(h) = hook {
                h();
            }
            FjallStore::open_with_report(sc)
        })
        .await.map_err(|e| StartError::Store(e.to_string()))?;
        let store = match opened {
            Ok((s, report)) => {
                let open = health::OpenStats { open_s: report.open_time.as_secs_f64(), replayed: report.replayed, rebuilt: report.node_state_rebuilt };
                health.store_open_report(open);
                // the open report, with the policy it runs under
                log::info("store_open", serde_json::json!({"head": report.head, "replayed": report.replayed, "events_read": report.events_read, "nodes": report.nodes, "rebuilt": report.node_state_rebuilt, "open_ms": report.open_time.as_millis() as u64, "policy": policy.digest(), "store_policy": report.policy.as_str()}));
                // the explicit override under `production`: visible in /readyz
                if cfg.production() && !refuse && matches!(report.policy, crate::store::StorePolicy::Differs | crate::store::StorePolicy::NotRecorded) {
                    health.store_policy_override(report.policy.as_str(), &policy.digest());
                }
                Arc::new(s)
            }
            Err(e) => {
                routes.cancel.cancel();
                let _ = listen_task.await;
                return Err(match e {
                    crate::store::StoreError::PolicyMismatch { recorded, given } => StartError::PolicyMismatch { recorded, given },
                    crate::store::StoreError::PolicyNotRecorded { given } => StartError::PolicyNotRecorded { given },
                    e => StartError::Store(e.to_string()),
                });
            }
        };
        // 3. bootstrap checks: every key the service holds has its role in force; the
        //    directory loop is built here (its timer starts last), so a bad section fails the start.
        //    The in-process part's keys are read once, first, on the blocking pool: a part may read
        //    a directory to find them.
        let held = match (inj.part.as_ref().and_then(|p| cfg.section(p.section())), inj.part.clone()) {
            (Some(section), Some(p)) => {
                let (c, s) = (cfg.clone(), section.clone());
                match tokio::task::spawn_blocking(move || p.open(&c, &s)).await {
                    Ok(Ok(k)) => k,
                    other => {
                        routes.cancel.cancel();
                        let _ = listen_task.await;
                        let st = store.clone();
                        let _ = tokio::task::spawn_blocking(move || st.close()).await;
                        return Err(match other {
                            Ok(Err(e)) => e,
                            Err(e) => StartError::Composed { name: "Part".into(), message: format!("part: {e}") },
                            Ok(Ok(_)) => unreachable!(),
                        });
                    }
                }
            }
            _ => vec![],
        };
        let dir_loop = bootstrap_checks(&cfg, &store, &system, &held).and_then(|()| match cfg.directory.as_ref().filter(|d| d.enabled) {
            Some(d) => directory::DirectoryLoop::new(store.clone(), clock.clone(), data_dir.clone(), health.clone(), d, inj.directory.clone(), inj.directory_signer.clone()).map(Some).map_err(StartError::from),
            None => Ok(None),
        });
        let dir_loop = match dir_loop {
            Ok(l) => l.map(|l| (Arc::new(Mutex::new(l)), cfg.directory.as_ref().map(|d| d.interval_s).unwrap_or(60))),
            Err(e) => {
                routes.cancel.cancel();
                let _ = listen_task.await;
                let st = store.clone();
                let _ = tokio::task::spawn_blocking(move || st.close()).await;
                return Err(e);
            }
        };
        health.store_opened(store.clone());
        // `directory.door` (off by default): before `/mcp` serves a tool, the door
        // checks person and steward signer keys against the loop's members view
        if let (Some((l, _)), true) = (dir_loop.as_ref(), cfg.directory.as_ref().is_some_and(|d| d.enabled && d.door)) {
            routes.set_door(l.lock().unwrap_or_else(|p| p.into_inner()).door_cell());
        }

        let mut running = Running {
            addr,
            store: store.clone(),
            health: health.clone(),
            routes: routes.clone(),
            tasks: vec![],
            listener: Some(listen_task),
            projection: None,
            part_stop: None,
            directory: None,
            shipper: None,
            sweeping: Arc::new(tokio::sync::Mutex::new(())),
            ticking: Arc::new(tokio::sync::Mutex::new(())),
            clock: clock.clone(),
            data_dir: data_dir.clone(),
        };

        // 4. the in-process part (its recovery tick first), before the sweep
        if let (Some(section), Some(p)) = (inj.part.as_ref().and_then(|p| cfg.section(p.section())), inj.part.clone()) {
            let ctx = part::PartContext { cfg: &cfg, section, policy: &policy, store: store.clone(), clock: clock.clone(), health: health.clone(), data_dir: data_dir.clone(), system: system.clone() };
            match p.start(ctx) {
                Ok(None) => {}
                Ok(Some(started)) => {
                    part_tick(&started.tick, &running.ticking).await;
                    running.part_stop = Some(started.stop);
                    running.tasks.push(tokio::spawn(timer(started.period, {
                        let (tick, gate) = (started.tick.clone(), running.ticking.clone());
                        move || {
                            let (tick, gate) = (tick.clone(), gate.clone());
                            async move { part_tick(&tick, &gate).await }
                        }
                    })));
                }
                Err(e) => {
                    // the listener and the store are already up: stop them before failing
                    running.routes.cancel.cancel();
                    if let Some(l) = running.listener.take() {
                        let _ = l.await;
                    }
                    let st = store.clone();
                    let _ = tokio::task::spawn_blocking(move || st.close()).await;
                    return Err(e);
                }
            }
        }

        // 5. the first sweep, then the sweeper timer
        sweep(&store, &system, &clock, &health, &running.sweeping).await;
        running.tasks.push(tokio::spawn(timer(Duration::from_secs(sweep_s), {
            let (store, system, clock, health, gate) = (store.clone(), system.clone(), clock.clone(), health.clone(), running.sweeping.clone());
            move || {
                let (store, system, clock, health, gate) = (store.clone(), system.clone(), clock.clone(), health.clone(), gate.clone());
                async move { sweep(&store, &system, &clock, &health, &gate).await }
            }
        })));

        // 6. only now: /mcp (the sweeper runs on its timer, not per call), with the contract's tools
        // only: no `emit`, no `advance_time` (a write path that moves the clock and sweeps); `changes`
        // only with `feed.changes` (off by default); `lineage` only with `reads.lineage` (off by
        // default)
        routes.serve_mcp(TicketServer::new_named(
            store.clone(),
            ToolOptions { clock: clock.clone(), insecure: false, agent: None, sweep_on_call: None, test_tools: false, changes: cfg.feed.changes, lineage: cfg.reads.lineage },
            "sharedcontext-service",
        ));

        // 7. the adapters (the projection loop), last
        if let Some(a) = cfg.adapters.as_ref() {
            if let Some(p) = projection::Projection::new(store.clone(), clock.clone(), data_dir.clone(), health.clone(), a, inj.trackers.clone())? {
                let h = projection::ProjectionHandle::spawn(p, a.poll_ms, a.reconcile_s);
                // the webhook intake, only with `adapters.github_webhook.enabled`
                if a.github_webhook.as_ref().is_some_and(|w| w.enabled) {
                    let _ = routes.webhook.set(h.webhook_sink());
                }
                running.projection = Some(h);
            }
        }

        // 8. the directory loop: a pass every `interval_s`, the first one period after start
        if let Some((l, interval_s)) = dir_loop {
            running.directory = Some(l.clone());
            running.tasks.push(tokio::spawn(timer(Duration::from_secs(interval_s.max(1)), move || {
                let l = l.clone();
                async move {
                    let _ = directory_pass(&l).await;
                }
            })));
        }

        // 9. the shipper: a ship every `interval_s`, the first one period after start
        if let (Some(s), Some(objects)) = (cfg.ship.as_ref().filter(|s| s.enabled), ship_objects) {
            let l = Arc::new(ship::ShipLoop::new(store.clone(), objects, s, &cfg.tenant, health.clone()));
            running.shipper = Some(l.clone());
            running.tasks.push(tokio::spawn(timer(Duration::from_secs(s.interval_s.max(1)), move || {
                let l = l.clone();
                async move {
                    let _ = l.ship().await;
                }
            })));
        }
        Ok(running)
    }
}

/// One directory pass on the blocking pool (one at a time: the loop is behind its mutex).
async fn directory_pass(l: &Arc<Mutex<directory::DirectoryLoop>>) -> Option<directory::DirectoryReport> {
    let l = l.clone();
    tokio::task::spawn_blocking(move || l.lock().unwrap_or_else(|p| p.into_inner()).pass()).await.ok()
}

/// The system key is `system`; each hosted key is `agent` and is not the system key; each enabled
/// adapter's key is `adapter`, is its own (no two adapters share one) and is neither the system key
/// nor a hosted key; with the `dev-signer` feature, the directory loop's `steward_key_file` key is
/// `steward` and none of those.
fn bootstrap_checks(cfg: &ServiceConfig, store: &FjallStore, system: &crate::signed::Signer, held: &[part::HeldKey]) -> Result<(), StartError> {
    check_system_key(cfg, store, system)?;
    // the in-process part's keys ([`part`])
    let mut hosted: Vec<String> = vec![];
    for k in held {
        if k.pubkey == *system.pubkey() {
            return Err(StartError::KeyRole(format!("a {} is the system key", k.what)));
        }
        // a directory agent not enrolled in the log yet is hosted but inert (the log
        // refuses its claims, `unknown_actor`, until `actor.enrolled`); a key the log gives
        // another role is refused
        if !k.only_if_registered || role_of(store, &k.pubkey)?.is_some() {
            check_role(store, k.checked_as, &k.pubkey, k.role)?;
        }
        hosted.push(k.pubkey.clone());
    }
    if let Some(a) = cfg.adapters.as_ref() {
        let keys = projection::AdapterKeys::read(a)?;
        let mut seen: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
        for (name, k) in &keys.keys {
            if k.pubkey() == system.pubkey() {
                return Err(StartError::KeyRole(format!("the {name} adapter key is the system key")));
            }
            if let Some(h) = held.iter().find(|h| h.pubkey == *k.pubkey()) {
                return Err(StartError::KeyRole(format!("the {name} adapter key is a {}", h.what)));
            }
            if let Some(other) = seen.insert(k.pubkey().as_str(), name.as_str()) {
                return Err(StartError::KeyRole(format!("the {other} and {name} adapters share one key; each adapter signs with its own")));
            }
            check_role(store, &format!("{name} adapter key"), k.pubkey(), "adapter")?;
        }
    }
    // the directory loop's steward key file signer (tests only, feature `dev-signer`)
    // holds a `steward` key, never one of the keys above
    #[cfg(feature = "dev-signer")]
    if let Some(d) = cfg.directory.as_ref().filter(|d| d.enabled && d.signer.kind == "steward_key_file") {
        if let Ok(key) = d.signer.key() {
            let k = read_secret_signer(key)?;
            let adapter_keys = match cfg.adapters.as_ref() {
                Some(a) => projection::AdapterKeys::read(a)?.keys.into_values().map(|s| s.pubkey().clone()).collect(),
                None => vec![],
            };
            if k.pubkey() == system.pubkey() || hosted.contains(k.pubkey()) || adapter_keys.contains(k.pubkey()) {
                return Err(StartError::KeyRole("the directory signer's steward key is the system key, a part's key or an adapter key".into()));
            }
            check_role(store, "directory signer key", &k.pubkey(), "steward")?;
        }
    }
    // sharedcontext/1.3: an `adapters.github` entry whose repo_id differs from the one the
    // project lists for its repository fails the start (another repository now holds that name)
    if let Some(a) = cfg.adapters.as_ref() {
        if let Some(info) = store.project_info().map_err(|e| StartError::Store(e.to_string()))? {
            let bad = projection::repo_id_mismatches(a, &info);
            if !bad.is_empty() {
                return Err(ConfigError::Invalid(format!("adapters.github: {}", bad.join("; "))).into());
            }
        }
    }
    Ok(())
}

/// The system key must be `system` in the registry in force. When it is not registered at all,
/// the error says how to bootstrap: with no `policy_file` the built-in default policy
/// is in force, which registers only the public test fixture's keys.
fn check_system_key(cfg: &ServiceConfig, store: &FjallStore, system: &crate::signed::Signer) -> Result<(), StartError> {
    let reg = store.current_registry().map_err(|e| StartError::Store(e.to_string()))?;
    if reg.role_of(system.pubkey()).is_some() {
        return check_role(store, "system key", system.pubkey(), "system");
    }
    let pk = &system.pubkey()[..12];
    let init = "sharedcontext-service --init-policy <policy.json> --steward <the first steward's pubkey> --config <this config>";
    let readme = "crates/sharedcontext/docs/service.md, \"First tenant\"";
    Err(StartError::SystemKeyUnregistered(match (cfg.policy_source()?, store.keyspaces().project_id().is_some()) {
        (_, true) => format!("the system key {pk}… is not in the registry in force (the log's latest project.policy_set): a steward must register it with role \"system\" in a new project.policy_set, or the config must name the tenant's own system key ({readme})"),
        (None, false) => format!("the system key {pk}… is not registered: the config has no \"policy_file\", so the built-in default policy is in force, and it registers only the public test fixture's keys, which no tenant may use. Write the tenant's own policy with `{init}`, then set \"policy_file\" to it ({readme})"),
        (Some(p), false) => format!("the system key {pk}… is not registered in the policy ({p}): add it to \"actors\" with role \"system\", or write the document with `{init}` ({readme})"),
    }))
}

/// The role `pubkey` has in the registry in force, if any.
fn role_of(store: &FjallStore, pubkey: &str) -> Result<Option<String>, StartError> {
    let reg = store.current_registry().map_err(|e| StartError::Store(e.to_string()))?;
    Ok(reg.role_of(pubkey).map(|r| r.to_string()))
}

/// The role `pubkey` has in the registry in force (the policy's, then `project.policy_set`).
fn check_role(store: &FjallStore, what: &str, pubkey: &str, want: &str) -> Result<(), StartError> {
    let reg = store.current_registry().map_err(|e| StartError::Store(e.to_string()))?;
    match reg.role_of(pubkey) {
        Some(r) if r == want => Ok(()),
        other => Err(StartError::KeyRole(format!("{what} {}… has role {:?} in the registry in force, expected {want:?}", &pubkey[..pubkey.len().min(12)], other))),
    }
}

/// Run `f` every `every` (first run after one period).
async fn timer<F, Fut>(every: Duration, f: F)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut t = tokio::time::interval(every);
    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    t.tick().await;
    loop {
        t.tick().await;
        f().await;
    }
}

/// One tick of the in-process part on the blocking pool. Like `sweep`, it holds `gate` until the
/// tick ends, even when the timer task awaiting it is aborted, so shutdown can wait for a tick in
/// flight before the part's `stop` and the last ship.
async fn part_tick(tick: &Arc<dyn Fn() + Send + Sync>, gate: &Arc<tokio::sync::Mutex<()>>) {
    let held = gate.clone().lock_owned().await;
    let tick = tick.clone();
    // no await between taking the gate and handing it to the blocking task
    let _ = tokio::task::spawn_blocking(move || {
        let _held = held;
        tick()
    })
    .await;
}

/// One sweep on the blocking pool. It holds `gate` until the blocking work ends, even when the
/// timer task awaiting it is aborted, so shutdown can wait for a sweep in flight (its appends land
/// before the last ship snapshots the head).
async fn sweep(store: &Arc<FjallStore>, system: &crate::signed::Signer, clock: &Clock, health: &Arc<Health>, gate: &Arc<tokio::sync::Mutex<()>>) {
    let held = gate.clone().lock_owned().await;
    let (st, key, now) = (store.clone(), system.clone(), clock.now_ms());
    // no await between taking the gate and handing it to the blocking task
    let r = tokio::task::spawn_blocking(move || {
        let _held = held;
        st.sweep(now, &|ev: &mut crate::signed::Event| sign_in_place(&key, ev))
    })
    .await;
    match r {
        Ok(Ok(expired)) => {
            health.sweep_ok();
            health.sweep_expired(expired.len());
            if !expired.is_empty() {
                log::info("sweep", serde_json::json!({"expired": expired.len(), "seqs": expired.iter().map(|a| a.seq).collect::<Vec<_>>()}));
            }
        }
        Ok(Err(e)) => {
            log::warn("sweep", serde_json::json!({"error": e.to_string()}));
            health.sweep_failed(e.to_string())
        }
        Err(e) => health.sweep_failed(e.to_string()),
    }
}

impl Running {
    /// The bound address (the config's, with the real port when it asked for 0).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn store(&self) -> &Arc<FjallStore> {
        &self.store
    }
    pub fn health(&self) -> &Arc<Health> {
        &self.health
    }
    pub fn clock(&self) -> &Clock {
        &self.clock
    }
    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }
    /// Run one sweep now.
    pub async fn sweep_now(&self, system: &crate::signed::Signer) {
        sweep(&self.store, system, &self.clock, &self.health, &self.sweeping).await;
    }
    /// Run one projection pass now (empty when no adapter is enabled).
    pub async fn project_now(&self) -> projection::PassReport {
        match &self.projection {
            Some(p) => p.pass().await,
            None => projection::PassReport::new(),
        }
    }
    /// Run one directory pass now (`None` when the directory loop is not enabled).
    pub async fn directory_pass_now(&self) -> Option<directory::DirectoryReport> {
        match &self.directory {
            Some(l) => directory_pass(l).await,
            None => None,
        }
    }
    /// What the door would check a person's key against now (`None` without a directory
    /// loop; see `directory::DoorView`).
    pub fn directory_door_view(&self) -> Option<directory::DoorView> {
        self.directory.as_ref().map(|l| l.lock().unwrap_or_else(|p| p.into_inner()).door_view(self.clock.now_ms()))
    }
    /// Ship once now (`None` when the shipper is not enabled).
    pub async fn ship_now(&self) -> Option<Result<Option<crate::store::Shipped>, String>> {
        match &self.shipper {
            Some(l) => Some(l.ship().await),
            None => None,
        }
    }
    /// Run one reconcile now (GitHub, and the tracker lanes that reconcile).
    pub async fn reconcile_now(&self) -> projection::PassReport {
        match &self.projection {
            Some(p) => p.reconcile().await,
            None => projection::PassReport::new(),
        }
    }

    /// Graceful shutdown: the listener, then the timers, then the checkpoints, then the store.
    /// Returns whether fjall settled at close.
    pub async fn shutdown(mut self) -> bool {
        self.routes.cancel.cancel();
        if let Some(l) = self.listener.take() {
            let _ = l.await;
        }
        for t in self.tasks.drain(..) {
            t.abort();
            let _ = t.await;
        }
        // a sweep already on the blocking pool outlives its aborted timer: wait for it, so its
        // appends are in before the last ship reads the head
        drop(self.sweeping.lock().await);
        // the projection loop stops after its pass in flight; its checkpoints are written per pass
        if let Some(p) = self.projection.take() {
            p.stop().await;
        }
        // the directory loop: its timer is stopped; wait for a pass in flight (never mid-append)
        if let Some(l) = self.directory.take() {
            let _ = tokio::task::spawn_blocking(move || drop(l.lock())).await;
        }
        // the in-process part: its timer is stopped; wait for a tick in flight (its appends land
        // before the last ship reads the head), then its `stop` on the blocking pool (it may
        // persist its checkpoint). A tick cannot start after this: the timer is aborted.
        drop(self.ticking.lock().await);
        if let Some(stop) = self.part_stop.take() {
            let _ = tokio::task::spawn_blocking(stop).await;
        }
        // the last ship: every writer has stopped, so the shipped log ends at the head; bounded by
        // `ship.last_ship_timeout_s` (default 25 s, within a 60 s termination grace period)
        if let Some(l) = self.shipper.take() {
            l.last_ship().await;
        }
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.close()).await.unwrap_or(false)
    }
}

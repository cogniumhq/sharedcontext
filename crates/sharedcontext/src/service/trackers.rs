//! Trackers other than GitHub, as plug-ins. The binary that composes the service registers them in
//! [`crate::service::Injected::trackers`] and passes them to
//! [`crate::service::config::ServiceConfig::load_with`].
//!
//! The projection loop keeps everything that is the same for every tracker: one checkpoint per
//! lane, retry with backoff, parking, health and the log lines. A plug-in does only what is the
//! tracker's own:
//! - check its section's `config` at load ([`TrackerPlugin::check_config`]);
//! - build its lane once the log has a project ([`TrackerPlugin::build`]);
//! - project one human-level node into the events the log appends ([`TrackerLane::project`]);
//! - optionally reconcile every human-level node ([`TrackerLane::reconcile`]).
//!
//! A tracker section is `adapters.<name>`, named by the plug-in ([`TrackerPlugin::name`]), so the
//! core names no tracker but GitHub. An enabled section with no plug-in of that name is refused
//! (`TrackerNotInBuild`), at load and again at the start. Under `production` a section whose
//! plug-in has no live client ([`TrackerPlugin::live`]) is refused (`TrackerNotBuilt`). Lanes
//! project after the GitHub lanes, in name order.

use crate::service::config::{ConfigError, TrackerSection};
use serde_json::Value;
use crate::store::FjallStore;
use std::sync::Arc;
use crate::work::Event;
use crate::mcp::Clock;

/// Signs an adapter's event with that adapter's key (the signature hex), refusing another pubkey.
pub type SignFn = Arc<dyn Fn(&Event) -> Result<String, String> + Send + Sync>;

/// A tracker's client as the loop keeps it; the plug-in downcasts it to its own type.
pub type TrackerClient = Arc<dyn std::any::Any + Send + Sync>;

/// What a tracker's lane is built from (the project id comes from the log). The service builds it;
/// `#[non_exhaustive]`, so a field added later breaks no plug-in.
#[non_exhaustive]
pub struct LaneContext {
    pub store: Arc<FjallStore>,
    /// the service's one clock (manual in tests)
    pub clock: Clock,
    pub project_id: String,
    /// the lane's adapter key
    pub pubkey: String,
    pub sign: SignFn,
    /// `created_at` for the events the lane writes (seconds, the service's clock)
    pub created_at: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// A tracker the binary plugs in.
pub trait TrackerPlugin: Send + Sync {
    /// The lane's name and its section under `adapters` (`adapters.<name>`): 1 to 32 of `a-z`,
    /// `0-9`, `_` and `-`, starting with a letter, not starting with `github`
    /// ([`crate::service::config::is_tracker_name`]).
    fn name(&self) -> &'static str;
    /// Parse and check the section's own `config` at load; returns its `base_url`, which a
    /// `production` config must give as https.
    fn check_config(&self, t: &TrackerSection) -> Result<String, ConfigError>;
    /// Whether this plug-in has a client for the tracker's live API. Without one, `production`
    /// (which refuses fakes) refuses the section (`TrackerNotBuilt`).
    fn live(&self) -> bool {
        false
    }
    /// Build the lane. `client` is the lane's client slot, which the loop keeps across the lane's
    /// rebuilds: a plug-in makes its client when the slot is empty and reuses it after.
    fn build(&self, ctx: LaneContext, t: &TrackerSection, client: &mut Option<TrackerClient>) -> Result<Arc<dyn TrackerLane>, String>;
}

/// One built tracker lane. Both calls run on the blocking pool.
pub trait TrackerLane: Send + Sync {
    /// Project one human-level node's view (`node_view_at`); the events to append.
    fn project(&self, view: &Value, now_ms: u64) -> Result<Vec<Event>, String>;
    /// Reconcile every human-level node's view: per node id, the events to append. `None`: this
    /// tracker does not reconcile.
    fn reconcile(&self, _views: &[Value]) -> Option<Vec<(String, Result<Vec<Event>, String>)>> {
        None
    }
}

/// The trackers a binary registers.
#[derive(Clone, Default)]
pub struct Trackers(Vec<Arc<dyn TrackerPlugin>>);

impl Trackers {
    /// No tracker plug-in: every enabled tracker section is refused.
    pub fn none() -> Trackers {
        Trackers(vec![])
    }
    pub fn new(plugins: Vec<Arc<dyn TrackerPlugin>>) -> Trackers {
        Trackers(plugins)
    }
    pub fn get(&self, name: &str) -> Option<&Arc<dyn TrackerPlugin>> {
        self.0.iter().find(|p| p.name() == name)
    }
    /// The registered plug-ins' names, in registration order.
    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.iter().map(|p| p.name())
    }
}

/// A node's folded view at `now_s` (`node_view_at`), for a plug-in's own store-backed ports.
pub fn view_at(store: &FjallStore, node: &str, now_s: u64) -> Option<Value> {
    store.node_view_at(node, now_s).ok().flatten()
}

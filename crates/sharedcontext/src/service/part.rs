//! A part a composing binary runs in the service's process. It reads its own top-level section of
//! the config, named by [`Part::section`], holds keys the start checks with the service's own, and
//! ticks over the store. The core knows no more of it than that; its health is reported under its
//! section's name ([`crate::service::health::Health::part_enabled`]).
//!
//! The start calls it at fixed points, so the start order holds:
//! 1. at load, [`Part::check`] checks the section, where the core checked it before;
//! 2. after the store opens, [`Part::open`] reads the part's keys on the blocking pool (it may
//!    read a directory); the bootstrap checks then check them with the service's own keys;
//! 3. after the bootstrap checks, before the first sweep and before `/mcp` serves,
//!    [`Part::start`] builds the part; the start runs its first tick, then ticks it every
//!    period;
//! 4. at shutdown, its timer stops, shutdown waits for a tick in flight to end (no tick runs
//!    after this), and then, after the directory loop stops and before the last ship, its `stop`
//!    runs on the blocking pool. A part needs no lock of its own to keep a tick and `stop` apart.
//!
//! A refusal at 2 or 3 stops the listener and closes the store before the start fails.

use crate::service::config::{ConfigError, ServiceConfig};
use crate::service::health::Health;
use crate::service::StartError;
use serde_json::Value;
use crate::store::FjallStore;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use crate::work::Policy;
use crate::mcp::Clock;

/// A key the part signs with, and the role the log must give it. Built with [`HeldKey::new`]
/// (`#[non_exhaustive]`, so a field added later breaks no part).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HeldKey {
    pub pubkey: String,
    /// what the key is, in refusals (`agent key`)
    pub what: &'static str,
    /// how the role check names it (`agent key (from the directory)`)
    pub checked_as: &'static str,
    /// the role it must have (`agent`)
    pub role: &'static str,
    /// checked only when the registry knows the key (a directory agent not enrolled yet)
    pub only_if_registered: bool,
}

/// What the part is started with. The service builds it; `#[non_exhaustive]`, so a field added
/// later breaks no part.
#[non_exhaustive]
pub struct PartContext<'a> {
    pub cfg: &'a ServiceConfig,
    /// the part's section of the config ([`Part::section`])
    pub section: &'a Value,
    /// the policy in force at the start
    pub policy: &'a Policy,
    pub store: Arc<FjallStore>,
    pub clock: Clock,
    pub health: Arc<Health>,
    pub data_dir: PathBuf,
    /// the service's system key
    pub system: crate::signed::Signer,
}

/// How a started part runs. Built with [`Started::new`] (`#[non_exhaustive]`, so a field added
/// later breaks no part).
#[non_exhaustive]
pub struct Started {
    /// between ticks
    pub period: Duration,
    /// one tick, on the blocking pool; it reports its own health
    pub tick: Arc<dyn Fn() + Send + Sync>,
    /// at shutdown, once its timer has stopped and a tick in flight has ended
    pub stop: Box<dyn FnOnce() + Send>,
}

impl HeldKey {
    /// `pubkey`, named `what` in refusals and `checked_as` by the role check, which must find
    /// `role`; checked whether or not the registry knows the key.
    pub fn new(pubkey: impl Into<String>, what: &'static str, checked_as: &'static str, role: &'static str) -> HeldKey {
        HeldKey { pubkey: pubkey.into(), what, checked_as, role, only_if_registered: false }
    }
    /// Check the role only when the registry knows the key (a directory agent not enrolled yet).
    pub fn only_if_registered(mut self) -> HeldKey {
        self.only_if_registered = true;
        self
    }
}

impl Started {
    /// Tick every `period`; `stop` runs at shutdown, once the timer has stopped and a tick in
    /// flight has ended.
    pub fn new(period: Duration, tick: Arc<dyn Fn() + Send + Sync>, stop: Box<dyn FnOnce() + Send>) -> Started {
        Started { period, tick, stop }
    }
}

/// The part (see the module docs).
pub trait Part: Send + Sync {
    /// The top-level config key of the part's section, and the name its health is reported under:
    /// 1 to 32 of `a-z`, `0-9` and `_`, starting with a letter, and not a field of the config.
    fn section(&self) -> &'static str;
    /// Check the part's section at load; a refusal is [`ConfigError::Part`] (or a shared check's).
    fn check(&self, cfg: &ServiceConfig, section: &Value) -> Result<(), ConfigError>;
    /// Read the part's keys (on the blocking pool). Returns the keys it signs with; none when the
    /// section is not enabled.
    fn open(&self, cfg: &ServiceConfig, section: &Value) -> Result<Vec<HeldKey>, StartError>;
    /// Build the part; `None` when the section is not enabled.
    fn start(&self, ctx: PartContext<'_>) -> Result<Option<Started>, StartError>;
}

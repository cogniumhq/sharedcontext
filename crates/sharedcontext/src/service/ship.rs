//! Shipping in the service.
//!
//! - The **shipper task**: with `ship.enabled`, the store's `Shipper` runs every `ship.interval_s`
//!   and ships `events[checkpoint+1 ..= head]` as segments, with the store's policy document beside
//!   them and its digest in each manifest. Shutdown ships once more after every writer has stopped
//!   (including a sweep already running on the blocking pool) and before the store closes, so a
//!   planned stop whose last ship completes within `last_ship_timeout_s` (default 25 s) leaves
//!   nothing unshipped; when the bound is hit the service logs what stayed unshipped and closes
//!   anyway. A SIGKILL loses from the shipped copy at most what came after the last ship (one
//!   interval). Acks stay after the local fsync: a failed ship never refuses an append.
//! - `/readyz`: the shipper is degraded detail, never a 503: `degraded.shipper` when its
//!   last good ship is older than 3 × `interval_s`, with its lag in events.
//! - `--ship-once`: open the store alone, ship the whole log (from seq 1, whatever the
//!   local checkpoint says) to the configured target, close.
//! - `--restore`: `ship::restore` into `<data_dir>/store.restoring`, recording the shipped policy,
//!   then the store's own check (`check_node_state`); only a store that passes is renamed to
//!   `<data_dir>/store`, which must be absent or empty. `ops/` is not restored (checkpoints only
//!   replay). The bucket is not a trust root: a shipped policy other than the config's is refused
//!   unless `--accept-policy sha256:<hex>` pins that digest.

use crate::service::config::{ConfigError, ServiceConfig, ShipSection, ShipTarget};
use crate::service::health::Health;
use object_store::ObjectStore;
use crate::store::{FjallStore, RestoreReport, Shipped, Shipper, StoreConfig};
use std::sync::Arc;

/// The object store a `ship.target` names. `local`: a directory (created if missing). `s3`: an
/// S3-compatible endpoint (feature `s3`), its credentials read from the named environment
/// variables; their values are never logged.
pub fn object_store(target: &ShipTarget) -> Result<Arc<dyn ObjectStore>, ConfigError> {
    match target.kind.as_str() {
        "local" => {
            let dir = target
                .dir
                .as_ref()
                .ok_or_else(|| ConfigError::Ship("target kind local needs dir".into()))?;
            std::fs::create_dir_all(dir)
                .map_err(|e| ConfigError::Ship(format!("{}: {e}", dir.display())))?;
            let fs = object_store::local::LocalFileSystem::new_with_prefix(dir)
                .map_err(|e| ConfigError::Ship(e.to_string()))?;
            Ok(Arc::new(fs))
        }
        #[cfg(feature = "s3")]
        "s3" => {
            let env = |name: &Option<String>| -> Result<String, ConfigError> {
                // set and not empty, never quoted (`SecretEnvMissing` / `SecretEnvInvalid`)
                crate::service::config::read_secret(crate::service::config::Secret::Env(name.as_deref().unwrap_or_default()))
            };
            let endpoint = target
                .endpoint
                .clone()
                .ok_or_else(|| ConfigError::Ship("target kind s3 needs endpoint".into()))?;
            if crate::service::config::has_userinfo(&endpoint) {
                return Err(ConfigError::ShipEndpointUserinfo);
            }
            let s3 = object_store::aws::AmazonS3Builder::new()
                .with_allow_http(endpoint.starts_with("http://"))
                .with_endpoint(endpoint)
                .with_bucket_name(target.bucket.clone().unwrap_or_default())
                .with_region(target.region.clone().unwrap_or_else(|| "us-east-1".into()))
                .with_access_key_id(env(&target.access_key_id_env)?)
                .with_secret_access_key(env(&target.secret_access_key_env)?)
                .with_virtual_hosted_style_request(false)
                .build()
                .map_err(|e| ConfigError::Ship(format!("s3: {e}")))?;
            Ok(Arc::new(s3))
        }
        #[cfg(not(feature = "s3"))]
        "s3" => Err(ConfigError::ShipS3NotBuilt),
        other => Err(ConfigError::Ship(format!(
            "target kind {other:?} is not local or s3"
        ))),
    }
}

/// The running shipper: one ship at a time (the timer and shutdown share it).
pub struct ShipLoop {
    shipper: Shipper,
    health: Arc<Health>,
    lock: tokio::sync::Mutex<()>,
    pub interval_s: u64,
    pub last_ship_timeout_s: u64,
}

impl ShipLoop {
    pub fn new(
        store: Arc<FjallStore>,
        objects: Arc<dyn ObjectStore>,
        section: &ShipSection,
        tenant: &str,
        health: Arc<Health>,
    ) -> ShipLoop {
        health.shipper_enabled(section.interval_s, store.ship_checkpoint().unwrap_or(0));
        ShipLoop {
            shipper: Shipper::new(store, objects, section.prefix(tenant)),
            health,
            lock: tokio::sync::Mutex::new(()),
            interval_s: section.interval_s,
            last_ship_timeout_s: section.last_ship_timeout_s,
        }
    }

    /// The last ship at shutdown, bounded by `last_ship_timeout_s`; logs the outcome, and on a
    /// timeout what stayed unshipped (still in the local store; a restore from the bucket would
    /// lack it).
    pub async fn last_ship(&self) {
        let bound = std::time::Duration::from_secs(self.last_ship_timeout_s.max(1));
        match tokio::time::timeout(bound, self.ship()).await {
            Ok(Ok(s)) => crate::service::log::info(
                "last_ship",
                serde_json::json!({"checkpoint": s.map(|s| s.checkpoint)
                    .unwrap_or_else(|| self.shipper.store.ship_checkpoint().unwrap_or(0))}),
            ),
            Ok(Err(e)) => crate::service::log::error("last_ship", serde_json::json!({"error": e})),
            Err(_) => {
                let ckpt = self.shipper.store.ship_checkpoint().unwrap_or(0);
                let head = self.shipper.store.head();
                // the unshipped events stay in the local store; a restore from the bucket would lack them
                crate::service::log::error(
                    "last_ship",
                    serde_json::json!({"error": "timed_out", "timeout_s": bound.as_secs(), "checkpoint": ckpt, "head": head, "unshipped": head.saturating_sub(ckpt)}),
                );
                self.health.ship_failed(format!("last ship timed out after {}s", bound.as_secs()));
            }
        }
    }

    /// One ship now; reports into `/readyz`. Errors are logged by name, never with a credential.
    pub async fn ship(&self) -> Result<Option<Shipped>, String> {
        let _one = self.lock.lock().await;
        match self.shipper.ship().await {
            Ok(s) => {
                let ckpt = s
                    .as_ref()
                    .map(|s| s.checkpoint)
                    .unwrap_or_else(|| self.shipper.store.ship_checkpoint().unwrap_or(0));
                self.health.ship_ok(ckpt);
                Ok(s)
            }
            Err(e) => {
                let e = e.to_string();
                crate::service::log::warn("ship", serde_json::json!({"error": e}));
                self.health.ship_failed(e.clone());
                Err(e)
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ShipCommandError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("the config has no `ship` section: it names where the log is shipped to and restored from")]
    NoShipSection,
    #[error("store: {0}")]
    Store(String),
    #[error("ship: {0}")]
    Ship(String),
    #[error(
        "restore target {0} is not empty: restore only into an empty store directory"
    )]
    TargetNotEmpty(std::path::PathBuf),
    #[error("restore target {0} cannot be read ({1}): refused, since it may hold a store")]
    TargetUnreadable(std::path::PathBuf, String),
    #[error("the restored store fails its check: {0}")]
    Check(String),
    /// The bucket's manifests name a policy other than the config's, and no `--accept-policy`
    /// pins it (the bucket is not the restore's trust root).
    #[error("refused: the shipped policy {shipped} is not the config's policy {config}; the bucket does not supply the trust root. If you have verified it out of band, rerun with --accept-policy {shipped} (and point policy_file at that document)")]
    PolicyNotAccepted { shipped: String, config: String },
    /// `--accept-policy` names a digest the manifests do not name.
    #[error("refused: --accept-policy {pin} is not the shipped policy ({shipped})")]
    PolicyPinMismatch { pin: String, shipped: String },
    #[error("--accept-policy takes sha256:<64 lowercase hex>, the exact digest of the policy to accept")]
    BadPolicyPin,
}

impl From<crate::store::ShipError> for ShipCommandError {
    fn from(e: crate::store::ShipError) -> Self {
        use crate::store::ShipError as E;
        match e {
            E::PolicyNotPinned { shipped, given } => ShipCommandError::PolicyNotAccepted { shipped, config: given },
            E::PolicyPinMismatch { pin, shipped } => ShipCommandError::PolicyPinMismatch {
                pin,
                shipped: shipped.unwrap_or_else(|| "the manifests name none".into()),
            },
            other => ShipCommandError::Ship(other.to_string()),
        }
    }
}

/// What `--ship-once` did.
#[derive(Clone, Debug)]
pub struct ShipOnceReport {
    pub prefix: String,
    pub head: u64,
    pub segments: usize,
    pub policy_digest: Option<String>,
}

fn section(cfg: &ServiceConfig) -> Result<&ShipSection, ShipCommandError> {
    cfg.ship.as_ref().ok_or(ShipCommandError::NoShipSection)
}

/// `--ship-once`: open the store alone (under the policy it records, else the config's),
/// ship the whole log from seq 1, close. `objects` overrides the configured target (tests).
pub async fn ship_once(
    cfg: &ServiceConfig,
    objects: Option<Arc<dyn ObjectStore>>,
) -> Result<ShipOnceReport, ShipCommandError> {
    let s = section(cfg)?;
    let objects = match objects {
        Some(o) => o,
        None => object_store(&s.target)?,
    };
    let policy = crate::service::load_policy(cfg).map_err(|e| ShipCommandError::Store(e.to_string()))?;
    let sc = StoreConfig::new(crate::service::ops::store_dir(&cfg.data_dir), policy).policy_from_store();
    let store = tokio::task::spawn_blocking(move || FjallStore::open(sc))
        .await
        .map_err(|e| ShipCommandError::Store(e.to_string()))?
        .map_err(|e| ShipCommandError::Store(e.to_string()))?;
    let store = Arc::new(store);
    let prefix = s.prefix(&cfg.tenant);
    let shipper = Shipper::new(store.clone(), objects, prefix.clone());
    let r = shipper.ship_from(0).await;
    drop(shipper);
    let head = store.head();
    let policy_digest = store.recorded_policy().ok().flatten().map(|p| p.digest());
    let st = store.clone();
    let _ = tokio::task::spawn_blocking(move || st.close()).await;
    let shipped = r.map_err(|e| ShipCommandError::Ship(e.to_string()))?;
    Ok(ShipOnceReport {
        prefix,
        head,
        segments: shipped.map(|s| s.manifests.len()).unwrap_or(0),
        policy_digest,
    })
}

/// What `--restore` did.
#[derive(Clone, Debug)]
pub struct RestoreOutcome {
    pub report: RestoreReport,
    pub prefix: String,
}

/// The staging directory a restore fills before it becomes `<data_dir>/store`.
pub fn restoring_dir(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("store.restoring")
}

/// `--restore`: restore `<data_dir>/store` from the configured target. The target directory must be
/// absent or empty (an unreadable one is refused). The restore fills `<data_dir>/store.restoring`
/// (a leftover from an interrupted restore is removed first: it was never opened by the service),
/// runs the store's own check on it, and only then renames it to `store`; so a killed or failed
/// restore never leaves a partial `store` for the service to start on. A failed restore removes the
/// staging directory; a failed check keeps it aside as `store.restore-failed-<ms>` for inspection.
///
/// Trust: when the manifests name a policy other than the config's, the restore is refused unless
/// `accept_policy` pins exactly that digest (`--accept-policy sha256:<hex>`). Accepted or the
/// config's own, it is recorded in the restored store. The store is closed again: start the service
/// afterwards.
pub async fn restore(
    cfg: &ServiceConfig,
    objects: Option<Arc<dyn ObjectStore>>,
    accept_policy: Option<&str>,
) -> Result<RestoreOutcome, ShipCommandError> {
    restore_checked(cfg, objects, accept_policy, |st| st.check_node_state().map_err(|e| e.to_string())).await
}

/// [`restore`] with the check as a parameter (tests make it fail).
#[doc(hidden)]
pub async fn restore_checked<C>(
    cfg: &ServiceConfig,
    objects: Option<Arc<dyn ObjectStore>>,
    accept_policy: Option<&str>,
    check: C,
) -> Result<RestoreOutcome, ShipCommandError>
where
    C: FnOnce(&FjallStore) -> Result<Vec<String>, String> + Send + 'static,
{
    if accept_policy.is_some_and(|p| !crate::store::is_policy_digest(p)) {
        return Err(ShipCommandError::BadPolicyPin);
    }
    let s = section(cfg)?;
    let objects = match objects {
        Some(o) => o,
        None => object_store(&s.target)?,
    };
    let dir = crate::service::ops::store_dir(&cfg.data_dir);
    match std::fs::read_dir(&dir) {
        Ok(mut d) => {
            if d.next().is_some() {
                return Err(ShipCommandError::TargetNotEmpty(dir));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(ShipCommandError::TargetUnreadable(dir, e.to_string())),
    }
    let staging = restoring_dir(&cfg.data_dir);
    if staging.exists() {
        crate::service::log::warn(
            "restore_staging_removed",
            serde_json::json!({"path": staging.display().to_string(), "message": "left by an interrupted restore"}),
        );
        std::fs::remove_dir_all(&staging)
            .map_err(|e| ShipCommandError::Store(format!("{}: {e}", staging.display())))?;
    }
    let policy = crate::service::load_policy(cfg).map_err(|e| ShipCommandError::Store(e.to_string()))?;
    let prefix = s.prefix(&cfg.tenant);
    let restored = crate::store::restore_pinned(
        objects,
        prefix.clone(),
        StoreConfig::new(&staging, policy),
        accept_policy,
    )
    .await;
    let (store, report) = match restored {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e.into());
        }
    };
    let store = Arc::new(store);
    let st = store.clone();
    let issues = tokio::task::spawn_blocking(move || check(&st))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r);
    let st = store.clone();
    let _ = tokio::task::spawn_blocking(move || st.close()).await;
    drop(store);
    let failed = match issues {
        Ok(v) if v.is_empty() => None,
        Ok(v) => Some(format!("{} issue(s), first: {}", v.len(), v[0])),
        Err(e) => Some(e),
    };
    if let Some(why) = failed {
        let aside = cfg.data_dir.join(format!(
            "store.restore-failed-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        ));
        let kept = match std::fs::rename(&staging, &aside) {
            Ok(()) => format!("kept aside as {}", aside.display()),
            Err(_) => {
                let _ = std::fs::remove_dir_all(&staging);
                "removed".into()
            }
        };
        return Err(ShipCommandError::Check(format!("{why}; no store restored, the attempt {kept}")));
    }
    // only a checked store becomes `store`: an empty `store` directory goes first
    if dir.exists() {
        std::fs::remove_dir(&dir)
            .map_err(|e| ShipCommandError::Store(format!("{}: {e}", dir.display())))?;
    }
    std::fs::rename(&staging, &dir)
        .map_err(|e| ShipCommandError::Store(format!("{} -> {}: {e}", staging.display(), dir.display())))?;
    if let Ok(d) = std::fs::File::open(&cfg.data_dir) {
        let _ = d.sync_all();
    }
    Ok(RestoreOutcome { report, prefix })
}

//! The first-tenant bootstrap: a policy document with the tenant's own keys.
//!
//! The built-in default policy (`policy/default-policy.json`, used when the config names no
//! `policy_file`) registers the **public test fixture's** keys. A new tenant has its own system
//! key, which that registry does not know, so the service refuses to start until the tenant has its
//! own policy file. [`init_policy`] writes one: the default policy with `actors` replaced by the
//! tenant's first steward (a person's own key, given by its pubkey: the service never holds it),
//! the service's system key and each enabled adapter's key, all read from the config's key files.
//! `sharedcontext-service --init-policy <out> --steward <pubkey> --config <file>` runs it.
//!
//! Hosted agents are not written: an agent needs a sponsor, and the steward enrols it through the
//! log (`actor.enrolled`) or a later `project.policy_set`.

use crate::service::config::{read_secret_signer, ServiceConfig};
use crate::service::projection::AdapterKeys;
use serde_json::Value;
use crate::signed::Actor;
use std::collections::BTreeMap;
use crate::work::Policy;

/// Why no policy was written.
#[derive(Debug, thiserror::Error)]
pub enum InitPolicyError {
    #[error(transparent)]
    Config(#[from] crate::service::config::ConfigError),
    #[error("--steward {0} is not a 64-hex x-only public key")]
    Steward(String),
    #[error("{0}")]
    Keys(String),
    #[error("the written policy does not load: {0}")]
    Policy(String),
}

/// The default policy's settings for an actor of `role` (stage and limits), so the written policy
/// stays in step with the shipped one.
fn like(default: &Policy, role: &str, label: &str) -> Actor {
    let mut a = default.actors.values().find(|a| a.role == role).cloned().unwrap_or_else(|| Actor::new(role, label));
    a.label = label.into();
    a.owner = None;
    a.expires_at = None;
    a.stage = "prod".into();
    a
}

/// The tenant's policy document (pretty JSON): the default policy with `actors` holding the
/// steward `steward` (x-only hex), the config's system key (`system`, owned by the steward) and
/// each enabled adapter's key (`adapter`, owned by the steward). Fails on a malformed steward key,
/// and on a key used twice (the start would refuse it too).
pub fn init_policy(cfg: &ServiceConfig, steward: &str) -> Result<String, InitPolicyError> {
    let steward = steward.trim().to_ascii_lowercase();
    if steward.len() != 64 || !steward.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InitPolicyError::Steward(crate::service::config::shown(&steward)));
    }
    let default = Policy::default_policy();
    let system = read_secret_signer(cfg.system_key()?)?;
    let mut actors: BTreeMap<String, Actor> = BTreeMap::new();
    let mut add = |pk: &str, actor: Actor| -> Result<(), InitPolicyError> {
        if let Some(prev) = actors.insert(pk.to_string(), actor.clone()) {
            return Err(InitPolicyError::Keys(format!("one key {}… is both the {} and the {}: each role signs with its own key", &pk[..12], prev.label, actor.label)));
        }
        Ok(())
    };
    add(&steward, like(&default, "steward", "steward"))?;
    add(&system.pubkey(), like(&default, "system", "ticket-service").with_owner(&steward))?;
    if let Some(a) = cfg.adapters.as_ref() {
        for (name, k) in AdapterKeys::read(a)?.keys {
            add(&k.pubkey(), like(&default, "adapter", &format!("{name}-adapter")).with_owner(&steward))?;
        }
    }
    let mut doc: Value = serde_json::from_str(crate::work::policy::DEFAULT_POLICY_JSON).map_err(|e| InitPolicyError::Policy(e.to_string()))?;
    doc["actors"] = serde_json::to_value(&actors).map_err(|e| InitPolicyError::Policy(e.to_string()))?;
    let text = serde_json::to_string_pretty(&doc).map_err(|e| InitPolicyError::Policy(e.to_string()))? + "\n";
    Policy::from_json(&text).map_err(|e| InitPolicyError::Policy(crate::work::policy::describe_error(&text, &e)))?;
    Ok(text)
}

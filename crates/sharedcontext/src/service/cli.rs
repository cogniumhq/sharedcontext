//! The service's command line, shared by every binary that composes the service: the core's own
//! `sharedcontext-service`, which composes nothing, and a binary that calls [`run`] with its
//! [`Composition`] (tracker plug-ins, directory client).
//!
//! `sharedcontext-service --config <file>`: start the ticket service from its config file, print
//! `listening <addr>` on stdout once `/mcp` is served, and shut down gracefully on SIGTERM or
//! SIGINT.
//!
//! `sharedcontext-service --init-policy <out> --steward <pubkey> --config <file>`: write a first
//! tenant's policy document (the default policy with the tenant's own keys, `tenant::init_policy`)
//! to `<out>`, which must not exist yet, and exit. Then set `policy_file` in the config to it.
//!
//! `sharedcontext-service --ship-once --config <file>`: with the service stopped, open
//! the store alone, ship the whole log to the config's `ship` target, close, and exit.
//!
//! `sharedcontext-service --restore --config <file> [--accept-policy sha256:<hex>]`: with the
//! service stopped, restore `<data_dir>/store` (absent or empty) from the config's `ship` target,
//! through `<data_dir>/store.restoring`, recording the shipped policy; run the store's check; print
//! the head, the last manifest's `last_seq` and the policy; exit non-zero on any failure. A shipped
//! policy other than the config's is refused unless `--accept-policy` names its exact digest (the
//! bucket is not a trust root). Then start the service.

use crate::service::config::ServiceConfig;
use crate::service::{log, Clock, Composition, Injected, Service};
use serde_json::json;

const USAGE: &str = "usage: sharedcontext-service --config <file>\n       sharedcontext-service --init-policy <out> --steward <pubkey> --config <file>\n       sharedcontext-service --ship-once --config <file>\n       sharedcontext-service --restore --config <file> [--accept-policy sha256:<hex>]";

/// Run the command line with what this binary composes (nothing in the core's own binary).
pub async fn run(composition: Composition) -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1));
    let path = flag("--config").ok_or_else(|| anyhow::anyhow!(USAGE))?;
    // a refusal is one JSON line on stderr, by name, and exit code 1
    let cfg = match ServiceConfig::load_with(std::path::Path::new(path), &composition) {
        Ok(c) => c,
        Err(e) => refused(log::error_name(&e), e.to_string()),
    };
    log::set_tenant(&cfg.tenant);
    if let Some(out) = flag("--init-policy") {
        let steward = flag("--steward").ok_or_else(|| anyhow::anyhow!("--init-policy needs --steward <the first steward's x-only pubkey, 64 hex>\n{USAGE}"))?;
        let text = crate::service::tenant::init_policy(&cfg, steward)?;
        // never overwrite: a policy in use is changed through project.policy_set, not here
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(out).map_err(|e| anyhow::anyhow!("--init-policy {out}: {e}"))?;
        std::io::Write::write_all(&mut f, text.as_bytes())?;
        // the digest the steward's tool checks the file against (`--policy-digest`) and the
        // service logs as `store_open`'s `policy`
        let digest = crate::work::Policy::from_json(&text).map(|p| p.digest()).map_err(|e| anyhow::anyhow!("--init-policy {out}: {}", crate::work::policy::describe_error(&text, &e)))?;
        println!("wrote {out} (policy {digest}): set \"policy_file\" in {path} to it, start the service, and let the steward sign project.created through /mcp with --policy-digest {digest}");
        return Ok(());
    }
    let has = |name: &str| args.iter().any(|a| a == name);
    if has("--accept-policy") && !has("--restore") {
        anyhow::bail!("--accept-policy goes with --restore only\n{USAGE}");
    }
    if has("--ship-once") && has("--restore") {
        anyhow::bail!("--ship-once and --restore are separate steps\n{USAGE}");
    }
    if has("--ship-once") {
        let r = crate::service::ship::ship_once(&cfg, None).await?;
        println!("shipped {} segment(s) to {}: head {}, policy {}", r.segments, r.prefix, r.head, r.policy_digest.as_deref().unwrap_or("not_recorded"));
        return Ok(());
    }
    if has("--restore") {
        let accept = match args.iter().position(|a| a == "--accept-policy") {
            Some(i) => Some(args.get(i + 1).ok_or_else(|| anyhow::anyhow!("--accept-policy needs sha256:<hex>\n{USAGE}"))?.as_str()),
            None => None,
        };
        let r = crate::service::ship::restore(&cfg, None, accept).await?;
        let rep = &r.report;
        if rep.given_policy_differs {
            log::warn("restore_policy_accepted", json!({"policy": rep.policy_digest.as_deref().unwrap_or(""), "message": "the shipped policy differs from the config's; accepted by --accept-policy, the restore replayed under it and recorded it (point policy_file at that document before starting)"}));
        }
        println!("restored from {}: head {}, last manifest last_seq {}, policy {}, check ok", r.prefix, rep.head, rep.last_manifest_seq, rep.policy_digest.as_deref().unwrap_or("not_recorded"));
        return Ok(());
    }
    if cfg.policy_file.is_none() && cfg.policy_env.is_none() {
        log::warn("default_policy", json!({"message": "no policy_file: the built-in default policy registers only the public test fixture's keys (for tests and demos; a tenant writes its own with --init-policy)"}));
    }
    // The handlers go in before `listening` is printed: a supervisor (or a test) may send
    // SIGTERM as soon as it reads that line, and a signal that arrives before its handler is
    // installed kills the process with no graceful shutdown.
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let running = match Service::start(cfg, Injected::composed(Clock::wall(), composition)).await {
        Ok(r) => r,
        Err(e) => refused(e.name(), e.to_string()),
    };
    log::info("start", json!({"listen": running.addr().to_string(), "head": running.store().head(), "version": env!("CARGO_PKG_VERSION")}));
    println!("listening {}", running.addr());
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    let settled = running.shutdown().await;
    log::info("shutdown", json!({"settled": settled}));
    Ok(())
}

fn refused(name: String, message: String) -> ! {
    log::error("start_refused", json!({"error": name, "message": message}));
    std::process::exit(1)
}

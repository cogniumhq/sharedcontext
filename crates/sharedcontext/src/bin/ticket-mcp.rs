//! ticket-mcp: the MCP tools over stdio, served from the fjall store
//! (`sharedcontext::mcp::TicketServer`). Flags:
//!
//! - `--data <dir>`: the store directory (default: a temporary directory removed on exit);
//! - `--policy <file>`: the policy document (default: the built-in default policy);
//! - `--system-key <hex>` · `--system-seed <seed>`: the service's own key (reactions, sweeper);
//! - `--agent-key <hex>` · `--agent-seed <seed>`: an agent-side server's one agent key: the
//!   server signs `claim_next` and any write tool called without `event` with it; never the
//!   system key;
//! - `--insecure-spike`: the keyless 0.1 stamping path (the store checks ids, not signatures; a build with `test-util` only);
//!   also serves the test tools `emit` and `advance_time`;
//! - `--virtual-clock <epoch s>`: time moves only through `advance_time`, which this flag serves;
//! - `--load <log.jsonl>`: append a log first (each event at its own receipt time);
//! - `--seed-demo`: a demo project signed with the fixture's throwaway keys;
//! - `--demo-agent`: the demo (implies `--seed-demo`) with the fixture's throwaway agent key as
//!   the agent key, so a chat agent that holds no key can claim, note and renew;
//! - `--changes`: serve `changes`, the change feed (`changes@1`; off without it).
//! - `--lineage`: serve `lineage`, the lineage read (off without it).
//!
//! Before every tool call the server runs the sweeper at `now`. Without `--insecure-spike`
//! and `--virtual-clock` it serves only the contract's tools (`sharedcontext::mcp::CONTRACT_TOOLS`, `changes` only with `--changes`).

use rmcp::{transport::stdio, ServiceExt};
use std::path::PathBuf;
use std::sync::Arc;
use sharedcontext::work::keys::Keyring;
use sharedcontext::work::{Policy, Signer};
use sharedcontext::mcp::{load_jsonl, seed_demo, Clock, StoreOptions, TicketServer, ToolOptions};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned());
    let has = |name: &str| args.iter().any(|a| a == name);
    let policy = match flag("--policy") {
        Some(p) => Policy::load(std::path::Path::new(&p)).map_err(|e| anyhow::anyhow!(e))?,
        None => Policy::default_policy(),
    };
    let insecure = has("--insecure-spike");
    let demo_agent = has("--demo-agent");
    let seed = has("--seed-demo") || demo_agent;
    // the service's own key: --system-key <hex secret> | --system-seed <seed> | (demo) the fixture's system seed
    let system = match (flag("--system-key"), flag("--system-seed")) {
        (Some(hex), _) => Some(Signer::from_hex(&hex).map_err(|e| anyhow::anyhow!(e))?),
        (None, Some(seed)) => Some(Signer::from_seed(&seed)),
        (None, None) if seed || insecure => Some(Signer::from_seed("wg-fixture-system")),
        _ => None,
    };
    // an agent-side server may hold its agent's key for one-call claim_next: --agent-key <hex> | --agent-seed <seed>
    // or (--demo-agent) the fixture's throwaway agent key, which the demo project admits
    let agent = match (flag("--agent-key"), flag("--agent-seed"), demo_agent) {
        (Some(_), _, true) | (_, Some(_), true) => anyhow::bail!("--demo-agent brings its own agent key: drop --agent-key / --agent-seed"),
        (Some(hex), _, _) => Some(Signer::from_hex(&hex).map_err(|e| anyhow::anyhow!(e))?),
        (None, Some(seed), _) => Some(Signer::from_seed(&seed)),
        (None, None, true) => Keyring::fixture().by_label("agent-alpha").cloned(),
        (None, None, false) => None,
    };
    if let (Some(a), Some(s)) = (&agent, &system) {
        anyhow::ensure!(a.pubkey() != s.pubkey(), "the agent key must not be the service's system key");
    }
    let clock = match flag("--virtual-clock").and_then(|v| v.parse::<u64>().ok()) {
        Some(epoch) => Clock::manual(epoch * 1000),
        None => Clock::wall(),
    };
    // --data <dir>, else a temporary directory removed on exit (after the store closed)
    let (tmp, data): (Option<tempfile::TempDir>, PathBuf) = match flag("--data") {
        Some(d) => (None, PathBuf::from(d)),
        None => {
            let t = tempfile::Builder::new().prefix("ticket-mcp-").tempdir()?;
            let p = t.path().to_path_buf();
            (Some(t), p)
        }
    };
    let opts = StoreOptions { policy, system: system.clone(), insecure, clock: clock.clone() };
    let store = match flag("--load") {
        Some(path) => {
            let (store, n) = load_jsonl(&opts, &data, std::path::Path::new(&path))?;
            eprintln!("ticket-mcp: loaded {} events from {} (head {})", n, path, store.head());
            store
        }
        None => opts.open(&data)?,
    };
    if seed {
        if store.project_id().is_none() {
            seed_demo(&store, clock.now_s());
        }
        eprintln!("ticket-mcp: seeded demo project with {} nodes (throwaway fixture keys)", store.node_state_len().unwrap_or(0));
    }
    let store = Arc::new(store);
    eprintln!("ticket-mcp: ready (data={}, virtual_clock={}, now={}, insecure_spike={}, system_key={}, agent_key={})", data.display(), clock.is_manual(), clock.now_s(), insecure, system.is_some(), agent.as_ref().map(|a| a.pubkey().as_str()).unwrap_or("none"));
    // the test tools only behind the explicit test flags: emit with --insecure-spike, advance_time
    // with --virtual-clock (or --insecure-spike)
    let test_tools = insecure || clock.is_manual();
    let server = TicketServer::new(store.clone(), ToolOptions { clock, insecure, agent, sweep_on_call: system, test_tools, changes: has("--changes"), lineage: has("--lineage") });
    let service = server.serve(stdio()).await?;
    service.waiting().await?;
    store.close();
    drop(store);
    drop(tmp);
    Ok(())
}

//! The conformance suite, feature `conformance`: what every binary composed from this library
//! shows, run against a service started with that binary's [`Composition`]. Its CI runs [`run`]
//! with its own composition (`cargo test -p <composer> --features conformance`).
//!
//! All semantics are the library's; a composer adds I/O. So the suite checks that the
//! composed service, through `/mcp`, serves the same contract and replays a log to the same state:
//! 1. **Tools:** `tools/list` names exactly the contract's tools a default deployment serves
//!    ([`crate::mcp::CONTRACT_TOOLS`] less the switched-off [`crate::mcp::FEED_TOOLS`]).
//! 2. **Replay:** the committed fixture log (`fixtures/log-0.2.jsonl`) is written through the
//!    store's own write path into the tenant's `data_dir`; the composed service starts on it with
//!    the clock at the log's last receipt. Its first sweep expires the claims whose lease lapsed
//!    before then (the fixture has no sweeper) and nothing else; `stats` counts the log's events
//!    and those expiries, under the fixture's project; and `state` answers every other node of
//!    `fixtures/expected-state.json` with that node's view, field for field, and each expired one
//!    with no open claim.
//! 3. **Writes:** a `submit` of a new node, signed by the fixture's steward, is appended at the
//!    next seq, and `state` serves it.
//!
//! The suite runs no adapter, directory loop or in-process part: those are the composer's I/O.
//! It uses the fixture's public throwaway keys only.

use crate::service::{Clock, Composition, Injected, Running, Service};
use serde_json::{json, Value};
use crate::store::{FjallStore, SharedContext, StoreConfig};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use crate::work::fixture::{Keyring, PROJECT};
use crate::work::log::read_jsonl;
use crate::work::policy::Policy;
use crate::work::types::{unknown_content_fields, KNOWN_TYPES};

const LOG: &str = include_str!("../../fixtures/log-0.2.jsonl");
const EXPECTED: &str = include_str!("../../fixtures/expected-state.json");

/// What passed: one line per check.
#[derive(Debug, Default)]
pub struct Report {
    pub passed: Vec<String>,
}

/// Run the suite against a service started with `c`. `Err` names the first check that failed.
pub async fn run(c: Composition) -> Result<Report, String> {
    let dir = tempfile::tempdir().map_err(|e| format!("temp dir: {e}"))?;
    let last = seed(&dir.path().join("data"))?;
    let keys = Keyring::fixture();
    let key = dir.path().join("system.hex");
    std::fs::write(&key, keys.system().secret().to_secret_hex()).map_err(|e| format!("key file: {e}"))?;
    restrict(&key)?;
    let cfg = json!({
        "format": crate::service::config::FORMAT,
        "tenant": "conformance",
        "data_dir": dir.path().join("data"),
        "system_key_file": key,
        "listen": "127.0.0.1:0",
    });
    let path = dir.path().join("service.json");
    std::fs::write(&path, cfg.to_string()).map_err(|e| format!("config: {e}"))?;
    let cfg = crate::service::config::ServiceConfig::load_with(&path, &c).map_err(|e| format!("the composed service refuses the suite's config: {e}"))?;
    let running = Service::start(cfg, Injected::composed(Clock::manual(last * 1000), c)).await.map_err(|e| format!("the composed service does not start on the replayed log: {e}"))?;
    let r = checks(&running, last).await;
    running.shutdown().await;
    r
}

/// The fixture's events through the store's write path, as `fixture_replay` does (strict
/// verification, the fixture's system key for the reactions, the log's own receipt clock; the
/// store reopened around each newer-minor event). Returns the last receipt time (s).
fn seed(data_dir: &std::path::Path) -> Result<u64, String> {
    let events = read_jsonl(LOG);
    let keys = Keyring::fixture();
    let clock = Arc::new(AtomicU64::new(0));
    let dir = crate::service::ops::store_dir(data_dir);
    let open = |(types, fields): (bool, bool)| {
        let c = clock.clone();
        let mut sc = StoreConfig::new(&dir, Policy::default_policy()).system_signer(keys.system());
        sc.accept_unknown_types = types;
        sc.accept_unknown_fields = fields;
        sc.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
        FjallStore::open(sc).map_err(|e| format!("seed store: {e}"))
    };
    let mut store = open((false, false))?;
    let mut last = 0;
    for e in &events {
        let x = e.event.event_type().unwrap_or("");
        let newer = (!KNOWN_TYPES.contains(&x), !unknown_content_fields(x, &e.event.content).is_empty());
        if newer.0 || newer.1 {
            drop(store);
            store = open(newer)?;
        }
        clock.store(e.received_at, Ordering::SeqCst);
        let raw = serde_json::to_string(&e.event).map_err(|e| e.to_string())?;
        let a = store.append(&raw).map_err(|err| format!("seed seq {}: {err}", e.seq))?;
        if a.seq != e.seq {
            return Err(format!("seed: event {} landed at seq {}", e.seq, a.seq));
        }
        if newer.0 || newer.1 {
            drop(store);
            store = open((false, false))?;
        }
        last = e.received_at;
    }
    if !store.close() {
        return Err("seed store: did not settle at close".into());
    }
    Ok(last)
}

async fn checks(running: &Running, now: u64) -> Result<Report, String> {
    let addr = running.addr();
    let store = running.store().clone();
    let mut report = Report::default();
    let r = tokio::task::spawn_blocking(move || -> Result<Vec<String>, String> {
        let mut passed = vec![];
        let mcp = Mcp::new(addr)?;

        // 1. the contract's tools, as a default deployment serves them
        let listed: BTreeSet<String> = mcp.request("tools/list", json!({}))?["tools"].as_array().ok_or("tools/list: no tools")?.iter().filter_map(|t| t["name"].as_str().map(String::from)).collect();
        let want: BTreeSet<String> = crate::mcp::CONTRACT_TOOLS.iter().filter(|t| !crate::mcp::FEED_TOOLS.contains(t)).map(|t| t.to_string()).collect();
        if listed != want {
            return Err(format!("tools/list: {:?} more, {:?} missing", listed.difference(&want).collect::<Vec<_>>(), want.difference(&listed).collect::<Vec<_>>()));
        }
        passed.push(format!("tools: the {} contract tools a default deployment serves", want.len()));

        // 2. the replayed log: the same events, project and node views
        let events = read_jsonl(LOG);
        let n = events.len() as u64;
        // the first sweep's expiries, after the log (a reaction of the service, signed by the
        // fixture's system key); nothing else may follow the log
        let after = store.events(n, &crate::store::EventFilter { limit: Some(1_000), ..Default::default() }).map_err(|e| e.to_string())?;
        let mut swept = BTreeSet::new();
        for e in &after.events {
            match (e.event_type(), e.node_id()) {
                (Some("claim.expired"), Some(node)) => {
                    swept.insert(node.to_string());
                }
                (x, _) => return Err(format!("after the replayed log: a {x:?} event, not the sweep's claim.expired")),
            }
        }
        let stats = mcp.tool("stats", json!({}))?;
        if stats["events"] != json!(n + after.events.len() as u64) || stats["project"] != json!(PROJECT) {
            return Err(format!("stats: events {} project {}, want {} and {PROJECT}", stats["events"], stats["project"], n + after.events.len() as u64));
        }
        let expected: Value = serde_json::from_str(EXPECTED).map_err(|e| e.to_string())?;
        let nodes = expected["nodes"].as_object().ok_or("expected-state.json: no nodes")?;
        for (id, want) in nodes {
            let got = mcp.tool("state", json!({"node": id}))?;
            if swept.contains(id) {
                if !got["claim"].is_null() || want["claim"].is_null() {
                    return Err(format!("state {id}: the sweep expired a claim it did not hold, or left it held: {}", got["claim"]));
                }
                continue;
            }
            if &got != want {
                let fields: Vec<&String> = want.as_object().map(|w| w.keys().filter(|k| got.get(k.as_str()) != w.get(k.as_str())).collect()).unwrap_or_default();
                return Err(format!("state {id}: differs from expected-state.json in {fields:?}"));
            }
        }
        passed.push(format!("replay: {n} events and {} sweep expiries, project {PROJECT}, {} node views as expected-state.json", swept.len(), nodes.len() - swept.len()));

        // 3. a write through /mcp lands at the next seq and is served
        let keys = Keyring::fixture();
        let steward = keys.by_label("steward").ok_or("fixture: no steward")?;
        let node = "tk_01JBCONFORMANCE0000000001";
        let ev = steward.builder(now, "node.created", PROJECT, "conformance-node").node(node).content(json!({"kind": "issue", "title": "conformance", "severity": "low"})).sign(&steward.secret());
        let sub = mcp.tool("submit", json!({"event": ev}))?;
        if sub["seq"] != json!(n + after.events.len() as u64 + 1) {
            return Err(format!("submit: {sub}"));
        }
        let v = mcp.tool("state", json!({"node": node}))?;
        if v["title"] != "conformance" || v["kind"] != "issue" {
            return Err(format!("state {node} after submit: {v}"));
        }
        passed.push("writes: a submitted node lands at the next seq and is served".into());
        Ok(passed)
    })
    .await
    .map_err(|e| e.to_string())??;
    report.passed = r;
    Ok(report)
}

#[cfg(unix)]
fn restrict(p: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).map_err(|e| format!("key file mode: {e}"))
}

#[cfg(not(unix))]
fn restrict(_: &std::path::Path) -> Result<(), String> {
    Ok(())
}

/// A minimal streamable-HTTP MCP client (JSON or SSE answers), on the blocking pool.
struct Mcp {
    url: String,
    id: AtomicU64,
}

impl Mcp {
    fn new(addr: SocketAddr) -> Result<Mcp, String> {
        let m = Mcp { url: format!("http://{addr}/mcp"), id: AtomicU64::new(0) };
        m.request("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "sharedcontext-conformance", "version": env!("CARGO_PKG_VERSION")}}))?;
        Ok(m)
    }

    fn request(&self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.id.fetch_add(1, Ordering::SeqCst) + 1;
        let body = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let resp = ureq::post(&self.url).set("Accept", "application/json, text/event-stream").set("Content-Type", "application/json").send_string(&body.to_string()).map_err(|e| format!("/mcp {method}: {e}"))?;
        let text = resp.into_string().map_err(|e| format!("/mcp {method}: {e}"))?;
        let v: Value = serde_json::from_str(&text).ok().or_else(|| text.lines().filter_map(|l| l.strip_prefix("data:")).filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok()).find(|v| v.get("id").is_some())).ok_or_else(|| format!("/mcp {method}: no JSON-RPC answer"))?;
        if let Some(e) = v.get("error") {
            return Err(format!("/mcp {method}: {e}"));
        }
        Ok(v["result"].clone())
    }

    /// A tool's structured result; a tool error is an `Err`.
    fn tool(&self, name: &str, args: Value) -> Result<Value, String> {
        let r = self.request("tools/call", json!({"name": name, "arguments": args}))?;
        let v = r.get("structuredContent").cloned().or_else(|| r["content"][0]["text"].as_str().and_then(|t| serde_json::from_str(t).ok())).unwrap_or(Value::Null);
        if r["isError"] == json!(true) {
            return Err(format!("{name}: {v}"));
        }
        Ok(v)
    }
}

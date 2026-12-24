//! The MCP work tools (rmcp, the official Rust MCP SDK), served from the fjall store
//! ([`FjallStore`]). The stdio binary (`src/bin/ticket-mcp.rs`) and the ticket service
//! (`sharedcontext-service`, streamable HTTP at `/mcp`) serve the same [`TicketServer`].
//!
//! The server holds at most one key of the service: its `system` key, which the store uses for
//! core's reactions and the per-call sweeper signs `claim.expired` with. **Every write tool takes a
//! pre-signed NIP-01 event** (`event`), verified with BIP-340 and validated by the store.
//! The read tool `draft` returns the unsigned body for a tool call (tags filled in: `e` for a
//! renewal, `p` for a handoff, `by_rule` for a move, fresh child ids for a split) so a client
//! signs exactly what the server expects, then sends it to the typed tool (which checks the `w`
//! tag) or to `submit`. It also drafts the org-model types that have no typed tool
//! ([`ORG_DRAFT_TYPES`]: `project.profile_set`, `project.budget_set`, `project.rule_set`,
//! `gate.approved`, `actor.enrolled`) and the sharedcontext/1.1 repository writes
//! ([`REPO_DRAFT_TYPES`]: `project.repo_set`, `node.updated`) from their payload, refusing
//! `unknown_field` and `bad_payload` before anything is signed; those go to `submit`.
//!
//! `--insecure-spike` (the store's `Verification::IdOnlyForTests`, builds with `test-util` only) re-enables the 0.1 stamping
//! path (write tools accept `actor` + args, the server fills a placeholder signature, the store
//! checks ids but not signatures) for demos without keys. It is never the contract.
//!
//! Clock: one [`Clock`] (ms) feeds the store's receipt time and the tools' `now`. A manual clock
//! advances only through `advance_time`. With `sweep_on_call` (the stdio binary) the sweeper runs
//! at `now` before every tool call; the ticket service runs it on a timer.
//!
//! **Test tools.** `emit` and `advance_time` are test and demo tools outside the work contract;
//! both are write paths. [`TicketServer::new`] serves `emit` only with [`ToolOptions::insecure`]
//! and `advance_time` only with [`ToolOptions::test_tools`]; otherwise `tools/list` does not show
//! them and a call is an unknown tool. The ticket service sets neither, so `/mcp` serves exactly
//! the contract's tools ([`CONTRACT_TOOLS`]), less the ones a deployment switches on
//! ([`FEED_TOOLS`]); only the stdio binary turns the test tools on, with
//! `--insecure-spike` or `--virtual-clock`.
//!
//! `claim_next`: an atomic "give me the best ready item". When the server
//! runs as an agent's own MCP server and holds that agent's key, it picks, signs the agent's
//! `claim.taken` and appends it in one call (`FjallStore::claim_next`, inside the writer's critical
//! section). Without the caller's key it reserves the node for 5 s (`FjallStore::reserve_next`) and
//! returns the draft; the client signs it and sends it to `claim` before the reservation lapses.
//! The service key never signs a claim. Beads-style aliases: `ready` = `next`, `claim` without
//! a node = `claim_next`, `close` = evaluate now.

use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, MetaObject, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router, ServerHandler,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use crate::work::claim_next::ClaimFilter;
use crate::work::envelope::{Event, UnsignedEvent};
use crate::work::keys;
use crate::work::log::{read_jsonl, CloseOutcome};
use crate::work::types::{unknown_content_fields, KNOWN_TYPES};
use crate::work::{EventBuilder, Policy, Signer};
#[cfg(feature = "test-util")]
use crate::store::store::Verification;
use crate::store::{Appended, EventFilter, FjallStore, PortError, StoreConfig, StoreError, SharedContext};

// ---- the clock ------------------------------------------------------------------------------

/// The service clock in milliseconds: the wall clock, or a manual one that only moves
/// when told to (tests, `--virtual-clock`). Cheap to clone; every clone is the same clock.
#[derive(Clone)]
pub struct Clock(Arc<ClockInner>);

struct ClockInner {
    manual: AtomicBool,
    ms: AtomicU64,
}

impl Clock {
    pub fn wall() -> Clock {
        Clock(Arc::new(ClockInner { manual: AtomicBool::new(false), ms: AtomicU64::new(0) }))
    }
    /// A manual clock at `ms`.
    pub fn manual(ms: u64) -> Clock {
        Clock(Arc::new(ClockInner { manual: AtomicBool::new(true), ms: AtomicU64::new(ms) }))
    }
    pub fn is_manual(&self) -> bool {
        self.0.manual.load(Ordering::SeqCst)
    }
    pub fn now_ms(&self) -> u64 {
        if self.is_manual() {
            self.0.ms.load(Ordering::SeqCst)
        } else {
            crate::signed::wall_clock() * 1000
        }
    }
    pub fn now_s(&self) -> u64 {
        self.now_ms() / 1000
    }
    /// Set a manual clock (switches a wall clock to manual until `set_wall`).
    pub fn set_ms(&self, ms: u64) {
        self.0.ms.store(ms, Ordering::SeqCst);
        self.0.manual.store(true, Ordering::SeqCst);
    }
    pub fn set_wall(&self) {
        self.0.manual.store(false, Ordering::SeqCst);
    }
    /// Advance a manual clock (no-op on the wall clock).
    pub fn advance_ms(&self, ms: u64) {
        if self.is_manual() {
            self.0.ms.fetch_add(ms, Ordering::SeqCst);
        }
    }
    /// The store's receipt clock (`StoreConfig::clock`).
    pub fn as_store_clock(&self) -> Arc<dyn Fn() -> u64 + Send + Sync> {
        let c = self.clone();
        Arc::new(move || c.now_ms())
    }
}

/// Sign a system event the store built (the sweeper's `claim.expired`) with `key`.
pub fn sign_in_place(key: &Signer, ev: &mut Event) {
    let signed = key.sign(UnsignedEvent { pubkey: ev.pubkey.clone(), created_at: ev.created_at, kind: ev.kind, tags: ev.tags.clone(), content: ev.content.clone() });
    ev.id = signed.id;
    ev.sig = signed.sig;
}

// ---- opening the store ----------------------------------------------------------------------

/// How the tools' store is opened (the stdio binary's flags; the service builds the same).
pub struct StoreOptions {
    pub policy: Policy,
    /// The service's `system` key: core's reactions, the sweeper.
    pub system: Option<Signer>,
    /// `--insecure-spike`: ids and shape are checked, signatures are not. Only a build with the
    /// `test-util` feature can open a store this way; any other refuses it.
    pub insecure: bool,
    pub clock: Clock,
}

impl StoreOptions {
    pub fn config(&self, data: &Path) -> Result<StoreConfig, StoreError> {
        let mut cfg = StoreConfig::new(data, self.policy.clone());
        if self.insecure {
            #[cfg(feature = "test-util")]
            {
                cfg = cfg.verification(Verification::IdOnlyForTests);
            }
            #[cfg(not(feature = "test-util"))]
            return Err(StoreError::Other("--insecure-spike needs a build with the `test-util` feature (this one verifies signatures)".into()));
        }
        if let Some(s) = &self.system {
            cfg = cfg.system_signer(s.clone());
        }
        cfg.clock = Some(self.clock.as_store_clock());
        Ok(cfg)
    }
    pub fn open(&self, data: &Path) -> Result<FjallStore, StoreError> {
        FjallStore::open(self.config(data)?)
    }
}

/// `--load`: append a JSONL log (`read_jsonl`) through the store, each event at its own receipt
/// time. Events written by a newer minor (an unknown type or unknown top-level fields) are
/// appended with the store reopened to accept them, as their writer did (`accept_as_written`).
/// Returns the store and the number of events appended or served as resends. The clock is left
/// at one second after the last receipt when it was ahead of it; a wall clock is restored.
pub fn load_jsonl(opts: &StoreOptions, data: &Path, path: &Path) -> anyhow::Result<(FjallStore, usize)> {
    let text = std::fs::read_to_string(path)?;
    let was_manual = opts.clock.is_manual();
    let start = opts.clock.now_ms();
    let mut latest = start;
    let mut store = opts.open(data)?;
    let mut n = 0;
    for e in read_jsonl(&text) {
        let x = e.event.event_type().unwrap_or("");
        let newer = (!KNOWN_TYPES.contains(&x), !unknown_content_fields(x, &e.event.content).is_empty());
        if newer.0 || newer.1 {
            drop(store);
            let mut cfg = opts.config(data)?;
            (cfg.accept_unknown_types, cfg.accept_unknown_fields) = newer;
            store = FjallStore::open(cfg)?;
        }
        opts.clock.set_ms(e.received_at * 1000);
        if store.append(&serde_json::to_string(&e.event)?).is_ok() {
            n += 1;
        }
        latest = latest.max((e.received_at + 1) * 1000);
        if newer.0 || newer.1 {
            drop(store);
            store = opts.open(data)?;
        }
    }
    if was_manual {
        opts.clock.set_ms(latest);
    } else {
        opts.clock.set_wall();
    }
    Ok((store, n))
}

// ---- the tools ------------------------------------------------------------------------------

/// What the tool server holds besides the store.
pub struct ToolOptions {
    pub clock: Clock,
    /// `--insecure-spike`: the stamping path (`actor` + args) is on.
    pub insecure: bool,
    /// The one agent key this server signs with (an agent-side server): `claim_next` in one
    /// call, and a write tool called without `event` (and without another `actor`) is signed with
    /// it. Never the service's own key; the ticket service never sets it.
    pub agent: Option<Signer>,
    /// Run the sweeper at `now` before each tool call, signing with this key (the stdio binary's
    /// stand-in for the sweeper timer). `None`: the caller runs the sweeper (the ticket service).
    pub sweep_on_call: Option<Signer>,
    /// Serve `advance_time`, a test tool that moves a manual clock and sweeps. Only the stdio
    /// binary sets it (`--virtual-clock` or `--insecure-spike`); the ticket service never does.
    /// `emit` follows [`ToolOptions::insecure`] instead: without it the tool could only refuse.
    pub test_tools: bool,
    /// Serve `changes`, the change feed (`changes@1`).
    /// Off by default: the tool is not listed and a call is an unknown tool. The ticket service
    /// sets it from `feed.changes`; the stdio binary from `--changes`.
    pub changes: bool,
    /// Serve `lineage`, the lineage read (not yet in a contract minor). Off by default: the tool is
    /// not listed and a call is an unknown tool. The ticket service sets it from `reads.lineage`;
    /// the stdio binary from `--lineage`.
    pub lineage: bool,
}

/// The work contract's tools (`mcp-tools.schema.json` of the work contract): the names a server
/// without test tools serves, in no particular order, [`FEED_TOOLS`] only when switched on.
pub const CONTRACT_TOOLS: [&str; 24] = [
    "next", "ready", "claim_next", "draft", "claim", "release", "renew", "context", "split", "merge", "note", "pin", "link", "move", "gate_clear", "close", "goal_create", "goal_measures", "goal_close", "subscribe", "submit", "state", "stats", "changes",
];

/// The test and demo tools outside the contract: `emit` (with [`ToolOptions::insecure`]) and
/// `advance_time` (with [`ToolOptions::test_tools`]).
pub const TEST_TOOLS: [&str; 2] = ["emit", "advance_time"];

/// The execution vocabulary's reads (`sharedcontext/1.5`): served only when the
/// store's policy has `execution.vocabulary` on, the switch the four types already sit behind.
pub const EXECUTION_TOOLS: [&str; 2] = ["claim_state", "run_events"];

/// The change feed's tool (`changes@1`): read-only, served only with [`ToolOptions::changes`] (off
/// by default). In [`CONTRACT_TOOLS`] since `tool.changes` joined `mcp-tools.schema.json`.
pub const FEED_TOOLS: [&str; 1] = ["changes"];

/// The lineage read's tool (not yet in a contract minor): read-only, served only with
/// [`ToolOptions::lineage`].
pub const LINEAGE_TOOLS: [&str; 1] = ["lineage"];

/// The work tools over one store. Cheap to clone (one per MCP session over HTTP).
#[derive(Clone)]
pub struct TicketServer {
    inner: Arc<Inner>,
    tool_router: ToolRouter<Self>,
    server_name: &'static str,
}

struct Inner {
    store: Arc<FjallStore>,
    clock: Clock,
    insecure: bool,
    agent: Option<Signer>,
    sweeper: Option<Signer>,
    /// Generated client ids and split / goal node ids. Seeded from the head at start, so ids a
    /// server generated before a restart on the same data are not handed out again.
    counter: AtomicU64,
}

impl TicketServer {
    pub fn new(store: Arc<FjallStore>, opts: ToolOptions) -> TicketServer {
        Self::new_named(store, opts, "ticket-mcp")
    }

    pub(crate) fn new_named(store: Arc<FjallStore>, opts: ToolOptions, server_name: &'static str) -> TicketServer {
        let base = store.head() << 20;
        // `#[tool_router]` lists every tool of the impl; the test tools leave unless asked for
        let mut tool_router = Self::tool_router();
        if !opts.insecure {
            tool_router.remove_route("emit");
        }
        if !opts.test_tools {
            tool_router.remove_route("advance_time");
        }
        if !store.policy().execution.vocabulary {
            for t in EXECUTION_TOOLS {
                tool_router.remove_route(t);
            }
        }
        if !opts.changes {
            tool_router.remove_route("changes");
        }
        if !opts.lineage {
            tool_router.remove_route("lineage");
        }
        TicketServer { inner: Arc::new(Inner { store, clock: opts.clock, insecure: opts.insecure, agent: opts.agent, sweeper: opts.sweep_on_call, counter: AtomicU64::new(base) }), tool_router, server_name }
    }
    /// The names of the tools this server serves (what `tools/list` answers).
    pub fn tool_names(&self) -> Vec<String> {
        self.tool_router.list_all().into_iter().map(|t| t.name.to_string()).collect()
    }
    pub fn store(&self) -> &Arc<FjallStore> {
        &self.inner.store
    }
    pub fn clock(&self) -> &Clock {
        &self.inner.clock
    }
}

fn unavailable(e: impl std::fmt::Display) -> Value {
    json!({"reason": "unavailable", "detail": e.to_string()})
}

fn port_err(e: PortError) -> Value {
    match e {
        PortError::Reject(r) => json!({"reason": r.reason, "detail": r.detail}),
        other => unavailable(other),
    }
}

impl Inner {
    fn now(&self) -> u64 {
        self.clock.now_s()
    }
    /// The sweeper: one pass at `now` before each call when this server runs it.
    fn sweep(&self) -> Vec<Value> {
        let Some(key) = &self.sweeper else { return vec![] };
        let signer = |ev: &mut Event| sign_in_place(key, ev);
        match self.store.sweep(self.clock.now_ms(), &signer) {
            Ok(v) => v
                .iter()
                .map(|a| {
                    let node = self.store.record(a.seq).ok().flatten().and_then(|r| r.node_id().map(String::from));
                    json!({"seq": a.seq, "w": "claim.expired", "node": node})
                })
                .collect(),
            Err(e) => vec![json!({"sweep_error": e.to_string()})],
        }
    }
    fn client_id(&self, given: Option<String>) -> String {
        given.unwrap_or_else(|| format!("mcp-{:06}", self.counter.fetch_add(1, Ordering::SeqCst) + 1))
    }
    fn next_counter(&self) -> u64 {
        self.counter.fetch_add(1, Ordering::SeqCst) + 1
    }
    fn project(&self) -> Result<String, Value> {
        self.store.keyspaces().project_id().ok_or_else(|| json!({"reason": "project_not_created", "hint": "load a log or seed a project first"}))
    }
    fn node(&self, id: &str) -> Option<crate::work::NodeState> {
        self.store.node_state_entry(id).ok().flatten().map(|e| e.node)
    }
    /// The unsigned body a client must sign for this write.
    fn draft(&self, pubkey: &str, w: &str, node: Option<&str>, content: Value, tags: &[(&str, &str)], client_id: Option<String>) -> Result<Value, Value> {
        let project = self.project()?;
        let cid = self.client_id(client_id);
        let mut b = EventBuilder::new(pubkey, self.now(), w, &project, &cid).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        for (k, v) in tags {
            b = b.tag(k, v);
        }
        let (u, _) = b.unsigned();
        Ok(serde_json::to_value(&u).unwrap())
    }
    /// Append a pre-signed event; when `expect_w` is set the event's type must match the tool.
    fn append_signed(&self, event: &Value, expect_w: Option<&str>) -> Result<Value, Value> {
        let raw = match event {
            Value::String(x) => x.clone(),
            v => v.to_string(),
        };
        if let Some(w) = expect_w {
            let got = serde_json::from_str::<Value>(&raw).ok().and_then(|v| v["tags"].as_array().and_then(|t| t.iter().find(|t| t[0] == "w").and_then(|t| t[1].as_str().map(|s| s.to_string()))));
            if got.as_deref() != Some(w) {
                return Err(json!({"reason": "wrong_tool_for_type", "expected_w": w, "got_w": got, "hint": "sign the body `draft` returned for this tool, or use `submit`"}));
            }
        }
        self.append(&raw)
    }
    /// Insecure-spike stamping: build an event for `actor` with a placeholder signature and append it.
    fn stamp(&self, actor: &str, w: &str, node: Option<&str>, content: Value, tags: &[(&str, &str)], client_id: Option<String>) -> Result<Value, Value> {
        if !self.insecure {
            return Err(json!({"reason": "unsigned_write", "hint": "write tools take a pre-signed `event`; call `draft` first and sign it with your key (or start the server with --insecure-spike for a keyless demo)"}));
        }
        let project = self.project()?;
        let cid = self.client_id(client_id);
        let mut b = EventBuilder::new(actor, self.now(), w, &project, &cid).content(content).sig("placeholder:server-stamped-INSECURE-SPIKE");
        if let Some(n) = node {
            b = b.node(n);
        }
        for (k, v) in tags {
            b = b.tag(k, v);
        }
        let ev = b.build();
        self.append(&serde_json::to_string(&ev).unwrap())
    }
    /// An agent-side server's write: build the event for `signer` and sign it with that key.
    fn sign_as(&self, signer: &Signer, w: &str, node: Option<&str>, content: Value, tags: &[(&str, &str)], client_id: Option<String>) -> Result<Value, Value> {
        let project = self.project()?;
        let cid = self.client_id(client_id);
        let mut b = EventBuilder::new(signer.pubkey(), self.now(), w, &project, &cid).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        for (k, v) in tags {
            b = b.tag(k, v);
        }
        let ev = b.sign(signer.secret());
        self.append(&serde_json::to_string(&ev).unwrap())
    }
    fn append(&self, raw: &str) -> Result<Value, Value> {
        // Verify before the store sees it. The store may serve an exact resend from its
        // idempotency index before verification (stored id == presented id); a client that sends
        // a tampered signature must still get `bad_signature`, as from the in-memory log.
        if !self.insecure {
            use crate::work::verify::Verifier;
            if let Err(reason) = crate::work::StaticVerifier.verify(raw, self.now()) {
                return Err(json!({"reason": reason, "detail": null}));
            }
        }
        match self.store.append(raw) {
            Ok(a) => Ok(self.describe(&a)),
            Err(e) => Err(port_err(e)),
        }
    }
    fn describe(&self, a: &Appended) -> Value {
        let node = self.store.record(a.seq).ok().flatten().and_then(|r| r.node_id().map(String::from));
        let mut v = json!({"seq": a.seq, "id": a.id, "duplicate": !a.new});
        if a.new {
            v["reactions"] = json!(a.reactions.iter().map(|e| json!({"seq": e.seq, "w": e.event_type(), "node": e.node_id(), "id": e.id()})).collect::<Vec<_>>());
        }
        if let Some(n) = node.and_then(|n| self.node(&n)) {
            v["node"] = json!({"id": n.id, "state": n.state, "claim": n.claim, "closed": n.closed, "covers": n.covers, "gate": n.gate});
        }
        v
    }
    fn node_kind_role(&self, node: &str, pubkey: &str) -> (String, String) {
        let kind = self.node(node).map(|n| n.kind).unwrap_or_default();
        let role = self.store.current_registry().ok().and_then(|r| r.role_of(pubkey).map(String::from)).unwrap_or_default();
        (kind, role)
    }
}

/// The largest `kinds` list `changes` takes (`changes@1`, `ChangesArgs.kinds`).
pub const MAX_FEED_KINDS: usize = 32;

/// A cursor of the work log: the seq as a decimal string, no sign, no leading zero (`"0"` is the
/// start). Anything else is not a cursor this log issued.
fn parse_cursor(c: &str) -> Option<u64> {
    if c.is_empty() || c.len() > 20 || !c.bytes().all(|b| b.is_ascii_digit()) || (c.len() > 1 && c.starts_with('0')) {
        return None;
    }
    c.parse().ok()
}

/// One page of the change feed over the log (`changes@1`): `cursor` = seq,
/// `at` = receipt (s), `kind` = event type, `subject` = node id (the project id for an event
/// without one), `ref` = event id. With `kinds` the store's type filter answers, and
/// `next_cursor` is the last seq it scanned, so the cursor moves past what the filter left out.
/// Refusals: `cursor_invalid`, `cursor_ahead` (with `head_cursor`); the log never answers
/// `cursor_gone` (append-only).
pub fn changes_page(store: &FjallStore, head: u64, after: Option<&str>, limit: Option<usize>, kinds: Vec<String>) -> Result<Value, Value> {
    let after = match after {
        None => 0,
        Some(c) => parse_cursor(c).ok_or_else(|| json!({"refused": "cursor_invalid", "reason": "not a cursor of this log (the seq as a decimal string)"}))?,
    };
    if after > head {
        return Err(json!({"refused": "cursor_ahead", "reason": format!("after {after} is past the head {head}"), "head_cursor": head.to_string()}));
    }
    if kinds.len() > MAX_FEED_KINDS || kinds.iter().any(|k| k.is_empty() || k.len() > 64) {
        return Err(json!({"reason": "invalid_args", "detail": format!("kinds: at most {MAX_FEED_KINDS}, each 1 to 64 characters")}));
    }
    let filter = EventFilter { types: kinds, limit: Some(limit.unwrap_or(100).clamp(1, 1000)), ..Default::default() };
    let page = store.events(after, &filter).map_err(port_err)?;
    let changes: Vec<Value> = page
        .events
        .iter()
        .map(|e| {
            let subject = e.node_id().or_else(|| e.tag("j")).unwrap_or("");
            json!({"cursor": e.seq.to_string(), "at": e.received_at_ms / 1000, "kind": e.event_type().unwrap_or(""), "subject": subject, "ref": e.id().unwrap_or("")})
        })
        .collect();
    let next = page.next_after_seq.max(after);
    Ok(json!({"store": "work", "changes": changes, "next_cursor": next.to_string(), "head_cursor": page.head_seq.max(next).to_string()}))
}

/// A stored event (`StoredEvent` as JSON) as a `subscribe` row: `{seq, received_at, w, node, id,
/// pubkey, content}` with the content parsed.
fn stored_row(e: &Value) -> Value {
    let ev = &e["event"];
    let tag = |name: &str| ev["tags"].as_array().and_then(|t| t.iter().find(|t| t[0] == name)).and_then(|t| t[1].as_str()).map(String::from);
    let content = ev["content"].as_str().and_then(|c| serde_json::from_str::<Value>(c).ok()).unwrap_or(Value::Null);
    json!({"seq": e["seq"], "received_at": e["received_at"], "w": tag("w"), "node": tag("n"), "id": ev["id"], "pubkey": ev["pubkey"], "content": content})
}

fn ok(v: Value) -> Result<CallToolResult, rmcp::ErrorData> {
    Ok(CallToolResult::structured(v))
}
fn err(v: Value) -> Result<CallToolResult, rmcp::ErrorData> {
    Ok(CallToolResult::structured_error(v))
}
fn out(r: Result<Value, Value>) -> Result<CallToolResult, rmcp::ErrorData> {
    match r {
        Ok(v) => ok(v),
        Err(e) => err(e),
    }
}

/// Every write tool: either a pre-signed `event` (the contract) or, under `--insecure-spike`,
/// `actor` plus the tool's arguments.
#[derive(Deserialize, schemars::JsonSchema, Default)]
pub struct WriteArgs {
    /// a complete, signed NIP-01 event (object or JSON string) of this tool's type, as drafted by `draft`
    event: Option<Value>,
    /// INSECURE-SPIKE ONLY: actor pubkey the server stamps as signer
    actor: Option<String>,
    node: Option<String>,
    /// claim: fix · triage · review · verify (claim_next: default fix)
    intent: Option<String>,
    /// claim_next / claim without a node: the claimant's x-only pubkey (default: the server's agent key)
    pubkey: Option<String>,
    /// claim_next filter: node kinds to accept
    kinds: Option<Vec<String>>,
    /// claim_next filter: labels the node must all carry
    labels: Option<Vec<String>>,
    /// claim_next filter: a goal the node must serve (directly or through an ancestor)
    goal: Option<String>,
    /// claim · renew · release · note · pin · claim_next: optional agent session reference {agent_cli?, session_id}
    session: Option<Value>,
    lease_s: Option<u64>,
    on_sha: Option<String>,
    /// release: done · blocked · handoff · abandoned · needs_input
    reason: Option<String>,
    /// release{handoff}: target pubkey
    to: Option<String>,
    /// renew
    progress: Option<String>,
    /// note: pinned · working · summary
    layer: Option<String>,
    text: Option<String>,
    supersedes: Option<String>,
    /// link: blocks · relates · duplicates · split_from · merged_into · derived_from
    edge: Option<String>,
    /// move
    from: Option<String>,
    /// move; also link target when `to` is a node
    #[serde(rename = "to_state")]
    to_state: Option<String>,
    /// move{to: blocked}: {kind, ref}
    gate: Option<Value>,
    /// split: [{title, covers[], severity?}]
    parts: Option<Vec<Value>>,
    /// merge: target node
    into: Option<String>,
    /// goal_create: the goal's title (and optional body)
    title: Option<String>,
    body: Option<String>,
    /// goal_create: the goal owner's pubkey (a person principal); the signer when absent
    owner: Option<String>,
    /// goal_create: {from, to} in unix seconds
    horizon: Option<Value>,
    /// goal_create: integer weight within the policy bounds
    weight: Option<i64>,
    /// goal_create / goal_measures: [{name, target, unit, source, direction?}] (integer targets)
    measures: Option<Vec<Value>>,
    /// goal_close: done · cancelled (with `reason`)
    outcome: Option<String>,
    /// idempotency id (`c` tag); generated when absent
    client_id: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct DraftArgs {
    /// the write tool to draft for: claim · release · renew · split · merge · note · pin · link · move · gate_clear · goal_create · goal_measures · goal_close; or an event type with no typed tool, signed and sent to `submit`: project.profile_set · project.budget_set · project.rule_set · gate.approved · actor.enrolled · project.repo_set · node.updated (`args` = {content, node?, client_id?})
    tool: String,
    /// the signer's x-only pubkey (hex); the draft names it and only that key can sign it
    pubkey: String,
    /// the tool's arguments (same names as the write tool's insecure form)
    args: Value,
}
#[derive(Deserialize, schemars::JsonSchema)]
pub struct NextArgs {
    /// node kind filter (issue, change, …)
    kind: Option<String>,
    limit: Option<usize>,
    /// the caller's pubkey: `claimable(viewer)` hides nodes in another key's handoff grace
    viewer: Option<String>,
}
#[derive(Deserialize, schemars::JsonSchema)]
pub struct NodeArg {
    node: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
pub struct CloseArgs {
    node: String,
    /// the run to evaluate; the latest qualifying run when absent
    run_id: Option<String>,
}
#[derive(Deserialize, schemars::JsonSchema)]
pub struct SubscribeArgs {
    after_seq: u64,
    node: Option<String>,
    limit: Option<usize>,
}
#[derive(Deserialize, schemars::JsonSchema)]
pub struct ChangesArgs {
    /// the cursor to read after (exclusive; the log's is the seq as a decimal string); absent or
    /// null: from the start
    after: Option<String>,
    /// page size, default 100, at most 1000
    limit: Option<usize>,
    /// only these kinds (event types); the cursor still moves past the others
    kinds: Option<Vec<String>>,
}
/// `lineage` (`LineageArgs`): one key, `by` naming what `value` is.
#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LineageToolArgs {
    /// node · run · record · finding · sha
    by: String,
    /// a node id, a run_id, a record handle (record_digest), a finding fingerprint or a commit sha
    value: String,
    /// by finding only: the fingerprint scheme
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fp_scheme: Option<String>,
    /// one repository of a multi-repo project (its repo key)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repo: Option<String>,
    /// every close and reopen (default true), not only the current close
    #[serde(default, skip_serializing_if = "Option::is_none")]
    history: Option<bool>,
    /// for an issue, its linked changes (default true)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    changes: Option<bool>,
    /// nodes per page, 1..=100 (default 25)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limit: Option<u64>,
    /// the previous page's `next`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after: Option<String>,
}
#[derive(Deserialize, schemars::JsonSchema)]
pub struct ClaimStateArgs {
    /// the `claim.taken` event id
    claim: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
pub struct RunEventsArgs {
    /// the run: its claim's `claim.taken` event id
    run: String,
    after_seq: u64,
    /// page size, default 100
    limit: Option<usize>,
}
#[derive(Deserialize, schemars::JsonSchema)]
pub struct SubmitArgs {
    /// a complete, signed NIP-01 event as JSON (object or string)
    event: Value,
}
#[derive(Deserialize, schemars::JsonSchema)]
pub struct EmitArgs {
    /// INSECURE-SPIKE ONLY: any registered pubkey (system, adapter, …)
    actor: String,
    /// event type (`w` tag), e.g. findings.seen, evidence.attached, change.external_event, node.created
    #[serde(rename = "type")]
    w: String,
    node: Option<String>,
    content: Value,
    /// extra tags as [name, value] pairs (e.g. ["e", claim_id])
    tags: Option<Vec<Vec<String>>>,
    client_id: Option<String>,
}
#[derive(Deserialize, schemars::JsonSchema)]
pub struct AdvanceArgs {
    seconds: u64,
}

type Shape = (String, Option<String>, Value, Vec<(String, String)>);

/// Build (w, node, content, tags) for a write tool from its arguments; shared by `draft` and the insecure path.
fn shape(svc: &Inner, tool: &str, pubkey: &str, a: &WriteArgs) -> Result<Shape, Value> {
    let node = a.node.clone();
    let need = |v: &Option<String>, name: &str| v.clone().ok_or_else(|| json!({"reason": "missing_argument", "argument": name}));
    Ok(match tool {
        "claim" => {
            let mut c = json!({"intent": need(&a.intent, "intent")?});
            if let Some(l) = a.lease_s { c["lease_s"] = json!(l); }
            if let Some(s) = &a.on_sha { c["on_sha"] = json!(s); }
            if let Some(x) = &a.session { c["session"] = x.clone(); }
            ("claim.taken".into(), Some(need(&node, "node")?), c, vec![])
        }
        "release" => {
            let mut c = json!({"reason": need(&a.reason, "reason")?});
            if let Some(x) = &a.session { c["session"] = x.clone(); }
            let mut tags = vec![];
            if let Some(to) = &a.to {
                c["to"] = json!(to);
                tags.push(("p".to_string(), to.clone()));
            }
            ("claim.released".into(), Some(need(&node, "node")?), c, tags)
        }
        "renew" => {
            let n = need(&node, "node")?;
            let claim_id = svc.node(&n).and_then(|x| x.claim.as_ref().map(|c| c.claim_event.clone()));
            let mut c = json!({});
            if let Some(p) = &a.progress { c["progress"] = json!(p); }
            if let Some(l) = a.lease_s { c["lease_s"] = json!(l); }
            if let Some(x) = &a.session { c["session"] = x.clone(); }
            ("claim.renewed".into(), Some(n), c, claim_id.map(|id| vec![("e".to_string(), id)]).unwrap_or_default())
        }
        "note" => {
            let mut c = json!({"layer": need(&a.layer, "layer")?, "text": need(&a.text, "text")?});
            if let Some(x) = &a.supersedes { c["supersedes"] = json!(x); }
            if let Some(x) = &a.session { c["session"] = x.clone(); }
            ("note.added".into(), Some(need(&node, "node")?), c, vec![])
        }
        "pin" => {
            let mut c = json!({"text": need(&a.text, "text")?});
            if let Some(x) = &a.supersedes { c["supersedes"] = json!(x); }
            if let Some(x) = &a.session { c["session"] = x.clone(); }
            ("context.pinned".into(), Some(need(&node, "node")?), c, vec![])
        }
        "link" => ("node.linked".into(), Some(need(&node, "node")?), json!({"edge": need(&a.edge, "edge")?, "to": need(&a.to, "to")?}), vec![]),
        "move" => {
            let n = need(&node, "node")?;
            let (from, to) = (need(&a.from, "from")?, need(&a.to_state, "to_state")?);
            let (kind, role) = svc.node_kind_role(&n, pubkey);
            let rule = svc.store.policy().transition_row(&kind, &from, &to, &role).map(|r| r.id.clone());
            let mut c = json!({"from": from, "to": to, "reason": a.reason, "by_rule": rule});
            if let Some(g) = &a.gate { c["gate"] = g.clone(); }
            ("state.transitioned".into(), Some(n), c, vec![])
        }
        "gate_clear" => ("gate.cleared".into(), Some(need(&node, "node")?), json!({"ref": need(&a.to, "to (the gate ref)")?, "reason": a.reason}), vec![]),
        "merge" => ("node.merged".into(), Some(need(&node, "node")?), json!({"into": need(&a.into, "into")?}), vec![]),
        "split" => {
            let n = need(&node, "node")?;
            let parts = a.parts.clone().unwrap_or_default();
            if parts.is_empty() {
                return Err(json!({"reason": "missing_argument", "argument": "parts"}));
            }
            let into: Vec<Value> = parts
                .iter()
                .map(|p| {
                    let mut v = json!({"node_id": format!("tk_01JBMCP{:018}", svc.next_counter()), "title": p["title"], "covers": p["covers"]});
                    if !p["severity"].is_null() { v["severity"] = p["severity"].clone(); }
                    v
                })
                .collect();
            ("node.split".into(), Some(n), json!({"into": into}), vec![])
        }
        // goals: the goal's owner (or a steward) signs these; `serves` goes through `link`
        "goal_create" => {
            let id = match &node {
                Some(n) => n.clone(),
                None => format!("tk_01JBMCPG{:017}", svc.next_counter()),
            };
            let mut c = json!({
                "kind": "goal",
                "title": need(&a.title, "title")?,
                "owner": a.owner.clone().unwrap_or_else(|| pubkey.to_string()),
                "horizon": a.horizon.clone().ok_or_else(|| json!({"reason": "missing_argument", "argument": "horizon"}))?,
                "weight": a.weight.ok_or_else(|| json!({"reason": "missing_argument", "argument": "weight"}))?,
            });
            if let Some(b) = &a.body { c["body"] = json!(b); }
            if let Some(m) = &a.measures { c["measures"] = json!(m); }
            ("node.created".into(), Some(id), c, vec![])
        }
        "goal_measures" => {
            let mut c = json!({"measures": a.measures.clone().ok_or_else(|| json!({"reason": "missing_argument", "argument": "measures"}))?});
            if let Some(r) = &a.reason { c["reason"] = json!(r); }
            ("goal.measures_set".into(), Some(need(&node, "node")?), c, vec![])
        }
        "goal_close" => ("node.closed".into(), Some(need(&node, "node")?), json!({"outcome": need(&a.outcome, "outcome")?, "reason": need(&a.reason, "reason")?}), vec![]),
        other => return Err(json!({"reason": "unknown_tool", "tool": nameable_key(other).then_some(other)})),
    })
}

/// A key name a refusal may print back: lowercase ASCII letters and `_`, starting with a letter,
/// at most 64 characters — so no part of a hex or decimal key, an `sk-…` token or a mixed-case
/// secret. This follows the policy's rule for unknown keys (`crate::work::policy::unknown_key`);
/// the two should share one helper. A name outside it is withheld and only counted.
fn nameable_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 64 && k.starts_with(|c: char| c.is_ascii_lowercase()) && k.chars().all(|c| c.is_ascii_lowercase() || c == '_')
}

/// A nested unknown key's path (`scope.colour`, `measures[1].weight`): named only when every
/// `.`-separated part, less a trailing `[index]`, is a [`nameable_key`]. A path through an
/// `actors` entry carries a public key and is withheld.
fn nameable_path(p: &str) -> bool {
    p.contains('.')
        && p.split('.').all(|seg| {
            let base = match seg.find('[') {
                Some(i) if seg.ends_with(']') && seg[i + 1..seg.len() - 1].chars().all(|c| c.is_ascii_digit()) && seg.len() > i + 2 => &seg[..i],
                Some(_) => return false,
                None => seg,
            };
            nameable_key(base)
        })
}

/// Unknown key names as a refusal reports them: the sorted names [`nameable_key`] (or, for a
/// nested key, [`nameable_path`]) allows, and how many others were withheld.
fn report_keys<'a>(keys: impl IntoIterator<Item = &'a str>) -> (Vec<&'a str>, usize) {
    let (mut named, mut withheld) = (vec![], 0);
    for k in keys {
        if nameable_key(k) || nameable_path(k) { named.push(k) } else { withheld += 1 }
    }
    named.sort();
    (named, withheld)
}

/// A `bad_arguments` refusal for a serde error on tool arguments, worded so no value is quoted
/// (serde quotes a string of the wrong type: `invalid type: string "…"`): a missing or unknown
/// field is named under [`nameable_key`], and what the schema expected is kept (it comes from the
/// argument types, not from the input); the rest of the message is withheld.
fn bad_arguments(e: &serde_json::Error) -> Value {
    let msg = e.to_string();
    let field = |prefix: &str| msg.strip_prefix(prefix).map(|r| r.split('`').next().unwrap_or(""));
    if let Some(f) = field("missing field `") {
        return json!({"reason": "bad_arguments", "error": "missing argument", "argument": nameable_key(f).then_some(f)});
    }
    if let Some(f) = field("unknown field `") {
        let (named, withheld) = report_keys([f]);
        return json!({"reason": "bad_arguments", "error": "unknown argument", "arguments": named, "withheld": withheld});
    }
    let expected = msg.find(", expected ").map(|i| msg[i + 2..].split(" at line ").next().unwrap_or("").to_string());
    json!({"reason": "bad_arguments", "error": "an argument has the wrong JSON type or value (the value is not echoed)", "expected": expected})
}

/// A signer's x-only public key as NIP-01 writes it: 64 lowercase hex characters. `draft` refuses
/// anything else without echoing it (an `nsec`, an `sk-…` token or a key with a typo must not
/// round-trip through the client in an unsigned body). A 64-hex secret key has the same shape and
/// is not caught here; an event drafted on it never verifies and is refused at `submit`.
fn is_xonly_hex(k: &str) -> bool {
    k.len() == 64 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The org-model types `draft` shapes by their event type, for clients that sign
/// (a steward's tool, a screen acting for a steward). They have no typed write tool: the signed
/// body goes to `submit`. `args` = `{content, node?, client_id?}`; `content` is the payload as
/// the log defines it.
pub const ORG_DRAFT_TYPES: &[&str] = &["project.profile_set", "project.budget_set", "project.rule_set", "gate.approved", "actor.enrolled"];

/// The sharedcontext/1.1 repository writes `draft` shapes the same way, by event type, for a
/// steward's tool: `project.repo_set{repo, default_branch?, state}` (a project event,
/// steward-signed) and `node.updated{patch, reason?}` (on its node; the patch `{repo}` re-files a
/// node). They have no typed write tool either; the signed body goes to `submit`. Who may sign
/// them, the repository rules and each patch field's owner are the log's, at `submit`.
/// The [runbook](https://github.com/cogniumhq/sharedcontext/blob/main/docs/runbook.md) uses them to add a second repository.
pub const REPO_DRAFT_TYPES: &[&str] = &["project.repo_set", "node.updated"];

/// `draft` for an [`ORG_DRAFT_TYPES`] or [`REPO_DRAFT_TYPES`] type: the payload is checked as the
/// log would before it is signed — a JSON object, no field the type does not define
/// (`unknown_field`), parsable as the type (`bad_payload`); `gate.approved` and `actor.enrolled`
/// name the node of their gate and `node.updated` the node it updates, the `project.*` types name
/// none. The rest (roles, scopes, quorum, repositories) is the log's, at `submit`.
fn org_draft(svc: &Inner, w: &str, pubkey: &str, args: &Value) -> Result<Value, Value> {
    let Value::Object(m) = args else {
        return Err(json!({"reason": "bad_arguments", "error": "args must be an object {content, node?, client_id?}"}));
    };
    let (extra, withheld) = report_keys(m.keys().map(String::as_str).filter(|k| !["content", "node", "client_id"].contains(k)));
    if !extra.is_empty() || withheld > 0 {
        return Err(json!({"reason": "bad_arguments", "error": "unknown argument", "arguments": extra, "withheld": withheld, "hint": "put the payload's fields under `content`; a name that is not lowercase letters and `_` is counted, not printed"}));
    }
    let content = match m.get("content") {
        Some(c @ Value::Object(_)) => c.clone(),
        Some(_) => return Err(json!({"reason": "bad_arguments", "error": "content must be a JSON object"})),
        None => return Err(json!({"reason": "missing_argument", "argument": "content"})),
    };
    let text = |k: &str| -> Result<Option<String>, Value> {
        match m.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(x)) => Ok(Some(x.clone())),
            Some(_) => Err(json!({"reason": "bad_arguments", "error": format!("{k} must be a string")})),
        }
    };
    let (node, client_id) = (text("node")?, text("client_id")?);
    let on_node = matches!(w, "gate.approved" | "actor.enrolled" | "node.updated");
    match (&node, on_node) {
        (None, true) if w == "node.updated" => return Err(json!({"reason": "missing_argument", "argument": "node", "hint": "node.updated is signed on the node it updates"})),
        (None, true) => return Err(json!({"reason": "missing_argument", "argument": "node", "hint": format!("{w} is signed on the node of the gate it answers")})),
        (Some(_), false) => return Err(json!({"reason": "bad_arguments", "error": format!("{w} is a project event and names no node")})),
        _ => {}
    }
    let raw = content.to_string();
    let unknown = unknown_content_fields(w, &raw);
    if !unknown.is_empty() {
        let (fields, withheld) = report_keys(unknown.iter().map(String::as_str));
        return Err(json!({"reason": "unknown_field", "type": w, "fields": fields, "withheld": withheld, "hint": "unknown fields are refused at the log at every level, a nested one by its path; a name that is not lowercase letters and `_` is counted, not printed"}));
    }
    // the parser's message quotes the offending value: never echoed (a pasted secret must not
    // reach a client's log), only the type and the field list to check against
    if crate::work::types::parse_payload(w, &raw).is_err() {
        return Err(json!({"reason": "bad_payload", "type": w, "fields": crate::work::types::content_fields(w).unwrap_or_default(), "hint": "content does not parse as this type: check each field's JSON type"}));
    }
    svc.draft(pubkey, w, node.as_deref(), content, &[], client_id)
}

/// The `kind` in a pre-signed `node.created` event's content (goal_create checks it is a goal).
fn created_kind(event: &Value) -> Option<String> {
    let v: Value = match event {
        Value::String(x) => serde_json::from_str(x).ok()?,
        v => v.clone(),
    };
    let content: Value = serde_json::from_str(v["content"].as_str()?).ok()?;
    content["kind"].as_str().map(|s| s.to_string())
}

/// One write tool: a pre-signed `event`, the agent-side server's own agent key (no `event`, and
/// no `actor` other than that key), or the insecure stamp path.
fn write(svc: &Inner, tool: &str, w: &str, a: WriteArgs) -> Result<Value, Value> {
    svc.sweep();
    if let Some(ev) = &a.event {
        return svc.append_signed(ev, Some(w));
    }
    if let Some(agent) = svc.agent.clone().filter(|s| a.actor.as_deref().is_none_or(|x| x == s.pubkey().as_str())) {
        let pubkey = agent.pubkey().clone();
        let (w2, node, content, tags) = shape(svc, tool, &pubkey, &a)?;
        let tags: Vec<(&str, &str)> = tags.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        return svc.sign_as(&agent, &w2, node.as_deref(), content, &tags, a.client_id);
    }
    let actor = a.actor.clone().ok_or_else(|| json!({"reason": "unsigned_write", "hint": "pass a signed `event` (see `draft`)"}))?;
    let (w2, node, content, tags) = shape(svc, tool, &actor, &a)?;
    let tags: Vec<(&str, &str)> = tags.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    svc.stamp(&actor, &w2, node.as_deref(), content, &tags, a.client_id)
}

/// `claim_next`: one call when the server holds the caller's key (or under
/// `--insecure-spike`); otherwise reserve for 5 s and return the draft to sign.
fn claim_next(svc: &Inner, a: &WriteArgs) -> Result<Value, Value> {
    svc.sweep();
    let now = svc.now();
    let project = svc.project()?;
    let pubkey = a
        .pubkey
        .clone()
        .or_else(|| a.actor.clone())
        .or_else(|| svc.agent.as_ref().map(|s| s.pubkey().clone()))
        .ok_or_else(|| json!({"reason": "missing_argument", "argument": "pubkey", "hint": "the claimant's pubkey (this server holds no agent key)"}))?;
    let filter = ClaimFilter { project: None, kinds: a.kinds.clone().unwrap_or_default(), labels: a.labels.clone().unwrap_or_default(), goal: a.goal.clone(), intent: a.intent.clone() };
    let mut content = json!({"intent": a.intent.clone().unwrap_or_else(|| "fix".into())});
    if let Some(l) = a.lease_s {
        content["lease_s"] = json!(l);
    }
    if let Some(sha) = &a.on_sha {
        content["on_sha"] = json!(sha);
    }
    if let Some(x) = &a.session {
        content["session"] = x.clone();
    }
    let cid = svc.client_id(a.client_id.clone());
    let signer = svc.agent.clone().filter(|s| *s.pubkey() == pubkey);
    if signer.is_some() || svc.insecure {
        // pick, sign as the claimant, append: one critical section of the store's writer
        let (pk, proj) = (pubkey.clone(), project.clone());
        let build = move |node: &str| {
            let b = EventBuilder::new(&pk, now, "claim.taken", &proj, &cid).node(node).content(content);
            let ev = match &signer {
                Some(s) => b.sign(s.secret()),
                None => b.sig("placeholder:server-stamped-INSECURE-SPIKE").build(),
            };
            serde_json::to_string(&ev).expect("event serializes")
        };
        return match svc.store.claim_next(&pubkey, &filter, build) {
            Ok(Some(c)) => {
                let mut d = svc.describe(&c.appended);
                d["claimed"] = json!(c.node);
                Ok(d)
            }
            Ok(None) => Ok(json!({"claimed": null, "hint": "nothing claimable for this key and filter"})),
            Err(e) => Err(port_err(e)),
        };
    }
    match svc.store.reserve_next(&pubkey, &filter, None) {
        Ok(Some(r)) => {
            let unsigned = svc.draft(&pubkey, "claim.taken", Some(&r.node), content, &[], Some(cid))?;
            Ok(json!({"reserved": r, "unsigned": unsigned, "hint": "sign it with your key and send it to `claim` as {event} before reserved.until_ms; other callers skip the node until then"}))
        }
        Ok(None) => Ok(json!({"reserved": null, "hint": "nothing claimable for this key and filter"})),
        Err(e) => Err(port_err(e)),
    }
}

fn next_view(svc: &Inner, a: &NextArgs) -> Result<Value, Value> {
    let swept = svc.sweep();
    let now = svc.now();
    let next = svc.store.next(a.kind.as_deref(), a.limit.unwrap_or(10), a.viewer.as_deref(), now).map_err(unavailable)?;
    Ok(json!({"now": now, "swept": swept, "next": next}))
}

#[tool_router]
impl TicketServer {
    #[tool(description = "Claimable nodes for `viewer`, ordered by severity, then goal weight (the greatest among the open goals a node serves, through its ancestors), then the transitive unblock count, then age. Each entry carries goal_weight, unblock_count and its goals [{goal, via, title, weight, progress, at_risk}]. Read only.")]
    fn next(&self, Parameters(a): Parameters<NextArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(next_view(&self.inner, &a))
    }

    #[tool(description = "Alias of `next` (the `ready` verb agents know from Beads): claimable nodes for `viewer`, in next() order. Read only.")]
    fn ready(&self, Parameters(a): Parameters<NextArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(next_view(&self.inner, &a).map(|mut v| {
            v["alias_of"] = json!("next");
            v
        }))
    }

    #[tool(description = "Atomically take the best ready node for `pubkey` (next() order, optional filter kinds · labels · goal): when this server holds the caller's agent key it picks, signs the caller's claim.taken and appends it in one call ({claimed, seq, id, node}); otherwise it reserves the node for 5 s and returns {reserved{node, until_ms}, unsigned} — sign it and send it to `claim` before until_ms (other callers skip the node meanwhile). Never two callers on one node. Optional intent (default fix), lease_s, on_sha, session.")]
    fn claim_next(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(claim_next(&self.inner, &a))
    }

    #[tool(description = "The unsigned NIP-01 body for a write tool call ({pubkey, created_at, kind, tags, content}): sign it with your key and send it to that tool (or to `submit`). Fills the `e` tag for renew, the `p` tag for a handoff, `by_rule` for move, fresh child ids for split. Also drafts the org-model types project.profile_set · project.budget_set · project.rule_set · gate.approved · actor.enrolled and the repository writes project.repo_set · node.updated from args {content, node?, client_id?} (node only for gate.approved, actor.enrolled and node.updated), refusing unknown_field and bad_payload before signing; send those to `submit`. Read only.")]
    fn draft(&self, Parameters(a): Parameters<DraftArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        let s = &self.inner;
        if !is_xonly_hex(&a.pubkey) {
            return err(json!({"reason": "bad_arguments", "argument": "pubkey", "error": "pubkey must be the signer's x-only public key, 64 lowercase hex characters (the value is not echoed)"}));
        }
        if ORG_DRAFT_TYPES.contains(&a.tool.as_str()) || REPO_DRAFT_TYPES.contains(&a.tool.as_str()) {
            return out(org_draft(s, &a.tool, &a.pubkey, &a.args).map(|u| json!({"tool": a.tool, "unsigned": u, "hint": "id = sha256([0,pubkey,created_at,kind,tags,content]); sig = BIP-340 over id; then send {event} to `submit`"})));
        }
        let args: WriteArgs = match serde_json::from_value(a.args.clone()) {
            Ok(x) => x,
            Err(e) => return err(bad_arguments(&e)),
        };
        let (w, node, content, tags) = match shape(s, &a.tool, &a.pubkey, &args) {
            Ok(x) => x,
            Err(e) => return err(e),
        };
        let tags: Vec<(&str, &str)> = tags.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        match s.draft(&a.pubkey, &w, node.as_deref(), content, &tags, args.client_id.clone()) {
            Ok(u) => ok(json!({"tool": a.tool, "unsigned": u, "hint": "id = sha256([0,pubkey,created_at,kind,tags,content]); sig = BIP-340 over id; then call the tool with {event}"})),
            Err(e) => err(e),
        }
    }

    #[tool(description = "claim.taken (pre-signed `event`): hold the node for lease_s (default per policy, max 3600). Rejects: already_claimed · not_claimable · handoff_pending · gate_open · too_many_open_claims. Without `event` and without `node` it is `claim_next` (the Beads-style `claim`).")]
    fn claim(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        if a.event.is_none() && a.node.is_none() {
            let mut v = match claim_next(&self.inner, &a) {
                Ok(v) => v,
                Err(e) => return err(e),
            };
            v["alias_of"] = json!("claim_next");
            return ok(v);
        }
        out(write(&self.inner, "claim", "claim.taken", a))
    }

    #[tool(description = "claim.released (pre-signed `event`): done · blocked · handoff{to} · abandoned · needs_input. The state stays, except: abandoned moves in_progress → ready per policy; needs_input moves the node to blocked with a human_input gate (ref claim:<claim id>); blocked moves it to blocked with no gate. Both moves need the policy row to blocked for the claimant and its sponsor; a node that has a gate or is blocked already is not moved.")]
    fn release(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "release", "claim.released", a))
    }

    #[tool(description = "claim.renewed (pre-signed `event`, `e` → the claim): restart the lease; rejects lease_lapsed after a sweep, max_hold past max_hold_s.")]
    fn renew(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "renew", "claim.renewed", a))
    }

    #[tool(description = "The context bundle: ancestors' pins → node → children's summaries → done blockers → gate → evidence slice (evaluation-record digests per run) → declaration_ref, plus `goals`: every goal the node serves (directly or through an ancestor) with its own pinned context, measures, measures_status, progress and at_risk. Read only.")]
    fn context(&self, Parameters(a): Parameters<NodeArg>) -> Result<CallToolResult, rmcp::ErrorData> {
        let s = &self.inner;
        s.sweep();
        match s.store.context_at(&a.node, s.now()) {
            Ok(Some(v)) => ok(v),
            Ok(None) => err(json!({"reason": "node_not_found", "node": a.node})),
            Err(e) => err(unavailable(e)),
        }
    }

    #[tool(description = "node.split (pre-signed `event`): one atomic event whose into[] embeds the children {node_id, title, covers[]}; the fold creates them with split_from links.")]
    fn split(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "split", "node.split", a))
    }

    #[tool(description = "node.merged (pre-signed `event`): move this node's covers[] into `into`; this node becomes cancelled(duplicate).")]
    fn merge(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "merge", "node.merged", a))
    }

    #[tool(description = "note.added{layer} (pre-signed `event`): pinned flows down, working stays local, summary rolls up on close.")]
    fn note(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "note", "note.added", a))
    }

    #[tool(description = "context.pinned (pre-signed `event`): a pin that flows down to descendants.")]
    fn pin(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "pin", "context.pinned", a))
    }

    #[tool(description = "node.linked{edge, to} (pre-signed `event`). Edges: blocks · relates · duplicates · split_from · merged_into · derived_from · serves (work → goal, many-to-many; a goal serves nothing; `blocks` never touches a goal).")]
    fn link(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "link", "node.linked", a))
    }

    #[tool(name = "move", description = "state.transitioned{from, to_state, gate?} (pre-signed `event`): validated against the policy table; never to done/cancelled; `claimed` is not a state. `to_state: blocked` may carry gate {kind, ref}.")]
    fn move_state(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "move", "state.transitioned", a))
    }

    #[tool(description = "gate.cleared{ref} (pre-signed `event`; adapter · person · steward · system; and the live claimant for a job: gate it opened, with reason wait_ended only): `to` is the gate ref.")]
    fn gate_clear(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "gate_clear", "gate.cleared", a))
    }

    #[tool(description = "close(node, run_id?) = evaluate the close rule now (issue and change closes are service reactions; this is the explicit poll). Returns {evidence} when the rule holds (the system appends node.closed{evidence} if it had not yet), else {unmet}. Goals are never closed this way: their owner or a steward signs `goal_close`.")]
    fn close(&self, Parameters(a): Parameters<CloseArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        let s = &self.inner;
        s.sweep();
        if s.node(&a.node).map(|n| n.is_goal()).unwrap_or(false) {
            return err(json!({"unmet": "goal_closed_by_owner", "node": a.node, "hint": "the system never closes a goal; its owner or a steward signs node.closed{outcome, reason} (draft tool goal_close)"}));
        }
        match s.store.close_now(&a.node, a.run_id.as_deref(), s.now()) {
            Ok(CloseOutcome::Closed { evidence, appended }) => {
                let d = s.describe(&Appended { seq: appended.seq(), id: appended.id().to_string(), new: appended.is_new(), reactions: vec![], lease_until: None });
                ok(json!({"evidence": evidence, "appended": d}))
            }
            Ok(CloseOutcome::Unmet { unmet }) => err(unmet),
            Err(e) => err(port_err(e)),
        }
    }

    #[tool(description = "node.created{kind: goal} (pre-signed `event`, signed by the goal's owner or a steward): title, owner (a person principal; the signer when absent), horizon {from, to}, weight (integer within the policy bounds), measures [{name, target, unit, source, direction?}]. Rejects: role_not_allowed · invalid_value.")]
    fn goal_create(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(ev) = &a.event {
            if created_kind(ev).as_deref() != Some("goal") {
                return err(json!({"reason": "wrong_tool_for_type", "expected": "node.created{kind: goal}", "hint": "sign the body `draft` returned for goal_create, or use `submit`"}));
            }
        }
        out(write(&self.inner, "goal_create", "node.created", a))
    }

    #[tool(description = "goal.measures_set{measures[], reason?} (pre-signed `event`, the goal's owner or a steward): replaces the goal's measures. Observations (`measure.observed`) are signed by the service's system key only.")]
    fn goal_measures(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "goal_measures", "goal.measures_set", a))
    }

    #[tool(description = "node.closed{outcome: done|cancelled, reason} on a goal (pre-signed `event`, the goal's owner or a steward; never the system; policy may require every measure met for done).")]
    fn goal_close(&self, Parameters(a): Parameters<WriteArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        out(write(&self.inner, "goal_close", "node.closed", a))
    }

    #[tool(description = "Events after a seq (a page of the stream; poll to follow; `head_seq` is the log's head). Read only.")]
    fn subscribe(&self, Parameters(a): Parameters<SubscribeArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        let s = &self.inner;
        let filter = EventFilter { node_id: a.node.clone(), limit: Some(a.limit.unwrap_or(100)), ..Default::default() };
        match s.store.events(a.after_seq, &filter) {
            Ok(page) => {
                let evs: Vec<Value> = page
                    .events
                    .iter()
                    .map(|e| {
                        let content = e.event["content"].as_str().and_then(|c| serde_json::from_str::<Value>(c).ok()).unwrap_or(Value::Null);
                        json!({"seq": e.seq, "received_at": e.received_at_ms / 1000, "w": e.event_type(), "node": e.node_id(), "id": e.id(), "pubkey": e.pubkey(), "content": content})
                    })
                    .collect();
                ok(json!({"after_seq": a.after_seq, "head_seq": page.head_seq, "next_after_seq": page.next_after_seq, "events": evs}))
            }
            Err(e) => err(port_err(e)),
        }
    }

    #[tool(description = "The change feed (changes@1): what changed after a cursor, one entry per event {cursor, at, kind, subject, ref}, without the body (read it with subscribe or state). `next_cursor` is the next `after`; caught up when it equals `head_cursor`. Read only.")]
    fn changes(&self, Parameters(a): Parameters<ChangesArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        let head = self.inner.store.head();
        match changes_page(&self.inner.store, head, a.after.as_deref(), a.limit, a.kinds.unwrap_or_default()) {
            Ok(v) => ok(v),
            Err(v) => err(v),
        }
    }

    #[tool(description = "The lineage read: what closed this, and on what evidence. One key: by node · run · record (the record handle, record_digest) · finding (optionally with fp_scheme) · sha. Every node the key leads to, with each close and reopen (history, default on), the run each rests on (findings.seen and evidence.attached, each with its signer at that seq), the record handles, an issue's linked changes (changes, default on), and flags for what the read notices and does not decide. As of one seq (as_of_seq); paged by limit and next. Read only; served with reads.lineage on.")]
    fn lineage(&self, Parameters(a): Parameters<LineageToolArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        let args = serde_json::to_value(&a).unwrap_or(Value::Null);
        match self.inner.store.lineage(&args) {
            Ok(v) => ok(v),
            Err(r) => err(r.to_json()),
        }
    }

    #[tool(description = "claim_state{claim} (sharedcontext/1.5): one claim folded (node, holder, intent, taken, live, lease_until, renewals, how it ended, session) and the run it roots, if any: strategy, plan, each step's state, round, decision and attempt, the stop. Read only; served with execution.vocabulary on.")]
    fn claim_state(&self, Parameters(a): Parameters<ClaimStateArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        match self.inner.store.claim_state(&a.claim) {
            Ok(Some(v)) => ok(v),
            Ok(None) => err(json!({"reason": "claim_not_found", "claim": a.claim})),
            Err(e) => err(unavailable(e)),
        }
    }

    #[tool(description = "run_events{run, after_seq, limit?} (sharedcontext/1.5): one run's events after a seq, in seq order, as subscribe rows: every event whose content names the run, and the claim events of its claim and of every claim one of its attempts names. `run` is the run's claim.taken id. Read only; served with execution.vocabulary on.")]
    fn run_events(&self, Parameters(a): Parameters<RunEventsArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        match self.inner.store.run_events(&a.run, a.after_seq, Some(a.limit.unwrap_or(100))) {
            Ok(Some(mut v)) => {
                let rows: Vec<Value> = v["events"].as_array().cloned().unwrap_or_default().iter().map(stored_row).collect();
                v["events"] = json!(rows);
                ok(v)
            }
            Ok(None) => err(json!({"reason": "run_not_found", "run": a.run})),
            Err(e) => err(unavailable(e)),
        }
    }

    #[tool(description = "Append any pre-signed NIP-01 event (the generic write path: the client signs, the server verifies and validates).")]
    fn submit(&self, Parameters(a): Parameters<SubmitArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        let s = &self.inner;
        s.sweep();
        out(s.append_signed(&a.event, None))
    }

    #[tool(description = "INSECURE-SPIKE ONLY (served only with --insecure-spike; a test tool outside the contract): stamp and append any event type for any registered actor.")]
    fn emit(&self, Parameters(a): Parameters<EmitArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        let s = &self.inner;
        s.sweep();
        let tags_owned = a.tags.unwrap_or_default();
        let tags: Vec<(&str, &str)> = tags_owned.iter().filter(|t| t.len() == 2).map(|t| (t[0].as_str(), t[1].as_str())).collect();
        out(s.stamp(&a.actor, &a.w, a.node.as_deref(), a.content, &tags, a.client_id))
    }

    #[tool(description = "TEST ONLY (served only by the stdio server with --virtual-clock or --insecure-spike; outside the contract): advance the virtual clock (no-op with the wall clock). Returns what the sweeper then expired.")]
    fn advance_time(&self, Parameters(a): Parameters<AdvanceArgs>) -> Result<CallToolResult, rmcp::ErrorData> {
        let s = &self.inner;
        s.clock.advance_ms(a.seconds * 1000);
        let swept = s.sweep();
        ok(json!({"now": s.now(), "virtual": s.clock.is_manual(), "swept": swept}))
    }

    #[tool(description = "Folded view of one node with derived fields (claimable, gated, pinned_context, epic_status, goals, unblock_count; for a goal: progress, served_work, measures_status, measures_met, at_risk at the server clock). Read only.")]
    fn state(&self, Parameters(a): Parameters<NodeArg>) -> Result<CallToolResult, rmcp::ErrorData> {
        let s = &self.inner;
        match s.store.node_view_at(&a.node, s.now()) {
            Ok(Some(v)) => ok(v),
            Ok(None) => err(json!({"reason": "node_not_found", "node": a.node})),
            Err(e) => err(unavailable(e)),
        }
    }

    /// `profile`, `sharedcontext_id` and `name`, each null when absent; `stats` and the server
    /// info report them.
    fn instance(&self) -> [(&'static str, Value); 3] {
        let s = &self.inner;
        let name = s.store.project_info().ok().flatten().map(|p| p.name);
        [("profile", json!(s.store.policy().profile)), ("sharedcontext_id", json!(s.store.keyspaces().project_id())), ("name", json!(name))]
    }

    #[tool(description = "Log statistics, the registry version count and the reject journal tail; the instance: the policy's profile label, the sharedcontext_id (the genesis project id) and the name project.created gives, each null when absent; with the join keys on (sharedcontext/1.3), the project's org_id (null when the log names none) and its repositories' repo_ids. Read only.")]
    fn stats(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        let s = &self.inner;
        let ks = s.store.keyspaces();
        let tail: Vec<Value> = s.store.rejects_tail(10).unwrap_or_default().into_iter().rev().map(|(_, reason, body)| json!({"reason": reason, "detail": body.detail, "w": body.raw.get("tags").and_then(|t| t.get(0)).and_then(|t| t.get(1))})).collect();
        let meta = s.store.project_meta().unwrap_or_default();
        let mut v = json!({"events": s.store.head(), "nodes": ks.node_state.len().unwrap_or(0), "rejects": ks.rejects.len().unwrap_or(0), "skipped": meta.skipped.len(), "registry_versions": meta.registries.len() + 1, "now": s.now(), "project": ks.project_id(), "insecure_spike": s.insecure, "reject_tail": tail});
        // the profile the log runs under (its policy's label) and the instance it is: its id is
        // the genesis project id, its name the one project.created gives (each null until there is
        // one)
        for (k, x) in self.instance() {
            v[k] = x;
        }
        // sharedcontext/1.3, with `join_keys.enabled`: the org the log names (null: none, the
        // service's configured org binds it) and each repository's repo_id
        if s.store.policy().join_keys.enabled {
            let pr = s.store.project_info().ok().flatten();
            v["org_id"] = json!(pr.as_ref().and_then(|p| p.org_id.clone()));
            v["repos"] = json!(pr.map(|p| p.repo_list().into_iter().map(|r| json!({"key": r.key(), "state": r.state, "repo_id": r.repo_id})).collect::<Vec<_>>()).unwrap_or_default());
        }
        ok(v)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for TicketServer {
    fn get_info(&self) -> ServerConfig {
        // the instance, in the server info's `_meta.sharedcontext` (the same three values as
        // `stats`) and, once it has a name, as the server's title
        let instance: serde_json::Map<String, Value> = self.instance().into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        let mut server = Implementation::from_build_env();
        server.name = self.server_name.to_owned();
        if let Some(n) = instance.get("name").and_then(Value::as_str) {
            server = server.with_title(n);
        }
        let mut meta = serde_json::Map::new();
        meta.insert("sharedcontext".into(), Value::Object(instance));
        let mut cfg = ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(server);
        cfg.meta = Some(MetaObject(meta));
        cfg.with_instructions(
            "ticket-mcp: work tools over a signed event log. Write tools take a pre-signed NIP-01 `event` (kind 7411, `w` type tag); call `draft` to get the exact unsigned body, sign it with your key, send it back. `close` evaluates the close policy now; issue and change closes are otherwise service reactions. `next` (alias `ready`) takes your pubkey as `viewer` and ranks by severity, goal weight, unblock count, age. `claim_next` (alias: `claim` without a node) atomically hands you the best ready node: one call when this server holds your key, else a 5 s reservation plus the draft to sign. Goals: `goal_create`, `goal_measures`, `goal_close` (the goal's owner or a steward), `link{edge: serves, to: goal}`; `context` bundles the goals a node serves.",
        )
    }
}

/// Demo seed: the fixture's throwaway keys sign a project and five issues (never real keys).
pub fn seed_demo(store: &FjallStore, now: u64) {
    let keys = keys::Keyring::fixture();
    let steward = keys.by_label("steward").unwrap();
    let system = keys.by_label("system").unwrap();
    let ev = steward.builder(now, "project.created", keys::PROJECT, "seed-project").content(json!({"name": "demo-service", "repo": {"host": "github.com", "owner": "example", "name": "service"}, "default_branch": "main", "policy_ref": "sha256:demo"})).sign(steward.secret());
    let _ = store.append(&serde_json::to_string(&ev).unwrap());
    let issues = [
        ("Token logged in debug", "high", vec!["fp:a1", "fp:a2"]),
        ("Session fixation on login", "critical", vec!["fp:b1"]),
        ("Weak password policy", "medium", vec!["fp:c1", "fp:c2"]),
        ("Hardcoded JWT secret", "critical", vec!["fp:f1"]),
        ("Rate limit missing on login", "high", vec!["fp:h1"]),
    ];
    for (k, (title, sev, covers)) in issues.iter().enumerate() {
        let id = format!("tk_01JBDEMO{:017}", k + 1);
        let ev = system.builder(now, "node.created", keys::PROJECT, &format!("seed-issue-{}", k)).node(&id).content(json!({"kind": "issue", "title": title, "severity": sev, "fp_scheme": keys::FP_SCHEME, "covers": covers, "cluster_key": format!("ck:{}", k), "origin": {"source": "run", "ref": "run-seed"}, "opened_at": {"sha": "sha-main-001", "run_id": "run-seed", "at": now}, "declaration_ref": "docs/changes/auth-hardening.md"})).sign(system.secret());
        let _ = store.append(&serde_json::to_string(&ev).unwrap());
        let ev = system.builder(now, "findings.seen", keys::PROJECT, &format!("seed-seen-{}", k)).node(&id).content(json!({"run_id": "run-seed", "sha": "sha-main-001", "seen": covers, "gone": [], "fp_scheme": keys::FP_SCHEME})).sign(system.secret());
        let _ = store.append(&serde_json::to_string(&ev).unwrap());
    }
}

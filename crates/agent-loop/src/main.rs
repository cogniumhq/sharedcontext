//! agent-loop: a scripted MCP client that drives one realistic agent loop over stdio against
//! ticket-mcp (0.2 tool shapes: every write is a pre-signed event; `draft` → sign → tool), then
//! the idempotent resend, no path to done without evidence, lease lapse and late renewal, a
//! regression reopening its node, and the gate, needs_input and external-event behaviours.
//! Hand-rolled JSON-RPC 2.0 (one request in flight at a time), no SDK, so the wire traffic is
//! visible. The client holds the keys; the server never sees them. Keys are the fixture's
//! throwaway seeds (the demo project is seeded with them).
//!
//! Usage: `agent-loop [path/to/ticket-mcp]` (default: `target/<profile>/ticket-mcp` next to this binary).

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use sharedcontext::signed::{EventBuilder, Signer};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};

const PROJECT: &str = "pj_01JBEXAMPLE00000000000001";
const T0: u64 = 1_761_300_000;

struct Keys {
    agent_a: Signer,
    agent_b: Signer,
    agent_c: Signer,
    person: Signer,
    steward: Signer,
    adapter: Signer,
    system: Signer,
}

struct Client {
    child: Child,
    reader: BufReader<std::process::ChildStdout>,
    next_id: u64,
    steps: Vec<(String, bool, String)>,
    cid: u64,
}

impl Client {
    fn spawn(bin: &str) -> Result<Client> {
        Client::spawn_with(bin, &[])
    }
    fn spawn_with(bin: &str, extra: &[&str]) -> Result<Client> {
        let mut child = Command::new(bin)
            .args(["--seed-demo", "--virtual-clock", "1761300000"])
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("spawn {}", bin))?;
        let stdout = child.stdout.take().unwrap();
        Ok(Client { child, reader: BufReader::new(stdout), next_id: 0, steps: vec![], cid: 0 })
    }
    fn send(&mut self, msg: Value) -> Result<()> {
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin.write_all(msg.to_string().as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
        Ok(())
    }
    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        self.next_id += 1;
        let id = self.next_id;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
        loop {
            let mut line = String::new();
            if self.reader.read_line(&mut line)? == 0 {
                bail!("server closed stdout");
            }
            let v: Value = serde_json::from_str(&line).with_context(|| format!("bad json from server: {}", line))?;
            if v.get("id") == Some(&json!(id)) {
                if let Some(e) = v.get("error") {
                    bail!("rpc error: {}", e);
                }
                return Ok(v["result"].clone());
            }
        }
    }
    /// tools/call → (is_error, structuredContent)
    fn call(&mut self, tool: &str, args: Value) -> Result<(bool, Value)> {
        let r = self.request("tools/call", json!({"name": tool, "arguments": args}))?;
        let is_error = r.get("isError").and_then(|b| b.as_bool()).unwrap_or(false);
        let sc = r.get("structuredContent").cloned().unwrap_or_else(|| r["content"].get(0).and_then(|c| c.get("text")).and_then(|t| t.as_str()).and_then(|t| serde_json::from_str(t).ok()).unwrap_or(Value::Null));
        Ok((is_error, sc))
    }
    fn expect_ok(&mut self, label: &str, tool: &str, args: Value) -> Result<Value> {
        let (is_err, v) = self.call(tool, args)?;
        let summary = summarize(&v);
        self.steps.push((format!("{} [{}]", label, tool), !is_err, summary.clone()));
        if is_err {
            bail!("{}: expected success from `{}`, got error {}", label, tool, v);
        }
        Ok(v)
    }
    fn expect_err(&mut self, label: &str, tool: &str, args: Value, needle: &str) -> Result<Value> {
        let (is_err, v) = self.call(tool, args)?;
        let text = v.to_string();
        let pass = is_err && text.contains(needle);
        self.steps.push((format!("{} [{}]", label, tool), pass, format!("rejected: {}", summarize(&v))));
        if !pass {
            bail!("{}: expected `{}` to be refused with `{}`, got is_error={} {}", label, tool, needle, is_err, v);
        }
        Ok(v)
    }
    fn check(&mut self, label: &str, cond: bool, detail: String) -> Result<()> {
        self.steps.push((label.to_string(), cond, detail.clone()));
        if !cond {
            bail!("{}: {}", label, detail);
        }
        Ok(())
    }
    /// The contract write path: `draft` → sign locally → the typed tool with {event}.
    fn signed(&mut self, label: &str, tool: &str, signer: &Signer, args: Value) -> Result<Value> {
        let d = self.expect_ok(&format!("{} (draft)", label), "draft", json!({"tool": tool, "pubkey": signer.pubkey(), "args": args}))?;
        let ev = signer.sign_value(&d["unsigned"]).map_err(|e| anyhow!(e))?;
        self.expect_ok(label, tool, json!({"event": ev}))
    }
    fn signed_err(&mut self, label: &str, tool: &str, signer: &Signer, args: Value, needle: &str) -> Result<Value> {
        let d = self.expect_ok(&format!("{} (draft)", label), "draft", json!({"tool": tool, "pubkey": signer.pubkey(), "args": args}))?;
        let ev = signer.sign_value(&d["unsigned"]).map_err(|e| anyhow!(e))?;
        self.expect_err(label, tool, json!({"event": ev}), needle)
    }
    /// Any event built and signed locally (system / adapter roles the loop plays), via `submit`.
    fn event(&mut self, signer: &Signer, w: &str, node: Option<&str>, content: Value, tags: &[(&str, &str)]) -> Value {
        self.cid += 1;
        let mut b = EventBuilder::new(signer.pubkey(), T0, w, PROJECT, &format!("loop-{:05}", self.cid)).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        for (k, v) in tags {
            b = b.tag(k, v);
        }
        json!(b.sign(signer.secret()))
    }
    fn submit_ok(&mut self, label: &str, signer: &Signer, w: &str, node: Option<&str>, content: Value) -> Result<Value> {
        let ev = self.event(signer, w, node, content, &[]);
        self.expect_ok(label, "submit", json!({"event": ev}))
    }
    fn submit_err(&mut self, label: &str, signer: &Signer, w: &str, node: Option<&str>, content: Value, needle: &str) -> Result<Value> {
        let ev = self.event(signer, w, node, content, &[]);
        self.expect_err(label, "submit", json!({"event": ev}), needle)
    }
}

fn summarize(v: &Value) -> String {
    if let Some(r) = v.get("reason") {
        return format!("{} {}", r, v.get("detail").map(|d| d.to_string()).unwrap_or_default());
    }
    if let Some(u) = v.get("unmet") {
        return format!("unmet={} {}", u, v.to_string().chars().take(100).collect::<String>());
    }
    let mut parts = vec![];
    if let Some(s) = v.get("seq") {
        parts.push(format!("seq={}", s));
    }
    if v.get("duplicate") == Some(&json!(true)) {
        parts.push("DUPLICATE".into());
    }
    if let Some(n) = v.get("node").and_then(|n| n.get("state")) {
        parts.push(format!("state={}", n));
    }
    if let Some(r) = v.get("reactions").and_then(|r| r.as_array()) {
        if !r.is_empty() {
            parts.push(format!("reactions={}", r.iter().map(|x| x["w"].as_str().unwrap_or("?")).collect::<Vec<_>>().join(",")));
        }
    }
    if let Some(e) = v.get("evidence") {
        parts.push(format!("evidence.run={}", e["run_id"]));
    }
    if let Some(n) = v.get("next").and_then(|n| n.as_array()) {
        parts.push(format!("next={}", n.len()));
    }
    if let Some(s) = v.get("swept").and_then(|n| n.as_array()) {
        if !s.is_empty() {
            parts.push(format!("swept={}", s.len()));
        }
    }
    if let Some(u) = v.get("unsigned") {
        parts.push(format!("draft w={}", u["tags"][0][1]));
    }
    if parts.is_empty() {
        v.to_string().chars().take(100).collect()
    } else {
        parts.join(" ")
    }
}

fn main() -> Result<()> {
    let bin = std::env::args().nth(1).unwrap_or_else(|| {
        let mut p = std::env::current_exe().unwrap();
        p.set_file_name("ticket-mcp");
        p.to_string_lossy().into_owned()
    });
    let k = Keys {
        agent_a: Signer::from_seed("wg-fixture-agent-alpha"),
        agent_b: Signer::from_seed("wg-fixture-agent-beta"),
        agent_c: Signer::from_seed("wg-fixture-agent-gamma"),
        person: Signer::from_seed("wg-fixture-reviewer-b"),
        steward: Signer::from_seed("wg-fixture-steward-a"),
        adapter: Signer::from_seed("wg-fixture-adapter-github"),
        system: Signer::from_seed("wg-fixture-system"),
    };
    let mut c = Client::spawn(&bin)?;
    let init = c.request("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "agent-loop", "version": "0.2"}}))?;
    c.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
    let tools = c.request("tools/list", json!({}))?;
    let names: Vec<String> = tools["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
    for want in ["next", "ready", "claim_next", "draft", "claim", "release", "renew", "context", "split", "merge", "note", "pin", "link", "move", "gate_clear", "close", "subscribe", "submit", "goal_create", "goal_measures", "goal_close"] {
        c.check(&format!("tools/list has `{}`", want), names.contains(&want.to_string()), format!("server={} tools={:?}", init["serverInfo"]["name"], names))?;
    }

    // ---------- the happy loop ----------
    let nx = c.expect_ok("next", "next", json!({"viewer": k.agent_a.pubkey()}))?;
    let node = nx["next"][0]["node"].as_str().ok_or_else(|| anyhow!("next returned nothing"))?.to_string();
    let covers: Vec<String> = {
        let v = c.expect_ok("state", "state", json!({"node": node}))?;
        v["covers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
    };
    // unsigned writes are refused: the contract is draft → sign → tool
    c.expect_err("unsigned claim refused", "claim", json!({"actor": k.agent_a.pubkey(), "node": node, "intent": "fix"}), "unsigned_write")?;
    let claim = c.signed("claim", "claim", &k.agent_a, json!({"node": node, "intent": "fix", "client_id": "loop-claim-1"}))?;
    c.check("claim leaves the state ready, holder set", claim["node"]["state"] == "ready" && claim["node"]["claim"]["holder"] == *k.agent_a.pubkey(), claim["node"].to_string())?;
    // resend the same signed event
    let stats0 = c.expect_ok("stats before resend", "stats", json!({}))?;
    let d = c.expect_ok("draft (same client_id)", "draft", json!({"tool": "claim", "pubkey": k.agent_a.pubkey(), "args": {"node": node, "intent": "fix", "client_id": "loop-claim-1"}}))?;
    let same = k.agent_a.sign_value(&d["unsigned"]).map_err(|e| anyhow!(e))?;
    let again = c.expect_ok("resend same client_id", "claim", json!({"event": same}))?;
    let stats1 = c.expect_ok("stats after resend", "stats", json!({}))?;
    c.check("duplicate=true, same id, log length unchanged", again["duplicate"] == true && again["id"] == claim["id"] && stats0["events"] == stats1["events"], format!("id={} events {}→{}", again["id"], stats0["events"], stats1["events"]))?;
    // a different event on the same client id is a `duplicate` reject; a tampered signature is bad_signature
    let d = c.expect_ok("draft (reused client_id, other content)", "draft", json!({"tool": "claim", "pubkey": k.agent_a.pubkey(), "args": {"node": node, "intent": "triage", "client_id": "loop-claim-1"}}))?;
    let other = k.agent_a.sign_value(&d["unsigned"]).map_err(|e| anyhow!(e))?;
    c.expect_err("different event, same client id", "claim", json!({"event": other}), "duplicate")?;
    let mut tampered = same.clone();
    let sig = tampered.sig.clone();
    tampered.sig = format!("{}{}", &sig[..sig.len() - 1], if sig.ends_with('0') { "1" } else { "0" });
    c.expect_err("tampered signature", "claim", json!({"event": tampered}), "bad_signature")?;
    c.signed_err("second claimant refused", "claim", &k.agent_b, json!({"node": node, "intent": "fix"}), "already_claimed")?;
    let ctx = c.expect_ok("context", "context", json!({"node": node}))?;
    c.check("context has node, pinned, evidence_slice, linked_changes, gate", ctx.get("node").is_some() && ctx.get("pinned").is_some() && ctx.get("evidence_slice").is_some() && ctx.get("gate").is_some(), format!("keys={:?}", ctx.as_object().unwrap().keys().collect::<Vec<_>>()))?;
    c.signed("note working", "note", &k.agent_a, json!({"node": node, "layer": "working", "text": "Root cause: login handler reuses the pre-auth session id."}))?;
    let mv = c.signed("move ready→in_progress", "move", &k.agent_a, json!({"node": node, "from": "ready", "to_state": "in_progress", "reason": "patching"}))?;
    c.check("state in_progress", mv["node"]["state"] == "in_progress", mv["node"]["state"].to_string())?;
    c.signed("renew", "renew", &k.agent_a, json!({"node": node, "progress": "patch + test written"}))?;
    // the change (for[] is the link)
    let change = "tk_01JBLOOPCHANGE00000000001";
    c.submit_ok("create change (agent)", &k.agent_a, "node.created", Some(change), json!({"kind": "change", "title": "Rotate session id on login", "for": [node], "pr": {"host": "github.com", "owner": "example", "repo": "service", "number": 77}, "base_sha": "sha-main-001", "head_sha": "sha-pr77-001", "origin": {"source": "agent", "ref": "agent-alpha"}}))?;
    c.submit_ok("adapter: external opened", &k.adapter, "change.external_event", Some(change), json!({"system": "github", "event": "opened", "head_sha": "sha-pr77-001", "ref": "https://github.com/example/service/pull/77", "at": T0}))?;
    c.signed("move in_progress→in_review", "move", &k.agent_a, json!({"node": node, "from": "in_progress", "to_state": "in_review"}))?;
    let rel = c.signed("release done", "release", &k.agent_a, json!({"node": node, "reason": "done"}))?;
    c.check("release(done) leaves in_review", rel["node"]["state"] == "in_review", rel["node"]["state"].to_string())?;
    c.expect_err("close before any run", "close", json!({"node": node}), "no_qualifying_run")?;
    // the issue's run qualifies, but the linked change is open: the reaction evaluates and holds
    c.submit_ok("system: findings.seen gone (run-2)", &k.system, "findings.seen", Some(node.as_str()), json!({"run_id": "run-2", "sha": "sha-main-002", "seen": [], "gone": covers, "fp_scheme": "fp-v0"}))?;
    c.expect_err("close without evidence.attached", "close", json!({"node": node, "run_id": "run-2"}), "no_evidence_attached_for_run")?;
    let ev = c.submit_ok("system: evidence.attached on issue (run-2)", &k.system, "evidence.attached", Some(node.as_str()), json!({"run_id": "run-2", "sha": "sha-main-002", "stage": "Build", "coverage": "full", "confidence": "bounded", "record_digest": "b3:run-2", "verdicts": covers.iter().map(|fp| json!({"finding_fp": fp, "verdict": "pass"})).collect::<Vec<_>>()}))?;
    c.check("held by the open change (no reaction)", ev["reactions"].as_array().map(|r| r.is_empty()).unwrap_or(false), summarize(&ev))?;
    c.expect_err("close: linked change not done", "close", json!({"node": node, "run_id": "run-2"}), "linked_changes_not_done")?;
    let merged = c.submit_ok("adapter: external merged", &k.adapter, "change.external_event", Some(change), json!({"system": "github", "event": "merged", "head_sha": "sha-pr77-001", "merge_sha": "sha-main-002", "ref": "https://github.com/example/service/pull/77", "at": T0}))?;
    c.check("change → verifying after merge", merged["node"]["state"] == "verifying", merged["node"]["state"].to_string())?;
    let ev = c.submit_ok("system: evidence.attached on change", &k.system, "evidence.attached", Some(change), json!({"run_id": "run-2", "sha": "sha-main-002", "stage": "Build", "coverage": "full", "confidence": "exact", "record_digest": "b3:run-2", "verdicts": [{"finding_fp": "acc:session-rotates", "verdict": "pass"}]}))?;
    let rx: Vec<String> = ev["reactions"].as_array().map(|r| r.iter().map(|x| format!("{}@{}", x["w"].as_str().unwrap_or("?"), x["node"].as_str().unwrap_or("?"))).collect()).unwrap_or_default();
    c.check("reaction chain: change closes, then the issue closes on run-2", rx == vec![format!("node.closed@{}", change), format!("node.closed@{}", node)], format!("{:?}", rx))?;
    let closed = c.expect_ok("close(node) = evaluate now on a closed node returns the evidence", "close", json!({"node": node}))?;
    c.check("evidence.run_id = run-2", closed["evidence"]["run_id"] == "run-2", summarize(&closed))?;
    c.signed("summary note on done node", "note", &k.agent_a, json!({"node": node, "layer": "summary", "text": "Session id rotates on login; gone on run-2."}))?;
    c.signed_err("working note on done node", "note", &k.agent_a, json!({"node": node, "layer": "working", "text": "late"}), "node_closed")?;

    // ---------- a regression reopens the same node ----------
    let before = c.expect_ok("stats before regression", "stats", json!({}))?;
    let reg = c.submit_ok("system: findings.seen seen again (run-3)", &k.system, "findings.seen", Some(node.as_str()), json!({"run_id": "run-3", "sha": "sha-main-009", "seen": [covers[0]], "gone": [], "fp_scheme": "fp-v0"}))?;
    let after = c.expect_ok("stats after regression", "stats", json!({}))?;
    let st = c.expect_ok("state after regression", "state", json!({"node": node}))?;
    c.check("reopened same node, ready, history kept, no new node", reg["reactions"].as_array().map(|r| r.iter().any(|x| x["w"] == "node.reopened" && x["node"] == node)).unwrap_or(false) && st["state"] == "ready" && st["close_history"].as_array().map(|h| h.len() == 1).unwrap_or(false) && before["nodes"] == after["nodes"], format!("state={} close_history={} nodes {}→{}", st["state"], st["close_history"].as_array().map(|h| h.len()).unwrap_or(0), before["nodes"], after["nodes"]))?;
    let nx2 = c.expect_ok("next lists it again", "next", json!({"viewer": k.agent_b.pubkey()}))?;
    c.check("reopened node is claimable", nx2["next"].as_array().unwrap().iter().any(|x| x["node"] == node), summarize(&nx2))?;

    // ---------- no non-evidence path to done ----------
    c.signed_err("move ready→done", "move", &k.agent_a, json!({"node": node, "from": "ready", "to_state": "done"}), "done_requires_evidence")?;
    c.signed_err("steward move ready→done", "move", &k.steward, json!({"node": node, "from": "ready", "to_state": "done"}), "done_requires_evidence")?;
    c.signed_err("move to `claimed` (not a state)", "move", &k.agent_a, json!({"node": node, "from": "ready", "to_state": "claimed"}), "invalid_value")?;
    c.submit_err("agent node.closed{evidence}", &k.agent_a, "node.closed", Some(node.as_str()), json!({"outcome": "done", "evidence": {"run_id": "run-2"}}), "done_requires_evidence")?;
    c.submit_err("agent node.closed{cancel} as done", &k.agent_a, "node.closed", Some(node.as_str()), json!({"outcome": "done", "cancel": {"reason": "fixed"}}), "done_requires_evidence")?;
    c.submit_err("person node.closed{override}", &k.person, "node.closed", Some(node.as_str()), json!({"outcome": "done", "override": {"reason": "r", "policy_clause": "c"}}), "done_requires_evidence")?;
    c.submit_err("system close on run-2 after the reopen", &k.system, "node.closed", Some(node.as_str()), json!({"outcome": "done", "evidence": {"run_id": "run-2"}}), "close_rule_unmet")?;
    c.submit_err("system done(unverified) in mode A", &k.system, "node.closed", Some(node.as_str()), json!({"outcome": "done", "unverified": {"system": "github", "external_state": "closed"}}), "done_requires_evidence")?;
    c.expect_err("close tool on run-3", "close", json!({"node": node, "run_id": "run-3"}), "no_evidence_attached_for_run")?;
    c.submit_err("patch state field", &k.agent_a, "node.updated", Some(node.as_str()), json!({"patch": {"state": "done"}}), "field_not_owned")?;
    c.submit_err("cancel issue with live covers", &k.agent_a, "node.closed", Some(node.as_str()), json!({"outcome": "cancelled", "cancel": {"reason": "meh"}}), "has_live_covers")?;
    c.submit_ok("system: partial-coverage evidence on run-3", &k.system, "evidence.attached", Some(node.as_str()), json!({"run_id": "run-3", "sha": "sha-main-009", "stage": "Build", "coverage": "partial", "confidence": "exact", "verdicts": []}))?;
    c.expect_err("close on partial-coverage run", "close", json!({"node": node, "run_id": "run-3"}), "coverage_not_full")?;
    // mode A: the external system says closed → evaluation; no qualifying run → nothing
    let ext = c.submit_ok("adapter: external.state_changed closed (mode A)", &k.adapter, "external.state_changed", Some(node.as_str()), json!({"system": "github", "from": "open", "to": "closed", "actor": "dev"}))?;
    c.check("mode A: evaluated, nothing closed", ext["reactions"].as_array().map(|r| r.is_empty()).unwrap_or(false) && ext["node"]["closed"].is_null(), summarize(&ext))?;

    // ---------- lease lapse, late renewal ----------
    let nx3 = c.expect_ok("next for the lease lapse", "next", json!({"viewer": k.agent_b.pubkey()}))?;
    let node2 = nx3["next"].as_array().unwrap().iter().map(|x| x["node"].as_str().unwrap().to_string()).find(|n| n != &node).ok_or_else(|| anyhow!("need a second claimable node"))?;
    let cl2 = c.signed("claim lease 600", "claim", &k.agent_b, json!({"node": node2, "intent": "fix", "lease_s": 600}))?;
    c.check("lease_until = now+600", cl2["node"]["claim"]["lease_until"] == json!(cl2["node"]["claim"]["taken_at"].as_u64().unwrap() + 600), cl2["node"]["claim"].to_string())?;
    c.signed("move ready→in_progress", "move", &k.agent_b, json!({"node": node2, "from": "ready", "to_state": "in_progress"}))?;
    let adv = c.expect_ok("advance 300 s", "advance_time", json!({"seconds": 300}))?;
    c.check("nothing swept at +300", adv["swept"].as_array().unwrap().is_empty(), summarize(&adv))?;
    c.signed("renew at +300", "renew", &k.agent_b, json!({"node": node2, "progress": "halfway"}))?;
    let adv = c.expect_ok("advance 601 s", "advance_time", json!({"seconds": 601}))?;
    c.check("sweeper emitted claim.expired for node2", adv["swept"].as_array().unwrap().iter().any(|x| x["w"] == "claim.expired" && x["node"] == node2), summarize(&adv))?;
    let st2 = c.expect_ok("state node2", "state", json!({"node": node2}))?;
    c.check("node2 back to ready (lapse rule) with no claim, claimable", st2["state"] == "ready" && st2["claim"].is_null() && st2["claimable"] == true, format!("state={} claim={}", st2["state"], st2["claim"]))?;
    c.signed_err("late renewal by old claimant", "renew", &k.agent_b, json!({"node": node2, "progress": "late"}), "lease_lapsed")?;
    c.signed("another agent claims it", "claim", &k.agent_c, json!({"node": node2, "intent": "fix"}))?;
    c.signed_err("old claimant release", "release", &k.agent_b, json!({"node": node2, "reason": "done"}), "not_claimant")?;
    // needs_input: blocked with a human_input gate, no holder; a person answers
    let ni = c.signed("release needs_input", "release", &k.agent_c, json!({"node": node2, "reason": "needs_input"}))?;
    c.check("needs_input: blocked, human_input gate, no holder", ni["node"]["state"] == "blocked" && ni["node"]["gate"]["kind"] == "human_input" && ni["node"]["claim"].is_null(), ni["node"].to_string())?;
    let input_ref = ni["node"]["gate"]["ref"].as_str().unwrap_or_default().to_string();
    c.check("the input gate's ref names the claim", input_ref.starts_with("claim:"), input_ref.clone())?;
    c.signed_err("claim on the input-gated node", "claim", &k.agent_a, json!({"node": node2, "intent": "fix"}), "gate_open")?;
    c.signed("gate_clear by person (the answer)", "gate_clear", &k.person, json!({"node": node2, "to": input_ref, "reason": "use the shared form library"}))?;
    c.signed("move blocked→ready after the answer", "move", &k.person, json!({"node": node2, "from": "blocked", "to_state": "ready"}))?;

    // ---------- gate: blocked with an approval gate is not claimable until cleared ----------
    let g = c.signed("person: move ready→blocked with gate", "move", &k.person, json!({"node": node2, "from": "ready", "to_state": "blocked", "reason": "security review", "gate": {"kind": "approval", "ref": "APR-42"}}))?;
    c.check("gate recorded", g["node"]["gate"]["ref"] == "APR-42", g["node"].to_string())?;
    c.signed_err("claim on gated node", "claim", &k.agent_a, json!({"node": node2, "intent": "fix"}), "gate_open")?;
    c.signed_err("move out of blocked while gated", "move", &k.person, json!({"node": node2, "from": "blocked", "to_state": "ready"}), "gate_open")?;
    c.signed_err("gate_clear wrong ref", "gate_clear", &k.person, json!({"node": node2, "to": "APR-1"}), "gate_mismatch")?;
    c.signed("gate_clear by person", "gate_clear", &k.person, json!({"node": node2, "to": "APR-42", "reason": "approved"}))?;
    c.signed("move blocked→ready", "move", &k.person, json!({"node": node2, "from": "blocked", "to_state": "ready"}))?;
    let nx = c.expect_ok("next after gate cleared", "next", json!({"viewer": k.agent_a.pubkey()}))?;
    c.check("node2 claimable again", nx["next"].as_array().unwrap().iter().any(|x| x["node"] == node2), summarize(&nx))?;

    // ---------- handoff + split/merge/pin ----------
    let nx4 = c.expect_ok("next for handoff", "next", json!({"viewer": k.agent_a.pubkey()}))?;
    let node3 = nx4["next"].as_array().unwrap().iter().map(|x| x["node"].as_str().unwrap().to_string()).find(|n| n != &node && n != &node2).ok_or_else(|| anyhow!("need a third node"))?;
    c.signed("claim node3", "claim", &k.agent_a, json!({"node": node3, "intent": "triage"}))?;
    c.signed("pin on node3", "pin", &k.agent_a, json!({"node": node3, "text": "Keep the old login route alive until the mobile app ships."}))?;
    c.signed("handoff to B", "release", &k.agent_a, json!({"node": node3, "reason": "handoff", "to": k.agent_b.pubkey()}))?;
    let nxc = c.expect_ok("next as C during grace", "next", json!({"viewer": k.agent_c.pubkey()}))?;
    c.check("claimable(viewer): C does not see node3 during B's grace", !nxc["next"].as_array().unwrap().iter().any(|x| x["node"] == node3), summarize(&nxc))?;
    c.signed_err("C claims during grace", "claim", &k.agent_c, json!({"node": node3, "intent": "fix"}), "handoff_pending")?;
    c.signed("B claims (handoff target)", "claim", &k.agent_b, json!({"node": node3, "intent": "fix"}))?;
    let st3 = c.expect_ok("state node3", "state", json!({"node": node3}))?;
    let n3covers: Vec<String> = st3["covers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    if n3covers.len() >= 2 {
        let d = c.expect_ok("draft split", "draft", json!({"tool": "split", "pubkey": k.agent_b.pubkey(), "args": {"node": node3, "parts": [{"title": "part a", "covers": [n3covers[0]]}, {"title": "part b", "covers": [n3covers[1]]}]}}))?;
        let into: Vec<String> = serde_json::from_str::<Value>(d["unsigned"]["content"].as_str().unwrap())?["into"].as_array().unwrap().iter().map(|p| p["node_id"].as_str().unwrap().to_string()).collect();
        let ev = k.agent_b.sign_value(&d["unsigned"]).map_err(|e| anyhow!(e))?;
        let sp = c.expect_ok("split node3 (one atomic event)", "split", json!({"event": ev}))?;
        c.check("split accepted", sp["seq"].is_number(), summarize(&sp))?;
        let k0 = c.expect_ok("state part a", "state", json!({"node": into[0]}))?;
        c.check("child exists with split_from and one fp", k0["split_from"] == node3 && k0["covers"].as_array().unwrap().len() == 1, k0["covers"].to_string())?;
        c.signed("merge part b into part a", "merge", &k.agent_b, json!({"node": into[1], "into": into[0]}))?;
        let k0 = c.expect_ok("state part a after merge", "state", json!({"node": into[0]}))?;
        c.check("part a holds both fps", k0["covers"].as_array().unwrap().len() == 2, k0["covers"].to_string())?;
    }
    // ---------- goals: owner creates, work serves, next/context carry the goal, owner closes ----------
    let now = c.expect_ok("clock", "advance_time", json!({"seconds": 0}))?["now"].as_u64().unwrap();
    let d = c.expect_ok("goal_create (draft)", "draft", json!({"tool": "goal_create", "pubkey": k.person.pubkey(), "args": {"title": "Session hygiene", "horizon": {"from": now, "to": now + 10_000}, "weight": 70, "measures": [{"name": "open_session_findings", "target": 0, "unit": "count", "source": "evaluator", "direction": "at_most"}]}}))?;
    let goal = d["unsigned"]["tags"].as_array().unwrap().iter().find(|t| t[0] == "n").and_then(|t| t[1].as_str()).unwrap().to_string();
    let ev = k.person.sign_value(&d["unsigned"]).map_err(|e| anyhow!(e))?;
    let created = c.expect_ok("goal_create (person owns it)", "goal_create", json!({"event": ev}))?;
    c.check("goal in_progress, owned by the signer", created["node"]["state"] == "in_progress", created["node"].to_string())?;
    c.signed_err("agent creates a goal", "goal_create", &k.agent_a, json!({"title": "agent goal", "owner": k.person.pubkey(), "horizon": {"from": now, "to": now + 10}, "weight": 1}), "role_not_allowed")?;
    c.signed("pin on the goal", "pin", &k.person, json!({"node": goal, "text": "Rotation first; expiry second."}))?;
    let nxg = c.expect_ok("next before serves", "next", json!({"viewer": k.agent_a.pubkey()}))?;
    let served = nxg["next"].as_array().unwrap().iter().map(|x| x["node"].as_str().unwrap().to_string()).find(|n| n != &node && n != &node2 && n != &node3).ok_or_else(|| anyhow!("need a fourth claimable node"))?;
    c.signed("link serves (generic link tool)", "link", &k.agent_a, json!({"node": served, "edge": "serves", "to": goal}))?;
    c.signed_err("serves to a non-goal", "link", &k.agent_a, json!({"node": served, "edge": "serves", "to": node2}), "invalid_edge")?;
    let nxg = c.expect_ok("next carries the goal", "next", json!({"viewer": k.agent_a.pubkey()}))?;
    let entry = nxg["next"].as_array().unwrap().iter().find(|x| x["node"] == served).cloned().unwrap_or(Value::Null);
    c.check("next: goal_weight 70 and the goal with its progress", entry["goal_weight"] == 70 && entry["goals"][0]["goal"] == goal && entry["goals"][0]["progress"]["counted"] == 1, entry.to_string())?;
    let ctx = c.expect_ok("context carries the goal", "context", json!({"node": served}))?;
    c.check("context.goals: pinned + measures + measures_status", ctx["goals"][0]["goal"] == goal && ctx["goals"][0]["pinned"][0]["text"] == "Rotation first; expiry second." && ctx["goals"][0]["measures"][0]["name"] == "open_session_findings", ctx["goals"].to_string())?;
    c.signed_err("agent sets measures", "goal_measures", &k.agent_a, json!({"node": goal, "measures": [{"name": "x", "target": 1, "unit": "count", "source": "s"}]}), "role_not_allowed")?;
    c.signed("owner sets measures", "goal_measures", &k.person, json!({"node": goal, "reason": "add rotation coverage", "measures": [{"name": "open_session_findings", "target": 0, "unit": "count", "source": "evaluator", "direction": "at_most"}, {"name": "rotation_bp", "target": 9900, "unit": "basis_points", "source": "metrics"}]}))?;
    c.submit_err("agent observes a measure", &k.agent_a, "measure.observed", Some(goal.as_str()), json!({"measure": "rotation_bp", "value": 9950, "at": now}), "role_not_allowed")?;
    c.submit_ok("system observes a measure", &k.system, "measure.observed", Some(goal.as_str()), json!({"measure": "rotation_bp", "value": 9950, "at": now, "source_ref": "metrics:auth"}))?;
    let gs = c.expect_ok("goal state", "state", json!({"node": goal}))?;
    c.check("measures_status: rotation met, findings unobserved", gs["measures_status"][1]["met"] == true && gs["measures_status"][0]["met"].is_null() && gs["measures_met"] == false, gs["measures_status"].to_string())?;
    c.expect_err("close tool never closes a goal", "close", json!({"node": goal}), "goal_closed_by_owner")?;
    c.submit_err("system closes the goal", &k.system, "node.closed", Some(goal.as_str()), json!({"outcome": "done", "reason": "automation"}), "role_not_allowed")?;
    c.signed_err("agent closes the goal", "goal_close", &k.agent_a, json!({"node": goal, "outcome": "done", "reason": "looks done"}), "role_not_allowed")?;
    let gc = c.signed("owner closes the goal", "goal_close", &k.person, json!({"node": goal, "outcome": "done", "reason": "rotation shipped; expiry moves to next quarter"}))?;
    c.check("goal done by its owner (mode decision)", gc["node"]["state"] == "done" && gc["node"]["closed"]["mode"] == "decision" && gc["node"]["closed"]["by"] == *k.person.pubkey(), gc["node"].to_string())?;

    // ---------- claim_next (two-phase: this server holds no agent key), `ready` alias ----------
    let rd = c.expect_ok("ready (alias of next)", "ready", json!({"viewer": k.agent_c.pubkey()}))?;
    let nx = c.expect_ok("next (same viewer)", "next", json!({"viewer": k.agent_c.pubkey()}))?;
    c.check("ready == next", rd["next"] == nx["next"] && rd["alias_of"] == "next", summarize(&rd))?;
    let rc = c.expect_ok("claim_next as C: reserve + draft", "claim_next", json!({"pubkey": k.agent_c.pubkey(), "session": {"agent_cli": "loop", "session_id": "loop-c-1"}}))?;
    let reserved = rc["reserved"]["node"].as_str().ok_or_else(|| anyhow!("claim_next reserved nothing: {rc}"))?.to_string();
    c.check("C's reservation is the head of next()", nx["next"][0]["node"] == reserved && rc["reserved"]["until_ms"].as_u64().is_some(), summarize(&rc))?;
    let rb = c.expect_ok("claim without a node as B (alias of claim_next)", "claim", json!({"pubkey": k.agent_b.pubkey()}))?;
    c.check("B is handed a different node while C's reservation holds", rb["alias_of"] == "claim_next" && rb["reserved"]["node"].is_string() && rb["reserved"]["node"] != reserved, summarize(&rb))?;
    let ev = k.agent_c.sign_value(&rc["unsigned"]).map_err(|e| anyhow!(e))?;
    let cl = c.expect_ok("C signs its reserved claim", "claim", json!({"event": ev}))?;
    c.check("C holds the reserved node, with its session", cl["node"]["id"] == reserved && cl["node"]["claim"]["holder"] == *k.agent_c.pubkey() && cl["node"]["claim"]["session"]["session_id"] == "loop-c-1", cl["node"].to_string())?;

    let sub = c.expect_ok("subscribe after 0", "subscribe", json!({"after_seq": 0, "limit": 500}))?;
    let final_stats = c.expect_ok("final stats", "stats", json!({}))?;
    c.check("subscribe returns the whole log", sub["events"].as_array().unwrap().len() == final_stats["events"].as_u64().unwrap() as usize, format!("{} events", final_stats["events"]))?;
    c.check("server is not in insecure-spike mode", final_stats["insecure_spike"] == false, final_stats["insecure_spike"].to_string())?;

    // ---------- one-call claim_next: an agent-side server holding agent-alpha's key ----------
    let mut a1 = Client::spawn_with(&bin, &["--agent-seed", "wg-fixture-agent-alpha"])?;
    a1.request("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "agent-loop", "version": "0.2"}}))?;
    a1.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
    let head = a1.expect_ok("agent server: next", "next", json!({"viewer": k.agent_a.pubkey()}))?["next"][0]["node"].clone();
    let one = a1.expect_ok("agent server: claim_next in one call", "claim_next", json!({"intent": "fix"}))?;
    a1.check("picked, signed as agent-alpha and appended", one["claimed"] == head && one["node"]["claim"]["holder"] == *k.agent_a.pubkey() && one["seq"].is_number(), summarize(&one))?;
    let two = a1.expect_ok("agent server: claim (no node) again", "claim", json!({}))?;
    a1.check("a different node the second time", two["claimed"].is_string() && two["claimed"] != head, summarize(&two))?;
    let _ = a1.child.kill();
    c.steps.append(&mut a1.steps);

    // ---------- report ----------
    let failed = c.steps.iter().filter(|s| !s.1).count();
    println!("agent-loop transcript ({} steps, {} failed) — server {} v{}", c.steps.len(), failed, init["serverInfo"]["name"], init["serverInfo"]["version"]);
    for (i, (label, pass, detail)) in c.steps.iter().enumerate() {
        println!("{:>3} {} {:<64} {}", i + 1, if *pass { "ok  " } else { "FAIL" }, label, detail);
    }
    println!("final: events={} nodes={} rejects={}", final_stats["events"], final_stats["nodes"], final_stats["rejects"]);
    let _ = c.child.kill();
    if failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}

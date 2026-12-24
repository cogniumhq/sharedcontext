//! The MCP tools answer from `FjallStore`. Drives the `ticket-mcp` binary over stdio (as
//! `agent-loop` does, which covers the full tool walk) with `--data`, and checks what only a
//! store-backed server can show: the log, the claims and the generated ids survive a restart on the
//! same directory; `subscribe` pages with `head_seq`; named rejects come back as before;
//! `--insecure-spike` stamps and refuses an unsigned write without it; the test tools (`emit`,
//! `advance_time`) are served only behind their flags.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use sharedcontext::work::fixture::Keyring;
use sharedcontext::work::Signer;

struct Client {
    child: Child,
    reader: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl Client {
    fn spawn(args: &[&str]) -> Client {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ticket-mcp")).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("spawn ticket-mcp");
        let reader = BufReader::new(child.stdout.take().unwrap());
        let mut c = Client { child, reader, next_id: 0 };
        let init = c.request("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "store-tools", "version": "0"}}));
        assert_eq!(init["serverInfo"]["name"], "ticket-mcp", "{init}");
        c.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        c
    }
    fn send(&mut self, msg: Value) {
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin.write_all(format!("{msg}\n").as_bytes()).unwrap();
        stdin.flush().unwrap();
    }
    fn request(&mut self, method: &str, params: Value) -> Value {
        let v = self.response(method, params);
        assert!(v.get("error").is_none(), "rpc error {v}");
        v["result"].clone()
    }
    /// The whole JSON-RPC response (result or error).
    fn response(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let mut line = String::new();
            assert!(self.reader.read_line(&mut line).unwrap() > 0, "server closed stdout");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("id") == Some(&json!(id)) {
                return v;
            }
        }
    }
    /// The tool names `tools/list` answers, sorted.
    fn tool_names(&mut self) -> Vec<String> {
        let r = self.request("tools/list", json!({}));
        let mut names: Vec<String> = r["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
        names.sort();
        names
    }
    /// (is_error, structured content)
    fn call(&mut self, tool: &str, args: Value) -> (bool, Value) {
        let r = self.request("tools/call", json!({"name": tool, "arguments": args}));
        (r["isError"].as_bool().unwrap_or(false), r["structuredContent"].clone())
    }
    fn ok(&mut self, tool: &str, args: Value) -> Value {
        let (e, v) = self.call(tool, args.clone());
        assert!(!e, "{tool} {args}: {v}");
        v
    }
    fn signed(&mut self, tool: &str, s: &Signer, args: Value) -> (bool, Value) {
        let d = self.ok("draft", json!({"tool": tool, "pubkey": s.pubkey(), "args": args}));
        let ev = s.sign_value(&d["unsigned"]).unwrap();
        self.call(tool, json!({"event": ev}))
    }
    /// Close stdin: the server closes its store and exits.
    fn stop(mut self) {
        drop(self.child.stdin.take());
        let st = self.child.wait().unwrap();
        assert!(st.success(), "ticket-mcp exit {st}");
    }
}

#[test]
fn tools_answer_from_the_store_and_survive_a_restart() {
    let keys = Keyring::fixture();
    let (a, b) = (keys.by_label("agent-alpha").unwrap().clone(), keys.by_label("agent-beta").unwrap().clone());
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("store");
    let data = data.to_str().unwrap();
    let mut c = Client::spawn(&["--data", data, "--seed-demo", "--virtual-clock", "1761300000"]);
    let nx = c.ok("next", json!({"viewer": a.pubkey()}));
    let node = nx["next"][0]["node"].as_str().unwrap().to_string();
    let (e, cl) = c.signed("claim", &a, json!({"node": node, "intent": "fix", "client_id": "st-claim-1"}));
    assert!(!e, "{cl}");
    let claim_seq = cl["seq"].as_u64().unwrap();
    // named rejects as before
    let (e, r) = c.signed("claim", &b, json!({"node": node, "intent": "fix"}));
    assert!(e && r["reason"] == "already_claimed", "{r}");
    let (e, r) = c.call("claim", json!({"actor": a.pubkey(), "node": node, "intent": "fix"}));
    assert!(e && r["reason"] == "unsigned_write", "{r}");
    let (e, _) = c.signed("note", &a, json!({"node": node, "layer": "working", "text": "on the store"}));
    assert!(!e);
    let (e, r) = c.call("close", json!({"node": node}));
    assert!(e && r["unmet"] == "no_qualifying_run", "{r}");
    // a split: generated child ids
    let d = c.ok("draft", json!({"tool": "split", "pubkey": a.pubkey(), "args": {"node": node, "parts": [{"title": "x", "covers": ["fp:none"]}]}}));
    let first_child = serde_json::from_str::<Value>(d["unsigned"]["content"].as_str().unwrap()).unwrap()["into"][0]["node_id"].clone();
    // subscribe pages with head_seq
    let stats = c.ok("stats", json!({}));
    let head = stats["events"].as_u64().unwrap();
    let p1 = c.ok("subscribe", json!({"after_seq": 0, "limit": 5}));
    assert_eq!(p1["head_seq"], json!(head));
    assert_eq!(p1["events"].as_array().unwrap().len(), 5);
    let p2 = c.ok("subscribe", json!({"after_seq": p1["next_after_seq"], "limit": 1000}));
    assert_eq!(p2["events"].as_array().unwrap().len() as u64, head - 5);
    let n1 = c.ok("subscribe", json!({"after_seq": 0, "node": node}));
    assert!(n1["events"].as_array().unwrap().iter().all(|e| e["node"] == json!(node)));
    let view = c.ok("state", json!({"node": node}));
    let ctx = c.ok("context", json!({"node": node}));
    c.stop();

    // restart on the same directory: the same log, the same claim, the same reads; a resend of
    // the claim is served with its original seq; generated ids do not repeat
    let mut c = Client::spawn(&["--data", data, "--seed-demo", "--virtual-clock", "1761300000"]);
    let stats2 = c.ok("stats", json!({}));
    assert_eq!(stats2["events"], json!(head), "no re-seed, nothing lost");
    assert_eq!(c.ok("state", json!({"node": node})), view);
    assert_eq!(c.ok("context", json!({"node": node})), ctx);
    let (e, again) = c.signed("claim", &a, json!({"node": node, "intent": "fix", "client_id": "st-claim-1"}));
    assert!(!e && again["duplicate"] == true && again["seq"] == json!(claim_seq), "{again}");
    let d = c.ok("draft", json!({"tool": "split", "pubkey": a.pubkey(), "args": {"node": node, "parts": [{"title": "x", "covers": ["fp:none"]}]}}));
    let child = serde_json::from_str::<Value>(d["unsigned"]["content"].as_str().unwrap()).unwrap()["into"][0]["node_id"].clone();
    assert_ne!(child, first_child, "generated ids are seeded from the head");
    // without --insecure-spike `emit` is not served at all (it could only refuse `unsigned_write`)
    let r = c.response("tools/call", json!({"name": "emit", "arguments": {"actor": a.pubkey(), "type": "note.added", "node": node, "content": {"layer": "working", "text": "x"}}}));
    assert!(r.get("error").is_some(), "emit is not a tool without --insecure-spike: {r}");
    c.stop();

    // --insecure-spike: the keyless stamping path works against the store
    let dir2 = tempfile::tempdir().unwrap();
    let mut c = Client::spawn(&["--data", dir2.path().to_str().unwrap(), "--seed-demo", "--insecure-spike", "--virtual-clock", "1761300000"]);
    let nx = c.ok("next", json!({"viewer": a.pubkey()}));
    let node = nx["next"][0]["node"].as_str().unwrap().to_string();
    let st = c.ok("claim", json!({"actor": a.pubkey(), "node": node, "intent": "fix"}));
    assert_eq!(st["node"]["claim"]["holder"], json!(a.pubkey()));
    let (e, r) = c.call("claim", json!({"actor": b.pubkey(), "node": node, "intent": "fix"}));
    assert!(e && r["reason"] == "already_claimed", "{r}");
    let one = c.ok("claim_next", json!({"pubkey": b.pubkey()}));
    assert!(one["claimed"].is_string() && one["claimed"] != json!(node), "{one}");
    c.stop();
}

#[test]
fn load_appends_the_fixture_through_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/log-0.2.jsonl");
    let lines = sharedcontext::work::log::read_jsonl(&std::fs::read_to_string(fixture).unwrap()).len() as u64;
    let mut c = Client::spawn(&["--data", dir.path().to_str().unwrap(), "--load", fixture, "--system-seed", "wg-fixture-system", "--virtual-clock", "1761300000"]);
    let stats = c.ok("stats", json!({}));
    assert_eq!(stats["events"], json!(lines), "every fixture event, newer-minor ones included");
    let p = c.ok("subscribe", json!({"after_seq": 0, "limit": 3}));
    assert_eq!(p["events"][0]["seq"], 1);
    c.stop();
}

/// The test tools only behind their explicit flags: with neither flag the server lists exactly the
/// contract's tools (less `changes`, behind `--changes`); `--virtual-clock` adds `advance_time`; `--insecure-spike` adds `emit` too.
#[test]
fn test_tools_are_served_only_behind_their_flags() {
    // `changes` is a contract tool (changes@1) behind a switch, not a test tool
    for t in sharedcontext::mcp::FEED_TOOLS {
        assert!(sharedcontext::mcp::CONTRACT_TOOLS.contains(&t), "{t}");
    }
    let contract = || {
        let mut v: Vec<String> = sharedcontext::mcp::CONTRACT_TOOLS.iter().filter(|t| !sharedcontext::mcp::FEED_TOOLS.contains(t)).map(|s| s.to_string()).collect();
        v.sort();
        v
    };
    let with = |extra: &[&str]| {
        let mut v = contract();
        v.extend(extra.iter().map(|s| s.to_string()));
        v.sort();
        v
    };
    let dir = tempfile::tempdir().unwrap();
    let data = |n: &str| dir.path().join(n).to_str().unwrap().to_string();

    let (d0, d1, d2) = (data("plain"), data("clock"), data("spike"));
    let mut c = Client::spawn(&["--data", &d0, "--seed-demo"]);
    assert_eq!(c.tool_names(), contract());
    let r = c.response("tools/call", json!({"name": "advance_time", "arguments": {"seconds": 3600}}));
    assert!(r.get("error").is_some(), "advance_time is not a tool without its flag: {r}");
    c.stop();

    let mut c = Client::spawn(&["--data", &d1, "--seed-demo", "--virtual-clock", "1761300000"]);
    assert_eq!(c.tool_names(), with(&["advance_time"]));
    assert_eq!(c.ok("advance_time", json!({"seconds": 60}))["now"], json!(1761300060));
    c.stop();

    let mut c = Client::spawn(&["--data", &d2, "--seed-demo", "--insecure-spike"]);
    assert_eq!(c.tool_names(), with(&["advance_time", "emit"]));
    c.stop();
}

/// `draft` shapes the org-model types that have no typed tool, checked as the log would before
/// anything is signed; the signed body goes to `submit`.
#[test]
fn draft_shapes_the_org_model_types() {
    let keys = Keyring::fixture();
    let steward = keys.by_label("steward").unwrap().clone();
    let dir = tempfile::tempdir().unwrap();
    let mut c = Client::spawn(&["--data", dir.path().to_str().unwrap(), "--seed-demo", "--virtual-clock", "1761300000"]);
    let rule = json!({"id": "no-claims-team-b", "scope": {"kind": "team", "id": "team-b"}, "effect": "forbid", "actions": ["claim.taken"], "reason": "rotation"});

    // a steward drafts a scoped rule, signs it and submits it: the log accepts it as drafted
    let d = c.ok("draft", json!({"tool": "project.rule_set", "pubkey": steward.pubkey(), "args": {"content": rule, "client_id": "org-rule-1"}}));
    let u = &d["unsigned"];
    let tag = |name: &str| u["tags"].as_array().unwrap().iter().find(|t| t[0] == name).map(|t| t[1].clone());
    assert_eq!(tag("w"), Some(json!("project.rule_set")));
    assert_eq!(tag("c"), Some(json!("org-rule-1")));
    assert_eq!(tag("n"), None, "a project event names no node");
    assert_eq!(serde_json::from_str::<Value>(u["content"].as_str().unwrap()).unwrap(), rule);
    let ev = steward.sign_value(u).unwrap();
    let (e, r) = c.call("submit", json!({"event": ev}));
    assert!(!e && r["seq"].as_u64().is_some(), "{r}");

    // gate.approved and actor.enrolled are signed on their gate's node
    let nx = c.ok("next", json!({}));
    let node = nx["next"][0]["node"].as_str().unwrap().to_string();
    let d = c.ok("draft", json!({"tool": "gate.approved", "pubkey": steward.pubkey(), "args": {"node": node, "content": {"ref": "agent:abc", "reason": "looks right"}}}));
    let n = d["unsigned"]["tags"].as_array().unwrap().iter().find(|t| t[0] == "n").map(|t| t[1].clone());
    assert_eq!(n, Some(json!(node)));

    // refused before signing, each with its named reason; a bad value is never echoed
    let secret = "sk-ant-NOT-A-REAL-KEY-0123456789";
    for (tool, args, reason, why) in [
        ("gate.approved", json!({"content": {"ref": "agent:abc"}}), "missing_argument", "no node"),
        ("project.budget_set", json!({"node": node, "content": {"id": "b"}}), "bad_arguments", "a project event with a node"),
        ("project.rule_set", json!({"content": {"id": "r", "effect": "forbid", "actions": [], "colour": "red"}}), "unknown_field", "a field the type does not define"),
        ("project.profile_set", json!({"content": {"pubkey": steward.pubkey(), "kind": "person", "trust": 7}}), "bad_payload", "a field of the wrong type"),
        ("project.rule_set", json!({"content": {"id": "r", "actions": secret}}), "bad_payload", "a secret-shaped value of the wrong type"),
        ("actor.enrolled", json!({"node": node, "content": "not an object"}), "bad_arguments", "content not an object"),
        ("project.rule_set", json!({"id": "r", "effect": "forbid"}), "bad_arguments", "payload fields outside `content`"),
        ("project.rule_set", json!({}), "missing_argument", "no content"),
    ] {
        let (e, r) = c.call("draft", json!({"tool": tool, "pubkey": steward.pubkey(), "args": args}));
        assert!(e && r["reason"] == reason, "{why}: {r}");
        assert!(!r.to_string().contains(secret), "{why}: the value is never echoed: {r}");
    }
    let (e, r) = c.call("draft", json!({"tool": "project.rule_set", "pubkey": steward.pubkey(), "args": {"content": {"id": "r", "colour": "red"}}}));
    assert!(e && r["fields"] == json!(["colour"]), "the unknown fields are named: {r}");
    c.stop();
}

/// A second repository (`docs/runbook.md` §6.6): `draft` shapes `project.repo_set` and
/// `node.updated`, the repository writes with no typed tool, checked as the log would before
/// anything is signed; the signed body goes to `submit`, where the log decides (roles, the
/// second-repository guard).
#[test]
fn draft_shapes_the_repository_writes() {
    let keys = Keyring::fixture();
    let steward = keys.by_label("steward").unwrap().clone();
    let dir = tempfile::tempdir().unwrap();
    let mut c = Client::spawn(&["--data", dir.path().to_str().unwrap(), "--seed-demo", "--virtual-clock", "1761300000"]);
    let tag = |u: &Value, name: &str| u["tags"].as_array().unwrap().iter().find(|t| t[0] == name).map(|t| t[1].clone());
    let here = json!({"host": "github.com", "owner": "example", "name": "service"});

    // project.repo_set: a project event (no node); the listed repository's branch changes
    let content = json!({"repo": here, "default_branch": "trunk", "state": "active"});
    let d = c.ok("draft", json!({"tool": "project.repo_set", "pubkey": steward.pubkey(), "args": {"content": content, "client_id": "repo-set-1"}}));
    let u = &d["unsigned"];
    assert_eq!((tag(u, "w"), tag(u, "c"), tag(u, "n")), (Some(json!("project.repo_set")), Some(json!("repo-set-1")), None));
    assert_eq!(serde_json::from_str::<Value>(u["content"].as_str().unwrap()).unwrap(), content);
    let (e, r) = c.call("submit", json!({"event": steward.sign_value(u).unwrap()}));
    assert!(!e && r["seq"].as_u64().is_some(), "{r}");
    // a second active repository while the fixture's adapter key has no scope: drafted, then
    // refused by the log (one adapter key per repository), not by `draft`
    let other = json!({"repo": {"host": "github.com", "owner": "example", "name": "other"}, "state": "active"});
    let d = c.ok("draft", json!({"tool": "project.repo_set", "pubkey": steward.pubkey(), "args": {"content": other}}));
    let (e, r) = c.call("submit", json!({"event": steward.sign_value(&d["unsigned"]).unwrap()}));
    assert!(e && r["reason"] == "invalid_value" && r.to_string().contains("adapter_keys_without_repo"), "{r}");

    // node.updated: signed on the node it updates; the steward files an issue to its repository
    let nx = c.ok("next", json!({}));
    let node = nx["next"][0]["node"].as_str().unwrap().to_string();
    let content = json!({"patch": {"repo": here}, "reason": "filed to the project's repository"});
    let d = c.ok("draft", json!({"tool": "node.updated", "pubkey": steward.pubkey(), "args": {"node": node, "content": content}}));
    let u = &d["unsigned"];
    assert_eq!((tag(u, "w"), tag(u, "n")), (Some(json!("node.updated")), Some(json!(node))));
    let (e, r) = c.call("submit", json!({"event": steward.sign_value(u).unwrap()}));
    assert!(!e && r["seq"].as_u64().is_some(), "{r}");

    // refused before signing, each with its named reason; a bad value is never echoed
    let secret = "sk-ant-NOT-A-REAL-KEY-0123456789";
    for (tool, args, reason, why) in [
        ("node.updated", json!({"content": {"patch": {"repo": here}}}), "missing_argument", "no node"),
        ("project.repo_set", json!({"node": node, "content": {"repo": here, "state": "active"}}), "bad_arguments", "a project event with a node"),
        ("project.repo_set", json!({"content": {"repo": here, "state": "active", "colour": "red"}}), "unknown_field", "a field the type does not define"),
        ("project.repo_set", json!({"content": {"repo": {"host": "github.com", "owner": "example", "name": "service", "colour": "red"}, "state": "active"}}), "unknown_field", "a nested field the type does not define"),
        ("project.repo_set", json!({"content": {"repo": here, "state": secret, "default_branch": 7}}), "bad_payload", "a field of the wrong type"),
        ("node.updated", json!({"node": node, "content": {"patch": secret}}), "bad_payload", "a secret-shaped patch of the wrong type"),
        ("node.updated", json!({"node": node, "patch": {"repo": here}}), "bad_arguments", "payload fields outside `content`"),
    ] {
        let (e, r) = c.call("draft", json!({"tool": tool, "pubkey": steward.pubkey(), "args": args}));
        assert!(e && r["reason"] == reason, "{why}: {r}");
        assert!(!r.to_string().contains(secret), "{why}: the value is never echoed: {r}");
    }
    let (e, r) = c.call("draft", json!({"tool": "project.repo_set", "pubkey": steward.pubkey(), "args": {"content": {"repo": {"host": "h", "owner": "o", "name": "n", "colour": "red"}, "state": "active"}}}));
    assert!(e && r["fields"] == json!(["repo.colour"]), "a nested unknown field is named by its path: {r}");
    c.stop();
}

/// No 8-character piece of `secret` appears anywhere in `r` (the rule pinned here: a pasted
/// secret never reaches a client's log, as a value, a key name or an argument).
fn assert_not_echoed(secret: &str, r: &Value, why: &str) {
    let text = r.to_string();
    for w in secret.as_bytes().windows(8) {
        let piece = std::str::from_utf8(w).unwrap();
        assert!(!text.contains(piece), "{why}: `{piece}` echoed: {r}");
    }
}

/// An unknown key name is printed back only if it is lowercase letters and `_`, else withheld
/// with a count; serde's message for a wrongly typed argument is not returned; `pubkey` must be
/// 64-hex x-only; an unknown tool name follows the key rule.
#[test]
fn draft_refusals_never_echo_a_secret_shaped_key_or_value() {
    let keys = Keyring::fixture();
    let steward = keys.by_label("steward").unwrap().clone();
    let dir = tempfile::tempdir().unwrap();
    let mut c = Client::spawn(&["--data", dir.path().to_str().unwrap(), "--seed-demo", "--virtual-clock", "1761300000"]);
    let sk = "sk-ant-NOT-A-REAL-KEY-0123456789abcdef";
    let hex = "7f3a9c2e1b4d6f8a0c2e4b6d8f1a3c5e7b9d0f2a4c6e8b1d3f5a7c9e0b2d4f6a";
    let rule = |extra: (&str, Value)| {
        let mut r = json!({"id": "r", "effect": "forbid", "actions": []});
        r[extra.0] = extra.1;
        r
    };

    // three probes: a secret-shaped key next to `content`, and under `content`
    // (an `sk-…` token and a 64-hex key); each is withheld and counted
    let mut args = serde_json::Map::new();
    args.insert("content".into(), rule(("reason", json!("x"))));
    args.insert(sk.into(), json!(1));
    for (args, reason, list, why) in [
        (Value::Object(args), "bad_arguments", "arguments", "a secret-shaped argument name"),
        (json!({"content": rule((sk, json!(1)))}), "unknown_field", "fields", "a secret-shaped content key"),
        (json!({"content": rule((hex, json!(1)))}), "unknown_field", "fields", "a 64-hex content key"),
    ] {
        let (e, r) = c.call("draft", json!({"tool": "project.rule_set", "pubkey": steward.pubkey(), "args": args}));
        assert!(e && r["reason"] == reason, "{why}: {r}");
        assert_eq!(r[list], json!([]), "{why}: {r}");
        assert_eq!(r["withheld"], json!(1), "{why}: {r}");
        assert_not_echoed(sk, &r, why);
        assert_not_echoed(hex, &r, why);
    }
    // a key-shaped name is still named, beside a withheld one
    let (e, r) = c.call("draft", json!({"tool": "project.rule_set", "pubkey": steward.pubkey(), "args": {"content": rule((hex, json!(1))), "colour": 1}}));
    assert!(e && r["arguments"] == json!(["colour"]) && r["withheld"] == json!(0), "{r}");
    let mut content = rule(("colour", json!("red")));
    content[hex] = json!(1);
    let (e, r) = c.call("draft", json!({"tool": "project.rule_set", "pubkey": steward.pubkey(), "args": {"content": content}}));
    assert!(e && r["fields"] == json!(["colour"]) && r["withheld"] == json!(1), "{r}");
    assert_not_echoed(hex, &r, "named beside withheld");

    // a typed tool's argument of the wrong type: serde would quote the string; not returned
    let nx = c.ok("next", json!({}));
    let node = nx["next"][0]["node"].as_str().unwrap().to_string();
    let (e, r) = c.call("draft", json!({"tool": "claim", "pubkey": steward.pubkey(), "args": {"node": node, "lease_s": sk}}));
    assert!(e && r["reason"] == "bad_arguments", "{r}");
    assert!(r["expected"].as_str().is_some_and(|x| x.contains("u64")), "what the schema expects is kept: {r}");
    assert_not_echoed(sk, &r, "a wrongly typed argument");

    // pubkey: 64 lowercase hex, else refused without echo (before any tool is looked at)
    for (pk, why) in [(sk.to_string(), "an sk- token"), ("nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq".to_string(), "an nsec"), (hex.to_uppercase(), "upper-case hex"), (hex[..62].to_string(), "62 hex")] {
        for tool in ["project.rule_set", "note"] {
            let (e, r) = c.call("draft", json!({"tool": tool, "pubkey": pk, "args": {"content": rule(("reason", json!("x")))}}));
            assert!(e && r["reason"] == "bad_arguments" && r["argument"] == "pubkey", "{why} ({tool}): {r}");
            assert_not_echoed(&pk, &r, why);
        }
    }

    // an unknown tool name follows the key rule
    let (e, r) = c.call("draft", json!({"tool": sk, "pubkey": steward.pubkey(), "args": {}}));
    assert!(e && r["reason"] == "unknown_tool" && r["tool"].is_null(), "{r}");
    assert_not_echoed(sk, &r, "a secret-shaped tool name");
    let (e, r) = c.call("draft", json!({"tool": "frobnicate", "pubkey": steward.pubkey(), "args": {}}));
    assert!(e && r["tool"] == "frobnicate", "{r}");
    c.stop();
}

/// Nested unknown fields are refused at the log: `draft` refuses an unknown nested field before
/// signing, naming its path, and `submit` refuses a signed event carrying one (`unknown_field`),
/// so a client that skips `draft` is refused too.
#[test]
fn a_nested_unknown_field_is_refused_before_and_after_signing() {
    let keys = Keyring::fixture();
    let steward = keys.by_label("steward").unwrap().clone();
    let dir = tempfile::tempdir().unwrap();
    let mut c = Client::spawn(&["--data", dir.path().to_str().unwrap(), "--seed-demo", "--virtual-clock", "1761300000"]);
    let rule = json!({"id": "nested", "scope": {"kind": "team", "id": "team-b", "colour": "red"}, "effect": "forbid", "actions": ["claim.taken"], "reason": "rotation"});
    let (e, r) = c.call("draft", json!({"tool": "project.rule_set", "pubkey": steward.pubkey(), "args": {"content": rule}}));
    assert!(e && r["reason"] == "unknown_field" && r["fields"] == json!(["scope.colour"]) && r["withheld"] == json!(0), "{r}");
    // the same rule drafted clean, then the nested key added to the signed body: the log refuses it
    let clean = json!({"id": "nested", "scope": {"kind": "team", "id": "team-b"}, "effect": "forbid", "actions": ["claim.taken"], "reason": "rotation"});
    let mut d = c.ok("draft", json!({"tool": "project.rule_set", "pubkey": steward.pubkey(), "args": {"content": clean}}));
    let mut content = serde_json::from_str::<Value>(d["unsigned"]["content"].as_str().unwrap()).unwrap();
    content["scope"]["colour"] = json!("red");
    d["unsigned"]["content"] = json!(serde_json::to_string(&content).unwrap());
    let ev = steward.sign_value(&d["unsigned"]).unwrap();
    let (e, r) = c.call("submit", json!({"event": ev}));
    assert!(e && r["reason"] == "unknown_field", "the log refuses an unknown nested field: {r}");
    c.stop();
}

/// `--demo-agent`: the demo for a chat agent that holds no key. The server holds the fixture's
/// throwaway agent key, so `claim_next` claims in one call and `note` and `renew` without an
/// `event` are signed with that key; a write for another `actor` is still refused unsigned. The
/// store is a temporary directory (no `--data`).
#[test]
fn demo_agent_claims_notes_and_renews_without_a_client_key() {
    let keys = Keyring::fixture();
    let (alpha, beta) = (keys.by_label("agent-alpha").unwrap().clone(), keys.by_label("agent-beta").unwrap().clone());
    let mut c = Client::spawn(&["--demo-agent", "--virtual-clock", "1761300000"]);
    let one = c.ok("claim_next", json!({"intent": "fix"}));
    let node = one["claimed"].as_str().expect("claim_next claimed a node").to_string();
    assert_eq!(one["node"]["claim"]["holder"], json!(alpha.pubkey()), "{one}");
    let (e, n) = c.call("note", json!({"node": node, "layer": "working", "text": "looking at it"}));
    assert!(!e && n["seq"].is_number(), "note is signed with the demo agent's key: {n}");
    let (e, r) = c.call("renew", json!({"node": node, "progress": "halfway"}));
    assert!(!e && r["seq"].is_number(), "renew is signed with the demo agent's key: {r}");
    let (e, r) = c.call("note", json!({"actor": beta.pubkey(), "node": node, "layer": "working", "text": "x"}));
    assert!(e && r["reason"] == "unsigned_write", "another actor's write is not signed: {r}");
    c.stop();
}

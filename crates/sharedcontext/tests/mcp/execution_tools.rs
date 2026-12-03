//! The execution reads (`sharedcontext/1.5`): `claim_state` and `run_events` are served only when
//! the store's policy has `execution.vocabulary` on (the switch the four types sit behind). Drives
//! the `ticket-mcp` binary over stdio, once with the default policy and once with the switch on;
//! the answers themselves are checked against the in-memory log in
//! `tests/store/execution_reads.rs`.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};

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
        c.response("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "execution-tools", "version": "0"}}));
        let stdin = c.child.stdin.as_mut().unwrap();
        stdin.write_all(format!("{}\n", json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).as_bytes()).unwrap();
        stdin.flush().unwrap();
        c
    }
    fn response(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin.write_all(format!("{}\n", json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})).as_bytes()).unwrap();
        stdin.flush().unwrap();
        loop {
            let mut line = String::new();
            assert!(self.reader.read_line(&mut line).unwrap() > 0, "server closed stdout");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("id") == Some(&json!(id)) {
                return v;
            }
        }
    }
    fn tool_names(&mut self) -> Vec<String> {
        let r = self.response("tools/list", json!({}));
        r["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
    }
    fn stop(mut self) {
        drop(self.child.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

#[test]
fn the_execution_reads_are_served_only_with_the_vocabulary_on() {
    let dir = tempfile::tempdir().unwrap();
    let data = |n: &str| dir.path().join(n).to_str().unwrap().to_string();

    let mut c = Client::spawn(&["--data", &data("off"), "--seed-demo"]);
    let names = c.tool_names();
    for t in sharedcontext::mcp::EXECUTION_TOOLS {
        assert!(!names.iter().any(|n| n == t), "{t} listed with the vocabulary off");
    }
    c.stop();

    let mut p = sharedcontext::work::policy::Policy::default_policy();
    p.execution.vocabulary = true;
    let file = dir.path().join("policy.json");
    std::fs::write(&file, serde_json::to_string(&p.to_value()).unwrap()).unwrap();
    let mut c = Client::spawn(&["--data", &data("on"), "--policy", file.to_str().unwrap(), "--seed-demo"]);
    let names = c.tool_names();
    for t in sharedcontext::mcp::EXECUTION_TOOLS {
        assert!(names.iter().any(|n| n == t), "{t} not listed with the vocabulary on");
    }
    // an id the log does not hold: a named answer, not an error of the transport
    let r = c.response("tools/call", json!({"name": "claim_state", "arguments": {"claim": "0".repeat(64)}}));
    assert_eq!(r["result"]["isError"], json!(true));
    assert_eq!(r["result"]["structuredContent"]["reason"], "claim_not_found");
    let r = c.response("tools/call", json!({"name": "run_events", "arguments": {"run": "0".repeat(64), "after_seq": 0}}));
    assert_eq!(r["result"]["structuredContent"]["reason"], "run_not_found");
    // a real claim of the demo project: claim_state answers it, run_events finds no run there
    let sub = c.response("tools/call", json!({"name": "subscribe", "arguments": {"after_seq": 0, "limit": 1000}}));
    let claim = sub["result"]["structuredContent"]["events"].as_array().unwrap().iter().find(|e| e["w"] == "claim.taken").map(|e| e["id"].as_str().unwrap().to_string());
    if let Some(claim) = claim {
        let r = c.response("tools/call", json!({"name": "claim_state", "arguments": {"claim": claim}}));
        assert_eq!(r["result"]["isError"].as_bool().unwrap_or(false), false, "{r}");
        assert_eq!(r["result"]["structuredContent"]["claim"], json!(claim));
        let r = c.response("tools/call", json!({"name": "run_events", "arguments": {"run": claim, "after_seq": 0}}));
        let rows = r["result"]["structuredContent"]["events"].as_array().unwrap();
        assert!(rows.iter().all(|e| e["w"].is_string() && e["seq"].is_u64()), "subscribe rows: {r}");
    }
    c.stop();
}

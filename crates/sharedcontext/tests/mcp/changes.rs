//! The change feed over the log (`changes@1`). Drives the `ticket-mcp` binary over stdio on the
//! demo project: `changes` is served only with `--changes`; a page maps each event to `{cursor, at,
//! kind, subject, ref}` exactly as `subscribe` shows it; paging from the start reaches the head;
//! `kinds` filters and the cursor still moves past what it leaves out; a cursor the log never
//! issued, or one past the head, is refused by name.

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
        c.response("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "changes", "version": "0"}}));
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
    /// (is_error, structured content)
    fn call(&mut self, tool: &str, args: Value) -> (bool, Value) {
        let r = self.response("tools/call", json!({"name": tool, "arguments": args}));
        assert!(r.get("error").is_none(), "rpc error {r}");
        (r["result"]["isError"].as_bool().unwrap_or(false), r["result"]["structuredContent"].clone())
    }
    fn ok(&mut self, tool: &str, args: Value) -> Value {
        let (e, v) = self.call(tool, args.clone());
        assert!(!e, "{tool} {args}: {v}");
        v
    }
    fn stop(mut self) {
        drop(self.child.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

/// The page's shape (`ChangesPage` in the contract's `changes.schema`): exactly these keys.
fn assert_page_shape(p: &Value) {
    let mut keys: Vec<&str> = p.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["changes", "head_cursor", "next_cursor", "store"], "{p}");
    assert_eq!(p["store"], "work");
    for c in p["changes"].as_array().unwrap() {
        let mut keys: Vec<&str> = c.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["at", "cursor", "kind", "ref", "subject"], "{c}");
        for k in ["cursor", "kind", "ref", "subject"] {
            assert!(!c[k].as_str().unwrap().is_empty(), "{k} empty in {c}");
        }
        assert!(c["at"].is_u64());
    }
}

fn cursor(v: &Value) -> u64 {
    v.as_str().unwrap().parse().unwrap()
}

#[test]
fn changes_is_off_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("d");
    let mut c = Client::spawn(&["--data", data.to_str().unwrap(), "--seed-demo"]);
    assert!(!c.tool_names().iter().any(|n| n == "changes"), "listed without --changes");
    let r = c.response("tools/call", json!({"name": "changes", "arguments": {}}));
    assert!(r.get("error").is_some() || r["result"]["isError"] == json!(true), "served without --changes: {r}");
    c.stop();
}

#[test]
fn changes_follows_the_log_after_a_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("d");
    let mut c = Client::spawn(&["--data", data.to_str().unwrap(), "--seed-demo", "--changes"]);
    assert!(c.tool_names().iter().any(|n| n == "changes"));

    // one page maps subscribe's events one to one
    let sub = c.ok("subscribe", json!({"after_seq": 0, "limit": 3}));
    let page = c.ok("changes", json!({"limit": 3}));
    assert_page_shape(&page);
    let (evs, chs) = (sub["events"].as_array().unwrap(), page["changes"].as_array().unwrap());
    assert_eq!(chs.len(), 3);
    for (e, ch) in evs.iter().zip(chs) {
        assert_eq!(ch["cursor"], json!(e["seq"].as_u64().unwrap().to_string()));
        assert_eq!(ch["at"], e["received_at"]);
        assert_eq!(ch["kind"], e["w"]);
        assert_eq!(ch["ref"], e["id"]);
        if let Some(n) = e["node"].as_str() {
            assert_eq!(ch["subject"], json!(n));
        }
    }
    assert_eq!(page["next_cursor"], chs[2]["cursor"], "next_cursor is the last change's cursor");
    let head = cursor(&page["head_cursor"]);
    assert_eq!(head, sub["head_seq"].as_u64().unwrap());
    assert!(head > 3, "the demo log has more than one page of 3");

    // paging from the start reaches the head: every seq once, in order, then an empty page
    let (mut after, mut seen) = (None::<String>, Vec::new());
    loop {
        let p = c.ok("changes", json!({"after": after, "limit": 2}));
        assert_page_shape(&p);
        seen.extend(p["changes"].as_array().unwrap().iter().map(|ch| cursor(&ch["cursor"])));
        let next = p["next_cursor"].as_str().unwrap().to_string();
        if next == p["head_cursor"].as_str().unwrap() {
            after = Some(next);
            break;
        }
        after = Some(next);
    }
    assert_eq!(seen, (1..=head).collect::<Vec<_>>());
    let tail = c.ok("changes", json!({"after": after}));
    assert_eq!(tail["changes"], json!([]), "caught up");
    assert_eq!(tail["next_cursor"], tail["head_cursor"]);

    // kinds: only those kinds, and the cursor moves to what was scanned, past the others
    let all = c.ok("changes", json!({"limit": 1000}));
    let created: Vec<&Value> = all["changes"].as_array().unwrap().iter().filter(|ch| ch["kind"] == "node.created").collect();
    assert!(!created.is_empty() && created.len() < head as usize);
    let only = c.ok("changes", json!({"limit": 1000, "kinds": ["node.created"]}));
    assert_eq!(only["changes"].as_array().unwrap().iter().collect::<Vec<_>>(), created);
    assert_eq!(only["next_cursor"], json!(head.to_string()), "the cursor moved past the kinds left out");
    let none = c.ok("changes", json!({"kinds": ["no.such.kind"], "limit": 1000}));
    assert_eq!(none["changes"], json!([]));
    assert_eq!(none["next_cursor"], json!(head.to_string()));

    // refusals by name
    for bad in ["abc", "007", "-1", "1.0", ""] {
        let (e, v) = c.call("changes", json!({"after": bad}));
        assert!(e, "{bad}: {v}");
        assert_eq!(v["refused"], "cursor_invalid", "{bad}: {v}");
    }
    let (e, v) = c.call("changes", json!({"after": (head + 5).to_string()}));
    assert!(e);
    assert_eq!(v["refused"], "cursor_ahead");
    assert_eq!(v["head_cursor"], json!(head.to_string()));
    let (e, v) = c.call("changes", json!({"kinds": vec!["k"; 33]}));
    assert!(e, "33 kinds: {v}");
    c.stop();
}

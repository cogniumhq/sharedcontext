//! Test harness for the service: key files (0600), a config file, a JSON-RPC client for `/mcp`
//! over plain HTTP/1.1 on loopback (raw JSON-RPC instead of rmcp's client, so the tests add no
//! crate to the lock), and the steward's bootstrap through `/mcp`.
#![allow(dead_code)]

use serde_json::{json, Value};
use sharedcontext::signed::{EventBuilder, Signer};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use sharedcontext::work::fixture::{Keyring, PROJECT};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::PolicyDoc;

pub const T0: u64 = 1_761_400_000;
pub const WORKER_SEED_TEXT: &str = "sharedcontext-service test worker";

pub fn write_key(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!("{text}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

pub fn secret_hex(s: &Signer) -> String {
    s.secret().to_secret_hex()
}

pub fn worker_seed_hex() -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(WORKER_SEED_TEXT.as_bytes()))
}

pub fn exec_section() -> Value {
    json!({
        "intents": ["fix", "verify"],
        "scopes": {"fix": ["repo:write"], "verify": ["repo:read"]},
        "budget": {"fix": {"max_cost": 5, "max_tool_calls": 400, "max_wall_seconds": 36000}}
    })
}

/// A tenant directory: keys (system = the fixture's system key), a config file at
/// `<dir>/service.json` listening on an ephemeral loopback port, and with `part` a `worker`
/// section for an in-process part holding the keys `held`.
pub struct Tenant {
    pub dir: tempfile::TempDir,
    pub keys: Keyring,
}

impl Tenant {
    pub fn new(held: &[&str], part: bool, tick_ms: u64) -> Tenant {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keyring::fixture();
        let d = dir.path();
        write_key(&d.join("keys/system.hex"), &secret_hex(&keys.system()));
        let mut cfg = json!({
            "format": "sharedcontext-service/1",
            "tenant": "tenant-a",
            "data_dir": "data",
            "system_key_file": "keys/system.hex",
            "listen": "127.0.0.1:0",
        });
        if part {
            write_key(&d.join("keys/worker.seed"), &worker_seed_hex());
            let lines: Vec<String> = held.iter().map(|pk| secret_hex(keys.by_pubkey(pk).unwrap())).collect();
            write_key(&d.join("keys/held.hex"), &lines.join("\n"));
            cfg["worker"] = json!({
                "enabled": true,
                "key_file": "keys/worker.seed",
                "held_keys_file": "keys/held.hex",
                "queue": {"kind": "fake"},
                "tick_ms": tick_ms,
            });
        }
        std::fs::write(
            d.join("service.json"),
            serde_json::to_string_pretty(&cfg).unwrap(),
        )
        .unwrap();
        Tenant { dir, keys }
    }
    pub fn config_path(&self) -> PathBuf {
        self.dir.path().join("service.json")
    }
    pub fn config(&self) -> sharedcontext::service::config::ServiceConfig {
        sharedcontext::service::config::ServiceConfig::load(&self.config_path()).unwrap()
    }
}

/// One HTTP/1.1 request on a fresh connection; returns (status, body).
pub fn http(addr: SocketAddr, method: &str, path: &str, body: Option<&Value>) -> (u16, String) {
    let (status, _, body) = http_with(addr, method, path, body, &[]);
    (status, body)
}

/// One HTTP/1.1 request with extra headers; returns (status, response head, body).
pub fn http_with(addr: SocketAddr, method: &str, path: &str, body: Option<&Value>, headers: &[(&str, &str)]) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .unwrap();
    let b = body.map(|v| v.to_string()).unwrap_or_default();
    let extra: String = headers.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{b}",
        b.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(rest)
    } else {
        rest.to_string()
    };
    (status, head.to_string(), body)
}

fn dechunk(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some((size, tail)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        out.push_str(&tail[..n.min(tail.len())]);
        rest = tail.get(n + 2..).unwrap_or("");
    }
    out
}

/// A JSON-RPC client for `/mcp` (stateless streamable HTTP, JSON or SSE responses).
pub struct Mcp {
    pub addr: SocketAddr,
    id: u64,
    /// sent as `Authorization: Bearer …`
    pub bearer: Option<String>,
}

impl Mcp {
    pub fn new(addr: SocketAddr) -> Mcp {
        Mcp::connect(addr, None)
    }
    /// A client that presents `bearer` on every request.
    pub fn with_bearer(addr: SocketAddr, bearer: &str) -> Mcp {
        Mcp::connect(addr, Some(bearer.to_string()))
    }
    fn connect(addr: SocketAddr, bearer: Option<String>) -> Mcp {
        let mut m = Mcp { addr, id: 0, bearer };
        m.request("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "service-tests", "version": "0"}}));
        m
    }
    pub fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let auth = self.bearer.as_ref().map(|b| format!("Bearer {b}"));
        let headers: Vec<(&str, &str)> = auth.iter().map(|a| ("Authorization", a.as_str())).collect();
        let (status, _, body) = http_with(
            self.addr,
            "POST",
            "/mcp",
            Some(&json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params})),
            &headers,
        );
        assert_eq!(status, 200, "/mcp {method}: {body}");
        let v: Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => body
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
                .find(|v| v.get("id").is_some())
                .unwrap_or_else(|| panic!("no JSON-RPC response in {body}")),
        };
        assert!(v.get("error").is_none(), "rpc error {v}");
        v["result"].clone()
    }
    /// (is_error, structured content)
    pub fn call(&mut self, tool: &str, args: Value) -> (bool, Value) {
        let r = self.request("tools/call", json!({"name": tool, "arguments": args}));
        (
            r["isError"].as_bool().unwrap_or(false),
            r["structuredContent"].clone(),
        )
    }
    pub fn ok(&mut self, tool: &str, args: Value) -> Value {
        let (e, v) = self.call(tool, args.clone());
        assert!(!e, "{tool} {args}: {v}");
        v
    }
    /// draft → sign → the tool
    pub fn signed(&mut self, tool: &str, s: &Signer, args: Value) -> Value {
        let d = self.ok(
            "draft",
            json!({"tool": tool, "pubkey": s.pubkey(), "args": args}),
        );
        let ev = s.sign_value(&d["unsigned"]).unwrap();
        self.ok(tool, json!({"event": ev}))
    }
    /// A pre-signed event through `submit`.
    pub fn submit(
        &mut self,
        s: &Signer,
        now: u64,
        x: &str,
        node: Option<&str>,
        client_id: &str,
        content: Value,
    ) -> Value {
        let mut b = EventBuilder::new(&s.pubkey(), now, x, PROJECT, client_id).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        let ev = b.sign(&s.secret());
        self.ok("submit", json!({"event": ev}))
    }
}

/// The steward bootstraps the tenant through `/mcp`: `project.created`, then a
/// `project.policy_set` with the policy's registry and `params.exec`.
pub fn bootstrap(mcp: &mut Mcp, keys: &Keyring, now: u64) {
    let steward = keys.by_label("steward").unwrap();
    mcp.submit(
        steward,
        now,
        "project.created",
        None,
        "boot-project",
        json!({"name": "tenant-a"}),
    );
    let policy = Policy::default_policy();
    let doc = PolicyDoc {
        actors: policy.actors.clone(),
        params: Some(json!({"exec": exec_section()})),
    };
    mcp.submit(
        steward,
        now,
        "project.policy_set",
        None,
        "boot-policy",
        json!({"policy_ref": doc.policy_ref(), "actors": doc.actors, "params": doc.params}),
    );
}

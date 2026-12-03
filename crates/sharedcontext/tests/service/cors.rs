//! The CORS allow-list on `/mcp`. Only configured loopback origins get CORS headers and
//! a preflight answer; any other `Origin` is refused without them; a request with no `Origin`
//! (command-line clients, agents) is served as before; the `Host` rule stays loopback only.

mod common;

use common::*;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use sharedcontext::service::{Clock, Injected, Running, Service};

const ALLOWED: &str = "http://localhost:5173";

/// One raw HTTP/1.1 request: (status, lower-cased headers, body).
fn raw(addr: SocketAddr, method: &str, host: &str, origin: Option<&str>, extra: &[(&str, &str)], body: Option<&Value>) -> (u16, Vec<(String, String)>, String) {
    raw_path(addr, method, "/mcp", host, origin, extra, body)
}

fn raw_path(addr: SocketAddr, method: &str, path: &str, host: &str, origin: Option<&str>, extra: &[(&str, &str)], body: Option<&Value>) -> (u16, Vec<(String, String)>, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(30))).unwrap();
    let b = body.map(|v| v.to_string()).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n", b.len());
    if let Some(o) = origin {
        req.push_str(&format!("Origin: {o}\r\n"));
    }
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&b);
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).unwrap_or(0);
    let headers = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    (status, headers, rest.to_string())
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

fn cors_headers(h: &[(String, String)]) -> Vec<&str> {
    h.iter().filter(|(k, _)| k.starts_with("access-control-")).map(|(k, _)| k.as_str()).collect()
}

fn init() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "cors-test", "version": "0"}}})
}

async fn start(origins: Value) -> (Tenant, Running) {
    let t = Tenant::new(&[], false, 3_600_000);
    let p = t.config_path();
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    v["cors"] = json!({"allowed_origins": origins});
    std::fs::write(&p, v.to_string()).unwrap();
    let r = Service::start(t.config(), Injected::new(Clock::manual(T0 * 1000))).await.unwrap();
    (t, r)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_listed_loopback_origins_get_cors() {
    let (_t, r) = start(json!([ALLOWED, "http://127.0.0.1:8080"])).await;
    let addr = r.addr();
    let host = addr.to_string();
    tokio::task::spawn_blocking(move || {
        // an allowed origin: served, with its headers
        let (st, h, body) = raw(addr, "POST", &host, Some(ALLOWED), &[], Some(&init()));
        assert_eq!(st, 200, "{body}");
        assert_eq!(header(&h, "access-control-allow-origin"), Some(ALLOWED));
        assert!(header(&h, "vary").unwrap_or("").contains("Origin"));
        assert!(body.contains("serverInfo"), "{body}");
        // the second listed origin
        let (st, h, _) = raw(addr, "POST", &host, Some("http://127.0.0.1:8080"), &[], Some(&init()));
        assert_eq!((st, header(&h, "access-control-allow-origin")), (200, Some("http://127.0.0.1:8080")));

        // a disallowed origin: refused, and nothing a browser could read
        for o in ["http://localhost:9999", "https://app.example.test", "null", "http://127.0.0.1:8080.example.test"] {
            let (st, h, body) = raw(addr, "POST", &host, Some(o), &[], Some(&init()));
            assert_eq!(st, 403, "{o}: {body}");
            assert!(cors_headers(&h).is_empty(), "{o}: {h:?}");
            assert!(header(&h, "vary").unwrap_or("").contains("Origin"), "{o}: the refusal varies by Origin: {h:?}");
            assert!(!body.contains("serverInfo"), "{o}");
        }

        // a preflight for an allowed origin
        let pre = [("Access-Control-Request-Method", "POST"), ("Access-Control-Request-Headers", "content-type, mcp-protocol-version")];
        let (st, h, _) = raw(addr, "OPTIONS", &host, Some(ALLOWED), &pre, None);
        assert_eq!(st, 204);
        assert_eq!(header(&h, "access-control-allow-origin"), Some(ALLOWED));
        assert_eq!(header(&h, "access-control-allow-methods"), Some("POST"));
        let allow = header(&h, "access-control-allow-headers").unwrap();
        for need in ["content-type", "mcp-protocol-version", "mcp-session-id", "accept"] {
            assert!(allow.contains(need), "{allow}");
        }
        assert!(header(&h, "access-control-allow-credentials").is_none(), "no credentials");
        // ... and not for any other origin, nor without one, nor on a non-loopback Host
        for o in ["http://localhost:9999", "null"] {
            let (st, h, _) = raw(addr, "OPTIONS", &host, Some(o), &pre, None);
            assert_eq!(st, 403, "{o}");
            assert!(cors_headers(&h).is_empty(), "{o}: {h:?}");
        }
        let (st, h, _) = raw(addr, "OPTIONS", &host, None, &pre, None);
        assert!(st >= 400 && cors_headers(&h).is_empty(), "{st} {h:?}");
        let (st, h, _) = raw(addr, "OPTIONS", "attacker.example.test", Some(ALLOWED), &pre, None);
        assert!(st == 403 && cors_headers(&h).is_empty(), "the Host rule applies to the preflight: {st} {h:?}");
        // the Host rule stays for POST too, even with an allowed origin
        let (st, _, _) = raw(addr, "POST", "attacker.example.test", Some(ALLOWED), &[], Some(&init()));
        assert!(st >= 400, "{st}");

        // no Origin (command-line clients, agents): unchanged, and no CORS headers
        let (st, h, body) = raw(addr, "POST", &host, None, &[], Some(&init()));
        assert_eq!(st, 200, "{body}");
        assert!(cors_headers(&h).is_empty(), "{h:?}");
        assert!(header(&h, "vary").unwrap_or("").contains("Origin"), "no Origin varies too: {h:?}");
    })
    .await
    .unwrap();
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_no_origins_configured_every_browser_origin_is_refused() {
    let (_t, r) = start(json!([])).await;
    let addr = r.addr();
    let host = addr.to_string();
    tokio::task::spawn_blocking(move || {
        let (st, h, _) = raw(addr, "POST", &host, Some(ALLOWED), &[], Some(&init()));
        assert!(st == 403 && cors_headers(&h).is_empty(), "{st} {h:?}");
        let (st, h, _) = raw(addr, "OPTIONS", &host, Some(ALLOWED), &[("Access-Control-Request-Method", "POST")], None);
        assert!(st == 403 && cors_headers(&h).is_empty(), "{st} {h:?}");
        let (st, _, body) = raw(addr, "POST", &host, None, &[], Some(&init()));
        assert_eq!(st, 200, "{body}");
    })
    .await
    .unwrap();
    r.shutdown().await;
}

#[test]
fn null_and_non_loopback_origins_are_refused_at_load() {
    use sharedcontext::service::config::{ConfigError, ServiceConfig};
    for (origins, want) in [(json!(["null"]), "null"), (json!(["*"]), "wildcard"), (json!(["http://192.168.0.7:5173"]), "loopback"), (json!(["https://app.example.test"]), "loopback")] {
        let t = Tenant::new(&[], false, 3_600_000);
        let p = t.config_path();
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        v["cors"] = json!({"allowed_origins": origins});
        std::fs::write(&p, v.to_string()).unwrap();
        let e = ServiceConfig::load(&p).unwrap_err();
        let ok = match want {
            "null" => e == ConfigError::CorsNullOrigin,
            "wildcard" => e == ConfigError::CorsWildcard,
            _ => matches!(e, ConfigError::CorsNotLoopback(_)),
        };
        assert!(ok, "{origins}: {e}");
    }
}


/// A DNS-rebound page is same-origin with its own name, so its GETs carry no `Origin`; the
/// `Host` check on every route is what refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_route_refuses_a_foreign_host() {
    let (_t, r) = start(json!([ALLOWED])).await;
    let addr = r.addr();
    let host = addr.to_string();
    let port = addr.port();
    tokio::task::spawn_blocking(move || {
        for path in ["/readyz", "/healthz", "/mcp", "/nope"] {
            for bad in ["evil.test".to_string(), format!("evil.test:{port}"), format!("localhost.evil.test:{port}"), format!("127.0.0.1.evil.test:{port}")] {
                let (st, h, body) = raw_path(addr, "GET", path, &bad, None, &[], None);
                assert_eq!(st, 403, "{path} Host {bad}: {body}");
                assert!(!body.contains("head_seq") && !body.contains("components") && cors_headers(&h).is_empty(), "{path} Host {bad}: {body}");
            }
        }
        // a request without a Host header is refused too
        let (st, _, _) = raw_path(addr, "GET", "/readyz", "", None, &[], None);
        assert!(st == 403 || st == 400, "{st}");
        // loopback Hosts are served
        for good in [host.clone(), format!("localhost:{port}"), format!("[::1]:{port}")] {
            let (st, _, body) = raw_path(addr, "GET", "/readyz", &good, None, &[], None);
            assert_eq!(st, 200, "Host {good}: {body}");
            assert!(body.contains("head_seq"));
            assert_eq!(raw_path(addr, "GET", "/healthz", &good, None, &[], None).0, 200);
        }
    })
    .await
    .unwrap();
    r.shutdown().await;
}

//! The binary from a config file answers `/readyz` 200; after a SIGKILL in the middle of an append
//! burst a restart answers 200, every acked append is present (acks only after `SyncAll`), the
//! store's derived state equals a fresh fold, and a re-sent event is answered with its original
//! seq.

mod common;

use common::*;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sharedcontext::work::fixture::PROJECT;
use sharedcontext::store::{FjallStore, StoreConfig};

fn spawn(config: &std::path::Path) -> (Child, SocketAddr) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sharedcontext-service")).args(["--config", config.to_str().unwrap()]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("spawn");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let addr: SocketAddr = line.trim().strip_prefix("listening ").unwrap_or_else(|| panic!("unexpected stdout {line:?}")).parse().unwrap();
    (child, addr)
}

fn wait_ready(addr: SocketAddr) {
    let t0 = Instant::now();
    loop {
        if std::net::TcpStream::connect(addr).is_ok() && http(addr, "GET", "/readyz", None).0 == 200 {
            return;
        }
        assert!(t0.elapsed() < Duration::from_secs(60), "never ready");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn sigkill_restart_keeps_acked_events() {
    let t = Tenant::new(&[], false, 0);
    let (mut child, addr) = spawn(&t.config_path());
    wait_ready(addr);
    let now = sharedcontext::signed::wall_clock();
    let keys = sharedcontext::work::fixture::Keyring::fixture();
    let steward = keys.by_label("steward").unwrap().clone();
    let mut m = Mcp::new(addr);
    bootstrap(&mut m, &keys, now);
    let node = "tk_01JBSMOKE0000000000000001";
    m.submit(&steward, now, "node.created", Some(node), "smoke-node", json!({"kind": "issue", "title": "burst target"}));

    // an append burst from two writers; SIGKILL while it runs
    let acked: Arc<Mutex<Vec<(u64, String, Value)>>> = Arc::new(Mutex::new(vec![]));
    let stop = Arc::new(AtomicBool::new(false));
    let mut writers = vec![];
    for w in 0..2 {
        let (acked, stop, steward) = (acked.clone(), stop.clone(), steward.clone());
        writers.push(std::thread::spawn(move || {
            let mut i = 0u64;
            while !stop.load(Ordering::SeqCst) {
                i += 1;
                let ev = sharedcontext::signed::EventBuilder::new(&steward.pubkey(), now, "note.added", PROJECT, &format!("burst-{w}-{i}")).node(node).content(json!({"layer": "working", "text": format!("note {w}/{i}")})).sign(&steward.secret());
                let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "submit", "arguments": {"event": ev}}});
                // a connection the kill cuts is not an ack
                let r = std::panic::catch_unwind(|| http(addr, "POST", "/mcp", Some(&body)));
                let Ok((200, text)) = r else { break };
                let Ok(v) = serde_json::from_str::<Value>(&text) else { break };
                let sc = &v["result"]["structuredContent"];
                if let Some(seq) = sc["seq"].as_u64() {
                    acked.lock().unwrap().push((seq, sc["id"].as_str().unwrap().to_string(), serde_json::to_value(&ev).unwrap()));
                }
            }
        }));
    }
    let t0 = Instant::now();
    while acked.lock().unwrap().len() < 40 && t0.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(5));
    }
    child.kill().unwrap(); // SIGKILL
    child.wait().unwrap();
    stop.store(true, Ordering::SeqCst);
    for w in writers {
        let _ = w.join();
    }
    let acked = acked.lock().unwrap().clone();
    assert!(acked.len() >= 40, "the burst was running ({} acks)", acked.len());

    // restart: ready again, every acked event present, a resend keeps its seq
    let (mut child, addr) = spawn(&t.config_path());
    wait_ready(addr);
    let mut m = Mcp::new(addr);
    let mut seen = std::collections::BTreeMap::new();
    let mut after = 0u64;
    loop {
        let p = m.ok("subscribe", json!({"after_seq": after, "limit": 1000}));
        for e in p["events"].as_array().unwrap() {
            seen.insert(e["seq"].as_u64().unwrap(), e["id"].as_str().unwrap().to_string());
        }
        let next = p["next_after_seq"].as_u64().unwrap();
        if next >= p["head_seq"].as_u64().unwrap() || next == after {
            break;
        }
        after = next;
    }
    for (seq, id, _) in &acked {
        assert_eq!(seen.get(seq), Some(id), "acked seq {seq} lost after SIGKILL");
    }
    let (seq, _, ev) = &acked[0];
    let again = m.ok("submit", json!({"event": ev}));
    assert_eq!((again["seq"].as_u64(), again["duplicate"].as_bool()), (Some(*seq), Some(true)));
    // graceful stop (SIGTERM), then the store's derived state against a fresh fold
    let st = Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    assert!(st.success());
    let code = child.wait().unwrap();
    assert!(code.success(), "graceful exit on SIGTERM: {code}");
    let mut cfg = StoreConfig::new(t.dir.path().join("data/store"), sharedcontext::work::policy::Policy::default_policy());
    cfg.system_signer = Some(keys.system());
    let store = FjallStore::open(cfg).unwrap();
    assert!(store.check_node_state().unwrap().is_empty());
    assert!(store.head() >= acked.iter().map(|a| a.0).max().unwrap());
    store.close();
}

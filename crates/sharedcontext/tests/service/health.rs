//! `/healthz` is 200 throughout; `/readyz` is 503 while the store opens (the listener starts first;
//! the test holds the open with the injected hook) and 200 once the start order finished. An
//! in-process part's ticks are tested with a stub part in `part.rs`.

mod common;

use common::*;
use serde_json::Value;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use sharedcontext::service::{Clock, Injected, Service};

fn get(addr: std::net::SocketAddr, path: &str) -> (u16, Value) {
    let (s, b) = http(addr, "GET", path, None);
    (s, serde_json::from_str(&b).unwrap_or(Value::Null))
}

/// A gate the store open waits on until the test opens it.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    cv: Condvar,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readyz_is_503_while_the_store_opens_and_200_after() {
    let t = Tenant::new(&[], false, 0);
    // the listener's port is ephemeral: pin one so the test can reach it while `start` runs
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut cfg = t.config();
    cfg.listen = format!("127.0.0.1:{port}");
    let addr: std::net::SocketAddr = cfg.listen.parse().unwrap();
    let clock = Clock::manual(T0 * 1000);
    let gate = Arc::new(Gate::default());
    let mut inj = Injected::new(clock.clone());
    let g = gate.clone();
    inj.before_open = Some(Arc::new(move || {
        let mut o = g.open.lock().unwrap();
        while !*o {
            o = g.cv.wait(o).unwrap();
        }
    }));
    let starting = tokio::spawn(Service::start(cfg, inj));
    // the listener answers while the open is held
    let (h, r) = tokio::task::spawn_blocking(move || {
        let mut tries = 0;
        loop {
            if let Ok(s) = std::net::TcpStream::connect(addr) {
                drop(s);
                break;
            }
            tries += 1;
            assert!(tries < 500, "listener never came up");
            std::thread::sleep(Duration::from_millis(10));
        }
        (get(addr, "/healthz"), get(addr, "/readyz"))
    })
    .await
    .unwrap();
    assert_eq!(h, (200, serde_json::json!({"status": "up"})));
    assert_eq!(r.0, 503);
    assert_eq!(r.1["components"]["store"], "opening");
    let (mcp, _) = tokio::task::spawn_blocking(move || http(addr, "POST", "/mcp", Some(&serde_json::json!({})))).await.unwrap();
    assert_eq!(mcp, 503, "/mcp is not served before the start order finished");
    // let the open finish
    *gate.open.lock().unwrap() = true;
    gate.cv.notify_all();
    let running = starting.await.unwrap().unwrap();
    let (h, r) = tokio::task::spawn_blocking(move || (get(addr, "/healthz"), get(addr, "/readyz"))).await.unwrap();
    assert_eq!(h.0, 200);
    assert_eq!(r.0, 200, "{}", r.1);
    assert_eq!(r.1["ready"], true);
    assert_eq!(r.1["components"]["store"], "ok");
    assert_eq!(r.1["components"]["sweeper"], "ok");
    // the sweeper's last pass is older than 2 × sweep_s: not ready
    clock.set_ms((T0 + 121) * 1000);
    let r = tokio::task::spawn_blocking(move || get(addr, "/readyz")).await.unwrap();
    assert_eq!(r.0, 503, "{}", r.1);
    running.shutdown().await;
}

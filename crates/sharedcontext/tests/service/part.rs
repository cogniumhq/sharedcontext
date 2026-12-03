//! The part plug point ([`sharedcontext::service::part`]) through `Service::start`, with a stub
//! part: the role checks of the keys it holds, a refusal at open or start releasing the listener
//! and the store, `/readyz` and `/metrics` under its section's name, and shutdown waiting for a
//! tick in flight before the part's `stop`.

mod common;

use common::*;
use serde_json::{json, Value};
use sharedcontext::service::config::{ConfigError, ServiceConfig};
use sharedcontext::service::health::Health;
use sharedcontext::service::part::{HeldKey, Part, PartContext, Started};
use sharedcontext::service::{Clock, Composition, Injected, Running, Service, StartError};
use sharedcontext::work::fixture::{AGENT_A, PERSON, STRANGER, SYSTEM};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const SECTION: &str = "stub";

/// A tick the test holds: a tick after the first blocks while `held`, and says it entered.
#[derive(Default)]
struct Hold {
    s: Mutex<(bool, bool)>, // (held, entered)
    cv: Condvar,
}

/// The stub part: holds `held`, fails its start when `refuse_start`, and ticks (failing while
/// `fail`), recording `tick` and `stop` in order.
struct Stub {
    held: Vec<HeldKey>,
    refuse_open: bool,
    refuse_start: bool,
    tick_ms: u64,
    fail: Arc<AtomicBool>,
    ticks: Arc<AtomicUsize>,
    hold: Arc<Hold>,
    events: Arc<Mutex<Vec<&'static str>>>,
}

impl Stub {
    fn new(held: Vec<HeldKey>, tick_ms: u64) -> Stub {
        Stub {
            held,
            refuse_open: false,
            refuse_start: false,
            tick_ms,
            fail: Arc::new(AtomicBool::new(false)),
            ticks: Arc::new(AtomicUsize::new(0)),
            hold: Arc::new(Hold::default()),
            events: Arc::new(Mutex::new(vec![])),
        }
    }
}

fn enabled(section: &Value) -> bool {
    section["enabled"].as_bool().unwrap_or(false)
}

impl Part for Stub {
    fn section(&self) -> &'static str {
        SECTION
    }
    fn check(&self, _cfg: &ServiceConfig, section: &Value) -> Result<(), ConfigError> {
        match section.get("enabled") {
            Some(Value::Bool(_)) => Ok(()),
            _ => Err(ConfigError::Invalid("stub.enabled".into())),
        }
    }
    fn open(&self, _cfg: &ServiceConfig, section: &Value) -> Result<Vec<HeldKey>, StartError> {
        if self.refuse_open {
            return Err(StartError::Composed { name: "StubOpen".into(), message: "stub: open refused".into() });
        }
        Ok(if enabled(section) { self.held.clone() } else { vec![] })
    }
    fn start(&self, ctx: PartContext<'_>) -> Result<Option<Started>, StartError> {
        if !enabled(ctx.section) {
            return Ok(None);
        }
        if self.refuse_start {
            return Err(StartError::Composed { name: "Stub".into(), message: "stub: start refused".into() });
        }
        let health: Arc<Health> = ctx.health.clone();
        health.part_enabled(SECTION, self.tick_ms);
        let (fail, ticks, hold, events) = (self.fail.clone(), self.ticks.clone(), self.hold.clone(), self.events.clone());
        let stop_events = self.events.clone();
        Ok(Some(Started::new(
            Duration::from_millis(self.tick_ms),
            Arc::new(move || {
                let n = ticks.fetch_add(1, Ordering::SeqCst);
                if n > 0 {
                    let mut s = hold.s.lock().unwrap();
                    if s.0 {
                        s.1 = true;
                        hold.cv.notify_all();
                        while s.0 {
                            s = hold.cv.wait(s).unwrap();
                        }
                    }
                }
                if fail.load(Ordering::SeqCst) {
                    health.part_failed("stub: failed".into());
                } else {
                    health.part_ok();
                }
                events.lock().unwrap().push("tick");
            }),
            Box::new(move || stop_events.lock().unwrap().push("stop")),
        )))
    }
}

/// A tenant with a `stub` section (enabled), listening on `listen`.
fn tenant(listen: Option<String>) -> Tenant {
    let t = Tenant::new(&[], false, 0);
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    v[SECTION] = json!({"enabled": true});
    if let Some(l) = listen {
        v["listen"] = l.into();
    }
    std::fs::write(t.config_path(), v.to_string()).unwrap();
    t
}

async fn start(t: &Tenant, stub: Stub, clock: Clock) -> Result<Running, StartError> {
    let c = Composition::new().with_part(Arc::new(stub));
    let cfg = ServiceConfig::load_with(&t.config_path(), &c).unwrap();
    Service::start(cfg, Injected::composed(clock, c)).await
}

fn get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
    http(addr, "GET", path, None)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_keys_a_part_holds_are_checked_for_their_role() {
    let t = tenant(None);
    let clock = || Clock::manual(T0 * 1000);
    let agent = |pk: &str| HeldKey::new(pk, "stub key", "stub key", "agent");
    // a key the registry gives another role
    let r = start(&t, Stub::new(vec![agent(PERSON)], 3_600_000), clock()).await;
    assert!(matches!(&r, Err(StartError::KeyRole(m)) if m.contains("stub key") && m.contains("\"agent\"")), "{:?}", r.err());
    // checked even when only checked if registered: the registry knows it
    let r = start(&t, Stub::new(vec![agent(PERSON).only_if_registered()], 3_600_000), clock()).await;
    assert!(matches!(&r, Err(StartError::KeyRole(_))), "{:?}", r.err());
    // the system key is never a part's key
    let r = start(&t, Stub::new(vec![agent(SYSTEM)], 3_600_000), clock()).await;
    assert!(matches!(&r, Err(StartError::KeyRole(m)) if m.contains("a stub key is the system key")), "{:?}", r.err());
    // a key no registry knows: refused, unless it is checked only if registered
    let r = start(&t, Stub::new(vec![agent(STRANGER)], 3_600_000), clock()).await;
    assert!(matches!(&r, Err(StartError::KeyRole(_))), "{:?}", r.err());
    start(&t, Stub::new(vec![agent(STRANGER).only_if_registered()], 3_600_000), clock()).await.unwrap().shutdown().await;
    // an agent key with the agent role starts (on the same directory: every refusal released the
    // store)
    start(&t, Stub::new(vec![agent(AGENT_A)], 3_600_000), clock()).await.unwrap().shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_open_or_start_releases_the_listener_and_the_store() {
    let port = free_port();
    let t = tenant(Some(format!("127.0.0.1:{port}")));
    let clock = || Clock::manual(T0 * 1000);
    let mut s = Stub::new(vec![], 3_600_000);
    s.refuse_open = true;
    let r = start(&t, s, clock()).await;
    assert!(matches!(&r, Err(e) if e.name() == "StubOpen"), "{:?}", r.err());
    std::net::TcpListener::bind(("127.0.0.1", port)).expect("the listener was released");
    let mut s = Stub::new(vec![], 3_600_000);
    s.refuse_start = true;
    let events = s.events.clone();
    let r = start(&t, s, clock()).await;
    assert!(matches!(&r, Err(e) if e.name() == "Stub"), "{:?}", r.err());
    assert!(events.lock().unwrap().is_empty(), "no tick and no stop for a part that did not start");
    std::net::TcpListener::bind(("127.0.0.1", port)).expect("the listener was released");
    // the store was closed: a start on the same directory opens it
    start(&t, Stub::new(vec![], 3_600_000), clock()).await.unwrap().shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readyz_and_metrics_report_the_part_under_its_section() {
    let t = tenant(None);
    let clock = Clock::manual(T0 * 1000);
    let tick_ms = 50;
    let s = Stub::new(vec![], tick_ms);
    s.fail.store(true, Ordering::SeqCst);
    let (fail, ticks) = (s.fail.clone(), s.ticks.clone());
    let running = start(&t, s, clock.clone()).await.unwrap();
    let addr = running.addr();
    assert!(ticks.load(Ordering::SeqCst) >= 1, "the start runs the first tick");
    // the recovery tick failed: no good tick yet, not ready
    let (st, body) = tokio::task::spawn_blocking(move || get(addr, "/readyz")).await.unwrap();
    assert_eq!(st, 503, "{body}");
    let r: Value = serde_json::from_str(&body).unwrap();
    assert!(r["components"][SECTION].as_str().is_some_and(|m| m.contains("stub: failed")), "{body}");
    let (st, text) = tokio::task::spawn_blocking(move || get(addr, "/metrics")).await.unwrap();
    assert_eq!(st, 200);
    assert!(text.lines().any(|l| l.starts_with("sharedcontext_stub_tick_failures_total{") && !l.ends_with(" 0")), "{text}");
    assert!(!text.contains("sharedcontext_stub_last_tick_age_seconds"), "no age before a good tick: {text}");
    // ticks succeed: ready, and the age series is rendered
    fail.store(false, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, _) = tokio::task::spawn_blocking(move || get(addr, "/readyz")).await.unwrap();
        if st == 200 {
            break;
        }
        assert!(Instant::now() < deadline, "the part never became ready");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (_, text) = tokio::task::spawn_blocking(move || get(addr, "/metrics")).await.unwrap();
    assert!(text.lines().any(|l| l.starts_with("sharedcontext_stub_last_tick_age_seconds{")), "{text}");
    // ticks fail again and the last good tick is older than three periods: not ready
    fail.store(true, Ordering::SeqCst);
    let n = ticks.load(Ordering::SeqCst);
    while ticks.load(Ordering::SeqCst) < n + 2 {
        assert!(Instant::now() < deadline, "the part stopped ticking");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    clock.set_ms(T0 * 1000 + 3 * tick_ms + 1);
    let (st, body) = tokio::task::spawn_blocking(move || get(addr, "/readyz")).await.unwrap();
    assert_eq!(st, 503, "{body}");
    let r: Value = serde_json::from_str(&body).unwrap();
    assert!(r["components"][SECTION].as_str().is_some_and(|m| m.contains("no good tick")), "{body}");
    running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_waits_for_a_tick_in_flight_before_stop() {
    let t = tenant(None);
    let s = Stub::new(vec![], 20);
    let (hold, events) = (s.hold.clone(), s.events.clone());
    hold.s.lock().unwrap().0 = true;
    let running = start(&t, s, Clock::manual(T0 * 1000)).await.unwrap();
    // a timer tick enters and is held on the blocking pool
    let h = hold.clone();
    tokio::task::spawn_blocking(move || {
        let mut s = h.s.lock().unwrap();
        while !s.1 {
            let (g, to) = h.cv.wait_timeout(s, Duration::from_secs(10)).unwrap();
            s = g;
            assert!(!to.timed_out() || s.1, "no tick entered");
        }
    })
    .await
    .unwrap();
    let shutting = tokio::spawn(running.shutdown());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!shutting.is_finished(), "shutdown did not wait for the tick in flight");
    assert!(!events.lock().unwrap().contains(&"stop"), "stop ran while a tick was in flight");
    {
        let mut s = hold.s.lock().unwrap();
        s.0 = false;
        hold.cv.notify_all();
    }
    shutting.await.unwrap();
    let ev = events.lock().unwrap().clone();
    assert_eq!(ev.last(), Some(&"stop"), "{ev:?}");
    assert_eq!(ev.iter().filter(|e| **e == "stop").count(), 1, "{ev:?}");
    assert_eq!(ev[ev.len() - 2], "tick", "the held tick ended before stop: {ev:?}");
}

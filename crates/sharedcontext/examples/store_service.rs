//! A minimal single-process tenant ticket service loop:
//!
//!   open store → start sweeper timer → start shipper timer → serve append/read/events over a
//!   local channel.
//!
//! The service (`sharedcontext::service`) puts the MCP tools on that channel; this example drives
//! the channel with a small scripted client so the loop can be run end to end:
//!
//! ```text
//! cargo run -p sharedcontext --example store_service -- ./data/tenant-a ./data/tenant-a.key ./data/r2-stub
//! ```
//!
//! The service key is loaded from a path (64-hex BIP-340 secret; generated if missing) and is
//! the only key the service holds: it signs `claim.expired` and core's reactions, nothing else.
//! Clients sign their own events (here: the fixture actors, signed with the fixture seeds, under
//! strict verification).

use object_store::local::LocalFileSystem;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use sharedcontext::work::envelope::UnsignedEvent;
use sharedcontext::work::policy::Policy;
use sharedcontext::work::Event;
use tokio::sync::{mpsc, oneshot};
use sharedcontext::store::record::now_ms;
use sharedcontext::store::store::Signer;
use sharedcontext::store::testkit::Gen;
use sharedcontext::store::{Appended, EventFilter, EventPage, FjallStore, NodeView, PortError, Shipper, StoreConfig, SharedContext};

/// The request shape the MCP server will send later. Replies are `Result`s from the port.
pub enum Request {
    Append { signed_event_json: String, reply: oneshot::Sender<Result<Appended, PortError>> },
    Read { node_id: String, reply: oneshot::Sender<Result<Option<NodeView>, PortError>> },
    Events { after_seq: u64, filter: EventFilter, reply: oneshot::Sender<Result<EventPage, PortError>> },
}

/// Load (or create) the service key. The file holds the 64-hex secret key, mode 0600.
fn load_service_key(path: &Path) -> Signer {
    if let Ok(s) = std::fs::read_to_string(path) {
        return Signer::from_hex(s.trim()).expect("service key file holds a 64-hex secret key");
    }
    let signer = Signer::new(nostr_secret());
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).expect("key dir");
    }
    std::fs::write(path, format!("{}\n", signer.secret().to_secret_hex())).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    eprintln!("generated service key at {}", path.display());
    signer
}

fn nostr_secret() -> sharedcontext::signed::SecretKey {
    sharedcontext::signed::key_from_seed(&format!("service-{}-{}", now_ms(), std::process::id()))
}

/// The policy with this service's key registered as the `system` actor (replacing the fixture one).
fn policy_with_system(signer: &Signer) -> Policy {
    let mut p = sharedcontext::store::testkit::policy();
    let sys = p.actors.iter().find(|(_, a)| a.role == "system").map(|(k, a)| (k.clone(), a.clone())).expect("policy has a system actor");
    p.actors.remove(&sys.0);
    p.actors.insert(signer.pubkey().clone(), sys.1);
    p
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let mut args = std::env::args().skip(1);
    let data: PathBuf = args.next().unwrap_or_else(|| "data/service-example".into()).into();
    let key_path: PathBuf = args.next().unwrap_or_else(|| "data/service-example.key".into()).into();
    let bucket: PathBuf = args.next().unwrap_or_else(|| "data/service-example-r2".into()).into();
    let sweep_every = Duration::from_secs(2);
    let ship_every = Duration::from_secs(3);

    // 1. open store (replays the log into core, rebuilds node_state if needed)
    let keys = load_service_key(&key_path);
    let (store, report) = FjallStore::open_with_report(StoreConfig::new(&data, policy_with_system(&keys)).system_signer(keys.clone())).expect("open store");
    let store = Arc::new(store);
    eprintln!("store open: head {} ({} nodes, replayed {} events in {:.0?}, node_state rebuilt: {})", report.head, report.nodes, report.replayed, report.open_time, report.node_state_rebuilt);

    // 2. sweeper timer: signs claim.expired with the service key
    let signer_keys = keys.clone();
    let signer = move |ev: &mut Event| {
        let signed = signer_keys.sign(UnsignedEvent { pubkey: ev.pubkey.clone(), created_at: ev.created_at, kind: ev.kind, tags: ev.tags.clone(), content: ev.content.clone() });
        ev.id = signed.id;
        ev.sig = signed.sig;
    };
    let sweeper = {
        let store = store.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(sweep_every);
            loop {
                tick.tick().await;
                let st = store.clone();
                let signer = signer.clone();
                match tokio::task::spawn_blocking(move || st.sweep(now_ms(), &signer)).await.expect("sweeper task") {
                    Ok(expired) if !expired.is_empty() => eprintln!("sweeper: {} claim.expired appended (seqs {:?})", expired.len(), expired.iter().map(|a| a.seq).collect::<Vec<_>>()),
                    Ok(_) => {}
                    Err(e) => eprintln!("sweeper: {e}"),
                }
            }
        })
    };

    // 3. shipper timer: logical segments to the object store (local dir standing in for R2)
    std::fs::create_dir_all(&bucket).expect("bucket dir");
    let shipper = Arc::new(Shipper::new(store.clone(), Arc::new(LocalFileSystem::new_with_prefix(&bucket).expect("object store")), "tenant/log"));
    let ship_task = {
        let shipper = shipper.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(ship_every);
            loop {
                tick.tick().await;
                match shipper.ship().await {
                    Ok(Some(s)) => eprintln!("shipper: {} segment(s) up to seq {} in {:.0?}", s.manifests.len(), s.checkpoint, s.elapsed),
                    Ok(None) => {}
                    Err(e) => eprintln!("shipper: {e}"),
                }
            }
        })
    };

    // 4. the local channel API
    let (tx, mut rx) = mpsc::channel::<Request>(1024);
    let server = {
        let store = store.clone();
        tokio::spawn(async move {
            while let Some(req) = rx.recv().await {
                let st = store.clone();
                // Each request runs on the blocking pool; appends block only until their batch
                // is fsynced (group commit coalesces concurrent ones).
                tokio::task::spawn_blocking(move || match req {
                    Request::Append { signed_event_json, reply } => {
                        let _ = reply.send(st.append(&signed_event_json));
                    }
                    Request::Read { node_id, reply } => {
                        let _ = reply.send(st.read(&node_id));
                    }
                    Request::Events { after_seq, filter, reply } => {
                        let _ = reply.send(st.events(after_seq, &filter));
                    }
                });
            }
        })
    };

    // 5. a scripted client on the channel (stands in for the MCP server)
    let run = format!("x{}", now_ms() % 1_000_000);
    let mut g = Gen::signed(&run);
    g.now = now_ms() / 1000;
    async fn append(tx: &mpsc::Sender<Request>, json: String) -> Result<Appended, PortError> {
        let (reply, rx) = oneshot::channel();
        tx.send(Request::Append { signed_event_json: json, reply }).await.expect("server alive");
        rx.await.expect("reply")
    }
    if store.head() == 0 {
        let a = append(&tx, g.project_created()).await.expect("project.created");
        eprintln!("client: project.created → seq {}", a.seq);
    }
    let (node, created) = g.node_created();
    append(&tx, created).await.expect("node.created");
    let claim = append(&tx, g.claim(sharedcontext::work::fixture::AGENT_A, &node, 1)).await.expect("claim.taken");
    eprintln!("client: {node} created and claimed (claim {}) with a 1 s lease", &claim.id[..12]);
    for i in 0..3 {
        append(&tx, g.note(&node, i)).await.expect("note");
    }
    let (reply, rxv) = oneshot::channel();
    tx.send(Request::Read { node_id: node.clone(), reply }).await.unwrap();
    let view = rxv.await.unwrap().unwrap().expect("node view");
    eprintln!("client: read → state {} claim {:?} claimable {}", view.state, view.claim.as_ref().map(|c| &c.holder[..8]), view.claimable);

    // Let the sweeper expire the lease and the shipper ship.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let (reply, rxv) = oneshot::channel();
    tx.send(Request::Read { node_id: node.clone(), reply }).await.unwrap();
    let view = rxv.await.unwrap().unwrap().expect("node view");
    eprintln!("client: read after sweep → claim {:?} claimable {}", view.claim.as_ref().map(|c| &c.holder[..8]), view.claimable);
    let (reply, rxe) = oneshot::channel();
    tx.send(Request::Events { after_seq: 0, filter: EventFilter { node_id: Some(node.clone()), ..Default::default() }, reply }).await.unwrap();
    let page = rxe.await.unwrap().unwrap();
    eprintln!("client: events(node) → {:?}", page.events.iter().map(|e| format!("{}:{}", e.seq, e.event_type().unwrap_or("?"))).collect::<Vec<_>>());
    let expired = page.events.iter().filter(|e| e.event_type() == Some("claim.expired")).count();
    eprintln!("client: {} claim.expired on the node, signed by {}", expired, &keys.pubkey()[..12]);
    tokio::time::sleep(ship_every).await;
    eprintln!("ship checkpoint {} / head {}", store.ship_checkpoint().unwrap(), store.head());

    drop(tx);
    server.abort();
    sweeper.abort();
    ship_task.abort();
    store.close();
    eprintln!("closed.");
}

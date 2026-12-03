//! Crash-test child: opens the store at `argv[1]`, appends valid events one at a time with the
//! service's durability (`SyncAll` per batch) and prints `ACK <seq>` after each append returns —
//! exactly what a client would have been acked. The parent SIGKILLs it mid-run and verifies.
//!
//! `argv[2]` is a run tag that keeps client ids unique across runs on the same directory;
//! `argv[3] = --buffer` lowers durability for the control run of the power-loss test.

use std::io::Write;
use sharedcontext::store::testkit::Gen;
use sharedcontext::store::{FjallStore, StoreConfig, SharedContext};

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = args.next().expect("usage: crashwriter <dir> <run-tag>");
    let run = args.next().unwrap_or_else(|| "run".into());
    // `--buffer` (third arg) is the control for the power-loss test: acks before fsync, so a
    // simulated power cut must lose acked events. The service's default is SyncAll.
    let buffer = args.next().as_deref() == Some("--buffer");
    let mut cfg = StoreConfig::for_tests(&dir, sharedcontext::store::testkit::policy());
    if buffer {
        cfg = cfg.durability(fjall::PersistMode::Buffer);
    }
    let store = FjallStore::open(cfg).expect("open");
    let mut g = Gen::new(&run);
    let out = std::io::stdout();
    let mut out = out.lock();
    if store.head() == 0 {
        let a = store.append(&g.project_created()).expect("project.created");
        writeln!(out, "ACK {}", a.seq).unwrap();
        out.flush().unwrap();
    }
    loop {
        for raw in g.node_script(3) {
            match store.append(&raw) {
                Ok(a) => {
                    writeln!(out, "ACK {}", a.seq).unwrap();
                    out.flush().unwrap();
                }
                Err(e) => {
                    eprintln!("append failed: {e}");
                    std::process::exit(2);
                }
            }
        }
    }
}

//! At start the service checks each key it holds against the registry in force and refuses a
//! mismatch (the system key must be `system`). The listener it started is stopped again and the
//! store closed. The keys an in-process part holds are tested with that part, in the
//! crate that composes it.

mod common;

use common::*;
use sharedcontext::work::fixture::{AGENT_A, PERSON};
use sharedcontext::service::{Clock, Injected, Service, StartError};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_system_key_without_the_system_role_is_refused() {
    let t = Tenant::new(&[], false, 0);
    // an agent's key in the system key file
    write_key(&t.dir.path().join("keys/system.hex"), &secret_hex(t.keys.by_pubkey(AGENT_A).unwrap()));
    let r = Service::start(t.config(), Injected::new(Clock::manual(T0 * 1000))).await;
    assert!(matches!(r, Err(StartError::KeyRole(_))), "{:?}", r.err());
    // the store was closed: a second start on the same directory opens it
    write_key(&t.dir.path().join("keys/system.hex"), &secret_hex(&t.keys.system()));
    let r = Service::start(t.config(), Injected::new(Clock::manual(T0 * 1000))).await.unwrap();
    r.shutdown().await;
}

/// A build with no in-process part refuses a part's section.
#[test]
fn without_the_part_its_section_is_refused() {
    let t = Tenant::new(&[AGENT_A], true, 3_600_000);
    let r = sharedcontext::service::config::ServiceConfig::load(&t.config_path());
    assert_eq!(r, Err(sharedcontext::service::config::ConfigError::PartNotInBuild("worker".into())));
    let _ = PERSON;
}

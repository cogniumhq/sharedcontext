//! A writer batch that staged only rejects (or answered an exact resend) commits
//! without an fsync; every batch that accepts an event or moves the ship checkpoint keeps the
//! configured durability. Rejects journaled that way are still on disk after a clean reopen, and
//! the next durable batch syncs them with it.

use sharedcontext::work::fixture::{AGENT_A, AGENT_B};
use sharedcontext::store::testkit::Gen;
use sharedcontext::store::{FjallStore, PortError, SharedContext, StoreConfig};

fn open(dir: &std::path::Path) -> FjallStore {
    // `StoreConfig` defaults to `SyncAll`, the durability a service runs with
    FjallStore::open(StoreConfig::for_tests(dir, sharedcontext::store::testkit::policy())).unwrap()
}

#[test]
fn reject_only_batches_skip_the_fsync_and_accepted_ones_do_not() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path());
    let mut g = Gen::new("rb");
    store.append(&g.project_created()).unwrap();
    let (node, created) = g.node_created();
    store.append(&created).unwrap();
    let claim = g.claim(AGENT_A, &node, 600);
    store.append(&claim).unwrap();
    assert_eq!(store.metrics().commits(), (3, 0), "three accepted appends, three durable commits");

    // a contended claim: rejected, journaled, no fsync
    match store.append(&g.claim(AGENT_B, &node, 600)) {
        Err(PortError::Reject(r)) => assert_eq!(r.reason, sharedcontext::work::verify::RejectReason::AlreadyClaimed),
        other => panic!("expected already_claimed, got {other:?}"),
    }
    assert_eq!(store.metrics().commits(), (3, 1));

    // an exact resend appends nothing either
    let again = store.append(&claim).unwrap();
    assert!(!again.new);
    assert_eq!(store.metrics().commits(), (3, 2));

    // an accepted event and a ship checkpoint commit with the configured durability
    store.append(&g.note(&node, 0)).unwrap();
    store.set_ship_checkpoint(2).unwrap();
    assert_eq!(store.metrics().commits(), (5, 2));
    assert_eq!(store.head(), 4);

    // the buffered reject reached disk with the batches after it
    drop(store);
    let store = open(tmp.path());
    let tail = store.rejects_tail(5).unwrap();
    assert_eq!(tail.iter().map(|r| r.1.as_str()).collect::<Vec<_>>(), vec!["already_claimed"]);
    assert_eq!(store.head(), 4);
    assert_eq!(store.ship_checkpoint().unwrap(), 2);
    assert!(store.check_node_state().unwrap().is_empty());
}

#[test]
fn a_trailing_reject_survives_a_clean_close() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path());
    let mut g = Gen::new("rc");
    store.append(&g.project_created()).unwrap();
    let (node, created) = g.node_created();
    store.append(&created).unwrap();
    store.append(&g.claim(AGENT_A, &node, 600)).unwrap();
    assert!(store.append(&g.claim(AGENT_B, &node, 600)).is_err());
    assert_eq!(store.metrics().commits().1, 1);
    // no durable batch follows: the writer's exit syncs the buffered one
    drop(store);
    let store = open(tmp.path());
    assert_eq!(store.rejects_tail(5).unwrap().len(), 1);
    assert_eq!(store.head(), 3);
}

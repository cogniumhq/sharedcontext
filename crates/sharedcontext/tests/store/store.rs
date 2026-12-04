//! Store tests (a) round trip, (b) idempotent resend, (e) sweeper, (f) node_state rebuild,
//! (g) group commit, (h) strict verification, (i) open trusts verified frames and re-verifies
//! unverified ones.

use std::sync::Arc;
use sharedcontext::work::fixture::{AGENT_A, AGENT_B};
use sharedcontext::store::record::now_ms;
use sharedcontext::store::testkit::Gen;
use sharedcontext::store::{EventFilter, FjallStore, GroupCommit, PortError, StoreConfig, SharedContext};

fn open(dir: &std::path::Path) -> FjallStore {
    FjallStore::open(StoreConfig::for_tests(dir, sharedcontext::store::testkit::policy())).unwrap()
}

#[test]
fn a_append_read_events_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path());
    let mut g = Gen::new("a");
    let p = store.append(&g.project_created()).unwrap();
    assert_eq!((p.seq, p.new), (1, true));
    let (node, created) = g.node_created();
    let c = store.append(&created).unwrap();
    assert_eq!(c.seq, 2);
    let claim = store.append(&g.claim(AGENT_A, &node, 600)).unwrap();
    assert_eq!(claim.seq, 3);
    for i in 0..5 {
        store.append(&g.note(&node, i)).unwrap();
    }
    assert_eq!(store.head(), 8);

    // read: folded view from the node_state cache
    let v = store.read(&node).unwrap().expect("node exists");
    assert_eq!(v.kind, "issue");
    // core 0.1 folds a live claim into state `claimed`; the 10-24 locks drop that state (then `ready`)
    assert!(v.state == "claimed" || v.state == "ready", "state {}", v.state);
    let cl = v.claim.as_ref().expect("claim live");
    assert_eq!(cl.holder, AGENT_A);
    assert_eq!(cl.claim_event, claim.id);
    assert!(!v.claimable, "claimed node is not claimable");
    assert_eq!(v.folded_to_seq, 8);
    assert!(store.read("tk_nope").unwrap().is_none());

    // events: paging over the whole log
    let f = EventFilter { limit: Some(3), ..Default::default() };
    let p1 = store.events(0, &f).unwrap();
    assert_eq!(p1.events.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2, 3]);
    assert_eq!((p1.next_after_seq, p1.head_seq), (3, 8));
    let p2 = store.events(p1.next_after_seq, &f).unwrap();
    assert_eq!(p2.events.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4, 5, 6]);
    let p3 = store.events(p2.next_after_seq, &f).unwrap();
    assert_eq!(p3.events.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![7, 8]);
    assert_eq!(p3.next_after_seq, 8);
    assert!(store.events(8, &f).unwrap().events.is_empty());

    // events: by node, by type
    let by_node = store.events(0, &EventFilter { node_id: Some(node.clone()), ..Default::default() }).unwrap();
    assert_eq!(by_node.events.len(), 7);
    assert!(by_node.events.iter().all(|e| e.node_id() == Some(node.as_str())));
    let notes = store.events(0, &EventFilter { types: vec!["note.added".into()], ..Default::default() }).unwrap();
    assert_eq!(notes.events.len(), 5);
    assert!(notes.events.iter().all(|e| e.event_type() == Some("note.added")));
    let rec = &p1.events[2];
    assert_eq!(rec.id(), Some(claim.id.as_str()));
    assert!(rec.received_at_ms > 1_700_000_000_000);
    assert!(!rec.verified, "AcceptAll frames verified=0");

    // capabilities
    let caps = store.capabilities();
    assert_eq!(caps.backend, "fjall");
    assert!(caps.inbound.iter().any(|t| t == "claim.taken"));
    assert!(caps.fields_owned.iter().any(|f| f == "state"));
    assert_eq!(caps.goals, "native", "the reference store holds goals natively");
    assert!(caps.inbound.iter().any(|t| t == "goal.measures_set") && caps.inbound.iter().any(|t| t == "measure.observed"));

    // a reject goes to the journal and is a typed error
    let bad = g.claim(AGENT_B, &node, 600);
    match store.append(&bad) {
        Err(PortError::Reject(r)) => assert_eq!(r.reason, sharedcontext::work::verify::RejectReason::AlreadyClaimed),
        other => panic!("expected reject, got {other:?}"),
    }
    let tail = store.rejects_tail(5).unwrap();
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].1, "already_claimed");
    assert_eq!(store.head(), 8, "a reject appends nothing");
    assert_eq!(store.verify().unwrap(), 8);

    // reopen: same head, same view
    drop(store);
    let store = open(tmp.path());
    assert_eq!(store.head(), 8);
    assert_eq!(store.read(&node).unwrap().unwrap().claim.unwrap().claim_event, claim.id);
    assert!(store.check_node_state().unwrap().is_empty());
}

#[test]
fn b_idempotent_resend_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path());
    let mut g = Gen::new("b");
    store.append(&g.project_created()).unwrap();
    let (node, created) = g.node_created();
    let first = store.append(&created).unwrap();
    let note = g.note(&node, 0);
    let n1 = store.append(&note).unwrap();
    let ks = store.keyspaces();
    let before = (ks.events.len().unwrap(), ks.idem.len().unwrap(), ks.events_by_node.len().unwrap(), ks.node_state.len().unwrap(), ks.rejects.len().unwrap());

    let again = store.append(&created).unwrap();
    assert_eq!((again.seq, again.id.as_str(), again.new), (first.seq, first.id.as_str(), false));
    let n2 = store.append(&note).unwrap();
    assert_eq!((n2.seq, n2.id.as_str(), n2.new), (n1.seq, n1.id.as_str(), false));
    // in one batch too
    let rs = store.append_batch(vec![note.clone(), note.clone()]).unwrap();
    assert!(rs.iter().all(|r| matches!(r, Ok(a) if a.seq == n1.seq && !a.new)));

    let after = (ks.events.len().unwrap(), ks.idem.len().unwrap(), ks.events_by_node.len().unwrap(), ks.node_state.len().unwrap(), ks.rejects.len().unwrap());
    assert_eq!(before, after, "resend wrote nothing");
    assert_eq!(store.head(), 3);

    // survives reopen (idem comes from the keyspace, not core's memory)
    drop(store);
    let store = open(tmp.path());
    let again = store.append(&created).unwrap();
    assert_eq!((again.seq, again.new), (first.seq, false));
    assert_eq!(store.head(), 3);
}

/// The sweep scans outside the writer, so a claim can change before its `claim.expired` is
/// appended. The scale harness hit this on a slow runner: an agent closed its node after the scan
/// and the expiry came back `node_closed`, which the sweep returned as an error (fatal for the
/// sweeper). Both races are replayed here deterministically, scan first, change, then append.
#[test]
fn e_sweep_skips_claims_that_changed_after_the_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path());
    let mut g = Gen::new("e2");
    store.append(&g.project_created()).unwrap();
    let mut nodes = vec![];
    for _ in 0..2 {
        let (n, c) = g.node_created();
        store.append(&c).unwrap();
        store.append(&g.claim(AGENT_A, &n, 1)).unwrap();
        nodes.push(n);
    }
    let scanned = store.expired_claims(u64::MAX).unwrap();
    assert_eq!(scanned.len(), 2);
    // after the scan: node 0 is closed with its claim on it, node 1's claim is released
    let close = {
        let ev = sharedcontext::work::envelope::EventBuilder::new(sharedcontext::work::fixture::STEWARD, g.now, "node.closed", sharedcontext::work::fixture::PROJECT, "e2-close")
            .node(&nodes[0])
            .content(serde_json::json!({"outcome": "done", "override": {"reason": "test", "policy_clause": "T5e"}}))
            .build();
        serde_json::to_string(&ev).unwrap()
    };
    store.append(&close).unwrap();
    store.append(&g.release(AGENT_A, &nodes[1])).unwrap();
    let head = store.head();

    let signer = |ev: &mut sharedcontext::work::Event| ev.sig = "test-signed".repeat(4);
    let out = store.expire_claims(scanned, now_ms() + 10_000, &signer).expect("a claim that changed after the scan is not an error");
    assert!(out.is_empty(), "nothing to expire: {out:?}");
    assert_eq!(store.head(), head, "the skipped expiries append nothing");
    let reasons: Vec<String> = store.rejects_tail(2).unwrap().into_iter().map(|r| r.1).collect();
    assert!(reasons.contains(&"node_closed".to_string()) && reasons.contains(&"stale_expiry".to_string()), "{reasons:?}");
    // neither claim is live any more, so the next sweep does not retry them
    assert!(store.expired_claims(u64::MAX).unwrap().is_empty());
    assert!(store.sweep(now_ms() + 10_000, &signer).unwrap().is_empty());
    assert_eq!(store.verify().unwrap(), store.head());
}

#[test]
fn e_sweeper_emits_one_expired_per_lapsed_claim() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path());
    let mut g = Gen::new("e");
    store.append(&g.project_created()).unwrap();
    // 4 nodes: two short leases (lapse), one long lease (live), one short lease released before the sweep.
    let mut nodes = vec![];
    for _ in 0..4 {
        let (n, c) = g.node_created();
        store.append(&c).unwrap();
        nodes.push(n);
    }
    let t_claim = now_ms();
    store.append(&g.claim(AGENT_A, &nodes[0], 1)).unwrap();
    store.append(&g.claim(AGENT_A, &nodes[1], 1)).unwrap();
    store.append(&g.claim(AGENT_B, &nodes[2], 3600)).unwrap();
    store.append(&g.claim(AGENT_B, &nodes[3], 1)).unwrap();
    store.append(&g.release(AGENT_B, &nodes[3])).unwrap();
    assert_eq!(store.expired_claims(u64::MAX).unwrap().len(), 3, "three live claims");

    let signer = |ev: &mut sharedcontext::work::Event| ev.sig = "test-signed".repeat(4);
    // Not lapsed yet: the scan bound is before the leases end.
    let none = store.sweep(t_claim.saturating_sub(10_000), &signer).unwrap();
    assert!(none.is_empty());
    // Core re-validates `claim.expired` against the real receipt time (`received_at >=
    // lease_until`, seconds), so the sweep clock cannot be faked forward: wait out the 1 s leases.
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let now = now_ms();
    let swept = store.sweep(now, &signer).unwrap();
    assert_eq!(swept.len(), 2, "exactly one claim.expired per lapsed claim");
    let swept_nodes: Vec<String> = swept.iter().map(|a| store.record(a.seq).unwrap().unwrap().node_id().unwrap().to_string()).collect();
    assert!(swept_nodes.contains(&nodes[0]) && swept_nodes.contains(&nodes[1]));
    for a in &swept {
        let rec = store.record(a.seq).unwrap().unwrap();
        assert_eq!(rec.event_type(), Some("claim.expired"));
        assert_eq!(rec.pubkey(), store.policy().system_pubkey());
        assert_eq!(rec.event["sig"].as_str().unwrap(), "test-signed".repeat(4));
    }
    // idempotent: a second sweep at the same clock finds nothing
    assert!(store.sweep(now, &signer).unwrap().is_empty());
    assert!(store.sweep(now + 60_000, &signer).unwrap().is_empty());
    assert_eq!(store.expired_claims(u64::MAX).unwrap().len(), 1, "only the long lease stays live");
    let v = store.read(&nodes[0]).unwrap().unwrap();
    assert!(v.claim.is_none() && v.claimable);
    assert!(store.read(&nodes[2]).unwrap().unwrap().claim.is_some());
    assert_eq!(store.verify().unwrap(), store.head());
}

#[test]
fn f_node_state_rebuild_on_open_matches_incremental_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path());
    let mut g = Gen::new("f");
    for chunk in g.script(3000, 4).chunks(250) {
        let rs = store.append_batch(chunk.to_vec()).unwrap();
        assert!(rs.iter().all(|r| r.is_ok()), "{:?}", rs.iter().find(|r| r.is_err()));
    }
    assert!(store.check_node_state().unwrap().is_empty());
    let incremental = store.node_state_dump().unwrap();
    assert!(!incremental.is_empty());
    drop(store);

    // Force a rebuild: poison the version marker and delete half the cache.
    {
        let db = fjall::Database::builder(tmp.path()).open().unwrap();
        let meta = db.keyspace("meta", fjall::KeyspaceCreateOptions::default).unwrap();
        meta.insert("node_state_version", 0u32.to_be_bytes()).unwrap();
        let ns = db.keyspace("node_state", fjall::KeyspaceCreateOptions::default).unwrap();
        for (i, k) in incremental.keys().enumerate() {
            if i % 2 == 0 {
                ns.remove(k.as_bytes()).unwrap();
            }
        }
        db.persist(fjall::PersistMode::SyncAll).unwrap();
    }
    let (store, report) = FjallStore::open_with_report(StoreConfig::for_tests(tmp.path(), sharedcontext::store::testkit::policy())).unwrap();
    assert!(report.node_state_rebuilt);
    let rebuilt = store.node_state_dump().unwrap();
    assert_eq!(rebuilt.len(), incremental.len());
    for (k, e) in &incremental {
        let r = rebuilt.get(k).expect("node present after rebuild");
        assert_eq!(&r.node, &e.node, "node {k}");
        assert_eq!(r.folded_to_seq, e.folded_to_seq, "folded_to_seq {k}");
    }
    assert!(store.check_node_state().unwrap().is_empty());
    // A clean reopen does not rebuild.
    drop(store);
    let (_store, report) = FjallStore::open_with_report(StoreConfig::for_tests(tmp.path(), sharedcontext::store::testkit::policy())).unwrap();
    assert!(!report.node_state_rebuilt);
}

#[test]
fn g_group_commit_eight_writers_unique_contiguous_seqs() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = StoreConfig::for_tests(tmp.path(), sharedcontext::store::testkit::policy()).group_commit(GroupCommit { window: std::time::Duration::from_millis(1), max_events: 512, queue: 4096 });
    let store = Arc::new(FjallStore::open(cfg).unwrap());
    let mut g = Gen::new("g");
    store.append(&g.project_created()).unwrap();
    // Each writer creates its own nodes (50 x [created + 19 notes]): no cross-writer validation
    // dependencies, and the per-node fold stays small (the cache is rewritten per touched node per batch).
    let per_writer = 1000usize;
    let mut scripts = vec![];
    for w in 0..8 {
        let mut gw = Gen::new(&format!("g{w}"));
        gw.now += 1_000_000 * w as u64;
        let mut v = Vec::with_capacity(per_writer);
        while v.len() < per_writer {
            let (node, created) = gw.node_created();
            v.push(created);
            for i in 0..19 {
                v.push(gw.note(&node, i));
            }
        }
        v.truncate(per_writer);
        scripts.push(v);
    }
    let t0 = std::time::Instant::now();
    let handles: Vec<_> = scripts
        .into_iter()
        .map(|raws| {
            let st = store.clone();
            std::thread::spawn(move || raws.iter().map(|r| st.append(r).expect("ack").seq).collect::<Vec<u64>>())
        })
        .collect();
    let mut all: Vec<u64> = handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
    let elapsed = t0.elapsed();
    all.sort_unstable();
    assert_eq!(all.len(), 8 * per_writer);
    assert_eq!(all.first(), Some(&2));
    assert_eq!(all.last(), Some(&(8 * per_writer as u64 + 1)));
    assert!(all.windows(2).all(|w| w[1] == w[0] + 1), "acked seqs unique and contiguous");
    assert_eq!(store.head(), 8 * per_writer as u64 + 1);
    assert_eq!(store.verify().unwrap(), store.head());
    assert!(store.check_node_state().unwrap().is_empty());
    eprintln!("(g) 8 writers x {per_writer} events, SyncAll group commit: {:.2?} ({:.0} ev/s)", elapsed, (8 * per_writer) as f64 / elapsed.as_secs_f64());
}

/// Production shape: strict BIP-340 verification, events signed with the fixture keys, the
/// service's system key given to core, the sweeper signing with the same key; `verified = 1`.
#[test]
fn h_strict_verification_signed_events_and_signed_sweep() {
    use sharedcontext::store::store::{Signer, Verification};
    let tmp = tempfile::tempdir().unwrap();
    let policy = sharedcontext::store::testkit::policy();
    let system = Signer::from_seed("wg-fixture-system");
    assert_eq!(Some(system.pubkey().as_str()), policy.system_pubkey(), "fixture system seed matches the policy");
    let cfg = StoreConfig::new(tmp.path(), policy.clone()).verification(Verification::Strict).system_signer(system.clone());
    let store = FjallStore::open(cfg).unwrap();

    // placeholder signatures are refused under Strict
    let mut unsigned = Gen::new("hu");
    match store.append(&unsigned.project_created()) {
        Err(PortError::Reject(r)) => assert_eq!(r.reason, sharedcontext::work::verify::RejectReason::BadSignature),
        other => panic!("expected bad_signature, got {other:?}"),
    }
    // real signatures pass; created_at must not be in the future for the shape check
    let mut g = Gen::signed("h");
    g.now = now_ms() / 1000 - 60;
    store.append(&g.project_created()).unwrap();
    let (node, created) = g.node_created();
    store.append(&created).unwrap();
    let t_claim = now_ms();
    store.append(&g.claim(AGENT_A, &node, 1)).unwrap();
    let rec = store.record(3).unwrap().unwrap();
    assert!(rec.verified, "strict mode frames verified=1");

    // sweeper signs with the service key; core verifies that signature too
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let signer = {
        let s = system.clone();
        move |ev: &mut sharedcontext::work::Event| {
            let signed = s.sign(sharedcontext::work::envelope::UnsignedEvent { pubkey: ev.pubkey.clone(), created_at: ev.created_at, kind: ev.kind, tags: ev.tags.clone(), content: ev.content.clone() });
            ev.id = signed.id;
            ev.sig = signed.sig;
        }
    };
    let swept = store.sweep(now_ms(), &signer).unwrap();
    assert_eq!(swept.len(), 1, "claim taken at {t_claim} lapsed");
    let exp = store.record(swept[0].seq).unwrap().unwrap();
    assert_eq!(exp.event_type(), Some("claim.expired"));
    assert!(exp.verified);
    // and a wrong signer is refused
    let bad = |ev: &mut sharedcontext::work::Event| ev.sig = "00".repeat(64);
    store.append(&g.claim(AGENT_B, &node, 1)).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2200));
    assert_eq!(store.expired_claims(now_ms()).unwrap().len(), 1);
    match store.sweep(now_ms(), &bad) {
        Err(PortError::Reject(r)) => assert_eq!(r.reason, sharedcontext::work::verify::RejectReason::BadSignature),
        other => panic!("expected bad_signature from a wrong system signature, got {other:?}"),
    }
    // reopen under Strict: O(meta), no event re-read (every frame is verified = 1)
    drop(store);
    let (store, report) = FjallStore::open_with_report(StoreConfig::new(tmp.path(), policy).system_signer(system)).unwrap();
    assert_eq!(report.head, 5);
    assert_eq!((report.replayed, report.events_read), (0, 0), "open trusts frames it verified itself");
    assert!(store.read(&node).unwrap().unwrap().claim.is_some());
    // re-verification is on demand
    assert_eq!(store.verify_history().unwrap(), Ok(5));
}

/// Open trusts frames the store verified itself (`verified = 1`) and re-verifies, under a
/// configuration that verifies signatures, frames appended without verification (`verified = 0`):
/// on the O(meta) path (only those frames are read) and on a rebuild alike.
#[test]
fn i_open_trusts_verified_frames_and_reverifies_unverified_ones() {
    use sharedcontext::store::store::Verification;
    let policy = sharedcontext::store::testkit::policy();
    let strict = |dir: &std::path::Path| StoreConfig::new(dir, policy.clone()).verification(Verification::Strict);

    // signed events appended under IdOnlyForTests: framed verified = 0, but the signatures hold
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path());
    let mut g = Gen::signed("i");
    g.now = now_ms() / 1000 - 600;
    store.append_batch(g.script(40, 2)).unwrap().into_iter().for_each(|r| assert!(r.is_ok()));
    assert!(!store.record(1).unwrap().unwrap().verified);
    drop(store);
    let (store, rep) = FjallStore::open_with_report(strict(tmp.path())).unwrap();
    assert!(!rep.node_state_rebuilt && rep.replayed == 0);
    assert_eq!(rep.events_read, 40, "strict open re-verifies the 40 unverified frames");
    // new appends are verified = 1; reopening still re-reads only because old frames remain unverified
    store.append(&g.node_script(1)[0]).unwrap();
    assert!(store.record(41).unwrap().unwrap().verified);
    drop(store);
    // the test configuration never re-verifies
    let (_s, rep) = FjallStore::open_with_report(StoreConfig::for_tests(tmp.path(), policy.clone())).unwrap();
    assert_eq!(rep.events_read, 0);
    drop(_s);

    // placeholder signatures appended under IdOnlyForTests: a strict open refuses the store, on the
    // O(meta) path and on a rebuild
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path());
    store.append_batch(Gen::new("i2").script(20, 2)).unwrap();
    drop(store);
    let err = FjallStore::open(strict(tmp.path())).err().expect("strict open refuses placeholder signatures");
    assert!(err.to_string().contains("without signature verification"), "{err}");
    {
        let db = fjall::Database::builder(tmp.path()).open().unwrap();
        let meta = db.keyspace("meta", fjall::KeyspaceCreateOptions::default).unwrap();
        meta.insert("node_state_version", 0u32.to_be_bytes()).unwrap();
        db.persist(fjall::PersistMode::SyncAll).unwrap();
    }
    let err = FjallStore::open(strict(tmp.path())).err().expect("strict rebuild refuses placeholder signatures");
    assert!(err.to_string().contains("without signature verification"), "{err}");
    // the test configuration opens it (and rebuilds: the failed strict rebuild left meta/fold behind)
    let (store, rep) = FjallStore::open_with_report(StoreConfig::for_tests(tmp.path(), policy.clone())).unwrap();
    assert!(rep.node_state_rebuilt);
    assert!(store.check_node_state().unwrap().is_empty());

    // a strict store's frames are verified = 1 and its reopen reads no event (test h covers the
    // signed sweep; here only the open cost)
    let tmp = tempfile::tempdir().unwrap();
    let store = FjallStore::open(strict(tmp.path())).unwrap();
    let mut g = Gen::signed("i3");
    g.now = now_ms() / 1000 - 600;
    store.append_batch(g.script(30, 2)).unwrap().into_iter().for_each(|r| assert!(r.is_ok()));
    drop(store);
    let (_s, rep) = FjallStore::open_with_report(strict(tmp.path())).unwrap();
    assert_eq!((rep.replayed, rep.events_read, rep.head), (0, 0, 30));
}

/// `events(node)` / `events(project)` scan `id ‖ seq` keys: an id that extends another by 8+ bytes
/// (`tk_1` → `tk_100000000`) falls inside the other's range and must not leak into its page.
#[test]
fn events_by_node_and_project_do_not_leak_ids_that_extend_the_prefix() {
    use sharedcontext::work::envelope::EventBuilder;
    use sharedcontext::work::fixture::{PROJECT, STEWARD};
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path());
    let ev = |actor: &str, w: &str, node: Option<&str>, cid: &str, content: serde_json::Value| {
        let mut b = EventBuilder::new(actor, 1_761_300_000, w, PROJECT, cid).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        serde_json::to_string(&b.build()).unwrap()
    };
    store.append(&ev(STEWARD, "project.created", None, "p", serde_json::json!({"name": "p"}))).unwrap();
    for (i, id) in ["tk_1", "tk_100000000"].iter().enumerate() {
        store.append(&ev(AGENT_A, "node.created", Some(id), &format!("c{i}"), serde_json::json!({"kind": "issue", "title": id}))).unwrap();
        for k in 0..3 {
            store.append(&ev(AGENT_A, "note.added", Some(id), &format!("n{i}-{k}"), serde_json::json!({"layer": "working", "text": format!("{id} {k}")}))).unwrap();
        }
    }
    for id in ["tk_1", "tk_100000000"] {
        let page = store.events(0, &EventFilter { node_id: Some(id.into()), ..Default::default() }).unwrap();
        assert_eq!(page.events.len(), 4, "{id}: its create and three notes only");
        assert!(page.events.iter().all(|e| e.node_id() == Some(id)), "{id}: {:?}", page.events.iter().map(|e| e.node_id()).collect::<Vec<_>>());
    }
    // the project index: a key for an id extending the project id must not duplicate or leak events
    let mut forged = format!("{PROJECT}00000000").into_bytes();
    forged.extend_from_slice(&1u64.to_be_bytes());
    store.keyspaces().events_by_project.insert(forged, []).unwrap();
    let page = store.events(0, &EventFilter { project_id: Some(PROJECT.into()), ..Default::default() }).unwrap();
    let seqs: Vec<u64> = page.events.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, (1..=9).collect::<Vec<u64>>(), "each event once, in seq order");
}

/// A store written before 0.2.0 (an earlier `<name>-store/N` format) is refused with its own error
/// (start from an empty data directory), not as corruption; an unknown format is still `Corrupt`.
#[test]
fn a_store_from_before_0_2_0_is_refused_by_name() {
    use sharedcontext::store::StoreError;
    for (format, earlier) in [("earlier-store/4", true), ("earlier-store/1", true), ("not a format", false)] {
        let tmp = tempfile::tempdir().unwrap();
        let store = open(tmp.path());
        store.keyspaces().meta.insert("format", format).unwrap();
        drop(store);
        let err = FjallStore::open(StoreConfig::for_tests(tmp.path(), sharedcontext::store::testkit::policy())).err().expect("refused");
        let msg = err.to_string();
        if earlier {
            assert!(matches!(err, StoreError::EarlierFormat(ref f) if f == format), "{msg}");
            assert!(msg.contains("before 0.2.0") && msg.contains("empty data dir") && msg.contains("new ship prefix"), "{msg}");
        } else {
            assert!(matches!(err, StoreError::Corrupt(_)), "{msg}");
        }
    }
}

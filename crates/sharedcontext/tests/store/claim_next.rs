//! `claim_next` on the fjall store, the port's `ready`/`claimable`, `capabilities().tier` and the
//! durability defaults.

use serde_json::json;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use sharedcontext::work::fixture::{PROJECT, STEWARD, SYSTEM};
use sharedcontext::work::verify::RejectReason;
use sharedcontext::work::{Actor, EventBuilder, Signer};
use sharedcontext::store::testkit::{fixture_signers, policy};
use sharedcontext::store::{ClaimFilter, FjallStore, GroupCommit, PortError, StoreConfig, SharedContext, DEFAULT_RESERVATION_TTL_MS};

/// A strict-verification store with `agents` registered agent keys, a project and `nodes` ready
/// issues (severity cycling low · medium · high · critical), on a virtual clock (ms).
struct Bed {
    store: FjallStore,
    agents: Vec<Signer>,
    nodes: Vec<String>,
    clock: Arc<AtomicU64>,
    cid: AtomicUsize,
    _dir: tempfile::TempDir,
}

const T0_MS: u64 = 1_761_400_000_000;

impl Bed {
    fn new(nodes: usize, agents: usize) -> Bed {
        let dir = tempfile::tempdir().unwrap();
        let mut p = policy();
        let signers: Vec<Signer> = (0..agents).map(|i| Signer::from_seed(&format!("wg-test-agent-{i:02}"))).collect();
        for (i, s) in signers.iter().enumerate() {
            p.actors.insert(s.pubkey().clone(), Actor::new("agent", &format!("agent-{i:02}")).with_limits(100_000, 3).with_owner(STEWARD)); // every agent has a human sponsor
        }
        let clock = Arc::new(AtomicU64::new(T0_MS));
        let mut cfg = StoreConfig::new(dir.path(), p);
        let c = clock.clone();
        cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst)));
        let store = FjallStore::open(cfg).unwrap();
        let b = Bed { store, agents: signers, nodes: vec![], clock, cid: AtomicUsize::new(0), _dir: dir };
        let fx = fixture_signers();
        let at = b.now_s();
        b.store.append(&serde_json::to_string(&EventBuilder::new(STEWARD, at, "project.created", PROJECT, "p").content(json!({"name": "p"})).sign(&fx[STEWARD].secret())).unwrap()).unwrap();
        let mut b = b;
        let raws: Vec<String> = (0..nodes)
            .map(|k| {
                let id = format!("tk_cn_{k:04}");
                b.nodes.push(id.clone());
                let sev = ["low", "medium", "high", "critical"][k % 4];
                serde_json::to_string(&EventBuilder::new(SYSTEM, at, "node.created", PROJECT, &format!("n{k}")).node(&id).content(json!({"kind": "issue", "title": id, "severity": sev, "labels": [if k % 2 == 0 { "even" } else { "odd" }], "fp_scheme": "fp-v0", "covers": [format!("fp:{k}")]})).sign(&fx[SYSTEM].secret())).unwrap()
            })
            .collect();
        if !raws.is_empty() {
            for r in b.store.append_batch(raws).unwrap() {
                r.unwrap();
            }
        }
        b
    }
    fn now_s(&self) -> u64 {
        self.clock.load(Ordering::SeqCst) / 1000
    }
    fn signer_for(&self, agent: &Signer) -> impl FnOnce(&str) -> String + Send + 'static {
        let a = agent.clone();
        let at = self.now_s();
        let cid = format!("cn-{}", self.cid.fetch_add(1, Ordering::SeqCst));
        move |node: &str| serde_json::to_string(&a.builder(at, "claim.taken", PROJECT, &cid).node(node).content(json!({"intent": "fix", "lease_s": 600})).sign(&a.secret())).unwrap()
    }
    fn claim_raw(&self, agent: &Signer, node: &str) -> String {
        (self.signer_for(agent))(node)
    }
}

#[test]
fn sixty_four_concurrent_callers_on_thirty_two_ready_nodes_each_node_claimed_once() {
    let b = Arc::new(Bed::new(32, 64));
    let start = Arc::new(std::sync::Barrier::new(64));
    let handles: Vec<_> = (0..64)
        .map(|i| {
            let b = b.clone();
            let start = start.clone();
            std::thread::spawn(move || {
                let a = b.agents[i].clone();
                let sign = b.signer_for(&a);
                start.wait();
                b.store.claim_next(&a.pubkey(), &ClaimFilter::default(), sign).unwrap().map(|c| (c.node, a.pubkey().clone(), c.appended))
            })
        })
        .collect();
    let got: Vec<_> = handles.into_iter().filter_map(|h| h.join().unwrap()).collect();
    assert_eq!(got.len(), 32, "exactly 32 of 64 callers get a node");
    let nodes: BTreeSet<&String> = got.iter().map(|(n, _, _)| n).collect();
    assert_eq!(nodes.len(), 32, "0 duplicates: every node handed out once");
    assert_eq!(nodes.iter().map(|s| s.as_str()).collect::<BTreeSet<_>>(), b.nodes.iter().map(|s| s.as_str()).collect(), "every ready node claimed");
    for (node, holder, appended) in &got {
        assert!(appended.new);
        let v = b.store.read(node).unwrap().unwrap();
        assert_eq!(&v.claim.unwrap().holder, holder);
        assert!(v.ready && !v.claimable, "claimed: ready, not claimable");
    }
    assert!(b.store.rejects_tail(10).unwrap().is_empty(), "no claim was refused");
    assert!(b.store.check_node_state().unwrap().is_empty());
    // nothing left: the next caller gets None and its signer is never called
    let r = b.store.claim_next(&b.agents[0].pubkey(), &ClaimFilter::default(), |_| panic!("nothing claimable")).unwrap();
    assert!(r.is_none());
}

#[test]
fn claim_next_ranks_filters_and_keeps_its_candidates_current() {
    let b = Bed::new(8, 3);
    let (x, y) = (b.agents[0].clone(), b.agents[1].clone());
    let any = ClaimFilter::default();
    let c = b.store.claim_next(&x.pubkey(), &any, b.signer_for(&x)).unwrap().unwrap();
    assert_eq!(c.node, "tk_cn_0003", "critical first, oldest first");
    let even = ClaimFilter { labels: vec!["even".into()], ..Default::default() };
    assert_eq!(b.store.claim_next(&y.pubkey(), &even, b.signer_for(&y)).unwrap().unwrap().node, "tk_cn_0002");
    let none = ClaimFilter { kinds: vec!["change".into()], ..Default::default() };
    assert!(b.store.claim_next(&y.pubkey(), &none, |_| panic!("no change nodes")).unwrap().is_none());
    // a node created after the candidate set was built is a candidate
    let fx = fixture_signers();
    let at = b.now_s();
    let raw = serde_json::to_string(&EventBuilder::new(SYSTEM, at, "node.created", PROJECT, "late").node("tk_cn_late").content(json!({"kind": "issue", "title": "late", "severity": "critical", "fp_scheme": "fp-v0", "covers": ["fp:late"]})).sign(&fx[SYSTEM].secret())).unwrap();
    b.store.append(&raw).unwrap();
    assert_eq!(b.store.claim_next(&y.pubkey(), &any, b.signer_for(&y)).unwrap().unwrap().node, "tk_cn_0007", "critical, older than the late one");
    assert_eq!(b.store.claim_next(&x.pubkey(), &any, b.signer_for(&x)).unwrap().unwrap().node, "tk_cn_late");
    // a released node returns to the candidates
    let rel = serde_json::to_string(&x.builder(at, "claim.released", PROJECT, "rel-1").node("tk_cn_0003").content(json!({"reason": "abandoned"})).sign(&x.secret())).unwrap();
    b.store.append(&rel).unwrap();
    assert_eq!(b.store.claim_next(&x.pubkey(), &any, b.signer_for(&x)).unwrap().unwrap().node, "tk_cn_0003");
    // the caller's cap is checked before it is asked to sign; unknown keys are refused
    assert_eq!(b.store.claim_next(&y.pubkey(), &any, b.signer_for(&y)).unwrap().unwrap().node, "tk_cn_0006", "y's third claim");
    match b.store.claim_next(&y.pubkey(), &any, |_| panic!("y holds 3")) {
        Err(PortError::Reject(r)) => assert_eq!(r.reason, RejectReason::TooManyOpenClaims),
        other => panic!("{other:?}"),
    }
    let stranger = Signer::from_seed("wg-test-stranger");
    match b.store.claim_next(&stranger.pubkey(), &any, |_| panic!("unknown key")) {
        Err(PortError::Reject(r)) => assert_eq!(r.reason, RejectReason::UnknownActor),
        other => panic!("{other:?}"),
    }
    // the signer must sign a claim.taken on the picked node with the caller's key
    let z = b.agents[2].clone();
    let wrong = b.claim_raw(&z, "tk_cn_0000");
    match b.store.claim_next(&z.pubkey(), &any, move |_| wrong) {
        Err(PortError::Reject(r)) => assert_eq!(r.reason, RejectReason::InvalidValue),
        other => panic!("{other:?}"),
    }
    assert!(b.store.check_node_state().unwrap().is_empty());
}

#[test]
fn reservations_hold_a_node_for_one_key_until_its_claim_lands_or_the_ttl_passes() {
    let b = Bed::new(3, 3);
    let (x, y, z) = (b.agents[0].clone(), b.agents[1].clone(), b.agents[2].clone());
    let any = ClaimFilter::default();
    let rx = b.store.reserve_next(&x.pubkey(), &any, None).unwrap().unwrap();
    assert_eq!((rx.node.as_str(), rx.until_ms), ("tk_cn_0002", T0_MS + DEFAULT_RESERVATION_TTL_MS));
    assert_eq!(b.store.reserve_next(&x.pubkey(), &any, None).unwrap().unwrap(), rx, "a retry returns the same reservation");
    let ry = b.store.reserve_next(&y.pubkey(), &any, Some(Duration::from_secs(2))).unwrap().unwrap();
    assert_eq!(ry.node, "tk_cn_0001", "y skips x's reserved node");
    // z's one-call claim_next skips both reservations
    assert_eq!(b.store.claim_next(&z.pubkey(), &any, b.signer_for(&z)).unwrap().unwrap().node, "tk_cn_0000");
    // x signs and appends its claim within the TTL: the reservation becomes the claim
    b.store.append(&b.claim_raw(&x, &rx.node)).unwrap();
    assert_eq!(b.store.read(&rx.node).unwrap().unwrap().claim.unwrap().holder, *x.pubkey());
    // not authority: z may claim y's reserved node directly, the log rules decide
    b.clock.fetch_add(1000, Ordering::SeqCst);
    let release = serde_json::to_string(&z.builder(b.now_s(), "claim.released", PROJECT, "rel-z").node("tk_cn_0000").content(json!({"reason": "abandoned"})).sign(&z.secret())).unwrap();
    b.store.append(&release).unwrap();
    b.store.append(&b.claim_raw(&z, &ry.node)).unwrap();
    assert_eq!(b.store.read(&ry.node).unwrap().unwrap().claim.unwrap().holder, *z.pubkey());
    // a lapsed reservation frees its node: y reserves 0000 now, x takes it after y's TTL passes
    let ry2 = b.store.reserve_next(&y.pubkey(), &any, Some(Duration::from_secs(2))).unwrap().unwrap();
    assert_eq!(ry2.node, "tk_cn_0000");
    assert!(b.store.claim_next(&x.pubkey(), &any, |_| panic!("0000 is held for y")).unwrap().is_none());
    b.clock.fetch_add(2001, Ordering::SeqCst);
    assert_eq!(b.store.claim_next(&x.pubkey(), &any, b.signer_for(&x)).unwrap().unwrap().node, "tk_cn_0000");
    assert!(b.store.check_node_state().unwrap().is_empty());
}

#[test]
fn the_port_view_reports_ready_apart_from_claimable_with_the_policy_states_and_fails_closed() {
    let b = Bed::new(2, 1);
    let a = b.agents[0].clone();
    let at = b.now_s();
    let ev = |w: &str, node: &str, cid: &str, content: serde_json::Value| serde_json::to_string(&a.builder(at, w, PROJECT, cid).node(node).content(content).sign(&a.secret())).unwrap();
    let n = "tk_cn_0000";
    let v = b.store.read(n).unwrap().unwrap();
    assert!(v.ready && v.claimable);
    b.store.append(&ev("claim.taken", n, "c1", json!({"intent": "fix"}))).unwrap();
    b.store.append(&ev("state.transitioned", n, "c2", json!({"from": "ready", "to": "in_progress", "by_rule": "T03"}))).unwrap();
    let v = b.store.read(n).unwrap().unwrap();
    assert!(!v.ready && !v.claimable);
    b.store.append(&ev("state.transitioned", n, "c3", json!({"from": "in_progress", "to": "in_review", "by_rule": "T08"}))).unwrap();
    b.store.append(&ev("claim.released", n, "c4", json!({"reason": "done"}))).unwrap();
    let v = b.store.read(n).unwrap().unwrap();
    assert_eq!(v.state, "in_review");
    assert!(v.ready && v.claimable, "in_review is a claimable state (was `ready` only in the port view)");
    // fail closed: a blocker the store has no node_state for blocks
    let m = "tk_cn_0001";
    b.store.append(&ev("node.linked", n, "c5", json!({"edge": "blocks", "to": m}))).unwrap();
    assert!(!b.store.read(m).unwrap().unwrap().claimable);
    b.store.keyspaces().node_state.remove(n.as_bytes()).unwrap();
    let v = b.store.read(m).unwrap().unwrap();
    assert!(!v.ready && !v.claimable, "an unknown blocker is an open blocker");
}

#[test]
fn capabilities_tier_and_the_durability_defaults() {
    let b = Bed::new(0, 0);
    let caps = b.store.capabilities();
    assert_eq!(caps.tier, "oss");
    assert!(caps.projected_kinds.iter().any(|k| k == "goal") && caps.projected_kinds.len() == 6);
    // older payloads without the new fields still parse
    let mut v = serde_json::to_value(&caps).unwrap();
    v.as_object_mut().unwrap().remove("tier");
    v.as_object_mut().unwrap().remove("projected_kinds");
    let old: sharedcontext::store::Capabilities = serde_json::from_value(v).unwrap();
    assert!(old.tier.is_empty() && old.projected_kinds.is_empty());
    // group-commit window 0 ms by default; every batch acked after a local SyncAll
    assert_eq!(GroupCommit::default().window, Duration::ZERO);
    let cfg = StoreConfig::new("/nonexistent", policy());
    assert!(matches!(cfg.durability, fjall::PersistMode::SyncAll));
}

#[test]
fn appended_reports_the_lease_end_of_a_claim_taken_or_renewed() {
    // `Appended.lease_until`, seconds (core's unit), = received_at + lease_s
    let b = Bed::new(3, 2);
    let (x, y) = (b.agents[0].clone(), b.agents[1].clone());
    let any = ClaimFilter::default();
    let t0 = b.now_s();
    // the one-call claim_next path
    let c = b.store.claim_next(&x.pubkey(), &any, b.signer_for(&x)).unwrap().unwrap();
    assert_eq!(c.appended.lease_until, Some(t0 + 600));
    assert_eq!(b.store.read(&c.node).unwrap().unwrap().claim.unwrap().lease_until, t0 + 600, "the ack agrees with the fold");
    // a plain append, after the clock moved
    b.clock.fetch_add(7_000, Ordering::SeqCst);
    let claim_y = b.claim_raw(&y, "tk_cn_0000");
    let a = b.store.append(&claim_y).unwrap();
    assert_eq!((a.new, a.lease_until), (true, Some(t0 + 7 + 600)));
    // an idempotent resend appends nothing and does not answer a lease end
    let again = b.store.append(&claim_y).unwrap();
    assert_eq!((again.seq, again.new, again.lease_until), (a.seq, false, None));
    // a renewal counts from its own receipt, with its own lease_s
    b.clock.fetch_add(100_000, Ordering::SeqCst);
    let renew = serde_json::to_string(&y.builder(b.now_s(), "claim.renewed", PROJECT, "renew-y").node("tk_cn_0000").tag("e", &a.id).content(json!({"lease_s": 1200, "progress": "half way"})).sign(&y.secret())).unwrap();
    let r = b.store.append(&renew).unwrap();
    assert_eq!(r.lease_until, Some(t0 + 107 + 1200));
    assert_eq!(b.store.read("tk_cn_0000").unwrap().unwrap().claim.unwrap().lease_until, t0 + 107 + 1200);
    // the batch path too; other types answer None
    let at = b.now_s();
    let release = serde_json::to_string(&x.builder(at, "claim.released", PROJECT, "rel-x").node(&c.node).content(json!({"reason": "abandoned"})).sign(&x.secret())).unwrap();
    let rs = b.store.append_batch(vec![release, b.claim_raw(&x, "tk_cn_0001")]).unwrap();
    let rs: Vec<_> = rs.into_iter().map(|r| r.unwrap()).collect();
    assert_eq!(rs[0].lease_until, None, "a release has no lease end");
    assert_eq!(rs[1].lease_until, Some(at + 600));
    // additive on the wire: absent when None, and an older answer without it still parses
    let v = serde_json::to_value(&rs[0]).unwrap();
    assert!(v.get("lease_until").is_none());
    assert_eq!(serde_json::to_value(&rs[1]).unwrap()["lease_until"], json!(at + 600));
    let old: sharedcontext::store::Appended = serde_json::from_value(json!({"seq": 9, "id": "ab"})).unwrap();
    assert_eq!((old.new, old.lease_until), (true, None));
    assert!(b.store.check_node_state().unwrap().is_empty());
}

//! The `StateSource` seam: core validates, folds and reacts only through the trait.
//!
//! - The committed fixture replayed through a source that keeps every node as JSON and hands out
//!   fresh copies (what a store does) gives the same accepts, the same rejects at the same
//!   positions, the same reactions and a byte-identical snapshot.
//! - Group commit: staging many events into one batch before applying it gives the same log and
//!   state as appending them one by one.
//! - A dropped batch leaves the source untouched.

use serde_json::json;
use sharedcontext::signed::Registry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use sharedcontext::work::fixture::{self, Keyring, STEWARD};
use sharedcontext::work::fold::{ProjectInfo, ProjectState, Skipped};
use sharedcontext::work::log::{read_jsonl, Appended, Log};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::state::{Batch, MemState, NodeRef, StateSource, StateStore};
use sharedcontext::work::{StaticVerifier, StoredEvent};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// A source that stores nodes as JSON text and deserializes on every read (no borrowed state),
/// built only from `Batch`'s public parts — the way a persistent store consumes a batch.
struct JsonState {
    head: u64,
    project: Option<ProjectInfo>,
    skipped: Vec<Skipped>,
    nodes: BTreeMap<String, String>,
    changes_for: BTreeMap<String, BTreeSet<String>>,
    open: BTreeMap<String, BTreeSet<String>>,
    idem: HashMap<(String, String), String>,
    ids: HashMap<String, u64>,
    events: Vec<StoredEvent>,
    registries: Vec<(u64, Registry)>,
    node_reads: std::cell::Cell<u64>,
}

impl JsonState {
    fn new(policy: &Policy) -> JsonState {
        JsonState {
            head: 0,
            project: None,
            skipped: vec![],
            nodes: BTreeMap::new(),
            changes_for: BTreeMap::new(),
            open: BTreeMap::new(),
            idem: HashMap::new(),
            ids: HashMap::new(),
            events: vec![],
            registries: vec![(1, policy.registry())],
            node_reads: Default::default(),
        }
    }
    /// The folded state as a `ProjectState`, for the snapshot.
    fn project_state(&self) -> ProjectState {
        ProjectState {
            project: self.project.clone(),
            nodes: self.nodes.iter().map(|(k, v)| (k.clone(), serde_json::from_str(v).unwrap())).collect(),
            folded_to_seq: self.head,
            folded_at: self.events.last().map(|e| e.received_at).unwrap_or(0),
            event_count: self.head,
            skipped: self.skipped.clone(),
            changes_for: self.changes_for.clone(),
            open_claims: self.open.clone(),
        }
    }
}

impl StateSource for JsonState {
    fn head(&self) -> u64 {
        self.head
    }
    fn project(&self) -> Option<&ProjectInfo> {
        self.project.as_ref()
    }
    fn node(&self, id: &str) -> Option<NodeRef<'_>> {
        self.node_reads.set(self.node_reads.get() + 1);
        self.nodes.get(id).map(|j| NodeRef::Shared(Arc::new(serde_json::from_str(j).unwrap())))
    }
    fn changes_for(&self, issue: &str) -> BTreeSet<String> {
        self.changes_for.get(issue).cloned().unwrap_or_default()
    }
    fn open_claims(&self, pubkey: &str) -> usize {
        self.open.get(pubkey).map(|s| s.len()).unwrap_or(0)
    }
    fn claimed_nodes(&self) -> Vec<String> {
        let s: BTreeSet<&String> = self.open.values().flatten().collect();
        s.into_iter().cloned().collect()
    }
    fn idem(&self, pubkey: &str, client_id: &str) -> Option<String> {
        self.idem.get(&(pubkey.to_string(), client_id.to_string())).cloned()
    }
    fn event_seq(&self, id: &str) -> Option<u64> {
        self.ids.get(id).copied()
    }
    fn event(&self, seq: u64) -> Option<StoredEvent> {
        self.events.get(seq.checked_sub(1)? as usize).cloned()
    }
    fn registry_versions(&self) -> &[(u64, Registry)] {
        &self.registries
    }
}

impl StateStore for JsonState {
    fn apply(&mut self, b: Batch) {
        for (node, before, after) in b.claim_moves() {
            if let Some(h) = before {
                let set = self.open.get_mut(h).unwrap();
                set.remove(node);
                if set.is_empty() {
                    self.open.remove(h);
                }
            }
            if let Some(h) = after {
                self.open.entry(h.to_string()).or_default().insert(node.to_string());
            }
        }
        if let Some(p) = b.project() {
            self.project = Some(p.clone());
        }
        // cost totals travel apart from the header; this source keeps them in it
        if let Some(p) = self.project.as_mut() {
            b.apply_costs(&mut p.org);
        }
        for e in &b.events {
            self.idem.insert((e.event.pubkey.clone(), e.event.client_id().unwrap_or("").to_string()), e.event.id.clone());
            self.ids.insert(e.event.id.clone(), e.seq);
            self.head = e.seq;
        }
        self.events.extend(b.events);
        for (id, n) in b.nodes {
            self.nodes.insert(id, serde_json::to_string(&n).unwrap());
        }
        self.changes_for.extend(b.changes_for);
        self.skipped.extend(b.skipped);
        self.registries.extend(b.registries);
    }
}

#[test]
fn fixture_through_a_serializing_source_is_byte_identical() {
    let events = read_jsonl(&std::fs::read_to_string(fixtures_dir().join("log-0.2.jsonl")).unwrap());
    let negs: Vec<serde_json::Value> = std::fs::read_to_string(fixtures_dir().join("negative-events.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|v: &serde_json::Value| v.get("event").is_some())
        .collect();
    let keys = Keyring::fixture();
    let policy = Policy::default_policy();
    let src = JsonState::new(&policy);
    let mut log = Log::with_source(policy, Box::new(StaticVerifier), Some(keys.system()), src);
    let mut ni = 0;
    let mut checked = 0;
    let mut try_negs = |log: &mut Log<JsonState>, upto: u64| {
        while ni < negs.len() && negs[ni]["after_seq"].as_u64().unwrap_or(u64::MAX) <= upto {
            let n = &negs[ni];
            log.accept_nothing_unknown();
            let got = match log.append(&n["event"].to_string(), n["received_at"].as_u64().unwrap()) {
                Ok(_) => "accepted".to_string(),
                Err(r) => r.reason.name(),
            };
            assert_eq!(got, n["expect"].as_str().unwrap(), "negative `{}` after seq {upto}", n["label"]);
            checked += 1;
            ni += 1;
        }
    };
    for e in &events {
        try_negs(&mut log, e.seq - 1);
        log.accept_as_written(&e.event);
        // the positives include the system reactions: replaying a client event re-creates them,
        // so the reaction events themselves come back as Duplicate at their own seq
        match log.append(&serde_json::to_string(&e.event).unwrap(), e.received_at).unwrap() {
            Appended::New { seq, .. } | Appended::Duplicate { seq, .. } => assert_eq!(seq, e.seq),
        }
    }
    try_negs(&mut log, u64::MAX);
    assert_eq!(checked, negs.len());
    assert_eq!(log.source.events, events, "same log, byte for byte");
    let expected = std::fs::read_to_string(fixtures_dir().join("expected-state.json")).unwrap();
    assert_eq!(log.source.project_state().snapshot_json(&log.params), expected, "the expected state through a serializing source");
    assert!(log.source.node_reads.get() > 0);
    // the per-key open-claims index the source kept from `Batch::claim_moves` equals the fold's
    let mem = fixture::build(Policy::default_policy());
    assert_eq!(log.source.open, mem.log.state.open_claims);
    assert_eq!(log.registry_versions().len(), 7, "six through the org section, and the multi-repo section's scoped keys");
}

#[test]
fn group_committed_batches_equal_one_by_one() {
    let events = read_jsonl(&std::fs::read_to_string(fixtures_dir().join("log-0.2.jsonl")).unwrap());
    let expected = std::fs::read_to_string(fixtures_dir().join("expected-state.json")).unwrap();
    let keys = Keyring::fixture();
    for size in [1usize, 2, 7, 64, 1000] {
        let mut log = Log::with_system_key(Policy::default_policy(), keys.system());
        let mut b = Batch::new();
        for (i, e) in events.iter().enumerate() {
            log.accept_as_written(&e.event);
            let a = log.stage(&mut b, &serde_json::to_string(&e.event).unwrap(), e.received_at).unwrap();
            assert_eq!(a.seq(), e.seq, "batch size {size}");
            if (i + 1) % size == 0 {
                log.source.apply(std::mem::take(&mut b));
            }
        }
        log.source.apply(b);
        assert_eq!(log.events, events, "batch size {size}");
        assert_eq!(log.snapshot_json(), expected, "batch size {size}");
        assert!(log.rejects.is_empty());
    }
}

#[test]
fn dropped_batch_leaves_the_source_untouched_and_in_batch_reads_see_it() {
    let mut t = fixture::Scenario::new(Policy::default_policy());
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
    t.ok(e);
    let before = (t.log.len(), t.log.snapshot_json());

    let mut b = Batch::new();
    let id = t.node_id();
    let created = t.ev(fixture::AGENT_A, "node.created", Some(&id), json!({"kind": "issue", "title": "x", "fp_scheme": fixture::FP_SCHEME, "covers": ["fp:1"]}));
    let raw = serde_json::to_string(&created).unwrap();
    assert_eq!(t.log.stage(&mut b, &raw, t.now).unwrap().seq(), 2);
    // in the same batch: the node is visible, the client id is taken, the head moved
    let note = t.ev(fixture::AGENT_A, "note.added", Some(&id), json!({"layer": "working", "text": "hi"}));
    assert_eq!(t.log.stage(&mut b, &serde_json::to_string(&note).unwrap(), t.now).unwrap().seq(), 3);
    assert!(matches!(t.log.stage(&mut b, &raw, t.now).unwrap(), Appended::Duplicate { seq: 2, .. }));
    let v = t.log.view(&b);
    assert_eq!((v.head(), v.node(&id).unwrap().event_count), (3, 2));
    assert_eq!(b.dirty().into_iter().collect::<Vec<_>>(), vec![id.as_str()]);
    assert_eq!(b.last_touch.get(&id), Some(&3));
    // the committed state has not moved
    assert!(t.log.node(&id).is_none());
    assert_eq!(t.log.check(&serde_json::to_string(&note).unwrap(), t.now).unwrap_err().reason, sharedcontext::work::RejectReason::NodeNotFound);
    drop(b);
    assert_eq!((t.log.len(), t.log.snapshot_json()), before, "a dropped batch changes nothing");
    // and the same events append at the same seqs afterwards
    assert_eq!(t.log.append(&raw, t.now).unwrap().seq(), 2);
}

#[test]
fn fold_only_memstate_keeps_no_events() {
    let events = read_jsonl(&std::fs::read_to_string(fixtures_dir().join("log-0.2.jsonl")).unwrap());
    let policy = Policy::default_policy();
    let mut log = Log::with_source(policy.clone(), Box::new(sharedcontext::work::AcceptAll), None, MemState::fold_only(&policy));
    for e in &events {
        log.restore(e).unwrap();
    }
    assert!(log.source.events.is_empty());
    assert_eq!(log.len(), events.len());
    assert_eq!(log.snapshot_json(), std::fs::read_to_string(fixtures_dir().join("expected-state.json")).unwrap());
}

//! Signed-event generators with a virtual receipt clock, for tests and the bench example. Events
//! carry real BIP-340 signatures from the fixture seeds (the store runs `Verification::Strict`
//! and the archiver verifies every signature). `created_at` follows the clock, so the store's
//! receipt time (`StoreConfig::clock`) and the signed time agree.

use fjall::PersistMode;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use crate::work::envelope::EventBuilder;
use crate::work::fixture::{ADAPTER, AGENT_A, AGENT_B, AGENT_C, PROJECT, STEWARD};
use crate::store::store::{Signer, StoreConfig, Verification};

pub use crate::retention::policy::MS_PER_DAY;

/// 2025-10-24T10:00:00Z in ms.
pub const T0_MS: u64 = 1_761_300_000_000;
pub const AGENTS: [&str; 3] = [AGENT_A, AGENT_B, AGENT_C];

pub struct Sim {
    pub project: String,
    pub run: String,
    pub clock: Arc<AtomicU64>,
    signers: HashMap<String, Signer>,
    counter: u64,
    nodes: u64,
}

impl Sim {
    pub fn new(run: &str) -> Sim {
        Sim { project: PROJECT.to_string(), run: run.to_string(), clock: Arc::new(AtomicU64::new(T0_MS)), signers: crate::store::testkit::fixture_signers(), counter: 0, nodes: 0 }
    }
    pub fn now_ms(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }
    pub fn set_ms(&self, t: u64) {
        self.clock.store(t, Ordering::SeqCst)
    }
    pub fn advance_ms(&self, d: u64) {
        self.clock.fetch_add(d, Ordering::SeqCst);
    }
    pub fn advance_days(&self, d: u64) {
        self.advance_ms(d * MS_PER_DAY)
    }

    /// Strict verification, the test policy (raised rate limits), receipt clock = this sim's clock,
    /// `Buffer` durability for appends (tests close cleanly; tombstones always `SyncAll`).
    pub fn store_config(&self, path: &Path) -> StoreConfig {
        let c = self.clock.clone();
        let mut cfg = StoreConfig::new(path, crate::store::testkit::policy()).verification(Verification::Strict).durability(PersistMode::Buffer);
        cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst)));
        cfg
    }

    /// One signed event: `(id, json)`. Each call advances the clock by 1 ms.
    pub fn ev(&mut self, actor: &str, x: &str, node: Option<&str>, content: Value, tags: &[(&str, &str)]) -> (String, String) {
        self.counter += 1;
        let cid = format!("{}-c{:08}", self.run, self.counter);
        let mut b = EventBuilder::new(actor, self.now_ms() / 1000, x, &self.project, &cid).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        for (k, v) in tags {
            b = b.tag(k, v);
        }
        let ev = b.sign(&self.signers.get(actor).expect("fixture actor").secret());
        self.advance_ms(1);
        (ev.id.clone(), serde_json::to_string(&ev).expect("event serializes"))
    }

    /// A different, validly signed event on the same `(pubkey, client_id)` as `ev`.
    pub fn same_client_id(&self, ev: &crate::work::envelope::Event, content: Value) -> String {
        let mut b = EventBuilder::new(&ev.pubkey, ev.created_at, ev.event_type().unwrap_or(""), ev.project_id().unwrap_or(""), ev.client_id().unwrap_or("")).content(content);
        if let Some(n) = ev.node_id() {
            b = b.node(n);
        }
        serde_json::to_string(&b.sign(&self.signers.get(&ev.pubkey).expect("fixture actor").secret())).expect("event serializes")
    }

    pub fn project_created(&mut self) -> String {
        self.ev(STEWARD, "project.created", None, json!({"name": "retention-test", "default_branch": "main"}), &[]).1
    }
    pub fn node_id(&mut self) -> String {
        self.nodes += 1;
        format!("tk_{}_{:08}", self.run, self.nodes)
    }
    /// An `issue` (or another kind), optionally under `parent`.
    pub fn node_created(&mut self, kind: &str, parent: Option<&str>) -> (String, String) {
        let id = self.node_id();
        let mut c = json!({"kind": kind, "title": format!("{kind} {id}"), "severity": "medium"});
        if kind == "issue" {
            c["fp_scheme"] = json!("opaque-fp-v0");
            c["covers"] = json!([format!("fp:{id}")]);
        }
        if let Some(p) = parent {
            c["parent"] = json!(p);
        }
        let ev = self.ev(AGENT_A, "node.created", Some(&id), c, &[]).1;
        (id, ev)
    }
    /// `(claim event id, json)`
    pub fn claim(&mut self, actor: &str, node: &str) -> (String, String) {
        self.ev(actor, "claim.taken", Some(node), json!({"intent": "fix", "lease_s": 1800}), &[])
    }
    pub fn renew(&mut self, actor: &str, node: &str, claim_id: &str) -> String {
        self.ev(actor, "claim.renewed", Some(node), json!({"progress": "still on it"}), &[("e", claim_id)]).1
    }
    pub fn release(&mut self, actor: &str, node: &str) -> String {
        self.ev(actor, "claim.released", Some(node), json!({"reason": "abandoned"}), &[]).1
    }
    pub fn note(&mut self, node: &str, i: usize) -> String {
        self.ev(AGENT_A, "note.added", Some(node), json!({"layer": "working", "text": format!("note {i} on {node}")}), &[]).1
    }
    /// A note on `node` whose `e` tag references `event_id` (any node's event).
    pub fn note_ref(&mut self, node: &str, event_id: &str) -> String {
        self.ev(AGENT_A, "note.added", Some(node), json!({"layer": "working", "text": "see the referenced event"}), &[("e", event_id)]).1
    }
    /// Close `node` by steward override (`node.closed{done, override}`).
    pub fn close(&mut self, node: &str) -> (String, String) {
        self.ev(STEWARD, "node.closed", Some(node), json!({"outcome": "done", "override": {"reason": "resolved out of band", "policy_clause": "close-policy override"}}), &[])
    }
    /// An adapter's `external.state_changed` (accepted on a closed node, where it changes nothing).
    pub fn external_state(&mut self, node: &str) -> String {
        self.ev(ADAPTER, "external.state_changed", Some(node), json!({"system": "tracker", "from": "open", "to": "closed", "actor": "person-c"}), &[]).1
    }
    pub fn link(&mut self, from: &str, edge: &str, to: &str) -> String {
        self.ev(AGENT_A, "node.linked", Some(from), json!({"edge": edge, "to": to}), &[]).1
    }

    /// A node's whole life, ending closed: created, claimed, renewed (`e` → the claim), `notes`
    /// notes, released, closed by steward override (`notes + 5` events).
    pub fn closed_script(&mut self, notes: usize) -> (String, Vec<String>) {
        let (id, created) = self.node_created("issue", None);
        let actor = AGENTS[(self.nodes % 3) as usize];
        let (cid, claim) = self.claim(actor, &id);
        let mut v = vec![created, claim];
        v.push(self.renew(actor, &id, &cid));
        for i in 0..notes {
            v.push(self.note(&id, i));
        }
        v.push(self.release(actor, &id));
        v.push(self.close(&id).1);
        (id, v)
    }
    /// A node that stays open: created, claimed, `notes` notes, released (`notes + 3` events).
    pub fn open_script(&mut self, notes: usize) -> (String, Vec<String>) {
        let (id, created) = self.node_created("issue", None);
        let actor = AGENTS[(self.nodes % 3) as usize];
        let (_, claim) = self.claim(actor, &id);
        let mut v = vec![created, claim];
        for i in 0..notes {
            v.push(self.note(&id, i));
        }
        v.push(self.release(actor, &id));
        (id, v)
    }
}

/// Append and require every event to be new.
pub fn append_all(store: &crate::store::FjallStore, raws: Vec<String>) {
    for chunk in raws.chunks(1000) {
        for (i, r) in store.append_batch(chunk.to_vec()).expect("append batch").into_iter().enumerate() {
            match r {
                Ok(a) => assert!(a.new, "event {i} of the chunk was not new"),
                Err(e) => panic!("event {i} of the chunk rejected: {e}\n{}", chunk[i]),
            }
        }
    }
}

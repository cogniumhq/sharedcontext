//! sharedcontext/1.5 reads over the store: `claim_state` and `run_events` from `events_by_node` and
//! `node_state` (no new keyspace) answer exactly as the in-memory log does (read parity, as
//! `mcp_reads.rs`), on the two worked runs replayed really signed
//! (`tests/work/execution/examples.jsonl`), for every claim in the log and for pages of every run.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use sharedcontext::work::fixture::{self, AGENT_A, AGENT_B, AGENT_C, AGENT_D, AGENT_E, AGENT_Z, PERSON, STEWARD};
use sharedcontext::work::policy::Policy;
use sharedcontext::store::{FjallStore, StoreConfig, SharedContext};

const EXAMPLES: &str = include_str!("../work/execution/examples.jsonl");

fn policy(on: bool) -> Policy {
    let mut p = Policy::default_policy();
    for (k, label) in [(AGENT_D, "agent-delta"), (AGENT_E, "agent-epsilon"), (AGENT_Z, "agent-zeta")] {
        p.actors.insert(k.into(), sharedcontext::signed::Actor::new("agent", label).with_limits(600, 3).with_owner(PERSON));
    }
    p.execution.vocabulary = on;
    p
}

fn example_key(actor: &str) -> String {
    use sha2::{Digest, Sha256};
    // The seed text is hashed into the keys that signed the examples (`examples.jsonl`).
    hex::encode(Sha256::digest(format!("sharedcontext-execution-example:key:{actor}").as_bytes()))
}

struct Replay {
    t: fixture::Scenario,
    ids: BTreeMap<String, String>,
    keys: BTreeMap<String, String>,
}


impl Replay {
    fn new(on: bool) -> Replay {
        let mut t = fixture::Scenario::new(policy(on));
        let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
        t.ok(e);
        let mut keys = BTreeMap::new();
        for (a, k) in [("G", AGENT_A), ("W", AGENT_B), ("P", AGENT_C), ("W1", AGENT_D), ("W2", AGENT_E), ("W3", AGENT_Z)] {
            keys.insert(a.to_string(), k.to_string());
        }
        Replay { t, ids: BTreeMap::new(), keys }
    }
    fn map(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (from, to) in &self.ids {
            out = out.replace(from, to);
        }
        for (a, k) in &self.keys {
            out = out.replace(&example_key(a), k);
        }
        out
    }
    /// The issue an example's controller claims (its first `claim.taken` node).
    fn issue(&mut self, example_node: &str) {
        let id = self.t.issue(example_node, "high", &["fp:x"], None, "run-1", "sha-1");
        self.ids.insert(example_node.to_string(), id);
    }
    fn lines(example: &str) -> Vec<Value> {
        EXAMPLES.lines().skip(1).map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|l| l["example"] == example).collect()
    }
    fn event(&mut self, l: &Value) -> sharedcontext::work::Event {
        let actor = self.keys[l["actor"].as_str().unwrap()].clone();
        let content: Value = serde_json::from_str(&self.map(&l["content"].to_string())).unwrap();
        let node = self.map(l["n"].as_str().unwrap());
        let mut tags: Vec<(String, String)> = vec![];
        for t in ["e", "p"] {
            if let Some(v) = l[t].as_str() {
                tags.push((t.to_string(), self.map(v)));
            }
        }
        let tags: Vec<(&str, &str)> = tags.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        self.t.tick(10);
        self.t.ev_with(&actor, l["w"].as_str().unwrap(), Some(&node), content, &tags)
    }
    fn run(&mut self, example: &str) {
        let lines = Self::lines(example);
        self.issue(lines[0]["n"].as_str().unwrap());
        for l in &lines {
            let e = self.event(l);
            let got = self.t.log.append_event(&e, self.t.now).unwrap_or_else(|r| panic!("{example} seq {}: {} refused {:?}", l["seq"], l["w"], r));
            self.ids.insert(l["id"].as_str().unwrap().to_string(), got.id().to_string());
        }
    }
    #[allow(dead_code)] // kept for examples that name an event by its example id
    fn id(&self, example_id: &str) -> String {
        self.ids[example_id].clone()
    }
}


#[test]
fn claim_state_and_run_events_over_the_store_equal_the_log() {
    let mut r = Replay::new(true);
    r.run("greedy");
    r.run("parallel");
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(AtomicU64::new(0));
    let c = clock.clone();
    let mut cfg = StoreConfig::new(tmp.path(), policy(true)).system_signer(r.t.keys.system());
    cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
    let store = FjallStore::open(cfg).unwrap();
    for e in &r.t.log.events {
        if store.head() >= e.seq {
            continue; // a reaction the store appended itself
        }
        clock.store(e.received_at, Ordering::SeqCst);
        let a = store.append(&serde_json::to_string(&e.event).unwrap()).unwrap();
        assert_eq!(a.seq, e.seq);
    }
    assert_eq!(store.head(), r.t.log.len() as u64);
    let claims: Vec<String> = r.t.log.events.iter().filter(|e| e.event.event_type() == Some("claim.taken")).map(|e| e.event.id.clone()).collect();
    assert!(claims.len() >= 8, "the controllers' and the workers' claims");
    let mut runs = 0;
    for c in &claims {
        assert_eq!(store.claim_state(c).unwrap(), r.t.log.claim_state(c), "claim_state {c}");
        let lr = r.t.log.run_events(c, 0, None);
        assert_eq!(store.run_events(c, 0, None).unwrap(), lr, "run_events {c}");
        if r.t.log.claim_state(c).unwrap()["run"].is_object() {
            runs += 1;
            // every page of 2 after every seq the run has
            let seqs: Vec<u64> = lr.unwrap()["events"].as_array().unwrap().iter().map(|e| e["seq"].as_u64().unwrap()).collect();
            for s in seqs {
                assert_eq!(store.run_events(c, s, Some(2)).unwrap(), r.t.log.run_events(c, s, Some(2)), "page after {s}");
            }
        }
    }
    assert_eq!(runs, 2, "each example roots one run");
    // not a claim: none, as in the log
    let planned = r.t.log.events.iter().find(|e| e.event.event_type() == Some("run.planned")).unwrap().event.id.clone();
    assert_eq!(store.run_events(&planned, 0, None).unwrap(), None);
    assert_eq!(store.claim_state(&"0".repeat(64)).unwrap(), None);
    assert_eq!(store.claim_state("not-an-id").unwrap(), None);
}

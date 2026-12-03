//! Deterministic generators of **valid** events for tests, the crash writer and the example
//! service. Ids are always real; signatures are placeholders unless the generator is built with
//! `Gen::signed`, which signs with the fixture seeds (`crate::work::fixture::SEEDS`) so events pass
//! `Verification::Strict`. Actors are the fixture pubkeys that `policy/default-policy.json`
//! registers.

use serde_json::json;
use crate::signed::Signer;
use std::collections::HashMap;
use crate::work::envelope::EventBuilder;
use crate::work::fixture::{AGENT_A, AGENT_B, AGENT_C, PROJECT, SEEDS, STEWARD};
use crate::work::policy::Policy;

pub const AGENTS: [&str; 3] = [AGENT_A, AGENT_B, AGENT_C];

/// The default policy with the per-actor rate limit raised: the tests append thousands of
/// events per actor in seconds (bulk loads), which the production 600/min bucket would refuse.
pub fn policy() -> Policy {
    let mut p = Policy::default_spike();
    for a in p.actors.values_mut() {
        a.limits.events_per_min = 10_000_000;
    }
    p
}

/// Signers for every fixture seed, keyed by pubkey.
pub fn fixture_signers() -> HashMap<String, Signer> {
    SEEDS.iter().map(|(_, seed)| Signer::from_seed(seed)).map(|s| (s.pubkey().clone(), s)).collect()
}

pub struct Gen {
    pub project: String,
    pub run: String,
    pub now: u64,
    counter: u64,
    nodes: u64,
    signers: HashMap<String, Signer>,
}

impl Gen {
    /// `run` makes client ids and node ids unique across runs that share a log. Placeholder sigs.
    pub fn new(run: &str) -> Gen {
        Gen { project: PROJECT.to_string(), run: run.to_string(), now: 1_761_300_000, counter: 0, nodes: 0, signers: HashMap::new() }
    }
    /// Real BIP-340 signatures from the fixture seeds.
    pub fn signed(run: &str) -> Gen {
        let mut g = Gen::new(run);
        g.signers = fixture_signers();
        g
    }
    fn cid(&mut self) -> String {
        self.counter += 1;
        format!("{}-c{:08}", self.run, self.counter)
    }
    pub fn node_id(&mut self) -> String {
        self.nodes += 1;
        format!("tk_{}_{:08}", self.run, self.nodes)
    }
    fn build(&mut self, actor: &str, x: &str, node: Option<&str>, content: serde_json::Value) -> String {
        let cid = self.cid();
        let mut b = EventBuilder::new(actor, self.now, x, &self.project, &cid).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        self.now += 1;
        let ev = match self.signers.get(actor) {
            Some(s) => b.sign(&s.secret()),
            None => b.build(),
        };
        serde_json::to_string(&ev).unwrap()
    }
    /// Any event, built (and signed, for `Gen::signed`) like the others: `actor` signs type `x` on
    /// `node` with `content`.
    pub fn event(&mut self, actor: &str, x: &str, node: Option<&str>, content: serde_json::Value) -> String {
        self.build(actor, x, node, content)
    }
    /// `project.created` with `extra` merged into the content (a `repo` or `repos`).
    pub fn project_created_with(&mut self, extra: serde_json::Value) -> String {
        let mut c = json!({"name": "store-test", "default_branch": "main"});
        if let (Some(c), Some(x)) = (c.as_object_mut(), extra.as_object()) {
            c.extend(x.clone());
        }
        self.build(STEWARD, "project.created", None, c)
    }
    pub fn project_created(&mut self) -> String {
        self.build(STEWARD, "project.created", None, json!({"name": "store-test", "default_branch": "main"}))
    }
    /// An `issue` node created by an agent (initial state `ready`).
    pub fn node_created(&mut self) -> (String, String) {
        let id = self.node_id();
        let ev = self.build(AGENT_A, "node.created", Some(&id), json!({"kind": "issue", "title": format!("issue {}", id), "severity": "medium", "fp_scheme": "opaque-fp-v0", "covers": [format!("fp:{}", id)]}));
        (id, ev)
    }
    pub fn note(&mut self, node: &str, i: usize) -> String {
        self.build(AGENT_A, "note.added", Some(node), json!({"layer": "working", "text": format!("note {i} on {node}")}))
    }
    pub fn claim(&mut self, actor: &str, node: &str, lease_s: u64) -> String {
        self.build(actor, "claim.taken", Some(node), json!({"intent": "fix", "lease_s": lease_s}))
    }
    pub fn renew(&mut self, actor: &str, node: &str) -> String {
        self.build(actor, "claim.renewed", Some(node), json!({"progress": "still on it"}))
    }
    pub fn release(&mut self, actor: &str, node: &str) -> String {
        self.build(actor, "claim.released", Some(node), json!({"reason": "done"}))
    }
    /// A node's life: created, claimed, `notes` notes, released (= `notes + 3` events).
    pub fn node_script(&mut self, notes: usize) -> Vec<String> {
        let (id, created) = self.node_created();
        let actor = AGENTS[(self.nodes % 3) as usize];
        let mut v = vec![created, self.claim(actor, &id, 1800)];
        for i in 0..notes {
            v.push(self.note(&id, i));
        }
        v.push(self.release(actor, &id));
        v
    }
    /// `project.created` followed by node scripts until at least `total` events.
    pub fn script(&mut self, total: usize, notes_per_node: usize) -> Vec<String> {
        let mut v = vec![self.project_created()];
        while v.len() < total {
            v.extend(self.node_script(notes_per_node));
        }
        v.truncate(total);
        v
    }
}

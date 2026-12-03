//! The actors of a run — N agents, one steward, the system key, one producer — with deterministic
//! keys, the registry (policy) that admits them, and the signed events each one writes.

use serde_json::{json, Value};
use sharedcontext::signed::{Actor, Limits, Signer};
use std::collections::BTreeMap;
use sharedcontext::work::envelope::EventBuilder;
use sharedcontext::work::policy::Policy;

pub const PROJECT: &str = "proj-scale";
pub const FP_SCHEME: &str = "opaque-fp-v0";

pub struct KeyRing {
    pub agents: Vec<Signer>,
    pub steward: Signer,
    pub system: Signer,
    pub producer: Signer,
    /// Real BIP-340 signatures (false: placeholder signatures for `Verification::IdOnlyForTests`).
    pub crypto: bool,
}

impl KeyRing {
    /// Deterministic keys: the same `(n, seed)` gives the same registry.
    pub fn generate(n: usize, seed: u64, crypto: bool) -> KeyRing {
        let k = |name: String| Signer::from_seed(&format!("sharedcontext-scale/{seed}/{name}"));
        KeyRing { agents: (0..n).map(|i| k(format!("agent-{i}"))).collect(), steward: k("steward".into()), system: k("system".into()), producer: k("producer".into()), crypto }
    }

    /// The default policy (transitions, close rules, fold params unchanged) with the registry
    /// replaced by this run's actors. The registry is part of the policy document each frame's
    /// policy version hashes, so a kept store is checked under this policy: the store records it at
    /// creation (`meta/policy`), and `sharedcontext-store-check` folds under it
    /// (`scale --print-policy` writes it out for a store kept before that).
    pub fn policy(&self, agent_events_per_min: u32) -> Policy {
        let mut p = Policy::default_policy();
        let actor = |role: &str, label: String, events_per_min: u32, open_claims: u32, owner: Option<&str>| Actor {
            role: role.into(),
            label,
            stage: "nonprod".into(),
            limits: Limits { events_per_min, open_claims },
            owner: owner.map(String::from),
            expires_at: None,
            repo: None,
            evaluates: None,
            member_id: None,
            user_id: None,
            owner_member_id: None,
        };
        let steward = self.steward.pubkey().as_str();
        let mut actors = BTreeMap::new();
        actors.insert(self.steward.pubkey().clone(), actor("steward", "steward-a".into(), 600, 3, None));
        actors.insert(self.system.pubkey().clone(), actor("system", "system-a".into(), 100_000, 0, Some(steward)));
        actors.insert(self.producer.pubkey().clone(), actor("agent", "producer-a".into(), 10_000_000, 0, Some(steward)));
        for (i, a) in self.agents.iter().enumerate() {
            actors.insert(a.pubkey().clone(), actor("agent", format!("agent-{i:05}"), agent_events_per_min, 3, Some(steward)));
        }
        p.actors = actors;
        p
    }

    /// One signed event as JSON text.
    pub fn event(&self, who: &Signer, x: &str, cid: &str, node: Option<&str>, content: Value, tags: &[(&str, &str)]) -> String {
        let mut b = EventBuilder::new(&who.pubkey(), now_s(), x, PROJECT, cid).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        for (k, v) in tags {
            b = b.tag(k, v);
        }
        let ev = if self.crypto { b.sign(&who.secret()) } else { b.build() };
        serde_json::to_string(&ev).expect("event serializes")
    }

    // ---- what each actor writes -------------------------------------------------------------

    pub fn project_created(&self) -> String {
        self.event(&self.steward, "project.created", "steward-project", None, json!({"name": "scale", "default_branch": "main"}), &[])
    }

    pub fn goal_created(&self, g: usize, now: u64) -> (String, String) {
        let id = goal_id(g);
        let weight = 10 + (g as i64 * 20) % 91;
        let ev = self.event(
            &self.steward,
            "node.created",
            &format!("steward-goal-{g}"),
            Some(&id),
            json!({"kind": "goal", "title": format!("goal {g}"), "owner": self.steward.pubkey(), "weight": weight, "horizon": {"from": now, "to": now + 30 * 86_400}}),
            &[],
        );
        (id, ev)
    }

    /// A producer-created issue: severity mix, 1–3 covers, a small body.
    pub fn issue_created(&self, cid: &str, idx: u64, severity: &str) -> String {
        let id = node_id(idx);
        let body = format!("Reproduction and scope for {id}. {}", "Steps, expected and actual behaviour, affected component. ".repeat(4));
        self.event(&self.producer, "node.created", cid, Some(&id), json!({"kind": "issue", "title": format!("issue {idx}"), "body": body, "severity": severity, "fp_scheme": FP_SCHEME, "covers": covers(&id)}), &[])
    }

    /// `from` blocks `to` (the event is on `from`; the fold adds `from` to `to.blocked_by`).
    pub fn blocks(&self, cid: &str, from: &str, to: &str) -> String {
        self.event(&self.producer, "node.linked", cid, Some(from), json!({"edge": "blocks", "to": to}), &[])
    }

    pub fn serves(&self, cid: &str, node: &str, goal: &str) -> String {
        self.event(&self.producer, "node.linked", cid, Some(node), json!({"edge": "serves", "to": goal}), &[])
    }

    pub fn claim(&self, agent: usize, cid: &str, node: &str, lease_s: u64) -> String {
        self.event(&self.agents[agent], "claim.taken", cid, Some(node), json!({"intent": "fix", "lease_s": lease_s}), &[])
    }

    pub fn renew(&self, agent: usize, cid: &str, node: &str, claim_id: &str, step: u32) -> String {
        self.event(&self.agents[agent], "claim.renewed", cid, Some(node), json!({"progress": format!("step {step}")}), &[("e", claim_id)])
    }

    pub fn note(&self, agent: usize, cid: &str, node: &str, k: u32) -> String {
        let text = format!("Working note {k}: narrowed the cause, next step is a focused change with a regression test. {}", "Context for the next session. ".repeat(3));
        self.event(&self.agents[agent], "note.added", cid, Some(node), json!({"layer": "working", "text": text}), &[])
    }

    pub fn release(&self, agent: usize, cid: &str, node: &str) -> String {
        self.event(&self.agents[agent], "claim.released", cid, Some(node), json!({"reason": "abandoned"}), &[])
    }

    /// The evaluator's run for a finished claim: `findings.seen` (every cover gone) and
    /// `evidence.attached` (Build, full, exact) sharing `run_id`. The store's close reaction then
    /// appends `node.closed{done, evidence}` in the same batch.
    pub fn evidence(&self, cid_base: &str, node: &str, run_id: &str) -> Vec<String> {
        let sha = format!("{:040x}", fnv(run_id.as_bytes()));
        vec![
            self.event(&self.system, "findings.seen", &format!("{cid_base}-f"), Some(node), json!({"run_id": run_id, "sha": sha, "fp_scheme": FP_SCHEME, "seen": [], "gone": covers(node)}), &[]),
            self.event(
                &self.system,
                "evidence.attached",
                &format!("{cid_base}-e"),
                Some(node),
                json!({"run_id": run_id, "sha": sha, "stage": "Build", "coverage": "full", "confidence": "exact", "verdicts": [], "record_digest": format!("sha256:{:064x}", fnv(node.as_bytes()))}),
                &[],
            ),
        ]
    }

    /// The sweeper's signer for `FjallStore::sweep` (re-signs the system event it built).
    pub fn sign_system(&self, ev: &mut sharedcontext::work::envelope::Event) {
        if self.crypto {
            *ev = self.system.sign(ev.unsigned());
        }
    }
}

pub fn node_id(idx: u64) -> String {
    format!("tk-{idx:07}")
}

pub fn goal_id(g: usize) -> String {
    format!("goal-{g:02}")
}

/// 1–3 covers per issue, derived from the id so the evaluator needs no shared map.
pub fn covers(node: &str) -> Vec<String> {
    let k = 1 + (fnv(node.as_bytes()) % 3) as usize;
    (0..k).map(|j| format!("fp:{node}:{j}")).collect()
}

pub fn severity(r: &mut crate::rng::Rng) -> &'static str {
    match r.below(100) {
        0..=4 => "critical",
        5..=24 => "high",
        25..=74 => "medium",
        _ => "low",
    }
}

fn fnv(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for x in b {
        h ^= *x as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn now_s() -> u64 {
    now_ms() / 1000
}

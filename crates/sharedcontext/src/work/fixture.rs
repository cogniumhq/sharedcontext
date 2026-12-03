//! The deterministic scenario behind `fixtures/log-0.2.jsonl` and the tests that replay it.
//! Every event is really signed (BIP-340, deterministic aux) with throwaway keys derived from the
//! seeds below; the log verifies with `StaticVerifier`. A virtual clock drives `received_at`;
//! nothing here reads a real clock.

use crate::work::envelope::{Event, EventBuilder};
use crate::work::log::{Appended, Log, Rejected};
use crate::work::policy::Policy;
use crate::work::types::PolicyDoc;
use crate::work::verify::RejectReason;
use serde_json::{json, Value};
use crate::signed::Signer;

/// Seeds of the throwaway keys (`secret = sha256(seed)`). Pubkeys are listed in
/// `policy/default-policy.json` and `fixtures/registry.json`.
pub const SEEDS: &[(&str, &str)] = &[
    ("steward", "wg-fixture-steward-a"),
    ("system", "wg-fixture-system"),
    ("person", "wg-fixture-reviewer-b"),
    ("adapter", "wg-fixture-adapter-github"),
    ("agent-alpha", "wg-fixture-agent-alpha"),
    ("agent-beta", "wg-fixture-agent-beta"),
    ("agent-gamma", "wg-fixture-agent-gamma"),
    ("agent-chatty", "wg-fixture-agent-chatty"),
    ("agent-delta", "wg-fixture-agent-delta"),
    ("agent-expiring", "wg-fixture-agent-expiring"),
    ("stranger", "wg-fixture-stranger"),
    // org section: a second person (a sponsor that retires) and two agents enrolled in the log
    ("person-c", "wg-fixture-person-c"),
    ("agent-epsilon", "wg-fixture-agent-epsilon"),
    ("agent-zeta", "wg-fixture-agent-zeta"),
    // multi-repo section (sharedcontext/1.1): the code-host key of the project's second repository
    ("adapter-web", "wg-fixture-adapter-github-web"),
];

pub const STEWARD: &str = "28aff74adb3f05e58f67bbee2aa9f33a8d598659b9ebced64abfde72a845751c";
pub const SYSTEM: &str = "5378bd8153ac13952abdc9d876039f5666e9c8f374be64f3a1b26cfec948a78d";
pub const PERSON: &str = "a9b864cba35032392b717fbbd0af60f6779ae4498b9a9bbf5cec3ee2b1bb8bd3";
pub const ADAPTER: &str = "f5a630a19e6e3ab597e4c0506d11a4b7d9265b628e07e05cd8dc371677ba43cb";
pub const AGENT_A: &str = "b6167fe507e58693832d9b76036ae811f8d466e4154598231da25d777adfee53";
pub const AGENT_B: &str = "41a6e3e6821b0bf994169801964e1e7a8c7556a94f7daf806b0c4772fe9f60b9";
pub const AGENT_C: &str = "6a484065dff7943f4a2f1af6276b594fbc3fd0ee73860a17bd3d9e95aa86db30";
pub const AGENT_CHATTY: &str = "0c5376e0549e020346da5d2259aa1908da842d301891c5a31ced2d488cf14d6a";
pub const AGENT_D: &str = "eb35d19ca44fe3577f61c424381c14037e14b35c41b010ae664b88bb60c5951a";
pub const AGENT_EXPIRING: &str = "7270d05480f5f988902acc6fcf7d203ecec50adb0042264a6323f539056061c0";
pub const STRANGER: &str = "736dc4cf4f8975895ee5d8be325ffdf4a51ae13251a84ebdc130b4219fd625ba";
/// Org section: a person added by a `project.policy_set`, then a sponsor that retires.
pub const PERSON_C: &str = "a6648d27d38c9d77632701eb7aba7c1573c877a94c24147a7377ebb6bf26aa4f";
/// Org section: an agent enrolled in the log (`actor.enrolled`) after an `enrol_agent` approval.
pub const AGENT_E: &str = "c0e934d38ac52641321635533b23b22f564587d339b178e4908b0b4983e126c4";
/// Org section: an agent enrolled by another agent holding the `enrol_agents` flag.
pub const AGENT_Z: &str = "522c5559dd8106f65a2b8cb2510840bd81db4bb6bbcf7b613966180ffdb4ccc4";
/// The project id inside the signed fixtures (changing it changes every fixture event id).
pub const PROJECT: &str = "pj_01JBEXAMPLE00000000000001";
pub const FP_SCHEME: &str = "fp-v0";
pub const T0: u64 = 1_761_300_000;

/// The throwaway keys by pubkey.
pub struct Keyring {
    pub signers: Vec<Signer>,
}

impl Keyring {
    pub fn fixture() -> Keyring {
        Keyring { signers: SEEDS.iter().map(|(_, seed)| Signer::from_seed(seed)).collect() }
    }
    pub fn by_pubkey(&self, pubkey: &str) -> Option<&Signer> {
        self.signers.iter().find(|s| s.pubkey() == pubkey)
    }
    pub fn by_label(&self, label: &str) -> Option<&Signer> {
        SEEDS.iter().position(|(l, _)| *l == label).map(|i| &self.signers[i])
    }
    pub fn system(&self) -> Signer {
        self.by_label("system").unwrap().clone()
    }
    /// Sign a built (placeholder-signed) event with the key of its `pubkey`.
    pub fn sign(&self, ev: Event) -> Event {
        match self.by_pubkey(&ev.pubkey) {
            Some(s) => s.sign(ev.unsigned()),
            None => ev,
        }
    }
}

/// One recorded negative: what was sent, what the log said, and where in the log it was tried.
#[derive(Clone, Debug, serde::Serialize)]
pub struct NegativeCase {
    pub label: String,
    pub expected: RejectReason,
    pub got: RejectReason,
    pub detail: Option<Value>,
    /// true unless the event's id/signature were deliberately broken
    pub crypto_valid: bool,
    /// the log length when the event was tried (replay: inject after this many positives)
    pub after_seq: u64,
    pub received_at: u64,
    pub event: Event,
}

pub struct Scenario {
    pub log: Log,
    pub keys: Keyring,
    pub now: u64,
    counter: u64,
    nodes: u64,
    pub negatives: Vec<NegativeCase>,
    pub duplicates: Vec<(String, String)>,
    /// (label, event) for events the tests want to resend
    pub resendable: Vec<(String, Event)>,
}

impl Scenario {
    pub fn new(policy: Policy) -> Scenario {
        let keys = Keyring::fixture();
        let log = Log::with_system_key(policy, keys.system());
        Scenario { log, keys, now: T0, counter: 0, nodes: 0, negatives: vec![], duplicates: vec![], resendable: vec![] }
    }
    pub fn tick(&mut self, s: u64) {
        self.now += s;
    }
    pub fn node_id(&mut self) -> String {
        self.nodes += 1;
        format!("tk_01JB{:021}", self.nodes)
    }
    fn client_id(&mut self) -> String {
        self.counter += 1;
        format!("c{:05}", self.counter)
    }
    /// Build and sign an event for `actor` (a pubkey in the keyring) at the virtual clock.
    pub fn ev(&mut self, actor: &str, x: &str, node: Option<&str>, content: Value) -> Event {
        self.ev_with(actor, x, node, content, &[])
    }
    pub fn ev_with(&mut self, actor: &str, x: &str, node: Option<&str>, content: Value, extra_tags: &[(&str, &str)]) -> Event {
        let cid = self.client_id();
        let mut b = EventBuilder::new(actor, self.now, x, PROJECT, &cid).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        for (k, v) in extra_tags {
            b = b.tag(k, v);
        }
        self.keys.sign(b.build())
    }
    /// Build and sign an event with an explicit client id (costs: the `c` tag is derived from the
    /// idempotency key).
    pub fn ev_cid(&mut self, actor: &str, x: &str, node: Option<&str>, content: Value, cid: &str) -> Event {
        let mut b = EventBuilder::new(actor, self.now, x, PROJECT, cid).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        self.keys.sign(b.build())
    }

    // ---- org model helpers ----
    /// `cost.recorded` by the system for `agent`, `c` derived from `key`.
    #[allow(clippy::too_many_arguments)]
    pub fn cost(&mut self, agent: &str, node: Option<&str>, goal: Option<&str>, amount: i64, unit: &str, key: &str, extra: Value) -> Event {
        let mut c = json!({"agent": agent, "node": node, "goal": goal, "provider": "model-a", "biller": "gateway-a", "billing_type": "metered", "amount": amount, "unit": unit, "idempotency_key": key});
        if let (Some(o), Some(x)) = (c.as_object_mut(), extra.as_object()) {
            for (k, v) in x {
                o.insert(k.clone(), v.clone());
            }
        }
        let cid = crate::work::org::cost_client_id(key);
        self.ev_cid(SYSTEM, "cost.recorded", node, c, &cid)
    }
    /// `project.profile_set` by the steward.
    pub fn profile(&mut self, pubkey: &str, kind: &str, sponsor: Option<&str>, fields: Value) -> Event {
        let mut c = json!({"pubkey": pubkey, "kind": kind, "sponsor": sponsor});
        if let (Some(o), Some(x)) = (c.as_object_mut(), fields.as_object()) {
            for (k, v) in x {
                o.insert(k.clone(), v.clone());
            }
        }
        self.ev(STEWARD, "project.profile_set", None, c)
    }
    /// `project.budget_set` by the steward.
    #[allow(clippy::too_many_arguments)]
    pub fn budget(&mut self, id: &str, scope: (&str, &str), metric: &str, window: &str, amount: i64, warn_percent: Option<u64>, hard_stop: bool) -> Event {
        self.ev(STEWARD, "project.budget_set", None, json!({"id": id, "scope": {"kind": scope.0, "id": scope.1}, "metric": metric, "window": window, "amount": amount, "warn_percent": warn_percent, "hard_stop": hard_stop}))
    }
    /// `project.rule_set` by the steward.
    pub fn rule(&mut self, id: &str, scope: (&str, &str), effect: &str, actions: &[&str]) -> Event {
        self.ev(STEWARD, "project.rule_set", None, json!({"id": id, "scope": {"kind": scope.0, "id": scope.1}, "effect": effect, "actions": actions}))
    }
    /// `state.transitioned{from → blocked, gate}` by `actor` under `rule`.
    pub fn gate(&mut self, actor: &str, node: &str, from: &str, kind: &str, gref: &str, rule: &str) -> Event {
        self.ev(actor, "state.transitioned", Some(node), json!({"from": from, "to": "blocked", "reason": format!("{kind} needed"), "by_rule": rule, "gate": {"kind": kind, "ref": gref}}))
    }
    /// `gate.approved{ref}` by `actor`.
    pub fn approve(&mut self, actor: &str, node: &str, gref: &str) -> Event {
        self.ev(actor, "gate.approved", Some(node), json!({"ref": gref, "reason": "approved"}))
    }
    /// `actor.enrolled` on `node` by `actor`.
    pub fn enrol(&mut self, actor: &str, node: &str, pubkey: &str, sponsor: &str, label: &str, profile: Value) -> Event {
        self.ev(actor, "actor.enrolled", Some(node), json!({"pubkey": pubkey, "sponsor": sponsor, "label": label, "stage": "nonprod", "limits": {"events_per_min": 600, "open_claims": 3}, "profile": profile}))
    }

    /// Append and require acceptance.
    pub fn ok(&mut self, ev: Event) -> Appended {
        let now = self.now;
        match self.log.append_event(&ev, now) {
            Ok(a) => {
                self.tick(1);
                a
            }
            Err(r) => panic!("expected accept for {} ({}): {:?}", ev.event_type().unwrap_or("?"), ev.id, r),
        }
    }
    /// Append and require rejection with `expected`.
    pub fn no(&mut self, label: &str, ev: Event, expected: RejectReason) -> Rejected {
        self.no_crypto(label, ev, expected, true)
    }
    pub fn no_crypto(&mut self, label: &str, ev: Event, expected: RejectReason, crypto_valid: bool) -> Rejected {
        let now = self.now;
        let after_seq = self.log.len() as u64;
        match self.log.append_event(&ev, now) {
            Ok(a) => panic!("expected reject {:?} for `{}`, got accept {:?}", expected, label, a),
            Err(r) => {
                assert_eq!(r.reason, expected, "`{}`: wrong reject reason, detail={:?}", label, r.detail);
                self.negatives.push(NegativeCase { label: label.into(), expected, got: r.reason, detail: r.detail.clone(), crypto_valid, after_seq, received_at: now, event: ev });
                self.tick(1);
                r
            }
        }
    }
    /// Resend an already-accepted event: must come back as Duplicate with the same id.
    pub fn resend(&mut self, label: &str, ev: &Event) {
        let before = self.log.len();
        let now = self.now;
        let a = self.log.append_event(ev, now).expect("resend is never a reject");
        assert!(matches!(a, Appended::Duplicate { .. }), "`{}`: resend must be Duplicate", label);
        assert_eq!(a.id(), ev.id, "`{}`: resend must return the original id", label);
        assert_eq!(self.log.len(), before, "`{}`: resend must append nothing", label);
        self.duplicates.push((label.into(), ev.id.clone()));
        self.tick(1);
    }
    pub fn state_of(&self, node: &str) -> String {
        self.log.node(node).map(|n| n.state.clone()).unwrap_or_default()
    }

    // ---- payload helpers ----
    pub fn issue(&mut self, title: &str, severity: &str, covers: &[&str], parent: Option<&str>, run: &str, sha: &str) -> String {
        let id = self.node_id();
        let ev = self.ev(
            SYSTEM,
            "node.created",
            Some(&id),
            json!({
                "kind": "issue", "title": title, "body": format!("Finding cluster `{}` reported by run {}.", title, run),
                "severity": severity, "parent": parent,
                "origin": {"source": "run", "ref": run},
                "cluster_key": format!("ck:{}", title.to_lowercase().replace(' ', "-")),
                "fp_scheme": FP_SCHEME, "covers": covers,
                "declaration_ref": "docs/changes/auth-hardening.md#am-39",
                "opened_at": {"sha": sha, "run_id": run, "at": self.now}
            }),
        );
        self.ok(ev);
        let seen = self.ev(SYSTEM, "findings.seen", Some(&id), json!({"run_id": run, "sha": sha, "seen": covers, "gone": [], "fp_scheme": FP_SCHEME}));
        self.ok(seen);
        id
    }
    pub fn claim(&mut self, actor: &str, node: &str, intent: &str, lease_s: Option<u64>) -> Event {
        let mut c = json!({"intent": intent, "on_sha": "sha-main-001"});
        if let Some(l) = lease_s {
            c["lease_s"] = json!(l);
        }
        self.ev(actor, "claim.taken", Some(node), c)
    }
    pub fn mv(&mut self, actor: &str, node: &str, from: &str, to: &str, rule: &str) -> Event {
        self.ev(actor, "state.transitioned", Some(node), json!({"from": from, "to": to, "reason": format!("{}->{}", from, to), "by_rule": rule}))
    }
    pub fn findings(&mut self, node: &str, run: &str, sha: &str, seen: &[&str], gone: &[&str]) -> Event {
        self.ev(SYSTEM, "findings.seen", Some(node), json!({"run_id": run, "sha": sha, "seen": seen, "gone": gone, "fp_scheme": FP_SCHEME}))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn evidence(&mut self, node: &str, run: &str, sha: &str, stage: &str, coverage: &str, confidence: &str, verdicts: Vec<Value>) -> Event {
        self.ev(SYSTEM, "evidence.attached", Some(node), json!({"run_id": run, "record_digest": format!("b3:{}", run), "sha": sha, "stage": stage, "verdicts": verdicts, "coverage": coverage, "confidence": confidence}))
    }
    /// `change.external_event` from the GitHub adapter.
    pub fn external(&mut self, node: &str, event: &str, head_sha: &str, merge_sha: Option<&str>, pr: u64) -> Event {
        self.ev(ADAPTER, "change.external_event", Some(node), json!({"system": "github", "event": event, "head_sha": head_sha, "merge_sha": merge_sha, "at": self.now, "ref": format!("https://github.com/example/service/pull/{}", pr)}))
    }
    pub fn verdict(fp: &str, v: &str) -> Value {
        json!({"finding_fp": fp, "verdict": v, "record_ref": format!("rec:{}", fp)})
    }
    /// A `project.policy_set` with the registry inline (and optional params), by the steward.
    pub fn policy_set(&mut self, doc: &PolicyDoc, effective_from_seq: Option<u64>) -> Event {
        let mut c = json!({"policy_ref": doc.policy_ref(), "actors": doc.actors});
        if let Some(e) = effective_from_seq {
            c["effective_from_seq"] = json!(e);
        }
        if let Some(p) = &doc.params {
            c["params"] = p.clone();
        }
        self.ev(STEWARD, "project.policy_set", None, c)
    }
}

fn reactions_of(a: &Appended) -> Vec<String> {
    a.reactions().iter().map(|e| format!("{}@{}", e.event.event_type().unwrap_or("?"), e.event.node_id().unwrap_or("-"))).collect()
}

/// The full fixture scenario. Deterministic: same policy → same log → same snapshot.
pub fn build(policy: Policy) -> Scenario {
    let mut s = Scenario::new(policy);
    let pass = Scenario::verdict;
    let base_doc = PolicyDoc { actors: s.log.policy.actors.clone(), params: None };

    // ---- project, policy_set, registry negatives ----
    let e = s.ev(STEWARD, "project.created", None, json!({"name": "example-service", "repo": {"host": "github.com", "owner": "example", "name": "service"}, "default_branch": "main", "policy_ref": base_doc.policy_ref()}));
    s.ok(e);
    let e = s.ev(STRANGER, "node.created", Some("tk_01JBSTRANGER000000000000"), json!({"kind": "issue", "title": "stranger"}));
    s.no("unknown actor", e, RejectReason::UnknownActor);
    let e = s.ev(AGENT_A, "project.policy_set", None, json!({"policy_ref": base_doc.policy_ref(), "actors": base_doc.actors}));
    s.no("agent sets policy", e, RejectReason::RoleNotAllowed);
    let e = s.ev(STEWARD, "project.policy_set", None, json!({"policy_ref": "sha256:not-a-known-document"}));
    s.no("policy_set with an unresolvable policy_ref and no inline actors", e, RejectReason::PolicyUnresolved);
    let e = s.ev(STEWARD, "project.policy_set", None, json!({"policy_ref": "sha256:wrong", "actors": base_doc.actors}));
    s.no("policy_set whose inline registry does not digest to policy_ref", e, RejectReason::PolicyUnresolved);
    let e = s.policy_set(&base_doc, Some(2));
    s.ok(e); // same registry, version 2 (effective from seq 3)

    // ---- epic + task + an epic under the epic (an epic's parent may be an epic) ----
    let epic = s.node_id();
    let e = s.ev(PERSON, "node.created", Some(&epic), json!({"kind": "epic", "title": "Auth hardening", "body": "Everything the Q4 auth review found.", "origin": {"source": "person", "ref": "reviewer-b"}}));
    s.ok(e);
    let e = s.ev(PERSON, "context.pinned", Some(&epic), json!({"text": "Never log tokens. Tests live in tests/auth/. Ask before touching the session store."}));
    s.ok(e);
    let task = s.node_id();
    let e = s.ev(PERSON, "node.created", Some(&task), json!({"kind": "task", "title": "Write the auth threat model", "parent": epic, "origin": {"source": "person", "ref": "reviewer-b"}}));
    s.ok(e);
    let epic2 = s.node_id();
    let e = s.ev(PERSON, "node.created", Some(&epic2), json!({"kind": "epic", "title": "Auth hardening: sessions", "parent": epic, "origin": {"source": "person", "ref": "reviewer-b"}}));
    s.ok(e);
    let e = s.ev(PERSON, "node.created", Some("tk_01JBEPICUNDERTASK00000000"), json!({"kind": "epic", "title": "epic under a task", "parent": task, "origin": {"source": "person", "ref": "reviewer-b"}}));
    s.no("epic whose parent is not an epic", e, RejectReason::InvalidValue);
    // the expiring key may still act (expires_at = T0 + 3600)
    let e = s.ev(AGENT_EXPIRING, "note.added", Some(&epic), json!({"layer": "working", "text": "short-lived key checking in"}));
    s.ok(e);

    // ---- 14 issues from run r1 ----
    s.tick(60);
    let sha1 = "sha-main-001";
    let mut iss = vec![];
    let specs: Vec<(&str, &str, Vec<&str>, bool)> = vec![
        ("Token logged in debug", "high", vec!["fp:a1", "fp:a2"], true),
        ("Session fixation on login", "critical", vec!["fp:b1"], true),
        ("Weak password policy", "medium", vec!["fp:c1", "fp:c2", "fp:c3"], true),
        ("Missing CSRF token on form", "high", vec!["fp:d1"], false),
        ("Missing CSRF token on API", "high", vec!["fp:e1"], false),
        ("Hardcoded JWT secret", "critical", vec!["fp:f1"], true),
        ("Verbose error on auth failure", "low", vec!["fp:g1"], false),
        ("Rate limit missing on login", "high", vec!["fp:h1"], true),
        ("Account lockout bypass", "high", vec!["fp:i1"], true),
        ("Password reset token reuse", "high", vec!["fp:j1", "fp:j2"], true),
        ("TLS 1.0 accepted", "medium", vec!["fp:k1"], false),
        ("Open redirect after login", "medium", vec!["fp:l1"], false),
        ("Audit log missing user id", "low", vec!["fp:m1"], false),
        ("Cookie without SameSite", "medium", vec!["fp:n1"], false),
    ];
    for (title, sev, covers, under_epic) in &specs {
        let parent = if *under_epic { Some(epic.as_str()) } else { None };
        let id = s.issue(title, sev, covers, parent, "run-r1", sha1);
        iss.push(id);
    }
    let (i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14) = (
        iss[0].clone(), iss[1].clone(), iss[2].clone(), iss[3].clone(), iss[4].clone(), iss[5].clone(), iss[6].clone(),
        iss[7].clone(), iss[8].clone(), iss[9].clone(), iss[10].clone(), iss[11].clone(), iss[12].clone(), iss[13].clone(),
    );

    // ---- adapter: github refs for the first four ----
    for (k, id) in iss.iter().take(4).enumerate() {
        let e = s.ev(ADAPTER, "ref.set", Some(id), json!({"system": "github", "external_id": format!("example/service#{}", 100 + k), "url": format!("https://github.com/example/service/issues/{}", 100 + k), "fields_owned": ["labels"]}));
        s.ok(e);
        let e = s.ev(ADAPTER, "adapter.synced", Some(id), json!({"system": "github", "external_id": format!("example/service#{}", 100 + k), "direction": "out", "fields": ["title", "body", "state"], "external_version": format!("etag-{}", k)}));
        s.ok(e);
    }

    // ---- I1: the full happy path (claim is a holder dimension), issue close as a reaction, regression, re-close ----
    s.tick(30);
    let c = s.claim(AGENT_A, &i1, "fix", None);
    let claim_i1 = s.ok(c).id().to_string();
    assert_eq!(s.state_of(&i1), "ready", "claim.taken leaves the state alone");
    assert!(s.log.node(&i1).unwrap().claim.is_some());
    s.resendable.push(("I1 claim".into(), s.log.event_by_id(&claim_i1).unwrap().event.clone()));
    let e = s.claim(AGENT_B, &i1, "fix", None);
    s.no("second claim on claimed node", e, RejectReason::AlreadyClaimed);
    let e = s.ev(AGENT_A, "note.added", Some(&i1), json!({"layer": "working", "text": "Logger config in src/log.rs dumps the whole request including Authorization."}));
    s.ok(e);
    let e = s.mv(AGENT_B, &i1, "ready", "in_progress", "T03");
    s.no("non-claimant moves to in_progress", e, RejectReason::NotClaimant);
    let e = s.mv(AGENT_A, &i1, "ready", "in_progress", "T03");
    s.ok(e);
    let e = s.mv(AGENT_A, &i1, "ready", "blocked", "T05");
    s.no("stale from", e, RejectReason::StaleFrom);
    let e = s.ev_with(AGENT_A, "claim.renewed", Some(&i1), json!({"lease_s": 1800, "progress": "patch drafted"}), &[("e", &claim_i1)]);
    s.ok(e);
    // the change (for: [I1] is the link)
    let c1 = s.node_id();
    let e = s.ev(AGENT_A, "node.created", Some(&c1), json!({"kind": "change", "title": "Redact Authorization header in request logger", "for": [i1], "pr": {"host": "github.com", "owner": "example", "repo": "service", "number": 41}, "base_sha": sha1, "head_sha": "sha-pr41-001", "origin": {"source": "agent", "ref": "agent-alpha"}}));
    s.ok(e);
    let e = s.external(&c1, "opened", "sha-pr41-001", None, 41);
    s.ok(e);
    let e = s.mv(AGENT_A, &i1, "in_progress", "in_review", "T08");
    s.ok(e);
    let e = s.ev(AGENT_A, "claim.released", Some(&i1), json!({"reason": "done"}));
    s.ok(e);
    assert_eq!(s.state_of(&i1), "in_review", "release(done) leaves the state unchanged");
    s.tick(600);
    let e = s.external(&c1, "synchronized", "sha-pr41-002", None, 41);
    s.ok(e);
    let e = s.external(&c1, "approved", "sha-pr41-002", None, 41);
    s.ok(e);
    // a qualifying run arrives while the change is still open: the reaction evaluates and does not close
    let e = s.findings(&i1, "run-r2", "sha-main-002", &[], &["fp:a1", "fp:a2"]);
    s.ok(e);
    let e = s.evidence(&i1, "run-r2", "sha-main-002", "Build", "full", "exact", vec![pass("fp:a1", "pass"), pass("fp:a2", "pass")]);
    let a = s.ok(e);
    assert!(a.reactions().is_empty(), "I1 must not close while the change is open");
    let r = s.log.close_with_run(&i1, Some("run-r2"), s.now);
    assert_eq!(r.unwrap_err()["unmet"], "linked_changes_not_done");
    let e = s.external(&c1, "merged", "sha-pr41-002", Some("sha-main-003"), 41);
    s.ok(e);
    assert_eq!(s.state_of(&c1), "verifying");
    let e = s.evidence(&c1, "run-r3", "sha-main-003", "Build", "full", "exact", vec![pass("acc:logger-redacts", "pass")]);
    let a = s.ok(e);
    let rx = reactions_of(&a);
    assert_eq!(rx, vec![format!("node.closed@{}", c1), format!("node.closed@{}", i1)], "the change closes, which re-evaluates and closes the issue on run-r2: {:?}", rx);
    assert!(s.log.node(&c1).unwrap().is_done());
    assert!(s.log.node(&i1).unwrap().is_done());
    assert_eq!(s.log.node(&i1).unwrap().closed.as_ref().unwrap().run_id.as_deref(), Some("run-r2"));
    // `close` on a closed node is an evaluate-now that returns the evidence
    match s.log.close_now(&i1, None, s.now) {
        crate::work::log::CloseOutcome::Closed { evidence, .. } => assert_eq!(evidence.run_id, "run-r2"),
        other => panic!("{:?}", other),
    }
    let e = s.ev(AGENT_A, "note.added", Some(&i1), json!({"layer": "summary", "text": "Redacted Authorization in the request logger; verified gone on run-r2."}));
    s.ok(e);
    let e = s.claim(AGENT_C, &i1, "fix", None);
    s.no("claim on done node", e, RejectReason::NodeClosed);
    // regression
    s.tick(3600);
    let e = s.findings(&i1, "run-r4", "sha-main-010", &["fp:a2"], &["fp:a1"]);
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("node.reopened@{}", i1)]);
    assert_eq!(s.state_of(&i1), "ready");
    assert_eq!(s.log.node(&i1).unwrap().reopens.len(), 1);
    // re-fix by B; the close is a reaction to the qualifying run
    let c = s.claim(AGENT_B, &i1, "fix", Some(900));
    s.ok(c);
    let e = s.mv(AGENT_B, &i1, "ready", "in_progress", "T03");
    s.ok(e);
    let e = s.mv(AGENT_B, &i1, "in_progress", "in_review", "T08");
    s.ok(e);
    let e = s.ev(AGENT_B, "claim.released", Some(&i1), json!({"reason": "done"}));
    s.ok(e);
    let e = s.findings(&i1, "run-r5", "sha-main-011", &[], &["fp:a1", "fp:a2"]);
    s.ok(e);
    let e = s.evidence(&i1, "run-r5", "sha-main-011", "Deploy", "full", "exact", vec![pass("fp:a1", "pass"), pass("fp:a2", "pass")]);
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("node.closed@{}", i1)]);
    assert_eq!(s.log.node(&i1).unwrap().close_history.len(), 1);
    // the expiring key is past its expires_at now
    let e = s.ev(AGENT_EXPIRING, "note.added", Some(&epic), json!({"layer": "working", "text": "too late"}));
    s.no("expired actor key", e, RejectReason::ActorExpired);

    // ---- I2: lease lapse; the lapse rule in_progress → ready ----
    s.tick(10);
    let c = s.claim(AGENT_B, &i2, "fix", Some(600));
    let claim_i2 = s.ok(c).id().to_string();
    let e = s.mv(AGENT_B, &i2, "ready", "in_progress", "T03");
    s.ok(e);
    s.tick(298);
    let e = s.ev_with(AGENT_B, "claim.renewed", Some(&i2), json!({"progress": "reproducing"}), &[("e", &claim_i2)]);
    s.ok(e);
    let e = s.ev_with(AGENT_C, "claim.renewed", Some(&i2), json!({}), &[("e", &claim_i2)]);
    s.no("renew by non-claimant", e, RejectReason::NotClaimant);
    let swept = s.log.sweep(s.now);
    assert!(swept.is_empty(), "nothing lapsed yet");
    s.tick(601);
    let swept = s.log.sweep(s.now);
    assert_eq!(swept.len(), 1, "claim.expired only (no working note in 0.2)");
    assert_eq!(s.state_of(&i2), "ready", "lapse rule: in_progress → ready");
    let again = s.log.sweep(s.now + 60);
    assert!(again.is_empty(), "debounce: one claim.expired per claim");
    s.tick(1);
    let e = s.ev_with(AGENT_B, "claim.renewed", Some(&i2), json!({"progress": "late"}), &[("e", &claim_i2)]);
    s.no("late renewal after expiry", e, RejectReason::LeaseLapsed);
    let c = s.claim(AGENT_C, &i2, "fix", None);
    s.ok(c);
    let e = s.mv(AGENT_C, &i2, "ready", "in_progress", "T03");
    s.ok(e);

    // ---- I3: split with inline children ----
    s.tick(5);
    let i3a = s.node_id();
    let i3b = s.node_id();
    let e = s.ev(AGENT_A, "node.split", Some(&i3), json!({"into": [{"node_id": i3a, "title": "Weak password policy: length", "covers": ["fp:c1", "fp:c9"]}]}));
    s.no("split with fp not in parent", e, RejectReason::SplitNotPartition);
    let e = s.ev(AGENT_A, "node.split", Some(&i3), json!({"into": [{"node_id": i4, "title": "collides with an existing node", "covers": ["fp:c1"]}]}));
    s.no("split child id already exists", e, RejectReason::DuplicateNode);
    let e = s.ev(AGENT_A, "node.split", Some(&i3), json!({"into": [{"node_id": i3a, "title": "Weak password policy: length", "covers": ["fp:c1", "fp:c2"]}, {"node_id": i3b, "title": "Weak password policy: breach list", "severity": "low", "covers": ["fp:c3"]}]}));
    s.ok(e);
    assert!(s.log.node(&i3).unwrap().covers.is_empty());
    assert_eq!(s.log.node(&i3a).unwrap().split_from.as_deref(), Some(i3.as_str()));
    assert_eq!(s.log.node(&i3a).unwrap().parent.as_deref(), Some(epic.as_str()), "children inherit the parent's parent");
    assert_eq!(s.log.node(&i3b).unwrap().covers.len(), 1);
    let e = s.ev(AGENT_A, "node.closed", Some(&i3), json!({"outcome": "cancelled", "cancel": {"reason": "split into two issues"}}));
    s.ok(e);

    // ---- I4 merged into I5; I7 cannot be cancelled with live covers ----
    let e = s.ev(AGENT_B, "node.merged", Some(&i4), json!({"into": i5}));
    s.ok(e);
    assert_eq!(s.log.node(&i5).unwrap().covers.len(), 2);
    let e = s.ev(AGENT_B, "note.added", Some(&i4), json!({"layer": "summary", "text": "Same root cause as the API CSRF issue."}));
    s.ok(e);
    let e = s.ev(AGENT_B, "note.added", Some(&i4), json!({"layer": "working", "text": "late working note"}));
    s.no("working note on closed node", e, RejectReason::NodeClosed);
    let e = s.ev(AGENT_A, "node.closed", Some(&i7), json!({"outcome": "cancelled", "cancel": {"reason": "noise"}}));
    s.no("cancel issue with live covers", e, RejectReason::HasLiveCovers);
    let e = s.ev(STEWARD, "node.updated", Some(&i7), json!({"patch": {"disposition": "suppressed"}, "reason": "verbose errors are intended in the dev build"}));
    s.ok(e);
    let e = s.ev(AGENT_A, "node.updated", Some(&i7), json!({"patch": {"disposition": "suppressed"}}));
    s.no("agent sets disposition", e, RejectReason::FieldNotOwned);

    // ---- I6: steward override, later regressed ----
    s.tick(20);
    let e = s.ev(PERSON, "node.closed", Some(&i6), json!({"outcome": "done", "override": {"reason": "rotated the secret out of band", "policy_clause": "close-policy §5 override"}}));
    s.no("person override", e, RejectReason::DoneRequiresEvidence);
    let e = s.ev(STEWARD, "node.closed", Some(&i6), json!({"outcome": "done", "override": {"reason": "rotated the secret out of band; code path removed", "policy_clause": "close-policy §5 override"}, "closed_at": {"sha": "sha-main-004", "at": s.now}}));
    s.ok(e);
    assert_eq!(s.log.node(&i6).unwrap().closed.as_ref().unwrap().mode, "override");
    s.tick(100);
    let e = s.findings(&i6, "run-r6", "sha-main-012", &["fp:f1"], &[]);
    let a = s.ok(e);
    assert_eq!(a.reactions().len(), 1, "override close regresses like any other");
    assert_eq!(s.state_of(&i6), "ready");

    // ---- I8 blocks I9; I8 closes by reaction ----
    let e = s.ev(AGENT_A, "node.linked", Some(&i8), json!({"edge": "blocks", "to": i9}));
    s.ok(e);
    let e = s.ev(AGENT_A, "node.linked", Some(&i8), json!({"edge": "depends", "to": i9}));
    s.no("unknown edge", e, RejectReason::InvalidEdge);
    let e = s.claim(AGENT_B, &i9, "fix", None);
    s.no("claim dependency-blocked node", e, RejectReason::NotClaimable);
    assert!(!s.log.next(None, 50, None, s.now).iter().any(|v| v["node"] == i9));
    let c = s.claim(AGENT_A, &i8, "fix", None);
    s.ok(c);
    let e = s.mv(AGENT_A, &i8, "ready", "in_progress", "T03");
    s.ok(e);
    let e = s.mv(AGENT_A, &i8, "in_progress", "in_review", "T08");
    s.ok(e);
    let e = s.ev(AGENT_A, "claim.released", Some(&i8), json!({"reason": "done"}));
    s.ok(e);
    let e = s.findings(&i8, "run-r7", "sha-main-013", &[], &["fp:h1"]);
    s.ok(e);
    let e = s.evidence(&i8, "run-r7", "sha-main-013", "Build", "full", "exact", vec![pass("fp:h1", "pass")]);
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("node.closed@{}", i8)]);
    assert!(s.log.next(None, 50, None, s.now).iter().any(|v| v["node"] == i9), "I9 claimable once its blocker is done");
    let c = s.claim(AGENT_B, &i9, "triage", None);
    s.ok(c);

    // ---- I10: handoff; claimable(viewer) honours the grace ----
    s.tick(5);
    let c = s.claim(AGENT_A, &i10, "fix", None);
    s.ok(c);
    let e = s.ev(AGENT_A, "claim.released", Some(&i10), json!({"reason": "handoff", "to": AGENT_B}));
    s.no("handoff without p tag", e, RejectReason::MissingTag);
    let e = s.ev_with(AGENT_A, "claim.released", Some(&i10), json!({"reason": "handoff", "to": AGENT_B}), &[("p", AGENT_B)]);
    s.ok(e);
    assert!(!s.log.next(None, 50, Some(AGENT_C), s.now).iter().any(|v| v["node"] == i10), "next(viewer=C) hides a node in B's grace");
    assert!(s.log.next(None, 50, Some(AGENT_B), s.now).iter().any(|v| v["node"] == i10), "next(viewer=B) lists it");
    let e = s.claim(AGENT_C, &i10, "fix", None);
    s.no("claim during handoff grace by third party", e, RejectReason::HandoffPending);
    let c = s.claim(AGENT_B, &i10, "fix", None);
    let claim_i10 = s.ok(c).id().to_string();
    let e = s.ev_with(AGENT_B, "claim.renewed", Some(&i10), json!({"lease_s": 7200}), &[("e", &claim_i10)]);
    s.no("renew beyond max lease", e, RejectReason::LeaseTooLong);
    let e = s.ev_with(AGENT_B, "claim.renewed", Some(&i10), json!({"lease_s": 3600, "progress": "picked up from alpha"}), &[("e", "deadbeef")]);
    s.no("renew referencing wrong claim", e, RejectReason::ClaimMismatch);
    let e = s.ev_with(AGENT_B, "claim.renewed", Some(&i10), json!({"lease_s": 3600, "progress": "picked up from alpha"}), &[("e", &claim_i10)]);
    s.ok(e);

    // ---- I11: every non-evidence path to done is rejected ----
    s.tick(5);
    let e = s.mv(AGENT_A, &i11, "ready", "done", "T99");
    s.no("done path: state.transitioned to done", e, RejectReason::DoneRequiresEvidence);
    let e = s.mv(STEWARD, &i11, "ready", "done", "T99");
    s.no("done path: steward state.transitioned to done", e, RejectReason::DoneRequiresEvidence);
    let e = s.mv(AGENT_A, &i11, "ready", "cancelled", "T99");
    s.no("done path: state.transitioned to cancelled", e, RejectReason::DoneRequiresEvidence);
    let e = s.mv(AGENT_A, &i11, "ready", "claimed", "T99");
    s.no("state.transitioned to claimed (not a state in 0.2)", e, RejectReason::InvalidValue);
    let e = s.ev(AGENT_A, "node.closed", Some(&i11), json!({"outcome": "done", "cancel": {"reason": "fixed it"}}));
    s.no("done path: agent done with cancel{}", e, RejectReason::DoneRequiresEvidence);
    let e = s.ev(AGENT_A, "node.closed", Some(&i11), json!({"outcome": "done", "evidence": {"run_id": "run-r1", "covered": ["fp:k1"]}}));
    s.no("done path: agent done with evidence", e, RejectReason::DoneRequiresEvidence);
    let e = s.ev(PERSON, "node.closed", Some(&i11), json!({"outcome": "done", "evidence": {"run_id": "run-r1", "covered": ["fp:k1"]}}));
    s.no("done path: person done with evidence", e, RejectReason::DoneRequiresEvidence);
    let e = s.ev(ADAPTER, "node.closed", Some(&i11), json!({"outcome": "done", "evidence": {"run_id": "run-r1"}}));
    s.no("done path: adapter close", e, RejectReason::RoleNotAllowed);
    let e = s.ev(AGENT_A, "node.updated", Some(&i11), json!({"patch": {"state": "done"}}));
    s.no("done path: patch state", e, RejectReason::FieldNotOwned);
    let e = s.ev(SYSTEM, "node.closed", Some(&i11), json!({"outcome": "done", "evidence": {"run_id": "run-r1", "covered": ["fp:k1"]}}));
    s.no("done path: system close on run that still sees the fp", e, RejectReason::CloseRuleUnmet);
    let e = s.ev(SYSTEM, "node.closed", Some(&i11), json!({"outcome": "done", "unverified": {"system": "github", "external_state": "closed"}}));
    s.no("done path: system done(unverified) while the policy is in mode A", e, RejectReason::DoneRequiresEvidence);
    // runs that do not qualify: the reaction evaluates and leaves the issue open
    let e = s.findings(&i11, "run-r8", "sha-main-014", &[], &["fp:k1"]);
    s.ok(e);
    let e = s.evidence(&i11, "run-r8", "sha-main-014", "Build", "partial", "exact", vec![pass("fp:k1", "pass")]);
    let a = s.ok(e);
    assert!(a.reactions().is_empty());
    assert_eq!(s.log.close_with_run(&i11, Some("run-r8"), s.now).unwrap_err()["unmet"], "coverage_not_full");
    let e = s.findings(&i11, "run-r9", "sha-main-015", &[], &["fp:k1"]);
    s.ok(e);
    let e = s.evidence(&i11, "run-r9", "sha-main-015", "Build", "full", "unknown", vec![pass("fp:k1", "pass")]);
    s.ok(e);
    assert_eq!(s.log.close_with_run(&i11, Some("run-r9"), s.now).unwrap_err()["unmet"], "confidence_not_sufficient");
    let e = s.findings(&i11, "run-r10", "sha-main-016", &[], &["fp:k1"]);
    s.ok(e);
    let e = s.evidence(&i11, "run-r10", "sha-main-016", "Operate", "full", "exact", vec![pass("fp:k1", "pass")]);
    s.ok(e);
    assert_eq!(s.log.close_with_run(&i11, Some("run-r10"), s.now).unwrap_err()["unmet"], "stage_not_in_policy");
    let e = s.findings(&i11, "run-r11", "sha-main-017", &[], &["fp:k1"]);
    s.ok(e);
    assert_eq!(s.log.close_with_run(&i11, Some("run-r11"), s.now).unwrap_err()["unmet"], "no_evidence_attached_for_run");
    assert_eq!(s.log.close_with_run(&i11, None, s.now).unwrap_err()["unmet"], "no_qualifying_run");
    let e = s.ev(SYSTEM, "node.closed", Some(&i11), json!({"outcome": "done", "evidence": {"run_id": "run-r8", "covered": ["fp:k1"]}}));
    s.no("done path: system close on partial run", e, RejectReason::CloseRuleUnmet);
    assert_eq!(s.state_of(&i11), "ready");

    // ---- I12: transitions through blocked with a gate ----
    let e = s.mv(PERSON, &i12, "ready", "backlog", "T02");
    s.ok(e);
    let e = s.mv(AGENT_A, &i12, "backlog", "in_review", "T??");
    s.no("no policy row backlog->in_review", e, RejectReason::NoPolicyRow);
    let e = s.mv(AGENT_A, &i12, "backlog", "ready", "T01");
    s.ok(e);
    let e = s.mv(AGENT_A, &i12, "ready", "in_progress", "T03");
    s.no("in_progress without a claim (claimant_only row)", e, RejectReason::NoLiveClaim);
    let c = s.claim(AGENT_A, &i12, "fix", None);
    s.ok(c);
    let e = s.mv(AGENT_A, &i12, "ready", "in_progress", "T03");
    s.ok(e);
    let e = s.ev(AGENT_A, "state.transitioned", Some(&i12), json!({"from": "in_progress", "to": "in_review", "gate": {"kind": "approval", "ref": "APR-17"}}));
    s.no("gate on a non-blocked transition", e, RejectReason::InvalidValue);
    let e = s.ev(AGENT_A, "state.transitioned", Some(&i12), json!({"from": "in_progress", "to": "blocked", "gate": {"kind": "coffee", "ref": "APR-17"}}));
    s.no("unknown gate kind", e, RejectReason::InvalidValue);
    let e = s.ev(AGENT_A, "state.transitioned", Some(&i12), json!({"from": "in_progress", "to": "blocked", "reason": "needs security approval", "by_rule": "T04", "gate": {"kind": "approval", "ref": "APR-17"}}));
    s.ok(e);
    let e = s.ev(AGENT_A, "claim.released", Some(&i12), json!({"reason": "blocked"}));
    s.ok(e);
    assert_eq!(s.state_of(&i12), "blocked");
    assert!(s.log.node(&i12).unwrap().gate.is_some());
    let e = s.claim(AGENT_B, &i12, "fix", None);
    s.no("claim on a gated node", e, RejectReason::GateOpen);
    let e = s.mv(PERSON, &i12, "blocked", "ready", "T06");
    s.no("move out of blocked while the gate is open", e, RejectReason::GateOpen);
    let e = s.ev(PERSON, "gate.cleared", Some(&i12), json!({"ref": "APR-99"}));
    s.no("gate.cleared with the wrong ref", e, RejectReason::GateMismatch);
    let e = s.ev(AGENT_A, "gate.cleared", Some(&i12), json!({"ref": "APR-17"}));
    s.no("agent clears a gate", e, RejectReason::RoleNotAllowed);
    let e = s.ev(PERSON, "gate.cleared", Some(&i12), json!({"ref": "APR-17", "reason": "approved by security"}));
    s.ok(e);
    assert!(s.log.node(&i12).unwrap().gate.is_none());
    let e = s.ev(PERSON, "gate.cleared", Some(&i12), json!({"ref": "APR-17"}));
    s.no("gate.cleared twice", e, RejectReason::GateMismatch);
    let e = s.mv(PERSON, &i12, "blocked", "ready", "T06");
    s.ok(e);
    assert!(s.log.next(None, 50, None, s.now).iter().any(|v| v["node"] == i12));

    // ---- I13: field ownership, move, epic parent rules ----
    let e = s.ev(AGENT_A, "node.updated", Some(&i13), json!({"patch": {"title": "Audit log lacks user id on auth events", "severity": "medium"}, "reason": "clarified"}));
    s.ok(e);
    let e = s.ev(ADAPTER, "node.updated", Some(&i13), json!({"patch": {"labels": ["security", "auth"]}}));
    s.ok(e);
    let e = s.ev(ADAPTER, "node.updated", Some(&i13), json!({"patch": {"title": "renamed in github"}}));
    s.no("adapter writes a native field", e, RejectReason::FieldNotOwned);
    let e = s.ev(AGENT_A, "node.updated", Some(&i13), json!({"patch": {"labels": ["mine"]}}));
    s.no("agent writes a github field", e, RejectReason::FieldNotOwned);
    let e = s.ev(AGENT_A, "node.updated", Some(&i13), json!({"patch": {"kind": "epic"}}));
    s.no("kind change outside issue<->task", e, RejectReason::InvalidValue);
    let e = s.ev(AGENT_A, "node.moved", Some(&i13), json!({"parent": epic2}));
    s.ok(e);
    let e = s.ev(AGENT_A, "node.moved", Some(&epic), json!({"parent": i13}));
    s.no("cycle", e, RejectReason::Cycle);
    let e = s.ev(ADAPTER, "node.created", Some("tk_01JBADAPTER0000000000000"), json!({"kind": "issue", "title": "from github", "origin": {"source": "person"}}));
    s.no("adapter create without adapter origin", e, RejectReason::RoleNotAllowed);
    let e = s.ev(ADAPTER, "claim.taken", Some(&i13), json!({"intent": "fix"}));
    s.no("adapter claims", e, RejectReason::RoleNotAllowed);

    // ---- chatty key: 2 events per minute ----
    let e = s.ev(AGENT_CHATTY, "note.added", Some(&i13), json!({"layer": "working", "text": "ping 1"}));
    s.ok(e);
    let e = s.ev(AGENT_CHATTY, "note.added", Some(&i13), json!({"layer": "working", "text": "ping 2"}));
    s.ok(e);
    let e = s.ev(AGENT_CHATTY, "note.added", Some(&i13), json!({"layer": "working", "text": "ping 3"}));
    s.no("third event of a 2/min key", e, RejectReason::RateLimited);

    // ---- open-claims cap (from the fold): C holds I2; takes two more; the fourth is refused ----
    let c = s.claim(AGENT_C, &i5, "triage", None);
    s.ok(c);
    let c = s.claim(AGENT_C, &i3a, "fix", None);
    s.ok(c);
    let e = s.claim(AGENT_C, &i3b, "fix", None);
    s.no("fourth open claim", e, RejectReason::TooManyOpenClaims);
    let e = s.claim(AGENT_A, &i3b, "fix", Some(9000));
    s.no("lease over max", e, RejectReason::LeaseTooLong);

    // ---- C2: external closed without merge → cancelled by the system; C3: deviation blocks close ----
    let c2 = s.node_id();
    let e = s.ev(AGENT_B, "node.created", Some(&c2), json!({"kind": "change", "title": "Attempt: TLS floor via nginx", "for": [i11], "pr": {"host": "github.com", "owner": "example", "repo": "service", "number": 57}, "base_sha": sha1, "head_sha": "sha-pr57-001", "origin": {"source": "agent", "ref": "agent-beta"}}));
    s.ok(e);
    let e = s.external(&c2, "opened", "sha-pr57-001", None, 57);
    s.ok(e);
    let e = s.ev(AGENT_B, "node.closed", Some(&c2), json!({"outcome": "cancelled", "cancel": {"reason": "wrong approach"}}));
    s.no("agent cancels a change", e, RejectReason::RoleNotAllowed);
    let e = s.external(&c2, "closed", "sha-pr57-001", None, 57);
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("node.closed@{}", c2)], "external closed without merge cancels the change");
    assert_eq!(s.state_of(&c2), "cancelled");
    assert_eq!(s.state_of(&i11), "ready", "the linked issue stays open");
    let e = s.ev(ADAPTER, "external.state_changed", Some(&c2), json!({"system": "github", "from": "open", "to": "closed", "actor": "octocat", "at": s.now}));
    s.ok(e); // allowed on a closed node; no-op
    let c3 = s.node_id();
    let e = s.ev(AGENT_B, "node.created", Some(&c3), json!({"kind": "change", "title": "Reject TLS < 1.2", "for": [i11], "pr": {"host": "github.com", "owner": "example", "repo": "service", "number": 58}, "base_sha": sha1, "head_sha": "sha-pr58-001", "origin": {"source": "agent", "ref": "agent-beta"}}));
    s.ok(e);
    let e = s.external(&c3, "opened", "sha-pr58-001", None, 58);
    s.ok(e);
    let e = s.external(&c3, "merged", "sha-pr58-001", Some("sha-main-020"), 58);
    s.ok(e);
    let e = s.evidence(&c3, "run-r12", "sha-main-020", "Build", "full", "exact", vec![pass("acc:tls-floor", "deviation")]);
    let a = s.ok(e);
    assert!(a.reactions().is_empty(), "a deviation keeps the change open");
    assert_eq!(s.state_of(&c3), "verifying");
    assert_eq!(s.log.close_with_run(&c3, Some("run-r12"), s.now).unwrap_err()["unmet"], "deviations_on_acceptance");

    // ---- I14: max_hold (8 h) with a 1 h lease renewed every 50 min ----
    s.tick(5);
    // C holds I2, I5, I3a: a fourth claim would hit the cap, so I5 is released (abandoned: the
    // lapse rule applies, but I5 is `ready`, so nothing moves)
    let e = s.ev(AGENT_C, "claim.released", Some(&i5), json!({"reason": "abandoned"}));
    s.ok(e);
    assert_eq!(s.state_of(&i5), "ready");
    let c = s.claim(AGENT_C, &i14, "fix", Some(3600));
    let claim_i14 = s.ok(c).id().to_string();
    for k in 0..8u32 {
        s.tick(3000);
        let e = s.ev_with(AGENT_C, "claim.renewed", Some(&i14), json!({"progress": format!("hour {}", k + 1)}), &[("e", &claim_i14)]);
        s.ok(e);
    }
    s.tick(3000);
    let e = s.ev_with(AGENT_C, "claim.renewed", Some(&i14), json!({"progress": "one more"}), &[("e", &claim_i14)]);
    s.no("renewal past max_hold_s", e, RejectReason::MaxHold);
    let e = s.ev(AGENT_C, "claim.released", Some(&i14), json!({"reason": "abandoned"}));
    s.ok(e);

    // ---- batch 2: six more issues from run r13; a sweep storm; a second change ----
    s.tick(120);
    let _ = s.log.sweep(s.now); // older claims whose leases ran out while the clock advanced
    let sha13 = "sha-main-021";
    let specs2: Vec<(&str, &str, Vec<&str>)> = vec![
        ("MFA bypass via recovery code", "critical", vec!["fp:o1"]),
        ("OAuth state not validated", "high", vec!["fp:p1", "fp:p2"]),
        ("Session not rotated on privilege change", "high", vec!["fp:q1"]),
        ("Bcrypt cost too low", "medium", vec!["fp:r1"]),
        ("Login form autocomplete on", "low", vec!["fp:s1"]),
        ("Refresh token never expires", "high", vec!["fp:t1"]),
    ];
    let mut b2 = vec![];
    for (title, sev, covers) in &specs2 {
        let id = s.issue(title, sev, covers, Some(epic.as_str()), "run-r13", sha13);
        b2.push(id);
    }
    let (i15, i16, i17, i18, i19, i20) = (b2[0].clone(), b2[1].clone(), b2[2].clone(), b2[3].clone(), b2[4].clone(), b2[5].clone());
    for (agent, id) in [(AGENT_A, &i15), (AGENT_A, &i16), (AGENT_B, &i17), (PERSON, &i18)] {
        let c = s.claim(agent, id, "fix", Some(300));
        s.ok(c);
    }
    let claim_i15 = s.log.node(&i15).unwrap().claim.as_ref().unwrap().claim_event.clone();
    let claim_i17 = s.log.node(&i17).unwrap().claim.as_ref().unwrap().claim_event.clone();
    s.tick(100);
    let e = s.ev_with(AGENT_A, "claim.renewed", Some(&i15), json!({"progress": "found it"}), &[("e", &claim_i15)]);
    s.ok(e);
    let e = s.ev_with(AGENT_B, "claim.renewed", Some(&i17), json!({"progress": "writing test"}), &[("e", &claim_i17)]);
    s.ok(e);
    s.tick(250);
    let swept = s.log.sweep(s.now);
    let expired_nodes = |swept: &Vec<crate::work::envelope::StoredEvent>| -> Vec<String> { swept.iter().filter(|e| e.event.event_type() == Some("claim.expired")).map(|e| e.event.node_id().unwrap().to_string()).collect() };
    let ex = expired_nodes(&swept);
    assert!(ex.contains(&i16) && ex.contains(&i18) && !ex.contains(&i15) && !ex.contains(&i17), "the two unrenewed claims lapse first: {:?}", ex);
    s.tick(100);
    let swept = s.log.sweep(s.now);
    let ex = expired_nodes(&swept);
    assert!(ex.contains(&i15) && ex.contains(&i17), "the renewed two lapse later: {:?}", ex);
    for id in [&i15, &i16, &i17, &i18] {
        assert_eq!(s.state_of(id), "ready");
    }
    // reclaim and finish I15 and I17 (closes are reactions)
    for (agent, id, fp, run, sha) in [(AGENT_A, &i15, "fp:o1", "run-r14", "sha-main-022"), (AGENT_B, &i17, "fp:q1", "run-r15", "sha-main-023")] {
        let c = s.claim(agent, id, "fix", None);
        s.ok(c);
        let e = s.mv(agent, id, "ready", "in_progress", "T03");
        s.ok(e);
        let e = s.ev(agent, "note.added", Some(id), json!({"layer": "working", "text": format!("second attempt on {}", id)}));
        s.ok(e);
        let e = s.mv(agent, id, "in_progress", "in_review", "T08");
        s.ok(e);
        let e = s.ev(agent, "claim.released", Some(id), json!({"reason": "done"}));
        s.ok(e);
        let e = s.findings(id, run, sha, &[], &[fp]);
        s.ok(e);
        let e = s.evidence(id, run, sha, "Build", "full", "exact", vec![pass(fp, "pass")]);
        let a = s.ok(e);
        assert_eq!(a.reactions().len(), 1, "closes by reaction");
    }
    // I16 still seen on a later run: nothing closes
    let e = s.findings(&i16, "run-r14", "sha-main-022", &["fp:p1", "fp:p2"], &[]);
    s.ok(e);
    let e = s.evidence(&i16, "run-r14", "sha-main-022", "Build", "full", "exact", vec![pass("fp:p1", "deviation"), pass("fp:p2", "deviation")]);
    s.ok(e);
    assert_eq!(s.log.close_with_run(&i16, Some("run-r14"), s.now).unwrap_err()["unmet"], "covers_not_all_gone");
    // I18 triage: severity raised by the agent, then released
    let c = s.claim(AGENT_A, &i18, "triage", Some(600));
    s.ok(c);
    let e = s.ev(AGENT_A, "node.updated", Some(&i18), json!({"patch": {"severity": "high", "priority": "p2"}, "reason": "cost 4 is trivially brute-forced"}));
    s.ok(e);
    let e = s.ev(AGENT_A, "claim.released", Some(&i18), json!({"reason": "done"}));
    s.ok(e);
    // I19: pins and supersession; needs_input release (the fold gates the node human_input);
    // external.state_changed in mode A (no run → stays open)
    let e = s.ev(AGENT_B, "context.pinned", Some(&i19), json!({"text": "Low priority; UX owns the login form."}));
    let pin1 = s.ok(e).id().to_string();
    let e = s.ev(AGENT_B, "context.pinned", Some(&i19), json!({"text": "Low priority; UX owns the login form. Do not touch before the redesign lands.", "supersedes": pin1}));
    s.ok(e);
    let c = s.claim(AGENT_B, &i19, "fix", None);
    let i19_claim = c.id.clone();
    s.ok(c);
    let e = s.ev(AGENT_B, "note.added", Some(&i19), json!({"layer": "working", "text": "Which form library will the redesign use? Blocked on UX."}));
    s.ok(e);
    let e = s.ev(AGENT_B, "claim.released", Some(&i19), json!({"reason": "needs_input"}));
    s.ok(e);
    assert_eq!(s.state_of(&i19), "blocked", "needs_input moves the node to blocked (T05 ready → blocked)");
    let g = s.log.node(&i19).unwrap().gate.clone().expect("a human_input gate");
    assert_eq!((g.kind.as_str(), g.ref_.as_str(), g.opened_by.as_str()), ("human_input", crate::work::types::needs_input_gate_ref(&i19_claim).as_str(), AGENT_B));
    assert_eq!(s.log.node(&i19).unwrap().last_claim_end.as_ref().unwrap().reason.as_deref(), Some("needs_input"));
    assert!(!s.log.next(None, 50, None, s.now).iter().any(|v| v["node"] == i19), "gated: not claimable");
    let e = s.ev(ADAPTER, "external.state_changed", Some(&i19), json!({"system": "github", "from": "open", "to": "closed", "actor": "ux-lead", "ref": "example/service#104", "reason": "not_planned", "at": s.now}));
    let a = s.ok(e);
    assert!(a.reactions().is_empty(), "mode A: evaluation finds no qualifying run; nothing closes");
    assert_eq!(s.state_of(&i19), "blocked");
    assert_eq!(s.log.node(&i19).unwrap().external_state.as_ref().unwrap().to, "closed");
    // I20 link/unlink
    let e = s.ev(AGENT_B, "node.linked", Some(&i20), json!({"edge": "relates", "to": i19}));
    s.ok(e);
    let e = s.ev(AGENT_B, "node.unlinked", Some(&i20), json!({"edge": "relates", "to": i19}));
    s.ok(e);
    let e = s.ev(AGENT_B, "node.linked", Some(&i20), json!({"edge": "relates", "to": i2}));
    s.ok(e);
    // a second change, for I2 (C's claim on I2 lapsed in the sweep storm; C reclaims)
    let c = s.claim(AGENT_C, &i2, "fix", None);
    s.ok(c);
    let e = s.mv(AGENT_C, &i2, "ready", "in_progress", "T03");
    s.ok(e);
    let c4 = s.node_id();
    let e = s.ev(AGENT_C, "node.created", Some(&c4), json!({"kind": "change", "title": "Rotate session id on login", "for": [i2], "pr": {"host": "github.com", "owner": "example", "repo": "service", "number": 61}, "base_sha": sha13, "head_sha": "sha-pr61-001", "origin": {"source": "agent", "ref": "agent-gamma"}}));
    s.ok(e);
    let e = s.external(&c4, "opened", "sha-pr61-001", None, 61);
    s.ok(e);
    let e = s.external(&c4, "review_requested", "sha-pr61-001", None, 61);
    s.ok(e);
    let e = s.external(&c4, "synchronized", "sha-pr61-002", None, 61);
    s.ok(e);
    let e = s.mv(AGENT_C, &i2, "in_progress", "in_review", "T08");
    s.ok(e);
    let e = s.ev(AGENT_C, "claim.released", Some(&i2), json!({"reason": "done"}));
    s.ok(e);
    // the issue's qualifying run arrives before the change is merged: no close yet
    let e = s.findings(&i2, "run-r16", "sha-main-024", &[], &["fp:b1"]);
    s.ok(e);
    let e = s.evidence(&i2, "run-r16", "sha-main-024", "Build", "full", "exact", vec![pass("fp:b1", "pass")]);
    let a = s.ok(e);
    assert!(a.reactions().is_empty());
    let e = s.external(&c4, "merged", "sha-pr61-002", Some("sha-main-024"), 61);
    s.ok(e);
    let e = s.evidence(&c4, "run-r16", "sha-main-024", "Build", "full", "exact", vec![pass("acc:session-rotates", "pass")]);
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("node.closed@{}", c4), format!("node.closed@{}", i2)], "the last linked change closing closes the issue");
    let e = s.ev(AGENT_C, "note.added", Some(&i2), json!({"layer": "summary", "text": "Session id now rotates on login; gone on run-r16."}));
    s.ok(e);

    // ---- registry rotation + params change: retire gamma, add delta, default lease 600 ----
    let mut doc2 = base_doc.clone();
    doc2.actors.remove(AGENT_C);
    doc2.actors.insert(AGENT_D.into(), crate::signed::Actor::new("agent", "agent-delta").with_limits(600, 3).with_owner(PERSON));
    doc2.params = Some(json!({"default_lease_s": 600}));
    let e = s.ev(AGENT_D, "note.added", Some(&i20), json!({"layer": "working", "text": "not yet registered"}));
    s.no("key not yet in the registry", e, RejectReason::UnknownActor);
    let e = s.policy_set(&doc2, None);
    s.ok(e);
    let e = s.ev(AGENT_C, "note.added", Some(&i20), json!({"layer": "working", "text": "retired key"}));
    s.no("retired key after policy_set", e, RejectReason::UnknownActor);
    let gamma_old = s.log.events.iter().rev().find(|e| e.event.pubkey == AGENT_C).unwrap().event.clone();
    s.resend("retired key's old event is still idempotent", &gamma_old);
    let c = s.claim(AGENT_D, &i20, "fix", None);
    let a = s.ok(c);
    let _ = a;
    assert_eq!(s.log.node(&i20).unwrap().claim.as_ref().unwrap().lease_s, 600, "policy_set params change the default lease");
    let e = s.ev(AGENT_D, "note.added", Some(&i20), json!({"layer": "working", "text": "new key, same backlog"}));
    s.ok(e);
    assert_eq!(s.log.verify_history().map(|_| ()), Ok(()), "history re-verifies under per-seq registries");

    // ---- forward compatibility ----
    // A newer minor's optional field: this reader's log refuses unknown top-level fields, so the
    // event is appended by a service that accepted it (the newer minor) and the fold ignores the
    // field. The two probes below (`weight`, `meta`) likewise.
    let e = s.ev(AGENT_A, "claim.taken", Some(&i3b), json!({"intent": "fix", "on_sha": sha1, "priority_hint": 3, "lease_s": 600}));
    let release_claim = e.clone();
    s.log.accept_unknown_fields = true;
    s.ok(e); // unknown optional field ignored by the fold
    s.log.accept_unknown_fields = false;
    s.resendable.push(("claim with extra field".into(), release_claim.clone()));
    let e = s.ev(AGENT_A, "note.added", Some(&i3b), json!({"layer": "working", "text": "v2 event"}));
    let e = s.keys.sign(EventBuilder::new(&e.pubkey, e.created_at, "note.added", PROJECT, e.client_id().unwrap()).node(&i3b).schema_major("2").content(json!({"layer": "working", "text": "v2 event"})).build());
    s.no("major bump rejected", e, RejectReason::UnsupportedSchemaMajor);
    let e = s.ev(AGENT_A, "note.reacted", Some(&i3b), json!({"emoji": "+1"}));
    s.no("unknown type rejected at the service", e, RejectReason::UnknownType);
    // the same unknown type, appended by a newer minor of the service: the fold skips it
    s.log.accept_unknown_types = true;
    let e = s.ev(AGENT_A, "note.reacted", Some(&i3b), json!({"emoji": "+1"}));
    s.ok(e);
    s.log.accept_unknown_types = false;
    assert_eq!(s.log.state.skipped.len(), 1);

    // ---- envelope negatives (at the log; crypto_valid marks which fail in a third-party verifier) ----
    let base = s.ev(AGENT_A, "note.added", Some(&i20), json!({"layer": "working", "text": "envelope probe", "weight": 600}));
    let sk = s.keys.by_pubkey(AGENT_A).unwrap().secret().clone();
    let flip_last = |st: &str| format!("{}{}", &st[..st.len() - 1], if st.ends_with('0') { "1" } else { "0" });
    let mut t = base.clone();
    t.sig = flip_last(&t.sig);
    s.no_crypto("sig tampered (last nibble)", t, RejectReason::BadSignature, false);
    let mut t = base.clone();
    t.content = t.content.replace("600", "601");
    s.no_crypto("content tampered, id stale", t, RejectReason::BadId, false);
    let mut t = base.clone();
    t.content = t.content.replace("600", "601");
    t.id = t.compute_id();
    s.no_crypto("content changed, id recomputed, old sig", t, RejectReason::BadSignature, false);
    let mut u = base.unsigned();
    u.kind = 7400;
    s.no("old kind 7400, validly signed", crate::signed::sign(u, &sk), RejectReason::WrongKind);
    let mut u = base.unsigned();
    u.content = r#"{"weight":600,"text":"envelope probe","layer":"working"}"#.into();
    s.no("content with unsorted keys", crate::signed::sign(u, &sk), RejectReason::ContentNotCanonical);
    let mut u = base.unsigned();
    u.content = r#"{"layer":"working","text":"envelope probe","weight":600.0}"#.into();
    s.no("integer spelled as a float", crate::signed::sign(u, &sk), RejectReason::ContentNotCanonical);
    let mut u = base.unsigned();
    u.tags.push(vec!["type".into(), "note".into()]);
    s.no("multi-letter tag name", crate::signed::sign(u, &sk), RejectReason::BadTag);
    let mut u = base.unsigned();
    u.tags.push(vec!["q".into(), "".into()]);
    s.no("tag with an empty value", crate::signed::sign(u, &sk), RejectReason::BadTag);
    let mut u = base.unsigned();
    u.tags.retain(|t| t[0] != "n");
    s.no("node event without n tag", crate::signed::sign(u, &sk), RejectReason::MissingTag);
    let mut u = base.unsigned();
    u.created_at = s.now + 901;
    s.no("created_at 901 s past received_at", crate::signed::sign(u, &sk), RejectReason::FutureTimestamp);
    let mut u = base.unsigned();
    u.created_at = s.now + 900;
    let at_limit = crate::signed::sign(u, &sk);
    s.log.accept_unknown_fields = true; // carries the forward-compatibility probe field `weight`
    s.ok(at_limit.clone()); // exactly at the skew limit is accepted
    s.log.accept_unknown_fields = false;
    let mut u = base.unsigned();
    u.content = r#"{"layer":"working","text":"same client id, other text"}"#.into();
    s.no("different event reusing the key's client id", crate::signed::sign(u, &sk), RejectReason::Duplicate);
    let e = s.ev(AGENT_A, "note.added", Some(&i20), json!({"layer": "working", "text": "naïve — \"quoted\" \\ back\tslash / 日本語 😀", "meta": {"z": 1, "a": [true, null, 0.5, -3], "m": {"k": ""}}}));
    s.log.accept_unknown_fields = true; // `meta` is a forward-compatibility probe field
    s.ok(e); // unicode + nested content: canonical form across languages
    s.log.accept_unknown_fields = false;

    // ---- resend ----
    let first = s.log.events[0].event.clone();
    s.resend("project.created", &first);
    let cl = s.resendable[0].1.clone();
    s.resend("I1 claim", &cl);
    // the field check precedes idempotency (like the type check): these resends need the newer
    // minor's setting; without it they are `unknown_field` (the strict-fields section below)
    s.log.accept_unknown_fields = true;
    s.resend("claim with extra field", &release_claim);
    s.resend("note at the skew limit", &at_limit);
    s.log.accept_unknown_fields = false;
    // a resend of the unknown-type event is a reject, not a duplicate: type check precedes idempotency
    let unknown = s.log.events.iter().rev().find(|e| e.event.event_type() == Some("note.reacted")).unwrap().event.clone();
    s.no("resend of unknown type hits the type check first", unknown, RejectReason::UnknownType);

    // ---- a few more working notes so the fixture has texture ----
    for (k, id) in [&i16, &i5, &i9, &i10, &i12, &i18].iter().enumerate() {
        let e = s.ev(if k % 2 == 0 { AGENT_D } else { AGENT_B }, "note.added", Some(id), json!({"layer": "working", "text": format!("note {} on {}", k, id)}));
        s.ok(e);
    }

    // ---- goals, appended so every earlier line, negative and assertion stays as it was ----
    goals_scenario(&mut s, &GoalCast { epic: &epic, epic2: &epic2, c3: &c3, i5: &i5, i6: &i6, i9: &i9, i10: &i10, i11: &i11, i12: &i12, i13: &i13, i14: &i14, i16: &i16, i18: &i18, i19: &i19 });

    // ---- core rules, appended after the goal section for the same reason ----
    core_rules_scenario(&mut s, &epic, &i16);
    // the org model, appended after the core-rules section
    let open_issue = org_scenario(&mut s);
    // strict top-level fields, appended after the org section
    unknown_fields_scenario(&mut s, &open_issue, &release_claim);
    // adapter provenance, appended after the strict-fields section
    provenance_scenario(&mut s, &open_issue);
    // needs_input gates and the claimant's wait_ended clear, appended after the provenance section
    needs_input_scenario(&mut s);
    // the return rows (T19, T20), appended after the needs_input section
    return_rows_scenario(&mut s);
    // released{blocked}, appended after the return-row section
    released_blocked_scenario(&mut s);
    // multi-repo (sharedcontext/1.1), appended after the released{blocked} section
    multi_repo_scenario(&mut s);
    s
}

/// Multi-repo projects (sharedcontext/1.1): the 1.1 shapes, recorded so the contract can pin them,
/// while the project ends as it began, with one active repository and the code-host key unscoped
/// (so a consumer that replays the fixture and adds keys sees no change). A second active
/// repository is refused while the code-host key has no `repo` (the guard), and so is an agent's
/// `project.repo_set`. The steward registers a second repository's key, scoped to it, and lists
/// that repository as archived; a node naming it is refused. An issue and a change name the primary
/// repository (`repo`), and the code-host key stamps `repo` on `ref.set` and
/// `change.external_event`. The second repository's key writing on the change is refused
/// `repo_out_of_scope`.
fn multi_repo_scenario(s: &mut Scenario) {
    s.tick(60);
    let service = json!({"host": "github.com", "owner": "example", "name": "service"});
    let web = json!({"host": "github.com", "owner": "example", "name": "web"});
    let adapter_web = s.keys.by_label("adapter-web").unwrap().pubkey().clone();

    // (a) the guard: the code-host key has no repo; an agent may not sign a repo_set either
    let e = s.ev(STEWARD, "project.repo_set", None, json!({"repo": web, "default_branch": "main", "state": "active"}));
    s.no("a second active repository while an adapter key has no repo", e, RejectReason::InvalidValue);
    let e = s.ev(AGENT_A, "project.repo_set", None, json!({"repo": web, "default_branch": "main", "state": "archived"}));
    s.no("project.repo_set by an agent", e, RejectReason::RoleNotAllowed);

    // (b) the steward registers the second repository's code-host key, scoped to it;
    // the existing key stays unscoped, read as "*" while one repository is active
    let mut doc = PolicyDoc { actors: s.log.current_registry().actors.clone(), params: None };
    let mut a = crate::signed::Actor::new("adapter", "github-adapter-web").with_limits(600, 0);
    a.repo = Some("github.com/example/web".into());
    doc.actors.insert(adapter_web.clone(), a);
    let e = s.policy_set(&doc, None);
    s.ok(e);

    // (c) the second repository listed as archived (listed, never removed, no new node on it), and
    // the primary's default branch restated, keyed by its repo key
    let e = s.ev(STEWARD, "project.repo_set", None, json!({"repo": web, "default_branch": "main", "state": "archived"}));
    s.ok(e);
    let e = s.ev(STEWARD, "project.repo_set", None, json!({"repo": service, "default_branch": "main", "state": "active"}));
    s.ok(e);
    let p = s.log.state.project.as_ref().unwrap();
    assert_eq!(p.repo_list().iter().map(|r| (r.key(), r.state.clone())).collect::<Vec<_>>(), vec![("github.com/example/service".into(), "active".into()), ("github.com/example/web".into(), "archived".into())]);
    let refused = s.node_id();
    let e = s.ev(PERSON, "node.created", Some(&refused), json!({"kind": "issue", "title": "An issue on the archived repository", "repo": web, "origin": {"source": "person", "ref": "triage"}}));
    s.no("a node on an archived repository", e, RejectReason::InvalidValue);

    // (d) an issue and its change naming the primary repository; the code-host key stamps repo
    let issue = s.node_id();
    let e = s.ev(PERSON, "node.created", Some(&issue), json!({"kind": "issue", "title": "Login page loses the return URL", "severity": "medium", "repo": service, "origin": {"source": "person", "ref": "triage"}}));
    s.ok(e);
    let change = s.node_id();
    let pr90 = json!({"host": "github.com", "owner": "example", "repo": "service", "number": 90});
    let e = s.ev(AGENT_A, "node.created", Some(&change), json!({"kind": "change", "title": "Keep the return URL through the login redirect", "for": [issue], "repo": service, "pr": pr90, "head_sha": "sha-pr90-001", "origin": {"source": "agent", "ref": "agent-alpha"}}));
    s.ok(e);
    let e = s.ev(ADAPTER, "ref.set", Some(&change), json!({"system": "github", "external_id": "example/service#90", "url": "https://github.com/example/service/pull/90", "fields_owned": [], "repo": service}));
    s.ok(e);
    let e = s.ev(ADAPTER, "change.external_event", Some(&change), json!({"system": "github", "event": "opened", "head_sha": "sha-pr90-001", "merge_sha": null, "at": s.now, "ref": "https://github.com/example/service/pull/90", "repo": service}));
    s.ok(e);

    // (e) the second repository's key may not write on a node of the primary repository
    let e = s.ev(&adapter_web, "change.external_event", Some(&change), json!({"system": "github", "event": "synchronized", "head_sha": "sha-pr90-002", "merge_sha": null, "at": s.now, "ref": "https://github.com/example/service/pull/90", "repo": service}));
    s.no("another repository's key relays this repository's pull request", e, RejectReason::RepoOutOfScope);
    let e = s.ev(&adapter_web, "ref.set", Some(&change), json!({"system": "github", "external_id": "example/service#90", "fields_owned": []}));
    s.no("another repository's key links a change on this repository", e, RejectReason::RepoOutOfScope);
    for n in [&issue, &change] {
        assert_eq!(s.log.node(n).unwrap().repo.as_ref().map(|r| r.key()).as_deref(), Some("github.com/example/service"));
    }
    assert!(s.log.current_registry().actors[ADAPTER].repo.is_none(), "the code-host key stays unscoped");
}

/// `claim.released{reason: blocked}` moves the node to `blocked` with no gate (gate kind none); the
/// log checked the move against the transition table at the release (T04 `in_progress → blocked`,
/// T05 `ready → blocked`), and the node is no longer claimable until someone moves it out (T06). A
/// node already `blocked` stays as it is (I12 above covers a gated one).
fn released_blocked_scenario(s: &mut Scenario) {
    s.tick(60);
    let params = s.log.effective_params();
    // (g) in_progress: the claimant gives up on a dependency it cannot see; the node goes blocked, no gate
    let n7 = s.issue("Audit log drops events under load", "high", &["fp:v7"], None, "run-r26", "sha-main-043");
    let c = s.claim(AGENT_B, &n7, "fix", None);
    s.ok(c);
    let e = s.mv(AGENT_B, &n7, "ready", "in_progress", "T03");
    s.ok(e);
    let e = s.ev(AGENT_B, "claim.released", Some(&n7), json!({"reason": "blocked"}));
    s.ok(e);
    let n = s.log.node(&n7).unwrap();
    assert_eq!((n.state.as_str(), n.gate.is_none(), n.claim.is_none()), ("blocked", true, true), "T04 in_progress → blocked, no gate");
    assert!(!s.log.state.claimable(&params, n));
    let e = s.claim(AGENT_D, &n7, "fix", None);
    s.no("claim on a node a blocked release moved to blocked", e, RejectReason::NotClaimable);

    // (h) ready: released blocked straight from a claimable state (T05); a person moves it back
    // (T06) and it is claimed again
    let n8 = s.issue("Rate limiter ignores proxy headers", "medium", &["fp:v8"], None, "run-r26", "sha-main-043");
    let c = s.claim(AGENT_A, &n8, "triage", None);
    s.ok(c);
    let e = s.ev(AGENT_A, "claim.released", Some(&n8), json!({"reason": "blocked"}));
    s.ok(e);
    assert_eq!(s.state_of(&n8), "blocked", "T05 ready → blocked");
    assert!(s.log.node(&n8).unwrap().gate.is_none());
    let e = s.mv(PERSON, &n8, "blocked", "ready", "T06");
    s.ok(e);
    let c = s.claim(AGENT_D, &n8, "fix", None);
    s.ok(c);
    let e = s.ev(AGENT_D, "claim.released", Some(&n8), json!({"reason": "done"}));
    s.ok(e);
    assert_eq!(s.state_of(&n8), "ready");

    // (i) already blocked (the claimant's own T05, no gate): the release changes no state
    let n9 = s.issue("Export job leaks temp files", "low", &["fp:v9"], None, "run-r26", "sha-main-043");
    let c = s.claim(AGENT_B, &n9, "fix", None);
    s.ok(c);
    let e = s.mv(AGENT_B, &n9, "ready", "blocked", "T05");
    s.ok(e);
    let e = s.ev(AGENT_B, "claim.released", Some(&n9), json!({"reason": "blocked"}));
    s.ok(e);
    let n = s.log.node(&n9).unwrap();
    assert_eq!((n.state.as_str(), n.gate.is_none(), n.claim.is_none()), ("blocked", true, true), "already blocked: unchanged");
}

/// The return rows: once the wait gate it opened from `verifying` or `in_review` is cleared, the
/// claimant moves the node back to that state (T19 `blocked → verifying`, T20 `blocked →
/// in_review`, claimant only), as an execution gateway does when a job leaves a wait; a key that
/// does not hold the claim may not (`not_claimant`).
fn return_rows_scenario(s: &mut Scenario) {
    use crate::work::types::WAIT_ENDED;
    s.tick(60);
    // (e) verifying: a verify job's review wait ends without a decision; the claimant clears its own
    // job gate and moves the node back (T19)
    let n5 = s.issue("Remember-me token never rotates", "medium", &["fp:v5"], None, "run-r25", "sha-main-042");
    let c = s.claim(AGENT_A, &n5, "verify", None);
    s.ok(c);
    let e = s.mv(AGENT_A, &n5, "ready", "in_progress", "T03");
    s.ok(e);
    let e = s.mv(AGENT_A, &n5, "in_progress", "verifying", "T12");
    s.ok(e);
    let jg = "job:job-0045/review";
    let e = s.gate(AGENT_A, &n5, "verifying", "approval", jg, "T17");
    s.ok(e);
    let e = s.ev(AGENT_A, "gate.cleared", Some(&n5), json!({"ref": jg, "reason": WAIT_ENDED}));
    s.ok(e);
    let e = s.mv(PERSON, &n5, "blocked", "verifying", "T19");
    s.no("a key without the claim moves the node back to verifying", e, RejectReason::NotClaimant);
    let e = s.mv(AGENT_A, &n5, "blocked", "verifying", "T19");
    s.ok(e);
    let n = s.log.node(&n5).unwrap();
    assert_eq!((n.state.as_str(), n.gate.is_none(), n.claim.as_ref().map(|c| c.holder.as_str())), ("verifying", true, Some(AGENT_A)), "T19 blocked → verifying");
    let e = s.ev(AGENT_A, "claim.released", Some(&n5), json!({"reason": "done"}));
    s.ok(e);

    // (f) in_review: a fix job asks for input; a person answers; the claimant moves the node back (T20)
    let n6 = s.issue("Email change skips re-authentication", "high", &["fp:v6"], None, "run-r25", "sha-main-042");
    let c = s.claim(AGENT_A, &n6, "fix", None);
    s.ok(c);
    let e = s.mv(AGENT_A, &n6, "ready", "in_progress", "T03");
    s.ok(e);
    let e = s.mv(AGENT_A, &n6, "in_progress", "in_review", "T08");
    s.ok(e);
    let jg = "job:job-0046/ask:fix";
    let e = s.gate(AGENT_A, &n6, "in_review", "human_input", jg, "T15");
    s.ok(e);
    let e = s.ev(PERSON, "gate.cleared", Some(&n6), json!({"ref": jg, "reason": "ask for the current password first"}));
    s.ok(e);
    let e = s.mv(AGENT_D, &n6, "blocked", "in_review", "T20");
    s.no("another agent moves the claimant's node back to in_review", e, RejectReason::NotClaimant);
    let e = s.mv(AGENT_A, &n6, "blocked", "in_review", "T20");
    s.ok(e);
    let n = s.log.node(&n6).unwrap();
    assert_eq!((n.state.as_str(), n.gate.is_none(), n.claim.as_ref().map(|c| c.holder.as_str())), ("in_review", true, Some(AGENT_A)), "T20 blocked → in_review");
    let e = s.ev(AGENT_A, "claim.released", Some(&n6), json!({"reason": "done"}));
    s.ok(e);
}

/// A `needs_input` release from `verifying` (row T17) gates the node `human_input` with ref
/// `claim:<claim id>`, and a person answers it; a node already gated (an execution gateway's own
/// pre-gate, written before the fold gated `needs_input`) keeps its gate; the claimant that opened
/// a `job:` gate clears it with `reason: wait_ended` while its claim is live; and the clears the
/// narrow rule refuses (another reason, another key, a gate that is not a `job:` gate, someone
/// else's `job:` gate, no live claim).
fn needs_input_scenario(s: &mut Scenario) {
    use crate::work::types::{needs_input_gate_ref, WAIT_ENDED};
    s.tick(60);
    let params = s.log.effective_params();
    // (a) needs_input from verifying: blocked{human_input, ref: claim:<claim id>}, answered by a person
    let n1 = s.issue("Session cookie without SameSite", "medium", &["fp:v1"], None, "run-r24", "sha-main-041");
    let c = s.claim(AGENT_A, &n1, "verify", None);
    let claim1 = c.id.clone();
    s.ok(c);
    let e = s.mv(AGENT_A, &n1, "ready", "in_progress", "T03");
    s.ok(e);
    let e = s.mv(AGENT_A, &n1, "in_progress", "verifying", "T12");
    s.ok(e);
    let e = s.ev(AGENT_A, "claim.released", Some(&n1), json!({"reason": "needs_input"}));
    s.ok(e);
    let n = s.log.node(&n1).unwrap();
    let g = n.gate.clone().expect("a human_input gate");
    assert_eq!((n.state.as_str(), g.kind.as_str(), g.ref_.as_str(), g.opened_by.as_str()), ("blocked", "human_input", needs_input_gate_ref(&claim1).as_str(), AGENT_A), "T17 verifying → blocked");
    assert!(!s.log.state.claimable(&params, n));
    let e = s.ev(PERSON, "gate.cleared", Some(&n1), json!({"ref": needs_input_gate_ref(&claim1), "reason": "SameSite=Lax: the sign-in callback is a top-level navigation"}));
    s.ok(e);
    let e = s.mv(PERSON, &n1, "blocked", "ready", "T06");
    s.ok(e);
    assert!(s.log.state.claimable(&params, s.log.node(&n1).unwrap()), "answered and moved back: claimable again");

    // (b) a node already gated keeps its gate: the pre-gate of an older execution gateway
    let n2 = s.issue("Logout keeps the refresh token", "high", &["fp:v2"], None, "run-r24", "sha-main-041");
    let c = s.claim(AGENT_A, &n2, "fix", None);
    s.ok(c);
    let pre = "job:job-0042/needs_input";
    let e = s.gate(AGENT_A, &n2, "ready", "human_input", pre, "T05");
    s.ok(e);
    let e = s.ev(AGENT_A, "claim.released", Some(&n2), json!({"reason": "needs_input"}));
    s.ok(e);
    let n = s.log.node(&n2).unwrap();
    assert_eq!((n.state.as_str(), n.gate.as_ref().map(|g| g.ref_.as_str()), n.gate_history.len()), ("blocked", Some(pre), 0), "no second gate");
    let e = s.ev(AGENT_A, "gate.cleared", Some(&n2), json!({"ref": pre, "reason": WAIT_ENDED}));
    s.no("claimant clears its job gate after its claim ended", e, RejectReason::NoLiveClaim);
    let e = s.ev(STEWARD, "gate.cleared", Some(&n2), json!({"ref": pre, "reason": "rotate the refresh token on logout"}));
    s.ok(e);
    let e = s.mv(PERSON, &n2, "blocked", "ready", "T06");
    s.ok(e);

    // (c) the claimant that opened a job: gate clears it when the job's wait ended
    let n3 = s.issue("Password hint shows its length", "low", &["fp:v3"], None, "run-r24", "sha-main-041");
    let c = s.claim(AGENT_A, &n3, "fix", None);
    s.ok(c);
    let e = s.mv(AGENT_A, &n3, "ready", "in_progress", "T03");
    s.ok(e);
    let jg = "job:job-0043/review";
    let e = s.gate(AGENT_A, &n3, "in_progress", "approval", jg, "T04");
    s.ok(e);
    let e = s.ev(AGENT_A, "gate.cleared", Some(&n3), json!({"ref": jg, "reason": "approved by myself"}));
    s.no("claimant clears its job gate with another reason", e, RejectReason::RoleNotAllowed);
    let e = s.ev(AGENT_D, "gate.cleared", Some(&n3), json!({"ref": jg, "reason": WAIT_ENDED}));
    s.no("another agent clears the claimant's job gate", e, RejectReason::NotClaimant);
    let e = s.ev(AGENT_A, "gate.cleared", Some(&n3), json!({"ref": jg, "reason": WAIT_ENDED}));
    s.ok(e);
    let n = s.log.node(&n3).unwrap();
    assert!(n.gate.is_none() && n.gate_history.last().map(|g| (g.ref_.as_str(), g.cleared_by.as_deref())) == Some((jg, Some(AGENT_A))));
    let e = s.mv(AGENT_A, &n3, "blocked", "in_progress", "T07");
    s.ok(e);
    let e = s.ev(AGENT_A, "claim.released", Some(&n3), json!({"reason": "abandoned"}));
    s.ok(e);

    // (d) what the narrow rule does not cover: a gate that is not a job: gate, someone else's job: gate
    let n4 = s.issue("Lockout counter resets on a new session", "medium", &["fp:v4"], None, "run-r24", "sha-main-041");
    let c = s.claim(AGENT_A, &n4, "fix", None);
    s.ok(c);
    let e = s.gate(AGENT_A, &n4, "ready", "human_input", "INPUT-31", "T05");
    s.ok(e);
    let e = s.ev(AGENT_A, "gate.cleared", Some(&n4), json!({"ref": "INPUT-31", "reason": WAIT_ENDED}));
    s.no("claimant clears a gate that is not a job gate", e, RejectReason::RoleNotAllowed);
    let e = s.ev(PERSON, "gate.cleared", Some(&n4), json!({"ref": "INPUT-31", "reason": "count per account, not per session"}));
    s.ok(e);
    let e = s.mv(AGENT_A, &n4, "blocked", "ready", "T06");
    s.ok(e);
    let other = "job:job-0044/review";
    let e = s.gate(PERSON, &n4, "ready", "approval", other, "T05");
    s.ok(e);
    let e = s.ev(AGENT_A, "gate.cleared", Some(&n4), json!({"ref": other, "reason": WAIT_ENDED}));
    s.no("claimant clears someone else's job gate", e, RejectReason::RoleNotAllowed);
    let e = s.ev(STEWARD, "gate.cleared", Some(&n4), json!({"ref": other, "reason": "approved"}));
    s.ok(e);
    let e = s.mv(PERSON, &n4, "blocked", "ready", "T06");
    s.ok(e);
    let e = s.ev(AGENT_A, "claim.released", Some(&n4), json!({"reason": "done"}));
    s.ok(e);
}

/// Adapter provenance: `external_status` (the tracker's raw status) and a `source` object (where
/// the update came from) on the external event types — a tracker status move and its inbound
/// watermark on an open issue, a PR opened on a new change — recorded read-only by the fold; and
/// the malformed shapes the log refuses.
fn provenance_scenario(s: &mut Scenario, issue: &str) {
    s.tick(60);
    let jira = |now: u64, id: &str| json!({"system": "jira", "via": "webhook", "id": id, "url": "https://tracker.example/browse/WG-9", "actor": "acct-5b10", "delivered_at": now});
    let e = s.ev(ADAPTER, "external.state_changed", Some(issue), json!({"system": "jira", "from": "ready", "to": "in_progress", "actor": "person-c", "ref": "wh-901", "external_status": "In Progress", "source": jira(s.now, "10931")}));
    s.ok(e);
    let e = s.ev(ADAPTER, "adapter.synced", Some(issue), json!({"system": "jira", "external_id": "10009", "direction": "in", "fields": ["status"], "external_version": "2026-10-25T16:01:00.000+0000", "source": jira(s.now, "10931")}));
    s.ok(e);
    let c = s.node_id();
    let e = s.ev(AGENT_A, "node.created", Some(&c), json!({"kind": "change", "title": "Carry provenance on external events", "for": [issue], "pr": {"host": "github.com", "owner": "example", "repo": "service", "number": 77}, "base_sha": "sha-base-77", "head_sha": "sha-pr77-001", "origin": {"source": "agent", "ref": "agent-alpha"}}));
    s.ok(e);
    let e = s.ev(ADAPTER, "change.external_event", Some(&c), json!({"system": "github", "event": "synchronized", "head_sha": "sha-pr77-002", "at": s.now, "ref": "https://github.com/example/service/pull/77", "external_status": "open", "source": {"system": "github", "via": "webhook", "id": "gh-delivery-77b", "url": "https://github.com/example/service/pull/77", "actor": "octo-dev", "delivered_at": s.now}}));
    s.ok(e);
    // malformed provenance
    let e = s.ev(ADAPTER, "external.state_changed", Some(issue), json!({"system": "jira", "to": "done", "external_status": "Done", "source": {"system": "github", "via": "webhook"}}));
    s.no("provenance: source names another system than the report", e, RejectReason::InvalidValue);
    let e = s.ev(ADAPTER, "external.state_changed", Some(issue), json!({"system": "jira", "to": "done", "source": {"system": "jira", "issue_key": "WG-9"}}));
    s.no("provenance: a key the source object does not define", e, RejectReason::InvalidValue);
    let e = s.ev(ADAPTER, "external.state_changed", Some(issue), json!({"system": "jira", "to": "done", "source": "jira"}));
    s.no("provenance: source is not an object", e, RejectReason::BadPayload);
    let e = s.ev(ADAPTER, "external.state_changed", Some(issue), json!({"system": "jira", "to": "done", "external_status": ""}));
    s.no("provenance: empty external_status", e, RejectReason::InvalidValue);
    let e = s.ev(ADAPTER, "change.external_event", Some(&c), json!({"system": "github", "event": "approved", "at": s.now, "source": {"system": "github", "via": "email"}}));
    s.no("provenance: unknown via", e, RejectReason::InvalidValue);
    let e = s.ev(ADAPTER, "external.state_changed", Some(issue), json!({"system": "jira", "to": "done", "source": {"system": "jira", "delivered_at": s.now + 3_600}}));
    s.no("provenance: delivered after the receipt", e, RejectReason::InvalidValue);
    let e = s.ev(ADAPTER, "adapter.synced", Some(issue), json!({"system": "jira", "external_id": "10009", "direction": "in", "fields": ["status"], "external_status": "Done"}));
    s.no("provenance: a watermark carries no status", e, RejectReason::UnknownField);
}

/// Strict top-level fields: unknown top-level fields are refused at the log (`unknown_field`),
/// unknown tags are ignored. One positive carrying an unknown single-letter tag, three negatives (a
/// work type, a resend of the forward-compatibility claim — the field check precedes idempotency —
/// and the flattened `project.profile_set`).
fn unknown_fields_scenario(s: &mut Scenario, node: &str, release_claim: &Event) {
    s.tick(60);
    // a client adds a NIP-12 hashtag (`t`): an unknown single-letter tag passes and the fold ignores it
    let e = s.ev_with(AGENT_A, "note.added", Some(node), json!({"layer": "working", "text": "tagged by the client; the log ignores the tag"}), &[("t", "triage")]);
    s.ok(e);
    let e = s.ev(AGENT_A, "note.added", Some(node), json!({"layer": "working", "text": "a field this reader does not define", "weight": 600}));
    s.no("unknown top-level field refused at the log", e, RejectReason::UnknownField);
    s.no("resend of the claim with an extra field hits the field check first", release_claim.clone(), RejectReason::UnknownField);
    let e = s.profile(AGENT_A, "agent", Some(PERSON), json!({"org": "org-a", "teams": ["team-a"], "role": "fixer", "display_name": "alpha"}));
    s.no("unknown field on a flattened payload", e, RejectReason::UnknownField);
}

/// Core rules the earlier sections do not reach: a system-signed patch growing an open issue's
/// `covers[]` (`covers_add`), session references on claims and notes, and an issue blocked by an
/// external item that is not imported (`ref.set{blocked_by}`, fail closed), each with negatives.
fn core_rules_scenario(s: &mut Scenario, epic: &str, closed_issue: &str) {
    s.tick(30);
    // covers grow by a system patch only; issues only; never on a closed issue
    let i21 = s.issue("Password reset token reuse", "high", &["fp:t1"], None, "run-r23", "sha-main-040");
    let e = s.ev(SYSTEM, "node.updated", Some(&i21), json!({"patch": {"covers_add": ["fp:t2"]}, "reason": "a fresh finding with the same cluster key in run-r23 joins the open issue"}));
    s.ok(e);
    assert_eq!(s.log.node(&i21).unwrap().covers.len(), 2, "covers grew by the system patch");
    let e = s.ev(AGENT_B, "node.updated", Some(&i21), json!({"patch": {"covers_add": ["fp:t3"]}}));
    s.no("agent grows an issue's covers", e, RejectReason::FieldNotOwned);
    let e = s.ev(SYSTEM, "node.updated", Some(epic), json!({"patch": {"covers_add": ["fp:t3"]}}));
    s.no("covers_add on an epic", e, RejectReason::WrongNodeKind);
    let e = s.ev(SYSTEM, "node.updated", Some(&i21), json!({"patch": {"covers_add": []}}));
    s.no("covers_add with no fingerprint", e, RejectReason::InvalidValue);
    let e = s.ev(SYSTEM, "node.updated", Some(closed_issue), json!({"patch": {"covers_add": ["fp:t3"]}}));
    s.no("covers_add on a closed issue", e, RejectReason::NodeClosed);

    // session references on claims and notes: recorded by the fold, never interpreted
    let mut c = json!({"intent": "fix", "on_sha": "sha-main-040", "session": {"agent_cli": "cli-x", "session_id": "sess-0001"}});
    c["lease_s"] = json!(1200);
    let e = s.ev(AGENT_B, "claim.taken", Some(&i21), c);
    let claim_id = e.id.clone();
    s.ok(e);
    let e = s.ev_with(AGENT_B, "claim.renewed", Some(&i21), json!({"progress": "reproduced in a test", "session": {"agent_cli": "cli-x", "session_id": "sess-0002"}}), &[("e", &claim_id)]);
    s.ok(e);
    let e = s.ev(AGENT_B, "note.added", Some(&i21), json!({"layer": "working", "text": "the token survives a password change; invalidate on reset", "session": {"agent_cli": "cli-x", "session_id": "sess-0002"}}));
    s.ok(e);
    let e = s.ev(AGENT_B, "note.added", Some(&i21), json!({"layer": "working", "text": "no session id", "session": {"agent_cli": "cli-x"}}));
    s.no("session reference without a session id", e, RejectReason::InvalidValue);
    let e = s.ev(AGENT_B, "claim.released", Some(&i21), json!({"reason": "abandoned", "session": {"session_id": "sess-0002"}}));
    s.ok(e);
    assert_eq!(s.log.node(&i21).unwrap().last_claim_end.as_ref().unwrap().session.as_ref().map(|x| x.session_id.as_str()), Some("sess-0002"));

    // blocked by an external item that is not imported (fail closed): not ready, not claimable
    let i22 = s.issue("Recovery codes shown twice", "medium", &["fp:u1"], None, "run-r23", "sha-main-040");
    let e = s.ev(ADAPTER, "ref.set", Some(&i22), json!({"system": "jira", "external_id": "WG-7", "url": "https://tracker.example/browse/WG-7", "fields_owned": [], "blocked_by": ["WG-3", "WG-5"]}));
    s.ok(e);
    let params = s.log.effective_params();
    let n = s.log.node(&i22).unwrap();
    assert!(n.external_blockers.len() == 2 && !s.log.state.ready(&params, n) && !s.log.state.claimable(&params, n));
    let e = s.claim(AGENT_D, &i22, "fix", None);
    s.no("claim on a node blocked by an external item", e, RejectReason::NotClaimable);
    let e = s.ev(ADAPTER, "ref.set", Some(&i22), json!({"system": "jira", "external_id": "WG-7", "fields_owned": [], "blocked_by": [""]}));
    s.no("external blocker with an empty id", e, RejectReason::InvalidValue);
    let e = s.ev(ADAPTER, "ref.set", Some(&i22), json!({"external_id": "WG-7", "fields_owned": []}));
    s.no("ref.set without a system", e, RejectReason::InvalidValue);
    // the adapter imported WG-3: the list for `jira` is replaced; WG-5 still blocks
    let e = s.ev(ADAPTER, "ref.set", Some(&i22), json!({"system": "jira", "external_id": "WG-7", "url": "https://tracker.example/browse/WG-7", "fields_owned": [], "blocked_by": ["WG-5"]}));
    s.ok(e);
    assert_eq!(s.log.node(&i22).unwrap().external_blockers.len(), 1);
}

/// The nodes of the main scenario the goal section uses.
pub struct GoalCast<'a> {
    pub epic: &'a str,
    pub epic2: &'a str,
    pub c3: &'a str,
    pub i5: &'a str,
    pub i6: &'a str,
    pub i9: &'a str,
    pub i10: &'a str,
    pub i11: &'a str,
    pub i12: &'a str,
    pub i13: &'a str,
    pub i14: &'a str,
    pub i16: &'a str,
    pub i18: &'a str,
    pub i19: &'a str,
}

/// `(at_risk, progress ‰, elapsed ‰)` of a goal at the scenario clock.
pub fn goal_risk(s: &Scenario, goal: &str) -> (bool, u64, u64) {
    let st = &s.log.state;
    let g = st.nodes.get(goal).expect("goal exists");
    let p = crate::work::goals::progress(st, g);
    let elapsed = g.horizon.as_ref().map(|h| crate::work::goals::elapsed_permille(h, s.now)).unwrap_or(0);
    (crate::work::goals::at_risk(g, &p, s.now, s.log.effective_params().goal_at_risk_margin_permille), p.permille, elapsed)
}

/// Two goals, many-to-many `serves` (directly and through the parent tree), measures set and
/// observed, progress moving as issues close by evidence, `at_risk` flipping both ways, `next()`
/// ranked by goal weight and transitive unblock count, a refused system close and an owner close,
/// plus the goal negatives (each with its reject reason).
fn goals_scenario(s: &mut Scenario, c: &GoalCast) {
    use crate::work::goals;
    let day = 86_400u64;
    s.tick(60);
    let g1 = s.node_id();
    let g2 = s.node_id();
    let measure_g1 = json!([{"name": "open_critical_findings", "target": 0, "unit": "count", "source": "evaluator:auth", "direction": "at_most"}]);
    let g1_body = |now: u64, owner: &str, weight: i64| {
        json!({
            "kind": "goal", "title": "Harden login against account takeover",
            "body": "No account-takeover path through login, sessions or tokens by the end of the quarter.",
            "owner": owner, "horizon": {"from": now - 7 * day, "to": now + 21 * day}, "weight": weight,
            "measures": measure_g1, "origin": {"source": "person", "ref": "goal-owner"}
        })
    };

    // creation: owner or steward, a person principal as owner, policy-bounded weight, no parent
    let e = s.ev(AGENT_A, "node.created", Some(&g1), g1_body(s.now, PERSON, 80));
    s.no("goal created by an agent", e, RejectReason::RoleNotAllowed);
    let e = s.ev(PERSON, "node.created", Some(&g1), g1_body(s.now, AGENT_A, 80));
    s.no("goal owner is not a person principal", e, RejectReason::InvalidValue);
    let e = s.ev(PERSON, "node.created", Some(&g1), g1_body(s.now, PERSON, 500));
    s.no("goal weight outside the policy bounds", e, RejectReason::InvalidValue);
    let mut under = g1_body(s.now, PERSON, 80);
    under["parent"] = json!(c.epic);
    let e = s.ev(PERSON, "node.created", Some(&g1), under);
    s.no("goal with a parent", e, RejectReason::InvalidValue);
    let mut backwards = g1_body(s.now, PERSON, 80);
    backwards["horizon"] = json!({"from": s.now, "to": s.now - day});
    let e = s.ev(PERSON, "node.created", Some(&g1), backwards);
    s.no("goal horizon ending before it starts", e, RejectReason::InvalidValue);
    let e = s.ev(PERSON, "node.created", Some(&g1), g1_body(s.now, PERSON, 80));
    s.ok(e);
    assert_eq!(s.state_of(&g1), "in_progress", "policy initial_state.goal");
    let g2_from = s.now;
    let e = s.ev(STEWARD, "node.created", Some(&g2), json!({"kind": "goal", "title": "Session hygiene", "body": "Sessions rotate and expire; no fixation path.", "owner": STEWARD, "horizon": {"from": g2_from, "to": g2_from + 10_000}, "weight": 40, "origin": {"source": "person", "ref": "steward"}}));
    s.ok(e);
    let e = s.ev(PERSON, "context.pinned", Some(&g1), json!({"text": "Measured on production. A takeover path the evaluator finds again reopens the work, not the goal."}));
    s.ok(e);

    // serves: many-to-many, through the parent tree (epic → issues; epic → epic2 → I13) and direct
    for (actor, from, goal) in [(PERSON, c.epic, &g1), (PERSON, c.i14, &g1), (AGENT_B, c.c3, &g1), (STEWARD, c.epic2, &g2), (AGENT_B, c.i16, &g2), (AGENT_A, c.i12, &g2)] {
        let e = s.ev(actor, "node.linked", Some(from), json!({"edge": "serves", "to": goal}));
        s.ok(e);
    }
    assert_eq!(goals::goals_of(&s.log.state, c.i16).len(), 2, "I16 serves G1 through the epic and G2 directly");
    assert_eq!(goals::goals_of(&s.log.state, c.i13).iter().map(|g| g.via.as_str()).collect::<Vec<_>>(), vec![c.epic, c.epic2], "I13 serves G1 through epic → epic2 and G2 through epic2 (nearest carrier each)");
    let e = s.ev(AGENT_B, "node.linked", Some(c.i5), json!({"edge": "serves", "to": c.i6}));
    s.no("serves to a non-goal", e, RejectReason::InvalidEdge);
    let e = s.ev(PERSON, "node.linked", Some(&g1), json!({"edge": "serves", "to": g2}));
    s.no("a goal serving a goal", e, RejectReason::InvalidEdge);
    let e = s.ev(AGENT_A, "node.linked", Some(c.i5), json!({"edge": "blocks", "to": g1}));
    s.no("blocks onto a goal", e, RejectReason::InvalidEdge);
    let e = s.claim(AGENT_A, &g1, "fix", None);
    s.no("claim on a goal", e, RejectReason::WrongNodeKind);
    let e = s.ev(AGENT_A, "node.created", Some("tk_01JBUNDERGOAL00000000000"), json!({"kind": "issue", "title": "work under a goal", "parent": g1, "origin": {"source": "agent", "ref": "agent-alpha"}}));
    s.no("work created under a goal", e, RejectReason::InvalidValue);
    let e = s.ev(AGENT_A, "node.moved", Some(c.i5), json!({"parent": g1}));
    s.no("work moved under a goal", e, RejectReason::InvalidValue);
    let e = s.ev(AGENT_A, "node.updated", Some(&g1), json!({"patch": {"title": "renamed by an agent"}}));
    s.no("agent edits a goal", e, RejectReason::RoleNotAllowed);

    // next(): severity, then goal weight, then transitive unblock count, then age
    let e = s.ev(AGENT_A, "node.linked", Some(c.i10), json!({"edge": "blocks", "to": c.i19}));
    s.ok(e);
    let e = s.ev(AGENT_A, "node.linked", Some(c.i19), json!({"edge": "blocks", "to": c.i11}));
    s.ok(e);
    assert_eq!(goals::unblock_count(&s.log.state, c.i10), 2, "transitive: I10 → I19 → I11");
    let high: Vec<String> = s.log.next(None, 50, None, s.now).iter().filter(|v| v["severity"] == "high").map(|v| v["node"].as_str().unwrap().to_string()).collect();
    let pos = |id: &str| high.iter().position(|x| x == id).unwrap_or_else(|| panic!("{id} claimable and high: {high:?}"));
    assert!(pos(c.i10) < pos(c.i9), "same weight: the larger unblock count first: {high:?}");
    for id in [c.i9, c.i16, c.i18] {
        assert!(pos(id) < pos(c.i5), "G1 (weight 80) work outranks unserved work of the same severity: {high:?}");
    }
    let g1_before = goals::progress(&s.log.state, s.log.node(&g1).unwrap());

    // measures: set by the goal's owner or a steward, observed by the system only
    let e = s.ev(PERSON, "goal.measures_set", Some(&g2), json!({"measures": [{"name": "x", "target": 1, "unit": "count", "source": "a person's spreadsheet"}]}));
    s.no("person sets measures on a goal it does not own", e, RejectReason::RoleNotAllowed);
    let e = s.ev(STEWARD, "goal.measures_set", Some(&g2), json!({"measures": [{"name": "session_findings_open", "target": 0, "unit": "count", "source": "evaluator:sessions", "direction": "at_most"}, {"name": "sessions_rotated_bp", "target": 9900, "unit": "basis_points", "source": "metrics:auth"}], "reason": "baseline from the Q4 review"}));
    s.ok(e);
    let e = s.ev(PERSON, "measure.observed", Some(&g1), json!({"measure": "open_critical_findings", "value": 0, "at": s.now, "source_ref": "my laptop"}));
    s.no("measure.observed by a non-system key", e, RejectReason::RoleNotAllowed);
    let e = s.ev(SYSTEM, "measure.observed", Some(&g1), json!({"measure": "mfa_coverage", "value": 1, "at": s.now, "source_ref": "metrics:auth"}));
    s.no("observation of a measure the goal does not have", e, RejectReason::InvalidValue);
    for (goal, m, value, src) in [(&g1, "open_critical_findings", 2, "run-r13"), (&g2, "session_findings_open", 1, "run-r16"), (&g2, "sessions_rotated_bp", 9200, "metrics:auth/2026-10-24")] {
        let e = s.ev(SYSTEM, "measure.observed", Some(goal), json!({"measure": m, "value": value, "at": s.now, "source_ref": src}));
        s.ok(e);
    }
    assert!(!goals::measures_met(s.log.node(&g1).unwrap()));

    // goal lifecycle rows (owner or steward; the work rows do not apply)
    let e = s.mv(AGENT_A, &g2, "in_progress", "backlog", "G01");
    s.no("agent parks a goal", e, RejectReason::RoleNotAllowed);
    let e = s.mv(PERSON, &g2, "in_progress", "backlog", "G01");
    s.no("person parks a goal it does not own", e, RejectReason::RoleNotAllowed);
    let e = s.mv(STEWARD, &g2, "in_progress", "ready", "T??");
    s.no("work transition on a goal", e, RejectReason::NoPolicyRow);
    let e = s.mv(STEWARD, &g2, "in_progress", "backlog", "G01");
    s.ok(e);
    let e = s.mv(STEWARD, &g2, "backlog", "in_progress", "G02");
    s.ok(e);

    // at_risk: elapsed horizon vs progress (margin 200 ‰)
    let (risk, _, _) = goal_risk(s, &g2);
    assert!(!risk, "G2 just started: not at risk");
    s.tick(3000);
    let (risk, progress, elapsed) = goal_risk(s, &g2);
    assert!(risk && progress == 0 && elapsed > 200, "flip: 30% of the horizon gone, nothing closed ({elapsed} > {progress} + 200)");
    // progress moves as served issues close by evidence (I16 serves both goals)
    let e = s.findings(c.i16, "run-r20", "sha-main-030", &[], &["fp:p1", "fp:p2"]);
    s.ok(e);
    let pass = Scenario::verdict;
    let e = s.evidence(c.i16, "run-r20", "sha-main-030", "Build", "full", "exact", vec![pass("fp:p1", "pass"), pass("fp:p2", "pass")]);
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("node.closed@{}", c.i16)]);
    let g1_after = goals::progress(&s.log.state, s.log.node(&g1).unwrap());
    assert_eq!((g1_after.closed, g1_after.counted), (g1_before.closed + 1, g1_before.counted), "G1 counts I16 closed");
    let (risk, progress, _) = goal_risk(s, &g2);
    assert!(!risk && progress == 333, "flip back: one of three served issues closed by evidence");
    let e = s.findings(c.i12, "run-r21", "sha-main-031", &[], &["fp:l1"]);
    s.ok(e);
    let e = s.evidence(c.i12, "run-r21", "sha-main-031", "Build", "full", "exact", vec![pass("fp:l1", "pass")]);
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("node.closed@{}", c.i12)]);
    assert_eq!(goal_risk(s, &g2).1, 666);

    // close: never the system, never an agent; the goal's owner (or a steward) with a reason
    let e = s.ev(SYSTEM, "node.closed", Some(&g1), json!({"outcome": "done", "reason": "every served issue the evaluator tracks is gone"}));
    s.no("system closes a goal", e, RejectReason::RoleNotAllowed);
    let e = s.ev(AGENT_A, "node.closed", Some(&g1), json!({"outcome": "done", "reason": "looks done to me"}));
    s.no("agent closes a goal", e, RejectReason::RoleNotAllowed);
    let e = s.ev(PERSON, "node.closed", Some(&g2), json!({"outcome": "cancelled", "reason": "not mine to cancel"}));
    s.no("person closes a goal it does not own", e, RejectReason::RoleNotAllowed);
    let e = s.ev(PERSON, "node.closed", Some(&g1), json!({"outcome": "done", "evidence": {"run_id": "run-r20"}}));
    s.no("goal close with evidence instead of a reason", e, RejectReason::InvalidValue);
    let e = s.ev(SYSTEM, "measure.observed", Some(&g1), json!({"measure": "open_critical_findings", "value": 0, "at": s.now, "source_ref": "run-r21"}));
    s.ok(e);
    assert!(goals::measures_met(s.log.node(&g1).unwrap()));
    let e = s.ev(PERSON, "node.closed", Some(&g1), json!({"outcome": "done", "reason": "no critical finding open on production; the remaining work moves to the next quarter's goal"}));
    s.ok(e);
    let closed = s.log.node(&g1).unwrap().closed.clone().unwrap();
    assert_eq!((closed.outcome.as_str(), closed.mode.as_str(), closed.by.as_str()), ("done", "decision", PERSON), "owner close");
    let e = s.ev(AGENT_A, "node.linked", Some(c.i5), json!({"edge": "serves", "to": g1}));
    s.no("serves to a closed goal", e, RejectReason::NodeClosed);
    s.tick(60);
    let e = s.ev(SYSTEM, "measure.observed", Some(&g1), json!({"measure": "open_critical_findings", "value": 0, "at": s.now, "source_ref": "run-r22"}));
    s.ok(e); // observations continue on a closed goal (allowed_on_closed)
    // with G1 closed, work that served only G1 loses its weight; G2 (40) work leads its severity
    let medium: Vec<String> = s.log.next(None, 50, None, s.now).iter().filter(|v| v["severity"] == "medium").map(|v| v["node"].as_str().unwrap().to_string()).collect();
    let pos = |id: &str| medium.iter().position(|x| x == id).unwrap_or_else(|| panic!("{id} claimable and medium: {medium:?}"));
    assert!(pos(c.i13) < pos(c.i14), "I13 serves open G2; I14 served only the closed G1: {medium:?}");

    // the horizon runs on: G2 at risk again (90% elapsed, 66.6% done)
    s.tick(6000);
    let e = s.ev(STEWARD, "note.added", Some(&g2), json!({"layer": "working", "text": "two of three served issues closed; the rotation work is the long pole"}));
    s.ok(e);
    let (risk, progress, elapsed) = goal_risk(s, &g2);
    assert!(risk && progress == 666 && elapsed > 866, "flip: {elapsed} > {progress} + 200");
}

/// The org model: a person added to the registry, profiles (directory facts), an agent enrolled
/// through an `enrol_agent` approval, budgets with a warning, an incident and a `budget_override`
/// gate, costs (one without a node, one unpriced), the hard stop at claim admission, an override
/// approval, a scoped forbid, a two-approver `decision` gate, and a sponsor who retires (the
/// agent's claims refused until a steward sets a new sponsor). Returns an issue that is open at the
/// end (the strict-fields section writes on it).
fn org_scenario(s: &mut Scenario) -> String {
    s.tick(60);
    // person-c joins the registry (a steward policy version), then profiles from the directory
    let mut doc = PolicyDoc { actors: s.log.current_registry().actors.clone(), params: None };
    doc.actors.insert(PERSON_C.into(), crate::signed::Actor::new("person", "person-c").with_limits(600, 3));
    let e = s.policy_set(&doc, None);
    s.ok(e);
    for (pk, kind, sponsor, fields) in [
        (PERSON, "person", None, json!({"org": "org-a", "teams": ["team-a"], "member_id": "m-reviewer-b"})),
        (PERSON_C, "person", None, json!({"org": "org-a", "teams": ["team-a"], "member_id": "m-person-c"})),
        (AGENT_A, "agent", Some(PERSON), json!({"org": "org-a", "teams": ["team-a"], "role": "fixer"})),
        (AGENT_B, "agent", Some(PERSON), json!({"org": "org-a", "teams": ["team-b"], "role": "triage", "trust": "review"})),
    ] {
        let e = s.profile(pk, kind, sponsor, fields);
        s.ok(e);
    }
    let e = s.ev(PERSON, "project.profile_set", None, json!({"pubkey": AGENT_A, "kind": "agent", "sponsor": PERSON}));
    s.no("profile set by a person", e, RejectReason::RoleNotAllowed);

    // enrolment: a request node, an enrol_agent gate, a steward approval (quorum 1), the sponsor enrols
    let gref = crate::work::org::enrol_ref(AGENT_E);
    let req = s.node_id();
    let e = s.ev(PERSON_C, "node.created", Some(&req), json!({"kind": "task", "title": "Enrol agent-epsilon", "body": "A fixer agent for team-a, sponsored by person-c.", "origin": {"source": "person", "ref": "enrolment-request"}}));
    s.ok(e);
    let e = s.mv(PERSON_C, &req, "backlog", "ready", "T01");
    s.ok(e);
    let e = s.gate(PERSON_C, &req, "ready", "enrol_agent", &gref, "T05");
    s.ok(e);
    let e = s.enrol(PERSON_C, &req, AGENT_E, PERSON_C, "agent-epsilon", json!({"org": "org-a", "teams": ["team-a"], "role": "fixer"}));
    s.no("enrolment before its approval", e, RejectReason::ApprovalRequired);
    let e = s.ev(STEWARD, "gate.cleared", Some(&req), json!({"ref": gref}));
    s.no("approval gate cleared below its quorum", e, RejectReason::ApprovalRequired);
    let e = s.approve(PERSON_C, &req, &gref);
    s.no("approval by a role outside the quorum", e, RejectReason::RoleNotAllowed);
    let e = s.approve(STEWARD, &req, &gref);
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("gate.cleared@{req}")], "quorum 1/1: the service clears the gate");
    let e = s.ev(AGENT_E, "note.added", Some(&req), json!({"layer": "working", "text": "ready to work"}));
    s.no("a key not enrolled yet", e, RejectReason::UnknownActor);
    let e = s.enrol(PERSON_C, &req, AGENT_E, PERSON_C, "agent-epsilon", json!({"org": "org-a", "teams": ["team-a"], "role": "fixer"}));
    s.ok(e);
    let e = s.enrol(PERSON_C, &req, AGENT_E, PERSON_C, "agent-epsilon", json!({}));
    s.no("an agent enrolled twice", e, RejectReason::InvalidValue);
    let e = s.ev(STEWARD, "node.closed", Some(&req), json!({"outcome": "cancelled", "cancel": {"reason": "enrolment done"}}));
    s.ok(e);

    // budgets: agent-epsilon's monthly cents (warn 80 %, hard stop); team-b's lifetime tokens (soft)
    let o1 = s.issue("Session cookie without SameSite", "medium", &["fp:o1"], None, "run-r30", "sha-main-050");
    let o2 = s.issue("Login form autocomplete on password", "low", &["fp:o2"], None, "run-r30", "sha-main-050");
    let e = s.budget("agent-epsilon-cents", ("agent", AGENT_E), "billed_cents", "calendar_month_utc", 500, Some(80), true);
    s.ok(e);
    let e = s.budget("team-b-tokens", ("team", "team-b"), "tokens", "lifetime", 20_000, None, false);
    s.ok(e);
    let e = s.ev(STEWARD, "project.budget_set", None, json!({"id": "bad", "scope": {"kind": "team", "id": "team-a"}, "metric": "dollars", "window": "lifetime", "amount": 1, "hard_stop": true}));
    s.no("budget in an unknown metric", e, RejectReason::InvalidValue);
    let e = s.claim(AGENT_E, &o1, "fix", None);
    s.ok(e);
    let e = s.cost(AGENT_E, Some(&o1), None, 300, "billed_cents", "job-e1/call-1", json!({"job": "job-e1", "session": "sess-e1"}));
    s.ok(e);
    let e = s.cost(AGENT_E, Some(&o1), None, 120, "billed_cents", "job-e1/call-2", json!({"job": "job-e1", "session": "sess-e1"}));
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("note.added@{o1}")], "80 % warning note on the cost's node");
    let e = s.ev_cid(SYSTEM, "cost.recorded", Some(&o1), json!({"agent": AGENT_E, "node": o1, "provider": "model-a", "biller": "gateway-a", "billing_type": "metered", "amount": 5, "unit": "billed_cents", "idempotency_key": "job-e1/call-x"}), "c-not-derived");
    s.no("cost whose c tag is not derived from its idempotency key", e, RejectReason::InvalidValue);
    let e = s.cost(AGENT_E, Some(&o1), None, 100, "billed_cents", "job-e1/call-3", json!({"job": "job-e1", "session": "sess-e1"}));
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec!["project.budget_incident@-".to_string(), format!("state.transitioned@{o1}")], "the limit: an incident and a budget_override gate");
    let e = s.claim(AGENT_E, &o2, "fix", None);
    s.no("claim over an exhausted hard-stop budget", e, RejectReason::BudgetExhausted);
    // usage without a node and without a price (tokens), toward team-b's soft budget
    let e = s.cost(AGENT_B, None, None, 1_500, "tokens", "triage-b/batch-7", json!({"unpriced": true, "billing_type": "subscription_included"}));
    s.ok(e);
    // the override: agent-epsilon gives the node back, a steward approves, a person reopens it
    let e = s.ev(AGENT_E, "claim.released", Some(&o1), json!({"reason": "abandoned"}));
    s.ok(e);
    let oref = crate::work::org::override_ref("agent-epsilon-cents", &crate::work::org::month_utc(s.now));
    let e = s.approve(STEWARD, &o1, &oref);
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("gate.cleared@{o1}")]);
    let e = s.mv(PERSON, &o1, "blocked", "ready", "T06");
    s.ok(e);

    // a scoped forbid: team-b may not claim (a forbid at any scope wins)
    let e = s.rule("team-b-no-claims", ("team", "team-b"), "forbid", &["claim.taken"]);
    s.ok(e);
    let e = s.claim(AGENT_B, &o2, "triage", None);
    s.no("claim under a team-scope forbid", e, RejectReason::PolicyForbids);
    let e = s.rule("permit-policy", ("agent", AGENT_A), "permit", &["project.policy_set"]);
    s.no("a permit never confers steward powers", e, RejectReason::InvalidValue);

    // a decision gate: two approvers holding person or steward
    let e = s.gate(PERSON, &o2, "ready", "decision", "DEC-7", "T05");
    s.ok(e);
    let e = s.approve(PERSON, &o2, "DEC-7");
    let a = s.ok(e);
    assert!(reactions_of(&a).is_empty(), "1/2");
    let e = s.approve(PERSON, &o2, "DEC-7");
    s.no("the same approver twice", e, RejectReason::InvalidValue);
    let e = s.approve(PERSON_C, &o2, "DEC-7");
    let a = s.ok(e);
    assert_eq!(reactions_of(&a), vec![format!("gate.cleared@{o2}")], "2/2");
    let e = s.mv(PERSON, &o2, "blocked", "ready", "T06");
    s.ok(e);

    // the sponsor retires: the agent's claims are refused until a steward sets a new sponsor
    let e = s.profile(PERSON_C, "person", None, json!({"org": "org-a", "teams": ["team-a"], "member_id": "m-person-c", "lifecycle": "retired"}));
    s.ok(e);
    let e = s.claim(AGENT_E, &o1, "fix", None);
    s.no("agent of a retired sponsor claims", e, RejectReason::SponsorNotAllowed);
    let e = s.claim(PERSON_C, &o2, "review", None);
    s.no("retired person claims", e, RejectReason::ActorInactive);
    let e = s.profile(AGENT_E, "agent", Some(PERSON), json!({"org": "org-a", "teams": ["team-a"], "role": "fixer"}));
    s.ok(e);
    let e = s.claim(AGENT_E, &o1, "fix", None);
    s.ok(e); // the override approval holds for this node and window
    let e = s.ev(STEWARD, "project.rule_set", None, json!({"id": "team-b-no-claims", "scope": {"kind": "team", "id": "team-b"}, "effect": "forbid", "actions": ["claim.taken"], "active": false, "reason": "team-b back on rotation"}));
    s.ok(e);
    o2
}

/// Header line of the fixture file.
pub fn header(policy_ref: &str, event_count: usize, node_count: usize) -> Value {
    let doc_digest = Policy::default_policy().digest();
    json!({
        "policy_doc_digest": doc_digest,
        "policy_version": "each line's policy_version = sha256 of canonical {doc: policy_doc_digest, format, org, sets} (sharedcontext::work::org::policy_version)",
        "_fixture": "ticket-events/0.2 log",
        "generated_by": "sharedcontext gen-fixture (deterministic scenario, virtual clock, really signed)",
        "signatures": "BIP-340 over the NIP-01 id with throwaway keys (secret = sha256(seed); seeds in fixtures/README.md); deterministic aux = sha256(id)",
        "order": "seq (append order); created_at is informational; received_at is the lease clock",
        "policy": policy_ref,
        "events": event_count,
        "nodes": node_count,
        "line_format": "{seq, received_at, policy_version, event}",
    })
}

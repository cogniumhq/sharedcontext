//! The execution vocabulary (a `sharedcontext/1` minor; `sharedcontext::work::execution`), behind
//! the policy switch `execution.vocabulary`.
//!
//! - the contract's 46 payload cases (`tests/work/execution/cases.jsonl`) against the code's admission
//!   check, with the switch on, and their 1.0 answer with it off;
//! - the contract's two worked runs (`tests/work/execution/examples.jsonl`, greedy and parallel, 56
//!   events) replayed through a signing log, really signed, every event accepted;
//! - each log rule (`execution.schema.json`'s "Log rules") refused with its reason;
//! - off by default: the same events refused as by an older log, the fixture's policy digest
//!   unchanged; the run's state out of the node view and the snapshot; the reads.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use sharedcontext::work::execution::{self, admit};
use sharedcontext::work::fixture::{self, AGENT_A, AGENT_B, AGENT_C, AGENT_D, AGENT_E, AGENT_Z, PERSON, STEWARD};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::policy::Policy;
use sharedcontext::work::verify::RejectReason;

const CASES: &str = include_str!("execution/cases.jsonl");
const EXAMPLES: &str = include_str!("execution/examples.jsonl");

fn policy(on: bool) -> Policy {
    let mut p = Policy::default_policy();
    for (k, label) in [(AGENT_D, "agent-delta"), (AGENT_E, "agent-epsilon"), (AGENT_Z, "agent-zeta")] {
        p.actors.insert(k.into(), sharedcontext::signed::Actor::new("agent", label).with_limits(600, 3).with_owner(PERSON));
    }
    p.execution.vocabulary = on;
    p
}

// ---- the payload cases ------------------------------------------------------------------------

#[test]
fn the_contracts_payload_cases_get_the_answer_they_record() {
    let mut checked = 0;
    for line in CASES.lines().skip(1) {
        let c: Value = serde_json::from_str(line).unwrap();
        let schema = c["schema"].as_str().unwrap();
        if !execution::is_execution_type(schema) && schema != "note.added" {
            continue; // rejects and reads: shapes of answers, not of events
        }
        let content = sharedcontext::signed::canonical_content(&c["value"]);
        let got = admit(schema, &content, true);
        let label = c["label"].as_str().unwrap();
        match c["expect"].as_str().unwrap() {
            "valid" => assert_eq!(got, Ok(()), "{label}"),
            _ => assert!(got.is_err(), "{label}: accepted"),
        }
        // the older log's answer (`older`), which the switch off must keep
        if let Some(older) = c["older"].as_str() {
            let off = admit(schema, &content, false);
            match older {
                "valid" => assert_eq!(off, Ok(()), "{label}: off"),
                _ => assert!(off.is_err(), "{label}: off accepts it"),
            }
        }
        if execution::is_execution_type(schema) && c["expect"] == "valid" {
            assert_eq!(admit(schema, &content, false), Err(RejectReason::UnknownType), "{label}: off is unknown_type");
        }
        checked += 1;
    }
    assert_eq!(checked, 45, "the four types' and note.added's cases");
}

// ---- the worked examples, really signed -------------------------------------------------------

/// Replays one or both examples into a fresh log with the switch on, mapping the example's
/// actors to fixture keys and its placeholder ids to the signed events' ids.
struct Replay {
    t: fixture::Scenario,
    ids: BTreeMap<String, String>,
    keys: BTreeMap<String, String>,
}

fn example_key(actor: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(format!("sharedcontext-execution-example:key:{actor}").as_bytes()))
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
    fn id(&self, example_id: &str) -> String {
        self.ids[example_id].clone()
    }
}

fn first_of(example: &str, w: &str) -> String {
    Replay::lines(example).into_iter().find(|l| l["w"] == w).unwrap()["id"].as_str().unwrap().to_string()
}

#[test]
fn both_worked_runs_are_accepted_signed_and_fold_the_same_way_twice() {
    let mut r = Replay::new(true);
    r.run("greedy");
    r.run("parallel");
    assert_eq!(r.t.log.len(), 1 + 2 * 2 + 56, "project, two issues with their findings, 56 events");
    // a fresh fold of the signed log gives the same bytes as the log's own state
    let params = PolicyParams::from_policy(&policy(true));
    assert_eq!(fold_all(&params, &r.t.log.events).snapshot_json(&params), r.t.log.snapshot_json());
    // the run's state is out of the node view and so of the snapshot
    assert!(!r.t.log.snapshot_json().contains("exec_runs") && !r.t.log.snapshot_json().contains("exec_refs"));

    // greedy: b1 failed once and completed on round 2, b2 completed, stopped
    let run = r.id(&first_of("greedy", "claim.taken"));
    let cs = r.t.log.claim_state(&run).unwrap();
    assert_eq!(cs["live"], json!(false));
    assert_eq!(cs["ended"]["how"], json!("released"));
    assert_eq!(cs["holder"], json!(AGENT_A));
    let v = &cs["run"];
    assert_eq!(v["strategy"]["name"], json!("greedy"));
    let steps: Vec<(String, String, u64, String)> = v["steps"].as_array().unwrap().iter().map(|s| (s["step"].as_str().unwrap().into(), s["state"].as_str().unwrap().into(), s["round"].as_u64().unwrap(), s["attempt"]["outcome"].as_str().unwrap().into())).collect();
    assert_eq!(steps, vec![("b1".into(), "ended".into(), 2, "completed".into()), ("b2".into(), "ended".into(), 1, "completed".into())]);
    assert!(v["stopped"].is_string());

    // parallel: b2 retried by another worker; all three ended completed
    let run_p = r.id(&first_of("parallel", "claim.taken"));
    let v = r.t.log.claim_state(&run_p).unwrap()["run"].clone();
    let b2 = v["steps"].as_array().unwrap().iter().find(|s| s["step"] == "b2").unwrap().clone();
    assert_eq!((b2["round"].as_u64(), b2["to"].as_str()), (Some(2), Some(AGENT_D)), "b2 r2 went to W1");
    assert!(v["steps"].as_array().unwrap().iter().all(|s| s["attempt"]["outcome"] == "completed"));

    // a worker's claim roots no run of its own
    let w = r.id(&Replay::lines("greedy").into_iter().filter(|l| l["w"] == "claim.taken").nth(1).unwrap()["id"].as_str().unwrap().to_string());
    let wc = r.t.log.claim_state(&w).unwrap();
    assert_eq!((wc["run"].clone(), wc["holder"].as_str()), (Value::Null, Some(AGENT_B)));

    // run_events: the run's own events and its claims' events, on every node, in seq order
    let page = r.t.log.run_events(&run, 0, None).unwrap();
    let ev = page["events"].as_array().unwrap();
    let types: Vec<&str> = ev.iter().map(|e| e["event"]["tags"].as_array().unwrap().iter().find(|t| t[0] == "w").unwrap()[1].as_str().unwrap()).collect();
    assert_eq!(types.iter().filter(|t| **t == "attempt.started").count(), 3);
    assert_eq!(types.iter().filter(|t| **t == "claim.taken").count(), 4, "the run's claim and its three attempt claims");
    assert!(types.contains(&"note.added"), "the lesson names the run");
    assert!(!types.contains(&"node.created") && !types.contains(&"state.transitioned"), "batch nodes' other events are not the run's");
    let seqs: Vec<u64> = ev.iter().map(|e| e["seq"].as_u64().unwrap()).collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]));
    let tail = r.t.log.run_events(&run, seqs[3], Some(2)).unwrap();
    assert_eq!(tail["events"].as_array().unwrap().len(), 2);
    assert_eq!(tail["next_after_seq"], json!(seqs[5]));
    assert!(r.t.log.run_events(&r.id(&first_of("greedy", "run.planned")), 0, None).is_none(), "a run is named by its claim");
}

#[test]
fn off_by_default_the_types_and_fields_are_refused_as_before() {
    assert!(!Policy::default_policy().execution.vocabulary, "off by default");
    let digest = Policy::default_policy().digest();
    let mut p = Policy::default_policy();
    p.execution.vocabulary = false;
    assert_eq!(p.digest(), digest, "the switch off is omitted from the policy document");
    p.execution.vocabulary = true;
    assert_ne!(p.digest(), digest);
    assert!(Policy::from_json(&serde_json::to_string(&p.to_value()).unwrap()).unwrap().execution.vocabulary, "round trip");

    let mut r = Replay::new(false);
    let lines = Replay::lines("greedy");
    r.issue(lines[0]["n"].as_str().unwrap());
    let e = r.event(&lines[0]);
    let claim = r.t.ok(e).id().to_string();
    r.ids.insert(lines[0]["id"].as_str().unwrap().into(), claim.clone());
    let e = r.event(&lines[1]);
    r.t.no("run.planned with the switch off", e, RejectReason::UnknownType);
    let lesson = lines.iter().find(|l| l["w"] == "note.added" && l["content"]["layer"] == "lesson").unwrap();
    let e = r.event(lesson);
    r.t.no("a lesson with the switch off", e, RejectReason::UnknownField);
    let issue = r.ids[lines[0]["n"].as_str().unwrap()].clone();
    let e = r.t.ev(AGENT_A, "note.added", Some(&issue), json!({"layer": "lesson", "text": "x"}));
    r.t.no("the lesson layer with the switch off", e, RejectReason::InvalidValue);
    let e = r.t.ev(AGENT_A, "note.added", Some(&issue), json!({"layer": "working", "text": "x", "visibility": "human"}));
    r.t.no("the mark with the switch off", e, RejectReason::UnknownField);
    let e = r.t.ev(AGENT_A, "note.added", Some(&issue), json!({"layer": "working", "text": "today's note"}));
    r.t.ok(e);
}

// ---- the log rules, one by one ----------------------------------------------------------------

/// A log with the switch on, an issue claimed by `AGENT_A` (the run) and a change node in `ready`.
struct Run {
    t: fixture::Scenario,
    issue: String,
    change: String,
    run: String,
}

const D: &str = "sha256:2c6ff24870d0fd7e8aaab31168eeede720164f9308a1096d09cb900817e7db61";

fn plan(run: &str, steps: Value) -> Value {
    json!({"run": run, "strategy": {"name": "greedy", "digest": D}, "plan": {"digest": D, "media_type": "application/json", "bytes": 10}, "steps": steps})
}

fn assign(run: &str, step: &str, round: u64, to: &str, node: &str) -> Value {
    json!({"run": run, "action": "assign", "step": step, "round": round, "to": to, "node": node, "why": {"rule": "greedy.next_ready"}})
}

impl Run {
    fn new() -> Run {
        let mut t = fixture::Scenario::new(policy(true));
        let e = t.ev(STEWARD, "project.created", None, json!({"name": "p"}));
        t.ok(e);
        let issue = t.issue("rules", "high", &[], None, "run-1", "sha-1");
        let e = t.claim(AGENT_A, &issue, "fix", None);
        let run = t.ok(e).id().to_string();
        let change = t.node_id();
        let e = t.ev(AGENT_A, "node.created", Some(&change), json!({"kind": "change", "title": "Batch b1", "for": [issue]}));
        t.ok(e);
        let e = t.mv(AGENT_A, &change, "backlog", "ready", "T01");
        t.ok(e);
        Run { t, issue, change, run }
    }
    fn plan(&mut self, steps: Value) -> String {
        let c = plan(&self.run, steps);
        let e = self.t.ev(AGENT_A, "run.planned", Some(&self.issue.clone()), c);
        self.t.ok(e).id().to_string()
    }
    fn decide(&mut self, step: &str, round: u64, to: &str, node: &str) -> String {
        let e = self.t.ev_with(AGENT_A, "run.decided", Some(&self.issue.clone()), assign(&self.run, step, round, to, node), &[("p", to)]);
        self.t.ok(e).id().to_string()
    }
    /// `to` claims `node`, returns the claim id
    fn claim(&mut self, to: &str, node: &str) -> String {
        let e = self.t.claim(to, node, "fix", None);
        self.t.ok(e).id().to_string()
    }
    fn start(&mut self, by: &str, node: &str, claim: &str, step: &str, round: u64, decision: &str) -> sharedcontext::work::Event {
        self.t.ev_with(by, "attempt.started", Some(node), json!({"run": self.run, "claim": claim, "step": step, "round": round, "decision": decision}), &[("e", decision)])
    }
    fn end(&mut self, by: &str, node: &str, step: &str, round: u64, started: &str, outcome: &str) -> sharedcontext::work::Event {
        self.t.ev_with(by, "attempt.ended", Some(node), json!({"run": self.run, "step": step, "round": round, "started": started, "outcome": outcome}), &[("e", started)])
    }
}

#[test]
fn plans_and_decisions_need_the_runs_live_claim_held_by_the_signer() {
    let mut r = Run::new();
    let (issue, run) = (r.issue.clone(), r.run.clone());
    let e = r.t.ev(AGENT_B, "run.planned", Some(&issue), plan(&run, json!([{"step": "b1", "digest": D}])));
    r.t.no("another key plans", e, RejectReason::NotClaimant);
    let other = "1".repeat(64);
    let e = r.t.ev(AGENT_A, "run.planned", Some(&issue), plan(&other, json!([{"step": "b1", "digest": D}])));
    r.t.no("a run that is not the live claim", e, RejectReason::ClaimMismatch);
    let change = r.change.clone();
    let e = r.t.ev(AGENT_A, "run.planned", Some(&change), plan(&run, json!([{"step": "b1", "digest": D}])));
    r.t.no("a node without a live claim", e, RejectReason::NoLiveClaim);
    let e = r.t.ev(AGENT_A, "run.planned", Some(&issue), plan(&run, json!([{"step": "b1", "digest": D}, {"step": "b1", "digest": D}])));
    r.t.no("a step id twice", e, RejectReason::InvalidValue);
    let e = r.t.ev(AGENT_A, "run.planned", Some(&issue), plan(&run, json!([{"step": "b1", "digest": D, "after": ["b9"]}])));
    r.t.no("after names no step of the plan", e, RejectReason::InvalidValue);
    let mut sup = plan(&run, json!([{"step": "b1", "digest": D}]));
    sup["supersedes"] = json!("2".repeat(64));
    let e = r.t.ev(AGENT_A, "run.planned", Some(&issue), sup);
    r.t.no("supersedes names no plan of the run", e, RejectReason::InvalidValue);
    let p1 = r.plan(json!([{"step": "b1", "digest": D}, {"step": "b2", "digest": D, "after": ["b1"]}]));
    let mut sup = plan(&run, json!([{"step": "b1", "digest": D}, {"step": "b2", "digest": D}, {"step": "b3", "digest": D}]));
    sup["supersedes"] = json!(p1);
    let e = r.t.ev(AGENT_A, "run.planned", Some(&issue), sup);
    r.t.ok(e);
}

#[test]
fn a_decision_names_a_step_of_the_plan_in_force_a_claimant_and_a_rising_round() {
    let mut r = Run::new();
    let (issue, run, change) = (r.issue.clone(), r.run.clone(), r.change.clone());
    // no plan: one step, main
    let e = r.t.ev_with(AGENT_A, "run.decided", Some(&issue), assign(&run, "b1", 1, AGENT_B, &change), &[("p", AGENT_B)]);
    r.t.no("a run with no plan has only main", e, RejectReason::UnknownStep);
    r.decide("main", 1, AGENT_B, &change);
    r.plan(json!([{"step": "b1", "digest": D}]));
    let e = r.t.ev_with(AGENT_A, "run.decided", Some(&issue), assign(&run, "main", 2, AGENT_B, &change), &[("p", AGENT_B)]);
    r.t.no("main is not in the plan in force", e, RejectReason::UnknownStep);
    let e = r.t.ev_with(AGENT_A, "run.decided", Some(&issue), assign(&run, "b1", 1, PERSON, &change), &[("p", PERSON)]);
    r.t.ok(e); // a person may claim
    let e = r.t.ev_with(AGENT_A, "run.decided", Some(&issue), assign(&run, "b1", 2, fixture::ADAPTER, &change), &[("p", fixture::ADAPTER)]);
    r.t.no("an assignee whose role may not claim", e, RejectReason::InvalidValue);
    let e = r.t.ev_with(AGENT_A, "run.decided", Some(&issue), assign(&run, "b1", 2, AGENT_B, &change), &[("p", AGENT_C)]);
    r.t.no("the p tag is not the assignee", e, RejectReason::InvalidValue);
    let e = r.t.ev_with(AGENT_A, "run.decided", Some(&issue), assign(&run, "b1", 2, AGENT_B, "tk_nowhere"), &[("p", AGENT_B)]);
    r.t.no("an unknown node", e, RejectReason::NodeNotFound);
    let e = r.t.ev_with(AGENT_A, "run.decided", Some(&issue), assign(&run, "b1", 1, AGENT_B, &change), &[("p", AGENT_B)]);
    r.t.no("a round not above the step's last", e, RejectReason::InvalidValue);
    let e = r.t.ev(AGENT_A, "run.decided", Some(&issue), json!({"run": run, "action": "skip", "step": "b9", "why": {"rule": "r"}}));
    r.t.no("skip of an unknown step", e, RejectReason::UnknownStep);
    let e = r.t.ev(AGENT_A, "run.decided", Some(&issue), json!({"run": run, "action": "stop", "why": {"rule": "done"}}));
    r.t.ok(e);
    let e = r.t.ev_with(AGENT_A, "run.decided", Some(&issue), assign(&run, "b1", 3, AGENT_B, &change), &[("p", AGENT_B)]);
    r.t.no("nothing after stop", e, RejectReason::InvalidValue);
}

#[test]
fn an_attempt_acts_on_its_decision_under_its_own_live_claim_and_ends_once() {
    let mut r = Run::new();
    let (issue, change) = (r.issue.clone(), r.change.clone());
    r.plan(json!([{"step": "b1", "digest": D}]));
    let d1 = r.decide("b1", 1, AGENT_B, &change);
    // the assignee has no claim yet
    let fake = "3".repeat(64);
    let e = r.start(AGENT_B, &change, &fake, "b1", 1, &d1);
    r.t.no("no live claim on the decided node", e, RejectReason::NoLiveClaim);
    let c = r.claim(AGENT_B, &change);
    let e = r.start(AGENT_B, &change, &fake, "b1", 1, &d1);
    r.t.no("a claim that is not the live one", e, RejectReason::ClaimMismatch);
    let e = r.start(AGENT_B, &change, &c, "b1", 2, &d1);
    r.t.no("no decision for this round", e, RejectReason::NoDecision);
    let e = r.start(AGENT_B, &change, &c, "b1", 1, &fake);
    r.t.no("another decision id", e, RejectReason::NoDecision);
    let e = r.t.ev_with(AGENT_B, "attempt.started", Some(&change), json!({"run": r.run, "claim": c, "step": "b1", "round": 1, "decision": d1}), &[("e", &fake)]);
    r.t.no("the e tag is not the decision", e, RejectReason::NoDecision);
    let e = r.start(AGENT_B, &change, &c, "b1", 1, &d1);
    let s1 = r.t.ok(e).id().to_string();
    let e = r.start(AGENT_B, &change, &c, "b1", 1, &d1);
    r.t.no("a second start of the same round", e, RejectReason::InvalidValue);
    let e = r.end(AGENT_C, &change, "b1", 1, &s1, "failed");
    r.t.no("another key ends it", e, RejectReason::NotClaimant);
    let e = r.end(AGENT_B, &change, "b1", 1, &fake, "failed");
    r.t.no("started names no start", e, RejectReason::InvalidValue);
    // the claim ends first; the end needs no live claim
    let e = r.t.ev(AGENT_B, "claim.released", Some(&change), json!({"reason": "abandoned"}));
    r.t.ok(e);
    let e = r.end(AGENT_B, &change, "b1", 1, &s1, "abandoned");
    r.t.ok(e);
    let e = r.end(AGENT_B, &change, "b1", 1, &s1, "abandoned");
    r.t.no("one end per start", e, RejectReason::InvalidValue);
    let state = r.t.log.claim_state(&r.run.clone()).unwrap();
    assert_eq!(state["run"]["steps"][0]["state"], json!("ended"));
    assert_eq!(state["run"]["steps"][0]["attempt"]["outcome"], json!("abandoned"));
    // the run's claim ends: a later start is refused
    let d2 = r.decide("b1", 2, AGENT_B, &change);
    let c2 = r.claim(AGENT_B, &change);
    let e = r.t.ev(AGENT_A, "claim.released", Some(&issue), json!({"reason": "done"}));
    r.t.ok(e);
    let e = r.start(AGENT_B, &change, &c2, "b1", 2, &d2);
    r.t.no("the run's claim has ended", e, RejectReason::NoLiveClaim);
}

#[test]
fn the_claimant_works_a_step_on_the_runs_own_node_and_ends_after_the_close() {
    let mut r = Run::new();
    let (issue, run) = (r.issue.clone(), r.run.clone());
    let d = r.decide("main", 1, AGENT_A, &issue);
    let e = r.start(AGENT_A, &issue, &run, "main", 1, &d);
    let s = r.t.ok(e).id().to_string();
    // the node closes (the claimant cancels it), then the job's end and a lesson are still recorded
    let e = r.t.ev(AGENT_A, "node.closed", Some(&issue), json!({"outcome": "cancelled", "cancel": {"reason": "superseded"}}));
    r.t.ok(e);
    let e = r.end(AGENT_A, &issue, "main", 1, &s, "cancelled");
    r.t.ok(e);
    let e = r.t.ev(AGENT_A, "note.added", Some(&issue), json!({"layer": "lesson", "lesson": {"guidance": "check the base first", "run": run}}));
    r.t.ok(e);
    let e = r.t.ev(AGENT_A, "note.added", Some(&issue), json!({"layer": "working", "text": "x"}));
    r.t.no("other notes stay refused on a closed node", e, RejectReason::NodeClosed);
    let v = r.t.log.claim_state(&run).unwrap();
    assert_eq!(v["run"]["steps"][0]["step"], json!("main"));
    assert_eq!(v["run"]["steps"][0]["state"], json!("ended"));
}

#[test]
fn agent_level_events_are_marked_for_the_projections() {
    assert!(execution::is_agent_level("run.planned", r#"{"run":"x"}"#));
    assert!(!execution::is_agent_level("run.planned", r#"{"run":"x","visibility":"human"}"#));
    assert!(execution::is_agent_level("note.added", r#"{"layer":"lesson"}"#));
    assert!(!execution::is_agent_level("note.added", r#"{"layer":"lesson","visibility":"human"}"#));
    assert!(execution::is_agent_level("note.added", r#"{"layer":"working","visibility":"agent"}"#));
    assert!(!execution::is_agent_level("note.added", r#"{"layer":"working"}"#), "every other layer as today");
    assert!(!execution::is_agent_level("claim.taken", r#"{"intent":"fix"}"#), "every other type as today");
}

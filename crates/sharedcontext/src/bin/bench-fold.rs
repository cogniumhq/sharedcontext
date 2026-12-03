//! Fold timings: the fixture, and a synthetic ~100K-event log (append+validate, then pure fold).
//! Usage: bench-fold [n_nodes]   (default 10000 nodes ≈ 110K events)

use serde_json::json;
use std::time::Instant;
use sharedcontext::work::fixture::{self, Scenario, AGENT_A, AGENT_B, AGENT_C};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::log::read_jsonl;
use sharedcontext::work::policy::Policy;

fn main() {
    let n_nodes: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(10_000);
    let policy = Policy::default_policy();
    let params = PolicyParams::from_policy(&policy);

    // 1. the fixture
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/log-0.2.jsonl");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let events = read_jsonl(&s);
        let t = Instant::now();
        let st = fold_all(&params, &events);
        let fold_us = t.elapsed().as_micros();
        let t = Instant::now();
        let snap = st.snapshot_json(&params);
        let snap_us = t.elapsed().as_micros();
        println!("fixture: {} events, {} nodes: fold {} µs, snapshot {} µs ({} bytes)", events.len(), st.nodes.len(), fold_us, snap_us, snap.len());
    } else {
        println!("fixture not found at {} (run gen-fixture first)", path.display());
    }

    // 2. synthetic log through the validating Log (append + validate + reactions)
    let mut s = Scenario::new(policy.clone());
    let e = s.ev(fixture::STEWARD, "project.created", None, json!({"name": "bench", "policy_ref": "b3:bench"}));
    s.ok(e);
    let agents = [AGENT_A, AGENT_B, AGENT_C];
    let t = Instant::now();
    for i in 0..n_nodes {
        let agent = agents[i % 3];
        let fp = format!("fp:{}", i);
        let id = s.issue(&format!("Issue {}", i), "medium", &[&fp], None, "run-b1", "sha-b1");
        let c = s.claim(agent, &id, "fix", None);
        let cid = s.ok(c).id().to_string();
        let e = s.mv(agent, &id, "ready", "in_progress", "T03");
        s.ok(e);
        let e = s.ev(agent, "note.added", Some(&id), json!({"layer": "working", "text": "looking"}));
        s.ok(e);
        let e = s.ev_with(agent, "claim.renewed", Some(&id), json!({"progress": "half"}), &[("e", &cid)]);
        s.ok(e);
        let e = s.mv(agent, &id, "in_progress", "in_review", "T08");
        s.ok(e);
        let e = s.ev(agent, "claim.released", Some(&id), json!({"reason": "done"}));
        s.ok(e);
        let run = format!("run-b{}", i + 2);
        let e = s.findings(&id, &run, "sha-b2", &[], &[&fp]);
        s.ok(e);
        let e = s.evidence(&id, &run, "sha-b2", "Build", "full", "exact", vec![Scenario::verdict(&fp, "pass")]);
        let a = s.ok(e);
        assert_eq!(a.reactions().len(), 1, "closes by reaction");
    }
    let append_ms = t.elapsed().as_millis();
    let n = s.log.len();
    println!("synthetic: {} events, {} nodes: sign+append (BIP-340 verify + validate + fold + reactions) {} ms ({:.1} µs/event)", n, s.log.state.nodes.len(), append_ms, append_ms as f64 * 1000.0 / n as f64);

    // 3. pure fold of the same events
    let events = s.log.events.clone();
    let t = Instant::now();
    let st = fold_all(&params, &events);
    let fold_ms = t.elapsed().as_millis();
    println!("synthetic: pure fold {} ms ({:.2} µs/event), {} nodes", fold_ms, fold_ms as f64 * 1000.0 / n as f64, st.nodes.len());
    let t = Instant::now();
    let snap = st.snapshot_json(&params);
    println!("synthetic: snapshot {} ms ({} MB)", t.elapsed().as_millis(), snap.len() / 1_000_000);
    let t = Instant::now();
    let jsonl: Vec<String> = events.iter().map(|e| serde_json::to_string(e).unwrap()).collect();
    let bytes: usize = jsonl.iter().map(|l| l.len() + 1).sum();
    println!("synthetic: serialize log {} ms ({} MB jsonl)", t.elapsed().as_millis(), bytes / 1_000_000);
    let t = Instant::now();
    let parsed: Vec<sharedcontext::work::StoredEvent> = jsonl.iter().map(|l| serde_json::from_str(l).unwrap()).collect();
    println!("synthetic: parse log {} ms", t.elapsed().as_millis());
    let t = Instant::now();
    let st2 = fold_all(&params, &parsed);
    println!("synthetic: parse+fold total {} ms; deterministic={}", t.elapsed().as_millis() + 0, st2.snapshot(&params) == st.snapshot(&params));
}

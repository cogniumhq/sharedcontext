//! Writes the one fixture set (0.2): fixtures/log-0.2.jsonl, fixtures/expected-state.json,
//! fixtures/negative-events.jsonl, fixtures/registry.json.
//! Usage: gen-fixture [out_dir]   (default: the crate's fixtures/)

use std::path::PathBuf;
use sharedcontext::work::fixture;
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::PolicyDoc;

fn main() {
    let out = std::env::args().nth(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures"));
    std::fs::create_dir_all(&out).expect("mkdir fixtures");
    let policy = Policy::default_policy();
    let doc = PolicyDoc { actors: policy.actors.clone(), params: None };
    let s = fixture::build(policy);
    assert_eq!(s.log.rejects.len(), s.negatives.len(), "every reject in the journal is a recorded negative (no silent system rejects)");

    let mut jsonl = String::new();
    jsonl.push_str(&serde_json::to_string(&fixture::header("policy/default-policy.json", s.log.len(), s.log.state.nodes.len())).unwrap());
    jsonl.push('\n');
    for ev in &s.log.events {
        jsonl.push_str(&serde_json::to_string(ev).unwrap());
        jsonl.push('\n');
    }
    std::fs::write(out.join("log-0.2.jsonl"), &jsonl).unwrap();
    std::fs::write(out.join("expected-state.json"), s.log.snapshot_json()).unwrap();

    // the registry in force at seq 1 (the policy document's actors), with its digest
    let mut reg = serde_json::json!({"_fixture": "ticket-events/0.2 actor registry (seq 1 version; later versions are project.policy_set events in the log)", "policy_ref": doc.policy_ref(), "actors": doc.actors});
    reg["seeds"] = serde_json::json!(fixture::SEEDS.iter().map(|(l, seed)| serde_json::json!({"label": l, "seed": seed, "pubkey": s.keys.by_label(l).unwrap().pubkey()})).collect::<Vec<_>>());
    let mut regs = serde_json::to_string_pretty(&reg).unwrap();
    regs.push('\n');
    std::fs::write(out.join("registry.json"), regs).unwrap();

    let mut neg = String::new();
    neg.push_str(&serde_json::to_string(&serde_json::json!({
        "_fixture": "ticket-events/0.2 negative events",
        "note": "each line was refused by the log with `expect` when tried after `after_seq` positives (replay the positive log that far, then try it); `crypto_valid=false` lines must also fail a third-party NIP-01 verifier; the others pass crypto and fail policy",
        "count": s.negatives.len()
    })).unwrap());
    neg.push('\n');
    for n in &s.negatives {
        let v = serde_json::json!({"label": n.label, "expect": n.expected.name(), "crypto_valid": n.crypto_valid, "after_seq": n.after_seq, "received_at": n.received_at, "detail": n.detail, "event": n.event});
        neg.push_str(&serde_json::to_string(&v).unwrap());
        neg.push('\n');
    }
    std::fs::write(out.join("negative-events.jsonl"), &neg).unwrap();

    let kinds: std::collections::BTreeMap<&str, usize> = s.log.state.nodes.values().fold(Default::default(), |mut m, n| {
        *m.entry(n.kind.as_str()).or_default() += 1;
        m
    });
    let mut types: std::collections::BTreeMap<&str, usize> = Default::default();
    for e in &s.log.events {
        *types.entry(e.event.event_type().unwrap_or("?")).or_default() += 1;
    }
    let reasons: std::collections::BTreeSet<String> = s.negatives.iter().map(|n| n.expected.name()).collect();
    println!("events={} nodes={} negatives={} ({} distinct reasons) duplicates={} skipped={}", s.log.len(), s.log.state.nodes.len(), s.negatives.len(), reasons.len(), s.duplicates.len(), s.log.state.skipped.len());
    println!("nodes by kind: {:?}", kinds);
    println!("events by type: {:?}", types);
    println!("wrote {}", out.display());
}

//! Replays the committed fixture through a fresh, really-verifying Log and checks everything:
//! every positive accepted in order (reactions dedupe onto their seq), the log reproduced byte for
//! byte, the snapshot equal to expected-state.json, every negative refused with its `expect` at its
//! position, history re-verified under per-seq registries, and the policy version recorded on every
//! event recomputed by a replay of the log, and the narrow rule on every agent's `gate.cleared`; it
//! counts the `needs_input` and `blocked` releases. Exit 1 on any mismatch.
//! Usage: verify-fixture [fixtures_dir]

use std::path::PathBuf;
use sharedcontext::work::fixture;
use sharedcontext::work::log::{read_jsonl, Appended, Log};
use sharedcontext::work::policy::Policy;

fn main() {
    let dir = std::env::args().nth(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures"));
    let mut fails = 0usize;
    let events = read_jsonl(&std::fs::read_to_string(dir.join("log-0.2.jsonl")).unwrap());
    let negs: Vec<serde_json::Value> = std::fs::read_to_string(dir.join("negative-events.jsonl")).unwrap().lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).filter(|v: &serde_json::Value| v.get("event").is_some()).collect();

    let keys = fixture::Keyring::fixture();
    let mut log = Log::with_system_key(Policy::default_policy(), keys.system());
    let mut ni = 0usize;
    let mut neg_checked = 0usize;
    let mut try_negs = |log: &mut Log, upto: u64, fails: &mut usize| {
        while ni < negs.len() && negs[ni]["after_seq"].as_u64().unwrap_or(u64::MAX) <= upto {
            let n = &negs[ni];
            let raw = n["event"].to_string();
            let at = n["received_at"].as_u64().unwrap();
            let got = match log.append(&raw, at) {
                Ok(_) => "accepted".to_string(),
                Err(r) => r.reason.name(),
            };
            if got != n["expect"].as_str().unwrap() {
                *fails += 1;
                eprintln!("FAIL negative `{}` after seq {}: expected {}, got {}", n["label"], upto, n["expect"], got);
            }
            neg_checked += 1;
            ni += 1;
        }
    };
    let mut newer_minor = vec![];
    for e in &events {
        log.accept_nothing_unknown();
        try_negs(&mut log, e.seq - 1, &mut fails);
        // the fixture holds events from a "newer minor": the service that wrote them accepted an
        // unknown type (one) or unknown top-level fields (three probes written before the log
        // refused unknown fields)
        log.accept_as_written(&e.event);
        if log.accept_unknown_types || log.accept_unknown_fields {
            newer_minor.push(e.seq);
        }
        let raw = serde_json::to_string(&e.event).unwrap();
        match log.append(&raw, e.received_at) {
            Ok(Appended::New { seq, .. }) | Ok(Appended::Duplicate { seq, .. }) if seq == e.seq => {}
            other => {
                fails += 1;
                eprintln!("FAIL positive seq {} {:?}: {:?}", e.seq, e.event.event_type(), other);
            }
        }
    }
    log.accept_nothing_unknown();
    try_negs(&mut log, u64::MAX, &mut fails);
    // fixtures/README.md: seq 213 (claim `priority_hint`), 214 (`note.reacted`), 215 (note `weight`)
    // and 216 (note `meta`) are the only events a strict service would not have appended itself
    if newer_minor != [213, 214, 215, 216] {
        fails += 1;
        eprintln!("FAIL events written by a newer minor: {newer_minor:?}, the fixture documents [213, 214, 215, 216]");
    }
    // every accepted gate.cleared signed by an agent is a claimant's `wait_ended` clear of a `job:`
    // gate (the narrow rule); and the needs_input releases, on which the fold gates the node
    let mut agent_clears = 0usize;
    for e in &events {
        if e.event.event_type() != Some("gate.cleared") || log.registry_at(e.seq).role_of(&e.event.pubkey) != Some("agent") {
            continue;
        }
        let c = e.event.content_value().unwrap_or_default();
        let ok = c["reason"] == sharedcontext::work::types::WAIT_ENDED && c["ref"].as_str().map(sharedcontext::work::types::is_job_gate_ref).unwrap_or(false);
        if !ok {
            fails += 1;
            eprintln!("FAIL seq {}: an agent's gate.cleared outside the narrow rule (reason wait_ended, a job: gate): {c}", e.seq);
        }
        agent_clears += 1;
    }
    let needs_input = events.iter().filter(|e| e.event.event_type() == Some("claim.released") && e.event.content_value().map(|c| c["reason"] == sharedcontext::work::types::NEEDS_INPUT).unwrap_or(false)).count();
    if agent_clears == 0 || needs_input == 0 {
        fails += 1;
        eprintln!("FAIL narrow rule: {agent_clears} claimant wait_ended clears and {needs_input} needs_input releases; the fixture has at least one of each");
    }
    println!("{needs_input} needs_input releases (the fold gates each node human_input unless it is gated already), {agent_clears} claimant wait_ended clear(s) of a job: gate");
    // the blocked releases, on which the fold moves the node to `blocked` with no gate; the replay
    // below checks the resulting states against expected-state.json
    let blocked_releases = events.iter().filter(|e| e.event.event_type() == Some("claim.released") && e.event.content_value().map(|c| c["reason"] == sharedcontext::work::types::RELEASE_BLOCKED).unwrap_or(false)).count();
    if blocked_releases < 4 {
        fails += 1;
        eprintln!("FAIL blocked releases: {blocked_releases}; the fixture has at least 4 (I12 and the blocked-release section)");
    }
    println!("{blocked_releases} blocked releases (the fold moves each open, ungated node to blocked with no gate)");
    if log.events != events {
        fails += 1;
        eprintln!("FAIL replayed log differs from the fixture");
    }
    let expected = std::fs::read_to_string(dir.join("expected-state.json")).unwrap();
    if log.snapshot_json() != expected {
        fails += 1;
        eprintln!("FAIL snapshot differs from expected-state.json");
    }
    match log.verify_history() {
        Ok(n) => println!("history re-verifies under per-seq registries: {} events, {} registry versions", n, log.registry_versions().len()),
        Err(e) => {
            fails += 1;
            eprintln!("FAIL history: {:?}", e);
        }
    }
    // every event in the committed file records the policy version it was checked against
    match sharedcontext::work::log::verify_policy_versions(&Policy::default_policy(), &Default::default(), events.iter(), false) {
        Ok(n) => {
            let versions: std::collections::BTreeSet<&str> = events.iter().filter_map(|e| e.policy_version.as_deref()).collect();
            println!("policy versions: {} events verified by replay, {} distinct versions", n, versions.len());
        }
        Err(e) => {
            fails += 1;
            eprintln!("FAIL policy version: {:?}", e);
        }
    }
    // every positive again → Duplicate, nothing appended (the type and field checks precede
    // idempotency, so the newer-minor events need the newer-minor service setting)
    log.accept_unknown_types = true;
    log.accept_unknown_fields = true;
    let len = log.len();
    for e in &events {
        let raw = serde_json::to_string(&e.event).unwrap();
        if !matches!(log.append(&raw, e.received_at + 1000), Ok(Appended::Duplicate { .. })) {
            fails += 1;
            eprintln!("FAIL resend of seq {} is not a duplicate", e.seq);
        }
    }
    if log.len() != len {
        fails += 1;
        eprintln!("FAIL resends appended {} events", log.len() - len);
    }
    println!("positive: {} events replayed, {} nodes, {} negatives checked, snapshot {} bytes", events.len(), log.state.nodes.len(), neg_checked, expected.len());
    if fails == 0 {
        println!("ALL PASS");
    } else {
        eprintln!("{} FAILURES", fails);
        std::process::exit(1);
    }
}

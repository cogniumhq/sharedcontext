//! Cost per event: sign, id, crypto verify, shape check (10K batch). The full log-append cost is in
//! `bench-fold` (append = verify + validate + fold + reactions).
use std::time::Instant;

use serde_json::json;
use sharedcontext::signed::*;

const N: usize = 10_000;
const PJ: &str = "pj_01J9F4K1Y2Z3A4B5C6D7E8F9G0";

fn main() {
    let agent = Signer::from_seed("bench-agent");
    let t0 = 1_761_300_000u64;
    let builders: Vec<EventBuilder> = (0..N)
        .map(|i| agent.builder(t0, "note.added", PJ, &format!("01JB{i:022}")).node("tk_01JB00AAAAAAAAAAAAAAAAAAAA").content(json!({"layer":"working","text":format!("note {i}")})))
        .collect();
    let t = Instant::now();
    let events: Vec<Event> = builders.into_iter().map(|b| b.sign(&agent.secret())).collect();
    let sign_us = t.elapsed().as_secs_f64() * 1e6 / N as f64;

    let raws: Vec<String> = events.iter().map(Event::to_json).collect();
    let bytes: usize = raws.iter().map(String::len).sum();

    for r in raws.iter().take(500) {
        Event::parse(r).unwrap().verify_crypto().unwrap();
    }
    let t = Instant::now();
    for r in &raws {
        Event::parse(r).unwrap().verify_crypto().unwrap();
    }
    let verify_us = t.elapsed().as_secs_f64() * 1e6 / N as f64;

    let t = Instant::now();
    for e in &events {
        std::hint::black_box(event_id(&e.unsigned()));
    }
    let id_us = t.elapsed().as_secs_f64() * 1e6 / N as f64;

    let sv = StaticVerifier;
    let t = Instant::now();
    for r in &raws {
        sv.verify(r, t0).unwrap();
    }
    let static_us = t.elapsed().as_secs_f64() * 1e6 / N as f64;

    println!("batch {N} events, avg {} bytes/event (JSON)", bytes / N);
    println!("sign:            {sign_us:8.1} µs/event   (id + BIP-340, deterministic aux)");
    println!("id (sha256):     {id_us:8.1} µs/event");
    println!("verify crypto:   {verify_us:8.1} µs/event   (parse + id + BIP-340)");
    println!("StaticVerifier:  {static_us:8.1} µs/event   (crypto + shape + canonical content)");
}

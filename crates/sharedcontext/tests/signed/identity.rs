//! Envelope-level tests: id/sign/verify cross-checked against rust-nostr, one-byte tampering,
//! canonical content rules, the pinned tag rules (7411, `w`, single-letter tags, 900 s skew),
//! determinism.
//! Registry/rotation/rate-limit/role behaviour is tested at the log, in `sharedcontext::work`.

use serde_json::json;
use sharedcontext::signed::*;

const T0: u64 = 1_761_300_000;
const PJ: &str = "pj_01J9ZZZZZZZZZZZZZZZZZZZZZZ";
const TK: &str = "tk_01JBAAAAAAAAAAAAAAAAAAAAAA";

fn agent() -> Signer {
    Signer::from_seed("agent-1")
}

fn claim(s: &Signer, cid: &str) -> Event {
    s.builder(T0, "claim.taken", PJ, cid).node(TK).content(json!({"lease_s":1800,"intent":"fix","on_sha":"a1b2c3"})).sign(&s.secret())
}

#[test]
fn id_matches_rust_nostr_and_signature_verifies() {
    let a = agent();
    let ev = claim(&a, "01JB0001");
    assert_eq!(ev.verify_crypto(), Ok(()));
    let n = ev.to_nostr().unwrap();
    assert!(n.verify_id(), "our sha256 id == rust-nostr EventId::compute");
    assert!(n.verify().is_ok(), "rust-nostr verifies id + sig");
    assert!(ev.serialize_nip01().starts_with(&format!("[0,\"{}\",{},7411,[[\"w\",\"claim.taken\"],[\"n\",", ev.pubkey, T0)));
    assert_eq!(ev.kind, TICKET_KIND);
    assert_eq!(ev.event_type(), Some("claim.taken"));
}

#[test]
fn signing_is_deterministic_per_key_and_body() {
    let a = agent();
    let e1 = claim(&a, "01JB0001");
    let e2 = claim(&a, "01JB0001");
    assert_eq!(e1, e2, "same body + key → same bytes (aux = sha256(id))");
    let b = Signer::from_seed("agent-2");
    let e3 = b.builder(T0, "claim.taken", PJ, "01JB0001").node(TK).content(json!({"lease_s":1800,"intent":"fix","on_sha":"a1b2c3"})).sign(&b.secret());
    assert_ne!(e1.sig, e3.sig);
    assert_eq!(e3.verify_crypto(), Ok(()));
}

#[test]
fn tampering_one_byte_fails() {
    let ev = claim(&agent(), "01JB0002");
    let mut t = ev.clone();
    t.content = t.content.replace("1800", "1801");
    assert_eq!(t.verify_crypto(), Err(RejectReason::BadId));
    let mut t = ev.clone();
    let last = t.id.pop().unwrap();
    t.id.push(if last == '0' { '1' } else { '0' });
    assert_eq!(t.verify_crypto(), Err(RejectReason::BadId));
    let mut t = ev.clone();
    let last = t.sig.pop().unwrap();
    t.sig.push(if last == '0' { '1' } else { '0' });
    assert_eq!(t.verify_crypto(), Err(RejectReason::BadSignature));
    let mut t = ev.clone();
    t.created_at += 1;
    assert_eq!(t.verify_crypto(), Err(RejectReason::BadId));
    let mut t = ev.clone();
    t.tags[1][1] = "tk_01JBAAAAAAAAAAAAAAAAAAAAAB".into();
    assert_eq!(t.verify_crypto(), Err(RejectReason::BadId));
    // valid id recomputed over tampered content but old sig → BadSignature
    let mut t = ev.clone();
    t.content = t.content.replace("1800", "1801");
    t.id = t.compute_id();
    assert_eq!(t.verify_crypto(), Err(RejectReason::BadSignature));
    // the same through the trait
    let sv = StaticVerifier;
    assert_eq!(sv.verify(&t.to_json(), T0), Err(RejectReason::BadSignature));
    assert_eq!(sv.verify(&ev.to_json(), T0), Ok(()));
}

#[test]
fn canonical_content_rules() {
    let a = agent();
    let good = |c: &str| {
        let (mut u, _) = a.builder(T0, "claim.taken", PJ, "c").node(TK).unsigned();
        u.content = c.to_string();
        sign(u, &a.secret()).verify_shape(T0)
    };
    assert_eq!(good(r#"{"a":1,"b":{"x":[1,2],"y":"z"}}"#), Ok(()));
    assert_eq!(good(r#"{"b":1,"a":2}"#), Err(RejectReason::ContentNotCanonical), "unsorted keys");
    assert_eq!(good(r#"{"a":1, "b":2}"#), Err(RejectReason::ContentNotCanonical), "whitespace");
    assert_eq!(good(r#"{"a":{"z":1,"y":2}}"#), Err(RejectReason::ContentNotCanonical), "nested unsorted");
    assert_eq!(good(r#"{"a":1}"#), Ok(()));
    assert_eq!(good(r#"[1,2]"#), Err(RejectReason::ContentNotCanonical), "not an object");
    assert_eq!(good(r#"{"a":1.0}"#), Err(RejectReason::ContentNotCanonical), "integral float: JS prints 1");
    assert_eq!(good(r#"{"a":1e3}"#), Err(RejectReason::ContentNotCanonical), "exponent form");
    assert_eq!(good(r#"{"a":0.5}"#), Ok(()), "non-integral float accepted");
    assert_eq!(good(""), Err(RejectReason::ContentNotCanonical), "empty");
    assert_eq!(good(r#"{"a":"\u00e9"}"#), Err(RejectReason::ContentNotCanonical), "escaped non-ascii, canonical is raw utf-8");
    assert_eq!(good("{\"a\":\"é\"}"), Ok(()));
    // bytewise key order: "Z" (0x5a) sorts before "a" (0x61)
    assert_eq!(good(r#"{"Z":1,"a":2}"#), Ok(()));
    assert_eq!(good(r#"{"a":2,"Z":1}"#), Err(RejectReason::ContentNotCanonical));
}

/// The bytewise canonical rule stays (RFC 8785 except key order, which differs only for non-ASCII
/// keys; the contract's keys are ASCII). Pinned byte for byte so a change of rule is a deliberate
/// edit here, not a side effect of a serializer upgrade.
#[test]
fn canonical_bytewise_rule_pinned() {
    let a = agent();
    let shape = |c: &str| {
        let (mut u, _) = a.builder(T0, "note.added", PJ, "c").node(TK).unsigned();
        u.content = c.to_string();
        sign(u, &a.secret()).verify_shape(T0)
    };
    // non-ASCII values: raw UTF-8, BMP and astral alike; only `"`, `\` and control characters are
    // escaped, controls as `\t` `\n` … or lowercase `\u00XX`
    let v = json!({"text": "naïve — 日本語 😀 \"q\" \\ \t\n\u{1}", "b": 1, "a": [true, null, -3]});
    let c = canonical_content(&v);
    assert_eq!(c, "{\"a\":[true,null,-3],\"b\":1,\"text\":\"naïve — 日本語 😀 \\\"q\\\" \\\\ \\t\\n\\u0001\"}");
    assert_eq!(check_canonical_content(&c).map(|_| ()), Ok(()));
    assert_eq!(shape(&c), Ok(()));
    assert!(c.as_bytes().windows(4).any(|w| w == "😀".as_bytes()), "the astral character is its four raw UTF-8 bytes");
    assert!(!c.contains("\\u00ef") && !c.contains("\\ud83d"), "no \\u escape for non-ASCII");
    // the same values spelled with \u escapes are not canonical (one spelling per value)
    assert_eq!(shape(r#"{"t":"na\u00efve"}"#), Err(RejectReason::ContentNotCanonical), "escaped BMP character");
    assert_eq!(shape(r#"{"t":"\ud83d\ude00"}"#), Err(RejectReason::ContentNotCanonical), "escaped surrogate pair");
    assert_eq!(shape(r#"{"t":"\u0041"}"#), Err(RejectReason::ContentNotCanonical), "escaped ASCII");
    assert_eq!(shape("{\"t\":\"\\u0001\"}"), Ok(()), "a control character is escaped, lowercase hex");
    assert_eq!(shape("{\"t\":\"\\u001F\"}"), Err(RejectReason::ContentNotCanonical), "uppercase hex is another spelling");
    // ASCII keys: bytewise order = UTF-16 code-unit order (JavaScript, RFC 8785). Digits, then
    // uppercase, then `_`, then lowercase; a prefix sorts before its extensions.
    let keys = ["aa", "a_", "a1", "_x", "Zz", "Z", "0", "a", "b"];
    let mut bytewise: Vec<&str> = keys.to_vec();
    bytewise.sort_by(|x, y| x.as_bytes().cmp(y.as_bytes()));
    let mut utf16: Vec<&str> = keys.to_vec();
    utf16.sort_by(|x, y| x.encode_utf16().cmp(y.encode_utf16()));
    assert_eq!(bytewise, utf16, "identical for ASCII keys");
    assert_eq!(bytewise, ["0", "Z", "Zz", "_x", "a", "a1", "a_", "aa", "b"]);
    let obj: serde_json::Map<String, serde_json::Value> = keys.iter().enumerate().map(|(i, k)| (k.to_string(), json!(i))).collect();
    assert_eq!(canonical_content(&serde_json::Value::Object(obj)), r#"{"0":6,"Z":5,"Zz":4,"_x":3,"a":7,"a1":2,"a_":1,"aa":0,"b":8}"#);
    // Where the two orders part: a key above U+FFFF against one in U+E000..U+FFFF. Bytewise puts
    // U+FF61 (EF BD A1) before U+1F600 (F0 9F 98 80); UTF-16 puts U+1F600 (D83D …) first. No
    // contract key is non-ASCII; pinned so that a switch to RFC 8785 is a visible change.
    assert_eq!(canonical_content(&json!({"😀": 1, "｡": 2})), "{\"｡\":2,\"😀\":1}");
    assert_eq!(shape("{\"｡\":2,\"😀\":1}"), Ok(()));
    assert_eq!(shape("{\"😀\":1,\"｡\":2}"), Err(RejectReason::ContentNotCanonical), "RFC 8785 order is not this rule's");
}

#[test]
fn tag_rules_pinned() {
    let a = agent();
    let shape = |f: &dyn Fn(&mut UnsignedEvent)| {
        let (mut u, _) = a.builder(T0, "claim.taken", PJ, "01JB0003").node(TK).content(json!({"lease_s":1})).unsigned();
        f(&mut u);
        sign(u, &a.secret()).verify_shape(T0)
    };
    assert_eq!(shape(&|_| {}), Ok(()));
    assert_eq!(shape(&|u| u.kind = 7400), Err(RejectReason::WrongKind), "the old placeholder kind");
    assert_eq!(shape(&|u| u.kind = 1), Err(RejectReason::WrongKind));
    assert_eq!(shape(&|u| u.tags.retain(|t| t[0] != "w")), Err(RejectReason::MissingTag));
    assert_eq!(shape(&|u| u.tags[0][0] = "x".into()), Err(RejectReason::MissingTag), "the old `x` type tag is not the type tag any more");
    assert_eq!(shape(&|u| u.tags.retain(|t| t[0] != "n")), Err(RejectReason::MissingTag));
    assert_eq!(shape(&|u| u.tags.retain(|t| t[0] != "j")), Err(RejectReason::MissingTag));
    assert_eq!(shape(&|u| u.tags.retain(|t| t[0] != "c")), Err(RejectReason::MissingTag));
    assert_eq!(shape(&|u| u.tags.retain(|t| t[0] != "v")), Err(RejectReason::MissingTag));
    assert_eq!(shape(&|u| u.tags[4][1] = "2".into()), Ok(()), "the major is the log's check (unsupported_schema_major), not the envelope's");
    assert_eq!(shape(&|u| u.tags[3][1] = "x".repeat(64)), Ok(()), "c = 64 bytes ok");
    assert_eq!(shape(&|u| u.tags[3][1] = "x".repeat(65)), Err(RejectReason::BadTag), "c = 65 bytes");
    assert_eq!(shape(&|u| u.tags[3][1] = "é".repeat(33)), Err(RejectReason::BadTag), "c = 66 bytes utf-8");
    assert_eq!(shape(&|u| u.tags.push(vec!["type".into(), "x".into()])), Err(RejectReason::BadTag), "multi-letter tag name");
    assert_eq!(shape(&|u| u.tags.push(vec!["e".into()])), Err(RejectReason::BadTag), "tag without value");
    assert_eq!(shape(&|u| u.tags.push(vec!["e".into(), "".into()])), Err(RejectReason::BadTag), "empty value");
    assert_eq!(shape(&|u| u.tags.push(vec!["1".into(), "x".into()])), Err(RejectReason::BadTag), "digit tag name");
    assert_eq!(shape(&|u| u.tags.push(vec!["q".into(), "anything".into()])), Ok(()), "unknown single-letter tags pass (the fold ignores them)");
    assert_eq!(shape(&|u| u.tags[0][1] = "claimtaken".into()), Err(RejectReason::BadTag), "type without a dot");
    assert_eq!(shape(&|u| u.created_at = T0 + 900), Ok(()));
    assert_eq!(shape(&|u| u.created_at = T0 + 901), Err(RejectReason::FutureTimestamp));
    assert_eq!(shape(&|u| u.created_at = 1), Ok(()), "no lower bound: offline agents may sign in the past");
    // project.* events need no n tag
    let p = Signer::from_seed("steward").builder(T0, "project.created", PJ, "01JB0004").content(json!({"name":"demo"}));
    let st = Signer::from_seed("steward");
    assert_eq!(p.sign(&st.secret()).verify_shape(T0), Ok(()));
    // cost.recorded may name no node (its `n` is optional); every other non-project type needs `n`
    let c = st.builder(T0, "cost.recorded", PJ, "01JB0006").content(json!({"amount": 1}));
    assert_eq!(c.sign(&st.secret()).verify_shape(T0), Ok(()));
    let g = st.builder(T0, "gate.approved", PJ, "01JB0007").content(json!({"ref": "x"}));
    assert_eq!(g.sign(&st.secret()).verify_shape(T0), Err(RejectReason::MissingTag));
    assert!(sharedcontext::signed::node_tag_optional("project.budget_set") && sharedcontext::signed::node_tag_optional("cost.recorded") && !sharedcontext::signed::node_tag_optional("actor.enrolled"));
    // extra single-letter indexes e / p pass
    let e = a.builder(T0, "claim.renewed", PJ, "01JB0005").node(TK).content(json!({"lease_s":1800})).tag("e", &"0".repeat(64)).tag("p", &a.pubkey()).sign(&a.secret());
    assert_eq!(e.verify_shape(T0), Ok(()));
}

#[test]
fn malformed_json_and_extra_fields() {
    let v = StaticVerifier;
    assert_eq!(v.verify("not json", T0), Err(RejectReason::Malformed));
    assert_eq!(v.verify(r#"{"id":"x"}"#, T0), Err(RejectReason::Malformed));
    assert_eq!(v.verify(r#"{"id":"x","pubkey":"y","created_at":1,"kind":7411,"tags":[],"content":"{}","sig":"z","extra":1}"#, T0), Err(RejectReason::Malformed));
    assert_eq!(v.verify(r#"{"id":"x","pubkey":"y","created_at":1,"kind":7411,"tags":[],"content":"{}","sig":"z"}"#, T0), Err(RejectReason::BadId));
}

#[test]
fn signer_signs_a_drafted_unsigned_value() {
    let a = agent();
    let (u, _) = a.builder(T0, "note.added", PJ, "d1").node(TK).content(json!({"layer":"working","text":"x"})).unsigned();
    let drafted = serde_json::to_value(&u).unwrap();
    let ev = a.sign_value(&drafted).unwrap();
    assert_eq!(ev.verify_crypto(), Ok(()));
    let other = Signer::from_seed("agent-2");
    assert!(other.sign_value(&drafted).is_err(), "a draft names the signer's pubkey");
}

#[test]
fn registry_digest_and_token_bucket() {
    let mut r = Registry::default();
    r.insert("aa", Actor::new("agent", "a").with_owner("bb").expiring(T0 + 100));
    r.insert("bb", Actor::new("person", "b"));
    let d1 = r.policy_ref();
    assert!(d1.starts_with("sha256:"));
    let parsed: Registry = serde_json::from_str(&r.canonical_json()).unwrap();
    assert_eq!(parsed, r);
    r.remove("aa");
    assert_ne!(r.policy_ref(), d1);
    let mut b = TokenBucket::new(60, T0);
    for _ in 0..60 {
        assert_eq!(b.try_take(T0), Ok(()));
    }
    assert_eq!(b.try_take(T0), Err(RejectReason::RateLimited));
    assert!(!b.peek(T0));
    assert!(b.peek(T0 + 1));
    assert_eq!(b.try_take(T0 + 1), Ok(()));
    assert_eq!(b.try_take(T0 + 1), Err(RejectReason::RateLimited));
    assert_eq!(RejectReason::from_name("gate_open"), Some(RejectReason::GateOpen));
    assert_eq!(RejectReason::PolicyUnresolved.name(), "policy_unresolved");
}

/// The past bound on `created_at` as a pure rule. The envelope check keeps no lower bound
/// (`verify_shape` above, `created_at = 1` passes); a log that is given a `PastSkew` refuses at
/// admission. Edge, just inside, just outside; roles; the default; validation; the reject name.
#[test]
fn past_skew_bound_edge_inside_outside() {
    let b = PastSkew::default();
    assert_eq!((b.skew_s, b.roles.clone()), (900, vec!["agent".to_string()]), "default: 900 s for agents");
    assert_eq!((PAST_SKEW_S, PAST_SKEW_ROLES), (FUTURE_SKEW_S, &["agent"][..]), "the same number as the future skew");
    let now = T0;
    assert_eq!(b.check("agent", now - 900, now), Ok(()), "at the edge: created_at = received_at − 900 is accepted");
    assert_eq!(b.check("agent", now - 899, now), Ok(()), "just inside");
    assert_eq!(b.check("agent", now - 901, now), Err(RejectReason::PastTimestamp), "just outside");
    assert_eq!(b.check("agent", now + 900, now), Ok(()), "the future side is the envelope's (FutureTimestamp)");
    assert_eq!(b.check("agent", 0, 900), Ok(()), "saturating near the epoch");
    assert_eq!(b.check("agent", 0, 901), Err(RejectReason::PastTimestamp));
    for role in ["person", "steward", "system", "adapter"] {
        assert_eq!(b.check(role, 1, now), Ok(()), "{role} is not covered by default");
    }
    let wide = PastSkew::new(60, &["agent", "person"]);
    assert_eq!(wide.check("person", now - 61, now), Err(RejectReason::PastTimestamp));
    assert_eq!(wide.check("person", now - 60, now), Ok(()));
    assert!(past_skew_exceeded(now - 61, now, 60) && !past_skew_exceeded(now - 60, now, 60));
    assert!(b.validate().is_ok() && wide.validate().is_ok());
    assert!(PastSkew::new(0, &["agent"]).validate().unwrap_err().contains("at least 1"));
    assert!(PastSkew::new(900, &[]).validate().unwrap_err().contains("at least one role"));
    assert!(PastSkew::new(900, &["robot"]).validate().unwrap_err().contains("unknown role \"robot\""));
    // the reject name: one list for the journal and MCP; not an envelope reason (the verifier
    // never produces it, so a re-verification of history never meets it)
    assert_eq!(RejectReason::PastTimestamp.name(), "past_timestamp");
    assert_eq!(RejectReason::from_name("past_timestamp"), Some(RejectReason::PastTimestamp));
    assert!(!RejectReason::PastTimestamp.is_envelope() && RejectReason::FutureTimestamp.is_envelope());
    // and the stateless verifier still accepts an old event (history re-verification is unchanged)
    let a = agent();
    let old = a.builder(1, "claim.taken", PJ, "01JB0099").node(TK).content(json!({"intent":"fix"})).sign(&a.secret());
    assert_eq!(StaticVerifier.verify(&old.to_json(), T0), Ok(()));
    // serde shape (the store and service configs carry it)
    assert_eq!(serde_json::to_value(&b).unwrap(), json!({"skew_s": 900, "roles": ["agent"]}));
    assert!(serde_json::from_value::<PastSkew>(json!({"skew_s": 900, "roles": ["agent"], "x": 1})).is_err());
}

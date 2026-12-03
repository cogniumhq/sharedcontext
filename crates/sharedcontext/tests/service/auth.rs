//! Auth on `/mcp`.
//!
//! - a bearer on every `/mcp` request under `production`: a directory exchanged token verified
//!   RS256 against the issuer's JWKS (expired, wrong audience, wrong issuer, wrong algorithm,
//!   another key, no actor and another org refused), or a service credential known by its digest;
//! - scopes as tool sets, and the signer binding: a write signed by a key that is not the
//!   caller's, or not in the registry, is refused 403 before the log sees it (no reject entry);
//! - under `test`, a loopback request without `Authorization` is served as before; the JWKS is
//!   fetched over HTTP (discovery, then `jwks_uri`) once and cached;
//! - an unknown `kid` refetches the key set (rotation).
//!
//! The RSA keys are generated per run (aws-lc-rs) and the tokens signed here; the service
//! verifies them with jsonwebtoken over ring.

mod common;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair, KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256};
use common::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sharedcontext::service::auth::JwksSource;
use sharedcontext::service::{Clock, Injected, Running, Service};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use sharedcontext::work::fixture::{AGENT_A, AGENT_B, PROJECT, STEWARD, STRANGER};

const ISS: &str = "https://id.example.org";
const AUD: &str = "https://tickets.example.org/mcp";
const ORG: &str = "org_example";
const AGENT_USER: &str = "usr_agent_a";
const SPONSOR: &str = "usr_sponsor";
const STEWARD_CRED: &str = "svc-steward-credential-7d1f0c";
const BRIDGE_CRED: &str = "svc-chat-bridge-credential-52aa9e";
const ISSUE: &str = "tk_01JBAUTH000000000000000001";
const ALL: &str = "tickets:read tickets:claim tickets:write";

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// An RSA signing key, generated for this run only.
struct Rsa {
    kp: KeyPair,
    kid: String,
}

impl Rsa {
    fn new(kid: &str) -> Rsa {
        Rsa { kp: KeyPair::generate(KeySize::Rsa2048).unwrap(), kid: kid.into() }
    }
    fn jwk(&self) -> Value {
        let c = PublicKeyComponents::<Vec<u8>>::from(self.kp.public_key());
        let strip = |v: &[u8]| v.iter().skip_while(|b| **b == 0).copied().collect::<Vec<u8>>();
        json!({"kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256", "n": b64(&strip(&c.n)), "e": b64(&strip(&c.e))})
    }
    fn sign(&self, header: &Value, claims: &Value) -> String {
        let msg = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
        let mut sig = vec![0; self.kp.public_modulus_len()];
        self.kp.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), msg.as_bytes(), &mut sig).unwrap();
        format!("{msg}.{}", b64(&sig))
    }
    fn token(&self, claims: &Value) -> String {
        self.sign(&json!({"alg": "RS256", "typ": "JWT", "kid": self.kid}), claims)
    }
}

/// An exchanged token's claims, edited.
fn claims(edit: impl FnOnce(&mut Value)) -> Value {
    let mut c = json!({"iss": ISS, "aud": AUD, "sub": SPONSOR, "act": {"sub": AGENT_USER}, "org": ORG, "scope": ALL, "iat": T0, "exp": T0 + 600, "jti": "xtk_01"});
    edit(&mut c);
    c
}

/// The JWKS as the tests set it, counting fetches.
struct Jwks {
    doc: Mutex<Value>,
    fetches: AtomicUsize,
}

impl JwksSource for Jwks {
    fn fetch(&self) -> Result<Value, String> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        Ok(self.doc.lock().unwrap().clone())
    }
}

fn digest(cred: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(cred.as_bytes())))
}

fn edit(t: &Tenant, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(t.config_path(), serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

/// The auth section: the agent `AGENT_USER` holds AGENT_A and STRANGER (not registered); the
/// steward's tool holds the steward key; a chat bridge reads only.
fn auth_section(issuer: &str, audience: &str) -> Value {
    json!({
        "issuer": issuer,
        "audience": audience,
        "org": ORG,
        "agents": {AGENT_USER: [AGENT_A, STRANGER]},
        "services": {
            "steward-tool": {"digest": digest(STEWARD_CRED), "keys": [STEWARD], "tools": ["submit", "stats", "state"]},
            "chat-bridge": {"digest": digest(BRIDGE_CRED), "tools": ["subscribe", "stats"]}
        },
        "raw_key_prefixes": ["dirkey_"]
    })
}

/// A tenant under `production` (its own copy of the default policy), listening on loopback,
/// with auth on and the JWKS injected.
async fn production(jwks: Arc<Jwks>) -> (Tenant, Running) {
    let t = Tenant::new(&[], false, 0);
    std::fs::write(t.dir.path().join("policy.json"), sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    edit(&t, |v| {
        v["profile"] = "production".into();
        v["policy_file"] = "policy.json".into();
        v["auth"] = auth_section(ISS, AUD);
    });
    let mut inj = Injected::new(Clock::manual(T0 * 1000));
    inj.jwks = Some(jwks);
    let r = Service::start(t.config(), inj).await.unwrap();
    (t, r)
}

/// The org claim's name is the deployment's (`auth.org_claim`, default `org`), so any identity
/// service can sit behind the issuer. The claim it names is checked as `org` was; `org` itself is
/// then just another claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_org_claim_is_configurable() {
    let key = Rsa::new("k1");
    let t = Tenant::new(&[], false, 0);
    std::fs::write(t.dir.path().join("policy.json"), sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    edit(&t, |v| {
        v["profile"] = "production".into();
        v["policy_file"] = "policy.json".into();
        v["auth"] = auth_section(ISS, AUD);
        v["auth"]["org_claim"] = "tenant".into();
    });
    let mut inj = Injected::new(Clock::manual(T0 * 1000));
    inj.jwks = Some(jwks_of(&[&key]));
    let r = Service::start(t.config(), inj).await.unwrap();
    let addr = r.addr();
    tokio::task::spawn_blocking(move || {
        let named = key.token(&claims(|c| {
            c.as_object_mut().unwrap().remove("org");
            c["tenant"] = ORG.into();
        }));
        let (st, _, v) = post(addr, Some(&bearer(&named)), &init());
        assert_eq!(st, 200, "{v}");
        // `org` alone no longer carries it
        let (st, _, v) = post(addr, Some(&bearer(&key.token(&claims(|_| {})))), &init());
        assert_eq!((st, v["reason"].as_str()), (401, Some("claims")), "{v}");
        assert!(v.to_string().contains("no tenant"), "{v}");
        // another org in the named claim: 403, as before
        let other = key.token(&claims(|c| c["tenant"] = "org_other".into()));
        let (st, _, v) = post(addr, Some(&bearer(&other)), &init());
        assert_eq!((st, v["reason"].as_str()), (403, Some("org")), "{v}");
    })
    .await
    .unwrap();
    r.shutdown().await;
}

fn jwks_of(keys: &[&Rsa]) -> Arc<Jwks> {
    Arc::new(Jwks { doc: Mutex::new(json!({"keys": keys.iter().map(|k| k.jwk()).collect::<Vec<_>>()})), fetches: AtomicUsize::new(0) })
}

fn init() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
}

fn call(tool: &str, args: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": args}})
}

/// POST `/mcp` with an optional `Authorization` value; (status, head, body as JSON or text).
fn post(addr: SocketAddr, authorization: Option<&str>, body: &Value) -> (u16, String, Value) {
    let h: Vec<(&str, &str)> = authorization.iter().map(|a| ("Authorization", *a)).collect();
    let (st, head, text) = http_with(addr, "POST", "/mcp", Some(body), &h);
    let v = serde_json::from_str(&text).unwrap_or_else(|_| text.lines().filter_map(|l| l.strip_prefix("data:")).filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok()).next().unwrap_or(Value::String(text.clone())));
    (st, head, v)
}

fn bearer(t: &str) -> String {
    format!("Bearer {t}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_needs_a_valid_bearer_on_every_request() {
    let key = Rsa::new("k1");
    let other = Rsa::new("k1"); // same kid, another key: the signature fails
    let jwks = jwks_of(&[&key]);
    let (_t, r) = production(jwks.clone()).await;
    let addr = r.addr();
    tokio::task::spawn_blocking(move || {
        // none at all, even from loopback: 401 with a Bearer challenge
        let (st, head, v) = post(addr, None, &init());
        assert_eq!(st, 401, "{v}");
        assert!(head.to_ascii_lowercase().contains("www-authenticate: bearer"), "{head}");
        assert_eq!(v["reason"], "missing");

        // a valid exchanged token
        let ok = key.token(&claims(|_| {}));
        let (st, _, v) = post(addr, Some(&bearer(&ok)), &init());
        assert_eq!(st, 200, "{v}");
        // exp within the 30 s skew is still accepted
        let (st, _, v) = post(addr, Some(&bearer(&key.token(&claims(|c| c["exp"] = (T0 - 30).into())))), &init());
        assert_eq!(st, 200, "{v}");

        let hs256 = {
            // the classic confusion: HS256 keyed with public material, the kid of a real key
            let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key.jwk()["n"].as_str().unwrap().as_bytes());
            let msg = format!("{}.{}", b64(json!({"alg": "HS256", "typ": "JWT", "kid": "k1"}).to_string().as_bytes()), b64(claims(|_| {}).to_string().as_bytes()));
            format!("{msg}.{}", b64(aws_lc_rs::hmac::sign(&k, msg.as_bytes()).as_ref()))
        };
        let none = format!("{}.{}.", b64(json!({"alg": "none", "typ": "JWT", "kid": "k1"}).to_string().as_bytes()), b64(claims(|_| {}).to_string().as_bytes()));
        let refused: Vec<(String, u16, &str, &str)> = vec![
            (key.token(&claims(|c| c["exp"] = (T0 - 31).into())), 401, "expired", "expired past the skew"),
            (key.token(&claims(|c| c["iat"] = (T0 + 31).into())), 401, "not_yet_valid", "issued in the future"),
            (key.token(&claims(|c| c["aud"] = "https://other.example.org/mcp".into())), 401, "audience", "wrong audience"),
            (key.token(&claims(|c| c["aud"] = json!(["https://other.example.org/mcp"]))), 401, "audience", "wrong audience (array)"),
            (key.token(&claims(|c| c["iss"] = "https://id.evil.example".into())), 401, "issuer", "wrong issuer"),
            (hs256, 401, "alg", "HS256"),
            (key.sign(&json!({"alg": "RS512", "kid": "k1"}), &claims(|_| {})), 401, "alg", "RS512"),
            (other.token(&claims(|_| {})), 401, "signature", "another key under the same kid"),
            (Rsa::new("k9").token(&claims(|_| {})), 401, "unknown_kid", "an unknown kid"),
            (key.token(&claims(|c| { c.as_object_mut().unwrap().remove("act"); })), 401, "no_actor", "no act: an ID token or a person's"),
            (key.token(&claims(|c| c["act"]["sub"] = SPONSOR.into())), 401, "no_actor", "act.sub = sub"),
            (key.token(&claims(|c| { c.as_object_mut().unwrap().remove("jti"); })), 401, "claims", "no jti"),
            (key.token(&claims(|c| c["org"] = "org_other".into())), 403, "org", "another org"),
            (key.token(&claims(|c| c["nbf"] = (T0 + 31).into())), 401, "not_yet_valid", "nbf in the future"),
            (key.token(&claims(|c| c["exp"] = (T0 + 631).into())), 401, "lifetime", "exp more than 600 s + skew ahead"),
            (key.token(&claims(|c| c["exp"] = u64::MAX.into())), 401, "lifetime", "exp u64::MAX"),
            (key.token(&claims(|c| c["exp"] = 1e300.into())), 401, "lifetime", "exp 1e300"),
            (key.token(&claims(|c| c["iss"] = format!("{ISS}/").into())), 401, "issuer", "iss with a trailing /: matched exactly"),
            (key.token(&claims(|c| c["aud"] = format!("{AUD}/").into())), 401, "audience", "aud with a trailing /: matched exactly"),
            (key.sign(&json!({"alg": "RS256", "kid": "k1", "crit": ["exp"], "exp": T0}), &claims(|_| {})), 401, "crit", "an unknown crit extension"),
            (key.sign(&json!({"alg": "RS256"}), &claims(|_| {})), 401, "unknown_kid", "no kid"),
            (key.sign(&json!({"alg": "PS256", "kid": "k1"}), &claims(|_| {})), 401, "alg", "PS256"),
            (key.sign(&json!({"alg": "ES256", "kid": "k1"}), &claims(|_| {})), 401, "alg", "ES256"),
            ("dirkey_0123456789abcdef".into(), 401, "raw_key", "a raw directory key"),
            ("not-a-known-credential".into(), 401, "unknown_credential", "an unknown service credential"),
        ];
        for (tok, status, reason, why) in &refused {
            let (st, head, v) = post(addr, Some(&bearer(tok)), &init());
            assert_eq!((st, v["reason"].as_str()), (*status, Some(*reason)), "{why}: {v}");
            assert_eq!(head.to_ascii_lowercase().contains("www-authenticate: bearer"), *status == 401, "{why}: {head}");
            assert!(!v.to_string().contains(tok.as_str()), "{why}: the token is never echoed");
        }
        // `alg: none` does not even decode as a JWT header
        assert_eq!(post(addr, Some(&bearer(&none)), &init()).0, 401);
        // not a Bearer credential
        assert_eq!(post(addr, Some(&format!("Basic {}", b64(b"a:b"))), &init()).0, 401);

        // the refusals are counted by reason, on the ops route
        let (st, metrics) = http(addr, "GET", "/metrics", None);
        assert_eq!(st, 200);
        for (reason, n) in [("missing", 1), ("expired", 1), ("audience", 3), ("issuer", 2), ("alg", 4), ("org", 1), ("signature", 1), ("lifetime", 3), ("crit", 1)] {
            let line = format!("sharedcontext_mcp_auth_refused_total{{tenant=\"tenant-a\",reason=\"{reason}\"}} {n}");
            assert!(metrics.contains(&line), "{line} in\n{metrics}");
        }
    })
    .await
    .unwrap();
    let n = jwks.fetches.load(Ordering::SeqCst);
    assert!((1..=2).contains(&n), "one fetch, and at most one refetch for the unknown kid: {n}");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scopes_and_the_signer_binding() {
    use sharedcontext::signed::EventBuilder;
    let key = Rsa::new("k1");
    let (t, r) = production(jwks_of(&[&key])).await;
    let addr = r.addr();
    let keys = t.keys;
    tokio::task::spawn_blocking(move || {
        let steward = keys.by_label("steward").unwrap();
        // the steward's tool presents its service credential and signs with the steward key
        let mut st = Mcp::with_bearer(addr, STEWARD_CRED);
        bootstrap(&mut st, &keys, T0);
        st.submit(steward, T0, "node.created", Some(ISSUE), "auth-issue", json!({"kind": "issue", "title": "work"}));
        let rejects = |st: &mut Mcp| st.ok("stats", json!({}))["rejects"].as_u64().unwrap();
        let before = rejects(&mut st);

        let note = |s: &sharedcontext::signed::Signer, cid: &str| EventBuilder::new(&s.pubkey(), T0, "note.added", PROJECT, cid).node(ISSUE).content(json!({"layer": "working", "text": cid})).sign(&s.secret());
        let agent_tok = bearer(&key.token(&claims(|_| {})));
        let agent_a = keys.by_pubkey(AGENT_A).unwrap();

        // the agent writes under its own key: taken (the log decides as before)
        let mut agent = Mcp::with_bearer(addr, &key.token(&claims(|_| {})));
        agent.ok("submit", json!({"event": note(agent_a, "own-key")}));
        agent.ok("note", json!({"event": note(agent_a, "own-key-note")}));
        let (st_, _, v) = post(addr, Some(&agent_tok), &call("claim_next", json!({"pubkey": AGENT_A})));
        assert_eq!(st_, 200, "{v}");
        agent.ok("next", json!({}));

        // a write signed by another registered agent's key: 403, and the log never sees it
        let other = keys.by_pubkey(AGENT_B).unwrap();
        for (tool, args, why) in [
            ("submit", json!({"event": note(other, "other-key")}), "another agent's key"),
            ("note", json!({"event": serde_json::to_string(&note(other, "other-key-note")).unwrap()}), "as a JSON string"),
            ("submit", json!({"event": note(keys.by_pubkey(STRANGER).unwrap(), "stranger")}), "the caller's key, not in the registry"),
            ("claim_next", json!({"pubkey": AGENT_B}), "claiming for another key"),
            ("claim_next", json!({}), "claiming for the server's key"),
        ] {
            let (s, _, v) = post(addr, Some(&agent_tok), &call(tool, args));
            assert_eq!((s, v["reason"].as_str()), (403, Some("signer_not_caller")), "{why}: {v}");
        }
        // an agent the config does not map reads, and has no write taken
        let unmapped = bearer(&key.token(&claims(|c| c["act"]["sub"] = "usr_unmapped".into())));
        assert_eq!(post(addr, Some(&unmapped), &call("next", json!({}))).0, 200);
        assert_eq!(post(addr, Some(&unmapped), &call("submit", json!({"event": note(agent_a, "unmapped")}))).2["reason"], "signer_not_caller");

        // scopes as tool sets
        let reader = bearer(&key.token(&claims(|c| c["scope"] = "tickets:read".into())));
        assert_eq!(post(addr, Some(&reader), &call("next", json!({}))).0, 200);
        assert_eq!(post(addr, Some(&reader), &call("context", json!({"node": ISSUE}))).0, 200);
        for (tool, args) in [("submit", json!({"event": note(agent_a, "reader")})), ("claim_next", json!({"pubkey": AGENT_A})), ("renew", json!({}))] {
            let (s, _, v) = post(addr, Some(&reader), &call(tool, args));
            assert_eq!((s, v["reason"].as_str()), (403, Some("scope")), "{tool}: {v}");
        }
        let claimer = bearer(&key.token(&claims(|c| c["scope"] = "tickets:claim".into())));
        assert_eq!(post(addr, Some(&claimer), &call("submit", json!({"event": note(agent_a, "claimer")}))).2["reason"], "scope");
        assert_eq!(post(addr, Some(&claimer), &call("next", json!({}))).2["reason"], "scope");
        // a test tool is in no scope
        assert_eq!(post(addr, Some(&agent_tok), &call("emit", json!({}))).2["reason"], "scope");

        // a chat bridge: subscribe and stats, nothing else, no keys
        let bridge = bearer(BRIDGE_CRED);
        assert_eq!(post(addr, Some(&bridge), &call("subscribe", json!({"after_seq": 0}))).0, 200);
        for tool in ["next", "submit", "state"] {
            assert_eq!(post(addr, Some(&bridge), &call(tool, json!({}))).2["reason"], "scope", "{tool}");
        }
        // the steward's tool cannot sign as the agent
        assert_eq!(st.request("tools/list", json!({}))["tools"].as_array().unwrap().len(), sharedcontext::mcp::CONTRACT_TOOLS.len() - sharedcontext::mcp::FEED_TOOLS.len());
        assert_eq!(post(addr, Some(&bearer(STEWARD_CRED)), &call("submit", json!({"event": note(agent_a, "steward-as-agent")}))).2["reason"], "signer_not_caller");

        // nothing refused above reached the log: no reject journal entry
        assert_eq!(rejects(&mut st), before, "the reject journal did not grow");
    })
    .await
    .unwrap();
    r.shutdown().await;
}

/// Under `test`, a loopback request without `Authorization` is served as before; one with a
/// bearer is checked. The JWKS comes over HTTP: discovery, then `jwks_uri`, fetched once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_is_unchanged_under_test_and_the_jwks_is_fetched_once() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let key = Rsa::new("k1");
    let idp = MockServer::start().await;
    let iss = idp.uri();
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"issuer": iss, "jwks_uri": format!("{iss}/api/auth/jwks")})))
        .expect(1)
        .mount(&idp)
        .await;
    Mock::given(method("GET")).and(path("/api/auth/jwks")).respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": [key.jwk()]}))).expect(1).mount(&idp).await;

    let t = Tenant::new(&[], false, 0);
    let aud = "http://127.0.0.1:7411/mcp";
    edit(&t, |v| v["auth"] = auth_section(&iss, aud));
    let r = Service::start(t.config(), Injected::new(Clock::manual(T0 * 1000))).await.unwrap();
    let addr = r.addr();
    let keys = t.keys;
    let tok = key.token(&claims(|c| {
        c["iss"] = iss.clone().into();
        c["aud"] = aud.into();
    }));
    tokio::task::spawn_blocking(move || {
        // no Authorization from loopback: as before, writes included (the steward bootstraps)
        let mut m = Mcp::new(addr);
        bootstrap(&mut m, &keys, T0);
        let names = m.request("tools/list", json!({}))["tools"].as_array().unwrap().len();
        assert_eq!(names, sharedcontext::mcp::CONTRACT_TOOLS.len() - sharedcontext::mcp::FEED_TOOLS.len());
        // a bearer that does not verify is refused, loopback or not
        let (st, _, v) = post(addr, Some("Bearer not-a-credential"), &init());
        assert_eq!((st, v["reason"].as_str()), (401, Some("unknown_credential")), "{v}");
        // a valid token: verified against the JWKS fetched over HTTP, twice, one fetch
        for _ in 0..2 {
            let (st, _, v) = post(addr, Some(&bearer(&tok)), &call("next", json!({})));
            assert_eq!(st, 200, "{v}");
        }
        let (st, _, v) = post(addr, Some(&bearer(&tok)), &call("submit", json!({"event": {"pubkey": AGENT_B}})));
        assert_eq!((st, v["reason"].as_str()), (403, Some("signer_not_caller")), "{v}");
    })
    .await
    .unwrap();
    r.shutdown().await;
    idp.verify().await;
}

/// A new signing key in the JWKS (rotation): its `kid` is unknown to the cache, so the set is
/// fetched again; the retired key is gone with the old set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_kid_refetches_the_jwks() {
    let k1 = Rsa::new("k1");
    let k2 = Rsa::new("k2");
    let jwks = jwks_of(&[&k1]);
    let (_t, r) = production(jwks.clone()).await;
    let addr = r.addr();
    let (t1, t2) = (k1.token(&claims(|_| {})), k2.token(&claims(|_| {})));
    let j = jwks.clone();
    tokio::task::spawn_blocking(move || {
        assert_eq!(post(addr, Some(&bearer(&t1)), &init()).0, 200);
        assert_eq!(post(addr, Some(&bearer(&t1)), &init()).0, 200);
        assert_eq!(j.fetches.load(Ordering::SeqCst), 1, "cached");
        *j.doc.lock().unwrap() = json!({"keys": [k2.jwk()]});
        std::thread::sleep(sharedcontext::service::auth::MIN_REFETCH + std::time::Duration::from_millis(100));
        assert_eq!(post(addr, Some(&bearer(&t2)), &init()).0, 200);
        assert_eq!(j.fetches.load(Ordering::SeqCst), 2, "refetched for k2");
        let (st, _, v) = post(addr, Some(&bearer(&t1)), &init());
        assert_eq!((st, v["reason"].as_str()), (401, Some("unknown_kid")), "k1 left the set: {v}");
    })
    .await
    .unwrap();
    r.shutdown().await;
}

/// A `kid` listed twice keeps both keys, so the order of the set does not lock out the valid one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kid_listed_twice_verifies_under_either_key() {
    let key = Rsa::new("k1");
    let other = Rsa::new("k1");
    let (_t, r) = production(jwks_of(&[&other, &key])).await;
    let addr = r.addr();
    let (a, b) = (key.token(&claims(|_| {})), other.token(&claims(|_| {})));
    tokio::task::spawn_blocking(move || {
        assert_eq!(post(addr, Some(&bearer(&a)), &init()).0, 200, "the second key under k1");
        assert_eq!(post(addr, Some(&bearer(&b)), &init()).0, 200, "the first key under k1");
        let (st, _, v) = post(addr, Some(&bearer(&Rsa::new("k1").token(&claims(|_| {})))), &init());
        assert_eq!((st, v["reason"].as_str()), (401, Some("signature")), "neither key: {v}");
    })
    .await
    .unwrap();
    r.shutdown().await;
}

/// Under `production` the loopback exemption does not exist, whatever `Host` or forwarding
/// header a request carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_ignores_host_and_forwarding_headers() {
    let key = Rsa::new("k1");
    let (_t, r) = production(jwks_of(&[&key])).await;
    let addr = r.addr();
    tokio::task::spawn_blocking(move || {
        for h in [("X-Forwarded-For", "127.0.0.1"), ("Forwarded", "for=127.0.0.1"), ("X-Real-IP", "127.0.0.1")] {
            let (st, _, text) = http_with(addr, "POST", "/mcp", Some(&init()), &[h]);
            assert_eq!(st, 401, "{h:?}: {text}");
        }
    })
    .await
    .unwrap();
    r.shutdown().await;
}

/// A key set whose fetch can be made slow or failing.
struct SlowJwks {
    doc: Value,
    delay_ms: std::sync::atomic::AtomicU64,
    down: std::sync::atomic::AtomicBool,
    fetches: AtomicUsize,
}

impl JwksSource for SlowJwks {
    fn fetch(&self) -> Result<Value, String> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(self.delay_ms.load(Ordering::SeqCst)));
        if self.down.load(Ordering::SeqCst) {
            return Err("GET https://id.example.org/.well-known/openid-configuration: ConnectionFailed".into());
        }
        Ok(self.doc.clone())
    }
}

async fn production_with(src: Arc<SlowJwks>, jwks_cache_s: u64) -> (Tenant, Running) {
    let t = Tenant::new(&[], false, 0);
    std::fs::write(t.dir.path().join("policy.json"), sharedcontext::work::policy::DEFAULT_POLICY_JSON).unwrap();
    edit(&t, |v| {
        v["profile"] = "production".into();
        v["policy_file"] = "policy.json".into();
        v["auth"] = auth_section(ISS, AUD);
        v["auth"]["jwks_cache_s"] = jwks_cache_s.into();
    });
    let mut inj = Injected::new(Clock::manual(T0 * 1000));
    inj.jwks = Some(src);
    let r = Service::start(t.config(), inj).await.unwrap();
    (t, r)
}

/// With the issuer at 3 s per fetch, forged tokens with random unknown kids (no credential needed)
/// must not delay valid tokens; the cache goes stale during the attack (`jwks_cache_s` 1), and
/// valid tokens are still answered from it at once. One fetch at a time, rate-limited from
/// completion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_issuer_and_forged_kids_do_not_delay_valid_tokens() {
    use std::time::{Duration, Instant};
    let key = Rsa::new("k1");
    let src = Arc::new(SlowJwks { doc: json!({"keys": [key.jwk()]}), delay_ms: 0.into(), down: false.into(), fetches: AtomicUsize::new(0) });
    let (_t, r) = production_with(src.clone(), 1).await;
    let addr = r.addr();
    let valid = bearer(&key.token(&claims(|_| {})));
    let s = src.clone();
    tokio::task::spawn_blocking(move || {
        assert_eq!(post(addr, Some(&valid), &init()).0, 200, "the first fetch");
        s.delay_ms.store(3000, Ordering::SeqCst);
        let before = s.fetches.load(Ordering::SeqCst);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let attackers: Vec<_> = (0..4)
            .map(|i| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let forger = Rsa::new("forged");
                    let mut n = 0u64;
                    let mut slowest = Duration::ZERO;
                    while !stop.load(Ordering::SeqCst) {
                        let forged = forger.sign(&json!({"alg": "RS256", "kid": format!("forged-{i}-{n}")}), &claims(|_| {}));
                        let t = Instant::now();
                        let (st, _, v) = post(addr, Some(&bearer(&forged)), &init());
                        slowest = slowest.max(t.elapsed());
                        assert_eq!((st, v["reason"].as_str()), (401, Some("unknown_kid")), "{v}");
                        n += 1;
                    }
                    slowest
                })
            })
            .collect();
        // 7 s of attack, the cache stale from the first second on
        let started = Instant::now();
        let mut slowest = Duration::ZERO;
        let mut served = 0;
        while started.elapsed() < Duration::from_secs(7) {
            let t = Instant::now();
            let (st, _, v) = post(addr, Some(&valid), &init());
            assert_eq!(st, 200, "{v}");
            slowest = slowest.max(t.elapsed());
            served += 1;
            std::thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::SeqCst);
        let attack_slowest = attackers.into_iter().map(|h| h.join().unwrap()).max().unwrap();
        let fetches = s.fetches.load(Ordering::SeqCst) - before;
        eprintln!("slow issuer: {served} valid requests, slowest {slowest:?}; slowest unknown kid {attack_slowest:?}; {fetches} fetches");
        assert!(served > 20, "{served} valid requests");
        assert!(slowest < Duration::from_millis(500), "a valid token waited {slowest:?}");
        assert!(attack_slowest < sharedcontext::service::auth::KID_WAIT + Duration::from_secs(1), "an unknown kid waited {attack_slowest:?}");
        // single flight, the next one MIN_REFETCH after completion: at most one per 4 s
        assert!((1..=3).contains(&fetches), "{fetches} fetches in 7 s");
    })
    .await
    .unwrap();
    r.shutdown().await;
}

/// The issuer goes down with a set cached: valid tokens are served from the stale set at once,
/// unknown kids are refused, and fetches back off instead of running once per request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_issuer_down_keeps_the_cached_keys_and_backs_off() {
    use std::time::{Duration, Instant};
    let key = Rsa::new("k1");
    let src = Arc::new(SlowJwks { doc: json!({"keys": [key.jwk()]}), delay_ms: 0.into(), down: false.into(), fetches: AtomicUsize::new(0) });
    let (_t, r) = production_with(src.clone(), 1).await;
    let addr = r.addr();
    let valid = bearer(&key.token(&claims(|_| {})));
    let s = src.clone();
    tokio::task::spawn_blocking(move || {
        assert_eq!(post(addr, Some(&valid), &init()).0, 200);
        s.down.store(true, Ordering::SeqCst);
        let before = s.fetches.load(Ordering::SeqCst);
        let started = Instant::now();
        let mut n = 0;
        while started.elapsed() < Duration::from_secs(5) {
            let t = Instant::now();
            assert_eq!(post(addr, Some(&valid), &init()).0, 200, "stale but kept");
            assert!(t.elapsed() < Duration::from_millis(500));
            let (st, _, v) = post(addr, Some(&bearer(&Rsa::new("k2").token(&claims(|_| {})))), &init());
            assert_eq!((st, v["reason"].as_str()), (401, Some("unknown_kid")), "{v}");
            n += 2;
        }
        let fetches = s.fetches.load(Ordering::SeqCst) - before;
        // backoff 1, 2, 4 s after each failure: a handful of fetches in 5 s, against hundreds of requests
        assert!(n > 50 && (1..=4).contains(&fetches), "{fetches} fetches for {n} requests");
    })
    .await
    .unwrap();
    r.shutdown().await;
}

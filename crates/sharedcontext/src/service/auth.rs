//! Auth on `/mcp`.
//!
//! Writes are authenticated by their signatures already; auth on `/mcp` decides **who may read**
//! a tenant's tickets and **whose writes are taken at all**. It authorises a connection and never
//! stands in for a signature: an authenticated caller's unsigned or wrongly signed write is
//! refused by the log as before.
//!
//! **Bearers**, in `Authorization: Bearer <token>`:
//! - **an exchanged token** from the directory (RFC 8693 token exchange): RS256 only, against the
//!   issuer's JWKS (discovery at `<issuer>/.well-known/openid-configuration`, then its `jwks_uri`,
//!   which must be on the issuer's origin). `iss` = `auth.issuer` and `aud` = `auth.audience`,
//!   compared exactly, `exp` with at most 30 s skew and at most 600 s ahead (an `iat` or `nbf` more
//!   than 30 s ahead is refused too), `sub`, `jti`, and `act.sub` present and different from `sub`;
//!   the org claim (`auth.org_claim`, default `org`) must equal `auth.org`, else 403; a `crit`
//!   header is refused. Fetching the JWKS needs no credential, so the pod holds no directory
//!   credential. The keys are cached for `auth.jwks_cache_s`. One fetch runs at a time and never
//!   under a lock: a cached `kid` is answered at once (a stale set refreshes in the background), an
//!   unknown `kid` waits for at most one fetch, briefly; a fetch starts at most once a second after
//!   the last one completed, backing off after failures; a failed refetch keeps the keys already
//!   fetched, for at most 24 h past `jwks_cache_s`.
//! - **a service credential** for the tenant's own components: the service keeps only its
//!   SHA-256 digest (`auth.services.<name>.digest`).
//! - a raw directory key (a bearer with one of `auth.raw_key_prefixes`) is refused: verifying it
//!   needs a directory credential and skips the sponsor cap.
//!
//! A missing or failing bearer is `401` with `WWW-Authenticate: Bearer`; a valid token for
//! another org, a tool outside the caller's scope and a write signed by a key that is not the
//! caller's are `403`. Every refusal is counted in `mcp_auth_refused_total{reason}`.
//!
//! **Loopback**: under `profile: test`, a request from a loopback peer that
//! carries no `Authorization` header is served as before, with no check at all. A request that
//! carries one is checked like any other. Under `production` every request needs a bearer.
//!
//! **Scopes**: `tickets:read` (`next`, `ready`, `context`, `subscribe`, `state`, `stats`, `draft`,
//! and the served extras: `changes`, `claim_state`, `run_events`), `tickets:claim` (`claim`,
//! `claim_next`, `renew`, `release`) and `tickets:write` (`submit`, `close` and the other write
//! tools). A service credential lists its tools instead. Tools outside the work contract (`emit`,
//! `advance_time`) are in no scope.
//!
//! **Signer binding**: a call of a claim or write tool is taken only when every key it names (the
//! `event`'s `pubkey`, and the `pubkey` or `actor` argument) is one of the caller's keys **and** is
//! in the log's registry in force; otherwise `403 signer_not_caller` before the log sees it, so it
//! leaves no reject journal entry. A `claim_next` (or a `claim` without `event` and `node`) must
//! name its claimant's `pubkey`. An agent's keys are `auth.agents[act.sub]` (a static map in the
//! config); a service credential's are its `keys`. Reads need only a valid bearer.
//!
//! **The door's check on the signer key** (`directory.door`, off by default): beside that binding,
//! a key the registry holds as `person` or `steward` is taken only when the directory loop's latest
//! members view lists it, unrevoked, for an `active` member; otherwise `403 signer_not_caller`
//! ([`door_check`]). It reads the signer key, not the caller, so an agent's token and a service
//! credential (a surface carrying a person's write) are checked alike. Before the loop's first good
//! read since start it refuses every such write (with the door on, a pass reads the members for it
//! even before `project.created`, so a new tenant's steward waits one pass); with the directory
//! down it keeps checking against the last view.
//!
//! **Pause**: no introspection (it needs a directory credential); a paused agent keeps
//! reads for at most one token lifetime, and the signer that holds its key refuses its writes at once.

use crate::service::config::{AuthSection, Profile};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The skew allowed on `exp`, `iat` and `nbf`.
pub const SKEW_S: u64 = 30;
/// The JWKS is fetched again at most this long after the last fetch **completed**.
pub const MIN_REFETCH: Duration = Duration::from_secs(1);
/// After failed fetches the wait doubles from `MIN_REFETCH` up to this.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// The JWKS fetch's timeout (discovery and the key set, each).
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a token with an unknown `kid` waits for the fetch in flight when keys are cached.
pub const KID_WAIT: Duration = Duration::from_secs(2);
/// How long a token waits for the first fetch, before any key set was fetched.
pub const COLD_WAIT: Duration = Duration::from_secs(11);
/// While the issuer cannot be reached, cached keys are used at most this long past
/// `jwks_cache_s`; after that a key the issuer may have removed no longer verifies.
pub const MAX_STALE: Duration = Duration::from_secs(24 * 3600);
/// The longest lifetime a token may have left (`exp` − now, plus `SKEW_S`): this bounds a paused
/// agent's reads by one token lifetime.
pub const MAX_LIFETIME_S: u64 = 600;

pub const SCOPE_READ: &str = "tickets:read";
pub const SCOPE_CLAIM: &str = "tickets:claim";
pub const SCOPE_WRITE: &str = "tickets:write";

/// The scope a tool needs; `None`: a tool outside the work contract, in no scope.
pub fn tool_scope(tool: &str) -> Option<&'static str> {
    match tool {
        // `changes`: the change feed (changes@1), a read like `subscribe`
        // `claim_state`, `run_events`: the execution vocabulary's reads (sharedcontext/1.5), when
        // served
        // `lineage`: the lineage read, a read like `state`, when served
        "next" | "ready" | "context" | "subscribe" | "changes" | "state" | "stats" | "draft" | "claim_state" | "run_events" | "lineage" => Some(SCOPE_READ),
        "claim" | "claim_next" | "renew" | "release" => Some(SCOPE_CLAIM),
        "submit" | "split" | "merge" | "note" | "pin" | "link" | "move" | "gate_clear" | "close" | "goal_create" | "goal_measures" | "goal_close" => Some(SCOPE_WRITE),
        _ => None,
    }
}

/// A refused request: the HTTP status, a stable reason (the metric's label) and a detail that
/// never quotes a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub reason: &'static str,
    pub detail: String,
}

impl Refusal {
    fn unauthorized(reason: &'static str, detail: impl Into<String>) -> Refusal {
        Refusal { status: 401, reason, detail: detail.into() }
    }
    fn forbidden(reason: &'static str, detail: impl Into<String>) -> Refusal {
        Refusal { status: 403, reason, detail: detail.into() }
    }
    /// The response body.
    pub fn body(&self) -> Value {
        json!({"error": if self.status == 401 { "unauthorized" } else if self.status == 403 { "forbidden" } else { "bad_request" }, "reason": self.reason, "detail": self.detail})
    }
}

/// Who a request comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Caller {
    /// an agent by exchanged token: `user` = `act.sub`, `sponsor` = `sub`
    Agent { user: String, sponsor: String, jti: String, scope: BTreeSet<String>, keys: Vec<String> },
    /// one of the tenant's components by its service credential
    Service { name: String, tools: BTreeSet<String>, keys: Vec<String> },
}

impl Caller {
    /// Whether the caller may call `tool` at all.
    pub fn may_call(&self, tool: &str) -> bool {
        match self {
            Caller::Agent { scope, .. } => tool_scope(tool).is_some_and(|s| scope.contains(s)),
            Caller::Service { tools, .. } => tool_scope(tool).is_some() && tools.contains(tool),
        }
    }
    /// The keys the caller may have writes taken under.
    pub fn keys(&self) -> &[String] {
        match self {
            Caller::Agent { keys, .. } | Caller::Service { keys, .. } => keys,
        }
    }
}

/// Where the JWKS comes from (the issuer over HTTP; tests may inject another).
pub trait JwksSource: Send + Sync {
    /// The key set document (`{"keys": [...]}`); blocking. An error never quotes a secret.
    fn fetch(&self) -> Result<Value, String>;
}

/// The issuer's JWKS over HTTP: discovery, then `jwks_uri` on the issuer's origin. No credential.
pub struct HttpJwks {
    /// as configured: discovery must name exactly this issuer (OpenID Discovery §4.3)
    configured: String,
    /// without a trailing `/`, to build the discovery URL
    issuer: String,
}

impl HttpJwks {
    pub fn new(issuer: &str) -> HttpJwks {
        HttpJwks { configured: issuer.to_string(), issuer: issuer.trim_end_matches('/').to_string() }
    }
}

fn get_json(agent: &ureq::Agent, url: &str) -> Result<Value, String> {
    let resp = agent.get(url).set("accept", "application/json").call().map_err(|e| match e {
        ureq::Error::Status(code, _) => format!("GET {url}: HTTP {code}"),
        ureq::Error::Transport(t) => format!("GET {url}: {}", t.kind()),
    })?;
    let text = resp.into_string().map_err(|e| format!("GET {url}: {e}"))?;
    serde_json::from_str(&text).map_err(|_| format!("GET {url}: not a JSON document"))
}

impl JwksSource for HttpJwks {
    fn fetch(&self) -> Result<Value, String> {
        let agent = ureq::AgentBuilder::new().timeout(FETCH_TIMEOUT).redirects(0).build();
        let disc = get_json(&agent, &format!("{}/.well-known/openid-configuration", self.issuer))?;
        if let Some(iss) = disc.get("issuer").and_then(Value::as_str) {
            if iss != self.configured {
                return Err("discovery names another issuer".into());
            }
        }
        let uri = disc.get("jwks_uri").and_then(Value::as_str).ok_or("discovery has no jwks_uri")?;
        let same_origin = match (url::Url::parse(uri), url::Url::parse(&self.issuer)) {
            (Ok(a), Ok(b)) => a.origin() == b.origin(),
            _ => false,
        };
        if !same_origin {
            return Err("jwks_uri is not on the issuer's origin".into());
        }
        get_json(&agent, uri)
    }
}

/// The RS256 keys of a JWKS document by `kid` (other key types and uses are skipped). A `kid`
/// listed more than once keeps every key under it, and a token under that `kid` verifies if one of
/// them does (so the order of the set never locks a valid key out).
pub fn parse_jwks(doc: &Value) -> HashMap<String, Vec<DecodingKey>> {
    let mut out: HashMap<String, Vec<DecodingKey>> = HashMap::new();
    for k in doc.get("keys").and_then(Value::as_array).into_iter().flatten() {
        let s = |f: &str| k.get(f).and_then(Value::as_str);
        if s("kty") != Some("RSA") || !matches!(s("use"), None | Some("sig")) || !matches!(s("alg"), None | Some("RS256")) {
            continue;
        }
        let (Some(kid), Some(n), Some(e)) = (s("kid"), s("n"), s("e")) else { continue };
        if let Ok(key) = DecodingKey::from_rsa_components(n, e) {
            out.entry(kid.to_string()).or_default().push(key);
        }
    }
    out
}

/// One fetched key set.
struct KeySet {
    keys: HashMap<String, Vec<DecodingKey>>,
    fetched: Instant,
}

#[derive(Default)]
struct CacheState {
    /// the last key set fetched (kept when a refetch fails)
    set: Option<Arc<KeySet>>,
    /// no fetch starts before this: `MIN_REFETCH` after the last fetch completed, longer after
    /// failures (backoff)
    next_try: Option<Instant>,
    failures: u32,
    /// the fetch in flight: its sender is dropped when it completes (single flight)
    inflight: Option<tokio::sync::watch::Receiver<()>>,
}

/// The issuer's keys. The lock is a plain mutex, never held across an await or a fetch: one fetch
/// at a time runs in its own task, a token whose `kid` is cached is answered from the cache at
/// once (fresh or stale, a stale set refreshes in the background), and only an unknown `kid` waits,
/// for at most one fetch and at most `KID_WAIT` (`COLD_WAIT` before any set was fetched).
struct KeyCache {
    source: Arc<dyn JwksSource>,
    cache_for: Duration,
    max_stale: Duration,
    state: Arc<std::sync::Mutex<CacheState>>,
}

fn lock(m: &std::sync::Mutex<CacheState>) -> std::sync::MutexGuard<'_, CacheState> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl KeyCache {
    fn new(source: Arc<dyn JwksSource>, cache_for: Duration, max_stale: Duration) -> KeyCache {
        KeyCache { source, cache_for, max_stale, state: Arc::default() }
    }

    /// The cached set while it may still be used: `cache_for`, then at most `max_stale` more
    /// while the issuer cannot be reached.
    fn usable(&self, st: &CacheState, now: Instant) -> Option<Arc<KeySet>> {
        st.set.clone().filter(|s| now.saturating_duration_since(s.fetched) < self.cache_for + self.max_stale)
    }

    /// The fetch in flight, or a new one unless the rate limit holds (`None`).
    fn refresh(&self, st: &mut CacheState, now: Instant) -> Option<tokio::sync::watch::Receiver<()>> {
        if let Some(rx) = &st.inflight {
            return Some(rx.clone());
        }
        if st.next_try.is_some_and(|t| now < t) {
            return None;
        }
        let (tx, rx) = tokio::sync::watch::channel(());
        st.inflight = Some(rx.clone());
        let (src, state) = (self.source.clone(), self.state.clone());
        tokio::spawn(async move {
            let r = tokio::task::spawn_blocking(move || src.fetch()).await;
            let done = Instant::now();
            let mut st = lock(&state);
            match r {
                Ok(Ok(doc)) => {
                    st.set = Some(Arc::new(KeySet { keys: parse_jwks(&doc), fetched: done }));
                    st.failures = 0;
                    st.next_try = Some(done + MIN_REFETCH);
                }
                failed => {
                    st.failures = st.failures.saturating_add(1);
                    let backoff = MIN_REFETCH.saturating_mul(1 << st.failures.min(6).saturating_sub(1)).min(MAX_BACKOFF);
                    st.next_try = Some(done + backoff);
                    let error = match failed {
                        Ok(Err(e)) => e,
                        Err(e) => e.to_string(),
                        Ok(Ok(_)) => unreachable!(),
                    };
                    let cached = st.set.as_ref().map_or(0, |s| s.keys.len());
                    crate::service::log::warn("jwks_fetch", json!({"error": error, "cached_keys": cached, "retry_in_ms": backoff.as_millis() as u64}));
                }
            }
            st.inflight = None;
            drop(st);
            drop(tx);
        });
        Some(rx)
    }

    async fn keys(&self, kid: &str) -> Result<Vec<DecodingKey>, Refusal> {
        let (mut rx, cold) = {
            let now = Instant::now();
            let mut st = lock(&self.state);
            let set = self.usable(&st, now);
            if let Some(keys) = set.as_ref().and_then(|s| s.keys.get(kid)) {
                if set.as_ref().is_some_and(|s| now.saturating_duration_since(s.fetched) >= self.cache_for) {
                    // stale: answer from the cache, refresh in the background
                    let _ = self.refresh(&mut st, now);
                }
                return Ok(keys.clone());
            }
            match self.refresh(&mut st, now) {
                Some(rx) => (rx, set.is_none()),
                None => return Err(miss(set.is_some())),
            }
        };
        // an unknown kid: wait for the one fetch in flight, briefly; the sender's drop ends it
        let _ = tokio::time::timeout(if cold { COLD_WAIT } else { KID_WAIT }, rx.changed()).await;
        let st = lock(&self.state);
        let set = self.usable(&st, Instant::now());
        match set.as_ref().and_then(|s| s.keys.get(kid)) {
            Some(keys) => Ok(keys.clone()),
            None => Err(miss(set.is_some())),
        }
    }
}

fn miss(have_set: bool) -> Refusal {
    if have_set {
        Refusal::unauthorized("unknown_kid", "the token's kid is not in the issuer's key set")
    } else {
        Refusal::unauthorized("jwks_unavailable", "the issuer's key set could not be fetched")
    }
}

/// A base64url segment (no padding), decoded.
fn b64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

struct JwtVerifier {
    issuer: String,
    audience: String,
    org: String,
    /// the claim that carries the org (`auth.org_claim`)
    org_claim: String,
    cache: KeyCache,
}

impl JwtVerifier {
    async fn verify(&self, token: &str, now_s: u64, agents: &BTreeMap<String, Vec<String>>) -> Result<Caller, Refusal> {
        let header = jsonwebtoken::decode_header(token).map_err(|_| Refusal::unauthorized("malformed", "not a JWT"))?;
        if header.alg != Algorithm::RS256 {
            return Err(Refusal::unauthorized("alg", "only RS256 tokens are accepted"));
        }
        // RFC 7515 §4.1.11: a `crit` extension the service does not understand refuses the token
        // (it understands none)
        let raw_header = token.split('.').next().and_then(b64url).and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        if raw_header.as_ref().is_none_or(|h| h.get("crit").is_some()) {
            return Err(Refusal::unauthorized("crit", "the token names critical header extensions this service does not understand"));
        }
        let kid = header.kid.ok_or_else(|| Refusal::unauthorized("unknown_kid", "the token has no kid"))?;
        let keys = self.cache.keys(&kid).await?;
        let mut v = Validation::new(Algorithm::RS256);
        // the claims are checked below, against the service's clock and the contract's rules
        v.validate_exp = false;
        v.validate_nbf = false;
        v.validate_aud = false;
        v.required_spec_claims = HashSet::new();
        let mut data = None;
        for key in &keys {
            match jsonwebtoken::decode::<Value>(token, key, &v) {
                Ok(d) => {
                    data = Some(d);
                    break;
                }
                Err(e) if *e.kind() == jsonwebtoken::errors::ErrorKind::InvalidSignature => {}
                Err(e) => {
                    return Err(match e.kind() {
                        jsonwebtoken::errors::ErrorKind::InvalidAlgorithm => Refusal::unauthorized("alg", "only RS256 tokens are accepted"),
                        _ => Refusal::unauthorized("malformed", "the token does not decode"),
                    })
                }
            }
        }
        let Some(data) = data else { return Err(Refusal::unauthorized("signature", "the signature does not verify")) };
        let c = data.claims;
        let s = |f: &str| c.get(f).and_then(Value::as_str).filter(|x| !x.is_empty());
        // `iss` is the configured issuer and `aud` this tenant's URI, compared exactly
        if s("iss") != Some(self.issuer.as_str()) {
            return Err(Refusal::unauthorized("issuer", "iss is not the configured issuer"));
        }
        let aud_ok = match c.get("aud") {
            Some(Value::String(a)) => *a == self.audience,
            Some(Value::Array(xs)) => xs.iter().filter_map(Value::as_str).any(|a| a == self.audience),
            _ => false,
        };
        if !aud_ok {
            return Err(Refusal::unauthorized("audience", "aud is not this tenant's /mcp URI"));
        }
        let num = |f: &str| c.get(f).and_then(|x| x.as_u64().or_else(|| x.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64)));
        let Some(exp) = num("exp") else { return Err(Refusal::unauthorized("claims", "no exp")) };
        if now_s > exp.saturating_add(SKEW_S) {
            return Err(Refusal::unauthorized("expired", "the token has expired"));
        }
        // this bounds a paused agent's reads by one token lifetime: no token lives longer
        if exp > now_s.saturating_add(MAX_LIFETIME_S + SKEW_S) {
            return Err(Refusal::unauthorized("lifetime", format!("exp is more than {MAX_LIFETIME_S} s ahead")));
        }
        for f in ["iat", "nbf"] {
            if num(f).is_some_and(|t| t > now_s.saturating_add(SKEW_S)) {
                return Err(Refusal::unauthorized("not_yet_valid", format!("{f} is in the future")));
            }
        }
        let (Some(sub), Some(jti)) = (s("sub"), s("jti")) else { return Err(Refusal::unauthorized("claims", "sub or jti missing")) };
        let actor = c.get("act").and_then(|a| a.get("sub")).and_then(Value::as_str).filter(|x| !x.is_empty());
        let Some(actor) = actor.filter(|a| *a != sub) else {
            return Err(Refusal::unauthorized("no_actor", "not an exchanged token: act.sub is missing or equals sub"));
        };
        match s(&self.org_claim) {
            None => return Err(Refusal::unauthorized("claims", format!("no {}", self.org_claim))),
            Some(o) if o != self.org => return Err(Refusal::forbidden("org", "the token is for another org")),
            Some(_) => {}
        }
        let scope = s("scope").map(|x| x.split_whitespace().map(String::from).collect()).unwrap_or_default();
        Ok(Caller::Agent { user: actor.to_string(), sponsor: sub.to_string(), jti: jti.to_string(), scope, keys: agents.get(actor).cloned().unwrap_or_default() })
    }
}

struct ServiceEntry {
    name: String,
    digest: [u8; 32],
    tools: BTreeSet<String>,
    keys: Vec<String>,
}

/// The `/mcp` auth of one tenant (built from `auth`, checked at load).
pub struct Auth {
    profile: Profile,
    jwt: Option<JwtVerifier>,
    agents: BTreeMap<String, Vec<String>>,
    services: Vec<ServiceEntry>,
    raw_key_prefixes: Vec<String>,
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Auth {
    /// `source` replaces the issuer's JWKS over HTTP (tests).
    pub fn new(a: &AuthSection, profile: Profile, source: Option<Arc<dyn JwksSource>>) -> Auth {
        let jwt = match (&a.issuer, &a.audience, &a.org) {
            (Some(iss), Some(aud), Some(org)) => Some(JwtVerifier {
                issuer: iss.clone(),
                audience: aud.clone(),
                org: org.clone(),
                org_claim: a.org_claim().to_string(),
                cache: KeyCache::new(source.unwrap_or_else(|| Arc::new(HttpJwks::new(iss))), Duration::from_secs(a.jwks_cache_s), MAX_STALE),
            }),
            _ => None,
        };
        let services = a
            .services
            .iter()
            .filter_map(|(name, s)| Some(ServiceEntry { name: name.clone(), digest: s.digest_bytes()?, tools: s.tools.iter().cloned().collect(), keys: s.keys.clone() }))
            .collect();
        Auth { profile, jwt, agents: a.agents.clone(), services, raw_key_prefixes: a.raw_key_prefixes.iter().filter(|p| !p.is_empty()).cloned().collect() }
    }

    /// Under `test`, a loopback peer without an `Authorization` header is served unchecked.
    pub fn exempt(&self, peer: IpAddr, has_authorization: bool) -> bool {
        self.profile == Profile::Test && peer.is_loopback() && !has_authorization
    }

    /// Who the `Authorization` header values name.
    pub async fn authenticate(&self, headers: &[&[u8]], now_s: u64) -> Result<Caller, Refusal> {
        let raw = match headers {
            [] => return Err(Refusal::unauthorized("missing", "a bearer is required")),
            [one] => *one,
            _ => return Err(Refusal::unauthorized("malformed", "more than one Authorization header")),
        };
        let text = std::str::from_utf8(raw).map_err(|_| Refusal::unauthorized("malformed", "the Authorization header is not text"))?.trim();
        let token = match text.split_once(' ') {
            Some((scheme, t)) if scheme.eq_ignore_ascii_case("bearer") => t.trim(),
            _ => return Err(Refusal::unauthorized("malformed", "not a Bearer credential")),
        };
        if token.is_empty() || token.contains(char::is_whitespace) {
            return Err(Refusal::unauthorized("malformed", "not a Bearer credential"));
        }
        if self.raw_key_prefixes.iter().any(|p| token.starts_with(p.as_str())) {
            return Err(Refusal::unauthorized("raw_key", "a raw directory key is refused: present an exchanged token"));
        }
        if token.bytes().filter(|b| *b == b'.').count() == 2 {
            return match &self.jwt {
                Some(v) => v.verify(token, now_s, &self.agents).await,
                None => Err(Refusal::unauthorized("unknown_credential", "this tenant accepts no exchanged tokens")),
            };
        }
        let d: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        // every entry is compared, so the time does not say which one matched
        let mut found = None;
        for s in &self.services {
            if ct_eq(&s.digest, &d) {
                found = Some(s);
            }
        }
        match found {
            Some(s) => Ok(Caller::Service { name: s.name.clone(), tools: s.tools.clone(), keys: s.keys.clone() }),
            None => Err(Refusal::unauthorized("unknown_credential", "not a known credential")),
        }
    }
}

/// The keys a claim or write tool call names.
fn signers(tool: &str, args: &Value) -> Result<Vec<String>, Refusal> {
    let mut out = vec![];
    let bad = |d: &str| Refusal::forbidden("signer_not_caller", d.to_string());
    let event = args.get("event").filter(|e| !e.is_null());
    if let Some(ev) = event {
        let parsed;
        let ev = match ev {
            Value::String(s) => {
                parsed = serde_json::from_str::<Value>(s).map_err(|_| bad("the event is not a JSON object"))?;
                &parsed
            }
            v => v,
        };
        match ev.get("pubkey").and_then(Value::as_str) {
            Some(pk) => out.push(pk.to_string()),
            None => return Err(bad("the event names no pubkey")),
        }
    }
    for f in ["pubkey", "actor"] {
        match args.get(f) {
            None | Some(Value::Null) => {}
            Some(Value::String(k)) => out.push(k.clone()),
            Some(_) => return Err(bad("a key argument is not a string")),
        }
    }
    let claims_next = tool == "claim_next" || (tool == "claim" && event.is_none() && args.get("node").is_none_or(Value::is_null));
    if claims_next && out.is_empty() {
        return Err(bad("name the claimant's pubkey: the server's own key cannot be bound to a caller"));
    }
    Ok(out)
}

/// Check every `tools/call` in a JSON-RPC body (one message or a batch) against the caller's scope
/// and keys. `in_registry` says whether a key is in the log's registry in force. Messages other
/// than `tools/call` (initialize, tools/list, ping, notifications) pass.
pub fn authorize(caller: &Caller, body: &Value, in_registry: &dyn Fn(&str) -> bool) -> Result<(), Refusal> {
    authorize_with(caller, body, in_registry, &|_| Ok(()))
}

/// [`authorize`], and every signer key a claim or write names also through `at_door`
/// ([`door_check`]), after the caller binding and the registry check.
pub fn authorize_with(caller: &Caller, body: &Value, in_registry: &dyn Fn(&str) -> bool, at_door: &dyn Fn(&str) -> Result<(), Refusal>) -> Result<(), Refusal> {
    let msgs: Vec<&Value> = match body {
        Value::Array(xs) => xs.iter().collect(),
        v => vec![v],
    };
    for m in msgs {
        if m.get("method").and_then(Value::as_str) != Some("tools/call") {
            continue;
        }
        let params = m.get("params").cloned().unwrap_or(Value::Null);
        let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
        if !caller.may_call(tool) {
            let need = tool_scope(tool).unwrap_or("none");
            return Err(Refusal::forbidden("scope", format!("tool {tool:?} needs {need}, which this caller does not hold")));
        }
        if matches!(tool_scope(tool), Some(SCOPE_CLAIM | SCOPE_WRITE)) {
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            for k in signers(tool, &args)? {
                if !caller.keys().contains(&k) {
                    return Err(Refusal::forbidden("signer_not_caller", "the write's signer is not one of the caller's keys"));
                }
                if !in_registry(&k) {
                    return Err(Refusal::forbidden("signer_not_caller", "the write's signer is not in the log's registry"));
                }
                at_door(&k)?;
            }
        }
    }
    Ok(())
}

/// The door's check of `signer`, whose registry role is `role`, against the directory
/// loop's view: `403 signer_not_caller` for a `person` or `steward` key the view does not list,
/// unrevoked, for an `active` member, or when there is no view yet. Any other key passes here.
pub fn door_check(cell: &crate::service::directory::DoorCell, role: Option<&str>, signer: &str) -> Result<(), Refusal> {
    use crate::service::directory::DoorDenied;
    use crate::directory::DoorRefusal;
    cell.check(role, signer).map_err(|d| {
        let detail = match d {
            DoorDenied::Refused(DoorRefusal::Orphan) => "the write's signer is a person or steward key the directory lists for no member".to_string(),
            DoorDenied::Refused(DoorRefusal::Revoked { .. }) => "the write's signer is a key the directory has revoked".to_string(),
            DoorDenied::Refused(DoorRefusal::Inactive { lifecycle, .. }) => format!("the write's signer belongs to a member the directory lists as {lifecycle}"),
            DoorDenied::NoView => "the directory's members view is not read yet: a person's or steward's write waits for the first directory pass".to_string(),
        };
        Refusal::forbidden("signer_not_caller", detail)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(scope: &[&str], keys: &[&str]) -> Caller {
        Caller::Agent { user: "usr_a".into(), sponsor: "usr_s".into(), jti: "xtk_1".into(), scope: scope.iter().map(|s| s.to_string()).collect(), keys: keys.iter().map(|s| s.to_string()).collect() }
    }
    fn call(tool: &str, args: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}})
    }
    const K1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const K2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn every_contract_tool_has_a_scope_and_the_test_tools_none() {
        for t in crate::mcp::CONTRACT_TOOLS.iter().chain(crate::mcp::EXECUTION_TOOLS.iter()) {
            assert!(tool_scope(t).is_some(), "{t}");
        }
        for t in crate::mcp::TEST_TOOLS {
            assert_eq!(tool_scope(t), None, "{t}");
        }
    }

    #[test]
    fn scopes_are_tool_sets() {
        let reader = agent(&[SCOPE_READ], &[K1]);
        let yes = |_: &str| true;
        assert_eq!(authorize(&reader, &call("next", json!({})), &yes), Ok(()));
        assert_eq!(authorize(&reader, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}), &yes), Ok(()));
        let r = authorize(&reader, &call("submit", json!({"event": {"pubkey": K1}})), &yes).unwrap_err();
        assert_eq!((r.status, r.reason), (403, "scope"));
        let r = authorize(&reader, &json!([call("next", json!({})), call("claim_next", json!({"pubkey": K1}))]), &yes).unwrap_err();
        assert_eq!(r.reason, "scope", "a batch is checked message by message");
        let r = authorize(&agent(&[SCOPE_READ, SCOPE_WRITE, SCOPE_CLAIM], &[K1]), &call("emit", json!({})), &yes).unwrap_err();
        assert_eq!(r.reason, "scope", "a test tool is in no scope");
    }

    #[test]
    fn a_write_binds_its_signer_to_the_caller_and_the_registry() {
        let w = agent(&[SCOPE_WRITE, SCOPE_CLAIM], &[K1]);
        let yes = |_: &str| true;
        let no = |_: &str| false;
        assert_eq!(authorize(&w, &call("submit", json!({"event": {"pubkey": K1}})), &yes), Ok(()));
        assert_eq!(authorize(&w, &call("note", json!({"event": json!({"pubkey": K1}).to_string()})), &yes), Ok(()), "an event as a JSON string");
        for (args, why) in [
            (json!({"event": {"pubkey": K2}}), "another key"),
            (json!({"event": {"id": "x"}}), "no pubkey"),
            (json!({"event": {"pubkey": K1}, "actor": K2}), "an actor that is not the caller"),
        ] {
            let r = authorize(&w, &call("submit", args), &yes).unwrap_err();
            assert_eq!((r.status, r.reason), (403, "signer_not_caller"), "{why}");
        }
        let r = authorize(&w, &call("submit", json!({"event": {"pubkey": K1}})), &no).unwrap_err();
        assert_eq!(r.reason, "signer_not_caller", "not in the registry");
        // claim_next names its claimant
        assert_eq!(authorize(&w, &call("claim_next", json!({"pubkey": K1})), &yes), Ok(()));
        assert_eq!(authorize(&w, &call("claim_next", json!({})), &yes).unwrap_err().reason, "signer_not_caller");
        assert_eq!(authorize(&w, &call("claim", json!({})), &yes).unwrap_err().reason, "signer_not_caller");
        assert_eq!(authorize(&w, &call("claim_next", json!({"pubkey": K2})), &yes).unwrap_err().reason, "signer_not_caller");
        // an unsigned write passes auth; the tool refuses it as before
        assert_eq!(authorize(&w, &call("note", json!({"node": "n1"})), &yes), Ok(()));
        // draft is a read: it names a key but signs nothing
        let r = agent(&[SCOPE_READ], &[]);
        assert_eq!(authorize(&r, &call("draft", json!({"tool": "note", "pubkey": K2, "args": {}})), &yes), Ok(()));
    }

    /// A key set whose fetch can fail; `n` and `e` need not be a real key for the cache.
    struct Src {
        down: std::sync::atomic::AtomicBool,
        fetches: std::sync::atomic::AtomicUsize,
    }
    impl JwksSource for Src {
        fn fetch(&self) -> Result<Value, String> {
            self.fetches.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("down".into());
            }
            Ok(json!({"keys": [
                {"kty": "RSA", "kid": "k1", "n": "AQAB", "e": "AQAB"},
                {"kty": "RSA", "kid": "k1", "n": "AQAC", "e": "AQAB"},
                {"kty": "EC", "kid": "k2", "x": "AQAB", "y": "AQAB"},
                {"kty": "RSA", "kid": "k3", "use": "enc", "n": "AQAB", "e": "AQAB"},
                {"kty": "RSA", "kid": "k4", "alg": "RS512", "n": "AQAB", "e": "AQAB"}
            ]}))
        }
    }

    #[test]
    fn a_kid_listed_twice_keeps_both_keys_and_mismatches_are_skipped() {
        let m = parse_jwks(&Src { down: false.into(), fetches: 0.into() }.fetch().unwrap());
        assert_eq!(m.get("k1").map(Vec::len), Some(2));
        assert!(!m.contains_key("k2") && !m.contains_key("k3") && !m.contains_key("k4"));
    }

    /// Past `cache_for + max_stale` with the issuer down, a cached key no longer verifies.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cached_keys_are_dropped_after_the_stale_limit() {
        let src = Arc::new(Src { down: false.into(), fetches: 0.into() });
        let cache = KeyCache::new(src.clone(), Duration::from_millis(100), Duration::from_millis(300));
        assert_eq!(cache.keys("k1").await.map(|k| k.len()), Ok(2));
        src.down.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(cache.keys("k1").await.is_ok(), "stale, within the limit: kept");
        assert_eq!(cache.keys("k9").await.err().map(|r| r.reason), Some("unknown_kid"));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(cache.keys("k1").await.err().map(|r| r.reason), Some("jwks_unavailable"), "past the limit");
    }

    #[test]
    fn a_service_credential_lists_its_tools() {
        let s = Caller::Service { name: "bridge".into(), tools: ["subscribe".to_string(), "stats".to_string()].into(), keys: vec![] };
        let yes = |_: &str| true;
        assert_eq!(authorize(&s, &call("subscribe", json!({"after_seq": 0})), &yes), Ok(()));
        assert_eq!(authorize(&s, &call("next", json!({})), &yes).unwrap_err().reason, "scope");
    }
}

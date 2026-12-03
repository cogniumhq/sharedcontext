//! The envelope: a plain NIP-01 event, the server-side fields that sit outside the signed body,
//! NIP-01 id, BIP-340 sign/verify, canonical content, the tag rules, and the stateless
//! `StaticVerifier` (crypto + shape) that `crate::work::Log` uses by default.

use nostr::event::{Event as NEvent, EventId, Kind, Signature, Tag};
use nostr::key::{Keys, PublicKey, SecretKey};
use nostr::types::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::signed::verifier::{RejectReason, Verifier};

/// The one regular kind for all ticket events.
pub const TICKET_KIND: u32 = 7411;
/// Schema major this reader understands (`v` tag).
pub const SCHEMA_MAJOR: &str = "1";
/// The type tag: `w`, "what" (not `x`, which is a hash in seven NIPs).
pub const TYPE_TAG: &str = "w";
/// `c` tag (client id) length cap in bytes.
pub const CLIENT_ID_MAX: usize = 64;
/// Allowed clock skew into the future for `created_at`, relative to `received_at`.
pub const FUTURE_SKEW_S: u64 = 900;
/// The default past bound on `created_at`: a log that sets a [`PastSkew`] refuses an event of a
/// covered role whose `created_at < received_at − PAST_SKEW_S`. The same number as
/// [`FUTURE_SKEW_S`], and more than the directory's ±600 s signing window.
pub const PAST_SKEW_S: u64 = 900;
/// The roles the past bound covers by default: agents, whose signatures the signer holding their
/// keys stops at a pause. People, stewards, adapters and the system are not covered.
pub const PAST_SKEW_ROLES: &[&str] = &["agent"];

/// A past bound on `created_at`. Not part of the envelope check
/// ([`Event::verify_shape`] keeps no lower bound): the log checks it at **admission only**, after
/// idempotency and the actor lookup, against its own receipt time, and never re-decides it on a
/// replay of a persisted log. Off unless a log is given one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PastSkew {
    /// The bound in seconds (at least 1).
    pub skew_s: u64,
    /// The registry roles the bound covers (each one of [`crate::signed::ROLES`]; at least one).
    pub roles: Vec<String>,
}

impl Default for PastSkew {
    /// [`PAST_SKEW_S`] for [`PAST_SKEW_ROLES`].
    fn default() -> Self {
        PastSkew { skew_s: PAST_SKEW_S, roles: PAST_SKEW_ROLES.iter().map(|r| r.to_string()).collect() }
    }
}

impl PastSkew {
    pub fn new(skew_s: u64, roles: &[&str]) -> PastSkew {
        PastSkew { skew_s, roles: roles.iter().map(|r| r.to_string()).collect() }
    }
    /// The bound applies to a key of this role.
    pub fn covers(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }
    /// `PastTimestamp` when the bound covers `role` and `created_at < received_at − skew_s`. The
    /// edge itself (`created_at = received_at − skew_s`) is accepted, as `FutureTimestamp`
    /// accepts `received_at + 900`.
    pub fn check(&self, role: &str, created_at: u64, received_at: u64) -> Result<(), RejectReason> {
        if self.covers(role) && past_skew_exceeded(created_at, received_at, self.skew_s) {
            return Err(RejectReason::PastTimestamp);
        }
        Ok(())
    }
    /// A bound a log can run: `skew_s ≥ 1`, at least one role, every role one of [`crate::signed::ROLES`].
    pub fn validate(&self) -> Result<(), String> {
        if self.skew_s == 0 {
            return Err("past_skew_s must be at least 1 (null: no past bound)".into());
        }
        if self.roles.is_empty() {
            return Err("past_skew_roles must name at least one role (null past_skew_s: no past bound)".into());
        }
        if let Some(r) = self.roles.iter().find(|r| !crate::signed::registry::ROLES.contains(&r.as_str())) {
            return Err(format!("past_skew_roles: unknown role {r:?} (roles: {})", crate::signed::registry::ROLES.join(", ")));
        }
        Ok(())
    }
}

/// `created_at` lies more than `skew_s` before `received_at` (saturating; the edge is not past).
pub fn past_skew_exceeded(created_at: u64, received_at: u64, skew_s: u64) -> bool {
    created_at.saturating_add(skew_s) < received_at
}

/// The signed body. Field order follows NIP-01. Extra top-level fields are rejected (`Malformed`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

/// The body before signing.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnsignedEvent {
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
}

/// NIP-01 serialization `[0, pubkey, created_at, kind, tags, content]`.
pub fn serialize_nip01(pubkey: &str, created_at: u64, kind: u32, tags: &[Vec<String>], content: &str) -> String {
    serde_json::to_string(&json!([0, pubkey, created_at, kind, tags, content])).expect("serializable")
}

/// sha256 of the NIP-01 serialization.
pub fn event_id(u: &UnsignedEvent) -> [u8; 32] {
    Sha256::digest(serialize_nip01(&u.pubkey, u.created_at, u.kind, &u.tags, &u.content).as_bytes()).into()
}

/// Deterministic throwaway key from a seed string (fixtures, tests). Never for real actors.
pub fn key_from_seed(seed: &str) -> SecretKey {
    let bytes: [u8; 32] = Sha256::digest(seed.as_bytes()).into();
    SecretKey::from_slice(&bytes).expect("sha256 output is a valid scalar with overwhelming probability")
}

pub fn pubkey_hex(sk: &SecretKey) -> String {
    Keys::new(sk.clone()).public_key().to_hex()
}

/// Sign an unsigned event: NIP-01 id, then BIP-340 over the id with the x-only key.
/// The aux randomness is `sha256(id)`, so the same body signed by the same key gives the same
/// bytes (deterministic fixtures; BIP-340 permits any aux value).
pub fn sign(unsigned: UnsignedEvent, secret_key: &SecretKey) -> Event {
    let keys = Keys::new(secret_key.clone());
    assert_eq!(unsigned.pubkey, keys.public_key().to_hex(), "unsigned.pubkey must be the x-only pubkey of secret_key");
    let id = event_id(&unsigned);
    let aux: [u8; 32] = Sha256::digest(id).into();
    let secp = secp256k1::Secp256k1::signing_only();
    let sig = keys.sign_schnorr_with_aux_rand(&secp, id, &aux);
    Event {
        id: hex::encode(id),
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
        sig: sig.to_hex(),
    }
}

impl Event {
    pub fn unsigned(&self) -> UnsignedEvent {
        UnsignedEvent { pubkey: self.pubkey.clone(), created_at: self.created_at, kind: self.kind, tags: self.tags.clone(), content: self.content.clone() }
    }
    pub fn parse(raw: &str) -> Result<Event, RejectReason> {
        serde_json::from_str::<Event>(raw).map_err(|_| RejectReason::Malformed)
    }
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("event serializes")
    }
    /// First value of the first tag named `name`.
    pub fn tag(&self, name: &str) -> Option<&str> {
        self.tags.iter().find(|t| t.first().map(|s| s.as_str()) == Some(name)).and_then(|t| t.get(1)).map(|s| s.as_str())
    }
    /// All first values of tags named `name`.
    pub fn tags_named(&self, name: &str) -> Vec<&str> {
        self.tags.iter().filter(|t| t.first().map(|s| s.as_str()) == Some(name)).filter_map(|t| t.get(1)).map(|s| s.as_str()).collect()
    }
    /// The event type (`w` tag).
    pub fn event_type(&self) -> Option<&str> {
        self.tag(TYPE_TAG)
    }
    pub fn node_id(&self) -> Option<&str> {
        self.tag("n")
    }
    pub fn project_id(&self) -> Option<&str> {
        self.tag("j")
    }
    pub fn client_id(&self) -> Option<&str> {
        self.tag("c")
    }
    pub fn schema_major(&self) -> Option<&str> {
        self.tag("v")
    }
    /// Causal reference (`e` tag).
    pub fn ref_event(&self) -> Option<&str> {
        self.tag("e")
    }
    /// Counterparty (`p` tag).
    pub fn counterparty(&self) -> Option<&str> {
        self.tag("p")
    }
    pub fn serialize_nip01(&self) -> String {
        serialize_nip01(&self.pubkey, self.created_at, self.kind, &self.tags, &self.content)
    }
    pub fn compute_id(&self) -> String {
        hex::encode(event_id(&self.unsigned()))
    }
    pub fn id_matches(&self) -> bool {
        self.compute_id() == self.id
    }
    pub fn payload<T: serde::de::DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_str(&self.content)
    }
    pub fn content_value(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_str(&self.content)
    }

    /// `id` recomputes (`BadId`) and `sig` verifies over `id` (`BadSignature`).
    pub fn verify_crypto(&self) -> Result<(), RejectReason> {
        if !self.id_matches() {
            return Err(RejectReason::BadId);
        }
        let n = self.to_nostr().map_err(|_| RejectReason::BadSignature)?;
        if !n.verify_signature() {
            return Err(RejectReason::BadSignature);
        }
        Ok(())
    }

    /// Convert to the rust-nostr `Event` (signature check; id cross-check in tests).
    pub fn to_nostr(&self) -> Result<NEvent, String> {
        let tags: Vec<Tag> = self.tags.iter().map(|t| Tag::parse(t.clone())).collect::<Result<_, _>>().map_err(|e| e.to_string())?;
        let kind: u16 = u16::try_from(self.kind).map_err(|_| "kind out of u16 range".to_string())?;
        Ok(NEvent::new(
            EventId::from_hex(&self.id).map_err(|e| e.to_string())?,
            PublicKey::from_hex(&self.pubkey).map_err(|e| e.to_string())?,
            Timestamp::from(self.created_at),
            Kind::from(kind),
            tags,
            self.content.clone(),
            Signature::from_hex(&self.sig).map_err(|e| e.to_string())?,
        ))
    }

    /// Envelope-shape rules: kind 7411; `created_at ≤ received_at + 900`;
    /// every tag name is one ASCII letter with a non-empty value (`BadTag`); required `w` (with a
    /// dot), `j`, `c` (≤ 64 bytes), `v` (non-empty; the *major* is the log's check), `n` unless
    /// `w` starts with `project.`; canonical content. Pure: time is `received_at`.
    pub fn verify_shape(&self, received_at: u64) -> Result<(), RejectReason> {
        if self.kind != TICKET_KIND {
            return Err(RejectReason::WrongKind);
        }
        if self.created_at > received_at + FUTURE_SKEW_S {
            return Err(RejectReason::FutureTimestamp);
        }
        for t in &self.tags {
            match t.first() {
                Some(name) if name.len() == 1 && name.as_bytes()[0].is_ascii_alphabetic() => {
                    if t.len() < 2 || t[1].is_empty() {
                        return Err(RejectReason::BadTag);
                    }
                }
                _ => return Err(RejectReason::BadTag),
            }
        }
        let w = self.tag(TYPE_TAG).ok_or(RejectReason::MissingTag)?;
        if !w.contains('.') {
            return Err(RejectReason::BadTag);
        }
        self.tag("j").ok_or(RejectReason::MissingTag)?;
        if !node_tag_optional(w) {
            self.tag("n").ok_or(RejectReason::MissingTag)?;
        }
        self.tag("v").ok_or(RejectReason::MissingTag)?;
        match self.tag("c") {
            Some(c) if c.len() <= CLIENT_ID_MAX => {}
            Some(_) => return Err(RejectReason::BadTag),
            None => return Err(RejectReason::MissingTag),
        }
        check_canonical_content(&self.content)?;
        Ok(())
    }
}

/// Types that may omit the `n` tag: every `project.*` type, and `cost.recorded`, whose node is
/// optional (`cost.recorded{agent, node?, …}`: a cost may name no node; when it names one, `n` is
/// that node).
pub fn node_tag_optional(event_type: &str) -> bool {
    event_type.starts_with("project.") || event_type == "cost.recorded"
}

/// `content` must be a JSON object whose compact, key-sorted re-serialization is byte-identical to
/// the original (keys sorted bytewise at every level, no insignificant whitespace, raw UTF-8),
/// and integers are never spelled with a fraction or exponent (`1.0`, `1e3` → reject).
pub fn check_canonical_content(content: &str) -> Result<Value, RejectReason> {
    // keys sorted explicitly: `serde_json/preserve_order` (enabled by any crate in the build) would
    // otherwise keep the sender's order and accept unsorted content
    let v: Value = serde_json::from_str(content).map_err(|_| RejectReason::ContentNotCanonical)?;
    if !v.is_object() {
        return Err(RejectReason::ContentNotCanonical);
    }
    let canon = serde_json::to_string(&sort_keys(v.clone())).expect("value serializes");
    if canon != content {
        return Err(RejectReason::ContentNotCanonical);
    }
    if has_integral_float(&v) {
        return Err(RejectReason::ContentNotCanonical);
    }
    Ok(v)
}

fn has_integral_float(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_f64() && n.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false),
        Value::Array(a) => a.iter().any(has_integral_float),
        Value::Object(o) => o.values().any(has_integral_float),
        _ => false,
    }
}

/// Canonicalize an arbitrary JSON value into the accepted content form.
pub fn canonical_content(v: &Value) -> String {
    let v: Value = serde_json::from_str(&v.to_string()).expect("round trip");
    serde_json::to_string(&sort_keys(v)).expect("value serializes")
}

/// Object keys sorted bytewise at every level, whatever `serde_json`'s map type is. Another crate in
/// the same build may enable `serde_json/preserve_order` (cargo unifies features; `cedar-policy-core`
/// does), which keeps insertion order instead of sorting.
pub fn sort_keys(v: Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut entries: Vec<(String, Value)> = m.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(entries.into_iter().map(|(k, v)| (k, sort_keys(v))).collect())
        }
        Value::Array(a) => Value::Array(a.into_iter().map(sort_keys).collect()),
        other => other,
    }
}

/// Stateless verifier: crypto + envelope shape. The default verifier of `crate::work::Log`.
#[derive(Default, Clone, Copy, Debug)]
pub struct StaticVerifier;

impl Verifier for StaticVerifier {
    fn verify(&self, raw: &str, received_at: u64) -> Result<(), RejectReason> {
        let ev = Event::parse(raw)?;
        ev.verify_crypto()?;
        ev.verify_shape(received_at)
    }
}

/// Builder for events. Content is canonicalized. `build()` leaves a placeholder `sig` (unit tests
/// with `IdOnly`/`AcceptAll` only); `sign(&secret)` produces the real event.
pub struct EventBuilder {
    pubkey: String,
    created_at: u64,
    tags: Vec<Vec<String>>,
    content: Value,
    sig: Option<String>,
}

impl EventBuilder {
    pub fn new(pubkey: &str, created_at: u64, event_type: &str, project: &str, client_id: &str) -> Self {
        Self {
            pubkey: pubkey.to_string(),
            created_at,
            tags: vec![
                vec![TYPE_TAG.into(), event_type.into()],
                vec!["j".into(), project.into()],
                vec!["c".into(), client_id.into()],
                vec!["v".into(), SCHEMA_MAJOR.into()],
            ],
            content: json!({}),
            sig: None,
        }
    }
    pub fn node(mut self, node_id: &str) -> Self {
        // keep `n` right after `w` for readability of the fixture
        self.tags.insert(1, vec!["n".into(), node_id.into()]);
        self
    }
    pub fn tag(mut self, name: &str, value: &str) -> Self {
        self.tags.push(vec![name.into(), value.into()]);
        self
    }
    /// Override the `v` tag (the negative fixture for an unsupported schema major).
    pub fn schema_major(mut self, v: &str) -> Self {
        for t in &mut self.tags {
            if t[0] == "v" {
                t[1] = v.to_string();
            }
        }
        self
    }
    pub fn content(mut self, content: Value) -> Self {
        self.content = content;
        self
    }
    pub fn sig(mut self, sig: &str) -> Self {
        self.sig = Some(sig.to_string());
        self
    }
    pub fn unsigned(self) -> (UnsignedEvent, Option<String>) {
        (
            UnsignedEvent { pubkey: self.pubkey, created_at: self.created_at, kind: TICKET_KIND, tags: self.tags, content: canonical_content(&self.content) },
            self.sig,
        )
    }
    /// Placeholder signature (tests only); `id` is real.
    pub fn build(self) -> Event {
        let (u, sig) = self.unsigned();
        let id = hex::encode(event_id(&u));
        Event {
            id,
            pubkey: u.pubkey,
            created_at: u.created_at,
            kind: u.kind,
            tags: u.tags,
            content: u.content,
            sig: sig.unwrap_or_else(|| "placeholder:unsigned-test-event".to_string()),
        }
    }
    /// Real BIP-340 signature.
    pub fn sign(self, secret: &SecretKey) -> Event {
        let (u, _) = self.unsigned();
        sign(u, secret)
    }
}

/// An event as stored: the signed body plus the server-side fields (never hashed, never signed).
/// This triple is the fold input: `received_at` is used for lease arithmetic only.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredEvent {
    /// Append sequence: the one and only fold order.
    pub seq: u64,
    /// Server receipt time, seconds. Leases count from here, never from `created_at`.
    pub received_at: u64,
    /// The hash of the policy version the log checked this event against (`sha256:<hex>`,
    /// `crate::work::org::policy_version`). Server-side like `seq`: recorded at append, never part
    /// of the signed body. `None` only for events stored before the log recorded policy versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    pub event: Event,
}

impl StoredEvent {
    /// A stored event without a recorded policy version (tests, imports).
    pub fn new(seq: u64, received_at: u64, event: Event) -> StoredEvent {
        StoredEvent { seq, received_at, policy_version: None, event }
    }
}

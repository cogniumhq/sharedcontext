//! The identity layer of the sharedcontext ticket log: the NIP-01 envelope, BIP-340 sign/verify,
//! canonical content, the tag rules, the shared `Verifier` trait + `RejectReason`, and the actor
//! registry with its token bucket.
//!
//! `crate::work` re-exports the envelope (`crate::work::envelope`) and the verifier contract
//! (`crate::work::verify`), so every consumer sees one definition. The policy log itself
//! (validation order, idempotency, registry versions, reactions) lives in `crate::work::log`.

pub mod event;
pub mod registry;
pub mod verifier;

pub use event::{
    canonical_content, check_canonical_content, event_id, key_from_seed, node_tag_optional, past_skew_exceeded, pubkey_hex, sign, sort_keys, Event,
    EventBuilder, PastSkew, StaticVerifier, StoredEvent, UnsignedEvent, CLIENT_ID_MAX, FUTURE_SKEW_S, PAST_SKEW_ROLES, PAST_SKEW_S, SCHEMA_MAJOR,
    TICKET_KIND, TYPE_TAG,
};
pub use nostr::key::SecretKey;
pub use registry::{Actor, Evaluates, Limits, Registry, TokenBucket, EVALUATOR_ROLE, ROLES, STAGES};
pub use verifier::{RejectReason, Verifier};

pub fn wall_clock() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A key that signs for one actor: the client side of the contract (the server never holds it).
/// Its public key is always the one derived from its secret: the fields are private, read with
/// [`Signer::pubkey`] and [`Signer::secret`].
#[derive(Clone)]
pub struct Signer {
    secret: SecretKey,
    pubkey: String,
}

impl Signer {
    pub fn new(secret: SecretKey) -> Signer {
        let pubkey = pubkey_hex(&secret);
        Signer { secret, pubkey }
    }
    /// The x-only public key, lowercase hex (derived from the secret).
    pub fn pubkey(&self) -> &String {
        &self.pubkey
    }
    /// The secret key.
    pub fn secret(&self) -> &SecretKey {
        &self.secret
    }
    /// Throwaway key from a seed string (fixtures, tests, demo).
    pub fn from_seed(seed: &str) -> Signer {
        Signer::new(key_from_seed(seed))
    }
    pub fn from_hex(secret_hex: &str) -> Result<Signer, String> {
        let sk = SecretKey::from_hex(secret_hex).map_err(|e| e.to_string())?;
        Ok(Signer::new(sk))
    }
    /// Sign an unsigned body (its `pubkey` must be this signer's).
    pub fn sign(&self, unsigned: UnsignedEvent) -> Event {
        sign(unsigned, &self.secret)
    }
    /// Sign a JSON unsigned body as a client would receive it from MCP `draft`:
    /// `{pubkey, created_at, kind, tags, content}`.
    pub fn sign_value(&self, unsigned: &serde_json::Value) -> Result<Event, String> {
        let u: UnsignedEvent = serde_json::from_value(unsigned.clone()).map_err(|e| e.to_string())?;
        if u.pubkey != self.pubkey {
            return Err(format!("unsigned.pubkey {} is not this signer's {}", u.pubkey, self.pubkey));
        }
        Ok(self.sign(u))
    }
    /// Start an event for this key with the standard index tags.
    pub fn builder(&self, created_at: u64, event_type: &str, project: &str, client_id: &str) -> EventBuilder {
        EventBuilder::new(&self.pubkey, created_at, event_type, project, client_id)
    }
}

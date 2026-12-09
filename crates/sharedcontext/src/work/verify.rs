//! Signature verification boundary. The log calls `Verifier::verify` before any other check.
//!
//! The trait and `RejectReason` are defined once, in `crate::signed::verifier`, and re-exported here;
//! `crate::signed::StaticVerifier` (BIP-340 + envelope shape) is what `Log::new` uses. `AcceptAll` and
//! `IdOnly` exist for unit tests that build events without keys; never use them in a service.

pub use crate::signed::event::StaticVerifier;
pub use crate::signed::verifier::{RejectReason, Verifier};

/// Test-only verifier: accepts everything that parses as an event. Never use in a service.
/// Public with `test-util`; inside the crate it and `IdOnly` re-fold frames the log already
/// verified (the store's checks, `verify_policy_versions`).
#[cfg(feature = "test-util")]
pub struct AcceptAll;
#[cfg(not(feature = "test-util"))]
#[cfg_attr(not(feature = "store"), allow(dead_code))]
pub(crate) struct AcceptAll;

impl Verifier for AcceptAll {
    fn verify(&self, raw_event_json: &str, _received_at: u64) -> Result<(), RejectReason> {
        serde_json::from_str::<crate::work::envelope::Event>(raw_event_json).map(|_| ()).map_err(|_| RejectReason::Malformed)
    }
}

/// Test-only verifier: `id` must be the sha256 of the NIP-01 serialization and the envelope shape
/// must hold (tags, canonical content, skew), but the signature is not checked. Public with
/// `test-util`.
#[cfg(feature = "test-util")]
pub struct IdOnly;
#[cfg(not(feature = "test-util"))]
pub(crate) struct IdOnly;

impl Verifier for IdOnly {
    fn verify(&self, raw_event_json: &str, received_at: u64) -> Result<(), RejectReason> {
        let ev = crate::work::envelope::Event::parse(raw_event_json)?;
        if !ev.id_matches() {
            return Err(RejectReason::BadId);
        }
        ev.verify_shape(received_at)
    }
}

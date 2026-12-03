//! The envelope. The signed body, the NIP-01 id, the builder and the stored triple live in
//! `crate::signed` (one definition for the whole crate); this module re-exports them and adds the
//! reject-journal record, which is a log-level concern.

pub use crate::signed::event::{
    canonical_content, check_canonical_content, event_id, past_skew_exceeded, serialize_nip01, Event, EventBuilder, PastSkew,
    StoredEvent, UnsignedEvent, CLIENT_ID_MAX, FUTURE_SKEW_S, PAST_SKEW_ROLES, PAST_SKEW_S, SCHEMA_MAJOR, TICKET_KIND, TYPE_TAG,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A rejected event kept in the operational reject journal.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RejectedEvent {
    pub received_at: u64,
    /// The raw submission (may not even parse as an event).
    pub raw: Value,
    pub reason: crate::work::verify::RejectReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

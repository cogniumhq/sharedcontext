//! On-disk framing.
//!
//! `events` value: `received_at (u64 BE, ms) ‖ flags (u8) ‖ [policy version (32 raw bytes)] ‖ event JSON`.
//! `flags` bit 0 = verified, bit 1 = a policy version follows (the sha256 of the policy version the
//! event was checked against, `sha256:<hex>` in `work`). A frame written before frames carried a
//! policy version has flags 0 or 1 and no policy version, and decodes as before.
//! `rejects` value: `reason ‖ 0x00 ‖ JSON {received_at_ms, detail, raw}`.
//! `claims_live` key: `lease_until (u64 BE, ms) ‖ node_id`, value: claim event id (32 raw bytes).
//! `claim_by_node` value: `lease_until (u64 BE, ms) ‖ claim event id (32 raw bytes)`.
//! `idem` key: `pubkey (32 raw bytes) ‖ client_id`; value: `event id (32 raw bytes) ‖ written_at
//! (u64 BE, ms)` — the receipt time of the event that wrote it (for `idem` retention). A value
//! written before `idem` values carried a time is the 32-byte id alone; it counts as written at
//! `meta/idem_epoch` (the first open by a binary that writes the time).
//! `node_state` value: JSON `{v, folded_to_seq, node, changes_for?}`.
//! `meta/fold` value: `folded_to (u64 BE) ‖ node_count (u64 BE) ‖ unverified_frames (u64 BE)`.
//! `meta/project_state` value: JSON `{project?, skipped, registries}`. Since store format 4 the
//! header carries no cost totals (`project.org.costs` is empty).
//! `cost_totals` key: `len(scope) (u16 BE) ‖ scope ‖ len(unit) (u16 BE) ‖ unit ‖ window`, value:
//! the total (i64 BE) — one entry per cost `(scope key, unit, window)`, maintained by the fold on
//! `cost.recorded`, never in the project header.
//!
//! Server fields prefix the signed body and are never inside it. The log (`work`) counts `received_at` in
//! seconds; the frame keeps milliseconds and the store converts (`ms / 1000`) when it hands a
//! `StoredEvent` to the log, so a replay reproduces the log's state exactly.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use crate::work::envelope::{Event, StoredEvent};

pub const FRAME_HEADER: usize = 9;
/// `flags` bit 0: the signature was verified at append.
pub const FLAG_VERIFIED: u8 = 1;
/// `flags` bit 1: 32 raw bytes of the policy version follow the flags.
pub const FLAG_POLICY_VERSION: u8 = 2;
pub const POLICY_VERSION_BYTES: usize = 32;

/// A decoded `events` value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub received_at_ms: u64,
    pub verified: bool,
    /// `sha256:<hex>` of the policy version the event was checked against; `None` in a frame
    /// written before frames carried a policy version.
    pub policy_version: Option<String>,
    pub event: Event,
}

impl Record {
    /// The log's view of this record (`received_at` in seconds).
    pub fn stored(&self, seq: u64) -> StoredEvent {
        StoredEvent { seq, received_at: self.received_at_ms / 1000, policy_version: self.policy_version.clone(), event: self.event.clone() }
    }
}

/// The 32 raw bytes of a `sha256:<64 hex>` policy version (`None` for any other text).
pub fn policy_version_bytes(pv: &str) -> Option<[u8; 32]> {
    let h = pv.strip_prefix("sha256:")?;
    let b = hex::decode(h).ok()?;
    b.try_into().ok()
}

pub fn policy_version_text(b: &[u8; 32]) -> String {
    format!("sha256:{}", hex::encode(b))
}

pub fn encode_record(received_at_ms: u64, verified: bool, policy_version: Option<&str>, event_json: &[u8]) -> Vec<u8> {
    let pv = policy_version.and_then(policy_version_bytes);
    let mut v = Vec::with_capacity(FRAME_HEADER + POLICY_VERSION_BYTES + event_json.len());
    v.extend_from_slice(&received_at_ms.to_be_bytes());
    v.push(if verified { FLAG_VERIFIED } else { 0 } | if pv.is_some() { FLAG_POLICY_VERSION } else { 0 });
    if let Some(b) = pv {
        v.extend_from_slice(&b);
    }
    v.extend_from_slice(event_json);
    v
}

/// A split frame: `(received_at_ms, verified, policy version, event JSON)`.
pub type FrameParts<'a> = (u64, bool, Option<[u8; 32]>, &'a [u8]);

/// Split a frame without parsing the JSON: `(received_at_ms, verified, policy version, json)`.
pub fn split_record_full(b: &[u8]) -> Result<FrameParts<'_>, String> {
    if b.len() < FRAME_HEADER + 1 {
        return Err(format!("short record ({} bytes)", b.len()));
    }
    let received_at_ms = u64::from_be_bytes(b[0..8].try_into().unwrap());
    let flags = b[8];
    if flags & !(FLAG_VERIFIED | FLAG_POLICY_VERSION) != 0 {
        return Err(format!("unknown frame flags {flags:#04x}"));
    }
    let verified = flags & FLAG_VERIFIED != 0;
    if flags & FLAG_POLICY_VERSION == 0 {
        return Ok((received_at_ms, verified, None, &b[FRAME_HEADER..]));
    }
    if b.len() < FRAME_HEADER + POLICY_VERSION_BYTES + 1 {
        return Err(format!("short record with a policy version ({} bytes)", b.len()));
    }
    let pv: [u8; 32] = b[FRAME_HEADER..FRAME_HEADER + POLICY_VERSION_BYTES].try_into().unwrap();
    Ok((received_at_ms, verified, Some(pv), &b[FRAME_HEADER + POLICY_VERSION_BYTES..]))
}

/// Split a frame without parsing the JSON (the policy version skipped).
pub fn split_record(b: &[u8]) -> Result<(u64, bool, &[u8]), String> {
    split_record_full(b).map(|(t, v, _, json)| (t, v, json))
}

pub fn decode_record(b: &[u8]) -> Result<Record, String> {
    let (received_at_ms, verified, pv, json) = split_record_full(b)?;
    let event: Event = serde_json::from_slice(json).map_err(|e| format!("event json: {e}"))?;
    Ok(Record { received_at_ms, verified, policy_version: pv.as_ref().map(policy_version_text), event })
}

pub fn seq_key(seq: u64) -> [u8; 8] {
    seq.to_be_bytes()
}

pub fn seq_from_key(k: &[u8]) -> u64 {
    u64::from_be_bytes(k[..8].try_into().expect("seq key is 8 bytes"))
}

/// `pubkey (32 raw bytes) ‖ client_id` — falls back to the hex pubkey when it is not valid hex
/// (the event is then rejected by the log anyway, but the key must still be computable).
pub fn idem_key(pubkey_hex: &str, client_id: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(32 + client_id.len());
    match hex::decode(pubkey_hex) {
        Ok(b) if b.len() == 32 => k.extend_from_slice(&b),
        _ => k.extend_from_slice(pubkey_hex.as_bytes()),
    }
    k.extend_from_slice(client_id.as_bytes());
    k
}

/// Length of an `idem` value that carries its write time: event id ‖ written_at (ms).
pub const IDEM_VALUE_BYTES: usize = 40;

/// `idem` value: the event id (32 raw bytes) ‖ the receipt time of the event that wrote it (ms).
pub fn idem_value(id_hex: &str, written_at_ms: u64) -> [u8; IDEM_VALUE_BYTES] {
    let mut v = [0u8; IDEM_VALUE_BYTES];
    v[..32].copy_from_slice(&id_bytes(id_hex));
    v[32..].copy_from_slice(&written_at_ms.to_be_bytes());
    v
}

/// Decode an `idem` value: `(event id, written_at_ms)`; `written_at_ms` is `None` for a 32-byte
/// value written before `idem` values carried a time. Any other length is `None`.
pub fn decode_idem(v: &[u8]) -> Option<([u8; 32], Option<u64>)> {
    match v.len() {
        32 => Some((v.try_into().ok()?, None)),
        IDEM_VALUE_BYTES => Some((v[..32].try_into().ok()?, Some(u64::from_be_bytes(v[32..].try_into().ok()?)))),
        _ => None,
    }
}

/// 32 raw bytes of a hex event id (falls back to the sha256 of the text when not valid hex).
pub fn id_bytes(id_hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    match hex::decode(id_hex) {
        Ok(b) if b.len() == 32 => out.copy_from_slice(&b),
        _ => {
            use sha2::Digest;
            out.copy_from_slice(&sha2::Sha256::digest(id_hex.as_bytes()));
        }
    }
    out
}

/// Key `node_id ‖ seq` / `project_id ‖ seq`.
pub fn composite_key(prefix: &str, seq: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(prefix.len() + 8);
    k.extend_from_slice(prefix.as_bytes());
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

pub fn claims_live_key(lease_until_ms: u64, node_id: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(8 + node_id.len());
    k.extend_from_slice(&lease_until_ms.to_be_bytes());
    k.extend_from_slice(node_id.as_bytes());
    k
}

pub fn claim_by_node_value(lease_until_ms: u64, claim_id: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(40);
    v.extend_from_slice(&lease_until_ms.to_be_bytes());
    v.extend_from_slice(claim_id);
    v
}

pub fn decode_claim_by_node(v: &[u8]) -> Option<(u64, [u8; 32])> {
    if v.len() < 40 {
        return None;
    }
    let lu = u64::from_be_bytes(v[..8].try_into().unwrap());
    let mut id = [0u8; 32];
    id.copy_from_slice(&v[8..40]);
    Some((lu, id))
}

/// Version of the `node_state` cache layout; bump when the value shape or core's `NodeState`
/// changes incompatibly, and the cache is rebuilt on open.
/// v2 (2026-10-24): `changes_for` added (the issue's linked changes, which core used to keep in
/// memory for every issue); `folded_to_seq` = the last seq whose fold changed the entry (exact
/// dirty set from core instead of the payload-key approximation of v1).
/// v3 (2026-11-13, multi-repo projects): `NodeState.repo`, the repository the node
/// resolved to at creation. The repo scope check (`repo_out_of_scope`) reads it, so the bump forces
/// the rebuild instead of trusting an operator to run it; an archived store rebuilds through
/// `StoreConfig::archive`.
pub const NODE_STATE_VERSION: u32 = 3;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NodeStateEntry {
    pub v: u32,
    /// The seq of the last event whose fold changed this entry (its own events, a side effect such
    /// as a parent's `children` or a blocks target's `blocked_by`, or a new linked change).
    pub folded_to_seq: u64,
    pub node: crate::work::fold::NodeState,
    /// For an issue: change nodes whose `for[]` names it (`linked_changes`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub changes_for: BTreeSet<String>,
}

/// Borrowing twin of `NodeStateEntry` for the write path (same JSON).
#[derive(Serialize)]
pub(crate) struct NodeStateEntryRef<'a> {
    pub v: u32,
    pub folded_to_seq: u64,
    pub node: &'a crate::work::fold::NodeState,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub changes_for: &'a BTreeSet<String>,
}

/// `meta/fold`: what the `node_state` cache and `meta/project_state` are folded to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FoldMeta {
    /// The head the derived state (`node_state`, claim indexes, `project_state`) is folded to.
    pub folded_to: u64,
    /// Number of nodes in `node_state`.
    pub nodes: u64,
    /// Frames appended without signature verification (`verified = 0`, a test configuration).
    pub unverified_frames: u64,
}

impl FoldMeta {
    pub fn encode(&self) -> [u8; 24] {
        let mut b = [0u8; 24];
        b[..8].copy_from_slice(&self.folded_to.to_be_bytes());
        b[8..16].copy_from_slice(&self.nodes.to_be_bytes());
        b[16..].copy_from_slice(&self.unverified_frames.to_be_bytes());
        b
    }
    pub fn decode(v: &[u8]) -> Option<FoldMeta> {
        if v.len() != 24 {
            return None;
        }
        let u = |i: usize| u64::from_be_bytes(v[i..i + 8].try_into().unwrap());
        Some(FoldMeta { folded_to: u(0), nodes: u(8), unverified_frames: u(16) })
    }
}

/// `cost_totals` key for `(scope key, unit, window)`: length-prefixed scope and unit, so any
/// bytes in an id stay unambiguous and one scope's totals are a key prefix.
pub fn cost_key(scope: &str, unit: &str, window: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(4 + scope.len() + unit.len() + window.len());
    for part in [scope, unit] {
        let len = u16::try_from(part.len()).expect("cost key parts are bounded ids (≤ 64 KiB)");
        k.extend_from_slice(&len.to_be_bytes());
        k.extend_from_slice(part.as_bytes());
    }
    k.extend_from_slice(window.as_bytes());
    k
}

/// `(scope key, unit, window)` of a `cost_totals` key.
pub fn decode_cost_key(k: &[u8]) -> Option<(String, String, String)> {
    let mut rest = k;
    let mut parts = Vec::with_capacity(2);
    for _ in 0..2 {
        let len = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?) as usize;
        parts.push(String::from_utf8(rest.get(2..2 + len)?.to_vec()).ok()?);
        rest = &rest[2 + len..];
    }
    let window = String::from_utf8(rest.to_vec()).ok()?;
    let unit = parts.pop()?;
    let scope = parts.pop()?;
    Some((scope, unit, window))
}

pub fn cost_value(total: i64) -> [u8; 8] {
    total.to_be_bytes()
}

pub fn decode_cost_value(v: &[u8]) -> Option<i64> {
    Some(i64::from_be_bytes(v.try_into().ok()?))
}

/// `meta/project_state`: the project-level part of the fold (small; rewritten when it changes).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ProjectMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<crate::work::fold::ProjectInfo>,
    #[serde(default)]
    pub skipped: Vec<crate::work::fold::Skipped>,
    /// Registry versions from `project.policy_set` events (the seq-1 version is the configured
    /// policy's and is not stored).
    #[serde(default)]
    pub registries: Vec<(u64, crate::signed::Registry)>,
}

/// The reject journal entry (after the `reason ‖ 0x00` prefix).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RejectBody {
    pub received_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
    pub raw: Value,
}

pub fn encode_reject(reason: &str, body: &RejectBody) -> Vec<u8> {
    let mut v = reason.as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(&serde_json::to_vec(body).expect("reject body serializes"));
    v
}

pub fn decode_reject(v: &[u8]) -> Result<(String, RejectBody), String> {
    let nul = v.iter().position(|b| *b == 0).ok_or("reject: no separator")?;
    let reason = String::from_utf8_lossy(&v[..nul]).to_string();
    let body: RejectBody = serde_json::from_slice(&v[nul + 1..]).map_err(|e| e.to_string())?;
    Ok((reason, body))
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cost_keys_round_trip_and_stay_unambiguous() {
        for (s, u, w) in [("agent:ab", "billed_cents", "2026-10"), ("team:a\u{0}b", "tokens", "lifetime"), ("", "", "")] {
            assert_eq!(decode_cost_key(&cost_key(s, u, w)), Some((s.to_string(), u.to_string(), w.to_string())));
        }
        assert_ne!(cost_key("ab", "c", "d"), cost_key("a", "bc", "d"));
        assert!(cost_key("agent:x", "tokens", "lifetime").starts_with(&cost_key("agent:x", "tokens", "")));
        assert_eq!(decode_cost_value(&cost_value(-7)), Some(-7));
        assert_eq!(decode_cost_key(&[0, 9, b'a']), None);
    }

    const EV: &str = r#"{"id":"00","pubkey":"11","created_at":1,"kind":7411,"tags":[],"content":"{}","sig":"22"}"#;

    #[test]
    fn frames_carry_the_policy_version_and_old_frames_still_decode() {
        let pv = format!("sha256:{}", "ab".repeat(32));
        let f = encode_record(1_000, true, Some(&pv), EV.as_bytes());
        assert_eq!(f[8], FLAG_VERIFIED | FLAG_POLICY_VERSION);
        assert_eq!(f.len(), FRAME_HEADER + POLICY_VERSION_BYTES + EV.len());
        let r = decode_record(&f).unwrap();
        assert_eq!((r.received_at_ms, r.verified, r.policy_version.as_deref()), (1_000, true, Some(pv.as_str())));
        assert_eq!(r.stored(7).policy_version.as_deref(), Some(pv.as_str()));
        assert_eq!(split_record(&f).unwrap().2, EV.as_bytes());
        // a frame written before frames carried a policy version: flags 0/1, none
        let mut old = 2_000u64.to_be_bytes().to_vec();
        old.push(1);
        old.extend_from_slice(EV.as_bytes());
        let r = decode_record(&old).unwrap();
        assert_eq!((r.verified, r.policy_version), (true, None));
        assert_eq!(encode_record(2_000, true, None, EV.as_bytes()), old, "no version: the v1 frame, byte for byte");
        // unknown flag bits and truncated versions are refused
        let mut bad = old.clone();
        bad[8] = 4;
        assert!(decode_record(&bad).is_err());
        let mut short = 3u64.to_be_bytes().to_vec();
        short.push(FLAG_POLICY_VERSION);
        short.extend_from_slice(&[0u8; 8]);
        assert!(split_record_full(&short).is_err());
        assert_eq!(policy_version_bytes("md5:00"), None);
        assert_eq!(policy_version_text(&policy_version_bytes(&pv).unwrap()), pv);
    }
}

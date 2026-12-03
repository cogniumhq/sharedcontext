//! Archive-aware integrity checks and full replay over the merged log (segments + hot), through
//! the `ArchiveReader`. The store's `verify_with` / `check_node_state_with` walk
//! the same log through an `ArchivedFrames` source; the functions here also check each segment
//! record's counts against the archive index, which the store does not parse.

use crate::retention::manifest::{SegmentRecord, SegmentState};
use crate::retention::reader::{ArchiveReader, Source};
use crate::retention::RetentionError;
use std::collections::{BTreeMap, HashMap};
use crate::work::fold::{PolicyParams, ProjectState};
use crate::work::log::Log;
use crate::work::state::{Batch, MemState, StateStore};
use crate::work::verify::AcceptAll;
use crate::store::record::{composite_key, decode_claim_by_node, decode_record, id_bytes, seq_from_key};

/// The store's `verify()` over the merged log: contiguous seqs `1..=head` across hot and archived,
/// every id recomputes, `idem` holds every event whose entry is live (archived ones included:
/// replay safety; an expired entry may be compacted). Hot events: `event_by_id` and
/// `events_by_node` agree. Archived events: no hot index entry is left, the id index points at the
/// segment. Every segment record is `done` and its count matches the seqs its runs cover;
/// `claims_live`/`claim_by_node` twins agree. Returns the head.
pub fn verify_with_archive(reader: &ArchiveReader) -> Result<u64, String> {
    let store = reader.store();
    let ks = store.keyspaces();
    let mut expected = 1u64;
    let mut per_segment: BTreeMap<u64, u64> = BTreeMap::new();
    let r = reader.for_each_frame(0, |seq, frame, src| {
        let fail = |m: String| Err(RetentionError::Corrupt(m));
        if seq != expected {
            return fail(format!("seq gap: expected {expected}, found {seq}"));
        }
        let rec = decode_record(frame).map_err(RetentionError::Corrupt)?;
        if !rec.event.id_matches() {
            return fail(format!("seq {seq}: id mismatch"));
        }
        let id = id_bytes(&rec.event.id);
        // the `idem` row holds this event (id ‖ receipt time), unless its entry has expired and
        // was compacted or taken over (the store's rule, shared with its own verify)
        if let Err(e) = store.check_idem_row(seq, &rec.event, rec.received_at_ms) {
            return fail(format!("seq {seq}: {e}"));
        }
        let by_id = ks.event_by_id.get(id)?.map(|v| seq_from_key(&v));
        let node = rec.event.node_id();
        let by_node = match node {
            Some(n) => ks.events_by_node.contains_key(composite_key(n, seq))?,
            None => false,
        };
        match src {
            Source::Hot => {
                if store.is_archived(seq)? {
                    return fail(format!("seq {seq}: hot and archived at once"));
                }
                if by_id != Some(seq) {
                    return fail(format!("seq {seq}: event_by_id {by_id:?}"));
                }
                if node.is_some() && !by_node {
                    return fail(format!("seq {seq}: events_by_node missing"));
                }
            }
            Source::Archived(no) => {
                if node.is_none() {
                    return fail(format!("seq {seq}: archived but has no node"));
                }
                if by_id.is_some() || by_node {
                    return fail(format!("seq {seq}: archived in segment {no} but still indexed hot"));
                }
                if !store.archived_id_candidates(&rec.event.id)?.contains(&(seq, no)) {
                    return fail(format!("seq {seq}: id index does not point at segment {no}"));
                }
                *per_segment.entry(no).or_default() += 1;
            }
        }
        expected += 1;
        Ok(true)
    });
    r.map_err(|e| e.to_string())?;
    let head = expected - 1;
    if head != store.head() {
        return Err(format!("merged log ends at {head}, store head is {}", store.head()));
    }
    for (no, b) in store.archived_segment_records().map_err(|e| e.to_string())? {
        let rec = SegmentRecord::decode(&b).map_err(|e| e.to_string())?;
        if rec.state != SegmentState::Done {
            return Err(format!("segment {no} is {:?}: run recover", rec.state));
        }
        let seen = per_segment.get(&no).copied().unwrap_or(0);
        if seen != rec.count {
            return Err(format!("segment {no}: {seen} seqs indexed, record says {}", rec.count));
        }
    }
    for g in ks.claims_live.iter() {
        let (k, v) = g.into_inner().map_err(|e| e.to_string())?;
        let node = String::from_utf8_lossy(&k[8..]).to_string();
        let twin = ks.claim_by_node.get(node.as_bytes()).map_err(|e| e.to_string())?.ok_or_else(|| format!("claim_by_node missing for {node}"))?;
        let (lu, cid) = decode_claim_by_node(&twin).ok_or("bad claim_by_node value")?;
        if lu != seq_from_key(&k) || cid[..] != v[..32] {
            return Err(format!("claims_live/claim_by_node disagree for {node}"));
        }
    }
    Ok(head)
}

/// Fold the merged log (segments + hot) from seq 1 with core's fold-only log. Returns the folded
/// state and, per node, the last seq whose fold changed it.
pub fn fold_with_archive(reader: &ArchiveReader) -> Result<(ProjectState, HashMap<String, u64>, PolicyParams), RetentionError> {
    let policy = reader.store().policy().clone();
    let mut log = Log::with_source(policy.clone(), Box::new(AcceptAll), None, MemState::fold_only(&policy));
    let mut last: HashMap<String, u64> = HashMap::new();
    reader.for_each_frame(0, |seq, frame, _| {
        let rec = decode_record(frame).map_err(RetentionError::Corrupt)?;
        let mut b = Batch::new();
        log.restore_into(&mut b, &rec.stored(seq)).map_err(|e| RetentionError::Corrupt(format!("fold: seq {seq}: {} {:?}", e.reason, e.detail)))?;
        for (n, s) in &b.last_touch {
            last.insert(n.clone(), *s);
        }
        log.source.apply(b);
        Ok(true)
    })?;
    let params = log.params.clone();
    Ok((log.source.state, last, params))
}

/// The canonical snapshot (`ProjectState::snapshot_json`) of the merged log's fold.
pub fn snapshot_with_archive(reader: &ArchiveReader) -> Result<String, RetentionError> {
    let (state, _, params) = fold_with_archive(reader)?;
    Ok(state.snapshot_json(&params))
}

/// The store's `check_node_state()` over the merged log: every `node_state` entry (node, linked
/// changes, `folded_to_seq`) equals a fresh fold of segments + hot, and no entry is extra.
/// Empty = consistent. (Policy documents registered with the writer's log at runtime are not
/// visible from outside the store; inline `policy_set` registries fold as usual.)
pub fn check_node_state_with_archive(reader: &ArchiveReader) -> Result<Vec<String>, RetentionError> {
    let (state, last, _) = fold_with_archive(reader)?;
    let dump = reader.store().node_state_dump()?;
    let mut bad = vec![];
    for (id, ns) in &state.nodes {
        match dump.get(id) {
            Some(e) => {
                if &e.node != ns {
                    bad.push(format!("{id}: node_state differs from the fold"));
                }
                if e.changes_for != state.changes_for.get(id).cloned().unwrap_or_default() {
                    bad.push(format!("{id}: changes_for differs from the fold"));
                }
                if Some(e.folded_to_seq) != last.get(id).copied() {
                    bad.push(format!("{id}: folded_to_seq {} but the fold last changed it at {:?}", e.folded_to_seq, last.get(id)));
                }
            }
            None => bad.push(format!("{id}: missing from node_state")),
        }
    }
    if dump.len() != state.nodes.len() {
        bad.push(format!("node_state has {} entries, the fold has {}", dump.len(), state.nodes.len()));
    }
    Ok(bad)
}

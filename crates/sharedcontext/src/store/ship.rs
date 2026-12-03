//! Logical log shipping: framed, sha256-manifested, gzip-compressed segments of
//! `events[checkpoint+1 ..= head]` to an `object_store` backend, and restore by replaying the
//! segments through the same index builder the live writer uses. fjall's own files never leave the
//! pod.
//!
//! Object layout under `prefix`:
//! - `seg-<first:012>-<last:012>.evlog.gz` — gzip of frames `seq u64 BE ‖ len u32 BE ‖ record`
//! - `seg-<first:012>-<last:012>.json`     — `Manifest`
//! - `CHECKPOINT`                           — last shipped seq as text (for operators; the
//!   manifests are the truth on restore)
//! - `policy-<sha256 hex>.json`             — the store's `meta/policy` document, written once per
//!   digest before the first segment that names it; each manifest names the digest in
//!   `policy_digest`, and `restore` records that document in the restored store, but only when it
//!   is the restorer's own policy or the restorer pins its digest (`restore_pinned`). A manifest
//!   without one (a store that records no policy, or an older shipper) restores with no policy
//!   recorded (`not_recorded`).
//!
//! A crash between the PUTs and the local checkpoint re-ships an overlapping range; restore
//! skips `seq <= head`, so overlap is harmless. Restore requires a prefix-complete set: the first
//! segment starts at 1 and every next segment starts at or before `last+1`.

use crate::store::record::{decode_record, now_ms, seq_from_key, seq_key};
use crate::store::store::{FjallStore, StoreConfig, StoreError};
use bytes::Bytes;
use fjall::Readable;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures::TryStreamExt;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Instant;

/// v2: the framed values may carry a policy version (`record.rs`); restore reads v1 too.
pub const SEGMENT_FORMAT: &str = "evlog/2";
const SEGMENT_FORMAT_V1: &str = "evlog/1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub format: String,
    pub first_seq: u64,
    pub last_seq: u64,
    pub count: u64,
    /// Uncompressed payload bytes (what `sha256` covers).
    pub bytes: u64,
    pub sha256: String,
    pub compression: String,
    pub compressed_bytes: u64,
    pub created_at_ms: u64,
    /// The digest (`Policy::digest`, `sha256:<hex>`) of the policy document the source store
    /// records, shipped beside the segments as `policy-<hex>.json`. Absent: the source records
    /// none, or the shipper predates policy shipping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
}

impl Manifest {
    pub fn name(&self) -> String {
        segment_name(self.first_seq, self.last_seq)
    }
}

pub fn segment_name(first: u64, last: u64) -> String {
    format!("seg-{first:012}-{last:012}")
}

/// The object name of a shipped policy document: `policy-<hex>.json` for digest `sha256:<hex>`.
/// Callers check the digest with [`is_policy_digest`] first: a manifest's field is untrusted input.
pub fn policy_object_name(digest: &str) -> String {
    format!("policy-{}.json", digest.strip_prefix("sha256:").unwrap_or(digest))
}

/// `sha256:` and 64 lowercase hex digits: the only digest shape a policy digest has.
pub fn is_policy_digest(d: &str) -> bool {
    d.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// What one `ship` call produced.
#[derive(Clone, Debug)]
pub struct Shipped {
    pub manifests: Vec<Manifest>,
    pub checkpoint: u64,
    pub elapsed: std::time::Duration,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ShipError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("object store: {0}")]
    Object(#[from] object_store::Error),
    #[error("segment {0}: {1}")]
    Segment(String, String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
    /// The manifests name a policy other than the restoring side's, and no pin accepts it: the
    /// bucket does not get to supply the restore's trust root.
    #[error("the shipped policy {shipped} differs from the restoring side's {given}: refused; restore under it only with an explicit pin of that exact digest")]
    PolicyNotPinned { shipped: String, given: String },
    /// A pin was given and the manifests do not name exactly that digest.
    #[error("the pinned policy {pin} is not the shipped one ({})", shipped.as_deref().unwrap_or("the manifests name none"))]
    PolicyPinMismatch { pin: String, shipped: Option<String> },
}

impl From<crate::store::port::PortError> for ShipError {
    fn from(e: crate::store::port::PortError) -> Self {
        ShipError::Other(e.to_string())
    }
}

/// Ships a store's log to an object store. Hold one per store; call `ship` on a timer.
pub struct Shipper {
    pub store: Arc<FjallStore>,
    pub object_store: Arc<dyn ObjectStore>,
    pub prefix: ObjPath,
    /// Upper bound on events per segment; a long gap is shipped as several segments in one call
    /// (bounds memory: a segment is built in RAM before the PUT).
    pub max_segment_events: u64,
    pub compression_level: u32,
    /// The policy digest whose document this shipper has written (or found) under `prefix`.
    policy_shipped: std::sync::Mutex<Option<String>>,
}

impl Shipper {
    pub fn new(store: Arc<FjallStore>, object_store: Arc<dyn ObjectStore>, prefix: impl Into<ObjPath>) -> Self {
        Shipper { store, object_store, prefix: prefix.into(), max_segment_events: 200_000, compression_level: 6, policy_shipped: std::sync::Mutex::new(None) }
    }

    /// Write the store's `meta/policy` as `policy-<hex>.json` once per digest, before any
    /// manifest names it. `None` when the store records no policy.
    async fn ship_policy(&self) -> Result<Option<String>, ShipError> {
        let Some(doc) = self.store.recorded_policy_doc()? else { return Ok(None) };
        let policy: crate::work::policy::Policy = serde_json::from_slice(&doc).map_err(|e| ShipError::Other(format!("meta/policy: {}", crate::work::policy::describe_error(&String::from_utf8_lossy(&doc), &e))))?;
        let digest = policy.digest();
        if self.policy_shipped.lock().unwrap().as_deref() == Some(digest.as_str()) {
            return Ok(Some(digest));
        }
        let loc = self.obj(&policy_object_name(&digest));
        match self.object_store.head(&loc).await {
            Ok(_) => {}
            Err(object_store::Error::NotFound { .. }) => {
                self.object_store.put(&loc, PutPayload::from(Bytes::from(doc))).await?;
            }
            Err(e) => return Err(e.into()),
        }
        *self.policy_shipped.lock().unwrap() = Some(digest.clone());
        Ok(Some(digest))
    }

    fn obj(&self, name: &str) -> ObjPath {
        ObjPath::from(format!("{}/{}", self.prefix, name))
    }

    /// Ship everything after the persisted checkpoint. `Ok(None)` when nothing is new.
    pub async fn ship(&self) -> Result<Option<Shipped>, ShipError> {
        let ckpt = self.store.ship_checkpoint()?;
        self.ship_from(ckpt).await
    }

    /// Ship `events[checkpoint+1 ..= head]` as one or more segments, then persist the checkpoint.
    pub async fn ship_from(&self, checkpoint: u64) -> Result<Option<Shipped>, ShipError> {
        let t0 = Instant::now();
        let snap = self.store.db().snapshot();
        let ks = self.store.keyspaces();
        let head = snap.last_key_value(&ks.events).and_then(|g| g.key().ok()).map(|k| seq_from_key(&k)).unwrap_or(0);
        if head <= checkpoint {
            return Ok(None);
        }
        let policy_digest = self.ship_policy().await?;
        let mut manifests = vec![];
        let mut from = checkpoint + 1;
        while from <= head {
            let to = (from + self.max_segment_events - 1).min(head);
            // Build the framed payload from the snapshot (a consistent cut).
            let mut hasher = Sha256::new();
            let mut enc = GzEncoder::new(Vec::new(), Compression::new(self.compression_level));
            let (mut count, mut bytes, mut last) = (0u64, 0u64, from - 1);
            for g in snap.range(&ks.events, seq_key(from)..=seq_key(to)) {
                let (k, v) = g.into_inner().map_err(StoreError::from)?;
                let seq = seq_from_key(&k);
                if seq != last + 1 {
                    return Err(ShipError::Segment(segment_name(from, to), format!("seq gap at {seq} (expected {})", last + 1)));
                }
                let mut frame = Vec::with_capacity(12 + v.len());
                frame.extend_from_slice(&seq.to_be_bytes());
                frame.extend_from_slice(&(v.len() as u32).to_be_bytes());
                frame.extend_from_slice(&v);
                hasher.update(&frame);
                enc.write_all(&frame)?;
                bytes += frame.len() as u64;
                count += 1;
                last = seq;
            }
            if count == 0 {
                break;
            }
            let compressed = enc.finish()?;
            let manifest = Manifest {
                format: SEGMENT_FORMAT.into(),
                first_seq: from,
                last_seq: last,
                count,
                bytes,
                sha256: hex::encode(hasher.finalize()),
                compression: "gzip".into(),
                compressed_bytes: compressed.len() as u64,
                created_at_ms: now_ms(),
                policy_digest: policy_digest.clone(),
            };
            let name = manifest.name();
            // Segment first, manifest second: a manifest never names a missing segment.
            self.object_store.put(&self.obj(&format!("{name}.evlog.gz")), PutPayload::from(Bytes::from(compressed))).await?;
            self.object_store.put(&self.obj(&format!("{name}.json")), PutPayload::from(Bytes::from(serde_json::to_vec_pretty(&manifest).expect("manifest")))).await?;
            manifests.push(manifest);
            from = last + 1;
        }
        let checkpoint = manifests.last().map(|m| m.last_seq).unwrap_or(checkpoint);
        self.object_store.put(&self.obj("CHECKPOINT"), PutPayload::from(Bytes::from(format!("{checkpoint}\n")))).await?;
        // Local checkpoint last: a crash before this line re-ships an overlapping range.
        self.store.set_ship_checkpoint(checkpoint)?;
        Ok(Some(Shipped { manifests, checkpoint, elapsed: t0.elapsed() }))
    }
}

/// List and verify the manifests under `prefix`, in seq order.
pub async fn list_segments(object_store: &dyn ObjectStore, prefix: &ObjPath) -> Result<Vec<Manifest>, ShipError> {
    let metas: Vec<object_store::ObjectMeta> = object_store.list(Some(prefix)).try_collect().await?;
    let mut out = vec![];
    for m in metas {
        let name = m.location.filename().unwrap_or("");
        if !(name.starts_with("seg-") && name.ends_with(".json")) {
            continue;
        }
        let b = object_store.get(&m.location).await?.bytes().await?;
        let man: Manifest = serde_json::from_slice(&b).map_err(|e| ShipError::Segment(name.to_string(), format!("manifest: {e}")))?;
        if man.format != SEGMENT_FORMAT && man.format != SEGMENT_FORMAT_V1 {
            return Err(ShipError::Segment(name.to_string(), format!("format {}", man.format)));
        }
        out.push(man);
    }
    out.sort_by_key(|m| (m.first_seq, m.last_seq));
    Ok(out)
}

/// Download one segment, verify its digest, and return the frames `(seq, record bytes)`.
pub async fn fetch_segment(object_store: &dyn ObjectStore, prefix: &ObjPath, m: &Manifest) -> Result<Vec<(u64, Vec<u8>)>, ShipError> {
    let name = m.name();
    let loc = ObjPath::from(format!("{prefix}/{name}.evlog.gz"));
    let compressed = object_store.get(&loc).await?.bytes().await?;
    let mut data = Vec::with_capacity(m.bytes as usize);
    GzDecoder::new(&compressed[..]).read_to_end(&mut data)?;
    if hex::encode(Sha256::digest(&data)) != m.sha256 {
        return Err(ShipError::Segment(name, "sha256 mismatch".into()));
    }
    if data.len() as u64 != m.bytes {
        return Err(ShipError::Segment(name, format!("{} bytes, manifest says {}", data.len(), m.bytes)));
    }
    let mut items = Vec::with_capacity(m.count as usize);
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + 12 > data.len() {
            return Err(ShipError::Segment(name, "truncated frame header".into()));
        }
        let seq = u64::from_be_bytes(data[pos..pos + 8].try_into().unwrap());
        let len = u32::from_be_bytes(data[pos + 8..pos + 12].try_into().unwrap()) as usize;
        if pos + 12 + len > data.len() {
            return Err(ShipError::Segment(name, format!("truncated frame at seq {seq}")));
        }
        let rec = data[pos + 12..pos + 12 + len].to_vec();
        // Cheap structural check; ids are recomputed by the restore sink.
        decode_record(&rec).map_err(|e| ShipError::Segment(name.clone(), format!("seq {seq}: {e}")))?;
        items.push((seq, rec));
        pos += 12 + len;
    }
    if items.len() as u64 != m.count {
        return Err(ShipError::Segment(name, format!("{} frames, manifest says {}", items.len(), m.count)));
    }
    Ok(items)
}

/// Restore into an empty store directory from the segments under `prefix`. Every segment is
/// digest-verified, every event id recomputed, every index rebuilt through the live index
/// builder. Returns the store (writer running) and the restored head.
pub async fn restore(object_store: Arc<dyn ObjectStore>, prefix: impl Into<ObjPath>, config: StoreConfig) -> Result<(FjallStore, u64), ShipError> {
    let (store, report) = restore_with_report(object_store, prefix, config).await?;
    Ok((store, report.head))
}

/// What a restore did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    /// The restored store's head.
    pub head: u64,
    /// The last manifest's `last_seq` (a complete restore has `head == last_manifest_seq`).
    pub last_manifest_seq: u64,
    /// The policy digest the manifests name, now recorded in the restored store's `meta/policy`
    /// (`None`: they name none, and the store records no policy).
    pub policy_digest: Option<String>,
    /// The config's policy differed from the recorded one; the restore replayed under the
    /// recorded one (only ever with a pin of its digest, [`restore_pinned`]).
    pub given_policy_differs: bool,
}

/// Fetch and verify the policy document the manifests name. More than one digest is
/// refused: `meta/policy` is written once, at a store's creation, so one log names one document.
pub async fn fetch_policy(object_store: &dyn ObjectStore, prefix: &ObjPath, manifests: &[Manifest]) -> Result<Option<crate::work::policy::Policy>, ShipError> {
    // the digest names an object: check its shape before it goes anywhere near a path
    if let Some(m) = manifests.iter().find(|m| m.policy_digest.as_deref().is_some_and(|d| !is_policy_digest(d))) {
        return Err(ShipError::Segment(m.name(), "policy_digest is not sha256:<64 lowercase hex>".into()));
    }
    let digests: std::collections::BTreeSet<&str> = manifests.iter().filter_map(|m| m.policy_digest.as_deref()).collect();
    let digest = match digests.len() {
        0 => return Ok(None),
        1 => *digests.iter().next().unwrap(),
        n => return Err(ShipError::Other(format!("the manifests under {prefix} name {n} policy digests ({}); one store records one", digests.into_iter().collect::<Vec<_>>().join(", ")))),
    };
    let name = policy_object_name(digest);
    let doc = object_store.get(&ObjPath::from(format!("{prefix}/{name}"))).await?.bytes().await?;
    let policy: crate::work::policy::Policy = serde_json::from_slice(&doc).map_err(|e| ShipError::Segment(name.clone(), format!("policy document: {}", crate::work::policy::describe_error(&String::from_utf8_lossy(&doc), &e))))?;
    if policy.digest() != digest {
        return Err(ShipError::Segment(name, format!("policy document digest {}, the manifests name {digest}", policy.digest())));
    }
    Ok(Some(policy))
}

/// [`restore`], with its report: [`restore_pinned`] with no pin, so a shipped policy other than
/// `config.policy` is refused.
pub async fn restore_with_report(object_store: Arc<dyn ObjectStore>, prefix: impl Into<ObjPath>, config: StoreConfig) -> Result<(FjallStore, RestoreReport), ShipError> {
    restore_pinned(object_store, prefix, config, None).await
}

/// Restore, with its report. When the manifests name a policy digest, the restore replays under
/// that document and records it; otherwise under `config.policy`, recording none.
///
/// The bucket is not a trust root: the policy document and the manifests sit in the same
/// unauthenticated prefix, and the policy carries the initial actor registry. So a shipped digest
/// other than `config.policy`'s is refused ([`ShipError::PolicyNotPinned`]) unless `accept_policy`
/// pins exactly that digest; a pin that is not the shipped digest is refused too
/// ([`ShipError::PolicyPinMismatch`]). Both are checked before any segment is fetched or any
/// directory is opened.
pub async fn restore_pinned(object_store: Arc<dyn ObjectStore>, prefix: impl Into<ObjPath>, config: StoreConfig, accept_policy: Option<&str>) -> Result<(FjallStore, RestoreReport), ShipError> {
    let prefix = prefix.into();
    let manifests = list_segments(object_store.as_ref(), &prefix).await?;
    if manifests.is_empty() {
        return Err(ShipError::Other(format!("no segments under {prefix}")));
    }
    let recorded = fetch_policy(object_store.as_ref(), &prefix, &manifests).await?;
    let shipped = recorded.as_ref().map(|p| p.digest());
    let given = config.policy.digest();
    match (accept_policy, shipped.as_deref()) {
        (Some(pin), s) if s != Some(pin) => return Err(ShipError::PolicyPinMismatch { pin: pin.to_string(), shipped }),
        (None, Some(s)) if s != given => return Err(ShipError::PolicyNotPinned { shipped: s.to_string(), given }),
        _ => {}
    }
    let given_policy_differs = shipped.as_deref().is_some_and(|s| s != given);
    let policy_digest = recorded.as_ref().map(|p| p.digest());
    let last_manifest_seq = manifests.iter().map(|m| m.last_seq).max().unwrap_or(0);
    // Fetch everything up front (bounded by the shipped size); the sink is synchronous.
    let mut segments = Vec::with_capacity(manifests.len());
    let mut expected_next = 1u64;
    for m in &manifests {
        if m.first_seq > expected_next {
            return Err(ShipError::Other(format!("gap before segment {}: have up to {}, segment starts at {}", m.name(), expected_next - 1, m.first_seq)));
        }
        let items = fetch_segment(object_store.as_ref(), &prefix, m).await?;
        expected_next = expected_next.max(m.last_seq + 1);
        segments.push((m.clone(), items));
    }
    let store = FjallStore::restore_with(config, recorded, |sink| {
        let mut head = 0u64;
        for (m, items) in &segments {
            // Idempotent on overlap: skip what a previous segment already covered.
            let fresh: Vec<(u64, Vec<u8>)> = items.iter().filter(|(s, _)| *s > head).cloned().collect();
            for chunk in fresh.chunks(1000) {
                sink(chunk)?;
            }
            head = head.max(m.last_seq);
        }
        Ok(())
    })?;
    let head = store.head();
    Ok((store, RestoreReport { head, last_manifest_seq, policy_digest, given_policy_differs }))
}

/// How to point `object_store` at an S3-compatible service. Needs the `s3` feature (the ticket
/// service builds this from its `ship.target`, `sharedcontext-service` module `ship`):
///
/// ```ignore
/// use object_store::aws::AmazonS3Builder;
/// let s3 = AmazonS3Builder::new()
///     .with_endpoint("https://objects.example.com")
///     .with_bucket_name("sharedcontext-logs")
///     .with_region("auto")
///     .with_access_key_id(std::env::var("SHIP_ACCESS_KEY_ID")?)
///     .with_secret_access_key(std::env::var("SHIP_SECRET_ACCESS_KEY")?)
///     .with_virtual_hosted_style_request(false)
///     .build()?;
/// let shipper = Shipper::new(store, Arc::new(s3), format!("tenants/{tenant}/log"));
/// ```
///
/// Local disk (tests, dev): `object_store::local::LocalFileSystem::new_with_prefix(dir)`.
pub fn r2_notes() -> &'static str {
    "see docs/store/store.md §7"
}

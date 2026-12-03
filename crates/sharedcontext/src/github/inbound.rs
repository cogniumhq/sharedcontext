//! Inbound: GitHub webhook deliveries → signed events + re-read jobs (fetch-after-notify).
//!
//! A delivery is a *hint*: the handler verifies `X-Hub-Signature-256`, maps what the
//! payload says into `change.external_event` / `external.state_changed`, and returns a `ReReadJob`
//! the service runs against the REST API. The re-read's `updated_at` is the watermark that goes
//! into `adapter.synced{direction: in, external_version}`; out-of-order deliveries are harmless
//! because the re-read always reflects the entity's current state.
//!
//! The handler does no I/O and never writes state: an issue closed on GitHub produces a signal,
//! `external.state_changed`, and nothing else.

use crate::github::client::{Fetched, GhError, GitHubClient};
use crate::github::events::{EventAuthor, PrSignal, SignError};
use crate::github::view::NodeView;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::Arc;
use crate::work::Event;

pub const SIGNATURE_HEADER: &str = "X-Hub-Signature-256";
pub const EVENT_HEADER: &str = "X-GitHub-Event";
pub const DELIVERY_HEADER: &str = "X-GitHub-Delivery";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InboundError {
    #[error("missing {0} header")]
    MissingHeader(&'static str),
    #[error("bad signature")]
    BadSignature,
    #[error("payload is not JSON: {0}")]
    BadJson(String),
    #[error(transparent)]
    Sign(#[from] SignError),
}

/// Verify `X-Hub-Signature-256: sha256=<hex hmac>` over the raw body, in constant time.
pub fn verify_signature(secret: &[u8], body: &[u8], header: &str) -> Result<(), InboundError> {
    let hex_sig = header.strip_prefix("sha256=").ok_or(InboundError::BadSignature)?;
    let given = hex::decode(hex_sig.trim()).map_err(|_| InboundError::BadSignature)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| InboundError::BadSignature)?;
    mac.update(body);
    mac.verify_slice(&given).map_err(|_| InboundError::BadSignature)
}

/// Compute the header value GitHub would send (for tests and for signing redeliveries to a peer).
pub fn sign_body(secret: &[u8], body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// One HTTP delivery as received: the three headers plus the raw body.
#[derive(Clone, Debug)]
pub struct Delivery<'a> {
    pub event: &'a str,
    pub delivery_id: &'a str,
    pub signature: Option<&'a str>,
    pub body: &'a [u8],
}

/// Who, in the fold, corresponds to an external entity.
pub trait NodeResolver: Send + Sync {
    fn node_for_pr(&self, owner: &str, repo: &str, number: u64) -> Option<String>;
    fn node_for_issue(&self, owner: &str, repo: &str, number: u64) -> Option<String>;
}

/// A resolver over node views: change nodes by `pr`, every node by `refs.github.external_id`.
#[derive(Debug, Default, Clone)]
pub struct SnapshotResolver {
    prs: BTreeMap<(String, String, u64), String>,
    issues: BTreeMap<(String, String, u64), String>,
}

impl SnapshotResolver {
    pub fn from_views<'a>(views: impl IntoIterator<Item = &'a NodeView>) -> Self {
        let mut r = SnapshotResolver::default();
        let mut pr_terminal: BTreeMap<(String, String, u64), bool> = BTreeMap::new();
        for v in views {
            if v.kind == "change" {
                if let Some(pr) = &v.pr {
                    // several change nodes may name one PR (the fixture has three on #41): the live
                    // one wins; among closed ones the latest by id.
                    let key = (pr.owner.clone(), pr.repo.clone(), pr.number);
                    let existing_terminal = pr_terminal.get(&key).copied().unwrap_or(true);
                    if existing_terminal {
                        pr_terminal.insert(key.clone(), v.is_terminal());
                        r.prs.insert(key, v.id.clone());
                    }
                }
            }
            if let Some(g) = v.github_ref() {
                if let Some((o, rp, n)) = crate::github::client::parse_external_id(&g.external_id) {
                    r.issues.insert((o, rp, n), v.id.clone());
                }
            }
        }
        r
    }
    pub fn add_pr(&mut self, owner: &str, repo: &str, number: u64, node_id: &str) {
        self.prs.insert((owner.into(), repo.into(), number), node_id.into());
    }
    pub fn add_issue(&mut self, owner: &str, repo: &str, number: u64, node_id: &str) {
        self.issues.insert((owner.into(), repo.into(), number), node_id.into());
    }
}

impl NodeResolver for SnapshotResolver {
    fn node_for_pr(&self, owner: &str, repo: &str, number: u64) -> Option<String> {
        self.prs.get(&(owner.into(), repo.into(), number)).cloned()
    }
    fn node_for_issue(&self, owner: &str, repo: &str, number: u64) -> Option<String> {
        self.issues.get(&(owner.into(), repo.into(), number)).cloned()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReReadTarget {
    PullRequest,
    Issue,
}

/// "Go read the entity again." The service runs it (`reread`) after the delivery was acked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReReadJob {
    pub node_id: String,
    pub owner: String,
    pub repo: String,
    pub number: u64,
    pub target: ReReadTarget,
    pub delivery_id: String,
}

#[derive(Clone, Debug, Default)]
pub struct InboundOutcome {
    /// Signed, unappended.
    pub events: Vec<Event>,
    pub rereads: Vec<ReReadJob>,
    /// Why nothing was produced, when nothing was (unknown action, unmapped entity, …).
    pub ignored: Option<String>,
}

pub struct WebhookHandler {
    secret: Vec<u8>,
    pub author: EventAuthor,
    resolver: Arc<dyn NodeResolver>,
}

impl WebhookHandler {
    pub fn new(secret: impl Into<Vec<u8>>, author: EventAuthor, resolver: Arc<dyn NodeResolver>) -> Self {
        WebhookHandler { secret: secret.into(), author, resolver }
    }

    /// Verify and map one delivery. Pure apart from signing; return 2XX to GitHub as soon as this
    /// returns and run the re-reads afterwards.
    pub fn handle(&self, d: &Delivery<'_>) -> Result<InboundOutcome, InboundError> {
        let sig = d.signature.ok_or(InboundError::MissingHeader(SIGNATURE_HEADER))?;
        verify_signature(&self.secret, d.body, sig)?;
        let payload: Value = serde_json::from_slice(d.body).map_err(|e| InboundError::BadJson(e.to_string()))?;
        // an instance scoped to one repository maps only that repository's
        // deliveries; `Instances::handle` routes them, this guards a direct call
        if let (Some(mine), Some((o, r))) = (&self.author.repo, Self::repo_of(&payload)) {
            let theirs = crate::github::repos::repo_key(&mine.host, &o, &r);
            if theirs != mine.key() {
                return Ok(InboundOutcome { ignored: Some(format!("delivery for repository {theirs}; this instance holds {}", mine.key())), ..Default::default() });
            }
        }
        match d.event {
            "pull_request" => self.pull_request(d.delivery_id, &payload),
            "pull_request_review" => self.pull_request_review(d.delivery_id, &payload),
            "issues" => self.issues(d.delivery_id, &payload),
            "ping" => Ok(InboundOutcome { ignored: Some("ping".into()), ..Default::default() }),
            other => Ok(InboundOutcome { ignored: Some(format!("event {other} not handled")), ..Default::default() }),
        }
    }

    fn repo_of(payload: &Value) -> Option<(String, String)> {
        let full = payload.pointer("/repository/full_name")?.as_str()?;
        let (o, r) = full.split_once('/')?;
        Some((o.to_string(), r.to_string()))
    }

    fn pull_request(&self, delivery: &str, p: &Value) -> Result<InboundOutcome, InboundError> {
        let action = p.get("action").and_then(|a| a.as_str()).unwrap_or("");
        let pr = p.get("pull_request").cloned().unwrap_or(Value::Null);
        let number = pr.get("number").and_then(|n| n.as_u64()).unwrap_or(0);
        let (owner, repo) = match Self::repo_of(p) {
            Some(x) => x,
            None => return Ok(InboundOutcome { ignored: Some("no repository in payload".into()), ..Default::default() }),
        };
        let head_sha = pr.pointer("/head/sha").and_then(|s| s.as_str()).map(|s| s.to_string());
        let merged = pr.get("merged").and_then(|m| m.as_bool()).unwrap_or(false);
        let (event, at) = match action {
            "opened" | "reopened" | "ready_for_review" => ("opened", ts(&pr, "updated_at")),
            "synchronize" => ("synchronized", ts(&pr, "updated_at")),
            "review_requested" => ("review_requested", ts(&pr, "updated_at")),
            "closed" if merged => ("merged", ts(&pr, "merged_at").or(ts(&pr, "closed_at"))),
            "closed" => ("closed", ts(&pr, "closed_at")),
            other => return Ok(InboundOutcome { ignored: Some(format!("pull_request.{other} carries nothing for the log")), ..Default::default() }),
        };
        let node_id = match self.resolver.node_for_pr(&owner, &repo, number) {
            Some(n) => n,
            None => return Ok(InboundOutcome { ignored: Some(format!("no change node for {owner}/{repo}#{number}")), ..Default::default() }),
        };
        let signal = PrSignal {
            owner: owner.clone(),
            repo: repo.clone(),
            number,
            event: event.into(),
            head_sha,
            merge_sha: if event == "merged" { pr.get("merge_commit_sha").and_then(|s| s.as_str()).map(|s| s.to_string()) } else { None },
            at,
            ref_: delivery.to_string(),
            external_status: pr.get("state").and_then(|s| s.as_str()).map(String::from),
            source: Some(crate::github::events::provenance("webhook", Some(delivery), pr.get("html_url").and_then(|s| s.as_str()), p.pointer("/sender/login").and_then(|s| s.as_str()))),
        };
        let ev = self.author.change_event(&node_id, &signal)?;
        Ok(InboundOutcome {
            events: vec![ev],
            rereads: vec![ReReadJob { node_id, owner, repo, number, target: ReReadTarget::PullRequest, delivery_id: delivery.into() }],
            ignored: None,
        })
    }

    fn pull_request_review(&self, delivery: &str, p: &Value) -> Result<InboundOutcome, InboundError> {
        let action = p.get("action").and_then(|a| a.as_str()).unwrap_or("");
        let state = p.pointer("/review/state").and_then(|s| s.as_str()).unwrap_or("").to_ascii_lowercase();
        if action != "submitted" || state != "approved" {
            return Ok(InboundOutcome { ignored: Some(format!("pull_request_review.{action}/{state} is not an approval")), ..Default::default() });
        }
        let pr = p.get("pull_request").cloned().unwrap_or(Value::Null);
        let number = pr.get("number").and_then(|n| n.as_u64()).unwrap_or(0);
        let (owner, repo) = match Self::repo_of(p) {
            Some(x) => x,
            None => return Ok(InboundOutcome { ignored: Some("no repository in payload".into()), ..Default::default() }),
        };
        let node_id = match self.resolver.node_for_pr(&owner, &repo, number) {
            Some(n) => n,
            None => return Ok(InboundOutcome { ignored: Some(format!("no change node for {owner}/{repo}#{number}")), ..Default::default() }),
        };
        let signal = PrSignal {
            owner: owner.clone(),
            repo: repo.clone(),
            number,
            event: "approved".into(),
            head_sha: pr.pointer("/head/sha").and_then(|s| s.as_str()).map(|s| s.to_string()).or_else(|| p.pointer("/review/commit_id").and_then(|s| s.as_str()).map(|s| s.to_string())),
            merge_sha: None,
            at: p.pointer("/review/submitted_at").and_then(|s| s.as_str()).and_then(parse_rfc3339),
            ref_: delivery.to_string(),
            external_status: pr.get("state").and_then(|s| s.as_str()).map(String::from),
            source: Some(crate::github::events::provenance("webhook", Some(delivery), pr.get("html_url").and_then(|s| s.as_str()), p.pointer("/sender/login").and_then(|s| s.as_str()))),
        };
        let ev = self.author.change_event(&node_id, &signal)?;
        Ok(InboundOutcome {
            events: vec![ev],
            rereads: vec![ReReadJob { node_id, owner, repo, number, target: ReReadTarget::PullRequest, delivery_id: delivery.into() }],
            ignored: None,
        })
    }

    fn issues(&self, delivery: &str, p: &Value) -> Result<InboundOutcome, InboundError> {
        let action = p.get("action").and_then(|a| a.as_str()).unwrap_or("");
        let issue = p.get("issue").cloned().unwrap_or(Value::Null);
        let number = issue.get("number").and_then(|n| n.as_u64()).unwrap_or(0);
        let (owner, repo) = match Self::repo_of(p) {
            Some(x) => x,
            None => return Ok(InboundOutcome { ignored: Some("no repository in payload".into()), ..Default::default() }),
        };
        let (from, to) = match action {
            "closed" => ("open", "closed"),
            "reopened" => ("closed", "open"),
            other => return Ok(InboundOutcome { ignored: Some(format!("issues.{other} is not a state signal")), ..Default::default() }),
        };
        // marker in the body beats the ref index: it survives a lost `ref.set`
        let node_id = issue
            .get("body")
            .and_then(|b| b.as_str())
            .and_then(crate::github::render::parse_marker)
            .map(|s| s.to_string())
            .or_else(|| self.resolver.node_for_issue(&owner, &repo, number));
        let node_id = match node_id {
            Some(n) => n,
            None => return Ok(InboundOutcome { ignored: Some(format!("{owner}/{repo}#{number} is not a projected node")), ..Default::default() }),
        };
        let actor = p.pointer("/sender/login").and_then(|s| s.as_str()).unwrap_or("unknown");
        let reason = issue.get("state_reason").and_then(|s| s.as_str());
        let src = crate::github::events::provenance("webhook", Some(delivery), issue.get("html_url").and_then(|s| s.as_str()), p.pointer("/sender/login").and_then(|s| s.as_str()));
        let ev = self.author.external_state_changed(&node_id, from, to, actor, reason, delivery, issue.get("state").and_then(|s| s.as_str()), Some(&src))?;
        Ok(InboundOutcome {
            events: vec![ev],
            rereads: vec![ReReadJob { node_id, owner, repo, number, target: ReReadTarget::Issue, delivery_id: delivery.into() }],
            ignored: None,
        })
    }
}

fn ts(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(|s| s.as_str()).and_then(parse_rfc3339)
}

/// `YYYY-MM-DDTHH:MM:SSZ` (GitHub's format) → unix seconds. Offsets other than `Z` are honoured
/// when present as `±HH:MM`; fractional seconds are dropped.
pub fn parse_rfc3339(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.len() < 19 {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let mo: i64 = s[5..7].parse().ok()?;
    let d: i64 = s[8..10].parse().ok()?;
    let h: i64 = s[11..13].parse().ok()?;
    let mi: i64 = s[14..16].parse().ok()?;
    let se: i64 = s[17..19].parse().ok()?;
    let rest = &s[19..];
    let rest = match rest.find(['Z', '+', '-']) {
        Some(i) => &rest[i..],
        None => "Z",
    };
    let offset: i64 = if rest == "Z" || rest.is_empty() {
        0
    } else {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let oh: i64 = rest.get(1..3)?.parse().ok()?;
        let om: i64 = rest.get(4..6)?.parse().ok()?;
        sign * (oh * 3600 + om * 60)
    };
    // days from civil (Howard Hinnant)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + h * 3600 + mi * 60 + se - offset;
    u64::try_from(secs).ok()
}

/// Result of a re-read.
#[derive(Clone, Debug, Default)]
pub struct ReReadOutcome {
    pub node_id: String,
    pub external_version: Option<String>,
    /// True when the entity's version equals `known_version`: nothing emitted.
    pub unchanged: bool,
    pub events: Vec<Event>,
}

/// What the service already knows from the fold, so a re-read can be a no-op.
#[derive(Clone, Debug, Default)]
pub struct Known {
    /// `refs.github.synced.external_version`
    pub external_version: Option<String>,
    /// change nodes: `head_sha` in the fold
    pub head_sha: Option<String>,
    /// change nodes: `pr_status` in the fold
    pub pr_status: Option<String>,
}

/// Fetch-after-notify. Re-reads the entity and returns `adapter.synced{in}` with its `updated_at`
/// as the watermark. For a PR whose fetched state is ahead of the fold (merged/closed, or a newer
/// head) a corrective `change.external_event` is added, so late or lost deliveries cannot leave
/// the change behind.
pub async fn reread(client: &GitHubClient, author: &EventAuthor, job: &ReReadJob, known: &Known) -> Result<ReReadOutcome, RereadError> {
    let ext = format!("{}/{}#{}", job.owner, job.repo, job.number);
    let mut out = ReReadOutcome { node_id: job.node_id.clone(), ..Default::default() };
    match job.target {
        ReReadTarget::PullRequest => {
            let pr = match client.get_pull(job.number, None).await? {
                Fetched::Modified(p) => p,
                Fetched::NotModified => return Ok(ReReadOutcome { unchanged: true, ..out }),
            };
            let version = pr.updated_at.clone();
            out.external_version = Some(version.clone());
            if known.external_version.as_deref() == Some(version.as_str()) {
                out.unchanged = true;
                return Ok(out);
            }
            let reread_ref = format!("reread:{}:{}", job.delivery_id, version);
            // fetch-after-notify: the re-read is the webhook's (its provenance names the delivery)
            let src = crate::github::events::provenance("webhook", Some(&job.delivery_id), None, None);
            let head = if pr.head.sha.is_empty() { None } else { Some(pr.head.sha.clone()) };
            let corrective = if pr.merged || pr.merged_at.is_some() {
                if known.pr_status.as_deref() != Some("merged") {
                    Some(("merged", pr.merge_commit_sha.clone(), pr.merged_at.as_deref().and_then(parse_rfc3339)))
                } else {
                    None
                }
            } else if pr.state == "closed" {
                if known.pr_status.as_deref() != Some("closed") {
                    Some(("closed", None, pr.closed_at.as_deref().and_then(parse_rfc3339)))
                } else {
                    None
                }
            } else if head.is_some() && head != known.head_sha {
                Some(("synchronized", None, parse_rfc3339(&pr.updated_at)))
            } else {
                None
            };
            if let Some((event, merge_sha, at)) = corrective {
                let signal = PrSignal {
                    owner: job.owner.clone(),
                    repo: job.repo.clone(),
                    number: job.number,
                    event: event.into(),
                    head_sha: head,
                    merge_sha,
                    at,
                    ref_: reread_ref,
                    external_status: (!pr.state.is_empty()).then(|| pr.state.clone()),
                    source: Some(src.clone()),
                };
                out.events.push(author.change_event(&job.node_id, &signal)?);
            }
            out.events.push(author.adapter_synced(&job.node_id, &ext, "in", &["pr"], &version, None)?);
        }
        ReReadTarget::Issue => {
            let issue = match client.get_issue(job.number, None).await? {
                Fetched::Modified(i) => i,
                Fetched::NotModified => return Ok(ReReadOutcome { unchanged: true, ..out }),
            };
            let version = issue.updated_at.clone();
            out.external_version = Some(version.clone());
            if known.external_version.as_deref() == Some(version.as_str()) {
                out.unchanged = true;
                return Ok(out);
            }
            out.events.push(author.adapter_synced(&job.node_id, &ext, "in", &["state", "labels"], &version, None)?);
        }
    }
    Ok(out)
}

#[derive(Debug, thiserror::Error)]
pub enum RereadError {
    #[error(transparent)]
    GitHub(#[from] GhError),
    #[error(transparent)]
    Sign(#[from] SignError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_roundtrip() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2025-10-24T10:00:00Z"), Some(1_761_300_000));
        assert_eq!(parse_rfc3339("2025-10-24T12:00:00+02:00"), Some(1_761_300_000));
        assert_eq!(parse_rfc3339("2025-10-24T10:00:00.123Z"), Some(1_761_300_000));
        for t in [0u64, 951_782_400, 1_761_300_000, 4_102_444_800] {
            assert_eq!(parse_rfc3339(&crate::github::render::iso8601(t)), Some(t));
        }
    }

    #[test]
    fn hmac_verifies_and_rejects() {
        let body = br#"{"zen":"Keep it logically awesome."}"#;
        let sig = sign_body(b"s3cret", body);
        assert!(sig.starts_with("sha256="));
        assert_eq!(verify_signature(b"s3cret", body, &sig), Ok(()));
        assert_eq!(verify_signature(b"other", body, &sig), Err(InboundError::BadSignature));
        assert_eq!(verify_signature(b"s3cret", b"tampered", &sig), Err(InboundError::BadSignature));
        assert_eq!(verify_signature(b"s3cret", body, "sha1=abc"), Err(InboundError::BadSignature));
    }
}

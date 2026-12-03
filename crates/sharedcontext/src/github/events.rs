//! The events the adapter *constructs*. It never appends: every function returns signed
//! `crate::work::Event`s for the service to validate and append.
//!
//! Signing is a caller-provided closure over the NIP-01 id: the adapter holds no key. `client_id`s
//! are deterministic per (node, event kind, external_version) so a retried write reproduces the
//! same client id: an exact resend has the same event id and the log answers `Duplicate`; one
//! signed again later has a later `created_at`, so a new id, and the log refuses it `duplicate`.
//! The service counts both as duplicates.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use crate::work::types::Provenance;
use crate::work::{Event, EventBuilder};

pub const SYSTEM: &str = "github";
pub const CHANGE_EXTERNAL_EVENT: &str = "change.external_event";
pub const CHANGE_PR_EVENT: &str = "change.pr_event";
pub const EXTERNAL_STATE_CHANGED: &str = "external.state_changed";

/// Signs an event: receives the fully built event (id computed, `sig` still a placeholder) and
/// returns the BIP-340 signature hex over `id`.
pub type Signer = Arc<dyn Fn(&Event) -> Result<String, SignError> + Send + Sync>;

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("signing failed: {0}")]
pub struct SignError(pub String);

/// Everything the adapter needs to author an event.
#[derive(Clone)]
pub struct EventAuthor {
    /// The adapter's x-only pubkey (registered with role `adapter`).
    pub pubkey: String,
    pub project_id: String,
    pub signer: Signer,
    /// Wall clock for `created_at` (informational only). Injected so tests are deterministic.
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// The repository this instance's key is scoped to (one instance and key per repository).
    /// When set, `ref.set` and `change.external_event` carry it as `repo` (`sharedcontext/1.1`)
    /// and it joins their client ids. `None` writes today's single-repo shape,
    /// which a log before the multi-repo fold requires (it refuses `repo`, `unknown_field`).
    pub repo: Option<crate::work::types::Repo>,
}

impl std::fmt::Debug for EventAuthor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventAuthor").field("pubkey", &self.pubkey).field("project_id", &self.project_id).finish()
    }
}

/// A signer for tests and dry runs: `sig = "unsigned:" + id`. Never valid under a real verifier.
pub fn placeholder_signer() -> Signer {
    Arc::new(|e: &Event| Ok(format!("unsigned:{}", e.id)))
}

/// Which change-event type the linked core understands. The contract renames `change.pr_event` to
/// `change.external_event{system,…}`; the adapter emits whichever the core at hand lists in
/// `KNOWN_TYPES`, preferring the new name.
pub fn change_event_type() -> &'static str {
    if crate::work::types::KNOWN_TYPES.contains(&CHANGE_EXTERNAL_EVENT) {
        CHANGE_EXTERNAL_EVENT
    } else {
        CHANGE_PR_EVENT
    }
}

/// True when the linked core lists `external.state_changed`. The adapter emits it
/// regardless — the fold skips unknown types under the same major and the service decides.
pub fn core_knows_external_state_changed() -> bool {
    crate::work::types::KNOWN_TYPES.contains(&EXTERNAL_STATE_CHANGED)
}

/// Deterministic client id: `gh-` + 40 hex of sha256(parts). ≤ 64 bytes.
pub fn client_id(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0u8]);
    }
    format!("gh-{}", &hex::encode(h.finalize())[..40])
}

/// The contract's `source` object for a GitHub report: `{system: github, via, id?, url?, actor?}`.
/// `id` is the delivery id (`X-GitHub-Delivery`) or the adapter's read reference, `url` the item's
/// `html_url`, `actor` the `sender.login`. GitHub deliveries carry no timestamp of their own, so
/// `delivered_at` stays out (the event stays deterministic per delivery).
pub fn provenance(via: &str, id: Option<&str>, url: Option<&str>, actor: Option<&str>) -> Provenance {
    let some = |x: Option<&str>| x.filter(|s| !s.is_empty()).map(String::from);
    Provenance { system: SYSTEM.into(), via: Some(via.into()), id: some(id), url: some(url), actor: some(actor), delivered_at: None }
}

fn put_provenance(content: &mut Value, external_status: Option<&str>, source: Option<&Provenance>) {
    let o = content.as_object_mut().expect("an object payload");
    if let Some(st) = external_status.filter(|s| !s.is_empty()) {
        o.insert("external_status".into(), json!(st));
    }
    if let Some(src) = source {
        o.insert("source".into(), serde_json::to_value(src).expect("provenance serializes"));
    }
}

/// What a webhook delivery or a re-read reported about a PR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrSignal {
    pub owner: String,
    pub repo: String,
    pub number: u64,
    /// `opened`·`synchronized`·`review_requested`·`approved`·`merged`·`closed`
    pub event: String,
    pub head_sha: Option<String>,
    pub merge_sha: Option<String>,
    /// Unix seconds, from the payload's timestamp.
    pub at: Option<u64>,
    /// Delivery id (`X-GitHub-Delivery`) or `reread:<version>`; goes in the payload as `ref`.
    pub ref_: String,
    /// The PR's raw `state` (`open` · `closed`), the contract's `external_status`.
    pub external_status: Option<String>,
    /// Where the report came from (the contract's `source`).
    pub source: Option<Provenance>,
}

impl EventAuthor {
    /// The client id of an event this author writes: the repo key joins the parts when the author
    /// is scoped to a repository, so an event stamped with `repo` never reuses the client id of
    /// the same event written before the stamp (that would be refused `duplicate`).
    fn client_id(&self, parts: &[&str]) -> String {
        match &self.repo {
            None => client_id(parts),
            Some(r) => {
                let key = r.key();
                let mut p: Vec<&str> = parts.to_vec();
                p.push(&key);
                client_id(&p)
            }
        }
    }

    fn put_repo(&self, content: &mut Value) {
        if let Some(r) = &self.repo {
            content.as_object_mut().expect("an object payload").insert("repo".into(), json!({"host": r.host, "owner": r.owner, "name": r.name}));
        }
    }

    fn build(&self, x: &str, node: Option<&str>, cid: &str, content: Value) -> Result<Event, SignError> {
        let mut b = EventBuilder::new(&self.pubkey, (self.clock)(), x, &self.project_id, cid);
        if let Some(n) = node {
            b = b.node(n);
        }
        let mut ev = b.content(content).build();
        ev.sig = (self.signer)(&ev)?;
        Ok(ev)
    }

    /// `ref.set{system: github, external_id, url, fields_owned}` — after the first create, or when
    /// a marker search finds an issue the log does not know about yet (heal).
    pub fn ref_set(&self, node_id: &str, external_id: &str, url: &str, fields_owned: &[&str]) -> Result<Event, SignError> {
        let cid = self.client_id(&["ref.set", node_id, external_id]);
        let mut content = json!({"system": SYSTEM, "external_id": external_id, "url": url, "fields_owned": fields_owned});
        self.put_repo(&mut content);
        self.build("ref.set", Some(node_id), &cid, content)
    }

    /// `adapter.synced{system, external_id, direction, fields[], external_version, source?}` — the
    /// watermark; a re-read (`in`) names where it came from.
    pub fn adapter_synced(
        &self,
        node_id: &str,
        external_id: &str,
        direction: &str,
        fields: &[&str],
        external_version: &str,
        source: Option<&Provenance>,
    ) -> Result<Event, SignError> {
        let cid = client_id(&["adapter.synced", node_id, external_id, direction, external_version]);
        let mut content = json!({"system": SYSTEM, "external_id": external_id, "direction": direction, "fields": fields, "external_version": external_version});
        put_provenance(&mut content, None, source);
        self.build("adapter.synced", Some(node_id), &cid, content)
    }

    /// `change.external_event{system: github, pr, event, head_sha, merge_sha, at, ref,
    /// external_status?, source?}` (or
    /// `change.pr_event` with the same payload when the core predates the rename; the extra
    /// `system`/`ref` fields are ignored by that reader).
    pub fn change_event(&self, node_id: &str, s: &PrSignal) -> Result<Event, SignError> {
        let x = change_event_type();
        let cid = self.client_id(&[x, node_id, &s.event, s.head_sha.as_deref().unwrap_or(""), &s.ref_]);
        let mut content = json!({
            "system": SYSTEM,
            "pr": {"host": "github.com", "owner": s.owner, "repo": s.repo, "number": s.number},
            "event": s.event,
            "ref": s.ref_,
        });
        let o = content.as_object_mut().unwrap();
        if let Some(h) = &s.head_sha {
            o.insert("head_sha".into(), json!(h));
        }
        if let Some(m) = &s.merge_sha {
            o.insert("merge_sha".into(), json!(m));
        }
        if let Some(at) = s.at {
            o.insert("at".into(), json!(at));
        }
        put_provenance(&mut content, s.external_status.as_deref(), s.source.as_ref());
        self.put_repo(&mut content);
        self.build(x, Some(node_id), &cid, content)
    }

    /// `external.state_changed{system, from, to, actor, reason, ref, external_status?, source?}` —
    /// an external close/reopen is a signal; the state fold ignores it. Never writes state.
    /// `external_status` is the issue's raw `state`, `source` the provenance.
    #[allow(clippy::too_many_arguments)]
    pub fn external_state_changed(
        &self,
        node_id: &str,
        from: &str,
        to: &str,
        actor: &str,
        reason: Option<&str>,
        ref_: &str,
        external_status: Option<&str>,
        source: Option<&Provenance>,
    ) -> Result<Event, SignError> {
        let cid = client_id(&[EXTERNAL_STATE_CHANGED, node_id, from, to, ref_]);
        let mut content = json!({"system": SYSTEM, "from": from, "to": to, "actor": actor, "ref": ref_});
        if let Some(r) = reason {
            content.as_object_mut().unwrap().insert("reason".into(), json!(r));
        }
        put_provenance(&mut content, external_status, source);
        self.build(EXTERNAL_STATE_CHANGED, Some(node_id), &cid, content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn author() -> EventAuthor {
        EventAuthor {
            pubkey: "ad".repeat(32),
            project_id: "pj_test".into(),
            signer: placeholder_signer(),
            clock: Arc::new(|| 1_761_300_000),
            repo: None,
        }
    }

    /// An instance scoped to a repository stamps `repo` on `ref.set` and
    /// `change.external_event` and keys their client ids by it; an unscoped one writes today's shape.
    #[test]
    fn a_repo_scoped_author_stamps_repo_and_keys_its_client_ids() {
        let plain = author();
        let mut scoped = author();
        scoped.repo = Some(crate::work::types::Repo { host: "github.com".into(), owner: "Example".into(), name: "web".into() });
        let r0 = plain.ref_set("tk_1", "o/r#1", "u", &["labels"]).unwrap();
        let r1 = scoped.ref_set("tk_1", "o/r#1", "u", &["labels"]).unwrap();
        assert!(r0.content_value().unwrap().get("repo").is_none(), "single-repo shape unchanged");
        assert_eq!(r1.content_value().unwrap()["repo"], json!({"host": "github.com", "owner": "Example", "name": "web"}));
        assert_ne!(r0.client_id(), r1.client_id());
        let s = PrSignal { owner: "Example".into(), repo: "web".into(), number: 1, event: "merged".into(), head_sha: None, merge_sha: None, at: None, ref_: "d".into(), external_status: None, source: None };
        assert!(plain.change_event("tk_c", &s).unwrap().content_value().unwrap().get("repo").is_none());
        assert_eq!(scoped.change_event("tk_c", &s).unwrap().content_value().unwrap()["repo"]["name"], "web");
        // adapter.synced has no `repo` in the contract
        assert!(scoped.adapter_synced("tk_1", "o/r#1", "out", &["title"], "v1", None).unwrap().content_value().unwrap().get("repo").is_none());
    }

    #[test]
    fn ref_set_is_deterministic_and_signed() {
        let a = author();
        let e1 = a.ref_set("tk_1", "o/r#1", "https://github.com/o/r/issues/1", &["labels"]).unwrap();
        let e2 = a.ref_set("tk_1", "o/r#1", "https://github.com/o/r/issues/1", &["labels"]).unwrap();
        assert_eq!(e1.id, e2.id);
        assert!(e1.id_matches());
        assert_eq!(e1.sig, format!("unsigned:{}", e1.id));
        assert_eq!(e1.event_type(), Some("ref.set"));
        assert_eq!(e1.node_id(), Some("tk_1"));
        assert!(e1.client_id().unwrap().len() <= 64);
    }

    #[test]
    fn synced_watermark_changes_client_id() {
        let a = author();
        let e1 = a.adapter_synced("tk_1", "o/r#1", "out", &["title"], "v1", None).unwrap();
        let e2 = a.adapter_synced("tk_1", "o/r#1", "out", &["title"], "v2", None).unwrap();
        assert_ne!(e1.client_id(), e2.client_id());
    }

    #[test]
    fn change_event_type_matches_core() {
        let a = author();
        let s = PrSignal {
            owner: "o".into(),
            repo: "r".into(),
            number: 7,
            event: "merged".into(),
            head_sha: Some("h".into()),
            merge_sha: Some("m".into()),
            at: Some(1),
            ref_: "d-1".into(),
            external_status: Some("closed".into()),
            source: Some(provenance("webhook", Some("d-1"), Some("https://github.com/o/r/pull/7"), Some("octo"))),
        };
        let e = a.change_event("tk_c", &s).unwrap();
        assert_eq!(e.event_type(), Some(change_event_type()));
        crate::work::types::Payload::parse(&e).expect("core parses the payload");
        let c = e.content_value().unwrap();
        assert_eq!(c["event"], "merged");
        assert_eq!(c["merge_sha"], "m");
        assert_eq!(c["system"], "github");
        // the raw PR state and the provenance, defined fields only
        assert_eq!(c["external_status"], "closed");
        assert_eq!(c["source"], json!({"system": "github", "via": "webhook", "id": "d-1", "url": "https://github.com/o/r/pull/7", "actor": "octo"}));
        assert!(crate::work::types::unknown_content_fields(e.event_type().unwrap(), &e.content).is_empty());
        assert!(crate::work::types::unknown_provenance_fields(&e.content).is_empty());
        let es = a.external_state_changed("tk_i", "open", "closed", "octo", Some("completed"), "d-2", Some("closed"), Some(&provenance("webhook", Some("d-2"), None, Some("octo")))).unwrap();
        let c = es.content_value().unwrap();
        assert_eq!((c["external_status"].as_str(), c["source"]["id"].as_str()), (Some("closed"), Some("d-2")));
        let out = a.adapter_synced("tk_i", "o/r#1", "out", &["title"], "v1", None).unwrap().content_value().unwrap();
        assert!(out.get("source").is_none());
    }
}

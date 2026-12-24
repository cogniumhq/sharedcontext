//! The validating log: validation order, idempotency, registry versions, rate limits, reject
//! journal, close evaluation (issue and change close are service reactions), the lease sweeper,
//! gates and external-system reactions.
//!
//! `Log` holds no events and no node state. It validates and folds against a [`StateSource`]
//! (`state.rs`): [`MemState`] keeps everything in memory (tests, fixtures, the MCP demo server —
//! `Log` without a type argument is `Log<MemState>` and derefs to it, so `log.state` and
//! `log.events` read as they always did); a store implements the trait over its keyspaces and is then the
//! only full copy of the log. An append folds into a [`Batch`] (the accepted event, the system
//! reactions it caused, the final state of every node they changed); `append` applies the batch to
//! the source at once, a store stages several appends into one batch (`stage`), persists it and
//! applies it after its commit returned.
//!
//! The log has no clock. `append` and `sweep` take `received_at`/`now` from the caller (the
//! service), so a replay of a fixture reproduces the same state byte for byte. The log holds one
//! key at most: the service's own `system` key, which signs the reactions and the sweeper's events.
//! Rate buckets are the only per-key state the log keeps itself (small; they reset on restart).

use crate::work::envelope::{Event, EventBuilder, RejectedEvent, StoredEvent, TICKET_KIND};
use crate::work::fold::{apply, params_at, NodeState, PolicyParams};
use crate::work::evaluator;
use crate::work::execution;
use crate::work::goals;
use crate::work::join_keys;
use crate::work::multirepo;
use crate::work::node_fields;
use crate::work::org::{self, OrgState};
use crate::work::policy::Policy;
use crate::work::state::{pick_registry, Batch, BatchFold, MemState, StateSource, StateStore, View};
use crate::work::types::*;
use crate::work::verify::{IdOnly, RejectReason, StaticVerifier, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use crate::signed::{Actor, Registry, Signer, TokenBucket};
use std::collections::{BTreeSet, HashMap};
use std::ops::{Deref, DerefMut};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Appended {
    /// Appended at `seq`; `reactions` are the system events the service appended because of it;
    /// `touched` the node ids the fold changed for this event (parent on create, link/merge/split
    /// targets, …; reactions carry their own).
    New {
        seq: u64,
        id: String,
        #[serde(default)]
        reactions: Vec<StoredEvent>,
        #[serde(default)]
        touched: Vec<String>,
    },
    /// Same (pubkey, client_id) seen before: nothing appended, the original id is returned.
    Duplicate { seq: u64, id: String },
}

impl Appended {
    pub fn id(&self) -> &str {
        match self {
            Appended::New { id, .. } | Appended::Duplicate { id, .. } => id,
        }
    }
    pub fn seq(&self) -> u64 {
        match self {
            Appended::New { seq, .. } | Appended::Duplicate { seq, .. } => *seq,
        }
    }
    pub fn is_new(&self) -> bool {
        matches!(self, Appended::New { .. })
    }
    pub fn reactions(&self) -> &[StoredEvent] {
        match self {
            Appended::New { reactions, .. } => reactions,
            _ => &[],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, thiserror::Error)]
#[error("rejected: {reason} {detail:?}")]
pub struct Rejected {
    pub reason: RejectReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

/// A node's resolved repository: `NodeState.repo`, or for node state folded before multi-repo
/// projects the project's primary (every existing node resolves to it).
pub(crate) fn node_repo(v: &View, n: &NodeState) -> Option<Repo> {
    n.repo.clone().or_else(|| v.project().and_then(|p| p.primary_repo()))
}

/// `repo` on `change.external_event` and `ref.set`: when given it equals the node's
/// resolved repository; when `required` it must be given. `invalid_value`.
fn check_event_repo(v: &View, n: &NodeState, repo: Option<&Repo>, required: bool, hint: &str) -> Result<(), Rejected> {
    let node = node_repo(v, n);
    match repo {
        None if required => Err(rej(RejectReason::InvalidValue, json!({"detail": "repo required", "node_repo": node, "hint": hint}))),
        Some(r) if node.as_ref().map(|nr| nr.key()) != Some(r.key()) => Err(rej(RejectReason::InvalidValue, json!({"repo": r, "node_repo": node, "hint": "the event's repo is the node's repository"}))),
        _ => Ok(()),
    }
}

/// `node.updated{patch: {repo}}`: a person or steward (the field's owner roles, checked before)
/// moves a non-change node to a listed, active repository. A change's repository never changes,
/// except in one case: a steward corrects a change whose `pr` names another
/// repository than the one it resolved to, to the `pr`'s.
fn check_repo_update(v: &View, n: &NodeState, role: &str, val: &Value) -> Result<(), Rejected> {
    let bad = |detail: Value| Err(rej(RejectReason::InvalidValue, detail));
    let Some(r) = multirepo::patch_repo(val) else {
        return bad(json!({"field": multirepo::REPO_FIELD, "got": val, "hint": "a repository {host, owner, name}"}));
    };
    if n.kind == "change" {
        let pr_key = n.pr.as_ref().map(|pr| Repo { host: pr.host.clone(), owner: pr.owner.clone(), name: pr.repo.clone() }.key());
        let current = node_repo(v, n).map(|c| c.key());
        let correction = role == "steward" && pr_key.is_some() && pr_key != current && pr_key.as_deref() == Some(r.key().as_str());
        if !correction {
            return bad(json!({"field": multirepo::REPO_FIELD, "kind": n.kind, "hint": "a change's repository never changes (a steward may only correct one whose pr names another repository, to the pr's)"}));
        }
    }
    let repos = v.project().map(|p| p.repo_list()).unwrap_or_default();
    match repos.iter().find(|e| e.key() == r.key()) {
        None => bad(json!({"repo": r, "hint": "the repository is not listed in the project (project.repo_set adds it)"})),
        Some(e) if !e.is_active() => bad(json!({"repo": r, "state": e.state, "hint": "no node may move to an archived repository"})),
        Some(_) => Ok(()),
    }
}

pub(crate) fn rej(reason: RejectReason, detail: Value) -> Rejected {
    Rejected { reason, detail: if detail.is_null() { None } else { Some(detail) } }
}

/// The node and registry lookups the execution vocabulary's rules read (`execution::Nodes`).
struct ExecNodes<'a, 'b> {
    v: &'b View<'a>,
    policy: &'b Policy,
    seq: u64,
}

impl execution::Nodes for ExecNodes<'_, '_> {
    fn node_state(&self, id: &str) -> Option<NodeState> {
        self.v.node(id).map(|n| n.into_owned())
    }
    fn may_claim(&self, pubkey: &str) -> bool {
        self.v.registry_at(self.seq).get(pubkey).is_some_and(|a| self.policy.may_sign("claim.taken", &a.role))
    }
}

/// An optional session reference must name a session: `session_id` non-empty and at most
/// `MAX_SESSION_ID_BYTES`, `agent_cli` (optional) at most `MAX_AGENT_CLI_BYTES`.
fn check_session(s: &Option<SessionRef>) -> Result<(), Rejected> {
    let Some(s) = s else { return Ok(()) };
    if s.session_id.is_empty() || s.session_id.len() > MAX_SESSION_ID_BYTES || s.agent_cli.as_ref().map(|c| c.is_empty() || c.len() > MAX_AGENT_CLI_BYTES).unwrap_or(false) {
        return Err(rej(RejectReason::InvalidValue, json!({"session": s, "hint": format!("session {{agent_cli?, session_id}}: session_id 1..={MAX_SESSION_ID_BYTES} bytes, agent_cli 1..={MAX_AGENT_CLI_BYTES} bytes")})));
    }
    Ok(())
}

/// Adapter provenance: `external_status` names a status (1..=`MAX_PROVENANCE_BYTES` bytes);
/// a `source` object names the reporting tracker, equal to the payload's `system`, carries only the
/// keys `Provenance` defines, a known `via`, bounded strings, and a `delivered_at` no later than the
/// receipt plus the envelope's future skew. Every failure is `invalid_value` (a `source` that is not
/// an object, or a field of the wrong JSON type, fails the payload parse first: `bad_payload`).
fn check_provenance(ev: &Event, system: &str, external_status: Option<&str>, source: Option<&Provenance>, received_at: u64) -> Result<(), Rejected> {
    let bad = |detail: Value| Err(rej(RejectReason::InvalidValue, detail));
    if let Some(st) = external_status {
        if st.is_empty() || st.len() > MAX_PROVENANCE_BYTES {
            return bad(json!({"external_status": st, "hint": format!("the tracker's raw status name, 1..={MAX_PROVENANCE_BYTES} bytes")}));
        }
    }
    let Some(src) = source else { return Ok(()) };
    let unknown = unknown_provenance_fields(&ev.content);
    if !unknown.is_empty() {
        return bad(json!({"source": {"unknown_fields": unknown}, "fields": provenance_fields(), "hint": "source carries system, via?, id?, url?, actor?, delivered_at? only"}));
    }
    if src.system.is_empty() || src.system != system {
        return bad(json!({"source.system": src.system, "system": system, "hint": "source.system names the reporting tracker, the payload's system"}));
    }
    if let Some(via) = &src.via {
        if !PROVENANCE_VIA.contains(&via.as_str()) {
            return bad(json!({"source.via": via, "via": PROVENANCE_VIA}));
        }
    }
    for (k, val, max) in [("id", &src.id, MAX_PROVENANCE_BYTES), ("actor", &src.actor, MAX_PROVENANCE_BYTES), ("url", &src.url, MAX_PROVENANCE_URL_BYTES)] {
        if let Some(x) = val {
            if x.is_empty() || x.len() > max {
                return bad(json!({format!("source.{k}"): x, "hint": format!("1..={max} bytes")}));
            }
        }
    }
    if let Some(at) = src.delivered_at {
        if at > received_at.saturating_add(crate::work::envelope::FUTURE_SKEW_S) {
            return bad(json!({"source.delivered_at": at, "received_at": received_at, "hint": "unix seconds, not later than the receipt plus the envelope's skew"}));
        }
    }
    Ok(())
}

/// How long an `idem` entry stays live by default: 30 days.
pub const DEFAULT_IDEM_RETENTION_S: u64 = 30 * 86_400;

/// The idempotency retention rule, shared by validation and the store's compaction: an entry written at
/// `written_at` (the `received_at`, seconds, of the event that wrote it) is **expired** for an event
/// received at `now` when `now ≥ written_at + retention`. No retention, or an undated entry, never
/// expires. Monotone in `now`: an entry expired at `now` stays expired for every later receipt.
pub fn idem_expired(retention_s: Option<u64>, written_at: Option<u64>, now: u64) -> bool {
    match (retention_s, written_at) {
        (Some(r), Some(w)) => now >= w.saturating_add(r),
        _ => false,
    }
}

/// The outcome of `close(node, run_id?)`: evaluate the close rule now.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum CloseOutcome {
    /// The rule held: the evidence that was (or is now) in `node.closed`.
    Closed { evidence: CloseEvidence, appended: Appended },
    /// The rule does not hold yet: the first unmet condition as data.
    Unmet { unmet: Value },
}

/// The validator/folder. `S` is where it reads state from; without a type argument, the
/// in-memory `MemState`.
pub struct Log<S = MemState> {
    pub policy: Policy,
    /// The policy's fold params; `project.policy_set{params}` overrides them from a seq on.
    pub params: PolicyParams,
    /// Reject journal (in memory). A store drains it into its own journal after each reject.
    pub rejects: Vec<RejectedEvent>,
    verifier: Box<dyn Verifier>,
    /// `policy_ref` → registry document the log can resolve when a `policy_set` carries no inline actors.
    pub policy_docs: HashMap<String, PolicyDoc>,
    /// Token buckets per key. In memory only: after a restart every bucket starts full.
    buckets: HashMap<String, TokenBucket>,
    /// When true, an unknown type under the supported major is appended and left to the fold to
    /// skip (replay of a log written by a newer minor). Default false: the service rejects it.
    pub accept_unknown_types: bool,
    /// When true, a known type whose `content` carries top-level fields this reader does not define
    /// is appended and the fold ignores them (replay of a log written by a newer minor). Default
    /// false: the service rejects it `unknown_field`.
    pub accept_unknown_fields: bool,
    /// `idem` retention: an entry is live while
    /// `received_at < written_at + idem_retention_s` ([`idem_expired`]). After that the client id is
    /// free for a different event; an exact resend of the stored event is still answered as a
    /// resend while the event is in the hot log. `None` keeps entries forever. Default 30 days; the
    /// store sets it from `StoreConfig::idem_retention_days`.
    pub idem_retention_s: Option<u64>,
    /// The past bound on `created_at`: with `Some`, a key whose role the bound covers is refused
    /// `past_timestamp` for an event with `created_at < received_at − skew_s`. Checked at admission
    /// only, after idempotency (an exact resend still gets its seq) and the actor's expiry; never
    /// on `stage_replay` (a persisted log holds what was admitted under the rules then in force),
    /// and `restore_into` and `verify_history` never see it. Default `None`: no lower bound, as
    /// before. The ticket service turns it on (`store.past_skew_s`, default 900 s for `agent`).
    pub past_skew: Option<crate::signed::PastSkew>,
    /// sharedcontext/1.3 (JK-a1): the service's org, against which `project.created.org_id` is
    /// checked when the policy switch `join_keys.enabled` is on. Default `Unbound` (any org); the
    /// ticket service binds its `auth.org`.
    pub org_binding: join_keys::OrgBinding,
    /// The service's own key: signs reactions and the sweeper's events. Without it the log cannot
    /// react (tests with `for_tests` use placeholder signatures instead).
    system_signer: Option<Signer>,
    placeholder_system_sigs: bool,
    pub system_pubkey: Option<String>,
    /// Digest of `policy` (the `doc` part of every event's policy version), computed at
    /// construction. A caller that replaces or edits `policy` afterwards calls `refresh_policy_digest`.
    doc_digest: String,
    /// `(org policy seq, org policy event) → org policy digest` of the last version seen.
    org_digest_cache: Option<((u64, String), String)>,
    /// The state the log validates and folds against.
    pub source: S,
}

/// `Log<MemState>` reads like the earlier all-in-memory log: `log.state`, `log.events`.
impl Deref for Log<MemState> {
    type Target = MemState;
    fn deref(&self) -> &MemState {
        &self.source
    }
}

impl DerefMut for Log<MemState> {
    fn deref_mut(&mut self) -> &mut MemState {
        &mut self.source
    }
}

impl Log<MemState> {
    /// Production shape: real BIP-340 verification, no system key (reads and client writes only;
    /// reactions and sweeps need `with_system_key`).
    pub fn new(policy: Policy) -> Log {
        Log::with_verifier(policy, Box::new(StaticVerifier), None)
    }
    /// Production shape with the service's `system` key (reactions, sweeper).
    pub fn with_system_key(policy: Policy, system: Signer) -> Log {
        Log::with_verifier(policy, Box::new(StaticVerifier), Some(system))
    }
    /// Tests only (`test-util`): ids and envelope shape are checked, signatures are not; system
    /// events carry placeholder signatures.
    #[cfg(any(test, feature = "test-util"))]
    pub fn for_tests(policy: Policy) -> Log {
        let src = MemState::new(&policy);
        Log::for_tests_over(policy, src)
    }
    pub fn with_verifier(policy: Policy, verifier: Box<dyn Verifier>, system: Option<Signer>) -> Log {
        let src = MemState::new(&policy);
        Log::with_source(policy, verifier, system, src)
    }

    pub fn event_by_id(&self, id: &str) -> Option<&StoredEvent> {
        self.source.event_by_id(id)
    }
    pub fn node(&self, id: &str) -> Option<&NodeState> {
        self.source.state.nodes.get(id)
    }
}

impl<S: StateSource> Log<S> {
    /// A log over any source (a store passes its keyspace-backed source).
    pub fn with_source(policy: Policy, verifier: Box<dyn Verifier>, system: Option<Signer>, source: S) -> Log<S> {
        let params = PolicyParams::from_policy(&policy);
        let system_pubkey = system.as_ref().map(|s| s.pubkey().clone()).or_else(|| policy.system_pubkey().map(|s| s.to_string()));
        let doc_digest = policy.digest();
        Log {
            doc_digest,
            org_digest_cache: None,
            policy,
            params,
            rejects: vec![],
            verifier,
            policy_docs: HashMap::new(),
            buckets: HashMap::new(),
            accept_unknown_types: false,
            accept_unknown_fields: false,
            idem_retention_s: Some(DEFAULT_IDEM_RETENTION_S),
            past_skew: None,
            org_binding: join_keys::OrgBinding::Unbound,
            system_signer: system,
            placeholder_system_sigs: false,
            system_pubkey,
            source,
        }
    }
    /// Tests only (`test-util`), over any source: `IdOnly` verification, placeholder system
    /// signatures. The store uses it for `Verification::IdOnlyForTests`.
    #[cfg(any(test, feature = "test-util"))]
    pub fn for_tests_over(policy: Policy, source: S) -> Log<S> {
        let mut l = Log::with_source(policy, Box::new(IdOnly), None, source);
        l.placeholder_system_sigs = true;
        l
    }
    /// The configured verifier (a store re-checks frames appended without verification with it).
    pub fn verifier(&self) -> &dyn Verifier {
        self.verifier.as_ref()
    }
    /// The committed state plus `batch`, as validation sees it.
    pub fn view<'a>(&'a self, batch: &'a Batch) -> View<'a> {
        View::new(&self.source, batch)
    }
    pub fn len(&self) -> usize {
        self.source.head() as usize
    }
    pub fn is_empty(&self) -> bool {
        self.source.head() == 0
    }
    pub fn next_seq(&self) -> u64 {
        self.source.head() + 1
    }
    pub fn project_id(&self) -> Option<&str> {
        self.source.project().map(|p| p.id.as_str())
    }
    /// The registry version effective at `seq` (`max(effective_from_seq, own_seq + 1)`).
    pub fn registry_at(&self, seq: u64) -> &Registry {
        pick_registry(self.source.registry_versions().iter(), seq)
    }
    /// The registry that applies to the next appended event.
    pub fn current_registry(&self) -> &Registry {
        self.registry_at(self.next_seq())
    }
    pub fn registry_versions(&self) -> &[(u64, Registry)] {
        self.source.registry_versions()
    }
    pub fn role_of(&self, pubkey: &str) -> Option<&str> {
        self.current_registry().role_of(pubkey)
    }
    /// The params in force at the head of the log.
    pub fn effective_params(&self) -> PolicyParams {
        params_at(self.source.project(), &self.params, self.source.head())
    }
    /// Recompute the policy document's digest after `policy` was replaced or edited.
    pub fn refresh_policy_digest(&mut self) {
        self.doc_digest = self.policy.digest();
    }
    /// The digest of the policy document this log checks against (the policy version's `doc`).
    pub fn policy_digest(&self) -> &str {
        &self.doc_digest
    }
    /// The policy version an event appended next to `batch` would record.
    pub fn policy_version_next(&mut self, batch: &Batch) -> String {
        let seq = self.view(batch).head() + 1;
        self.policy_version_in(batch, seq)
    }
    fn policy_version_in(&mut self, batch: &Batch, seq: u64) -> String {
        let (pv, fresh) = {
            let v = self.view(batch);
            let project = v.project();
            let key = project.and_then(|p| p.org.policy_seq.map(|s| (s, p.org.policy_event.clone().unwrap_or_default())));
            let (org, fresh) = match key {
                None => ("none".to_string(), None),
                Some(k) => match &self.org_digest_cache {
                    Some((ck, d)) if *ck == k => (d.clone(), None),
                    _ => {
                        let d = crate::work::org::org_digest(project);
                        (d.clone(), Some((k, d)))
                    }
                },
            };
            (crate::work::org::policy_version(&self.doc_digest, project, seq, &org), fresh)
        };
        if fresh.is_some() {
            self.org_digest_cache = fresh;
        }
        pv
    }

    /// Let the log resolve a `project.policy_set{policy_ref}` without inline actors.
    pub fn register_policy_doc(&mut self, doc: PolicyDoc) {
        self.policy_docs.insert(doc.policy_ref(), doc);
    }

    /// Dry run: everything `append` checks, nothing appended, no token consumed.
    pub fn check(&self, raw_event_json: &str, received_at: u64) -> Result<(), Rejected> {
        let b = Batch::new();
        self.validate(&self.view(&b), raw_event_json, received_at, false).map(|_| ())
    }

    /// Replaying a log another version of the service wrote (the fixture, a `--load`): accept for
    /// `ev` what its writer accepted and this reader refuses by default — an unknown type, unknown
    /// top-level fields (a newer minor). Sets both flags from the event itself; call it before
    /// each replayed event and [`Log::accept_nothing_unknown`] before a live one.
    pub fn accept_as_written(&mut self, ev: &Event) {
        let x = ev.event_type().unwrap_or("");
        self.accept_unknown_types = !KNOWN_TYPES.contains(&x);
        self.accept_unknown_fields = !unknown_content_fields(x, &ev.content).is_empty();
    }
    /// Back to the service's own rules: unknown types and unknown top-level fields are refused.
    pub fn accept_nothing_unknown(&mut self) {
        self.accept_unknown_types = false;
        self.accept_unknown_fields = false;
    }

    /// Validate a raw event against the source plus `batch` (in the validation order; see the
    /// numbered blocks) and, if accepted, fold it into `batch` together with the system reactions
    /// it causes. Nothing is written to the source; the caller persists and applies the batch.
    /// Several events may be staged into one batch (group commit): each validates against the ones
    /// before it.
    pub fn stage(&mut self, batch: &mut Batch, raw_event_json: &str, received_at: u64) -> Result<Appended, Rejected> {
        self.stage_with(batch, raw_event_json, received_at, true)
    }

    /// `stage` without reactions: re-admit an event of a persisted log, whose reactions are already
    /// in the log as their own events (restore from shipped segments re-validates this way).
    pub fn stage_replay(&mut self, batch: &mut Batch, raw_event_json: &str, received_at: u64) -> Result<Appended, Rejected> {
        self.stage_with(batch, raw_event_json, received_at, false)
    }

    fn stage_with(&mut self, batch: &mut Batch, raw_event_json: &str, received_at: u64, react: bool) -> Result<Appended, Rejected> {
        // without reactions = re-admitting a persisted log (restore): admission-time rules
        // (idempotency, strict fields, the past bound) were applied when it was appended and are
        // not re-decided
        let validated = self.validate(&self.view(batch), raw_event_json, received_at, !react);
        match validated {
            Ok(Validated::Duplicate { seq, id }) => Ok(Appended::Duplicate { seq, id }),
            Ok(Validated::Fresh(ev, new_reg)) => Ok(self.commit(batch, ev, received_at, new_reg, react)),
            Err(r) => {
                let raw: Value = serde_json::from_str(raw_event_json).unwrap_or(Value::String(raw_event_json.to_string()));
                self.rejects.push(RejectedEvent { received_at, raw, reason: r.reason, detail: r.detail.clone() });
                Err(r)
            }
        }
    }

    fn commit(&mut self, batch: &mut Batch, ev: Event, received_at: u64, new_reg: Option<(u64, Registry)>, react: bool) -> Appended {
        let seq = self.view(batch).head() + 1;
        let id = ev.id.clone();
        // the token is consumed on commit only (dry runs and rejects after this point do not count)
        let actor = { let r = self.view(batch).registry_at(seq); r.get(&ev.pubkey).cloned().map(|a| crate::work::join_keys::capped_actor(self.policy.join_keys.enabled, r, a)) };
        if let Some(actor) = actor {
            if actor.role != "system" {
                let b = self.buckets.entry(ev.pubkey.clone()).or_insert_with(|| TokenBucket::new(actor.limits.events_per_min, received_at));
                let _ = b.try_take(received_at);
            }
        }
        let policy_version = self.policy_version_in(batch, seq);
        if let Some(r) = new_reg {
            batch.registries.push(r);
        }
        let stored = StoredEvent { seq, received_at, policy_version: Some(policy_version), event: ev };
        let touched = apply(&self.params, &mut BatchFold { base: &self.source, batch: &mut *batch, seq }, &stored);
        batch.push_event(stored.clone());
        let reactions = if react { self.react(batch, &stored) } else { vec![] };
        Appended::New { seq, id, reactions, touched }
    }

    /// Fold one already-validated stored event into `batch` (a store rebuilding its cache, or
    /// replaying a log it trusts): registers id, idempotency and registry versions and folds, but
    /// does **not** verify crypto, consume rate tokens or react (reactions are in the log as their
    /// own events). The event must land at the next seq. Signature re-verification stays available
    /// as `verify_history()`.
    pub fn restore_into(&self, batch: &mut Batch, stored: &StoredEvent) -> Result<Vec<String>, Rejected> {
        let seq = self.view(batch).head() + 1;
        if stored.seq != seq {
            return Err(rej(RejectReason::Malformed, json!({"expected_seq": seq, "got": stored.seq})));
        }
        let ev = &stored.event;
        match Payload::parse(ev) {
            Ok(Payload::ProjectPolicySet(p)) => {
                let doc = match &p.actors {
                    Some(actors) => Some(PolicyDoc { actors: actors.clone(), params: p.params.clone() }),
                    None => self.policy_docs.get(&p.policy_ref).cloned(),
                };
                if let Some(doc) = doc {
                    batch.registries.push((p.effective_from_seq.unwrap_or(0).max(seq + 1), Registry { actors: doc.actors }));
                }
            }
            // the org model: an enrolment adds the agent; a profile naming a new sponsor changes
            // its owner
            Ok(Payload::ActorEnrolled(p)) => {
                let mut next = self.view(batch).registry_at(seq).clone();
                let entry = self.enrolled_entry(&next, &p, &ev.content);
                next.insert(p.pubkey.clone(), entry);
                batch.registries.push((seq + 1, next));
            }
            Ok(Payload::ProfileSet(p)) => {
                let reg = self.view(batch).registry_at(seq);
                let changes = p.kind == "agent" && p.sponsor.is_some() && reg.get(&p.pubkey).map(|a| a.owner != p.sponsor).unwrap_or(false);
                if changes {
                    let mut next = reg.clone();
                    if let Some(x) = next.actors.get_mut(&p.pubkey) {
                        x.owner = p.sponsor.clone();
                    }
                    batch.registries.push((seq + 1, next));
                }
            }
            _ => {}
        }
        let touched = apply(&self.params, &mut BatchFold { base: &self.source, batch: &mut *batch, seq }, stored);
        batch.push_event(stored.clone());
        Ok(touched)
    }

    /// `replay`: the event comes from a persisted log (restore from shipped segments). Everything
    /// is re-checked except what is decided at admission only: unknown top-level fields (the log
    /// may hold events admitted before the rule or by a newer minor), idempotency, and the past
    /// bound on `created_at` (the log may hold events admitted before it or under another bound).
    fn validate(&self, v: &View, raw: &str, received_at: u64, replay: bool) -> Result<Validated, Rejected> {
        // 1. signature and envelope shape (crypto, tags, canonical content, skew)
        self.verifier.verify(raw, received_at).map_err(|r| rej(r, Value::Null))?;
        let ev: Event = Event::parse(raw).map_err(|r| rej(r, json!("not a NIP-01 event object")))?;
        if !ev.id_matches() {
            return Err(rej(RejectReason::BadId, json!({"computed": ev.compute_id()})));
        }

        // 2. schema version and type
        if ev.kind != TICKET_KIND || ev.kind != self.policy.kind {
            return Err(rej(RejectReason::WrongKind, json!({"kind": ev.kind, "expected": TICKET_KIND})));
        }
        match ev.schema_major() {
            Some(v) if v == self.policy.schema_major => {}
            other => {
                return Err(rej(
                    RejectReason::UnsupportedSchemaMajor,
                    json!({"got": other, "supported": self.policy.schema_major, "hint": "a major bump is a new reader, not a migration"}),
                ))
            }
        }
        let x = ev.event_type().ok_or_else(|| rej(RejectReason::MissingTag, json!("w")))?.to_string();
        if ev.client_id().is_none() {
            return Err(rej(RejectReason::MissingTag, json!("c")));
        }
        let project = ev.project_id().ok_or_else(|| rej(RejectReason::MissingTag, json!("j")))?.to_string();
        let exec_on = self.policy.execution.vocabulary;
        let jk_on = self.policy.join_keys.enabled;
        let nf_on = self.policy.node_fields.enabled;
        let payload = match parse_payload(&x, &ev.content) {
            Ok(p) => Some(p),
            //    the execution vocabulary, only with the policy switch on; off, these types
            //    are unknown as before the build
            Err(TypeError::UnknownType(_)) if exec_on && execution::is_execution_type(&x) => match execution::parse(&x, &ev.content) {
                Ok(p) => Some(Payload::Execution(p)),
                Err(m) => return Err(rej(RejectReason::BadPayload, json!({"type": x, "error": m}))),
            },
            Err(TypeError::UnknownType(_)) if self.accept_unknown_types => None,
            Err(TypeError::UnknownType(t)) => return Err(rej(RejectReason::UnknownType, json!(t))),
            Err(TypeError::Malformed(t, m)) => return Err(rej(RejectReason::BadPayload, json!({"type": t, "error": m}))),
        };
        //    a known type with top-level fields it does not define is refused here, before
        //    idempotency, like an unknown type; unknown tags stay ignored. Unknown nested fields
        //    too, named by their path (`session.extra`); the hint text is kept as the fixture
        //    records it
        if payload.is_some() && !self.accept_unknown_fields && !replay {
            let unknown = match &payload {
                Some(Payload::Execution(_)) => execution::unknown_fields(&x, &ev.content),
                Some(Payload::NoteAdded(_)) if exec_on => execution::note_unknown_fields(&ev.content),
                //    sharedcontext/1.3: `org_id`, the `repo_id`s and `actor.enrolled.user_id` are
                //    fields only with the switch on; off, they and a registry entry's join keys are
                //    unknown as before the build (the registry type reads the keys now, so the
                //    nested check is told them)
                Some(Payload::ProjectCreated(_)) if jk_on => join_keys::created_unknown_fields(&ev.content),
                Some(Payload::ProjectRepoSet(_)) if jk_on => join_keys::repo_set_unknown_fields(&ev.content),
                Some(Payload::ActorEnrolled(_)) if jk_on => join_keys::enrolled_unknown_fields(&ev.content),
                Some(Payload::ProjectPolicySet(_)) if !jk_on => {
                    let mut f = unknown_content_fields(&x, &ev.content);
                    f.extend(join_keys::actor_key_paths(&ev.content));
                    f.sort();
                    f.dedup();
                    f
                }
                //    sharedcontext/1.4: `estimate` and `attributes` are fields of a create only
                //    with the switch on; off, they are unknown as before the build
                Some(Payload::NodeCreated(_)) if nf_on => node_fields::created_unknown_fields(&ev.content),
                Some(Payload::ContextPinned(_)) if self.policy.context.provenance => crate::work::context::pin_unknown_fields(&ev.content),
                //    sharedcontext/1.2: `vcs` is a field of the two evidence types only with
                //    `close.issue.release_lines` set; off, it is unknown as before the build
                Some(Payload::FindingsSeen(_)) | Some(Payload::EvidenceAttached(_)) if self.policy.close.issue.release_lines.is_some() => {
                    let mut f: Vec<String> = unknown_content_fields(&x, &ev.content).into_iter().filter(|k| k != "vcs" && !k.starts_with("vcs.")).collect();
                    f.extend(crate::work::release_lines::unknown_vcs_fields(&ev.content));
                    f.sort();
                    f.dedup();
                    f
                }
                _ => unknown_content_fields(&x, &ev.content),
            };
            if !unknown.is_empty() {
                return Err(rej(RejectReason::UnknownField, json!({"type": x, "fields": unknown, "hint": "unknown top-level fields are refused at the log; unknown tags are ignored"})));
            }
        }
        //    sharedcontext/1.1: the multi-repo shape rules the schema states (`repo` or `repos`,
        //    complete repositories, no repo key twice, a repo_set's state); admission only, like
        //    the field check
        if let (Some(p), false) = (&payload, replay) {
            multirepo::check_shape(p)?;
        }
        //    the execution vocabulary's shape rules (digests, ids, rounds, an action's
        //    fields; a lesson on its layer), admission only
        match (&payload, replay) {
            (Some(Payload::Execution(p)), false) => execution::check_shape(p)?,
            (Some(Payload::NoteAdded(n)), false) if exec_on => {
                let extras: execution::NoteExtras = serde_json::from_str(&ev.content).map_err(|e| rej(RejectReason::BadPayload, json!({"type": x, "error": e.to_string()})))?;
                execution::check_note(&n.layer, &extras)?;
            }
            //    sharedcontext/1.3: the join keys' shapes (the contract schema), admission only
            (Some(Payload::ProjectCreated(_)), false) if jk_on => join_keys::check_created_shape(&ev.content)?,
            (Some(Payload::ProjectRepoSet(_)), false) if jk_on => join_keys::check_repo_set_shape(&ev.content)?,
            (Some(Payload::ActorEnrolled(_)), false) if jk_on => join_keys::check_enrolled_shape(&ev.content)?,
            //    sharedcontext/1.4: the shapes of `estimate` and `attributes` (the contract
            //    schema), admission only, with the switch on
            (Some(Payload::NodeCreated(_)), false) if nf_on => node_fields::check_created_shape(&ev.content)?,
            (Some(Payload::NodeUpdated(p)), false) if nf_on => node_fields::check_patch_shape(&p.patch)?,
            //    sharedcontext/1.6: a lesson pin names its lesson by event id; an unpin names one
            (Some(Payload::ContextPinned(_)), false) if self.policy.context.provenance => {
                crate::work::context::check_pin_shape(&crate::work::context::PinExtras::parse(&ev.content))?;
            }
            _ => {}
        }

        // 3. idempotency on (pubkey, client_id): an exact resend returns the existing id and appends
        //    nothing; a different event on a client id whose entry is live is `duplicate`. An entry
        //    expires `idem_retention_s` after it was written; the client id is then free for a
        //    different event.
        let cid = ev.client_id().unwrap().to_string();
        let entry = v.idem_entry(&ev.pubkey, &cid);
        if let Some(e) = &entry {
            let seq = v.event_seq(&e.id).unwrap_or(0);
            if e.id == ev.id {
                // the stored event itself, live or expired (seq 0 once archived: no `event_by_id`)
                return Ok(Validated::Duplicate { seq, id: e.id.clone() });
            }
            if !idem_expired(self.idem_retention_s, e.written_at, received_at) {
                // an exact resend of an earlier holder of this client id (it was reused after the
                // earlier entry expired) is still a resend
                if let Some(s) = v.event_seq(&ev.id) {
                    return Ok(Validated::Duplicate { seq: s, id: ev.id.clone() });
                }
                // a persisted log replays without re-deciding idempotency: admitted then, admitted now
                if !replay {
                    return Err(rej(RejectReason::Duplicate, json!({"client_id": cid, "existing": e.id, "seq": seq, "hint": "a different event reused this key's client id"})));
                }
            }
        }
        // the client id is free: no entry, or an expired one. The presented event may still be in
        // the log — an exact resend of an event whose entry expired (and was compacted, or taken
        // over by a later event). Only an event signed at least `retention − 900 s` ago can be one:
        // its first receipt was at or after `created_at − 900` (FutureTimestamp), and its entry
        // expired no earlier than that plus the retention. So the id lookup costs a read only for
        // such old events, never for live traffic.
        if let Some(r) = self.idem_retention_s {
            if ev.created_at.saturating_add(r) <= received_at.saturating_add(crate::work::envelope::FUTURE_SKEW_S) {
                if let Some(s) = v.event_seq(&ev.id) {
                    return Ok(Validated::Duplicate { seq: s, id: ev.id.clone() });
                }
            }
        }

        // 4. actor per the registry version effective at this seq, expiry, rate limit, role
        let seq = v.head() + 1;
        let actor: Actor = v.registry_at(seq).get(&ev.pubkey).cloned().ok_or_else(|| rej(RejectReason::UnknownActor, json!({"pubkey": ev.pubkey})))?;
        // sharedcontext/1.3 (JK-b3): on the member path the agent is held to its sponsor's
        // narrowest stage, limits and expiry
        let actor = crate::work::join_keys::capped_actor(self.policy.join_keys.enabled, v.registry_at(seq), actor);
        if let Some(exp) = actor.expires_at {
            if received_at >= exp {
                return Err(rej(RejectReason::ActorExpired, json!({"pubkey": ev.pubkey, "expires_at": exp})));
            }
        }
        let role = actor.role.clone();
        //    the past bound: admission only. Here, after idempotency (an exact resend was answered
        //    above) and after the actor lookup (a stranger learns
        //    nothing; the role comes from the registry version in force at this seq), so the
        //    outcome is a function of the stored `received_at` and the log alone
        if !replay {
            if let Some(b) = &self.past_skew {
                if b.check(&role, ev.created_at, received_at).is_err() {
                    return Err(rej(
                        RejectReason::PastTimestamp,
                        json!({"created_at": ev.created_at, "received_at": received_at, "past_skew_s": b.skew_s, "role": role, "hint": "signed more than past_skew_s before receipt: sign it again with a current created_at (the client id may stay)"}),
                    ));
                }
            }
        }
        if role != "system" {
            let ok = match self.buckets.get(&ev.pubkey) {
                Some(b) => b.peek(received_at),
                None => actor.limits.events_per_min >= 1,
            };
            if !ok {
                return Err(rej(RejectReason::RateLimited, json!({"events_per_min": actor.limits.events_per_min})));
            }
        }
        let payload = match payload {
            Some(p) => p,
            None => return Ok(Validated::Fresh(ev, None)), // unknown type accepted for replay (known actor); fold skips it
        };
        // the role step with the org model: lifecycle, trust, scoped rules (a forbid at any
        // scope wins), the `who` row or a scoped permit, and for an agent its sponsor's authority
        let empty_org = OrgState::default();
        let org = v.project().map(|p| &p.org).unwrap_or(&empty_org);
        let sponsor_role = org::authorize(&self.policy, org, v.registry_at(seq), &ev.pubkey, &actor, &x, &payload, received_at)?;

        // 5. project / node exists and is not closed (unless allowed on a closed node)
        if x == "project.created" {
            if v.project().is_some() {
                return Err(rej(RejectReason::DuplicateNode, json!({"project": project})));
            }
        } else {
            match v.project_id() {
                None => return Err(rej(RejectReason::ProjectNotCreated, Value::Null)),
                Some(p) if p != project => return Err(rej(RejectReason::ProjectMismatch, json!({"got": project, "log": p}))),
                _ => {}
            }
        }
        let node_id = ev.node_id().map(|s| s.to_string());
        let node = match (&payload, node_id.as_deref()) {
            (Payload::ProjectCreated(_), _) | (Payload::ProjectPolicySet(_), _) | (Payload::ProjectRepoSet(_), _) => None,
            // project-level org events name no node; a cost may name none (`node?`)
            (Payload::ProfileSet(_) | Payload::BudgetSet(_) | Payload::RuleSet(_) | Payload::BudgetIncident(_), _) => None,
            (Payload::CostRecorded(_), None) => None,
            (Payload::NodeCreated(_), Some(nid)) => {
                if v.has_node(nid) {
                    return Err(rej(RejectReason::DuplicateNode, json!({"node": nid})));
                }
                None
            }
            (_, None) => return Err(rej(RejectReason::MissingTag, json!("n"))),
            (_, Some(nid)) => {
                let n = v.node(nid).ok_or_else(|| rej(RejectReason::NodeNotFound, json!({"node": nid})))?;
                if n.is_closed() {
                    // the scope of an `allowed_on_closed` entry: a note's layer or a link's edge
                    let layer = match &payload {
                        Payload::NoteAdded(p) => Some(p.layer.as_str()),
                        Payload::NodeLinked(p) | Payload::NodeUnlinked(p) => Some(p.edge.as_str()),
                        _ => None,
                    };
                    if !self.policy.allowed_on_closed(&x, layer) {
                        return Err(rej(RejectReason::NodeClosed, json!({"node": nid, "state": n.state, "type": x})));
                    }
                }
                Some(n)
            }
        };

        //    an adapter key scoped to one repository writes only on that repository's nodes
        //    (`repo_out_of_scope`, before any field or kind rule); its `node.created` is
        //    checked once the new node's repository is resolved (the kind rule)
        if let (Some(k), Some(n)) = (multirepo::key_scope(&actor), node.as_deref()) {
            multirepo::out_of_scope(k, node_repo(v, n).as_ref())?;
        }

        // 6. kind-specific rule and 7. policy transition row
        let new_reg = self.validate_kind_rule(v, &ev, &x, &role, &actor, &payload, node.as_deref(), received_at, seq, sponsor_role.as_deref())?;
        Ok(Validated::Fresh(ev, new_reg))
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_kind_rule(
        &self,
        v: &View,
        ev: &Event,
        _x: &str,
        role: &str,
        actor: &Actor,
        payload: &Payload,
        node: Option<&NodeState>,
        received_at: u64,
        seq: u64,
        sponsor_role: Option<&str>,
    ) -> Result<Option<(u64, Registry)>, Rejected> {
        let cp = &self.policy.claim;
        let params = params_at(v.project(), &self.params, seq);
        match payload {
            Payload::ProjectCreated(p) => {
                // the guard on a second active repository, at creation too: two or more active
                // repositories need every adapter key of the registry in force scoped
                let active = match &p.repos {
                    Some(list) => list.len(),
                    None => usize::from(p.repo.is_some()),
                };
                multirepo::guard_second_repo(active, v.registry_at(seq))?;
                for reg in v.registries_pending(seq) {
                    multirepo::guard_second_repo(active, reg)?;
                }
                // sharedcontext/1.3, with the switch on: JK-a1 (the service's org) and JK-c1
                if self.policy.join_keys.enabled {
                    join_keys::check_org(&self.org_binding, join_keys::created_org_id(&ev.content).as_deref())?;
                    join_keys::check_created_listing(&join_keys::created_repo_ids(&ev.content))?;
                }
            }
            Payload::ProjectRepoSet(p) => {
                // add, archive or re-activate; never leave no active repository. A second active
                // repository needs every adapter key scoped
                let pr = v.project().ok_or_else(|| rej(RejectReason::ProjectNotCreated, Value::Null))?;
                // sharedcontext/1.3, with the switch on: JK-c1 and JK-c2 against the listed entries
                if self.policy.join_keys.enabled {
                    join_keys::check_repo_set(&pr.repo_list(), &p.repo.key(), join_keys::repo_set_repo_id(&ev.content).as_deref(), &p.state)?;
                }
                let before = pr.active_repo_count();
                let mut after = pr.clone();
                after.set_repo(p);
                let active = after.active_repo_count();
                if active == 0 {
                    return Err(rej(RejectReason::InvalidValue, json!({"repo": p.repo, "state": p.state, "hint": "the only active repository cannot be archived"})));
                }
                if active > before {
                    // the registry in force and every version appended after it, whatever its
                    // first seq: one queued behind a later-scheduled version is still to come
                    multirepo::guard_second_repo(active, v.registry_at(seq))?;
                    for reg in v.registries_pending(seq) {
                        multirepo::guard_second_repo(active, reg)?;
                    }
                }
            }
            Payload::ProjectPolicySet(p) => {
                // sharedcontext/1.6: the bundle's size budget, within its bounds
                if self.policy.context.provenance {
                    if let Some(c) = p.params.as_ref().and_then(|v| v.get("context")) {
                        crate::work::context::check_budget_param(c)?;
                    }
                }
                // the registry travels inline or by a digest the log can resolve
                let doc = match &p.actors {
                    Some(actors) => PolicyDoc { actors: actors.clone(), params: p.params.clone() },
                    None => self.policy_docs.get(&p.policy_ref).cloned().ok_or_else(|| rej(RejectReason::PolicyUnresolved, json!({"policy_ref": p.policy_ref, "hint": "carry `actors` inline or register the document with the service"})))?,
                };
                if doc.policy_ref() != p.policy_ref {
                    return Err(rej(RejectReason::PolicyUnresolved, json!({"policy_ref": p.policy_ref, "computed": doc.policy_ref(), "hint": "policy_ref must digest the canonical {actors, params} document"})));
                }
                let route = self.policy.evaluator.as_ref();
                for (pk, a) in &doc.actors {
                    // `evaluator` is a role only with the evaluator route on
                    let known = crate::signed::ROLES.contains(&a.role.as_str()) || (route.is_some() && a.role == crate::signed::EVALUATOR_ROLE);
                    if !known {
                        return Err(rej(RejectReason::InvalidValue, json!({"actor": pk, "role": a.role})));
                    }
                }
                evaluator::check_registry_shape(&doc.actors, route.is_some())?;
                // sharedcontext/1.3 (JK-b1, JK-b2), with the switch on: the registry's join keys
                if self.policy.join_keys.enabled {
                    join_keys::check_registry(&doc.actors).map_err(|m| rej(RejectReason::InvalidValue, json!({"actors": m, "hint": "one user per member; owner_member_id is the owner's member_id and never the entry's own"})))?;
                }
                if let Some(e) = route {
                    evaluator::check_registry_rules(&doc.actors, e, received_at)?;
                }
                // a scope is a repo key or "*"; with two or more active repositories no
                // adapter key may be left without one
                multirepo::check_registry_scopes(&doc.actors)?;
                let registry = Registry { actors: doc.actors.clone() };
                multirepo::guard_second_repo(v.project().map(|pr| pr.active_repo_count()).unwrap_or(0), &registry)?;
                // sharedcontext/1.4 (NF5), with `node_fields.enabled` on: a `node_attributes`
                // section is checked as the policy document's is (off, it is ignored like any other
                // param)
                if self.policy.node_fields.enabled {
                    if let Some(s) = doc.params.as_ref().and_then(|p| p.get(node_fields::SECTION)) {
                        node_fields::parse_section(s)?;
                    }
                }
                // with `org.directory_rules` on: the role map's shape, and
                // no policy that leaves the log without a usable steward
                if self.policy.org.directory_rules {
                    crate::work::directory_roles::DirectoryRoles::from_params(doc.params.as_ref())?;
                    let org_now = v.project().map(|pr| pr.org.clone()).unwrap_or_default();
                    self.check_last_steward(v, "project.policy_set", &org_now, v.registry_at(seq), Some(&registry), seq, received_at)?;
                }
                let effective = p.effective_from_seq.unwrap_or(0).max(seq + 1);
                return Ok(Some((effective, registry)));
            }
            Payload::NodeCreated(p) => {
                if !NODE_KINDS.contains(&p.kind.as_str()) {
                    return Err(rej(RejectReason::InvalidValue, json!({"kind": p.kind})));
                }
                if role == "adapter" && p.origin.as_ref().map(|o| o.source != "adapter").unwrap_or(true) {
                    return Err(rej(RejectReason::RoleNotAllowed, json!("adapter may create only with origin.source=adapter")));
                }
                if p.body.as_ref().map(|b| b.len() > MAX_BODY_BYTES).unwrap_or(false) {
                    return Err(rej(RejectReason::BodyTooLarge, json!({"max": MAX_BODY_BYTES})));
                }
                if let Some(parent) = &p.parent {
                    let pn = v.node(parent).ok_or_else(|| rej(RejectReason::ParentNotFound, json!({"parent": parent})))?;
                    if p.kind == GOAL_KIND {
                        return Err(rej(RejectReason::InvalidValue, json!({"parent": parent, "hint": "a goal has no parent; work serves it through node.linked{edge: serves}"})));
                    }
                    if pn.is_goal() {
                        return Err(rej(RejectReason::InvalidValue, json!({"parent": parent, "parent_kind": GOAL_KIND, "hint": "a goal is never a parent; link work to it with node.linked{edge: serves}"})));
                    }
                    if v.depth(&pn.id) + 1 > 4 {
                        return Err(rej(RejectReason::DepthExceeded, json!({"max": 4})));
                    }
                    if p.kind == "epic" && pn.kind != "epic" {
                        return Err(rej(RejectReason::InvalidValue, json!({"parent_kind": pn.kind, "hint": "an epic's parent may only be an epic"})));
                    }
                }
                if p.kind == GOAL_KIND {
                    self.validate_goal_create(v, ev, role, p, seq)?;
                }
                if p.kind == "issue" && p.fp_scheme.is_none() && !p.covers.is_empty() {
                    return Err(rej(RejectReason::InvalidValue, json!("issue with covers[] needs fp_scheme")));
                }
                for f in &p.for_ {
                    if !v.has_node(f) {
                        return Err(rej(RejectReason::NodeNotFound, json!({"for": f})));
                    }
                }
                // the node resolves to one listed, active repository; a scoped adapter key creates
                // only in its own
                let parent_repo = p.parent.as_deref().and_then(|pid| v.node(pid)).and_then(|pn| node_repo(v, &pn));
                let repo = multirepo::resolve_node_repo(v.project(), parent_repo.as_ref(), p).map_err(|d| rej(RejectReason::InvalidValue, d))?;
                if let Some(k) = multirepo::key_scope(actor) {
                    multirepo::out_of_scope(k, repo.as_ref())?;
                }
                // sharedcontext/1.4, with the switch on: NF1, then NF2 and NF3 against the
                // keys in force at this seq
                if self.policy.node_fields.enabled {
                    self.check_node_fields_created(v, &ev.content, role, sponsor_role, seq)?;
                }
            }
            Payload::NodeUpdated(p) => {
                let n = node.unwrap();
                if n.is_goal() && !self.acts_for_goal(role, &ev.pubkey, n) {
                    return Err(rej(RejectReason::RoleNotAllowed, json!({"role": role, "owner": n.owner, "hint": "a goal is updated by its owner or a steward"})));
                }
                // a field's owner is looked up by the node's repository first
                let repo_key = node_repo(v, n).map(|r| r.key());
                for (field, val) in &p.patch {
                    let owners = self.policy.field_owner_roles_in(field, repo_key.as_deref()).ok_or_else(|| rej(RejectReason::FieldNotOwned, json!({"field": field, "hint": "not in the mutable set"})))?;
                    if !owners.iter().any(|r| r == role) {
                        return Err(rej(RejectReason::FieldNotOwned, json!({"field": field, "role": role, "owner_roles": owners})));
                    }
                    if let Some(sr) = sponsor_role.filter(|sr| !owners.iter().any(|r| r == sr)) {
                        return Err(rej(RejectReason::SponsorNotAllowed, json!({"field": field, "sponsor_role": sr, "owner_roles": owners, "hint": "an agent may not write a field its sponsor may not"})));
                    }
                    match field.as_str() {
                        COVERS_ADD => self.check_covers_add(n, val)?,
                        "weight" | "horizon" | "owner" if !n.is_goal() => {
                            return Err(rej(RejectReason::InvalidValue, json!({"field": field, "kind": n.kind, "hint": "weight, horizon and owner are goal fields"})));
                        }
                        "weight" => self.check_weight(val.as_i64())?,
                        "horizon" => self.check_horizon(serde_json::from_value::<Horizon>(val.clone()).ok())?,
                        "owner" => self.check_goal_owner(v, val.as_str(), seq)?,
                        multirepo::REPO_FIELD => check_repo_update(v, n, role, val)?,
                        // sharedcontext/1.4 (NF2, NF3): a set key against the keys in force; a
                        // removal (null) is never checked, so a key the policy no longer lists can
                        // be cleaned
                        node_fields::ATTRIBUTES if self.policy.node_fields.enabled => {
                            if let Some(a) = val.as_object() {
                                node_fields::check_sets(a, &node_fields::specs_in_force(v.project(), &self.policy.node_attributes, seq))?;
                            }
                        }
                        _ => {}
                    }
                    let v = val;
                    if field == "kind" {
                        let to = v.as_str().unwrap_or("");
                        let ok = matches!((n.kind.as_str(), to), ("issue", "task") | ("task", "issue"));
                        if !ok {
                            return Err(rej(RejectReason::InvalidValue, json!({"kind": {"from": n.kind, "to": to}, "hint": "issue<->task only"})));
                        }
                    }
                    if field == "body" && v.as_str().map(|b| b.len() > MAX_BODY_BYTES).unwrap_or(false) {
                        return Err(rej(RejectReason::BodyTooLarge, json!({"max": MAX_BODY_BYTES})));
                    }
                }
            }
            Payload::NodeMoved(p) => {
                let n = node.unwrap();
                if let Some(parent) = &p.parent {
                    if parent == &n.id || v.ancestors(parent).contains(&n.id) {
                        return Err(rej(RejectReason::Cycle, json!({"parent": parent})));
                    }
                    let pn = v.node(parent).ok_or_else(|| rej(RejectReason::ParentNotFound, json!({"parent": parent})))?;
                    if n.is_goal() {
                        return Err(rej(RejectReason::InvalidValue, json!({"parent": parent, "hint": "a goal has no parent; work serves it through node.linked{edge: serves}"})));
                    }
                    if pn.is_goal() {
                        return Err(rej(RejectReason::InvalidValue, json!({"parent": parent, "parent_kind": GOAL_KIND, "hint": "a goal is never a parent; link work to it with node.linked{edge: serves}"})));
                    }
                    if v.depth(&pn.id) + 1 > 4 {
                        return Err(rej(RejectReason::DepthExceeded, json!({"max": 4})));
                    }
                    if n.kind == "epic" && pn.kind != "epic" {
                        return Err(rej(RejectReason::InvalidValue, json!({"parent_kind": pn.kind, "hint": "an epic's parent may only be an epic"})));
                    }
                }
            }
            Payload::NodeLinked(p) | Payload::NodeUnlinked(p) => {
                if !EDGES.contains(&p.edge.as_str()) {
                    return Err(rej(RejectReason::InvalidEdge, json!({"edge": p.edge})));
                }
                let t = v.node(&p.to).ok_or_else(|| rej(RejectReason::NodeNotFound, json!({"to": p.to})))?;
                let n = node.unwrap();
                if p.to == n.id {
                    return Err(rej(RejectReason::InvalidEdge, json!("self edge")));
                }
                // `serves` is work → goal only (a goal is its sink, so no cycle can form);
                // `blocks` never touches a goal (goals are not schedulable work)
                if p.edge == SERVES_EDGE {
                    if n.is_goal() {
                        return Err(rej(RejectReason::InvalidEdge, json!({"edge": p.edge, "from_kind": GOAL_KIND, "hint": "a goal serves nothing: goals are the sinks of `serves`"})));
                    }
                    if !t.is_goal() {
                        return Err(rej(RejectReason::InvalidEdge, json!({"edge": p.edge, "to": p.to, "to_kind": t.kind, "hint": "`serves` points to a goal"})));
                    }
                    if matches!(payload, Payload::NodeLinked(_)) && t.is_closed() {
                        return Err(rej(RejectReason::NodeClosed, json!({"to": p.to, "state": t.state, "hint": "the goal is closed; nothing new can serve it"})));
                    }
                } else if p.edge == "blocks" && (n.is_goal() || t.is_goal()) {
                    return Err(rej(RejectReason::InvalidEdge, json!({"edge": p.edge, "hint": "goals are not schedulable work; `blocks` never touches a goal"})));
                }
            }
            Payload::NodeSplit(p) => {
                // children embedded; ids must be fresh, covers a non-empty, disjoint subset of the parent's
                let n = node.unwrap();
                if n.is_goal() {
                    return Err(rej(RejectReason::WrongNodeKind, json!({"kind": GOAL_KIND, "hint": "a goal is not split; its owner or a steward closes it"})));
                }
                if p.into.is_empty() {
                    return Err(rej(RejectReason::SplitNotPartition, json!("into[] is empty")));
                }
                let mut seen: BTreeSet<&str> = BTreeSet::new();
                let mut ids: BTreeSet<&str> = BTreeSet::new();
                for part in &p.into {
                    if part.node_id.is_empty() || !ids.insert(part.node_id.as_str()) {
                        return Err(rej(RejectReason::InvalidValue, json!({"into": part.node_id, "hint": "each child needs a fresh, distinct node_id"})));
                    }
                    if v.has_node(&part.node_id) {
                        return Err(rej(RejectReason::DuplicateNode, json!({"into": part.node_id})));
                    }
                    if part.covers.is_empty() {
                        return Err(rej(RejectReason::SplitNotPartition, json!({"into": part.node_id, "hint": "a child must take at least one fp"})));
                    }
                    for fp in &part.covers {
                        if !n.covers.contains(fp) || !seen.insert(fp.as_str()) {
                            return Err(rej(RejectReason::SplitNotPartition, json!({"fp": fp})));
                        }
                    }
                }
            }
            Payload::NodeMerged(p) => {
                let n = node.unwrap();
                let t = v.node(&p.into).ok_or_else(|| rej(RejectReason::NodeNotFound, json!({"into": p.into})))?;
                if n.is_goal() || t.is_goal() {
                    return Err(rej(RejectReason::WrongNodeKind, json!({"kind": GOAL_KIND, "hint": "a goal is not merged; its owner or a steward closes it"})));
                }
                if t.id == n.id || t.is_closed() {
                    return Err(rej(RejectReason::InvalidValue, json!({"into": p.into, "hint": "target must be open and different"})));
                }
                if t.kind != n.kind {
                    return Err(rej(RejectReason::WrongNodeKind, json!({"into": p.into})));
                }
                if n.fp_scheme.is_some() && t.fp_scheme.is_some() && n.fp_scheme != t.fp_scheme {
                    return Err(rej(RejectReason::InvalidValue, json!({"fp_scheme": [n.fp_scheme, t.fp_scheme]})));
                }
            }
            Payload::NodeClosed(p) => {
                self.validate_close(v, &params, role, &ev.pubkey, p, node.unwrap())?;
                // the close roles (override, cancel, unverified, task done) hold for the sponsor too
                if let Some(sr) = sponsor_role {
                    let cp = &self.policy.close;
                    let list = if p.override_.is_some() {
                        Some(&cp.override_roles)
                    } else if p.cancel.is_some() {
                        Some(&cp.cancel_roles)
                    } else if p.unverified.is_some() {
                        Some(&cp.unverified_roles)
                    } else if p.outcome == "done" && !matches!(node.unwrap().kind.as_str(), "issue" | "change" | "goal") {
                        Some(&cp.task_done_roles)
                    } else {
                        None
                    };
                    if let Some(l) = list.filter(|l| !l.iter().any(|r| r == sr)) {
                        return Err(rej(RejectReason::SponsorNotAllowed, json!({"sponsor_role": sr, "allowed_roles": l, "hint": "an agent may not close in a way its sponsor may not"})));
                    }
                }
            }
            Payload::NodeReopened(p) => {
                let n = node.unwrap();
                if !n.is_closed() {
                    return Err(rej(RejectReason::NotClosed, json!({"node": n.id})));
                }
                if !REOPEN_CAUSES.contains(&p.cause.as_str()) {
                    return Err(rej(RejectReason::InvalidValue, json!({"cause": p.cause})));
                }
                match p.cause.as_str() {
                    "regression" => {
                        if role != "system" {
                            return Err(rej(RejectReason::RoleNotAllowed, json!("regression reopen is system only")));
                        }
                        let evd = p.evidence.as_ref().ok_or_else(|| rej(RejectReason::InvalidValue, json!("regression needs evidence")))?;
                        if !evd.seen.iter().any(|fp| n.covers.contains(fp)) {
                            return Err(rej(RejectReason::InvalidValue, json!("regression evidence names no covered fp")));
                        }
                    }
                    _ => {
                        if role != "steward" {
                            return Err(rej(RejectReason::RoleNotAllowed, json!("reversal is steward only")));
                        }
                    }
                }
            }
            Payload::NoteAdded(p) => {
                check_session(&p.session)?;
                if !execution::note_layer_ok(&p.layer, self.policy.execution.vocabulary) {
                    return Err(rej(RejectReason::InvalidValue, json!({"layer": p.layer})));
                }
                if role == "system" && p.layer == "pinned" {
                    return Err(rej(RejectReason::RoleNotAllowed, json!("system writes summary/working notes only")));
                }
                if p.text.as_ref().map(|t| t.len() > MAX_BODY_BYTES).unwrap_or(false) {
                    return Err(rej(RejectReason::BodyTooLarge, json!({"max": MAX_BODY_BYTES})));
                }
            }
            Payload::ContextPinned(p) => {
                check_session(&p.session)?;
                if p.text.as_ref().map(|t| t.len() > MAX_BODY_BYTES).unwrap_or(false) {
                    return Err(rej(RejectReason::BodyTooLarge, json!({"max": MAX_BODY_BYTES})));
                }
                // sharedcontext/1.6: a lesson pin or unpin, a person or steward only; no
                // permit or sponsor lifts it
                if self.policy.context.provenance {
                    let extras = crate::work::context::PinExtras::parse(&ev.content);
                    if extras.lesson.is_some() {
                        crate::work::context::check_lesson_pin(&self.policy, v, role, &extras, node.unwrap())?;
                    }
                }
            }
            Payload::ClaimTaken(p) => {
                check_session(&p.session)?;
                let n = node.unwrap();
                if n.is_goal() {
                    return Err(rej(RejectReason::WrongNodeKind, json!({"kind": GOAL_KIND, "hint": "goals are not claimable work; claim the work that serves it"})));
                }
                if !CLAIM_INTENTS.contains(&p.intent.as_str()) {
                    return Err(rej(RejectReason::InvalidValue, json!({"intent": p.intent})));
                }
                if p.lease_s.unwrap_or(params.default_lease_s) > cp.max_lease_s {
                    return Err(rej(RejectReason::LeaseTooLong, json!({"max_lease_s": cp.max_lease_s})));
                }
                if let Some(c) = &n.claim {
                    return Err(rej(RejectReason::AlreadyClaimed, json!({"holder": c.holder, "lease_until": c.lease_until, "claim": c.claim_event})));
                }
                if let Some(h) = &n.handoff {
                    if received_at < h.grace_until && h.to != ev.pubkey {
                        return Err(rej(RejectReason::HandoffPending, json!({"to": h.to, "grace_until": h.grace_until})));
                    }
                }
                if let Some(g) = &n.gate {
                    return Err(rej(RejectReason::GateOpen, json!({"gate": g.kind, "ref": g.ref_})));
                }
                if !params.claimable_states.iter().any(|s| s == &n.state) {
                    return Err(rej(RejectReason::NotClaimable, json!({"state": n.state, "claimable_states": params.claimable_states})));
                }
                let open = v.open_blockers(n);
                if !open.is_empty() {
                    return Err(rej(RejectReason::NotClaimable, json!({"dependency_blocked_by": open})));
                }
                if !n.external_blockers.is_empty() {
                    return Err(rej(RejectReason::NotClaimable, json!({"external_blockers": n.external_blockers, "hint": "blocked by external items not imported yet (fail closed)"})));
                }
                // no second `fix` while a linked change is open
                if p.intent == "fix" {
                    let waits = crate::work::reads::fix_waits_on(v, &params, n);
                    if !waits.is_empty() {
                        return Err(rej(RejectReason::NotClaimable, json!({"open_linked_changes": waits, "hint": "a linked change is neither done nor cancelled (fix_waits_for_linked_changes)"})));
                    }
                }
                // the per-key cap counts live claims from the fold
                let held = v.open_claims(&ev.pubkey);
                if held >= actor.limits.open_claims as usize {
                    return Err(rej(RejectReason::TooManyOpenClaims, json!({"open": held, "max": actor.limits.open_claims})));
                }
                // no claim while a covering hard-stop budget is exhausted
                if let Some(pr) = v.project() {
                    org::budget_admission(v, &pr.org, &pr.id, &ev.pubkey, n, p.session.as_ref().map(|s| s.session_id.as_str()), received_at)?;
                }
            }
            Payload::ClaimRenewed(p) => {
                check_session(&p.session)?;
                let n = node.unwrap();
                let c = match &n.claim {
                    Some(c) => c,
                    None => {
                        let lapsed = n.last_claim_end.as_ref().map(|e| e.holder == ev.pubkey && e.how == "expired").unwrap_or(false);
                        let reason = if lapsed { RejectReason::LeaseLapsed } else { RejectReason::NoLiveClaim };
                        return Err(rej(reason, json!({"last_claim_end": n.last_claim_end, "hint": "claim.taken again; you may lose the race"})));
                    }
                };
                if c.holder != ev.pubkey {
                    return Err(rej(RejectReason::NotClaimant, json!({"holder": c.holder})));
                }
                if let Some(r) = ev.ref_event() {
                    if r != c.claim_event {
                        return Err(rej(RejectReason::ClaimMismatch, json!({"e": r, "live_claim": c.claim_event})));
                    }
                }
                let lease = p.lease_s.unwrap_or(c.lease_s);
                if lease > cp.max_lease_s {
                    return Err(rej(RejectReason::LeaseTooLong, json!({"max_lease_s": cp.max_lease_s})));
                }
                if received_at + lease > c.taken_at + cp.max_hold_s {
                    return Err(rej(RejectReason::MaxHold, json!({"max_hold_s": cp.max_hold_s, "taken_at": c.taken_at, "would_hold_until": received_at + lease, "hint": "release or hand off"})));
                }
                if let Some(max) = cp.max_renewals {
                    if c.renewals >= max {
                        return Err(rej(RejectReason::MaxHold, json!({"max_renewals": max, "hint": "release or hand off"})));
                    }
                }
            }
            Payload::ClaimReleased(p) => {
                check_session(&p.session)?;
                let n = node.unwrap();
                let c = n.claim.as_ref().ok_or_else(|| rej(RejectReason::NoLiveClaim, Value::Null))?;
                if c.holder != ev.pubkey {
                    return Err(rej(RejectReason::NotClaimant, json!({"holder": c.holder})));
                }
                if !RELEASE_REASONS.contains(&p.reason.as_str()) {
                    return Err(rej(RejectReason::InvalidValue, json!({"reason": p.reason})));
                }
                if p.reason == "handoff" {
                    let to = p.to.as_deref().ok_or_else(|| rej(RejectReason::InvalidValue, json!("handoff needs `to`")))?;
                    if v.registry_at(seq).get(to).is_none() {
                        return Err(rej(RejectReason::UnknownActor, json!({"to": to})));
                    }
                    if ev.counterparty() != Some(to) {
                        return Err(rej(RejectReason::MissingTag, json!("p tag must name the handoff target")));
                    }
                }
                // `needs_input` moves the node to `blocked{human_input}`
                // and `blocked` moves it to `blocked` with no gate (the fold does it), so the move
                // needs a policy row for the claimant (and its sponsor), like the claimant's own
                // `state.transitioned` would. A node already gated keeps its gate (and its state),
                // and a blocked node only gains a `needs_input` gate: neither is a move.
                if release_moves_to_blocked(&p.reason) && n.gate.is_none() && n.state != "blocked" {
                    if self.policy.transition_row(&n.kind, &n.state, "blocked", role).is_none() {
                        let reason = if self.policy.transition_exists(&n.kind, &n.state, "blocked") { RejectReason::RoleNotAllowed } else { RejectReason::NoPolicyRow };
                        let hint = if p.reason == NEEDS_INPUT { "a needs_input release moves the node to blocked{human_input}; the policy has no such row for this role" } else { "a blocked release moves the node to blocked; the policy has no such row for this role" };
                        return Err(rej(reason, json!({"kind": n.kind, "from": n.state, "to": "blocked", "role": role, "hint": hint})));
                    }
                    if let Some(sr) = sponsor_role.filter(|sr| self.policy.transition_row(&n.kind, &n.state, "blocked", sr).is_none()) {
                        return Err(rej(RejectReason::SponsorNotAllowed, json!({"from": n.state, "to": "blocked", "sponsor_role": sr, "hint": "an agent may not make a move its sponsor may not"})));
                    }
                }
            }
            Payload::ClaimExpired(p) => {
                let n = node.unwrap();
                let c = n.claim.as_ref().ok_or_else(|| rej(RejectReason::StaleExpiry, json!("no live claim (already expired or released)")))?;
                if p.claim != c.claim_event {
                    return Err(rej(RejectReason::StaleExpiry, json!({"claim": p.claim, "live": c.claim_event})));
                }
                if p.lease_until != c.lease_until || received_at < c.lease_until {
                    return Err(rej(RejectReason::StaleExpiry, json!({"lease_until": c.lease_until, "received_at": received_at})));
                }
            }
            Payload::StateTransitioned(p) => {
                let n = node.unwrap();
                if p.to == "done" || p.to == "cancelled" {
                    return Err(rej(RejectReason::DoneRequiresEvidence, json!({"to": p.to, "hint": "only node.closed reaches done/cancelled"})));
                }
                if !self.policy.states.contains(&p.to) {
                    return Err(rej(RejectReason::InvalidValue, json!({"to": p.to, "states": self.policy.states, "hint": "`claimed` is not a state: the claim is a holder dimension"})));
                }
                if p.from != n.state {
                    return Err(rej(RejectReason::StaleFrom, json!({"from": p.from, "actual": n.state})));
                }
                if let Some(g) = &p.gate {
                    if p.to != "blocked" {
                        return Err(rej(RejectReason::InvalidValue, json!({"gate": g.kind, "hint": "a gate goes with to: blocked"})));
                    }
                    if !self.policy.gate_kind_ok(&g.kind) {
                        return Err(rej(RejectReason::InvalidValue, json!({"gate": g.kind, "kinds": self.policy.gates.kinds})));
                    }
                    if g.ref_.is_empty() {
                        return Err(rej(RejectReason::InvalidValue, json!("gate needs a ref")));
                    }
                    if g.kind == "enrol_agent" && !g.ref_.strip_prefix("agent:").map(org::is_hex_key).unwrap_or(false) {
                        return Err(rej(RejectReason::InvalidValue, json!({"gate": g.kind, "ref": g.ref_, "hint": "an enrol_agent gate's ref is agent:<64-hex pubkey>"})));
                    }
                }
                if n.gate.is_some() && p.from == "blocked" {
                    return Err(rej(RejectReason::GateOpen, json!({"gate": n.gate.as_ref().map(|g| &g.kind), "ref": n.gate.as_ref().map(|g| &g.ref_), "hint": "gate.cleared first"})));
                }
                // 7. transition policy row
                let row = match self.policy.transition_row(&n.kind, &p.from, &p.to, role) {
                    Some(r) => r,
                    None if self.policy.transition_exists(&n.kind, &p.from, &p.to) => {
                        return Err(rej(RejectReason::RoleNotAllowed, json!({"from": p.from, "to": p.to, "role": role})))
                    }
                    None => return Err(rej(RejectReason::NoPolicyRow, json!({"kind": n.kind, "from": p.from, "to": p.to}))),
                };
                if let Some(sr) = sponsor_role.filter(|sr| self.policy.transition_row(&n.kind, &p.from, &p.to, sr).is_none()) {
                    return Err(rej(RejectReason::SponsorNotAllowed, json!({"from": p.from, "to": p.to, "sponsor_role": sr, "hint": "an agent may not make a move its sponsor may not"})));
                }
                if row.owner_only && !self.acts_for_goal(role, &ev.pubkey, n) {
                    return Err(rej(RejectReason::RoleNotAllowed, json!({"rule": row.id, "role": role, "owner": n.owner, "hint": "the goal's owner or a steward"})));
                }
                if row.claimant_only {
                    match &n.claim {
                        Some(c) if c.holder == ev.pubkey => {}
                        Some(c) => return Err(rej(RejectReason::NotClaimant, json!({"holder": c.holder, "rule": row.id}))),
                        None => return Err(rej(RejectReason::NoLiveClaim, json!({"rule": row.id, "hint": "claim first"}))),
                    }
                }
            }
            Payload::GateCleared(p) => {
                let n = node.unwrap();
                let g = match &n.gate {
                    Some(g) if g.ref_ == p.ref_ => {
                        // an approval gate clears only once its quorum is met
                        if let Some(q) = self.policy.quorum(&g.kind) {
                            if g.approvers() < q.n as usize {
                                return Err(rej(RejectReason::ApprovalRequired, json!({"gate": g.kind, "ref": g.ref_, "approvals": g.approvers(), "quorum": q.n, "roles": q.roles, "hint": "gate.approved by the approvers first"})));
                            }
                        }
                        g
                    }
                    Some(g) => return Err(rej(RejectReason::GateMismatch, json!({"open_ref": g.ref_, "got": p.ref_}))),
                    None => return Err(rej(RejectReason::GateMismatch, json!("no open gate"))),
                };
                // a signer without the general authority of its role got here only through the
                // narrow rule of the role step (`reason: wait_ended`): it must be the live claimant,
                // and the gate a `job:` gate it opened (during this claim: a gated node cannot be
                // claimed, so a gate the claimant opened is one of this claim).
                let empty_org = OrgState::default();
                let org = v.project().map(|p| &p.org).unwrap_or(&empty_org);
                if !org::may_sign_generally(&self.policy, org, &ev.pubkey, role, "gate.cleared") {
                    let hint = "the claimant clears only a job: gate it opened, with reason wait_ended, while its claim is live";
                    match &n.claim {
                        None => return Err(rej(RejectReason::NoLiveClaim, json!({"ref": g.ref_, "last_claim_end": n.last_claim_end, "hint": hint}))),
                        Some(c) if c.holder != ev.pubkey => return Err(rej(RejectReason::NotClaimant, json!({"holder": c.holder, "ref": g.ref_, "hint": hint}))),
                        Some(_) => {}
                    }
                    if !is_job_gate_ref(&g.ref_) || g.opened_by != ev.pubkey {
                        return Err(rej(RejectReason::RoleNotAllowed, json!({"type": "gate.cleared", "role": role, "gate": g.kind, "ref": g.ref_, "opened_by": g.opened_by, "hint": hint})));
                    }
                }
            }
            // the execution vocabulary: the run's claim, the plan in force, decision before act
            Payload::Execution(p) => {
                let n = node.unwrap();
                let nodes = ExecNodes { v, policy: &self.policy, seq };
                execution::validate(&nodes, ev, p, n)?;
            }
            Payload::GateApproved(p) => {
                let n = node.unwrap();
                let g = match &n.gate {
                    Some(g) if g.ref_ == p.ref_ => g,
                    Some(g) => return Err(rej(RejectReason::GateMismatch, json!({"open_ref": g.ref_, "got": p.ref_}))),
                    None => return Err(rej(RejectReason::GateMismatch, json!("no open gate"))),
                };
                let q = self.policy.quorum(&g.kind).ok_or_else(|| rej(RejectReason::InvalidValue, json!({"gate": g.kind, "hint": "not an approval gate (org.approvals); gate.cleared clears it"})))?;
                if !q.roles.iter().any(|r| r == role) {
                    return Err(rej(RejectReason::RoleNotAllowed, json!({"gate": g.kind, "role": role, "approver_roles": q.roles})));
                }
                if g.approvals.iter().any(|a| a.by == ev.pubkey) {
                    return Err(rej(RejectReason::InvalidValue, json!({"gate": g.kind, "ref": g.ref_, "hint": "this key has approved this gate already"})));
                }
            }
            Payload::ActorEnrolled(p) => return self.validate_enrolment(v, ev, role, p, node.unwrap(), received_at, seq).map(Some),
            Payload::ProfileSet(p) => {
                // sharedcontext/1.3 (JK-b5), with the switch on: the profile's member is its key's
                if self.policy.join_keys.enabled {
                    join_keys::check_profile(v.registry_at(seq), p)?;
                }
                let next = self.validate_profile_set(v, p, seq)?;
                // with `org.directory_rules` on: no profile that leaves the log without a usable
                // steward
                if self.policy.org.directory_rules {
                    let org_after = self.org_after(v, payload, ev, seq, received_at);
                    let current = next.as_ref().map(|(_, r)| r).unwrap_or_else(|| v.registry_at(seq));
                    self.check_last_steward(v, "project.profile_set", &org_after, current, None, seq, received_at)?;
                }
                return Ok(next);
            }
            Payload::BudgetSet(p) => self.validate_budget_set(v, p)?,
            Payload::RuleSet(p) => {
                self.validate_rule_set(p)?;
                // a scoped rule that forbids every steward policy is a loss of the last
                // steward too (`usable_stewards` reads the rules through `principal_may`)
                if self.policy.org.directory_rules {
                    let org_after = self.org_after(v, payload, ev, seq, received_at);
                    self.check_last_steward(v, "project.rule_set", &org_after, v.registry_at(seq), None, seq, received_at)?;
                }
            }
            Payload::BudgetIncident(p) => {
                let known = v.project().map(|pr| pr.org.budgets.contains_key(&p.budget)).unwrap_or(false);
                if !known {
                    return Err(rej(RejectReason::InvalidValue, json!({"budget": p.budget, "hint": "an incident names a budget"})));
                }
            }
            Payload::CostRecorded(p) => self.validate_cost(v, ev, p)?,
            Payload::EvidenceAttached(p) => {
                if !["Build", "Deploy", "Operate"].contains(&p.stage.as_str()) {
                    return Err(rej(RejectReason::InvalidValue, json!({"stage": p.stage})));
                }
                if !["full", "partial"].contains(&p.coverage.as_str()) {
                    return Err(rej(RejectReason::InvalidValue, json!({"coverage": p.coverage})));
                }
                if !["exact", "bounded", "unknown"].contains(&p.confidence.as_str()) {
                    return Err(rej(RejectReason::InvalidValue, json!({"confidence": p.confidence})));
                }
                self.check_evidence_signer(v, ev, role, actor, payload, node.unwrap(), &p.run_id, seq)?;
                self.check_vcs(v, ev, node.unwrap(), &p.run_id, p.sha.as_deref())?;
            }
            Payload::FindingsSeen(p) => {
                if p.fp_scheme.is_empty() {
                    return Err(rej(RejectReason::InvalidValue, json!("fp_scheme required")));
                }
                self.check_evidence_signer(v, ev, role, actor, payload, node.unwrap(), &p.run_id, seq)?;
                self.check_vcs(v, ev, node.unwrap(), &p.run_id, p.sha.as_deref())?;
            }
            Payload::RefSet(p) => {
                if p.system.is_empty() {
                    return Err(rej(RejectReason::InvalidValue, json!("system required (github · jira · plane · …)")));
                }
                if let Some(ids) = &p.blocked_by {
                    if ids.iter().any(|i| i.is_empty()) {
                        return Err(rej(RejectReason::InvalidValue, json!({"blocked_by": ids, "hint": "external ids of the blocking items in this system, none empty"})));
                    }
                }
                // a key scoped to one repository names it (a code-host ref); any `repo`
                // given equals the node's
                let required = multirepo::key_scope(actor).is_some();
                check_event_repo(v, node.unwrap(), p.repo.as_ref(), required, "a ref signed by a key scoped to one repository names its repo")?;
            }
            Payload::AdapterSynced(p) => {
                if !["in", "out"].contains(&p.direction.as_str()) {
                    return Err(rej(RejectReason::InvalidValue, json!({"direction": p.direction})));
                }
                check_provenance(ev, &p.system, None, p.source.as_ref(), received_at)?;
            }
            Payload::ChangeExternalEvent(p) => {
                let n = node.unwrap();
                if n.kind != "change" {
                    return Err(rej(RejectReason::WrongNodeKind, json!({"kind": n.kind})));
                }
                if !EXTERNAL_EVENTS.contains(&p.event.as_str()) {
                    return Err(rej(RejectReason::InvalidValue, json!({"event": p.event})));
                }
                if p.system.is_empty() {
                    return Err(rej(RejectReason::InvalidValue, json!("system required (github · servicenow · …)")));
                }
                check_provenance(ev, &p.system, p.external_status.as_deref(), p.source.as_ref(), received_at)?;
                // required with two or more active repositories; any `repo` given equals
                // the node's
                let required = v.project().map(|pr| pr.active_repo_count() >= 2).unwrap_or(false);
                check_event_repo(v, n, p.repo.as_ref(), required, "in a project with two or more active repositories the event names its repo")?;
            }
            Payload::ExternalStateChanged(p) => {
                if p.system.is_empty() || p.to.is_empty() {
                    return Err(rej(RejectReason::InvalidValue, json!("system and to required")));
                }
                check_provenance(ev, &p.system, p.external_status.as_deref(), p.source.as_ref(), received_at)?;
            }
            Payload::GoalMeasuresSet(p) => {
                let n = node.unwrap();
                if !n.is_goal() {
                    return Err(rej(RejectReason::WrongNodeKind, json!({"kind": n.kind, "hint": "goal.measures_set names a goal"})));
                }
                if !self.acts_for_goal(role, &ev.pubkey, n) {
                    return Err(rej(RejectReason::RoleNotAllowed, json!({"role": role, "owner": n.owner, "hint": "measures are set by the goal's owner or a steward"})));
                }
                self.check_measures(&p.measures)?;
            }
            Payload::MeasureObserved(p) => {
                let n = node.unwrap();
                if !n.is_goal() {
                    return Err(rej(RejectReason::WrongNodeKind, json!({"kind": n.kind, "hint": "measure.observed names a goal"})));
                }
                if !n.measures.iter().any(|m| m.name == p.measure) {
                    return Err(rej(RejectReason::InvalidValue, json!({"measure": p.measure, "measures": n.measures.iter().map(|m| m.name.clone()).collect::<Vec<_>>(), "hint": "observe one of the goal's current measures"})));
                }
                if p.value.is_none() {
                    return Err(rej(RejectReason::InvalidValue, json!({"measure": p.measure, "hint": "value (an integer) required"})));
                }
                if p.at == 0 {
                    return Err(rej(RejectReason::InvalidValue, json!({"measure": p.measure, "hint": "at (observation time, unix seconds) required"})));
                }
            }
        }
        Ok(None)
    }

    /// Refuse an event after which no usable steward is left, when the
    /// registry in force had one (a log that never had one is not locked by this rule). "After"
    /// is every registry that is or will be in force from `seq` on: the one in force, every
    /// version scheduled behind it (`registries_pending`), and `new` (a `project.policy_set`'s
    /// own), each read with the org state as the event leaves it (`org_after`: a profile or a
    /// scoped rule changed). A steward is usable when it is unexpired and the org model lets it
    /// sign `project.policy_set` (`org::usable_stewards`).
    #[allow(clippy::too_many_arguments)]
    fn check_last_steward(&self, v: &View, x: &str, org_after: &OrgState, current: &Registry, new: Option<&Registry>, seq: u64, received_at: u64) -> Result<(), Rejected> {
        let empty = OrgState::default();
        let org_now = v.project().map(|pr| &pr.org).unwrap_or(&empty);
        let before = org::usable_stewards(&self.policy, org_now, v.registry_at(seq), received_at);
        if before.is_empty() {
            return Ok(());
        }
        let mut after: Vec<(&str, &Registry)> = vec![("in_force", current)];
        after.extend(v.registries_pending(seq).into_iter().map(|r| ("scheduled", r)));
        if let Some(n) = new {
            after.push(("this_policy", n));
        }
        for (which, reg) in after {
            if org::usable_stewards(&self.policy, org_after, reg, received_at).is_empty() {
                return Err(rej(RejectReason::LastSteward, json!({"type": x, "registry": which, "stewards_before": before.len(), "hint": "the log keeps one usable steward in every registry in force or scheduled; register or resume another first"})));
            }
        }
        Ok(())
    }

    /// The org state as `payload` (a `project.profile_set` or `project.rule_set` at `seq`) leaves
    /// it, folded on a copy of the project header.
    fn org_after(&self, v: &View, payload: &Payload, ev: &Event, seq: u64, received_at: u64) -> OrgState {
        match v.project() {
            Some(pr) => {
                let mut pr = pr.clone();
                org::fold_org(&mut pr, payload, seq, received_at, &ev.id, &ev.pubkey, ev.node_id());
                pr.org
            }
            None => OrgState::default(),
        }
    }

    /// `node.updated{patch: {covers_add: [fp…]}}` grows an open issue's `covers[]` (who:
    /// the field owner, `system` by default; open: the closed-node rule already refused a closed one).
    /// Issues only, with an `fp_scheme`; a non-empty list of non-empty fingerprints. Fingerprints
    /// already covered are no-ops; nothing is ever removed this way (`node.split`/`node.merged` move covers).
    /// With the evaluator route on: an evaluator's scope and `sha`, and one signer per run on a
    /// node, `system` too. Off, nothing is checked here.
    /// sharedcontext/1.2, with `close.issue.release_lines` set: a run's `vcs`: its shape
    /// and `on_default` against `merge_base` and the run's `sha`; `default_branch` the project's
    /// for the node's repository; `repo` the node's (required in a multi-repo project); and the
    /// same `vcs` on both events of one run (a half without one and a half with one differ).
    fn check_vcs(&self, v: &View, ev: &Event, n: &NodeState, run_id: &str, sha: Option<&str>) -> Result<(), Rejected> {
        if self.policy.close.issue.release_lines.is_none() {
            return Ok(());
        }
        let content: Value = serde_json::from_str(&ev.content).unwrap_or(Value::Null);
        let raw = content.get("vcs").filter(|x| !x.is_null());
        let vcs = match raw {
            Some(x) => Some(crate::work::release_lines::check_vcs(x, sha).map_err(|d| rej(RejectReason::InvalidValue, d))?),
            None => None,
        };
        if let Some(x) = &vcs {
            let want = crate::work::release_lines::project_default_branch(v.project(), n.repo.as_ref());
            if want.as_deref().is_some_and(|w| w != x.default_branch) {
                return Err(rej(RejectReason::InvalidValue, json!({"field": "vcs.default_branch", "hint": "the project's default branch for the node's repository", "default_branch": x.default_branch, "project": want})));
            }
            let multi = v.project().map(|p| p.repo_list().len() > 1).unwrap_or(false);
            match (&x.repo, n.repo.as_ref()) {
                (Some(r), Some(nr)) if *r != nr.key() => return Err(rej(RejectReason::InvalidValue, json!({"field": "vcs.repo", "hint": "the node's repository", "repo": r}))),
                (None, _) if multi => return Err(rej(RejectReason::InvalidValue, json!({"field": "vcs.repo", "hint": "required in a multi-repo project"}))),
                _ => {}
            }
        }
        if let Some(run) = n.runs.get(run_id) {
            if run.vcs != vcs {
                return Err(rej(RejectReason::InvalidValue, json!({"field": "vcs", "hint": "the two events of one run carry the same vcs", "run_id": run_id})));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn check_evidence_signer(&self, v: &View, ev: &Event, role: &str, actor: &Actor, payload: &Payload, n: &NodeState, run_id: &str, seq: u64) -> Result<(), Rejected> {
        if !self.policy.evaluator_route() {
            return Ok(());
        }
        if role == crate::signed::EVALUATOR_ROLE {
            evaluator::check_write(actor, payload, n)?;
        }
        let system = v.registry_at(seq).pubkeys_with_role("system").into_iter().next();
        evaluator::check_run_signer(n, run_id, &ev.pubkey, system.as_deref())
    }

    /// sharedcontext/1.4 on `node.created` (switch on): NF1, a writer outside the `native` owner's
    /// roles (or an agent whose sponsor is outside them) names `estimate` or a non-empty
    /// `attributes` (`field_not_owned`, `sponsor_not_allowed`); then NF2 and NF3, each attribute
    /// against the keys in force at `seq` (`invalid_value`).
    fn check_node_fields_created(&self, v: &View, content: &str, role: &str, sponsor_role: Option<&str>, seq: u64) -> Result<(), Rejected> {
        let names = node_fields::created_names(content);
        if names.is_empty() {
            return Ok(());
        }
        let owners = self.policy.owner_roles.get(node_fields::NATIVE_OWNER).cloned().unwrap_or_default();
        if !owners.iter().any(|r| r == role) {
            return Err(rej(RejectReason::FieldNotOwned, json!({"fields": names, "role": role, "owner_roles": owners, "hint": "estimate and attributes are native-only: no adapter or system key writes them"})));
        }
        if let Some(sr) = sponsor_role.filter(|sr| !owners.iter().any(|r| r == sr)) {
            return Err(rej(RejectReason::SponsorNotAllowed, json!({"fields": names, "sponsor_role": sr, "owner_roles": owners, "hint": "an agent may not write a field its sponsor may not"})));
        }
        let attributes = node_fields::created_attributes(content);
        if !attributes.is_empty() {
            node_fields::check_sets(&attributes, &node_fields::specs_in_force(v.project(), &self.policy.node_attributes, seq))?;
        }
        Ok(())
    }

    fn check_covers_add(&self, n: &NodeState, val: &Value) -> Result<(), Rejected> {
        if n.kind != "issue" {
            return Err(rej(RejectReason::WrongNodeKind, json!({"field": COVERS_ADD, "kind": n.kind, "hint": "only an issue covers findings"})));
        }
        if n.fp_scheme.is_none() {
            return Err(rej(RejectReason::InvalidValue, json!({"field": COVERS_ADD, "hint": "the issue has no fp_scheme"})));
        }
        let ok = val.as_array().map(|a| !a.is_empty() && a.iter().all(|x| x.as_str().map(|s| !s.is_empty()).unwrap_or(false))).unwrap_or(false);
        if !ok {
            return Err(rej(RejectReason::InvalidValue, json!({"field": COVERS_ADD, "got": val, "hint": "a non-empty array of finding fingerprints"})));
        }
        Ok(())
    }

    /// Whether `pubkey`'s rate bucket has a token at `received_at` (system exempt; a key never seen
    /// has a full bucket). Read only: the token is taken on commit.
    pub(crate) fn rate_ok(&self, pubkey: &str, actor: &Actor, received_at: u64) -> bool {
        actor.role == "system"
            || match self.buckets.get(pubkey) {
                Some(b) => b.peek(received_at),
                None => actor.limits.events_per_min >= 1,
            }
    }

    // ---- org model ----------------------------------------------------------------------------

    fn check_org_id(&self, what: &str, id: &str) -> Result<(), Rejected> {
        if id.is_empty() || id.len() > MAX_ORG_ID_BYTES {
            return Err(rej(RejectReason::InvalidValue, json!({what: id, "hint": format!("{what}: 1..={MAX_ORG_ID_BYTES} bytes")})));
        }
        Ok(())
    }

    /// Profile fields: directory ids bounded, lifecycle and trust from their lists; flags and trust
    /// only on an agent.
    fn check_profile_fields(&self, f: &ProfileFields, agent: bool) -> Result<(), Rejected> {
        for (what, v) in [("org", f.org.as_deref()), ("member_id", f.member_id.as_deref()), ("role", f.role.as_deref())] {
            if let Some(v) = v {
                self.check_org_id(what, v)?;
            }
        }
        for t in &f.teams {
            self.check_org_id("team", t)?;
        }
        if let Some(l) = &f.lifecycle {
            if !LIFECYCLES.contains(&l.as_str()) {
                return Err(rej(RejectReason::InvalidValue, json!({"lifecycle": l, "lifecycles": LIFECYCLES})));
            }
        }
        if let Some(t) = &f.trust {
            if !TRUST_LEVELS.contains(&t.as_str()) {
                return Err(rej(RejectReason::InvalidValue, json!({"trust": t, "trust_levels": TRUST_LEVELS})));
            }
        }
        if !agent && (f.flags.is_some() || f.trust.is_some()) {
            return Err(rej(RejectReason::InvalidValue, json!({"hint": "flags and trust belong to an agent's profile"})));
        }
        Ok(())
    }

    /// A human sponsor registered at `seq`, not expired at `received_at` (when given).
    fn check_human_sponsor(&self, v: &View, sponsor: &str, seq: u64, received_at: Option<u64>) -> Result<(), Rejected> {
        let s = v.registry_at(seq).get(sponsor).ok_or_else(|| rej(RejectReason::InvalidValue, json!({"sponsor": sponsor, "hint": "the sponsor is a registered person or steward"})))?;
        if !matches!(s.role.as_str(), "person" | "steward") {
            return Err(rej(RejectReason::InvalidValue, json!({"sponsor": sponsor, "role": s.role, "hint": "an agent's sponsor is a human: role person or steward"})));
        }
        if let (Some(exp), Some(t)) = (s.expires_at, received_at) {
            if t >= exp {
                return Err(rej(RejectReason::SponsorNotAllowed, json!({"sponsor": sponsor, "expires_at": exp})));
            }
        }
        Ok(())
    }

    /// `actor.enrolled`: a new agent key, a human sponsor, a cleared
    /// `enrol_agent` approval (ref `agent:<pubkey>`) on this node, signed by a steward, by the
    /// sponsor, or by an agent of the sponsor's with the `enrol_agents` flag. The agent never
    /// out-ranks its sponsor: its role is `agent`. Returns the registry version it creates.
    #[allow(clippy::too_many_arguments)]
    fn validate_enrolment(&self, v: &View, ev: &Event, role: &str, p: &ActorEnrolled, n: &NodeState, received_at: u64, seq: u64) -> Result<(u64, Registry), Rejected> {
        if !org::is_hex_key(&p.pubkey) {
            return Err(rej(RejectReason::InvalidValue, json!({"pubkey": p.pubkey, "hint": "a 64-hex x-only key"})));
        }
        let reg = v.registry_at(seq);
        if reg.get(&p.pubkey).is_some() {
            return Err(rej(RejectReason::InvalidValue, json!({"pubkey": p.pubkey, "hint": "already registered"})));
        }
        if p.sponsor == p.pubkey {
            return Err(rej(RejectReason::InvalidValue, json!({"sponsor": p.sponsor, "hint": "an agent does not sponsor itself"})));
        }
        self.check_human_sponsor(v, &p.sponsor, seq, Some(received_at))?;
        self.check_org_id("label", &p.label)?;
        if let Some(st) = &p.stage {
            if !crate::signed::STAGES.contains(&st.as_str()) {
                return Err(rej(RejectReason::InvalidValue, json!({"stage": st, "stages": crate::signed::STAGES})));
            }
        }
        if let Some(f) = &p.profile {
            self.check_profile_fields(f, true)?;
        }
        let empty_org = OrgState::default();
        let org = v.project().map(|pr| &pr.org).unwrap_or(&empty_org);
        let signer_ok = match role {
            "steward" => true,
            "person" => ev.pubkey == p.sponsor,
            "agent" => org.profile(&ev.pubkey).and_then(|x| x.flags).map(|f| f.enrol_agents).unwrap_or(false) && reg.get(&ev.pubkey).and_then(|a| a.owner.as_deref()) == Some(p.sponsor.as_str()),
            _ => false,
        };
        if !signer_ok {
            return Err(rej(RejectReason::RoleNotAllowed, json!({"role": role, "hint": "a steward, the sponsor, or an agent of the sponsor's with the enrol_agents flag enrols an agent"})));
        }
        let want = org::enrol_ref(&p.pubkey);
        if !n.gate_history.iter().any(|g| g.kind == "enrol_agent" && g.ref_ == want && g.cleared_seq.is_some()) {
            return Err(rej(RejectReason::ApprovalRequired, json!({"node": n.id, "gate": "enrol_agent", "ref": want, "hint": "open an enrol_agent gate with this ref on the node and have it approved"})));
        }
        // sharedcontext/1.3 (JK-b4), with the switch on: the agent's member is never its sponsor's,
        // and a member keeps one user
        if self.policy.join_keys.enabled {
            join_keys::check_enrolled(reg, p, join_keys::enrolled_user_id(&ev.content).as_deref())?;
        }
        let mut next = reg.clone();
        let entry = self.enrolled_entry(reg, p, &ev.content);
        next.insert(p.pubkey.clone(), entry);
        Ok((seq + 1, next))
    }

    /// The registry entry an `actor.enrolled` adds; with `join_keys.enabled`, with its member id,
    /// user id and its sponsor's member id (JK-b4), from the registry in force at its seq.
    fn enrolled_entry(&self, reg: &Registry, p: &ActorEnrolled, content: &str) -> crate::signed::Actor {
        let base = org::enrolled_actor(p);
        if self.policy.join_keys.enabled {
            join_keys::enrolled_entry(base, reg, p, join_keys::enrolled_user_id(content).as_deref())
        } else {
            base
        }
    }

    /// `project.profile_set` (steward): a registered person or agent; an agent's profile names a
    /// human sponsor, and a new one becomes the registry owner from the next seq.
    fn validate_profile_set(&self, v: &View, p: &ProfileSet, seq: u64) -> Result<Option<(u64, Registry)>, Rejected> {
        let reg = v.registry_at(seq);
        let a = reg.get(&p.pubkey).ok_or_else(|| rej(RejectReason::InvalidValue, json!({"pubkey": p.pubkey, "hint": "a profile is set for a registered member"})))?;
        let want = match a.role.as_str() {
            "agent" => "agent",
            "person" | "steward" => "person",
            other => return Err(rej(RejectReason::InvalidValue, json!({"pubkey": p.pubkey, "role": other, "hint": "profiles are for directory members: persons and agents"}))),
        };
        if p.kind != want {
            return Err(rej(RejectReason::InvalidValue, json!({"kind": p.kind, "expected": want, "role": a.role})));
        }
        self.check_profile_fields(&p.fields, want == "agent")?;
        if let Some(r) = &p.reason {
            if r.len() > MAX_BODY_BYTES {
                return Err(rej(RejectReason::BodyTooLarge, json!({"max": MAX_BODY_BYTES})));
            }
        }
        if want != "agent" {
            if p.sponsor.is_some() {
                return Err(rej(RejectReason::InvalidValue, json!({"hint": "only an agent has a sponsor"})));
            }
            return Ok(None);
        }
        let sponsor = p.sponsor.as_deref().ok_or_else(|| rej(RejectReason::InvalidValue, json!({"hint": "an agent's profile names its human sponsor"})))?;
        if sponsor == p.pubkey {
            return Err(rej(RejectReason::InvalidValue, json!({"sponsor": sponsor, "hint": "an agent does not sponsor itself"})));
        }
        self.check_human_sponsor(v, sponsor, seq, None)?;
        if a.owner.as_deref() == Some(sponsor) {
            return Ok(None);
        }
        let mut next = reg.clone();
        if let Some(x) = next.actors.get_mut(&p.pubkey) {
            x.owner = Some(sponsor.to_string());
        }
        Ok(Some((seq + 1, next)))
    }

    fn validate_budget_set(&self, v: &View, p: &BudgetSet) -> Result<(), Rejected> {
        self.check_org_id("id", &p.id)?;
        if !BUDGET_SCOPES.contains(&p.scope.kind.as_str()) {
            return Err(rej(RejectReason::InvalidValue, json!({"scope": p.scope, "scopes": BUDGET_SCOPES})));
        }
        self.check_org_id("scope.id", &p.scope.id)?;
        match p.scope.kind.as_str() {
            "project" if v.project_id() != Some(p.scope.id.as_str()) => return Err(rej(RejectReason::InvalidValue, json!({"scope": p.scope, "hint": "a project budget names this project"}))),
            "goal" if !v.node(&p.scope.id).map(|g| g.is_goal()).unwrap_or(false) => return Err(rej(RejectReason::InvalidValue, json!({"scope": p.scope, "hint": "a goal budget names a goal node"}))),
            "agent" if !org::is_hex_key(&p.scope.id) => return Err(rej(RejectReason::InvalidValue, json!({"scope": p.scope, "hint": "an agent budget names an agent key"}))),
            _ => {}
        }
        if !BUDGET_METRICS.contains(&p.metric.as_str()) {
            return Err(rej(RejectReason::InvalidValue, json!({"metric": p.metric, "metrics": BUDGET_METRICS})));
        }
        if !BUDGET_WINDOWS.contains(&p.window.as_str()) {
            return Err(rej(RejectReason::InvalidValue, json!({"window": p.window, "windows": BUDGET_WINDOWS})));
        }
        if !p.amount.map(|a| a >= 0).unwrap_or(false) {
            return Err(rej(RejectReason::InvalidValue, json!({"amount": p.amount, "hint": "a non-negative integer in the metric's unit"})));
        }
        if let Some(w) = p.warn_percent {
            if !(1..=100).contains(&w) {
                return Err(rej(RejectReason::InvalidValue, json!({"warn_percent": w, "hint": "1..=100"})));
            }
        }
        if let Some(u) = &p.unpriced {
            if !["block", "allow"].contains(&u.as_str()) {
                return Err(rej(RejectReason::InvalidValue, json!({"unpriced": u, "hint": "block · allow"})));
            }
        }
        Ok(())
    }

    fn validate_rule_set(&self, p: &RuleSet) -> Result<(), Rejected> {
        self.check_org_id("id", &p.id)?;
        if !RULE_SCOPES.contains(&p.scope.kind.as_str()) {
            return Err(rej(RejectReason::InvalidValue, json!({"scope": p.scope, "scopes": RULE_SCOPES})));
        }
        self.check_org_id("scope.id", &p.scope.id)?;
        if !RULE_EFFECTS.contains(&p.effect.as_str()) {
            return Err(rej(RejectReason::InvalidValue, json!({"effect": p.effect, "effects": RULE_EFFECTS})));
        }
        if p.actions.is_empty() {
            return Err(rej(RejectReason::InvalidValue, json!({"hint": "a rule names at least one event type"})));
        }
        for a in &p.actions {
            let known = KNOWN_TYPES.contains(&a.as_str()) || (a == "*" && p.effect == "forbid");
            if !known {
                return Err(rej(RejectReason::InvalidValue, json!({"action": a, "hint": "a known event type (`*` only in a forbid)"})));
            }
            if p.effect == "permit" && !self.policy.grantable(a) {
                return Err(rej(RejectReason::InvalidValue, json!({"action": a, "hint": "a permit grants only types a person or an agent may sign (never system, steward or adapter powers)"})));
            }
        }
        Ok(())
    }

    /// `cost.recorded` (system): a known unit and billing type, a non-negative amount, the `c` tag
    /// derived from `idempotency_key`, `node` equal to the `n` tag, `goal` a goal node.
    fn validate_cost(&self, v: &View, ev: &Event, p: &CostRecorded) -> Result<(), Rejected> {
        if !org::is_hex_key(&p.agent) {
            return Err(rej(RejectReason::InvalidValue, json!({"agent": p.agent, "hint": "the agent's 64-hex key"})));
        }
        if !p.amount.map(|a| a >= 0).unwrap_or(false) {
            return Err(rej(RejectReason::InvalidValue, json!({"amount": p.amount, "hint": "a non-negative integer in `unit`"})));
        }
        if !BUDGET_METRICS.contains(&p.unit.as_str()) {
            return Err(rej(RejectReason::InvalidValue, json!({"unit": p.unit, "units": BUDGET_METRICS})));
        }
        if p.unpriced && p.unit == "billed_cents" {
            return Err(rej(RejectReason::InvalidValue, json!({"hint": "an unpriced report carries usage (tokens, compute minutes), not billed cents"})));
        }
        if !BILLING_TYPES.contains(&p.billing_type.as_str()) {
            return Err(rej(RejectReason::InvalidValue, json!({"billing_type": p.billing_type, "billing_types": BILLING_TYPES})));
        }
        self.check_org_id("provider", &p.provider)?;
        self.check_org_id("biller", &p.biller)?;
        if p.idempotency_key.is_empty() || p.idempotency_key.len() > 256 {
            return Err(rej(RejectReason::InvalidValue, json!({"hint": "idempotency_key: 1..=256 bytes"})));
        }
        let want = org::cost_client_id(&p.idempotency_key);
        if ev.client_id() != Some(want.as_str()) {
            return Err(rej(RejectReason::InvalidValue, json!({"c": ev.client_id(), "expected": want, "hint": "the c tag of a cost is derived from idempotency_key, so a repeated report dedupes"})));
        }
        if p.node.as_deref() != ev.node_id() {
            return Err(rej(RejectReason::InvalidValue, json!({"node": p.node, "n": ev.node_id(), "hint": "a cost's node is its n tag"})));
        }
        if let Some(g) = &p.goal {
            if !v.node(g).map(|n| n.is_goal()).unwrap_or(false) {
                return Err(rej(RejectReason::InvalidValue, json!({"goal": g, "hint": "a goal node"})));
            }
        }
        for (what, x) in [("job", p.job.as_deref()), ("session", p.session.as_deref())] {
            if let Some(x) = x {
                self.check_org_id(what, x)?;
            }
        }
        Ok(())
    }

    // ---- goals ----------------------------------------------------------------------------

    /// The signer may act on this goal: a `goals.manage_roles` role (steward), or its owner.
    fn acts_for_goal(&self, role: &str, pubkey: &str, goal: &NodeState) -> bool {
        self.policy.goal_manager(role) || goal.owner.as_deref() == Some(pubkey)
    }

    fn validate_goal_create(&self, v: &View, ev: &Event, role: &str, p: &NodeCreated, seq: u64) -> Result<(), Rejected> {
        let owner = p.owner.as_deref().filter(|o| !o.is_empty());
        self.check_goal_owner(v, owner, seq)?;
        if !(self.policy.goal_manager(role) || owner == Some(ev.pubkey.as_str())) {
            return Err(rej(RejectReason::RoleNotAllowed, json!({"role": role, "hint": "a goal is created by its owner or a steward"})));
        }
        self.check_horizon(p.horizon)?;
        self.check_weight(p.weight)?;
        self.check_measures(&p.measures)
    }

    /// A goal's owner is a registered person principal (`goals.owner_roles`) at this seq.
    fn check_goal_owner(&self, v: &View, owner: Option<&str>, seq: u64) -> Result<(), Rejected> {
        let owner = owner.ok_or_else(|| rej(RejectReason::InvalidValue, json!({"owner": null, "hint": "a goal needs an owner (a person principal's pubkey)"})))?;
        let owner_role = v.registry_at(seq).get(owner).map(|a| a.role.clone());
        if !owner_role.as_ref().map(|r| self.policy.goals.owner_roles.contains(r)).unwrap_or(false) {
            return Err(rej(RejectReason::InvalidValue, json!({"owner": owner, "owner_role": owner_role, "owner_roles": self.policy.goals.owner_roles, "hint": "a goal's owner is a registered person principal"})));
        }
        Ok(())
    }

    fn check_horizon(&self, h: Option<Horizon>) -> Result<(), Rejected> {
        match h {
            Some(h) if h.from < h.to => Ok(()),
            other => Err(rej(RejectReason::InvalidValue, json!({"horizon": other, "hint": "horizon {from, to}: unix seconds, from < to"}))),
        }
    }

    fn check_weight(&self, w: Option<i64>) -> Result<(), Rejected> {
        let gp = &self.policy.goals;
        match w {
            Some(w) if w >= gp.weight_min && w <= gp.weight_max => Ok(()),
            other => Err(rej(RejectReason::InvalidValue, json!({"weight": other, "min": gp.weight_min, "max": gp.weight_max, "hint": "weight is an integer within the policy bounds"}))),
        }
    }

    fn check_measures(&self, ms: &[Measure]) -> Result<(), Rejected> {
        let mut names: BTreeSet<&str> = BTreeSet::new();
        for m in ms {
            if m.name.is_empty() || !names.insert(m.name.as_str()) {
                return Err(rej(RejectReason::InvalidValue, json!({"measure": m.name, "hint": "measure names are non-empty and unique"})));
            }
            if m.target.is_none() {
                return Err(rej(RejectReason::InvalidValue, json!({"measure": m.name, "hint": "target (an integer) required"})));
            }
            if m.unit.is_empty() || m.source.is_empty() {
                return Err(rej(RejectReason::InvalidValue, json!({"measure": m.name, "hint": "unit and source required"})));
            }
            if let Some(d) = &m.direction {
                if !MEASURE_DIRECTIONS.contains(&d.as_str()) {
                    return Err(rej(RejectReason::InvalidValue, json!({"measure": m.name, "direction": d, "directions": MEASURE_DIRECTIONS})));
                }
            }
        }
        Ok(())
    }

    /// A goal's close: the goal's owner or a steward, `{outcome: done·cancelled, reason}`; never
    /// the system; optionally gated on measures met (`goals.goal_close_requires_measures_met`).
    fn validate_goal_close(&self, role: &str, pubkey: &str, p: &NodeClosed, n: &NodeState) -> Result<(), Rejected> {
        if role == "system" {
            return Err(rej(RejectReason::RoleNotAllowed, json!({"role": role, "hint": "the system never closes a goal; its owner or a steward does"})));
        }
        if !self.acts_for_goal(role, pubkey, n) {
            return Err(rej(RejectReason::RoleNotAllowed, json!({"role": role, "owner": n.owner, "hint": "a goal is closed by its owner or a steward"})));
        }
        if !GOAL_OUTCOMES.contains(&p.outcome.as_str()) {
            return Err(rej(RejectReason::InvalidValue, json!({"outcome": p.outcome, "outcomes": GOAL_OUTCOMES})));
        }
        if p.evidence.is_some() || p.override_.is_some() || p.unverified.is_some() || (p.outcome == "done" && p.cancel.is_some()) {
            return Err(rej(RejectReason::InvalidValue, json!({"hint": "a goal closes with {outcome: done|cancelled, reason} (cancelled may carry cancel{reason}); no evidence, override or unverified"})));
        }
        let reason = p.reason.as_deref().or(p.cancel.as_ref().map(|c| c.reason.as_str())).unwrap_or("");
        if reason.trim().is_empty() {
            return Err(rej(RejectReason::InvalidValue, json!({"hint": "a goal's close needs a reason"})));
        }
        if p.outcome == "done" && self.policy.goals.goal_close_requires_measures_met {
            let unmet = goals::unmet_measures(n);
            if !unmet.is_empty() {
                return Err(rej(RejectReason::CloseRuleUnmet, json!({"unmet": "measures_not_met", "measures": unmet, "hint": "policy goals.goal_close_requires_measures_met"})));
            }
        }
        Ok(())
    }

    /// Who may sign which close, and whether the rule holds.
    fn validate_close(&self, v: &View, params: &PolicyParams, role: &str, pubkey: &str, p: &NodeClosed, n: &NodeState) -> Result<(), Rejected> {
        if n.is_goal() {
            return self.validate_goal_close(role, pubkey, p, n);
        }
        if !OUTCOMES.contains(&p.outcome.as_str()) {
            return Err(rej(RejectReason::InvalidValue, json!({"outcome": p.outcome})));
        }
        let modes = [p.evidence.is_some(), p.override_.is_some(), p.cancel.is_some(), p.unverified.is_some()].iter().filter(|b| **b).count();
        if modes != 1 {
            return Err(rej(RejectReason::InvalidValue, json!("exactly one of evidence | override | cancel | unverified")));
        }
        let cp = &self.policy.close;
        match p.outcome.as_str() {
            "done" => {
                if n.kind == "epic" {
                    return Err(rej(RejectReason::PolicyForbids, json!("epics are never closed directly; epic_status is derived")));
                }
                if let Some(o) = &p.override_ {
                    if !cp.override_roles.iter().any(|r| r == role) {
                        return Err(rej(RejectReason::DoneRequiresEvidence, json!({"role": role, "hint": "override is steward only"})));
                    }
                    if o.policy_clause.is_empty() {
                        return Err(rej(RejectReason::InvalidValue, json!("override needs policy_clause")));
                    }
                    return Ok(());
                }
                if p.cancel.is_some() {
                    return Err(rej(RejectReason::DoneRequiresEvidence, json!("done cannot be reached with cancel{}")));
                }
                if let Some(u) = &p.unverified {
                    if !self.policy.mode_b() {
                        return Err(rej(RejectReason::DoneRequiresEvidence, json!({"hint": "done(unverified) needs policy external.state_changed_mode = done_unverified"})));
                    }
                    if !cp.unverified_roles.iter().any(|r| r == role) {
                        return Err(rej(RejectReason::DoneRequiresEvidence, json!({"role": role, "hint": "unverified close is system only"})));
                    }
                    if !self.policy.external.done_states.iter().any(|s| s == &u.external_state) {
                        return Err(rej(RejectReason::CloseRuleUnmet, json!({"unmet": "external_state_not_done", "state": u.external_state})));
                    }
                    return Ok(());
                }
                let evd = p.evidence.as_ref().unwrap();
                match n.kind.as_str() {
                    "issue" | "change" => {
                        if role != "system" {
                            return Err(rej(RejectReason::DoneRequiresEvidence, json!({"role": role, "hint": "node.closed{evidence} is system only"})));
                        }
                        self.eval_close(v, n, &evd.run_id).map_err(|unmet| rej(RejectReason::CloseRuleUnmet, unmet))?;
                    }
                    _ => {
                        // task / subtask: v1 never creates these; minimal rule = children terminal
                        if !cp.task_done_roles.iter().any(|r| r == role) && role != "system" {
                            return Err(rej(RejectReason::RoleNotAllowed, json!({"role": role})));
                        }
                        let open: Vec<&String> = n.children.iter().filter(|c| v.is_terminal(c).map(|t| !t).unwrap_or(false)).collect();
                        if !open.is_empty() {
                            return Err(rej(RejectReason::CloseRuleUnmet, json!({"unmet": "open_children", "open_children": open})));
                        }
                    }
                }
            }
            "cancelled" | "duplicate" => {
                if p.cancel.is_none() {
                    return Err(rej(RejectReason::InvalidValue, json!("cancelled/duplicate need cancel{reason}")));
                }
                if !cp.cancel_roles.iter().any(|r| r == role) {
                    return Err(rej(RejectReason::RoleNotAllowed, json!({"role": role})));
                }
                if n.kind == "epic" && role != "steward" {
                    return Err(rej(RejectReason::RoleNotAllowed, json!("epic cancel is steward only")));
                }
                if n.kind == "issue" && p.outcome == "cancelled" && !n.covers.is_empty() {
                    return Err(rej(RejectReason::HasLiveCovers, json!({"covers": n.covers.len(), "hint": "merge as duplicate or split instead"})));
                }
                if n.kind == "change" && role != "system" && role != "steward" {
                    if !(params.creator_cancels_without_pr && role == "agent" && p.outcome == "cancelled") {
                        return Err(rej(RejectReason::RoleNotAllowed, json!("a change is cancelled by the system on an external `closed` event, or by the steward")));
                    }
                    self.validate_own_change_cancel(pubkey, p, n)?;
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    /// sharedcontext/1.11, with `creator_cancels_without_pr` on: an agent cancels a change only when
    /// its own key created it, no pull request was ever reported on it (a `pr`, or any
    /// `change.external_event`: an adapter may report one without `pr`), and `cancel.reason` is one
    /// of the closed set.
    fn validate_own_change_cancel(&self, pubkey: &str, p: &NodeClosed, n: &NodeState) -> Result<(), Rejected> {
        if n.created_by != pubkey {
            return Err(rej(RejectReason::RoleNotAllowed, json!({"unmet": "not_the_creator", "created_by": n.created_by, "hint": "an agent cancels only a change its own key created; the steward cancels any"})));
        }
        if n.pr.is_some() || !n.external_events.is_empty() {
            return Err(rej(RejectReason::RoleNotAllowed, json!({"unmet": "change_has_pull_request", "hint": "a change with a pull request is cancelled by the system on an external `closed` event, or by the steward"})));
        }
        let reason = p.cancel.as_ref().map(|c| c.reason.as_str()).unwrap_or("");
        if !OWN_CHANGE_CANCEL_REASONS.contains(&reason) {
            return Err(rej(RejectReason::InvalidValue, json!({"cancel.reason": reason, "reasons": OWN_CHANGE_CANCEL_REASONS, "hint": "free text goes in `reason`, beside `cancel`"})));
        }
        Ok(())
    }

    /// The close rule for one run against `v`. Returns the evidence to put in `node.closed`, or the
    /// first unmet condition as data. A qualifying run for an issue is the pair (`findings.seen`,
    /// `evidence.attached`) sharing `run_id`.
    fn eval_close(&self, v: &View, n: &NodeState, run_id: &str) -> Result<CloseEvidence, Value> {
        match n.kind.as_str() {
            "issue" => {
                let rule = &self.policy.close.issue;
                let run = n.runs.get(run_id).ok_or_else(|| json!({"unmet": "no_findings_seen_for_run", "run_id": run_id}))?;
                self.run_counts(v, run_id, run)?;
                if run.fp_scheme.is_none() {
                    return Err(json!({"unmet": "no_findings_seen_for_run", "run_id": run_id, "hint": "evidence.attached alone is not a run observation"}));
                }
                if run.fp_scheme != n.fp_scheme {
                    return Err(json!({"unmet": "fp_scheme_mismatch", "run": run.fp_scheme, "issue": n.fp_scheme}));
                }
                let evd = run.evidence.as_ref().ok_or_else(|| json!({"unmet": "no_evidence_attached_for_run", "run_id": run_id, "hint": "stage/coverage/confidence come from evidence.attached"}))?;
                if !rule.stages.contains(&evd.stage) {
                    return Err(json!({"unmet": "stage_not_in_policy", "stage": evd.stage, "allowed": rule.stages}));
                }
                if !rule.coverage.contains(&evd.coverage) {
                    return Err(json!({"unmet": "coverage_not_full", "coverage": evd.coverage}));
                }
                if !rule.confidence.contains(&evd.confidence) {
                    return Err(json!({"unmet": "confidence_not_sufficient", "confidence": evd.confidence, "hint": "never pass by absence"}));
                }
                if n.covers.is_empty() {
                    return Err(json!({"unmet": "no_covers", "hint": "an issue without covers has nothing a run can show gone; cancel it"}));
                }
                let still: Vec<&String> = n.covers.iter().filter(|fp| !run.gone.contains(*fp)).collect();
                if !still.is_empty() {
                    return Err(json!({"unmet": "covers_not_all_gone", "still": still, "run_id": run_id}));
                }
                // a run observed before the last reopen cannot prove the re-fix
                if let Some(r) = n.reopens.last() {
                    if run.first_seq <= r.seq {
                        return Err(json!({"unmet": "run_predates_reopen", "run_id": run_id, "run_seq": run.first_seq, "reopen_seq": r.seq}));
                    }
                }
                // sharedcontext/1.2: only a run on the default branch closes
                if let Some(rl) = &rule.release_lines {
                    crate::work::release_lines::close_check(rl, run.vcs.as_ref(), run_id)?;
                }
                if rule.require_linked_changes_done {
                    // open linked changes hold the close; terminal ones (done or cancelled) do not
                    let not_done: Vec<String> = v.linked_changes(n).into_iter().filter(|c| v.node(c).map(|cn| !cn.is_closed()).unwrap_or(true)).collect();
                    if !not_done.is_empty() {
                        return Err(json!({"unmet": "linked_changes_not_done", "changes": not_done}));
                    }
                }
                Ok(CloseEvidence { run_id: run_id.to_string(), record_digest: evd.record_digest.clone(), sha: run.sha.clone(), facts_digest: None, rules_digest: None, covered: n.covers.iter().cloned().collect(), vcs: run.vcs.clone().map(Box::new) })
            }
            "change" => {
                let rule = &self.policy.close.change;
                if rule.require_merged && n.pr_status.as_deref() != Some("merged") && !n.has_merged() {
                    return Err(json!({"unmet": "pr_not_merged", "pr_status": n.pr_status}));
                }
                let run = n.runs.get(run_id).ok_or_else(|| json!({"unmet": "no_evidence_attached_for_run", "run_id": run_id}))?;
                self.run_counts(v, run_id, run)?;
                let evd = run.evidence.as_ref().ok_or_else(|| json!({"unmet": "no_evidence_attached_for_run", "run_id": run_id}))?;
                if rule.require_evidence_on_head_or_merge_sha {
                    let ok = evd.sha.is_some() && (evd.sha == n.head_sha || evd.sha == n.merge_sha);
                    if !ok {
                        return Err(json!({"unmet": "evidence_sha_mismatch", "evidence_sha": evd.sha, "head_sha": n.head_sha, "merge_sha": n.merge_sha}));
                    }
                }
                if rule.forbid_verdicts.iter().any(|v| v == "deviation") && evd.deviations > 0 {
                    return Err(json!({"unmet": "deviations_on_acceptance", "deviations": evd.deviations}));
                }
                Ok(CloseEvidence { run_id: run_id.to_string(), record_digest: evd.record_digest.clone(), sha: evd.sha.clone(), facts_digest: None, rules_digest: None, covered: vec![], vcs: None })
            }
            other => Err(json!({"unmet": "kind_has_no_run_close", "kind": other})),
        }
    }

    /// With the evaluator route: only a counting run closes (its signer at the seq that paired it
    /// is `system` or an evaluator at a counting stage). Always true with the route off.
    fn run_counts(&self, v: &View, run_id: &str, run: &crate::work::fold::RunObs) -> Result<(), Value> {
        let at = run.paired_seq.unwrap_or(run.first_seq);
        if evaluator::counts(&self.policy, v.registry_at(at), run) {
            Ok(())
        } else {
            Err(json!({"unmet": "run_does_not_count", "run_id": run_id, "signer": run.signer, "hint": "only system runs and evaluator runs at a counting stage close or reopen"}))
        }
    }

    /// The close rule for one run against the committed state. Returns the evidence to put in
    /// `node.closed`, or the first unmet condition as data.
    pub fn evaluate_close(&self, n: &NodeState, run_id: &str) -> Result<CloseEvidence, Value> {
        let b = Batch::new();
        self.eval_close(&self.view(&b), n, run_id)
    }

    /// The run that would close the node now (latest qualifying), for `close` without a run id and
    /// for the reactions.
    pub fn best_closing_run(&self, n: &NodeState) -> Option<String> {
        let b = Batch::new();
        self.best_run(&self.view(&b), n)
    }

    fn best_run(&self, v: &View, n: &NodeState) -> Option<String> {
        n.runs.keys().rev().find(|r| self.eval_close(v, n, r).is_ok()).cloned()
    }

    // ---- system events: signing, reactions, sweeper -------------------------------------

    /// Build a system event signed with the service's key (or a placeholder in `for_tests` logs).
    /// `client_id` is deterministic so a replay dedupes by idempotency.
    pub fn system_event(&self, x: &str, node: Option<&str>, client_id: &str, content: Value, at: u64, extra_tags: &[(&str, &str)]) -> Option<Event> {
        let project = self.project_id()?;
        self.make_system_event(project, x, node, client_id, content, at, extra_tags)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_system_event(&self, project: &str, x: &str, node: Option<&str>, client_id: &str, content: Value, at: u64, extra_tags: &[(&str, &str)]) -> Option<Event> {
        let sys = self.system_pubkey.as_deref()?;
        let mut b = EventBuilder::new(sys, at, x, project, client_id).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        for (k, v) in extra_tags {
            b = b.tag(k, v);
        }
        match &self.system_signer {
            Some(s) => Some(b.sign(s.secret())),
            None if self.placeholder_system_sigs => Some(b.sig("placeholder:system-test-log").build()),
            None => None,
        }
    }

    /// A system event for the project as `batch` sees it (the project may be created in the batch).
    #[allow(clippy::too_many_arguments)]
    fn system_event_in(&self, batch: &Batch, x: &str, node: Option<&str>, client_id: &str, content: Value, at: u64, extra_tags: &[(&str, &str)]) -> Option<Event> {
        let project = self.view(batch).project_id()?.to_string();
        self.make_system_event(&project, x, node, client_id, content, at, extra_tags)
    }

    /// Whether the log can append system events (it holds the system key, or is a test log).
    pub fn can_sign_system(&self) -> bool {
        self.project_id().is_some() && self.can_sign()
    }

    fn can_sign(&self) -> bool {
        self.system_pubkey.is_some() && (self.system_signer.is_some() || self.placeholder_system_sigs)
    }

    fn append_system(&mut self, batch: &mut Batch, ev: Option<Event>, at: u64) -> Vec<StoredEvent> {
        let Some(ev) = ev else { return vec![] };
        match self.stage_with(batch, &serde_json::to_string(&ev).unwrap(), at, true) {
            Ok(Appended::New { seq, mut reactions, .. }) => {
                let mut out: Vec<StoredEvent> = self.view(batch).event(seq).into_iter().collect();
                out.append(&mut reactions);
                out
            }
            _ => vec![],
        }
    }

    /// Service reactions after an accepted event (not part of the fold; each is a signed system
    /// event that goes through the same validation):
    /// - `findings.seen` naming a covered fp on a done issue → `node.reopened{regression}`
    /// - `findings.seen` / `evidence.attached` on an open issue or change → `node.closed{done,
    ///   evidence}` when the close rule holds
    /// - a change's `node.closed{done}` → re-evaluate the issues its `for[]` names
    /// - `change.external_event{closed}` without merge → `node.closed{cancelled}`
    /// - `external.state_changed` → close evaluation (mode A) or `done(unverified)` (mode B)
    fn react(&mut self, batch: &mut Batch, trigger: &StoredEvent) -> Vec<StoredEvent> {
        let mut out = vec![];
        let e = &trigger.event;
        let at = trigger.received_at;
        // the org model: costs (a cost may name no node) and approvals react before the node rules
        match Payload::parse(e) {
            Ok(Payload::CostRecorded(c)) => return self.react_cost(batch, trigger, &c),
            Ok(Payload::GateApproved(p)) => return self.react_approval(batch, trigger, &p),
            _ => {}
        }
        let Some(nid) = e.node_id().map(|s| s.to_string()) else { return out };
        let node_now = |log: &Self, batch: &Batch| log.view(batch).node(&nid).map(|n| n.into_owned());
        match Payload::parse(e) {
            Ok(Payload::FindingsSeen(p)) => {
                let Some(n) = node_now(self, batch) else { return out };
                if n.kind == "issue" && n.is_done() {
                    let seen: Vec<String> = p.seen.iter().filter(|fp| n.covers.contains(*fp)).cloned().collect();
                    // with the evaluator route: only a counting run reopens, by its signer at this
                    // event's own seq
                    let counts = n.runs.get(&p.run_id).map(|r| evaluator::counts(&self.policy, self.view(batch).registry_at(trigger.seq), r)).unwrap_or(true);
                    // sharedcontext/1.2: the reopen scope
                    let run_vcs = n.runs.get(&p.run_id).and_then(|r| r.vcs.clone());
                    let in_scope = match &self.policy.close.issue.release_lines {
                        Some(rl) => crate::work::release_lines::may_reopen(rl, &n, &p.run_id, run_vcs.as_ref()),
                        None => true,
                    };
                    if !seen.is_empty() && counts && in_scope {
                        let closed = n.closed.as_ref().map(|c| c.event.clone()).unwrap_or_default();
                        let mut evidence = json!({"run_id": p.run_id, "sha": p.sha, "seen": seen});
                        if let Some(x) = &run_vcs {
                            evidence["vcs"] = json!(x);
                        }
                        let ev = self.system_event_in(
                            batch,
                            "node.reopened",
                            Some(&nid),
                            &format!("regress:{}:{}", nid, p.run_id),
                            json!({"cause": "regression", "evidence": evidence, "reason": "covered finding seen again"}),
                            at,
                            &[("e", &closed)],
                        );
                        out.extend(self.append_system(batch, ev, at));
                    }
                } else if !n.is_closed() {
                    out.extend(self.try_close(batch, &nid, at));
                }
            }
            Ok(Payload::EvidenceAttached(_)) => {
                out.extend(self.try_close(batch, &nid, at));
            }
            Ok(Payload::ChangeExternalEvent(p)) => {
                let Some(n) = node_now(self, batch) else { return out };
                if self.policy.external.cancel_on.iter().any(|c| c == &p.event) {
                    if !n.is_closed() && !n.has_merged() {
                        let ev = self.system_event_in(
                            batch,
                            "node.closed",
                            Some(&nid),
                            &format!("extclosed:{}:{}", nid, trigger.seq),
                            json!({"outcome": "cancelled", "cancel": {"reason": format!("{} closed without merge", p.system)}, "closed_at": {"at": at}}),
                            at,
                            &[],
                        );
                        out.extend(self.append_system(batch, ev, at));
                    }
                } else {
                    out.extend(self.try_close(batch, &nid, at));
                }
            }
            Ok(Payload::NodeClosed(p)) if p.outcome == "done" => {
                // a change reaching done re-evaluates the issues it is for
                let Some(n) = node_now(self, batch) else { return out };
                if n.kind == "change" {
                    for issue in n.for_.iter() {
                        out.extend(self.try_close(batch, issue, at));
                    }
                }
            }
            Ok(Payload::ExternalStateChanged(p)) => {
                let Some(n) = node_now(self, batch) else { return out };
                // a goal is never closed by the system, so an external signal is only recorded
                if n.is_closed() || n.is_goal() {
                    return out;
                }
                if self.policy.mode_b() {
                    if self.policy.external.done_states.iter().any(|s| s == &p.to) {
                        let ev = self.system_event_in(
                            batch,
                            "node.closed",
                            Some(&nid),
                            &format!("extdone:{}:{}", nid, trigger.seq),
                            json!({"outcome": "done", "unverified": {"system": p.system, "external_state": p.to, "actor": p.actor}, "closed_at": {"at": at}}),
                            at,
                            &[("e", &e.id)],
                        );
                        out.extend(self.append_system(batch, ev, at));
                    }
                } else {
                    out.extend(self.try_close(batch, &nid, at));
                }
            }
            _ => {}
        }
        out
    }

    /// When a `gate.approved` brings the gate's distinct approvers to its quorum, the
    /// service clears the gate (`gate.cleared{ref, reason}`; deterministic client id per gate).
    fn react_approval(&mut self, batch: &mut Batch, trigger: &StoredEvent, p: &GateApproved) -> Vec<StoredEvent> {
        let Some(nid) = trigger.event.node_id().map(|s| s.to_string()) else { return vec![] };
        let ev = {
            let v = self.view(batch);
            let Some(n) = v.node(&nid) else { return vec![] };
            let Some(g) = n.gate.as_ref().filter(|g| g.ref_ == p.ref_) else { return vec![] };
            let Some(q) = self.policy.quorum(&g.kind) else { return vec![] };
            if g.approvers() < q.n as usize {
                return vec![];
            }
            let cid = org::reaction_client_id("quorum", &[&nid, &g.ref_, &g.opened_seq.to_string()]);
            let reason = format!("quorum {}/{} ({})", g.approvers(), q.n, q.roles.join(" · "));
            self.system_event_in(batch, "gate.cleared", Some(&nid), &cid, json!({"ref": g.ref_, "reason": reason}), trigger.received_at, &[("e", &trigger.event.id)])
        };
        self.append_system(batch, ev, trigger.received_at)
    }

    /// Budget incidents: a cost that takes a budget across its `warn_percent` writes a working note
    /// on the cost's node; one that takes it to its limit writes a `project.budget_incident` and,
    /// for a hard-stop budget, opens a `budget_override` gate on the cost's node when the policy
    /// lets the system move that node to `blocked` (the incident is the record either way). One
    /// warning, one incident and one gate per budget and window (deterministic client ids).
    fn react_cost(&mut self, batch: &mut Batch, trigger: &StoredEvent, c: &CostRecorded) -> Vec<StoredEvent> {
        let at = trigger.received_at;
        let cost_id = trigger.event.id.clone();
        // (budget, window, before, after, unpriced, amount, warn_percent, hard_stop, scope, metric)
        type Hit = (String, String, i64, i64, bool, i64, Option<u64>, bool, Scope, String);
        let hits: Vec<Hit> = {
            let v = self.view(batch);
            let Some(pr) = v.project() else { return vec![] };
            org::crossings(&pr.org, &v, &pr.id, c, at)
                .into_iter()
                .map(|x| (x.budget.id.clone(), x.window, x.before, x.after, x.unpriced, x.budget.amount, x.budget.warn_percent, x.budget.hard_stop, x.budget.scope.clone(), x.budget.metric.clone()))
                .collect()
        };
        let mut out = vec![];
        for (budget, window, before, after, unpriced, amount, warn, hard_stop, scope, metric) in hits {
            let limit_crossed = if unpriced { before < 1 && after >= 1 } else { before < amount && after >= amount };
            if limit_crossed {
                let cid = org::reaction_client_id("incident", &[&budget, &window, if unpriced { "unpriced" } else { "spent" }]);
                let mut body = json!({"budget": budget, "scope": scope, "metric": metric, "window": window, "spent": after, "amount": amount, "cost": cost_id, "node": c.node});
                if unpriced {
                    body["unpriced"] = json!(true);
                }
                let ev = self.system_event_in(batch, "project.budget_incident", None, &cid, body, at, &[("e", &cost_id)]);
                out.extend(self.append_system(batch, ev, at));
                if hard_stop {
                    out.extend(self.budget_gate(batch, c.node.as_deref(), &budget, &window, at));
                }
            } else if let (false, Some(w)) = (unpriced, warn) {
                let threshold = (amount * w as i64 + 99) / 100;
                if before < threshold && after >= threshold {
                    if let Some(nid) = c.node.as_deref() {
                        let open = self.view(batch).node(nid).map(|n| !n.is_closed()).unwrap_or(false);
                        if open {
                            let cid = org::reaction_client_id("warn", &[&budget, &window]);
                            let text = format!("budget {budget}: {after} of {amount} {metric} in window {window} ({w}% warning)");
                            let ev = self.system_event_in(batch, "note.added", Some(nid), &cid, json!({"layer": "working", "text": text}), at, &[("e", &cost_id)]);
                            out.extend(self.append_system(batch, ev, at));
                        }
                    }
                }
            }
        }
        out
    }

    /// Open a `budget_override` gate on `node` for `budget` in `window`, if the node is open,
    /// ungated, and the policy has a row moving its state to `blocked` for the system.
    fn budget_gate(&mut self, batch: &mut Batch, node: Option<&str>, budget: &str, window: &str, at: u64) -> Vec<StoredEvent> {
        let Some(nid) = node else { return vec![] };
        let ev = {
            let v = self.view(batch);
            let Some(n) = v.node(nid) else { return vec![] };
            if n.is_closed() || n.gate.is_some() || n.state == "blocked" {
                return vec![];
            }
            let Some(row) = self.policy.transition_row(&n.kind, &n.state, "blocked", "system") else { return vec![] };
            let gref = org::override_ref(budget, window);
            let cid = org::reaction_client_id("bgate", &[nid, &gref]);
            self.system_event_in(
                batch,
                "state.transitioned",
                Some(nid),
                &cid,
                json!({"from": n.state, "to": "blocked", "reason": format!("budget {budget} exhausted in window {window}"), "by_rule": row.id, "gate": {"kind": "budget_override", "ref": gref}}),
                at,
                &[],
            )
        };
        self.append_system(batch, ev, at)
    }

    /// Evaluate the close rule for a node and append the system close if a run qualifies.
    fn try_close(&mut self, batch: &mut Batch, nid: &str, at: u64) -> Vec<StoredEvent> {
        let run = {
            let v = self.view(batch);
            let Some(n) = v.node(nid) else { return vec![] };
            if n.is_closed() || !(n.kind == "issue" || n.kind == "change") {
                return vec![];
            }
            let Some(run) = self.best_run(&v, &n) else { return vec![] };
            run
        };
        self.close_with_run_internal(batch, nid, &run, at)
    }

    fn close_with_run_internal(&mut self, batch: &mut Batch, nid: &str, run_id: &str, at: u64) -> Vec<StoredEvent> {
        let ev = {
            let v = self.view(batch);
            let Some(n) = v.node(nid) else { return vec![] };
            let Ok(evd) = self.eval_close(&v, &n, run_id) else { return vec![] };
            self.system_event_in(batch, "node.closed", Some(nid), &format!("close:{}:{}:{}", nid, run_id, n.reopens.len()), json!({"outcome": "done", "evidence": evd, "closed_at": {"sha": evd.sha, "at": at}}), at, &[])
        };
        self.append_system(batch, ev, at)
    }

    /// `close_now` into a batch (see `close_now`).
    pub fn close_now_into(&mut self, batch: &mut Batch, nid: &str, run_id: Option<&str>, at: u64) -> CloseOutcome {
        let (run, evd) = {
            let v = self.view(batch);
            let Some(n) = v.node(nid) else { return CloseOutcome::Unmet { unmet: json!({"unmet": "node_not_found", "node": nid}) } };
            if let Some(c) = &n.closed {
                let seq = c.seq;
                let evidence = v.event(seq).and_then(|e| e.event.payload::<NodeClosed>().ok()).and_then(|p| p.evidence).unwrap_or_default();
                return CloseOutcome::Closed { evidence, appended: Appended::Duplicate { seq, id: c.event.clone() } };
            }
            let run = match run_id {
                Some(r) => r.to_string(),
                None => match self.best_run(&v, &n) {
                    Some(r) => r,
                    None => {
                        // report the most recent run's unmet condition, so the caller sees why
                        let unmet = n.runs.keys().next_back().map(|r| self.eval_close(&v, &n, r).unwrap_err()).unwrap_or_else(|| json!({"unmet": "no_qualifying_run", "runs": []}));
                        return CloseOutcome::Unmet { unmet: json!({"unmet": "no_qualifying_run", "runs": n.runs.keys().collect::<Vec<_>>(), "latest": unmet}) };
                    }
                },
            };
            let evd = match self.eval_close(&v, &n, &run) {
                Ok(e) => e,
                Err(u) => return CloseOutcome::Unmet { unmet: u },
            };
            if v.project_id().is_none() || !self.can_sign() {
                return CloseOutcome::Unmet { unmet: json!({"unmet": "no_system_key", "hint": "the service has no system key; the rule holds but nothing can be appended", "evidence": evd}) };
            }
            (run, evd)
        };
        let appended = self.close_with_run_internal(batch, nid, &run, at);
        match appended.into_iter().next() {
            Some(se) => CloseOutcome::Closed { evidence: evd, appended: Appended::New { seq: se.seq, id: se.event.id.clone(), reactions: vec![], touched: vec![nid.to_string()] } },
            None => CloseOutcome::Unmet { unmet: json!({"unmet": "rejected", "hint": "the system close was refused; see the reject journal"}) },
        }
    }

    /// The lease sweeper into a batch (see `sweep`).
    pub fn sweep_into(&mut self, batch: &mut Batch, now: u64) -> Vec<StoredEvent> {
        let lapsed: Vec<(String, String, u64)> = {
            let v = self.view(batch);
            v.claimed_nodes()
                .into_iter()
                .filter_map(|id| v.node(&id).and_then(|n| n.claim.as_ref().filter(|c| c.lease_until < now).map(|c| (n.id.clone(), c.claim_event.clone(), c.lease_until))))
                .collect()
        };
        let mut out = vec![];
        for (nid, claim, lease_until) in lapsed {
            let ev = self.system_event_in(batch, "claim.expired", Some(&nid), &format!("expired:{}", &claim[..claim.len().min(40)]), json!({"claim": claim, "lease_until": lease_until, "swept_at": now}), now, &[("e", &claim)]);
            out.extend(self.append_system(batch, ev, now));
        }
        out
    }
}

/// Committing directly to the source: every call is one batch, applied when the call returns.
impl<S: StateStore> Log<S> {
    /// Append a raw event: validate, fold, react, commit to the source.
    pub fn append(&mut self, raw_event_json: &str, received_at: u64) -> Result<Appended, Rejected> {
        let mut b = Batch::new();
        let r = self.stage(&mut b, raw_event_json, received_at);
        self.source.apply(b);
        r
    }

    /// Convenience for typed events.
    pub fn append_event(&mut self, ev: &Event, received_at: u64) -> Result<Appended, Rejected> {
        self.append(&serde_json::to_string(ev).unwrap(), received_at)
    }

    /// Replay one already-validated stored event (see `restore_into`) and commit it.
    pub fn restore(&mut self, stored: &StoredEvent) -> Result<Vec<String>, Rejected> {
        let mut b = Batch::new();
        let touched = self.restore_into(&mut b, stored)?;
        self.source.apply(b);
        Ok(touched)
    }

    /// MCP `close(node, run_id?)` = "evaluate now": the close rule is evaluated for `run_id`
    /// (default: the latest qualifying run); the service appends `node.closed{evidence}` only if
    /// the rule holds. Returns the evidence (already-closed nodes return their close's evidence) or
    /// the unmet condition.
    pub fn close_now(&mut self, nid: &str, run_id: Option<&str>, at: u64) -> CloseOutcome {
        let mut b = Batch::new();
        let out = self.close_now_into(&mut b, nid, run_id, at);
        self.source.apply(b);
        out
    }

    /// Former name: `close_with_run` → `Result<Appended, unmet>`.
    pub fn close_with_run(&mut self, nid: &str, run_id: Option<&str>, at: u64) -> Result<Appended, Value> {
        match self.close_now(nid, run_id, at) {
            CloseOutcome::Closed { appended, .. } => Ok(appended),
            CloseOutcome::Unmet { unmet } => Err(unmet),
        }
    }

    /// The lease sweeper: one `claim.expired` per lapsed claim, as a system event (no working note:
    /// the expiry is the record). Idempotent by construction (client_id = `expired:<claim id
    /// prefix>`; `c` is capped at 64 bytes).
    pub fn sweep(&mut self, now: u64) -> Vec<StoredEvent> {
        let mut b = Batch::new();
        let out = self.sweep_into(&mut b, now);
        self.source.apply(b);
        out
    }
}

/// Reads that need the whole log in memory (MCP demo server, tests, fixture tools).
impl Log<MemState> {
    /// Re-verify every stored event: crypto + shape under the configured verifier, actor present in
    /// the registry version effective at its seq, role allowed. Proves history still verifies after
    /// a key rotation. Returns the count, or the first failing `(seq, reason)`.
    pub fn verify_history(&self) -> Result<usize, (u64, RejectReason)> {
        verify_history(self.verifier.as_ref(), &self.policy, self.source.registry_versions(), self.source.events.iter())
    }

    /// Verify the policy version recorded on every event (`verify_policy_versions`).
    pub fn verify_policy_versions(&self) -> Result<usize, PolicyVersionMismatch> {
        verify_policy_versions(&self.policy, &self.policy_docs, self.source.events.iter(), false)
    }

    /// `next(filters, viewer)`: claimable nodes for `viewer` at `now`, ordered by severity, then
    /// goal weight (the greatest among the open goals the node serves, through its ancestors),
    /// then the transitive unblock count, then age, then id (`goals::rank_key`). Each
    /// entry carries its goal context (`goals[]` with weight, progress and `at_risk` at `now`).
    pub fn next(&self, kind: Option<&str>, limit: usize, viewer: Option<&str>, now: u64) -> Vec<Value> {
        let st = &self.source.state;
        crate::work::reads::next(st, st.nodes.values().map(crate::work::state::NodeRef::Borrowed), &self.effective_params(), kind, limit, viewer, now)
    }

    /// `context(node)` with time-dependent goal fields as of the log's head (`folded_at`).
    pub fn context(&self, nid: &str) -> Option<Value> {
        self.context_at(nid, self.source.state.folded_at)
    }

    /// `context(node)`: the context bundle, plus the goals the node serves directly or through an
    /// ancestor — each with its own pinned context, measures status, progress and `at_risk` at
    /// `now` — and, for a goal, its served work (`reads::context_at`).
    pub fn context_at(&self, nid: &str, now: u64) -> Option<Value> {
        // the evaluator route's `counts` go in before 1.6's cut to budget, so `budget.bytes` counts
        // them
        let annotate = |v: &mut Value| evaluator::annotate_context_counts(&self.policy, self.source.registry_versions(), v);
        crate::work::reads::context_at_annotated(&self.source.state, &self.effective_params(), nid, now, Some(&self.source), &annotate)
    }

    /// One node with its derived fields at `now` (`ProjectState::node_view_at`), and, with the
    /// evaluator route on, `counts` on each run (`evaluator::annotate_counts`).
    pub fn node_view_at(&self, nid: &str, now: u64) -> Option<Value> {
        let mut v = self.source.state.node_view_at(&self.effective_params(), nid, now)?;
        evaluator::annotate_counts(&self.policy, self.source.registry_versions(), &mut v);
        Some(v)
    }

    pub fn events_after(&self, seq: u64, node: Option<&str>) -> Vec<&StoredEvent> {
        self.source.events.iter().filter(|e| e.seq > seq && node.map(|n| e.event.node_id() == Some(n)).unwrap_or(true)).collect()
    }

    /// The execution vocabulary's `claim_state{claim}` over the in-memory log
    /// (`execution::claim_state`): `None` when `claim` is not a stored `claim.taken`.
    pub fn claim_state(&self, claim: &str) -> Option<Value> {
        let taken = self.event_by_id(claim)?;
        let nid = taken.event.node_id()?;
        let n = self.node(nid)?;
        let events: Vec<StoredEvent> = self.events_after(0, Some(nid)).into_iter().cloned().collect();
        execution::claim_state(n, &events, claim)
    }

    /// The execution vocabulary's `run_events{run, after_seq, limit}` over the in-memory log
    /// (`execution::run_events`): `{run, node, after_seq, head_seq, next_after_seq, events}` with
    /// each event as stored. `None` when `run` is not a stored `claim.taken`.
    pub fn run_events(&self, run: &str, after_seq: u64, limit: Option<usize>) -> Option<Value> {
        let taken = self.event_by_id(run)?;
        if taken.event.event_type() != Some("claim.taken") {
            return None;
        }
        let root = taken.event.node_id()?.to_string();
        let r = self.node(&root).and_then(|n| n.exec_runs.get(run));
        let mut nodes: BTreeSet<String> = r.map(|r| r.nodes.clone()).unwrap_or_default();
        nodes.insert(root.clone());
        let histories: Vec<Vec<StoredEvent>> = nodes.iter().map(|n| self.events_after(0, Some(n)).into_iter().cloned().collect()).collect();
        let events = execution::run_events(r, run, &histories, after_seq, limit.unwrap_or(100));
        let next = events.last().map(|e| e.seq).unwrap_or(after_seq);
        Some(json!({"run": run, "node": root, "after_seq": after_seq, "head_seq": self.len() as u64, "next_after_seq": next, "events": events}))
    }

    /// Snapshot JSON of the folded state with the params in force (what the TypeScript fold is
    /// checked against).
    pub fn snapshot_json(&self) -> String {
        self.source.state.snapshot_json(&self.params)
    }
}

/// Re-verify stored events (any source that can stream them): crypto + shape under `verifier`,
/// actor present in the registry version effective at its seq, role allowed. Unknown types
/// (appended by a newer minor) skip the role check.
pub fn verify_history<E: std::borrow::Borrow<StoredEvent>>(verifier: &dyn Verifier, policy: &Policy, registries: &[(u64, Registry)], events: impl IntoIterator<Item = E>) -> Result<usize, (u64, RejectReason)> {
    let mut n = 0usize;
    for s in events {
        let s: &StoredEvent = s.borrow();
        let raw = serde_json::to_string(&s.event).unwrap();
        if let Err(r) = verifier.verify(&raw, s.received_at) {
            return Err((s.seq, r));
        }
        let reg = pick_registry(registries.iter(), s.seq);
        let Some(actor) = reg.get(&s.event.pubkey) else { return Err((s.seq, RejectReason::UnknownActor)) };
        let x = s.event.event_type().unwrap_or("");
        // a scoped permit may have granted a grantable type beyond the role's row; the
        // rules in force at each seq are checked by `verify_policy_versions` (it replays the fold).
        // A claimant's `gate.cleared{reason: wait_ended}` is the narrow rule's; its claim
        // and gate are checked by the replay, like the permits
        let wait_ended = x == "gate.cleared" && policy.may_sign("claim.taken", &actor.role) && s.event.content_value().ok().map(|c| c["reason"] == WAIT_ENDED).unwrap_or(false);
        if KNOWN_TYPES.contains(&x) && !policy.may_sign(x, &actor.role) && !policy.grantable(x) && !wait_ended {
            return Err((s.seq, RejectReason::RoleNotAllowed));
        }
        n += 1;
    }
    Ok(n)
}

/// A recorded policy version that does not match the replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVersionMismatch {
    pub seq: u64,
    pub expected: String,
    pub recorded: Option<String>,
}

/// Verify the policy version every stored event records: replay the log through a fold under
/// `policy` (and the registered policy documents) and recompute, at each seq, the hash of the
/// policy version in force; it must equal the recorded one. Events without a recorded version fail
/// unless `allow_missing` (a log stored before policy versions were recorded). Returns the count
/// checked.
pub fn verify_policy_versions<E: std::borrow::Borrow<StoredEvent>>(policy: &Policy, policy_docs: &HashMap<String, PolicyDoc>, events: impl IntoIterator<Item = E>, allow_missing: bool) -> Result<usize, PolicyVersionMismatch> {
    let src = MemState::fold_only(policy);
    let mut log = Log::with_source(policy.clone(), Box::new(IdOnly), None, src);
    log.policy_docs = policy_docs.clone();
    let mut n = 0usize;
    for s in events {
        let s: &StoredEvent = s.borrow();
        let mut b = Batch::new();
        let expected = log.policy_version_in(&b, s.seq);
        match &s.policy_version {
            Some(r) if *r == expected => n += 1,
            None if allow_missing => {}
            other => return Err(PolicyVersionMismatch { seq: s.seq, expected, recorded: other.clone() }),
        }
        if log.restore_into(&mut b, s).is_err() {
            return Err(PolicyVersionMismatch { seq: s.seq, expected: "replay failed (seq out of order)".into(), recorded: s.policy_version.clone() });
        }
        log.source.apply(b);
    }
    Ok(n)
}

enum Validated {
    Fresh(Event, Option<(u64, Registry)>),
    Duplicate { seq: u64, id: String },
}

/// Read a `.jsonl` fixture: header lines (objects without `event`) are skipped.
pub fn read_jsonl(s: &str) -> Vec<StoredEvent> {
    s.lines().filter(|l| !l.trim().is_empty()).filter_map(|l| serde_json::from_str::<StoredEvent>(l).ok()).collect()
}

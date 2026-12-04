//! The directory → log loop. Every `directory.interval_s` the service reads the org's members from
//! the directory through the [`DirectoryClient`] the composing binary registers (the directory plug
//! point), computes the `project.profile_set` drafts with `crate::directory::reconcile` against the
//! log's folded org state and the registry in force, and hands each draft to a [`DraftSigner`].
//!
//! - **The signer is pluggable**. [`HoldSigner`] (`signer.kind: hold`, the default) signs nothing:
//!   the drafts wait in `<data_dir>/ops/directory.pending` for a steward's own signature.
//!   `StewardKeyFileSigner` (`steward_key_file`) signs with a steward key read from a 0600 file; it
//!   exists only with the cargo feature `dev-signer`, off by default, for tests (a test-only
//!   exception to the rule that the service never holds a steward's key). A caller may inject its
//!   own signer (`Injected::directory_signer`).
//! - **No signer ever sees a `new_sponsor` draft** (a new sponsor is the steward's decision):
//!   the loop holds it before any signer is asked, so an injected signer cannot sign one either.
//! - **Idempotent and bounded**. A draft's client id is derived from the draft and the log state it
//!   was computed against (the org state's `policy_seq` and the last registry version), so the same
//!   draft against the same log is the same event. A draft the log refuses is remembered in
//!   `<data_dir>/ops/directory.state` and not sent again until that state changes, so the store's
//!   reject journal gains at most one row per draft and log state. A `rate_limited` refusal is
//!   transient: it is reported as failed and sent again next pass.
//! - **Drift**. Each pass returns a [`DirectoryReport`]: the drafts by kind (how far
//!   the log is from the directory), what was appended, held, refused or failed, the members
//!   `reconcile` could not map, and the agents whose `sponsorActive` (the directory's own view)
//!   disagrees with the value worked out here. The service prints a line when the summary
//!   changes, and `/readyz` lists it under `degraded.directory`, never as a 503.
//! - Before `project.created` there is nothing to reconcile: a pass waits and reads nothing,
//!   except with `directory.door`, when it reads the members for the door's view alone.
//! - **The door and the window list** (with `member_read`). The pass keeps the members view the
//!   `/mcp` door checks a person's or steward's signer key against ([`DoorCell`]; the door calls it
//!   with `directory.door`). With `directory.window_list` it also lists, for each stopped person or
//!   steward key, the events it signed between the last pass that saw it active and the log's stop
//!   ([`crate::directory::window`]): in the report (`windows`) and next to the key's draft in
//!   `ops/directory.pending` (a window whose stop has landed, with no draft left, under `windows`
//!   there). The last pass that saw each key active is kept in `ops/directory.state` (`active`), so
//!   a restart opens no gap.
//!
//! A pass runs on the blocking pool, one at a time; the service's shutdown waits for a pass in
//! flight before it closes the store.

#[cfg(feature = "dev-signer")]
use crate::service::config::read_secret_signer;
use crate::service::config::{read_secret, ConfigError, DirectorySection};
use crate::service::health::Health;
use crate::service::ops;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use crate::signed::canonical_content;
#[cfg(feature = "dev-signer")]
use crate::signed::EventBuilder;
use std::collections::BTreeMap;
#[cfg(feature = "dev-signer")]
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use crate::work::Event;
use crate::mcp::Clock;
use crate::directory::{sponsor_active_disagreements, ActiveMark, Directory, DoorRefusal, Draft, DraftKind, MemberView, Window, WindowEvent, WindowStart};
use crate::store::{EventFilter, FjallStore, PortError, SharedContext};
use std::sync::RwLock;

/// The held drafts, rewritten after every pass.
pub const PENDING: &str = "directory.pending";
/// The drafts the log refused, by client id.
pub const STATE: &str = "directory.state";

/// The directory plug point: the client for the `directory` section, registered by the binary that
/// composes the service ([`crate::service::Injected::directory`]).
/// With none, a section with `kind` `http` is read by the core's generic client ([`HttpClient`]),
/// and any other enabled section is refused at the start (`DirectoryNotInBuild`).
///
/// **Contract.** [`build`](DirectoryClient::build) returns a [`Directory`] that reads with the
/// credential, asks for pages of `d.page_size` members (1 to
/// [`MAX_DIRECTORY_PAGE`](crate::service::config::MAX_DIRECTORY_PAGE), which the config enforces)
/// and keeps the [`Directory`] port's contract (a complete listing or an error). A section with
/// `kind` `http` names the open contract `sharedcontext-directory/1`: build it with
/// [`http_directory`]. With `directory.member_read` on,
/// [`check_member_read`](DirectoryClient::check_member_read) runs at load and must accept only a
/// credential that reads one org's member listing and nothing else.
pub trait DirectoryClient: Send + Sync {
    /// `member_read`: whether `credential` is the directory's member-read kind, scoped to one
    /// org's member listing. An error names the rule, never the credential.
    fn check_member_read(&self, credential: &str) -> Result<(), String>;
    /// The client for the section, reading with `credential`.
    fn build(&self, d: &DirectorySection, credential: String) -> Result<Arc<dyn Directory + Send + Sync>, String>;
}

/// A [`DirectoryClient`] that hands out one directory as it is (a static directory, or a fake in
/// tests). It reads with no credential, so it holds any credential to be in scope.
pub struct Fixed(Arc<dyn Directory + Send + Sync>);

impl Fixed {
    pub fn client(d: Arc<dyn Directory + Send + Sync>) -> Arc<dyn DirectoryClient> {
        Arc::new(Fixed(d))
    }
}

impl DirectoryClient for Fixed {
    fn check_member_read(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn build(&self, _: &DirectorySection, _: String) -> Result<Arc<dyn Directory + Send + Sync>, String> {
        Ok(self.0.clone())
    }
}

/// The generic client of `sharedcontext-directory/1` for a `directory` section (`kind` `http` or
/// not): its `base_url`, `page_size`, `max_pages` and `timeout_s`, reading with `credential`. A
/// composed client calls it for a section with `kind` `http`.
pub fn http_directory(d: &DirectorySection, credential: String) -> Result<Arc<dyn Directory + Send + Sync>, String> {
    use crate::directory::http::{HttpDirectory, HttpDirectoryConfig, Token};
    if credential.trim().is_empty() {
        return Err("the directory token is empty".into());
    }
    let cfg = HttpDirectoryConfig::new(d.base_url.clone(), Token::new(credential)).page_size(d.page_size).max_pages(d.max_pages).timeout(std::time::Duration::from_secs(d.timeout_s));
    Ok(Arc::new(HttpDirectory::new(cfg)))
}

/// The core's own [`DirectoryClient`]: the generic client of `sharedcontext-directory/1`
/// ([`http_directory`]), used for a section with `kind` `http` when the binary composes no client.
///
/// `member_read`: the contract carries no credential kind, so this client cannot see a token's
/// scope; it accepts any non-empty token, and `member_read` is then the operator's statement that
/// the directory scopes this token to the org's member listing. A composed client may check more.
pub struct HttpClient;

impl DirectoryClient for HttpClient {
    fn check_member_read(&self, credential: &str) -> Result<(), String> {
        if credential.trim().is_empty() {
            Err("the directory token is empty".into())
        } else {
            Ok(())
        }
    }
    fn build(&self, d: &DirectorySection, credential: String) -> Result<Arc<dyn Directory + Send + Sync>, String> {
        http_directory(d, credential)
    }
}

/// What a signer did with one draft.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Signed {
    /// The signed event, to append.
    Event(Event),
    /// Not signed; the draft waits in `ops/directory.pending` with this reason.
    Held(String),
    /// The signer failed (for example a remote signer down); the next pass tries again.
    Failed(String),
}

/// Signs (or holds) the reconcile's drafts.
pub trait DraftSigner: Send + Sync {
    /// A short name for reports (`hold`, `steward_key_file`, …).
    fn name(&self) -> &str;
    /// The key this signer signs with, if any.
    fn pubkey(&self) -> Option<String>;
    /// Sign `draft` as an event of `project` with `created_at` = `now_s` and client id
    /// `client_id`, or hold it.
    fn sign(&self, draft: &Draft, project: &str, now_s: u64, client_id: &str) -> Signed;
}

/// Signs nothing: every draft waits for a steward (the default).
pub struct HoldSigner;

impl DraftSigner for HoldSigner {
    fn name(&self) -> &str {
        "hold"
    }
    fn pubkey(&self) -> Option<String> {
        None
    }
    fn sign(&self, _: &Draft, _: &str, _: u64, _: &str) -> Signed {
        Signed::Held("held for a steward's own signature (signer hold)".into())
    }
}

/// Signs with a steward key from a file: **tests only**, compiled only with the cargo feature
/// `dev-signer` (never a production shape). Signs only the kinds it was given; never `new_sponsor`.
#[cfg(feature = "dev-signer")]
pub struct StewardKeyFileSigner {
    key: crate::signed::Signer,
    kinds: BTreeSet<DraftKind>,
}

#[cfg(feature = "dev-signer")]
impl StewardKeyFileSigner {
    pub fn new(key: crate::signed::Signer, kinds: &[DraftKind]) -> StewardKeyFileSigner {
        StewardKeyFileSigner { key, kinds: kinds.iter().copied().filter(|k| *k != DraftKind::NewSponsor).collect() }
    }
}

#[cfg(feature = "dev-signer")]
impl DraftSigner for StewardKeyFileSigner {
    fn name(&self) -> &str {
        "steward_key_file"
    }
    fn pubkey(&self) -> Option<String> {
        Some(self.key.pubkey().clone())
    }
    fn sign(&self, draft: &Draft, project: &str, now_s: u64, client_id: &str) -> Signed {
        if draft.kind == DraftKind::NewSponsor {
            return Signed::Held("a new sponsor is a steward's decision; no service signer signs it".into());
        }
        if !self.kinds.contains(&draft.kind) {
            return Signed::Held(format!("{} drafts are not in this signer's sign_kinds", kind_name(draft.kind)));
        }
        Signed::Event(EventBuilder::new(&self.key.pubkey(), now_s, &draft.event_type, project, client_id).content(draft.content.clone()).sign(&self.key.secret()))
    }
}

/// The signer a config section names.
pub fn signer_from(d: &DirectorySection) -> Result<Arc<dyn DraftSigner>, ConfigError> {
    match d.signer.kind.as_str() {
        "hold" => Ok(Arc::new(HoldSigner)),
        #[cfg(feature = "dev-signer")]
        "steward_key_file" => {
            Ok(Arc::new(StewardKeyFileSigner::new(read_secret_signer(d.signer.key()?)?, &d.signer.sign_kinds()?)))
        }
        #[cfg(not(feature = "dev-signer"))]
        "steward_key_file" => Err(ConfigError::DevSignerNotBuilt),
        "directory_role" => Err(ConfigError::DirectoryRoleNotBuilt),
        other => Err(ConfigError::DirectorySigner(format!("kind {other:?}: hold or steward_key_file"))),
    }
}

/// `profile` · `pause` · `new_sponsor` · `retire`.
pub fn kind_name(k: DraftKind) -> String {
    serde_json::to_value(k).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()
}

/// The client id of `draft` against the log state `basis`: `dir-` and 32 hex of
/// sha256 over the kind, the pubkey, the canonical content and the basis.
pub fn client_id(draft: &Draft, basis: &str) -> String {
    let mut h = Sha256::new();
    for part in [kind_name(draft.kind).as_str(), draft.pubkey.as_str(), canonical_content(&draft.content).as_str(), basis] {
        h.update(part.as_bytes());
        h.update(b"\n");
    }
    format!("dir-{}", &hex::encode(h.finalize())[..32])
}

/// `kind:member` (or `kind:pubkey…` for a key with no member id).
fn label(d: &Draft) -> String {
    format!("{}:{}", kind_name(d.kind), d.member_id.clone().unwrap_or_else(|| d.pubkey.chars().take(12).collect()))
}

/// One pass's outcome.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectoryReport {
    /// No project in the log yet: nothing was read.
    pub waiting: bool,
    /// The directory read or a store read failed.
    pub error: Option<String>,
    /// Members the directory listed.
    pub members: usize,
    /// The drift: drafts by kind (what the log lacks to match the directory).
    pub drafts: BTreeMap<String, usize>,
    /// Signed drafts the log took as new.
    pub appended: usize,
    /// Signed drafts the log already had (an idempotent resend).
    pub duplicates: usize,
    /// Drafts the signer held (`kind:member`), now in `ops/directory.pending`.
    pub held: Vec<String>,
    /// Drafts the log refused in this pass: (`kind:member`, the reject).
    pub refused: Vec<(String, String)>,
    /// Drafts the log refused before against the same log state: not sent again.
    pub still_refused: Vec<String>,
    /// Drafts the signer or the store failed on: (`kind:member`, error); tried again next pass.
    pub failed: Vec<(String, String)>,
    /// Member ids with no live key.
    pub unmapped: Vec<String>,
    /// Member ids whose key is not in the registry (register or enrol first).
    pub unregistered: Vec<String>,
    /// (member id, why) the log cannot take as drafted.
    pub skipped: Vec<(String, String)>,
    /// Agent member ids whose `sponsorActive` disagrees with the value worked out here.
    pub sponsor_active_disagree: Vec<String>,
    /// `member_read`: registry person and steward keys that match no member.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphans: Vec<String>,
    /// `member_read`: the role map's part of the pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<crate::directory::RoleReport>,
    /// `window_list`: each stopped person or steward key's window, in pubkey order.
    /// Listed for review, never drift: an open window has its draft already.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<Window>,
}

impl DirectoryReport {
    /// How many profile events the log lacks.
    pub fn drift(&self) -> usize {
        self.drafts.values().sum()
    }
    /// The log matches the directory and the pass did not fail.
    pub fn in_step(&self) -> bool {
        let roles_ok = self.roles.as_ref().is_none_or(|r| r.unmapped_role.is_empty() && r.no_key.is_empty() && !r.last_steward && r.section_invalid.is_none());
        self.error.is_none() && self.drift() == 0 && self.unmapped.is_empty() && self.unregistered.is_empty() && self.skipped.is_empty() && self.sponsor_active_disagree.is_empty() && self.orphans.is_empty() && roles_ok
    }
    /// The drift as `/readyz` shows it under `degraded.directory`, and as the service prints it.
    pub fn summary(&self) -> Value {
        let mut v = json!({"drift": self.drift(), "drafts": self.drafts, "held": self.held.len()});
        let mut put = |k: &str, x: Value, show: bool| {
            if show {
                v[k] = x;
            }
        };
        put("error", json!(self.error), self.error.is_some());
        put("refused", json!(self.refused), !self.refused.is_empty());
        put("still_refused", json!(self.still_refused.len()), !self.still_refused.is_empty());
        put("failed", json!(self.failed), !self.failed.is_empty());
        put("unmapped", json!(self.unmapped), !self.unmapped.is_empty());
        put("unregistered", json!(self.unregistered), !self.unregistered.is_empty());
        put("skipped", json!(self.skipped.len()), !self.skipped.is_empty());
        put("sponsor_active_disagree", json!(self.sponsor_active_disagree), !self.sponsor_active_disagree.is_empty());
        put("orphans", json!(self.orphans.len()), !self.orphans.is_empty());
        if let Some(r) = &self.roles {
            put("unmapped_role", json!(r.unmapped_role.len()), !r.unmapped_role.is_empty());
            put("no_key", json!(r.no_key.len()), !r.no_key.is_empty());
            put("last_steward", json!(true), r.last_steward);
            put("section_invalid", json!(true), r.section_invalid.is_some());
        }
        put("windows", json!(self.windows.len()), !self.windows.is_empty());
        put("window_events", json!(self.windows.iter().map(|w| w.total).sum::<usize>()), !self.windows.is_empty());
        v
    }
}

/// A held draft as `ops/directory.pending` lists it, with the client id to sign it under.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingDraft {
    pub client_id: String,
    /// Why the signer held it.
    pub held: String,
    #[serde(flatten)]
    pub draft: Draft,
    /// `window_list`: what the draft's key signed since the directory stopped it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<Window>,
}

/// `ops/directory.pending`: the drafts waiting for a steward after the last pass.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pending {
    pub at_ms: u64,
    #[serde(default)]
    pub project: Option<String>,
    /// The log state the drafts were computed against.
    #[serde(default)]
    pub basis: String,
    #[serde(default)]
    pub drafts: Vec<PendingDraft>,
    /// `window_list`: the windows of keys with no draft left (the log's stop has
    /// landed), kept while the directory and the registry still hold the key stopped
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<Window>,
}

pub fn read_pending(data_dir: &std::path::Path) -> std::io::Result<Pending> {
    ops::read_json(data_dir, PENDING)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefusedEntry {
    pub kind: String,
    pub pubkey: String,
    #[serde(default)]
    pub member_id: Option<String>,
    pub reject: String,
    pub at_ms: u64,
}

/// `ops/directory.state`: the refused drafts still drafted, by client id.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoopState {
    #[serde(default)]
    pub refused: BTreeMap<String, RefusedEntry>,
    /// `window_list`: the last pass that saw each registry person or steward key
    /// listed, unrevoked, for an `active` member, by pubkey (where a window starts)
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub active: BTreeMap<String, ActiveMark>,
}

pub fn read_state(data_dir: &std::path::Path) -> std::io::Result<LoopState> {
    ops::read_json(data_dir, STATE)
}

enum AppendError {
    Refused(String),
    /// A transient refusal (`rate_limited`): not remembered, sent again next pass.
    Transient(String),
    Failed(String),
}

fn append(store: &FjallStore, ev: &Event) -> Result<bool, AppendError> {
    let raw = serde_json::to_string(ev).map_err(|e| AppendError::Failed(e.to_string()))?;
    match store.append(&raw) {
        Ok(a) => Ok(a.new),
        Err(PortError::Reject(r)) => {
            let name = serde_json::to_value(r.reason).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_else(|| format!("{:?}", r.reason));
            let why = match &r.detail {
                Some(d) => format!("{name} {d}"),
                None => name,
            };
            Err(if r.reason == crate::signed::RejectReason::RateLimited { AppendError::Transient(why) } else { AppendError::Refused(why) })
        }
        Err(e) => Err(AppendError::Failed(e.to_string())),
    }
}

/// The loop's state: one pass at a time (the service holds it behind a mutex).
pub struct DirectoryLoop {
    store: Arc<FjallStore>,
    clock: Clock,
    data_dir: PathBuf,
    health: Arc<Health>,
    directory: Arc<dyn Directory + Send + Sync>,
    org_id: String,
    signer: Arc<dyn DraftSigner>,
    state: LoopState,
    pending: Pending,
    last_summary: Option<Value>,
    /// the member-read credential's extra work (gaps, role drafts, the door's view)
    member_read: bool,
    /// the members view of the last pass that read the directory (the door's check), shared with
    /// the `/mcp` door
    door: Arc<DoorCell>,
    /// `directory.door` is on: a pass reads the members for the door's view even
    /// before `project.created` (the steward's `project.created` passes the door too)
    door_on: bool,
    /// list each stopped person or steward key's window
    window_list: bool,
    /// the windows of the last pass, by pubkey, with the seq each was scanned through
    windows: BTreeMap<String, (Window, u64)>,
}

/// The door's view is fresh for this many passes. Past it (the directory down, or erroring) the
/// door keeps checking against the last view and the failing passes are reported, rather than
/// refusing every write (failing closed).
pub const DOOR_VIEW_MAX_PASSES: u64 = 3;

/// What the `/mcp` door reads for a person's or steward's key.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DoorView {
    /// `member_read` is off: the door does not check people's keys
    Off,
    /// the last good read, no older than [`DOOR_VIEW_MAX_PASSES`] passes: check the key with
    /// `MemberView::check`
    Fresh(MemberView),
    /// the last good read is older than that (the directory down or erroring): the door keeps
    /// checking against it; the failing passes are in `degraded.directory`
    Stale(MemberView),
    /// no good read since the service started: refuse every person or steward write (fail
    /// closed); agents and unregistered keys go to their own checks
    Unavailable,
}

/// Why the door refused a person's or steward's write.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DoorDenied {
    /// the view does not list the key, unrevoked, for an `active` member
    Refused(DoorRefusal),
    /// no good read since the service started
    NoView,
}

/// The door's members view, written by the loop after every good read and read by the `/mcp`
/// door on every write, without the loop's mutex (a pass holds it across a directory read).
pub struct DoorCell {
    /// `member_read`: off, the door checks nothing here
    on: bool,
    last: RwLock<Option<(MemberView, u64)>>,
    /// how old the view may be and still be fresh (ms)
    max_age_ms: u64,
}

impl DoorCell {
    fn new(on: bool, max_age_ms: u64) -> DoorCell {
        DoorCell { on, last: RwLock::new(None), max_age_ms }
    }
    fn set(&self, v: MemberView, at_ms: u64) {
        *self.last.write().unwrap_or_else(|p| p.into_inner()) = Some((v, at_ms));
    }
    /// What the door reads at `now_ms` (see [`DoorView`]).
    pub fn view(&self, now_ms: u64) -> DoorView {
        if !self.on {
            return DoorView::Off;
        }
        match &*self.last.read().unwrap_or_else(|p| p.into_inner()) {
            Some((v, at)) if now_ms.saturating_sub(*at) <= self.max_age_ms => DoorView::Fresh(v.clone()),
            Some((v, _)) => DoorView::Stale(v.clone()),
            None => DoorView::Unavailable,
        }
    }
    /// May a write signed by `signer`, whose registry role is `role`, pass the door? Only a
    /// `person` or `steward` key is checked; the view's age does not change the answer once a
    /// view exists.
    pub fn check(&self, role: Option<&str>, signer: &str) -> Result<(), DoorDenied> {
        if !self.on || !matches!(role, Some("person") | Some("steward")) {
            return Ok(());
        }
        match &*self.last.read().unwrap_or_else(|p| p.into_inner()) {
            Some((v, _)) => v.check(role, signer).map_err(DoorDenied::Refused),
            None => Err(DoorDenied::NoView),
        }
    }
}

/// Events read per page while a window is scanned.
const WINDOW_PAGE: usize = 1000;

/// Scan the log after `after` through `to` for `w`'s key; the seq scanned through.
fn scan_window(store: &FjallStore, w: &mut Window, after: u64, to: u64) -> Result<u64, String> {
    let mut at = after;
    while at < to {
        let page = store.events(at, &EventFilter { limit: Some(WINDOW_PAGE), ..Default::default() }).map_err(|e| format!("window scan: {e}"))?;
        for r in &page.events {
            if r.seq > to {
                return Ok(to);
            }
            if r.pubkey() == Some(w.pubkey.as_str()) && w.admits(r.seq, r.received_at_ms) {
                w.push(WindowEvent::of(r.seq, r.received_at_ms, &r.event));
            }
        }
        if page.next_after_seq <= at {
            break;
        }
        at = page.next_after_seq;
    }
    Ok(at.min(to))
}

impl DirectoryLoop {
    /// The loop for a config section, reading through `client` (the composing binary's; none: the
    /// core's [`HttpClient`] for `kind` `http`, else refused). `signer` replaces the config's signer.
    #[allow(clippy::too_many_arguments)]
    pub fn new(store: Arc<FjallStore>, clock: Clock, data_dir: PathBuf, health: Arc<Health>, d: &DirectorySection, client: Option<Arc<dyn DirectoryClient>>, signer: Option<Arc<dyn DraftSigner>>) -> Result<DirectoryLoop, ConfigError> {
        let client = match client {
            Some(c) => c,
            None if d.is_http() => Arc::new(HttpClient) as Arc<dyn DirectoryClient>,
            None => return Err(ConfigError::DirectoryNotInBuild),
        };
        let credential = read_secret(d.credential()?)?;
        // the client vouches that the credential is a member-read one
        if d.member_read {
            client.check_member_read(&credential).map_err(|e| ConfigError::Invalid(format!("directory.member_read: {e}")))?;
        }
        let directory = client.build(d, credential).map_err(|e| ConfigError::Invalid(format!("directory: {e}")))?;
        let signer = match signer {
            Some(s) => s,
            None => signer_from(d)?,
        };
        let io = |what: &str, e: std::io::Error| ConfigError::Invalid(format!("{what}: {e}"));
        let state = read_state(&data_dir).map_err(|e| io(STATE, e))?;
        let pending = read_pending(&data_dir).map_err(|e| io(PENDING, e))?;
        health.directory_enabled();
        if d.member_read && signer.name() != "hold" {
            return Err(ConfigError::DirectorySigner("member_read drafts registry changes: the signer is hold".into()));
        }
        let door = Arc::new(DoorCell::new(d.member_read, DOOR_VIEW_MAX_PASSES * d.interval_s * 1000));
        Ok(DirectoryLoop { store, clock, data_dir, health, directory, org_id: d.org_id.clone(), signer, state, pending, last_summary: None, member_read: d.member_read, door, door_on: d.member_read && d.door, window_list: d.member_read && d.window_list, windows: BTreeMap::new() })
    }

    /// What the door checks a person's or steward's key against at `now_ms`
    /// (see [`DoorView`]: `Unavailable` means refuse, never "not configured").
    pub fn door_view(&self, now_ms: u64) -> DoorView {
        self.door.view(now_ms)
    }

    /// The view the `/mcp` door checks (shared; `directory.door` hands it to the door).
    pub fn door_cell(&self) -> Arc<DoorCell> {
        self.door.clone()
    }

    /// The windows of `view`'s stopped person and steward keys, and the marks of the
    /// active ones (`head0`: the log's head before this pass read the directory).
    fn windows(&mut self, view: &MemberView, registry: &crate::signed::Registry, org: &crate::work::org::OrgState, head0: u64, now_ms: u64, marks: &mut BTreeMap<String, ActiveMark>) -> Result<Vec<Window>, String> {
        let mut out = vec![];
        let mut kept: BTreeMap<String, (Window, u64)> = BTreeMap::new();
        let head = self.store.head();
        marks.retain(|pk, _| registry.get(pk).is_some_and(|a| matches!(a.role.as_str(), "person" | "steward")));
        for x in crate::directory::window::split(view, registry) {
            let (pk, role, why) = match x {
                Ok(pk) => {
                    marks.insert(pk, ActiveMark { at_ms: now_ms, head: head0 });
                    continue;
                }
                Err(stopped) => stopped,
            };
            let start = WindowStart::of(marks.get(&pk), view, &pk);
            let stop = crate::directory::window::log_stop(org, &pk, &why);
            let fresh = Window::new(&pk, &role, &why, start, stop);
            // the same window as the last pass: scan only what was appended since
            let (mut w, from) = match self.windows.remove(&pk) {
                Some((w, through)) if (w.start, w.stop_seq, w.why.as_str(), w.role.as_str(), w.member_id.as_deref()) == (fresh.start, fresh.stop_seq, fresh.why.as_str(), fresh.role.as_str(), fresh.member_id.as_deref()) => (w, through),
                _ => (fresh, start.scan_after()),
            };
            let to = w.scan_to(head);
            let through = scan_window(&self.store, &mut w, from, to)?;
            out.push(w.clone());
            kept.insert(pk, (w, through));
        }
        self.windows = kept;
        Ok(out)
    }

    pub fn signer_name(&self) -> &str {
        self.signer.name()
    }

    /// One pass: read, reconcile, sign or hold, append; then report the drift.
    pub fn pass(&mut self) -> DirectoryReport {
        let rep = self.run();
        // a waiting pass reads nothing, unless the door needs its view (then a failed read shows)
        if !rep.waiting || rep.error.is_some() {
            self.health.directory_pass(rep.error.is_none(), if rep.in_step() { None } else { Some(rep.summary()) });
            let s = rep.summary();
            if self.last_summary.as_ref() != Some(&s) {
                crate::service::log::info("directory_drift", serde_json::json!({"summary": s}));
                self.last_summary = Some(s);
            }
        }
        rep
    }

    fn run(&mut self) -> DirectoryReport {
        let mut rep = DirectoryReport::default();
        let info = match self.store.project_info() {
            Ok(Some(p)) => p,
            Ok(None) => {
                rep.waiting = true;
                // with the door on, the steward's `project.created` is a write the door
                // checks, so the view cannot wait for the project: read the members for it alone
                // (no reconcile, no drafts, no window; otherwise a pass waits and reads nothing)
                if self.door_on {
                    match self.directory.members(&self.org_id) {
                        Ok(m) => {
                            rep.members = m.len();
                            self.door.set(MemberView::from_members(&m), self.clock.now_ms());
                        }
                        Err(e) => rep.error = Some(format!("directory: {e}")),
                    }
                }
                return rep;
            }
            Err(e) => {
                rep.error = Some(format!("store: {e}"));
                return rep;
            }
        };
        // every event received after this read has a seq above this head
        let head0 = self.store.head();
        let members = match self.directory.members(&self.org_id) {
            Ok(m) => m,
            Err(e) => {
                rep.error = Some(format!("directory: {e}"));
                return rep;
            }
        };
        let (registry, reg_seq) = match self.store.current_registry().and_then(|r| self.store.project_meta().map(|m| (r, m.registries.last().map(|(s, _)| *s).unwrap_or(0)))) {
            Ok(x) => x,
            Err(e) => {
                rep.error = Some(format!("store: {e}"));
                return rep;
            }
        };
        rep.members = members.len();
        rep.sponsor_active_disagree = sponsor_active_disagreements(&members);
        let basis = format!("org:{}/registry:{}", info.org.policy_seq.unwrap_or(0), reg_seq);
        let opts = crate::directory::ReconcileOptions { close_gaps: self.member_read };
        let mut marks = if self.window_list { self.state.active.clone() } else { BTreeMap::new() };
        let mut r = crate::directory::reconcile_with(&members, &info.org, &registry, opts);
        if self.member_read {
            // the role map in force at head, narrowings first; always a steward's signature.
            // A malformed section drafts nothing and is reported (never the defaults in its place)
            match crate::work::directory_roles::DirectoryRoles::in_force(&info, self.store.head() + 1) {
                Ok(map) => {
                    let roles = crate::directory::registry_drafts(&members, &registry, &map, &info.org, self.store.policy(), self.clock.now_s());
                    r.drafts.splice(0..0, roles.drafts);
                    rep.roles = Some(roles.report);
                }
                Err(e) => rep.roles = Some(crate::directory::RoleReport { section_invalid: Some(e.detail.map(|d| d.to_string()).unwrap_or_else(|| e.reason.name())), ..Default::default() }),
            }
            rep.orphans = std::mem::take(&mut r.orphans);
            let view = MemberView::from_members(&members);
            let read_ms = self.clock.now_ms();
            // the door's view first: a window's first scan may read the whole log
            self.door.set(view.clone(), read_ms);
            if self.window_list {
                match self.windows(&view, &registry, &info.org, head0, read_ms, &mut marks) {
                    Ok(w) => rep.windows = w,
                    Err(e) => rep.failed.push(("window".into(), e)),
                }
            }
        }
        rep.unmapped = r.unmapped;
        rep.unregistered = r.unregistered.into_iter().map(|(m, _)| m).collect();
        rep.skipped = r.skipped;

        let (now_ms, now_s) = (self.clock.now_ms(), self.clock.now_s());
        let mut refused = BTreeMap::new();
        let mut held = vec![];
        for d in &r.drafts {
            *rep.drafts.entry(kind_name(d.kind)).or_default() += 1;
            let cid = client_id(d, &basis);
            if let Some(e) = self.state.refused.get(&cid) {
                rep.still_refused.push(label(d));
                refused.insert(cid, e.clone());
                continue;
            }
            // a new sponsor is the steward's decision, and so is every registry change (a widening
            // never comes from a service key): no signer is ever asked
            if matches!(d.kind, DraftKind::RegistryNarrow | DraftKind::RegistryWiden) {
                rep.held.push(label(d));
                held.push(PendingDraft { client_id: cid, held: "a registry change is a steward's signature; no service signer is asked to sign it".into(), draft: d.clone(), window: None });
                continue;
            }
            if d.kind == DraftKind::NewSponsor {
                rep.held.push(label(d));
                held.push(PendingDraft { client_id: cid, held: "a new sponsor is a steward's decision; no service signer is asked to sign it".into(), draft: d.clone(), window: None });
                continue;
            }
            match self.signer.sign(d, &info.id, now_s, &cid) {
                Signed::Held(why) => {
                    rep.held.push(label(d));
                    held.push(PendingDraft { client_id: cid, held: why, draft: d.clone(), window: None });
                }
                Signed::Failed(e) => rep.failed.push((label(d), e)),
                Signed::Event(ev) => match append(&self.store, &ev) {
                    Ok(true) => rep.appended += 1,
                    Ok(false) => rep.duplicates += 1,
                    Err(AppendError::Refused(why)) => {
                        rep.refused.push((label(d), why.clone()));
                        refused.insert(cid, RefusedEntry { kind: kind_name(d.kind), pubkey: d.pubkey.clone(), member_id: d.member_id.clone(), reject: why, at_ms: now_ms });
                    }
                    Err(AppendError::Transient(why)) => rep.failed.push((label(d), format!("rejected: {why}"))),
                    Err(AppendError::Failed(e)) => rep.failed.push((label(d), e)),
                },
            }
        }
        // each window next to its key's draft; a window with no draft (its stop has
        // landed) on its own
        let mut loose = vec![];
        for w in &rep.windows {
            let mut placed = false;
            for p in held.iter_mut().filter(|p| p.draft.pubkey == w.pubkey) {
                p.window = Some(w.clone());
                placed = true;
            }
            if !placed {
                loose.push(w.clone());
            }
        }
        // keep only the refusals still drafted against this log state, so the file stays small
        let state = LoopState { refused, active: marks };
        if state != self.state {
            if let Err(e) = ops::write_json(&self.data_dir, STATE, &state) {
                rep.failed.push(("state".into(), e.to_string()));
            }
            self.state = state;
        }
        if held != self.pending.drafts || self.pending.basis != basis || loose != self.pending.windows {
            let p = Pending { at_ms: now_ms, project: Some(info.id.clone()), basis, drafts: held, windows: loose };
            if let Err(e) = ops::write_json(&self.data_dir, PENDING, &p) {
                rep.failed.push(("pending".into(), e.to_string()));
            }
            self.pending = p;
        }
        rep
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(kind: DraftKind, pk: &str, content: Value) -> Draft {
        Draft { kind, pubkey: pk.into(), member_id: Some("m-1".into()), event_type: "project.profile_set".into(), content, why: "test".into() }
    }

    #[test]
    fn client_ids_follow_the_draft_and_the_log_state() {
        let d = draft(DraftKind::Pause, "aa", json!({"pubkey": "aa", "kind": "agent", "lifecycle": "paused", "teams": []}));
        let id = client_id(&d, "org:3/registry:2");
        assert!(id.starts_with("dir-") && id.len() == 36, "{id}");
        assert!(id.len() <= crate::signed::CLIENT_ID_MAX);
        // key order in the content does not matter: the content is canonical
        let same = draft(DraftKind::Pause, "aa", json!({"teams": [], "lifecycle": "paused", "kind": "agent", "pubkey": "aa"}));
        assert_eq!(client_id(&same, "org:3/registry:2"), id);
        // another log state, kind, key or content: another id
        assert_ne!(client_id(&d, "org:4/registry:2"), id);
        assert_ne!(client_id(&d, "org:3/registry:5"), id);
        assert_ne!(client_id(&draft(DraftKind::Profile, "aa", d.content.clone()), "org:3/registry:2"), id);
        assert_ne!(client_id(&draft(DraftKind::Pause, "bb", d.content.clone()), "org:3/registry:2"), id);
        assert_ne!(client_id(&draft(DraftKind::Pause, "aa", json!({"lifecycle": "retired"})), "org:3/registry:2"), id);
    }

    #[cfg(feature = "dev-signer")]
    #[test]
    fn the_steward_signer_signs_only_its_kinds_and_never_a_new_sponsor() {
        let key = crate::signed::Signer::from_seed("directory-signer-test");
        let s = StewardKeyFileSigner::new(key.clone(), &[DraftKind::Pause, DraftKind::NewSponsor]);
        let content = json!({"pubkey": "aa", "kind": "agent", "lifecycle": "paused", "teams": []});
        match s.sign(&draft(DraftKind::Pause, "aa", content.clone()), "pj-1", 100, "dir-x") {
            Signed::Event(e) => {
                assert_eq!((e.pubkey.as_str(), e.created_at), (key.pubkey().as_str(), 100));
                assert!(e.tags.contains(&vec!["c".to_string(), "dir-x".to_string()]) && e.tags.contains(&vec!["j".to_string(), "pj-1".to_string()]));
                assert!(e.verify_crypto().is_ok());
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(s.sign(&draft(DraftKind::NewSponsor, "aa", content.clone()), "pj-1", 100, "dir-y"), Signed::Held(w) if w.contains("steward's decision")), "listed or not, a new sponsor is held");
        assert!(matches!(s.sign(&draft(DraftKind::Profile, "aa", content.clone()), "pj-1", 100, "dir-z"), Signed::Held(w) if w.contains("sign_kinds")));
        assert!(matches!(HoldSigner.sign(&draft(DraftKind::Pause, "aa", content), "pj-1", 100, "dir-x"), Signed::Held(_)));
        assert_eq!((HoldSigner.pubkey(), s.pubkey()), (None, Some(key.pubkey().clone())));
    }

    #[test]
    fn the_hold_signer_signs_nothing() {
        let content = json!({"pubkey": "aa", "kind": "agent", "lifecycle": "paused", "teams": []});
        for k in [DraftKind::Profile, DraftKind::Pause, DraftKind::Retire, DraftKind::NewSponsor] {
            assert!(matches!(HoldSigner.sign(&draft(k, "aa", content.clone()), "pj-1", 100, "dir-x"), Signed::Held(_)));
        }
        assert_eq!((HoldSigner.name(), HoldSigner.pubkey()), ("hold", None));
    }

    #[test]
    fn the_summary_names_only_what_drifts() {
        let mut r = DirectoryReport::default();
        assert!(r.in_step());
        assert_eq!(r.summary(), json!({"drift": 0, "drafts": {}, "held": 0}));
        r.drafts.insert("pause".into(), 2);
        r.held.push("pause:m-1".into());
        r.sponsor_active_disagree.push("m-2".into());
        assert!(!r.in_step());
        assert_eq!(r.summary(), json!({"drift": 2, "drafts": {"pause": 2}, "held": 1, "sponsor_active_disagree": ["m-2"]}));
    }
}

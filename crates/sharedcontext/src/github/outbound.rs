//! Mode A outbound: fold → GitHub. Marker-first create, whole-body update, relation mirroring,
//! and the events the service appends afterwards (`ref.set`, `adapter.synced{out}`).
//!
//! The projector writes **only** title, body and the `sc:` label namespace (issues) or one sticky
//! comment (changes). It never sets `state`, assignees, or anything agent-internal.

use crate::github::client::{parse_external_id, Fetched, GhError, GitHubClient, Issue, RelationOutcome};
use crate::github::events::{EventAuthor, SignError};
use crate::github::port::{Capabilities, Projection};
use crate::github::render::{self, merge_labels, IssueBody, RenderConfig};
use crate::github::view::NodeView;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use crate::work::Event;
use tokio::sync::Mutex;

/// Fields the adapter owns on GitHub for an issue node in mode A (recorded in `ref.set`).
pub const FIELDS_OWNED_ISSUE: &[&str] = &["labels"];
/// What one outbound write touches (recorded in `adapter.synced.fields`).
pub const FIELDS_WRITTEN_ISSUE: &[&str] = &["title", "body", "labels"];
pub const FIELDS_WRITTEN_CHANGE: &[&str] = &["comment"];
/// Body ownership by origin: what the projector owns of an issue it linked but did not open
/// (recorded in its `ref.set` and in `adapter.synced.fields`).
pub const FIELDS_OWNED_LINKED: &[&str] = &["body_section"];

#[derive(Debug, thiserror::Error)]
pub enum ProjectError {
    #[error(transparent)]
    GitHub(#[from] GhError),
    #[error(transparent)]
    Sign(#[from] SignError),
    #[error("node {0} has an unparsable github external_id `{1}`")]
    BadRef(String, String),
    /// The section would take the issue body past GitHub's limit; the service parks the node.
    #[error("node {0}: the body with the section would be {1} characters, past the code host's limit of {2}")]
    BodyTooLong(String, usize, usize),
}

/// Where other nodes live on GitHub, for relations (`parent`, `blocked by`). The caller builds it
/// from the fold (every node's `refs.github.external_id`); the projector adds what it creates.
pub trait RefIndex: Send + Sync {
    fn issue_number(&self, node_id: &str) -> Option<u64>;
}

/// Body ownership by origin: who signed a node's folded GitHub ref, read from the log (the
/// pubkey of its last `ref.set{system: github}`). `fields_owned` is whatever the ref's signer
/// wrote, so it alone cannot say who opened the issue; the projector opened it only when that
/// signer is its own key. The service reads it from the node's events.
pub trait RefSigners: Send + Sync {
    fn github_ref_signer(&self, node_id: &str) -> Option<String>;

    /// The last `ref.set{system: github}` for `node_id` that `pubkey` signed, if any. Whether the
    /// projector opened an issue is read from its **own** last ref, so a later `ref.set` someone
    /// else signs (a `blocked_by` update, say) cannot turn an issue the projector opened into a
    /// linked one for good; only the projector's own later ref changes it. `None` (the default)
    /// falls back to the last ref's signer and `fields_owned`.
    fn own_github_ref(&self, _node_id: &str, _pubkey: &str) -> Option<OwnGithubRef> {
        None
    }
}

/// A node's GitHub ref as one signer last wrote it: which issue, and what it claimed to own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnGithubRef {
    pub external_id: String,
    pub fields_owned: Vec<String>,
}

/// A `RefIndex` over a folded snapshot's node views.
#[derive(Debug, Default, Clone)]
pub struct SnapshotIndex {
    numbers: BTreeMap<String, u64>,
}

impl SnapshotIndex {
    pub fn from_views<'a>(views: impl IntoIterator<Item = &'a NodeView>, repo_slug: &str) -> Self {
        let mut numbers = BTreeMap::new();
        for v in views {
            if let Some(r) = v.github_ref() {
                if let Some((o, r, n)) = parse_external_id(&r.external_id) {
                    if format!("{o}/{r}") == repo_slug {
                        numbers.insert(v.id.clone(), n);
                    }
                }
            }
        }
        SnapshotIndex { numbers }
    }
    pub fn insert(&mut self, node_id: &str, number: u64) {
        self.numbers.insert(node_id.to_string(), number);
    }
}

impl RefIndex for SnapshotIndex {
    fn issue_number(&self, node_id: &str) -> Option<u64> {
        self.numbers.get(node_id).copied()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// `POST /issues` happened; `ref.set` + `adapter.synced` returned.
    Created,
    /// The marker search found an issue the log did not know: `ref.set` returned (+ update if stale).
    Healed,
    /// `PATCH` happened; `adapter.synced` returned.
    Updated,
    /// Render equals what GitHub holds: no write, no event.
    Unchanged,
    /// Change node: sticky PR comment created or updated.
    CommentWritten,
    /// Nothing to project (change without a PR, non-github repo, …).
    Skipped(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationReport {
    pub relation: &'static str,
    pub from_node: String,
    pub to_node: String,
    pub outcome: Option<RelationOutcome>,
    pub note: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ProjectOutcome {
    pub node_id: String,
    pub action: Action,
    pub external_id: Option<String>,
    pub url: Option<String>,
    pub external_version: Option<String>,
    /// Signed, unappended. The service appends them in order.
    pub events: Vec<Event>,
    pub relations: Vec<RelationReport>,
    /// The opener removed the section's markers and this render appended it once more.
    pub section_restored: bool,
}

#[derive(Clone, Debug, Default)]
struct Cached {
    number: u64,
    issue_id: u64,
    etag: Option<String>,
    title: String,
    body: String,
    labels: Vec<String>,
    updated_at: String,
}

pub struct Projector {
    pub client: Arc<GitHubClient>,
    pub render: RenderConfig,
    pub author: EventAuthor,
    index: Arc<dyn RefIndex>,
    cache: Mutex<BTreeMap<String, Cached>>,
    /// node → GitHub database id for relation calls (filled from every issue we touch)
    ids: Mutex<BTreeMap<u64, u64>>,
    relations_done: Mutex<HashSet<(&'static str, u64, u64)>>,
    /// node_ids created in this process: a second create for one of them is a bug, never a request.
    created: Mutex<BTreeMap<String, u64>>,
    /// Body ownership by origin: on an issue the projector did not open, write only the
    /// marked section of its body; who opened it is read from the ref's signer. `None` (the
    /// default, off): the whole body is rendered, as before.
    body_sections: Option<Arc<dyn RefSigners>>,
}

impl Projection for Projector {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            backend: "github".into(),
            max_depth: 8,
            inbound: vec![
                crate::github::events::change_event_type().to_string(),
                crate::github::events::EXTERNAL_STATE_CHANGED.to_string(),
                "adapter.synced".to_string(),
                "ref.set".to_string(),
            ],
            fields_owned: FIELDS_OWNED_ISSUE.iter().map(|s| s.to_string()).collect(),
            idempotency: "marker".into(),
            gate_kinds: vec![],
            goals: "mirror".into(),
            goals_as: format!("label:{}<slug>", render::goal_label("")),
        }
    }
    fn render(&self, view: &NodeView) -> IssueBody {
        render::render(&self.render, view)
    }
}

impl Projector {
    pub fn new(client: Arc<GitHubClient>, render: RenderConfig, author: EventAuthor, index: Arc<dyn RefIndex>) -> Self {
        Projector {
            client,
            render,
            author,
            index,
            cache: Mutex::new(BTreeMap::new()),
            ids: Mutex::new(BTreeMap::new()),
            relations_done: Mutex::new(HashSet::new()),
            created: Mutex::new(BTreeMap::new()),
            body_sections: None,
        }
    }

    /// Turn on body ownership by origin (the adapter entry's `body_sections`), with
    /// where to read each ref's signer.
    pub fn with_body_sections(mut self, signers: Arc<dyn RefSigners>) -> Self {
        self.body_sections = Some(signers);
        self
    }

    /// Whether this projector's own ref for the node (signed by its key) points at the
    /// issue the node's folded ref names and records `field`. Read from the projector's own last
    /// github `ref.set` when the source has it (a later foreign `ref.set` does not flip ownership,
    /// the projector's own later one does); else from the last ref's signer and
    /// `fields_owned`. Anything else, an unknown signer included, is not.
    fn own_ref_records(&self, view: &NodeView, signers: &dyn RefSigners, field: impl Fn(&str) -> bool) -> bool {
        let Some(r) = view.github_ref() else { return false };
        if let Some(own) = signers.own_github_ref(&view.id, &self.author.pubkey) {
            return own.external_id == r.external_id && own.fields_owned.iter().any(|f| field(f));
        }
        signers.github_ref_signer(&view.id).as_deref() == Some(self.author.pubkey.as_str()) && r.fields_owned.iter().any(|f| field(f))
    }

    /// Project one node view. Idempotent: calling it twice with the same view performs at most one
    /// create and no second write.
    pub async fn project(&self, view: &NodeView) -> Result<ProjectOutcome, ProjectError> {
        if view.is_goal() {
            // goals are mirrored: no GitHub object; a goal shows as `sc:goal:<slug>` on served issues
            return Ok(skipped(view, "goal: mirrored as sc:goal:<slug> labels on the issues that serve it".into()));
        }
        if view.kind == "change" {
            return self.project_change(view).await;
        }
        self.project_issue(view).await
    }

    async fn project_issue(&self, view: &NodeView) -> Result<ProjectOutcome, ProjectError> {
        let rendered = render::render_issue(&self.render, view);
        let mut events = vec![];
        let mut action;

        // 1. Where is it? The log's ref first, then this process's memory, then the marker search.
        let known_number: Option<u64> = match view.github_ref() {
            Some(r) if !r.external_id.is_empty() => {
                let (o, rp, n) = parse_external_id(&r.external_id).ok_or_else(|| ProjectError::BadRef(view.id.clone(), r.external_id.clone()))?;
                if format!("{o}/{rp}") != self.client.repo_slug() {
                    return Ok(skipped(view, format!("ref points at {o}/{rp}, this projector serves {}", self.client.repo_slug())));
                }
                if let Some(signers) = &self.body_sections {
                    if !self.own_ref_records(view, signers.as_ref(), opened_here) {
                        return self.project_linked_issue(view, n, signers.as_ref()).await;
                    }
                }
                Some(n)
            }
            _ => self.created.lock().await.get(&view.id).copied(),
        };

        let mut current: Option<Issue> = None;
        let number = match known_number {
            Some(n) => {
                action = Action::Updated;
                n
            }
            None => match self.client.search_issue_by_marker(&view.id).await? {
                // a node marker found only inside a section (written by an earlier
                // render) is someone else's issue the node was linked to, never one opened here:
                // heal it as linked, so the opener's body is kept.
                Some(found)
                    if self.body_sections.is_some()
                        && !render::marker_outside_sections(found.body.as_deref().unwrap_or_default(), &view.id) =>
                {
                    let signers = self.body_sections.clone().expect("checked");
                    let mut out = self.project_linked_issue(view, found.number, signers.as_ref()).await?;
                    if out.action == Action::Unchanged || out.action == Action::Updated {
                        out.action = Action::Healed;
                    }
                    return Ok(out);
                }
                Some(found) => {
                    // heal: the log lost (or never got) the ref.set
                    events.push(self.author.ref_set(&view.id, &self.client.external_id(found.number), &found.html_url, FIELDS_OWNED_ISSUE)?);
                    action = Action::Healed;
                    let n = found.number;
                    current = Some(found);
                    n
                }
                None => {
                    // 2. create, exactly once
                    let labels = merge_labels(&[], &rendered.labels);
                    let created = self.client.create_issue(&rendered.title, &rendered.body_markdown, &labels).await?;
                    self.created.lock().await.insert(view.id.clone(), created.number);
                    let ext = self.client.external_id(created.number);
                    events.push(self.author.ref_set(&view.id, &ext, &created.html_url, FIELDS_OWNED_ISSUE)?);
                    events.push(self.author.adapter_synced(&view.id, &ext, "out", FIELDS_WRITTEN_ISSUE, &created.updated_at, None)?);
                    self.remember(&view.id, &created).await;
                    let relations = self.mirror_relations(view, created.number, created.id).await;
                    return Ok(ProjectOutcome {
                        node_id: view.id.clone(),
                        action: Action::Created,
                        external_id: Some(ext),
                        url: Some(created.html_url),
                        external_version: Some(created.updated_at),
                        events,
                        relations,
                        section_restored: false,
                    });
                }
            },
        };

        // 3. Compare with what GitHub holds (cache → conditional GET), then whole-body PATCH if stale.
        let cached = self.cache.lock().await.get(&view.id).cloned();
        let current = match current {
            Some(c) => c,
            None => match self.client.get_issue(number, cached.as_ref().and_then(|c| c.etag.as_deref())).await? {
                Fetched::NotModified => {
                    let c = cached.clone().expect("304 only with a cached etag");
                    Issue {
                        number: c.number,
                        id: c.issue_id,
                        title: c.title,
                        body: Some(c.body),
                        labels: c.labels.into_iter().map(|name| crate::github::client::Label { name }).collect(),
                        updated_at: c.updated_at,
                        etag: c.etag,
                        html_url: format!("https://github.com/{}/issues/{}", self.client.repo_slug(), c.number),
                        ..Default::default()
                    }
                }
                Fetched::Modified(i) => i,
            },
        };
        let ext = self.client.external_id(number);
        let want_labels = merge_labels(&current.label_names(), &rendered.labels);
        let same = current.title == rendered.title
            && current.body.as_deref().unwrap_or("") == rendered.body_markdown
            && same_set(&current.label_names(), &want_labels);
        let (final_issue, version) = if same {
            if action == Action::Updated {
                action = Action::Unchanged;
            }
            let v = current.updated_at.clone();
            (current, v)
        } else {
            let updated = self.client.update_issue(number, &rendered.title, &rendered.body_markdown, &want_labels).await?;
            events.push(self.author.adapter_synced(&view.id, &ext, "out", FIELDS_WRITTEN_ISSUE, &updated.updated_at, None)?);
            if action == Action::Unchanged {
                action = Action::Updated;
            }
            let v = updated.updated_at.clone();
            (updated, v)
        };
        self.remember(&view.id, &final_issue).await;
        let relations = self.mirror_relations(view, number, final_issue.id).await;
        Ok(ProjectOutcome {
            node_id: view.id.clone(),
            action,
            external_id: Some(ext),
            url: Some(final_issue.html_url.clone()),
            external_version: Some(version),
            events,
            relations,
            section_restored: false,
        })
    }

    /// Body ownership by origin: an issue linked to the node by someone else's
    /// `ref.set`. Only the marked section of its body is written (appended once, then replaced in
    /// place); its title, labels, state and the rest of the body stay the opener's. Reconcile
    /// compares the section only, since the rest is kept byte for byte.
    async fn project_linked_issue(&self, view: &NodeView, number: u64, signers: &dyn RefSigners) -> Result<ProjectOutcome, ProjectError> {
        let current = match self.client.get_issue(number, None).await? {
            Fetched::Modified(i) => i,
            Fetched::NotModified => return Err(GhError::Decode("unexpected 304 without If-None-Match".into()).into()),
        };
        let body = current.body.clone().unwrap_or_default();
        let section = render::render_section(&self.render, view);
        let (want, how) = render::splice_section(&body, &view.id, &section);
        let ext = self.client.external_id(number);
        let owned_before = self.own_ref_records(view, signers, |f| f == "body_section");
        let mut events = vec![];
        if !owned_before {
            events.push(self.author.ref_set(&view.id, &ext, &current.html_url, FIELDS_OWNED_LINKED)?);
        }
        if want == body {
            return Ok(ProjectOutcome {
                node_id: view.id.clone(),
                action: Action::Unchanged,
                external_id: Some(ext),
                url: Some(current.html_url),
                external_version: Some(current.updated_at),
                events,
                relations: vec![],
                section_restored: false,
            });
        }
        let chars = want.chars().count();
        if chars > render::BODY_MAX_CHARS {
            return Err(ProjectError::BodyTooLong(view.id.clone(), chars, render::BODY_MAX_CHARS));
        }
        let updated = self.client.update_issue_body(number, &want).await?;
        events.push(self.author.adapter_synced(&view.id, &ext, "out", FIELDS_OWNED_LINKED, &updated.updated_at, None)?);
        self.ids.lock().await.insert(updated.number, updated.id);
        Ok(ProjectOutcome {
            node_id: view.id.clone(),
            action: Action::Updated,
            external_id: Some(ext),
            url: Some(updated.html_url.clone()),
            external_version: Some(updated.updated_at),
            events,
            relations: vec![],
            section_restored: how == render::Spliced::Appended && owned_before,
        })
    }

    /// A change node is projected as one sticky, marker-bearing comment on its PR. The PR body is
    /// the author's; the adapter never edits it, and never sets PR labels or state.
    async fn project_change(&self, view: &NodeView) -> Result<ProjectOutcome, ProjectError> {
        let pr = match &view.pr {
            Some(p) if p.number > 0 => p.clone(),
            _ => return Ok(skipped(view, "change has no PR yet".into())),
        };
        if format!("{}/{}", pr.owner, pr.repo) != self.client.repo_slug() {
            return Ok(skipped(view, format!("PR is in {}/{}, this projector serves {}", pr.owner, pr.repo, self.client.repo_slug())));
        }
        let rendered = render::render_change(&self.render, view);
        let marker = render::marker(&view.id);
        let ext = format!("{}#{}", self.client.repo_slug(), pr.number);
        let mut events = vec![];
        let existing = self.client.list_comments(pr.number).await?.into_iter().find(|c| c.body.contains(&marker));
        let (comment, wrote) = match existing {
            Some(c) if c.body == rendered.body_markdown => (c, false),
            Some(c) => (self.client.update_comment(c.id, &rendered.body_markdown).await?, true),
            None => (self.client.create_comment(pr.number, &rendered.body_markdown).await?, true),
        };
        // `ref.set` once: when the log has no ref and this process has not already emitted it
        if view.github_ref().is_none() && !self.created.lock().await.contains_key(&view.id) {
            events.push(self.author.ref_set(&view.id, &ext, &comment.html_url, &[])?);
            self.created.lock().await.insert(view.id.clone(), pr.number);
        }
        if wrote {
            events.push(self.author.adapter_synced(&view.id, &ext, "out", FIELDS_WRITTEN_CHANGE, &comment.updated_at, None)?);
        }
        Ok(ProjectOutcome {
            node_id: view.id.clone(),
            action: if wrote { Action::CommentWritten } else { Action::Unchanged },
            external_id: Some(ext),
            url: Some(comment.html_url),
            external_version: Some(comment.updated_at),
            events,
            relations: vec![],
            section_restored: false,
        })
    }

    async fn remember(&self, node_id: &str, issue: &Issue) {
        self.cache.lock().await.insert(
            node_id.to_string(),
            Cached {
                number: issue.number,
                issue_id: issue.id,
                etag: issue.etag.clone(),
                title: issue.title.clone(),
                body: issue.body.clone().unwrap_or_default(),
                labels: issue.label_names(),
                updated_at: issue.updated_at.clone(),
            },
        );
        self.ids.lock().await.insert(issue.number, issue.id);
    }

    async fn issue_id_for(&self, number: u64) -> Result<u64, GhError> {
        if let Some(id) = self.ids.lock().await.get(&number).copied() {
            return Ok(id);
        }
        match self.client.get_issue(number, None).await? {
            Fetched::Modified(i) => {
                self.ids.lock().await.insert(number, i.id);
                Ok(i.id)
            }
            Fetched::NotModified => Err(GhError::Decode("unexpected 304 without If-None-Match".into())),
        }
    }

    fn number_of(&self, node_id: &str) -> Option<u64> {
        self.index.issue_number(node_id)
    }

    /// Mirror `parent` as a sub-issue link and open `blocks` edges as dependencies. Best effort:
    /// a missing counterpart (not yet projected) is reported, not an error; the next render retries.
    async fn mirror_relations(&self, view: &NodeView, number: u64, issue_id: u64) -> Vec<RelationReport> {
        let mut out = vec![];
        if let Some(parent) = &view.parent {
            let mut rep = RelationReport { relation: "parent", from_node: view.id.clone(), to_node: parent.clone(), outcome: None, note: None };
            match self.number_of(parent).or(self.created_number(parent).await) {
                None => rep.note = Some("parent not projected yet".into()),
                Some(pn) => {
                    let key = ("parent", pn, issue_id);
                    if self.relations_done.lock().await.contains(&key) {
                        rep.outcome = Some(RelationOutcome::AlreadyPresent);
                    } else {
                        match self.client.add_sub_issue(pn, issue_id).await {
                            Ok(o) => {
                                rep.outcome = Some(o);
                                self.relations_done.lock().await.insert(key);
                            }
                            Err(e) => rep.note = Some(e.to_string()),
                        }
                    }
                }
            }
            out.push(rep);
        }
        for blocker in &view.open_blockers {
            let mut rep = RelationReport { relation: "blocked_by", from_node: view.id.clone(), to_node: blocker.clone(), outcome: None, note: None };
            match self.number_of(blocker).or(self.created_number(blocker).await) {
                None => rep.note = Some("blocker not projected yet (rendered as text)".into()),
                Some(bn) => match self.issue_id_for(bn).await {
                    Err(e) => rep.note = Some(e.to_string()),
                    Ok(bid) => {
                        let key = ("blocked_by", number, bid);
                        if self.relations_done.lock().await.contains(&key) {
                            rep.outcome = Some(RelationOutcome::AlreadyPresent);
                        } else {
                            match self.client.add_blocked_by(number, bid).await {
                                Ok(o) => {
                                    rep.outcome = Some(o);
                                    self.relations_done.lock().await.insert(key);
                                }
                                Err(e) => rep.note = Some(e.to_string()),
                            }
                        }
                    }
                },
            }
            out.push(rep);
        }
        out
    }

    async fn created_number(&self, node_id: &str) -> Option<u64> {
        self.created.lock().await.get(node_id).copied()
    }

    /// Issue numbers this process created (node → number), for the caller's index.
    pub async fn created_numbers(&self) -> BTreeMap<String, u64> {
        self.created.lock().await.clone()
    }
}

fn skipped(view: &NodeView, why: String) -> ProjectOutcome {
    ProjectOutcome { node_id: view.id.clone(), action: Action::Skipped(why), external_id: None, url: None, external_version: None, events: vec![], relations: vec![], section_restored: false }
}

/// What the projector's own `ref.set` (after a create or a marker heal) records on an issue
/// it opened: `labels` as built, or `body`. Its own `body_section`, or any ref someone else signed
/// whatever it lists, is an issue it did not open.
fn opened_here(field: &str) -> bool {
    FIELDS_OWNED_ISSUE.contains(&field) || field == "body"
}

fn same_set(a: &[String], b: &[String]) -> bool {
    let mut a = a.to_vec();
    let mut b = b.to_vec();
    a.sort();
    b.sort();
    a == b
}

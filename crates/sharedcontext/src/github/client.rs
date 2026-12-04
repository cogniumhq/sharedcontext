//! A thin GitHub REST client over `reqwest`: only the calls the projection needs, with the
//! rate-limit behaviour of `limits.rs` and ETag-conditional reads. The base URL is injectable so
//! every test runs against wiremock; nothing here ever contacts github.com in tests.
//!
//! Endpoints (REST, `X-GitHub-Api-Version: 2022-11-28`; sub-issues and dependencies are also
//! served under that version — see [`docs/github-adapter.md`](https://github.com/cogniumhq/sharedcontext/blob/main/docs/github-adapter.md) for the current docs version):
//! - `GET  /search/issues?q=…`                                            marker search (30 req/min)
//! - `GET  /repos/{o}/{r}/issues/{n}`                                      read + ETag
//! - `POST /repos/{o}/{r}/issues` · `PATCH /repos/{o}/{r}/issues/{n}`      create / whole-body update
//! - `GET  /repos/{o}/{r}/pulls/{n}`                                       PR re-read
//! - `GET|POST /repos/{o}/{r}/issues/{n}/comments` · `PATCH /repos/{o}/{r}/issues/comments/{id}`
//! - `POST /repos/{o}/{r}/issues/{parent}/sub_issues {sub_issue_id}`       parent (sub-issues API)
//! - `POST /repos/{o}/{r}/issues/{n}/dependencies/blocked_by {issue_id}`   blocked-by (dependencies API)

use crate::github::limits::{backoff_from_headers, LimitConfig, TokenBucket};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, ETAG, IF_NONE_MATCH, USER_AGENT};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum GhError {
    #[error("transport: {0}")]
    Transport(#[from] reqwest::Error),
    /// GitHub answered `status` to `call` (`<METHOD> <path>`, the query left out: it can name a
    /// node id in a marker search), with GitHub's own error text in `body`.
    #[error("github returned {status} on {call}: {body}")]
    Status { status: u16, call: String, body: String },
    #[error("rate limited after {retries} retries")]
    Limited { retries: u32 },
    #[error("decode: {0}")]
    Decode(String),
    #[error("invalid url: {0}")]
    Url(String),
}

#[derive(Clone, Debug, Deserialize, PartialEq, Default)]
pub struct Label {
    pub name: String,
}

/// An issue as GitHub returns it (the fields the adapter reads).
#[derive(Clone, Debug, Deserialize, PartialEq, Default)]
pub struct Issue {
    pub number: u64,
    /// The database id — what the sub-issues and dependencies endpoints take.
    pub id: u64,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub labels: Vec<Label>,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub state_reason: Option<String>,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub pull_request: Option<Value>,
    /// From the response's `ETag` header (not part of the JSON).
    #[serde(skip)]
    pub etag: Option<String>,
}

impl Issue {
    pub fn label_names(&self) -> Vec<String> {
        self.labels.iter().map(|l| l.name.clone()).collect()
    }
    pub fn is_pull_request(&self) -> bool {
        self.pull_request.is_some()
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Default)]
pub struct GitRef {
    #[serde(default)]
    pub sha: String,
    #[serde(default, rename = "ref")]
    pub ref_: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Default)]
pub struct PullRequest {
    pub number: u64,
    pub id: u64,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub merged: bool,
    #[serde(default)]
    pub merged_at: Option<String>,
    #[serde(default)]
    pub closed_at: Option<String>,
    #[serde(default)]
    pub merge_commit_sha: Option<String>,
    #[serde(default)]
    pub head: GitRef,
    #[serde(default)]
    pub base: GitRef,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(skip)]
    pub etag: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Default)]
pub struct Comment {
    pub id: u64,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Fetched<T> {
    NotModified,
    Modified(T),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelationOutcome {
    Added,
    AlreadyPresent,
}

#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// `https://api.github.com` in production; the wiremock URI in tests.
    pub base_url: String,
    /// Installation access token (1 h) when no app is given ([`GitHubClient::with_app`]): the
    /// caller refreshes it and the client only sends it. Unused with an app.
    pub token: String,
    pub owner: String,
    pub repo: String,
    pub user_agent: String,
    pub limits: LimitConfig,
}

impl ClientConfig {
    pub fn new(base_url: &str, token: &str, owner: &str, repo: &str) -> Self {
        ClientConfig {
            base_url: base_url.trim_end_matches('/').to_string(),
            token: token.to_string(),
            owner: owner.to_string(),
            repo: repo.to_string(),
            user_agent: concat!("sharedcontext/", env!("CARGO_PKG_VERSION")).into(),
            limits: LimitConfig::default(),
        }
    }
}

pub struct GitHubClient {
    http: reqwest::Client,
    cfg: ClientConfig,
    bucket: TokenBucket,
    now_unix: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// With an app, the installation token is minted and refreshed here; off by default.
    app: Option<Arc<crate::github::app_auth::AppInstallation>>,
}

impl std::fmt::Debug for GitHubClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubClient").field("base", &self.cfg.base_url).field("repo", &self.repo_slug()).finish()
    }
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
    /// `<METHOD> <path>` without the query, for the error of a failed answer
    call: String,
}

/// `<METHOD> <path>` of a request, the query left out.
fn call_of(method: &Method, path: &str) -> String {
    format!("{method} {}", path.split('?').next().unwrap_or(path))
}

impl GitHubClient {
    pub fn new(cfg: ClientConfig) -> Result<Self, GhError> {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?;
        let bucket = TokenBucket::new(&cfg.limits);
        Ok(GitHubClient {
            http,
            cfg,
            bucket,
            now_unix: Arc::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)),
            app: None,
        })
    }

    pub fn with_clock(mut self, now_unix: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.now_unix = now_unix;
        self
    }

    /// Authenticate as a GitHub App installation: each request carries the installation token
    /// the app mints and refreshes; a 401 drops it and the request is sent once more with a fresh
    /// one. `cfg.token` is then unused.
    pub fn with_app(mut self, app: Arc<crate::github::app_auth::AppInstallation>) -> Self {
        self.app = Some(app);
        self
    }

    pub fn repo_slug(&self) -> String {
        format!("{}/{}", self.cfg.owner, self.cfg.repo)
    }
    pub fn owner(&self) -> &str {
        &self.cfg.owner
    }
    pub fn repo(&self) -> &str {
        &self.cfg.repo
    }
    /// `owner/repo#number` — the `external_id` the adapter records in `ref.set`.
    pub fn external_id(&self, number: u64) -> String {
        format!("{}#{}", self.repo_slug(), number)
    }

    fn headers(&self, token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(ACCEPT, HeaderValue::from_static("application/vnd.github+json"));
        h.insert("X-GitHub-Api-Version", HeaderValue::from_static("2022-11-28"));
        if let Ok(v) = HeaderValue::from_str(&format!("Bearer {token}")) {
            h.insert(AUTHORIZATION, v);
        }
        if let Ok(v) = HeaderValue::from_str(&self.cfg.user_agent) {
            h.insert(USER_AGENT, v);
        }
        h
    }

    /// One request with rate-limit handling: writes take a bucket token first; 403/429 with a
    /// backoff hint sleep and retry up to `max_retries`.
    async fn request(&self, method: Method, path: &str, body: Option<&Value>, extra: Option<HeaderMap>) -> Result<Resp, GhError> {
        let is_write = matches!(method, Method::POST | Method::PATCH | Method::PUT | Method::DELETE);
        let url = format!("{}{}", self.cfg.base_url, path);
        let mut retries = 0u32;
        let mut reminted = false;
        loop {
            if is_write {
                self.bucket.acquire().await;
            }
            let token = match &self.app {
                Some(app) => app.token().await?,
                None => self.cfg.token.clone(),
            };
            let mut req = self.http.request(method.clone(), &url).headers(self.headers(&token));
            if let Some(h) = &extra {
                req = req.headers(h.clone());
            }
            if let Some(b) = body {
                req = req.json(b);
            }
            let resp = req.send().await?;
            let status = resp.status();
            let headers = resp.headers().clone();
            let text = resp.text().await?;
            if status == StatusCode::UNAUTHORIZED && !reminted {
                if let Some(app) = &self.app {
                    // the kept installation token was revoked or expired early: mint once more
                    app.invalidate().await;
                    reminted = true;
                    continue;
                }
            }
            if let Some(wait) = backoff_from_headers(status.as_u16(), &headers, (self.now_unix)(), &self.cfg.limits) {
                if retries >= self.cfg.limits.max_retries {
                    return Err(GhError::Limited { retries });
                }
                retries += 1;
                tokio::time::sleep(wait).await;
                continue;
            }
            return Ok(Resp { status, headers, body: text, call: call_of(&method, path) });
        }
    }

    fn decode<T: serde::de::DeserializeOwned>(r: &Resp) -> Result<T, GhError> {
        if !r.status.is_success() {
            return Err(GhError::Status { status: r.status.as_u16(), call: r.call.clone(), body: r.body.clone() });
        }
        serde_json::from_str(&r.body).map_err(|e| GhError::Decode(format!("{e}: {}", truncate(&r.body))))
    }

    fn etag(r: &Resp) -> Option<String> {
        r.headers.get(ETAG).and_then(|v| v.to_str().ok()).map(|s| s.to_string())
    }

    // ---- issues -----------------------------------------------------------------------------

    /// Marker-first lookup: search the repo for the hidden marker, then confirm the
    /// marker is really in the candidate's body (search tokenisation is fuzzy; the body is not).
    pub async fn search_issue_by_marker(&self, node_id: &str) -> Result<Option<Issue>, GhError> {
        let marker = crate::github::render::marker(node_id);
        let q = format!("repo:{} in:body \"{}\"", self.repo_slug(), node_id);
        let path = format!("/search/issues?q={}&per_page=10", urlencode(&q));
        let r = self.request(Method::GET, &path, None, None).await?;
        #[derive(Deserialize)]
        struct SearchResult {
            #[serde(default)]
            items: Vec<Issue>,
        }
        let sr: SearchResult = Self::decode(&r)?;
        Ok(sr.items.into_iter().find(|i| i.body.as_deref().map(|b| b.contains(&marker)).unwrap_or(false)))
    }

    pub async fn get_issue(&self, number: u64, if_none_match: Option<&str>) -> Result<Fetched<Issue>, GhError> {
        let path = format!("/repos/{}/{}/issues/{number}", self.cfg.owner, self.cfg.repo);
        let extra = if_none_match.and_then(|e| HeaderValue::from_str(e).ok()).map(|v| {
            let mut h = HeaderMap::new();
            h.insert(IF_NONE_MATCH, v);
            h
        });
        let r = self.request(Method::GET, &path, None, extra).await?;
        if r.status == StatusCode::NOT_MODIFIED {
            return Ok(Fetched::NotModified);
        }
        let mut issue: Issue = Self::decode(&r)?;
        issue.etag = Self::etag(&r);
        Ok(Fetched::Modified(issue))
    }

    pub async fn create_issue(&self, title: &str, body: &str, labels: &[String]) -> Result<Issue, GhError> {
        let path = format!("/repos/{}/{}/issues", self.cfg.owner, self.cfg.repo);
        let payload = json!({"title": title, "body": body, "labels": labels});
        let r = self.request(Method::POST, &path, Some(&payload), None).await?;
        let mut issue: Issue = Self::decode(&r)?;
        issue.etag = Self::etag(&r);
        Ok(issue)
    }

    /// Whole-body update: title, body and the full label list. Never `state`.
    pub async fn update_issue(&self, number: u64, title: &str, body: &str, labels: &[String]) -> Result<Issue, GhError> {
        let path = format!("/repos/{}/{}/issues/{number}", self.cfg.owner, self.cfg.repo);
        let payload = json!({"title": title, "body": body, "labels": labels});
        let r = self.request(Method::PATCH, &path, Some(&payload), None).await?;
        let mut issue: Issue = Self::decode(&r)?;
        issue.etag = Self::etag(&r);
        Ok(issue)
    }

    /// Body-only update: the projector's section on an issue it did not open. Never
    /// the title, labels or `state`.
    pub async fn update_issue_body(&self, number: u64, body: &str) -> Result<Issue, GhError> {
        let path = format!("/repos/{}/{}/issues/{number}", self.cfg.owner, self.cfg.repo);
        let payload = json!({"body": body});
        let r = self.request(Method::PATCH, &path, Some(&payload), None).await?;
        let mut issue: Issue = Self::decode(&r)?;
        issue.etag = Self::etag(&r);
        Ok(issue)
    }

    // ---- pulls -----------------------------------------------------------------------------

    pub async fn get_pull(&self, number: u64, if_none_match: Option<&str>) -> Result<Fetched<PullRequest>, GhError> {
        let path = format!("/repos/{}/{}/pulls/{number}", self.cfg.owner, self.cfg.repo);
        let extra = if_none_match.and_then(|e| HeaderValue::from_str(e).ok()).map(|v| {
            let mut h = HeaderMap::new();
            h.insert(IF_NONE_MATCH, v);
            h
        });
        let r = self.request(Method::GET, &path, None, extra).await?;
        if r.status == StatusCode::NOT_MODIFIED {
            return Ok(Fetched::NotModified);
        }
        let mut pr: PullRequest = Self::decode(&r)?;
        pr.etag = Self::etag(&r);
        Ok(Fetched::Modified(pr))
    }

    // ---- comments (the change projection is a sticky comment on the PR) --------------------

    pub async fn list_comments(&self, number: u64) -> Result<Vec<Comment>, GhError> {
        let path = format!("/repos/{}/{}/issues/{number}/comments?per_page=100", self.cfg.owner, self.cfg.repo);
        let r = self.request(Method::GET, &path, None, None).await?;
        Self::decode(&r)
    }

    pub async fn create_comment(&self, number: u64, body: &str) -> Result<Comment, GhError> {
        let path = format!("/repos/{}/{}/issues/{number}/comments", self.cfg.owner, self.cfg.repo);
        let r = self.request(Method::POST, &path, Some(&json!({"body": body})), None).await?;
        Self::decode(&r)
    }

    pub async fn update_comment(&self, comment_id: u64, body: &str) -> Result<Comment, GhError> {
        let path = format!("/repos/{}/{}/issues/comments/{comment_id}", self.cfg.owner, self.cfg.repo);
        let r = self.request(Method::PATCH, &path, Some(&json!({"body": body})), None).await?;
        Self::decode(&r)
    }

    // ---- relations ---------------------------------------------------------------------------

    /// Sub-issues REST: `POST /repos/{o}/{r}/issues/{parent_number}/sub_issues {sub_issue_id}`
    /// (`sub_issue_id` is the child's database `id`, not its number). A 422 means the child
    /// already has this parent (or another: `replace_parent` is deliberately not sent — parent is
    /// native truth and a divergence is reported, not forced).
    pub async fn add_sub_issue(&self, parent_number: u64, child_issue_id: u64) -> Result<RelationOutcome, GhError> {
        let path = format!("/repos/{}/{}/issues/{parent_number}/sub_issues", self.cfg.owner, self.cfg.repo);
        let r = self.request(Method::POST, &path, Some(&json!({"sub_issue_id": child_issue_id})), None).await?;
        relation_outcome(&r)
    }

    /// Issue dependencies REST: `POST /repos/{o}/{r}/issues/{n}/dependencies/blocked_by {issue_id}`.
    /// 422 = the pair already exists (idempotent on retry).
    pub async fn add_blocked_by(&self, number: u64, blocker_issue_id: u64) -> Result<RelationOutcome, GhError> {
        let path = format!("/repos/{}/{}/issues/{number}/dependencies/blocked_by", self.cfg.owner, self.cfg.repo);
        let r = self.request(Method::POST, &path, Some(&json!({"issue_id": blocker_issue_id})), None).await?;
        relation_outcome(&r)
    }
}

fn relation_outcome(r: &Resp) -> Result<RelationOutcome, GhError> {
    match r.status.as_u16() {
        200 | 201 => Ok(RelationOutcome::Added),
        422 => Ok(RelationOutcome::AlreadyPresent),
        s => Err(GhError::Status { status: s, call: r.call.clone(), body: r.body.clone() }),
    }
}

fn truncate(s: &str) -> String {
    // at a char boundary: a body with a multi-byte character across byte 200 must not panic
    match s.char_indices().nth(200) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// Percent-encode a query value (RFC 3986 unreserved kept).
pub fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Parse `owner/repo#number` (the `external_id` form) back into parts.
pub fn parse_external_id(s: &str) -> Option<(String, String, u64)> {
    let (slug, num) = s.rsplit_once('#')?;
    let (owner, repo) = slug.split_once('/')?;
    Some((owner.to_string(), repo.to_string(), num.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn external_id_roundtrip() {
        assert_eq!(parse_external_id("o/r#12"), Some(("o".into(), "r".into(), 12)));
        assert_eq!(parse_external_id("o/r"), None);
        assert_eq!(urlencode("a b\"c"), "a%20b%22c");
    }

    /// A failed answer names its call (method and path, no query), so the cause of a parked node
    /// says which request GitHub refused.
    #[test]
    fn a_status_error_names_the_call_without_the_query() {
        assert_eq!(call_of(&Method::POST, "/repos/o/r/issues/7/comments"), "POST /repos/o/r/issues/7/comments");
        assert_eq!(call_of(&Method::GET, "/search/issues?q=repo:o/r%20%22tk_1%22"), "GET /search/issues");
        let e = GhError::Status { status: 403, call: call_of(&Method::POST, "/repos/o/r/issues/7/comments"), body: r#"{"message":"Resource not accessible by integration"}"#.into() };
        assert_eq!(e.to_string(), r#"github returned 403 on POST /repos/o/r/issues/7/comments: {"message":"Resource not accessible by integration"}"#);
    }

    #[test]
    fn truncate_cuts_at_a_char_boundary() {
        let s = format!("{}é{}", "a".repeat(199), "b".repeat(50));
        assert_eq!(truncate(&s), format!("{}é…", "a".repeat(199)));
        assert_eq!(truncate("short"), "short");
    }
}

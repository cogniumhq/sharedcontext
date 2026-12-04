//! The generic HTTP directory client (feature `directory-http`): the [`Directory`] port over the
//! open contract **`sharedcontext-directory/1`** (`docs/directory-http.md`), so any directory joins
//! by serving the contract, or through a shim that does.
//!
//! - `GET {base}/orgs/{org_id}/members?limit={n}[&cursor={c}]` (required): pages of
//!   `{"members": [..], "next_cursor": string | null}` ([`MEMBERS_SCHEMA`]), each member the shape
//!   of [`DirectoryMember`].
//! - `GET {base}/users/{user_id}/memberships?limit={n}[&cursor={c}]` (optional):
//!   `{"memberships": [..], "next_cursor"}` ([`MEMBERSHIPS_SCHEMA`]); 404 or 501 is
//!   [`DirectoryError::Unsupported`].
//! - `Authorization: Bearer <token>`; the token never reaches a log (`Debug` prints `[redacted]`).
//!
//! **Complete or error.** A read follows `next_cursor` until it is null, empty or absent, and
//! returns every page or an error, never a short list: a page that fails, a body that does not
//! match the schema, a repeated cursor, more than `max_pages` pages, a member listed twice or a
//! member of another org fails the whole read. Fields the contract does not name are ignored
//! (additive changes stay `v1`). No redirect is followed (the bearer goes only to `base_url`).

use super::model::{DirectoryError, DirectoryMember, MemberKey, Membership, CUSTODY_DIRECTORY, CUSTODY_SELF};
use super::Directory;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::time::Duration;

/// The contract's name.
pub const CONTRACT: &str = "sharedcontext-directory/1";
/// The JSON Schema (2020-12) of a member page.
pub const MEMBERS_SCHEMA: &str = include_str!("../../contracts/sharedcontext-directory-1/members.schema.json");
/// The JSON Schema (2020-12) of a membership page.
pub const MEMBERSHIPS_SCHEMA: &str = include_str!("../../contracts/sharedcontext-directory-1/memberships.schema.json");
/// Members asked for per page by default.
pub const DEFAULT_PAGE_SIZE: u32 = 200;
/// Pages read at most by default before a read fails.
pub const DEFAULT_MAX_PAGES: u32 = 1000;
/// How long one request may take by default (connect and response).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// The value printed in place of the token.
const REDACTED: &str = "[redacted]";
/// How much of an error body an error carries.
const BODY_EXCERPT: usize = 200;

/// A bearer token. `Debug` prints `[redacted]`; there is no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    pub fn new(token: impl Into<String>) -> Token {
        Token(token.into().trim().to_string())
    }
    fn header(&self) -> String {
        format!("Bearer {}", self.0)
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Where the directory is and how the client reads it. `Debug` prints no token.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct HttpDirectoryConfig {
    /// The contract's base, e.g. `https://id.example.org/sharedcontext-directory/v1` (a trailing
    /// slash is dropped)
    pub base_url: String,
    pub token: Token,
    /// `?limit=` (default [`DEFAULT_PAGE_SIZE`]; at least 1)
    pub page_size: u32,
    /// a read of more pages fails (default [`DEFAULT_MAX_PAGES`]; at least 1)
    pub max_pages: u32,
    /// per request: connect, and the whole response (default [`DEFAULT_TIMEOUT`])
    pub timeout: Duration,
}

impl HttpDirectoryConfig {
    pub fn new(base_url: impl Into<String>, token: Token) -> HttpDirectoryConfig {
        HttpDirectoryConfig { base_url: base_url.into().trim_end_matches('/').to_string(), token, page_size: DEFAULT_PAGE_SIZE, max_pages: DEFAULT_MAX_PAGES, timeout: DEFAULT_TIMEOUT }
    }
    pub fn page_size(mut self, n: u32) -> Self {
        self.page_size = n.max(1);
        self
    }
    pub fn max_pages(mut self, n: u32) -> Self {
        self.max_pages = n.max(1);
        self
    }
    pub fn timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }
}

/// The client. Blocking (one request at a time); call it off an async runtime's workers.
pub struct HttpDirectory {
    cfg: HttpDirectoryConfig,
    agent: ureq::Agent,
}

impl std::fmt::Debug for HttpDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpDirectory").field("cfg", &self.cfg).finish()
    }
}

/// Percent-encode a path segment or query value (RFC 3986 unreserved kept).
fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

// ---- the wire: the schemas' shapes, required fields without defaults ------------------------

#[derive(Deserialize)]
struct WireKey {
    pubkey: String,
    custody: String,
    #[serde(default)]
    revoked_at: Option<String>,
}

#[derive(Deserialize)]
struct WireMember {
    member_id: String,
    org_id: String,
    user_id: String,
    kind: String,
    role: String,
    #[serde(default)]
    title: Option<String>,
    lifecycle: String,
    #[serde(default)]
    sponsor_member_id: Option<String>,
    teams: Vec<String>,
    keys: Vec<WireKey>,
    #[serde(default)]
    sponsor_active: Option<bool>,
}

#[derive(Deserialize)]
struct MembersPage {
    members: Vec<WireMember>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct WireMembership {
    org_id: String,
    member_id: String,
    kind: String,
    role: String,
    lifecycle: String,
}

#[derive(Deserialize)]
struct MembershipsPage {
    memberships: Vec<WireMembership>,
    #[serde(default)]
    next_cursor: Option<String>,
}

const KINDS: [&str; 2] = ["person", "agent"];
const LIFECYCLES: [&str; 3] = ["active", "paused", "retired"];

fn one_of(field: &str, v: &str, allowed: &[&str]) -> Result<(), String> {
    if allowed.contains(&v) {
        Ok(())
    } else {
        Err(format!("{field} {v:?} is not one of {allowed:?}"))
    }
}

fn non_empty(field: &str, v: &str) -> Result<(), String> {
    if v.is_empty() {
        Err(format!("{field} is empty"))
    } else {
        Ok(())
    }
}

impl WireMember {
    /// The schema's rules serde does not check, then the core's shape.
    fn into_member(self) -> Result<DirectoryMember, String> {
        non_empty("member_id", &self.member_id)?;
        let at = |e: String| format!("member {:?}: {e}", self.member_id);
        non_empty("org_id", &self.org_id).map_err(at)?;
        one_of("kind", &self.kind, &KINDS).map_err(at)?;
        one_of("lifecycle", &self.lifecycle, &LIFECYCLES).map_err(at)?;
        if self.kind == "agent" && self.sponsor_member_id.as_deref().is_none_or(str::is_empty) {
            return Err(at("an agent without sponsor_member_id".into()));
        }
        if let Some(t) = self.teams.iter().find(|t| t.is_empty()) {
            return Err(at(format!("team id {t:?} is empty")));
        }
        let mut keys = Vec::with_capacity(self.keys.len());
        for k in &self.keys {
            if k.pubkey.len() != 64 || !k.pubkey.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(at("a key's pubkey is not 64 lowercase hex".into()));
            }
            one_of("custody", &k.custody, &[CUSTODY_SELF, CUSTODY_DIRECTORY]).map_err(at)?;
            let mut key = MemberKey::new(k.pubkey.clone(), k.custody.clone());
            key.revoked_at = k.revoked_at.clone();
            keys.push(key);
        }
        let mut teams = self.teams;
        teams.sort();
        teams.dedup();
        let mut m = DirectoryMember::new(self.member_id, self.org_id, self.kind);
        m.user_id = self.user_id;
        m.role = self.role;
        m.title = self.title;
        m.lifecycle = self.lifecycle;
        m.sponsor_member_id = self.sponsor_member_id;
        m.teams = teams;
        m.keys = keys;
        m.sponsor_active = self.sponsor_active;
        Ok(m)
    }
}

impl WireMembership {
    fn into_membership(self) -> Result<Membership, String> {
        non_empty("member_id", &self.member_id)?;
        non_empty("org_id", &self.org_id)?;
        one_of("kind", &self.kind, &KINDS)?;
        one_of("lifecycle", &self.lifecycle, &LIFECYCLES)?;
        let mut m = Membership::new(self.org_id, self.member_id);
        m.kind = self.kind;
        m.role = self.role;
        m.lifecycle = self.lifecycle;
        Ok(m)
    }
}

/// How a read treats a 404 or 501 on its first page.
#[derive(Clone, Copy)]
enum Missing {
    /// the org is not known (or not the credential's): [`DirectoryError::NotFound`]
    NotFound,
    /// the optional route is not offered: [`DirectoryError::Unsupported`]
    Unsupported(&'static str),
}

impl HttpDirectory {
    pub fn new(cfg: HttpDirectoryConfig) -> HttpDirectory {
        let agent = ureq::AgentBuilder::new().timeout_connect(cfg.timeout).timeout(cfg.timeout).redirects(0).build();
        HttpDirectory { cfg, agent }
    }

    pub fn config(&self) -> &HttpDirectoryConfig {
        &self.cfg
    }

    /// One GET: the body of a 2xx, or the error the contract maps its status to.
    fn get(&self, url: &str, first: bool, missing: Missing) -> Result<String, DirectoryError> {
        let resp = self.agent.get(url).set("Authorization", &self.cfg.token.header()).set("Accept", "application/json").call();
        let (status, body) = match resp {
            Ok(r) => {
                let status = r.status();
                (status, r.into_string().map_err(|e| DirectoryError::Transport(format!("reading the response: {e}")))?)
            }
            Err(ureq::Error::Status(status, r)) => (status, r.into_string().unwrap_or_default()),
            // ureq's transport error names the URL, never a header
            Err(e) => return Err(DirectoryError::Transport(e.to_string())),
        };
        match (status, missing) {
            (200..=299, _) => Ok(body),
            (401 | 403, _) => Err(DirectoryError::Unauthorized(status)),
            (404 | 501, Missing::Unsupported(what)) if first => Err(DirectoryError::Unsupported(what)),
            (404, Missing::NotFound) => Err(DirectoryError::NotFound(strip_query(url))),
            (s, _) => Err(DirectoryError::Http(s, body.chars().take(BODY_EXCERPT).collect())),
        }
    }

    /// Every page from `first` (which carries `?limit=`): each next page adds `&cursor=` from the
    /// previous page's `next_cursor`, until it is null, empty or absent. A cursor seen before, or
    /// more than `max_pages` pages, fails the read.
    fn pages<P: DeserializeOwned>(&self, first: &str, what: &str, missing: Missing, mut take: impl FnMut(P) -> Result<Option<String>, DirectoryError>) -> Result<(), DirectoryError> {
        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        for n in 0..self.cfg.max_pages {
            let url = match &cursor {
                Some(c) => format!("{first}&cursor={}", enc(c)),
                None => first.to_string(),
            };
            let body = self.get(&url, n == 0, missing)?;
            let page: P = serde_json::from_str(&body).map_err(|e| DirectoryError::Decode(format!("{what} page {}: {e}", n + 1)))?;
            match take(page)?.filter(|c| !c.is_empty()) {
                None => return Ok(()),
                Some(c) => {
                    if !seen.insert(c.clone()) {
                        return Err(DirectoryError::Decode(format!("{what} page {}: next_cursor repeats an earlier cursor", n + 1)));
                    }
                    cursor = Some(c);
                }
            }
        }
        Err(DirectoryError::Decode(format!("more than {} pages of {what} (max_pages)", self.cfg.max_pages)))
    }

    /// The org's complete member listing ([`Directory::members`]).
    pub fn members(&self, org_id: &str) -> Result<Vec<DirectoryMember>, DirectoryError> {
        let first = format!("{}/orgs/{}/members?limit={}", self.cfg.base_url, enc(org_id), self.cfg.page_size);
        let mut out: Vec<DirectoryMember> = vec![];
        let mut ids = BTreeSet::new();
        self.pages(&first, "members", Missing::NotFound, |page: MembersPage| {
            for w in page.members {
                let m = w.into_member().map_err(DirectoryError::Decode)?;
                if !ids.insert(m.member_id.clone()) {
                    return Err(DirectoryError::Decode(format!("member {:?} is listed twice", m.member_id)));
                }
                out.push(m);
            }
            Ok(page.next_cursor)
        })?;
        let foreign = out.iter().filter(|m| m.org_id != org_id).count();
        if foreign > 0 {
            return Err(DirectoryError::WrongOrg { org: org_id.to_string(), foreign });
        }
        Ok(out)
    }

    /// The user's memberships ([`Directory::memberships`]); [`DirectoryError::Unsupported`] when
    /// the directory answers the route 404 or 501.
    pub fn memberships(&self, user_id: &str) -> Result<Vec<Membership>, DirectoryError> {
        let first = format!("{}/users/{}/memberships?limit={}", self.cfg.base_url, enc(user_id), self.cfg.page_size);
        let mut out = vec![];
        self.pages(&first, "memberships", Missing::Unsupported("memberships"), |page: MembershipsPage| {
            for w in page.memberships {
                out.push(w.into_membership().map_err(DirectoryError::Decode)?);
            }
            Ok(page.next_cursor)
        })?;
        Ok(out)
    }
}

/// The URL without its query (the cursor stays out of an error).
fn strip_query(url: &str) -> String {
    url.split('?').next().unwrap_or(url).to_string()
}

impl Directory for HttpDirectory {
    fn members(&self, org_id: &str) -> Result<Vec<DirectoryMember>, DirectoryError> {
        HttpDirectory::members(self, org_id)
    }
    fn memberships(&self, user_id: &str) -> Result<Vec<Membership>, DirectoryError> {
        HttpDirectory::memberships(self, user_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_prints_no_token() {
        let cfg = HttpDirectoryConfig::new("https://id.example.org/sharedcontext-directory/v1/", Token::new("s3cr3t-value"));
        let d = HttpDirectory::new(cfg.clone());
        for s in [format!("{cfg:?}"), format!("{d:?}"), format!("{:?}", cfg.token)] {
            assert!(!s.contains("s3cr3t"), "{s}");
            assert!(s.contains(REDACTED), "{s}");
        }
        assert_eq!(cfg.base_url, "https://id.example.org/sharedcontext-directory/v1", "trailing slash dropped");
    }

    #[test]
    fn segments_and_cursors_are_encoded() {
        assert_eq!(enc("org a/b?c"), "org%20a%2Fb%3Fc");
        assert_eq!(enc("abc-_.~"), "abc-_.~");
    }

    #[test]
    fn the_schemas_parse_and_name_the_contract() {
        for s in [MEMBERS_SCHEMA, MEMBERSHIPS_SCHEMA] {
            let v: serde_json::Value = serde_json::from_str(s).unwrap();
            assert!(v["title"].as_str().unwrap().starts_with(CONTRACT));
        }
    }
}

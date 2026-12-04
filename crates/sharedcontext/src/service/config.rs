//! The service's config file: one JSON document, `format: "sharedcontext-service/1"`, parsed
//! strictly: an unknown field is refused, and a top-level key that is not a field is a part's
//! section, refused unless a part of the build reads it. It holds no secret values: every key or
//! token is a path to a file of mode 0600 (relative paths resolve against the config file's
//! directory). The policy is its own document (`policy_file`; absent: `Policy::default_policy()`).
//!
//! **Profile `test` refuses anything live**: a tracker section's `api` must be `fake`, the GitHub
//! `base_url` must be a loopback IP and `listen` a loopback address. A part a composing binary
//! runs in-process (`crate::service::part`) reads its own top-level section, named by the part,
//! and checks it at load; a section no part of the build reads is refused (`PartNotInBuild`). An
//! enabled adapter runs (the projection loop), under `test` only against fakes or a loopback
//! GitHub, and in mode A only.
//!
//! A tracker section is `adapters.<name>`, named by the tracker's plug-in
//! ([`crate::service::trackers`]). Its `config` is that tracker's own document, checked at load by
//! the plug-in, so a bad one is refused before the service starts; a tracker section this build
//! has no plug-in for is refused, enabled or not, like a part section (`TrackerNotInBuild`), so a
//! mistyped name never loads silently.
//!
//! The `directory` section configures the directory → log loop (module `directory`): the
//! directory's `base_url` (a loopback address under `test`, as every other outside party), the
//! `org_id` the log follows, a `credential_file` (0600) for the member reads, `interval_s`,
//! `page_size` (1 to [`MAX_DIRECTORY_PAGE`], the directory port's largest page), `max_pages`,
//! `timeout_s`, the client `kind` (absent: the composing binary's; `http`: the core's generic client
//! of the open contract `sharedcontext-directory/1`), and the `signer` the drafts are handed to:
//! `hold` (the default) or `steward_key_file`, which only a build with the `dev-signer` feature
//! (off by default; tests only) accepts.
//!
//! **Shipping** (`ship`): the store's log is shipped to object storage every `interval_s` (default
//! 10) under `prefix` (default `tenants/<tenant>/log`), with one last ship at shutdown, and
//! restored from there (`--restore`). Absent or not `enabled`: no shipper runs (the default;
//! `--ship-once` and `--restore` still read the section). The `target` is
//! `{"kind": "local", "dir"}` (a directory as the object store: tests, drills, migrations) or
//! `{"kind": "s3", "endpoint", "bucket", "region"?, "access_key_id_env", "secret_access_key_env"}`
//! (S3-compatible), which only a build with the `s3` feature (off by default) accepts: under `test`
//! only at a loopback endpoint, under `production` only at an `https://` endpoint with a host name,
//! the rule of every other outside URL. Its credentials are named environment variables, never
//! values in the file.
//!
//! **Secrets from files or the environment**: every `*_file` field has a `*_env` twin naming an
//! environment variable (a Secret read through `envFrom`); a section gives exactly one of the two.
//! A file must be 0600; a variable must be set and not empty. Neither the value nor a parse error
//! that could quote it is ever printed.
//!
//! **`profile`**: `test` (the default) keeps every rule above. `production` lifts the refusal of
//! live endpoints and of a non-loopback `listen` and refuses instead: no
//! `policy_file`/`policy_env`; a fake tracker; a tracker whose plug-in has no live client; an
//! outside URL (GitHub, a tracker's `base_url`, the directory, the `s3` ship endpoint) that is not
//! `https://` with a host name; `store.past_skew_s: null`, so the past bound on `created_at` cannot
//! be switched off; and the directory loop without an org-scoped member-read credential
//! (`directory.member_read`) or with a signer other than `hold`. A part applies its own production
//! rules to its section. At open it refuses a policy that differs from the store's record, or a
//! store with events and no record, unless `store.on_policy_mismatch` is `report`.
//!
//! **`http.allowed_hosts`**: the host names besides loopback that `/mcp` answers.
//!
//! **`auth`**: who may call `/mcp` (module `auth`). `issuer`, `audience` and `org` (all three or
//! none) accept the directory's exchanged tokens; `services` the tenant's own components by the
//! SHA-256 digest of their credential, never the credential. Under `production` with a `listen` off
//! loopback the section is required (`AuthRequired`); `issuer` and `audience` must be `https://`
//! with a host name there, and a loopback URL (the issuer) under `test`. A service entry carrying a
//! plaintext credential is refused (`AuthPlaintextSecret`).

use crate::service::Composition;
#[cfg(test)]
use crate::service::trackers::Trackers;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

pub const FORMAT: &str = "sharedcontext-service/1";

/// `#[non_exhaustive]`: a refusal added later breaks no composer's `match`.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("config: cannot read {0}: {1}")]
    Read(String, String),
    #[error("config: unknown field: {0}")]
    UnknownField(String),
    #[error("config: invalid: {0}")]
    Invalid(String),
    #[error("config: format {0}, expected {FORMAT:?}")]
    Format(String),
    #[error("config: key file {0} is missing")]
    KeyFileMissing(String),
    #[error("config: key file {0} has mode {1:o}; it must not be readable by group or others (0600)")]
    KeyFileReadable(String, u32),
    #[error("config: key file {0} does not hold a valid key: {1}")]
    KeyFileInvalid(String, String),
    #[error("config: listen {0} is not a loopback address (profile test listens on loopback only)")]
    NonLoopbackListen(String),
    #[error("config: {0} api {1:?}; profile test runs only the fake")]
    LiveTrackerApi(String, String),
    #[error("config: GitHub base_url {0} is not a loopback address (profile test runs no live endpoint)")]
    NonLoopbackGithub(String),
    /// A top-level section no part of this build reads: a part section with no part, or a
    /// mistyped key.
    #[error("config: a section {0:?}, but no part of this build reads it")]
    PartNotInBuild(String),
    /// A part refused its own section ([`crate::service::part::Part::check`]).
    #[error("config: {section}: {message}")]
    Part { section: &'static str, message: String },
    #[error("config: cors origin \"null\" is never allowed (an opaque origin: sandboxed frames, files)")]
    CorsNullOrigin,
    #[error("config: cors origin \"*\" is never allowed; list each loopback origin")]
    CorsWildcard,
    #[error("config: cors origin {0:?} is not a loopback origin http://127.0.0.1:<port>, http://localhost:<port> or http://[::1]:<port>")]
    CorsNotLoopback(String),
    #[error("config: {0} config is not valid: {1}")]
    TrackerConfig(&'static str, String),
    #[error("config: directory base_url {0} is not a loopback address (profile test runs no live endpoint)")]
    NonLoopbackDirectory(String),
    #[error("config: directory signer: {0}")]
    DirectorySigner(String),
    #[error("config: directory signer: new_sponsor is a steward's decision; no service signer signs it")]
    DirectoryNewSponsor,
    #[error("config: directory signer steward_key_file, but this build has no `dev-signer` feature (a test-only exception)")]
    DevSignerNotBuilt,
    #[error("config: ship: {0}")]
    Ship(String),
    #[error("config: ship target kind s3, but this build has no `s3` feature")]
    ShipS3NotBuilt,
    /// Under `test` only: `production` checks the endpoint with the https rule instead
    /// (`NotHttps`).
    #[error("config: ship endpoint {0} is not a loopback address (profile test runs no live endpoint)")]
    NonLoopbackShip(String),
    #[error("config: ship endpoint carries userinfo (user:password@): credentials come only from access_key_id_env and secret_access_key_env")]
    ShipEndpointUserinfo,
    /// A secret named by both or neither of its `*_file` and `*_env` fields.
    #[error("config: {0}")]
    SecretSource(String),
    /// The environment variable a `*_env` field names is unset or empty (never its value).
    #[error("config: environment variable {0} is not set or is empty")]
    SecretEnvMissing(String),
    /// The variable is set but does not hold a valid value (the value is never quoted).
    #[error("config: environment variable {0} does not hold a valid value: {1}")]
    SecretEnvInvalid(String, String),
    /// An `http.allowed_hosts` entry that is not a plain host name.
    #[error("config: http.allowed_hosts entry {0:?} is not a host name (no scheme, port, path, wildcard or IP literal)")]
    AllowedHost(String),
    /// Production runs under the tenant's own policy, never the built-in one.
    #[error("config: profile production needs policy_file or policy_env: the built-in policy registers the public fixture keys")]
    NoPolicyInProduction,
    /// A fake outside party under `production`.
    #[error("config: {0} is the fake; profile production refuses fakes")]
    FakeInProduction(String),
    /// An outside URL under `production` that is not `https://` with a host name.
    #[error("config: {0} {1} is not an https:// URL with a host name (profile production)")]
    NotHttps(String, String),
    /// An enabled directory section without `kind` `http`, but this build registers no directory
    /// client; refused at the start.
    #[error("config: an enabled directory section, but this build has no directory client (set kind http for a directory that serves sharedcontext-directory/1)")]
    DirectoryNotInBuild,
    /// A tracker section (enabled or not) this build has no plug-in for.
    #[error("config: adapters.{0}: this build has no {0} plug-in")]
    TrackerNotInBuild(String),
    /// A live tracker API under `production`, and the tracker's plug-in has no live client
    /// ([`crate::service::trackers::TrackerPlugin::live`]).
    #[error("config: {0} api {1:?}: the {0} plug-in in this build has no live client")]
    TrackerNotBuilt(String, String),
    /// The directory loop stays off in production without its scoped read credential
    /// (`directory.member_read`).
    #[error("config: an enabled directory section under profile production: the loop stays off until an org-scoped member-read credential exists")]
    DirectoryInProduction,
    /// The narrowing-only `directory` role is reserved, not built.
    #[error("config: directory signer kind directory_role is reserved and not built")]
    DirectoryRoleNotBuilt,
    #[error("config: store: {0}")]
    PastSkew(String),
    /// `production` with a `listen` off loopback and no `auth` section: `/mcp` would
    /// serve anyone who reaches the service.
    #[error("config: profile production with listen {0} off loopback needs an auth section: every /mcp request off loopback carries a bearer")]
    AuthRequired(String),
    /// A service credential given as its value instead of its SHA-256 digest.
    /// The value is never quoted.
    #[error("config: auth.services.{0}: give the credential's digest (\"digest\": \"sha256:<64 hex>\"), never the credential itself; the service stores only digests")]
    AuthPlaintextSecret(String),
    /// Under `test` the issuer is a loopback URL, as every other outside party.
    #[error("config: auth.issuer {0} is not a loopback URL (profile test)")]
    NonLoopbackIssuer(String),
    /// Any other bad `auth` value.
    #[error("config: auth: {0}")]
    Auth(String),
    /// The past bound cannot be switched off in
    /// production. `test` may still set `past_skew_s` to `null`.
    #[error("config: store.past_skew_s is null under profile production: the past bound on created_at cannot be switched off in production; leave the key out (default 900) or give a number of seconds")]
    PastSkewOffInProduction,
}

/// `test` (the rules for a deployment with no live outside party, the default) or `production`.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Test,
    Production,
}

/// What an open does when the policy differs from the store's record, or a store with events
/// records none. `refuse` is `production`'s default, `report` `test`'s.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OnPolicyMismatch {
    Refuse,
    Report,
}

/// The `Host` names `/mcp` answers besides loopback (the Service's in-cluster names; the public
/// host once routed). Empty by default.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HttpSection {
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

impl HttpSection {
    /// The entries, checked, in lower case.
    pub fn hosts(&self) -> Result<Vec<String>, ConfigError> {
        self.allowed_hosts.iter().map(|h| allowed_host(h)).collect()
    }
}

/// Check one `http.allowed_hosts` entry: a host name (a DNS name), nothing else.
pub fn allowed_host(h: &str) -> Result<String, ConfigError> {
    let bad = || ConfigError::AllowedHost(h.to_string());
    let t = h.trim().to_ascii_lowercase();
    if t.is_empty() || t.contains(['*', ':', '/', '@', '?', '#', '[', ']', ' ']) {
        return Err(bad());
    }
    match url::Host::parse(&t) {
        Ok(url::Host::Domain(d)) if d == t && !d.starts_with('.') && !d.ends_with('.') && !d.contains("..") => Ok(t),
        _ => Err(bad()),
    }
}

/// Where a secret is: a 0600 file or an environment variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secret<'a> {
    File(&'a Path),
    Env(&'a str),
}

impl std::fmt::Display for Secret<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Secret::File(p) => write!(f, "file {}", shown_path(p)),
            Secret::Env(n) => write!(f, "environment variable {}", shown(n)),
        }
    }
}

/// A name or path from the command line or the config, as an error may show it: the text itself
/// when it looks like a name (`SC_STEWARD_BEARER`, `keys/system.hex`), or a note giving only its
/// length when it could be a secret given in its place (`--bearer-env "$TOKEN"` for
/// `--bearer-env TOKEN`). Looks like a secret: longer than 128 characters, or a run of letters and
/// digits (split at any other character) that is longer than 16, or at least 8 long and either all
/// hex digits or mixing letters and digits. Hex keys, base32/base64 tokens, JWTs and UUIDs all
/// have such a run; the names and paths in the runbook have none.
pub fn shown(s: &str) -> String {
    let secret_like = s.chars().count() > 128
        || s.split(|c: char| !c.is_ascii_alphanumeric()).any(|run| {
            let n = run.len();
            n > 16
                || (n >= 8
                    && (run.bytes().all(|b| b.is_ascii_hexdigit())
                        || (run.bytes().any(|b| b.is_ascii_digit()) && run.bytes().any(|b| b.is_ascii_alphabetic()))))
        });
    if secret_like {
        format!("<withheld: {} characters that could be a secret>", s.chars().count())
    } else {
        s.to_string()
    }
}

/// [`shown`] for a path.
pub fn shown_path(p: &Path) -> String {
    shown(&p.display().to_string())
}

/// The secret a `<field>_file` / `<field>_env` pair names: exactly one, or none (`Ok(None)`).
pub fn secret_of<'a>(field: &str, file: Option<&'a PathBuf>, env: Option<&'a String>) -> Result<Option<Secret<'a>>, ConfigError> {
    match (file, env) {
        (Some(_), Some(_)) => Err(ConfigError::SecretSource(format!("{field}_file and {field}_env are both set: give exactly one"))),
        (Some(f), None) => Ok(Some(Secret::File(f))),
        (None, Some(e)) => {
            if e.is_empty() || !e.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || e.as_bytes()[0].is_ascii_digit() {
                return Err(ConfigError::SecretSource(format!("{field}_env {} is not an environment variable name ([A-Za-z_][A-Za-z0-9_]*)", shown(e))));
            }
            Ok(Some(Secret::Env(e)))
        }
        (None, None) => Ok(None),
    }
}

/// As [`secret_of`], where one of the two is required.
pub fn required_secret<'a>(field: &str, file: Option<&'a PathBuf>, env: Option<&'a String>) -> Result<Secret<'a>, ConfigError> {
    secret_of(field, file, env)?.ok_or_else(|| ConfigError::SecretSource(format!("{field}_file or {field}_env is required (exactly one)")))
}

/// A secret is there: a file exists and is 0600, a variable is set and not empty.
pub fn check_secret(s: Secret<'_>) -> Result<(), ConfigError> {
    match s {
        Secret::File(p) => check_key_file(p),
        Secret::Env(n) => match std::env::var_os(n) {
            Some(v) if !v.is_empty() => Ok(()),
            _ => Err(ConfigError::SecretEnvMissing(shown(n))),
        },
    }
}

/// A secret's text (checked), trimmed.
pub fn read_secret(s: Secret<'_>) -> Result<String, ConfigError> {
    match s {
        Secret::File(p) => read_key_file(p),
        Secret::Env(n) => {
            check_secret(s)?;
            let v = std::env::var(n).map_err(|_| ConfigError::SecretEnvInvalid(shown(n), "not valid UTF-8".into()))?;
            let v = v.trim().to_string();
            if v.is_empty() {
                return Err(ConfigError::SecretEnvMissing(shown(n)));
            }
            Ok(v)
        }
    }
}

/// The error for a secret whose text does not hold a valid value (`why` must not quote it).
pub fn secret_invalid(s: Secret<'_>, why: String) -> ConfigError {
    match s {
        Secret::File(p) => ConfigError::KeyFileInvalid(shown_path(p), why),
        Secret::Env(n) => ConfigError::SecretEnvInvalid(shown(n), why),
    }
}

/// A Schnorr secret key (hex) from a file or a variable → `Signer`.
pub fn read_secret_signer(s: Secret<'_>) -> Result<crate::signed::Signer, ConfigError> {
    let hex = read_secret(s)?;
    crate::signed::Signer::from_hex(&hex).map_err(|e| secret_invalid(s, e.to_string()))
}

/// An outside URL under `production`: `https://`, a host name (not an IP
/// literal, not `localhost`), no user info. The error names the URL without user info or query.
pub fn check_https(what: &str, u: &str) -> Result<(), ConfigError> {
    let shown = || match url::Url::parse(u) {
        Ok(mut x) => {
            let _ = x.set_username("");
            let _ = x.set_password(None);
            x.set_query(None);
            x.set_fragment(None);
            x.to_string()
        }
        Err(_) => "(not a URL)".to_string(),
    };
    let Ok(url) = url::Url::parse(u) else { return Err(ConfigError::NotHttps(what.to_string(), shown())) };
    let named = matches!(url.host(), Some(url::Host::Domain(d)) if !d.eq_ignore_ascii_case("localhost") && !d.is_empty());
    if url.scheme() != "https" || !named || !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::NotHttps(what.to_string(), shown()));
    }
    Ok(())
}

/// The service's config document. A top-level key that is not one of the fields below is a
/// section for the part a composing binary runs in-process ([`ServiceConfig::sections`]); one
/// that no part of the build reads is refused at the check (`PartNotInBuild`), so a mistyped key
/// is still refused.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ServiceConfig {
    pub format: String,
    /// `test` (default) or `production`
    #[serde(default)]
    pub profile: Profile,
    pub tenant: String,
    pub data_dir: PathBuf,
    #[serde(default)]
    pub policy_file: Option<PathBuf>,
    /// `policy_file`'s twin: the policy document in an environment variable
    #[serde(default)]
    pub policy_env: Option<String>,
    #[serde(default)]
    pub system_key_file: Option<PathBuf>,
    #[serde(default)]
    pub system_key_env: Option<String>,
    pub listen: String,
    /// The `Host` names `/mcp` answers besides loopback
    #[serde(default)]
    pub http: HttpSection,
    #[serde(default)]
    pub store: StoreSection,
    #[serde(default)]
    pub adapters: Option<AdaptersSection>,
    /// Browser origins allowed to call `/mcp`; empty by default
    #[serde(default)]
    pub cors: CorsSection,
    /// The directory → log loop; absent or disabled: no loop
    #[serde(default)]
    pub directory: Option<DirectorySection>,
    /// Log shipping to object storage; absent or disabled: no shipper
    #[serde(default)]
    pub ship: Option<ShipSection>,
    /// Auth on `/mcp`; required under `production` off loopback
    #[serde(default)]
    pub auth: Option<AuthSection>,
    /// The change feed (`changes@1`): `/mcp` serves `changes` only with `feed.changes: true`; off
    /// by default
    #[serde(default)]
    pub feed: FeedSection,
    /// The lineage read: `/mcp` serves `lineage` only with `reads.lineage: true`; off by default
    #[serde(default)]
    pub reads: ReadsSection,
    /// The sections of the part a composing binary runs in-process (`crate::service::part`), by
    /// name: every top-level key that is not a field above. The part names the one it reads
    /// ([`crate::service::part::Part::section`]) and checks it at load. A key that cannot name a
    /// section ([`is_section_name`]) is refused at parse, unquoted.
    #[serde(flatten, deserialize_with = "part_sections")]
    pub sections: std::collections::BTreeMap<String, Value>,
}

/// The change feed's switch (`changes@1`). Off by default: `/mcp` does not list `changes`, and a
/// call to it is an unknown tool.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FeedSection {
    #[serde(default)]
    pub changes: bool,
}

/// Optional reads behind their own switch. Off by default: `/mcp` does not list
/// the tool, and a call to it is an unknown tool.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReadsSection {
    #[serde(default)]
    pub lineage: bool,
}

/// The default `auth.jwks_cache_s`.
pub const JWKS_CACHE_S: u64 = 300;

/// The org claim's name when `auth.org_claim` is not set.
pub const DEFAULT_ORG_CLAIM: &str = "org";

/// The claims the token's other checks read, so none of them names the org.
const RESERVED_CLAIMS: [&str; 9] = ["iss", "aud", "exp", "iat", "nbf", "sub", "jti", "act", "scope"];

/// Who may call `/mcp`. Two kinds of bearer: a directory **exchanged token**
/// (RS256 against the issuer's JWKS; needs `issuer`, `audience` and `org`, all three or none) and
/// a **service credential** per component of the tenant (`services`, stored as digests only).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuthSection {
    /// the directory's issuer (an origin; discovery at `<issuer>/.well-known/openid-configuration`)
    #[serde(default)]
    pub issuer: Option<String>,
    /// this tenant's `/mcp` URI, the exchanged token's `aud`
    #[serde(default)]
    pub audience: Option<String>,
    /// the org the tenant belongs to; a token for another org is refused 403
    #[serde(default)]
    pub org: Option<String>,
    /// the name of the token claim that carries the org (any identity service; default `org`)
    #[serde(default)]
    pub org_claim: Option<String>,
    /// how long the JWKS is used before it is fetched again (an unknown `kid` refetches sooner)
    #[serde(default = "d_jwks_cache_s")]
    pub jwks_cache_s: u64,
    /// an agent's user id (`act.sub`) → its Nostr pubkeys (x-only hex). An agent not listed may
    /// read but not write.
    #[serde(default)]
    pub agents: std::collections::BTreeMap<String, Vec<String>>,
    /// the tenant's own components, by name
    #[serde(default)]
    pub services: std::collections::BTreeMap<String, ServiceCredential>,
    /// prefixes of the directory's raw API keys (for example `dirkey_`): a bearer that starts with one
    /// is refused as `raw_key`, telling the client to exchange it for a token; none by default
    #[serde(default)]
    pub raw_key_prefixes: Vec<String>,
}

fn d_jwks_cache_s() -> u64 {
    JWKS_CACHE_S
}

/// One component's credential: its digest, the keys it may sign with and the tools it may call.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServiceCredential {
    /// `sha256:<64 lowercase hex>` of the credential (the bearer the component presents)
    #[serde(default)]
    pub digest: Option<String>,
    /// never accepted: present only so a plaintext credential is refused by name
    #[serde(default, skip_serializing)]
    pub secret: Option<Value>,
    /// the Nostr pubkeys (x-only hex) the component may sign writes with; none: reads only
    #[serde(default)]
    pub keys: Vec<String>,
    /// the tools it may call (names from the work contract)
    pub tools: Vec<String>,
}

impl ServiceCredential {
    /// The 32-byte digest (checked at load).
    pub fn digest_bytes(&self) -> Option<[u8; 32]> {
        let h = self.digest.as_deref()?.strip_prefix("sha256:")?;
        if h.len() != 64 || !h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(h, &mut out).ok()?;
        Some(out)
    }
}

/// A Nostr x-only pubkey: 64 lowercase hex.
fn is_pubkey(k: &str) -> bool {
    k.len() == 64 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl AuthSection {
    /// Whether exchanged tokens are accepted (`issuer`, `audience` and `org` all set).
    pub fn accepts_tokens(&self) -> bool {
        self.issuer.is_some()
    }

    /// The claim that carries the org (`org_claim`, default `org`).
    pub fn org_claim(&self) -> &str {
        self.org_claim.as_deref().unwrap_or(DEFAULT_ORG_CLAIM)
    }

    fn check(&self, prod: bool) -> Result<(), ConfigError> {
        match (&self.issuer, &self.audience, &self.org) {
            (None, None, None) => {
                if self.services.is_empty() {
                    return Err(ConfigError::Auth("no issuer and no services: the section accepts no caller".into()));
                }
                if !self.agents.is_empty() {
                    return Err(ConfigError::Auth("agents without an issuer: agents present exchanged tokens".into()));
                }
            }
            (Some(iss), Some(aud), Some(org)) => {
                if prod {
                    check_https("auth.issuer", iss)?;
                    check_https("auth.audience", aud)?;
                } else {
                    if !is_loopback_url(iss) {
                        return Err(ConfigError::NonLoopbackIssuer(shown(iss)));
                    }
                    match url::Url::parse(aud) {
                        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host().is_some() => {}
                        _ => return Err(ConfigError::Auth(format!("audience {aud:?} is not an absolute http(s) URI"))),
                    }
                }
                if org.trim().is_empty() {
                    return Err(ConfigError::Auth("org is empty".into()));
                }
            }
            _ => return Err(ConfigError::Auth("issuer, audience and org go together: give all three or none".into())),
        }
        if let Some(c) = &self.org_claim {
            if self.issuer.is_none() {
                return Err(ConfigError::Auth("org_claim without an issuer: it names a claim of exchanged tokens".into()));
            }
            // a claim name the token's other checks read is not the org's
            if c.is_empty() || c.len() > 64 || !c.bytes().all(|b| b.is_ascii_graphic()) || RESERVED_CLAIMS.contains(&c.as_str()) {
                return Err(ConfigError::Auth(format!("org_claim {:?} is not a claim name (1 to 64 printable characters, none of {})", shown(c), RESERVED_CLAIMS.join(", "))));
            }
        }
        if self.jwks_cache_s == 0 || self.jwks_cache_s > 86_400 {
            return Err(ConfigError::Auth(format!("jwks_cache_s {} is not 1..=86400", self.jwks_cache_s)));
        }
        for (user, keys) in &self.agents {
            if user.trim().is_empty() {
                return Err(ConfigError::Auth("agents: an empty user id".into()));
            }
            if let Some(k) = keys.iter().find(|k| !is_pubkey(k)) {
                return Err(ConfigError::Auth(format!("agents.{user}: {k:?} is not an x-only pubkey (64 lowercase hex)")));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for (name, s) in &self.services {
            if s.secret.is_some() {
                return Err(ConfigError::AuthPlaintextSecret(name.clone()));
            }
            let Some(d) = s.digest_bytes() else { return Err(ConfigError::AuthPlaintextSecret(name.clone())) };
            if !seen.insert(d) {
                return Err(ConfigError::Auth(format!("services.{name}: the same digest as another service: each component has its own credential")));
            }
            if let Some(k) = s.keys.iter().find(|k| !is_pubkey(k)) {
                return Err(ConfigError::Auth(format!("services.{name}: {k:?} is not an x-only pubkey (64 lowercase hex)")));
            }
            if s.tools.is_empty() {
                return Err(ConfigError::Auth(format!("services.{name}: no tools")));
            }
            if let Some(t) = s.tools.iter().find(|t| !crate::mcp::CONTRACT_TOOLS.contains(&t.as_str()) && !crate::mcp::EXECUTION_TOOLS.contains(&t.as_str())) {
                return Err(ConfigError::Auth(format!("services.{name}: {t:?} is not a tool of the work contract")));
            }
        }
        Ok(())
    }
}

/// Where and how often the store's log is shipped.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ShipSection {
    #[serde(default)]
    pub enabled: bool,
    pub target: ShipTarget,
    /// The object prefix (default `tenants/<tenant>/log`)
    #[serde(default)]
    pub prefix: Option<String>,
    /// Seconds between ships (default 10; see `docs/store/store.md`)
    #[serde(default = "default_ship_interval_s")]
    pub interval_s: u64,
    /// The bound on the last ship at shutdown, in seconds (default 25: within a 60 s termination
    /// grace period, leaving room for the store's close). When it is hit, the service logs what
    /// stayed unshipped and closes the store anyway: the local store still holds every acked event.
    #[serde(default = "default_last_ship_timeout_s")]
    pub last_ship_timeout_s: u64,
}

fn default_ship_interval_s() -> u64 {
    10
}

fn default_last_ship_timeout_s() -> u64 {
    25
}

/// Whether a URL-ish string carries userinfo (`user[:password]@host`). Checked before any error
/// echoes the endpoint, so a credential pasted into it never reaches a log.
pub fn has_userinfo(u: &str) -> bool {
    let parsed = url::Url::parse(u).is_ok_and(|url| !url.username().is_empty() || url.password().is_some());
    // also the raw text: an `@` in what would be the authority, whatever the parser made of it
    let rest = u.split_once("://").map(|(_, r)| r).unwrap_or(u);
    parsed || rest.split(['/', '?', '#']).next().unwrap_or("").contains('@')
}

/// `{"kind": "local", "dir"}` or `{"kind": "s3", "endpoint", "bucket", "region"?,
/// "access_key_id_env", "secret_access_key_env"}`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ShipTarget {
    pub kind: String,
    /// `local`: the directory that stands in for the bucket (created if missing)
    #[serde(default)]
    pub dir: Option<PathBuf>,
    /// `s3`: the endpoint URL: a loopback address under `test`, `https://` with a host name under
    /// `production`
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub bucket: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    /// `s3`: the names of the environment variables holding the credentials
    #[serde(default)]
    pub access_key_id_env: Option<String>,
    #[serde(default)]
    pub secret_access_key_env: Option<String>,
}

impl ShipSection {
    /// The object prefix: `prefix`, or `tenants/<tenant>/log`.
    pub fn prefix(&self, tenant: &str) -> String {
        self.prefix.clone().unwrap_or_else(|| format!("tenants/{tenant}/log"))
    }

    fn check(&self, tenant: &str, profile: Profile) -> Result<(), ConfigError> {
        if self.interval_s == 0 {
            return Err(ConfigError::Ship("interval_s must be at least 1".into()));
        }
        if self.last_ship_timeout_s == 0 {
            return Err(ConfigError::Ship("last_ship_timeout_s must be at least 1".into()));
        }
        let prefix = self.prefix(tenant);
        if prefix.is_empty() || prefix.starts_with('/') || prefix.ends_with('/') || prefix.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
            return Err(ConfigError::Ship(format!("prefix {prefix:?} is not a relative object path (no empty, `.` or `..` parts, no leading or trailing `/`)")));
        }
        let t = &self.target;
        match t.kind.as_str() {
            "local" => {
                if t.dir.is_none() {
                    return Err(ConfigError::Ship("target kind local needs dir".into()));
                }
                if t.endpoint.is_some() || t.bucket.is_some() || t.region.is_some() || t.access_key_id_env.is_some() || t.secret_access_key_env.is_some() {
                    return Err(ConfigError::Ship("target kind local takes only dir".into()));
                }
                Ok(())
            }
            "s3" if !cfg!(feature = "s3") => Err(ConfigError::ShipS3NotBuilt),
            "s3" => {
                if t.dir.is_some() {
                    return Err(ConfigError::Ship("target kind s3 takes no dir".into()));
                }
                let endpoint = t.endpoint.as_deref().ok_or_else(|| ConfigError::Ship("target kind s3 needs endpoint".into()))?;
                if has_userinfo(endpoint) {
                    return Err(ConfigError::ShipEndpointUserinfo);
                }
                match profile {
                    // the outside-URL rule of every other endpoint
                    Profile::Production => check_https("ship.target.endpoint", endpoint)?,
                    Profile::Test if !is_loopback_url(endpoint) => return Err(ConfigError::NonLoopbackShip(shown(endpoint))),
                    Profile::Test => {}
                }
                if t.bucket.as_deref().map(str::trim).unwrap_or("").is_empty() {
                    return Err(ConfigError::Ship("target kind s3 needs bucket".into()));
                }
                for (field, v) in [("access_key_id_env", &t.access_key_id_env), ("secret_access_key_env", &t.secret_access_key_env)] {
                    if v.as_deref().map(str::trim).unwrap_or("").is_empty() {
                        return Err(ConfigError::Ship(format!("target kind s3 needs {field}")));
                    }
                }
                Ok(())
            }
            other => Err(ConfigError::Ship(format!("target kind {other:?} is not local or s3"))),
        }
    }
}

/// Where the directory is, which org the log follows, and who signs the drafts.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DirectorySection {
    #[serde(default)]
    pub enabled: bool,
    /// Which client reads the directory. Absent: the composing binary's client
    /// ([`crate::service::Composition::with_directory`]). `"http"`: the generic client of the open
    /// contract `sharedcontext-directory/1` ([`crate::directory::http`]), which the core's own
    /// binary runs with no composer code (a composed client must honour it too:
    /// [`crate::service::directory::http_directory`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The directory's base URL; a loopback address under `test`. With `kind` `http`, the
    /// contract's base (`…/sharedcontext-directory/v1`)
    pub base_url: String,
    /// The org whose members the log follows
    pub org_id: String,
    /// A bearer credential for the member reads, in a 0600 file (also spelled `token_file`)
    #[serde(default, alias = "token_file")]
    pub credential_file: Option<PathBuf>,
    /// (also spelled `token_env`)
    #[serde(default, alias = "token_env")]
    pub credential_env: Option<String>,
    /// Seconds between passes; the first pass comes one period after start (default 60)
    #[serde(default = "default_directory_interval_s")]
    pub interval_s: u64,
    /// Members asked for per page (default 200, 1 to [`MAX_DIRECTORY_PAGE`])
    #[serde(default = "default_directory_page_size")]
    pub page_size: u32,
    /// A read of more pages fails (default 1000, at least 1): the guard against a cursor that never
    /// ends. Read by the `http` client; a composed client may read it too.
    #[serde(default = "default_directory_max_pages")]
    pub max_pages: u32,
    /// Seconds one request may take, connect and response (default 15, 1 to 300). Read by the
    /// `http` client; a composed client may read it too.
    #[serde(default = "default_directory_timeout_s")]
    pub timeout_s: u64,
    /// Who the drafts are handed to (default `hold`)
    #[serde(default)]
    pub signer: DirectorySignerSection,
    /// Off by default: the credential is a **member-read credential**, one that reads one org's
    /// member listing and nothing else (the directory client checks its kind:
    /// [`DirectoryClient::check_member_read`](crate::service::directory::DirectoryClient::check_member_read)). With it on, the loop also closes
    /// reconcile's gaps and reports orphan keys, drafts the role map's registry changes for a
    /// steward, and keeps the members view the door checks a person's key against; and a
    /// `production` profile may run the loop (this is the scoped credential it needs). The signer
    /// must then be `hold`.
    #[serde(default)]
    pub member_read: bool,
    /// Off by default; needs `member_read` and an `auth` section: the `/mcp` door checks every
    /// claim or write whose signer the registry holds as `person` or `steward` against the loop's
    /// latest members view, whatever bearer carries it, and answers `403 signer_not_caller` unless
    /// the view lists the key, unrevoked, for an `active` member. Off: the door binds the caller's
    /// keys only.
    #[serde(default)]
    pub door: bool,
    /// Off by default; needs `member_read`: each pass lists what each stopped person or steward key
    /// signed between the last pass that saw it active and the log's stop, in the pass report and
    /// next to its draft in `ops/directory.pending`.
    #[serde(default)]
    pub window_list: bool,
}

/// The largest member page the service asks a directory for (`directory.page_size` is 1 to this).
/// Part of the directory port's contract: a client serves pages of up to this many members.
pub const MAX_DIRECTORY_PAGE: u32 = 500;

fn default_directory_interval_s() -> u64 {
    60
}
fn default_directory_page_size() -> u32 {
    200
}
fn default_directory_max_pages() -> u32 {
    1000
}
fn default_directory_timeout_s() -> u64 {
    15
}

/// The `directory.kind` of the generic client of `sharedcontext-directory/1`.
pub const DIRECTORY_KIND_HTTP: &str = "http";
/// The longest `directory.timeout_s`.
pub const MAX_DIRECTORY_TIMEOUT_S: u64 = 300;

/// `{"kind": "hold"}` (the default: sign nothing, queue the drafts for a steward) or
/// `{"kind": "steward_key_file", "key_file", "sign_kinds"?}` (tests only, and only in a build with
/// the `dev-signer` feature: sign with a steward key; `sign_kinds` from `pause`, `retire`,
/// `profile`, default `pause` and `retire`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DirectorySignerSection {
    #[serde(default = "default_signer_kind")]
    pub kind: String,
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    #[serde(default)]
    pub key_env: Option<String>,
    #[serde(default)]
    pub sign_kinds: Option<Vec<String>>,
}

fn default_signer_kind() -> String {
    "hold".into()
}

impl Default for DirectorySignerSection {
    fn default() -> Self {
        DirectorySignerSection { kind: default_signer_kind(), key_file: None, key_env: None, sign_kinds: None }
    }
}

impl DirectorySignerSection {
    /// The draft kinds a `steward_key_file` signer signs (checked: never `new_sponsor`).
    pub fn sign_kinds(&self) -> Result<Vec<crate::directory::DraftKind>, ConfigError> {
        use crate::directory::DraftKind;
        let Some(names) = &self.sign_kinds else { return Ok(vec![DraftKind::Pause, DraftKind::Retire]) };
        if names.is_empty() {
            return Err(ConfigError::DirectorySigner("sign_kinds is empty: use kind hold to sign nothing".into()));
        }
        names
            .iter()
            .map(|n| match n.as_str() {
                "pause" => Ok(DraftKind::Pause),
                "retire" => Ok(DraftKind::Retire),
                "profile" => Ok(DraftKind::Profile),
                "new_sponsor" => Err(ConfigError::DirectoryNewSponsor),
                other => Err(ConfigError::DirectorySigner(format!("sign_kinds: {other:?} is not pause, retire or profile"))),
            })
            .collect()
    }

    /// The steward key a `steward_key_file` signer names (`key_file` or `key_env`).
    pub fn key(&self) -> Result<Secret<'_>, ConfigError> {
        secret_of("key", self.key_file.as_ref(), self.key_env.as_ref())?.ok_or_else(|| ConfigError::DirectorySigner("steward_key_file needs key_file or key_env".into()))
    }

    fn check(&self) -> Result<(), ConfigError> {
        match self.kind.as_str() {
            "hold" if self.key_file.is_some() || self.key_env.is_some() || self.sign_kinds.is_some() => Err(ConfigError::DirectorySigner("hold signs nothing: no key_file, no key_env, no sign_kinds".into())),
            "hold" => Ok(()),
            // the reserved kind name of the narrowing-only directory role
            "directory_role" => Err(ConfigError::DirectoryRoleNotBuilt),
            "steward_key_file" if !cfg!(feature = "dev-signer") => Err(ConfigError::DevSignerNotBuilt),
            "steward_key_file" => {
                check_secret(self.key()?)?;
                self.sign_kinds().map(|_| ())
            }
            other => Err(ConfigError::DirectorySigner(format!("kind {other:?}: hold or steward_key_file"))),
        }
    }
}

/// The browser origins `/mcp` answers with CORS headers. Each entry must be a loopback
/// origin with an explicit port; `null` and `*` are refused. Requests without an `Origin`
/// header (command-line clients, agents) are not affected.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CorsSection {
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

impl CorsSection {
    /// The entries in canonical form (`http://<host>:<port>`, lower case), checked.
    pub fn origins(&self) -> Result<Vec<String>, ConfigError> {
        self.allowed_origins.iter().map(|o| loopback_origin(o)).collect()
    }
}

/// Check one CORS origin and return its canonical form.
pub fn loopback_origin(o: &str) -> Result<String, ConfigError> {
    let t = o.trim();
    if t.eq_ignore_ascii_case("null") {
        return Err(ConfigError::CorsNullOrigin);
    }
    if t.contains('*') {
        return Err(ConfigError::CorsWildcard);
    }
    let bad = || ConfigError::CorsNotLoopback(o.to_string());
    let u = url::Url::parse(t).map_err(|_| bad())?;
    // an origin is scheme://host:port and nothing else
    if u.scheme() != "http" || !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() || u.path() != "/" || t.ends_with('/') {
        return Err(bad());
    }
    let host = match u.host() {
        Some(url::Host::Ipv4(ip)) if ip == std::net::Ipv4Addr::LOCALHOST => "127.0.0.1".to_string(),
        Some(url::Host::Ipv6(ip)) if ip == std::net::Ipv6Addr::LOCALHOST => "[::1]".to_string(),
        Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => "localhost".to_string(),
        _ => return Err(bad()),
    };
    // an explicit port (the url crate drops the scheme's default, 80, so it is refused too)
    let port = u.port().ok_or_else(bad)?;
    Ok(format!("http://{host}:{port}"))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StoreSection {
    /// `StoreConfig::idem_retention_days` (`null`: keep forever)
    #[serde(default = "default_idem_days")]
    pub idem_retention_days: Option<u32>,
    /// `GroupCommit::window` in ms (default 0)
    #[serde(default)]
    pub group_commit_ms: u64,
    /// `refuse` or `report`; absent: `refuse` under `production`, `report` under `test`
    #[serde(default)]
    pub on_policy_mismatch: Option<OnPolicyMismatch>,
    /// The past bound on `created_at` in seconds: an event of a role in `past_skew_roles` signed
    /// more than this before its receipt is refused `past_timestamp`. Default 900
    /// (`crate::signed::PAST_SKEW_S`); `null`: no past bound, refused under `production`
    #[serde(default = "default_past_skew_s")]
    pub past_skew_s: Option<u64>,
    /// The registry roles the past bound covers (default `["agent"]`, `crate::signed::PAST_SKEW_ROLES`)
    #[serde(default = "default_past_skew_roles")]
    pub past_skew_roles: Vec<String>,
}

fn default_idem_days() -> Option<u32> {
    Some(30)
}

fn default_past_skew_s() -> Option<u64> {
    Some(crate::signed::PAST_SKEW_S)
}

fn default_past_skew_roles() -> Vec<String> {
    crate::signed::PAST_SKEW_ROLES.iter().map(|r| r.to_string()).collect()
}

impl Default for StoreSection {
    fn default() -> Self {
        StoreSection { idem_retention_days: default_idem_days(), group_commit_ms: 0, on_policy_mismatch: None, past_skew_s: default_past_skew_s(), past_skew_roles: default_past_skew_roles() }
    }
}

impl StoreSection {
    /// The bound handed to the store (`StoreConfig::past_skew`); `None` when `past_skew_s` is null.
    pub fn past_skew(&self) -> Option<crate::signed::PastSkew> {
        self.past_skew_s.map(|skew_s| crate::signed::PastSkew { skew_s, roles: self.past_skew_roles.clone() })
    }
}

fn empty_object() -> Value {
    Value::Object(Default::default())
}

/// The adapters: GitHub's (the core's own tracker) and one section per tracker plug-in, named by
/// the plug-in (`adapters.<name>`). Any key that is not one of the fields below is a tracker
/// section: it must parse as a [`TrackerSection`], so a mistyped key is still refused unless it
/// holds a whole section.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AdaptersSection {
    /// One GitHub adapter instance per repository, each with its own adapter key. A single object
    /// is read as a one-entry list; a list names one entry per repository (no two with one repo
    /// key). Written back as a list.
    #[serde(default, deserialize_with = "one_or_many", skip_serializing_if = "Vec::is_empty")]
    pub github: Vec<GithubSection>,
    /// GitHub and the tracker lanes that reconcile do so every `reconcile_s`
    #[serde(default = "default_reconcile_s")]
    pub reconcile_s: u64,
    /// How often the projection loop reads `events(after_seq)`
    #[serde(default = "default_poll_ms")]
    pub poll_ms: u64,
    /// How a failing node is retried before it is parked
    #[serde(default)]
    pub retry: RetrySection,
    /// The GitHub webhook intake, off unless `enabled`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_webhook: Option<GithubWebhookSection>,
    /// The tracker sections, by the plug-in's name (`adapters.jira`, `adapters.plane`, …); their
    /// lanes project after the GitHub lanes, in name order
    #[serde(flatten, deserialize_with = "tracker_sections")]
    pub trackers: std::collections::BTreeMap<String, TrackerSection>,
}

/// The tracker sections, each parsed as a [`TrackerSection`]; an error names the section (a
/// mistyped field lands here too), and, like every parse error, never quotes the input.
fn tracker_sections<'de, D: serde::Deserializer<'de>>(d: D) -> Result<std::collections::BTreeMap<String, TrackerSection>, D::Error> {
    let raw = std::collections::BTreeMap::<String, Value>::deserialize(d)?;
    raw.into_iter()
        .map(|(k, v)| {
            if !is_tracker_name(&k) {
                // a mistyped field, or a name no tracker can have: not quoted (it could be a secret)
                return Err(serde::de::Error::custom("unknown field, expected a field of adapters or a tracker name (1 to 32 of a-z, 0-9, '_' and '-', starting with a letter, not github…)"));
            }
            match serde_json::from_value::<TrackerSection>(v) {
                Ok(t) => Ok((k, t)),
                Err(e) => {
                    // `describe` keeps what follows the last ", expected ", so the section's own detail uses none
                    let detail = crate::work::parse_error::describe(&e).replace(", expected ", ": wants ");
                    Err(serde::de::Error::custom(format!("invalid value, expected adapters.{} to be a tracker section ({detail})", shown(&k))))
                }
            }
        })
        .collect()
}

/// Whether `name` can name a tracker section: 1 to 32 of `a-z`, `0-9`, `_` and `-`, starting with
/// a letter, and not starting with `github` (the GitHub lanes' names).
pub fn is_tracker_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
        && !name.starts_with("github")
}

/// The fields of [`ServiceConfig`]: a part's section cannot take one of these names (the field
/// would take its key). Kept in step with the struct by a test.
pub const SERVICE_FIELDS: &[&str] = &[
    "format", "profile", "tenant", "data_dir", "policy_file", "policy_env", "system_key_file", "system_key_env", "listen", "http", "store", "adapters", "cors", "directory",
    "ship", "auth", "feed", "reads",
];

/// The fields of [`AdaptersSection`]: a tracker plug-in cannot take one of these names. Kept in
/// step with the struct by a test.
pub const ADAPTERS_FIELDS: &[&str] = &["github", "reconcile_s", "poll_ms", "retry", "github_webhook"];

/// The plug-ins' names, checked before the config: a part's section is a section name and not a
/// field of the config, and each tracker's name is a tracker name, not a field of `adapters`, and
/// registered once. A plug-in with another name would never see its section.
fn check_plug_names(c: &Composition) -> Result<(), ConfigError> {
    if let Some(part) = &c.part {
        let s = part.section();
        if !is_section_name(s) || SERVICE_FIELDS.contains(&s) {
            return Err(ConfigError::Invalid(format!("the part's section `{}` is not a section name or is a field of the config", shown(s))));
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for n in c.trackers.names() {
        if !is_tracker_name(n) || ADAPTERS_FIELDS.contains(&n) {
            return Err(ConfigError::Invalid(format!("the tracker plug-in `{}` is not a tracker name or is a field of adapters", shown(n))));
        }
        if !seen.insert(n) {
            return Err(ConfigError::Invalid(format!("the tracker plug-in `{}` is registered twice", shown(n))));
        }
    }
    Ok(())
}

/// Whether `name` can name a part's section ([`crate::service::part::Part::section`]): 1 to 32 of
/// `a-z`, `0-9` and `_`, starting with a letter.
pub fn is_section_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=32).contains(&b.len()) && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// The top-level keys that are not the config's fields: the parts' sections, kept as documents.
fn part_sections<'de, D: serde::Deserializer<'de>>(d: D) -> Result<std::collections::BTreeMap<String, Value>, D::Error> {
    let raw = std::collections::BTreeMap::<String, Value>::deserialize(d)?;
    if raw.keys().any(|k| !is_section_name(k)) {
        // a mistyped field, or a key no section can have: not quoted (it could be a secret)
        return Err(serde::de::Error::custom("unknown field, expected a field of the config or a part's section name (1 to 32 of a-z, 0-9 and '_', starting with a letter)"));
    }
    Ok(raw)
}

/// The GitHub webhook intake, **off by default**. With `enabled`, `POST /webhooks/github` takes
/// GitHub's deliveries: each is routed by its repository's key to that repository's
/// `adapters.github` entry (a key no entry holds, or a repository id other than the entry's
/// `repo_id`, is dropped and counted), its `X-Hub-Signature-256` is checked against this secret,
/// and what it reports is appended as `change.external_event` / `external.state_changed`, signed by
/// that entry's adapter key, with a re-read of the entity after the answer (fetch after notify).
/// The route answers the names in `http.allowed_hosts` and loopback, as `/mcp` does; a public route
/// to it is the deployment's concern.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GithubWebhookSection {
    #[serde(default)]
    pub enabled: bool,
    /// The webhook secret GitHub signs with (the App's, or the repository hook's): exactly one of
    /// the file (0600) and the variable. Never logged, returned or echoed.
    #[serde(default)]
    pub secret_file: Option<PathBuf>,
    #[serde(default)]
    pub secret_env: Option<String>,
}

impl GithubWebhookSection {
    pub fn secret(&self) -> Result<Secret<'_>, ConfigError> {
        required_secret("adapters.github_webhook.secret", self.secret_file.as_ref(), self.secret_env.as_ref())
    }
}

/// A node whose projection fails is retried with exponential backoff
/// (`backoff_base_ms` · 2^(attempt-1), at most `backoff_max_ms`), holding its adapter's
/// checkpoint; after `max_attempts` failed attempts it is parked under `<data_dir>/ops/` and the
/// checkpoint moves past it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RetrySection {
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_backoff_base_ms")]
    pub backoff_base_ms: u64,
    #[serde(default = "default_backoff_max_ms")]
    pub backoff_max_ms: u64,
}

fn default_max_attempts() -> u32 {
    5
}
fn default_backoff_base_ms() -> u64 {
    2_000
}
fn default_backoff_max_ms() -> u64 {
    300_000
}

impl Default for RetrySection {
    fn default() -> Self {
        RetrySection { max_attempts: default_max_attempts(), backoff_base_ms: default_backoff_base_ms(), backoff_max_ms: default_backoff_max_ms() }
    }
}

impl RetrySection {
    /// The wait after the `attempts`-th failed attempt.
    pub fn backoff_ms(&self, attempts: u32) -> u64 {
        let shift = attempts.saturating_sub(1).min(32);
        self.backoff_base_ms.saturating_mul(1u64 << shift).min(self.backoff_max_ms)
    }
}

fn default_reconcile_s() -> u64 {
    900
}
fn default_poll_ms() -> u64 {
    2_000
}

/// `adapters.github`: one object (read as a one-entry list) or a list.
fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<GithubSection>, D::Error> {
    match Value::deserialize(d)? {
        Value::Null => Ok(vec![]),
        v @ Value::Array(_) => serde_json::from_value(v).map_err(serde::de::Error::custom),
        v => serde_json::from_value::<GithubSection>(v).map(|g| vec![g]).map_err(serde::de::Error::custom),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GithubSection {
    #[serde(default)]
    pub enabled: bool,
    pub base_url: String,
    /// The host the repository is named under in the log (`project.created.repo.host`); default
    /// `github.com`. With `owner` and `repo` it makes the instance's repo key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub owner: String,
    pub repo: String,
    /// sharedcontext/1.3: the code host's repository id this entry is bound to. It binds and
    /// verifies, never routes: one whose listed repository has another `repo_id` fails the start (a
    /// listing changed after start holds the lane; another repository now holds the name), and the
    /// webhook intake bound to it (`Instances::bind_repo_id`, wired with the live intake) drops and
    /// counts a delivery whose repository id is not this one. Absent: checked by key only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default)]
    pub adapter_key_file: Option<PathBuf>,
    #[serde(default)]
    pub adapter_key_env: Option<String>,
    /// The client's write budget (`LimitConfig::writes_per_window` per minute; default 60, the
    /// adapter's own default)
    #[serde(default)]
    pub writes_per_minute: Option<u32>,
    /// Authenticate as a GitHub App installation; the service mints the installation token
    /// and refreshes it before its hour is up. Absent (the default): the static
    /// `token_file` / `token_env` is sent as is. Exactly one of the two is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<GithubAppSection>,
    /// Body ownership by origin. On an issue the projector did not open (linked by someone else's
    /// `ref.set`) it writes only its marked section of the body. Pull requests keep the sticky
    /// comment either way. Off (the default): as before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub body_sections: bool,
}

/// `adapters.github[].app`: the app's numeric id, the installation's numeric id, and the
/// app's private key (the PKCS#1 PEM GitHub issues), from a 0600 file or a variable.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GithubAppSection {
    pub app_id: String,
    pub installation_id: String,
    #[serde(default)]
    pub private_key_file: Option<PathBuf>,
    #[serde(default)]
    pub private_key_env: Option<String>,
}

impl GithubAppSection {
    pub fn private_key(&self) -> Result<Secret<'_>, ConfigError> {
        required_secret("adapters.github.app.private_key", self.private_key_file.as_ref(), self.private_key_env.as_ref())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TrackerSection {
    #[serde(default)]
    pub enabled: bool,
    /// `fake` only under profile `test`
    pub api: String,
    /// the tracker's own config document, checked by its plug-in ([`crate::service::trackers::TrackerPlugin::check_config`])
    #[serde(default = "empty_object")]
    pub config: Value,
    #[serde(default)]
    pub adapter_key_file: Option<PathBuf>,
    #[serde(default)]
    pub adapter_key_env: Option<String>,
}

impl GithubSection {
    /// This instance's repository as the log names it (`{host, owner, name}`; `host` defaults
    /// to `github.com`).
    pub fn repo(&self) -> crate::work::types::Repo {
        let host = self.host.clone().unwrap_or_else(|| crate::github::repos::DEFAULT_HOST.into());
        crate::work::types::Repo { host, owner: self.owner.clone(), name: self.repo.clone() }
    }
    /// The repo key of this instance's repository: lower-case `host/owner/repo`.
    pub fn repo_key(&self) -> String {
        self.repo().key()
    }
    pub fn token(&self) -> Result<Secret<'_>, ConfigError> {
        required_secret("adapters.github.token", self.token_file.as_ref(), self.token_env.as_ref())
    }
    pub fn adapter_key(&self) -> Result<Secret<'_>, ConfigError> {
        required_secret("adapters.github.adapter_key", self.adapter_key_file.as_ref(), self.adapter_key_env.as_ref())
    }
}

impl TrackerSection {
    pub fn adapter_key(&self) -> Result<Secret<'_>, ConfigError> {
        required_secret("adapters.<tracker>.adapter_key", self.adapter_key_file.as_ref(), self.adapter_key_env.as_ref())
    }
}

impl DirectorySection {
    pub fn credential(&self) -> Result<Secret<'_>, ConfigError> {
        required_secret("directory.credential", self.credential_file.as_ref(), self.credential_env.as_ref())
    }
    /// Whether the section names the generic client (`kind` `http`).
    pub fn is_http(&self) -> bool {
        self.kind.as_deref() == Some(DIRECTORY_KIND_HTTP)
    }
}

impl ServiceConfig {
    /// Parse a config document (no file checks; see [`ServiceConfig::load`]). A parse error keeps
    /// its name (`UnknownField`, `Invalid`) but quotes nothing from the text, only the line and
    /// column and the schema's expectation ([`crate::work::parse_error`]): serde quotes what it
    /// found, and `--config` may be given a key file by mistake (a hex key that starts with decimal
    /// digits parses as a number and would be printed back).
    pub fn parse(text: &str) -> Result<ServiceConfig, ConfigError> {
        let cfg: ServiceConfig = serde_json::from_str(text).map_err(|e| parse_error(&e))?;
        if cfg.format != FORMAT {
            return Err(ConfigError::Format(shown(&cfg.format)));
        }
        Ok(cfg)
    }

    /// Read, parse, resolve relative paths against the file's directory, and check (the profile's
    /// refusals, key files present and 0600) for a build with no tracker plug-in.
    pub fn load(path: &Path) -> Result<ServiceConfig, ConfigError> {
        ServiceConfig::load_with(path, &Composition::default())
    }

    /// [`ServiceConfig::load`] for a binary's [`Composition`].
    pub fn load_with(path: &Path, c: &Composition) -> Result<ServiceConfig, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read(shown_path(path), e.to_string()))?;
        let mut cfg = ServiceConfig::parse(&text)?;
        cfg.resolve(path.parent().unwrap_or(Path::new(".")));
        cfg.check_with(c)?;
        Ok(cfg)
    }

    /// Make every relative path absolute against `base`.
    pub fn resolve(&mut self, base: &Path) {
        let r = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        };
        r(&mut self.data_dir);
        let ro = |p: Option<&mut PathBuf>| {
            if let Some(p) = p {
                r(p)
            }
        };
        ro(self.policy_file.as_mut());
        ro(self.system_key_file.as_mut());
        // a part's section: a string field named `*_file`, at its top level or one object below,
        // is a path like the others
        for g in self.sections.values_mut().filter_map(Value::as_object_mut) {
            let files = |m: &mut serde_json::Map<String, Value>| {
                for (k, v) in m.iter_mut() {
                    if let (true, Value::String(s)) = (k.ends_with("_file"), &mut *v) {
                        if Path::new(s.as_str()).is_relative() {
                            *s = base.join(&*s).to_string_lossy().into_owned();
                        }
                    }
                }
            };
            files(g);
            for v in g.values_mut() {
                if let Value::Object(m) = v {
                    files(m);
                }
            }
        }
        if let Some(a) = self.adapters.as_mut() {
            for g in a.github.iter_mut() {
                ro(g.token_file.as_mut());
                ro(g.adapter_key_file.as_mut());
                ro(g.app.as_mut().and_then(|a| a.private_key_file.as_mut()));
            }
            for t in a.trackers.values_mut() {
                ro(t.adapter_key_file.as_mut());
            }
            if let Some(w) = a.github_webhook.as_mut() {
                ro(w.secret_file.as_mut());
            }
        }
        if let Some(p) = self.ship.as_mut().and_then(|s| s.target.dir.as_mut()) {
            r(p);
        }
        if let Some(d) = self.directory.as_mut() {
            ro(d.credential_file.as_mut());
            ro(d.signer.key_file.as_mut());
        }
    }

    /// A part's section, by its name.
    pub fn section(&self, name: &str) -> Option<&Value> {
        self.sections.get(name)
    }

    /// Whether the section `name` is there and `enabled`.
    pub fn section_enabled(&self, name: &str) -> bool {
        self.section(name).and_then(|g| g.get("enabled")).and_then(Value::as_bool).unwrap_or(false)
    }

    pub fn production(&self) -> bool {
        self.profile == Profile::Production
    }

    /// The system key (`system_key_file` or `system_key_env`).
    pub fn system_key(&self) -> Result<Secret<'_>, ConfigError> {
        required_secret("system_key", self.system_key_file.as_ref(), self.system_key_env.as_ref())
    }

    /// The policy document (`policy_file` or `policy_env`); `None`: the built-in default policy.
    pub fn policy_source(&self) -> Result<Option<Secret<'_>>, ConfigError> {
        secret_of("policy", self.policy_file.as_ref(), self.policy_env.as_ref())
    }

    /// What an open does on a policy mismatch: the explicit value, else `refuse` under
    /// `production` and `report` under `test`.
    pub fn on_policy_mismatch(&self) -> OnPolicyMismatch {
        self.store.on_policy_mismatch.unwrap_or(match self.profile {
            Profile::Production => OnPolicyMismatch::Refuse,
            Profile::Test => OnPolicyMismatch::Report,
        })
    }

    /// The refusals (`test`'s or `production`'s) and the secret
    /// checks, in a fixed order, for a build with no tracker plug-in.
    pub fn check(&self) -> Result<(), ConfigError> {
        self.check_with(&Composition::default())
    }

    /// [`ServiceConfig::check`] for a binary's [`Composition`]: each
    /// enabled tracker section is checked by its plug-in, and the part's section by the part.
    pub fn check_with(&self, c: &Composition) -> Result<(), ConfigError> {
        check_plug_names(c)?;
        let prod = self.production();
        let addr: SocketAddr = self.listen.parse().map_err(|_| ConfigError::Invalid(format!("listen {} is not an ip:port", shown(&self.listen))))?;
        // loopback under `test`; `production` listens off loopback inside its tenant
        if !prod && !addr.ip().is_loopback() {
            return Err(ConfigError::NonLoopbackListen(shown(&self.listen)));
        }
        check_secret(self.system_key()?)?;
        match self.store.past_skew() {
            Some(b) => b.validate().map_err(ConfigError::PastSkew)?,
            // the bound stays on in production
            None if prod => return Err(ConfigError::PastSkewOffInProduction),
            None => {}
        }
        match self.policy_source()? {
            Some(p) => check_policy_source(p)?,
            None if prod => return Err(ConfigError::NoPolicyInProduction),
            None => {}
        }
        self.cors.origins()?;
        self.http.hosts()?;
        // the in-process part's section; any other section is one no part of this build reads
        for (name, section) in &self.sections {
            match c.part.as_ref().filter(|p| p.section() == name) {
                Some(part) => part.check(self, section)?,
                None => return Err(ConfigError::PartNotInBuild(shown(name))),
            }
        }
        if let Some(a) = &self.adapters {
            // live endpoints refused under `test`; one instance per repository, so no two entries
            // name one repo key
            let mut repo_keys = std::collections::BTreeSet::new();
            let mut lanes = std::collections::BTreeSet::new();
            for (i, gh) in a.github.iter().enumerate() {
                if !repo_keys.insert(gh.repo_key()) {
                    return Err(ConfigError::Invalid(format!("adapters.github: two entries for repository {}; one adapter instance per repository", gh.repo_key())));
                }
                // the lane name (checkpoint, parked list, health) leaves the host out
                if !lanes.insert(crate::service::projection::github_lane(i, gh)) {
                    return Err(ConfigError::Invalid(format!("adapters.github: two entries for {}/{} on different hosts; one entry per owner/repo", gh.owner, gh.repo)));
                }
            }
            for gh in a.github.iter().filter(|g| g.enabled) {
                if prod {
                    check_https("adapters.github.base_url", &gh.base_url)?;
                } else if !is_loopback_url(&gh.base_url) {
                    return Err(ConfigError::NonLoopbackGithub(shown(&gh.base_url)));
                }
                match &gh.app {
                    None => check_secret(gh.token()?)?,
                    Some(app) => {
                        if gh.token_file.is_some() || gh.token_env.is_some() {
                            return Err(ConfigError::Invalid("adapters.github: give token_file/token_env or app, not both".into()));
                        }
                        for (what, v) in [("app_id", &app.app_id), ("installation_id", &app.installation_id)] {
                            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                                return Err(ConfigError::Invalid(format!("adapters.github.app.{what}: a numeric id")));
                            }
                        }
                        check_secret(app.private_key()?)?;
                    }
                }
                check_secret(gh.adapter_key()?)?;
            }
            // the webhook intake needs its secret, and at least one GitHub entry to route to
            if let Some(w) = a.github_webhook.as_ref().filter(|w| w.enabled) {
                if !a.github.iter().any(|g| g.enabled) {
                    return Err(ConfigError::Invalid("adapters.github_webhook: enabled with no enabled adapters.github entry to route to".into()));
                }
                check_secret(w.secret()?)?;
            }
            for (name, t) in &a.trackers {
                // the plug-in is found by the name; messages show it, like every config value.
                // A section no plug-in reads is refused, enabled or not (as a part section is).
                let plugin = c.trackers.get(name);
                if plugin.is_none() {
                    return Err(ConfigError::TrackerNotInBuild(shown(name)));
                }
                let Some(t) = Some(t).filter(|t| t.enabled) else { continue };
                let name = &shown(name);
                // under `test` every outside party is a fake; `production` refuses fakes
                match (prod, t.api == "fake") {
                    (false, false) => return Err(ConfigError::LiveTrackerApi(name.clone(), shown(&t.api))),
                    (true, true) => return Err(ConfigError::FakeInProduction(format!("adapters.{name}.api"))),
                    _ => {}
                }
                check_secret(t.adapter_key()?)?;
                let plugin = plugin.ok_or_else(|| ConfigError::TrackerNotInBuild(name.clone()))?;
                let base_url = plugin.check_config(t)?;
                if prod {
                    check_https(&format!("adapters.{name}.config.base_url"), &base_url)?;
                    if !plugin.live() {
                        return Err(ConfigError::TrackerNotBuilt(name.clone(), shown(&t.api)));
                    }
                }
            }
        }
        // the directory loop, only against a loopback directory under `test`
        if let Some(d) = self.directory.as_ref().filter(|d| d.enabled) {
            if prod {
                check_https("directory.base_url", &d.base_url)?;
            } else if !is_loopback_url(&d.base_url) {
                return Err(ConfigError::NonLoopbackDirectory(shown(&d.base_url)));
            }
            if d.org_id.trim().is_empty() {
                return Err(ConfigError::Invalid("directory.org_id is empty".into()));
            }
            if d.interval_s == 0 {
                return Err(ConfigError::Invalid("directory.interval_s must be at least 1".into()));
            }
            if !(1..=MAX_DIRECTORY_PAGE).contains(&d.page_size) {
                return Err(ConfigError::Invalid(format!("directory.page_size {} is not 1..={MAX_DIRECTORY_PAGE} (the directory port's largest page)", d.page_size)));
            }
            if let Some(k) = d.kind.as_deref().filter(|k| *k != DIRECTORY_KIND_HTTP) {
                return Err(ConfigError::Invalid(format!("directory.kind {} is not http (absent: the composing binary's client)", shown(k))));
            }
            if d.max_pages == 0 {
                return Err(ConfigError::Invalid("directory.max_pages must be at least 1".into()));
            }
            if !(1..=MAX_DIRECTORY_TIMEOUT_S).contains(&d.timeout_s) {
                return Err(ConfigError::Invalid(format!("directory.timeout_s {} is not 1..={MAX_DIRECTORY_TIMEOUT_S}", d.timeout_s)));
            }
            check_secret(d.credential()?)?;
            d.signer.check()?;
            // production runs the loop only with the org-scoped member-read credential, and only
            // under `hold`
            if prod && !d.member_read {
                return Err(ConfigError::DirectoryInProduction);
            }
            if prod && d.signer.kind != "hold" {
                return Err(ConfigError::DirectorySigner("profile production signs nothing: the directory signer is hold".into()));
            }
            // the door and the window list read the member-read pass's view
            if d.window_list && !d.member_read {
                return Err(ConfigError::Invalid("directory.window_list reads the members view of a member-read pass: set directory.member_read".into()));
            }
        }
        // a door switched on must have a door to run at and a view to read
        if let Some(d) = self.directory.as_ref().filter(|d| d.door) {
            if !d.enabled || !d.member_read {
                return Err(ConfigError::Invalid("directory.door checks writes against the directory loop's members view: set directory.enabled and directory.member_read".into()));
            }
            if self.auth.is_none() {
                return Err(ConfigError::Invalid("directory.door runs at the /mcp auth: it needs an auth section".into()));
            }
        }
        // off loopback under `production`, `/mcp` needs auth
        match &self.auth {
            None if prod && !addr.ip().is_loopback() => return Err(ConfigError::AuthRequired(self.listen.clone())),
            None => {}
            Some(a) => a.check(prod)?,
        }
        // checked when present, enabled or not (`--ship-once` and `--restore` use it)
        if let Some(s) = self.ship.as_ref() {
            s.check(&self.tenant, self.profile)?;
        }
        Ok(())
    }
}

/// A serde error as [`ServiceConfig::parse`] names it: `UnknownField` or `Invalid`, quoting only
/// the schema's expectation, never the text.
pub fn parse_error(e: &serde_json::Error) -> ConfigError {
    let d = crate::work::parse_error::describe(e);
    match d.strip_prefix("unknown field") {
        Some(rest) => ConfigError::UnknownField(rest.trim_start_matches([',', ' ']).to_string()),
        None => ConfigError::Invalid(d),
    }
}

/// A section the core holds as a document (the in-process part's), parsed as `T` and named like
/// [`ServiceConfig::parse`]'s errors (`<name>: …`).
pub fn parse_section<T: serde::de::DeserializeOwned>(name: &str, v: &Value) -> Result<T, ConfigError> {
    serde_json::from_value(v.clone()).map_err(|e| match parse_error(&e) {
        ConfigError::UnknownField(m) => ConfigError::UnknownField(format!("{name}: {m}")),
        ConfigError::Invalid(m) => ConfigError::Invalid(format!("{name}: {m}")),
        other => other,
    })
}

fn check_policy_source(p: Secret<'_>) -> Result<(), ConfigError> {
    match p {
        Secret::File(_) => Ok(()),
        Secret::Env(_) => check_secret(p),
    }
}

/// A URL whose host is a loopback IP literal (`http://127.0.0.1:9100`, `http://[::1]:9100`).
pub fn is_loopback_url(u: &str) -> bool {
    match url::Url::parse(u) {
        // credentials in the URL are refused: they would be shown in a refusal
        Ok(url) if !url.username().is_empty() || url.password().is_some() => false,
        Ok(url) => match url.host() {
            Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
            Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
            _ => false,
        },
        Err(_) => false,
    }
}

/// A key file must exist and be readable by its owner only (mode 0600 or stricter).
pub fn check_key_file(p: &Path) -> Result<(), ConfigError> {
    let meta = std::fs::metadata(p).map_err(|_| ConfigError::KeyFileMissing(shown_path(p)))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ConfigError::KeyFileReadable(shown_path(p), mode));
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    Ok(())
}

/// Read a key file's text (checked), trimmed.
pub fn read_key_file(p: &Path) -> Result<String, ConfigError> {
    check_key_file(p)?;
    std::fs::read_to_string(p).map(|s| s.trim().to_string()).map_err(|e| ConfigError::KeyFileInvalid(shown_path(p), e.to_string()))
}

/// A Schnorr secret key file (hex) → `Signer`.
pub fn read_signer(p: &Path) -> Result<crate::signed::Signer, ConfigError> {
    let hex = read_key_file(p)?;
    crate::signed::Signer::from_hex(&hex).map_err(|e| ConfigError::KeyFileInvalid(shown_path(p), e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_and_paths_are_shown_and_secrets_are_not() {
        for ok in ["SC_STEWARD_BEARER", "SCS_TEST_PROD_SYSTEM_KEY", "TEST_STEWARD_KEY_UNSET", "keys/system.hex", "/var/lib/sharedcontext/tenant-a/keys/worker.seed", "sharedcontext-service/2", "127.0.0.1:7411", "http://127.0.0.1:7411/mcp"] {
            assert_eq!(shown(ok), ok);
        }
        // The token-shaped value is put together at run time, so that secret scanners and push
        // protection do not flag the source.
        let token_shaped = ["gh", "p_", "0123456789abcdefABCDEF0123456789abcd"].concat();
        for secret in [
            "3141592653589793238462643383279502884197169399375105820974944592",
            "deadbeef",
            "svc-steward-tool-credential-3c9e41b7",
            token_shaped.as_str(),
            "JBSWY3DPEHPK3PXP",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
            "123e4567-e89b-12d3-a456-426614174000",
        ] {
            let s = shown(secret);
            assert!(s.starts_with("<withheld") && !s.contains(&secret[..8]), "{secret}: {s}");
        }
    }

    /// An example config (with the real field names).
    pub const EXAMPLE: &str = r#"{
      "format": "sharedcontext-service/1",
      "tenant": "tenant-a",
      "data_dir": "/var/lib/sharedcontext/tenant-a",
      "policy_file": "policy.json",
      "system_key_file": "keys/system.hex",
      "listen": "127.0.0.1:7411",
      "store": { "idem_retention_days": 30, "group_commit_ms": 0 },
      "worker": {
        "enabled": true,
        "key_file": "keys/worker.seed",
        "queue": { "kind": "fake" },
        "tick_ms": 5000
      },
      "adapters": {
        "github": { "enabled": true, "base_url": "http://127.0.0.1:9100", "owner": "example", "repo": "service", "token_file": "keys/github.token", "adapter_key_file": "keys/github-adapter.hex" },
        "jira":   { "enabled": true, "api": "fake", "config": {}, "adapter_key_file": "keys/jira-adapter.hex" },
        "plane":  { "enabled": true, "api": "fake", "config": { "base_url": "https://plane.example.test", "workspace_slug": "ws", "project_id": "pr-0001" }, "adapter_key_file": "keys/plane-adapter.hex" },
        "reconcile_s": 900
      }
    }"#;

    fn write_keys(dir: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir.join("keys")).unwrap();
        for f in ["system.hex", "worker.seed", "github.token", "github-adapter.hex", "jira-adapter.hex", "plane-adapter.hex", "directory.token", "steward.hex"] {
            let p = dir.join("keys").join(f);
            std::fs::write(&p, "00").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    /// Every adapter in the example disabled.
    fn no_adapters(v: &mut Value) {
        for a in ["github", "jira", "plane"] {
            v["adapters"][a]["enabled"] = false.into();
        }
    }

    /// The example's tracker sections removed: a build without their plug-ins refuses them,
    /// enabled or not.
    fn no_trackers(v: &mut Value) {
        let a = v["adapters"].as_object_mut().unwrap();
        a.remove("jira");
        a.remove("plane");
    }

    fn with(edit: impl FnOnce(&mut Value)) -> String {
        let mut v: Value = serde_json::from_str(EXAMPLE).unwrap();
        edit(&mut v);
        v.to_string()
    }

    /// A tracker plug-in for the core's own checks: its `config` is any
    /// object, with an optional `base_url`. A binary that composes the service brings its own
    /// tracker plug-ins and tests their documents.
    pub struct StubTracker(pub &'static str);

    impl crate::service::trackers::TrackerPlugin for StubTracker {
        fn name(&self) -> &'static str {
            self.0
        }
        fn check_config(&self, t: &TrackerSection) -> Result<String, ConfigError> {
            let c = t.config.as_object().ok_or_else(|| ConfigError::TrackerConfig(self.0, "not an object".into()))?;
            Ok(c.get("base_url").and_then(Value::as_str).unwrap_or_default().to_string())
        }
        fn build(&self, _: crate::service::trackers::LaneContext, _: &TrackerSection, _: &mut Option<crate::service::trackers::TrackerClient>) -> Result<std::sync::Arc<dyn crate::service::trackers::TrackerLane>, String> {
            Err(format!("{}: a stub builds no lane", self.0))
        }
    }

    pub fn stub_trackers() -> Trackers {
        Trackers::new(vec![std::sync::Arc::new(StubTracker("jira")), std::sync::Arc::new(StubTracker("plane"))])
    }

    /// The stub trackers, nothing else.
    pub fn stub_composition() -> Composition {
        Composition { trackers: stub_trackers(), ..Composition::default() }
    }

    fn load_text(text: &str, mode: u32) -> Result<ServiceConfig, ConfigError> {
        load_text_with(text, mode, &stub_composition())
    }

    fn load_text_with(text: &str, mode: u32, c: &Composition) -> Result<ServiceConfig, ConfigError> {
        let dir = tempfile::tempdir().unwrap();
        write_keys(dir.path(), mode);
        let p = dir.path().join("service.json");
        std::fs::write(&p, text).unwrap();
        ServiceConfig::load_with(&p, c)
    }

    /// `adapters.github` is one object (read as a one-entry list) or a list with one entry per
    /// repository; two entries for one repo key are refused.
    #[test]
    fn github_is_one_instance_per_repository() {
        let one = ServiceConfig::parse(EXAMPLE).unwrap();
        let gh = &one.adapters.as_ref().unwrap().github;
        assert_eq!(gh.len(), 1, "today's single object is a one-entry list");
        assert_eq!(gh[0].repo_key(), "github.com/example/service");
        // written back as a list, which parses to the same config
        let back = serde_json::to_value(&one).unwrap();
        assert!(back["adapters"]["github"].is_array());
        assert_eq!(ServiceConfig::parse(&back.to_string()).unwrap(), one);

        let entry = |owner: &str, repo: &str, key: &str| json!({"enabled": true, "base_url": "http://127.0.0.1:9100", "owner": owner, "repo": repo, "token_file": "keys/github.token", "adapter_key_file": key});
        let two = with(|v| v["adapters"]["github"] = json!([entry("example", "service", "keys/github-adapter.hex"), entry("example", "web", "keys/github-web.hex")]));
        let cfg = ServiceConfig::parse(&two).unwrap();
        let keys: Vec<String> = cfg.adapters.as_ref().unwrap().github.iter().map(GithubSection::repo_key).collect();
        assert_eq!(keys, vec!["github.com/example/service", "github.com/example/web"]);
        let mut hosted = entry("Example", "Web", "keys/x.hex");
        hosted["host"] = "GitHub.com".into();
        let dup = with(|v| {
            v.as_object_mut().unwrap().remove("worker");
            v["adapters"]["github"] = json!([entry("example", "web", "keys/github-adapter.hex"), hosted]);
        });
        let dir = tempfile::tempdir().unwrap();
        write_keys(dir.path(), 0o600);
        let mut c = ServiceConfig::parse(&dup).unwrap();
        c.resolve(dir.path());
        let err = c.check().unwrap_err();
        assert!(matches!(&err, ConfigError::Invalid(m) if m.contains("two entries for repository github.com/example/web")), "{err:?}");
        // an unknown field inside a list entry is still refused by name
        let bad = with(|v| v["adapters"]["github"] = json!([{"enabled": true, "base_url": "x", "owner": "o", "repo": "r", "colour": 1}]));
        assert!(matches!(ServiceConfig::parse(&bad), Err(ConfigError::Invalid(_)) | Err(ConfigError::UnknownField(_))));
        assert!(ServiceConfig::parse(&with(|v| v["adapters"]["github"] = Value::Null)).unwrap().adapters.unwrap().github.is_empty());
    }

    #[test]
    fn the_example_parses() {
        let cfg = ServiceConfig::parse(EXAMPLE).unwrap();
        assert_eq!(cfg.tenant, "tenant-a");
        assert_eq!(cfg.section("worker").unwrap()["queue"]["kind"], "fake", "a part's section is kept as a document");
        assert_eq!(cfg.adapters.as_ref().unwrap().reconcile_s, 900);
        // a build with no in-process part refuses the example's part section (its checks are the part's)
        assert_eq!(load_text(EXAMPLE, 0o600), Err(ConfigError::PartNotInBuild("worker".into())));
        let off = with(|v| {
            no_adapters(v);
            v["worker"]["enabled"] = Value::Bool(false)
        });
        assert_eq!(load_text(&off, 0o600), Err(ConfigError::PartNotInBuild("worker".into())), "a part section is refused without the part, enabled or not");
        // without it, the example, with all three adapters enabled against fakes and a
        // loopback GitHub, loads
        let no_worker = |v: &mut Value| {
            v.as_object_mut().unwrap().remove("worker");
        };
        let loaded = load_text(&with(no_worker), 0o600).unwrap();
        assert!(loaded.system_key_file.as_ref().unwrap().is_absolute());
        let a = loaded.adapters.as_ref().unwrap();
        assert!(a.github[0].adapter_key_file.as_ref().unwrap().is_absolute());
        assert_eq!(a.poll_ms, 2_000);
        assert_eq!(a.retry, RetrySection::default());
        assert_eq!((a.retry.backoff_ms(1), a.retry.backoff_ms(3), a.retry.backoff_ms(40)), (2_000, 8_000, 300_000));
        load_text(&with(|v| {
            no_adapters(v);
            no_worker(v);
        }), 0o600)
        .unwrap();
        // a build with no tracker plug-in refuses a tracker section, enabled or not, and loads
        // the same config without the sections
        assert_eq!(load_text_with(&with(no_worker), 0o600, &Composition::default()), Err(ConfigError::TrackerNotInBuild("jira".into())));
        let off = with(|v| {
            no_worker(v);
            v["adapters"]["jira"]["enabled"] = false.into();
            v["adapters"]["plane"]["enabled"] = false.into();
        });
        assert_eq!(load_text_with(&off, 0o600, &Composition::default()), Err(ConfigError::TrackerNotInBuild("jira".into())));
        let no_trackers = with(|v| {
            no_worker(v);
            let a = v["adapters"].as_object_mut().unwrap();
            a.remove("jira");
            a.remove("plane");
        });
        load_text_with(&no_trackers, 0o600, &Composition::default()).unwrap();
    }

    #[test]
    fn cors_origins_are_loopback_only() {
        for (o, want) in [("http://127.0.0.1:5173", "http://127.0.0.1:5173"), ("http://LOCALHOST:3000", "http://localhost:3000"), ("http://[::1]:8080", "http://[::1]:8080")] {
            assert_eq!(loopback_origin(o).unwrap(), want);
        }
        assert_eq!(loopback_origin("null"), Err(ConfigError::CorsNullOrigin));
        assert_eq!(loopback_origin("*"), Err(ConfigError::CorsWildcard));
        assert_eq!(loopback_origin("http://localhost:*"), Err(ConfigError::CorsWildcard));
        for o in ["https://app.example.test:443", "http://10.0.0.5:5173", "http://example.test:5173", "https://localhost:5173", "http://localhost", "http://127.0.0.1:80", "http://localhost:5173/", "http://localhost:5173/app", "file://", "localhost:5173", "http://user@localhost:5173"] {
            assert!(matches!(loopback_origin(o), Err(ConfigError::CorsNotLoopback(_))), "{o}: {:?}", loopback_origin(o));
        }
        // refused at load, with the named error
        let cfg = |origins: Value| {
            with(|v| {
                no_adapters(v);
                v.as_object_mut().unwrap().remove("worker");
                v["cors"] = json!({"allowed_origins": origins});
            })
        };
        assert_eq!(load_text(&cfg(json!(["null"])), 0o600), Err(ConfigError::CorsNullOrigin));
        assert!(matches!(load_text(&cfg(json!(["http://192.168.1.4:5173"])), 0o600), Err(ConfigError::CorsNotLoopback(_))));
        assert_eq!(load_text(&cfg(json!(["http://127.0.0.1:5173"])), 0o600).unwrap().cors.origins().unwrap(), vec!["http://127.0.0.1:5173".to_string()]);
        assert!(load_text(&cfg(json!([])), 0o600).unwrap().cors.allowed_origins.is_empty(), "empty by default");
        assert!(matches!(ServiceConfig::parse(&with(|v| v["cors"] = json!({"allowed_origins": [], "credentials": true}))), Err(ConfigError::UnknownField(_))));
    }

    /// The past bound is on by default (900 s for `agent`), `null` turns it off, and a bound the
    /// log cannot run is refused at load with a named error.
    #[test]
    fn the_past_bound_is_on_by_default_and_checked() {
        let base = |store: Option<Value>| {
            with(|v| {
                no_adapters(v);
                v.as_object_mut().unwrap().remove("worker");
                match store {
                    Some(s) => v["store"] = s,
                    None => {
                        v.as_object_mut().unwrap().remove("store");
                    }
                }
            })
        };
        let cfg = load_text(&base(None), 0o600).unwrap();
        assert_eq!((cfg.store.past_skew_s, cfg.store.past_skew_roles.clone()), (Some(900), vec!["agent".to_string()]));
        assert_eq!(cfg.store.past_skew(), Some(crate::signed::PastSkew::default()));
        assert_eq!(StoreSection::default().past_skew(), Some(crate::signed::PastSkew::default()));
        // the example's store section (without the new keys) gets the defaults too
        assert_eq!(load_text(&base(Some(json!({"idem_retention_days": 30, "group_commit_ms": 0}))), 0o600).unwrap().store.past_skew(), Some(crate::signed::PastSkew::default()));
        let off = load_text(&base(Some(json!({"past_skew_s": null}))), 0o600).unwrap();
        assert_eq!(off.store.past_skew(), None, "null: no past bound");
        let wide = load_text(&base(Some(json!({"past_skew_s": 120, "past_skew_roles": ["agent", "person"]}))), 0o600).unwrap();
        assert_eq!(wide.store.past_skew(), Some(crate::signed::PastSkew::new(120, &["agent", "person"])));
        for (store, msg) in [
            (json!({"past_skew_s": 0}), "at least 1"),
            (json!({"past_skew_roles": []}), "at least one role"),
            (json!({"past_skew_roles": ["agent", "robot"]}), "unknown role"),
        ] {
            match load_text(&base(Some(store.clone())), 0o600) {
                Err(ConfigError::PastSkew(m)) => assert!(m.contains(msg), "{store}: {m}"),
                other => panic!("{store}: {other:?}"),
            }
        }
        assert!(matches!(ServiceConfig::parse(&base(Some(json!({"past_skew": 900})))), Err(ConfigError::UnknownField(_))), "deny_unknown_fields still holds");
    }

    /// The directory section, its defaults and its named refusals.
    #[test]
    fn the_directory_section_is_checked() {
        use crate::directory::DraftKind;
        let base = |dir: Value| {
            with(|v| {
                no_adapters(v);
                v.as_object_mut().unwrap().remove("worker");
                v["directory"] = dir;
            })
        };
        let d = json!({"enabled": true, "base_url": "http://127.0.0.1:18080", "org_id": "org-a", "credential_file": "keys/directory.token"});
        let cfg = load_text(&base(d.clone()), 0o600).unwrap();
        let s = cfg.directory.as_ref().unwrap();
        assert_eq!((s.interval_s, s.page_size, s.signer.kind.as_str()), (60, 200, "hold"), "defaults");
        assert!(s.credential_file.as_ref().unwrap().is_absolute());
        assert_eq!(s.signer.sign_kinds().unwrap(), [DraftKind::Pause, DraftKind::Retire]);
        assert_eq!((s.kind.as_deref(), s.max_pages, s.timeout_s, s.is_http()), (None, 1000, 15, false), "defaults: the composed client");
        // the generic client: `kind` `http`, the token as `token_file`
        let h = json!({"enabled": true, "kind": "http", "base_url": "http://127.0.0.1:18080/sharedcontext-directory/v1", "org_id": "org-a", "token_file": "keys/directory.token", "page_size": 100, "max_pages": 50, "timeout_s": 5});
        let cfg = load_text(&base(h.clone()), 0o600).unwrap();
        let s = cfg.directory.as_ref().unwrap();
        assert!(s.is_http());
        assert_eq!((s.page_size, s.max_pages, s.timeout_s), (100, 50, 5));
        assert!(s.credential_file.as_ref().unwrap().is_absolute(), "token_file is the credential file");
        let mut x = h.clone();
        x["credential_file"] = "keys/directory.token".into();
        assert!(load_text(&base(x), 0o600).is_err(), "token_file and credential_file are one field");
        let mut x = h.clone();
        x.as_object_mut().unwrap().remove("token_file");
        x["token_env"] = "SCS_TEST_DIRECTORY_TOKEN_UNSET".into();
        assert!(matches!(load_text(&base(x), 0o600), Err(ConfigError::SecretEnvMissing(_))), "token_env is the credential's variable, and it must be set");
        // the steward key file signer: only a build with the `dev-signer` feature takes it
        let mut x = d.clone();
        x["signer"] = json!({"kind": "steward_key_file", "key_file": "keys/steward.hex", "sign_kinds": ["pause", "retire", "profile"]});
        if cfg!(feature = "dev-signer") {
            let cfg = load_text(&base(x), 0o600).unwrap();
            assert!(cfg.directory.unwrap().signer.key_file.unwrap().is_absolute());
        } else {
            assert_eq!(load_text(&base(x), 0o600), Err(ConfigError::DevSignerNotBuilt));
            assert_eq!(load_text(&base(json!({"enabled": true, "base_url": "http://127.0.0.1:18080", "org_id": "org-a", "credential_file": "keys/directory.token", "signer": {"kind": "steward_key_file"}})), 0o600), Err(ConfigError::DevSignerNotBuilt), "refused before its fields are read");
        }
        // refusals, each named
        let bad = |edit: &dyn Fn(&mut Value)| {
            let mut x = d.clone();
            edit(&mut x);
            load_text(&base(x), 0o600)
        };
        for url in ["https://directory.example.test", "http://10.0.0.1:18080", "not a url"] {
            assert!(matches!(bad(&|x| x["base_url"] = url.into()), Err(ConfigError::NonLoopbackDirectory(_))), "{url}");
        }
        assert!(matches!(bad(&|x| x["credential_file"] = "keys/none.token".into()), Err(ConfigError::KeyFileMissing(_))));
        assert!(matches!(bad(&|x| x["org_id"] = " ".into()), Err(ConfigError::Invalid(_))));
        assert!(matches!(bad(&|x| x["interval_s"] = 0.into()), Err(ConfigError::Invalid(_))));
        assert!(matches!(bad(&|x| x["page_size"] = 0.into()), Err(ConfigError::Invalid(_))));
        assert!(matches!(bad(&|x| x["page_size"] = 501.into()), Err(ConfigError::Invalid(m)) if m.contains("500")), "the directory's limit");
        assert!(matches!(bad(&|x| x["kind"] = "grpc".into()), Err(ConfigError::Invalid(m)) if m.contains("directory.kind")));
        assert!(matches!(bad(&|x| x["max_pages"] = 0.into()), Err(ConfigError::Invalid(m)) if m.contains("max_pages")));
        assert!(matches!(bad(&|x| x["timeout_s"] = 0.into()), Err(ConfigError::Invalid(m)) if m.contains("timeout_s")));
        assert!(matches!(bad(&|x| x["timeout_s"] = 301.into()), Err(ConfigError::Invalid(m)) if m.contains("timeout_s")));
        assert_eq!(load_text(&base(json!({"enabled": true, "base_url": "http://127.0.0.1:18080", "org_id": "org-a", "credential_file": "keys/directory.token", "page_size": 500})), 0o600).unwrap().directory.unwrap().page_size, 500);
        if cfg!(feature = "dev-signer") {
            let steward = |kinds: Value| json!({"kind": "steward_key_file", "key_file": "keys/steward.hex", "sign_kinds": kinds});
            assert_eq!(bad(&|x| x["signer"] = steward(json!(["pause", "new_sponsor"]))), Err(ConfigError::DirectoryNewSponsor));
            assert!(matches!(bad(&|x| x["signer"] = steward(json!(["activate"]))), Err(ConfigError::DirectorySigner(_))));
            assert!(matches!(bad(&|x| x["signer"] = steward(json!([]))), Err(ConfigError::DirectorySigner(_))));
            assert!(matches!(bad(&|x| x["signer"] = json!({"kind": "steward_key_file"})), Err(ConfigError::DirectorySigner(_))));
            assert!(matches!(bad(&|x| x["signer"] = json!({"kind": "steward_key_file", "key_file": "keys/none.hex"})), Err(ConfigError::KeyFileMissing(_))));
        }
        assert!(matches!(bad(&|x| x["signer"] = json!({"kind": "hold", "key_file": "keys/steward.hex"})), Err(ConfigError::DirectorySigner(_))));
        assert_eq!(bad(&|x| x["signer"] = json!({"kind": "directory_role"})), Err(ConfigError::DirectoryRoleNotBuilt), "the reserved kind is refused by name");
        assert!(matches!(bad(&|x| x["signer"] = json!({"kind": "directory"})), Err(ConfigError::DirectorySigner(_))), "no other signer is built");
        assert!(matches!(ServiceConfig::parse(&base(json!({"base_url": "x", "org_id": "o", "credential_file": "c", "token": "t"}))), Err(ConfigError::UnknownField(_))));
        assert!(matches!(ServiceConfig::parse(&base(json!({"base_url": "x", "org_id": "o", "credential_file": "c", "signer": {"kind": "hold", "secret": "s"}}))), Err(ConfigError::UnknownField(_))));
        // a disabled section is not checked
        let mut x = d.clone();
        x["enabled"] = false.into();
        x["base_url"] = "https://directory.example.test".into();
        load_text(&base(x), 0o600).unwrap();
    }

    #[test]
    fn each_refusal_is_named() {
        let worker_off = |v: &mut Value| {
            no_adapters(v);
            v.as_object_mut().unwrap().remove("worker");
        };
        // an unknown top-level field is a section no part reads, refused at the check
        assert_eq!(load_text(&with(|v| { worker_off(v); v["colour"] = "blue".into() }), 0o600).err(), Some(ConfigError::PartNotInBuild("colour".into())));
        assert!(matches!(ServiceConfig::parse(&with(|v| v["format"] = "sharedcontext-service/2".into())), Err(ConfigError::Format(_))));
        // key files: missing, world- or group-readable
        let missing = with(|v| {
            worker_off(v);
            v["system_key_file"] = "keys/none.hex".into()
        });
        assert!(matches!(load_text(&missing, 0o600), Err(ConfigError::KeyFileMissing(_))));
        assert!(matches!(load_text(&with(worker_off), 0o644), Err(ConfigError::KeyFileReadable(_, 0o644))));
        assert!(matches!(load_text(&with(worker_off), 0o640), Err(ConfigError::KeyFileReadable(_, 0o640))));
        // listen
        let r = load_text(&with(|v| {
            worker_off(v);
            v["listen"] = "0.0.0.0:7411".into()
        }), 0o600);
        assert!(matches!(r, Err(ConfigError::NonLoopbackListen(_))), "{r:?}");
        assert!(matches!(load_text(&with(|v| v["listen"] = "10.1.2.3:7411".into()), 0o600), Err(ConfigError::NonLoopbackListen(_))));
        // the queue and the rest of the worker section are the in-process part's checks
        assert_eq!(load_text(&with(|v| v["worker"]["queue"]["kind"] = "http".into()), 0o600), Err(ConfigError::PartNotInBuild("worker".into())));
        // trackers
        let r = load_text(&with(|v| {
            worker_off(v);
            v["adapters"]["jira"]["enabled"] = true.into();
            v["adapters"]["jira"]["api"] = "http".into()
        }), 0o600);
        assert_eq!(r, Err(ConfigError::LiveTrackerApi("jira".into(), "http".into())));
        let r = load_text(&with(|v| {
            worker_off(v);
            v["adapters"]["plane"]["enabled"] = true.into();
            v["adapters"]["plane"]["api"] = "http".into()
        }), 0o600);
        assert_eq!(r, Err(ConfigError::LiveTrackerApi("plane".into(), "http".into())));
        for url in ["https://api.example.com", "http://10.0.0.1:9100", "not a url"] {
            let r = load_text(&with(|v| {
                worker_off(v);
                v["adapters"]["github"]["enabled"] = true.into();
                v["adapters"]["github"]["base_url"] = url.into()
            }), 0o600);
            assert!(matches!(r, Err(ConfigError::NonLoopbackGithub(_))), "{url}: {r:?}");
        }
        // an adapter that passes every check is accepted
        for a in ["github", "jira", "plane"] {
            let r = load_text(&with(|v| {
                worker_off(v);
                v["adapters"][a]["enabled"] = true.into();
            }), 0o600);
            assert!(r.is_ok(), "{a}: {r:?}");
        }
        // an enabled adapter's key file is checked
        let r = load_text(&with(|v| {
            worker_off(v);
            v["adapters"]["plane"]["enabled"] = true.into();
            v["adapters"]["plane"]["adapter_key_file"] = "keys/none.hex".into();
        }), 0o600);
        assert!(matches!(r, Err(ConfigError::KeyFileMissing(_))), "{r:?}");
        // the tracker's own config is checked at load, by its plug-in (a tracker's own document is
        // tested with its plug-in)
        let r = load_text(&with(|v| {
            worker_off(v);
            v["adapters"]["plane"]["enabled"] = true.into();
            v["adapters"]["plane"]["config"] = "x".into();
        }), 0o600);
        assert!(matches!(r, Err(ConfigError::TrackerConfig("plane", _))), "{r:?}");
        // an enabled tracker with no plug-in in this build
        let r = load_text_with(&with(|v| {
            worker_off(v);
            v["adapters"]["plane"]["enabled"] = true.into();
        }), 0o600, &Composition { trackers: Trackers::new(vec![std::sync::Arc::new(StubTracker("jira"))]), ..Composition::default() });
        assert_eq!(r, Err(ConfigError::TrackerNotInBuild("plane".into())));
        // a disabled adapter is not checked
        load_text(&with(|v| {
            worker_off(v);
            v["adapters"]["jira"]["enabled"] = false.into();
            v["adapters"]["jira"]["api"] = "http".into()
        }), 0o600)
        .unwrap();
    }

    /// The `ship` section: defaults, the target kinds, and its refusals.
    #[test]
    fn the_ship_section() {
        let base = |ship: Value| {
            with(|v| {
                no_adapters(v);
                v.as_object_mut().unwrap().remove("worker");
                v["ship"] = ship;
            })
        };
        let cfg = load_text(&base(serde_json::json!({"enabled": true, "target": {"kind": "local", "dir": "objects"}})), 0o600).unwrap();
        let s = cfg.ship.as_ref().unwrap();
        assert_eq!((s.interval_s, s.prefix(&cfg.tenant).as_str()), (10, "tenants/tenant-a/log"));
        assert!(s.target.dir.as_ref().unwrap().is_absolute(), "dir resolves against the config's directory");
        assert!(ServiceConfig::parse(&base(serde_json::json!({"target": {"kind": "local", "dir": "o"}}))).unwrap().ship.is_some_and(|s| !s.enabled), "off unless enabled");
        let refused = |ship: Value| load_text(&base(ship), 0o600).unwrap_err();
        assert!(matches!(refused(serde_json::json!({"target": {"kind": "local"}})), ConfigError::Ship(m) if m.contains("needs dir")));
        assert!(matches!(refused(serde_json::json!({"target": {"kind": "local", "dir": "o", "bucket": "b"}})), ConfigError::Ship(_)));
        assert!(matches!(refused(serde_json::json!({"interval_s": 0, "target": {"kind": "local", "dir": "o"}})), ConfigError::Ship(m) if m.contains("interval_s")));
        for bad in ["", "/abs", "a//b", "a/../b", "trailing/"] {
            assert!(matches!(refused(serde_json::json!({"prefix": bad, "target": {"kind": "local", "dir": "o"}})), ConfigError::Ship(m) if m.contains("prefix")), "{bad:?}");
        }
        assert!(matches!(refused(serde_json::json!({"target": {"kind": "gcs"}})), ConfigError::Ship(_)));
        assert!(matches!(refused(serde_json::json!({"target": {"kind": "local", "dir": "o"}, "extra": 1})), ConfigError::UnknownField(_)));
        let s3 = |endpoint: &str| serde_json::json!({"enabled": true, "target": {"kind": "s3", "endpoint": endpoint, "bucket": "logs", "access_key_id_env": "SHIP_KEY_ID", "secret_access_key_env": "SHIP_SECRET"}});
        assert!(matches!(refused(serde_json::json!({"last_ship_timeout_s": 0, "target": {"kind": "local", "dir": "o"}})), ConfigError::Ship(m) if m.contains("last_ship_timeout_s")));
        assert_eq!(cfg.ship.as_ref().unwrap().last_ship_timeout_s, 25, "within a 60 s termination grace period");
        if cfg!(feature = "s3") {
            load_text(&base(s3("http://127.0.0.1:9000")), 0o600).unwrap();
            for with_userinfo in ["http://key:hunter2@127.0.0.1:9000", "http://key@127.0.0.1:9000", "http://key:hunter2@objects.example.com", "key:hunter2@127.0.0.1:9000/x"] {
                let e = refused(s3(with_userinfo));
                assert_eq!(e, ConfigError::ShipEndpointUserinfo, "{with_userinfo}");
                assert!(!e.to_string().contains("hunter2") && !e.to_string().contains("key@"), "never echoed: {e}");
            }
            assert_eq!(refused(s3("https://objects.example.com")), ConfigError::NonLoopbackShip("https://objects.example.com".into()), "profile test: no live endpoint");
        } else {
            assert_eq!(refused(s3("http://127.0.0.1:9000")), ConfigError::ShipS3NotBuilt);
        }
    }

    /// The production base: no worker, every adapter off, `profile: production`, a policy file.
    fn prod(edit: impl FnOnce(&mut Value)) -> String {
        with(|v| {
            no_adapters(v);
            v.as_object_mut().unwrap().remove("worker");
            v["profile"] = "production".into();
            edit(v)
        })
    }

    /// `profile` defaults to `test`; `production` is a value, nothing else is.
    #[test]
    fn the_profile_defaults_to_test() {
        let cfg = ServiceConfig::parse(EXAMPLE).unwrap();
        assert_eq!((cfg.profile, cfg.on_policy_mismatch()), (Profile::Test, OnPolicyMismatch::Report));
        let cfg = ServiceConfig::parse(&prod(|_| {})).unwrap();
        assert_eq!((cfg.profile, cfg.on_policy_mismatch()), (Profile::Production, OnPolicyMismatch::Refuse));
        let cfg = ServiceConfig::parse(&prod(|v| v["store"]["on_policy_mismatch"] = "report".into())).unwrap();
        assert_eq!(cfg.on_policy_mismatch(), OnPolicyMismatch::Report, "the explicit override");
        let cfg = ServiceConfig::parse(&with(|v| v["store"]["on_policy_mismatch"] = "refuse".into())).unwrap();
        assert_eq!(cfg.on_policy_mismatch(), OnPolicyMismatch::Refuse, "a test config may opt in");
        assert!(matches!(ServiceConfig::parse(&with(|v| v["profile"] = "staging".into())), Err(ConfigError::Invalid(_))));
        assert!(matches!(ServiceConfig::parse(&with(|v| v["store"]["on_policy_mismatch"] = "warn".into())), Err(ConfigError::Invalid(_))));
        // production loads with a policy file and a non-loopback listen, given an auth section
        let cfg = load_text(&prod(|v| { v["listen"] = "0.0.0.0:7411".into(); v["auth"] = prod_auth(); }), 0o600).unwrap();
        assert!(cfg.production());
        // test still refuses it
        assert!(matches!(load_text(&with(|v| { no_adapters(v); v.as_object_mut().unwrap().remove("worker"); v["listen"] = "0.0.0.0:7411".into() }), 0o600), Err(ConfigError::NonLoopbackListen(_))));
    }

    /// `reads.lineage` is off by default, `true` turns it on, an unknown key in
    /// `reads` is refused.
    #[test]
    fn the_lineage_switch() {
        assert!(!ServiceConfig::parse(EXAMPLE).unwrap().reads.lineage, "off by default");
        assert!(ServiceConfig::parse(&with(|v| v["reads"] = json!({"lineage": true}))).unwrap().reads.lineage);
        assert!(matches!(ServiceConfig::parse(&with(|v| v["reads"] = json!({"provenance": true}))), Err(ConfigError::UnknownField(_))));
    }

    /// `feed.changes` is off by default, `true` turns it on, an unknown key in `feed` is refused,
    /// and a service credential may list `changes`.
    #[test]
    fn the_change_feed_switch() {
        assert!(!ServiceConfig::parse(EXAMPLE).unwrap().feed.changes, "off by default");
        assert!(ServiceConfig::parse(&with(|v| v["feed"] = json!({"changes": true}))).unwrap().feed.changes);
        assert!(matches!(ServiceConfig::parse(&with(|v| v["feed"] = json!({"follow": true}))), Err(ConfigError::UnknownField(_))));
        let mut auth = prod_auth();
        auth["services"]["chat-bridge"]["tools"] = json!(["changes", "subscribe"]);
        let cfg = load_text(&prod(|v| { v["listen"] = "0.0.0.0:7411".into(); v["auth"] = auth.clone(); }), 0o600).unwrap();
        assert!(cfg.auth.is_some());
    }

    /// A production `auth` section: the directory's tokens and one service credential.
    fn prod_auth() -> Value {
        json!({
            "issuer": "https://id.example.org",
            "audience": "https://tickets.example.org/mcp",
            "org": "org_example",
            "agents": {"usr_agent": ["11".repeat(32)]},
            "services": {"chat-bridge": {"digest": format!("sha256:{}", "ab".repeat(32)), "tools": ["subscribe", "stats"]}}
        })
    }

    /// The `auth` section and its refusals, one test each.
    #[test]
    fn auth_is_required_off_loopback_in_production() {
        let r = load_text(&prod(|v| v["listen"] = "0.0.0.0:7411".into()), 0o600);
        assert_eq!(r, Err(ConfigError::AuthRequired("0.0.0.0:7411".into())));
        // loopback (a sidecar, a port-forward): no auth needed, as before
        let cfg = load_text(&prod(|_| {}), 0o600).unwrap();
        assert!(cfg.auth.is_none());
        // with auth: loads; jwks_cache_s defaults to 300
        let cfg = load_text(&prod(|v| { v["listen"] = "0.0.0.0:7411".into(); v["auth"] = prod_auth(); }), 0o600).unwrap();
        let a = cfg.auth.unwrap();
        assert_eq!((a.jwks_cache_s, a.accepts_tokens()), (JWKS_CACHE_S, true));
        assert_eq!(a.services["chat-bridge"].digest_bytes(), Some([0xab; 32]));
    }

    #[test]
    fn auth_refuses_an_issuer_or_audience_that_is_not_https_in_production() {
        for (f, u) in [("issuer", "http://id.example.org"), ("issuer", "https://10.0.0.1"), ("issuer", "https://localhost"), ("audience", "http://tickets.example.org/mcp"), ("audience", "tickets.example.org")] {
            let r = load_text(&prod(|v| { v["auth"] = prod_auth(); v["auth"][f] = u.into(); }), 0o600);
            assert!(matches!(&r, Err(ConfigError::NotHttps(w, _)) if *w == if f == "issuer" { "auth.issuer" } else { "auth.audience" }), "{f} {u}: {r:?}");
        }
        // under test the issuer is a loopback URL
        let test_auth = |iss: &str| with(|v| { no_adapters(v); v.as_object_mut().unwrap().remove("worker"); v["auth"] = prod_auth(); v["auth"]["issuer"] = iss.into(); });
        assert!(load_text(&test_auth("http://127.0.0.1:9300"), 0o600).is_ok());
        assert_eq!(load_text(&test_auth("https://id.example.org"), 0o600), Err(ConfigError::NonLoopbackIssuer("https://id.example.org".into())));
    }

    #[test]
    fn auth_refuses_a_plaintext_service_credential() {
        for entry in [
            json!({"digest": "s3cr3t-value", "tools": ["stats"]}),
            json!({"digest": "ab".repeat(32), "tools": ["stats"]}),
            json!({"digest": format!("sha256:{}", "AB".repeat(32)), "tools": ["stats"]}),
            json!({"secret": "s3cr3t-value", "tools": ["stats"]}),
            json!({"digest": format!("sha256:{}", "ab".repeat(32)), "secret": "s3cr3t-value", "tools": ["stats"]}),
            json!({"tools": ["stats"]}),
        ] {
            let r = load_text(&prod(|v| { v["auth"] = prod_auth(); v["auth"]["services"]["worker"] = entry.clone(); }), 0o600);
            assert_eq!(r, Err(ConfigError::AuthPlaintextSecret("worker".into())), "{entry}");
            assert!(!r.unwrap_err().to_string().contains("s3cr3t"), "the value is never quoted");
        }
    }

    #[test]
    fn auth_refuses_bad_values() {
        let bad = |edit: &dyn Fn(&mut Value)| load_text(&prod(|v| { v["auth"] = prod_auth(); edit(&mut v["auth"]); }), 0o600);
        type Edit = Box<dyn Fn(&mut Value)>;
        let cases: Vec<(&str, Edit)> = vec![
            ("issuer without org", Box::new(|a: &mut Value| { a.as_object_mut().unwrap().remove("org"); })),
            ("empty org", Box::new(|a: &mut Value| a["org"] = "".into())),
            ("jwks_cache_s 0", Box::new(|a: &mut Value| a["jwks_cache_s"] = 0.into())),
            ("an agent key not hex", Box::new(|a: &mut Value| a["agents"]["usr_agent"] = json!(["npub1xyz"]))),
            ("a service key not hex", Box::new(|a: &mut Value| a["services"]["chat-bridge"]["keys"] = json!(["zz"]))),
            ("a tool outside the contract", Box::new(|a: &mut Value| a["services"]["chat-bridge"]["tools"] = json!(["emit"]))),
            ("no tools", Box::new(|a: &mut Value| a["services"]["chat-bridge"]["tools"] = json!([]))),
            ("two services, one digest", Box::new(|a: &mut Value| { let d = a["services"]["chat-bridge"].clone(); a["services"]["worker"] = d; })),
            ("nothing accepted", Box::new(|a: &mut Value| *a = json!({}))),
            ("agents without an issuer", Box::new(|a: &mut Value| { for f in ["issuer", "audience", "org"] { a.as_object_mut().unwrap().remove(f); } })),
            // the org claim's name
            ("an empty org_claim", Box::new(|a: &mut Value| a["org_claim"] = "".into())),
            ("org_claim names sub", Box::new(|a: &mut Value| a["org_claim"] = "sub".into())),
            ("org_claim names aud", Box::new(|a: &mut Value| a["org_claim"] = "aud".into())),
            ("org_claim with a space", Box::new(|a: &mut Value| a["org_claim"] = "org id".into())),
            ("org_claim without an issuer", Box::new(|a: &mut Value| { for f in ["issuer", "audience", "org", "agents"] { a.as_object_mut().unwrap().remove(f); } a["org_claim"] = "tenant".into(); })),
        ];
        for (why, edit) in cases {
            let r = bad(&*edit);
            assert!(matches!(r, Err(ConfigError::Auth(_))), "{why}: {r:?}");
        }
        // a claim name of the deployment's; the default is `org`
        let named = load_text(&prod(|v| { v["auth"] = prod_auth(); v["auth"]["org_claim"] = "https://id.example/org".into(); }), 0o600).unwrap();
        assert_eq!(named.auth.as_ref().unwrap().org_claim(), "https://id.example/org");
        let default = load_text(&prod(|v| v["auth"] = prod_auth()), 0o600).unwrap();
        assert_eq!(default.auth.as_ref().unwrap().org_claim(), DEFAULT_ORG_CLAIM);
        // services only (in-cluster callers): no issuer needed
        assert!(load_text(&prod(|v| { v["listen"] = "0.0.0.0:7411".into(); v["auth"] = json!({"services": prod_auth()["services"]}); }), 0o600).is_ok());
        // unknown fields are refused, as everywhere
        assert!(matches!(ServiceConfig::parse(&prod(|v| { v["auth"] = prod_auth(); v["auth"]["introspect"] = true.into(); })), Err(ConfigError::UnknownField(_))));
    }

    /// Production runs under the tenant's own policy.
    #[test]
    fn production_refuses_no_policy() {
        let r = load_text(&prod(|v| { v.as_object_mut().unwrap().remove("policy_file"); }), 0o600);
        assert_eq!(r, Err(ConfigError::NoPolicyInProduction));
        std::env::set_var("SCS_TEST_POLICY_DOC", "{}");
        let cfg = load_text(&prod(|v| { v.as_object_mut().unwrap().remove("policy_file"); v["policy_env"] = "SCS_TEST_POLICY_DOC".into(); }), 0o600).unwrap();
        assert!(matches!(cfg.policy_source().unwrap(), Some(Secret::Env("SCS_TEST_POLICY_DOC"))));
        let r = load_text(&prod(|v| { v.as_object_mut().unwrap().remove("policy_file"); v["policy_env"] = "SCS_TEST_POLICY_UNSET".into(); }), 0o600);
        assert_eq!(r, Err(ConfigError::SecretEnvMissing("SCS_TEST_POLICY_UNSET".into())));
    }

    /// Every `*_file` field has an `*_env` twin; exactly one of the two.
    #[test]
    fn each_secret_comes_from_a_file_or_a_variable() {
        let base = |edit: &dyn Fn(&mut Value)| with(|v| { no_adapters(v); v.as_object_mut().unwrap().remove("worker"); edit(v) });
        // the twin of each `*_file` field parses (so none is an unknown field)
        let all = with(|v| {
            v["system_key_env"] = "A".into();
            v["policy_env"] = "A".into();
            v["worker"]["key_env"] = "A".into();
            for f in ["token_env", "adapter_key_env"] { v["adapters"]["github"][f] = "A".into(); }
            for t in ["jira", "plane"] { v["adapters"][t]["adapter_key_env"] = "A".into(); }
            v["directory"] = json!({"base_url": "x", "org_id": "o", "credential_env": "A", "signer": {"kind": "steward_key_file", "key_env": "A"}});
        });
        ServiceConfig::parse(&all).unwrap();
        // both, neither, a bad name
        assert!(matches!(load_text(&base(&|v| v["system_key_env"] = "SCS_TEST_SYS".into()), 0o600), Err(ConfigError::SecretSource(m)) if m.contains("both")));
        assert!(matches!(load_text(&base(&|v| { v.as_object_mut().unwrap().remove("system_key_file"); }), 0o600), Err(ConfigError::SecretSource(m)) if m.contains("required")));
        assert!(matches!(load_text(&base(&|v| { v.as_object_mut().unwrap().remove("system_key_file"); v["system_key_env"] = "1BAD-NAME".into(); }), 0o600), Err(ConfigError::SecretSource(_))));
        // a variable that is unset or empty
        let env = |name: &str| base(&|v| { v.as_object_mut().unwrap().remove("system_key_file"); v["system_key_env"] = name.into(); });
        assert_eq!(load_text(&env("SCS_TEST_UNSET"), 0o600), Err(ConfigError::SecretEnvMissing("SCS_TEST_UNSET".into())));
        std::env::set_var("SCS_TEST_EMPTY", "");
        assert_eq!(load_text(&env("SCS_TEST_EMPTY"), 0o600), Err(ConfigError::SecretEnvMissing("SCS_TEST_EMPTY".into())));
        // a variable that is set: the key is read from it; a bad value is named, never quoted
        let key = crate::signed::Signer::from_hex(&"11".repeat(32)).unwrap();
        std::env::set_var("SCS_TEST_SYS", format!(" {}\n", "11".repeat(32)));
        let cfg = load_text(&env("SCS_TEST_SYS"), 0o600).unwrap();
        assert_eq!(read_secret_signer(cfg.system_key().unwrap()).unwrap().pubkey(), key.pubkey());
        std::env::set_var("SCS_TEST_SYS_BAD", "not-a-key-zz");
        let cfg = load_text(&env("SCS_TEST_SYS_BAD"), 0o600).unwrap();
        let e = read_secret_signer(cfg.system_key().unwrap()).map(|_| ()).unwrap_err();
        assert!(matches!(&e, ConfigError::SecretEnvInvalid(n, _) if n == "SCS_TEST_SYS_BAD"), "{e:?}");
        assert!(!e.to_string().contains("not-a-key-zz"), "{e}");
        // an adapter key and token from variables
        std::env::set_var("SCS_TEST_GH_TOKEN", "t");
        std::env::set_var("SCS_TEST_GH_KEY", "11".repeat(32));
        let cfg = load_text(&base(&|v| {
            v["adapters"]["github"]["enabled"] = true.into();
            let g = v["adapters"]["github"].as_object_mut().unwrap();
            g.remove("token_file");
            g.remove("adapter_key_file");
            g.insert("token_env".into(), "SCS_TEST_GH_TOKEN".into());
            g.insert("adapter_key_env".into(), "SCS_TEST_GH_KEY".into());
        }), 0o600).unwrap();
        let gh = &cfg.adapters.as_ref().unwrap().github[0];
        assert_eq!((gh.token().unwrap(), read_secret(gh.token().unwrap()).unwrap().as_str()), (Secret::Env("SCS_TEST_GH_TOKEN"), "t"));
        // the directory credential: both set is refused
        let r = load_text(&base(&|v| v["directory"] = json!({"enabled": true, "base_url": "http://127.0.0.1:1", "org_id": "o", "credential_file": "keys/directory.token", "credential_env": "SCS_TEST_GH_TOKEN"})), 0o600);
        assert!(matches!(r, Err(ConfigError::SecretSource(m)) if m.contains("directory.credential")));
    }

    /// `adapters.github[].app` instead of a static token: the app's numeric ids and its
    /// private key from a 0600 file or a variable; exactly one of the token or the app.
    #[test]
    fn a_github_entry_takes_a_static_token_or_an_app() {
        let base = |edit: &dyn Fn(&mut Value)| with(|v| { no_adapters(v); v.as_object_mut().unwrap().remove("worker"); v["adapters"]["github"]["enabled"] = true.into(); edit(v) });
        let app = |v: &mut Value| {
            v["adapters"]["github"].as_object_mut().unwrap().remove("token_file");
            v["adapters"]["github"]["app"] = json!({"app_id": "123456", "installation_id": "7890", "private_key_file": "keys/github-adapter.hex"});
        };
        let cfg = load_text(&base(&app), 0o600).unwrap();
        let gh = &cfg.adapters.as_ref().unwrap().github[0];
        let a = gh.app.as_ref().unwrap();
        assert_eq!((a.app_id.as_str(), a.installation_id.as_str()), ("123456", "7890"));
        assert!(matches!(a.private_key().unwrap(), Secret::File(p) if p.is_absolute()), "resolved against the config's folder");
        // written back, it parses to the same config
        assert_eq!(ServiceConfig::parse(&serde_json::to_value(&cfg).unwrap().to_string()).unwrap().adapters, cfg.adapters);
        // both the token and the app
        let r = load_text(&base(&|v| { app(v); v["adapters"]["github"]["token_file"] = "keys/github.token".into(); }), 0o600);
        assert!(matches!(&r, Err(ConfigError::Invalid(m)) if m.contains("not both")), "{r:?}");
        // a non-numeric id, a missing key, a readable key file, an unknown field
        let r = load_text(&base(&|v| { app(v); v["adapters"]["github"]["app"]["installation_id"] = "inst-1".into(); }), 0o600);
        assert!(matches!(&r, Err(ConfigError::Invalid(m)) if m.contains("installation_id")), "{r:?}");
        let r = load_text(&base(&|v| { app(v); v["adapters"]["github"]["app"].as_object_mut().unwrap().remove("private_key_file"); }), 0o600);
        assert!(matches!(&r, Err(ConfigError::SecretSource(m)) if m.contains("adapters.github.app.private_key")), "{r:?}");
        assert!(matches!(load_text(&base(&app), 0o644), Err(ConfigError::KeyFileReadable(..))));
        let bad = base(&|v| { app(v); v["adapters"]["github"]["app"]["pem"] = "x".into(); });
        assert!(matches!(ServiceConfig::parse(&bad), Err(ConfigError::Invalid(_)) | Err(ConfigError::UnknownField(_))));
        // the key from a variable
        std::env::set_var("SCS_TEST_APP_KEY", "k");
        let cfg = load_text(&base(&|v| { app(v); let a = v["adapters"]["github"]["app"].as_object_mut().unwrap(); a.remove("private_key_file"); a.insert("private_key_env".into(), "SCS_TEST_APP_KEY".into()); }), 0o600).unwrap();
        assert_eq!(cfg.adapters.unwrap().github[0].app.as_ref().unwrap().private_key().unwrap(), Secret::Env("SCS_TEST_APP_KEY"));
        // neither: today's rule, the token is required
        let r = load_text(&base(&|v| { v["adapters"]["github"].as_object_mut().unwrap().remove("token_file"); }), 0o600);
        assert!(matches!(&r, Err(ConfigError::SecretSource(m)) if m.contains("adapters.github.token")), "{r:?}");
    }

    /// `http.allowed_hosts` takes host names only.
    #[test]
    fn allowed_hosts_are_host_names() {
        for (h, want) in [("sharedcontext.tenant-a.svc", "sharedcontext.tenant-a.svc"), ("MCP.Example.COM", "mcp.example.com"), ("svc", "svc")] {
            assert_eq!(allowed_host(h).unwrap(), want);
        }
        for h in ["", "*", "*.example.com", "example.com:443", "https://example.com", "example.com/mcp", "10.0.0.5", "[::1]", "user@example.com", "a..b", ".example.com"] {
            assert_eq!(allowed_host(h), Err(ConfigError::AllowedHost(h.into())), "{h}");
        }
        let r = load_text(&prod(|v| v["http"] = json!({"allowed_hosts": ["mcp.example.com", "10.0.0.5"]})), 0o600);
        assert_eq!(r, Err(ConfigError::AllowedHost("10.0.0.5".into())));
        let cfg = load_text(&prod(|v| v["http"] = json!({"allowed_hosts": ["mcp.example.com"]})), 0o600).unwrap();
        assert_eq!(cfg.http.hosts().unwrap(), ["mcp.example.com"]);
        assert!(matches!(ServiceConfig::parse(&prod(|v| v["http"] = json!({"allowed_hosts": [], "cors": true}))), Err(ConfigError::UnknownField(_))));
    }

    /// An outside URL under production is `https://` with a host name.
    #[test]
    fn the_https_rule() {
        check_https("x", "https://api.example.com").unwrap();
        check_https("x", "https://api.example.com:8443/v3").unwrap();
        for u in ["http://api.example.com", "https://10.0.0.1", "https://[::1]:443", "https://localhost:9100", "https://user:pw@api.example.com", "ftp://api.example.com", "not a url", "https://127.0.0.1:9100"] {
            assert!(matches!(check_https("x", u), Err(ConfigError::NotHttps(w, _)) if w == "x"), "{u}");
        }
        // the error shows no user info
        let e = check_https("x", "http://user:secretpw@api.example.com/p?token=q").unwrap_err().to_string();
        assert!(!e.contains("secretpw") && !e.contains("token=q"), "{e}");
    }

    /// Each production refusal of an adapter, named.
    #[test]
    fn production_refuses_fakes_and_plain_http_adapters() {
        let gh = |url: &str| { let url = url.to_string(); prod(move |v| { v["adapters"]["github"]["enabled"] = true.into(); v["adapters"]["github"]["base_url"] = url.into(); }) };
        assert!(matches!(load_text(&gh("http://127.0.0.1:9100"), 0o600), Err(ConfigError::NotHttps(w, _)) if w == "adapters.github.base_url"), "loopback http is test-only");
        assert!(matches!(load_text(&gh("http://api.example.com"), 0o600), Err(ConfigError::NotHttps(..))));
        assert!(matches!(load_text(&gh("https://10.1.2.3"), 0o600), Err(ConfigError::NotHttps(..))));
        load_text(&gh("https://api.example.com"), 0o600).unwrap();
        for t in ["jira", "plane"] {
            let fake = prod(|v| v["adapters"][t]["enabled"] = true.into());
            assert!(matches!(load_text(&fake, 0o600), Err(ConfigError::FakeInProduction(w)) if w.contains(t)), "{t}");
        }
        let jira = |url: &str| { let url = url.to_string(); prod(move |v| { v["adapters"]["jira"]["enabled"] = true.into(); v["adapters"]["jira"]["api"] = "http".into(); v["adapters"]["jira"]["config"] = json!({"base_url": url}); }) };
        assert!(matches!(load_text(&jira("http://jira.example.com"), 0o600), Err(ConfigError::NotHttps(w, _)) if w == "adapters.jira.config.base_url"));
        assert_eq!(load_text(&jira("https://jira.example.com"), 0o600), Err(ConfigError::TrackerNotBuilt("jira".into(), "http".into())));
        let plane = |url: &str| { let url = url.to_string(); prod(move |v| { v["adapters"]["plane"]["enabled"] = true.into(); v["adapters"]["plane"]["api"] = "http".into(); v["adapters"]["plane"]["config"]["base_url"] = url.into(); }) };
        assert!(matches!(load_text(&plane("http://plane.example.com"), 0o600), Err(ConfigError::NotHttps(w, _)) if w == "adapters.plane.config.base_url"));
        assert_eq!(load_text(&plane("https://plane.example.com"), 0o600), Err(ConfigError::TrackerNotBuilt("plane".into(), "http".into())));
    }

    /// A tracker stub with a live client ([`crate::service::trackers::TrackerPlugin::live`]).
    struct LiveStub(&'static str);

    impl crate::service::trackers::TrackerPlugin for LiveStub {
        fn name(&self) -> &'static str {
            self.0
        }
        fn check_config(&self, t: &TrackerSection) -> Result<String, ConfigError> {
            StubTracker(self.0).check_config(t)
        }
        fn build(&self, ctx: crate::service::trackers::LaneContext, t: &TrackerSection, c: &mut Option<crate::service::trackers::TrackerClient>) -> Result<std::sync::Arc<dyn crate::service::trackers::TrackerLane>, String> {
            StubTracker(self.0).build(ctx, t, c)
        }
        fn live(&self) -> bool {
            true
        }
    }

    /// A tracker section is `adapters.<name>` for any plug-in the binary registers; the core names
    /// no tracker but GitHub.
    #[test]
    fn a_tracker_section_is_named_by_its_plug_in() {
        use std::sync::Arc;
        let no_worker = |v: &mut Value| {
            v.as_object_mut().unwrap().remove("worker");
        };
        let linear = |v: &mut Value| {
            no_worker(v);
            v["adapters"]["linear"] = json!({"enabled": true, "api": "fake", "config": {}, "adapter_key_file": "keys/jira-adapter.hex"});
        };
        // the stubs register `jira` and `plane` only
        assert_eq!(load_text(&with(linear), 0o600), Err(ConfigError::TrackerNotInBuild("linear".into())));
        let three = Composition::new().with_trackers(Trackers::new(vec![Arc::new(StubTracker("jira")), Arc::new(StubTracker("plane")), Arc::new(StubTracker("linear"))]));
        let cfg = load_text_with(&with(linear), 0o600, &three).unwrap();
        let names: Vec<&str> = cfg.adapters.as_ref().unwrap().trackers.keys().map(String::as_str).collect();
        assert_eq!(names, ["jira", "linear", "plane"], "lanes run in name order after GitHub's");
        // a disabled section with no plug-in is refused too (a mistyped name never loads silently)
        assert_eq!(load_text(&with(|v| { linear(v); v["adapters"]["linear"]["enabled"] = false.into(); }), 0o600), Err(ConfigError::TrackerNotInBuild("linear".into())));
        // names that cannot name a tracker, enabled or not, are refused at parse and never quoted
        let long = "x".repeat(33);
        let hex = "3141592653589793238462643383279502884197169399375105820974944592";
        for bad in ["github_two", "githubx", "Linear", "9x", "lin ear", "", long.as_str(), hex] {
            let r = load_text(&with(|v| { no_worker(v); v["adapters"][bad] = json!({"enabled": false, "api": "fake"}); }), 0o600);
            assert!(matches!(&r, Err(ConfigError::UnknownField(m)) if bad.is_empty() || !m.contains(bad)), "{bad:?}: {r:?}");
        }
        // a mistyped field is not a tracker section, so it is still refused
        for typo in [json!(5), json!({"max": 3})] {
            let r = load_text(&with(|v| { no_worker(v); v["adapters"]["poll_msx"] = typo; }), 0o600);
            assert!(matches!(&r, Err(ConfigError::Invalid(m)) if m.contains("adapters.poll_msx")), "{r:?}");
        }
        // under production, a plug-in with a live client is not refused
        let live = |v: &mut Value| {
            v["adapters"].as_object_mut().unwrap().remove("plane");
            v["adapters"]["jira"]["enabled"] = true.into();
            v["adapters"]["jira"]["api"] = "http".into();
            v["adapters"]["jira"]["config"] = json!({"base_url": "https://jira.example.com"});
        };
        assert_eq!(load_text(&prod(live), 0o600).err(), Some(ConfigError::TrackerNotBuilt("jira".into(), "http".into())));
        load_text_with(&prod(live), 0o600, &Composition::new().with_trackers(Trackers::new(vec![Arc::new(LiveStub("jira"))]))).unwrap();
    }

    /// The directory section under production, and the reserved role.
    #[test]
    fn production_keeps_the_directory_loop_off() {
        let d = |url: &str, signer: Value| { let url = url.to_string(); prod(move |v| v["directory"] = json!({"enabled": true, "base_url": url, "org_id": "org-a", "credential_file": "keys/directory.token", "signer": signer})) };
        let hold = json!({"kind": "hold"});
        assert!(matches!(load_text(&d("http://127.0.0.1:18080", hold.clone()), 0o600), Err(ConfigError::NotHttps(w, _)) if w == "directory.base_url"));
        assert!(matches!(load_text(&d("http://directory.example.com", hold.clone()), 0o600), Err(ConfigError::NotHttps(..))));
        assert_eq!(load_text(&d("https://directory.example.com", hold), 0o600), Err(ConfigError::DirectoryInProduction));
        assert_eq!(load_text(&d("https://directory.example.com", json!({"kind": "directory_role"})), 0o600), Err(ConfigError::DirectoryRoleNotBuilt));
        // a disabled section stays allowed
        load_text(&prod(|v| v["directory"] = json!({"enabled": false, "base_url": "http://x", "org_id": "o", "credential_file": "keys/directory.token"})), 0o600).unwrap();
    }

    /// `member_read` (the scoped credential) opens the loop under production, with `hold` only; off
    /// (the default) it stays shut as above.
    #[test]
    fn production_runs_the_directory_loop_only_with_the_member_read_credential() {
        let d = |member_read: Option<bool>, signer: Value| {
            prod(move |v| {
                v["directory"] = json!({"enabled": true, "base_url": "https://directory.example.com", "org_id": "org-a", "credential_file": "keys/directory.token", "signer": signer});
                if let Some(m) = member_read {
                    v["directory"]["member_read"] = m.into();
                }
            })
        };
        let hold = json!({"kind": "hold"});
        assert_eq!(load_text(&d(None, hold.clone()), 0o600), Err(ConfigError::DirectoryInProduction), "off by default");
        assert_eq!(load_text(&d(Some(false), hold.clone()), 0o600), Err(ConfigError::DirectoryInProduction));
        load_text(&d(Some(true), hold), 0o600).unwrap();
        let key = json!({"kind": "steward_key_file", "key_file": "keys/steward.key"});
        assert!(load_text(&d(Some(true), key), 0o600).is_err(), "production signs nothing");
    }

    /// `directory.door` and `directory.window_list` are off by default and need `member_read`; the
    /// door also needs an enabled loop and an `auth` section to run at.
    #[test]
    fn the_door_and_the_window_list_need_member_read() {
        let d = |door: Option<bool>, window: Option<bool>, member_read: bool, enabled: bool, auth: bool| {
            prod(move |v| {
                v["directory"] = json!({"enabled": enabled, "base_url": "https://directory.example.com", "org_id": "org-a", "credential_file": "keys/directory.token", "member_read": member_read});
                if let Some(x) = door {
                    v["directory"]["door"] = x.into();
                }
                if let Some(x) = window {
                    v["directory"]["window_list"] = x.into();
                }
                if auth {
                    v["auth"] = prod_auth();
                }
            })
        };
        let cfg = load_text(&d(None, None, true, true, true), 0o600).unwrap();
        let s = cfg.directory.unwrap();
        assert!(!s.door && !s.window_list, "off by default");
        load_text(&d(Some(true), Some(true), true, true, true), 0o600).unwrap();
        let invalid = |r: Result<ServiceConfig, ConfigError>, what: &str| match r {
            Err(ConfigError::Invalid(m)) => assert!(m.contains(what), "{m}"),
            other => panic!("{what}: {other:?}"),
        };
        invalid(load_text(&d(Some(true), None, true, true, false), 0o600), "auth section");
        invalid(load_text(&d(Some(true), None, true, false, true), 0o600), "directory.enabled");
        // under `test` too
        let t = |switch: &'static str| {
            with(move |v| {
                no_adapters(v);
                v.as_object_mut().unwrap().remove("worker");
                v["directory"] = json!({"enabled": true, "base_url": "http://127.0.0.1:9", "org_id": "org-a", "credential_file": "keys/directory.token"});
                v["directory"][switch] = true.into();
            })
        };
        invalid(load_text(&t("door"), 0o600), "member_read");
        invalid(load_text(&t("window_list"), 0o600), "member_read");
    }

    /// Production refuses `past_skew_s: null`; a number, or the key left out (the default 900),
    /// loads; `test` may still switch it off.
    #[test]
    fn production_keeps_the_past_bound_on() {
        let r = load_text(&prod(|v| v["store"] = json!({"past_skew_s": null})), 0o600);
        assert_eq!(r, Err(ConfigError::PastSkewOffInProduction));
        let m = r.unwrap_err().to_string();
        assert!(m.contains("store.past_skew_s") && m.contains("production") && m.contains("cannot be switched off"), "a clear error: {m}");
        // with the other store keys beside it, and with the roles widened: still refused
        let r = load_text(&prod(|v| v["store"] = json!({"idem_retention_days": 30, "past_skew_s": null, "past_skew_roles": ["agent", "person"]})), 0o600);
        assert_eq!(r, Err(ConfigError::PastSkewOffInProduction));
        // the default (the key left out) and an explicit number load
        let cfg = load_text(&prod(|_| {}), 0o600).unwrap();
        assert_eq!(cfg.store.past_skew(), Some(crate::signed::PastSkew::default()));
        let cfg = load_text(&prod(|v| v["store"]["past_skew_s"] = 120.into()), 0o600).unwrap();
        assert_eq!(cfg.store.past_skew(), Some(crate::signed::PastSkew::new(120, &["agent"])));
        // a bound the log cannot run is refused as under test
        assert!(matches!(load_text(&prod(|v| v["store"]["past_skew_s"] = 0.into()), 0o600), Err(ConfigError::PastSkew(_))));
        // test (and dev) may still set null
        let off = with(|v| {
            no_adapters(v);
            v.as_object_mut().unwrap().remove("worker");
            v["store"] = json!({"past_skew_s": null});
        });
        assert_eq!(load_text(&off, 0o600).unwrap().store.past_skew(), None);
    }

    /// Under production the `s3` ship endpoint follows the outside-URL rule (`https://` with a host
    /// name); `test` keeps loopback only.
    #[test]
    fn production_ships_over_https_with_a_host_name() {
        let ship = |endpoint: &str| json!({"enabled": true, "target": {"kind": "s3", "endpoint": endpoint, "bucket": "logs", "access_key_id_env": "SHIP_KEY_ID", "secret_access_key_env": "SHIP_SECRET"}});
        let p = |endpoint: &str| {
            let s = ship(endpoint);
            prod(move |v| v["ship"] = s)
        };
        let t = |endpoint: &str| {
            let s = ship(endpoint);
            with(move |v| {
                no_adapters(v);
                v.as_object_mut().unwrap().remove("worker");
                v["ship"] = s;
            })
        };
        if !cfg!(feature = "s3") {
            assert_eq!(load_text(&p("https://objects.example.com"), 0o600), Err(ConfigError::ShipS3NotBuilt));
            return;
        }
        for ok in ["https://objects.example.com", "https://objects.example.com:9000", "https://s3.us-east-1.example.com/"] {
            let cfg = load_text(&p(ok), 0o600).unwrap_or_else(|e| panic!("{ok}: {e}"));
            assert_eq!(cfg.ship.unwrap().target.endpoint.as_deref(), Some(ok));
        }
        for bad in ["http://objects.example.com", "http://127.0.0.1:9000", "https://127.0.0.1:9000", "https://10.0.0.1", "https://[::1]:9000", "https://localhost:9000", "ftp://objects.example.com", "not a url"] {
            let r = load_text(&p(bad), 0o600);
            assert!(matches!(&r, Err(ConfigError::NotHttps(w, _)) if w == "ship.target.endpoint"), "{bad}: {r:?}");
        }
        // userinfo keeps its own error, and is never echoed
        let e = load_text(&p("https://key:hunter2@objects.example.com"), 0o600).unwrap_err();
        assert_eq!(e, ConfigError::ShipEndpointUserinfo);
        assert!(!e.to_string().contains("hunter2"), "{e}");
        // the error names the endpoint without its query
        let e = load_text(&p("http://objects.example.com/?X-Amz-Signature=abc"), 0o600).unwrap_err().to_string();
        assert!(e.contains("ship.target.endpoint") && !e.contains("X-Amz-Signature"), "{e}");
        // non-production unchanged: loopback only (NonLoopbackShip)
        load_text(&t("http://127.0.0.1:9000"), 0o600).unwrap();
        assert_eq!(load_text(&t("https://objects.example.com"), 0o600), Err(ConfigError::NonLoopbackShip("https://objects.example.com".into())));
    }

    /// A part section under production, with no in-process part (the part's own production
    /// refusals are tested with it).
    #[test]
    fn production_refuses_a_part_section_without_the_part() {
        let g = with(|v| { no_adapters(v); v["profile"] = "production".into() });
        assert_eq!(load_text(&g, 0o600), Err(ConfigError::PartNotInBuild("worker".into())));
    }

    /// A part reads the section it names, and a top-level key no part of the build reads (a
    /// mistyped field) is refused, naming it.
    #[test]
    fn a_part_reads_the_section_it_names() {
        use crate::service::part::{HeldKey, Part, PartContext, Started};
        struct Stub;
        impl Part for Stub {
            fn section(&self) -> &'static str {
                "worker"
            }
            fn check(&self, _: &ServiceConfig, section: &Value) -> Result<(), ConfigError> {
                match section.get("enabled") {
                    Some(Value::Bool(_)) => Ok(()),
                    _ => Err(ConfigError::Part { section: "worker", message: "needs enabled".into() }),
                }
            }
            fn open(&self, _: &ServiceConfig, _: &Value) -> Result<Vec<HeldKey>, crate::service::StartError> {
                Ok(vec![])
            }
            fn start(&self, _: PartContext<'_>) -> Result<Option<Started>, crate::service::StartError> {
                Ok(None)
            }
        }
        let part = Composition::new().with_part(std::sync::Arc::new(Stub));
        let base = |edit: &dyn Fn(&mut Value)| {
            with(|v| {
                no_adapters(v);
                no_trackers(v);
                v.as_object_mut().unwrap().remove("worker");
                edit(v)
            })
        };
        let worker = base(&|v| v["worker"] = json!({"enabled": true, "file_file": "x"}));
        let cfg = load_text_with(&worker, 0o600, &part).unwrap();
        assert!(cfg.section_enabled("worker"));
        assert!(cfg.section("worker").unwrap()["file_file"].as_str().unwrap().ends_with("/x"), "a part's *_file path resolves against the config's directory");
        assert_eq!(load_text_with(&base(&|v| v["worker"] = json!({})), 0o600, &part), Err(ConfigError::Part { section: "worker", message: "needs enabled".into() }));
        assert_eq!(load_text(&worker, 0o600), Err(ConfigError::PartNotInBuild("worker".into())), "no part in the build");
        assert_eq!(load_text_with(&base(&|v| v["lisen"] = "127.0.0.1:1".into()), 0o600, &part), Err(ConfigError::PartNotInBuild("lisen".into())), "a mistyped field");
    }

    /// A plug-in whose name a core field would take is refused before the config, as is a tracker
    /// registered twice: such a plug-in would never see its section.
    #[test]
    fn plug_in_names_are_checked() {
        use crate::service::part::{HeldKey, Part, PartContext, Started};
        use std::sync::Arc;
        struct Named(&'static str);
        impl Part for Named {
            fn section(&self) -> &'static str {
                self.0
            }
            fn check(&self, _: &ServiceConfig, _: &Value) -> Result<(), ConfigError> {
                Ok(())
            }
            fn open(&self, _: &ServiceConfig, _: &Value) -> Result<Vec<HeldKey>, crate::service::StartError> {
                Ok(vec![])
            }
            fn start(&self, _: PartContext<'_>) -> Result<Option<Started>, crate::service::StartError> {
                Ok(None)
            }
        }
        let text = with(|v| {
            no_adapters(v);
            no_trackers(v);
            v.as_object_mut().unwrap().remove("worker");
        });
        for bad in ["store", "auth", "adapters", "Worker", "9x"] {
            let c = Composition::new().with_part(Arc::new(Named(bad)));
            assert!(matches!(load_text_with(&text, 0o600, &c), Err(ConfigError::Invalid(m)) if m.contains("the part's section")), "{bad}");
        }
        for bad in ["retry", "poll_ms", "reconcile_s", "github_two", "Linear"] {
            let c = Composition::new().with_trackers(Trackers::new(vec![Arc::new(StubTracker(bad))]));
            assert!(matches!(load_text_with(&text, 0o600, &c), Err(ConfigError::Invalid(m)) if m.contains("tracker plug-in")), "{bad}");
        }
        let twice = Composition::new().with_trackers(Trackers::new(vec![Arc::new(StubTracker("linear")), Arc::new(StubTracker("linear"))]));
        assert!(matches!(load_text_with(&text, 0o600, &twice), Err(ConfigError::Invalid(m)) if m.contains("registered twice")));
        // names a digit-and-letter run would withhold in a message are still found
        let c = Composition::new().with_trackers(Trackers::new(vec![Arc::new(StubTracker("gitlab16"))]));
        let t = with(|v| {
            no_adapters(v);
            no_trackers(v);
            v.as_object_mut().unwrap().remove("worker");
            v["adapters"]["gitlab16"] = json!({"enabled": true, "api": "fake", "config": {}, "adapter_key_file": "keys/jira-adapter.hex"});
        });
        load_text_with(&t, 0o600, &c).unwrap();
    }

    /// `SERVICE_FIELDS` and `ADAPTERS_FIELDS` are the structs' fields.
    #[test]
    fn the_field_lists_are_the_structs_fields() {
        let src = include_str!("config.rs");
        let fields = |name: &str| -> Vec<String> {
            let i = src.find(&format!("pub struct {name} {{")).unwrap();
            let body = &src[i..i + src[i..].find("\n}\n").unwrap()];
            body.lines()
                .filter_map(|l| l.trim().strip_prefix("pub ").and_then(|r| r.split_once(':')).map(|(f, _)| f.to_string()))
                .filter(|f| f != "sections" && f != "trackers")
                .collect()
        };
        assert_eq!(fields("ServiceConfig"), SERVICE_FIELDS);
        assert_eq!(fields("AdaptersSection"), ADAPTERS_FIELDS);
    }
}

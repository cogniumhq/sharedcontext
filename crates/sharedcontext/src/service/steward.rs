//! The steward's tool: the client side of the steward's signatures, run on the steward's own
//! workstation with the steward's own key. The service never holds that key and never signs these
//! events.
//!
//! - [`project_created`]: build and sign a tenant's first event,
//!   `project.created{name, repo?, default_branch?, repos?, policy_ref}` (`repos` is
//!   sharedcontext/1.1). MCP `draft` cannot build it (it needs a project), so the tool builds it
//!   from the tenant's policy document. Refused unless the document's digest is the one the steward
//!   names ([`check_policy_digest`], the digest `--init-policy` printed and `store_open` logs) and
//!   the key is registered `steward` in it.
//! - [`policy_set`]: build and sign `project.policy_set{policy_ref, actors, params?}`, a new
//!   registry version, from a policy document whose `actors` is the new registry (a planner agent
//!   registered after the first start, a key rotated), with the fold params and policy sections a
//!   running tenant changes this way when `--params` names them ([`load_params`]:
//!   `default_lease_s`, `node_attributes`, `directory_roles`, ...). Refused unless the digest of
//!   `{actors, params}`, the event's `policy_ref`, is the one the steward names
//!   ([`check_policy_ref`]) and the key stays `steward` in it.
//! - [`sign_draft`]: sign the unsigned body an MCP `draft` returned (any write tool but the two
//!   project events with their own gated command, [`SIGN_REFUSED`]), as `Signer::sign_value`
//!   does for the tests' clients.
//! - [`submit`]: send a signed event to `/mcp` `submit` over a **loopback** `http://` URL only
//!   (the runbook's port-forward), with the service credential as a bearer under profile
//!   `production` ([`submit_with`]); the tool never sends anywhere else.
//!
//! The key is read with the service's own secret rules (`config::read_secret_signer`: a 0600
//! file or a variable); it is never printed, logged or put in an error. The parsed key erases
//! itself on drop; the hex text it was read from and the process's copy of the environment are
//! not wiped, and stay in memory until the (short-lived) process exits.
//!
//! No error quotes a file the tool reads ([`load_policy`], [`parse_draft`], [`sign_draft`]):
//! any of them could be the key file passed by mistake, and a parser's message quotes what it
//! found (serde reads a key that starts with decimal digits as a number and prints it back). A
//! parse error names the file and the line and column only. Nor does an error quote a value from
//! the command line where a secret could stand in by a slip (`--bearer-env "$TOKEN"`, `--key-env
//! "$KEY"`, `--key-file "$KEY"`, a stray argument, a URL's password): such values go through
//! [`crate::service::config::shown`], which withholds anything shaped like a key or token.

use crate::service::config::{is_loopback_url, read_secret_signer, shown, shown_path, ConfigError, Secret};
use serde::Deserialize;
use serde_json::{json, Value};
use crate::signed::{Event, Signer, UnsignedEvent};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;
use crate::work::types::{PolicyDoc, Repo, RepoEntry};
use crate::work::Policy;

/// Why the tool did not sign or send.
#[derive(Debug, thiserror::Error)]
pub enum StewardError {
    #[error(transparent)]
    Key(#[from] ConfigError),
    #[error("the key {0}… is not registered as `steward` in the policy (role {1}): sign with the steward's own key, the one --init-policy was given")]
    NotSteward(String, String),
    #[error("--repo {0} is not <host>/<owner>/<name>")]
    Repo(String),
    #[error("--repos {0}")]
    Repos(String),
    #[error("--repos lists {0} repositories while {1} adapter key(s) of the policy have no `repo`: with two or more active repositories every adapter key needs one (its repo key, or \"*\" for an issue tracker); scope them in the policy before the first start")]
    UnscopedAdapters(usize, usize),
    #[error("--project {0} is not pj_ followed by a 26-character ULID (Crockford base32, first character 0-7)")]
    ProjectId(String),
    #[error("--policy-digest {given} is not the policy file's digest {file}: the file is not the deployed policy (take the digest from --init-policy's output or the service's store_open line)")]
    PolicyDigest { given: String, file: String },
    #[error("--policy-ref {given} is not the digest {file} of the file's registry (`actors`, with --params when given): the files are not the ones you reviewed")]
    PolicyRef { given: String, file: String },
    #[error("--params {0}: {1}")]
    ParamsRead(String, String),
    #[error("--params {0}: not JSON (line {1}, column {2}; the parser's detail is withheld, it could quote the file)")]
    ParamsJson(String, usize, usize),
    #[error("--params {0} repeats a key in one object (line {1}, column {2}): refused, a parser would keep only one of them (the key is not quoted, it could be the file)")]
    ParamsDuplicateKey(String, usize, usize),
    #[error("--params {0}: {1}")]
    Params(String, &'static str),
    #[error("the new registry does not keep the key {0}… as `steward` (role {1}): no later policy-set could be signed with it; register the new steward first, then retire this key in a second policy-set")]
    StewardDropped(String, String),
    #[error("--policy: an actor's role is not one of {0} (the role and the key are not quoted, they come from the file)")]
    Role(String),
    #[error("{0}")]
    Args(String),
    #[error("--name is empty")]
    Name,
    #[error("not a draft's unsigned body: {0}")]
    Draft(String),
    #[error("--policy {0}: {1}")]
    PolicyRead(String, String),
    #[error("--policy {0}: not a policy document (line {1}, column {2}; the parser's detail is withheld, it could quote the file)")]
    NotPolicy(String, usize, usize),
    #[error("--draft is not JSON (line {0}, column {1}; the parser's detail is withheld, it could quote the file)")]
    DraftJson(usize, usize),
    #[error("--draft repeats a key in one object (line {0}, column {1}): refused, a parser would keep only one of them (the key is not quoted, it could be the file)")]
    DraftDuplicateKey(usize, usize),
    #[error("--submit {0} is not an http:// URL on a loopback IP (use the port-forward: http://127.0.0.1:<port>/mcp)")]
    NotLoopback(String),
    #[error("{0}")]
    Io(String),
    #[error("/mcp answered HTTP {0}: {1}")]
    Http(u16, String),
    #[error("--bearer-env {0}: {1} (the variable's value is never printed, nor a name that could be a secret)")]
    Bearer(String, &'static str),
    #[error("/mcp answered 401: no bearer was sent; under profile production every /mcp request needs one, loopback included: give the steward tool's service credential with --bearer-env <VAR>")]
    NoBearer,
    #[error("/mcp answered 401: the bearer was refused ({0}); check that the variable holds the steward tool's service credential, the one whose digest is in auth.services")]
    BearerRefused(String),
    #[error("submit refused: {0}")]
    Refused(Value),
}

/// A service credential for `/mcp` (`Authorization: Bearer`), read from an environment variable
/// only (never argv, where `ps` and shell history see it). Never printed: `Debug` withholds it and
/// no error quotes it.
pub struct Bearer(String);

impl std::fmt::Debug for Bearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Bearer(<withheld>)")
    }
}

/// Read the bearer from the environment variable `var` (trimmed). Refused when unset or empty,
/// or when it holds anything but visible ASCII (a space, CR or LF would break the header).
pub fn read_bearer(var: &str) -> Result<Bearer, StewardError> {
    let bad = |why| StewardError::Bearer(shown(var), why);
    let v = std::env::var(var).map_err(|e| bad(match e {
        std::env::VarError::NotPresent => "not set",
        std::env::VarError::NotUnicode(_) => "not valid UTF-8",
    }))?;
    let v = v.trim();
    if v.is_empty() {
        return Err(bad("empty"));
    }
    if !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(bad("holds a character that is not visible ASCII"));
    }
    Ok(Bearer(v.to_string()))
}

/// Read the steward's key from a 0600 file or an environment variable.
pub fn read_key(s: Secret<'_>) -> Result<Signer, StewardError> {
    Ok(read_secret_signer(s)?)
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// `pj_` + the ULID of `ms` (48-bit Unix milliseconds) and 80 random bits.
pub fn project_id_from(ms: u64, random: [u8; 10]) -> String {
    let mut v: u128 = (ms as u128 & 0xFFFF_FFFF_FFFF) << 80;
    for (i, b) in random.iter().enumerate() {
        v |= (*b as u128) << (8 * (9 - i));
    }
    let mut s = [0u8; 26];
    for (i, c) in s.iter_mut().enumerate() {
        let shift = 5 * (25 - i);
        *c = CROCKFORD[((v >> shift) & 0x1F) as usize];
    }
    format!("pj_{}", std::str::from_utf8(&s).expect("ascii"))
}

/// A fresh project id: the wall clock and 80 bits from the OS (`/dev/urandom`).
pub fn new_project_id() -> Result<String, StewardError> {
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let mut r = [0u8; 10];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut r)).map_err(|e| StewardError::Io(format!("/dev/urandom: {e}")))?;
    Ok(project_id_from(ms, r))
}

/// A project id the steward gave (`pj_` + 26 Crockford base32 characters), normalised to upper
/// case. The first character is at most `7`: 26 characters hold 130 bits, a ULID 128.
pub fn check_project_id(id: &str) -> Result<String, StewardError> {
    let u = id.strip_prefix("pj_").map(str::to_ascii_uppercase).unwrap_or_default();
    let ok = u.len() == 26 && u.bytes().all(|b| CROCKFORD.contains(&b)) && u.as_bytes()[0] <= b'7';
    if ok { Ok(format!("pj_{u}")) } else { Err(StewardError::ProjectId(shown(id))) }
}

/// The policy file must be the deployed policy: `given` (from `--policy-digest`) must equal
/// `Policy::digest()` of the file, the digest `--init-policy` prints and `store_open` logs.
/// `project.created` is the one event that cannot be redone, so a stale or edited file is refused
/// before anything is signed.
pub fn check_policy_digest(policy: &Policy, given: &str) -> Result<(), StewardError> {
    let file = policy.digest();
    if given == file { Ok(()) } else { Err(StewardError::PolicyDigest { given: shown(given), file }) }
}

/// Read the tenant's policy document. Neither error quotes the file: a read error gives the
/// OS's reason, a parse error only the line and column (the file could be the key).
pub fn load_policy(path: &Path) -> Result<Policy, StewardError> {
    let name = shown_path(path);
    let text = std::fs::read_to_string(path).map_err(|e| StewardError::PolicyRead(name.clone(), e.to_string()))?;
    Policy::from_json(&text).map_err(|e| StewardError::NotPolicy(name, e.line(), e.column()))
}

/// The keys a `--params` file may not hold: they are the event's own fields, not params.
const NOT_PARAMS: [&str; 3] = ["actors", "policy_ref", "effective_from_seq"];

/// Read `--params`: the `params` of a `project.policy_set`, a JSON object of fold param overrides
/// (`default_lease_s`, `claimable_states`, ...) and policy sections a running tenant changes by
/// steward event (`node_attributes`, sharedcontext/1.4; `directory_roles`). The log checks the
/// sections it knows at `submit` (`invalid_value`) and ignores params it does not read. Refused
/// here: not an object, an empty object, a key repeated in one object, and the event's own fields
/// (`actors`, `policy_ref`, `effective_from_seq`). No error quotes the file (it could be the key
/// given in the wrong place).
pub fn load_params(path: &Path) -> Result<Value, StewardError> {
    let name = shown_path(path);
    let text = std::fs::read_to_string(path).map_err(|e| StewardError::ParamsRead(name.clone(), e.to_string()))?;
    let mut de = serde_json::Deserializer::from_str(&text);
    let v = NoDupValue::deserialize(&mut de).and_then(|v| de.end().map(|()| v.0)).map_err(|e| {
        if e.is_data() && e.to_string().starts_with(DUPLICATE_KEY) {
            StewardError::ParamsDuplicateKey(name.clone(), e.line(), e.column())
        } else {
            StewardError::ParamsJson(name.clone(), e.line(), e.column())
        }
    })?;
    match v.as_object() {
        None => Err(StewardError::Params(name, "not a JSON object of params")),
        Some(o) if o.is_empty() => Err(StewardError::Params(name, "an empty object: leave --params out to set the registry only")),
        Some(o) if NOT_PARAMS.iter().any(|k| o.contains_key(*k)) => Err(StewardError::Params(name, "holds actors, policy_ref or effective_from_seq: the registry comes from --policy, the digest from --policy-ref")),
        Some(_) => Ok(v),
    }
}

/// Parse a draft's text as JSON. The error gives only the line and column (the text could be
/// the key).
/// A key repeated in one object is refused (`serde_json::Value` would keep the last one, so
/// `{"tags": [policy_set…], …, "tags": [note.added…]}` would sign the second).
pub fn parse_draft(text: &str) -> Result<Value, StewardError> {
    let mut de = serde_json::Deserializer::from_str(text);
    let v = NoDupValue::deserialize(&mut de).and_then(|v| de.end().map(|()| v.0));
    v.map_err(|e| {
        if e.is_data() && e.to_string().starts_with(DUPLICATE_KEY) {
            StewardError::DraftDuplicateKey(e.line(), e.column())
        } else {
            StewardError::DraftJson(e.line(), e.column())
        }
    })
}

const DUPLICATE_KEY: &str = "duplicate key";

/// A JSON value whose objects have no repeated key.
struct NoDupValue(Value);

impl<'de> Deserialize<'de> for NoDupValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NoDupVisitor).map(NoDupValue)
    }
}

struct NoDupVisitor;

impl<'de> serde::de::Visitor<'de> for NoDupVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }
    fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
        Ok(Value::from(n))
    }
    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(Value::from(n))
    }
    fn visit_f64<E>(self, n: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(n).map(Value::Number).unwrap_or(Value::Null))
    }
    fn visit_str<E>(self, s: &str) -> Result<Value, E> {
        Ok(Value::String(s.to_string()))
    }
    fn visit_string<E>(self, s: String) -> Result<Value, E> {
        Ok(Value::String(s))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(NoDupValue(v)) = a.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(k) = a.next_key::<String>()? {
            let NoDupValue(v) = a.next_value()?;
            if out.insert(k, v).is_some() {
                return Err(serde::de::Error::custom(DUPLICATE_KEY));
            }
        }
        Ok(Value::Object(out))
    }
}

/// Event types `sign` refuses, each with the command that signs it behind its digest gate:
/// `project.created` goes through [`project_created`] (`--policy-digest`), `project.policy_set`
/// through [`policy_set`] (`--policy-ref`). A body for either is never signed as given.
pub const SIGN_REFUSED: &[(&str, &str)] = &[("project.created", "project-created, with its --policy-digest gate"), ("project.policy_set", "policy-set, with its --policy-ref gate")];

/// The fields of a draft's unsigned body, the shape MCP `draft` returns (`UnsignedEvent`).
const DRAFT_FIELDS: [&str; 5] = ["pubkey", "created_at", "kind", "tags", "content"];

/// Index tags a body may carry at most once: the type, the project and the client id. With two,
/// readers that take the first and readers that take another would see different events.
const SINGLE_TAGS: [(&str, &str); 3] = [("w", "type"), ("j", "project"), ("c", "client id")];

/// `UnsignedEvent` with unknown fields refused rather than dropped.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftBody {
    pubkey: String,
    created_at: u64,
    kind: u32,
    tags: Vec<Vec<String>>,
    content: String,
}

/// One line for stderr before anything is printed or sent: what the key is about to put in the
/// log (type, project, node, client id, content). Never the key.
pub fn summary(ev: &Event) -> String {
    format!(
        "signed {} project {} node {} client id {} content {}",
        ev.event_type().unwrap_or("?"),
        ev.project_id().unwrap_or("-"),
        ev.node_id().unwrap_or("-"),
        ev.client_id().unwrap_or("-"),
        ev.content
    )
}

/// The command line after the subcommand: `--flag value` pairs only, each flag from `allowed`,
/// each at most once, each with a value that does not start with `--`. Anything else is refused,
/// so a missing value never swallows the next flag and a misspelt flag is never ignored.
pub fn parse_flags(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, StewardError> {
    let mut out = BTreeMap::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if !a.starts_with("--") {
            return Err(StewardError::Args(format!("unexpected argument {}", shown(a))));
        }
        if !allowed.contains(&a.as_str()) {
            return Err(StewardError::Args(format!("unknown flag {} (this command takes {})", shown(a), allowed.join(", "))));
        }
        let v = match it.next() {
            Some(v) if !v.starts_with("--") => v,
            _ => return Err(StewardError::Args(format!("{a} needs a value"))),
        };
        if out.insert(a.clone(), v.clone()).is_some() {
            return Err(StewardError::Args(format!("{a} given twice")));
        }
    }
    Ok(out)
}

/// `<host>/<owner>/<name>` → `Repo`.
pub fn parse_repo(s: &str) -> Result<Repo, StewardError> {
    let parts: Vec<&str> = s.split('/').collect();
    match parts.as_slice() {
        [h, o, n] if !h.is_empty() && !o.is_empty() && !n.is_empty() => Ok(Repo { host: h.to_string(), owner: o.to_string(), name: n.to_string() }),
        _ => Err(StewardError::Repo(shown(s))),
    }
}

/// `--repos`: a comma-separated list of `<host>/<owner>/<name>[:<branch>]`, the first the primary
/// (sharedcontext/1.1 `project.created.repos`). The branch is everything after the name's first `:`
/// and may hold `/` (`release/2.x`); git refuses `:` in a ref name, and a host may carry a port. At
/// least one entry, none empty, no repo key twice (keys compare lower-case, `Repo::key`).
pub fn parse_repos(s: &str) -> Result<Vec<RepoEntry>, StewardError> {
    let mut out: Vec<RepoEntry> = Vec::new();
    for e in s.split(',') {
        let (path, branch) = match e.splitn(3, '/').collect::<Vec<_>>().as_slice() {
            [h, o, rest] => match rest.split_once(':') {
                Some((name, b)) => (format!("{h}/{o}/{name}"), Some(b)),
                None => (e.to_string(), None),
            },
            _ => (e.to_string(), None),
        };
        let r = parse_repo(&path).map_err(|_| StewardError::Repos(format!("entry {} is not <host>/<owner>/<name>[:<branch>]", shown(e))))?;
        if branch == Some("") {
            return Err(StewardError::Repos(format!("entry {} has an empty branch after `:`", shown(e))));
        }
        if out.iter().any(|x| x.repo().key() == r.key()) {
            return Err(StewardError::Repos(format!("lists {} twice (repo keys compare lower-case)", shown(&r.key()))));
        }
        out.push(RepoEntry { host: r.host, owner: r.owner, name: r.name, default_branch: branch.map(String::from) });
    }
    Ok(out)
}

/// The `policy_ref` the tool writes into `project.created`: the digest of the policy document's
/// registry, `PolicyDoc{actors}` (= `Registry::policy_ref()`), the form `project.policy_set` and
/// the conformance fixture use. The event's definition points `policy_ref` at the policy document
/// without saying which digest; the whole document's digest, `Policy::digest()`, is the
/// `--policy-digest` gate ([`check_policy_digest`]), not the event.
pub fn policy_ref(policy: &Policy) -> String {
    policy_ref_with(policy, None)
}

/// The digest a `project.policy_set` carrying `params` names: of `{actors, params}` (`PolicyDoc`,
/// as the log recomputes it).
pub fn policy_ref_with(policy: &Policy, params: Option<&Value>) -> String {
    PolicyDoc { actors: policy.actors.clone(), params: params.cloned() }.policy_ref()
}

/// What goes into `project.created` besides `policy_ref`.
#[derive(Clone, Debug, Default)]
pub struct ProjectArgs {
    pub name: String,
    pub repo: Option<Repo>,
    pub default_branch: Option<String>,
    /// sharedcontext/1.1: the project's repositories, the first primary; instead of `repo`
    /// and `default_branch`, never with them ([`parse_repos`])
    pub repos: Option<Vec<RepoEntry>>,
    /// `pj_<ULID>`; the `j` tag every later event of the tenant carries
    pub project_id: String,
}

impl ProjectArgs {
    /// The `c` tag: derived from the (upper-cased) project id, so a re-run for the same project is
    /// the same idempotency id.
    pub fn client_id(&self) -> String {
        format!("project-{}", self.project_id.to_ascii_uppercase().replacen("PJ_", "pj_", 1))
    }
}

/// Build and sign `project.created` with the steward's key. `policy_digest` must be the deployed
/// policy's digest ([`check_policy_digest`]); the key must be `steward` in `policy`'s registry.
pub fn project_created(signer: &Signer, policy: &Policy, policy_digest: &str, p: &ProjectArgs, created_at: u64) -> Result<Event, StewardError> {
    check_policy_digest(policy, policy_digest)?;
    match policy.actors.get(signer.pubkey()) {
        Some(a) if a.role == "steward" => {}
        other => return Err(StewardError::NotSteward(signer.pubkey()[..12].to_string(), other.map(|a| a.role.clone()).unwrap_or_else(|| "none".into()))),
    }
    if p.name.trim().is_empty() {
        return Err(StewardError::Name);
    }
    let project_id = check_project_id(&p.project_id)?;
    let mut c = json!({"name": p.name, "policy_ref": policy_ref(policy)});
    if let Some(r) = &p.repo {
        c["repo"] = json!({"host": r.host, "owner": r.owner, "name": r.name});
    }
    if let Some(b) = &p.default_branch {
        c["default_branch"] = json!(b);
    }
    if let Some(list) = &p.repos {
        // the log's rules (`multirepo::check_shape`, `guard_second_repo`), before anything is signed
        if p.repo.is_some() || p.default_branch.is_some() {
            return Err(StewardError::Args("--repos goes without --repo and --default-branch (give a repository's branch as <host>/<owner>/<name>:<branch>)".into()));
        }
        if list.is_empty() {
            return Err(StewardError::Repos("lists no repository".into()));
        }
        let unscoped = crate::work::multirepo::unscoped_adapter_keys(&policy.registry()).len();
        if list.len() >= 2 && unscoped > 0 {
            return Err(StewardError::UnscopedAdapters(list.len(), unscoped));
        }
        c["repos"] = serde_json::to_value(list).expect("serializable");
    }
    let client_id = format!("project-{project_id}");
    debug_assert_eq!(client_id, p.client_id());
    Ok(signer.builder(created_at, "project.created", &project_id, &client_id).content(c).sign(&signer.secret()))
}

/// The registry file must be the one the steward reviewed: `given` (from `--policy-ref`) must
/// equal [`policy_ref`] of the file, the digest of its `actors` that `project.policy_set` carries
/// and the log checks it against.
pub fn check_policy_ref(policy: &Policy, given: &str) -> Result<(), StewardError> {
    check_policy_ref_with(policy, None, given)
}

/// [`check_policy_ref`] for a registry with `params`: `given` must be the digest of both.
pub fn check_policy_ref_with(policy: &Policy, params: Option<&Value>, given: &str) -> Result<(), StewardError> {
    let file = policy_ref_with(policy, params);
    if given == file { Ok(()) } else { Err(StewardError::PolicyRef { given: shown(given), file }) }
}

/// The `c` tag of a `project.policy_set`: the signing time and the registry's digest. A re-run
/// is a new registry version (the same registry again, which the log accepts as a no-op), so a
/// registry set back to an earlier one within the idempotency window is not refused as a
/// duplicate of the first; a resend of the same signed event keeps its seq.
pub fn policy_set_client_id(policy_ref: &str, created_at: u64) -> String {
    let hex = policy_ref.strip_prefix("sha256:").unwrap_or(policy_ref);
    format!("policy-set-{created_at}-{}", &hex[..hex.len().min(16)])
}

/// Build and sign `project.policy_set{policy_ref, actors}` with the steward's key: a new registry
/// version, effective from the event's own seq + 1, for the tenant `project_id`. The registry is
/// `policy`'s `actors`, carried inline so the log can resolve it; nothing else of the document is
/// carried (the rest of the policy is the deployed one; params go with [`policy_set_with`]).
/// `given_ref` must be the registry's digest ([`check_policy_ref`]); every role must be one of
/// `crate::signed::ROLES`; the key must stay `steward` in the new registry (the log checks it
/// against the registry in force).
pub fn policy_set(signer: &Signer, policy: &Policy, given_ref: &str, project_id: &str, created_at: u64) -> Result<Event, StewardError> {
    policy_set_with(signer, policy, None, given_ref, project_id, created_at)
}

/// [`policy_set`] with `params` (from [`load_params`]) carried in the event and digested with the
/// registry: `project.policy_set{policy_ref, actors, params}`. The role `evaluator` is accepted
/// when the file has an `evaluator` section (the route on); the log checks its scope,
/// owner and expiry.
pub fn policy_set_with(signer: &Signer, policy: &Policy, params: Option<&Value>, given_ref: &str, project_id: &str, created_at: u64) -> Result<Event, StewardError> {
    check_policy_ref_with(policy, params, given_ref)?;
    let route = policy.evaluator_route();
    let known = |role: &str| crate::signed::ROLES.contains(&role) || (route && role == crate::signed::EVALUATOR_ROLE);
    if policy.actors.values().any(|a| !known(&a.role)) {
        let roles = if route { format!("{}, {}", crate::signed::ROLES.join(", "), crate::signed::EVALUATOR_ROLE) } else { crate::signed::ROLES.join(", ") };
        return Err(StewardError::Role(roles));
    }
    match policy.actors.get(signer.pubkey()) {
        Some(a) if a.role == "steward" => {}
        other => return Err(StewardError::StewardDropped(signer.pubkey()[..12].to_string(), other.map(|a| a.role.clone()).unwrap_or_else(|| "none".into()))),
    }
    let project_id = check_project_id(project_id)?;
    let r = policy_ref_with(policy, params);
    let mut c = json!({"policy_ref": r, "actors": policy.actors});
    if let Some(p) = params {
        c["params"] = p.clone();
    }
    Ok(signer.builder(created_at, "project.policy_set", &project_id, &policy_set_client_id(&r, created_at)).content(c).sign(&signer.secret()))
}

/// Sign the unsigned body an MCP `draft` returned: either the whole tool result
/// (`{tool, unsigned, hint}`) or its `unsigned` object. The body must have exactly the fields
/// `draft` returns (an unknown one, such as `sig`, is refused, not dropped), name this key, carry
/// at most one `w`, `j` and `c` tag, and its type must not be one of [`SIGN_REFUSED`]. No error
/// quotes the body.
pub fn sign_draft(signer: &Signer, draft: &Value) -> Result<Event, StewardError> {
    let unsigned = draft.get("unsigned").unwrap_or(draft);
    let bad = |s: String| StewardError::Draft(s);
    let obj = unsigned.as_object().ok_or_else(|| bad("not a JSON object".into()))?;
    let extra = obj.keys().filter(|k| !DRAFT_FIELDS.contains(&k.as_str())).count();
    if extra > 0 {
        return Err(bad(format!("{extra} field(s) besides {} (refused, not dropped)", DRAFT_FIELDS.join(", "))));
    }
    let missing: Vec<&str> = DRAFT_FIELDS.iter().copied().filter(|f| !obj.contains_key(*f)).collect();
    if !missing.is_empty() {
        return Err(bad(format!("missing {}", missing.join(", "))));
    }
    let b: DraftBody = serde_json::from_value(unsigned.clone())
        .map_err(|_| bad("a field has the wrong type (pubkey: string, created_at and kind: integers, tags: arrays of strings, content: string)".into()))?;
    if b.pubkey != *signer.pubkey() {
        return Err(bad(format!("its pubkey is not this key's ({})", signer.pubkey())));
    }
    for (name, what) in SINGLE_TAGS {
        if b.tags.iter().filter(|t| t.first().map(String::as_str) == Some(name)).count() > 1 {
            return Err(bad(format!("more than one `{name}` tag (the {what} would be ambiguous)")));
        }
    }
    let ev = signer.sign(UnsignedEvent { pubkey: b.pubkey, created_at: b.created_at, kind: b.kind, tags: b.tags, content: b.content });
    match ev.event_type() {
        Some(t) => match SIGN_REFUSED.iter().find(|(r, _)| *r == t) {
            Some((r, cmd)) => Err(bad(format!("{r} is not signed from a draft: use {cmd}"))),
            None => Ok(ev),
        },
        None => Err(bad("no event type (`w` tag)".into())),
    }
}

/// Send `event` to the MCP `submit` tool at `url` (loopback `http://` only) with no bearer: a
/// service under profile `test` only. See [`submit_with`].
pub fn submit(url: &str, event: &Event) -> Result<Value, StewardError> {
    submit_with(url, None, event)
}

/// Send `event` to the MCP `submit` tool at `url` (loopback `http://` only), with `bearer` in
/// `Authorization` on every request when given (needed under profile `production`).
/// Returns the tool's result (`{seq, id, duplicate, …}`); a refusal by the log is
/// `StewardError::Refused`, a 401 `NoBearer` or `BearerRefused`.
pub fn submit_with(url: &str, bearer: Option<&Bearer>, event: &Event) -> Result<Value, StewardError> {
    let u = url::Url::parse(url).map_err(|_| StewardError::NotLoopback(shown(url)))?;
    if u.scheme() != "http" || !is_loopback_url(url) || !u.username().is_empty() || u.password().is_some() {
        return Err(StewardError::NotLoopback(shown_url(&u)));
    }
    let host = u.host_str().unwrap_or_default();
    let port = u.port_or_known_default().unwrap_or(80);
    let authority = format!("{host}:{port}");
    let path = u.path();
    rpc(&authority, path, bearer, 1, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "sharedcontext-steward", "version": env!("CARGO_PKG_VERSION")}}))?;
    let r = rpc(&authority, path, bearer, 2, "tools/call", json!({"name": "submit", "arguments": {"event": event}}))?;
    let content = r.get("structuredContent").cloned().unwrap_or_else(|| r.clone());
    if r["isError"].as_bool().unwrap_or(false) {
        return Err(StewardError::Refused(content));
    }
    Ok(content)
}

/// One JSON-RPC request on a fresh HTTP/1.1 connection; the `result`.
fn rpc(authority: &str, path: &str, bearer: Option<&Bearer>, id: u64, method: &str, params: Value) -> Result<Value, StewardError> {
    let io = |e: std::io::Error| StewardError::Io(format!("{authority}: {e}"));
    let body = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
    let mut s = TcpStream::connect(authority).map_err(io)?;
    s.set_read_timeout(Some(Duration::from_secs(60))).map_err(io)?;
    let auth = bearer.map(|b| format!("Authorization: Bearer {}\r\n", b.0)).unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\n{auth}Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).map_err(io)?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).map_err(io)?;
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { dechunk(rest) } else { rest.to_string() };
    if status == 401 {
        // the service's refusal names a reason (`missing`, `malformed`, `unknown`, …), never the token
        let reason = serde_json::from_str::<Value>(&body).ok().and_then(|v| v["reason"].as_str().map(|r| r.chars().take(64).collect())).unwrap_or_else(|| "no reason given".into());
        return Err(if bearer.is_some() { StewardError::BearerRefused(reason) } else { StewardError::NoBearer });
    }
    if status != 200 {
        return Err(StewardError::Http(status, http_detail(&body, bearer)));
    }
    // JSON (the service sets `json_response`), or an SSE stream whose `data:` line holds it
    let v: Value = serde_json::from_str(&body)
        .ok()
        .or_else(|| body.lines().filter_map(|l| l.strip_prefix("data:")).filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok()).find(|v| v.get("id").is_some()))
        .ok_or_else(|| StewardError::Http(status, format!("no JSON-RPC response: {}", http_detail(&body, bearer))))?;
    if let Some(e) = v.get("error") {
        return Err(StewardError::Http(status, redact(&e.to_string(), bearer)));
    }
    Ok(v["result"].clone())
}

/// What an error shows of a response body that is not the expected answer: a JSON body's
/// `reason`/`error` (≤ 200 characters), else at most 500 characters of it, with every line that
/// names `authorization` dropped and the bearer (when one was sent) cut out wherever it appears.
/// A listener on the port that reflects the request (a wrong port-forward, a debugging proxy)
/// would otherwise print the credential back.
fn http_detail(body: &str, bearer: Option<&Bearer>) -> String {
    let body = redact(body, bearer);
    let reason = serde_json::from_str::<Value>(&body).ok().and_then(|v| {
        ["reason", "error", "message"].iter().find_map(|k| match &v[*k] {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        })
    });
    match reason {
        Some(r) => r.chars().take(200).collect(),
        None => body.lines().filter(|l| !l.to_ascii_lowercase().contains("authorization")).collect::<Vec<_>>().join("\n").chars().take(500).collect(),
    }
}

/// `text` with the bearer (when one was sent) cut out wherever it appears, before any truncation.
fn redact(text: &str, bearer: Option<&Bearer>) -> String {
    match bearer {
        Some(b) if !b.0.is_empty() => text.replace(&b.0, "<bearer withheld>"),
        _ => text.to_string(),
    }
}

/// A URL as an error may show it: without user name or password, then [`shown`].
fn shown_url(u: &url::Url) -> String {
    let mut u = u.clone();
    let _ = u.set_password(None);
    let _ = u.set_username("");
    shown(u.as_str())
}

fn dechunk(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some((size, tail)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        out.push_str(&tail[..n.min(tail.len())]);
        rest = tail.get(n + 2..).unwrap_or("");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_ids_are_ulids() {
        // 10 time characters (48-bit ms), 16 random (80 bits), Crockford base32
        let id = project_id_from(1_469_918_176_385, [0; 10]);
        assert_eq!(id, "pj_01ARYZ6S410000000000000000");
        assert_eq!(check_project_id(&id).unwrap(), id);
        let id = project_id_from(0, [0xFF; 10]);
        assert_eq!(id, "pj_0000000000ZZZZZZZZZZZZZZZZ");
        check_project_id(&new_project_id().unwrap()).unwrap();
        // lower case is normalised; the largest ULID passes, one past it does not
        assert_eq!(check_project_id("pj_01aryz6s410000000000000000").unwrap(), "pj_01ARYZ6S410000000000000000");
        check_project_id("pj_7ZZZZZZZZZZZZZZZZZZZZZZZZZ").unwrap();
        for bad in ["pj_short", "01ARYZ6S410000000000000000", "pj_01ARYZ6S41000000000000000U", "pj_8ZZZZZZZZZZZZZZZZZZZZZZZZZ", "pj_ZZZZZZZZZZZZZZZZZZZZZZZZZZ", "PJ_01ARYZ6S410000000000000000"] {
            assert!(check_project_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn repos_parse() {
        let r = parse_repo("git.example/acme/service").unwrap();
        assert_eq!((r.host.as_str(), r.owner.as_str(), r.name.as_str()), ("git.example", "acme", "service"));
        for bad in ["acme/service", "a//b", "a/b/c/d", ""] {
            assert!(parse_repo(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_a_loopback_http_url_is_sent_to() {
        let ev = Signer::from_seed("t").builder(1, "project.created", "pj_x", "c").sign(&Signer::from_seed("t").secret());
        for bad in [
            "https://127.0.0.1:7411/mcp",
            "http://example.com/mcp",
            "http://10.0.0.1:7411/mcp",
            "http://u:p@127.0.0.1:7411/mcp",
            "http://u@127.0.0.1:7411/mcp",
            "http://localhost:7411/mcp",
            "http://localhost.:7411/mcp",
            "http://a.localhost:7411/mcp",
            "http://127.0.0.1.nip.io:7411/mcp",
            "http://[::ffff:127.0.0.1]:7411/mcp",
            "http://0.0.0.0:7411/mcp",
            "not a url",
        ] {
            assert!(matches!(submit(bad, &ev), Err(StewardError::NotLoopback(_))), "{bad}");
        }
    }

    #[test]
    fn flags_take_a_value_once_and_only_known_ones() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let allowed = ["--name", "--submit", "--draft"];
        let m = parse_flags(&v(&["--name", "t", "--draft", "-"]), &allowed).unwrap();
        assert_eq!((m["--name"].as_str(), m["--draft"].as_str()), ("t", "-"));
        for bad in [&["--name", "--submit", "http://127.0.0.1:1/mcp"][..], &["--name"], &["--sumbit", "x"], &["--name", "a", "--name", "b"], &["stray"]] {
            assert!(matches!(parse_flags(&v(bad), &allowed), Err(StewardError::Args(_))), "{bad:?}");
        }
    }

    #[test]
    fn the_policy_digest_must_match() {
        let p = Policy::default_policy();
        check_policy_digest(&p, &p.digest()).unwrap();
        let e = check_policy_digest(&p, "sha256:00").unwrap_err().to_string();
        assert!(e.contains("sha256:00") && e.contains(&p.digest()), "{e}");
    }
}

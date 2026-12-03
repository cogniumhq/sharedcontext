//! One code-host adapter instance per repository.
//!
//! A repository is `{host, owner, name}`; its **repo key** is the lower-case `host/owner/name`.
//! A project lists its repositories (`project.created.repo` read as `repos[0]`, or `repos`, plus
//! `project.repo_set`); the service runs one adapter instance with its own key per repository it
//! is configured for. [`Instances`] is the lookup by repo key: a delivery (or any
//! signal) naming a repository is routed to the one instance that holds it, and refused when the
//! project does not list that repository or no instance holds it. Refusals are counted, never
//! guessed onto another instance.
//!
//! [`resolve_node_repo`] answers which repository a node's view belongs to, from the shapes the
//! contract defines (`sharedcontext/1.1`): the node's resolved `repo` when the fold carries it,
//! else a change's `pr`, else the project's primary repository. It reads JSON, so it works on a
//! view folded before or after the multi-repo fold.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

/// The host a GitHub repository is named under when the config does not say (`github.com`, as the
/// fixture's `project.created.repo` and every `pr` the adapter writes).
pub const DEFAULT_HOST: &str = "github.com";

/// The repo key of `{host, owner, name}`: lower case, `host/owner/name`.
pub fn repo_key(host: &str, owner: &str, name: &str) -> String {
    crate::work::types::Repo { host: host.into(), owner: owner.into(), name: name.into() }.key()
}

/// The repo key of a `{host, owner, name}` object (a `RepoRef` / `RepoEntry`). A `pr` object names
/// its repository `repo` instead of `name` (`PrRef`), and is read too.
pub fn repo_key_of(v: &Value) -> Option<String> {
    let s = |k: &str| v.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty());
    let name = s("name").or_else(|| s("repo"))?;
    Some(repo_key(s("host").unwrap_or(DEFAULT_HOST), s("owner")?, name))
}

/// The repositories a project lists, in order (the first is the primary), from its project
/// header as JSON: `repos` (`sharedcontext/1.1`) when present, else today's single `repo` read as
/// `repos[0]`. Archived repositories stay listed (their nodes keep relaying).
pub fn project_repos(project: &Value) -> Vec<String> {
    if let Some(list) = project.get("repos").and_then(Value::as_array) {
        let mut seen = BTreeSet::new();
        return list.iter().filter_map(repo_key_of).filter(|k| seen.insert(k.clone())).collect();
    }
    project.get("repo").and_then(repo_key_of).into_iter().collect()
}

/// The repository a node's view belongs to: its folded `repo`, else (a change) its
/// `pr`'s repository, else `primary`. The fold fixes a change whose `pr` names an unlisted
/// repository to the primary; before that fold exists, `listed` does the same here.
pub fn resolve_node_repo(view: &Value, primary: Option<&str>, listed: &[String]) -> Option<String> {
    if let Some(k) = view.get("repo").and_then(repo_key_of) {
        return Some(k);
    }
    if view.get("kind").and_then(Value::as_str) == Some("change") {
        if let Some(k) = view.get("pr").and_then(repo_key_of).filter(|k| listed.contains(k)) {
            return Some(k);
        }
    }
    primary.map(str::to_string)
}

/// Why a signal was not routed to an instance.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unrouted {
    /// The project does not list the repository (`project.created` / `project.repo_set`).
    #[error("repository {0} is not listed by the project")]
    NotListed(String),
    /// The project lists it, but no adapter instance is configured for it.
    #[error("no adapter instance holds repository {0}")]
    NoInstance(String),
    /// `sharedcontext/1.3`: the delivery's repository id is not the `repo_id` the instance holds
    /// for that key: another repository now holds the name.
    #[error("repository {0} sent repository id {1}, not its listed repo_id")]
    IdMismatch(String, String),
}

/// The adapter instances of one project, by repo key, with the project's listed repositories.
#[derive(Debug)]
pub struct Instances<T> {
    by_key: BTreeMap<String, T>,
    listed: Vec<String>,
    /// `sharedcontext/1.3`: repo key → the code host's repository id the instance is bound to
    ids: BTreeMap<String, String>,
    not_listed: AtomicU64,
    no_instance: AtomicU64,
    id_mismatch: AtomicU64,
}

impl<T> Instances<T> {
    /// `listed`: the project's repo keys, primary first ([`project_repos`]).
    pub fn new(listed: Vec<String>) -> Self {
        Instances { by_key: BTreeMap::new(), listed, ids: BTreeMap::new(), not_listed: AtomicU64::new(0), no_instance: AtomicU64::new(0), id_mismatch: AtomicU64::new(0) }
    }

    /// `sharedcontext/1.3`: bind the instance of `key` to the code host's repository id (the
    /// listed entry's `repo_id`). Intake still routes by key; a delivery for `key`
    /// whose repository id differs is dropped and counted. An instance without an id is checked by
    /// key only.
    pub fn bind_repo_id(&mut self, key: &str, repo_id: &str) {
        self.ids.insert(key.to_lowercase(), repo_id.to_string());
    }

    /// Add the instance for `key`. Refused when the project does not list the repository, or an
    /// instance already holds it (one instance per repository).
    pub fn insert(&mut self, key: &str, instance: T) -> Result<(), String> {
        let key = key.to_lowercase();
        if !self.listed.contains(&key) {
            return Err(Unrouted::NotListed(key).to_string());
        }
        if self.by_key.contains_key(&key) {
            return Err(format!("two adapter instances for repository {key}: one instance per repository"));
        }
        self.by_key.insert(key, instance);
        Ok(())
    }

    /// The primary repository's key.
    pub fn primary(&self) -> Option<&str> {
        self.listed.first().map(String::as_str)
    }
    pub fn listed(&self) -> &[String] {
        &self.listed
    }

    /// The instance that holds `key`, or why none does (counted).
    pub fn route(&self, key: &str) -> Result<&T, Unrouted> {
        let key = key.to_lowercase();
        if !self.listed.contains(&key) {
            self.not_listed.fetch_add(1, Ordering::Relaxed);
            return Err(Unrouted::NotListed(key));
        }
        match self.by_key.get(&key) {
            Some(i) => Ok(i),
            None => {
                self.no_instance.fetch_add(1, Ordering::Relaxed);
                Err(Unrouted::NoInstance(key))
            }
        }
    }

    /// Route a webhook delivery by its `repository` (`full_name`, on `host`). A delivery that
    /// names no repository is not routed either (counted as not listed).
    pub fn route_delivery(&self, host: &str, payload: &Value) -> Result<&T, Unrouted> {
        let full = payload.pointer("/repository/full_name").and_then(Value::as_str).unwrap_or("");
        let (o, r) = full.split_once('/').unwrap_or(("", full));
        let key = repo_key(host, o, r);
        let instance = self.route(&key)?;
        // `sharedcontext/1.3`: a bound instance takes only its repository (a numeric id in decimal)
        if let Some(want) = self.ids.get(&key) {
            let got = match payload.pointer("/repository/id") {
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::String(s)) => s.clone(),
                _ => String::new(),
            };
            if &got != want {
                self.id_mismatch.fetch_add(1, Ordering::Relaxed);
                return Err(Unrouted::IdMismatch(key, got));
            }
        }
        Ok(instance)
    }

    /// Route a node's view to the instance of the repository it resolves to.
    pub fn route_node(&self, view: &Value) -> Result<&T, Unrouted> {
        let key = resolve_node_repo(view, self.primary(), &self.listed).unwrap_or_default();
        self.route(&key)
    }

    /// Signals refused so far: (repository not listed, no instance for it).
    pub fn dropped(&self) -> (u64, u64) {
        (self.not_listed.load(Ordering::Relaxed), self.no_instance.load(Ordering::Relaxed))
    }
    /// Deliveries dropped because their repository id was not the bound `repo_id`
    /// (`sharedcontext/1.3`).
    pub fn id_mismatched(&self) -> u64 {
        self.id_mismatch.load(Ordering::Relaxed)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &T)> {
        self.by_key.iter()
    }
    pub fn len(&self) -> usize {
        self.by_key.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}

/// The webhook intake of a project with one adapter instance per repository: a delivery goes to the
/// instance of the repository it names, which verifies its signature and maps it as before. A
/// delivery from a repository the project does not list, or that no instance holds, is dropped
/// (acknowledged with nothing produced, `ignored` says why) and counted in [`Instances::dropped`];
/// it is never handed to another instance.
impl Instances<crate::github::inbound::WebhookHandler> {
    pub fn handle(&self, host: &str, d: &crate::github::inbound::Delivery<'_>) -> Result<crate::github::inbound::InboundOutcome, crate::github::inbound::InboundError> {
        let payload: Value = serde_json::from_slice(d.body).map_err(|e| crate::github::inbound::InboundError::BadJson(e.to_string()))?;
        match self.route_delivery(host, &payload) {
            Ok(h) => h.handle(d),
            Err(why) => Ok(crate::github::inbound::InboundOutcome { ignored: Some(format!("dropped: {why}")), ..Default::default() }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn repo_key_is_lower_case_host_owner_name() {
        assert_eq!(repo_key("GitHub.com", "Example", "Service"), "github.com/example/service");
        assert_eq!(repo_key_of(&json!({"host": "github.com", "owner": "o", "name": "r"})).unwrap(), "github.com/o/r");
        assert_eq!(repo_key_of(&json!({"host": "github.com", "owner": "o", "repo": "r", "number": 1})).unwrap(), "github.com/o/r", "a pr");
        assert_eq!(repo_key_of(&json!({"owner": "o", "name": "r"})).unwrap(), "github.com/o/r", "host defaults");
        assert_eq!(repo_key_of(&json!({"owner": "o"})), None);
    }

    #[test]
    fn a_single_repo_project_reads_as_repos_0() {
        let one = json!({"repo": {"host": "github.com", "owner": "example", "name": "service"}, "default_branch": "main"});
        assert_eq!(project_repos(&one), vec!["github.com/example/service"]);
        let two = json!({"repos": [{"host": "github.com", "owner": "example", "name": "service"}, {"host": "github.com", "owner": "example", "name": "web"}]});
        assert_eq!(project_repos(&two), vec!["github.com/example/service", "github.com/example/web"]);
        assert!(project_repos(&json!({"name": "no repo"})).is_empty());
    }

    #[test]
    fn a_node_resolves_to_its_repo_then_its_pr_then_the_primary() {
        let listed = vec!["github.com/example/service".to_string(), "github.com/example/web".to_string()];
        let p = Some("github.com/example/service");
        let web = json!({"host": "github.com", "owner": "example", "name": "web"});
        assert_eq!(resolve_node_repo(&json!({"kind": "issue", "repo": web}), p, &listed).unwrap(), "github.com/example/web");
        let pr = json!({"host": "github.com", "owner": "example", "repo": "web", "number": 3});
        assert_eq!(resolve_node_repo(&json!({"kind": "change", "pr": pr}), p, &listed).unwrap(), "github.com/example/web");
        assert_eq!(resolve_node_repo(&json!({"kind": "issue", "pr": pr}), p, &listed).unwrap(), "github.com/example/service", "only a change reads its pr");
        assert_eq!(resolve_node_repo(&json!({"kind": "epic"}), p, &listed).unwrap(), "github.com/example/service");
        // a change whose pr names a repository the project does not list resolves to the primary
        let other = json!({"host": "github.com", "owner": "someone", "repo": "fork", "number": 9});
        assert_eq!(resolve_node_repo(&json!({"kind": "change", "pr": other}), p, &listed).unwrap(), "github.com/example/service");
    }

    #[test]
    fn instances_route_by_repo_key_and_refuse_and_count_the_rest() {
        let listed = vec!["github.com/example/service".to_string(), "github.com/example/web".to_string(), "github.com/example/docs".to_string()];
        let mut i: Instances<&str> = Instances::new(listed);
        i.insert("github.com/example/service", "a").unwrap();
        i.insert("GitHub.com/Example/Web", "b").unwrap();
        assert!(i.insert("github.com/example/web", "c").unwrap_err().contains("one instance per repository"));
        assert!(i.insert("github.com/other/x", "d").unwrap_err().contains("not listed"));
        assert_eq!(*i.route("github.com/example/web").unwrap(), "b");
        assert_eq!(i.route("github.com/other/x").unwrap_err(), Unrouted::NotListed("github.com/other/x".into()));
        assert_eq!(i.route("github.com/example/docs").unwrap_err(), Unrouted::NoInstance("github.com/example/docs".into()));
        assert_eq!(*i.route_delivery("github.com", &json!({"repository": {"full_name": "example/service"}})).unwrap(), "a");
        assert!(i.route_delivery("github.com", &json!({"repository": {"full_name": "intruder/repo"}})).is_err());
        assert!(i.route_delivery("github.com", &json!({})).is_err());
        assert_eq!(*i.route_node(&json!({"kind": "epic"})).unwrap(), "a", "the primary");
        assert_eq!(i.dropped(), (3, 1));
        assert_eq!(i.len(), 2);
    }

    /// `sharedcontext/1.3`: intake stays by key; a bound instance drops and counts a delivery whose
    /// repository id is not its repo_id; an unbound one is checked by key only.
    #[test]
    fn a_bound_instance_takes_only_its_repository_id() {
        let listed = vec!["github.com/example/service".to_string(), "github.com/example/web".to_string()];
        let mut i: Instances<&str> = Instances::new(listed);
        i.insert("github.com/example/service", "a").unwrap();
        i.insert("github.com/example/web", "b").unwrap();
        i.bind_repo_id("github.com/example/service", "1296269");
        let d = |full: &str, id: Value| json!({"repository": {"full_name": full, "id": id}});
        assert_eq!(*i.route_delivery("github.com", &d("example/service", json!(1296269))).unwrap(), "a");
        assert_eq!(*i.route_delivery("github.com", &d("example/service", json!("1296269"))).unwrap(), "a", "a string id");
        assert_eq!(i.route_delivery("github.com", &d("example/service", json!(42))).unwrap_err(), Unrouted::IdMismatch("github.com/example/service".into(), "42".into()));
        assert!(matches!(i.route_delivery("github.com", &json!({"repository": {"full_name": "example/service"}})), Err(Unrouted::IdMismatch(..))), "no id: not its repository");
        assert_eq!(*i.route_delivery("github.com", &d("example/web", json!(7))).unwrap(), "b", "unbound: by key only");
        assert!(matches!(i.route_delivery("github.com", &d("intruder/repo", json!(1296269))), Err(Unrouted::NotListed(_))), "routing never follows the id");
        assert_eq!((i.id_mismatched(), i.dropped()), (2, (1, 0)));
    }
}

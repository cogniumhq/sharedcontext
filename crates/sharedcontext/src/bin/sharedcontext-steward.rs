//! `sharedcontext-steward`: the steward's tool (module `steward`). Runs on the steward's workstation
//! with the steward's own key; the service never holds that key.
//!
//! ```text
//! sharedcontext-steward pubkey          KEY
//! sharedcontext-steward project-created KEY --policy <policy.json> --policy-digest sha256:<hex>
//!                       --name <name> [--repo <host>/<owner>/<name>] [--default-branch <branch>]
//!                       [--repos <host>/<owner>/<name>[:<branch>],...] [--project pj_<ULID>] [SUBMIT]
//! sharedcontext-steward policy-set      KEY --policy <policy.json> --policy-ref sha256:<hex>
//!                       --project pj_<ULID> [--params <params.json>] [SUBMIT]
//! sharedcontext-steward sign            KEY --draft <file | -> [SUBMIT]
//!
//! KEY    = --key-env <VAR> | --key-file <file, mode 0600>   (a 32-byte Schnorr secret, hex)
//! SUBMIT = --submit http://127.0.0.1:<port>/mcp [--bearer-env <VAR>]
//! ```
//!
//! `--repos` (sharedcontext/1.1) lists the project's repositories, the first primary, each
//! with its own branch after `:`; it goes instead of `--repo` and `--default-branch`.
//!
//! `policy-set` signs `project.policy_set{policy_ref, actors}`: the registry is the policy file's
//! `actors` (the tenant's policy with, for example, a planner agent added: role `agent`, its
//! sponsor as `owner`), nothing else of the file. `--policy-ref` must be that registry's digest,
//! the event's `policy_ref`; the key must stay `steward` in it; `--project` is the tenant's
//! project id (the `j` tag of its `project.created`). `--params <params.json>` adds the event's
//! `params`, a JSON object of the fold params and policy sections a running tenant changes by
//! steward event (`default_lease_s`, `node_attributes`, `directory_roles`, ...); `--policy-ref` is
//! then the digest of `{actors, params}` (a wrong one is refused, naming the right one).
//!
//! `--bearer-env <VAR>` names the environment variable holding the steward tool's service
//! credential (`auth.services.<name>`), sent as `Authorization: Bearer` on every `/mcp`
//! request: under profile `production` every request needs one, loopback included. It is read
//! from the environment only (never a flag value, which `ps` and shell history see) and never
//! printed; it goes with `--submit` only.
//!
//! Every flag takes one value, at most once; an unknown flag, a repeated one or a missing value
//! (the next argument starting with `--`) is refused. Before printing or sending, a summary of the
//! signed event (type, project, node, client id, content) goes to stderr. Without `--submit` the
//! signed event is printed on stdout (one JSON line) for submission elsewhere; with it, the event
//! goes to `/mcp` `submit` and the result is printed. The key is never printed.
//! No error quotes a file's contents (`--policy`, `--draft` or the key file): any of them could
//! be the key given in the wrong place. Nor does one quote a variable name, path or other value
//! from the command line that is shaped like a key or token (`--bearer-env "$TOKEN"` for
//! `--bearer-env TOKEN`): `config::shown` gives only its length.

use serde_json::json;
use sharedcontext::service::config::Secret;
use sharedcontext::service::steward::{self, ProjectArgs};
use std::path::Path;

const USAGE: &str = "usage: sharedcontext-steward pubkey KEY
       sharedcontext-steward project-created KEY --policy <policy.json> --policy-digest sha256:<hex> --name <name> [--repo <host>/<owner>/<name>] [--default-branch <branch>] [--repos <host>/<owner>/<name>[:<branch>],...] [--project pj_<ULID>] [SUBMIT]
       sharedcontext-steward policy-set KEY --policy <policy.json> --policy-ref sha256:<hex> --project pj_<ULID> [--params <params.json>] [SUBMIT]
       sharedcontext-steward sign KEY --draft <file | -> [SUBMIT]
KEY = --key-env <VAR> | --key-file <file, mode 0600>
SUBMIT = --submit http://127.0.0.1:<port>/mcp [--bearer-env <VAR holding the service credential>]";

const KEY_FLAGS: [&str; 2] = ["--key-env", "--key-file"];

fn main() {
    if let Err(e) = run() {
        eprintln!("sharedcontext-steward: {e}");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).ok_or_else(|| anyhow::anyhow!(USAGE))?;
    let own: &[&str] = match cmd {
        "pubkey" => &[],
        "project-created" => &["--policy", "--policy-digest", "--name", "--repo", "--default-branch", "--repos", "--project", "--submit", "--bearer-env"],
        "policy-set" => &["--policy", "--policy-ref", "--project", "--params", "--submit", "--bearer-env"],
        "sign" => &["--draft", "--submit", "--bearer-env"],
        _ => anyhow::bail!(USAGE),
    };
    let allowed: Vec<&str> = KEY_FLAGS.iter().chain(own).copied().collect();
    let flags = steward::parse_flags(&args[1..], &allowed).map_err(|e| anyhow::anyhow!("{e}\n{USAGE}"))?;
    let flag = |name: &str| flags.get(name).map(String::as_str);
    let need = |name: &str, what: &str| flag(name).ok_or_else(|| anyhow::anyhow!("{name} {what} is required\n{USAGE}"));
    let key = match (flag("--key-file"), flag("--key-env")) {
        (Some(f), None) => Secret::File(Path::new(f)),
        (None, Some(e)) => Secret::Env(e),
        _ => anyhow::bail!("exactly one of --key-file and --key-env\n{USAGE}"),
    };
    let signer = steward::read_key(key)?;
    // read before anything is signed, so a missing credential stops the run with nothing sent
    let bearer = match (flag("--bearer-env"), flag("--submit")) {
        (Some(_), None) => anyhow::bail!("--bearer-env goes with --submit only\n{USAGE}"),
        (Some(v), Some(_)) => Some(steward::read_bearer(v)?),
        (None, _) => None,
    };
    let event = match cmd {
        "pubkey" => {
            println!("{}", signer.pubkey());
            return Ok(());
        }
        "project-created" => {
            let policy_path = need("--policy", "<the tenant's policy.json>")?;
            let digest = need("--policy-digest", "sha256:<hex> (the deployed policy's digest: --init-policy's output or the store_open line)")?;
            let policy = steward::load_policy(Path::new(policy_path))?;
            let p = ProjectArgs {
                name: need("--name", "<tenant>")?.to_string(),
                repo: flag("--repo").map(steward::parse_repo).transpose()?,
                default_branch: flag("--default-branch").map(String::from),
                repos: flag("--repos").map(steward::parse_repos).transpose()?,
                project_id: match flag("--project") {
                    Some(p) => p.to_string(),
                    None => steward::new_project_id()?,
                },
            };
            steward::project_created(&signer, &policy, digest, &p, sharedcontext::signed::wall_clock())?
        }
        "policy-set" => {
            let policy_path = need("--policy", "<the policy.json whose `actors` is the new registry>")?;
            let r = need("--policy-ref", "sha256:<hex> (the digest of the new registry, the file's `actors`, with --params when given: the event's policy_ref)")?;
            let project = need("--project", "pj_<ULID> (the tenant's project id)")?;
            let policy = steward::load_policy(Path::new(policy_path))?;
            let params = flag("--params").map(|f| steward::load_params(Path::new(f))).transpose()?;
            steward::policy_set_with(&signer, &policy, params.as_ref(), r, project, sharedcontext::signed::wall_clock())?
        }
        _ => {
            let src = need("--draft", "<file | ->")?;
            let text = if src == "-" {
                std::io::read_to_string(std::io::stdin())?
            } else {
                std::fs::read_to_string(src).map_err(|e| anyhow::anyhow!("--draft {}: {e}", sharedcontext::service::config::shown(src)))?
            };
            let draft = steward::parse_draft(&text)?;
            steward::sign_draft(&signer, &draft)?
        }
    };
    eprintln!("{}", steward::summary(&event));
    match flag("--submit") {
        None => println!("{}", serde_json::to_string(&event)?),
        Some(url) => {
            let r = steward::submit_with(url, bearer.as_ref(), &event)?;
            println!("{}", json!({"submitted": event.id, "type": event.event_type(), "project": event.project_id(), "result": r}));
        }
    }
    Ok(())
}

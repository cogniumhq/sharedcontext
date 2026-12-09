//! Recovery check after a crash or power-loss test: opens the store at `argv[1]` (O(meta) when the
//! derived state is current, else one streaming rebuild), runs the integrity walk and the full
//! derived-state check (a fresh fold compared with `node_state`, claim indexes and `meta`), and compares the recovered head
//! with the last acked seq `argv[2]`. Prints one JSON line; exit 0 = pass, 1 = lost acked events,
//! integrity failure or a derived-state difference, 2 = could not open, 3 = policy mismatch.
//!
//! **The policy.** The check folds under the policy the store was written with: each frame records
//! a policy version that hashes the policy document, so a fold under another document
//! differs on every frame. In order:
//! 1. `--policy <file>` (a policy JSON): used as given; if the store records a different one, that
//!    is a policy mismatch, reported before the store's derived state is loaded or rebuilt (the open
//!    is refused, `StoreConfig::refuse_policy_mismatch`).
//! 2. the policy the store records (`meta/policy`, written when it was created);
//! 3. for a store created before `meta/policy` existed, the test policy (`testkit::policy()`, what
//!    the crash and power-loss writers use); only a build with `test-util` knows it, any other
//!    refuses such a store without `--policy` (exit 2).
//!
//! **Signatures.** The check opens the store as a service does (`Verification::Strict`): frames a
//! test writer appended without verification are re-verified, and a placeholder signature fails the
//! open. `--placeholder-signatures` opens as the test writers do (ids and shape, not signatures); it
//! exists in a build with `test-util` only.
//!
//! **Multi-repo flags** (sharedcontext/1.1): `repo_flags` counts the changes
//! whose `pr` names another repository than the one they resolved to (a single-repo log's change
//! on a pull request in a repository the project does not list resolves to the primary), and
//! `first_repo_flags` lists up to five as `{node, repo, pr_repo}`. A flag does not fail the check:
//! the log accepted those changes; a steward may correct each with `node.updated{repo}`.
//!
//! A policy mismatch (the recorded policy differs from `--policy`, or the replay computes other
//! policy versions than the frames record) is reported as `policy_ok: false` with exit 3, and
//! `node_state_ok` is `null`: the derived state is not judged under a policy the store was not
//! written with.
use sharedcontext::store::{FjallStore, StoreConfig, StoreError, StorePolicy};

const USAGE: &str = "usage: sharedcontext-store-check <dir> <last-acked-seq> [--policy <policy.json>] [--placeholder-signatures]";

/// `seq N: policy version …, the replay computes …` (the store's own wording, `check_node_state`).
fn is_policy_issue(s: &str) -> bool {
    s.starts_with("seq ") && s.contains(": policy version ")
}

fn esc(s: &str) -> String {
    serde_json::to_string(s).expect("string serializes")
}

fn main() {
    let mut positional = vec![];
    let mut policy_file: Option<String> = None;
    let mut placeholder = false;
    let mut a = std::env::args().skip(1);
    while let Some(x) = a.next() {
        if x == "--policy" {
            policy_file = Some(a.next().unwrap_or_else(|| panic!("{USAGE}")));
        } else if x == "--placeholder-signatures" {
            placeholder = true;
        } else {
            positional.push(x);
        }
    }
    let dir = positional.first().cloned().unwrap_or_else(|| panic!("{USAGE}"));
    let acked: u64 = positional.get(1).map(|s| s.trim().parse().expect("acked seq")).unwrap_or(0);
    let t = std::time::Instant::now();
    // the open: a service's (strict) unless the test writers' placeholder signatures are expected
    let open = |policy| -> StoreConfig {
        let cfg = StoreConfig::new(&dir, policy);
        if !placeholder {
            return cfg;
        }
        #[cfg(feature = "test-util")]
        {
            cfg.verification(sharedcontext::store::store::Verification::IdOnlyForTests)
        }
        #[cfg(not(feature = "test-util"))]
        {
            println!("{{\"pass\":false,\"error\":{}}}", esc("--placeholder-signatures needs a build with the `test-util` feature (this one verifies signatures)"));
            std::process::exit(2);
        }
    };
    let config = match &policy_file {
        Some(f) => match sharedcontext::work::policy::Policy::load(std::path::Path::new(f)) {
            Ok(p) => open(p).refuse_policy_mismatch(),
            Err(e) => {
                println!("{{\"pass\":false,\"error\":{}}}", esc(&format!("policy: {e}")));
                std::process::exit(2);
            }
        },
        None => {
            // a store created before `meta/policy`: only the test policy can fold it
            #[cfg(feature = "test-util")]
            {
                open(sharedcontext::store::testkit::policy()).policy_from_store()
            }
            #[cfg(not(feature = "test-util"))]
            {
                open(sharedcontext::work::policy::Policy::default_policy()).policy_from_store().refuse_unrecorded_policy()
            }
        }
    };
    let (store, rep) = match FjallStore::open_with_report(config) {
        Ok(x) => x,
        Err(StoreError::PolicyMismatch { recorded, given }) => {
            // refused before any derived state was read or rebuilt: nothing else is judged
            println!(
                "{{\"pass\":false,\"acked\":{acked},\"node_state_ok\":null,\"policy_ok\":false,\"policy\":\"flag\",\"store_policy\":\"differs\",\"recorded_policy\":{},\"given_policy\":{},\"hint\":{},\"total_ms\":{}}}",
                esc(&recorded),
                esc(&given),
                esc("the store records another policy than --policy: pass the policy it was written with, or no --policy to use the recorded one"),
                t.elapsed().as_millis()
            );
            std::process::exit(3);
        }
        Err(e) => {
            println!("{{\"pass\":false,\"error\":\"open: {}\"}}", e.to_string().replace('"', "'"));
            std::process::exit(2);
        }
    };
    let source = match (&policy_file, rep.policy) {
        (Some(_), _) => "flag",
        (None, StorePolicy::NotRecorded) => "testkit",
        (None, _) => "recorded",
    };
    let head = store.head();
    let verify = store.verify();
    let issues = store.check_node_state();
    let flags = store.repo_flags().map_err(|e| e.to_string());
    let verified = verify.as_ref().map(|v| *v == head).unwrap_or(false);
    let (policy_issues, other_issues): (Vec<String>, Vec<String>) = match &issues {
        Ok(v) => v.iter().cloned().partition(|s| is_policy_issue(s)),
        Err(e) => (vec![], vec![format!("check: {e}")]),
    };
    let policy_ok = rep.policy != StorePolicy::Differs && policy_issues.is_empty();
    let cache_ok = issues.is_ok() && other_issues.is_empty();
    let lost_or_torn = head < acked || !verified;
    let pass = !lost_or_torn && policy_ok && cache_ok;
    let first: Vec<String> = if policy_ok { other_issues.iter().take(5).cloned().collect() } else { policy_issues.iter().take(3).cloned().collect() };
    let hint = if policy_ok { String::new() } else { format!(",\"hint\":{}", esc("the store was not written under this policy: pass --policy <file> with the policy it was written with")) };
    println!(
        "{{\"pass\":{pass},\"acked\":{acked},\"recovered\":{head},\"unacked_but_committed\":{},\"verify\":\"{}\",\"node_state_ok\":{},\"policy_ok\":{policy_ok},\"policy\":\"{source}\",\"store_policy\":\"{}\",\"policy_issues\":{},\"node_state_issues\":{},\"first_issues\":{}{hint},\"repo_flags\":{},\"first_repo_flags\":{},\"replayed\":{},\"events_read\":{},\"rebuilt\":{},\"nodes\":{},\"open_ms\":{},\"total_ms\":{}}}",
        head.saturating_sub(acked),
        match &verify { Ok(v) => format!("ok:{v}"), Err(e) => e.replace('"', "'") },
        if policy_ok { cache_ok.to_string() } else { "null".into() },
        rep.policy.as_str(),
        policy_issues.len(),
        other_issues.len(),
        serde_json::to_string(&first).expect("issues serialize"),
        match &flags { Ok(f) => f.len().to_string(), Err(e) => esc(&format!("check: {e}")) },
        serde_json::to_string(&flags.as_ref().map(|f| f.iter().take(5).collect::<Vec<_>>()).unwrap_or_default()).expect("flags serialize"),
        rep.replayed,
        rep.events_read,
        rep.node_state_rebuilt,
        rep.nodes,
        rep.open_time.as_millis(),
        t.elapsed().as_millis()
    );
    std::process::exit(if lost_or_torn {
        1
    } else if !policy_ok {
        3
    } else if cache_ok {
        0
    } else {
        1
    });
}

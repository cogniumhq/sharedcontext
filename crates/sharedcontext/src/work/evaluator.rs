//! A route for an outside evaluator: sharedcontext/1.2 (only `prod` counts, nothing retroactive,
//! one repo key or `"*"`, required expiry at 90 days and a 1-day overlap, no quorum yet).
//!
//! **Behind a switch, off by default.** The route is on when the policy file has an `evaluator`
//! section (`Policy::evaluator`). Off, the log answers exactly as before the build: a registry
//! naming the role `evaluator` is `invalid_value`, an `evaluates` field is `unknown_field`, and
//! only `system` signs `findings.seen` and `evidence.attached`.
//!
//! With it on:
//! - An `evaluator` key signs only the two evidence types (the `who` rows, `Policy::who_roles`),
//!   and permits never cover it (`org::rules_for`); forbids still do.
//! - The node's resolved repository is the key's `repo` unless that is `"*"`
//!   (`repo_out_of_scope`, `multirepo::key_scope`).
//! - The run stage, fingerprint scheme and node kind are in the key's `evaluates`
//!   (`evaluator_out_of_scope`), and an evaluator names a `sha`.
//! - On a node, one key signs both halves of a run, `system` too (`run_signer_mismatch`).
//! - A run **counts** toward a close or a reopen when its signer, at the seq that completed the
//!   pair (for a reopen, the seq of the `findings.seen`), is `system` or an evaluator at a stage in
//!   `evaluator.counting_stages`. A run folded before the route has no recorded signer and was
//!   the system's. The node view shows it as `counts` on each run ([`annotate_counts`]), read in
//!   the registry at that seq: a read over the fold, so the folded state and its snapshot keep
//!   their shape.
//! - The registry: an evaluator carries `repo`, `evaluates`, an `owner` that is a person or steward
//!   key of the same registry, and `expires_at` at most `evaluator.max_ttl_s` after the
//!   `policy_set`; any other role carries no `evaluates`.

use crate::work::fold::{NodeState, RunObs};
use crate::work::log::{rej, Rejected};
use crate::work::policy::{EvaluatorPolicy, Policy};
use crate::work::types::Payload;
use crate::work::verify::RejectReason;
use serde_json::{json, Value};
use crate::signed::{Actor, Registry, EVALUATOR_ROLE};
use std::collections::BTreeMap;

/// The two types an evaluator signs.
pub const EVIDENCE_TYPES: &[&str] = &["findings.seen", "evidence.attached"];
/// `evidence.attached.stage` values.
pub const RUN_STAGES: &[&str] = &["Build", "Deploy", "Operate"];
/// The node kinds an evaluator may report on; `evaluates.kinds` absent means both.
pub const KINDS: &[&str] = &["issue", "change"];

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn bad(pk: &str, field: &str, hint: &str) -> Rejected {
    rej(RejectReason::InvalidValue, json!({"actor": pk, "field": field, "hint": hint}))
}

/// The registry's shape for the route (a `project.policy_set`'s actors, or a policy file's). With
/// the route off, `evaluator` is no role and `evaluates` no field, as before the build.
pub fn check_registry_shape(actors: &BTreeMap<String, Actor>, route: bool) -> Result<(), Rejected> {
    for (pk, a) in actors {
        let is_eval = a.role == EVALUATOR_ROLE;
        if !route {
            if is_eval {
                return Err(rej(RejectReason::InvalidValue, json!({"actor": pk, "role": a.role})));
            }
            if a.evaluates.is_some() {
                return Err(rej(RejectReason::UnknownField, json!({"type": "project.policy_set", "fields": [format!("actors.{pk}.evaluates")], "hint": "unknown top-level fields are refused at the log; unknown tags are ignored"})));
            }
            continue;
        }
        if !is_eval {
            if a.evaluates.is_some() {
                return Err(bad(pk, "evaluates", "only an evaluator carries evaluates"));
            }
            continue;
        }
        if a.repo.is_none() {
            return Err(bad(pk, "repo", "an evaluator is scoped to one repo key or \"*\""));
        }
        let ev = a.evaluates.as_ref().ok_or_else(|| bad(pk, "evaluates", "an evaluator carries its scope"))?;
        if ev.run_stages.is_empty() || ev.run_stages.iter().any(|s| !RUN_STAGES.contains(&s.as_str())) {
            return Err(bad(pk, "evaluates.run_stages", "one or more of Build, Deploy, Operate"));
        }
        if ev.fp_schemes.is_empty() || ev.fp_schemes.iter().any(|s| s.is_empty()) {
            return Err(bad(pk, "evaluates.fp_schemes", "one or more non-empty fingerprint schemes"));
        }
        if let Some(k) = &ev.kinds {
            if k.is_empty() || k.iter().any(|s| !KINDS.contains(&s.as_str())) {
                return Err(bad(pk, "evaluates.kinds", "one or more of issue, change"));
            }
        }
        if !a.owner.as_deref().is_some_and(is_hex64) {
            return Err(bad(pk, "owner", "an evaluator has an owner: a person or steward public key"));
        }
        if a.expires_at.is_none() {
            return Err(bad(pk, "expires_at", "an evaluator key expires"));
        }
    }
    Ok(())
}

/// The registry rules beyond the shape, at a `project.policy_set` received at `received_at`: an
/// evaluator's owner is a person or steward of the same registry, and its expiry is at most
/// `max_ttl_s` away.
pub fn check_registry_rules(actors: &BTreeMap<String, Actor>, e: &EvaluatorPolicy, received_at: u64) -> Result<(), Rejected> {
    for (pk, a) in actors.iter().filter(|(_, a)| a.role == EVALUATOR_ROLE) {
        let owner = a.owner.as_deref().unwrap_or("");
        if !actors.get(owner).is_some_and(|o| o.role == "person" || o.role == "steward") {
            return Err(bad(pk, "owner", "the owner is a person or steward key of this registry"));
        }
        let exp = a.expires_at.unwrap_or(u64::MAX);
        if exp > received_at.saturating_add(e.max_ttl_s) {
            return Err(rej(RejectReason::InvalidValue, json!({"actor": pk, "field": "expires_at", "expires_at": exp, "max": received_at.saturating_add(e.max_ttl_s), "hint": "at most evaluator.max_ttl_s after this policy_set"})));
        }
    }
    Ok(())
}

fn out_of_scope(what: &str, allowed: &[String], got: &str) -> Rejected {
    rej(RejectReason::EvaluatorOutOfScope, json!({"what": what, "allowed": allowed, "got": got}))
}

/// The scope and `sha` checks for a write by an evaluator key on node `n` (its repository is step
/// 5's check).
pub fn check_write(actor: &Actor, p: &Payload, n: &NodeState) -> Result<(), Rejected> {
    let Some(ev) = &actor.evaluates else { return Err(rej(RejectReason::RoleNotAllowed, json!({"role": actor.role, "hint": "an evaluator without its scope signs nothing"}))) };
    let kinds: Vec<String> = ev.kinds.clone().unwrap_or_else(|| KINDS.iter().map(|s| s.to_string()).collect());
    let sha = match p {
        Payload::EvidenceAttached(e) => {
            if !ev.run_stages.contains(&e.stage) {
                return Err(out_of_scope("run_stage", &ev.run_stages, &e.stage));
            }
            &e.sha
        }
        Payload::FindingsSeen(f) => {
            if !ev.fp_schemes.contains(&f.fp_scheme) {
                return Err(out_of_scope("fp_scheme", &ev.fp_schemes, &f.fp_scheme));
            }
            &f.sha
        }
        _ => return Ok(()), // the who rows refuse every other type
    };
    if !kinds.contains(&n.kind) {
        return Err(out_of_scope("kind", &kinds, &n.kind));
    }
    if sha.as_deref().is_none_or(str::is_empty) {
        return Err(rej(RejectReason::InvalidValue, json!({"field": "sha", "hint": "an evaluator's run names its commit"})));
    }
    Ok(())
}

/// The run id of an evidence payload.
pub fn run_id(p: &Payload) -> Option<&str> {
    match p {
        Payload::EvidenceAttached(e) => Some(&e.run_id),
        Payload::FindingsSeen(f) => Some(&f.run_id),
        _ => None,
    }
}

/// On node `n`, the run's signer is the key that opened its `run_id`; a run with no recorded
/// signer (folded before the route) was the system's.
pub fn check_run_signer(n: &NodeState, run_id: &str, signer: &str, system: Option<&str>) -> Result<(), Rejected> {
    let Some(run) = n.runs.get(run_id) else { return Ok(()) };
    let run_signer = match (&run.signer, system) {
        (Some(s), _) => s.as_str(),
        (None, Some(sys)) => sys,
        (None, None) => return Ok(()),
    };
    if run_signer != signer {
        return Err(rej(RejectReason::RunSignerMismatch, json!({"run_id": run_id, "run_signer": run_signer, "signer": signer})));
    }
    Ok(())
}

/// Whether a run counts toward a close or a reopen: always with the route off; with it on, when
/// its signer, in the registry in force at `at`, is `system` or an evaluator at a counting stage.
pub fn counts(policy: &Policy, registry_at: &Registry, run: &RunObs) -> bool {
    let Some(e) = &policy.evaluator else { return true };
    let Some(signer) = &run.signer else { return true };
    match registry_at.get(signer) {
        Some(a) if a.role == "system" => true,
        Some(a) if a.role == EVALUATOR_ROLE => e.counting_stages.contains(&a.stage),
        _ => false,
    }
}

/// Each run records its signer and whether it counts: with the route on, each run of a node view
/// gains `counts` ([`counts`] in the registry in force at the seq that paired the run, or its first
/// seq while unpaired: the seq the close rule reads). `versions` are
/// the registry versions in append order, the configured policy's from seq 1 first. Nothing
/// changes with the route off, or for a value without `runs`.
pub fn annotate_counts(policy: &Policy, versions: &[(u64, crate::signed::Registry)], view: &mut Value) {
    if policy.evaluator.is_none() || versions.is_empty() {
        return;
    }
    let Some(runs) = view.get_mut("runs").and_then(Value::as_object_mut) else { return };
    for r in runs.values_mut() {
        let Ok(run) = serde_json::from_value::<RunObs>(r.clone()) else { continue };
        let at = run.paired_seq.unwrap_or(run.first_seq);
        let c = counts(policy, crate::work::state::pick_registry(versions.iter(), at), &run);
        if let Some(o) = r.as_object_mut() {
            o.insert("counts".into(), json!(c));
        }
    }
}

/// [`annotate_counts`] for a `context(node)` bundle: its `node` view, and each `evidence_slice`
/// entry from the run it names.
pub fn annotate_context_counts(policy: &Policy, versions: &[(u64, crate::signed::Registry)], ctx: &mut Value) {
    if policy.evaluator.is_none() {
        return;
    }
    let Some(node) = ctx.get_mut("node") else { return };
    annotate_counts(policy, versions, node);
    let by_run: std::collections::BTreeMap<String, Value> = node
        .get("runs")
        .and_then(Value::as_object)
        .map(|m| m.iter().filter_map(|(k, r)| r.get("counts").map(|c| (k.clone(), c.clone()))).collect())
        .unwrap_or_default();
    if let Some(slice) = ctx.get_mut("evidence_slice").and_then(Value::as_array_mut) {
        for e in slice {
            if let Some(c) = e.get("run_id").and_then(Value::as_str).and_then(|r| by_run.get(r)).cloned() {
                if let Some(o) = e.as_object_mut() {
                    o.insert("counts".into(), c);
                }
            }
        }
    }
}

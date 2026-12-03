//! sharedcontext/1.2, closing on release and hotfix branches.
//!
//! **Behind a switch, off by default.** The switch is the policy file's
//! `close.issue.release_lines` section. Off, the log answers as before the build: a top-level `vcs`
//! on `findings.seen` or `evidence.attached` is `unknown_field`, runs fold without it, and the
//! close rule checks no branch.
//!
//! With it on:
//! - **`vcs`** (the run's place in history) is a field of both events of a run, the same value on
//!   both. Admission checks its shape, `on_default` against `merge_base` and the run's `sha`,
//!   `default_branch` against the project's for the node's repository, and `repo` against the
//!   node's (required in a multi-repo project). A bad `vcs` is `invalid_value`; no new reject.
//! - **The close rule** (mode `await_merge_back`, or `default_only`): a run without `vcs` never
//!   closes (`no_vcs`); only a run on the default branch closes; a run on a line ref
//!   records the line and answers `line_fixed_awaiting_merge_back`; any other ref answers
//!   `ref_not_qualifying`; with `close_requires_on_default` a commit not on the default branch
//!   answers `not_on_default`. `node.closed.evidence.vcs` carries the closing run's `vcs`.
//! - **Line records** (`lines{}` on the node, in the canonical projection): a qualifying
//!   line run sets its line `fixed` (every covered fingerprint gone) or `affected`; a default run
//!   that `contains` a line fix and still sees a covered fingerprint sets that line
//!   `lost_on_default`. Derived by the fold from the runs' own events, never signed. A line in
//!   `lines_ended` is ignored; a run that predates the last reopen counts for nothing.
//! - **Reopen scope**: `any` reopens as today; `default_and_fixed_lines` reopens only on a
//!   default run, or on a run of a line whose record was `fixed`.
//!
//! **Not built:** mode `provisional` and its `merge_back_days` and `merge_back_missing` cause; the
//! policy refuses them (`await_merge_back` was chosen instead). The TypeScript
//! fold computes `lines{}` too (`tools-node/fold-ts`, `test-release-lines.ts`).

use crate::work::fold::NodeState;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The policy section's name, in `close.issue`.
pub const SECTION: &str = "release_lines";

/// `Contains`: an earlier line fix that this commit contains.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Contains {
    #[serde(default)]
    pub sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    #[serde(default)]
    pub by: String,
}

/// `Vcs`: the run's place in history (lenient here, so a newer minor's log folds; admission
/// refuses unknown fields with the switch on).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Vcs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, rename = "ref")]
    pub ref_: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    #[serde(default)]
    pub default_branch: String,
    #[serde(default)]
    pub default_head: String,
    #[serde(default)]
    pub merge_base: String,
    #[serde(default)]
    pub on_default: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contains: Vec<Contains>,
}

/// The policy file's `close.issue.release_lines`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseLines {
    /// `await_merge_back` or `default_only`; `provisional` is not built
    pub mode: String,
    /// refs whose runs count for a line (`refs/heads/release/**`); `**` matches any rest
    #[serde(default = "default_line_refs")]
    pub line_refs: Vec<String>,
    /// which runs on a line ref count: `none` (no tag), `rc`, `release`
    #[serde(default = "default_tag_kinds")]
    pub line_tag_kinds: Vec<String>,
    /// a close needs `vcs.on_default`
    #[serde(default = "yes")]
    pub close_requires_on_default: bool,
    /// `any` (today) or `default_and_fixed_lines`
    #[serde(default = "default_reopen_scope")]
    pub reopen_scope: String,
    /// mode `provisional` only: refused while that mode is not built
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_back_days: Option<u64>,
    /// lines no longer supported: their runs count for nothing and they leave the node's view
    #[serde(default)]
    pub lines_ended: Vec<String>,
}

fn default_line_refs() -> Vec<String> {
    vec!["refs/heads/release/**".into()]
}
fn default_tag_kinds() -> Vec<String> {
    vec!["none".into(), "rc".into(), "release".into()]
}
fn yes() -> bool {
    true
}
fn default_reopen_scope() -> String {
    "any".into()
}

pub const MODES: &[&str] = &["await_merge_back", "default_only"];
pub const REOPEN_SCOPES: &[&str] = &["any", "default_and_fixed_lines"];
pub const TAG_KINDS: &[&str] = &["none", "rc", "release"];

impl ReleaseLines {
    /// The policy load check; the text names only schema words, never input.
    pub fn check(&self) -> Result<(), String> {
        if self.mode == "provisional" {
            return Err("close.issue.release_lines.mode provisional is not built (await_merge_back was chosen instead)".into());
        }
        if !MODES.contains(&self.mode.as_str()) {
            return Err("close.issue.release_lines.mode: await_merge_back or default_only".into());
        }
        if self.merge_back_days.is_some() {
            return Err("close.issue.release_lines.merge_back_days belongs to mode provisional, which is not built".into());
        }
        if self.line_refs.iter().any(|r| !r.starts_with("refs/heads/") || r.len() <= "refs/heads/".len()) {
            return Err("close.issue.release_lines.line_refs: full branch refs (refs/heads/...)".into());
        }
        if self.line_tag_kinds.iter().any(|k| !TAG_KINDS.contains(&k.as_str())) {
            return Err("close.issue.release_lines.line_tag_kinds: none, rc or release".into());
        }
        if !REOPEN_SCOPES.contains(&self.reopen_scope.as_str()) {
            return Err("close.issue.release_lines.reopen_scope: any or default_and_fixed_lines".into());
        }
        if self.lines_ended.iter().any(|l| l.is_empty()) {
            return Err("close.issue.release_lines.lines_ended: non-empty line names".into());
        }
        Ok(())
    }
}

/// What the fold needs to record lines: the section, and the issue close rule's stage, coverage
/// and confidence (a line run is checked as a closing run would be).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LineParams {
    pub lines: ReleaseLines,
    pub stages: Vec<String>,
    pub coverage: Vec<String>,
    pub confidence: Vec<String>,
}

/// One line's record on a node (`lines{}`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LineRecord {
    /// `fixed` · `affected` · `lost_on_default`
    pub status: String,
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(rename = "ref")]
    pub ref_: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_kind: Option<String>,
    pub stage: String,
    pub seq: u64,
    /// the status before the run that last wrote this record (for the reopen scope's "a line whose
    /// record was fixed"); absent on a line's first record
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
}

/// `pattern` matches `r`: exact, or a prefix ending in `/**` (any rest, at least one segment).
pub fn ref_matches(pattern: &str, r: &str) -> bool {
    match pattern.strip_suffix("**") {
        Some(prefix) => r.len() > prefix.len() && r.starts_with(prefix),
        None => pattern == r,
    }
}

/// The run is on the default branch: no line, and its ref is that branch.
pub fn is_default_run(v: &Vcs) -> bool {
    v.line.is_none() && v.ref_ == format!("refs/heads/{}", v.default_branch)
}

/// The run counts for a line: it names one, its ref is a line ref, and its tag kind is listed.
pub fn line_of<'a>(p: &ReleaseLines, v: &'a Vcs) -> Option<&'a str> {
    let line = v.line.as_deref()?;
    let kind = v.tag_kind.as_deref().unwrap_or("none");
    (p.line_refs.iter().any(|pat| ref_matches(pat, &v.ref_)) && p.line_tag_kinds.iter().any(|k| k == kind)).then_some(line)
}

/// The run's line is no longer supported.
pub fn ended(p: &ReleaseLines, v: &Vcs) -> bool {
    v.line.as_deref().is_some_and(|l| p.lines_ended.iter().any(|e| e == l))
}

fn is_sha(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The `vcs` object's own shape (the contract schema's `Vcs`), and `on_default` against
/// `merge_base` and the run's `sha`. `Err(detail)` for `invalid_value`.
pub fn check_vcs(v: &Value, sha: Option<&str>) -> Result<Vcs, Value> {
    const FIELDS: &[&str] = &["repo", "ref", "tag", "tag_kind", "line", "default_branch", "default_head", "merge_base", "on_default", "contains"];
    let o = v.as_object().ok_or_else(|| json!({"field": "vcs", "hint": "an object"}))?;
    for req in ["ref", "default_branch", "default_head", "merge_base", "on_default"] {
        if o.get(req).is_none_or(Value::is_null) {
            return Err(json!({"field": format!("vcs.{req}"), "hint": "required"}));
        }
    }
    if let Some(k) = o.keys().find(|k| !FIELDS.contains(&k.as_str())) {
        return Err(json!({"field": format!("vcs.{k}"), "hint": "not a field of vcs"}));
    }
    let x: Vcs = serde_json::from_value(v.clone()).map_err(|_| json!({"field": "vcs", "hint": "the types of the contract's Vcs"}))?;
    let bad = |f: &str, hint: &str| Err(json!({"field": format!("vcs.{f}"), "hint": hint}));
    if !x.ref_.starts_with("refs/heads/") || x.ref_.len() <= "refs/heads/".len() {
        return bad("ref", "a full branch ref (refs/heads/...)");
    }
    if x.tag.as_deref().is_some_and(|t| !t.starts_with("refs/tags/") || t.len() <= "refs/tags/".len()) {
        return bad("tag", "a full tag ref (refs/tags/...)");
    }
    if x.tag_kind.as_deref().is_some_and(|k| k != "rc" && k != "release") {
        return bad("tag_kind", "rc, release or null");
    }
    if x.line.as_deref() == Some("") || x.default_branch.is_empty() {
        return bad("line", "non-empty, or null on the default branch");
    }
    if let Some(r) = &x.repo {
        if !crate::work::multirepo::is_repo_key(r) {
            return bad("repo", "a lower-case repo key host/owner/name");
        }
    }
    for (f, s) in [("default_head", &x.default_head), ("merge_base", &x.merge_base)] {
        if !is_sha(s) {
            return bad(f, "a lower-case hex commit id");
        }
    }
    for c in &x.contains {
        if !is_sha(&c.sha) || (c.by != "ancestry" && c.by != "patch_id") || c.line.as_deref() == Some("") {
            return bad("contains", "{sha, line?, by: ancestry | patch_id}");
        }
    }
    let Some(sha) = sha else { return bad("on_default", "the run names no sha to check it against") };
    if x.on_default != (x.merge_base == sha) {
        return Err(json!({"field": "vcs.on_default", "hint": "true exactly when merge_base equals the run's sha", "on_default": x.on_default}));
    }
    Ok(x)
}

/// The unknown fields of a `vcs` (a path each), for the unknown-field check with the switch on.
pub fn unknown_vcs_fields(content: &str) -> Vec<String> {
    const FIELDS: &[&str] = &["repo", "ref", "tag", "tag_kind", "line", "default_branch", "default_head", "merge_base", "on_default", "contains"];
    let Ok(v) = serde_json::from_str::<Value>(content) else { return vec![] };
    let mut out = vec![];
    if let Some(o) = v.get("vcs").and_then(Value::as_object) {
        out.extend(o.keys().filter(|k| !FIELDS.contains(&k.as_str())).map(|k| format!("vcs.{k}")));
        for c in o.get("contains").and_then(Value::as_array).into_iter().flatten() {
            if let Some(co) = c.as_object() {
                out.extend(co.keys().filter(|k| !["sha", "line", "by"].contains(&k.as_str())).map(|k| format!("vcs.contains.{k}")));
            }
        }
    }
    out
}

/// The fold's step when a run of `n` pairs (both events in): record its line, or a lost line fix.
pub fn on_paired(lp: &LineParams, n: &mut NodeState, run_id: &str, seq: u64) {
    let Some(run) = n.runs.get(run_id) else { return };
    let Some(v) = run.vcs.clone() else { return };
    let Some(evd) = run.evidence.clone() else { return };
    if ended(&lp.lines, &v) {
        return; // an ended line's runs count for nothing
    }
    // a run that predates the last reopen counts for nothing, unless it is the run
    // that reopened (its own regression is what it reports)
    if n.reopens.last().is_some_and(|r| run.first_seq <= r.seq && r.run_id.as_deref() != Some(run_id)) {
        return;
    }
    let qualifies = run.fp_scheme.is_some() && run.fp_scheme == n.fp_scheme && lp.stages.contains(&evd.stage) && lp.coverage.contains(&evd.coverage) && lp.confidence.contains(&evd.confidence);
    if !qualifies || n.covers.is_empty() {
        return;
    }
    let all_gone = n.covers.iter().all(|fp| run.gone.contains(fp));
    let any_seen = n.covers.iter().any(|fp| run.seen.contains(fp));
    if let Some(line) = line_of(&lp.lines, &v) {
        if lp.lines.mode == "default_only" {
            return;
        }
        let previous = n.lines.get(line).map(|r| r.status.clone());
        let status = if all_gone { "fixed" } else { "affected" };
        n.lines.insert(line.to_string(), LineRecord { status: status.into(), run_id: run_id.into(), sha: run.sha.clone(), ref_: v.ref_.clone(), tag: v.tag.clone(), tag_kind: v.tag_kind.clone(), stage: evd.stage.clone(), seq, previous });
    } else if is_default_run(&v) && any_seen {
        // a default run that contains a line fix and still sees a covered fingerprint: the
        // merge-back lost the fix
        let lost: Vec<String> = n
            .lines
            .iter()
            .filter(|(l, r)| r.status == "fixed" && v.contains.iter().any(|c| r.sha.as_deref() == Some(c.sha.as_str()) && c.line.as_deref().is_none_or(|cl| cl == l.as_str())))
            .map(|(l, _)| l.clone())
            .collect();
        for l in lost {
            if let Some(r) = n.lines.get_mut(&l) {
                r.previous = Some(r.status.clone());
                r.status = "lost_on_default".into();
            }
        }
    }
}

/// The close rule's release-line checks for a run that otherwise closes.
pub fn close_check(p: &ReleaseLines, run_vcs: Option<&Vcs>, run_id: &str) -> Result<(), Value> {
    let Some(v) = run_vcs else {
        return Err(json!({"unmet": "no_vcs", "run_id": run_id, "hint": "with release_lines set, a run must say where it ran (never pass by absence)"}));
    };
    if ended(p, v) {
        return Err(json!({"unmet": "ref_not_qualifying", "ref": v.ref_, "line": v.line, "hint": "the line has ended"}));
    }
    if is_default_run(v) {
        if p.close_requires_on_default && !v.on_default {
            return Err(json!({"unmet": "not_on_default", "ref": v.ref_, "merge_base": v.merge_base}));
        }
        return Ok(());
    }
    if p.close_requires_on_default && !v.on_default {
        return Err(json!({"unmet": "not_on_default", "ref": v.ref_, "merge_base": v.merge_base}));
    }
    match line_of(p, v) {
        Some(line) if p.mode == "await_merge_back" => Err(json!({"unmet": "line_fixed_awaiting_merge_back", "line": line, "ref": v.ref_, "hint": "the issue closes on the first default-branch run after the merge-back"})),
        _ => Err(json!({"unmet": "ref_not_qualifying", "ref": v.ref_, "hint": "only a run on the default branch closes an issue"})),
    }
}

/// The reopen scope: may this run reopen a done issue? `any`: yes. `default_and_fixed_lines`: a
/// default run, or a run on a line whose record was `fixed` before the run (a run with no `vcs`
/// reopens as today: a regression signal is never dropped for want of a field).
pub fn may_reopen(p: &ReleaseLines, n: &NodeState, run_id: &str, run_vcs: Option<&Vcs>) -> bool {
    let Some(v) = run_vcs else { return true };
    if ended(p, v) {
        return false;
    }
    if p.reopen_scope == "any" || is_default_run(v) {
        return true;
    }
    let Some(line) = line_of(p, v) else { return false };
    match n.lines.get(line) {
        Some(r) if r.run_id == run_id => r.previous.as_deref() == Some("fixed"),
        Some(r) => r.status == "fixed",
        None => false,
    }
}

/// The project's default branch for `node`'s repository (its own, or the primary's).
pub fn project_default_branch(project: Option<&crate::work::fold::ProjectInfo>, node_repo: Option<&crate::work::types::Repo>) -> Option<String> {
    let p = project?;
    let repos = p.repo_list();
    match node_repo {
        Some(r) => repos.iter().find(|x| x.key() == r.key()).and_then(|x| x.default_branch.clone()).or_else(|| p.default_branch.clone()),
        None => repos.first().and_then(|x| x.default_branch.clone()).or_else(|| p.default_branch.clone()),
    }
}

/// `lines{}` without the ended lines (the node's view).
pub fn view_lines(p: &ReleaseLines, lines: &BTreeMap<String, LineRecord>) -> BTreeMap<String, LineRecord> {
    lines.iter().filter(|(l, _)| !p.lines_ended.iter().any(|e| e == *l)).map(|(l, r)| (l.clone(), r.clone())).collect()
}

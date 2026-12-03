//! The execution vocabulary: an additive minor of sharedcontext/1. One small, strategy-neutral
//! vocabulary, so every execution strategy writes the same events: `run.planned`, `run.decided`,
//! `attempt.started`, `attempt.ended`, the `lesson` note layer and the `visibility` mark.
//!
//! **Behind a switch, off by default.** The policy file's `execution.vocabulary` turns it on for a
//! log. Off, the log answers exactly as before the build: the four types are `unknown_type`, the
//! `lesson` layer `invalid_value`, the `lesson` and `visibility` fields `unknown_field`. The fold is
//! a reader and folds them whenever they are in the log.
//!
//! **Kept apart from the 1.0 tables.** The types are not in `types::KNOWN_TYPES` or
//! `content-fields.json`, and `types::NoteAdded` keeps 1.0's shape: the contract check
//! compares the code with sharedcontext/1.0 plus the 1.1 delta, and the contract moves these
//! definitions into its content schema only when the build is recorded there.
//!
//! - A **run** is the execution under one claim, named by the event id of its `claim.taken`. A
//!   **step** is one batch of the plan; a run with no plan has one step, `main`. A **round** counts
//!   a step's tries within the run.
//! - The run's state lives on its root node (the claim's node) in `NodeState::exec_runs`; a node a
//!   decision names keeps `exec_refs[run] = root`. Both are left out of the node view and so of
//!   the canonical snapshot; the reads [`claim_state`] and [`run_events`] are views over
//!   them and over the nodes' events.

use crate::work::fold::NodeState;
use crate::work::log::{rej, Rejected};
use crate::work::types::{Blob, SessionRef, NOTE_LAYERS};
use crate::work::verify::RejectReason;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const RUN_PLANNED: &str = "run.planned";
pub const RUN_DECIDED: &str = "run.decided";
pub const ATTEMPT_STARTED: &str = "attempt.started";
pub const ATTEMPT_ENDED: &str = "attempt.ended";
/// The four types, in the order a run writes them.
pub const EXECUTION_TYPES: [&str; 4] = [RUN_PLANNED, RUN_DECIDED, ATTEMPT_STARTED, ATTEMPT_ENDED];
/// The built-in `who` row of the four types (a policy that names a row is used as written).
pub const EXECUTION_ROLES: &[&str] = &["agent", "person", "steward"];
pub const LESSON_LAYER: &str = "lesson";
pub const MAIN_STEP: &str = "main";
pub const ACTIONS: &[&str] = &["assign", "skip", "stop"];
pub const OUTCOMES: &[&str] = &["completed", "failed", "budget_exceeded", "cancelled", "abandoned"];
pub const VISIBILITIES: &[&str] = &["agent", "human"];

const MAX_STRATEGY_NAME: usize = 64;
const MAX_RULE: usize = 128;
const MAX_WHY_TEXT: usize = 1024;
const MAX_REASON: usize = 256;
const MAX_GUIDANCE: usize = 2048;
const MAX_OBSERVATION: usize = 2048;
const MAX_STEP_ID: usize = 64;

pub fn is_execution_type(x: &str) -> bool {
    EXECUTION_TYPES.contains(&x)
}

/// The built-in `allowed_on_closed` rows of the minor: a job can end after its node closed, and a
/// lesson can be learnt after the close.
pub fn allowed_on_closed(x: &str, layer: Option<&str>) -> bool {
    x == ATTEMPT_ENDED || (x == "note.added" && layer == Some(LESSON_LAYER))
}

// ---- payloads ----------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Strategy {
    pub name: String,
    pub digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanStep {
    pub step: String,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Why {
    pub rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunPlanned {
    pub run: String,
    pub strategy: Strategy,
    pub plan: Blob,
    pub steps: Vec<PlanStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunDecided {
    pub run: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub why: Why,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttemptStarted {
    pub run: String,
    pub claim: String,
    pub step: String,
    pub round: u64,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttemptEnded {
    pub run: String,
    pub step: String,
    pub round: u64,
    pub started: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<Blob>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LessonScope {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LessonEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lesson {
    pub guidance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<LessonScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<LessonEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
}

/// The two fields the minor adds to `note.added`, read beside `types::NoteAdded` (which keeps
/// 1.0's shape, so the contract check is unchanged).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NoteExtras {
    #[serde(default)]
    pub lesson: Option<Lesson>,
    #[serde(default)]
    pub visibility: Option<String>,
}

/// The field names the minor adds to `note.added`.
pub const NOTE_FIELDS: &[&str] = &["lesson", "visibility"];

#[derive(Clone, Debug, PartialEq)]
pub enum ExecPayload {
    Planned(RunPlanned),
    Decided(RunDecided),
    Started(AttemptStarted),
    Ended(AttemptEnded),
}

impl ExecPayload {
    pub fn run(&self) -> &str {
        match self {
            ExecPayload::Planned(p) => &p.run,
            ExecPayload::Decided(p) => &p.run,
            ExecPayload::Started(p) => &p.run,
            ExecPayload::Ended(p) => &p.run,
        }
    }
    pub fn visibility(&self) -> Option<&str> {
        match self {
            ExecPayload::Planned(p) => p.visibility.as_deref(),
            ExecPayload::Decided(p) => p.visibility.as_deref(),
            ExecPayload::Started(p) => p.visibility.as_deref(),
            ExecPayload::Ended(p) => p.visibility.as_deref(),
        }
    }
}

/// Parse the content of an execution type; `Err` holds serde's message (`bad_payload`).
pub fn parse(x: &str, content: &str) -> Result<ExecPayload, String> {
    fn p<T: serde::de::DeserializeOwned>(c: &str) -> Result<T, String> {
        serde_json::from_str(c).map_err(|e| e.to_string())
    }
    match x {
        RUN_PLANNED => p(content).map(ExecPayload::Planned),
        RUN_DECIDED => p(content).map(ExecPayload::Decided),
        ATTEMPT_STARTED => p(content).map(ExecPayload::Started),
        ATTEMPT_ENDED => p(content).map(ExecPayload::Ended),
        other => Err(format!("`{other}` is not an execution type")),
    }
}

/// The unknown keys of an execution type's content, top level and nested, as paths (unknown fields
/// are refused at every level, as for every other type).
pub fn unknown_fields(x: &str, content: &str) -> Vec<String> {
    use crate::work::types::unknown_fields_for as u;
    match x {
        RUN_PLANNED => u::<RunPlanned>(content),
        RUN_DECIDED => u::<RunDecided>(content),
        ATTEMPT_STARTED => u::<AttemptStarted>(content),
        ATTEMPT_ENDED => u::<AttemptEnded>(content),
        _ => vec![],
    }
}

/// With the switch on, `note.added`'s unknown fields: 1.0's check without the two fields the minor
/// adds, plus the unknown keys inside `lesson` (by path).
pub fn note_unknown_fields(content: &str) -> Vec<String> {
    let mut out: Vec<String> = crate::work::types::unknown_content_fields("note.added", content).into_iter().filter(|f| !NOTE_FIELDS.contains(&f.as_str()) && !f.starts_with("lesson.")).collect();
    if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(content) {
        if let Some(l @ Value::Object(_)) = m.get("lesson") {
            let s = serde_json::to_string(l).unwrap_or_default();
            out.extend(crate::work::types::unknown_fields_for::<Lesson>(&s).into_iter().map(|f| format!("lesson.{f}")));
        }
    }
    out.sort();
    out.dedup();
    out
}

// ---- shape (what the schema decides) -----------------------------------------------------------

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").map(is_hex64).unwrap_or(false)
}

fn is_step_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_STEP_ID && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn bad(field: &str, value: impl Serialize, hint: &str) -> Rejected {
    rej(RejectReason::InvalidValue, json!({"field": field, "value": value, "hint": hint}))
}

fn event_id(field: &str, v: &str) -> Result<(), Rejected> {
    if is_hex64(v) {
        Ok(())
    } else {
        Err(bad(field, v, "an event id: 64 lower-case hex"))
    }
}

fn digest(field: &str, v: &str) -> Result<(), Rejected> {
    if is_digest(v) {
        Ok(())
    } else {
        Err(bad(field, v, "bytes by digest: sha256:<64 lower-case hex>"))
    }
}

fn step_id(field: &str, v: &str) -> Result<(), Rejected> {
    if is_step_id(v) {
        Ok(())
    } else {
        Err(bad(field, v, "a step id: 1 to 64 of A-Z a-z 0-9 . _ : -"))
    }
}

fn round(field: &str, r: u64) -> Result<(), Rejected> {
    if r >= 1 {
        Ok(())
    } else {
        Err(bad(field, r, "rounds count from 1"))
    }
}

fn visibility(v: Option<&str>) -> Result<(), Rejected> {
    match v {
        Some(s) if !VISIBILITIES.contains(&s) => Err(bad("visibility", s, "agent or human")),
        _ => Ok(()),
    }
}

fn text(field: &str, v: &str, min: usize, max: usize) -> Result<(), Rejected> {
    let n = v.chars().count();
    if n < min || n > max {
        return Err(bad(field, n, &format!("{min} to {max} characters")));
    }
    Ok(())
}

/// The value rules the schema states for an execution type (digests, ids, rounds, the action's
/// fields, the outcome list); admission only, like `multirepo::check_shape`.
pub fn check_shape(p: &ExecPayload) -> Result<(), Rejected> {
    event_id("run", p.run())?;
    visibility(p.visibility())?;
    match p {
        ExecPayload::Planned(p) => {
            text("strategy.name", &p.strategy.name, 1, MAX_STRATEGY_NAME)?;
            digest("strategy.digest", &p.strategy.digest)?;
            digest("plan.digest", &p.plan.digest)?;
            if p.steps.is_empty() {
                return Err(bad("steps", 0, "a plan has at least one step"));
            }
            for (i, s) in p.steps.iter().enumerate() {
                step_id(&format!("steps[{i}].step"), &s.step)?;
                digest(&format!("steps[{i}].digest"), &s.digest)?;
                for a in &s.after {
                    step_id(&format!("steps[{i}].after"), a)?;
                }
            }
            if let Some(s) = &p.supersedes {
                event_id("supersedes", s)?;
            }
        }
        ExecPayload::Decided(p) => {
            if !ACTIONS.contains(&p.action.as_str()) {
                return Err(bad("action", &p.action, "assign, skip or stop (a retry is an assign with a higher round)"));
            }
            text("why.rule", &p.why.rule, 1, MAX_RULE)?;
            if let Some(i) = &p.why.inputs {
                digest("why.inputs", i)?;
            }
            if let Some(t) = &p.why.text {
                text("why.text", t, 0, MAX_WHY_TEXT)?;
            }
            if let Some(s) = &p.step {
                step_id("step", s)?;
            }
            match p.action.as_str() {
                "assign" => {
                    for (f, present) in [("step", p.step.is_some()), ("round", p.round.is_some()), ("to", p.to.is_some()), ("node", p.node.as_deref().is_some_and(|n| !n.is_empty()))] {
                        if !present {
                            return Err(bad(f, Value::Null, "assign names the step, the round, the assignee and the node"));
                        }
                    }
                    round("round", p.round.unwrap_or(0))?;
                    let to = p.to.as_deref().unwrap_or("");
                    if !is_hex64(to) {
                        return Err(bad("to", to, "an x-only public key: 64 lower-case hex"));
                    }
                }
                other => {
                    if other == "skip" && p.step.is_none() {
                        return Err(bad("step", Value::Null, "skip names the step"));
                    }
                    if p.to.is_some() || p.round.is_some() {
                        return Err(bad(if p.to.is_some() { "to" } else { "round" }, Value::Null, "only assign has an assignee and a round"));
                    }
                }
            }
        }
        ExecPayload::Started(p) => {
            event_id("claim", &p.claim)?;
            event_id("decision", &p.decision)?;
            step_id("step", &p.step)?;
            round("round", p.round)?;
        }
        ExecPayload::Ended(p) => {
            event_id("started", &p.started)?;
            step_id("step", &p.step)?;
            round("round", p.round)?;
            if !OUTCOMES.contains(&p.outcome.as_str()) {
                return Err(bad("outcome", &p.outcome, "completed, failed, budget_exceeded, cancelled or abandoned"));
            }
            if let Some(r) = &p.record {
                digest("record.digest", &r.digest)?;
            }
            for r in &p.reasons {
                if r.chars().count() > MAX_REASON {
                    return Err(bad("reasons", r.chars().count(), "a reason is at most 256 characters"));
                }
            }
        }
    }
    Ok(())
}

/// With the switch on, `note.added`'s value rules for the minor: the `lesson` layer carries its
/// lesson, a lesson only on that layer, its guidance, evidence that names something, and the mark.
pub fn check_note(layer: &str, extras: &NoteExtras) -> Result<(), Rejected> {
    visibility(extras.visibility.as_deref())?;
    match (layer == LESSON_LAYER, &extras.lesson) {
        (true, None) => return Err(bad("lesson", Value::Null, "a lesson note carries its lesson")),
        (false, Some(_)) => return Err(bad("lesson", layer, "a lesson only on the lesson layer")),
        _ => {}
    }
    if let Some(l) = &extras.lesson {
        text("lesson.guidance", &l.guidance, 1, MAX_GUIDANCE)?;
        if let Some(o) = &l.observation {
            text("lesson.observation", o, 0, MAX_OBSERVATION)?;
        }
        for (i, e) in l.evidence.iter().enumerate() {
            if e.event.is_none() && e.record.is_none() {
                return Err(bad(&format!("lesson.evidence[{i}]"), Value::Null, "evidence names an event, a record, or both"));
            }
            if let Some(ev) = &e.event {
                event_id(&format!("lesson.evidence[{i}].event"), ev)?;
            }
            if let Some(r) = &e.record {
                digest(&format!("lesson.evidence[{i}].record"), r)?;
            }
        }
        if let Some(r) = &l.run {
            event_id("lesson.run", r)?;
        }
    }
    Ok(())
}

/// The note layers the log accepts: 1.0's, plus `lesson` with the switch on.
pub fn note_layer_ok(layer: &str, on: bool) -> bool {
    NOTE_LAYERS.contains(&layer) || (on && layer == LESSON_LAYER)
}

/// The admission answer for the content of a `note.added` or an execution type, without a log:
/// the field check, the parse and the shape rules, with the switch on or off (the log's step 2 for
/// one payload). Used by the contract's cases test; the log runs the same functions.
pub fn admit(x: &str, content: &str, on: bool) -> Result<(), RejectReason> {
    if is_execution_type(x) {
        if !on {
            return Err(RejectReason::UnknownType);
        }
        if !unknown_fields(x, content).is_empty() {
            return Err(RejectReason::UnknownField);
        }
        let p = parse(x, content).map_err(|_| RejectReason::BadPayload)?;
        return check_shape(&p).map_err(|r| r.reason);
    }
    if x != "note.added" {
        return Ok(());
    }
    let unknown = if on { note_unknown_fields(content) } else { crate::work::types::unknown_content_fields(x, content) };
    if !unknown.is_empty() {
        return Err(RejectReason::UnknownField);
    }
    let n = match crate::work::types::parse_payload(x, content) {
        Ok(crate::work::types::Payload::NoteAdded(n)) => n,
        _ => return Err(RejectReason::BadPayload),
    };
    if !note_layer_ok(&n.layer, on) {
        return Err(RejectReason::InvalidValue);
    }
    if on {
        let extras: NoteExtras = serde_json::from_str(content).map_err(|_| RejectReason::BadPayload)?;
        check_note(&n.layer, &extras).map_err(|r| r.reason)?;
    }
    Ok(())
}

/// Whether an event is agent-level work: marked `agent`, or unmarked on a type whose
/// default is `agent` (the four types and a `lesson` note). Code-host and tracker projections
/// leave such events out.
pub fn is_agent_level(x: &str, content: &str) -> bool {
    let mark = || serde_json::from_str::<Value>(content).ok().and_then(|v| v.get("visibility").and_then(|m| m.as_str()).map(str::to_string));
    if is_execution_type(x) {
        return mark().as_deref() != Some("human");
    }
    if x == "note.added" {
        let v = serde_json::from_str::<Value>(content).ok();
        let layer = v.as_ref().and_then(|v| v.get("layer")).and_then(|l| l.as_str());
        return match mark().as_deref() {
            Some("agent") => true,
            Some("human") => false,
            _ => layer == Some(LESSON_LAYER),
        };
    }
    false
}

// ---- the run's state (folded on the run's root node) -------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanRef {
    pub event: String,
    pub digest: String,
    /// the plan's step ids, in plan order
    pub steps: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decision {
    pub event: String,
    pub to: String,
    pub node: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Attempt {
    pub started: String,
    pub claim: String,
    pub by: String,
    pub node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<Blob>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecStep {
    #[serde(default)]
    pub last_round: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    /// round → its decision
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub decisions: BTreeMap<u64, Decision>,
    /// round → its attempt
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attempts: BTreeMap<u64, Attempt>,
}

/// One run, folded from its execution events.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecRun {
    /// the run's claimant (the `claim.taken` signer)
    pub claimant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<Strategy>,
    /// the plan in force
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<PlanRef>,
    /// every `run.planned` of the run, in order
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plans: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub steps: BTreeMap<String, ExecStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
    /// the nodes a decision named (for `run_events`)
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub nodes: BTreeSet<String>,
    /// the claims an attempt named (for `run_events`)
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub claims: BTreeSet<String>,
}

impl ExecRun {
    /// Whether `step` is in the plan in force, or `main` for a run with no plan.
    pub fn has_step(&self, step: &str) -> bool {
        match &self.plan {
            Some(p) => p.steps.iter().any(|s| s == step),
            None => step == MAIN_STEP,
        }
    }
    /// The decision an attempt acts on: an `assign` of this step and round naming `to` and `node`.
    pub fn decision(&self, step: &str, round: u64) -> Option<&Decision> {
        self.steps.get(step).and_then(|s| s.decisions.get(&round))
    }
    pub fn attempt(&self, step: &str, round: u64) -> Option<&Attempt> {
        self.steps.get(step).and_then(|s| s.attempts.get(&round))
    }
}

/// The root node of `run` as seen from node `n`: `n` itself when it holds the run, else the node
/// its `exec_refs` names.
pub fn root_of(n: &NodeState, run: &str) -> Option<String> {
    if n.exec_runs.contains_key(run) || n.claim.as_ref().is_some_and(|c| c.claim_event == run) || n.last_claim_end.as_ref().is_some_and(|c| c.claim_event == run) {
        Some(n.id.clone())
    } else {
        n.exec_refs.get(run).cloned()
    }
}

/// The fold of one execution event (`fold::apply`). `node_mut` reaches any node (an attempt on a
/// batch node updates the run on its root). Returns the touched node ids.
pub fn apply<F: crate::work::fold::FoldState + ?Sized>(state: &mut F, ev: &crate::work::envelope::StoredEvent, p: ExecPayload) -> Result<Vec<String>, &'static str> {
    let e = &ev.event;
    let nid = e.node_id().ok_or("missing n tag")?.to_string();
    let run = p.run().to_string();
    let root = {
        let n = state.node_mut(&nid).ok_or("node not found in fold")?;
        match &p {
            ExecPayload::Planned(_) | ExecPayload::Decided(_) => nid.clone(),
            _ => root_of(n, &run).ok_or("the run's root node is not known")?,
        }
    };
    let mut touched = vec![root.clone()];
    let mut back_ref: Option<String> = None;
    {
        let rn = state.node_mut(&root).ok_or("the run's root node is not in the fold")?;
        let r = rn.exec_runs.entry(run.clone()).or_insert_with(|| ExecRun { claimant: e.pubkey.clone(), ..ExecRun::default() });
        match p {
            ExecPayload::Planned(p) => {
                let steps: Vec<String> = p.steps.iter().map(|s| s.step.clone()).collect();
                for s in &steps {
                    r.steps.entry(s.clone()).or_default();
                }
                r.plans.push(e.id.clone());
                r.plan = Some(PlanRef { event: e.id.clone(), digest: p.plan.digest, steps });
                r.strategy = Some(p.strategy);
            }
            ExecPayload::Decided(p) => match p.action.as_str() {
                "assign" => {
                    let (step, round, to, node) = (p.step.unwrap_or_default(), p.round.unwrap_or(0), p.to.unwrap_or_default(), p.node.unwrap_or_default());
                    let s = r.steps.entry(step).or_default();
                    s.last_round = s.last_round.max(round);
                    s.decisions.insert(round, Decision { event: e.id.clone(), to, node: node.clone() });
                    r.nodes.insert(node.clone());
                    if node != root {
                        back_ref = Some(node);
                    }
                }
                "skip" => {
                    r.steps.entry(p.step.unwrap_or_default()).or_default().skipped = Some(e.id.clone());
                }
                _ => r.stopped = Some(e.id.clone()),
            },
            ExecPayload::Started(p) => {
                r.claims.insert(p.claim.clone());
                r.steps.entry(p.step).or_default().attempts.insert(p.round, Attempt { started: e.id.clone(), claim: p.claim, by: e.pubkey.clone(), node: nid.clone(), ended: None, outcome: None, record: None });
            }
            ExecPayload::Ended(p) => {
                if let Some(a) = r.steps.get_mut(&p.step).and_then(|s| s.attempts.get_mut(&p.round)) {
                    a.ended = Some(e.id.clone());
                    a.outcome = Some(p.outcome);
                    a.record = p.record;
                }
            }
        }
    }
    if let Some(node) = back_ref {
        if let Some(bn) = state.node_mut(&node) {
            bn.exec_refs.insert(run, root.clone());
            touched.push(node);
        }
    }
    if nid != root {
        touched.push(nid);
    }
    touched.sort();
    touched.dedup();
    Ok(touched)
}

// ---- the log's rules (what a shape cannot decide) ----------------------------------------------

/// The live claim of `n` must be `claim`, held by `signer`.
fn live_claim_of(n: &NodeState, claim: &str, signer: &str) -> Result<(), Rejected> {
    let c = n.claim.as_ref().ok_or_else(|| rej(RejectReason::NoLiveClaim, json!({"node": n.id, "claim": claim})))?;
    if c.holder != signer {
        return Err(rej(RejectReason::NotClaimant, json!({"holder": c.holder})));
    }
    if c.claim_event != claim {
        return Err(rej(RejectReason::ClaimMismatch, json!({"claim": claim, "live_claim": c.claim_event})));
    }
    Ok(())
}

/// The node lookup the rules need, from the log's view.
pub trait Nodes {
    fn node_state(&self, id: &str) -> Option<NodeState>;
    /// whether `pubkey`'s role at this seq may sign `claim.taken`
    fn may_claim(&self, pubkey: &str) -> bool;
}

/// The log rules of the four types. `n` is the event's node (`n` tag), which step 5 found.
pub fn validate<V: Nodes + ?Sized>(v: &V, ev: &crate::work::envelope::Event, p: &ExecPayload, n: &NodeState) -> Result<(), Rejected> {
    let signer = ev.pubkey.as_str();
    match p {
        ExecPayload::Planned(p) => {
            live_claim_of(n, &p.run, signer)?;
            let mut seen = BTreeSet::new();
            for s in &p.steps {
                if !seen.insert(s.step.as_str()) {
                    return Err(bad("steps", &s.step, "a step id is given twice"));
                }
            }
            for s in &p.steps {
                for a in &s.after {
                    if !seen.contains(a.as_str()) || a == &s.step {
                        return Err(bad("after", a, "after names another step of this plan"));
                    }
                }
            }
            if let Some(sup) = &p.supersedes {
                let ok = n.exec_runs.get(&p.run).is_some_and(|r| r.plans.contains(sup));
                if !ok {
                    return Err(bad("supersedes", sup, "supersedes names a plan of this run"));
                }
            }
        }
        ExecPayload::Decided(p) => {
            live_claim_of(n, &p.run, signer)?;
            let empty = ExecRun::default();
            let r = n.exec_runs.get(&p.run).unwrap_or(&empty);
            if let Some(stop) = &r.stopped {
                return Err(bad("action", &p.action, &format!("the run stopped at {stop}: nothing after stop")));
            }
            if let Some(step) = &p.step {
                if !r.has_step(step) {
                    return Err(rej(RejectReason::UnknownStep, json!({"run": p.run, "step": step, "plan": r.plan.as_ref().map(|x| &x.event)})));
                }
            }
            if p.action == "assign" {
                let (step, rnd, to, node) = (p.step.as_deref().unwrap_or(""), p.round.unwrap_or(0), p.to.as_deref().unwrap_or(""), p.node.as_deref().unwrap_or(""));
                if !v.may_claim(to) {
                    return Err(bad("to", to, "the assignee is a registry key whose role may sign claim.taken"));
                }
                if ev.counterparty() != Some(to) {
                    return Err(bad("p", ev.counterparty(), "an assign's p tag is its assignee"));
                }
                let target = if node == n.id { Some(n.clone()) } else { v.node_state(node) };
                match target {
                    None => return Err(rej(RejectReason::NodeNotFound, json!({"node": node}))),
                    Some(t) if t.is_closed() => return Err(bad("node", node, "the decided node is open")),
                    _ => {}
                }
                let last = r.steps.get(step).map(|s| s.last_round).unwrap_or(0);
                if rnd <= last {
                    return Err(bad("round", rnd, &format!("a round above the step's last ({last})")));
                }
            }
        }
        ExecPayload::Started(p) => {
            live_claim_of(n, &p.claim, signer)?;
            let root_id = root_of(n, &p.run).ok_or_else(|| rej(RejectReason::NoDecision, json!({"run": p.run, "step": p.step, "round": p.round})))?;
            let root = if root_id == n.id { n.clone() } else { v.node_state(&root_id).ok_or_else(|| rej(RejectReason::NodeNotFound, json!({"node": root_id})))? };
            // the run's claim is live
            if root.claim.as_ref().map(|c| c.claim_event.as_str()) != Some(p.run.as_str()) {
                return Err(rej(RejectReason::NoLiveClaim, json!({"run": p.run, "hint": "the run's claim has ended"})));
            }
            let r = root.exec_runs.get(&p.run);
            let d = r.and_then(|r| r.decision(&p.step, p.round));
            let matches = d.is_some_and(|d| d.event == p.decision && d.to == signer && d.node == n.id);
            if !matches || ev.ref_event() != Some(p.decision.as_str()) {
                return Err(rej(RejectReason::NoDecision, json!({"run": p.run, "step": p.step, "round": p.round})));
            }
            if r.and_then(|r| r.attempt(&p.step, p.round)).is_some() {
                return Err(bad("round", p.round, "one start per run, step and round"));
            }
        }
        ExecPayload::Ended(p) => {
            let root_id = root_of(n, &p.run).ok_or_else(|| bad("started", &p.started, "started is a start of this run, step and round"))?;
            let root = if root_id == n.id { n.clone() } else { v.node_state(&root_id).ok_or_else(|| rej(RejectReason::NodeNotFound, json!({"node": root_id})))? };
            let a = root.exec_runs.get(&p.run).and_then(|r| r.attempt(&p.step, p.round)).filter(|a| a.started == p.started && a.node == n.id);
            let a = a.ok_or_else(|| bad("started", &p.started, "started is a start of this run, step and round"))?;
            if a.by != signer {
                return Err(rej(RejectReason::NotClaimant, json!({"started_by": a.by, "hint": "the key that signed the start signs the end"})));
            }
            if a.ended.is_some() {
                return Err(bad("started", &p.started, "one end per start"));
            }
            if ev.ref_event().is_some_and(|e| e != p.started) {
                return Err(bad("e", ev.ref_event(), "an end's e tag is its start"));
            }
        }
    }
    Ok(())
}

// ---- the reads (derived views, no new keyspace) ------------------------------------------------

/// The view of one run (`ClaimState.run`): the strategy and plan in force, each step's state, its
/// latest round with its decision and attempt, and the stop.
pub fn run_view(r: &ExecRun) -> Value {
    let mut order: Vec<String> = r.plan.as_ref().map(|p| p.steps.clone()).unwrap_or_default();
    for s in r.steps.keys() {
        if !order.contains(s) {
            order.push(s.clone());
        }
    }
    if order.is_empty() {
        order.push(MAIN_STEP.to_string());
    }
    let steps: Vec<Value> = order
        .iter()
        .map(|id| {
            let s = r.steps.get(id).cloned().unwrap_or_default();
            let last = s.decisions.keys().next_back().copied();
            let d = last.and_then(|k| s.decisions.get(&k));
            let a = last.and_then(|k| s.attempts.get(&k));
            let state = if s.skipped.is_some() {
                "skipped"
            } else {
                match (d, a) {
                    (None, _) => "planned",
                    (Some(_), None) => "assigned",
                    (Some(_), Some(a)) if a.ended.is_none() => "running",
                    _ => "ended",
                }
            };
            json!({
                "step": id,
                "state": state,
                "round": last,
                "to": d.map(|d| &d.to),
                "node": d.map(|d| &d.node),
                "decision": d.map(|d| &d.event),
                "attempt": a.map(|a| json!({"started": a.started, "claim": a.claim, "ended": a.ended, "outcome": a.outcome, "record": a.record})),
            })
        })
        .collect();
    json!({
        "strategy": r.strategy,
        "plan": r.plan.as_ref().map(|p| json!({"event": p.event, "digest": p.digest})),
        "steps": steps,
        "stopped": r.stopped,
    })
}

/// The claim each event of one node's history falls under: walking `events` (one node's, in seq
/// order), the claim a `claim.taken` opens is current until a `claim.released` or
/// `claim.expired`; a renewal, release or expiry belongs to the claim current at it.
fn claim_walk(events: &[crate::work::envelope::StoredEvent]) -> Vec<Option<String>> {
    let mut cur: Option<String> = None;
    events
        .iter()
        .map(|s| match s.event.event_type() {
            Some("claim.taken") => {
                cur = Some(s.event.id.clone());
                cur.clone()
            }
            Some("claim.released") | Some("claim.expired") => cur.take(),
            _ => cur.clone(),
        })
        .collect()
}

/// `claim_state{claim}`: the claim folded from its node's events (`events`, that node's,
/// in seq order), and the run it roots, if any. `None` when `claim` is not a `claim.taken` among
/// them. Derived, never stored, not part of the canonical snapshot.
pub fn claim_state(n: &NodeState, events: &[crate::work::envelope::StoredEvent], claim: &str) -> Option<Value> {
    let taken = events.iter().find(|s| s.event.id == claim && s.event.event_type() == Some("claim.taken"))?;
    let c: crate::work::types::ClaimTaken = taken.event.payload().ok()?;
    let mut renewals = 0u64;
    let mut ended: Option<Value> = None;
    let mut session = c.session.clone();
    for (s, under) in events.iter().zip(claim_walk(events)) {
        if s.seq <= taken.seq || under.as_deref() != Some(claim) {
            continue;
        }
        match s.event.event_type() {
            Some("claim.renewed") => {
                renewals += 1;
                if let Some(r) = s.event.payload::<crate::work::types::ClaimRenewed>().ok().and_then(|r| r.session) {
                    session = Some(r);
                }
            }
            Some(t @ ("claim.released" | "claim.expired")) => {
                let reason = s.event.content_value().ok().and_then(|v| v.get("reason").and_then(|r| r.as_str()).map(str::to_string));
                ended = Some(json!({"how": t.trim_start_matches("claim."), "reason": reason, "seq": s.seq}));
            }
            _ => {}
        }
    }
    let live = n.claim.as_ref().filter(|l| l.claim_event == claim);
    Some(json!({
        "claim": claim,
        "node": n.id,
        "holder": taken.event.pubkey,
        "intent": c.intent,
        "taken": {"seq": taken.seq, "received_at": taken.received_at},
        "live": live.is_some(),
        "lease_until": live.map(|l| l.lease_until),
        "renewals": live.map(|l| l.renewals as u64).unwrap_or(renewals),
        "ended": if live.is_some() { Value::Null } else { ended.unwrap_or(Value::Null) },
        "session": live.and_then(|l| l.session.clone()).or(session),
        "run": n.exec_runs.get(claim).map(run_view),
    }))
}

/// Whether an event's content names `run`: the four types, or a lesson whose `lesson.run` is it.
pub fn names_run(s: &crate::work::envelope::StoredEvent, run: &str) -> bool {
    let x = s.event.event_type().unwrap_or("");
    if !is_execution_type(x) && x != "note.added" {
        return false;
    }
    let v = s.event.content_value().unwrap_or(Value::Null);
    if is_execution_type(x) {
        v.get("run").and_then(|r| r.as_str()) == Some(run)
    } else {
        v.get("lesson").and_then(|l| l.get("run")).and_then(|r| r.as_str()) == Some(run)
    }
}

/// `run_events{run, after_seq, limit}`: the run's events after `after_seq`, in seq order, at most
/// `limit`. `histories` are the events of the run's nodes (its root and every node a decision
/// names), each in seq order, as `events_by_node` gives them (no new keyspace). An event is the
/// run's when its content names the run, or when it is a claim event (`claim.taken`, `renewed`,
/// `released`, `expired`) of the run's claim or of a claim one of its attempts names.
pub fn run_events(r: Option<&ExecRun>, run: &str, histories: &[Vec<crate::work::envelope::StoredEvent>], after_seq: u64, limit: usize) -> Vec<crate::work::envelope::StoredEvent> {
    let mut claims: BTreeSet<String> = r.map(|r| r.claims.clone()).unwrap_or_default();
    claims.insert(run.to_string());
    let mut out: BTreeMap<u64, crate::work::envelope::StoredEvent> = BTreeMap::new();
    for h in histories {
        for (s, under) in h.iter().zip(claim_walk(h)) {
            if s.seq <= after_seq {
                continue;
            }
            let claim_event = matches!(s.event.event_type(), Some("claim.taken" | "claim.renewed" | "claim.released" | "claim.expired"));
            if names_run(s, run) || (claim_event && under.as_ref().is_some_and(|c| claims.contains(c))) {
                out.insert(s.seq, s.clone());
            }
        }
    }
    out.into_values().take(limit).collect()
}

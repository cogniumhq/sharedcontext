//! Context provenance and lessons: the `sharedcontext/1.6` minor, stacked on the execution
//! vocabulary (`crate::work::execution`, 1.5).
//!
//! **Off by default** (`Policy::context.provenance`, omitted while off): `context.pinned{lesson,
//! unpin}` is refused `unknown_field` and `context(node)` answers the 1.0 bundle, as before the
//! build. With the switch on:
//!
//! - **Lesson pins.** `context.pinned{lesson: <event id of a note.added{layer: lesson} in this
//!   log>}` pins that lesson on the node; `unpin: true` ends the pin. Only the roles of
//!   `who["context.pinned:lesson"]` (person and steward; a policy listing any other role is a load
//!   error) may sign one, and no permit or sponsor lifts it (`Policy::grantable` is false for it).
//!   The fold keeps a node's lesson pins in `NodeState::lesson_pins`, out of the node view and the
//!   canonical snapshot.
//! - **The budget.** `project.policy_set{params: {context: {max_bytes, max_bytes_by_intent?}}}`,
//!   bounds 4,096–1,048,576 (`invalid_value` outside them); default 65,536.
//! - **The bundle** ([`bundle`]): every 1.0 key, each authored item with `provenance` (signer, role
//!   and sponsor at its seq, event, seq, `verified`, `untrusted`), `node_provenance`, `lessons`,
//!   `lesson_candidates`, `attempts`, `at_seq` and `budget`, cut to the budget in the fixed order.
//!
//! Provenance is derived from the stored events and the registry version in force at each seq: no
//! store change. The node's title and body writers are folded (`NodeState::writers`) for
//! nodes created since the build; a node folded before it has none, and its title and body are
//! then marked untrusted (the writer of a later `node.updated` is not known without a scan).
use crate::work::fold::{NodeState, PolicyParams};
use crate::work::goals::{self, NodeLookup};
use crate::work::log::{rej, Rejected};
use crate::work::policy::Policy;
use crate::work::state::{pick_registry, StateSource, View};
use crate::work::verify::RejectReason;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The `who` row of a lesson pin.
pub const LESSON_PIN: &str = "context.pinned:lesson";
/// The only roles that may pin a lesson; no policy widens them.
pub const LESSON_PIN_ROLES: &[&str] = &["person", "steward"];
/// The fields 1.6 adds to `context.pinned`.
pub const PIN_FIELDS: &[&str] = &["lesson", "unpin"];
/// Budget bounds and default.
pub const MIN_BYTES: u64 = 4096;
pub const MAX_BYTES: u64 = 1_048_576;
pub const DEFAULT_MAX_BYTES: u64 = 65_536;
/// Attempts always kept by the budget (the newest).
pub const ATTEMPTS_KEPT: usize = 3;
/// The cuttable sections, in cut order.
pub const CUT_ORDER: &[&str] = &["lesson_candidates", "working_notes", "attempts", "children_summaries", "pinned", "goal_pins"];

/// One write of a field: who, which event, at which seq.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Writer {
    pub by: String,
    pub event: String,
    pub seq: u64,
}

/// The last writers of a node's title and body.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Writers {
    pub title: Writer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Writer>,
}

impl Writers {
    pub fn created(by: &str, event: &str, seq: u64, has_body: bool) -> Writers {
        let w = Writer { by: by.into(), event: event.into(), seq };
        Writers { body: has_body.then(|| w.clone()), title: w }
    }
    pub fn updated(&mut self, patch: &BTreeMap<String, Value>, by: &str, event: &str, seq: u64) {
        let w = Writer { by: by.into(), event: event.into(), seq };
        if patch.contains_key("title") {
            self.title = w.clone();
        }
        if patch.contains_key("body") {
            self.body = Some(w);
        }
    }
}

/// A lesson pinned on a node.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LessonPin {
    /// the lesson note's event id
    pub lesson: String,
    /// the pin's signer, event and seq
    pub by: String,
    pub event: String,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// The two fields 1.6 adds to `context.pinned`, read beside `types::ContextPinned` (which keeps
/// 1.0's shape). Lenient: a value that is not the right type reads as absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinExtras {
    pub lesson: Option<String>,
    pub unpin: Option<bool>,
}

impl PinExtras {
    pub fn parse(content: &str) -> PinExtras {
        let v: Value = serde_json::from_str(content).unwrap_or(Value::Null);
        PinExtras { lesson: v.get("lesson").and_then(Value::as_str).map(str::to_string), unpin: v.get("unpin").and_then(Value::as_bool) }
    }
}

/// The fold's part: a lesson pin or unpin goes to `lesson_pins` (true), anything else is a
/// pinned note as in 1.0 (false). Only a log with the switch on admits one.
pub fn fold_lesson_pin(n: &mut NodeState, content: &str, by: &str, event: &str, seq: u64, text: Option<&str>) -> bool {
    let x = PinExtras::parse(content);
    let Some(lesson) = x.lesson else { return false };
    if x.unpin == Some(true) {
        n.lesson_pins.retain(|p| p.lesson != lesson);
    } else if !n.lesson_pins.iter().any(|p| p.lesson == lesson) {
        n.lesson_pins.push(LessonPin { lesson, by: by.into(), event: event.into(), seq, text: text.map(str::to_string) });
    }
    true
}

/// With the switch on, `context.pinned`'s unknown fields: 1.0's check without the two fields 1.6 adds.
pub fn pin_unknown_fields(content: &str) -> Vec<String> {
    crate::work::types::unknown_content_fields("context.pinned", content).into_iter().filter(|f| !PIN_FIELDS.contains(&f.as_str())).collect()
}

fn bad(field: &str, value: impl Serialize, hint: &str) -> Rejected {
    rej(RejectReason::InvalidValue, json!({"field": field, "value": value, "hint": hint}))
}

fn is_event_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The shape rules the schema states: `lesson` is an event id; `unpin: true` names its lesson.
pub fn check_pin_shape(x: &PinExtras) -> Result<(), Rejected> {
    if let Some(l) = &x.lesson {
        if !is_event_id(l) {
            return Err(bad("lesson", l, "the event id of a note.added{layer: lesson} (64 lower-case hex)"));
        }
    }
    if x.unpin == Some(true) && x.lesson.is_none() {
        return Err(bad("unpin", true, "unpin names the lesson it ends"));
    }
    Ok(())
}

/// The log rules of a lesson pin or unpin on `node`: the signer's role is in
/// `who["context.pinned:lesson"]`, no permit consulted; the lesson is a lesson note of this log; an
/// unpin ends a lesson pinned on this node; a pin is not given twice.
pub fn check_lesson_pin(policy: &Policy, v: &View<'_>, role: &str, x: &PinExtras, node: &NodeState) -> Result<(), Rejected> {
    let roles = policy.lesson_pin_roles();
    if !roles.iter().any(|r| r == role) {
        return Err(rej(RejectReason::RoleNotAllowed, json!({"type": LESSON_PIN, "role": role, "roles": roles, "hint": "only a person or a steward pins a lesson; no permit lifts it"})));
    }
    let lesson = x.lesson.as_deref().unwrap_or("");
    let is_lesson = v
        .event_seq(lesson)
        .and_then(|s| v.event(s))
        .filter(|s| s.event.event_type() == Some("note.added"))
        .and_then(|s| s.event.content_value().ok())
        .is_some_and(|c| c.get("layer").and_then(Value::as_str) == Some(crate::work::execution::LESSON_LAYER));
    if !is_lesson {
        return Err(bad("lesson", lesson, "not a lesson note of this log (note.added{layer: lesson})"));
    }
    let pinned = node.lesson_pins.iter().any(|p| p.lesson == lesson);
    match (x.unpin == Some(true), pinned) {
        (true, false) => Err(bad("unpin", lesson, "this lesson is not pinned on this node")),
        (false, true) => Err(bad("lesson", lesson, "this lesson is pinned on this node already")),
        _ => Ok(()),
    }
}

/// The budget param as `project.policy_set{params: {context}}` carries it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BudgetParam {
    pub max_bytes: u64,
    #[serde(default)]
    pub max_bytes_by_intent: BTreeMap<String, u64>,
}

/// The claim intents a budget may name.
pub const INTENTS: &[&str] = &["fix", "triage", "review", "verify"];

pub fn check_budget_param(c: &Value) -> Result<(), Rejected> {
    let p: BudgetParam = serde_json::from_value(c.clone()).map_err(|_| bad("params.context", Value::Null, "{max_bytes, max_bytes_by_intent?} only"))?;
    let in_bounds = |b: u64| (MIN_BYTES..=MAX_BYTES).contains(&b);
    if !in_bounds(p.max_bytes) {
        return Err(bad("params.context.max_bytes", p.max_bytes, "4096..=1048576"));
    }
    for (k, b) in &p.max_bytes_by_intent {
        if !INTENTS.contains(&k.as_str()) {
            return Err(bad("params.context.max_bytes_by_intent", k, "fix · triage · review · verify"));
        }
        if !in_bounds(*b) {
            return Err(bad(&format!("params.context.max_bytes_by_intent.{k}"), b, "4096..=1048576"));
        }
    }
    Ok(())
}

/// The budget in force for `intent` (the node's live claim's), from the params.
pub fn max_bytes(params: &PolicyParams, intent: Option<&str>) -> u64 {
    let p: Option<BudgetParam> = params.context_budget.as_ref().and_then(|v| serde_json::from_value(v.clone()).ok());
    match p {
        Some(p) => intent.and_then(|i| p.max_bytes_by_intent.get(i).copied()).unwrap_or(p.max_bytes),
        None => DEFAULT_MAX_BYTES,
    }
}

// ---- provenance ---------------------------------------------------------------------------------

/// What the bundle reads besides the folded nodes: stored events by id and seq, the registry
/// versions, the head. Every [`StateSource`] is one; the store serves reads with its own.
pub trait EventReader {
    fn head(&self) -> u64;
    fn event_seq(&self, id: &str) -> Option<u64>;
    fn event(&self, seq: u64) -> Option<crate::work::envelope::StoredEvent>;
    /// `(first seq, registry)` in append order, the policy's from seq 1 first
    fn registry_versions(&self) -> Vec<(u64, crate::signed::Registry)>;
}

impl<T: StateSource + ?Sized> EventReader for T {
    fn head(&self) -> u64 {
        StateSource::head(self)
    }
    fn event_seq(&self, id: &str) -> Option<u64> {
        StateSource::event_seq(self, id)
    }
    fn event(&self, seq: u64) -> Option<crate::work::envelope::StoredEvent> {
        StateSource::event(self, seq)
    }
    fn registry_versions(&self) -> Vec<(u64, crate::signed::Registry)> {
        StateSource::registry_versions(self).to_vec()
    }
}

/// How an item's trust is decided.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// a node's title or body: untrusted when its writer is an agent or adapter, or its origin is
    /// outside (`adapter`, `run`)
    Field { outside: bool },
    /// a pin, a note, a lesson, an attempt: untrusted unless a person or a steward wrote it
    Authored,
    /// the system's evidence: verified when the system signed it, never untrusted
    Checked,
    /// a field whose writer is not known (a node folded before the build): untrusted
    Unknown,
}

struct Prov<'a> {
    src: &'a dyn EventReader,
    versions: Vec<(u64, crate::signed::Registry)>,
}

impl Prov<'_> {
    /// role and sponsor of `signer` at `seq` (the registry version in force; else any version that
    /// names the key)
    fn actor(&self, signer: &str, seq: u64) -> (String, Option<String>) {
        let versions = &self.versions;
        let a = if versions.is_empty() { None } else { pick_registry(versions.iter(), seq).get(signer).cloned() };
        let a = a.or_else(|| versions.iter().rev().find_map(|(_, r)| r.get(signer).cloned()));
        match a {
            Some(a) => {
                let sponsor = if a.role == "agent" { a.owner.clone() } else { None };
                (a.role, sponsor)
            }
            // a key no registry version names: treated as an agent's (untrusted), no sponsor
            None => ("agent".into(), None),
        }
    }

    fn of(&self, signer: &str, event: &str, seq: u64, kind: Kind) -> Value {
        let (role, sponsor) = self.actor(signer, seq);
        let trusted_author = role == "person" || role == "steward";
        let (verified, untrusted) = match kind {
            Kind::Checked => (role == "system", false),
            Kind::Field { outside } => (false, outside || role == "agent" || role == "adapter"),
            Kind::Authored => (false, !trusted_author),
            Kind::Unknown => (false, true),
        };
        json!({"signer": signer, "role": role, "sponsor": sponsor, "event": event, "seq": seq.max(1), "verified": verified, "untrusted": untrusted})
    }

    fn event_seq(&self, id: &str) -> Option<u64> {
        self.src.event_seq(id)
    }

    /// The stored event `id`, if still readable (an archived event is not).
    fn event(&self, id: &str) -> Option<crate::work::envelope::StoredEvent> {
        self.src.event_seq(id).and_then(|s| self.src.event(s))
    }
}

fn seq_of(v: &Value) -> u64 {
    v.pointer("/provenance/seq").and_then(Value::as_u64).unwrap_or(0)
}

fn role_of(v: &Value) -> &str {
    v.pointer("/provenance/role").and_then(Value::as_str).unwrap_or("")
}

/// The pins on `nid` (not superseded, lesson pins apart), with provenance.
fn pins_of<L: NodeLookup + ?Sized>(l: &L, p: &Prov<'_>, nid: &str) -> Vec<Value> {
    let Some(n) = l.lookup(nid) else { return vec![] };
    n.notes
        .iter()
        .filter(|x| x.layer == "pinned" && !x.superseded)
        .map(|x| json!({"node": nid, "text": x.text, "blob": x.blob, "by": x.by, "event": x.event, "pin": x.pin, "provenance": p.of(&x.by, &x.event, x.seq, Kind::Authored)}))
        .collect()
}

fn field_prov(p: &Prov<'_>, n: &NodeState, title: bool) -> Value {
    let outside = n.origin.as_ref().is_some_and(|o| o.source == "adapter" || o.source == "run");
    match &n.writers {
        Some(w) => {
            let wr = if title { Some(&w.title) } else { w.body.as_ref() };
            match wr {
                Some(wr) => p.of(&wr.by, &wr.event, wr.seq, Kind::Field { outside }),
                None => Value::Null,
            }
        }
        None if !title && n.body.is_none() => Value::Null,
        None => p.of(&n.created_by, &n.created_event, n.created_seq, Kind::Unknown),
    }
}

/// The lesson a lesson note carries, by the note's event id.
fn lesson_of(p: &Prov<'_>, id: &str) -> Option<(Value, String, String, u64)> {
    let s = p.event(id)?;
    let c = s.event.content_value().ok()?;
    let lesson = c.get("lesson").filter(|l| l.is_object())?.clone();
    Some((lesson, s.event.node_id().unwrap_or("").to_string(), s.event.pubkey.clone(), s.seq))
}

fn scope_matches(lesson: &Value, n: &NodeState) -> bool {
    let list = |k: &str| -> Vec<String> { lesson.pointer(&format!("/scope/{k}")).and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default() };
    let (kinds, labels) = (list("kinds"), list("labels"));
    (kinds.is_empty() || kinds.contains(&n.kind)) && labels.iter().all(|l| n.labels.contains(l))
}

fn attempts_of<L: NodeLookup + ?Sized>(l: &L, p: &Prov<'_>, n: &NodeState) -> Vec<Value> {
    let mut seen = BTreeSet::new();
    let mut out: Vec<Value> = vec![];
    let mut take = |run: &str, r: &crate::work::execution::ExecRun, only_here: bool| {
        for (step, s) in &r.steps {
            for (round, a) in &s.attempts {
                if (only_here && a.node != n.id) || !seen.insert(a.started.clone()) {
                    continue;
                }
                let id = a.ended.clone().unwrap_or_else(|| a.started.clone());
                let Some(seq) = p.event_seq(&id) else { continue };
                let reasons: Vec<Value> = a.ended.as_ref().and_then(|e| p.event(e)).and_then(|s| s.event.content_value().ok()).and_then(|c| c.get("reasons").cloned()).and_then(|r| r.as_array().cloned()).unwrap_or_default();
                out.push(json!({"run": run, "step": step, "round": round, "node": a.node, "outcome": a.outcome, "record": a.record, "reasons": reasons, "provenance": p.of(&a.by, &id, seq, Kind::Authored)}));
            }
        }
    };
    for (run, r) in &n.exec_runs {
        take(run, r, false);
    }
    for (run, root) in &n.exec_refs {
        if let Some(rn) = l.lookup(root) {
            if let Some(r) = rn.exec_runs.get(run) {
                take(run, r, true);
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(seq_of(a)));
    out
}

/// `context(node)` under 1.6: the 1.0 bundle with provenance on every authored item, the node's
/// lessons, lesson candidates and attempts, the head seq, and the budget (cut in the fixed order).
pub fn bundle<L: NodeLookup + ?Sized>(l: &L, params: &PolicyParams, nid: &str, now: u64, src: &dyn EventReader) -> Option<Value> {
    bundle_with(l, params, nid, now, src, &|_| {})
}

/// [`bundle`] with `annotate` applied to the whole bundle **before** the cut to budget, so what it
/// adds (the evaluator route's `counts` on each run, `evaluator::annotate_context_counts`) is in
/// the bytes the budget measures and cuts: `budget.bytes` stays the served bundle's canonical size.
pub fn bundle_with<L: NodeLookup + ?Sized>(l: &L, params: &PolicyParams, nid: &str, now: u64, src: &dyn EventReader, annotate: &dyn Fn(&mut Value)) -> Option<Value> {
    let mut b = crate::work::reads::context_at(l, params, nid, now)?;
    let n = l.lookup(nid)?;
    let p = Prov { src, versions: src.registry_versions() };
    let ancestors = crate::work::reads::ancestors(l, nid);
    let mut chain = vec![nid.to_string()];
    chain.extend(ancestors.iter().cloned());

    b["node_provenance"] = json!({"title": field_prov(&p, &n, true), "body": field_prov(&p, &n, false)});
    b["pinned"] = json!(chain.iter().flat_map(|c| pins_of(l, &p, c)).collect::<Vec<_>>());
    let goal_ids: Vec<String> = goals::goals_of(l, nid).into_iter().map(|g| g.goal).collect();
    if let Some(gs) = b.get_mut("goals").and_then(Value::as_array_mut) {
        for (g, id) in gs.iter_mut().zip(goal_ids.iter()) {
            g["pinned"] = json!(pins_of(l, &p, id));
        }
    }
    b["working_notes"] = json!(n
        .notes
        .iter()
        .filter(|x| x.layer == "working" && !x.superseded)
        .map(|x| json!({"text": x.text, "by": x.by, "seq": x.seq, "event": x.event, "provenance": p.of(&x.by, &x.event, x.seq, Kind::Authored)}))
        .collect::<Vec<_>>());
    b["children_summaries"] = json!(n
        .children
        .iter()
        .filter_map(|c| l.lookup(c))
        .map(|c| {
            let s = c.notes.iter().rev().find(|x| x.layer == "summary" && !x.superseded);
            json!({"node": c.id, "kind": c.kind, "title": c.title, "state": c.state, "summary": c.summary,
                "provenance": s.map(|x| p.of(&x.by, &x.event, x.seq, Kind::Authored)),
                "title_provenance": field_prov(&p, &c, true)})
        })
        .collect::<Vec<_>>());
    b["evidence_slice"] = json!(n
        .runs
        .iter()
        .filter_map(|(r, o)| {
            let e = o.evidence.as_ref()?;
            let (signer, seq) = match p.event(&e.event) {
                Some(s) => (s.event.pubkey.clone(), s.seq),
                // archived: the system key in force at the run's first seq
                None => {
                    let seq = p.event_seq(&e.event).unwrap_or(o.first_seq);
                    let versions = &p.versions;
                    let sys = if versions.is_empty() { None } else { pick_registry(versions.iter(), seq).actors.iter().find(|(_, a)| a.role == "system").map(|(k, _)| k.clone()) };
                    (sys.unwrap_or_default(), seq)
                }
            };
            Some(json!({"run_id": r, "sha": e.sha, "stage": e.stage, "coverage": e.coverage, "confidence": e.confidence, "record_digest": e.record_digest, "deviations": e.deviations,
                "provenance": p.of(&signer, &e.event, seq, Kind::Checked)}))
        })
        .collect::<Vec<_>>());

    // lessons pinned on this node or an ancestor, nearest first, scope matching this node
    let mut lessons = vec![];
    let mut in_force = BTreeSet::new();
    for c in &chain {
        let Some(cn) = l.lookup(c) else { continue };
        for pin in &cn.lesson_pins {
            if in_force.contains(&pin.lesson) {
                continue;
            }
            let Some((lesson, at, signer, seq)) = lesson_of(&p, &pin.lesson) else { continue };
            if !scope_matches(&lesson, &n) {
                continue;
            }
            in_force.insert(pin.lesson.clone());
            lessons.push(json!({"note": pin.lesson, "node": at, "lesson": lesson, "provenance": p.of(&signer, &pin.lesson, seq, Kind::Authored), "pinned_on": c, "pinned_by": p.of(&pin.by, &pin.event, pin.seq, Kind::Authored)}));
        }
    }
    let candidates: Vec<Value> = n
        .notes
        .iter()
        .filter(|x| x.layer == crate::work::execution::LESSON_LAYER && !x.superseded && !in_force.contains(&x.event))
        .filter_map(|x| {
            let (lesson, _, _, _) = lesson_of(&p, &x.event)?;
            Some(json!({"note": x.event, "node": nid, "lesson": lesson, "provenance": p.of(&x.by, &x.event, x.seq, Kind::Authored), "pinned_on": null, "pinned_by": null}))
        })
        .collect();
    b["lessons"] = json!(lessons);
    b["lesson_candidates"] = json!(candidates);
    b["attempts"] = json!(attempts_of(l, &p, &n));
    b["at_seq"] = json!(src.head());
    annotate(&mut b);
    let max = max_bytes(params, n.claim.as_ref().map(|c| c.intent.as_str()));
    Some(cut_to_budget(b, max))
}

fn size(v: &Value) -> u64 {
    crate::signed::canonical_content(v).len() as u64
}

/// Cut `b` to `max` bytes of canonical JSON in [`CUT_ORDER`], oldest first within a section;
/// records the cut in `budget`. Deterministic: the same bundle and budget give the same bytes.
pub fn cut_to_budget(mut b: Value, max: u64) -> Value {
    let mut cut: Vec<(String, usize, usize)> = vec![];
    let with_budget = |b: &mut Value, cut: &[(String, usize, usize)], over: bool| {
        let c: Vec<Value> = cut.iter().filter(|(_, d, _)| *d > 0).map(|(s, d, k)| json!({"section": s, "dropped": d, "kept": k})).collect();
        b["budget"] = json!({"max_bytes": max, "bytes": 0, "over": over, "cut": c});
        // `bytes` is the size with itself filled in: settle it (two passes reach a fixed point)
        for _ in 0..3 {
            let s = size(b);
            if b["budget"]["bytes"] == json!(s) {
                break;
            }
            b["budget"]["bytes"] = json!(s);
        }
    };
    with_budget(&mut b, &cut, false);
    'sections: for section in CUT_ORDER {
        if size(&b) <= max {
            break;
        }
        // the cuttable entries of this section, as (path to the array, index), oldest first
        loop {
            let pick = cuttable(&b, section);
            let Some((goal, idx)) = pick else { break };
            let arr = match goal {
                Some(g) => b["goals"][g]["pinned"].as_array_mut(),
                None => b[*section].as_array_mut(),
            };
            let Some(arr) = arr else { break };
            arr.remove(idx);
            let kept = count_cuttable(&b, section);
            match cut.iter_mut().find(|(s, _, _)| s == section) {
                Some(e) => {
                    e.1 += 1;
                    e.2 = kept;
                }
                None => cut.push((section.to_string(), 1, kept)),
            }
            with_budget(&mut b, &cut, false);
            if size(&b) <= max {
                break 'sections;
            }
        }
    }
    let over = size(&b) > max;
    with_budget(&mut b, &cut, over);
    b
}

/// May this entry of `section` be cut? Agents' pins only in `pinned` and `goal_pins`.
fn may_cut(section: &str, v: &Value) -> bool {
    match section {
        "pinned" | "goal_pins" => role_of(v) == "agent",
        _ => true,
    }
}

fn count_cuttable(b: &Value, section: &str) -> usize {
    match section {
        "goal_pins" => b["goals"].as_array().map(|gs| gs.iter().map(|g| g["pinned"].as_array().map(|a| a.iter().filter(|v| may_cut(section, v)).count()).unwrap_or(0)).sum()).unwrap_or(0),
        _ => b[section].as_array().map(|a| a.iter().filter(|v| may_cut(section, v)).count()).unwrap_or(0),
    }
}

/// The oldest cuttable entry of `section`: `(goal index for goal pins, index)`. Attempts keep the
/// newest [`ATTEMPTS_KEPT`]; ties on seq go to the later position (deterministic).
fn cuttable(b: &Value, section: &str) -> Option<(Option<usize>, usize)> {
    let entry_seq = |v: &Value| -> u64 {
        match section {
            "working_notes" => v.get("seq").and_then(Value::as_u64).unwrap_or(0),
            _ => seq_of(v),
        }
    };
    let mut best: Option<(u64, Option<usize>, usize)> = None;
    let mut consider = |g: Option<usize>, i: usize, v: &Value| {
        if !may_cut(section, v) {
            return;
        }
        let s = entry_seq(v);
        if best.as_ref().is_none_or(|(bs, _, _)| s < *bs) {
            best = Some((s, g, i));
        }
    };
    match section {
        "goal_pins" => {
            for (g, goal) in b["goals"].as_array()?.iter().enumerate() {
                for (i, v) in goal["pinned"].as_array().into_iter().flatten().enumerate() {
                    consider(Some(g), i, v);
                }
            }
        }
        "attempts" => {
            let a = b["attempts"].as_array()?;
            if a.len() <= ATTEMPTS_KEPT {
                return None;
            }
            for (i, v) in a.iter().enumerate() {
                consider(None, i, v);
            }
        }
        _ => {
            for (i, v) in b[section].as_array()?.iter().enumerate() {
                consider(None, i, v);
            }
        }
    }
    best.map(|(_, g, i)| (g, i))
}

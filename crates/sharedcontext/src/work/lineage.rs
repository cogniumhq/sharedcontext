//! The lineage read: "what closed this, and on what evidence?", from a node, a run, an evaluation
//! record's handle, a finding or a commit sha. Its answer's schema is part of the contract
//! (`tools-node/contracts/sharedcontext-1/lineage.schema.json`).
//!
//! One read-only tool, `lineage{by, value, fp_scheme?, repo?, history?, changes?, limit?, after?}`,
//! answered as of the log's head (`as_of_seq`) from the stored events, the folded nodes and the
//! registry versions. Nothing here changes the log, the fold or the store format.
//!
//! - **The keys**: `node` directly; `run`, `record`, `finding` and `sha` by a scan of the log's
//!   events up to the head. A reverse-index keyspace lands with the next store format bump. Until
//!   then the answer is the same and the cost is one pass over the log.
//! - **Closes and reopens** in seq order. A close is `current` when no reopen follows it. An
//!   evidence close joins the run it names on that node (`findings.seen` and every
//!   `evidence.attached` sharing its `run_id`). Each signer is resolved against the registry
//!   version in force at the event's seq (`active_now` against the latest).
//! - **The record handle**: the `record_digest` values the log holds, never the record's
//!   contents.
//! - **Flags**: what the read notices and does not decide, from the closed list.
//!   `rekey_suspect` is a suspicion: same cluster key and scheme, opened by the closing run under
//!   another fingerprint.
//!
//! The service serves it only behind its switch (`reads.lineage`, off by default); the stdio
//! server behind `--lineage`.
use crate::work::fold::NodeState;
use crate::work::state::pick_registry;
use crate::work::envelope::StoredEvent;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use crate::signed::Registry;
use std::collections::{BTreeMap, BTreeSet};

/// The page cap (`LineageArgs.limit` maximum).
pub const MAX_LIMIT: usize = 100;
pub const DEFAULT_LIMIT: usize = 25;
/// The detail of `signer_not_evaluator`.
pub const NOT_EVALUATOR: &str = "the pair is signed by the tenant's system key: the evaluator route is off";

/// What the read needs from a log: the head, the project header, folded nodes, events (all of
/// them, and one node's) and the registry versions. The in-memory log and the store each give one.
pub trait LineageSource {
    fn head(&self) -> u64;
    /// `received_at` of the head event (0 for an empty log): the "now" `active_now` is judged at
    fn head_received_at(&self) -> u64;
    /// `(project id, org id)`; `None` before `project.created`
    fn project(&self) -> Option<(String, Option<String>)>;
    fn node(&self, id: &str) -> Option<NodeState>;
    /// change nodes whose `for[]` names `issue`, sorted
    fn changes_for(&self, issue: &str) -> Vec<String>;
    /// every stored event naming `id` (`n` tag), in seq order
    fn node_events(&self, id: &str) -> Vec<StoredEvent>;
    /// every stored event up to the head, in seq order
    fn all_events(&self) -> Vec<StoredEvent>;
    /// `(first seq, registry)` in append order, the policy's from seq 1 first
    fn registry_versions(&self) -> Vec<(u64, Registry)>;
}

/// The arguments (`LineageArgs`), strict: an unknown key is `bad_arguments`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageArgs {
    pub by: String,
    pub value: String,
    #[serde(default)]
    pub fp_scheme: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub history: Option<bool>,
    #[serde(default)]
    pub changes: Option<bool>,
    #[serde(default)]
    pub limit: Option<u64>,
    #[serde(default)]
    pub after: Option<String>,
}

/// A refusal (the contract's `Refusal`): `bad_arguments`, `node_not_found`, `project_not_created`.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub reason: &'static str,
    pub detail: Value,
}

impl Refusal {
    pub fn to_json(&self) -> Value {
        json!({"reason": self.reason, "detail": self.detail})
    }
}

fn bad(detail: impl Into<String>) -> Refusal {
    Refusal { reason: "bad_arguments", detail: json!(detail.into()) }
}

/// Parse and check the arguments as the schema states them.
pub fn parse_args(raw: &Value) -> Result<LineageArgs, Refusal> {
    let a: LineageArgs = serde_json::from_value(raw.clone()).map_err(|e| bad(e.to_string()))?;
    if !["node", "run", "record", "finding", "sha"].contains(&a.by.as_str()) {
        return Err(bad("by: node · run · record · finding · sha"));
    }
    if a.value.is_empty() || a.value.chars().count() > 512 {
        return Err(bad("value: 1..=512 characters"));
    }
    if a.fp_scheme.is_some() && a.by != "finding" {
        return Err(bad("fp_scheme goes with by: finding only"));
    }
    if a.fp_scheme.as_deref() == Some("") || a.repo.as_deref() == Some("") {
        return Err(bad("fp_scheme and repo are non-empty when given"));
    }
    if let Some(l) = a.limit {
        if l == 0 || l > MAX_LIMIT as u64 {
            return Err(bad("limit: 1..=100"));
        }
    }
    Ok(a)
}

fn content(e: &StoredEvent) -> Value {
    e.event.content_value().unwrap_or(Value::Null)
}

fn w(e: &StoredEvent) -> &str {
    e.event.event_type().unwrap_or("")
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

struct Ctx<'a> {
    src: &'a dyn LineageSource,
    versions: Vec<(u64, Registry)>,
    /// node id → its events, read once
    events: std::cell::RefCell<BTreeMap<String, Vec<StoredEvent>>>,
    /// the head event's received_at: "now" for `active_now`
    now: u64,
}

impl Ctx<'_> {
    fn node_events(&self, id: &str) -> Vec<StoredEvent> {
        self.events.borrow_mut().entry(id.to_string()).or_insert_with(|| self.src.node_events(id)).clone()
    }

    fn signer(&self, pubkey: &str, seq: u64) -> Value {
        let at = if self.versions.is_empty() { None } else { pick_registry(self.versions.iter(), seq).get(pubkey).cloned() };
        let latest = self.versions.last().and_then(|(_, r)| r.get(pubkey).cloned());
        let active_now = latest.as_ref().is_some_and(|a| a.expires_at.is_none_or(|x| x > self.now));
        match at {
            Some(a) => {
                let evaluator = if a.role == crate::signed::EVALUATOR_ROLE { serde_json::to_value(&a).unwrap_or(Value::Null) } else { Value::Null };
                json!({"pubkey": pubkey, "role": a.role, "label": a.label, "owner": a.owner, "stage": a.stage,
                       "member_id": a.member_id, "evaluator": evaluator, "active_now": active_now})
            }
            None => json!({"pubkey": pubkey, "role": "unknown", "label": null, "owner": null, "stage": null, "member_id": null, "evaluator": null, "active_now": active_now}),
        }
    }

    fn event_ref(&self, e: &StoredEvent) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("seq".into(), json!(e.seq));
        m.insert("id".into(), json!(e.event.id));
        m.insert("w".into(), json!(w(e)));
        m.insert("received_at".into(), json!(e.received_at));
        m.insert("policy_version".into(), json!(e.policy_version));
        m
    }

    /// One run as one node saw it (`Run`).
    fn run(&self, n: &NodeState, run_id: &str, cited_by_evidence_close: bool) -> Value {
        let evs = self.node_events(&n.id);
        let fs = evs.iter().rfind(|e| w(e) == "findings.seen" && s(&content(e), "run_id") == Some(run_id));
        let ea: Vec<&StoredEvent> = evs.iter().filter(|e| w(e) == "evidence.attached" && s(&content(e), "run_id") == Some(run_id)).collect();
        let fs_json = fs.map(|e| {
            let c = content(e);
            let mut m = self.event_ref(e);
            m.insert("signer".into(), self.signer(&e.event.pubkey, e.seq));
            m.insert("run_id".into(), json!(run_id));
            m.insert("sha".into(), c.get("sha").cloned().unwrap_or(Value::Null));
            m.insert("seen".into(), c.get("seen").cloned().unwrap_or(json!([])));
            m.insert("gone".into(), c.get("gone").cloned().unwrap_or(json!([])));
            m.insert("fp_scheme".into(), c.get("fp_scheme").cloned().unwrap_or(Value::Null));
            Value::Object(m)
        });
        let mut digests: Vec<String> = vec![];
        let ea_json: Vec<Value> = ea
            .iter()
            .map(|e| {
                let c = content(e);
                if let Some(d) = s(&c, "record_digest") {
                    if !digests.iter().any(|x| x == d) {
                        digests.push(d.to_string());
                    }
                }
                let mut m = self.event_ref(e);
                m.insert("signer".into(), self.signer(&e.event.pubkey, e.seq));
                m.insert("run_id".into(), json!(run_id));
                for k in ["record_digest", "sha", "stage", "coverage", "confidence"] {
                    m.insert(k.into(), c.get(k).cloned().unwrap_or(Value::Null));
                }
                m.insert("verdicts".into(), c.get("verdicts").cloned().unwrap_or(json!([])));
                Value::Object(m)
            })
            .collect();
        let sha = fs_json.as_ref().and_then(|f| f.get("sha").cloned()).filter(|v| !v.is_null()).or_else(|| ea_json.first().and_then(|e| e.get("sha").cloned())).unwrap_or(Value::Null);
        let scheme = fs_json.as_ref().and_then(|f| f.get("fp_scheme").cloned()).unwrap_or(Value::Null);
        let (qualifying, unmet) = match n.kind.as_str() {
            "issue" | "change" if cited_by_evidence_close => (json!(true), Value::Null),
            "change" => match ea.is_empty() {
                true => (json!(false), json!("no_evidence_attached_for_run")),
                false => (json!(false), Value::Null),
            },
            "issue" => {
                let node_scheme = n.fp_scheme.as_deref();
                let run_scheme = scheme.as_str();
                let unmet = if run_scheme.is_some() && node_scheme.is_some() && run_scheme != node_scheme {
                    Some("fp_scheme_mismatch")
                } else if fs_json.is_none() {
                    Some("no_findings_seen_for_run")
                } else if ea.is_empty() {
                    Some("no_evidence_attached_for_run")
                } else {
                    let gone: BTreeSet<String> = fs_json.as_ref().and_then(|f| f.get("gone")).and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
                    (!n.covers.iter().all(|c| gone.contains(c))).then_some("covers_not_all_gone")
                };
                (json!(false), json!(unmet))
            }
            _ => (Value::Null, Value::Null),
        };
        json!({"node": n.id, "run_id": run_id, "sha": sha, "fp_scheme": scheme, "record_digests": digests,
               "findings_seen": fs_json, "evidence_attached": ea_json, "qualifying": qualifying, "unmet": unmet})
    }

    /// The flags a joined run raises, in a fixed order.
    fn run_flags(&self, node: &str, run: &Value, close_digest: Option<Option<&str>>, out: &mut Vec<Value>) {
        let run_id = run["run_id"].as_str().unwrap_or("");
        let flag = |code: &str, detail: Value| json!({"code": code, "node": node, "run_id": run_id, "fp": null, "detail": detail});
        let attaches = run["evidence_attached"].as_array().cloned().unwrap_or_default();
        if let Some(cd) = close_digest {
            let null_attach = attaches.iter().any(|a| a["record_digest"].is_null());
            if cd.is_none() || null_attach {
                out.push(flag("record_handle_missing", json!("sharedcontext/1.0 lets record_digest be null; nothing in the evaluator's store can be named")));
            } else if let Some(d) = cd {
                let others: Vec<&str> = attaches.iter().filter_map(|a| a["record_digest"].as_str()).filter(|x| *x != d).collect();
                if !others.is_empty() {
                    out.push(flag("record_handle_mismatch", json!({"close": d, "evidence": others})));
                }
            }
        }
        let fs = &run["findings_seen"];
        let mut halves: Vec<&Value> = attaches.iter().collect();
        if !fs.is_null() {
            halves.push(fs);
            if let (Some(a), Some(b)) = (fs["sha"].as_str(), attaches.iter().find_map(|a| a["sha"].as_str())) {
                if a != b {
                    out.push(flag("pair_sha_mismatch", json!({"findings_seen": a, "evidence_attached": b})));
                }
            }
        }
        let signers: BTreeSet<&str> = halves.iter().filter_map(|h| h["signer"]["pubkey"].as_str()).collect();
        if signers.len() > 1 {
            out.push(flag("mixed_signers", json!({"signers": signers})));
        }
        if halves.iter().any(|h| h["signer"]["role"] == "system") {
            out.push(flag("signer_not_evaluator", json!(NOT_EVALUATOR)));
        }
        let inactive: BTreeSet<&str> = halves.iter().filter(|h| h["signer"]["active_now"] == false).filter_map(|h| h["signer"]["pubkey"].as_str()).collect();
        for k in inactive {
            out.push(flag("signer_inactive_now", json!({"pubkey": k})));
        }
    }

    /// `rekey_suspect`: issues the closing run opened with the same cluster key and
    /// scheme, under another fingerprint, while this one stays closed.
    fn rekey(&self, n: &NodeState, run_id: &str, out: &mut Vec<Value>) {
        let (Some(ck), Some(scheme)) = (n.cluster_key.as_deref(), n.fp_scheme.as_deref()) else { return };
        for e in self.src.all_events() {
            if w(&e) != "node.created" {
                continue;
            }
            let c = content(&e);
            let Some(other) = e.event.node_id() else { continue };
            if other == n.id || s(&c, "cluster_key") != Some(ck) || s(&c, "fp_scheme") != Some(scheme) || c.pointer("/opened_at/run_id").and_then(Value::as_str) != Some(run_id) {
                continue;
            }
            let fp = c.get("covers").and_then(Value::as_array).and_then(|a| a.iter().filter_map(Value::as_str).find(|f| !n.covers.iter().any(|x| x == f))).map(str::to_string);
            let Some(fp) = fp else { continue };
            let closed_fp = n.covers.first().cloned().unwrap_or_default();
            out.push(json!({"code": "rekey_suspect", "node": other, "run_id": run_id, "fp": fp,
                "detail": {"cluster_key": ck, "fp_scheme": scheme, "opened_by_run": run_id, "closed_fp": closed_fp,
                           "why": format!("the run that reported {closed_fp} gone opened a same-cluster issue under {fp}; a fix and a re-key look the same in the log")}}));
        }
    }

    /// One node's closes, reopens and flags (`NodeLineage` without changes); with `history` off,
    /// only the current close.
    fn closes_reopens(&self, n: &NodeState, history: bool, key: Option<(&str, &str)>) -> (Vec<Value>, Vec<Value>, Vec<Value>, BTreeSet<String>) {
        let evs = self.node_events(&n.id);
        let last_reopen = evs.iter().filter(|e| w(e) == "node.reopened").map(|e| e.seq).max().unwrap_or(0);
        let (mut closes, mut reopens, mut flags) = (vec![], vec![], vec![]);
        let mut cited = BTreeSet::new();
        for e in &evs {
            let c = content(e);
            match w(e) {
                "node.closed" => {
                    let current = e.seq > last_reopen;
                    if let Some(r) = c.pointer("/evidence/run_id").and_then(Value::as_str) {
                        cited.insert(r.to_string());
                    }
                    // history off: the current close; for a run or record key, the closes that
                    // cite it (what the key closed), current or not
                    let cites = match key {
                        Some(("run", v)) => c.pointer("/evidence/run_id").and_then(Value::as_str) == Some(v),
                        Some(("record", v)) => c.pointer("/evidence/record_digest").and_then(Value::as_str) == Some(v),
                        _ => current,
                    };
                    if !history && !cites {
                        continue;
                    }
                    let how = if !c["evidence"].is_null() && c.get("evidence").is_some() {
                        "evidence"
                    } else if c.get("override").is_some_and(|v| !v.is_null()) {
                        "override"
                    } else if c.get("cancel").is_some_and(|v| !v.is_null()) {
                        "cancel"
                    } else {
                        "other"
                    };
                    let mut run = Value::Null;
                    if how == "evidence" {
                        if let Some(r) = c.pointer("/evidence/run_id").and_then(Value::as_str) {
                            cited.insert(r.to_string());
                            run = self.run(n, r, true);
                        }
                    } else {
                        let detail = match how {
                            "override" => json!({"how": how, "policy_clause": c.pointer("/override/policy_clause")}),
                            "cancel" => json!({"how": how, "reason": c.pointer("/cancel/reason")}),
                            _ => json!({"how": how}),
                        };
                        flags.push(json!({"code": "closed_without_evidence", "node": n.id, "run_id": null, "fp": null, "detail": detail}));
                    }
                    if !run.is_null() {
                        let digest: Option<&str> = c.pointer("/evidence/record_digest").and_then(Value::as_str);
                        self.run_flags(&n.id, &run, Some(digest), &mut flags);
                        if n.kind == "issue" && current {
                            let at = flags.len() - flags.iter().rev().take_while(|f| f["code"] == "signer_not_evaluator" || f["code"] == "signer_inactive_now").count();
                            let mut rk = vec![];
                            self.rekey(n, run["run_id"].as_str().unwrap_or(""), &mut rk);
                            flags.splice(at..at, rk);
                        }
                    }
                    let merged_into = if s(&c, "outcome") == Some("duplicate") { n.edges.iter().find(|x| x.edge == "merged_into").map(|x| json!(x.to)).unwrap_or(Value::Null) } else { Value::Null };
                    closes.push(json!({"event": Value::Object(self.event_ref(e)), "signer": self.signer(&e.event.pubkey, e.seq),
                        "outcome": c.get("outcome").cloned().unwrap_or(json!("done")), "how": how, "current": current,
                        "evidence": c.get("evidence").cloned().unwrap_or(Value::Null), "run": run,
                        "override": c.get("override").cloned().unwrap_or(Value::Null), "cancel": c.get("cancel").cloned().unwrap_or(Value::Null),
                        "closed_at": c.get("closed_at").cloned().unwrap_or(Value::Null), "merged_into": merged_into}));
                }
                "node.reopened" if !history => {
                    if let Some(r) = c.pointer("/evidence/run_id").and_then(Value::as_str) {
                        cited.insert(r.to_string());
                    }
                }
                "node.reopened" => {
                    let cause = s(&c, "cause").map(str::to_string).unwrap_or_else(|| if c.get("evidence").is_some_and(|v| !v.is_null()) { "regression".into() } else { "override_reversed".into() });
                    let mut run = Value::Null;
                    if let Some(r) = c.pointer("/evidence/run_id").and_then(Value::as_str) {
                        cited.insert(r.to_string());
                        run = self.run(n, r, false);
                        self.run_flags(&n.id, &run, None, &mut flags);
                    }
                    reopens.push(json!({"event": Value::Object(self.event_ref(e)), "signer": self.signer(&e.event.pubkey, e.seq),
                        "cause": cause, "run": run, "reason": c.get("reason").cloned().unwrap_or(Value::Null)}));
                }
                _ => {}
            }
        }
        (closes, reopens, flags, cited)
    }

    /// The runs on `n` that carry evidence but did not close it (not cited by a close or reopen):
    /// what a reader of "why is this still open" needs, each with its `unmet` reason.
    fn open_runs(&self, n: &NodeState, cited: &BTreeSet<String>) -> Vec<Value> {
        let mut ids: Vec<String> = vec![];
        for e in self.node_events(&n.id) {
            if w(&e) == "evidence.attached" {
                if let Some(r) = s(&content(&e), "run_id") {
                    if !cited.contains(r) && !ids.iter().any(|x| x == r) {
                        ids.push(r.to_string());
                    }
                }
            }
        }
        ids.iter().map(|r| self.run(n, r, false)).collect()
    }

    fn node_lineage(&self, n: &NodeState, a: &LineageArgs) -> (Value, Vec<Value>) {
        let history = a.history.unwrap_or(true);
        let key = matches!(a.by.as_str(), "run" | "record").then_some((a.by.as_str(), a.value.as_str()));
        let (closes, reopens, mut flags, cited) = self.closes_reopens(n, history, key);
        let closed = n.state == "done" || n.state == "cancelled";
        if !closed && (n.kind == "issue" || n.kind == "change") {
            flags.push(json!({"code": "not_closed", "node": n.id, "run_id": null, "fp": null, "detail": null}));
        }
        let open = if a.by == "node" { self.open_runs(n, &cited) } else { vec![] };
        for r in &open {
            if r["unmet"] == "fp_scheme_mismatch" {
                flags.push(json!({"code": "fp_scheme_mismatch", "node": n.id, "run_id": r["run_id"], "fp": null, "detail": {"node_scheme": n.fp_scheme, "run_scheme": r["fp_scheme"]}}));
            }
        }
        let mut changes = vec![];
        if n.kind == "issue" && a.changes.unwrap_or(true) {
            for cid in self.src.changes_for(&n.id) {
                let Some(cn) = self.src.node(&cid) else { continue };
                let (cc, _, cflags, _) = self.closes_reopens(&cn, history, None);
                let merge = self.node_events(&cid).into_iter().rfind(|e| w(e) == "change.external_event" && s(&content(e), "event") == Some("merged")).map(|e| {
                    let c = content(&e);
                    let mut m = self.event_ref(&e);
                    m.insert("head_sha".into(), c.get("head_sha").cloned().unwrap_or(Value::Null));
                    m.insert("merge_sha".into(), c.get("merge_sha").cloned().unwrap_or(Value::Null));
                    Value::Object(m)
                });
                changes.push(json!({"node": cid, "state": cn.state, "pr": cn.pr, "head_sha": cn.head_sha, "merge": merge, "closes": cc}));
                flags.extend(cflags);
            }
        }
        let repo = n.repo.as_ref().map(|r| json!(r.key())).unwrap_or(Value::Null);
        let v = json!({"node": n.id, "kind": n.kind, "state": n.state, "repo": repo, "cluster_key": n.cluster_key, "fp_scheme": n.fp_scheme,
            "covers": n.covers, "opened_at": n.opened_at, "closes": closes, "reopens": reopens, "changes": changes, "flags": flags});
        (v, open)
    }
}

fn list_has(v: &Value, k: &str, want: &str) -> bool {
    v.get(k).and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x.as_str() == Some(want)))
}

/// The lineage read: the answer (`LineageResult`) or a refusal.
pub fn lineage(src: &dyn LineageSource, raw_args: &Value) -> Result<Value, Refusal> {
    let a = parse_args(raw_args)?;
    let (project, org_id) = src.project().ok_or(Refusal { reason: "project_not_created", detail: Value::Null })?;
    let as_of = src.head();
    let all = if a.by == "node" { vec![] } else { src.all_events() };
    let now = src.head_received_at();
    let cx = Ctx { src, versions: src.registry_versions(), events: Default::default(), now };
    let limit = a.limit.map(|l| l as usize).unwrap_or(DEFAULT_LIMIT);
    let offset = match &a.after {
        None => 0,
        Some(c) => c.strip_prefix(&format!("o:{as_of}:")).and_then(|x| x.parse::<usize>().ok()).ok_or_else(|| bad("after: not a cursor of this read at this head"))?,
    };

    // 1. key → nodes (in first-seen order) and the (node, run) pairs it matched
    let mut nodes: Vec<String> = vec![];
    let mut pairs: Vec<(String, String)> = vec![];
    let add = |nodes: &mut Vec<String>, n: &str| {
        if !nodes.iter().any(|x| x == n) {
            nodes.push(n.to_string());
        }
    };
    let v = a.value.as_str();
    match a.by.as_str() {
        "node" => {
            if src.node(v).is_none() {
                return Err(Refusal { reason: "node_not_found", detail: json!({"node": v}) });
            }
            nodes.push(v.to_string());
        }
        by => {
            for e in &all {
                let Some(n) = e.event.node_id() else { continue };
                let c = content(e);
                let x = w(e);
                let run = s(&c, "run_id").or_else(|| c.pointer("/evidence/run_id").and_then(Value::as_str));
                let hit = match by {
                    "run" => run == Some(v) && matches!(x, "findings.seen" | "evidence.attached" | "node.closed" | "node.reopened"),
                    "record" => (x == "evidence.attached" && s(&c, "record_digest") == Some(v)) || (x == "node.closed" && c.pointer("/evidence/record_digest").and_then(Value::as_str) == Some(v)),
                    "finding" => {
                        let scheme_ok = |sch: Option<&str>| a.fp_scheme.as_deref().is_none_or(|f| sch == Some(f));
                        match x {
                            "findings.seen" => scheme_ok(s(&c, "fp_scheme")) && (list_has(&c, "seen", v) || list_has(&c, "gone", v)),
                            "evidence.attached" => c.get("verdicts").and_then(Value::as_array).is_some_and(|vs| vs.iter().any(|t| s(t, "finding_fp") == Some(v))),
                            "node.created" => scheme_ok(s(&c, "fp_scheme")) && list_has(&c, "covers", v),
                            _ => false,
                        }
                    }
                    "sha" => {
                        let names = |k: &str| s(&c, k) == Some(v);
                        match x {
                            "findings.seen" | "evidence.attached" => names("sha"),
                            "node.closed" => c.pointer("/evidence/sha").and_then(Value::as_str) == Some(v),
                            "node.created" => names("head_sha") || names("base_sha"),
                            "change.external_event" => names("head_sha") || names("merge_sha"),
                            _ => false,
                        }
                    }
                    _ => false,
                };
                if hit {
                    add(&mut nodes, n);
                    if let (Some(r), true) = (run, matches!(x, "findings.seen" | "evidence.attached")) {
                        if !pairs.iter().any(|(pn, pr)| pn == n && pr == r) {
                            pairs.push((n.to_string(), r.to_string()));
                        }
                    }
                }
            }
            // by finding: nodes whose covers hold it now (a split or merge moved it here)
            if by == "finding" {
                for e in &all {
                    if let Some(n) = e.event.node_id() {
                        if !nodes.iter().any(|x| x == n) && matches!(w(e), "node.split" | "node.merged") {
                            if let Some(nn) = src.node(n) {
                                if nn.covers.iter().any(|c| c == v) {
                                    add(&mut nodes, n);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. each node's lineage, one page
    let mut flags = vec![];
    let total = nodes.len();
    let page: Vec<String> = nodes.into_iter().skip(offset).take(limit).collect();
    let mut out_nodes = vec![];
    let mut runs = vec![];
    for id in &page {
        let Some(n) = src.node(id) else { continue };
        let (nv, open) = cx.node_lineage(&n, &a);
        out_nodes.push(nv);
        runs.extend(open);
        for (pn, pr) in pairs.iter().filter(|(pn, _)| pn == id) {
            let cited = cx.node_events(pn).iter().any(|e| w(e) == "node.closed" && content(e).pointer("/evidence/run_id").and_then(Value::as_str) == Some(pr));
            runs.push(cx.run(&n, pr, cited));
        }
    }
    let next = (offset + page.len() < total).then(|| format!("o:{as_of}:{}", offset + page.len()));
    if next.is_some() {
        flags.push(json!({"code": "truncated", "node": null, "run_id": null, "fp": null, "detail": {"total": total, "returned": page.len()}}));
    }
    if total == 0 {
        let detail = match a.by.as_str() {
            "finding" => json!("no node covers it and no run lists it under this scheme; a re-keyed finding looks like this from its old key"),
            by => json!(format!("no event in this log names this {by}")),
        };
        let fp = if a.by == "finding" { json!(v) } else { Value::Null };
        let run_id = if a.by == "run" { json!(v) } else { Value::Null };
        flags.push(json!({"code": "not_found", "node": null, "run_id": run_id, "fp": fp, "detail": detail}));
    }
    Ok(json!({"as_of_seq": as_of, "project": project, "org_id": org_id, "query": raw_args, "nodes": out_nodes, "runs": runs, "flags": flags, "next": next}))
}

/// The in-memory log as a lineage source (tests, the fixture).
impl LineageSource for crate::work::log::Log<crate::work::state::MemState> {
    fn head(&self) -> u64 {
        crate::work::state::StateSource::head(&self.source)
    }
    fn head_received_at(&self) -> u64 {
        self.events_after(0, None).last().map(|e| e.received_at).unwrap_or(0)
    }
    fn project(&self) -> Option<(String, Option<String>)> {
        self.source.state.project.as_ref().map(|p| (p.id.clone(), p.org_id.clone()))
    }
    fn node(&self, id: &str) -> Option<NodeState> {
        crate::work::log::Log::node(self, id).cloned()
    }
    fn changes_for(&self, issue: &str) -> Vec<String> {
        crate::work::state::StateSource::changes_for(&self.source, issue).into_iter().collect()
    }
    fn node_events(&self, id: &str) -> Vec<StoredEvent> {
        self.events_after(0, Some(id)).into_iter().cloned().collect()
    }
    fn all_events(&self) -> Vec<StoredEvent> {
        self.events_after(0, None).into_iter().cloned().collect()
    }
    fn registry_versions(&self) -> Vec<(u64, Registry)> {
        crate::work::log::Log::registry_versions(self).to_vec()
    }
}

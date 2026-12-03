//! Goals: the rules the log enforces, the derived views and `next()` ordering. Every event is
//! really signed (the fixture keyring); the log verifies BIP-340.

use serde_json::{json, Value};
use sharedcontext::work::fixture::{self, Scenario, ADAPTER, AGENT_A, AGENT_B, PERSON, STEWARD, SYSTEM};
use sharedcontext::work::goals;
use sharedcontext::work::log::Log;
use sharedcontext::work::policy::Policy;
use sharedcontext::work::types::PolicyDoc;
use sharedcontext::work::verify::RejectReason;

const DAY: u64 = 86_400;

fn project(policy: Policy) -> Scenario {
    let mut t = Scenario::new(policy);
    let e = t.ev(STEWARD, "project.created", None, json!({"name": "goals"}));
    t.ok(e);
    t
}

fn goal_body(owner: &str, weight: i64, from: u64, to: u64, measures: Value) -> Value {
    json!({"kind": "goal", "title": "Cut login takeover risk", "owner": owner, "horizon": {"from": from, "to": to}, "weight": weight, "measures": measures})
}

fn goal(t: &mut Scenario, actor: &str, owner: &str, weight: i64, from: u64, to: u64, measures: Value) -> String {
    let id = t.node_id();
    let e = t.ev(actor, "node.created", Some(&id), goal_body(owner, weight, from, to, measures));
    t.ok(e);
    id
}

fn epic(t: &mut Scenario, parent: Option<&str>) -> String {
    let id = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&id), json!({"kind": "epic", "title": "epic", "parent": parent}));
    t.ok(e);
    id
}

fn plain(t: &mut Scenario, kind: &str, severity: &str, parent: Option<&str>) -> String {
    let id = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&id), json!({"kind": kind, "title": format!("{kind} {id}"), "severity": severity, "parent": parent}));
    t.ok(e);
    id
}

fn link(t: &mut Scenario, actor: &str, from: &str, edge: &str, to: &str) {
    let e = t.ev(actor, "node.linked", Some(from), json!({"edge": edge, "to": to}));
    t.ok(e);
}

fn close_by_evidence(t: &mut Scenario, id: &str, fps: &[&str], run: &str) {
    let e = t.findings(id, run, "sha-x", &[], fps);
    t.ok(e);
    let verdicts = fps.iter().map(|f| Scenario::verdict(f, "pass")).collect();
    let e = t.evidence(id, run, "sha-x", "Build", "full", "exact", verdicts);
    let a = t.ok(e);
    assert_eq!(a.reactions().len(), 1, "{id} closes by reaction");
}

fn progress(t: &Scenario, g: &str) -> (u64, u64, u64) {
    let p = goals::progress(&t.log.state, t.log.node(g).unwrap());
    (p.closed, p.counted, p.permille)
}

fn measure(name: &str, target: i64, direction: &str) -> Value {
    json!({"name": name, "target": target, "unit": "count", "source": "evaluator", "direction": direction})
}

// ---- creation, update, move, transitions ------------------------------------------------

#[test]
fn goal_creation_needs_owner_or_steward_a_person_owner_bounds_horizon_and_valid_measures() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let id = t.node_id();
    let cases: Vec<(&str, &str, Value, RejectReason)> = vec![
        ("agent creates", AGENT_A, goal_body(PERSON, 10, now, now + DAY, json!([])), RejectReason::RoleNotAllowed),
        ("person creates a goal owned by someone else", PERSON, goal_body(STEWARD, 10, now, now + DAY, json!([])), RejectReason::RoleNotAllowed),
        ("system creates", SYSTEM, goal_body(PERSON, 10, now, now + DAY, json!([])), RejectReason::RoleNotAllowed),
        ("owner is an agent", PERSON, goal_body(AGENT_A, 10, now, now + DAY, json!([])), RejectReason::InvalidValue),
        ("owner unknown", STEWARD, goal_body("ab".repeat(32).as_str(), 10, now, now + DAY, json!([])), RejectReason::InvalidValue),
        ("weight above max", PERSON, goal_body(PERSON, 101, now, now + DAY, json!([])), RejectReason::InvalidValue),
        ("weight below min", PERSON, goal_body(PERSON, -1, now, now + DAY, json!([])), RejectReason::InvalidValue),
        ("empty horizon", PERSON, goal_body(PERSON, 10, now, now, json!([])), RejectReason::InvalidValue),
        ("measure without target", PERSON, goal_body(PERSON, 10, now, now + DAY, json!([{"name": "m", "unit": "count", "source": "s"}])), RejectReason::InvalidValue),
        ("duplicate measure names", PERSON, goal_body(PERSON, 10, now, now + DAY, json!([measure("m", 1, "at_least"), measure("m", 2, "at_least")])), RejectReason::InvalidValue),
        ("unknown direction", PERSON, goal_body(PERSON, 10, now, now + DAY, json!([measure("m", 1, "sideways")])), RejectReason::InvalidValue),
        ("measure without source", PERSON, goal_body(PERSON, 10, now, now + DAY, json!([{"name": "m", "target": 1, "unit": "count"}])), RejectReason::InvalidValue),
        ("fractional target", PERSON, goal_body(PERSON, 10, now, now + DAY, json!([{"name": "m", "target": 0.5, "unit": "ratio", "source": "s"}])), RejectReason::BadPayload),
    ];
    for (label, actor, body, reason) in cases {
        let e = t.ev(actor, "node.created", Some(&id), body);
        t.no(label, e, reason);
    }
    let mut no_weight = goal_body(PERSON, 10, now, now + DAY, json!([]));
    no_weight.as_object_mut().unwrap().remove("weight");
    let e = t.ev(PERSON, "node.created", Some(&id), no_weight);
    t.no("weight is required", e, RejectReason::InvalidValue);
    // its `owner` may create it, and so may a steward for someone else
    let e = t.ev(PERSON, "node.created", Some(&id), goal_body(PERSON, 10, now, now + DAY, json!([measure("m", 1, "at_least")])));
    t.ok(e);
    let g2 = goal(&mut t, STEWARD, PERSON, 100, now, now + DAY, json!([]));
    assert_eq!(t.state_of(&id), "in_progress");
    assert_eq!(t.log.node(&g2).unwrap().owner.as_deref(), Some(PERSON));
}

#[test]
fn goals_and_parents_stay_apart() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let g = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([]));
    let e1 = epic(&mut t, None);
    let id = t.node_id();
    let e = t.ev(PERSON, "node.created", Some(&id), json!({"kind": "goal", "title": "nested", "owner": PERSON, "horizon": {"from": now, "to": now + 10}, "weight": 1, "parent": e1}));
    t.no("goal under an epic", e, RejectReason::InvalidValue);
    let e = t.ev(PERSON, "node.created", Some(&id), json!({"kind": "issue", "title": "under a goal", "parent": g}));
    t.no("issue under a goal", e, RejectReason::InvalidValue);
    let e = t.ev(PERSON, "node.moved", Some(&e1), json!({"parent": g}));
    t.no("epic moved under a goal", e, RejectReason::InvalidValue);
    let e = t.ev(PERSON, "node.moved", Some(&g), json!({"parent": e1}));
    t.no("goal moved under an epic", e, RejectReason::InvalidValue);
}

#[test]
fn goal_updates_by_owner_or_steward_within_bounds_owner_transfer_by_steward() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let g = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([]));
    let e = t.ev(AGENT_A, "node.updated", Some(&g), json!({"patch": {"title": "agent renames"}}));
    t.no("agent updates a goal", e, RejectReason::RoleNotAllowed);
    let e = t.ev(PERSON, "node.updated", Some(&g), json!({"patch": {"weight": 101}}));
    t.no("reweight out of bounds", e, RejectReason::InvalidValue);
    let e = t.ev(PERSON, "node.updated", Some(&g), json!({"patch": {"horizon": {"from": now + 10, "to": now}}}));
    t.no("horizon backwards", e, RejectReason::InvalidValue);
    let e = t.ev(PERSON, "node.updated", Some(&g), json!({"patch": {"owner": STEWARD}}));
    t.no("owner transfer by the goal's owner", e, RejectReason::FieldNotOwned);
    let e = t.ev(PERSON, "node.updated", Some(&g), json!({"patch": {"weight": 70, "horizon": {"from": now, "to": now + 2 * DAY}, "title": "Cut takeover risk to zero"}, "reason": "Q4 planning"}));
    t.ok(e);
    let n = t.log.node(&g).unwrap();
    assert_eq!((n.weight, n.horizon.unwrap().to), (Some(70), now + 2 * DAY));
    let e = t.ev(STEWARD, "node.updated", Some(&g), json!({"patch": {"owner": AGENT_B}}));
    t.no("owner transfer to an agent", e, RejectReason::InvalidValue);
    let e = t.ev(STEWARD, "node.updated", Some(&g), json!({"patch": {"owner": STEWARD}}));
    t.ok(e);
    let e = t.ev(PERSON, "node.updated", Some(&g), json!({"patch": {"weight": 5}}));
    t.no("the former owner no longer acts for the goal", e, RejectReason::RoleNotAllowed);
    let i = plain(&mut t, "issue", "high", None);
    let e = t.ev(PERSON, "node.updated", Some(&i), json!({"patch": {"weight": 5}}));
    t.no("weight on an issue", e, RejectReason::InvalidValue);
}

#[test]
fn goal_rows_are_owner_only_and_work_rows_do_not_apply() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let g = goal(&mut t, STEWARD, PERSON, 10, now, now + DAY, json!([]));
    let e = t.mv(AGENT_A, &g, "in_progress", "backlog", "G01");
    t.no("agent parks", e, RejectReason::RoleNotAllowed);
    let e = t.mv(PERSON, &g, "in_progress", "ready", "T13");
    t.no("a `*` row on a goal", e, RejectReason::NoPolicyRow);
    let e = t.mv(PERSON, &g, "in_progress", "done", "-");
    t.no("transition to done", e, RejectReason::DoneRequiresEvidence);
    let e = t.mv(PERSON, &g, "in_progress", "backlog", "G01");
    t.ok(e);
    let e = t.mv(STEWARD, &g, "backlog", "in_progress", "G02");
    t.ok(e);
    assert_eq!(t.state_of(&g), "in_progress");
    let e = t.claim(PERSON, &g, "fix", None);
    t.no("claim a goal", e, RejectReason::WrongNodeKind);
    assert!(!t.log.state.claimable(&t.log.effective_params(), t.log.node(&g).unwrap()), "goals are never claimable");
}

// ---- the serves edge ----------------------------------------------------------------------

#[test]
fn serves_points_from_work_to_an_open_goal_and_goals_are_sinks() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let g = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([]));
    let g2 = goal(&mut t, PERSON, PERSON, 20, now, now + DAY, json!([]));
    let i = t.issue("probe", "high", &["fp:z1"], None, "run-1", "sha-1");
    let j = t.issue("probe 2", "high", &["fp:z2"], None, "run-1", "sha-1");
    let e = t.ev(AGENT_A, "node.linked", Some(&i), json!({"edge": "serves", "to": j}));
    t.no("serves to an issue", e, RejectReason::InvalidEdge);
    let e = t.ev(PERSON, "node.linked", Some(&g), json!({"edge": "serves", "to": g2}));
    t.no("goal serves goal", e, RejectReason::InvalidEdge);
    let e = t.ev(AGENT_A, "node.linked", Some(&i), json!({"edge": "blocks", "to": g}));
    t.no("blocks a goal", e, RejectReason::InvalidEdge);
    let e = t.ev(PERSON, "node.linked", Some(&g), json!({"edge": "blocks", "to": i}));
    t.no("a goal blocks work", e, RejectReason::InvalidEdge);
    link(&mut t, AGENT_A, &i, "serves", &g);
    link(&mut t, AGENT_A, &i, "serves", &g2);
    link(&mut t, AGENT_A, &i, "serves", &g); // idempotent
    assert_eq!(t.log.node(&i).unwrap().serves().count(), 2, "many-to-many, no duplicate edge");
    assert!(t.log.node(&g).unwrap().served_by.contains(&i));
    let e = t.ev(AGENT_A, "node.unlinked", Some(&i), json!({"edge": "serves", "to": g2}));
    t.ok(e);
    assert!(t.log.node(&g2).unwrap().served_by.is_empty());
    // done work may still be credited to a goal (node.linked:serves is allowed on a closed node)
    close_by_evidence(&mut t, &j, &["fp:z2"], "run-2");
    link(&mut t, AGENT_B, &j, "serves", &g);
    assert_eq!(progress(&t, &g), (1, 2, 500));
    let e = t.ev(AGENT_B, "node.linked", Some(&j), json!({"edge": "relates", "to": i}));
    t.no("other edges stay closed on a done node", e, RejectReason::NodeClosed);
    // a closed goal takes no new work
    let e = t.ev(PERSON, "node.closed", Some(&g2), json!({"outcome": "cancelled", "reason": "merged into the other goal"}));
    t.ok(e);
    let e = t.ev(AGENT_A, "node.linked", Some(&i), json!({"edge": "serves", "to": g2}));
    t.no("serves a closed goal", e, RejectReason::NodeClosed);
}

#[test]
fn split_children_inherit_the_parents_goals() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let g = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([]));
    let i = t.issue("splittable", "high", &["fp:a", "fp:b"], None, "run-1", "sha-1");
    link(&mut t, AGENT_A, &i, "serves", &g);
    let (a, b) = (t.node_id(), t.node_id());
    let e = t.ev(AGENT_A, "node.split", Some(&i), json!({"into": [{"node_id": a, "title": "a", "covers": ["fp:a"]}, {"node_id": b, "title": "b", "covers": ["fp:b"]}]}));
    t.ok(e);
    let e = t.ev(AGENT_A, "node.closed", Some(&i), json!({"outcome": "cancelled", "cancel": {"reason": "split"}}));
    t.ok(e);
    for c in [&a, &b] {
        assert_eq!(t.log.node(c).unwrap().serves().collect::<Vec<_>>(), vec![g.as_str()]);
    }
    assert_eq!(goals::served_work(&t.log.state, t.log.node(&g).unwrap()).0, vec![a.clone(), b.clone()], "the cancelled parent drops out, its children count");
    let child = t.node_id();
    let e = t.ev(AGENT_A, "node.split", Some(&g), json!({"into": [{"node_id": child, "covers": ["x"]}]}));
    t.no("split a goal", e, RejectReason::WrongNodeKind);
}

// ---- progress, measures, at_risk ------------------------------------------------------------

#[test]
fn progress_counts_issues_and_changes_through_the_parent_tree_closed_by_proof_cancelled_excluded() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let g = goal(&mut t, PERSON, PERSON, 10, now, now + 30 * DAY, json!([]));
    let e1 = epic(&mut t, None);
    let i1 = t.issue("i1", "high", &["fp:1"], Some(&e1), "run-1", "sha-1");
    let i2 = t.issue("i2", "high", &["fp:2"], Some(&e1), "run-1", "sha-1");
    let i3 = t.issue("i3", "high", &["fp:3"], Some(&e1), "run-1", "sha-1");
    let task = plain(&mut t, "task", "low", Some(&e1));
    let i4 = t.issue("i4 under the task", "high", &["fp:4"], Some(&task), "run-1", "sha-1");
    let cancelled = plain(&mut t, "issue", "low", Some(&e1));
    let i5 = t.issue("i5 direct", "high", &["fp:5"], None, "run-1", "sha-1");
    let c1 = plain(&mut t, "change", "low", None);
    let elsewhere = t.issue("not served", "high", &["fp:9"], None, "run-1", "sha-1");
    link(&mut t, PERSON, &e1, "serves", &g);
    link(&mut t, PERSON, &i5, "serves", &g);
    link(&mut t, AGENT_A, &c1, "serves", &g);
    let e = t.ev(AGENT_A, "node.closed", Some(&cancelled), json!({"outcome": "cancelled", "cancel": {"reason": "noise"}}));
    t.ok(e);
    let (counted, _) = goals::served_work(&t.log.state, t.log.node(&g).unwrap());
    let mut want = vec![i1.clone(), i2.clone(), i3.clone(), i4.clone(), i5.clone(), c1.clone()];
    want.sort();
    assert_eq!(counted, want, "issues and changes through the epic (and the task), direct links; no epic, task, cancelled or unserved node");
    assert!(!counted.contains(&elsewhere));
    assert_eq!(progress(&t, &g), (0, 6, 0));
    close_by_evidence(&mut t, &i1, &["fp:1"], "run-2");
    assert_eq!(progress(&t, &g), (1, 6, 166), "closed by system evidence");
    let e = t.ev(STEWARD, "node.closed", Some(&i2), json!({"outcome": "done", "override": {"reason": "fixed out of band", "policy_clause": "§5 override"}}));
    t.ok(e);
    assert_eq!(progress(&t, &g), (2, 6, 333), "a steward override counts as closed");
    let e = t.findings(&i1, "run-3", "sha-y", &["fp:1"], &[]);
    let a = t.ok(e);
    assert_eq!(a.reactions().len(), 1, "regression reopens");
    assert_eq!(progress(&t, &g), (1, 6, 166), "a regression takes the credit back");
    let e = t.ev(AGENT_A, "node.moved", Some(&i3), json!({"parent": null}));
    t.ok(e);
    assert_eq!(progress(&t, &g), (1, 5, 200), "moved out of the served epic");
    let e = t.ev(AGENT_A, "node.unlinked", Some(&i5), json!({"edge": "serves", "to": g}));
    t.ok(e);
    assert_eq!(progress(&t, &g), (1, 4, 250), "unlinked");
    // the same numbers through every lookup (ProjectState, MemState, the log as a StateSource)
    let gn = t.log.node(&g).unwrap().clone();
    let via_mem = goals::progress(&t.log.source, &gn);
    let via_dyn = goals::progress(&t.log.source as &dyn sharedcontext::work::StateSource, &gn);
    assert_eq!((via_mem, via_dyn), (goals::progress(&t.log.state, &gn), goals::progress(&t.log.state, &gn)));
}

#[test]
fn done_unverified_counts_as_not_closed_and_an_external_close_never_closes_a_goal() {
    let mut pol = Policy::default_policy();
    pol.external.state_changed_mode = "done_unverified".into();
    let mut t = project(pol);
    let now = t.now;
    let g = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([]));
    let i = t.issue("mode b", "high", &["fp:1"], None, "run-1", "sha-1");
    link(&mut t, AGENT_A, &i, "serves", &g);
    let e = t.ev(ADAPTER, "external.state_changed", Some(&i), json!({"system": "jira", "from": "open", "to": "done"}));
    let a = t.ok(e);
    assert_eq!(a.reactions().len(), 1, "mode B closes the issue done(unverified)");
    assert_eq!(progress(&t, &g), (0, 1, 0), "unverified is not proof");
    let e = t.ev(ADAPTER, "external.state_changed", Some(&g), json!({"system": "jira", "from": "open", "to": "done"}));
    let a = t.ok(e);
    assert!(a.reactions().is_empty(), "the service never closes a goal");
    assert_eq!(t.state_of(&g), "in_progress");
    assert!(t.log.rejects.is_empty(), "no silent system reject");
}

#[test]
fn measures_are_set_by_owner_or_steward_and_observed_by_the_system_latest_by_time() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let g = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([measure("p95_ms", 300, "at_most")]));
    let set = |m: Value| json!({"measures": m, "reason": "re-baseline"});
    let e = t.ev(AGENT_A, "goal.measures_set", Some(&g), set(json!([measure("x", 1, "at_least")])));
    t.no("agent sets measures", e, RejectReason::RoleNotAllowed);
    let other = goal(&mut t, STEWARD, STEWARD, 10, now, now + DAY, json!([]));
    let e = t.ev(PERSON, "goal.measures_set", Some(&other), set(json!([measure("x", 1, "at_least")])));
    t.no("person sets measures on a goal it does not own", e, RejectReason::RoleNotAllowed);
    let i = plain(&mut t, "issue", "low", None);
    let e = t.ev(PERSON, "goal.measures_set", Some(&i), set(json!([measure("x", 1, "at_least")])));
    t.no("measures on an issue", e, RejectReason::WrongNodeKind);
    let e = t.ev(PERSON, "goal.measures_set", Some(&g), set(json!([measure("p95_ms", 300, "at_most"), measure("coverage_bp", 8000, "at_least")])));
    t.ok(e);
    let e = t.ev(STEWARD, "goal.measures_set", Some(&other), set(json!([measure("y", 0, "at_most")])));
    t.ok(e);
    let obs = |m: &str, value: Value, at: u64| json!({"measure": m, "value": value, "at": at, "source_ref": "run-9"});
    for (label, actor, body, reason) in [
        ("person observes", PERSON, obs("p95_ms", json!(250), now), RejectReason::RoleNotAllowed),
        ("agent observes", AGENT_A, obs("p95_ms", json!(250), now), RejectReason::RoleNotAllowed),
        ("steward observes", STEWARD, obs("p95_ms", json!(250), now), RejectReason::RoleNotAllowed),
        ("unknown measure", SYSTEM, obs("nope", json!(1), now), RejectReason::InvalidValue),
        ("no value", SYSTEM, json!({"measure": "p95_ms", "at": now}), RejectReason::InvalidValue),
        ("no time", SYSTEM, json!({"measure": "p95_ms", "value": 1}), RejectReason::InvalidValue),
    ] {
        let e = t.ev(actor, "measure.observed", Some(&g), body);
        t.no(label, e, reason);
    }
    let e = t.ev(SYSTEM, "measure.observed", Some(&i), obs("p95_ms", json!(1), now));
    t.no("observation on an issue", e, RejectReason::WrongNodeKind);
    for (m, v, at) in [("p95_ms", 410, now + 100), ("coverage_bp", 8100, now + 100), ("p95_ms", 280, now + 50)] {
        let e = t.ev(SYSTEM, "measure.observed", Some(&g), obs(m, json!(v), at));
        t.ok(e);
    }
    let n = t.log.node(&g).unwrap();
    assert_eq!(n.observations["p95_ms"].value, 410, "a backfilled older observation does not replace the latest");
    assert_eq!(goals::measure_met(n, "p95_ms"), Some(false), "at_most 300");
    assert_eq!(goals::measure_met(n, "coverage_bp"), Some(true), "at_least 8000");
    assert!(!goals::measures_met(n));
    let st = goals::measures_status(n);
    assert_eq!(st[0]["latest"]["value"], 410);
    assert_eq!(st[1]["direction"], "at_least");
    let e = t.ev(SYSTEM, "measure.observed", Some(&g), obs("p95_ms", json!(290), now + 200));
    t.ok(e);
    assert!(goals::measures_met(t.log.node(&g).unwrap()));
    assert_eq!(t.log.node(&g).unwrap().measures_history.len(), 1);
}

#[test]
fn at_risk_compares_the_elapsed_horizon_with_progress_plus_the_policy_margin() {
    let mut t = project(Policy::default_policy());
    let t0 = t.now + 100;
    let g = goal(&mut t, PERSON, PERSON, 10, t0, t0 + 1000, json!([]));
    let a = t.issue("a", "high", &["fp:a"], None, "run-1", "sha-1");
    let b = t.issue("b", "high", &["fp:b"], None, "run-1", "sha-1");
    link(&mut t, AGENT_A, &a, "serves", &g);
    link(&mut t, AGENT_A, &b, "serves", &g);
    let risk = |t: &Scenario, now: u64| {
        let n = t.log.node(&g).unwrap();
        goals::at_risk(n, &goals::progress(&t.log.state, n), now, t.log.effective_params().goal_at_risk_margin_permille)
    };
    assert!(!risk(&t, t0 - 50) && !risk(&t, t0 + 200), "before the start, and at 20% with margin 200");
    assert!(risk(&t, t0 + 201), "21% elapsed, nothing closed");
    close_by_evidence(&mut t, &a, &["fp:a"], "run-2");
    assert!(!risk(&t, t0 + 700) && risk(&t, t0 + 701), "50% done: at risk past 70%");
    assert!(risk(&t, t0 + 5000), "past the horizon: elapsed clamps to 1000");
    let view = t.log.state.node_view_at(&t.log.effective_params(), &g, t0 + 701).unwrap();
    assert_eq!((view["at_risk"].clone(), view["horizon_elapsed_permille"].clone(), view["progress"]["permille"].clone()), (json!(true), json!(701), json!(500)));
    // the margin is a fold param: project.policy_set{params} changes it from a seq on
    let doc = PolicyDoc { actors: t.log.policy.actors.clone(), params: Some(json!({"goal_at_risk_margin_permille": 0})) };
    let e = t.policy_set(&doc, None);
    t.ok(e);
    let e = t.ev(PERSON, "note.added", Some(&g), json!({"layer": "working", "text": "tick"}));
    t.ok(e);
    assert!(risk(&t, t0 + 501), "margin 0: at risk as soon as elapsed passes progress");
    let e = t.ev(PERSON, "node.closed", Some(&g), json!({"outcome": "cancelled", "reason": "superseded"}));
    t.ok(e);
    assert!(!risk(&t, t0 + 5000), "a closed goal is never at risk");
}

// ---- close -------------------------------------------------------------------------------

#[test]
fn a_goal_is_closed_by_its_owner_or_a_steward_with_a_reason_never_by_the_system() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let g = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([measure("m", 1, "at_least")]));
    let g2 = goal(&mut t, STEWARD, STEWARD, 10, now, now + DAY, json!([]));
    for (label, actor, body, reason) in [
        ("system with a reason", SYSTEM, json!({"outcome": "done", "reason": "all served work closed"}), RejectReason::RoleNotAllowed),
        ("system with evidence", SYSTEM, json!({"outcome": "done", "evidence": {"run_id": "run-1"}}), RejectReason::RoleNotAllowed),
        ("agent", AGENT_A, json!({"outcome": "done", "reason": "r"}), RejectReason::RoleNotAllowed),
        ("adapter", ADAPTER, json!({"outcome": "done", "reason": "r"}), RejectReason::RoleNotAllowed),
        ("duplicate outcome", PERSON, json!({"outcome": "duplicate", "reason": "r"}), RejectReason::InvalidValue),
        ("no reason", PERSON, json!({"outcome": "done"}), RejectReason::InvalidValue),
        ("blank reason", PERSON, json!({"outcome": "done", "reason": "  "}), RejectReason::InvalidValue),
        ("override form", PERSON, json!({"outcome": "done", "override": {"reason": "r", "policy_clause": "c"}}), RejectReason::InvalidValue),
        ("done with cancel{}", PERSON, json!({"outcome": "done", "cancel": {"reason": "r"}}), RejectReason::InvalidValue),
    ] {
        let e = t.ev(actor, "node.closed", Some(&g), body);
        t.no(label, e, reason);
    }
    let e = t.ev(PERSON, "node.closed", Some(&g2), json!({"outcome": "cancelled", "reason": "not mine"}));
    t.no("person closes another's goal", e, RejectReason::RoleNotAllowed);
    // measures need not be met by default
    let e = t.ev(PERSON, "node.closed", Some(&g), json!({"outcome": "done", "reason": "shipped"}));
    t.ok(e);
    let c = t.log.node(&g).unwrap().closed.clone().unwrap();
    assert_eq!((c.mode.as_str(), c.reason.as_deref()), ("decision", Some("shipped")));
    let e = t.ev(STEWARD, "node.closed", Some(&g2), json!({"outcome": "cancelled", "cancel": {"reason": "re-scoped"}}));
    t.ok(e);
    assert_eq!(t.log.node(&g2).unwrap().closed.as_ref().unwrap().mode, "cancel");
    // reopen is the steward's reversal; a goal comes back in_progress
    let e = t.ev(STEWARD, "node.reopened", Some(&g), json!({"cause": "override_reversed", "reason": "closed too early"}));
    t.ok(e);
    assert_eq!(t.state_of(&g), "in_progress");
    assert_eq!(t.log.node(&g).unwrap().close_history.len(), 1);
}

#[test]
fn policy_can_require_measures_met_before_a_goal_closes_done() {
    let mut pol = Policy::default_policy();
    pol.goals.goal_close_requires_measures_met = true;
    let mut t = project(pol);
    let now = t.now;
    let g = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([measure("open", 0, "at_most"), measure("bp", 9000, "at_least")]));
    let e = t.ev(PERSON, "node.closed", Some(&g), json!({"outcome": "done", "reason": "r"}));
    let r = t.no("no observations yet", e, RejectReason::CloseRuleUnmet);
    assert_eq!(r.detail.unwrap()["measures"], json!(["open", "bp"]));
    let e = t.ev(SYSTEM, "measure.observed", Some(&g), json!({"measure": "open", "value": 0, "at": now}));
    t.ok(e);
    let e = t.ev(SYSTEM, "measure.observed", Some(&g), json!({"measure": "bp", "value": 8999, "at": now}));
    t.ok(e);
    let e = t.ev(STEWARD, "node.closed", Some(&g), json!({"outcome": "done", "reason": "r"}));
    let r = t.no("one measure short (stewards too)", e, RejectReason::CloseRuleUnmet);
    assert_eq!(r.detail.unwrap()["measures"], json!(["bp"]));
    let e = t.ev(SYSTEM, "measure.observed", Some(&g), json!({"measure": "bp", "value": 9000, "at": now + 1}));
    t.ok(e);
    let e = t.ev(PERSON, "node.closed", Some(&g), json!({"outcome": "done", "reason": "both measures met"}));
    t.ok(e);
    // cancelling is never gated; a goal without measures is vacuously met
    let g2 = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([measure("x", 1, "at_least")]));
    let e = t.ev(PERSON, "node.closed", Some(&g2), json!({"outcome": "cancelled", "reason": "dropped"}));
    t.ok(e);
    let g3 = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([]));
    let e = t.ev(PERSON, "node.closed", Some(&g3), json!({"outcome": "done", "reason": "no measures to meet"}));
    t.ok(e);
}

// ---- next() ------------------------------------------------------------------------------

#[test]
fn next_ranks_severity_then_goal_weight_then_transitive_unblock_count_then_age() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let g_high = goal(&mut t, PERSON, PERSON, 90, now, now + DAY, json!([]));
    let g_low = goal(&mut t, PERSON, PERSON, 10, now, now + DAY, json!([]));
    let g_gone = goal(&mut t, PERSON, PERSON, 100, now, now + DAY, json!([]));
    let e1 = epic(&mut t, None);
    link(&mut t, PERSON, &e1, "serves", &g_high);
    let x1 = plain(&mut t, "issue", "critical", None); // severity first, no goal
    let x2 = plain(&mut t, "issue", "high", Some(&e1)); // w90 via the epic
    let x3 = plain(&mut t, "issue", "high", None); // w10, unblocks 2 (transitive)
    let x4 = plain(&mut t, "issue", "high", None); // w10, unblocks 1
    let x5 = plain(&mut t, "issue", "high", None); // w0, unblocks 3
    let x6 = plain(&mut t, "issue", "high", Some(&e1)); // w90, younger than x2
    let x7 = plain(&mut t, "issue", "high", None); // serves only a closed goal: w0
    let x8 = plain(&mut t, "issue", "medium", Some(&e1)); // w90 but medium
    let x9 = plain(&mut t, "issue", "high", Some(&e1)); // w90 via the epic and w10 directly: max
    let ys: Vec<String> = (0..6).map(|_| plain(&mut t, "issue", "low", None)).collect();
    for (from, goal_id) in [(&x3, &g_low), (&x4, &g_low), (&x7, &g_gone), (&x9, &g_low)] {
        link(&mut t, AGENT_A, from, "serves", goal_id);
    }
    link(&mut t, AGENT_A, &x3, "blocks", &ys[0]);
    link(&mut t, AGENT_A, &ys[0], "blocks", &ys[1]);
    link(&mut t, AGENT_A, &x4, "blocks", &ys[2]);
    for y in &ys[3..6] {
        link(&mut t, AGENT_A, &x5, "blocks", y);
    }
    let e = t.ev(PERSON, "node.closed", Some(&g_gone), json!({"outcome": "cancelled", "reason": "dropped"}));
    t.ok(e);
    let next = t.log.next(None, 50, None, t.now);
    let order: Vec<&str> = next.iter().map(|v| v["node"].as_str().unwrap()).collect();
    let want: Vec<&str> = [&x1, &x2, &x6, &x9, &x3, &x4, &x5, &x7, &x8].iter().map(|s| s.as_str()).collect();
    assert_eq!(order, want, "blocked ys are not claimable; goals are never listed");
    let by = |id: &str| next.iter().find(|v| v["node"] == id).unwrap().clone();
    assert_eq!((by(&x9)["goal_weight"].clone(), by(&x3)["unblock_count"].clone(), by(&x5)["unblock_count"].clone(), by(&x7)["goal_weight"].clone()), (json!(90), json!(2), json!(3), json!(0)));
    let x9_goals: Vec<Value> = by(&x9)["goals"].as_array().unwrap().iter().map(|g| json!([g["goal"], g["via"], g["weight"]])).collect();
    assert_eq!(x9_goals, vec![json!([g_high, e1, 90]), json!([g_low, x9, 10])]);
    assert_eq!(by(&x2)["goals"][0]["progress"], json!({"closed": 0, "counted": 4, "permille": 0}), "x2, x6, x8, x9 under the epic");
    // deterministic: a second call, and a fresh replay of the same log, give the same order
    assert_eq!(t.log.next(None, 50, None, t.now), next);
    let mut replay = Log::for_tests(Policy::default_policy());
    for e in &t.log.events {
        replay.restore(e).unwrap();
    }
    assert_eq!(replay.next(None, 50, None, t.now), next);
}

// ---- context -----------------------------------------------------------------------------

#[test]
fn context_bundles_the_goals_a_node_serves_with_their_pins_and_measures() {
    let mut t = project(Policy::default_policy());
    let now = t.now;
    let g = goal(&mut t, PERSON, PERSON, 60, now, now + 1000, json!([measure("open", 0, "at_most")]));
    let e = t.ev(PERSON, "context.pinned", Some(&g), json!({"text": "measure on production only"}));
    t.ok(e);
    let e1 = epic(&mut t, None);
    link(&mut t, PERSON, &e1, "serves", &g);
    let i = t.issue("deep", "high", &["fp:1"], Some(&e1), "run-1", "sha-1");
    let ctx = t.log.context_at(&i, now + 900).unwrap();
    let goals_ctx = ctx["goals"].as_array().unwrap();
    assert_eq!(goals_ctx.len(), 1);
    let gc = &goals_ctx[0];
    assert_eq!((gc["goal"].clone(), gc["via"].clone(), gc["weight"].clone(), gc["owner"].clone()), (json!(g), json!(e1), json!(60), json!(PERSON)));
    assert_eq!(gc["pinned"][0]["text"], "measure on production only");
    assert_eq!(gc["measures"][0]["name"], "open");
    assert_eq!(gc["measures_status"][0]["met"], Value::Null, "not observed yet");
    assert_eq!(gc["at_risk"], json!(true), "90% of the horizon gone, nothing closed");
    assert_eq!(ctx["node"]["goals"][0]["slug"], "cut-login-takeover-risk");
    // a goal's own context lists its served work
    let gctx = t.log.context(&g).unwrap();
    assert_eq!(gctx["node"]["served_work"], json!([i]));
    assert_eq!(gctx["goals"], json!([]));
}

#[test]
fn slug_is_label_safe() {
    assert_eq!(goals::slug(Some("Harden login: MFA + sessions (Q4)"), "tk_1"), "harden-login-mfa-sessions-q4");
    assert_eq!(goals::slug(Some("  日本語 only  "), "tk_1"), "only");
    assert_eq!(goals::slug(Some("!!!"), "tk_1"), "tk_1");
    assert_eq!(goals::slug(None, "tk_2"), "tk_2");
    assert_eq!(goals::slug(Some(&"a-".repeat(30)), "x").len(), 39, "≤ 40 bytes, no trailing dash");
}

#[test]
fn the_fixture_goal_section_is_in_the_committed_log() {
    let s = fixture::build(Policy::default_policy());
    let goal_negs: Vec<&str> = s.negatives.iter().map(|n| n.label.as_str()).filter(|l| l.contains("goal") || l.contains("serves") || l.contains("measure")).collect();
    for want in ["agent closes a goal", "person sets measures on a goal it does not own", "measure.observed by a non-system key", "serves to a non-goal", "system closes a goal"] {
        assert!(goal_negs.contains(&want), "fixture negative `{want}` missing: {goal_negs:?}");
    }
    let goals_in_log: Vec<_> = s.log.state.nodes.values().filter(|n| n.is_goal()).collect();
    assert_eq!(goals_in_log.len(), 2);
    assert!(goals_in_log.iter().any(|g| g.closed.as_ref().map(|c| c.mode == "decision" && Some(c.by.as_str()) == g.owner.as_deref()).unwrap_or(false)), "an owner close");
}

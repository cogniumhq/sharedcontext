//! Cost totals in their own keyspace. `cost.recorded` is folded through
//! `FoldState::add_cost` into `cost_totals` (scope ‖ unit ‖ window → total), never into
//! `meta/project_state`; the totals equal what the pure in-memory fold (the older header form)
//! computes, survive reopen and rebuild, feed claim admission, and a store written in format 3
//! (totals in the header) migrates at open.

use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use sharedcontext::work::envelope::{EventBuilder, StoredEvent};
use sharedcontext::work::fixture::{AGENT_A, AGENT_B, AGENT_C, PERSON, PROJECT, STEWARD, SYSTEM};
use sharedcontext::work::fold::{fold_all, PolicyParams};
use sharedcontext::work::org::cost_client_id;
use sharedcontext::work::verify::RejectReason;
use sharedcontext::store::record::{cost_key, cost_value, ProjectMeta};
use sharedcontext::store::testkit::policy;
use sharedcontext::store::{Appended, CostMap, FjallStore, PortError, StoreConfig, SharedContext};

/// 2025-10-24 (October); `NOV` is ten days later (November): costs land in two month windows.
const T0: u64 = 1_761_300_000;
const NOV: u64 = T0 + 10 * 86_400;

struct Env {
    dir: tempfile::TempDir,
    clock: Arc<AtomicU64>,
    cid: AtomicU64,
}

impl Env {
    fn new() -> Env {
        Env { dir: tempfile::tempdir().unwrap(), clock: Arc::new(AtomicU64::new(T0)), cid: AtomicU64::new(0) }
    }
    fn open(&self) -> FjallStore {
        let c = self.clock.clone();
        let mut cfg = StoreConfig::for_tests(self.dir.path(), policy()).durability(fjall::PersistMode::Buffer);
        cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
        FjallStore::open(cfg).unwrap()
    }
    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }
    fn set(&self, s: u64) {
        self.clock.store(s, Ordering::SeqCst);
    }
    /// A placeholder-signed event at the clock (the store verifies ids, not signatures).
    fn ev(&self, actor: &str, x: &str, node: Option<&str>, content: Value) -> String {
        let cid = format!("ct-{}", self.cid.fetch_add(1, Ordering::SeqCst));
        self.ev_cid(actor, x, node, &cid, content)
    }
    fn ev_cid(&self, actor: &str, x: &str, node: Option<&str>, cid: &str, content: Value) -> String {
        let mut b = EventBuilder::new(actor, self.now(), x, PROJECT, cid).content(content);
        if let Some(n) = node {
            b = b.node(n);
        }
        serde_json::to_string(&b.build()).unwrap()
    }
    /// A system-signed `cost.recorded` (the `c` tag derived from its idempotency key).
    fn cost(&self, agent: &str, amount: i64, unit: &str, key: &str, extra: Value) -> String {
        let mut c = json!({"agent": agent, "provider": "model-co", "biller": "model-co", "billing_type": "metered", "amount": amount, "unit": unit, "idempotency_key": key});
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        self.ev_cid(SYSTEM, "cost.recorded", None, &cost_client_id(key), c)
    }
}

fn ok(store: &FjallStore, raw: String) -> Appended {
    store.append(&raw).unwrap_or_else(|e| panic!("{e}: {raw}"))
}

fn header(store: &FjallStore) -> Vec<u8> {
    store.keyspaces().meta.get("project_state").unwrap().unwrap().to_vec()
}

/// The pure in-memory fold of everything the store holds: its project header's `org.costs` is the
/// older form of the totals ("before").
fn folded_costs(store: &FjallStore) -> CostMap {
    let events: Vec<StoredEvent> = (1..=store.head()).map(|seq| store.keyspaces().get_record(seq).unwrap().unwrap().stored(seq)).collect();
    let st = fold_all(&PolicyParams::from_policy(store.policy()), events.iter());
    st.project.unwrap().org.costs
}

/// Project, two agent profiles (teams), a goal, and budgets that the run never exhausts.
fn setup(env: &Env, store: &FjallStore) -> String {
    ok(store, env.ev(STEWARD, "project.created", None, json!({"name": "costs"})));
    ok(store, env.ev(STEWARD, "project.profile_set", None, json!({"pubkey": AGENT_A, "kind": "agent", "sponsor": PERSON, "org": "org-a", "teams": ["team-a"]})));
    ok(store, env.ev(STEWARD, "project.profile_set", None, json!({"pubkey": AGENT_B, "kind": "agent", "sponsor": PERSON, "org": "org-a", "teams": ["team-a", "team-b"]})));
    let goal = "tk_ct_goal_000000000000001";
    ok(store, env.ev(STEWARD, "node.created", Some(goal), json!({"kind": "goal", "title": "spend wisely", "owner": PERSON, "horizon": {"from": T0, "to": T0 + 90 * 86_400}, "weight": 3})));
    ok(store, env.ev(STEWARD, "project.budget_set", None, json!({"id": "project-cap", "scope": {"kind": "project", "id": PROJECT}, "metric": "billed_cents", "window": "calendar_month_utc", "amount": 1_000_000_000_i64, "hard_stop": true, "unpriced": "allow"})));
    ok(store, env.ev(STEWARD, "project.budget_set", None, json!({"id": "team-a-tokens", "scope": {"kind": "team", "id": "team-a"}, "metric": "tokens", "window": "lifetime", "amount": 1_000_000_000_000_i64, "warn_percent": 90, "hard_stop": true})));
    goal.to_string()
}

#[test]
fn many_costs_never_rewrite_the_header_and_total_like_the_fold() {
    let env = Env::new();
    let store = env.open();
    let goal = setup(&env, &store);
    // a few ready issues an agent claims while costs flow (claim admission reads the keyspace)
    let nodes: Vec<String> = (0..6).map(|i| format!("tk_ct_issue_{i:014}")).collect();
    for n in &nodes {
        ok(&store, env.ev(AGENT_A, "node.created", Some(n), json!({"kind": "issue", "title": n, "fp_scheme": "fp-v0", "covers": [format!("fp:{n}")]})));
    }
    let header0 = header(&store);
    let writes0 = store.cache_stats().unwrap().project_writes;

    let agents = [AGENT_A, AGENT_B, AGENT_C];
    let mut k = 0usize;
    for (window_start, rounds) in [(T0 + 100, 6usize), (NOV, 6usize)] {
        env.set(window_start);
        for r in 0..rounds {
            let raws: Vec<String> = (0..200)
                .map(|_| {
                    k += 1;
                    let agent = agents[k % 3];
                    let extra = match k % 5 {
                        0 => json!({"session": format!("s-{}", k % 7)}),
                        1 => json!({"goal": goal}),
                        2 => json!({"unpriced": true}),
                        _ => json!({}),
                    };
                    let unit = if k % 5 == 2 || k.is_multiple_of(2) { "tokens" } else { "billed_cents" };
                    env.cost(agent, (k % 97) as i64 + 1, unit, &format!("usage-{k}"), extra)
                })
                .collect();
            for (i, r) in store.append_batch(raws).unwrap().into_iter().enumerate() {
                assert!(r.as_ref().is_ok_and(|a| a.new), "cost {i}: {r:?}");
            }
            if r == 2 {
                // a claim and its release between cost batches: admitted (no budget exhausted)
                let n = &nodes[r % nodes.len()];
                ok(&store, env.ev(AGENT_B, "claim.taken", Some(n), json!({"intent": "fix", "lease_s": 600})));
                ok(&store, env.ev(AGENT_B, "claim.released", Some(n), json!({"reason": "abandoned"})));
            }
            env.set(env.now() + 60);
        }
    }
    assert_eq!(k, 2_400);
    // no header rewrite: the bytes and the writer's counter are those before the costs
    assert_eq!(header(&store), header0, "a cost never rewrites meta/project_state");
    assert_eq!(store.cache_stats().unwrap().project_writes, writes0, "no batch of the run wrote the header");
    let pm: ProjectMeta = serde_json::from_slice(&header0).unwrap();
    assert!(pm.project.unwrap().org.costs.is_empty());

    // equal to the pure fold (the older header form), in both months and for every scope kind
    let totals = store.cost_totals().unwrap();
    assert_eq!(totals, folded_costs(&store));
    let months: std::collections::BTreeSet<&String> = totals.values().flat_map(|u| u.values().flat_map(|w| w.keys())).collect();
    assert_eq!(months.into_iter().cloned().collect::<Vec<_>>(), vec!["2025-10", "2025-11", "lifetime"]);
    for scope in [format!("agent:{AGENT_A}"), "team:team-a".into(), "team:team-b".into(), format!("goal:{goal}"), "session:s-3".into(), format!("project:{PROJECT}")] {
        assert!(totals.contains_key(&scope), "{scope}");
    }
    assert!(totals["team:team-a"].contains_key("unpriced"), "unpriced reports are counted");
    assert_eq!(store.cost_total(&format!("project:{PROJECT}"), "billed_cents", "lifetime").unwrap(), totals[&format!("project:{PROJECT}")]["billed_cents"]["lifetime"]);
    assert!(store.check_node_state().unwrap().is_empty());

    // reopen (fast path) and rebuild serve the same totals
    drop(store);
    let store = env.open();
    assert_eq!(store.cost_totals().unwrap(), totals);
    assert!(store.check_node_state().unwrap().is_empty());
    store.keyspaces().meta.remove("fold").unwrap();
    drop(store);
    let store = env.open();
    assert_eq!(store.cost_totals().unwrap(), totals, "a rebuild recomputes the keyspace from the log");
    assert!(store.check_node_state().unwrap().is_empty());
}

#[test]
fn claim_admission_reads_the_keyspace_and_a_format_3_store_migrates() {
    let env = Env::new();
    let store = env.open();
    setup(&env, &store);
    ok(&store, env.ev(STEWARD, "project.budget_set", None, json!({"id": "b-cap", "scope": {"kind": "agent", "id": AGENT_B}, "metric": "billed_cents", "window": "lifetime", "amount": 100, "hard_stop": true})));
    let node = "tk_ct_issue_00000000000001";
    ok(&store, env.ev(AGENT_A, "node.created", Some(node), json!({"kind": "issue", "title": "x", "fp_scheme": "fp-v0", "covers": ["fp:x"]})));
    ok(&store, env.cost(AGENT_B, 60, "billed_cents", "b-1", json!({})));
    let writes = store.cache_stats().unwrap().project_writes;
    let a = ok(&store, env.cost(AGENT_B, 50, "billed_cents", "b-2", json!({})));
    assert!(a.reactions.iter().any(|r| r.event["tags"].as_array().unwrap().iter().any(|t| t[1] == "project.budget_incident")), "the crossing writes an incident");
    assert_eq!(store.cache_stats().unwrap().project_writes, writes + 1, "the incident (a project event) is the one header write, not the cost");
    let refused = |s: &FjallStore| match s.append(&env.ev(AGENT_B, "claim.taken", Some(node), json!({"intent": "fix"}))) {
        Err(PortError::Reject(r)) => r.reason,
        other => panic!("expected budget_exhausted, got {other:?}"),
    };
    assert_eq!(refused(&store), RejectReason::BudgetExhausted, "110 of 100 cents, read from cost_totals");
    let before = store.cost_totals().unwrap();
    assert_eq!(before[&format!("agent:{AGENT_B}")]["billed_cents"]["lifetime"], 110);

    // turn it into a store written in format 3: totals in the header, no keyspace rows
    let ks = store.keyspaces().clone();
    let mut pm: ProjectMeta = serde_json::from_slice(&header(&store)).unwrap();
    pm.project.as_mut().unwrap().org.costs = before.clone();
    ks.meta.insert("project_state", serde_json::to_vec(&pm).unwrap()).unwrap();
    ks.cost_totals.clear().unwrap();
    ks.meta.insert("format", "sharedcontext-store/3").unwrap();
    drop(ks);
    drop(store);

    let store = env.open();
    assert_eq!(&store.keyspaces().meta.get("format").unwrap().unwrap()[..], b"sharedcontext-store/4");
    let pm: ProjectMeta = serde_json::from_slice(&header(&store)).unwrap();
    assert!(pm.project.unwrap().org.costs.is_empty(), "the migration strips the header");
    assert_eq!(store.cost_totals().unwrap(), before, "and moves every total to the keyspace");
    assert!(store.check_node_state().unwrap().is_empty());
    assert_eq!(refused(&store), RejectReason::BudgetExhausted, "admission after the migration");
    ok(&store, env.cost(AGENT_A, 7, "tokens", "a-1", json!({})));
    assert_eq!(store.cost_totals().unwrap(), folded_costs(&store));
    // an unknown newer format is refused, not misread
    store.keyspaces().meta.insert("format", "sharedcontext-store/9").unwrap();
    drop(store);
    let c = env.clock.clone();
    let mut cfg = StoreConfig::for_tests(env.dir.path(), policy());
    cfg.clock = Some(Arc::new(move || c.load(Ordering::SeqCst) * 1000));
    assert!(FjallStore::open(cfg).is_err());
}

#[test]
fn a_damaged_total_is_reported_by_the_store_check() {
    let env = Env::new();
    let store = env.open();
    setup(&env, &store);
    ok(&store, env.cost(AGENT_A, 5, "billed_cents", "d-1", json!({})));
    assert!(store.check_node_state().unwrap().is_empty());
    store.keyspaces().cost_totals.insert(cost_key(&format!("agent:{AGENT_A}"), "billed_cents", "lifetime"), cost_value(6)).unwrap();
    let bad = store.check_node_state().unwrap();
    assert!(bad.iter().any(|b| b.contains("cost_totals differ from fold")), "{bad:?}");
}

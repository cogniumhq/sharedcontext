// The second fold: a dependency-free TypeScript port of crates/sharedcontext/src/work/fold.rs.
// `apply(params, state, stored)` over the ordered log `(seq, received_at, event)`, the derived
// views and the canonical snapshot (fixtures/README.md). Byte-equal to the Rust snapshot.
// Runs under `node --experimental-strip-types` (erasable TypeScript only: no enums, no decorators).

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
export type Obj = { [k: string]: Json };

export interface Event {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}
export interface StoredEvent {
  seq: number;
  received_at: number;
  event: Event;
}

export interface PolicyParams {
  default_lease_s: number;
  handoff_grace_s: number;
  initial_state: Record<string, string>;
  claimable_states: string[];
  lapse_release_reasons: string[];
  lapse_from_to: Record<string, string>;
  change_event_states: Record<string, string>;
  goal_at_risk_margin_permille: number;
  /** sharedcontext/1.3: the policy switch join_keys.enabled; the fold reads org_id and the repo_ids only with it on */
  join_keys: boolean;
  /** sharedcontext/1.4: the policy switch node_fields.enabled; the fold reads estimate and attributes only with it on */
  node_fields: boolean;
  /** sharedcontext/1.2: close.issue.release_lines with the issue rule's stage, coverage and confidence; the fold records lines{} only with it */
  release_lines?: LineParams;
  /** claim.fix_waits_for_linked_changes: read by the view, not the fold */
  fix_waits_for_linked_changes?: boolean;
}

/** sharedcontext/1.2: what the fold reads of close.issue.release_lines (release_lines::LineParams). */
export interface LineParams {
  lines: { mode: string; line_refs: string[]; line_tag_kinds: string[]; lines_ended: string[] };
  stages: string[];
  coverage: string[];
  confidence: string[];
}

/** PolicyParams::from_policy — the subset of policy/default-policy.json the fold reads. */
/** The longest profile label, as `sharedcontext::work::policy::MAX_PROFILE_LEN`. */
export const MAX_PROFILE_LEN = 64;

/**
 * The policy's profile label, read by the rule the Rust policy reader applies: absent is null;
 * otherwise 1 to 64 characters, none a control character, no space at either end, or an Error. A
 * label only: it changes nothing the fold does.
 */
export function profileOf(policy: any): string | null {
  const p = policy?.profile;
  if (p === undefined) return null;
  const chars = typeof p === "string" ? [...p] : [];
  if (typeof p !== "string" || chars.length === 0 || chars.length > MAX_PROFILE_LEN || chars.some((c) => /\p{Cc}/u.test(c)) || p.trim() !== p) {
    throw new Error(`profile: a label of 1 to ${MAX_PROFILE_LEN} printable characters with no space at either end, such as "sharedcontext/1.6"`);
  }
  return p;
}

export function paramsFromPolicy(policy: any): PolicyParams {
  return {
    default_lease_s: policy.claim.default_lease_s,
    handoff_grace_s: policy.claim.handoff_grace_s,
    initial_state: { ...policy.initial_state },
    claimable_states: [...policy.claim.claimable_states],
    lapse_release_reasons: [...(policy.claim.lapse?.release_reasons ?? ["abandoned"])],
    lapse_from_to: { ...(policy.claim.lapse?.from_to ?? { in_progress: "ready" }) },
    change_event_states: { ...(policy.external?.change_event_states ?? {}) },
    goal_at_risk_margin_permille: policy.goals?.at_risk_margin_permille ?? 200,
    join_keys: policy.join_keys?.enabled === true,
    node_fields: policy.node_fields?.enabled === true,
    release_lines: lineParams(policy),
    ...(policy.claim.fix_waits_for_linked_changes === true ? { fix_waits_for_linked_changes: true } : {}),
  };
}

/** PolicyParams::from_policy's release_lines: the section with its serde defaults, or undefined (off). */
function lineParams(policy: any): LineParams | undefined {
  const rl = policy.close?.issue?.release_lines;
  if (!rl || typeof rl !== "object") return undefined;
  const issue = policy.close.issue;
  return {
    lines: {
      mode: rl.mode,
      line_refs: rl.line_refs ?? ["refs/heads/release/**"],
      line_tag_kinds: rl.line_tag_kinds ?? ["none", "rc", "release"],
      lines_ended: rl.lines_ended ?? [],
    },
    stages: [...issue.stages],
    coverage: [...issue.coverage],
    confidence: [...issue.confidence],
  };
}

/** PolicyParams::overridden — a partial override from project.policy_set{params}. */
export function overridden(p: PolicyParams, over: any): PolicyParams {
  const q: PolicyParams = { ...p, initial_state: { ...p.initial_state }, claimable_states: [...p.claimable_states], lapse_release_reasons: [...p.lapse_release_reasons], lapse_from_to: { ...p.lapse_from_to }, change_event_states: { ...p.change_event_states } };
  if (!over || typeof over !== "object" || Array.isArray(over)) return q;
  if (isUint(over.default_lease_s)) q.default_lease_s = over.default_lease_s;
  if (isUint(over.handoff_grace_s)) q.handoff_grace_s = over.handoff_grace_s;
  if (isObj(over.initial_state)) for (const [k, v] of Object.entries(over.initial_state)) if (typeof v === "string") q.initial_state[k] = v;
  if (Array.isArray(over.claimable_states)) q.claimable_states = over.claimable_states.filter((x: any) => typeof x === "string");
  if (Array.isArray(over.lapse_release_reasons)) q.lapse_release_reasons = over.lapse_release_reasons.filter((x: any) => typeof x === "string");
  if (isObj(over.lapse_from_to)) q.lapse_from_to = Object.fromEntries(Object.entries(over.lapse_from_to).filter(([, v]) => typeof v === "string") as [string, string][]);
  if (isObj(over.change_event_states)) q.change_event_states = Object.fromEntries(Object.entries(over.change_event_states).filter(([, v]) => typeof v === "string") as [string, string][]);
  if (isUint(over.goal_at_risk_margin_permille)) q.goal_at_risk_margin_permille = over.goal_at_risk_margin_permille;
  if (typeof over.fix_waits_for_linked_changes === "boolean") q.fix_waits_for_linked_changes = over.fix_waits_for_linked_changes;
  return q;
}

const isUint = (v: any): v is number => typeof v === "number" && Number.isInteger(v) && v >= 0;
const isInt = (v: any): v is number => typeof v === "number" && Number.isInteger(v);
const isObj = (v: any): v is Record<string, any> => v !== null && typeof v === "object" && !Array.isArray(v);
const str = (v: any): string | undefined => (typeof v === "string" ? v : undefined);
const strOr = (v: any, d = ""): string => (typeof v === "string" ? v : d);
const num = (v: any): number | undefined => (typeof v === "number" ? v : undefined);
const strs = (v: any): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);

// ---- sharedcontext/1.2 release lines (crates/sharedcontext/src/work/release_lines.rs) ---------

/** `Vcs` as Rust's lenient struct keeps it: known keys only; null and absent optionals omitted. */
function normVcs(v: any): Obj | undefined {
  if (!isObj(v)) return undefined;
  const contains = Array.isArray(v.contains) ? v.contains.filter(isObj).map((c: any) => ({ sha: strOr(c.sha), line: str(c.line), by: strOr(c.by) })) : [];
  return { repo: str(v.repo), ref: strOr(v.ref), tag: str(v.tag), tag_kind: str(v.tag_kind), line: str(v.line), default_branch: strOr(v.default_branch), default_head: strOr(v.default_head), merge_base: strOr(v.merge_base), on_default: v.on_default === true, contains: contains.length ? contains : undefined };
}
const refMatches = (pattern: string, r: string): boolean => (pattern.endsWith("**") ? r.length > pattern.length - 2 && r.startsWith(pattern.slice(0, -2)) : pattern === r);
const isDefaultRun = (v: Obj): boolean => v.line === undefined && v.ref === `refs/heads/${v.default_branch}`;
function lineOf(p: LineParams["lines"], v: Obj): string | undefined {
  if (v.line === undefined) return undefined;
  const kind = v.tag_kind ?? "none";
  return p.line_refs.some((pat) => refMatches(pat, v.ref)) && p.line_tag_kinds.includes(kind) ? v.line : undefined;
}

/** release_lines::on_paired: when a run pairs, record its line, or a line fix the default branch lost. */
function onPaired(lp: LineParams, n: NodeState, runId: string, seq: number): void {
  const run = n.runs[runId];
  const v = run?.vcs;
  const evd = run?.evidence;
  if (!run || !v || !evd) return;
  if (v.line !== undefined && lp.lines.lines_ended.includes(v.line)) return; // an ended line records nothing
  const last = n.reopens[n.reopens.length - 1];
  if (last && run.first_seq <= last.seq && last.run_id !== runId) return; // a run before the last reopen counts only if it reopened
  const qualifies = run.fp_scheme !== undefined && run.fp_scheme === n.fp_scheme && lp.stages.includes(evd.stage) && lp.coverage.includes(evd.coverage) && lp.confidence.includes(evd.confidence);
  if (!qualifies || n.covers.length === 0) return;
  const allGone = n.covers.every((fp) => run.gone.includes(fp));
  const anySeen = n.covers.some((fp) => run.seen.includes(fp));
  const line = lineOf(lp.lines, v);
  if (line !== undefined) {
    if (lp.lines.mode === "default_only") return;
    n.lines ??= {};
    const previous = n.lines[line]?.status;
    n.lines[line] = { status: allGone ? "fixed" : "affected", run_id: runId, sha: run.sha, ref: v.ref, tag: v.tag, tag_kind: v.tag_kind, stage: evd.stage, seq, previous };
  } else if (isDefaultRun(v) && anySeen && n.lines) {
    for (const [l, r] of Object.entries(n.lines)) {
      const named = (v.contains ?? []).some((c: any) => r.sha === c.sha && (c.line === undefined || c.line === l));
      if (r.status === "fixed" && named) {
        r.previous = r.status;
        r.status = "lost_on_default";
      }
    }
  }
}
// `source` as Rust's `Provenance` keeps it: known keys only, absent ones omitted
const provenance = (v: any): Provenance | undefined =>
  isObj(v) ? { system: strOr(v.system), via: str(v.via), id: str(v.id), url: str(v.url), actor: str(v.actor), delivered_at: isUint(v.delivered_at) ? v.delivered_at : undefined } : undefined;

// ---- sorted sets (BTreeSet<String>) -------------------------------------------------------
// Rust compares bytes; JS compares UTF-16 code units: identical for the ASCII ids used.
function setInsert(a: string[], v: string): void {
  if (!a.includes(v)) {
    a.push(v);
    a.sort(byteCmp);
  }
}
function setRemove(a: string[], v: string): void {
  const i = a.indexOf(v);
  if (i >= 0) a.splice(i, 1);
}
function setExtend(a: string[], vs: string[]): void {
  for (const v of vs) setInsert(a, v);
}
function sortedUnique(vs: string[]): string[] {
  const out: string[] = [];
  setExtend(out, vs);
  return out;
}
export function byteCmp(a: string, b: string): number {
  // bytewise order of the UTF-8 encodings (equals code-point order)
  const ia = a[Symbol.iterator](), ib = b[Symbol.iterator]();
  for (;;) {
    const x = ia.next(), y = ib.next();
    if (x.done && y.done) return 0;
    if (x.done) return -1;
    if (y.done) return 1;
    const cx = x.value.codePointAt(0)!, cy = y.value.codePointAt(0)!;
    if (cx !== cy) return cx < cy ? -1 : 1;
  }
}

// ---- state --------------------------------------------------------------------------------

export interface Marker { sha?: string; run_id?: string; at?: number }
export interface Origin { source: string; ref?: string }
export interface SessionRef { agent_cli?: string; session_id: string }
export interface ExternalRef { system: string; id: string }
export interface Claim { holder: string; intent: string; on_sha?: string; claim_event: string; taken_at: number; lease_s: number; lease_until: number; renewals: number; progress?: string; session?: SessionRef }
export interface ClaimEnd { claim_event: string; holder: string; how: string; reason?: string; at: number; seq: number; session?: SessionRef }
export interface Handoff { from: string; to: string; released_at: number; grace_until: number }
export interface Edge { edge: string; to: string; event: string }
export interface Unverified { system: string; external_state: string; actor?: string }
export interface Closed { outcome: string; mode: string; event: string; seq: number; by: string; run_id?: string; reason?: string; policy_clause?: string; external?: Unverified }
export interface Reopen { cause: string; event: string; seq: number; run_id?: string; seen?: string[] }
export interface Blob { digest: string; media_type: string; bytes: number }
export interface Note { layer: string; text?: string; blob?: Blob; by: string; event: string; seq: number; pin: boolean; superseded: boolean; session?: SessionRef }
export interface EvidenceObs { stage: string; coverage: string; confidence: string; sha?: string; record_digest?: string; passes: number; deviations: number; abstains: number; event: string }
export interface RunObs { first_seq: number; sha?: string; fp_scheme?: string; seen: string[]; gone: string[]; evidence?: EvidenceObs; vcs?: Obj }
/** sharedcontext/1.2: one line's record (release_lines::LineRecord) */
export interface LineRecord { status: string; run_id: string; sha?: string; ref: string; tag?: string; tag_kind?: string; stage: string; seq: number; previous?: string }
export interface Synced { direction: string; fields: string[]; external_version?: string; seq: number }
export interface RefEntry { external_id: string; url?: string; fields_owned: string[]; synced?: Synced; synced_out?: Synced; synced_in?: Synced }
// adapter provenance: where an external update came from; read-only, omitted when absent
export interface Provenance { system: string; via?: string; id?: string; url?: string; actor?: string; delivered_at?: number }
export interface ExternalEventRec { system: string; event: string; head_sha?: string; merge_sha?: string; ref?: string; external_status?: string; source?: Provenance; seq: number }
export interface ExternalState { system: string; from?: string; to: string; actor?: string; reason?: string; external_status?: string; source?: Provenance; seq: number }
export interface Approval { by: string; seq: number; event: string }
export interface GateRec { kind: string; ref: string; opened_seq: number; opened_by: string; cleared_seq?: number; cleared_by?: string; approvals?: Approval[] }
export interface PrRef { host: string; owner: string; repo: string; number: number }
export interface Repo { host: string; owner: string; name: string }
export interface ClosedAt { sha?: string; at?: number }
export interface Horizon { from: number; to: number }
export interface Measure { name: string; target?: number; unit: string; source: string; direction?: string }
export interface MeasuresSetRec { seq: number; event: string; by: string; reason?: string }
export interface Observation { value: number; at: number; source_ref?: string; seq: number; event: string }

export interface NodeState {
  id: string; kind: string; project: string; created_seq: number; created_event: string; created_by: string;
  title?: string; body?: string; labels: string[]; severity?: string; priority?: string; declaration_ref?: string; disposition?: string;
  origin?: Origin; parent?: string; children: string[]; state: string;
  claim?: Claim; last_claim_end?: ClaimEnd; handoff?: Handoff; gate?: GateRec; gate_history: GateRec[];
  edges: Edge[]; blocked_by: string[]; external_blockers: ExternalRef[]; covers: string[]; cluster_key?: string; fp_scheme?: string;
  opened_at?: Marker; last_seen?: Marker; closed_at?: ClosedAt; closed?: Closed; close_history: Closed[]; reopens: Reopen[];
  refs: Record<string, RefEntry>; notes: Note[]; summary?: string; child_summaries: Record<string, string>; runs: Record<string, RunObs>;
  // sharedcontext/1.2: line → record; omitted when empty (serde skip)
  lines?: Record<string, LineRecord>;
  repo?: Repo;
  // sharedcontext/1.4: omitted when none (the node_fields module's serde skip)
  estimate?: string; attributes?: Record<string, Json>;
  pr?: PrRef; for: string[]; base_sha?: string; head_sha?: string; merge_sha?: string; pr_status?: string;
  external_events: ExternalEventRec[]; external_state?: ExternalState; split_into: string[]; split_from?: string; merged_into?: string;
  // goal; omitted on other kinds and when empty (nodeView drops the empty collections)
  owner?: string; horizon?: Horizon; weight?: number; measures: Measure[]; measures_history: MeasuresSetRec[]; observations: Record<string, Observation>; served_by: string[];
  event_count: number; last_seq: number;
}
export interface PolicyRecord { seq: number; policy_ref: string; effective_from_seq?: number; effective_seq: number; has_actors: boolean; params?: Json }
// sharedcontext/1.1 multi-repo: crates/sharedcontext/src/work/{fold,multirepo}.rs
export interface RepoState { host: string; owner: string; name: string; default_branch?: string; state: string; repo_id?: string }
export interface ProjectInfo { id: string; name: string; repo?: Repo; default_branch?: string; repos?: RepoState[]; policy_ref?: string; org_id?: string; created_by: string; created_seq: number; policy_history: PolicyRecord[]; org?: OrgState }

// ---- org model: crates/sharedcontext/src/work/org.rs --------------------------------------------
export interface Scope { kind: string; id: string }
export interface Flags { enrol_agents: boolean; create_skills: boolean; assign_work: boolean }
export interface ActorEntry { role: string; label: string; stage: string; limits: { events_per_min: number; open_claims: number }; owner?: string; expires_at?: number }
export interface Enrolment { seq: number; event: string; node: string; by: string; actor: ActorEntry }
export interface Profile {
  kind: string; org?: string; teams: string[]; member_id?: string; role?: string; flags?: Flags; trust?: string; lifecycle: string; sponsor?: string;
  enrolled?: Enrolment; seq: number; event: string; by: string; version: number;
}
export interface BudgetRec { id: string; scope: Scope; metric: string; window: string; amount: number; warn_percent?: number; hard_stop: boolean; unpriced: string; active: boolean; seq: number; event: string; by: string; version: number }
export interface RuleRec { id: string; scope: Scope; effect: string; actions: string[]; active: boolean; reason?: string; seq: number; event: string; by: string; version: number }
export interface Incident { budget: string; scope: Scope; metric: string; window: string; spent: number; amount: number; cost: string; node?: string; unpriced?: boolean; seq: number; event: string }
export interface OrgState {
  profiles: Record<string, Profile>; budgets: Record<string, BudgetRec>; rules: Record<string, RuleRec>;
  costs: Record<string, Record<string, Record<string, number>>>; incidents: Incident[]; policy_seq?: number; policy_event?: string;
}
export interface Skipped { seq: number; x: string; reason: string }
export interface ProjectState {
  project?: ProjectInfo;
  nodes: Record<string, NodeState>;
  folded_to_seq: number;
  folded_at: number;
  event_count: number;
  skipped: Skipped[];
  changes_for: Record<string, string[]>;
}

export function emptyState(): ProjectState {
  return { nodes: {}, folded_to_seq: 0, folded_at: 0, event_count: 0, skipped: [], changes_for: {} };
}

const KNOWN_TYPES = new Set([
  "project.created", "project.policy_set", "node.created", "node.updated", "node.moved", "node.linked", "node.unlinked", "node.split", "node.merged", "node.closed", "node.reopened",
  "note.added", "context.pinned", "claim.taken", "claim.renewed", "claim.released", "claim.expired", "state.transitioned", "gate.cleared", "evidence.attached", "findings.seen",
  "ref.set", "adapter.synced", "change.external_event", "external.state_changed", "goal.measures_set", "measure.observed",
  "actor.enrolled", "project.profile_set", "project.budget_set", "project.rule_set", "project.budget_incident", "cost.recorded", "gate.approved",
  "project.repo_set", // sharedcontext/1.1
]);

/** org::month_utc — `YYYY-MM` of a unix time in UTC (days → civil date, H. Hinnant). */
export function monthUtc(t: number): string {
  const z = Math.floor(t / 86400) + 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const m = mp < 10 ? mp + 3 : mp - 9;
  const y = yoe + era * 400 + (m <= 2 ? 1 : 0);
  return String(y).padStart(4, "0") + "-" + String(m).padStart(2, "0");
}
function emptyOrg(): OrgState {
  return { profiles: {}, budgets: {}, rules: {}, costs: {}, incidents: [] };
}
function scope(v: any): Scope {
  return isObj(v) ? { kind: strOr(v.kind), id: strOr(v.id) } : { kind: "", id: "" };
}
function sortedDistinct(v: any): string[] {
  return sortedUnique(strs(v).filter((x) => x !== ""));
}
/** org::profile_from */
function profileFrom(kind: string, sponsor: string | undefined, f: any, enrolled: Enrolment | undefined, seq: number, event: string, by: string, version: number): Profile {
  const agent = kind === "agent";
  const fl = isObj(f.flags) ? f.flags : {};
  return {
    kind, org: str(f.org), teams: sortedDistinct(f.teams), member_id: str(f.member_id), role: str(f.role),
    flags: agent ? { enrol_agents: fl.enrol_agents === true, create_skills: fl.create_skills === true, assign_work: fl.assign_work === true } : undefined,
    trust: agent ? (str(f.trust) ?? "standard") : undefined,
    lifecycle: str(f.lifecycle) ?? "active",
    sponsor: agent ? sponsor : undefined,
    enrolled, seq, event, by, version,
  };
}
/** org::fold_org — the org events folded into the project header. */
function foldOrg(pr: ProjectInfo, x: string, p: any, ev: StoredEvent, node: string | undefined): void {
  const e = ev.event;
  const org = (pr.org ??= emptyOrg());
  const touch = () => { org.policy_seq = ev.seq; org.policy_event = e.id; };
  const has = <T>(m: Record<string, T>, k: string): T | undefined => (Object.prototype.hasOwnProperty.call(m, k) ? m[k] : undefined);
  switch (x) {
    case "actor.enrolled": {
      const pk = strOr(p.pubkey), sponsor = strOr(p.sponsor);
      const lim = isObj(p.limits) ? p.limits : undefined;
      const actor: ActorEntry = {
        role: "agent", label: strOr(p.label), stage: str(p.stage) ?? "nonprod",
        limits: lim ? { events_per_min: isUint(lim.events_per_min) ? lim.events_per_min : 0, open_claims: isUint(lim.open_claims) ? lim.open_claims : 0 } : { events_per_min: 60, open_claims: 3 },
        owner: sponsor, expires_at: isUint(p.expires_at) ? p.expires_at : undefined,
      };
      const enrolment: Enrolment = { seq: ev.seq, event: e.id, node: node ?? "", by: e.pubkey, actor };
      const prev = has(org.profiles, pk);
      org.profiles[pk] = profileFrom("agent", sponsor, isObj(p.profile) ? p.profile : {}, enrolment, ev.seq, e.id, e.pubkey, prev ? prev.version + 1 : 1);
      touch();
      break;
    }
    case "project.profile_set": {
      const pk = strOr(p.pubkey);
      const prev = has(org.profiles, pk);
      org.profiles[pk] = profileFrom(strOr(p.kind), str(p.sponsor), p, prev?.enrolled, ev.seq, e.id, e.pubkey, prev ? prev.version + 1 : 1);
      touch();
      break;
    }
    case "project.budget_set": {
      const id = strOr(p.id);
      const prev = has(org.budgets, id);
      org.budgets[id] = {
        id, scope: scope(p.scope), metric: strOr(p.metric), window: strOr(p.window), amount: isInt(p.amount) ? p.amount : 0,
        warn_percent: isUint(p.warn_percent) && p.warn_percent > 0 ? p.warn_percent : undefined, hard_stop: p.hard_stop === true,
        unpriced: str(p.unpriced) ?? "block", active: typeof p.active === "boolean" ? p.active : true, seq: ev.seq, event: e.id, by: e.pubkey, version: prev ? prev.version + 1 : 1,
      };
      touch();
      break;
    }
    case "project.rule_set": {
      const id = strOr(p.id);
      const prev = has(org.rules, id);
      org.rules[id] = { id, scope: scope(p.scope), effect: strOr(p.effect), actions: sortedDistinct(p.actions), active: typeof p.active === "boolean" ? p.active : true, reason: str(p.reason), seq: ev.seq, event: e.id, by: e.pubkey, version: prev ? prev.version + 1 : 1 };
      touch();
      break;
    }
    case "project.budget_incident": {
      org.incidents.push({ budget: strOr(p.budget), scope: scope(p.scope), metric: strOr(p.metric), window: strOr(p.window), spent: isInt(p.spent) ? p.spent : 0, amount: isInt(p.amount) ? p.amount : 0, cost: strOr(p.cost), node: str(p.node), unpriced: p.unpriced === true ? true : undefined, seq: ev.seq, event: e.id });
      break;
    }
    case "cost.recorded": {
      const agent = strOr(p.agent);
      const amount = isInt(p.amount) ? p.amount : 0;
      const month = monthUtc(ev.received_at);
      const keys = ["agent:" + agent];
      const prof = has(org.profiles, agent);
      if (prof) for (const t of prof.teams) keys.push("team:" + t);
      if (typeof p.goal === "string") keys.push("goal:" + p.goal);
      if (typeof p.session === "string") keys.push("session:" + p.session);
      keys.push("project:" + pr.id);
      const adds: [string, number][] = [[strOr(p.unit), amount]];
      if (p.unpriced === true) adds.push(["unpriced", 1]);
      for (const k of keys) {
        const units = (org.costs[k] ??= {});
        for (const [unit, add] of adds) {
          const w = (units[unit] ??= {});
          w["lifetime"] = (w["lifetime"] ?? 0) + add;
          w[month] = (w[month] ?? 0) + add;
        }
      }
      break;
    }
  }
}
/** org::policy_version — the hash an event at `seq` records, given the policy document digest. */
export function policyVersion(state: ProjectState, docDigest: string, seq: number, sha256hex: (s: string) => string): string {
  const pr = state.project;
  const sets = (pr?.policy_history ?? []).filter((r) => r.effective_seq <= seq).map((r) => r.policy_ref);
  const o = pr?.org;
  const org = o && o.policy_seq !== undefined ? "sha256:" + sha256hex(JSON.stringify(sortKeys({ budgets: o.budgets, profiles: o.profiles, rules: o.rules }))) : "none";
  // the format tag is hashed into every policy version
  return "sha256:" + sha256hex(JSON.stringify(sortKeys({ doc: docDigest, format: "sharedcontext-policy-version/1", org, sets })));
}

/** The org block as serde writes it: empty collections and an empty org omitted. */
function orgView(o: OrgState | undefined): Json | undefined {
  if (!o) return undefined;
  const v: any = {};
  if (Object.keys(o.profiles).length) v.profiles = o.profiles;
  if (Object.keys(o.budgets).length) v.budgets = o.budgets;
  if (Object.keys(o.rules).length) v.rules = o.rules;
  if (Object.keys(o.costs).length) v.costs = o.costs;
  if (o.incidents.length) v.incidents = o.incidents;
  if (o.policy_seq !== undefined) { v.policy_seq = o.policy_seq; v.policy_event = o.policy_event; }
  return Object.keys(v).length ? (v as Json) : undefined;
}

function tag(e: Event, name: string): string | undefined {
  const t = e.tags.find((t) => t[0] === name);
  return t && t.length > 1 ? t[1] : undefined;
}

// sharedcontext/1.4: crates/sharedcontext/src/work/node_fields.rs
const ESTIMATES = ["S", "M", "L", "XL"];
const estimateOf = (v: any): string | undefined => (typeof v === "string" && ESTIMATES.includes(v) ? v : undefined);
/** node_fields::fold_patch's merge: a value sets the key, null removes it, a key not named is left; empty is omitted. */
function mergeAttributes(n: NodeState, a: Record<string, any>): void {
  const out: Record<string, Json> = { ...(n.attributes ?? {}) };
  for (const [k, x] of Object.entries(a)) {
    if (x === null) delete out[k];
    else out[k] = x as Json;
  }
  n.attributes = Object.keys(out).length ? out : undefined;
}

function newNode(id: string, kind: string, project: string, seq: number, event: string, by: string, state: string): NodeState {
  return {
    id, kind, project, created_seq: seq, created_event: event, created_by: by, labels: [], children: [], state, gate_history: [], edges: [], blocked_by: [], external_blockers: [], covers: [],
    close_history: [], reopens: [], refs: {}, notes: [], child_summaries: {}, runs: {}, for: [], external_events: [], split_into: [],
    measures: [], measures_history: [], observations: {}, served_by: [], event_count: 0, last_seq: 0,
  };
}

function horizon(v: any): Horizon | undefined {
  if (!isObj(v)) return undefined;
  return { from: isUint(v.from) ? v.from : 0, to: isUint(v.to) ? v.to : 0 };
}
function measures(v: any): Measure[] {
  if (!Array.isArray(v)) return [];
  return v.filter(isObj).map((m: any) => ({ name: strOr(m.name), target: isInt(m.target) ? m.target : undefined, unit: strOr(m.unit), source: strOr(m.source), direction: str(m.direction) }));
}

function marker(v: any): Marker | undefined {
  if (!isObj(v)) return undefined;
  return { sha: str(v.sha), run_id: str(v.run_id), at: num(v.at) };
}
function origin(v: any): Origin | undefined {
  if (!isObj(v)) return undefined;
  return { source: strOr(v.source), ref: str(v.ref) };
}
function prRef(v: any): PrRef | undefined {
  if (!isObj(v)) return undefined;
  return { host: strOr(v.host), owner: strOr(v.owner), repo: strOr(v.repo), number: isUint(v.number) ? v.number : 0 };
}
function repoOf(v: any): Repo | undefined {
  if (!isObj(v)) return undefined;
  return { host: strOr(v.host), owner: strOr(v.owner), name: strOr(v.name) };
}
const repoKey = (r: { host: string; owner: string; name: string }): string => `${r.host}/${r.owner}/${r.name}`.replace(/[A-Z]/g, (c) => c.toLowerCase());
const complete = (r: Repo): boolean => r.host !== "" && r.owner !== "" && r.name !== "";
const repoOnly = (r: RepoState): Repo => ({ host: r.host, owner: r.owner, name: r.name });
const repoState = (r: Repo, default_branch: string | undefined): RepoState => ({ host: r.host, owner: r.owner, name: r.name, default_branch, state: "active" });
/** ProjectInfo::repo_list: `repos`, or a header without it read as `[{...repo, default_branch}]`. */
function repoList(pr: ProjectInfo | undefined): RepoState[] {
  if (!pr) return [];
  if (pr.repos && pr.repos.length) return pr.repos.map((r) => ({ ...r }));
  return pr.repo ? [repoState(pr.repo, pr.default_branch)] : [];
}
/** multirepo::resolve_node_repo; `undefined` where Rust answers Err (the fold then takes the primary). */
function resolveNodeRepo(pr: ProjectInfo | undefined, parentRepo: Repo | undefined, kind: string, p: any): { ok: boolean; repo?: Repo } {
  const repos = repoList(pr);
  const own = repoOf(p.repo);
  if (!repos.length) return own ? { ok: false } : { ok: true };
  const listed = (k: string) => repos.find((r) => repoKey(r) === k);
  const active = repos.filter((r) => r.state === "active");
  const pr_ = kind === "change" ? prRef(p.pr) : undefined;
  const prKey = pr_ ? repoKey({ host: pr_.host, owner: pr_.owner, name: pr_.repo }) : undefined;
  if (own) {
    const e = listed(repoKey(own));
    if (!e || (prKey !== undefined && prKey !== repoKey(own)) || e.state !== "active") return { ok: false };
    return { ok: true, repo: repoOnly(e) };
  }
  if (kind === "change") {
    const e = prKey !== undefined ? listed(prKey) : undefined;
    if (e) return e.state === "active" ? { ok: true, repo: repoOnly(e) } : { ok: false };
    return active.length === 1 ? { ok: true, repo: repoOnly(active[0]) } : { ok: false };
  }
  const inherited = (parentRepo ? listed(repoKey(parentRepo)) : undefined) ?? repos[0];
  return inherited.state === "active" ? { ok: true, repo: repoOnly(inherited) } : { ok: false };
}

function blob(v: any): Blob | undefined {
  if (!isObj(v)) return undefined;
  return { digest: strOr(v.digest), media_type: strOr(v.media_type), bytes: isUint(v.bytes) ? v.bytes : 0 };
}

/** `SessionRef`: an object → `{agent_cli?, session_id}` (missing id = ""); anything else → none. */
function session(v: any): SessionRef | undefined {
  if (!isObj(v)) return undefined;
  return { agent_cli: str(v.agent_cli), session_id: strOr(v.session_id) };
}
function endClaim(n: NodeState, how: string, reason: string | undefined, at: number, seq: number, claimEvent?: string, sess?: SessionRef): Claim | undefined {
  const c = n.claim;
  if (!c) return undefined;
  n.claim = undefined;
  n.last_claim_end = { claim_event: claimEvent ?? c.claim_event, holder: c.holder, how, reason, at, seq, session: sess ?? c.session };
  return c;
}
function isTerminal(n: NodeState): boolean {
  return n.state === "done" || n.state === "cancelled";
}

/** ProjectState::params_at */
export function paramsAt(state: ProjectState, base: PolicyParams, seq: number): PolicyParams {
  let p = base;
  for (const rec of state.project?.policy_history ?? []) {
    if (rec.effective_seq <= seq && rec.params !== undefined) p = overridden(p, rec.params);
  }
  return p;
}

/** apply(policy_params, state, stored_event), in place. */
export function apply(base: PolicyParams, state: ProjectState, ev: StoredEvent): void {
  const e = ev.event;
  state.folded_to_seq = ev.seq;
  state.folded_at = ev.received_at;
  state.event_count += 1;
  const x = tag(e, "w");
  if (x === undefined) {
    state.skipped.push({ seq: ev.seq, x: "", reason: "missing w tag" });
    return;
  }
  if (!KNOWN_TYPES.has(x)) {
    state.skipped.push({ seq: ev.seq, x, reason: "unknown event type `" + x + "`" });
    return;
  }
  let p: any;
  try {
    p = JSON.parse(e.content);
  } catch (err) {
    state.skipped.push({ seq: ev.seq, x, reason: "malformed payload for `" + x + "`: " + String(err) });
    return;
  }
  if (!isObj(p)) {
    state.skipped.push({ seq: ev.seq, x, reason: "malformed payload for `" + x + "`: not an object" });
    return;
  }
  const params = state.project?.policy_history.some((r) => r.params !== undefined) ? paramsAt(state, base, ev.seq) : base;
  const nodeId = tag(e, "n");
  const initial = (kind: string) => params.initial_state[kind] ?? "backlog";
  const node = (): NodeState | undefined => {
    const n = nodeId !== undefined ? state.nodes[nodeId] : undefined;
    if (!n) state.skipped.push({ seq: ev.seq, x, reason: "node not found in fold" });
    return n;
  };

  switch (x) {
    case "project.created": {
      const policy_ref = str(p.policy_ref);
      // `repos` (the first primary) or `repo` + `default_branch` read as a one-entry list
      const repos: RepoState[] = Array.isArray(p.repos) && p.repos.length
        ? p.repos.map((r: any) => repoState(repoOf(r) ?? { host: "", owner: "", name: "" }, isObj(r) ? str(r.default_branch) : undefined))
        : isObj(p.repo) ? [repoState(repoOf(p.repo)!, str(p.default_branch))] : [];
      state.project = {
        id: tag(e, "j") ?? "", name: strOr(p.name), repo: repos.length ? repoOnly(repos[0]) : undefined, default_branch: repos.length ? repos[0].default_branch : undefined,
        repos: repos.length ? repos : undefined, policy_ref, created_by: e.pubkey, created_seq: ev.seq,
        policy_history: policy_ref !== undefined ? [{ seq: ev.seq, policy_ref, effective_from_seq: ev.seq, effective_seq: ev.seq, has_actors: false }] : [],
      };
      // sharedcontext/1.3, only with the switch on: join_keys::fold_created
      if (params.join_keys) {
        state.project.org_id = str(p.org_id);
        const listed: any[] = Array.isArray(p.repos) && p.repos.length ? p.repos : isObj(p.repo) ? [p.repo] : [];
        repos.forEach((r, i) => { r.repo_id = isObj(listed[i]) ? str(listed[i].repo_id) : undefined; });
      }
      break;
    }
    case "project.repo_set": {
      // add a repository, or change the default_branch / state of the listed one
      const pr = state.project;
      const r = repoOf(p.repo);
      const st = strOr(p.state);
      if (pr && r && complete(r) && (st === "active" || st === "archived")) {
        const repos = repoList(pr);
        const hit = repos.find((x) => repoKey(x) === repoKey(r));
        const branch = str(p.default_branch);
        if (hit) {
          if (branch !== undefined) hit.default_branch = branch;
          hit.state = st;
        } else {
          // sharedcontext/1.3, only with the switch on: a newly listed repository takes its repo_id
          const repo_id = params.join_keys && isObj(p.repo) ? str(p.repo.repo_id) : undefined;
          repos.push({ ...repoState(r, branch), state: st, ...(repo_id !== undefined ? { repo_id } : {}) });
        }
        pr.repo = repoOnly(repos[0]);
        pr.default_branch = repos[0].default_branch;
        pr.repos = repos;
      }
      break;
    }
    case "project.policy_set": {
      const pr = state.project;
      if (pr) {
        const policy_ref = strOr(p.policy_ref);
        pr.policy_ref = policy_ref;
        const eff = num(p.effective_from_seq);
        const rec: PolicyRecord = { seq: ev.seq, policy_ref, effective_from_seq: eff, effective_seq: Math.max(eff ?? 0, ev.seq + 1), has_actors: isObj(p.actors) };
        if (p.params !== undefined && p.params !== null) rec.params = p.params;
        pr.policy_history.push(rec);
      }
      break;
    }
    case "node.created": {
      if (nodeId === undefined) return;
      const kind = strOr(p.kind);
      let st = initial(kind);
      if (kind === "change" && isObj(p.pr)) st = "in_review";
      const n = newNode(nodeId, kind, tag(e, "j") ?? "", ev.seq, e.id, e.pubkey, st);
      n.title = str(p.title);
      n.body = str(p.body);
      n.labels = strs(p.labels);
      n.severity = str(p.severity);
      n.priority = str(p.priority);
      n.declaration_ref = str(p.declaration_ref);
      n.origin = origin(p.origin);
      n.parent = str(p.parent);
      n.covers = sortedUnique(strs(p.covers));
      n.cluster_key = str(p.cluster_key);
      n.fp_scheme = str(p.fp_scheme);
      n.opened_at = marker(p.opened_at);
      n.pr = prRef(p.pr);
      n.for = sortedUnique(strs(p.for));
      n.base_sha = str(p.base_sha);
      n.head_sha = str(p.head_sha);
      // the node's repository, fixed at creation (the primary when it does not resolve)
      const parentRepo = n.parent !== undefined ? state.nodes[n.parent]?.repo : undefined;
      const res = resolveNodeRepo(state.project, parentRepo, kind, p);
      const primary = repoList(state.project)[0];
      n.repo = res.ok ? res.repo : primary ? repoOnly(primary) : undefined;
      // sharedcontext/1.4: only with the switch on (node_fields::fold_created)
      if (params.node_fields) {
        if ("estimate" in p) n.estimate = estimateOf(p.estimate);
        if (isObj(p.attributes)) mergeAttributes(n, p.attributes);
      }
      if (kind === "goal") {
        n.owner = str(p.owner);
        n.horizon = horizon(p.horizon);
        n.weight = isInt(p.weight) ? p.weight : undefined;
        n.measures = measures(p.measures);
      }
      const parent = n.parent !== undefined ? state.nodes[n.parent] : undefined;
      if (parent) setInsert(parent.children, nodeId);
      for (const f of n.for) {
        state.changes_for[f] ??= [];
        setInsert(state.changes_for[f], nodeId);
      }
      state.nodes[nodeId] = n;
      break;
    }
    case "node.updated": {
      const n = node();
      if (!n) return;
      const patch = isObj(p.patch) ? p.patch : {};
      for (const field of Object.keys(patch).sort(byteCmp)) {
        const v = patch[field];
        switch (field) {
          case "title": n.title = str(v); break;
          case "body": n.body = str(v); break;
          case "labels": n.labels = strs(v); break;
          case "severity": n.severity = str(v); break;
          case "priority": n.priority = str(v); break;
          case "kind": if (typeof v === "string") n.kind = v; break;
          case "declaration_ref": n.declaration_ref = str(v); break;
          case "disposition": n.disposition = str(v); break;
          // a system-signed patch grows an open issue's covers
          case "covers_add": if (n.kind === "issue" && Array.isArray(v)) setExtend(n.covers, v.filter((x: any) => typeof x === "string" && x !== "")); break;
          case "weight": if (n.kind === "goal") n.weight = isInt(v) ? v : undefined; break;
          case "horizon": if (n.kind === "goal") n.horizon = horizon(v); break;
          case "owner": if (n.kind === "goal") n.owner = str(v); break;
          // a person or steward moves a non-change node to another listed repository
          case "repo": {
            // multirepo::patch_repo: exactly host, owner and name, each a non-empty string
            if (isObj(v) && Object.keys(v).length === 3 && [v.host, v.owner, v.name].every((x) => typeof x === "string" && x !== "")) n.repo = { host: v.host, owner: v.owner, name: v.name };
            break;
          }
          // sharedcontext/1.4, only with the switch on: the estimate replaces (null clears), attributes merge one level
          case "estimate": if (params.node_fields && (v === null || ESTIMATES.includes(v))) n.estimate = estimateOf(v); break;
          case "attributes": if (params.node_fields && isObj(v)) mergeAttributes(n, v); break;
          default: break;
        }
      }
      break;
    }
    case "node.moved": {
      const n = node();
      if (!n) return;
      const old = n.parent !== undefined ? state.nodes[n.parent] : undefined;
      if (old) setRemove(old.children, n.id);
      const np = str(p.parent);
      const target = np !== undefined ? state.nodes[np] : undefined;
      if (target) setInsert(target.children, n.id);
      n.parent = np;
      break;
    }
    case "node.linked": {
      const n = node();
      if (!n) return;
      const edge = strOr(p.edge), to = strOr(p.to);
      if (!n.edges.some((ed) => ed.edge === edge && ed.to === to)) n.edges.push({ edge, to, event: e.id });
      if (edge === "blocks") {
        const t = state.nodes[to];
        if (t) setInsert(t.blocked_by, n.id);
      } else if (edge === "serves") {
        const t = state.nodes[to];
        if (t) setInsert(t.served_by, n.id);
      }
      break;
    }
    case "node.unlinked": {
      const n = node();
      if (!n) return;
      const edge = strOr(p.edge), to = strOr(p.to);
      n.edges = n.edges.filter((ed) => !(ed.edge === edge && ed.to === to));
      if (edge === "blocks") {
        const t = state.nodes[to];
        if (t) setRemove(t.blocked_by, n.id);
      } else if (edge === "serves") {
        const t = state.nodes[to];
        if (t) setRemove(t.served_by, n.id);
      }
      break;
    }
    case "node.split": {
      const parent = node();
      if (!parent) return;
      const parentId = parent.id;
      const { kind, project, fp_scheme, cluster_key, declaration_ref, severity, repo } = parent;
      const grandparent = parent.parent;
      // split children carry on the parent's work, so they serve the parent's goals
      const serves = parent.edges.filter((ed) => ed.edge === "serves").map((ed) => ed.to);
      const inherit = (child: NodeState) => {
        for (const g of serves) {
          if (!child.edges.some((ed) => ed.edge === "serves" && ed.to === g)) child.edges.push({ edge: "serves", to: g, event: e.id });
          const gn = state.nodes[g];
          if (gn) setInsert(gn.served_by, child.id);
        }
      };
      const into: any[] = Array.isArray(p.into) ? p.into : [];
      into.forEach((part, k) => {
        if (!isObj(part)) return;
        const childId = strOr(part.node_id);
        const moved = sortedUnique(strs(part.covers));
        for (const fp of moved) setRemove(parent.covers, fp);
        parent.split_into.push(childId);
        const existing = state.nodes[childId];
        if (existing) {
          setExtend(existing.covers, moved);
          existing.split_from = parentId;
          if (!existing.edges.some((ed) => ed.edge === "split_from" && ed.to === parentId)) existing.edges.push({ edge: "split_from", to: parentId, event: e.id });
          inherit(existing);
          return;
        }
        const child = newNode(childId, kind, project, ev.seq, e.id, e.pubkey, initial(kind));
        child.title = str(part.title);
        child.body = str(part.body);
        child.severity = str(part.severity) ?? severity;
        child.parent = grandparent;
        child.covers = moved;
        child.fp_scheme = fp_scheme;
        child.cluster_key = cluster_key !== undefined ? cluster_key + "/" + (k + 1) : undefined;
        child.declaration_ref = declaration_ref;
        child.repo = repo; // a split child stays in the split node's repository
        child.origin = { source: "split", ref: parentId };
        child.split_from = parentId;
        child.edges.push({ edge: "split_from", to: parentId, event: e.id });
        child.event_count = 1;
        child.last_seq = ev.seq;
        const gp = grandparent !== undefined ? state.nodes[grandparent] : undefined;
        if (gp) setInsert(gp.children, childId);
        state.nodes[childId] = child;
        inherit(child);
      });
      break;
    }
    case "node.merged": {
      const n = node();
      if (!n) return;
      const into = strOr(p.into);
      const covers = n.covers;
      n.covers = [];
      n.merged_into = into;
      if (!n.edges.some((ed) => ed.edge === "merged_into" && ed.to === into)) n.edges.push({ edge: "merged_into", to: into, event: e.id });
      n.state = "cancelled";
      n.closed = { outcome: "duplicate", mode: "merged", event: e.id, seq: ev.seq, by: e.pubkey, reason: "merged into " + into };
      endClaim(n, "closed", undefined, ev.received_at, ev.seq);
      n.handoff = undefined;
      const t = state.nodes[into];
      if (t) {
        setExtend(t.covers, covers);
        if (!t.edges.some((ed) => ed.edge === "duplicates" && ed.to === n.id)) t.edges.push({ edge: "duplicates", to: n.id, event: e.id });
      }
      break;
    }
    case "node.closed": {
      const n = node();
      if (!n) return;
      const evidence = isObj(p.evidence) ? p.evidence : undefined;
      const override = isObj(p.override) ? p.override : undefined;
      const cancel = isObj(p.cancel) ? p.cancel : undefined;
      const unverified = isObj(p.unverified) ? p.unverified : undefined;
      const mode = evidence ? "evidence" : override ? "override" : unverified ? "unverified" : cancel ? "cancel" : "decision";
      const outcome = strOr(p.outcome);
      n.state = outcome === "done" ? "done" : "cancelled";
      const closed: Closed = { outcome, mode, event: e.id, seq: ev.seq, by: e.pubkey };
      if (evidence) closed.run_id = strOr(evidence.run_id);
      const reason = override ? strOr(override.reason) : cancel ? strOr(cancel.reason) : str(p.reason);
      if (reason !== undefined) closed.reason = reason;
      if (override) closed.policy_clause = strOr(override.policy_clause);
      if (unverified) closed.external = { system: strOr(unverified.system), external_state: strOr(unverified.external_state), actor: str(unverified.actor) };
      n.closed = closed;
      n.closed_at = isObj(p.closed_at) ? { sha: str(p.closed_at.sha), at: num(p.closed_at.at) } : { sha: evidence ? str(evidence.sha) : undefined, at: ev.received_at };
      endClaim(n, "closed", undefined, ev.received_at, ev.seq);
      n.handoff = undefined;
      if (n.parent !== undefined && n.summary !== undefined) {
        const pn = state.nodes[n.parent];
        if (pn) pn.child_summaries[n.id] = n.summary;
      }
      break;
    }
    case "node.reopened": {
      const n = node();
      if (!n) return;
      if (n.closed) {
        n.close_history.push(n.closed);
        n.closed = undefined;
      }
      const evd = isObj(p.evidence) ? p.evidence : undefined;
      const seen = evd ? strs(evd.seen) : [];
      const r: Reopen = { cause: strOr(p.cause), event: e.id, seq: ev.seq };
      if (evd) r.run_id = strOr(evd.run_id);
      if (seen.length) r.seen = seen;
      n.reopens.push(r);
      n.state = n.kind === "goal" ? "in_progress" : "ready";
      n.closed_at = undefined;
      if (evd) n.last_seen = { sha: str(evd.sha), run_id: strOr(evd.run_id), at: ev.received_at };
      break;
    }
    case "note.added":
    case "context.pinned": {
      const n = node();
      if (!n) return;
      const sup = str(p.supersedes);
      if (sup !== undefined) for (const old of n.notes) if (old.event === sup) old.superseded = true;
      const pin = x === "context.pinned";
      const layer = pin ? "pinned" : strOr(p.layer);
      if (!pin && layer === "summary") n.summary = str(p.text);
      n.notes.push({ layer, text: str(p.text), blob: blob(p.blob), by: e.pubkey, event: e.id, seq: ev.seq, pin, superseded: false, session: session(p.session) });
      break;
    }
    case "claim.taken": {
      const n = node();
      if (!n) return;
      const lease_s = isUint(p.lease_s) ? p.lease_s : params.default_lease_s;
      n.claim = { holder: e.pubkey, intent: strOr(p.intent), on_sha: str(p.on_sha), claim_event: e.id, taken_at: ev.received_at, lease_s, lease_until: ev.received_at + lease_s, renewals: 0, session: session(p.session) };
      n.handoff = undefined;
      break;
    }
    case "claim.renewed": {
      const n = node();
      if (!n) return;
      const c = n.claim;
      if (c) {
        if (isUint(p.lease_s)) c.lease_s = p.lease_s;
        c.lease_until = ev.received_at + c.lease_s;
        c.renewals += 1;
        if (typeof p.progress === "string") c.progress = p.progress;
        const sess = session(p.session);
        if (sess) c.session = sess;
      }
      break;
    }
    case "claim.released": {
      const n = node();
      if (!n) return;
      const reason = strOr(p.reason);
      const c = endClaim(n, reason === "handoff" ? "handoff" : "released", reason, ev.received_at, ev.seq, undefined, session(p.session));
      if (c && reason === "handoff" && typeof p.to === "string") n.handoff = { from: c.holder, to: p.to, released_at: ev.received_at, grace_until: ev.received_at + params.handoff_grace_s };
      if (params.lapse_release_reasons.includes(reason)) {
        const to = params.lapse_from_to[n.state];
        if (to !== undefined) n.state = to;
      }
      // blocked → blocked with no gate (gate kind none); a node with a gate keeps its state, a
      // closed node or a release that ended no claim is left as it is
      if (reason === "blocked" && n.gate === undefined && n.closed === undefined && c) n.state = "blocked";
      // needs_input → blocked{gate: human_input, ref: claim:<claim id>}; an open gate
      // stays (no second gate), a closed node or a release that ended no claim is left as it is
      if (reason === "needs_input" && n.gate === undefined && n.closed === undefined && c) {
        n.state = "blocked";
        n.gate = { kind: "human_input", ref: `claim:${c.claim_event}`, opened_seq: ev.seq, opened_by: e.pubkey };
      }
      break;
    }
    case "claim.expired": {
      const n = node();
      if (!n) return;
      const claim = strOr(p.claim);
      endClaim(n, "expired", undefined, ev.received_at, ev.seq, claim === "" ? undefined : claim);
      const to = params.lapse_from_to[n.state];
      if (to !== undefined) n.state = to;
      break;
    }
    case "state.transitioned": {
      const n = node();
      if (!n) return;
      const to = strOr(p.to);
      n.state = to;
      if (to === "blocked" && isObj(p.gate)) n.gate = { kind: strOr(p.gate.kind), ref: strOr(p.gate.ref), opened_seq: ev.seq, opened_by: e.pubkey };
      break;
    }
    case "gate.cleared": {
      const n = node();
      if (!n) return;
      const g = n.gate;
      if (g) {
        const ref = strOr(p.ref);
        if (g.ref === ref || ref === "") {
          n.gate = undefined;
          g.cleared_seq = ev.seq;
          g.cleared_by = e.pubkey;
          n.gate_history.push(g);
        }
      }
      break;
    }
    case "evidence.attached": {
      const n = node();
      if (!n) return;
      let passes = 0, deviations = 0, abstains = 0;
      for (const v of Array.isArray(p.verdicts) ? p.verdicts : []) {
        const verdict = isObj(v) ? strOr(v.verdict) : "";
        if (verdict === "pass") passes++;
        else if (verdict === "deviation") deviations++;
        else abstains++;
      }
      const runId = strOr(p.run_id);
      const run = (n.runs[runId] ??= { first_seq: 0, seen: [], gone: [] });
      if (run.first_seq === 0) run.first_seq = ev.seq;
      if (run.sha === undefined) run.sha = str(p.sha);
      const wasPaired = run.fp_scheme !== undefined && run.evidence !== undefined;
      run.evidence = { stage: strOr(p.stage), coverage: strOr(p.coverage), confidence: strOr(p.confidence), sha: str(p.sha), record_digest: str(p.record_digest), passes, deviations, abstains, event: e.id };
      if (params.release_lines) {
        if (run.vcs === undefined) run.vcs = normVcs(p.vcs);
        if (!wasPaired && run.fp_scheme !== undefined) onPaired(params.release_lines, n, runId, ev.seq);
      }
      break;
    }
    case "findings.seen": {
      const n = node();
      if (!n) return;
      const runId = strOr(p.run_id);
      const run = (n.runs[runId] ??= { first_seq: 0, seen: [], gone: [] });
      if (run.first_seq === 0) run.first_seq = ev.seq;
      const wasPaired = run.fp_scheme !== undefined && run.evidence !== undefined;
      run.sha = str(p.sha);
      run.fp_scheme = strOr(p.fp_scheme);
      setExtend(run.seen, strs(p.seen));
      setExtend(run.gone, strs(p.gone));
      if (params.release_lines && run.vcs === undefined) run.vcs = normVcs(p.vcs);
      n.last_seen = { sha: str(p.sha), run_id: runId, at: ev.received_at };
      if (params.release_lines && !wasPaired && run.evidence !== undefined) onPaired(params.release_lines, n, runId, ev.seq);
      break;
    }
    case "ref.set": {
      const n = node();
      if (!n) return;
      const system = strOr(p.system);
      if (Array.isArray(p.blocked_by)) {
        // replace this system's external blockers, sorted by (system, id), distinct
        const keep = n.external_blockers.filter((b) => b.system !== system);
        for (const id of p.blocked_by) if (typeof id === "string" && id !== "") keep.push({ system, id });
        keep.sort((a, b) => byteCmp(a.system, b.system) || byteCmp(a.id, b.id));
        n.external_blockers = keep.filter((b, i) => i === 0 || b.system !== keep[i - 1].system || b.id !== keep[i - 1].id);
      }
      const entry = (n.refs[system] ??= { external_id: "", fields_owned: [] });
      entry.external_id = strOr(p.external_id);
      entry.url = str(p.url);
      entry.fields_owned = strs(p.fields_owned);
      break;
    }
    case "adapter.synced": {
      const n = node();
      if (!n) return;
      const entry = (n.refs[strOr(p.system)] ??= { external_id: "", fields_owned: [] });
      if (entry.external_id === "") entry.external_id = strOr(p.external_id);
      const synced: Synced = { direction: strOr(p.direction), fields: strs(p.fields), external_version: str(p.external_version), seq: ev.seq };
      if (synced.direction === "out") entry.synced_out = { ...synced };
      else if (synced.direction === "in") entry.synced_in = { ...synced };
      entry.synced = synced;
      break;
    }
    case "change.external_event": {
      const n = node();
      if (!n) return;
      if (isObj(p.pr)) n.pr = prRef(p.pr);
      if (typeof p.head_sha === "string") n.head_sha = p.head_sha;
      if (typeof p.merge_sha === "string") n.merge_sha = p.merge_sha;
      const event = strOr(p.event);
      n.pr_status = event;
      n.external_events.push({ system: strOr(p.system), event, head_sha: str(p.head_sha), merge_sha: str(p.merge_sha), ref: str(p.ref), external_status: str(p.external_status), source: provenance(p.source), seq: ev.seq });
      if (!isTerminal(n)) {
        const to = params.change_event_states[event];
        if (to !== undefined && (n.state !== "blocked" || event === "merged")) n.state = to;
      }
      break;
    }
    case "external.state_changed": {
      const n = node();
      if (!n) return;
      n.external_state = { system: strOr(p.system), from: str(p.from), to: strOr(p.to), actor: str(p.actor), reason: str(p.reason), external_status: str(p.external_status), source: provenance(p.source), seq: ev.seq };
      break;
    }
    case "goal.measures_set": {
      const n = node();
      if (!n) return;
      n.measures = measures(p.measures);
      n.measures_history.push({ seq: ev.seq, event: e.id, by: e.pubkey, reason: str(p.reason) });
      break;
    }
    case "gate.approved": {
      const n = node();
      if (!n) return;
      if (n.gate && n.gate.ref === strOr(p.ref)) (n.gate.approvals ??= []).push({ by: e.pubkey, seq: ev.seq, event: e.id });
      break;
    }
    case "actor.enrolled":
    case "project.profile_set":
    case "project.budget_set":
    case "project.rule_set":
    case "project.budget_incident":
    case "cost.recorded": {
      if (state.project) foldOrg(state.project, x, p, ev, nodeId);
      break;
    }
    case "measure.observed": {
      const n = node();
      if (!n) return;
      const name = strOr(p.measure);
      const at = isUint(p.at) ? p.at : 0;
      const o = Object.prototype.hasOwnProperty.call(n.observations, name) ? n.observations[name] : undefined;
      if (o === undefined || at >= o.at) n.observations[name] = { value: isInt(p.value) ? p.value : 0, at, source_ref: str(p.source_ref), seq: ev.seq, event: e.id };
      break;
    }
  }

  const n = nodeId !== undefined ? state.nodes[nodeId] : undefined;
  if (n) {
    n.event_count += 1;
    n.last_seq = ev.seq;
  }
}

export function foldAll(params: PolicyParams, events: StoredEvent[]): ProjectState {
  const st = emptyState();
  for (const ev of events) apply(params, st, ev);
  return st;
}

// ---- derived views ------------------------------------------------------------------------

export function ancestors(state: ProjectState, id: string): string[] {
  const out: string[] = [];
  let cur = state.nodes[id]?.parent;
  let guard = 0;
  while (cur !== undefined) {
    if (guard > 16 || out.includes(cur)) break;
    out.push(cur);
    cur = state.nodes[cur]?.parent;
    guard++;
  }
  return out;
}
/** Fail closed: a blocker the state does not know counts as open. */
export function openBlockers(state: ProjectState, n: NodeState): string[] {
  return n.blocked_by.filter((b) => state.nodes[b] === undefined || !isTerminal(state.nodes[b]));
}
export function doneBlockers(state: ProjectState, n: NodeState): string[] {
  return n.blocked_by.filter((b) => state.nodes[b] !== undefined && isTerminal(state.nodes[b]));
}
/** `ready`: open, not a goal, claimable state, no gate, no open or external blocker. */
export function ready(state: ProjectState, params: PolicyParams, n: NodeState): boolean {
  return n.kind !== "goal" && params.claimable_states.includes(n.state) && n.gate === undefined && n.closed === undefined && openBlockers(state, n).length === 0 && n.external_blockers.length === 0;
}
/** `claimable` = `ready` ∧ no live claim. */
export function claimable(state: ProjectState, params: PolicyParams, n: NodeState): boolean {
  return ready(state, params, n) && n.claim === undefined;
}
export function pinnedContext(state: ProjectState, id: string): Json[] {
  const out: Json[] = [];
  for (const nid of [id, ...ancestors(state, id)]) {
    const n = state.nodes[nid];
    if (!n) continue;
    for (const note of n.notes) if (note.layer === "pinned" && !note.superseded) out.push({ node: nid, text: note.text ?? null, blob: note.blob === undefined ? null : (note.blob as unknown as Json), by: note.by, event: note.event, pin: note.pin });
  }
  return out;
}
export function linkedChanges(state: ProjectState, issue: NodeState): string[] {
  return [...(state.changes_for[issue.id] ?? [])];
}
/** reads::fix_waits_on: the linked changes neither done nor cancelled (unknown counts as open), only with the parameter on. */
export function fixWaitsOn(state: ProjectState, params: PolicyParams, n: NodeState): string[] {
  if (params.fix_waits_for_linked_changes !== true || n.kind !== "issue") return [];
  return linkedChanges(state, n).filter((c) => {
    const cn = state.nodes[c];
    return !(cn !== undefined && (cn.state === "done" || cn.state === "cancelled"));
  });
}
export function epicStatus(state: ProjectState, n: NodeState): Json | undefined {
  if (n.children.length === 0) return n.kind === "epic" ? { status: "empty", children: 0 } : undefined;
  const counts: Record<string, number> = {};
  for (const c of n.children) {
    const cn = state.nodes[c];
    if (cn) counts[cn.state] = (counts[cn.state] ?? 0) + 1;
  }
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const done = counts["done"] ?? 0, cancelled = counts["cancelled"] ?? 0;
  const status = n.closed?.outcome === "cancelled" ? "cancelled" : done + cancelled === total ? "done" : Object.keys(counts).some((k) => ["in_progress", "in_review", "verifying", "blocked"].includes(k)) ? "in_progress" : "open";
  return { status, children: total, by_state: counts };
}

// ---- goals: crates/sharedcontext/src/work/goals.rs --------------------------------------------

const COUNTED_KINDS = ["issue", "change"];

export function closedByProof(n: NodeState): boolean {
  return n.closed !== undefined && n.closed.outcome === "done" && (n.closed.mode === "evidence" || n.closed.mode === "override");
}
/** served_work: [counted, closed] ids (issue/change under or at a `served_by` node, not cancelled), sorted. */
export function servedWork(state: ProjectState, goal: NodeState): [string[], string[]] {
  const seen = new Set<string>();
  const stack = [...goal.served_by].reverse();
  const counted: string[] = [], closed: string[] = [];
  while (stack.length) {
    const id = stack.pop()!;
    if (seen.has(id)) continue;
    seen.add(id);
    const n = state.nodes[id];
    if (!n) continue;
    if (COUNTED_KINDS.includes(n.kind) && n.state !== "cancelled") {
      if (closedByProof(n)) closed.push(id);
      counted.push(id);
    }
    for (const c of [...n.children].reverse()) if (!seen.has(c)) stack.push(c);
  }
  return [sortedUnique(counted), sortedUnique(closed)];
}
export interface Progress { closed: number; counted: number; permille: number }
export function progressOf(closed: number, counted: number): Progress {
  return { closed, counted, permille: counted === 0 ? 0 : Math.floor((closed * 1000) / counted) };
}
export function elapsedPermille(h: Horizon, now: number): number {
  if (now <= h.from) return 0;
  if (now >= h.to || h.to <= h.from) return 1000;
  return Math.floor(((now - h.from) * 1000) / (h.to - h.from));
}
export function atRisk(goal: NodeState, p: Progress, now: number, margin: number): boolean {
  if (goal.closed !== undefined || goal.horizon === undefined) return false;
  return elapsedPermille(goal.horizon, now) > p.permille + margin;
}
function observation(goal: NodeState, name: string): Observation | undefined {
  return Object.prototype.hasOwnProperty.call(goal.observations, name) ? goal.observations[name] : undefined;
}
export function measureMet(goal: NodeState, name: string): boolean | null {
  const m = goal.measures.find((x) => x.name === name);
  const o = observation(goal, name);
  if (!m || !o || m.target === undefined) return null;
  return m.direction === "at_most" ? o.value <= m.target : o.value >= m.target;
}
export function measuresMet(goal: NodeState): boolean {
  return goal.measures.every((m) => measureMet(goal, m.name) === true);
}
export function measuresStatus(goal: NodeState): Json[] {
  return goal.measures.map((m) => {
    const o = observation(goal, m.name);
    return {
      name: m.name, target: m.target ?? null, unit: m.unit, source: m.source, direction: m.direction === "at_most" ? "at_most" : "at_least",
      latest: o ? { value: o.value, at: o.at, source_ref: o.source_ref ?? null, seq: o.seq } : null,
      met: measureMet(goal, m.name),
    };
  });
}
export function goalFields(state: ProjectState, params: PolicyParams, goal: NodeState, now: number): Obj {
  const [counted, closed] = servedWork(state, goal);
  const p = progressOf(closed.length, counted.length);
  return {
    progress: p as unknown as Json,
    served_work: counted,
    measures_status: measuresStatus(goal),
    measures_met: measuresMet(goal),
    horizon_elapsed_permille: goal.horizon ? elapsedPermille(goal.horizon, now) : 0,
    at_risk: atRisk(goal, p, now, params.goal_at_risk_margin_permille),
  };
}
/** goals_of: [goal, via] for the goals `id` serves directly or through an ancestor, sorted by goal id. */
export function goalsOf(state: ProjectState, id: string): [string, string][] {
  const out = new Map<string, string>();
  for (const nid of [id, ...ancestors(state, id)]) {
    const n = state.nodes[nid];
    if (!n) continue;
    for (const ed of n.edges) if (ed.edge === "serves" && !out.has(ed.to)) out.set(ed.to, nid);
  }
  return [...out.entries()].sort((a, b) => byteCmp(a[0], b[0]));
}
export function slug(title: string | undefined, id: string): string {
  let s = "";
  for (const c of title ?? "") {
    if (/^[A-Za-z0-9]$/.test(c)) s += c.toLowerCase();
    else if (s.length > 0 && !s.endsWith("-")) s += "-";
  }
  if (s.length > 40) s = s.slice(0, 40);
  while (s.endsWith("-")) s = s.slice(0, -1);
  return s === "" ? id : s;
}
export function goalsView(state: ProjectState, id: string): Json[] {
  return goalsOf(state, id).map(([goal, via]) => {
    const gn = state.nodes[goal];
    return { goal, via, slug: slug(gn?.title, goal), state: gn ? gn.state : null, weight: gn?.weight ?? null };
  });
}
export function unblockCount(state: ProjectState, id: string): number {
  const start = state.nodes[id];
  if (!start) return 0;
  const stack = start.edges.filter((ed) => ed.edge === "blocks").map((ed) => ed.to);
  const seen = new Set<string>();
  while (stack.length) {
    const t = stack.pop()!;
    if (t === id || seen.has(t)) continue;
    const tn = state.nodes[t];
    if (!tn || isTerminal(tn)) continue;
    for (const ed of tn.edges) if (ed.edge === "blocks") stack.push(ed.to);
    seen.add(t);
  }
  return seen.size;
}

export function nodeView(state: ProjectState, params: PolicyParams, id: string, now: number = state.folded_at): Obj | undefined {
  const n = state.nodes[id];
  if (!n) return undefined;
  const v: any = { ...n };
  // goal collections are omitted when empty (serde skip_serializing_if), so other kinds are unchanged
  for (const k of ["measures", "measures_history", "served_by", "external_blockers"]) if (v[k].length === 0) delete v[k];
  if (Object.keys(v.observations).length === 0) delete v.observations;
  const open = openBlockers(state, n);
  v.ready = ready(state, params, n);
  v.claimable = claimable(state, params, n);
  v.gated = n.gate !== undefined;
  v.dependency_blocked = open.length > 0 || n.external_blockers.length > 0;
  v.open_blockers = open;
  v.done_blockers = doneBlockers(state, n);
  v.pinned_context = pinnedContext(state, id);
  v.depth = ancestors(state, id).length + 1;
  if (n.kind === "issue") {
    v.linked_changes = linkedChanges(state, n);
    const waits = fixWaitsOn(state, params, n);
    if (waits.length > 0) v.open_linked_changes = waits;
  }
  const es = epicStatus(state, n);
  if (es !== undefined) v.epic_status = es;
  if (n.kind === "goal") Object.assign(v, goalFields(state, params, n, now));
  else {
    v.goals = goalsView(state, id);
    v.unblock_count = unblockCount(state, id);
  }
  return v;
}

export function snapshot(state: ProjectState, base: PolicyParams): Obj {
  const eff = paramsAt(state, base, state.folded_to_seq);
  const nodes: Obj = {};
  for (const id of Object.keys(state.nodes).sort(byteCmp)) nodes[id] = nodeView(state, eff, id) as Json;
  return {
    schema: "ticket-events/0.2 folded-state",
    project: state.project === undefined ? null : ({ ...state.project, org: orgView(state.project.org) } as unknown as Json),
    folded_to_seq: state.folded_to_seq,
    folded_at: state.folded_at,
    event_count: state.event_count,
    node_count: Object.keys(state.nodes).length,
    skipped: state.skipped as unknown as Json,
    nodes,
  };
}

/** Deep copy with object keys sorted bytewise and `undefined` properties dropped (serde's BTreeMap + skip_serializing_if). */
export function sortKeys(v: any): Json {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v !== null && typeof v === "object") {
    const out: Obj = {};
    for (const k of Object.keys(v).sort(byteCmp)) if (v[k] !== undefined) out[k] = sortKeys(v[k]);
    return out;
  }
  return v as Json;
}

/** The canonical snapshot bytes (fixtures/README.md): sorted keys, 2-space indent, trailing newline. */
export function snapshotJson(state: ProjectState, base: PolicyParams): string {
  return JSON.stringify(sortKeys(snapshot(state, base)), null, 2) + "\n";
}

/** Parse a `.jsonl` log: header lines (objects without `event`) are skipped. */
export function readJsonl(text: string): StoredEvent[] {
  const out: StoredEvent[] = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    const v = JSON.parse(line);
    if (v && typeof v === "object" && v.event) out.push(v as StoredEvent);
  }
  return out;
}

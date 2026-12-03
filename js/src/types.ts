// The MCP tools' arguments and results, as mcp-tools.schema.json and changes.schema.json give them.
// Results are typed by the fields the contract pins; a server may send more.

import type { Json } from "./canonical.js";
import type { SignedEvent } from "./event.js";

/** A tool as `tools/list` answers it. */
export interface ToolInfo {
  name: string;
  description?: string;
  inputSchema?: { [key: string]: Json };
  [key: string]: unknown;
}

/** What a write answers (`Appended`). */
export interface Appended {
  seq: number;
  id: string;
  /** True when the event was already in the log (an exact resend). */
  duplicate: boolean;
  /** Events the service appended with it (new events only). */
  reactions?: Array<{ seq: number; w: string | null; node: string | null; id: string }>;
  /** The node after the write. */
  node?: { id: string; state: string; claim?: unknown; closed?: unknown; covers?: unknown[]; gate?: unknown; [key: string]: unknown };
  [key: string]: unknown;
}

/** A refused call's structured error (`Refusal`). */
export interface Refusal {
  reason: string;
  detail?: unknown;
  hint?: string;
}

/** The unsigned body `draft` and `claim_next` answer (`Unsigned`): sign it and send it to `submit`. */
export interface Unsigned {
  pubkey: string;
  created_at: number;
  kind: 7411;
  tags: string[][];
  content: string;
}

/** A `claim_next` reservation (`Reservation`). */
export interface Reservation {
  node: string;
  pubkey: string;
  until_ms: number;
}

/** `next` and `ready` (`NextArgs`). */
export interface NextArgs {
  kind?: string | null;
  /** Default 10. */
  limit?: number | null;
  /** The caller's pubkey. */
  viewer?: string | null;
}

/** One claimable node of `next`. */
export interface NextEntry {
  node: string;
  kind: string;
  title?: string | null;
  severity?: string | null;
  state: string;
  covers?: number;
  handoff?: unknown;
  blocks?: string[];
  goal_weight?: unknown;
  unblock_count?: unknown;
  goals?: unknown[];
  [key: string]: unknown;
}

/** What `next` answers (`NextResult`). */
export interface NextResult {
  now: number;
  swept: Array<{ seq: number; w: string | null; node: string | null }>;
  next: NextEntry[];
  alias_of?: "next";
}

/** `claim_next` (the claim fields of `WriteArgs`). */
export interface ClaimNextArgs {
  /** A signed `claim.taken`: one call. */
  event?: SignedEvent | string;
  /** Without `event`: the claimant's x-only pubkey, for a reservation and its unsigned claim. */
  pubkey?: string | null;
  /** fix · triage · review · verify (default fix). */
  intent?: string | null;
  /** Only these node kinds. */
  kinds?: string[] | null;
  /** Labels the node must carry. */
  labels?: string[] | null;
  [key: string]: unknown;
}

/** What `claim_next` answers (`ClaimNextResult`). */
export type ClaimNextResult =
  | (Appended & { claimed: string })
  | { claimed: null; hint?: string }
  | { reserved: Reservation; unsigned: Unsigned; hint?: string }
  | { reserved: null; hint?: string };

/** What `draft` answers (`DraftResult`). */
export interface DraftResult {
  tool: string;
  unsigned: Unsigned;
  hint?: string;
}

/** What `close` answers when the rule holds (`CloseResult`). */
export interface CloseResult {
  evidence: unknown;
  appended: Appended;
}

/** `subscribe` (`SubscribeArgs`). */
export interface SubscribeArgs {
  after_seq: number;
  node?: string | null;
  /** Default 100. */
  limit?: number | null;
}

/** One event of a `subscribe` page. */
export interface StreamEvent {
  seq: number;
  received_at: number;
  w: string | null;
  node: string | null;
  id: string;
  pubkey: string;
  /** The content parsed as JSON, or null. */
  content: { [key: string]: Json } | null;
}

/** What `subscribe` answers (`SubscribeResult`). */
export interface SubscribeResult {
  after_seq: number;
  head_seq: number;
  /** The seq to send as the next `after_seq`. The service sends it; the schema does not yet pin it. */
  next_after_seq?: number;
  events: StreamEvent[];
}

/** A change feed cursor: opaque, sent back as `after`. */
export type Cursor = string;

/** `changes` (`ChangesArgs`, closed). */
export interface ChangesArgs {
  after?: Cursor | null;
  /** 1 to 1000; default 100. */
  limit?: number | null;
  /** Only these kinds (at most 32). */
  kinds?: string[] | null;
}

/** One change of a change feed page. */
export interface Change {
  cursor: Cursor;
  at: number;
  kind: string;
  subject: string;
  ref: string;
  [key: string]: unknown;
}

/** What `changes` answers (`ChangesPage`). */
export interface ChangesPage {
  store: "work" | "directory" | "jobs";
  changes: Change[];
  next_cursor: Cursor;
  head_cursor: Cursor;
}

/**
 * A folded node (`state`) or a context bundle (`context`). The contract does not pin it field by
 * field yet; these are the fields a node view has.
 */
export interface FoldedView {
  id?: string;
  kind?: string;
  title?: string | null;
  state?: string;
  parent?: string | null;
  children?: string[];
  labels?: string[];
  claim?: { holder: string; intent: string; lease_until: number; progress?: string | null; [key: string]: unknown } | null;
  gate?: { kind: string; ref: string; [key: string]: unknown } | null;
  closed?: { outcome?: string; [key: string]: unknown } | null;
  [key: string]: unknown;
}

/** What `stats` answers (`StatsResult`). */
export interface StatsResult {
  events: number;
  nodes: number;
  rejects: number;
  skipped: number;
  registry_versions: number;
  now: number;
  project: string | null;
  insecure_spike: boolean;
  reject_tail: Array<{ reason: string; detail?: unknown; w?: unknown }>;
  [key: string]: unknown;
}

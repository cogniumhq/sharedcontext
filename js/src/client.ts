// A small client for the service's MCP tools over streamable HTTP at `/mcp`: stateless, JSON
// answers, one `tools/call` per request. It runs wherever `fetch` does (Node 20+, browsers,
// Workers) and holds no key: writes are events the caller signs (`write` takes a signer).

import { signEvent, type EventTemplate, type SharedcontextSigner, type SignedEvent } from "./event.js";
import { KNOWN_REASONS, knownCode } from "./reasons.js";
import type {
  Appended,
  ChangesArgs,
  ChangesPage,
  ClaimNextArgs,
  ClaimNextResult,
  CloseResult,
  DraftResult,
  FoldedView,
  NextArgs,
  NextResult,
  StatsResult,
  StreamEvent,
  SubscribeResult,
  ToolInfo,
} from "./types.js";

/** How long one call (request and answer body) may take by default. */
export const DEFAULT_TIMEOUT_MS = 10_000;

/** The response fields the client reads. */
export interface FetchResponseLike {
  readonly ok: boolean;
  readonly status: number;
  text(): Promise<string>;
}

/** The `fetch` the client calls; the global one by default. */
export type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal?: unknown },
) => Promise<FetchResponseLike>;

export interface SharedcontextClientOptions {
  /** The service's origin, such as `https://work.example.com`; `/mcp` is appended. */
  baseUrl: string;
  /** Sent as `Authorization: Bearer <token>`. */
  token?: string;
  /** Another `fetch` (a test double, a bound service, a proxy). */
  fetch?: FetchLike;
  /** Per call; default `DEFAULT_TIMEOUT_MS`. */
  timeoutMs?: number;
  /** More request headers. */
  headers?: Record<string, string>;
}

/**
 * The service said no. `reason` is a stable code: a known refusal (`role_not_allowed`,
 * `node_not_found`, `signer_not_caller`, …), `http_<status>`, or `refused` when the answer carried no
 * known code. The message holds only that code, so logging the error cannot print what the server
 * sent; the structured answer is kept, not enumerable, as `body`.
 */
export class SharedcontextRefused extends Error {
  declare readonly body: unknown;
  constructor(
    readonly reason: string,
    body?: unknown,
  ) {
    super(`sharedcontext refused: ${reason}`);
    this.name = "SharedcontextRefused";
    Object.defineProperty(this, "body", { value: body, enumerable: false });
  }
}

/** The service could not be reached in time, or answered outside the protocol. */
export class SharedcontextUnavailable extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SharedcontextUnavailable";
  }
}

class TimedOut extends Error {}

/** One request and its answer text within `ms`, even when the fetch ignores its abort signal. */
async function fetchTextWithin(doFetch: FetchLike, url: string, init: Parameters<FetchLike>[1], ms: number): Promise<{ res: FetchResponseLike; text: string }> {
  const ctl = new AbortController();
  let timer: unknown;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      ctl.abort();
      reject(new TimedOut());
    }, ms);
  });
  try {
    return await Promise.race([
      (async () => {
        const res = await doFetch(url, { ...init, signal: ctl.signal });
        return { res, text: await res.text() };
      })(),
      deadline,
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export class SharedcontextClient {
  readonly url: string;
  private readonly token: string | undefined;
  private readonly doFetch: FetchLike;
  private readonly timeoutMs: number;
  private readonly headers: Record<string, string>;
  private nextId = 1;

  constructor(opts: SharedcontextClientOptions) {
    this.url = `${opts.baseUrl.replace(/\/+$/, "")}/mcp`;
    this.token = opts.token;
    this.doFetch = opts.fetch ?? ((url, init) => fetch(url, init));
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.headers = { ...(opts.headers ?? {}) };
  }

  /** One JSON-RPC request; its `result`. */
  private async rpc(method: string, params: unknown, what: string): Promise<{ structuredContent?: unknown; isError?: boolean; [k: string]: unknown }> {
    const headers: Record<string, string> = { ...this.headers, "content-type": "application/json", accept: "application/json, text/event-stream" };
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    // Errors carry the tool, the HTTP status and a stable code only: never the answer's body or
    // the network error's text.
    let res: FetchResponseLike;
    let text: string;
    try {
      ({ res, text } = await fetchTextWithin(
        this.doFetch,
        this.url,
        { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: this.nextId++, method, params }) },
        this.timeoutMs,
      ));
    } catch (err) {
      throw new SharedcontextUnavailable(err instanceof TimedOut ? `sharedcontext ${what}: timed out after ${this.timeoutMs} ms` : `sharedcontext ${what}: unreachable`);
    }
    if (!res.ok) {
      // 401 and 403 (sign-in, `signer_not_caller`) carry {error, reason, detail}: keep a known reason
      if (res.status === 401 || res.status === 403) {
        let body: { reason?: unknown; error?: unknown } | undefined;
        try {
          body = JSON.parse(text);
        } catch {
          /* not JSON */
        }
        throw new SharedcontextRefused(knownCode(body?.reason) ?? knownCode(body?.error) ?? `http_${res.status}`, body);
      }
      throw new SharedcontextUnavailable(`sharedcontext ${what}: HTTP ${res.status}`);
    }
    let body: { error?: { code?: unknown }; result?: { structuredContent?: unknown; isError?: boolean } };
    try {
      body = JSON.parse(text);
    } catch {
      throw new SharedcontextUnavailable(`sharedcontext ${what}: the answer is not JSON`);
    }
    if (body.error) {
      const code = Number.isInteger(body.error.code) ? ` ${String(body.error.code)}` : "";
      throw new SharedcontextUnavailable(`sharedcontext ${what}: JSON-RPC error${code}`);
    }
    if (!body.result || typeof body.result !== "object") throw new SharedcontextUnavailable(`sharedcontext ${what}: no result`);
    return body.result;
  }

  /**
   * One `tools/call`: the answer's `structuredContent`. A structured error result throws
   * `SharedcontextRefused` with its `reason` (or, for `changes`, its `refused`) when that is a
   * known code.
   */
  async call<T>(tool: string, args: Record<string, unknown> = {}): Promise<T> {
    const result = await this.rpc("tools/call", { name: tool, arguments: dropUndefined(args) }, tool);
    const sc = result.structuredContent as { reason?: unknown; refused?: unknown } | undefined;
    if (result.isError) throw new SharedcontextRefused(knownCode(sc?.reason, KNOWN_REASONS) ?? knownCode(sc?.refused, KNOWN_REASONS) ?? "refused", sc);
    if (sc === undefined) throw new SharedcontextUnavailable(`sharedcontext ${tool}: no structured content`);
    return sc as T;
  }

  /** The tools the service serves (`tools/list`). */
  async listTools(): Promise<ToolInfo[]> {
    const result = await this.rpc("tools/list", {}, "tools/list");
    if (!Array.isArray(result.tools)) throw new SharedcontextUnavailable("sharedcontext tools/list: no tools");
    return result.tools as ToolInfo[];
  }

  /** Append a signed event. An exact resend answers the first append (`duplicate: true`); another event on the same `c` tag is refused `duplicate`. */
  submit(event: SignedEvent): Promise<Appended> {
    return this.call<Appended>("submit", { event });
  }

  /** Sign `template` with `signer` (checking it answered this template), then `submit` it. */
  async write(signer: SharedcontextSigner, template: EventTemplate): Promise<Appended> {
    return this.submit(await signEvent(signer, template));
  }

  /** One node folded; null when the log has no such node. */
  async state(node: string): Promise<FoldedView | null> {
    try {
      return await this.call<FoldedView>("state", { node });
    } catch (err) {
      if (err instanceof SharedcontextRefused && err.reason === "node_not_found") return null;
      throw err;
    }
  }

  /** The context bundle of one node. */
  context(node: string): Promise<FoldedView> {
    return this.call<FoldedView>("context", { node });
  }

  /** Events after `afterSeq` (a page; call again from `next_after_seq` to follow), optionally of one node. */
  subscribe(afterSeq: number, opts: { node?: string; limit?: number } = {}): Promise<SubscribeResult> {
    return this.call<SubscribeResult>("subscribe", { after_seq: afterSeq, node: opts.node, limit: opts.limit });
  }

  /** What changed after a cursor, without the body (served only where the deployment turns the change feed on). */
  changes(args: ChangesArgs = {}): Promise<ChangesPage> {
    return this.call<ChangesPage>("changes", { ...args });
  }

  /** Claimable nodes for `viewer`, best first. */
  next(args: NextArgs = {}): Promise<NextResult> {
    return this.call<NextResult>("next", { ...args });
  }

  /**
   * The best ready node: with a signed `claim.taken` in `event`, one call; with only `pubkey`, a
   * short reservation and the unsigned claim to sign and send to `submit` before it ends.
   */
  claimNext(args: ClaimNextArgs): Promise<ClaimNextResult> {
    return this.call<ClaimNextResult>("claim_next", { ...args });
  }

  /** The unsigned event a write tool would append, for the caller to sign and `submit`. */
  draft(tool: string, pubkey: string, args: Record<string, unknown>): Promise<DraftResult> {
    return this.call<DraftResult>("draft", { tool, pubkey, args });
  }

  /** Evaluate the close rule of a node now. When it does not hold, throws `SharedcontextRefused` with the `{unmet}` answer as `body`. */
  close(node: string, runId?: string): Promise<CloseResult> {
    return this.call<CloseResult>("close", { node, run_id: runId });
  }

  /** The log's counts and the tail of its reject journal. */
  stats(): Promise<StatsResult> {
    return this.call<StatsResult>("stats", {});
  }

  /** Every event of one node, page by page, at most `maxPages` pages of `limit`. */
  async nodeEvents(node: string, opts: { maxPages?: number; limit?: number } = {}): Promise<StreamEvent[]> {
    const out: StreamEvent[] = [];
    let after = 0;
    for (let page = 0; page < (opts.maxPages ?? 10); page++) {
      const p = await this.subscribe(after, { node, limit: opts.limit ?? 500 });
      out.push(...p.events);
      const next = p.next_after_seq ?? p.events.at(-1)?.seq ?? after;
      if (p.events.length === 0 || next <= after || next >= p.head_seq) break;
      after = next;
    }
    return out;
  }
}

function dropUndefined(o: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
}


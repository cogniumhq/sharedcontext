// The MCP client against a fake service: the requests it sends, and how each kind of answer comes back.
import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";
import { SharedcontextClient, SharedcontextRefused, SharedcontextUnavailable } from "../dist/index.js";
import { CRATE, jsonl } from "./paths.mjs";

/** A fake `fetch`: records each request and answers with `reply(body)` → {status, body}. */
function fake(reply) {
  const calls = [];
  const fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, init, body });
    const r = await reply(body, init);
    return { ok: r.status >= 200 && r.status < 300, status: r.status, text: async () => (typeof r.body === "string" ? r.body : JSON.stringify(r.body)) };
  };
  return { fetch, calls };
}
const result = (id, structuredContent, isError = false) => ({ status: 200, body: { jsonrpc: "2.0", id, result: { content: [], structuredContent, isError } } });

test("one tools/call per request, at /mcp, with the token and both accept types", async () => {
  const f = fake((b) => result(b.id, { seq: 7, id: "ab", duplicate: false }));
  const c = new SharedcontextClient({ baseUrl: "https://work.example.test/", token: "t0k", fetch: f.fetch, headers: { "x-trace": "1" } });
  const [, row] = jsonl(join(CRATE, "fixtures", "log-0.2.jsonl"));
  assert.deepEqual(await c.submit(row.event), { seq: 7, id: "ab", duplicate: false });
  const [{ url, init, body }] = f.calls;
  assert.equal(url, "https://work.example.test/mcp");
  assert.equal(init.method, "POST");
  assert.equal(init.headers.authorization, "Bearer t0k");
  assert.equal(init.headers.accept, "application/json, text/event-stream");
  assert.equal(init.headers["content-type"], "application/json");
  assert.equal(init.headers["x-trace"], "1");
  assert.deepEqual(body, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "submit", arguments: { event: row.event } } });
});

test("arguments: undefined left out, names as the tools take them", async () => {
  const f = fake((b) => result(b.id, { after_seq: 0, head_seq: 0, events: [] }));
  const c = new SharedcontextClient({ baseUrl: "http://localhost:8080", fetch: f.fetch });
  await c.subscribe(5, { node: "tk_1" });
  await c.close("tk_1");
  await c.claimNext({ pubkey: "ab", intent: "fix" });
  await c.draft("note", "ab", { node: "tk_1" });
  await c.changes({ after: "12", limit: 10 });
  assert.deepEqual(
    f.calls.map((x) => x.body.params),
    [
      { name: "subscribe", arguments: { after_seq: 5, node: "tk_1" } },
      { name: "close", arguments: { node: "tk_1" } },
      { name: "claim_next", arguments: { pubkey: "ab", intent: "fix" } },
      { name: "draft", arguments: { tool: "note", pubkey: "ab", args: { node: "tk_1" } } },
      { name: "changes", arguments: { after: "12", limit: 10 } },
    ],
  );
});

test("a refusal keeps a known code only; the answer is kept out of the message", async () => {
  const answers = [
    { reason: "role_not_allowed", detail: { role: "agent" } },
    { reason: "a made-up message", detail: "echoed" },
    { refused: "cursor_invalid", reason: "not a cursor of this log" },
    { unmet: { why: "no evidence" } },
  ];
  let i = 0;
  const f = fake((b) => result(b.id, answers[i++], true));
  const c = new SharedcontextClient({ baseUrl: "http://localhost:1", fetch: f.fetch });
  const codes = [];
  for (let k = 0; k < answers.length; k++) {
    const err = await c.call("x", {}).catch((e) => e);
    assert.ok(err instanceof SharedcontextRefused);
    assert.ok(!JSON.stringify(err).includes("echoed") && !err.message.includes("made-up"));
    assert.deepEqual(err.body, answers[k]);
    codes.push(err.reason);
  }
  assert.deepEqual(codes, ["role_not_allowed", "refused", "cursor_invalid", "refused"]);
});

test("401 and 403 carry the sign-in reason; other statuses are unavailable", async () => {
  const replies = [
    { status: 401, body: { error: "unauthorized", reason: "expired", detail: "token for someone" } },
    { status: 403, body: { error: "forbidden", reason: "signer_not_caller" } },
    { status: 403, body: "not json" },
    { status: 500, body: "boom with details" },
    { status: 200, body: "not json" },
    { status: 200, body: { jsonrpc: "2.0", id: 1, error: { code: -32602, message: "secret" } } },
    { status: 200, body: { jsonrpc: "2.0", id: 1, result: { content: [] } } },
  ];
  let i = 0;
  const c = new SharedcontextClient({ baseUrl: "http://localhost:1", fetch: fake(() => replies[i++]).fetch });
  const got = [];
  for (let k = 0; k < replies.length; k++) {
    const e = await c.stats().catch((x) => x);
    got.push([e.constructor.name, e instanceof SharedcontextRefused ? e.reason : e.message]);
  }
  assert.deepEqual(got, [
    ["SharedcontextRefused", "expired"],
    ["SharedcontextRefused", "signer_not_caller"],
    ["SharedcontextRefused", "http_403"],
    ["SharedcontextUnavailable", "sharedcontext stats: HTTP 500"],
    ["SharedcontextUnavailable", "sharedcontext stats: the answer is not JSON"],
    ["SharedcontextUnavailable", "sharedcontext stats: JSON-RPC error -32602"],
    ["SharedcontextUnavailable", "sharedcontext stats: no structured content"],
  ]);
});

test("unreachable and too slow are unavailable, with no network text", async () => {
  const down = new SharedcontextClient({ baseUrl: "http://localhost:1", fetch: async () => { throw new Error("ECONNREFUSED 10.0.0.1"); } });
  const e1 = await down.stats().catch((x) => x);
  assert.ok(e1 instanceof SharedcontextUnavailable);
  assert.equal(e1.message, "sharedcontext stats: unreachable");
  let signal;
  const slow = new SharedcontextClient({ baseUrl: "http://localhost:1", timeoutMs: 30, fetch: (_, init) => { signal = init.signal; return new Promise(() => {}); } });
  const e2 = await slow.stats().catch((x) => x);
  assert.equal(e2.message, "sharedcontext stats: timed out after 30 ms");
  assert.equal(signal.aborted, true, "the request is aborted");
});

test("state: null for a node the log does not have", async () => {
  const c = new SharedcontextClient({ baseUrl: "http://localhost:1", fetch: fake((b) => result(b.id, { reason: "node_not_found" }, true)).fetch });
  assert.equal(await c.state("tk_none"), null);
});

test("write: signs through the signer and submits only the template it asked for", async () => {
  const [, row, other] = jsonl(join(CRATE, "fixtures", "log-0.2.jsonl"));
  const { id, sig, ...template } = row.event;
  const f = fake((b) => result(b.id, { seq: 1, id: b.params.arguments.event.id, duplicate: false }));
  const c = new SharedcontextClient({ baseUrl: "http://localhost:1", fetch: f.fetch });
  assert.equal((await c.write({ pubkey: template.pubkey, sign: async () => row.event }, template)).id, id);
  await assert.rejects(c.write({ pubkey: template.pubkey, sign: async () => other.event }, template), /another event/);
  assert.equal(f.calls.length, 1);
});

test("tools/list and nodeEvents paging", async () => {
  const pages = [
    { after_seq: 0, head_seq: 9, next_after_seq: 4, events: [{ seq: 2 }, { seq: 4 }] },
    { after_seq: 4, head_seq: 9, next_after_seq: 9, events: [{ seq: 9 }] },
  ];
  const f = fake((b) => (b.method === "tools/list" ? { status: 200, body: { jsonrpc: "2.0", id: b.id, result: { tools: [{ name: "state" }] } } } : result(b.id, pages.shift())));
  const c = new SharedcontextClient({ baseUrl: "http://localhost:1", fetch: f.fetch });
  assert.deepEqual(await c.listTools(), [{ name: "state" }]);
  assert.deepEqual((await c.nodeEvents("tk_1", { limit: 2 })).map((e) => e.seq), [2, 4, 9]);
  assert.deepEqual(f.calls.slice(1).map((x) => x.body.params.arguments), [{ after_seq: 0, node: "tk_1", limit: 2 }, { after_seq: 4, node: "tk_1", limit: 2 }]);
});

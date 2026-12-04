// The package's constants and reason lists are the Rust core's, read from its source.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import * as sc from "../dist/index.js";
import { CRATE, PKG, rust, workspaceManifest } from "./paths.mjs";

const rsConst = (src, name) => {
  const m = new RegExp(`pub const ${name}: [^=]+= ([^;]+);`).exec(src);
  assert.ok(m, `pub const ${name} not found`);
  return m[1].trim();
};
const num = (expr) => Function(`return (${expr.replace(/_/g, "")})`)();

test("wire constants equal the core's", () => {
  const event = rust("signed/event.rs");
  assert.equal(sc.TICKET_KIND, num(rsConst(event, "TICKET_KIND")));
  assert.equal(sc.SCHEMA_MAJOR, JSON.parse(rsConst(event, "SCHEMA_MAJOR")));
  assert.equal(sc.TYPE_TAG, JSON.parse(rsConst(event, "TYPE_TAG")));
  assert.equal(sc.CLIENT_ID_MAX, num(rsConst(event, "CLIENT_ID_MAX")));
  assert.equal(sc.FUTURE_SKEW_S, num(rsConst(event, "FUTURE_SKEW_S")));
  assert.equal(sc.MAX_BODY_BYTES, num(rsConst(rust("work/types.rs"), "MAX_BODY_BYTES")));
});

test("the package's version is the crate's", () => {
  const ws = workspaceManifest();
  const v = /^\[workspace\.package\][^[]*?^version = "([^"]+)"/ms.exec(ws)?.[1];
  assert.ok(v, "workspace.package version");
  assert.equal(JSON.parse(readFileSync(join(PKG, "package.json"), "utf8")).version, v);
});

test("the crate README's dependency snippet names the workspace's major.minor", () => {
  const ws = workspaceManifest();
  const v = /^\[workspace\.package\][^[]*?^version = "([^"]+)"/ms.exec(ws)?.[1];
  const readme = readFileSync(join(CRATE, "README.md"), "utf8");
  const snippet = /^sharedcontext = \{ version = "([^"]+)"/m.exec(readme)?.[1];
  assert.ok(v && snippet, "workspace version and README snippet");
  assert.equal(snippet, v.split(".").slice(0, 2).join("."), "crates/sharedcontext/README.md: bump the snippet with the version");
});

const snake = (n) => n.replace(/(?<!^)([A-Z])/g, "_$1").toLowerCase();

test("REJECT_REASONS is RejectReason, in order", () => {
  const src = rust("signed/verifier.rs");
  const body = src.slice(src.indexOf("pub enum RejectReason {"), src.indexOf("impl RejectReason"));
  const names = [...body.matchAll(/^ {4}([A-Z][A-Za-z]+),/gm)].map((m) => snake(m[1]));
  assert.ok(names.length > 50);
  assert.deepEqual([...sc.REJECT_REASONS], names);
});

test("ENVELOPE_REASONS is RejectReason::is_envelope", () => {
  const src = rust("signed/verifier.rs");
  const body = src.slice(src.indexOf("pub fn is_envelope"), src.indexOf("impl std::fmt::Display"));
  const names = [...body.matchAll(/RejectReason::([A-Z][A-Za-z]+)/g)].map((m) => snake(m[1]));
  assert.deepEqual([...sc.ENVELOPE_REASONS].sort(), names.sort());
});

test("every refusal code the MCP tools and the service's sign-in send is known", () => {
  const mcp = rust("mcp/mod.rs");
  const tool = new Set([...mcp.matchAll(/"(?:reason|refused)": *"([a-z_]+)"/g)].map((m) => m[1]));
  assert.ok(tool.size >= 5);
  for (const r of tool) assert.ok(sc.TOOL_REASONS.includes(r) || sc.REJECT_REASONS.includes(r), `MCP reason ${r}`);
  const auth = rust("service/auth.rs");
  const signIn = new Set([...auth.matchAll(/Refusal::(?:unauthorized|forbidden)\("([a-z_]+)"/g)].map((m) => m[1]));
  assert.ok(signIn.size >= 10);
  assert.deepEqual([...sc.AUTH_REASONS].sort(), [...signIn].sort());
  for (const r of [...tool, ...signIn, "unauthorized", "forbidden"]) assert.equal(sc.knownCode(r), r);
  assert.equal(sc.knownCode("a message the server made up"), null);
});

test("the client's tools are tools the core serves", () => {
  const mcp = rust("mcp/mod.rs");
  const served = new Set();
  for (const m of mcp.matchAll(/#\[tool\(([^\n]*)\)\]\s*(?:pub )?(?:async )?fn ([a-z_]+)/g)) served.add(/name = "([a-z_]+)"/.exec(m[1])?.[1] ?? m[2]);
  for (const t of ["submit", "state", "context", "subscribe", "changes", "next", "ready", "claim_next", "draft", "close", "stats"]) assert.ok(served.has(t), `tool ${t}`);
});

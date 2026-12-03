// The schemas the package ships are the contract's, byte for byte, and its validator answers what
// the repository's own contract check (tools-node/contract-schema.mjs) answers: the same errors for
// every case of the contract's cases files and every line of the core's fixture logs.
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import * as ref from "../../tools-node/contract-schema.mjs";
import { SCHEMA_FILES, checkEvent, checkStoredEvent, contentTypes, schemaDocument, schemaText, validate } from "../dist/index.js";
import { CONTRACT_DIR, CRATE, PKG_SCHEMAS, jsonl } from "./paths.mjs";

const schemaFiles = (dir, prefix = "") =>
  readdirSync(dir)
    .sort()
    .flatMap((f) => (statSync(join(dir, f)).isDirectory() ? schemaFiles(join(dir, f), `${prefix}${f}/`) : f.endsWith(".schema.json") ? [`${prefix}${f}`] : []));

test("the shipped schemas are the contract's, byte for byte, and all of them", () => {
  const contract = schemaFiles(CONTRACT_DIR);
  assert.deepEqual(schemaFiles(PKG_SCHEMAS), contract);
  assert.deepEqual([...SCHEMA_FILES], contract);
  for (const f of contract) {
    const bytes = readFileSync(join(CONTRACT_DIR, f));
    assert.ok(bytes.equals(readFileSync(join(PKG_SCHEMAS, f))), `schemas/sharedcontext-1/${f}`);
    assert.equal(schemaText(f), bytes.toString("utf8"), `embedded ${f}`);
    assert.deepEqual(schemaDocument(f), JSON.parse(bytes));
  }
});

test("every case of the contract's cases files: the same answer as the contract check", () => {
  let n = 0;
  for (const f of readdirSync(join(CONTRACT_DIR, "cases")).sort()) {
    const [head, ...cases] = jsonl(join(CONTRACT_DIR, "cases", f));
    const file = head.schema;
    const doc = ref.loadDoc(ref.schemaFile(file));
    for (const c of cases) {
      const want = ref.validate(c.value, doc.$defs[c.schema], ref.schemaFile(file), c.schema);
      const got = validate(`${file}#/$defs/${c.schema}`, c.value, c.schema);
      assert.deepEqual(got.errors, want, `${f} "${c.label}"`);
      assert.equal(got.valid, c.expect === "valid", `${f} "${c.label}": expected ${c.expect}`);
      n++;
    }
  }
  assert.ok(n > 100, `${n} cases`);
});

test("the fixture log: the same answer as the contract check, line by line; only the newer-minor lines refused", async () => {
  const pins = JSON.parse(readFileSync(join(CONTRACT_DIR, "fixtures.json"), "utf8")).fixtures;
  const newer = new Set(Object.keys(pins[0].newerMinorLines).filter((k) => k !== "$comment").map(Number));
  const [, ...rows] = jsonl(join(CRATE, "fixtures", "log-0.2.jsonl"));
  const refused = [];
  for (const row of rows) {
    const got = await checkStoredEvent(row);
    assert.deepEqual(got, ref.checkStoredEvent(row), `seq ${row.seq}`);
    if (got.length) refused.push(row.seq);
  }
  assert.deepEqual(refused, [...newer].sort((a, b) => a - b));
});

test("the negatives the contract's shape decides are refused, with the contract check's answer", async () => {
  const pins = JSON.parse(readFileSync(join(CONTRACT_DIR, "fixtures.json"), "utf8")).fixtures;
  const { reasons, exceptLabels } = pins[1].mustRefuse;
  const [, ...negatives] = jsonl(join(CRATE, "fixtures", "negative-events.jsonl"));
  let n = 0;
  for (const neg of negatives) {
    const got = await checkEvent(neg.event);
    assert.deepEqual(got, ref.checkWorkEvent(neg.event), neg.label);
    if (reasons.includes(neg.expect) && !exceptLabels.includes(neg.label)) {
      assert.ok(got.length > 0, `${neg.label}: expected a refusal (${neg.expect})`);
      n++;
    }
  }
  assert.ok(n >= 10, `${n} negatives`);
});

test("validate: a file or a place in one; unknown names are an error", () => {
  assert.equal(validate("mcp-tools.schema.json#/$defs/SubscribeArgs", { after_seq: 0 }).valid, true);
  assert.deepEqual(validate("mcp-tools.schema.json#/$defs/SubscribeArgs", { after_seq: -1 }).errors, ["$.after_seq: below 0"]);
  assert.equal(validate("content.schema.json#/$defs/node.created", { kind: "task", title: "t" }).valid, true);
  assert.equal(validate("content.schema.json#/$defs/node.created", { kind: "task", nope: 1 }).valid, false);
  assert.throws(() => validate("nope.schema.json", {}), /missing file/);
  assert.throws(() => validate("content.schema.json#/$defs/nope", {}), /unresolved/);
  assert.ok(contentTypes().includes("node.created"));
});

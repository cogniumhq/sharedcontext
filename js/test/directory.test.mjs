// The directory contract sharedcontext-directory/1: the package ships the crate's schemas byte for
// byte (contracts/sharedcontext-directory-1/), every example of the contract validates, and a bad
// page is refused.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { DIRECTORY_SCHEMA_FILES, schemaDocument, schemaText, validate } from "../dist/index.js";
import { DIRECTORY_CONTRACT_DIR, PKG_DIRECTORY_SCHEMAS } from "./paths.mjs";

const schemas = (dir) => readdirSync(dir).filter((f) => f.endsWith(".schema.json")).sort();

test("the shipped directory schemas are the crate's, byte for byte, and all of them", () => {
  const crate = schemas(DIRECTORY_CONTRACT_DIR);
  assert.deepEqual(crate, ["members.schema.json", "memberships.schema.json"]);
  assert.deepEqual(schemas(PKG_DIRECTORY_SCHEMAS), crate);
  assert.deepEqual([...DIRECTORY_SCHEMA_FILES], crate.map((f) => `sharedcontext-directory-1/${f}`));
  for (const f of crate) {
    const bytes = readFileSync(join(DIRECTORY_CONTRACT_DIR, f));
    assert.ok(bytes.equals(readFileSync(join(PKG_DIRECTORY_SCHEMAS, f))), `schemas/sharedcontext-directory-1/${f}`);
    assert.equal(schemaText(`sharedcontext-directory-1/${f}`), bytes.toString("utf8"));
    assert.deepEqual(schemaDocument(`sharedcontext-directory-1/${f}`), JSON.parse(bytes));
  }
});

test("every example of the directory contract validates", () => {
  const dir = join(DIRECTORY_CONTRACT_DIR, "examples");
  const examples = readdirSync(dir).filter((f) => f.endsWith(".json")).sort();
  assert.ok(examples.length >= 4, `${examples.length} examples`);
  for (const f of examples) {
    const schema = f.startsWith("memberships") ? "memberships" : "members";
    const r = validate(`sharedcontext-directory-1/${schema}.schema.json`, JSON.parse(readFileSync(join(dir, f), "utf8")));
    assert.deepEqual(r, { valid: true, errors: [] }, f);
  }
});

test("a bad member page is refused, and an unknown schema throws", () => {
  const r = validate("sharedcontext-directory-1/members.schema.json", { members: [{ member_id: "", kind: "robot" }], next_cursor: 7 });
  assert.equal(r.valid, false);
  assert.ok(r.errors.some((e) => e.includes("member_id")), r.errors.join("\n"));
  assert.ok(r.errors.some((e) => e.includes("next_cursor")), r.errors.join("\n"));
  assert.throws(() => validate("sharedcontext-directory-1/nope.schema.json", {}));
  assert.throws(() => validate("content.schema.json#/$defs/nope", {}));
});

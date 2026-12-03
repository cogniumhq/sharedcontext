// sharedcontext/1.4 estimate and attributes: the TypeScript fold over the Rust log in
// crates/sharedcontext/tests/work/node_fields/ (written with node_fields.enabled) must be
// byte-equal to its expected-state.json; with the switch off the same log folds to nodes without
// either field. The Rust test `the_fixture_is_current` keeps the three files current.
// Usage: node --experimental-strip-types fold-ts/test-node-fields.ts [dir]
import { readFileSync } from "node:fs";
import { foldAll, paramsFromPolicy, readJsonl, snapshotJson } from "./fold.ts";

const dir = process.argv[2] ?? new URL("../../crates/sharedcontext/tests/work/node_fields/", import.meta.url).pathname;
const policy = JSON.parse(readFileSync(`${dir}/policy.json`, "utf8"));
const params = paramsFromPolicy(policy);
const events = readJsonl(readFileSync(`${dir}/log.jsonl`, "utf8"));
const expected = readFileSync(`${dir}/expected-state.json`, "utf8");

let fail = 0;
if (!params.node_fields) {
  fail++;
  console.log("FAIL: the fixture's policy does not turn node_fields on");
}
const snap = snapshotJson(foldAll(params, events), params);
if (snap !== expected) {
  fail++;
  const a = snap.split("\n"), b = expected.split("\n");
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] !== b[i]) {
      console.log(`FAIL node fields: first difference at line ${i + 1}\n  ts:   ${a[i]}\n  rust: ${b[i]}`);
      break;
    }
  }
} else {
  console.log(`node fields PASS: TypeScript fold of ${events.length} events is byte-equal to tests/work/node_fields/expected-state.json (${snap.length} bytes)`);
}
if (!expected.includes('"estimate"') || !expected.includes('"attributes"')) {
  fail++;
  console.log("FAIL: the fixture's state carries neither field");
}
const off = { ...params, node_fields: false };
const offSnap = snapshotJson(foldAll(off, events), off);
if (offSnap.includes('"estimate"') || offSnap.includes('"attributes"')) {
  fail++;
  console.log("FAIL: with node_fields off the fold must read neither field");
}
process.exit(fail ? 1 : 0);

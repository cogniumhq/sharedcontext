// sharedcontext/1.3 join keys: the TypeScript fold over the Rust log in
// crates/sharedcontext/tests/work/join_keys/ (written with join_keys.enabled) must be byte-equal to
// its expected-state.json (the project's org_id and each repository's repo_id); with the switch
// off the same log folds without either. The Rust test `the_fixture_is_current` keeps the three
// files current.
// Usage: node --experimental-strip-types fold-ts/test-join-keys.ts [dir]
import { readFileSync } from "node:fs";
import { foldAll, paramsFromPolicy, readJsonl, snapshotJson } from "./fold.ts";

const dir = process.argv[2] ?? new URL("../../crates/sharedcontext/tests/work/join_keys/", import.meta.url).pathname;
const policy = JSON.parse(readFileSync(`${dir}/policy.json`, "utf8"));
const params = paramsFromPolicy(policy);
const events = readJsonl(readFileSync(`${dir}/log.jsonl`, "utf8"));
const expected = readFileSync(`${dir}/expected-state.json`, "utf8");

let fail = 0;
if (!params.join_keys) {
  fail++;
  console.log("FAIL: the fixture's policy does not turn join_keys on");
}
const snap = snapshotJson(foldAll(params, events), params);
if (snap !== expected) {
  fail++;
  const a = snap.split("\n"), b = expected.split("\n");
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] !== b[i]) {
      console.log(`FAIL join keys: first difference at line ${i + 1}\n  ts:   ${a[i]}\n  rust: ${b[i]}`);
      break;
    }
  }
} else {
  console.log(`join keys PASS: TypeScript fold of ${events.length} events is byte-equal to tests/work/join_keys/expected-state.json (${snap.length} bytes)`);
}
if (!expected.includes('"org_id"') || !expected.includes('"repo_id"')) {
  fail++;
  console.log("FAIL: the fixture's state carries neither key");
}
const off = { ...params, join_keys: false };
const offSnap = snapshotJson(foldAll(off, events), off);
if (offSnap.includes('"org_id"') || offSnap.includes('"repo_id"')) {
  fail++;
  console.log("FAIL: with join_keys off the fold must read neither key");
}
process.exit(fail ? 1 : 0);

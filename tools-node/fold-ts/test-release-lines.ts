// sharedcontext/1.2 release lines (a second fold must agree): the TypeScript fold
// over the Rust log in crates/sharedcontext/tests/work/release_lines/ (written with
// close.issue.release_lines) must be byte-equal to its expected-state.json: each run's `vcs` and
// the node's `lines{}` (fixed, affected, lost_on_default). Without the section the same log folds
// to nodes without `lines` or a run `vcs`. The Rust test `the_fixture_is_current` keeps the three
// files current.
// Usage: node --experimental-strip-types fold-ts/test-release-lines.ts [dir]
import { readFileSync } from "node:fs";
import { foldAll, paramsFromPolicy, readJsonl, snapshotJson } from "./fold.ts";

const dir = process.argv[2] ?? new URL("../../crates/sharedcontext/tests/work/release_lines/", import.meta.url).pathname;
const policy = JSON.parse(readFileSync(`${dir}/policy.json`, "utf8"));
const params = paramsFromPolicy(policy);
const events = readJsonl(readFileSync(`${dir}/log.jsonl`, "utf8"));
const expected = readFileSync(`${dir}/expected-state.json`, "utf8");

let fail = 0;
if (!params.release_lines) {
  fail++;
  console.log("FAIL: the fixture's policy does not set close.issue.release_lines");
}
const snap = snapshotJson(foldAll(params, events), params);
if (snap !== expected) {
  fail++;
  const a = snap.split("\n"), b = expected.split("\n");
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] !== b[i]) {
      console.log(`FAIL release lines: first difference at line ${i + 1}\n  ts:   ${a[i]}\n  rust: ${b[i]}`);
      break;
    }
  }
} else {
  console.log(`release lines PASS: TypeScript fold of ${events.length} events is byte-equal to tests/work/release_lines/expected-state.json (${snap.length} bytes)`);
}
for (const s of ['"fixed"', '"affected"', '"lost_on_default"', '"vcs"']) {
  if (!expected.includes(s)) {
    fail++;
    console.log(`FAIL: the fixture's state carries no ${s}`);
  }
}
const off = { ...params, release_lines: undefined };
const offSnap = snapshotJson(foldAll(off, events), off);
if (offSnap.includes('"lines"') || offSnap.includes('"vcs"')) {
  fail++;
  console.log("FAIL: without release_lines the fold must record neither lines nor a run's vcs");
}
process.exit(fail ? 1 : 0);

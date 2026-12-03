// claim.fix_waits_for_linked_changes: the TypeScript view mirrors reads::fix_waits_on. Over
// fixtures/log-0.2.jsonl: off (the default policy), no node view carries open_linked_changes and
// the snapshot is byte-equal to expected-state.json; on, an issue's view carries its linked
// changes that are neither done nor cancelled, omitted when there are none.
// Usage: node --experimental-strip-types fold-ts/test-fix-waits.ts [fixtures_dir]
import { readFileSync } from "node:fs";
import { foldAll, linkedChanges, nodeView, paramsFromPolicy, readJsonl, snapshotJson } from "./fold.ts";

const dir = process.argv[2] ?? new URL("../../crates/sharedcontext/fixtures/", import.meta.url).pathname;
const policy = JSON.parse(readFileSync(new URL("../../crates/sharedcontext/policy/default-policy.json", import.meta.url).pathname, "utf8"));
const events = readJsonl(readFileSync(`${dir}/log-0.2.jsonl`, "utf8"));
const off = paramsFromPolicy(policy);
const on = paramsFromPolicy({ ...policy, claim: { ...policy.claim, fix_waits_for_linked_changes: true } });

let fail = 0;
if ("fix_waits_for_linked_changes" in off) {
  fail++;
  console.log("FAIL: off, the params must not carry the key");
}
const state = foldAll(off, events);
if (snapshotJson(state, off) !== readFileSync(`${dir}/expected-state.json`, "utf8")) {
  fail++;
  console.log("FAIL: off, the snapshot must stay byte-equal to expected-state.json");
}
let waiting = 0;
for (const id of Object.keys(state.nodes)) {
  const n = state.nodes[id];
  if (nodeView(state, off, id)!.open_linked_changes !== undefined) {
    fail++;
    console.log(`FAIL: off, ${id} carries open_linked_changes`);
  }
  const want = n.kind === "issue" ? linkedChanges(state, n).filter((c) => !["done", "cancelled"].includes(state.nodes[c]?.state ?? "")) : [];
  const got = nodeView(state, on, id)!.open_linked_changes;
  if (JSON.stringify(got ?? []) !== JSON.stringify(want) || (want.length === 0 && got !== undefined)) {
    fail++;
    console.log(`FAIL: on, ${id}: ${JSON.stringify(got)} != ${JSON.stringify(want)}`);
  }
  if (want.length > 0) waiting++;
}
if (fail === 0) console.log(`fix waits PASS: ${Object.keys(state.nodes).length} node views; ${waiting} issue(s) wait on open linked changes with the parameter on, none carry the field off`);
process.exit(fail ? 1 : 0);

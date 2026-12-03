// The TypeScript fold over fixtures/log-0.2.jsonl must be byte-equal to fixtures/expected-state.json.
// Usage: node --experimental-strip-types fold-ts/test.ts [fixtures_dir] [policy.json]
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { foldAll, paramsFromPolicy, readJsonl, snapshotJson, apply, emptyState, policyVersion } from "./fold.ts";

const dir = process.argv[2] ?? new URL("../../crates/sharedcontext/fixtures/", import.meta.url).pathname;
const policyPath = process.argv[3] ?? new URL("../../crates/sharedcontext/policy/default-policy.json", import.meta.url).pathname;
const policy = JSON.parse(readFileSync(policyPath, "utf8"));
const params = paramsFromPolicy(policy);
const events = readJsonl(readFileSync(`${dir}/log-0.2.jsonl`, "utf8"));
const expected = readFileSync(`${dir}/expected-state.json`, "utf8");

const t0 = performance.now();
const state = foldAll(params, events);
const foldMs = performance.now() - t0;
const t1 = performance.now();
const snap = snapshotJson(state, params);
const snapMs = performance.now() - t1;

mkdirSync(new URL("../out/", import.meta.url), { recursive: true });
const outPath = new URL("../out/expected-state.ts.json", import.meta.url).pathname;
writeFileSync(outPath, snap);

let fail = 0;
if (snap !== expected) {
  fail++;
  const a = snap.split("\n"), b = expected.split("\n");
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] !== b[i]) {
      console.log(`FAIL fold: first difference at line ${i + 1}\n  ts:   ${a[i]}\n  rust: ${b[i]}`);
      break;
    }
  }
} else {
  console.log(`fold PASS: TypeScript fold of ${events.length} events / ${Object.keys(state.nodes).length} nodes is byte-equal to expected-state.json (${snap.length} bytes); fold ${foldMs.toFixed(2)} ms, snapshot ${snapMs.toFixed(2)} ms`);
}
// determinism + incrementality: fold twice, and fold a prefix then apply the rest
const again = snapshotJson(foldAll(params, events), params);
if (again !== snap) { fail++; console.log("FAIL: two folds differ"); }
const st = emptyState();
for (const e of events.slice(0, 100)) apply(params, st, e);
for (const e of events.slice(100)) apply(params, st, e);
if (snapshotJson(st, params) !== snap) { fail++; console.log("FAIL: prefix + rest differs from the whole"); }
if (state.skipped.length !== 1) { fail++; console.log(`FAIL: expected one skipped (the unknown type at seq 214), got ${state.skipped.length}`); }
// every line's policy_version, recomputed by this fold (the policy document digest from the header)
const header = JSON.parse(readFileSync(`${dir}/log-0.2.jsonl`, "utf8").split("\n")[0]);
const sha = (x: string) => createHash("sha256").update(x, "utf8").digest("hex");
const pv = emptyState();
let pvOk = 0;
for (const e of events as any[]) {
  const want = policyVersion(pv, header.policy_doc_digest, e.seq, sha);
  if (e.policy_version !== want) { fail++; console.log(`FAIL policy_version at seq ${e.seq}: line ${e.policy_version}, recomputed ${want}`); break; }
  pvOk++;
  apply(params, pv, e);
}
if (pvOk === events.length) console.log(`policy versions: ${pvOk} lines recomputed by the TypeScript fold (${new Set((events as any[]).map((e) => e.policy_version)).size} distinct)`);
process.exit(fail ? 1 : 0);

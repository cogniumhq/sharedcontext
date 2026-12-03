// Self-test of the sharedcontext/1 contract check (part of `npm test`): feeds the check's pure
// parts (contract-code.mjs) mutated copies of the real inputs, in memory, and asserts each mutation
// is caught. Nothing on disk is changed.
//
//   recorded findings match the whole difference: further drift on a recorded field fails;
//   the pin table covers every contract file exactly: a missing pin or a pin without a file fails;
//   the static reader throws on a serde attribute it does not understand.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { CONTRACT_DIR, contractFiles } from "./contract-schema.mjs";
import { EVENT_SRC, MCP_SRC, TYPES_SRC, checkPins, codeAgainstSchema, matchFindings, rustStruct } from "./contract-code.mjs";

const REPO = fileURLToPath(new URL("../", import.meta.url));
const HERE = fileURLToPath(new URL("./", import.meta.url));
const src = (p) => readFileSync(join(REPO, p), "utf8");
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

const real = { mcp: src(MCP_SRC), event: src(EVENT_SRC), types: src(TYPES_SRC) };
const contentFields = JSON.parse(readFileSync(join(HERE, "content-fields.json"), "utf8"));
const recorded = JSON.parse(readFileSync(join(HERE, "contract-findings.json"), "utf8")).findings;
const readme = readFileSync(join(CONTRACT_DIR, "README.md"), "utf8");
const files = contractFiles();
const readContract = (f) => readFileSync(join(CONTRACT_DIR, f));

let pass = 0, fail = 0;
const ok = (cond, label) => {
  if (cond) pass++;
  else {
    fail++;
    console.log(`FAIL self-test: ${label}`);
  }
};

/** `text` with `from` (which must occur exactly once) replaced by `to`. */
function mutate(text, from, to) {
  const n = text.split(from).length - 1;
  if (n !== 1) throw new Error(`self-test mutation: ${JSON.stringify(from)} occurs ${n} times, expected once`);
  return text.replace(from, to);
}

const run = (sources) => matchFindings(codeAgainstSchema({ ...real, ...sources }, contentFields).found, recorded);
const throws = (f) => {
  try {
    f();
    return false;
  } catch {
    return true;
  }
};

// the unmutated inputs are clean (so every failure below comes from its mutation)
{
  const m = run({});
  ok(!m.unrecorded.length && !m.changed.length && !m.stale.length && m.known.length === recorded.length, "the real source matches the recorded findings exactly");
  ok(checkPins(readme, files, readContract, sha256).problems.length === 0, "the real pin table covers the contract files");
}

// drift on a recorded field is a changed finding, not a known one
for (const [label, key, from, to, id] of [
  ["SubmitArgs.event Value → bool", "mcp", "    event: Value,\n}", "    event: bool,\n}", "mcp-args.SubmitArgs.event:type"],
  ["WriteArgs.event Option<Value> → Option<u64>", "mcp", "    event: Option<Value>,", "    event: Option<u64>,", "mcp-args.WriteArgs.event:type"],
  ["StoredEvent.seq u64 → u32", "event", "    pub seq: u64,", "    pub seq: u32,", "stored-event.StoredEvent.seq:minimum"],
]) {
  const m = run({ [key]: mutate(real[key], from, to) });
  ok(m.changed.some((c) => c.found.id === id) && !m.known.some((k) => k.found.id === id), `${label}: the recorded ${id} must fail as changed`);
}

// every contract file has exactly one pin, every pin a file
{
  const rows = readme.split("\n").filter((l) => /^\| `[^`]+` \| `[0-9a-f]{64}` \|/.test(l));
  const mcpRow = rows.find((l) => l.startsWith("| `mcp-tools.schema.json`"));
  const dropped = checkPins(mutate(readme, `${mcpRow}\n`, ""), files, readContract, sha256);
  ok(dropped.problems.some((p) => p.startsWith("mcp-tools.schema.json: in the contract folder but has no pin")), "a contract file whose pin row is dropped must fail");
  const extra = checkPins(mutate(readme, `${mcpRow}\n`, `${mcpRow}\n| \`gone.schema.json\` | \`${"0".repeat(64)}\` | 1 |\n`), files, readContract, sha256);
  ok(extra.problems.some((p) => p.startsWith("gone.schema.json: pinned in the README but not in the contract folder")), "a pin without a contract file must fail");
  const unpinned = checkPins(readme, [...files, "new.schema.json"], (f) => (f === "new.schema.json" ? Buffer.from("{}") : readContract(f)), sha256);
  ok(unpinned.problems.some((p) => p.startsWith("new.schema.json: in the contract folder but has no pin")), "a new contract file without a pin must fail");
  const edited = checkPins(readme, files, (f) => (f === "mcp-tools.schema.json" ? Buffer.concat([readContract(f), Buffer.from(" ")]) : readContract(f)), sha256);
  ok(edited.problems.some((p) => p.startsWith("mcp-tools.schema.json: sha256")), "an edited contract file must fail its pin");
}

// the static reader throws on serde attributes it does not understand
for (const [label, key, name, from, to] of [
  ["#[serde(default)] on a non-optional field", "mcp", "SubscribeArgs", "pub struct SubscribeArgs {\n    after_seq: u64,", "pub struct SubscribeArgs {\n    #[serde(default)]\n    after_seq: u64,"],
  ["#[serde(alias = ...)]", "mcp", "NodeArg", "struct NodeArg {\n    node: String,", 'struct NodeArg {\n    #[serde(alias = "id")]\n    node: String,'],
  ["#[serde(rename = ..., default)] on a non-optional field", "mcp", "NodeArg", "struct NodeArg {\n    node: String,", 'struct NodeArg {\n    #[serde(rename = "node", default)]\n    node: String,'],
  ["#[serde(flatten)]", "mcp", "SubmitArgs", "    event: Value,\n}", "    #[serde(flatten)]\n    event: Value,\n}"],
  ["struct-level #[serde(rename_all = ...)]", "mcp", "NextArgs", "pub struct NextArgs {", '#[serde(rename_all = "camelCase")]\npub struct NextArgs {'],
  ["struct-level #[serde(default)]", "event", "StoredEvent", "pub struct StoredEvent {", "#[serde(default)]\npub struct StoredEvent {"],
  ["a non-serde field attribute", "mcp", "AdvanceArgs", "    seconds: u64,", '    #[schemars(range(min = 1))]\n    seconds: u64,'],
]) {
  const text = mutate(real[key], from, to);
  ok(throws(() => rustStruct(text, name)), `${label} on ${name} must throw in the static reader`);
  ok(throws(() => codeAgainstSchema({ ...real, [key]: text }, contentFields)), `${label} on ${name} must fail the check`);
}
// the write reader: a tool whose write appends another type than the schema names is a finding,
// and a write the reader cannot see (another receiver) is a missing write, never a silent pass
{
  const swapped = run({ mcp: mutate(real.mcp, 'write(&self.inner, "claim", "claim.taken", a)', 'write(&self.inner, "claim", "claim.renewed", a)') });
  ok(swapped.unrecorded.some((f) => f.id === "mcp-tool.claim:event-type"), "the write reader: a changed event type on claim must fail");
  const hidden = run({ mcp: mutate(real.mcp, 'write(&self.inner, "claim", "claim.taken", a)', 'write(&self.other, "claim", "claim.taken", a)') });
  ok(hidden.unrecorded.some((f) => f.id === "mcp-tool.claim:event-type"), "the write reader: a write through an unknown receiver is not read, so claim must fail as missing");
}
// and still reads the forms it does understand (StoredEvent.policy_version: default and skip_serializing_if on an Option)
ok(rustStruct(real.event, "StoredEvent")?.fields.some((f) => f.name === "policy_version" && f.type === "Option<String>"), "the understood attributes on StoredEvent.policy_version still read");

console.log(fail ? `contract self-test: ${fail} FAIL, ${pass} pass` : `contract self-test: ALL PASS (${pass} checks)`);
process.exit(fail ? 1 : 0);

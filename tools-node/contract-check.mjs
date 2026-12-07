// sharedcontext/1 contract check: sharedcontext against its contract's schemas
// (contracts/sharedcontext-1/, pinned by sha256 in its README). Part of `npm test`.
//
//   node contract-check.mjs [--verbose]
//
// 1. pins: every contract file has exactly one pin and still has the sha256 and size its README
//    names, and the committed fixtures still have the sha256 the contract's fixtures.json pins;
// 2. schemas: every keyword known to the validator, every $ref resolves;
// 3. fixture log: every stored event valid (stored shape, envelope, NIP-01 id, canonical
//    content, content by its `w` type), except the 4 lines fixtures.json names as written by a
//    newer minor, which must be refused;
// 3b. sharedcontext/1.1's multi-repo cases (cases/multi-repo.cases.jsonl) against
//    content.schema.json, and each case's `older` against the frozen 1.0 shape
//    (history/content-1.0.schema.json);
// 3e. sharedcontext/1.6: cases/context.cases.jsonl against context.schema.json, and every bundle
//    the code serves (crates/sharedcontext/tests/work/context/bundles.jsonl) against ContextBundle;
// 3f. the lineage read: cases/lineage.cases.jsonl against lineage.schema.json, and every answer
//    the code serves (crates/sharedcontext/tests/work/lineage/answers.jsonl) against LineageResult;
// 3g. changes@1: cases/changes.cases.jsonl against changes.schema.json and
//    cases/changes-args.cases.jsonl against mcp-tools.schema.json;
// 4. negatives: every negative whose refusal the contract's shape decides is refused;
// 5. code against schema, read statically from the Rust source (no build): the MCP tools
//    `crates/sharedcontext` (module `mcp`) registers (names, argument structs, argument fields, their JSON
//    types and which are required; the event type each write tool appends; the tools `draft`
//    drafts for), the envelope structs and constants in its module `signed`, the known event
//    types in its module `work`, and the per-type field table content-fields.json (the
//    copy of sharedcontext::work::types::content_fields that cargo test keeps equal to the Rust table).
//    The content types are content.schema.json's (1.1).
//
// A code/schema difference is a finding, not something this check fixes on either side.
// contract-findings.json lists the findings already recorded, each as its whole difference (id,
// code shape, schema shape); the check fails on a difference it does not list, on a listed id
// whose code or schema shape changed, and on a listed finding that no longer occurs. The pin
// table must cover every contract file exactly, and the static reader throws on any attribute
// it does not understand. contract-selftest.mjs (also in `npm test`) mutates the inputs in
// memory and asserts each of these is caught. The pure parts live in contract-code.mjs.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { CHANGES_SCHEMA, CONTENT_1_0_SCHEMA, CONTENT_SCHEMA, CONTRACT_DIR, EVENT_SCHEMA, MCP_SCHEMA, MULTI_REPO_CASES, STORED_SCHEMA, checkStoredEvent, checkWorkEvent, lint, loadDoc, validate, contractFiles } from "./contract-schema.mjs";
import { EVENT_SRC, MCP_SRC, TYPES_SRC, checkPins, codeAgainstSchema, matchFindings } from "./contract-code.mjs";

const REPO = fileURLToPath(new URL("../", import.meta.url));
// the contract pins the fixtures by `fixtures/<name>`, which the crate holds
const CRATE = fileURLToPath(new URL("../crates/sharedcontext/", import.meta.url));
const HERE = fileURLToPath(new URL("./", import.meta.url));
const verbose = process.argv.includes("--verbose");

let failures = 0;
const line = (status, what, detail = "") => console.log(`${status.padEnd(5)} ${what}${detail ? `: ${detail}` : ""}`);
const fail = (what, detail) => {
  failures++;
  line("FAIL", what, detail);
};
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
const jsonl = (buf) => buf.toString("utf8").split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l));

// ── 1. pins ─────────────────────────────────────────────────────────────────

{
  const readme = readFileSync(join(CONTRACT_DIR, "README.md"), "utf8");
  const files = contractFiles();
  const { pins, problems } = checkPins(readme, files, (f) => readFileSync(join(CONTRACT_DIR, f)), sha256);
  for (const p of problems) fail("pin contracts/sharedcontext-1", p);
  if (!problems.length) line("ok", `pins: ${pins.length} pins for the ${files.length} contract files`, "every file pinned once, every pin a file, sha256 and size as the README names");
}

const fixturesDoc = loadDoc(join(CONTRACT_DIR, "fixtures.json"));
const fixture = {};
for (const f of fixturesDoc.fixtures) {
  const buf = readFileSync(join(CRATE, f.path));
  const got = sha256(buf);
  if (got !== f.sha256 || buf.length !== f.bytes) {
    fail(`pin ${f.path}`, `sha256 ${got} (${buf.length} bytes), the contract pins ${f.sha256} (${f.bytes} bytes)`);
    continue;
  }
  line("ok", `pin ${f.path}`, `sha256 ${f.sha256.slice(0, 12)}… as the contract's fixtures.json pins`);
  fixture[f.path] = { spec: f, buf };
}

// ── 2. schemas ──────────────────────────────────────────────────────────────

for (const s of [CONTENT_SCHEMA, EVENT_SCHEMA, MCP_SCHEMA, STORED_SCHEMA, CONTENT_1_0_SCHEMA, CHANGES_SCHEMA, ...["execution", "context", "lineage"].map((n) => join(CONTRACT_DIR, `${n}.schema.json`))]) {
  const name = s.slice(CONTRACT_DIR.length);
  const problems = lint(s);
  if (problems.length) fail(`schema ${name}`, problems.slice(0, 5).join("; "));
  else line("ok", `schema ${name}`, "keywords known, $refs resolve");
}

// ── 3. the fixture log ──────────────────────────────────────────────────────

{
  const f = fixture["fixtures/log-0.2.jsonl"];
  if (f) {
    const [header, ...rows] = jsonl(f.buf);
    if (!header._fixture) fail("fixtures/log-0.2.jsonl", "first line is not the fixture header");
    const newer = new Map(Object.entries(f.spec.newerMinorLines).filter(([k]) => k !== "$comment"));
    let ok = 0;
    const refused = [];
    for (const row of rows) {
      const errs = checkStoredEvent(row);
      const why = newer.get(String(row.seq));
      if (why) {
        if (errs.length) {
          refused.push(row.seq);
          if (verbose) line("info", `seq ${row.seq} refused as expected (${why})`, errs[0]);
        } else fail(`fixtures/log-0.2.jsonl seq ${row.seq}`, `expected the strict schema to refuse it (${why}), but it passed`);
      } else if (errs.length) fail(`fixtures/log-0.2.jsonl seq ${row.seq}`, errs.slice(0, 4).join("; "));
      else ok++;
    }
    const missing = [...newer.keys()].filter((s) => !refused.includes(Number(s)));
    if (missing.length) fail("fixtures/log-0.2.jsonl", `newer-minor lines not found or not refused: ${missing.join(", ")}`);
    const types = new Set(rows.map((r) => r.event.tags.find((t) => t[0] === "w")?.[1]));
    line(
      ok + refused.length === rows.length && !missing.length ? "ok" : "FAIL",
      "fixtures/log-0.2.jsonl",
      `${ok} of ${rows.length} events valid (stored shape, envelope, id, canonical content, content by type; ${types.size} types); ${refused.length} newer-minor lines refused as expected (seq ${refused.join(", ")})`,
    );
  }
}

// ── 3b. sharedcontext/1.1's multi-repo cases, built ─────────────────────────

{
  const defs = loadDoc(CONTENT_SCHEMA).$defs;
  const oldDefs = loadDoc(CONTENT_1_0_SCHEMA).$defs;
  const [, ...cases] = jsonl(readFileSync(MULTI_REPO_CASES));
  let good = 0, refused = 0, older = 0, olderTotal = 0;
  for (const c of cases) {
    const what = `cases/multi-repo.cases.jsonl "${c.label}"`;
    if (!(c.schema in defs)) {
      fail(what, `no $defs/${c.schema} in content.schema.json`);
      continue;
    }
    const errs = validate(c.value, defs[c.schema], CONTENT_SCHEMA, `${c.schema}`);
    if (c.expect === "valid" && errs.length) fail(what, `expected valid: ${errs.slice(0, 3).join("; ")}`);
    else if (c.expect === "invalid" && !errs.length) fail(what, "expected the schema to refuse it, but it passed");
    else if (c.expect === "valid") good++;
    else refused++;
    if (c.older) {
      olderTotal++;
      const oldErrs = c.schema in oldDefs ? validate(c.value, oldDefs[c.schema], CONTENT_1_0_SCHEMA, `1.0 ${c.schema}`) : ["no 1.0 type"];
      if ((c.older === "refused") === (oldErrs.length > 0)) older++;
      else fail(`${what} (1.0)`, c.older === "refused" ? "expected the 1.0 shape to refuse it, but it passed" : `expected 1.0 valid: ${oldErrs.slice(0, 3).join("; ")}`);
    }
  }
  line(
    good + refused === cases.length && older === olderTotal ? "ok" : "FAIL",
    "sharedcontext/1.1 cases/multi-repo.cases.jsonl",
    `${good} positives valid, ${refused} negatives refused; ${older} of ${olderTotal} answered by the 1.0 shape as expected`,
  );
}

// ── 3e. sharedcontext/1.6, context provenance and lessons ────────────────────

{
  const file = join(CONTRACT_DIR, "context.schema.json");
  const defs = loadDoc(file).$defs;
  const [, ...cases] = jsonl(readFileSync(join(CONTRACT_DIR, "cases/context.cases.jsonl")));
  let good = 0, refused = 0;
  for (const c of cases) {
    const errs = validate(c.value, defs[c.schema], file, c.schema);
    if (c.expect === "valid" && errs.length) fail(`cases/context.cases.jsonl "${c.label}"`, `expected valid: ${errs.slice(0, 3).join("; ")}`);
    else if (c.expect === "invalid" && !errs.length) fail(`cases/context.cases.jsonl "${c.label}"`, "expected the schema to refuse it, but it passed");
    else if (c.expect === "valid") good++;
    else refused++;
  }
  line(good + refused === cases.length ? "ok" : "FAIL", "sharedcontext/1.6 cases/context.cases.jsonl", `${good} positives valid, ${refused} negatives refused`);
  const [, ...bundles] = jsonl(readFileSync(join(REPO, "crates/sharedcontext/tests/work/context/bundles.jsonl")));
  let ok = 0;
  for (const [i, b] of bundles.entries()) {
    const errs = validate(b, defs.ContextBundle, file, "ContextBundle");
    if (errs.length) fail(`tests/work/context/bundles.jsonl line ${i + 2}`, errs.slice(0, 3).join("; "));
    else ok++;
  }
  line(ok === bundles.length && ok > 0 ? "ok" : "FAIL", "sharedcontext/1.6 bundles the code serves (tests/work/context/bundles.jsonl)", `${ok} of ${bundles.length} valid as ContextBundle`);
}

// ── 3f. sharedcontext/1.8, the lineage read ─────────────────────────────────

{
  const file = join(CONTRACT_DIR, "lineage.schema.json");
  const defs = loadDoc(file).$defs;
  const [, ...cases] = jsonl(readFileSync(join(CONTRACT_DIR, "cases/lineage.cases.jsonl")));
  let good = 0, refused = 0;
  for (const c of cases) {
    const errs = validate(c.value, defs[c.schema], file, c.schema);
    if (c.expect === "valid" && errs.length) fail(`cases/lineage.cases.jsonl "${c.label}"`, `expected valid: ${errs.slice(0, 3).join("; ")}`);
    else if (c.expect === "invalid" && !errs.length) fail(`cases/lineage.cases.jsonl "${c.label}"`, "expected the schema to refuse it, but it passed");
    else if (c.expect === "valid") good++;
    else refused++;
  }
  line(good + refused === cases.length ? "ok" : "FAIL", "lineage cases/lineage.cases.jsonl", `${good} positives valid, ${refused} negatives refused`);
  const [, ...answers] = jsonl(readFileSync(join(REPO, "crates/sharedcontext/tests/work/lineage/answers.jsonl")));
  let ok = 0;
  for (const [i, a] of answers.entries()) {
    const errs = validate(a, defs.LineageResult, file, "LineageResult");
    if (errs.length) fail(`tests/work/lineage/answers.jsonl line ${i + 2}`, errs.slice(0, 3).join("; "));
    else ok++;
  }
  line(ok === answers.length && ok > 0 ? "ok" : "FAIL", "lineage answers the code serves (tests/work/lineage/answers.jsonl)", `${ok} of ${answers.length} valid as LineageResult`);
}

// ── 3g. the change feed, changes@1 ──────────────────────────────────────────

for (const [cases, file] of [["cases/changes.cases.jsonl", CHANGES_SCHEMA], ["cases/changes-args.cases.jsonl", MCP_SCHEMA]]) {
  const defs = loadDoc(file).$defs;
  const [, ...rows] = jsonl(readFileSync(join(CONTRACT_DIR, cases)));
  let good = 0, refused = 0;
  for (const c of rows) {
    const what = `${cases} "${c.label}"`;
    if (!(c.schema in defs)) {
      fail(what, `no $defs/${c.schema} in ${file.slice(CONTRACT_DIR.length)}`);
      continue;
    }
    const errs = validate(c.value, defs[c.schema], file, c.schema);
    if (c.expect === "valid" && errs.length) fail(what, `expected valid: ${errs.slice(0, 3).join("; ")}`);
    else if (c.expect === "invalid" && !errs.length) fail(what, "expected the schema to refuse it, but it passed");
    else if (c.expect === "valid") good++;
    else refused++;
  }
  line(good + refused === rows.length ? "ok" : "FAIL", `changes@1 ${cases}`, `${good} positives valid, ${refused} negatives refused`);
}

// ── 4. the negatives ────────────────────────────────────────────────────────

{
  const f = fixture["fixtures/negative-events.jsonl"];
  if (f) {
    const [, ...rows] = jsonl(f.buf);
    const must = new Set(f.spec.mustRefuse.reasons);
    const except = new Set(f.spec.mustRefuse.exceptLabels);
    let caught = 0, required = 0, alsoCaught = 0;
    for (const row of rows) {
      const errs = checkWorkEvent(row.event);
      if (must.has(row.expect) && !except.has(row.label)) {
        required++;
        if (errs.length) caught++;
        else fail(`negative "${row.label}" (${row.expect})`, "the contract's shape did not refuse it");
      } else if (errs.length) {
        alsoCaught++;
        if (verbose) line("info", `negative "${row.label}" (${row.expect}) also fails the shape`, errs[0]);
      }
    }
    line(
      caught === required ? "ok" : "FAIL",
      "fixtures/negative-events.jsonl",
      `${caught} of ${required} shape refusals refused (${[...must].join(", ")}); of the other ${rows.length - required} negatives (log state and policy rules), ${alsoCaught} also fail the shape`,
    );
  }
}

// ── 5. code against schema (static read of the Rust source) ────────────────

{
  const src = (p) => readFileSync(join(REPO, p), "utf8");
  let result;
  try {
    result = codeAgainstSchema({ mcp: src(MCP_SRC), event: src(EVENT_SRC), types: src(TYPES_SRC) }, JSON.parse(readFileSync(join(HERE, "content-fields.json"), "utf8")));
  } catch (e) {
    fail("code against schema", `the static reader cannot read the source: ${e.message}`);
  }
  if (result) {
    const recorded = JSON.parse(readFileSync(join(HERE, "contract-findings.json"), "utf8")).findings;
    const m = matchFindings(result.found, recorded);
    for (const { found: f, recorded: r } of m.known) line("known", `${f.id} (${r.finding})`, verbose ? f.detail : "");
    for (const f of m.unrecorded) fail(`code/schema difference ${f.id}`, `${f.detail} [code ${f.code}; schema ${f.schema}] — not in contract-findings.json`);
    for (const { found: f, recorded: r } of m.changed) fail(`recorded finding ${f.id} (${r.finding}) changed`, `${f.detail}: now code ${f.code}, schema ${f.schema}; recorded code ${r.code}, schema ${r.schema}`);
    for (const r of m.stale) fail(`recorded finding ${r.id} (${r.finding})`, "no longer occurs: remove it from contract-findings.json");
    const clean = !m.unrecorded.length && !m.changed.length && !m.stale.length;
    line(clean ? "ok" : "FAIL", `code against schema (static read of ${MCP_SRC}, ${EVENT_SRC}, ${TYPES_SRC}, content-fields.json)`, `${result.checked.join("; ")}; ${result.found.length} difference(s), ${m.known.length} matching a recorded finding exactly (${[...new Set(recorded.map((f) => f.finding))].join(", ") || "none"})`);
  }
}

console.log(failures ? `\n${failures} failure(s)` : "\ncontract check passed");
process.exit(failures ? 1 : 0);

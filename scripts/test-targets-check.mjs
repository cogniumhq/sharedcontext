#!/usr/bin/env node
// Every test file of the core crate is a declared test target.
//
// The sharedcontext crate lists its targets explicitly (`autotests = false`): its tests live in
// one folder per module, tests/<module>/<name>.rs, as targets named <module>_<name>. A file added
// there without a [[test]] entry would never be built or run, and nothing would fail. This check
// fails on any .rs file under tests/ that is neither a test target nor a helper in a `common/`
// folder, and on any test target whose file is missing.
//
// Usage: node scripts/test-targets-check.mjs   (from the repository root; needs cargo)

import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

const root = process.cwd();
const crate = join(root, "crates", "sharedcontext");
const tests = join(crate, "tests");

const meta = JSON.parse(
  execFileSync("cargo", ["metadata", "--format-version", "1", "--no-deps", "--offline"], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  }),
);
const pkg = meta.packages.find((p) => p.name === "sharedcontext");
if (!pkg) {
  console.error("test targets: package `sharedcontext` not found");
  process.exit(1);
}
const targets = new Set(pkg.targets.filter((t) => t.kind.includes("test")).map((t) => t.src_path));

function walk(dir, out) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name !== "common") walk(p, out);
    } else if (name.endsWith(".rs")) {
      out.push(p);
    }
  }
  return out;
}

const problems = [];
for (const f of walk(tests, [])) {
  if (!targets.has(f)) problems.push(`not a test target: ${relative(root, f)} (add a [[test]] entry, or move it into a common/ folder)`);
}
for (const t of targets) {
  if (!existsSync(t)) problems.push(`test target file missing: ${relative(root, t)}`);
  else if (!t.startsWith(tests + sep)) problems.push(`test target outside tests/: ${relative(root, t)}`);
}

if (problems.length) {
  for (const p of problems) console.error(p);
  process.exit(1);
}
console.log(`test targets: ${targets.size} declared, every test file is one`);

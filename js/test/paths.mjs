// Where the tests find the Rust core and the repository's own contract check: the package sits in
// the core's tree (`js/` beside `crates/` and `tools-node/`), in this repository and upstream alike.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const PKG = join(dirname(fileURLToPath(import.meta.url)), "..");
export const CORE = join(PKG, "..");
export const CRATE = join(CORE, "crates", "sharedcontext");
export const RUST_SRC = join(CRATE, "src");
export const CONTRACT_DIR = join(CORE, "tools-node", "contracts", "sharedcontext-1");
export const PKG_SCHEMAS = join(PKG, "schemas", "sharedcontext-1");
export const DIRECTORY_CONTRACT_DIR = join(CRATE, "contracts", "sharedcontext-directory-1");
export const PKG_DIRECTORY_SCHEMAS = join(PKG, "schemas", "sharedcontext-directory-1");

export const rust = (rel) => readFileSync(join(RUST_SRC, rel), "utf8");
export const jsonl = (path) => readFileSync(path, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));

/** The workspace manifest above the core (the repository's root, or the upstream tree's). */
export function workspaceManifest() {
  for (let d = CORE; ; d = dirname(d)) {
    const p = join(d, "Cargo.toml");
    if (existsSync(p) && /^\[workspace\.package\]/m.test(readFileSync(p, "utf8"))) return readFileSync(p, "utf8");
    if (dirname(d) === d) throw new Error("no workspace Cargo.toml above the core");
  }
}

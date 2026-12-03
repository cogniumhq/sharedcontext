// A small JSON Schema (draft 2020-12) validator for the sharedcontext/1 schemas in
// contracts/sharedcontext-1/, plus the work event checks that go beyond the schema (NIP-01 id,
// canonical content, content by the `w` tag). Test-only: used by contract-check.mjs.
//
// It has no dependencies and implements only the keywords those schemas use, refusing any other,
// so a schema cannot silently rely on something this check does not enforce. `format` is an
// annotation (not checked); `contentMediaType: application/json` with `contentSchema` is applied
// as an assertion (the string is parsed and validated). Signatures (BIP-340) are not verified
// here; verify-fixture.mjs does that with nostr-tools.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** tools-node/contracts/sharedcontext-1/ */
export const CONTRACT_DIR = fileURLToPath(new URL("./contracts/sharedcontext-1/", import.meta.url));

const ANNOTATIONS = new Set(["$schema", "$comment", "title", "description", "format", "examples", "default", "deprecated", "readOnly", "writeOnly", "contentMediaType"]);
const ASSERTIONS = new Set([
  "$ref", "$defs", "type", "enum", "const", "properties", "required", "additionalProperties",
  "items", "prefixItems", "minItems", "maxItems", "contains", "minLength", "maxLength", "pattern",
  "minimum", "maximum", "allOf", "anyOf", "oneOf", "not", "if", "then", "else", "contentSchema",
]);

const docs = new Map(); // absolute path → parsed schema document

export function loadDoc(abs) {
  if (!docs.has(abs)) docs.set(abs, JSON.parse(readFileSync(abs, "utf8")));
  return docs.get(abs);
}

/** A contract schema file by name (for example `event.schema.json`). */
export const schemaFile = (name) => join(CONTRACT_DIR, name);
export const loadSchema = (name) => loadDoc(schemaFile(name));

function pointer(doc, frag, where) {
  if (!frag) return doc;
  if (!frag.startsWith("/")) throw new Error(`${where}: only JSON pointer fragments are supported, got #${frag}`);
  let cur = doc;
  for (const raw of frag.slice(1).split("/")) {
    const key = decodeURIComponent(raw).replace(/~1/g, "/").replace(/~0/g, "~");
    if (cur === null || typeof cur !== "object" || !(key in cur)) throw new Error(`${where}: unresolved $ref fragment #${frag}`);
    cur = cur[key];
  }
  return cur;
}

/** Resolve a $ref against the file it appears in: { schema, file }. */
export function resolveRef(ref, file) {
  const [path, frag] = ref.split("#");
  const target = path ? resolve(dirname(file), path) : file;
  if (!existsSync(target)) throw new Error(`${relative(CONTRACT_DIR, file)}: $ref to a missing file ${ref}`);
  return { schema: pointer(loadDoc(target), frag ?? "", `${relative(CONTRACT_DIR, file)} $ref ${ref}`), file: target };
}

/** Walk a schema document: every keyword must be known and every $ref must resolve. */
export function lint(file) {
  const problems = [];
  const walk = (s, p) => {
    if (typeof s === "boolean") return;
    if (s === null || typeof s !== "object" || Array.isArray(s)) {
      problems.push(`${p}: a schema must be an object or a boolean`);
      return;
    }
    for (const [k, v] of Object.entries(s)) {
      if (!ANNOTATIONS.has(k) && !ASSERTIONS.has(k)) problems.push(`${p}: unsupported keyword ${k}`);
      if (k === "$ref") {
        try {
          resolveRef(v, file);
        } catch (e) {
          problems.push(`${p}: ${e.message}`);
        }
      }
      if (["properties", "$defs"].includes(k)) for (const [n, sub] of Object.entries(v)) walk(sub, `${p}/${k}/${n}`);
      if (["additionalProperties", "items", "contains", "not", "if", "then", "else", "contentSchema"].includes(k)) walk(v, `${p}/${k}`);
      if (["allOf", "anyOf", "oneOf", "prefixItems"].includes(k)) v.forEach((sub, i) => walk(sub, `${p}/${k}/${i}`));
    }
  };
  walk(loadDoc(file), "#");
  return problems;
}

export const typeOf = (v) => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v === "number" ? (Number.isInteger(v) ? "integer" : "number") : typeof v);
const typeMatches = (v, t) => t === typeOf(v) || (t === "number" && typeOf(v) === "integer");
const deepEqual = (a, b) => JSON.stringify(canon(a)) === JSON.stringify(canon(b));
const codePoints = (s) => [...s].length;

/** Validate `value` against `schema` (found in `file`); returns a list of "path: message". */
export function validate(value, schema, file, path = "$") {
  if (schema === true) return [];
  if (schema === false) return [`${path}: no value is allowed here`];
  const errs = [];
  const sub = (v, s, p, f = file) => validate(v, s, f, p);
  for (const [k, kv] of Object.entries(schema)) {
    switch (k) {
      case "$ref": {
        const r = resolveRef(kv, file);
        errs.push(...sub(value, r.schema, path, r.file));
        break;
      }
      case "type": {
        const ts = Array.isArray(kv) ? kv : [kv];
        if (!ts.some((t) => typeMatches(value, t))) errs.push(`${path}: expected ${ts.join(" or ")}, got ${typeOf(value)}`);
        break;
      }
      case "enum":
        if (!kv.some((e) => deepEqual(e, value))) errs.push(`${path}: ${JSON.stringify(value)} is not one of ${JSON.stringify(kv)}`);
        break;
      case "const":
        if (!deepEqual(kv, value)) errs.push(`${path}: expected ${JSON.stringify(kv)}, got ${JSON.stringify(value)}`);
        break;
      case "properties":
        if (typeOf(value) === "object") for (const [n, s] of Object.entries(kv)) if (n in value) errs.push(...sub(value[n], s, `${path}.${n}`));
        break;
      case "required":
        if (typeOf(value) === "object") for (const n of kv) if (!(n in value)) errs.push(`${path}: missing required field ${n}`);
        break;
      case "additionalProperties":
        if (typeOf(value) === "object") {
          const known = new Set(Object.keys(schema.properties ?? {}));
          for (const n of Object.keys(value)) {
            if (known.has(n)) continue;
            if (kv === false) errs.push(`${path}: field ${n} is not defined`);
            else errs.push(...sub(value[n], kv, `${path}.${n}`));
          }
        }
        break;
      case "prefixItems":
        if (Array.isArray(value)) kv.forEach((s, i) => i < value.length && errs.push(...sub(value[i], s, `${path}[${i}]`)));
        break;
      case "items":
        if (Array.isArray(value)) for (let i = (schema.prefixItems ?? []).length; i < value.length; i++) errs.push(...sub(value[i], kv, `${path}[${i}]`));
        break;
      case "minItems":
        if (Array.isArray(value) && value.length < kv) errs.push(`${path}: fewer than ${kv} items`);
        break;
      case "maxItems":
        if (Array.isArray(value) && value.length > kv) errs.push(`${path}: more than ${kv} items`);
        break;
      case "contains":
        if (Array.isArray(value) && !value.some((v, i) => sub(v, kv, `${path}[${i}]`).length === 0)) errs.push(`${path}: no item matches the required shape${kv.$ref ? ` (${kv.$ref})` : ""}`);
        break;
      case "minLength":
        if (typeof value === "string" && codePoints(value) < kv) errs.push(`${path}: shorter than ${kv}`);
        break;
      case "maxLength":
        if (typeof value === "string" && codePoints(value) > kv) errs.push(`${path}: longer than ${kv}`);
        break;
      case "pattern":
        if (typeof value === "string" && !new RegExp(kv, "u").test(value)) errs.push(`${path}: does not match ${kv}`);
        break;
      case "minimum":
        if (typeof value === "number" && value < kv) errs.push(`${path}: below ${kv}`);
        break;
      case "maximum":
        if (typeof value === "number" && value > kv) errs.push(`${path}: above ${kv}`);
        break;
      case "allOf":
        kv.forEach((s) => errs.push(...sub(value, s, path)));
        break;
      case "anyOf":
        if (!kv.some((s) => sub(value, s, path).length === 0)) errs.push(`${path}: matches none of anyOf (${kv.map((s) => sub(value, s, path)[0]).join(" | ")})`);
        break;
      case "oneOf": {
        const n = kv.filter((s) => sub(value, s, path).length === 0).length;
        if (n !== 1) errs.push(`${path}: matches ${n} of oneOf, expected exactly 1`);
        break;
      }
      case "not":
        if (sub(value, kv, path).length === 0) errs.push(`${path}: matches a shape that is not allowed`);
        break;
      case "if": {
        const branch = sub(value, kv, path).length === 0 ? schema.then : schema.else;
        if (branch !== undefined) errs.push(...sub(value, branch, path));
        break;
      }
      case "contentSchema":
        if (typeof value === "string" && schema.contentMediaType === "application/json") {
          let parsed;
          try {
            parsed = JSON.parse(value);
          } catch {
            errs.push(`${path}: not JSON`);
            break;
          }
          errs.push(...sub(parsed, kv, `${path}(json)`));
        }
        break;
      default:
        if (!ANNOTATIONS.has(k) && !["then", "else", "$defs"].includes(k)) throw new Error(`unsupported keyword ${k}`);
    }
  }
  return errs;
}

// ── work event checks beyond the schema ─────────────────────────────────────

/** Object keys sorted bytewise (UTF-8) at every level. */
export function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (v !== null && typeof v === "object") {
    const keys = Object.keys(v).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
    return Object.fromEntries(keys.map((k) => [k, canon(v[k])]));
  }
  return v;
}

function contentIsCanonical(content) {
  try {
    const v = JSON.parse(content);
    return v !== null && typeof v === "object" && !Array.isArray(v) && JSON.stringify(canon(v)) === content;
  } catch {
    return false;
  }
}

const nip01Id = (e) => createHash("sha256").update(JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content])).digest("hex");

export const EVENT_SCHEMA = schemaFile("event.schema.json");
export const CONTENT_SCHEMA = schemaFile("content.schema.json");
export const STORED_SCHEMA = schemaFile("stored-event.schema.json");
export const MCP_SCHEMA = schemaFile("mcp-tools.schema.json");
/** changes@1, the change feed's page: `tool.changes` in MCP_SCHEMA refers to it. */
export const CHANGES_SCHEMA = schemaFile("changes.schema.json");
/** The 1.0 content shape, frozen by the contract when 1.1 moved into content.schema.json: what an older log answers (`older`). */
export const CONTENT_1_0_SCHEMA = schemaFile("history/content-1.0.schema.json");
/** sharedcontext/1.1's multi-repo cases, built and in content.schema.json. */
export const MULTI_REPO_CASES = schemaFile("cases/multi-repo.cases.jsonl");

/** Every contract file other than the pin table's README.md, as a path relative to CONTRACT_DIR (`cases/multi-repo.cases.jsonl`), sorted. */
export function contractFiles(dir = CONTRACT_DIR, prefix = "") {
  const out = [];
  for (const f of readdirSync(dir).sort()) {
    if (!prefix && f === "README.md") continue;
    if (statSync(join(dir, f)).isDirectory()) out.push(...contractFiles(join(dir, f), `${prefix}${f}/`));
    else out.push(`${prefix}${f}`);
  }
  return out.sort();
}

/**
 * The content types the code is compared with: `content.schema.json`'s $defs (1.1 since the
 * contract moved the multi-repo delta in), its event types being the dotted names (the PascalCase $defs,
 * `PolicyFieldOwnershipByRepo` and `RejectRepoOutOfScope` among them, are no event types).
 * Returns { defs, types, fileOf }: `types` in the schema's order, `fileOf(t)` the file a type's $refs resolve in.
 */
export function contentDefs() {
  const defs = loadDoc(CONTENT_SCHEMA).$defs;
  const types = Object.keys(defs).filter((k) => /^[a-z_]+\.[a-z_]+$/.test(k));
  return { defs, types, fileOf: () => CONTENT_SCHEMA };
}

/** Every refusal the contract's shape gives a work event (schema, id, canonical content, content by type). */
export function checkWorkEvent(event) {
  const errs = validate(event, loadDoc(EVENT_SCHEMA), EVENT_SCHEMA, "event");
  if (event && typeof event === "object" && typeof event.content === "string") {
    if (Array.isArray(event.tags) && typeof event.pubkey === "string" && nip01Id(event) !== event.id) errs.push("event.id: not the NIP-01 id of the event (bad_id)");
    if (!contentIsCanonical(event.content)) errs.push("event.content: not canonical JSON (content_not_canonical)");
    const w = Array.isArray(event.tags) ? event.tags.find((t) => Array.isArray(t) && t[0] === "w")?.[1] : undefined;
    const defs = loadDoc(CONTENT_SCHEMA).$defs;
    if (w && !(w in defs)) errs.push(`event: unknown type ${w} (unknown_type)`);
    else if (w) {
      try {
        errs.push(...validate(JSON.parse(event.content), defs[w], CONTENT_SCHEMA, `content<${w}>`));
      } catch {
        /* reported as not canonical */
      }
    }
  }
  return errs;
}

/** A stored event (one fixture log line): the stored shape around the event, then the event. */
export function checkStoredEvent(row) {
  return [...validate(row, loadDoc(STORED_SCHEMA), STORED_SCHEMA, "line").filter((e) => !e.startsWith("line.event")), ...checkWorkEvent(row.event)];
}

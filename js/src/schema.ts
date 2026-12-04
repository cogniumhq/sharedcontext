// A small JSON Schema (draft 2020-12) validator for the schemas this package ships (the work
// contract sharedcontext/1 and the directory contract sharedcontext-directory/1),
// and the contract's checks of a work event that go beyond the schema (NIP-01 id, canonical
// content, content by the `w` tag).
//
// It has no dependencies and implements only the keywords those schemas use, refusing any other,
// so a schema cannot silently rely on something this check does not enforce. `format` is an
// annotation (not checked); `contentMediaType: application/json` with `contentSchema` is applied as
// an assertion (the string is parsed and validated). It answers what the repository's own contract
// check answers, error for error (test/schema.test.mjs runs both over the contract's cases and the
// fixture log). Signatures are not verified.

import { compareUtf8, isCanonicalContent } from "./canonical.js";
import { eventId, type SignedEvent } from "./event.js";
import { DIRECTORY_SCHEMA_FILES, DIRECTORY_SCHEMA_TEXT, SCHEMA_FILES, SCHEMA_TEXT, type DirectorySchemaFile, type SchemaFile } from "./generated/schemas.js";

export { DIRECTORY_SCHEMA_FILES, SCHEMA_FILES, type DirectorySchemaFile, type SchemaFile };

/** Every schema file `validate` knows: the work contract's, then the directory contract's. */
const ALL_FILES: readonly string[] = [...SCHEMA_FILES, ...DIRECTORY_SCHEMA_FILES];
const ALL_TEXT: Readonly<Record<string, string>> = { ...SCHEMA_TEXT, ...DIRECTORY_SCHEMA_TEXT };

type Schema = boolean | { [k: string]: unknown };

const ANNOTATIONS = new Set(["$schema", "$id", "$comment", "title", "description", "format", "examples", "default", "deprecated", "readOnly", "writeOnly", "contentMediaType"]);

const docs = new Map<string, unknown>();

/**
 * A schema file, parsed: one of the work contract's (for example `event.schema.json`,
 * `history/content-1.0.schema.json`) or of the directory contract's
 * (`sharedcontext-directory-1/members.schema.json`). Throws for a file the package does not have.
 */
export function schemaDocument(file: SchemaFile | DirectorySchemaFile): unknown {
  if (!ALL_FILES.includes(file)) throw new Error(`no schema file ${file} in this package`);
  if (!docs.has(file)) docs.set(file, JSON.parse(ALL_TEXT[file]!));
  return docs.get(file);
}

/**
 * The exact text of a schema file, as shipped in `schemas/`: a work contract file is importable as
 * `@sharedcontext/sdk/schemas/<file>`, a directory contract file
 * (`sharedcontext-directory-1/<file>`) as `@sharedcontext/sdk/schemas/directory/<file>`.
 */
export function schemaText(file: SchemaFile | DirectorySchemaFile): string {
  schemaDocument(file);
  return ALL_TEXT[file]!;
}

function pointer(doc: unknown, frag: string, where: string): unknown {
  if (!frag) return doc;
  if (!frag.startsWith("/")) throw new Error(`${where}: only JSON pointer fragments are supported, got #${frag}`);
  let cur = doc;
  for (const raw of frag.slice(1).split("/")) {
    const key = decodeURIComponent(raw).replace(/~1/g, "/").replace(/~0/g, "~");
    if (cur === null || typeof cur !== "object" || !(key in cur)) throw new Error(`${where}: unresolved $ref fragment #${frag}`);
    cur = (cur as Record<string, unknown>)[key];
  }
  return cur;
}

function resolvePath(from: string, path: string): string {
  const parts = from.split("/").slice(0, -1);
  for (const p of path.split("/")) {
    if (p === "..") parts.pop();
    else if (p !== ".") parts.push(p);
  }
  return parts.join("/");
}

/** Resolve a $ref against the file it appears in. */
function resolveRef(ref: string, file: string): { schema: Schema; file: string } {
  const [path, frag] = ref.split("#") as [string, string | undefined];
  const target = path ? resolvePath(file, path) : file;
  if (!ALL_FILES.includes(target)) throw new Error(`${file}: $ref to a missing file ${ref}`);
  return { schema: pointer(schemaDocument(target as SchemaFile), frag ?? "", `${file} $ref ${ref}`) as Schema, file: target };
}

/** The JSON type of a value as JSON Schema names it (`integer` for a whole number). */
export const typeOf = (v: unknown): string =>
  v === null ? "null" : Array.isArray(v) ? "array" : typeof v === "number" ? (Number.isInteger(v) ? "integer" : "number") : typeof v;
const typeMatches = (v: unknown, t: string) => t === typeOf(v) || (t === "number" && typeOf(v) === "integer");

function canon(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canon);
  if (v !== null && typeof v === "object") {
    const keys = Object.keys(v).sort(compareUtf8);
    return Object.fromEntries(keys.map((k) => [k, canon((v as Record<string, unknown>)[k])]));
  }
  return v;
}
const deepEqual = (a: unknown, b: unknown) => JSON.stringify(canon(a)) === JSON.stringify(canon(b));
const codePoints = (s: string) => [...s].length;

function check(value: unknown, schema: Schema, file: string, path: string): string[] {
  if (schema === true) return [];
  if (schema === false) return [`${path}: no value is allowed here`];
  const errs: string[] = [];
  const sub = (v: unknown, s: unknown, p: string, f = file) => check(v, s as Schema, f, p);
  const isObj = typeOf(value) === "object";
  const obj = value as Record<string, unknown>;
  for (const [k, kv] of Object.entries(schema) as [string, any][]) {
    switch (k) {
      case "$ref": {
        const r = resolveRef(kv, file);
        errs.push(...sub(value, r.schema, path, r.file));
        break;
      }
      case "type": {
        const ts: string[] = Array.isArray(kv) ? kv : [kv];
        if (!ts.some((t) => typeMatches(value, t))) errs.push(`${path}: expected ${ts.join(" or ")}, got ${typeOf(value)}`);
        break;
      }
      case "enum":
        if (!(kv as unknown[]).some((e) => deepEqual(e, value))) errs.push(`${path}: ${JSON.stringify(value)} is not one of ${JSON.stringify(kv)}`);
        break;
      case "const":
        if (!deepEqual(kv, value)) errs.push(`${path}: expected ${JSON.stringify(kv)}, got ${JSON.stringify(value)}`);
        break;
      case "properties":
        if (isObj) for (const [n, s] of Object.entries(kv)) if (n in obj) errs.push(...sub(obj[n], s, `${path}.${n}`));
        break;
      case "required":
        if (isObj) for (const n of kv as string[]) if (!(n in obj)) errs.push(`${path}: missing required field ${n}`);
        break;
      case "additionalProperties":
        if (isObj) {
          const known = new Set(Object.keys((schema.properties as object | undefined) ?? {}));
          for (const n of Object.keys(obj)) {
            if (known.has(n)) continue;
            if (kv === false) errs.push(`${path}: field ${n} is not defined`);
            else errs.push(...sub(obj[n], kv, `${path}.${n}`));
          }
        }
        break;
      case "prefixItems":
        if (Array.isArray(value)) (kv as unknown[]).forEach((s, i) => i < value.length && errs.push(...sub(value[i], s, `${path}[${i}]`)));
        break;
      case "items":
        if (Array.isArray(value)) for (let i = ((schema.prefixItems as unknown[] | undefined) ?? []).length; i < value.length; i++) errs.push(...sub(value[i], kv, `${path}[${i}]`));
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
        (kv as unknown[]).forEach((s) => errs.push(...sub(value, s, path)));
        break;
      case "anyOf":
        if (!(kv as unknown[]).some((s) => sub(value, s, path).length === 0)) errs.push(`${path}: matches none of anyOf (${(kv as unknown[]).map((s) => sub(value, s, path)[0]).join(" | ")})`);
        break;
      case "oneOf": {
        const n = (kv as unknown[]).filter((s) => sub(value, s, path).length === 0).length;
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
          let parsed: unknown;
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

/** What `validate` answers: `errors` lists each failure as `path: message`. */
export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

/**
 * Validate `value` against a schema this package ships: a file (`event.schema.json`,
 * `sharedcontext-directory-1/members.schema.json`) or a place in one
 * (`content.schema.json#/$defs/node.created`, `mcp-tools.schema.json#/$defs/SubscribeArgs`).
 * `path` names the value in the messages (default `$`).
 *
 * Throws (it does not answer `valid: false`) for a schema file or fragment the package does not
 * have, so a misspelt name never reads as a refused value.
 */
export function validate(schema: SchemaFile | DirectorySchemaFile | `${SchemaFile | DirectorySchemaFile}#${string}`, value: unknown, path = "$"): ValidationResult {
  const { schema: s, file } = resolveRef(schema.includes("#") ? schema : `${schema}#`, "");
  const errors = check(value, s, file, path);
  return { valid: errors.length === 0, errors };
}

const SHAPE_TYPES = /^[a-z_]+\.[a-z_]+$/;

/**
 * Every refusal the contract's shape gives a work event: the envelope schema, the NIP-01 id,
 * canonical content, and the content by its `w` tag (`content.schema.json`; a type it does not
 * define is `unknown_type`). An empty list when the shape passes. The signature is not checked.
 *
 * This is the check for an event you are about to write. A stored event written under a newer
 * minor of the contract (an unknown type, or content fields this contract does not define) fails
 * it even though the log accepted it.
 */
export async function checkEvent(event: unknown): Promise<string[]> {
  const errs = check(event, schemaDocument("event.schema.json") as Schema, "event.schema.json", "event");
  const e = event as Partial<SignedEvent> | null;
  if (e && typeof e === "object" && typeof e.content === "string") {
    if (Array.isArray(e.tags) && typeof e.pubkey === "string" && (await eventId(e as SignedEvent)) !== e.id) errs.push("event.id: not the NIP-01 id of the event (bad_id)");
    if (!contentParsesCanonical(e.content)) errs.push("event.content: not canonical JSON (content_not_canonical)");
    const w = Array.isArray(e.tags) ? e.tags.find((t) => Array.isArray(t) && t[0] === "w")?.[1] : undefined;
    const defs = (schemaDocument("content.schema.json") as { $defs: Record<string, Schema> }).$defs;
    if (w && !(w in defs)) errs.push(`event: unknown type ${w} (unknown_type)`);
    else if (w) {
      try {
        errs.push(...check(JSON.parse(e.content), defs[w]!, "content.schema.json", `content<${w}>`));
      } catch {
        /* reported as not canonical */
      }
    }
  }
  return errs;
}

function contentParsesCanonical(content: string): boolean {
  return isCanonicalContent(content);
}

/** A stored event (`{seq, received_at, policy_version, event}`): the stored shape around the event, then `checkEvent`. */
export async function checkStoredEvent(row: unknown): Promise<string[]> {
  const outer = check(row, schemaDocument("stored-event.schema.json") as Schema, "stored-event.schema.json", "line").filter((e) => !e.startsWith("line.event"));
  return [...outer, ...(await checkEvent((row as { event?: unknown } | null)?.event))];
}

/** The `w` types `checkEvent` knows: the event types of content.schema.json. */
export function contentTypes(): string[] {
  return Object.keys((schemaDocument("content.schema.json") as { $defs: object }).$defs).filter((k) => SHAPE_TYPES.test(k));
}

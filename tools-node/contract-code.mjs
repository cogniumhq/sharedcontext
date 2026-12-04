// The pure parts of the sharedcontext/1 contract check, kept apart from the runner so that
// contract-selftest.mjs can feed them mutated inputs: the pin table, the static read of the
// Rust source, the code-against-schema comparison and the matching of recorded findings.
// Test-only; used by contract-check.mjs and contract-selftest.mjs.
import { EVENT_SCHEMA, MCP_SCHEMA, STORED_SCHEMA, contentDefs as contentTypesOfSchema, loadDoc, resolveRef, typeOf } from "./contract-schema.mjs";

export const MCP_SRC = "crates/sharedcontext/src/mcp/mod.rs";
export const EVENT_SRC = "crates/sharedcontext/src/signed/event.rs";
export const TYPES_SRC = "crates/sharedcontext/src/work/types.rs";

// ── pins ────────────────────────────────────────────────────────────────────

/**
 * The README's pin table against the contract files. `files` are the names in the folder other
 * than README.md; `read(name)` returns a file's bytes. Every file must have exactly one pin and
 * every pin a file, with the sha256 and size it names. Returns { pins, problems }.
 */
export function checkPins(readme, files, read, sha256) {
  const pins = [...readme.matchAll(/^\| `([^`]+)` \| `([0-9a-f]{64})` \| ([\d,]+) \|$/gm)].map(([, file, hash, bytes]) => ({ file, hash, bytes: Number(bytes.replace(/,/g, "")) }));
  const problems = [];
  const pinned = new Map();
  for (const p of pins) {
    if (pinned.has(p.file)) problems.push(`${p.file}: pinned twice`);
    pinned.set(p.file, p);
  }
  for (const f of files) if (!pinned.has(f)) problems.push(`${f}: in the contract folder but has no pin in the README`);
  for (const p of pins) {
    if (!files.includes(p.file)) {
      problems.push(`${p.file}: pinned in the README but not in the contract folder`);
      continue;
    }
    const buf = read(p.file);
    const got = sha256(buf);
    if (got !== p.hash || buf.length !== p.bytes) problems.push(`${p.file}: sha256 ${got} (${buf.length} bytes), pinned ${p.hash} (${p.bytes} bytes)`);
  }
  return { pins, problems };
}

// ── the static read of the Rust source ──────────────────────────────────────

/** Parse the inside of a `#[serde(...)]` into items: [{ key, value? }]. */
function serdeItems(attr, where) {
  const m = attr.match(/^#\[serde\((.*)\)\]$/);
  if (!m) throw new Error(`${where}: cannot read the attribute ${JSON.stringify(attr)}`);
  const items = [];
  const re = /\s*(\w+)(?:\s*=\s*"([^"]*)")?\s*(?:,|$)/y;
  let pos = 0;
  while (pos < m[1].length) {
    re.lastIndex = pos;
    const it = re.exec(m[1]);
    if (!it || it[0] === "") throw new Error(`${where}: cannot read the attribute ${JSON.stringify(attr)}`);
    items.push({ key: it[1], value: it[2] });
    pos = re.lastIndex;
  }
  return items;
}

/**
 * One struct of a Rust file: { deny, fields: [{ name, type }] }, or undefined when absent.
 * It understands exactly these attributes and throws on any other attribute, so the reader
 * never misreads a struct silently:
 *   on the struct: #[derive(...)], #[serde(deny_unknown_fields)];
 *   on a field: #[serde(rename = "x")]; #[serde(default)] and
 *   #[serde(skip_serializing_if = "Option::is_none")] on an Option field only (they do not
 *   change what serde reads there).
 */
export function rustStruct(text, name) {
  const lines = text.split("\n");
  const i0 = lines.findIndex((l) => new RegExp(`^(?:pub )?struct ${name} \\{$`).test(l));
  if (i0 < 0) return undefined;
  let deny = false;
  for (let j = i0 - 1; j >= 0 && /^\s*(#\[|\/\/\/)/.test(lines[j]); j--) {
    const a = lines[j].trim();
    if (a.startsWith("///") || /^#\[derive\([\w:, ]+\)\]$/.test(a)) continue;
    if (!a.startsWith("#[serde(")) throw new Error(`struct ${name}: unsupported attribute ${a}`);
    for (const it of serdeItems(a, `struct ${name}`)) {
      if (it.key === "deny_unknown_fields" && it.value === undefined) deny = true;
      else throw new Error(`struct ${name}: unsupported serde attribute ${it.key} in ${a}`);
    }
  }
  const fields = [];
  let attrs = [];
  for (let i = i0 + 1; i < lines.length && lines[i] !== "}"; i++) {
    const l = lines[i].trim();
    if (l.startsWith("///") || l === "") continue;
    if (l.startsWith("#[")) {
      if (!l.startsWith("#[serde(")) throw new Error(`struct ${name}: unsupported field attribute ${l}`);
      attrs.push(...serdeItems(l, `struct ${name}`));
      continue;
    }
    const f = l.match(/^(?:pub )?(\w+): (.+),$/);
    if (!f) throw new Error(`struct ${name}: cannot read the field line ${JSON.stringify(l)}`);
    const optional = /^Option<.+>$/.test(f[2]);
    let rename;
    for (const it of attrs) {
      if (it.key === "rename" && it.value !== undefined) rename = it.value;
      else if (it.key === "default" && it.value === undefined && optional) continue;
      else if (it.key === "skip_serializing_if" && it.value === "Option::is_none" && optional) continue;
      else throw new Error(`struct ${name}.${f[1]}: unsupported serde attribute ${it.key}${it.value === undefined ? "" : ` = "${it.value}"`}${optional ? "" : ` on the non-optional type ${f[2]}`}`);
    }
    fields.push({ name: rename ?? f[1], type: f[2] });
    attrs = [];
  }
  return { deny, fields };
}

/** A Rust type as the JSON values serde accepts: { types: Set | "any", min?, items?, optional }. */
export function rustJson(t) {
  const g = t.match(/^(\w+)<(.+)>$/);
  if (g && g[1] === "Option") {
    const inner = rustJson(g[2]);
    return { ...inner, types: inner.types === "any" ? "any" : new Set([...inner.types, "null"]), optional: true };
  }
  if (g && g[1] === "Vec") return { types: new Set(["array"]), items: rustJson(g[2]) };
  if (t === "String") return { types: new Set(["string"]) };
  if (["u64", "u32", "usize"].includes(t)) return { types: new Set(["integer"]), min: 0 };
  if (["i64", "i32"].includes(t)) return { types: new Set(["integer"]) };
  if (t === "bool") return { types: new Set(["boolean"]) };
  if (t === "Value") return { types: "any" };
  if (t === "Event") return { types: new Set(["object"]) };
  throw new Error(`no JSON mapping for the Rust type ${t}`);
}

/** A schema field as the JSON values it accepts: { types: Set | "any", min?, items?, fixed? }. */
function schemaJson(s, file) {
  if (s === true || s === undefined) return { types: "any" };
  if (s.$ref) {
    const r = resolveRef(s.$ref, file);
    return schemaJson(r.schema, r.file);
  }
  const base = { min: s.minimum, items: s.items === undefined ? undefined : schemaJson(s.items, file) };
  if (s.type) return { ...base, types: new Set(Array.isArray(s.type) ? s.type : [s.type]) };
  if ("const" in s) return { ...base, types: new Set([typeOf(s.const)]), fixed: true };
  if (s.enum) return { ...base, types: new Set(s.enum.map(typeOf)), fixed: true };
  if (s.anyOf) {
    const parts = s.anyOf.map((p) => schemaJson(p, file));
    if (parts.some((p) => p.types === "any")) return { types: "any" };
    return { ...base, types: new Set(parts.flatMap((p) => [...p.types])) };
  }
  return { types: "any" };
}

/** A schema as recorded in a finding: its JSON without $comment, description or title. */
export function schemaShape(s) {
  const strip = (v) => (Array.isArray(v) ? v.map(strip) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).filter(([k]) => !["$comment", "description", "title"].includes(k)).map(([k, x]) => [k, strip(x)])) : v);
  return s === undefined ? "(none)" : JSON.stringify(strip(s));
}

const setText = (t) => (t === "any" ? "any JSON value" : [...t].sort().join(" | "));
const subset = (a, b) => b === "any" || (a !== "any" && [...a].every((x) => b.has(x)));

// ── code against schema ─────────────────────────────────────────────────────

/**
 * Compare the code with the contract's schemas. `sources` = { mcp, event, types } (the Rust source
 * texts) and `contentFields` (content-fields.json, parsed). Returns { found, checked }: each
 * difference is { id, code, schema, detail }, where `code` and `schema` are the two shapes that
 * differ (the Rust type or value; the schema's JSON or value).
 */
export function codeAgainstSchema(sources, contentFields) {
  const found = [];
  const finding = (id, code, schema, detail) => found.push({ id, code: String(code), schema: String(schema), detail });
  const checked = [];

  function compareValue(id, rust, code, schemaRaw, schema) {
    const shapes = [rust, schemaShape(schemaRaw)];
    const same = subset(code.types, schema.types) && subset(schema.types, code.types);
    if (!same) {
      const how = subset(schema.types, code.types) ? "the schema is narrower" : subset(code.types, schema.types) ? "the schema is wider" : "they differ";
      finding(`${id}:type`, ...shapes, `code accepts ${setText(code.types)}, schema ${setText(schema.types)} (${how})`);
    }
    if (code.min === 0 && !schema.fixed && schema.min === undefined && schema.types !== "any" && schema.types.has("integer")) finding(`${id}:minimum`, ...shapes, "code is unsigned, the schema has no minimum (the schema is wider)");
    if (code.min === 0 && schema.min !== undefined && schema.min > 0) finding(`${id}:minimum`, ...shapes, `code is unsigned (0 and up), the schema's minimum is ${schema.min} (the schema is narrower)`);
    if (code.min === undefined && schema.min !== undefined) finding(`${id}:minimum`, ...shapes, `code is signed, the schema's minimum is ${schema.min} (the schema is narrower)`);
    if (code.items && code.items.types !== "any") {
      if (!schema.items) finding(`${id}:items`, ...shapes, `code items are ${setText(code.items.types)}, the schema does not constrain them (the schema is wider)`);
      else compareValue(`${id}[]`, rust, code.items, schemaRaw, schema.items);
    }
  }

  function compareStruct(id, struct, schema, file) {
    if (!struct) {
      finding(`${id}:missing-in-code`, "(no struct)", schemaShape(schema), "no such struct in the source");
      return;
    }
    const props = schema.properties ?? {};
    const required = new Set(schema.required ?? []);
    const codeNames = new Set(struct.fields.map((f) => f.name));
    for (const f of struct.fields) {
      if (!(f.name in props)) {
        finding(`${id}.${f.name}:missing-in-schema`, f.type, "(none)", `the code takes ${f.name} (${f.type}), the schema does not name it`);
        continue;
      }
      const code = rustJson(f.type);
      const shapes = [f.type, `${required.has(f.name) ? "required " : ""}${schemaShape(props[f.name])}`];
      if (!code.optional && !required.has(f.name)) finding(`${id}.${f.name}:required`, ...shapes, `required in the code (${f.type}), optional in the schema`);
      if (code.optional && required.has(f.name)) finding(`${id}.${f.name}:required`, ...shapes, `optional in the code (${f.type}), required in the schema`);
      compareValue(`${id}.${f.name}`, f.type, code, props[f.name], schemaJson(props[f.name], file));
    }
    for (const n of Object.keys(props)) if (!codeNames.has(n)) finding(`${id}.${n}:missing-in-code`, "(none)", schemaShape(props[n]), "the schema names it, the code has no such field");
    const strict = schema.additionalProperties === false;
    if (struct.deny !== strict) finding(`${id}:strict`, struct.deny ? "deny_unknown_fields" : "unknown fields ignored", strict ? "additionalProperties: false" : "additional properties allowed", `code ${struct.deny ? "refuses" : "ignores"} unknown fields, the schema ${strict ? "refuses" : "allows"} them`);
  }

  const mcp = loadDoc(MCP_SCHEMA);
  const mcpText = sources.mcp;

  // the tools the server registers: #[tool] functions inside the #[tool_router] impl
  {
    const router = mcpText.slice(mcpText.indexOf("#[tool_router]"), mcpText.indexOf("#[tool_handler"));
    const tools = [...router.matchAll(/#\[tool\((?:name = "([^"]+)", )?description = [\s\S]*?\n\s*fn (\w+)\(&self(?:, Parameters\(\w+\): Parameters<(\w+)>)?\)/g)].map(([, name, fn, args]) => ({ name: name ?? fn, args: args ?? null }));
    const schemaTools = Object.keys(mcp.$defs).filter((k) => k.startsWith("tool.")).map((k) => k.slice(5));
    const codeNames = tools.map((t) => t.name);
    for (const n of codeNames) if (!schemaTools.includes(n)) finding(`mcp-tool.${n}:missing-in-schema`, n, "(none)", "the server registers it, the schema has no tool.<name>");
    for (const n of schemaTools) if (!codeNames.includes(n)) finding(`mcp-tool.${n}:missing-in-code`, "(none)", n, "the schema names it, the server does not register it");
    // the $comment's list is a summary: the same set of names is enough (its order is not part of the contract).
    // A tool added later is appended as "; and <name> (<count>)" (changes@1).
    const m = mcp.$comment.match(/Tools \((\d+)\): ([^.;]+)(?:; and (\w+) \(\d+\))?[.,]/) ?? [];
    const listed = m[2] ? [...m[2].split(", "), ...(m[3] ? [m[3]] : [])] : [];
    const [a, b] = [codeNames.slice().sort().join(", "), listed.slice().sort().join(", ")];
    if (a !== b) finding("mcp-tools:comment-list", a, b, `the schema's $comment lists ${listed.length} tools, the server registers ${codeNames.length}`);
    checked.push(`${codeNames.length} MCP tools registered (${schemaTools.length} in the schema)`);

    const argDefs = new Set();
    for (const t of tools) {
      const def = mcp.$defs[`tool.${t.name}`];
      if (!def) continue;
      const ref = def.properties?.arguments?.$ref;
      const codeArgs = t.args ?? "NoArgs";
      if (ref?.replace("#/$defs/", "") !== codeArgs) finding(`mcp-tool.${t.name}:arguments`, t.args ?? "(no arguments)", ref, `the code's argument struct is ${t.args ?? "none"}, the schema's arguments are ${ref}`);
      else argDefs.add(codeArgs);
    }
    let fields = 0;
    for (const a of [...argDefs].sort()) {
      const schema = mcp.$defs[a];
      if (a === "NoArgs") {
        if (Object.keys(schema.properties ?? {}).length) finding("mcp-args.NoArgs:fields", "(no arguments)", schemaShape(schema), "a tool without arguments, but the schema names fields");
        continue;
      }
      const struct = rustStruct(mcpText, a);
      fields += struct?.fields.length ?? 0;
      compareStruct(`mcp-args.${a}`, struct, schema, MCP_SCHEMA);
    }
    checked.push(`${argDefs.size} argument shapes, ${fields} fields`);
  }

  // the event type each write tool appends, and the tools `draft` drafts for
  // content.schema.json's types (1.1: the contract moved the multi-repo delta in)
  const { defs: contentDefs, types: contentTypes } = contentTypesOfSchema();
  {
    // a tool's write: `write(&mut <svc>, "<tool>", "<type>", a)` (the in-memory server) or
    // `write(&self.inner, "<tool>", "<type>", a)` (the store-backed server); the same literal
    // shape either way, so nothing else is read as a write
    const writes = new Map([...mcpText.matchAll(/\bwrite\((?:&mut [^,]+|&self\.inner), "([a-z_]+)", "([a-z_.]+)", a\)/g)].map(([, tool, w]) => [tool, w]));
    for (const [tool, w] of writes) {
      if (!contentTypes.includes(w)) finding(`mcp-tool.${tool}:event-type-unknown`, w, "(not a content type)", `appends ${w}, not a type of content.schema.json`);
      const named = mcp.$defs[`tool.${tool}`]?.$comment?.match(/^([a-z_]+\.[a-z_]+)/)?.[1];
      if (named !== w) finding(`mcp-tool.${tool}:event-type`, w, named ?? "(none)", `appends ${w}; the schema's tool.${tool} names ${named ?? "no event type"}`);
    }
    for (const [k, d] of Object.entries(mcp.$defs)) {
      const named = k.startsWith("tool.") ? d.$comment?.match(/^([a-z_]+\.[a-z_]+)/)?.[1] : undefined;
      if (named && !writes.has(k.slice(5))) finding(`mcp-tool.${k.slice(5)}:event-type`, "(no write)", named, `the schema says it appends ${named}; the code has no write() for it`);
    }
    const shapeFn = mcpText.slice(mcpText.indexOf("fn shape("), mcpText.indexOf("fn created_kind("));
    const drafts = [...shapeFn.matchAll(/^ {8}"([a-z_]+)" =>/gm)].map((m) => m[1]);
    const schemaDrafts = (mcp.$defs.DraftArgs.properties.tool.$comment ?? "").split(" · ");
    const [a, b] = [drafts.slice().sort().join(", "), schemaDrafts.slice().sort().join(", ")];
    if (a !== b) finding("mcp-args.DraftArgs.tool:values", a, b, "draft's tools differ from the schema's list");
    checked.push(`${writes.size} write tools' event types, ${drafts.length} draftable tools`);
  }

  // the envelope: structs and constants in the `signed` module
  {
    const event = loadDoc(EVENT_SCHEMA);
    compareStruct("event.Event", rustStruct(sources.event, "Event"), event, EVENT_SCHEMA);
    compareStruct("stored-event.StoredEvent", rustStruct(sources.event, "StoredEvent"), loadDoc(STORED_SCHEMA), STORED_SCHEMA);
    compareStruct("mcp-result.Unsigned", rustStruct(sources.event, "UnsignedEvent"), mcp.$defs.Unsigned, MCP_SCHEMA);
    const konst = (n) => sources.event.match(new RegExp(`pub const ${n}: [^=]+= "?([^";]+)"?;`))?.[1];
    const pairs = [
      ["TICKET_KIND", String(event.properties.kind.const)],
      ["SCHEMA_MAJOR", event.$defs.tagV.prefixItems[1].const],
      ["TYPE_TAG", event.$defs.tagW.prefixItems[0].const],
      ["CLIENT_ID_MAX", String(event.$defs.tagC.prefixItems[1].maxLength)],
    ];
    for (const [n, want] of pairs) if (konst(n) !== want) finding(`event.const.${n}`, konst(n), want, `code ${konst(n)}, schema ${want}`);
    checked.push("3 envelope structs, 4 envelope constants");
  }

  // the event types and their fields
  {
    const block = sources.types.match(/pub const KNOWN_TYPES: &\[&str\] = &\[([\s\S]*?)\];/)[1];
    const known = [...block.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
    for (const t of known) if (!contentTypes.includes(t)) finding(`content.${t}:missing-in-schema`, t, "(none)", "a known type in the code, no $defs entry in content.schema.json");
    for (const t of contentTypes) if (!known.includes(t)) finding(`content.${t}:missing-in-code`, "(none)", t, "content.schema.json defines it, KNOWN_TYPES does not list it");
    if (known.join() !== contentTypes.join()) finding("content:order", known.join(", "), contentTypes.join(", "), "content.schema.json's types are not in KNOWN_TYPES order");

    let fields = 0;
    for (const t of known) {
      const def = contentDefs[t];
      if (!def) continue;
      const code = new Set(contentFields.types[t] ?? []);
      const schema = new Set(Object.keys(def.properties ?? {}));
      fields += code.size;
      for (const f of code) if (!schema.has(f)) finding(`content.${t}.${f}:missing-in-schema`, f, "(none)", "a field in the code's table, not in the schema");
      for (const f of schema) if (!code.has(f)) finding(`content.${t}.${f}:missing-in-code`, "(none)", schemaShape(def.properties[f]), "a field in the schema, not in the code's table");
      if (def.additionalProperties !== false) finding(`content.${t}:strict`, "unknown fields refused", "additional properties allowed", "the log refuses unknown top-level fields, the schema allows them");
    }
    for (const t of Object.keys(contentFields.types)) if (!known.includes(t)) finding(`content-fields.${t}`, t, "(none)", "in content-fields.json but not a known type");
    const prov = new Set(Object.keys(contentDefs.Provenance.properties));
    for (const f of contentFields.source_fields) if (!prov.has(f)) finding(`content.Provenance.${f}:missing-in-schema`, f, "(none)", "a source field in the code's table, not in the schema");
    for (const f of prov) if (!contentFields.source_fields.includes(f)) finding(`content.Provenance.${f}:missing-in-code`, "(none)", f, "a source field in the schema, not in the code's table");
    checked.push(`${known.length} event types, ${fields} top-level content fields, ${contentFields.source_fields.length} provenance fields`);
  }

  return { found, checked };
}

// ── recorded findings ───────────────────────────────────────────────────────

/**
 * Match the differences found against the recorded ones, on the whole difference: id, code shape
 * and schema shape. Returns { known, unrecorded, changed, stale }: `changed` is a recorded id
 * whose difference is no longer the recorded one (a further drift on a known field), which
 * fails like a new difference.
 */
export function matchFindings(found, recorded) {
  const byId = new Map(recorded.map((r) => [r.id, r]));
  const foundIds = new Set(found.map((f) => f.id));
  const known = [], unrecorded = [], changed = [];
  for (const f of found) {
    const r = byId.get(f.id);
    if (!r) unrecorded.push(f);
    else if (r.code !== f.code || r.schema !== f.schema) changed.push({ found: f, recorded: r });
    else known.push({ found: f, recorded: r });
  }
  const stale = recorded.filter((r) => !foundIds.has(r.id));
  return { known, unrecorded, changed, stale };
}

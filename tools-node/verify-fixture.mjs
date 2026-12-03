// Verification with a third-party NIP-01 library: every event in fixtures/log-0.2.jsonl must verify
// under nostr-tools (id via getEventHash, BIP-340 sig via verifyEvent); a one-byte tamper must
// fail; the negatives with crypto_valid=false must fail here and all the others must pass crypto
// (they are policy rejects). Also checks the envelope: kind 7411, `w` type tag, single-letter tags
// with values, canonical content (JS re-serialization with sorted keys is byte-equal), 900 s skew;
// the field check: unknown top-level content fields are refused at the log, unknown tags ignored,
// against content-fields.json (the Rust table's copy; cargo test keeps them equal); adapter
// provenance: a `source` object carries only the keys content-fields.json lists (`source_fields`),
// names the payload's `system`, and a known `via`; and the claimant's clear: an agent's accepted
// `gate.cleared` is a `wait_ended` clear of a `job:` gate.
// Usage: node verify-fixture.mjs [fixtures_dir]
import { readFileSync } from "node:fs";
import { getEventHash, verifyEvent, validateEvent } from "nostr-tools/pure";

const dir = process.argv[2] ?? new URL("../crates/sharedcontext/fixtures/", import.meta.url).pathname;
const lines = (f) => readFileSync(`${dir}/${f}`, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));

let pass = 0, fail = 0;
const ok = (cond, label) => { if (cond) pass++; else { fail++; console.log(`FAIL ${label}`); } };
const crypto = (ev) => getEventHash(ev) === ev.id && validateEvent(ev) && verifyEvent({ ...ev });
const sortKeys = (v) => Array.isArray(v) ? v.map(sortKeys) : (v && typeof v === "object") ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])])) : v;
const canonical = (c) => { try { const v = JSON.parse(c); return v && typeof v === "object" && !Array.isArray(v) && JSON.stringify(sortKeys(v)) === c; } catch { return false; } };
const shape = (ev, received_at) =>
  ev.kind === 7411 &&
  ev.created_at <= received_at + 900 &&
  ev.tags.every((t) => typeof t[0] === "string" && /^[A-Za-z]$/.test(t[0]) && typeof t[1] === "string" && t[1].length > 0) &&
  ev.tags.some((t) => t[0] === "w" && t[1].includes(".")) &&
  ev.tags.some((t) => t[0] === "j") && ev.tags.some((t) => t[0] === "v") &&
  ev.tags.some((t) => t[0] === "c" && Buffer.byteLength(t[1]) <= 64) &&
  // `n` may be absent on project.* types and on cost.recorded (its node is optional)
  (((w) => w.startsWith("project.") || w === "cost.recorded")(ev.tags.find((t) => t[0] === "w")[1]) || ev.tags.some((t) => t[0] === "n")) &&
  canonical(ev.content);

// the top-level fields each type defines; a key outside the list is `unknown_field`
const fieldsDoc = JSON.parse(readFileSync(new URL("./content-fields.json", import.meta.url), "utf8"));
const fieldTable = fieldsDoc.types;
// the keys of the `source` provenance object, and its `via` values
const sourceFields = fieldsDoc.source_fields;
const VIA = ["webhook", "poll", "reconcile"];
const sourceOf = (ev) => { const c = JSON.parse(ev.content); return c && typeof c.source === "object" && c.source !== null && !Array.isArray(c.source) ? c.source : undefined; };
const unknownSourceFields = (ev) => { const s = sourceOf(ev); return s ? Object.keys(s).filter((k) => !sourceFields.includes(k)).sort() : []; };
const typeOf = (ev) => ev.tags.find((t) => t[0] === "w")?.[1];
const unknownFields = (ev) => { const allowed = fieldTable[typeOf(ev)]; return allowed ? Object.keys(JSON.parse(ev.content)).filter((k) => !allowed.includes(k)).sort() : []; };
const INDEX_TAGS = new Set(["w", "n", "j", "c", "v", "e", "p"]);

const log = lines("log-0.2.jsonl").filter((l) => l.event);
const keys = new Set(), types = new Set();
const newerMinorTypes = [], newerMinorFields = [];
let unknownTagEvents = 0;
let withSource = 0, withStatus = 0;
for (const { seq, received_at, event } of log) {
  const src = sourceOf(event);
  if (src) {
    withSource++;
    const c = JSON.parse(event.content);
    ok((fieldTable[typeOf(event)] ?? []).includes("source"), `seq ${seq}: source on ${typeOf(event)}, a type that does not define it`);
    ok(unknownSourceFields(event).length === 0, `seq ${seq}: source carries keys outside source_fields: [${unknownSourceFields(event)}]`);
    ok(typeof src.system === "string" && src.system !== "" && src.system === c.system, `seq ${seq}: source.system ${src.system} is not the payload's system ${c.system}`);
    ok(src.via === undefined || VIA.includes(src.via), `seq ${seq}: source.via ${src.via}`);
  }
  if (typeof JSON.parse(event.content).external_status === "string") withStatus++;
  ok(crypto(event), `seq ${seq}: id/sig do not verify under nostr-tools`);
  ok(shape(event, received_at), `seq ${seq}: envelope shape (kind 7411, w tag, single-letter tags, canonical content, skew)`);
  keys.add(event.pubkey);
  types.add(event.tags.find((t) => t[0] === "w")[1]);
  if (!fieldTable[typeOf(event)]) newerMinorTypes.push(seq);
  if (unknownFields(event).length) newerMinorFields.push(seq);
  if (event.tags.some((t) => !INDEX_TAGS.has(t[0]))) unknownTagEvents++;
  const t = { ...event, content: event.content.slice(0, -1) + (event.content.endsWith("}") ? "]" : "}") };
  ok(getEventHash(t) !== t.id && !verifyEvent({ ...t }), `seq ${seq}: content tamper wrongly accepted`);
  const s = { ...event, sig: event.sig.slice(0, -1) + (event.sig.endsWith("0") ? "1" : "0") };
  ok(!verifyEvent({ ...s }), `seq ${seq}: sig tamper wrongly accepted`);
}
console.log(`positive: ${log.length} events, ${keys.size} keys, ${types.size} types: ids + sigs verified by nostr-tools, ${log.length * 2} one-byte tampers rejected`);
// fixtures/README.md: only the newer-minor events carry what a service with the field check
// refuses — one unknown type (seq 214) and the three probes with unknown top-level fields (213,
// 215, 216)
ok(JSON.stringify(newerMinorTypes) === "[214]", `events of an unknown type: [${newerMinorTypes}], the fixture documents [214]`);
ok(JSON.stringify(newerMinorFields) === "[213,215,216]", `events with unknown top-level fields: [${newerMinorFields}], the fixture documents [213,215,216]`);
ok(unknownTagEvents >= 1, "no accepted event carries an unknown tag (unknown tags are ignored)");
console.log(`field check: ${log.length - newerMinorTypes.length - newerMinorFields.length} events use only their type's top-level fields, ${newerMinorFields.length} newer-minor probes carry unknown fields, ${unknownTagEvents} accepted event(s) carry an unknown tag`);
ok(withSource >= 3 && withStatus >= 2, `provenance: ${withSource} accepted events carry source, ${withStatus} carry external_status (the fixture has at least 3 and 2)`);
console.log(`provenance: ${withSource} accepted events carry a source object (keys, system and via agree with the table), ${withStatus} carry external_status`);

// an accepted gate.cleared signed by an agent key (registry.json) is the claimant's
// `wait_ended` clear of a `job:<jobId>/<wait name>` gate; the narrow rule's refusals are negatives
const regDoc = JSON.parse(readFileSync(`${dir}/registry.json`, "utf8"));
const JOB_REF = /^job:[^/]+\/.+$/;
let agentClears = 0, needsInput = 0, blockedReleases = 0;
for (const { seq, event } of log) {
  const c = JSON.parse(event.content);
  if (typeOf(event) === "claim.released" && c.reason === "needs_input") needsInput++;
  if (typeOf(event) === "claim.released" && c.reason === "blocked") blockedReleases++;
  if (typeOf(event) !== "gate.cleared" || regDoc.actors[event.pubkey]?.role !== "agent") continue;
  agentClears++;
  ok(c.reason === "wait_ended" && typeof c.ref === "string" && JOB_REF.test(c.ref), `seq ${seq}: an agent's gate.cleared outside the narrow rule (reason wait_ended, a job: gate)`);
}
ok(agentClears >= 1 && needsInput >= 1, `needs_input: ${agentClears} claimant wait_ended clears, ${needsInput} needs_input releases (the fixture has at least one of each)`);
// blocked releases move an open, ungated node to blocked with no gate (the fold replays them)
ok(blockedReleases >= 4, `blocked: ${blockedReleases} blocked releases (the fixture has at least 4: I12 and the blocked-release section)`);

const negs = lines("negative-events.jsonl").filter((l) => l.event);
let cryptoInvalid = 0;
let unknownFieldNegs = 0, provenanceNegs = 0;
for (const n of negs) {
  const us = unknownSourceFields(n.event);
  if (us.length) {
    provenanceNegs++;
    ok(n.expect === "invalid_value", `negative "${n.label}": unknown source keys [${us}] must be invalid_value, the fixture says ${n.expect}`);
    ok(JSON.stringify(us) === JSON.stringify(n.detail?.source?.unknown_fields ?? []), `negative "${n.label}": unknown source keys [${us}] here, [${n.detail?.source?.unknown_fields}] in the fixture`);
  }
  const valid = crypto(n.event);
  if (!n.crypto_valid) cryptoInvalid++;
  ok(valid === n.crypto_valid, `negative "${n.label}" (${n.expect}): nostr-tools crypto ${valid ? "passes" : "fails"}, fixture says crypto_valid=${n.crypto_valid}`);
  if (n.expect === "unknown_field") {
    unknownFieldNegs++;
    const u = unknownFields(n.event);
    ok(valid && shape(n.event, n.received_at) && u.length > 0, `negative "${n.label}": the TypeScript table finds no unknown top-level field`);
    ok(JSON.stringify(u) === JSON.stringify(n.detail?.fields ?? []), `negative "${n.label}": unknown fields [${u}] here, [${n.detail?.fields}] in the fixture`);
  }
}
ok(unknownFieldNegs >= 1, "no unknown_field negative in the fixture (the field check)");
ok(provenanceNegs >= 1, "no negative with unknown source keys in the fixture (provenance)");
const narrowNegs = negs.filter((n) => typeOf(n.event) === "gate.cleared" && ["role_not_allowed", "not_claimant", "no_live_claim"].includes(n.expect) && JSON.parse(n.event.content).reason === "wait_ended").length;
ok(narrowNegs >= 4, `needs_input: ${narrowNegs} wait_ended clears refused by the narrow rule (the fixture has at least 4)`);
console.log(`needs_input: ${needsInput} needs_input releases, ${agentClears} claimant wait_ended clear(s) of a job: gate, ${narrowNegs} refused wait_ended clears`);
console.log(`blocked: ${blockedReleases} blocked releases`);
console.log(`negative: ${negs.length} cases; ${cryptoInvalid} crypto-invalid fail in nostr-tools, ${negs.length - cryptoInvalid} policy-only cases pass crypto as expected; ${unknownFieldNegs} unknown_field cases agree with the TypeScript field table`);

const reg = JSON.parse(readFileSync(`${dir}/registry.json`, "utf8"));
for (const k of keys) ok(reg.actors[k] !== undefined || reg.seeds.some((s) => s.pubkey === k), `key ${k} is not in registry.json (nor a documented seed)`);

console.log(fail === 0 ? `ALL PASS (${pass} checks)` : `${fail} FAILURES`);
process.exit(fail === 0 ? 0 : 1);

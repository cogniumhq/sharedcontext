// The reverse check: events signed by nostr-tools (finalizeEvent) that the Rust side must accept.
// Writes <out>/nostr-tools-signed.jsonl: {expect, note, event}. Keys: secret = sha256(seed) = the
// fixture's throwaway keys (so the Rust Log finds them in the registry), plus one random key.
// Usage: node sign-events.mjs <out_dir>   (the nostr-tools test in tests/work/acceptance.rs runs this into a temp dir)
import { writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { finalizeEvent, generateSecretKey, verifyEvent } from "nostr-tools/pure";

const out = process.argv[2] ?? "out";
mkdirSync(out, { recursive: true });
const T0 = 1761300000;
const PJ = "pj_01JBEXAMPLE00000000000001";
const sortKeys = (v) => Array.isArray(v) ? v.map(sortKeys) : (v && typeof v === "object") ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])])) : v;
const canon = (o) => JSON.stringify(sortKeys(o));
const seeded = (seed) => new Uint8Array(createHash("sha256").update(seed).digest());
const skPerson = seeded("wg-fixture-reviewer-b");
const skAgentA = seeded("wg-fixture-agent-alpha");
const skRandom = generateSecretKey();
const mk = (sk, type, node, cid, content, extra = []) => finalizeEvent({ kind: 7411, created_at: T0 + 5, tags: [["w", type], ...(node ? [["n", node]] : []), ["j", PJ], ["c", cid], ["v", "1"], ...extra], content: canon(content) }, sk);
const node = "tk_01JB000000000000000000013"; // I10 in the fixture (open at the end)
const o = [];
o.push({ expect: "accepted", note: "person working note signed by nostr-tools (unicode)", event: mk(skPerson, "note.added", node, "JS00001", { layer: "working", text: "signed in JS — ünïcödé 😀" }) });
// an unknown top-level field is refused, an unknown tag is ignored
o.push({ expect: "unknown_field", note: "unknown top-level field in a JS-signed event", event: mk(skPerson, "note.added", node, "JS00008", { layer: "working", text: "extra field", n: 3 }) });
o.push({ expect: "accepted", note: "unknown single-letter tag in a JS-signed event", event: mk(skPerson, "note.added", node, "JS00009", { layer: "working", text: "tagged in JS" }, [["t", "js"]]) });
o.push({ expect: "accepted", note: "agent-alpha pins with nostr-tools", event: mk(skAgentA, "context.pinned", node, "JS00002", { text: "js pin" }) });
o.push({ expect: "done_requires_evidence", note: "person signs an evidence close", event: mk(skPerson, "node.closed", node, "JS00003", { outcome: "done", evidence: { run_id: "r", covered: [] } }) });
o.push({ expect: "unknown_actor", note: "random unregistered key, valid crypto", event: mk(skRandom, "note.added", node, "JS00004", { layer: "working", text: "who am I" }) });
o.push({ expect: "content_not_canonical", note: "unsorted keys in a JS-signed event", event: finalizeEvent({ kind: 7411, created_at: T0 + 5, tags: [["w", "note.added"], ["n", node], ["j", PJ], ["c", "JS00005"], ["v", "1"]], content: JSON.stringify({ text: "b first", layer: "working" }) }, skPerson) });
o.push({ expect: "wrong_kind", note: "JS-signed with the old kind 7400", event: finalizeEvent({ kind: 7400, created_at: T0 + 5, tags: [["w", "note.added"], ["n", node], ["j", PJ], ["c", "JS00006"], ["v", "1"]], content: canon({ layer: "working", text: "x" }) }, skPerson) });
o.push({ expect: "bad_signature", note: "JS-signed, then sig tampered", event: (() => { const e = mk(skPerson, "note.added", node, "JS00007", { layer: "working", text: "t" }); return { ...e, sig: e.sig.slice(0, -1) + (e.sig.endsWith("0") ? "1" : "0") }; })() });
for (const x of o) if (x.expect !== "bad_signature" && !verifyEvent({ ...x.event })) throw new Error("self-check failed: " + x.note);
writeFileSync(`${out}/nostr-tools-signed.jsonl`, o.map((x) => JSON.stringify(x)).join("\n") + "\n");
console.log(`wrote ${o.length} nostr-tools-signed events to ${out}/nostr-tools-signed.jsonl`);

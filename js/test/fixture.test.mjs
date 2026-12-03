// Agreement with the Rust core on the core's own fixture log (crates/sharedcontext/fixtures/),
// written and signed by the core: every event's content is the package's canonical JSON of itself,
// every id recomputes from the event's fields, every event rebuilds from its parts through
// eventTemplate to the same bytes, and the envelope check answers what the core answered.
import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";
import { canonicalContent, eventId, eventTemplate, isCanonicalContent, serializeNip01, signEvent, verifyEvent, verifyShape } from "../dist/index.js";
import { CRATE, jsonl } from "./paths.mjs";

const [header, ...rows] = jsonl(join(CRATE, "fixtures", "log-0.2.jsonl"));
const [, ...negatives] = jsonl(join(CRATE, "fixtures", "negative-events.jsonl"));

test("the fixture log is all there", () => {
  assert.equal(rows.length, header.events);
  assert.ok(rows.length > 300);
});

test("content: the package's canonical JSON is the core's, byte for byte", () => {
  for (const { seq, event } of rows) {
    assert.ok(isCanonicalContent(event.content), `seq ${seq}`);
    assert.equal(canonicalContent(JSON.parse(event.content)), event.content, `seq ${seq}`);
  }
});

test("ids: every event's id recomputes from its fields", async () => {
  for (const { seq, event } of rows) assert.equal(await eventId(event), event.id, `seq ${seq}`);
});

test("templates: every event rebuilds from its parts to the same body and id", async () => {
  for (const { seq, event } of rows) {
    const tag = (n) => event.tags.find((t) => t[0] === n)?.[1];
    const standard = new Set(["w", "n", "j", "c", "v"]);
    const t = eventTemplate({
      pubkey: event.pubkey,
      createdAt: event.created_at,
      type: tag("w"),
      node: tag("n"),
      project: tag("j"),
      clientId: tag("c"),
      tags: event.tags.filter((x) => !standard.has(x[0])),
      content: JSON.parse(event.content),
    });
    const { id, sig, ...body } = event;
    assert.deepEqual(t, body, `seq ${seq}`);
    assert.equal(serializeNip01(t), serializeNip01(event));
    assert.equal(await eventId(t), id, `seq ${seq}`);
  }
});

test("the envelope check passes every logged event", async () => {
  for (const { seq, received_at, event } of rows) assert.equal(await verifyEvent(event, { receivedAt: received_at }), null, `seq ${seq}`);
});

test("the envelope check refuses each negative the core refused at the envelope, with the core's reason", async () => {
  // bad_signature needs a BIP-340 verifier, which this package leaves to the caller
  const envelope = new Set(["bad_id", "malformed", "missing_tag", "bad_tag", "content_not_canonical", "future_timestamp", "wrong_kind"]);
  let n = 0;
  for (const neg of negatives) {
    const got = await verifyEvent(neg.event, { receivedAt: neg.received_at });
    if (envelope.has(neg.expect) && neg.label !== "handoff without p tag") {
      assert.equal(got, neg.expect, neg.label);
      n++;
    } else if (neg.crypto_valid && neg.expect !== "bad_signature") {
      assert.equal(got, null, `${neg.label}: the core refused it past the envelope (${neg.expect})`);
    }
  }
  assert.ok(n >= 8, `${n} envelope negatives`);
});

test("verifyShape: the rules one by one", () => {
  const base = rows.find((r) => r.event.tags[0][1] === "node.created").event;
  const withTags = (tags) => ({ ...base, tags });
  assert.equal(verifyShape(base), null);
  assert.equal(verifyShape({ ...base, kind: 1 }), "wrong_kind");
  assert.equal(verifyShape(base, base.created_at - 901), "future_timestamp");
  assert.equal(verifyShape(base, base.created_at - 900), null);
  assert.equal(verifyShape(withTags([...base.tags, ["xx", "y"]])), "bad_tag");
  assert.equal(verifyShape(withTags([...base.tags, ["x", ""]])), "bad_tag");
  assert.equal(verifyShape(withTags([...base.tags, []])), "bad_tag");
  assert.equal(verifyShape(withTags(base.tags.filter((t) => t[0] !== "n"))), "missing_tag");
  assert.equal(verifyShape(withTags(base.tags.map((t) => (t[0] === "w" ? ["w", "nodecreated"] : t)))), "bad_tag");
  assert.equal(verifyShape(withTags(base.tags.map((t) => (t[0] === "c" ? ["c", "é".repeat(33)] : t)))), "bad_tag");
  assert.equal(verifyShape(withTags(base.tags.map((t) => (t[0] === "c" ? ["c", "é".repeat(32)] : t)))), null);
  assert.equal(verifyShape({ ...base, content: base.content.replace(":", ": ") }), "content_not_canonical");
  const cost = { ...base, tags: [["w", "cost.recorded"], ["j", "pj_x"], ["c", "c1"], ["v", "1"]] };
  assert.equal(verifyShape(cost), null, "cost.recorded may leave out n");
});

test("eventTemplate refuses what the envelope would", () => {
  const ok = { pubkey: "ab".repeat(32), createdAt: 1, type: "node.created", project: "pj_x", clientId: "c1", node: "tk_1", content: { kind: "task" } };
  assert.ok(eventTemplate(ok));
  assert.throws(() => eventTemplate({ ...ok, clientId: "" }), /bad_tag/);
  assert.throws(() => eventTemplate({ ...ok, clientId: "x".repeat(65) }), /bad_tag/);
  assert.throws(() => eventTemplate({ ...ok, type: "nodecreated" }), /bad_tag/);
  assert.throws(() => eventTemplate({ ...ok, node: undefined }), /missing_tag/);
  assert.throws(() => eventTemplate({ ...ok, tags: [["ee", "x"]] }), /bad_tag/);
  assert.throws(() => eventTemplate({ ...ok, content: { n: 2 ** 53 } }), /bigint/);
  assert.ok(eventTemplate({ ...ok, type: "project.created", node: undefined }));
});

test("signEvent: the signer answers this template, or the write stops", async () => {
  const { event } = rows[5];
  const { id, sig, ...template } = event;
  const signer = { pubkey: event.pubkey, sign: async () => event };
  assert.deepEqual(await signEvent(signer, template), event);
  await assert.rejects(signEvent({ ...signer, pubkey: "00".repeat(32) }, template), /another key/);
  await assert.rejects(signEvent({ ...signer, sign: async () => rows[6].event }, template), /another event/);
  await assert.rejects(signEvent({ ...signer, sign: async () => ({ ...event, sig: "" }) }, template), /no BIP-340/);
});

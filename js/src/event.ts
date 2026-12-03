// The signed envelope: a NIP-01 event of kind 7411. This module builds the unsigned template,
// computes its id and checks an event's shape as the core does (`signed::Event::verify_shape`).
// It never holds a key: signing goes through a `SharedcontextSigner`, and the BIP-340 signature
// itself is not verified here (use any NIP-01 library for that; the core verifies every event).

import { CanonicalJsonError, canonicalContent, isCanonicalContent, isWellFormed, utf8, utf8Length } from "./canonical.js";
import { CLIENT_ID_MAX, FUTURE_SKEW_S, SCHEMA_MAJOR, TICKET_KIND, TYPE_TAG } from "./constants.js";
import type { ContentByType, EventType } from "./generated/content.js";
import type { EnvelopeReason } from "./reasons.js";

/** The unsigned NIP-01 body: what a signer signs. */
export interface EventTemplate {
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
}

/** A signed event: the template with its NIP-01 `id` and BIP-340 `sig`. */
export interface SignedEvent extends EventTemplate {
  id: string;
  sig: string;
}

/** An event as the log stores and serves it (`stored-event.schema.json`). */
export interface StoredEvent {
  seq: number;
  received_at: number;
  policy_version: string;
  event: SignedEvent;
}

/**
 * Signs a template as one key. The package never holds keys: the caller's signer (a remote signer,
 * a NIP-46 bunker, a local key in a test) answers the signed event.
 */
export interface SharedcontextSigner {
  /** The x-only public key, 64 lowercase hex characters. */
  readonly pubkey: string;
  sign(template: EventTemplate): Promise<SignedEvent>;
}

/** NIP-01 serialization: `[0, pubkey, created_at, kind, tags, content]`, compact. */
export function serializeNip01(t: EventTemplate): string {
  return JSON.stringify([0, t.pubkey, t.created_at, t.kind, t.tags, t.content]);
}

const HEX = "0123456789abcdef";

function hex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += HEX[b >> 4]! + HEX[b & 15]!;
  return s;
}

/** sha256 of the UTF-8 bytes of `s`, as lowercase hex (Web Crypto: Node 20+, browsers, Workers). */
export async function sha256Hex(s: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(s))));
}

/** The NIP-01 id: sha256 of the serialization, lowercase hex. */
export function eventId(t: EventTemplate): Promise<string> {
  return sha256Hex(serializeNip01(t));
}

/** Types that may leave out the `n` tag: every `project.*` type, and `cost.recorded` (`signed::node_tag_optional`). */
export function nodeTagOptional(type: string): boolean {
  return type.startsWith("project.") || type === "cost.recorded";
}

/** What `eventTemplate` takes. */
export interface TemplateInput<T extends string = string> {
  pubkey: string;
  /** Unix seconds. */
  createdAt: number;
  /** The event type (`w` tag), such as `node.created`. */
  type: T;
  /** The project id (`j` tag). */
  project: string;
  /**
   * The client id (`c` tag), 1 to `CLIENT_ID_MAX` UTF-8 bytes, which makes the write idempotent: an
   * exact resend answers the first append, and a different event on the same `(pubkey, c)` is
   * refused as `duplicate`.
   */
  clientId: string;
  /** The node (`n` tag); required unless `nodeTagOptional(type)`. */
  node?: string;
  /** More tags after the standard ones, such as `["e", <event id>]` or `["p", <pubkey>]`. */
  tags?: readonly (readonly string[])[];
  /**
   * The content; written as canonical JSON, `undefined` fields left out. For a type of
   * content.schema.json its fields are typed; fields of a later minor behind a policy switch (node
   * fields, the execution vocabulary) may be added, and the log decides whether it takes them.
   */
  content: T extends EventType ? ContentByType[T] & { readonly [key: string]: unknown } : { readonly [key: string]: unknown };
}

/** A template input the core would refuse whatever its state. */
export class TemplateError extends Error {
  constructor(
    readonly reason: EnvelopeReason,
    message: string,
  ) {
    super(`${reason}: ${message}`);
    this.name = "TemplateError";
  }
}

function tagError(t: readonly string[]): string | null {
  const name = t[0];
  if (name === undefined || name.length !== 1 || !/^[A-Za-z]$/.test(name)) return "a tag's name must be one ASCII letter";
  if (t.length < 2 || t[1] === "") return `tag ${name} needs a non-empty value`;
  return null;
}

/**
 * The unsigned event, with its tags in the order the core writes them: `w`, `n`, `j`, `c`, `v`,
 * then `tags`. Content is canonical JSON. Throws `TemplateError` for what the envelope check would
 * refuse (a type without a dot, a missing node, a client id out of bounds, a bad tag) and
 * `CanonicalJsonError` for content that is not JSON the core reads back.
 */
export function eventTemplate<T extends string>(i: TemplateInput<T>): EventTemplate {
  if (!i.type.includes(".")) throw new TemplateError("bad_tag", `the type ${JSON.stringify(i.type)} has no dot`);
  const cBytes = utf8Length(i.clientId);
  if (cBytes === 0 || cBytes > CLIENT_ID_MAX) throw new TemplateError("bad_tag", `the client id must be 1 to ${CLIENT_ID_MAX} UTF-8 bytes`);
  if (!i.project) throw new TemplateError("missing_tag", "the project (j tag) is required");
  if (!i.node && !nodeTagOptional(i.type)) throw new TemplateError("missing_tag", `a ${i.type} event names its node (n tag)`);
  if (!Number.isSafeInteger(i.createdAt) || i.createdAt < 0) throw new TemplateError("malformed", "createdAt must be unix seconds");
  const tags: string[][] = [[TYPE_TAG, i.type]];
  if (i.node) tags.push(["n", i.node]);
  tags.push(["j", i.project], ["c", i.clientId], ["v", SCHEMA_MAJOR]);
  for (const t of i.tags ?? []) tags.push([...t]);
  for (const t of tags) {
    const e = tagError(t);
    if (e) throw new TemplateError("bad_tag", e);
    if (!t.every(isWellFormed)) throw new TemplateError("malformed", "a tag value has a lone surrogate");
  }
  if (!isWellFormed(i.pubkey)) throw new TemplateError("malformed", "the pubkey has a lone surrogate");
  return { pubkey: i.pubkey, created_at: i.createdAt, kind: TICKET_KIND, tags, content: canonicalContent(i.content) };
}

export { CanonicalJsonError };

const FIELDS = ["id", "pubkey", "created_at", "kind", "tags", "content", "sig"];

/** The event has the seven NIP-01 fields and no other, each of the type the core parses. */
function wellFormed(e: unknown): e is SignedEvent {
  if (e === null || typeof e !== "object" || Array.isArray(e)) return false;
  const o = e as Record<string, unknown>;
  const keys = Object.keys(o);
  if (keys.length !== FIELDS.length || !FIELDS.every((f) => f in o)) return false;
  const str = (v: unknown) => typeof v === "string" && isWellFormed(v);
  return (
    str(o.id) &&
    str(o.pubkey) &&
    str(o.content) &&
    str(o.sig) &&
    Number.isSafeInteger(o.created_at) &&
    (o.created_at as number) >= 0 &&
    Number.isInteger(o.kind) &&
    (o.kind as number) >= 0 &&
    (o.kind as number) <= 0xffffffff &&
    Array.isArray(o.tags) &&
    o.tags.every((t) => Array.isArray(t) && t.every(str))
  );
}

function firstTag(tags: readonly string[][], name: string): string | undefined {
  return tags.find((t) => t[0] === name)?.[1];
}

/**
 * The core's envelope rules for an event already parsed (`Event::verify_shape`): kind 7411;
 * `created_at` at most `FUTURE_SKEW_S` after `receivedAt` (only when it is given); every tag name
 * one ASCII letter with a non-empty value; `w` (with a dot), `j`, `n` (unless the type may omit it),
 * `v` and `c` (at most `CLIENT_ID_MAX` bytes) present; canonical content. Null when it passes.
 */
export function verifyShape(e: EventTemplate, receivedAt?: number): EnvelopeReason | null {
  if (e.kind !== TICKET_KIND) return "wrong_kind";
  if (receivedAt !== undefined && e.created_at > receivedAt + FUTURE_SKEW_S) return "future_timestamp";
  for (const t of e.tags) if (tagError(t)) return "bad_tag";
  const w = firstTag(e.tags, TYPE_TAG);
  if (w === undefined) return "missing_tag";
  if (!w.includes(".")) return "bad_tag";
  if (firstTag(e.tags, "j") === undefined) return "missing_tag";
  if (!nodeTagOptional(w) && firstTag(e.tags, "n") === undefined) return "missing_tag";
  if (firstTag(e.tags, "v") === undefined) return "missing_tag";
  const c = firstTag(e.tags, "c");
  if (c === undefined) return "missing_tag";
  if (utf8Length(c) > CLIENT_ID_MAX) return "bad_tag";
  if (!isCanonicalContent(e.content)) return "content_not_canonical";
  return null;
}

/**
 * The core's stateless check of one event, in its order, without the signature: the NIP-01 shape
 * (`malformed`), the id (`bad_id`), then `verifyShape`. Null when it passes. A passing event can
 * still carry a bad signature (`bad_signature`) and can still be refused by the log's state and
 * policy rules.
 */
export async function verifyEvent(e: unknown, opts: { receivedAt?: number } = {}): Promise<EnvelopeReason | null> {
  if (!wellFormed(e)) return "malformed";
  if ((await eventId(e)) !== e.id) return "bad_id";
  return verifyShape(e, opts.receivedAt);
}

/**
 * Sign a template with `signer`, and check that the signer answered this template: the same key,
 * fields and id. The signature itself is the signer's.
 */
export async function signEvent(signer: SharedcontextSigner, template: EventTemplate): Promise<SignedEvent> {
  if (template.pubkey !== signer.pubkey) throw new Error("the template names another key than the signer's");
  const signed = await signer.sign(template);
  const same =
    signed.pubkey === template.pubkey &&
    signed.created_at === template.created_at &&
    signed.kind === template.kind &&
    signed.content === template.content &&
    JSON.stringify(signed.tags) === JSON.stringify(template.tags);
  if (!same || signed.id !== (await eventId(template))) throw new Error("the signer answered another event than the template");
  if (typeof signed.sig !== "string" || !/^[0-9a-f]{128}$/.test(signed.sig)) throw new Error("the signer answered no BIP-340 signature");
  return { id: signed.id, pubkey: signed.pubkey, created_at: signed.created_at, kind: signed.kind, tags: signed.tags, content: signed.content, sig: signed.sig };
}

// Canonical JSON, as the Rust core writes and checks an event's content
// (`signed::canonical_content`, `signed::check_canonical_content`): a JSON object, compact, keys
// sorted by their UTF-8 bytes at every level, strings in serde_json's escaping (only `"`, `\` and
// the control characters are escaped, the rest is raw UTF-8), integers never written with a
// fraction or an exponent, and any other number written as serde_json writes an f64.

import { MAX_CONTENT_DEPTH } from "./constants.js";

/** A JSON value as this package reads and writes it. */
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/** A value `canonicalJson` takes: JSON, plus `bigint` for 64-bit integers and `undefined` fields (left out). */
export type JsonInput = null | boolean | number | bigint | string | readonly JsonInput[] | { readonly [key: string]: JsonInput | undefined };

/** A value `canonicalJson` cannot write as content the core accepts. */
export class CanonicalJsonError extends Error {
  constructor(
    readonly path: string,
    reason: string,
  ) {
    super(`${path}: ${reason}`);
    this.name = "CanonicalJsonError";
  }
}

const U64_MAX = 18446744073709551615n;
const I64_MIN = -9223372036854775808n;

/** The UTF-8 bytes of `s` (lone surrogates as U+FFFD, as a UTF-8 encoder does). */
export function utf8(s: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
        i++;
      }
    }
    if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd;
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return Uint8Array.from(out);
}

/** The length of `s` in UTF-8 bytes: what the core's byte bounds (`CLIENT_ID_MAX`, `MAX_BODY_BYTES`) count. */
export function utf8Length(s: string): number {
  return utf8(s).length;
}

/** No lone surrogate: the string has a UTF-8 form, as every Rust string does. */
export function isWellFormed(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (d < 0xdc00 || d > 0xdfff) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
}

/** Order two strings by their UTF-8 bytes (the same as by code points), as Rust orders `String`s. */
export function compareUtf8(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const x = a.codePointAt(i)!;
    const y = b.codePointAt(j)!;
    if (x !== y) return x < y ? -1 : 1;
    i += x > 0xffff ? 2 : 1;
    j += y > 0xffff ? 2 : 1;
  }
  return i < a.length ? 1 : j < b.length ? -1 : 0;
}

/**
 * A non-integral number as serde_json writes an f64 (the shortest digits that read back, as
 * JavaScript's): plain from 1e-5 up, else `d.ddde-X`. JavaScript writes plain from 1e-6, so the one
 * decade between differs and is written here as serde_json does. A non-integral f64 is below 2^52,
 * so the large-number forms never arise.
 */
export function formatFloat(x: number): string {
  const exp = x.toExponential(); // shortest digits: `d.ddde±X`
  const kk = Number(exp.slice(exp.indexOf("e") + 1)) + 1; // the decimal point's position
  return kk > -5 ? String(x) : exp;
}

function writeString(s: string, path: string): string {
  if (!isWellFormed(s)) throw new CanonicalJsonError(path, "a string with a lone surrogate has no UTF-8 form");
  return JSON.stringify(s);
}

function write(v: unknown, path: string, depth: number): string {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean":
      return v ? "true" : "false";
    case "string":
      return writeString(v, path);
    case "number":
      if (!Number.isFinite(v)) throw new CanonicalJsonError(path, `${v} is not JSON`);
      if (!Number.isInteger(v)) return formatFloat(v);
      if (!Number.isSafeInteger(v)) throw new CanonicalJsonError(path, `${v} is past the integers JavaScript represents exactly: use a bigint`);
      return Object.is(v, -0) ? "0" : String(v);
    case "bigint":
      if (v < I64_MIN || v > U64_MAX) throw new CanonicalJsonError(path, `${v} is outside the 64-bit integers the core reads`);
      return v.toString();
    case "object": {
      if (depth >= MAX_CONTENT_DEPTH) throw new CanonicalJsonError(path, `nested deeper than ${MAX_CONTENT_DEPTH} levels`);
      if (Array.isArray(v)) {
        return `[${v
          .map((x, i) => {
            if (x === undefined) throw new CanonicalJsonError(`${path}[${i}]`, "undefined in an array");
            return write(x, `${path}[${i}]`, depth + 1);
          })
          .join(",")}]`;
      }
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) throw new CanonicalJsonError(path, "only plain objects, arrays and JSON scalars are content");
      const o = v as Record<string, unknown>;
      const keys = Object.keys(o)
        .filter((k) => o[k] !== undefined)
        .sort(compareUtf8);
      return `{${keys.map((k) => `${writeString(k, path)}:${write(o[k], `${path}.${k}`, depth + 1)}`).join(",")}}`;
    }
    default:
      throw new CanonicalJsonError(path, `a ${typeof v} is not JSON`);
  }
}

/**
 * Any JSON value in the core's canonical form: compact, keys sorted by UTF-8 bytes at every level,
 * object fields that are `undefined` left out. An integer `number` must be safe (a `bigint` gives
 * the rest of the core's 64-bit range); a non-integral one is written as the core writes an f64
 * (no sharedcontext/1 content field takes one, but the log keeps a later minor's). Throws `CanonicalJsonError` on anything the core
 * would not read back to the same bytes.
 */
export function canonicalJson(value: unknown): string {
  return write(value, "$", 0);
}

/** An event's content: `canonicalJson` of an object (the core takes nothing else as content). */
export function canonicalContent(content: object): string {
  if (content === null || typeof content !== "object" || Array.isArray(content)) throw new CanonicalJsonError("$", "content must be a JSON object");
  return write(content, "content", 0);
}

// ── the check ───────────────────────────────────────────────────────────────

const INTEGER = /^(?:0|-?[1-9][0-9]*)$/;
const NUMBER = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/;

/**
 * `text` is content the core accepts as canonical: a JSON object that it parses and writes back to
 * the same bytes. Integers are checked over the core's whole range (`-2^63` to `2^64 - 1`), not
 * JavaScript's. A number with a fraction or an exponent is refused when it is integral (`1.0`,
 * `1e3`), and otherwise must be written as the core writes it back. (The core reads decimals with
 * serde_json's default parser, which is not correctly rounded for every long fraction; for such a
 * number the two can disagree.)
 */
export function isCanonicalContent(text: string): boolean {
  if (typeof text !== "string" || !isWellFormed(text) || text[0] !== "{") return false;
  let pos = 0;
  const value = (depth: number): boolean => {
    const c = text[pos];
    if (c === "{" || c === "[") {
      if (depth >= MAX_CONTENT_DEPTH) return false;
      const close = c === "{" ? "}" : "]";
      pos++;
      if (text[pos] === close) {
        pos++;
        return true;
      }
      let last: string | null = null;
      for (;;) {
        if (c === "{") {
          const start = pos;
          if (!string()) return false;
          const key = JSON.parse(text.slice(start, pos)) as string;
          if (last !== null && compareUtf8(last, key) >= 0) return false; // unsorted or repeated
          last = key;
          if (text[pos] !== ":") return false;
          pos++;
        }
        if (!value(depth + 1)) return false;
        if (text[pos] === ",") pos++;
        else if (text[pos] === close) {
          pos++;
          return true;
        } else return false;
      }
    }
    if (c === '"') return string();
    for (const lit of ["true", "false", "null"]) {
      if (text.startsWith(lit, pos)) {
        pos += lit.length;
        return true;
      }
    }
    const m = /^-?[0-9][0-9.eE+-]*/.exec(text.slice(pos, pos + 40));
    if (!m) return false;
    if (INTEGER.test(m[0])) {
      const n = BigInt(m[0]);
      if (n < I64_MIN || n > U64_MAX) return false;
    } else {
      // the core reads any other number as an f64: refused when integral, else it must be written
      // as the core writes that f64 back
      const x = Number(m[0]);
      if (!NUMBER.test(m[0]) || !Number.isFinite(x) || Number.isInteger(x) || formatFloat(x) !== m[0]) return false;
    }
    pos += m[0].length;
    return true;
  };
  const string = (): boolean => {
    if (text[pos] !== '"') return false;
    let end = pos + 1;
    for (; end < text.length && text[end] !== '"'; end++) {
      if (text[end] === "\\") end++;
      else if (text.charCodeAt(end) < 0x20) return false;
    }
    if (end >= text.length) return false;
    const raw = text.slice(pos, end + 1);
    let decoded: unknown;
    try {
      decoded = JSON.parse(raw);
    } catch {
      return false;
    }
    if (typeof decoded !== "string" || !isWellFormed(decoded) || JSON.stringify(decoded) !== raw) return false;
    pos = end + 1;
    return true;
  };
  return value(0) && pos === text.length;
}

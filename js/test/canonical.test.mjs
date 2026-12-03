// Canonical JSON and the content check, on the rules of signed::check_canonical_content.
import assert from "node:assert/strict";
import { test } from "node:test";
import { CanonicalJsonError, canonicalContent, canonicalJson, compareUtf8, formatFloat, isCanonicalContent, utf8Length } from "../dist/index.js";

test("keys sorted by UTF-8 bytes at every level, compact", () => {
  assert.equal(canonicalJson({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: null } }), '{"a":{"c":null,"d":[3,{"y":2,"z":1}]},"b":1}');
  // U+FF61 sorts before U+1F600 by bytes (EF.. < F0..), after it by UTF-16 code units (FF61 > D83D)
  const k1 = "｡";
  const k2 = "\u{1f600}";
  assert.ok(compareUtf8(k1, k2) < 0);
  assert.ok(k1 > k2, "JavaScript's own order differs here");
  assert.equal(canonicalJson({ [k2]: 1, [k1]: 2 }), `{"${k1}":2,"${k2}":1}`);
  assert.ok(isCanonicalContent(`{"${k1}":2,"${k2}":1}`));
  assert.ok(!isCanonicalContent(`{"${k2}":1,"${k1}":2}`));
  assert.ok(compareUtf8("a", "ab") < 0 && compareUtf8("ab", "a") > 0 && compareUtf8("x", "x") === 0);
});

test("strings in serde_json's escaping: raw UTF-8, short escapes, lower-case \\u00XX", () => {
  const s = 'é "q" \\ \n\t\r\b\f \u0001 \u007f /';
  const out = canonicalJson({ s });
  assert.equal(out, '{"s":"é \\"q\\" \\\\ \\n\\t\\r\\b\\f \\u0001 \u007f /"}');
  assert.ok(isCanonicalContent(out));
  for (const bad of ['{"s":"\\u00e9"}', '{"s":"\\/"}', '{"s":"\\u0041"}', '{"s":"\\U0001"}', '{"s":"\\u001F"}']) assert.ok(!isCanonicalContent(bad), bad);
  assert.throws(() => canonicalJson({ s: "\ud800" }), CanonicalJsonError);
  assert.ok(!isCanonicalContent('{"s":"\\ud800"}'), "a lone surrogate escape (the core's parser refuses it)");
  assert.ok(isCanonicalContent('{"s":"\u{1f600}"}'));
});

test("integers over the core's 64-bit range, never with a fraction or an exponent", () => {
  assert.equal(canonicalJson({ a: -0, b: 9007199254740991 }), '{"a":0,"b":9007199254740991}');
  assert.equal(canonicalJson({ big: 18446744073709551615n, neg: -9223372036854775808n }), '{"big":18446744073709551615,"neg":-9223372036854775808}');
  assert.throws(() => canonicalJson({ n: 18446744073709551616n }), CanonicalJsonError);
  assert.throws(() => canonicalJson({ n: -9223372036854775809n }), CanonicalJsonError);
  for (const n of [2 ** 53, NaN, Infinity]) assert.throws(() => canonicalJson({ n }), CanonicalJsonError, String(n));
  assert.ok(isCanonicalContent('{"n":18446744073709551615}'));
  assert.ok(isCanonicalContent('{"n":-9223372036854775808}'));
  for (const bad of ['{"n":18446744073709551616}', '{"n":-9223372036854775809}', '{"n":-0}', '{"n":01}', '{"n":1.0}', '{"n":1e3}', '{"n":1E-7}', '{"n":+1}']) {
    assert.ok(!isCanonicalContent(bad), bad);
  }
});

test("a non-integral number is written as serde_json writes an f64", () => {
  // serde_json: shortest digits, plain for a decimal exponent from -5 to 15, else d.ddde-X
  const cases = [
    [0.5, "0.5"],
    [-0.25, "-0.25"],
    [123.456, "123.456"],
    [1 / 3, "0.3333333333333333"],
    [0.000015, "0.000015"],
    [0.0000015, "1.5e-6"],
    [1e-7, "1e-7"],
    [-2.5e-300, "-2.5e-300"],
    [4503599627370495.5, "4503599627370495.5"],
  ];
  for (const [x, text] of cases) {
    assert.equal(formatFloat(x), text);
    assert.equal(canonicalJson({ x }), `{"x":${text}}`);
    assert.ok(isCanonicalContent(`{"x":${text}}`), text);
  }
  assert.equal(String(0.0000015), "0.0000015", "JavaScript's own form differs in that decade");
  for (const bad of ['{"x":0.0000015}', '{"x":1.50}', '{"x":0.50}', '{"x":5e-1}', '{"x":1.5e-06}', '{"x":.5}']) assert.ok(!isCanonicalContent(bad), bad);
});

test("only a compact object, no repeated keys, nesting up to 127 levels", () => {
  for (const bad of ['{"a": 1}', '{ "a":1}', '{"a":1} ', "[]", '"x"', "null", '{"a":1,"a":1}', '{"b":1,"a":2}', "{", '{"a":tru}', '{"a":1,}', ""]) {
    assert.ok(!isCanonicalContent(bad), JSON.stringify(bad));
  }
  assert.ok(isCanonicalContent("{}"));
  assert.ok(isCanonicalContent('{"a":[true,false,null,"x",{}],"b":[]}'));
  const nest = (n) => (n === 1 ? {} : { a: nest(n - 1) });
  assert.ok(isCanonicalContent(canonicalJson(nest(127))));
  assert.ok(!isCanonicalContent(`${'{"a":'.repeat(127)}{}${"}".repeat(127)}`), "128 levels");
  assert.throws(() => canonicalJson(nest(128)), CanonicalJsonError);
});

test("undefined fields are left out; anything else that is not JSON is refused", () => {
  assert.equal(canonicalContent({ a: undefined, b: "x" }), '{"b":"x"}');
  assert.throws(() => canonicalJson([undefined]), CanonicalJsonError);
  assert.throws(() => canonicalJson({ d: new Date(0) }), CanonicalJsonError);
  assert.throws(() => canonicalJson({ f: () => 1 }), CanonicalJsonError);
  assert.throws(() => canonicalContent([]), CanonicalJsonError);
  assert.equal(canonicalJson(JSON.parse('{"__proto__":{"x":1}}')), '{"__proto__":{"x":1}}');
});

test("byte lengths count UTF-8", () => {
  assert.equal(utf8Length("é"), 2);
  assert.equal(utf8Length("\u{1f600}"), 4);
  assert.equal(utf8Length("a".repeat(64)), 64);
});

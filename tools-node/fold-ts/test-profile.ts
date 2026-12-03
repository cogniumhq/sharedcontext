// The policy's profile label, read by the rule the Rust reader applies
// (sharedcontext::work::policy, `the_profile_label`). The default policy carries none.
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { profileOf, MAX_PROFILE_LEN } from "./fold.ts";

const policy = JSON.parse(readFileSync(new URL("../../crates/sharedcontext/policy/default-policy.json", import.meta.url).pathname, "utf8"));
assert.equal(profileOf(policy), null, "the default policy has no label");
assert.equal(profileOf({ ...policy, profile: "sharedcontext/1.6" }), "sharedcontext/1.6");
assert.equal(profileOf({ ...policy, profile: "x".repeat(MAX_PROFILE_LEN) }), "x".repeat(MAX_PROFILE_LEN));
for (const bad of ["", " sharedcontext/1.6", "a\tb", "x".repeat(MAX_PROFILE_LEN + 1), 16, null]) {
  assert.throws(() => profileOf({ ...policy, profile: bad }), /profile/, JSON.stringify(bad));
}
console.log("profile label: ok (6 refused, 2 accepted, default none)");

//! `sharedcontext/1.4`, estimate and attributes on nodes, behind the policy switch
//! `node_fields.enabled` (off by default).
//!
//! | Field | Shape | Written by |
//! |---|---|---|
//! | `estimate` | `S`, `M`, `L` or `XL` (a fixed list), or null: none, and in a patch, clear | the roles of the `native` owner |
//! | `attributes` | key → a string (≤ 256 characters), an integer (±(2^53 − 1)), a boolean, or a list of ≤ 32 strings; no object, no float | the roles of the `native` owner |
//!
//! Both are native-only: never written by an adapter or the system key (`field_not_owned`), and
//! never given an owner in `field_ownership` or `field_ownership_by_repo` (a policy load error).
//! The keys `attributes` may use are the policy's: `node_attributes` in the policy document
//! (key → `{type, values?}`), replaced whole by the last `project.policy_set` effective at the
//! event's seq whose `params` carry a `node_attributes` section (the steward's way to change them
//! on a running tenant).
//!
//! The log rules, checked at admission only and never again on a replay:
//!
//! | # | Rule | Refusal |
//! |---|---|---|
//! | NF1 | a writer outside the `native` owner's roles names `estimate` or a non-empty `attributes` on `node.created`, or either key in a `node.updated` patch | `field_not_owned` |
//! | NF2 | an attribute key the policy in force does not list | `invalid_value` |
//! | NF3 | a value that is not its key's type, or not among its `values` | `invalid_value` |
//! | NF4 | `node.updated.patch.attributes` merges one level: a value sets the key, null removes it (allowed for a key the policy no longer lists; a no-op when absent), a key not named is left; `patch.estimate` replaces, null clears | — |
//! | NF5 | policy load: a key not matching `^[a-z][a-z0-9_]{0,63}$`, more than 64 keys, `values` on an integer or boolean key, an empty `values`, a type outside the four, or either field in a field-ownership map | a load error; for a `params.node_attributes` section, `invalid_value` at its `project.policy_set` |
//!
//! The values' shapes (the contract schema) are refused `invalid_value` before idempotency, like
//! the multi-repo shape rules. Reads: `state` and `context` carry both fields through the node
//! view, and `next` entries carry them; each is omitted when the node has none, so the canonical
//! snapshot of a log that uses neither is unchanged. `next()` order and `claim_next` filters are
//! unchanged. No `NODE_STATE_VERSION` bump: no event written before the build can carry them.
//!
//! **Off** (the default), the log answers exactly as before the build: on `node.created` both are
//! `unknown_field`; in a `node.updated` patch they are `field_not_owned` unless the policy gives
//! them an owner, and then the fold ignores them, as it did; `node_attributes` in a policy
//! document is a load error (it needs the switch); `params.node_attributes` in a
//! `project.policy_set` is ignored like any other param the fold does not read. The fold reads
//! the two fields only with the switch on.

use crate::work::fold::{NodeState, ProjectInfo};
use crate::work::log::{rej, Rejected};
use crate::work::verify::RejectReason;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub const ESTIMATE: &str = "estimate";
pub const ATTRIBUTES: &str = "attributes";
/// The two native-only fields.
pub const FIELDS: &[&str] = &[ESTIMATE, ATTRIBUTES];
/// The estimate's fixed list.
pub const ESTIMATES: &[&str] = &["S", "M", "L", "XL"];
/// The policy section (document and `project.policy_set` params) that lists the keys.
pub const SECTION: &str = "node_attributes";
/// The field-ownership owner whose roles write both fields.
pub const NATIVE_OWNER: &str = "native";
/// An attribute key's types.
pub const TYPES: &[&str] = &["string", "integer", "boolean", "string_list"];
pub const MAX_KEYS: usize = 64;
pub const MAX_KEY_LEN: usize = 64;
pub const MAX_CHARS: usize = 256;
pub const MAX_LIST: usize = 32;
/// ±(2^53 − 1): an integer both folds read alike.
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// The policy switch (`node_fields` in the policy document). Off by default: omitted while off, so
/// a policy without it digests as before.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NodeFieldsPolicy {
    /// accept `estimate` and `attributes` on nodes under the rules of this module
    #[serde(default)]
    pub enabled: bool,
}

impl NodeFieldsPolicy {
    pub fn is_off(&self) -> bool {
        !self.enabled
    }
}

/// One key of `node_attributes`: its type and, for `string` and `string_list`, an optional closed
/// list of values. Read strictly (a typo such as `required` is refused, not ignored).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttributeSpec {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
}

/// key → spec.
pub type AttributeSpecs = BTreeMap<String, AttributeSpec>;

/// `^[a-z][a-z0-9_]{0,63}$`
pub fn key_ok(k: &str) -> bool {
    let b = k.as_bytes();
    !b.is_empty() && b.len() <= MAX_KEY_LEN && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// NF5 on a key list. The message names schema words only, never a key or a value: it is printed
/// to any reader of a policy document (`policy::describe_error`).
pub fn check_specs(specs: &AttributeSpecs) -> Result<(), String> {
    if specs.len() > MAX_KEYS {
        return Err(format!("more than {MAX_KEYS} keys in `{SECTION}`"));
    }
    for (k, s) in specs {
        if !key_ok(k) {
            return Err(format!("a key of `{SECTION}` does not match ^[a-z][a-z0-9_]{{0,63}}$"));
        }
        if !TYPES.contains(&s.kind.as_str()) {
            return Err(format!("a `{SECTION}` entry's `type` is not one of string, integer, boolean, string_list"));
        }
        if let Some(values) = &s.values {
            if !matches!(s.kind.as_str(), "string" | "string_list") {
                return Err(format!("`values` on an integer or boolean key of `{SECTION}`: only string and string_list keys take a closed list"));
            }
            if values.is_empty() {
                return Err(format!("an empty `values` list in `{SECTION}`: list at least one value, or leave `values` out to allow any"));
            }
            if values.iter().any(|v| v.chars().count() > MAX_CHARS) {
                return Err(format!("a value of a `{SECTION}` `values` list is over {MAX_CHARS} characters"));
            }
        }
    }
    Ok(())
}

/// NF5: neither field may be given an owner, in `field_ownership` or for one repository.
pub fn check_ownership(field_ownership: &BTreeMap<String, String>, by_repo: &BTreeMap<String, BTreeMap<String, String>>) -> Result<(), String> {
    for m in std::iter::once(field_ownership).chain(by_repo.values()) {
        if let Some(f) = FIELDS.iter().find(|f| m.contains_key(**f)) {
            return Err(format!("`{f}` is native only (sharedcontext/1.4): it cannot be given an owner in `field_ownership` or `field_ownership_by_repo`"));
        }
    }
    Ok(())
}

/// A `project.policy_set`'s `params.node_attributes`, parsed and checked (NF5 at admission:
/// `invalid_value`, with the rule it fails).
pub fn parse_section(v: &Value) -> Result<AttributeSpecs, Rejected> {
    let s: AttributeSpecs = serde_json::from_value(v.clone()).map_err(|e| rej(RejectReason::InvalidValue, json!({"params": SECTION, "error": e.to_string()})))?;
    check_specs(&s).map_err(|m| rej(RejectReason::InvalidValue, json!({"params": SECTION, "hint": m})))?;
    Ok(s)
}

/// The keys in force at `seq`: the last `project.policy_set` effective by then whose `params`
/// carry a `node_attributes` section (a new section replaces the last one whole), else the policy
/// document's. A section that does not parse or check (one signed while the switch was off, so
/// never checked) lists no key: every attribute set is refused until a steward signs a good one.
pub fn specs_in_force(project: Option<&ProjectInfo>, base: &AttributeSpecs, seq: u64) -> AttributeSpecs {
    let section = project.and_then(|p| p.policy_history.iter().filter(|r| r.effective_seq <= seq).rev().find_map(|r| r.params.as_ref().and_then(|p| p.get(SECTION))));
    match section {
        None => base.clone(),
        Some(v) => serde_json::from_value::<AttributeSpecs>(v.clone()).ok().filter(|s| check_specs(s).is_ok()).unwrap_or_default(),
    }
}

// ---- shapes (the contract schema), admission only ----------------------------------------------

fn bad(detail: Value) -> Rejected {
    rej(RejectReason::InvalidValue, detail)
}

/// `estimate`'s value: one of [`ESTIMATES`], or null for none.
pub fn estimate_of(v: &Value) -> Result<Option<String>, Rejected> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) if ESTIMATES.contains(&s.as_str()) => Ok(Some(s.clone())),
        _ => Err(bad(json!({"field": ESTIMATE, "estimates": ESTIMATES, "hint": "one of S, M, L, XL, or null"}))),
    }
}

fn string_ok(v: &Value) -> bool {
    v.as_str().is_some_and(|s| s.chars().count() <= MAX_CHARS)
}

/// One attribute value's shape: a string of at most 256 characters, an integer within
/// ±(2^53 − 1) written as an integer (not `1.0`), a boolean, or a list of at most 32 such strings.
pub fn value_shape_ok(v: &Value) -> bool {
    match v {
        Value::String(_) => string_ok(v),
        Value::Number(n) => n.as_i64().is_some_and(|i| (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i)),
        Value::Bool(_) => true,
        Value::Array(a) => a.len() <= MAX_LIST && a.iter().all(string_ok),
        _ => false,
    }
}

fn value_shape(key: &str, v: &Value) -> Result<(), Rejected> {
    if value_shape_ok(v) {
        Ok(())
    } else {
        Err(bad(json!({"attribute": key, "hint": "a string (at most 256 characters), an integer within ±(2^53 − 1), a boolean, or a list of at most 32 such strings; no object, no float"})))
    }
}

/// The shape of `estimate` and `attributes` in a `node.created` content (an object). `attributes`
/// is an object (absent and `{}` both mean none) whose values are never null on a create.
pub fn check_created_shape(content: &str) -> Result<(), Rejected> {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(content) else { return Ok(()) };
    if let Some(v) = m.get(ESTIMATE) {
        estimate_of(v)?;
    }
    match m.get(ATTRIBUTES) {
        None => Ok(()),
        Some(Value::Object(a)) => {
            for (k, v) in a {
                if v.is_null() {
                    return Err(bad(json!({"attribute": k, "hint": "null removes a key, so only node.updated takes it"})));
                }
                value_shape(k, v)?;
            }
            Ok(())
        }
        Some(_) => Err(bad(json!({"field": ATTRIBUTES, "hint": "an object of key → value (absent or {} for none)"}))),
    }
}

/// The shape of `estimate` and `attributes` in a `node.updated` patch: `attributes` is an object
/// whose values are a value or null (remove).
pub fn check_patch_shape(patch: &BTreeMap<String, Value>) -> Result<(), Rejected> {
    if let Some(v) = patch.get(ESTIMATE) {
        estimate_of(v)?;
    }
    match patch.get(ATTRIBUTES) {
        None => Ok(()),
        Some(Value::Object(a)) => {
            for (k, v) in a {
                if !v.is_null() {
                    value_shape(k, v)?;
                }
            }
            Ok(())
        }
        Some(_) => Err(bad(json!({"field": ATTRIBUTES, "hint": "an object of key → value, or null to remove a key"}))),
    }
}

/// The unknown top-level fields of a `node.created` content with the switch on: the 1.0 field
/// check's list without `estimate` and `attributes`.
pub fn created_unknown_fields(content: &str) -> Vec<String> {
    crate::work::types::unknown_content_fields("node.created", content).into_iter().filter(|f| !FIELDS.contains(&f.as_str())).collect()
}

// ---- log rules (NF1–NF3), admission only --------------------------------------------------------

/// NF1 on `node.created`: the fields a create names (`estimate`, even null; `attributes` when not
/// empty).
pub fn created_names(content: &str) -> Vec<&'static str> {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(content) else { return vec![] };
    let mut out = vec![];
    if m.contains_key(ESTIMATE) {
        out.push(ESTIMATE);
    }
    if m.get(ATTRIBUTES).and_then(Value::as_object).is_some_and(|a| !a.is_empty()) {
        out.push(ATTRIBUTES);
    }
    out
}

/// The attributes a create sets (non-null values; the shape check refused nulls).
pub fn created_attributes(content: &str) -> Map<String, Value> {
    match serde_json::from_str::<Value>(content) {
        Ok(Value::Object(mut m)) => match m.remove(ATTRIBUTES) {
            Some(Value::Object(a)) => a,
            _ => Map::new(),
        },
        _ => Map::new(),
    }
}

fn matches(spec: &AttributeSpec, v: &Value) -> bool {
    let allowed = |s: &str| spec.values.as_ref().is_none_or(|vals| vals.iter().any(|x| x == s));
    match spec.kind.as_str() {
        "string" => v.as_str().is_some_and(allowed),
        "integer" => v.as_i64().is_some(),
        "boolean" => v.is_boolean(),
        "string_list" => v.as_array().is_some_and(|a| a.iter().all(|x| x.as_str().is_some_and(allowed))),
        _ => false,
    }
}

/// NF2 and NF3: one attribute set to `v` under the keys in force.
pub fn check_set(key: &str, v: &Value, specs: &AttributeSpecs) -> Result<(), Rejected> {
    let Some(s) = specs.get(key) else {
        return Err(bad(json!({"attribute": key, "hint": "not a key the project policy lists (node_attributes): a steward lists it with project.policy_set"})));
    };
    if matches(s, v) {
        Ok(())
    } else {
        let mut d = json!({"attribute": key, "type": s.kind, "hint": "the value is not the key's type, or not one of its values"});
        if let Some(vals) = &s.values {
            d["values"] = json!(vals);
        }
        Err(bad(d))
    }
}

/// NF2 and NF3 over a create's attributes, or a patch's (where null removes and is not checked).
pub fn check_sets(attributes: &Map<String, Value>, specs: &AttributeSpecs) -> Result<(), Rejected> {
    for (k, v) in attributes {
        if !v.is_null() {
            check_set(k, v, specs)?;
        }
    }
    Ok(())
}

// ---- the fold (with the switch on) --------------------------------------------------------------

/// `node.created`: the node's estimate and attributes from the content.
pub fn fold_created(n: &mut NodeState, content: &str) {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(content) else { return };
    n.estimate = m.get(ESTIMATE).and_then(|v| estimate_of(v).ok().flatten());
    if let Some(Value::Object(a)) = m.get(ATTRIBUTES) {
        n.attributes = a.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect();
    }
}

/// `node.updated`, one patch key (NF4): `estimate` replaces (null clears); `attributes` merges one
/// level (a value sets, null removes, a key not named is left).
pub fn fold_patch(n: &mut NodeState, field: &str, v: &Value) {
    match field {
        ESTIMATE => {
            if let Ok(e) = estimate_of(v) {
                n.estimate = e;
            }
        }
        ATTRIBUTES => {
            if let Some(a) = v.as_object() {
                for (k, x) in a {
                    if x.is_null() {
                        n.attributes.remove(k);
                    } else {
                        n.attributes.insert(k.clone(), x.clone());
                    }
                }
            }
        }
        _ => {}
    }
}

/// The two fields of a node for a `next` entry, each only when the node has it.
pub fn entry_fields(n: &NodeState, entry: &mut Value) {
    if let Some(e) = &n.estimate {
        entry[ESTIMATE] = json!(e);
    }
    if !n.attributes.is_empty() {
        entry[ATTRIBUTES] = json!(n.attributes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_follow_the_pattern() {
        assert!(key_ok("component") && key_ok("a") && key_ok("customer_impact") && key_ok("k64"));
        assert!(!key_ok("") && !key_ok("Component") && !key_ok("1st") && !key_ok("_x") && !key_ok("a-b") && !key_ok(&"a".repeat(65)));
        assert!(key_ok(&"a".repeat(64)));
    }

    #[test]
    fn values_have_the_contracts_shape() {
        for ok in [json!("x"), json!(3), json!(-MAX_SAFE_INTEGER), json!(MAX_SAFE_INTEGER), json!(true), json!(["a", "b"]), json!([])] {
            assert!(value_shape_ok(&ok), "{ok}");
        }
        for no in [json!(1.5), json!(1.0), json!(MAX_SAFE_INTEGER + 1), json!({}), json!(null), json!(["a", 2]), json!("x".repeat(257)), json!(vec!["c"; 33])] {
            assert!(!value_shape_ok(&no), "{no}");
        }
        assert!(value_shape_ok(&json!("é".repeat(256))), "256 characters, not bytes");
    }
}

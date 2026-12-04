//! A small JSON Schema (2020-12) checker for the keywords the `sharedcontext-directory/1` schemas
//! use, so the tests validate the contract's example pages (and the pages the stub serves) against
//! the files the crate ships (`contracts/sharedcontext-directory-1/`).
//!
//! Why not the `jsonschema` crate: it is not light (regex engines, URL and IDN handling, an HTTP
//! resolver by default: about twenty new crates); these schemas need only the keywords below. An
//! unknown keyword panics, so nothing is skipped silently. `format` is an annotation in 2020-12
//! and is not asserted.

#![allow(dead_code)]

use regex::Regex;
use serde_json::Value;
use std::collections::BTreeMap;

pub struct Schemas {
    docs: BTreeMap<String, Value>,
}

pub const MEMBERS: &str = "urn:sharedcontext-directory:1:members";
pub const MEMBERSHIPS: &str = "urn:sharedcontext-directory:1:memberships";

impl Schemas {
    pub fn load() -> Schemas {
        let mut docs = BTreeMap::new();
        for src in [sharedcontext::directory::http::MEMBERS_SCHEMA, sharedcontext::directory::http::MEMBERSHIPS_SCHEMA] {
            let v: Value = serde_json::from_str(src).expect("schema parses");
            docs.insert(v["$id"].as_str().expect("$id").to_string(), v);
        }
        Schemas { docs }
    }

    /// Validate `inst` against `<doc id>#<pointer>`.
    pub fn check(&self, reference: &str, inst: &Value) -> Result<(), Vec<String>> {
        let mut errs = vec![];
        let (doc, schema) = self.resolve("", reference);
        self.validate(&doc, &schema, inst, "", &mut errs);
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    fn resolve(&self, base: &str, reference: &str) -> (String, Value) {
        let (doc_id, ptr) = match reference.split_once('#') {
            Some(("", p)) => (base.to_string(), p.to_string()),
            Some((d, p)) => (d.to_string(), p.to_string()),
            None => (reference.to_string(), String::new()),
        };
        let doc = self.docs.get(&doc_id).unwrap_or_else(|| panic!("unknown schema {doc_id}"));
        let s = if ptr.is_empty() { doc.clone() } else { doc.pointer(&ptr).unwrap_or_else(|| panic!("no {ptr} in {doc_id}")).clone() };
        (doc_id, s)
    }

    fn ok(&self, doc: &str, schema: &Value, inst: &Value) -> bool {
        let mut e = vec![];
        self.validate(doc, schema, inst, "", &mut e);
        e.is_empty()
    }

    fn validate(&self, doc: &str, schema: &Value, inst: &Value, path: &str, errs: &mut Vec<String>) {
        let obj = match schema {
            Value::Bool(true) => return,
            Value::Bool(false) => return errs.push(format!("{path}: false schema")),
            Value::Object(o) => o,
            _ => panic!("schema is not an object at {path}"),
        };
        for (k, v) in obj {
            match k.as_str() {
                "$schema" | "$id" | "title" | "description" | "default" | "format" | "$defs" | "$comment" => {}
                // handled with their partners
                "then" | "else" => {}
                "$ref" => {
                    let (d, s) = self.resolve(doc, v.as_str().expect("$ref string"));
                    self.validate(&d, &s, inst, path, errs);
                }
                "type" => {
                    let types: Vec<&str> = match v {
                        Value::String(s) => vec![s.as_str()],
                        Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                        _ => panic!("bad type"),
                    };
                    if !types.iter().any(|t| type_ok(t, inst)) {
                        errs.push(format!("{path}: not of type {types:?}"));
                    }
                }
                "enum" => {
                    if !v.as_array().expect("enum array").iter().any(|x| x == inst) {
                        errs.push(format!("{path}: {inst} not in enum"));
                    }
                }
                "const" => {
                    if v != inst {
                        errs.push(format!("{path}: {inst} is not {v}"));
                    }
                }
                "required" => {
                    if let Value::Object(m) = inst {
                        for r in v.as_array().expect("required array").iter().filter_map(Value::as_str) {
                            if !m.contains_key(r) {
                                errs.push(format!("{path}: missing required {r}"));
                            }
                        }
                    }
                }
                "properties" => {
                    if let Value::Object(m) = inst {
                        for (pk, ps) in v.as_object().expect("properties object") {
                            if let Some(x) = m.get(pk) {
                                self.validate(doc, ps, x, &format!("{path}/{pk}"), errs);
                            }
                        }
                    }
                }
                "additionalProperties" => {
                    if let Value::Object(m) = inst {
                        let known: Vec<&String> = obj.get("properties").and_then(Value::as_object).map(|p| p.keys().collect()).unwrap_or_default();
                        for (pk, x) in m {
                            if !known.contains(&pk) {
                                self.validate(doc, v, x, &format!("{path}/{pk}"), errs);
                            }
                        }
                    }
                }
                "propertyNames" => {
                    if let Value::Object(m) = inst {
                        for pk in m.keys() {
                            self.validate(doc, v, &Value::String(pk.clone()), &format!("{path}/{pk}(name)"), errs);
                        }
                    }
                }
                "items" => {
                    if let Value::Array(a) = inst {
                        for (i, x) in a.iter().enumerate() {
                            self.validate(doc, v, x, &format!("{path}/{i}"), errs);
                        }
                    }
                }
                "minItems" => {
                    if let Value::Array(a) = inst {
                        if (a.len() as u64) < v.as_u64().unwrap() {
                            errs.push(format!("{path}: fewer than {v} items"));
                        }
                    }
                }
                "contains" => {
                    if let Value::Array(a) = inst {
                        if !a.iter().any(|x| self.ok(doc, v, x)) {
                            errs.push(format!("{path}: no item matches contains"));
                        }
                    }
                }
                "minLength" | "maxLength" => {
                    if let Value::String(s) = inst {
                        let n = s.chars().count() as u64;
                        let lim = v.as_u64().unwrap();
                        if (k == "minLength" && n < lim) || (k == "maxLength" && n > lim) {
                            errs.push(format!("{path}: length {n} violates {k} {lim}"));
                        }
                    }
                }
                "pattern" => {
                    if let Value::String(s) = inst {
                        let re = Regex::new(v.as_str().unwrap()).expect("pattern compiles");
                        if !re.is_match(s) {
                            errs.push(format!("{path}: {s:?} does not match {v}"));
                        }
                    }
                }
                "minimum" => {
                    if let (Some(x), Some(m)) = (inst.as_f64(), v.as_f64()) {
                        if x < m {
                            errs.push(format!("{path}: {x} < minimum {m}"));
                        }
                    }
                }
                "oneOf" => {
                    let n = v.as_array().unwrap().iter().filter(|s| self.ok(doc, s, inst)).count();
                    if n != 1 {
                        errs.push(format!("{path}: matches {n} of oneOf"));
                    }
                }
                "allOf" => {
                    for s in v.as_array().unwrap() {
                        self.validate(doc, s, inst, path, errs);
                    }
                }
                "not" => {
                    if self.ok(doc, v, inst) {
                        errs.push(format!("{path}: matches not"));
                    }
                }
                "if" => {
                    let branch = if self.ok(doc, v, inst) { obj.get("then") } else { obj.get("else") };
                    if let Some(b) = branch {
                        self.validate(doc, b, inst, path, errs);
                    }
                }
                other => panic!("schema keyword {other} is not supported by the test checker"),
            }
        }
    }
}

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "number" => v.is_number(),
        "integer" => v.is_i64() || v.is_u64() || v.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false),
        _ => panic!("unknown type {t}"),
    }
}

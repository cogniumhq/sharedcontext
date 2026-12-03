//! A policy document is read strictly: a misspelled key is refused instead of silently ignored
//! (an ignored `claimant_only` or `expires_at` would weaken the rule it names). The refusal names
//! the key when it has the shape of a policy key and never quotes a value from the file.

use serde_json::{json, Value};
use sharedcontext::work::policy::{unknown_key, Policy, DEFAULT_POLICY_JSON};

fn default_doc() -> Value {
    serde_json::from_str(DEFAULT_POLICY_JSON).unwrap()
}

/// The object at `path` (object keys, or an array index as a number string).
fn at<'a>(doc: &'a mut Value, path: &[&str]) -> &'a mut serde_json::Map<String, Value> {
    let mut v = doc;
    for p in path {
        v = match p.parse::<usize>() {
            Ok(i) => &mut v[i],
            Err(_) => &mut v[*p],
        };
    }
    v.as_object_mut()
        .unwrap_or_else(|| panic!("{path:?} is not an object"))
}

fn first_actor(doc: &Value) -> String {
    doc["actors"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone()
}

/// Write `doc` to a fresh file and return `Policy::load`'s error.
fn load_err(doc: &Value, tag: &str) -> String {
    let path =
        std::env::temp_dir().join(format!("policy-strict-{}-{tag}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_string_pretty(doc).unwrap()).unwrap();
    let r = Policy::load(&path);
    let _ = std::fs::remove_file(&path);
    r.expect_err("unknown key refused")
}

#[test]
fn the_shipped_policy_parses_and_its_own_output_reads_back() {
    let p = Policy::default_policy();
    let back = Policy::from_json(&serde_json::to_string(&p.to_value()).unwrap())
        .expect("serialized policy parses strictly");
    assert_eq!(back, p);
    assert_eq!(back.digest(), p.digest());
}

#[test]
fn an_unknown_key_is_refused_at_every_level() {
    let actor = first_actor(&default_doc());
    let places: Vec<Vec<&str>> = vec![
        vec![],
        vec!["transitions", "0"],
        vec!["claim"],
        vec!["claim", "lapse"],
        vec!["gates"],
        vec!["external"],
        vec!["goals"],
        vec!["org"],
        vec!["org", "approvals", "decision"],
        vec!["close"],
        vec!["close", "issue"],
        vec!["close", "change"],
        vec!["actors", actor.as_str()],
        vec!["actors", actor.as_str(), "limits"],
    ];
    for place in places {
        let mut doc = default_doc();
        // `claim.lapse` is optional in the shipped policy; give it an object to misspell in
        if place == ["claim", "lapse"] && doc["claim"].get("lapse").is_none() {
            doc["claim"]["lapse"] = json!({});
        }
        at(&mut doc, &place).insert("misspelt_key".into(), json!(true));
        let e = Policy::from_json(&doc.to_string())
            .expect_err(&format!("unknown key at {place:?} refused"));
        assert_eq!(
            unknown_key(&e),
            Some(Some("misspelt_key".to_string())),
            "at {place:?}: {e}"
        );
    }
}

#[test]
fn a_misspelt_rule_key_is_not_a_silent_default() {
    // `claimant_onyl` used to parse and leave the row open to any holder of its roles
    let mut doc = default_doc();
    at(&mut doc, &["transitions", "0"]).insert("claimant_onyl".into(), json!(true));
    assert!(Policy::from_json(&doc.to_string()).is_err());
    // `expires` for `expires_at` used to leave the key without an expiry
    let mut doc = default_doc();
    let actor = first_actor(&doc);
    at(&mut doc, &["actors", &actor]).insert("expires".into(), json!(1));
    assert!(Policy::from_json(&doc.to_string()).is_err());
}

#[test]
fn the_refusal_names_the_key_and_never_its_value() {
    let secret = "zq8f3k1m9x7c2v5b0n4h6j8l1p3r5t7w";
    let actor = first_actor(&default_doc());
    for (tag, place, value) in [
        ("str", vec!["claim"], json!(secret)),
        ("num", vec!["org"], json!(98765432109876543_u64)),
        (
            "obj",
            vec!["actors", actor.as_str()],
            json!({ "inner": secret }),
        ),
        ("arr", vec!["close", "issue"], json!([secret])),
    ] {
        let mut doc = default_doc();
        at(&mut doc, &place).insert("max_holdd_s".into(), value);
        let msg = load_err(&doc, tag);
        assert!(
            msg.contains("unknown policy key `max_holdd_s`"),
            "{tag}: {msg}"
        );
        assert!(
            msg.contains("expected"),
            "the schema's expectation is kept: {msg}"
        );
        assert!(msg.contains("line ") && msg.contains("column "), "{msg}");
        for w in secret.as_bytes().windows(8) {
            assert!(
                !msg.contains(std::str::from_utf8(w).unwrap()),
                "{tag}: value quoted: {msg}"
            );
        }
        assert!(!msg.contains("98765432"), "{tag}: value quoted: {msg}");
    }
}

#[test]
fn a_key_shaped_name_is_withheld() {
    // a secret pasted in place of a key name is not printed back either
    for name in [
        "7f3a9c2e1b4d6f8a0c2e4b6d8f1a3c5e7b9d0f2a4c6e8b1d3f5a7c9e0b2d4f6a",
        "1234567890123456",
        "Abc_Def",
        "a-b",
    ] {
        let mut doc = default_doc();
        at(&mut doc, &["goals"]).insert(name.into(), json!(1));
        let msg = load_err(&doc, "shape");
        assert!(
            msg.contains("unknown policy key (its name is withheld"),
            "{name}: {msg}"
        );
        if name.len() >= 16 {
            for w in name.as_bytes().windows(8) {
                assert!(
                    !msg.contains(std::str::from_utf8(w).unwrap()),
                    "{name}: name quoted: {msg}"
                );
            }
        }
        assert!(!msg.contains(name), "{name}: name quoted: {msg}");
    }
}

/// No 8-character window of `secret` appears in `msg`.
fn assert_not_quoted(secret: &str, msg: &str, what: &str) {
    for w in secret.as_bytes().windows(8) {
        let w = std::str::from_utf8(w).unwrap();
        assert!(!msg.contains(w), "{what}: `{w}` of the value quoted: {msg}");
    }
}

/// `Policy::load` on raw text (for documents a `Value` can't hold, such as a repeated key).
fn load_text_err(text: &str, tag: &str) -> String {
    let path =
        std::env::temp_dir().join(format!("policy-strict-{}-{tag}.json", std::process::id()));
    std::fs::write(&path, text).unwrap();
    let r = Policy::load(&path);
    let _ = std::fs::remove_file(&path);
    r.expect_err("refused")
}

const HEX: &str = "7f3a9c2e1b4d6f8a0c2e4b6d8f1a3c5e7b9d0f2a4c6e8b1d3f5a7c9e0b2d4f6a";
const LETTERS: &str = "qwertyuiopasdfghjklzxcvbnmmnbvcxzlkjhgfdsapoiuytrewqqazwsxedcrfv";
const PASSPHRASE: &str = "correct_horse_battery_staple";

#[test]
fn a_wrong_typed_value_is_never_quoted() {
    // serde's "invalid type: string \"…\", expected …" used to quote the value
    let actor = first_actor(&default_doc());
    let a = actor.as_str();
    let big = "9182736455463728190";
    let huge = "1234567890123456789012345678901234567890123456789012345678901234";
    let cases: Vec<(Vec<&str>, &str, Value, &str)> = vec![
        (vec![], "version", json!(9182736455463728190_u64), big),
        (vec![], "transitions", json!(LETTERS), LETTERS),
        (vec![], "claim", json!(HEX), HEX),
        (vec![], "actors", json!(HEX), HEX),
        (vec!["claim"], "default_lease_s", json!(HEX), HEX),
        (vec!["gates"], "kinds", json!(HEX), HEX),
        (vec!["goals"], "weight_min", json!(PASSPHRASE), PASSPHRASE),
        (vec!["close", "change"], "require_merged", json!(LETTERS), LETTERS),
        (vec!["actors"], a, json!(HEX), HEX),
        (vec!["actors", a], "expires_at", json!(HEX), HEX),
        (vec!["actors", a], "role", json!(9182736455463728190_u64), big),
        (vec!["actors", a], "owner", json!(9182736455463728190_u64), big),
        (vec!["actors", a], "limits", json!(PASSPHRASE), PASSPHRASE),
        (vec!["actors", a, "limits"], "events_per_min", json!(LETTERS), LETTERS),
    ];
    for (i, (place, key, value, secret)) in cases.into_iter().enumerate() {
        let mut doc = default_doc();
        at(&mut doc, &place).insert(key.into(), value);
        let msg = load_err(&doc, &format!("type{i}"));
        assert!(msg.contains("not a policy document (line "), "{place:?}.{key}: {msg}");
        assert_not_quoted(secret, &msg, &format!("{place:?}.{key}"));
    }
    // a 64-digit integer is read as a float: no prefix of its digits is printed either
    let text = default_doc()
        .to_string()
        .replacen("\"default_lease_s\":", &format!("\"default_lease_s\":{huge},\"x_\":"), 1);
    let msg = load_text_err(&text, "huge");
    assert_not_quoted(huge, &msg, "64-digit integer");
}

#[test]
fn the_refusal_says_where_and_lists_the_schema_fields() {
    let actor = first_actor(&default_doc());
    for (place, label, a_field) in [
        (vec![], "at the top level", "`owner_roles`"),
        (vec!["transitions", "0"], "in `transitions.*`", "`claimant_only`"),
        (vec!["claim"], "in `claim`", "`default_lease_s`"),
        (vec!["org", "approvals", "decision"], "in `org.approvals.*`", "`roles`"),
        (vec!["close", "change"], "in `close.change`", "`require_merged`"),
        (vec!["actors", actor.as_str()], "in `actors.*`", "`expires_at`"),
        (vec!["actors", actor.as_str(), "limits"], "in `actors.*.limits`", "`open_claims`"),
    ] {
        let mut doc = default_doc();
        at(&mut doc, &place).insert("misspelt_key".into(), json!(1));
        let msg = load_err(&doc, "place");
        assert!(
            msg.contains(&format!("unknown policy key `misspelt_key` {label}; expected one of ")),
            "{place:?}: {msg}"
        );
        assert!(msg.contains(a_field), "{place:?}: {msg}");
    }
}

#[test]
fn a_name_that_carries_serde_wording_is_still_withheld() {
    // the name used to be cut at the first "`" and the "expected" text taken
    // from the first ", expected ", both inside the name
    let hex40 = &HEX[..40];
    for name in [
        format!("x, expected {hex40}"),
        format!("abcdefghijklmnopqrst`{hex40}"),
        format!("abcdefghijklmnopqrst`, expected `{hex40}"),
    ] {
        for place in [vec!["goals"], vec!["close", "issue"]] {
            let mut doc = default_doc();
            at(&mut doc, &place).insert(name.clone(), json!(1));
            let msg = load_err(&doc, "serde-words");
            assert!(msg.contains("its name is withheld"), "{name}: {msg}");
            // the parts that are not serde's own words
            assert_not_quoted(hex40, &msg, &name);
            assert_not_quoted("abcdefghijklmnopqrst", &msg, &name);
        }
    }
}

#[test]
fn a_long_run_of_letters_is_withheld_and_a_word_passphrase_is_the_stated_limit() {
    // each `_`-separated part at most 16 characters
    for name in [&LETTERS[..17], LETTERS, "misspelt_abcdefghijklmnopq"] {
        let mut doc = default_doc();
        at(&mut doc, &["claim"]).insert(name.into(), json!(1));
        let msg = load_err(&doc, "letters");
        assert!(msg.contains("its name is withheld"), "{name}: {msg}");
        assert_not_quoted(name, &msg, name);
    }
    // the documented limit: lowercase words of at most 16 letters joined by `_` are printed
    let mut doc = default_doc();
    at(&mut doc, &["claim"]).insert(PASSPHRASE.into(), json!(1));
    assert!(load_err(&doc, "pass").contains(&format!("unknown policy key `{PASSPHRASE}`")));
}

#[test]
fn a_key_given_twice_in_an_actor_entry_is_refused() {
    // the last of two `role` / `expires_at` used to win silently
    let doc = default_doc();
    let actor = first_actor(&doc);
    let mut holder = doc.clone();
    holder["actors"][&actor] = json!("@@ENTRY@@");
    let with_entry = |entry: &str| holder.to_string().replace("\"@@ENTRY@@\"", entry);
    for (entry, key) in [
        (r#"{"role":"steward","role":"agent"}"#, "role"),
        (r#"{"role":"agent","expires_at":1,"expires_at":null}"#, "expires_at"),
        (r#"{"role":"agent","limits":{"events_per_min":1,"events_per_min":600}}"#, "events_per_min"),
    ] {
        let text = with_entry(entry);
        assert!(Policy::from_json(&text).is_err(), "{entry} accepted");
        let msg = load_text_err(&text, "dup");
        assert!(msg.contains(&format!("policy key `{key}` is given twice (line ")), "{entry}: {msg}");
    }
    // the same public key twice in `actors`
    let mut holder = doc.clone();
    holder["actors"] = json!("@@ACTORS@@");
    let entry = r#"{"role":"agent"}"#;
    let text = holder
        .to_string()
        .replace("\"@@ACTORS@@\"", &format!(r#"{{"{actor}":{entry},"{actor}":{{"role":"steward"}}}}"#));
    assert!(Policy::from_json(&text).is_err());
    let msg = load_text_err(&text, "dup-actor");
    assert!(msg.contains("an actor public key is given twice in `actors` (line "), "{msg}");
}

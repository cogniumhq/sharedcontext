//! A JSON parse error described without quoting the input.
//!
//! serde's messages quote what they found (``invalid type: integer `1234…`, expected …``), and
//! the file a tool reads may be a key given in the wrong place: a hex key that starts with
//! decimal digits parses as a number and would be printed back. [`describe`] keeps only what
//! comes from the schema or from the parser's own wording, plus the line and column.

use serde_json::error::Category;

/// What a parse error says once everything quoted from the input is dropped:
///
/// - syntax and end-of-input errors keep serde_json's wording (``expected value``, ``trailing
///   characters``, …), which never quotes the input;
/// - ``missing field `x` `` and ``duplicate field `x` `` keep the field name (the schema's);
/// - ``unknown field``, ``unknown variant``, ``invalid type``, ``invalid value`` and ``invalid
///   length`` keep their kind and the schema's ``expected …`` and drop the found value or name;
/// - anything else (a custom message) becomes "not valid", its text withheld.
///
/// `(line L, column C)` follows when the error has a position (`from_str`; `from_value` has none).
pub fn describe(e: &serde_json::Error) -> String {
    let full = e.to_string();
    let at = format!(" at line {} column {}", e.line(), e.column());
    let msg = full.strip_suffix(at.as_str()).unwrap_or(&full);
    let what = match e.classify() {
        Category::Syntax | Category::Eof => msg.to_string(),
        Category::Io => "cannot be read".to_string(),
        Category::Data => data(msg),
    };
    if e.line() > 0 {
        format!("{what} (line {}, column {})", e.line(), e.column())
    } else {
        what
    }
}

fn data(msg: &str) -> String {
    for p in ["missing field `", "duplicate field `"] {
        if let Some(name) = msg.strip_prefix(p).and_then(|r| r.strip_suffix('`')) {
            if !name.contains('`') {
                return msg.to_string();
            }
        }
    }
    for kind in ["unknown field", "unknown variant", "invalid type", "invalid value", "invalid length"] {
        if msg.starts_with(kind) {
            // the found value comes first, the schema's expectation last
            return match msg.rfind(", expected ") {
                Some(i) => format!("{kind}, expected {}", &msg[i + ", expected ".len()..]),
                None => kind.to_string(),
            };
        }
    }
    "not valid (the parser's detail is withheld, it could quote the input)".to_string()
}

#[cfg(test)]
mod tests {
    use super::describe;
    use serde::Deserialize;

    #[derive(Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct S {
        name: String,
        mode: M,
    }
    #[derive(Deserialize, Debug)]
    #[serde(rename_all = "lowercase")]
    enum M {
        A,
    }

    fn err(text: &str) -> String {
        describe(&serde_json::from_str::<S>(text).unwrap_err())
    }

    #[test]
    fn no_input_is_quoted() {
        let key = "1234567890123456789012345678901234567890123456789012345678901234";
        let d = err(key);
        assert_eq!(d, "invalid type, expected struct S (line 1, column 64)");
        let d = err("12345678901234567");
        assert!(d.starts_with("invalid type, expected struct S"), "{d}");
        let d = err(r#"{"name": 98765432, "mode": "a"}"#);
        assert!(!d.contains("98765432") && d.starts_with("invalid type, expected a string"), "{d}");
        let d = err(r#"{"name": "n", "mode": "zz-secret-zz"}"#);
        assert!(!d.contains("secret") && d.starts_with("unknown variant, expected"), "{d}");
        let d = err(r#"{"name": "n", "mode": "a", "zz-secret-zz": 1}"#);
        assert!(!d.contains("secret") && d.starts_with("unknown field, expected `name` or `mode`"), "{d}");
        assert!(err(r#"{"name": "n"}"#).starts_with("missing field `mode`"));
        assert!(err(r#"{"name": "n", "name": "m", "mode": "a"}"#).starts_with("duplicate field `name`"));
        // a key that starts with digits is read as a number first: a type error, not a quoted one
        let d = err("1234abcd");
        assert_eq!(d, "invalid type, expected struct S (line 1, column 4)");
        // syntax errors keep serde_json's own wording, which quotes nothing
        let d = err("{abcd1234");
        assert_eq!(d, "key must be a string (line 1, column 2)");
        let d = describe(&serde_json::from_value::<S>(serde_json::json!(987654321)).unwrap_err());
        assert_eq!(d, "invalid type, expected struct S");
    }
}

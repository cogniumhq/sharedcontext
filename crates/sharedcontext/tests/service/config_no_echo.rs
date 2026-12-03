//! `--config` given a key file (or a config holding a key where it does not belong): the refusal
//! keeps its name and quotes nothing of the file. Its own test binary: a burst of refused starts
//! beside `observability`'s SIGTERM test made that one lose its race.

mod common;

use common::*;
use serde_json::{json, Value};
use std::process::Command;

/// 64 random characters from `alphabet` (a throwaway key, registered nowhere).
fn throwaway(prefix: &str, alphabet: &[u8]) -> String {
    let mut r = [0u8; 64];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut r).unwrap();
    let tail: String = r.iter().map(|b| alphabet[*b as usize % alphabet.len()] as char).collect();
    format!("{prefix}{}", &tail[..64 - prefix.len()])
}

/// No 8-character window of `key` appears in `text`.
fn no_window(key: &str, text: &str) -> bool {
    (0..=key.len() - 8).all(|i| !text.contains(&key[i..i + 8]))
}

/// A key file given as `--config` (or a config holding the key where it does not belong) is
/// refused by name, and serde's message, which quotes what it found, is not printed: a key of
/// decimal digits parses as a JSON number and would be echoed.
#[test]
fn a_key_given_as_config_is_never_echoed() {
    let dir = tempfile::tempdir().unwrap();
    let t = Tenant::new(&[], false, 0);
    let config: Value = serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    let digits = throwaway("", b"123456789");
    let keys = [
        digits.clone(),
        throwaway("3141592653589793", b"0123456789abcdef"),
        throwaway("", b"0123456789abcdef"),
    ];
    for (i, key) in keys.iter().enumerate() {
        sharedcontext::signed::Signer::from_hex(key).expect("a valid throwaway key");
        let mut as_value = config.clone();
        as_value["listen"] = serde_json::from_str(key).unwrap_or_else(|_| Value::String(key.clone()));
        as_value["tenant"] = json!([key]);
        let mut as_field = config.clone();
        as_field[key.as_str()] = json!(1);
        let cases = [
            // the key file itself, with and without a trailing newline
            (format!("{key}\n"), "Invalid"),
            (key.clone(), "Invalid"),
            // a config with the key in a field of the wrong type, and as a field name
            (as_value.to_string(), "Invalid"),
            (as_field.to_string(), "UnknownField"),
        ];
        for (j, (text, name)) in cases.iter().enumerate() {
            let p = dir.path().join(format!("k{i}-{j}.conf"));
            std::fs::write(&p, text).unwrap();
            let o = Command::new(env!("CARGO_BIN_EXE_sharedcontext-service"))
                .args(["--config", p.to_str().unwrap()])
                .output()
                .unwrap();
            let (out, err) = (String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            assert_eq!(o.status.code(), Some(1), "case {i}-{j}: {err}");
            let line: Value = serde_json::from_str(err.trim()).unwrap_or_else(|e| panic!("{e}: {err}"));
            assert_eq!((line["event"].as_str(), line["error"].as_str()), (Some("start_refused"), Some(*name)), "case {i}-{j}: {line}");
            assert!(line["message"].as_str().unwrap().contains("line 1, column"), "case {i}-{j}: the position is given: {line}");
            assert!(no_window(key, &out) && no_window(key, &err), "case {i}-{j}: a window of the key was printed: {err}");
        }
    }
}

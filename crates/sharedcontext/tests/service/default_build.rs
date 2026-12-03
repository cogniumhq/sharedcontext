//! The ticket-service binary is the default build. It runs no in-process part and holds no steward
//! key signer, and refuses a config that asks for either, so the test-only exceptions stay out of
//! production by construction. CI runs this file in its own step
//! (`cargo test -p sharedcontext --test service_default_build`, no features); a build with the
//! features skips the checks that do not apply to it.
//!
//! Each check runs the real binary, as an operator would, and reads its exit status and stderr.

#![allow(dead_code, unused_imports)]

mod common;

use common::*;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

/// Run `sharedcontext-service --config <config>`; returns (exit code, stderr).
fn run(config: &Path) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sharedcontext-service"))
        .args(["--config", config.to_str().unwrap()])
        .output()
        .expect("run the binary");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn edit(t: &Tenant, f: impl FnOnce(&mut Value)) {
    let mut v: Value =
        serde_json::from_str(&std::fs::read_to_string(t.config_path()).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(t.config_path(), serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

/// A part's section (here a `worker` one), enabled or not, is refused: `PartNotInBuild`.
#[test]
fn the_default_build_refuses_a_part_section() {
    for enabled in [true, false] {
        let t = Tenant::new(&[], false, 0);
        write_key(&t.dir.path().join("keys/worker.seed"), &worker_seed_hex());
        edit(&t, |v| {
            v["worker"] = json!({
                "enabled": enabled,
                "key_file": "keys/worker.seed",
                "queue": {"kind": "fake"},
            })
        });
        let (code, err) = run(&t.config_path());
        assert_ne!(code, Some(0), "enabled {enabled}: {err}");
        assert!(
            err.contains("\"error\":\"PartNotInBuild\"") && err.contains("worker"),
            "enabled {enabled}: {err}"
        );
        assert!(
            !t.dir.path().join("data").exists(),
            "refused before the store is opened: {err}"
        );
    }
}

/// A directory loop with the `steward_key_file` signer is refused: `DevSignerNotBuilt`.
#[cfg(not(feature = "dev-signer"))]
#[test]
fn the_default_build_refuses_a_steward_key_file_signer() {
    let t = Tenant::new(&[], false, 0);
    write_key(&t.dir.path().join("keys/directory.token"), "t");
    write_key(
        &t.dir.path().join("keys/steward.hex"),
        &secret_hex(t.keys.by_label("steward").unwrap()),
    );
    edit(&t, |v| {
        v["directory"] = json!({
            "enabled": true,
            "base_url": "http://127.0.0.1:18080",
            "org_id": "org-a",
            "credential_file": "keys/directory.token",
            "signer": {"kind": "steward_key_file", "key_file": "keys/steward.hex"},
        })
    });
    let (code, err) = run(&t.config_path());
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("no `dev-signer` feature"), "{err}");
    assert!(
        !err.contains(&secret_hex(t.keys.by_label("steward").unwrap())),
        "the key is never printed"
    );
    assert!(
        !t.dir.path().join("data").exists(),
        "refused before the store is opened: {err}"
    );
}

/// The reserved directory role is refused in every build.
#[test]
fn every_build_refuses_the_directory_role_signer() {
    let t = Tenant::new(&[], false, 0);
    write_key(&t.dir.path().join("keys/directory.token"), "t");
    edit(&t, |v| {
        v["directory"] = json!({
            "enabled": true,
            "base_url": "http://127.0.0.1:18080",
            "org_id": "org-a",
            "credential_file": "keys/directory.token",
            "signer": {"kind": "directory_role"},
        })
    });
    let (code, err) = run(&t.config_path());
    assert_ne!(code, Some(0), "{err}");
    assert!(
        err.contains("directory_role is reserved and not built"),
        "{err}"
    );
}

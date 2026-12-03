#![allow(dead_code)]
//! Shared test scaffolding: the fold fixture, a deterministic event author, a client against a
//! wiremock server, and GitHub-shaped JSON bodies built from the recorded fixtures.

use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use sharedcontext::github::events::{placeholder_signer, EventAuthor};
use sharedcontext::github::{ClientConfig, GitHubClient, NodeView, RenderConfig};

pub const OWNER: &str = "example";
pub const REPO: &str = "service";
pub const SECRET: &[u8] = b"wh-secret-for-tests";

/// The fixture's expected state (`fixtures/expected-state.json` in the crate).
pub fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/expected-state.json")
}

pub fn snapshot() -> Value {
    let p = fixture_path();
    let s = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
    serde_json::from_str(&s).expect("fixture parses")
}

pub fn views() -> Vec<NodeView> {
    NodeView::all_from_snapshot(&snapshot()).expect("views parse")
}

/// The views a GitHub projection projects: everything but goals (goals are mirrored as
/// labels on the issues that serve them, never projected as issues).
pub fn projected_views() -> Vec<NodeView> {
    views().into_iter().filter(|v| !v.is_goal()).collect()
}

pub fn view(id: &str) -> NodeView {
    views().into_iter().find(|v| v.id == id).unwrap_or_else(|| panic!("node {id} in fixture"))
}

pub fn author() -> EventAuthor {
    EventAuthor {
        pubkey: "ad".repeat(32),
        project_id: "pj_01JBSPIKE00000000000000001".into(),
        signer: placeholder_signer(),
        clock: Arc::new(|| 1_761_300_000),
        repo: None,
    }
}

pub fn render_cfg() -> RenderConfig {
    RenderConfig {
        record_url: "https://sharedcontext.example/n/{node_id}".into(),
        evidence_url: Some("https://sharedcontext.example/evidence/{digest}".into()),
        system_name: "sharedcontext".into(),
    }
}

pub fn client(base: &str) -> Arc<GitHubClient> {
    let mut cfg = ClientConfig::new(base, "ghs_test_token", OWNER, REPO);
    cfg.limits.max_retries = 2;
    Arc::new(GitHubClient::new(cfg).expect("client"))
}

pub fn fixture_json(rel: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/github/fixtures").join(rel);
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))).expect("fixture json")
}

pub fn fixture_bytes(rel: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/github/fixtures").join(rel);
    std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

/// A GitHub issue JSON built from the recorded create response with the given fields.
pub fn issue_json(number: u64, title: &str, body: &str, labels: &[&str], state: &str, updated_at: &str) -> Value {
    let mut v = fixture_json("rest/issue.created.json");
    v["number"] = json!(number);
    v["id"] = json!(2_000_000 + number);
    v["title"] = json!(title);
    v["body"] = json!(body);
    v["state"] = json!(state);
    v["state_reason"] = if state == "closed" { json!("completed") } else { Value::Null };
    v["updated_at"] = json!(updated_at);
    v["html_url"] = json!(format!("https://github.com/{OWNER}/{REPO}/issues/{number}"));
    v["labels"] = json!(labels.iter().enumerate().map(|(i, l)| json!({"id": 300 + i, "name": l, "color": "ededed"})).collect::<Vec<_>>());
    v
}

pub fn comment_json(id: u64, body: &str, updated_at: &str) -> Value {
    let mut v = fixture_json("rest/comment.created.json");
    v["id"] = json!(id);
    v["body"] = json!(body);
    v["updated_at"] = json!(updated_at);
    v
}

pub fn events_of<'a>(evs: &'a [sharedcontext::work::Event], x: &str) -> Vec<&'a sharedcontext::work::Event> {
    evs.iter().filter(|e| e.event_type() == Some(x)).collect()
}

pub fn content(e: &sharedcontext::work::Event) -> Value {
    e.content_value().expect("content json")
}

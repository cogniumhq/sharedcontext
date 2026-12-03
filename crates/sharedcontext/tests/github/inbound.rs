//! Inbound: recorded webhook deliveries → signed events + re-read jobs; signature checks;
//! fetch-after-notify against wiremock, including an out-of-order delivery.

mod common;

use common::*;
use serde_json::json;
use std::sync::Arc;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use sharedcontext::github::events::{change_event_type, EXTERNAL_STATE_CHANGED};
use sharedcontext::github::inbound::{reread, sign_body, InboundError, Known, ReReadTarget};
use sharedcontext::github::{Delivery, SnapshotResolver, WebhookHandler};

const CHANGE_LIVE: &str = "tk_01JB000000000000000000018"; // the change node on example/service#41
const ISSUE_103: &str = "tk_01JB000000000000000000007";

fn handler() -> WebhookHandler {
    let views = views();
    let resolver = SnapshotResolver::from_views(views.iter());
    WebhookHandler::new(SECRET, author(), Arc::new(resolver))
}

fn deliver<'a>(h: &WebhookHandler, event: &'a str, id: &'a str, body: &'a [u8], sig: &'a str) -> Result<sharedcontext::github::inbound::InboundOutcome, InboundError> {
    h.handle(&Delivery { event, delivery_id: id, signature: Some(sig), body })
}

fn signed(rel: &str) -> (Vec<u8>, String) {
    let body = fixture_bytes(rel);
    let sig = sign_body(SECRET, &body);
    (body, sig)
}

#[test]
fn bad_signature_is_rejected_before_parsing() {
    let h = handler();
    let (body, sig) = signed("webhooks/pull_request.opened.json");
    // tampered body, right header
    let mut tampered = body.clone();
    tampered.extend_from_slice(b" ");
    assert_eq!(deliver(&h, "pull_request", "d-1", &tampered, &sig).unwrap_err(), InboundError::BadSignature);
    // wrong secret
    let wrong = sign_body(b"not-the-secret", &body);
    assert_eq!(deliver(&h, "pull_request", "d-1", &body, &wrong).unwrap_err(), InboundError::BadSignature);
    // missing header
    assert_eq!(h.handle(&Delivery { event: "pull_request", delivery_id: "d-1", signature: None, body: &body }).unwrap_err(), InboundError::MissingHeader("X-Hub-Signature-256"));
    // sha1 header is not accepted
    assert_eq!(deliver(&h, "pull_request", "d-1", &body, "sha1=deadbeef").unwrap_err(), InboundError::BadSignature);
}

#[test]
fn pull_request_deliveries_map_to_change_events_and_reread_jobs() {
    let h = handler();
    let cases = [
        ("webhooks/pull_request.opened.json", "pull_request", "opened", Some("sha-pr-head-001"), None, Some(1_761_300_300u64)),
        ("webhooks/pull_request.synchronize.json", "pull_request", "synchronized", Some("sha-pr-head-002"), None, Some(1_761_301_200)),
        ("webhooks/pull_request.review_requested.json", "pull_request", "review_requested", Some("sha-pr-head-002"), None, Some(1_761_301_260)),
        ("webhooks/pull_request_review.approved.json", "pull_request_review", "approved", Some("sha-pr-head-002"), None, Some(1_761_302_400)),
        ("webhooks/pull_request.closed_merged.json", "pull_request", "merged", Some("sha-pr-head-002"), Some("sha-merge-041"), Some(1_761_303_600)),
        ("webhooks/pull_request.closed_unmerged.json", "pull_request", "closed", Some("sha-pr-head-002"), None, Some(1_761_305_400)),
    ];
    for (i, (file, gh_event, want_event, head, merge, at)) in cases.iter().enumerate() {
        let (body, sig) = signed(file);
        let delivery = format!("d-{i}");
        let out = deliver(&h, gh_event, &delivery, &body, &sig).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(out.events.len(), 1, "{file}");
        let e = &out.events[0];
        assert_eq!(e.event_type(), Some(change_event_type()), "{file}");
        assert_eq!(e.node_id(), Some(CHANGE_LIVE), "{file}: resolved to the live change on #41");
        assert!(e.id_matches());
        let c = content(e);
        assert_eq!(c["system"], "github");
        assert_eq!(c["event"], *want_event, "{file}");
        assert_eq!(c["pr"], json!({"host": "github.com", "owner": "example", "repo": "service", "number": 41}));
        assert_eq!(c["ref"], delivery);
        assert_eq!(c.get("head_sha").and_then(|v| v.as_str()), *head, "{file}");
        assert_eq!(c.get("merge_sha").and_then(|v| v.as_str()), *merge, "{file}");
        assert_eq!(c.get("at").and_then(|v| v.as_u64()), *at, "{file}");
        // provenance: the delivery and the PR's raw state, defined fields only
        assert_eq!((c["source"]["system"].as_str(), c["source"]["via"].as_str(), c["source"]["id"].as_str()), (Some("github"), Some("webhook"), Some(delivery.as_str())), "{file}");
        assert!(c["external_status"].is_string() || c.get("external_status").is_none(), "{file}");
        assert!(sharedcontext::work::types::unknown_content_fields(e.event_type().unwrap(), &e.content).is_empty(), "{file}");
        assert!(sharedcontext::work::types::unknown_provenance_fields(&e.content).is_empty(), "{file}");
        // core parses it
        sharedcontext::work::types::Payload::parse(e).unwrap_or_else(|err| panic!("{file}: core rejects payload: {err}"));
        // and a re-read is scheduled, never a state write
        assert_eq!(out.rereads.len(), 1);
        assert_eq!(out.rereads[0].target, ReReadTarget::PullRequest);
        assert_eq!(out.rereads[0].number, 41);
        assert_eq!(out.rereads[0].node_id, CHANGE_LIVE);
    }
}

#[test]
fn deliveries_that_carry_nothing_are_ignored_not_errors() {
    let h = handler();
    for (file, ev) in [
        ("webhooks/pull_request.labeled.json", "pull_request"),
        ("webhooks/pull_request_review.changes_requested.json", "pull_request_review"),
        ("webhooks/issues.closed_unmanaged.json", "issues"),
        ("webhooks/ping.json", "ping"),
    ] {
        let (body, sig) = signed(file);
        let out = deliver(&h, ev, "d-x", &body, &sig).unwrap();
        assert!(out.events.is_empty() && out.rereads.is_empty(), "{file}");
        assert!(out.ignored.is_some(), "{file}");
    }
}

#[test]
fn issue_close_and_reopen_are_signals_never_state_writes() {
    let h = handler();
    let (body, sig) = signed("webhooks/issues.closed.json");
    let out = deliver(&h, "issues", "d-close", &body, &sig).unwrap();
    assert_eq!(out.events.len(), 1);
    let e = &out.events[0];
    assert_eq!(e.event_type(), Some(EXTERNAL_STATE_CHANGED));
    assert_eq!(e.node_id(), Some(ISSUE_103), "resolved through the body marker");
    let c = content(e);
    assert_eq!(c["system"], "github");
    assert_eq!(c["from"], "open");
    assert_eq!(c["to"], "closed");
    assert_eq!(c["actor"], "octocat");
    assert_eq!(c["reason"], "completed");
    assert_eq!(c["ref"], "d-close");
    // provenance: the issue's raw state and where the report came from
    assert_eq!(c["external_status"], "closed");
    assert_eq!((c["source"]["id"].as_str(), c["source"]["actor"].as_str(), c["source"]["via"].as_str()), (Some("d-close"), Some("octocat"), Some("webhook")));
    assert_eq!(out.rereads.len(), 1);
    assert_eq!(out.rereads[0].target, ReReadTarget::Issue);
    assert_eq!(out.rereads[0].number, 103);
    if sharedcontext::github::events::core_knows_external_state_changed() {
        sharedcontext::work::types::Payload::parse(e).expect("core parses external.state_changed");
    }

    let (body, sig) = signed("webhooks/issues.reopened.json");
    let out = deliver(&h, "issues", "d-reopen", &body, &sig).unwrap();
    let c = content(&out.events[0]);
    assert_eq!((c["from"].as_str(), c["to"].as_str()), (Some("closed"), Some("open")));

    // never: node.closed / state.transitioned / node.reopened from the adapter
    for e in out.events.iter() {
        assert!(!matches!(e.event_type(), Some("node.closed") | Some("state.transitioned") | Some("node.reopened")));
    }
}

#[test]
fn a_redelivery_yields_the_same_event_id() {
    let h = handler();
    let (body, sig) = signed("webhooks/pull_request.closed_merged.json");
    let a = deliver(&h, "pull_request", "d-same", &body, &sig).unwrap();
    let b = deliver(&h, "pull_request", "d-same", &body, &sig).unwrap();
    assert_eq!(a.events[0].id, b.events[0].id, "same X-GitHub-Delivery → same client_id → Duplicate at the log");
    assert_eq!(a.events[0].client_id(), b.events[0].client_id());
}

#[tokio::test]
async fn out_of_order_delivery_is_corrected_by_the_reread() {
    // GitHub delivers `closed(merged)` first and the older `synchronize` second (no ordering
    // guarantee). The handler relays both as reported; the re-read after the late one fetches the
    // PR, finds it merged, and emits the corrective `merged` plus the watermark.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/pulls/41")))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("rest/pull.merged.json")).insert_header("ETag", "W/\"pr-v9\""))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    let h = handler();
    let (merged_body, s1) = signed("webhooks/pull_request.closed_merged.json");
    let (sync_body, s2) = signed("webhooks/pull_request.synchronize.json");
    let first = deliver(&h, "pull_request", "d-10", &merged_body, &s1).unwrap();
    let late = deliver(&h, "pull_request", "d-9", &sync_body, &s2).unwrap();
    assert_eq!(content(&first.events[0])["event"], "merged");
    assert_eq!(content(&late.events[0])["event"], "synchronized");

    // the service runs the late delivery's re-read; the fold (from the first delivery) already
    // says merged with head sha-pr-head-002 but has no watermark yet
    let known = Known { external_version: None, head_sha: Some("sha-pr-head-002".into()), pr_status: Some("synchronized".into()) };
    let c = client(&server.uri());
    let out = reread(&c, &h.author, &late.rereads[0], &known).await.unwrap();
    assert!(!out.unchanged);
    assert_eq!(out.external_version.as_deref(), Some("2025-10-24T11:00:00Z"));
    let types: Vec<&str> = out.events.iter().filter_map(|e| e.event_type()).collect();
    assert_eq!(types, vec![change_event_type(), "adapter.synced"]);
    let corrective = content(&out.events[0]);
    assert_eq!(corrective["event"], "merged");
    assert_eq!(corrective["merge_sha"], "sha-merge-041");
    assert_eq!(corrective["ref"], "reread:d-9:2025-10-24T11:00:00Z");
    let synced = content(&out.events[1]);
    assert_eq!(synced["direction"], "in");
    assert_eq!(synced["external_id"], "example/service#41");
    assert_eq!(synced["external_version"], "2025-10-24T11:00:00Z");

    // a second re-read at the same version is a no-op (watermark)
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/pulls/41")))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("rest/pull.merged.json")))
        .mount(&server)
        .await;
    let known2 = Known { external_version: Some("2025-10-24T11:00:00Z".into()), head_sha: Some("sha-pr-head-002".into()), pr_status: Some("merged".into()) };
    let again = reread(&c, &h.author, &late.rereads[0], &known2).await.unwrap();
    assert!(again.unchanged);
    assert!(again.events.is_empty());
}

#[tokio::test]
async fn reread_of_an_open_pr_with_a_known_head_only_emits_the_watermark() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/pulls/41")))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("rest/pull.open.json")))
        .mount(&server)
        .await;
    let h = handler();
    let (body, sig) = signed("webhooks/pull_request.synchronize.json");
    let out = deliver(&h, "pull_request", "d-20", &body, &sig).unwrap();
    let known = Known { external_version: Some("2025-10-24T10:05:00Z".into()), head_sha: Some("sha-pr-head-002".into()), pr_status: Some("synchronized".into()) };
    let rr = reread(&client(&server.uri()), &h.author, &out.rereads[0], &known).await.unwrap();
    let types: Vec<&str> = rr.events.iter().filter_map(|e| e.event_type()).collect();
    assert_eq!(types, vec!["adapter.synced"]);
}

#[tokio::test]
async fn issue_reread_produces_the_inbound_watermark() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/103")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(103, "t", "b", &["sc:state:cancelled"], "closed", "2025-10-24T12:00:00Z")))
        .mount(&server)
        .await;
    let h = handler();
    let (body, sig) = signed("webhooks/issues.closed.json");
    let out = deliver(&h, "issues", "d-30", &body, &sig).unwrap();
    let rr = reread(&client(&server.uri()), &h.author, &out.rereads[0], &Known::default()).await.unwrap();
    assert_eq!(rr.events.len(), 1);
    let c = content(&rr.events[0]);
    assert_eq!(c["direction"], "in");
    assert_eq!(c["fields"], json!(["state", "labels"]));
    assert_eq!(c["external_version"], "2025-10-24T12:00:00Z");
}

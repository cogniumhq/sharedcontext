//! Outbound (mode A) against wiremock: marker-first create, idempotent retries, heal, whole-body
//! update with label merge, relations, rate limits.

mod common;

use common::*;
use serde_json::json;
use std::sync::Arc;
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use sharedcontext::github::client::RelationOutcome;
use sharedcontext::github::outbound::{Action, FIELDS_OWNED_ISSUE};
use sharedcontext::github::render::render_issue;
use sharedcontext::github::{NodeView, Projection, Projector, SnapshotIndex};

const ISSUE_READY: &str = "tk_01JB000000000000000000008"; // ready, no github ref in the fixture
const ISSUE_WITH_REF: &str = "tk_01JB000000000000000000007"; // refs.github = example/service#103

fn projector(server: &MockServer, views: &[NodeView]) -> Projector {
    let idx = SnapshotIndex::from_views(views.iter(), &format!("{OWNER}/{REPO}"));
    Projector::new(client(&server.uri()), render_cfg(), author(), Arc::new(idx))
}

async fn mount_search_empty(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/search/issues"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("rest/search.empty.json")))
        .mount(server)
        .await;
}

#[tokio::test]
async fn first_create_is_marker_first_and_returns_ref_set_and_synced() {
    let server = MockServer::start().await;
    let v = view(ISSUE_READY);
    let rendered = render_issue(&render_cfg(), &v);
    mount_search_empty(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues")))
        .and(header("Authorization", "Bearer ghs_test_token"))
        .and(header("X-GitHub-Api-Version", "2022-11-28"))
        .and(body_partial_json(json!({"title": rendered.title, "body": rendered.body_markdown, "labels": ["sc:state:ready"]})))
        .respond_with(ResponseTemplate::new(201).set_body_json(issue_json(120, &rendered.title, &rendered.body_markdown, &["sc:state:ready"], "open", "2025-10-24T13:00:00Z")))
        .expect(1)
        .mount(&server)
        .await;

    let p = projector(&server, std::slice::from_ref(&v));
    let out = p.project(&v).await.expect("project");
    assert_eq!(out.action, Action::Created);
    assert_eq!(out.external_id.as_deref(), Some("example/service#120"));
    assert_eq!(out.external_version.as_deref(), Some("2025-10-24T13:00:00Z"));
    assert_eq!(out.events.len(), 2);
    let rs = events_of(&out.events, "ref.set");
    assert_eq!(rs.len(), 1);
    let c = content(rs[0]);
    assert_eq!(c["system"], "github");
    assert_eq!(c["external_id"], "example/service#120");
    assert_eq!(c["url"], "https://github.com/example/service/issues/120");
    assert_eq!(c["fields_owned"], json!(FIELDS_OWNED_ISSUE));
    assert_eq!(rs[0].node_id(), Some(ISSUE_READY));
    assert!(rs[0].id_matches());
    let sy = events_of(&out.events, "adapter.synced");
    assert_eq!(sy.len(), 1);
    let c = content(sy[0]);
    assert_eq!(c["direction"], "out");
    assert_eq!(c["fields"], json!(["title", "body", "labels"]));
    assert_eq!(c["external_version"], "2025-10-24T13:00:00Z");

    // the search ran before the create
    let reqs = server.received_requests().await.unwrap();
    let order: Vec<String> = reqs.iter().map(|r| format!("{} {}", r.method, r.url.path())).collect();
    assert_eq!(order, vec!["GET /search/issues", "POST /repos/example/service/issues"]);
    assert!(reqs[0].url.query().unwrap().contains(&format!("repo%3Aexample%2Fservice%20in%3Abody%20%22{ISSUE_READY}%22")));
}

#[tokio::test]
async fn retry_after_the_create_never_creates_twice() {
    let server = MockServer::start().await;
    let v = view(ISSUE_READY);
    let rendered = render_issue(&render_cfg(), &v);
    mount_search_empty(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues")))
        .respond_with(ResponseTemplate::new(201).set_body_json(issue_json(120, &rendered.title, &rendered.body_markdown, &["sc:state:ready"], "open", "2025-10-24T13:00:00Z")))
        .expect(1)
        .mount(&server)
        .await;
    // the second projection (service retry before the ref.set folded) must not search-and-create
    // again: the projector remembers, reads the issue back and finds it unchanged.
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/120")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(120, &rendered.title, &rendered.body_markdown, &["sc:state:ready"], "open", "2025-10-24T13:00:00Z")).insert_header("ETag", "W/\"v1\""))
        .mount(&server)
        .await;

    let p = projector(&server, std::slice::from_ref(&v));
    let first = p.project(&v).await.unwrap();
    let second = p.project(&v).await.unwrap();
    assert_eq!(first.action, Action::Created);
    assert_eq!(second.action, Action::Unchanged);
    assert!(second.events.is_empty(), "nothing new to append on an unchanged node");
    let posts = server.received_requests().await.unwrap().iter().filter(|r| r.method == "POST").count();
    assert_eq!(posts, 1);
}

#[tokio::test]
async fn heal_when_the_marker_search_finds_an_issue_the_log_forgot() {
    let server = MockServer::start().await;
    let v = view(ISSUE_READY);
    let rendered = render_issue(&render_cfg(), &v);
    // search returns an existing issue carrying the marker but a stale body + a human label
    let mut found = fixture_json("rest/search.found.json");
    found["items"][0]["body"] = json!(format!("{}\nold body", sharedcontext::github::render::marker(ISSUE_READY)));
    found["items"][0]["labels"] = json!([{"name": "bug"}, {"name": "sc:state:backlog"}]);
    Mock::given(method("GET")).and(path("/search/issues")).respond_with(ResponseTemplate::new(200).set_body_json(found)).mount(&server).await;
    Mock::given(method("PATCH"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/120")))
        .and(body_partial_json(json!({"labels": ["bug", "sc:state:ready"]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(120, &rendered.title, &rendered.body_markdown, &["bug", "sc:state:ready"], "open", "2025-10-24T13:05:00Z")))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST")).and(path(format!("/repos/{OWNER}/{REPO}/issues"))).respond_with(ResponseTemplate::new(500)).expect(0).mount(&server).await;

    let p = projector(&server, std::slice::from_ref(&v));
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Healed);
    assert_eq!(events_of(&out.events, "ref.set").len(), 1, "ref.set re-issued for the found issue");
    assert_eq!(events_of(&out.events, "adapter.synced").len(), 1);
    assert_eq!(out.external_version.as_deref(), Some("2025-10-24T13:05:00Z"));
}

#[tokio::test]
async fn update_path_uses_the_logged_ref_and_keeps_foreign_labels() {
    let server = MockServer::start().await;
    let v = view(ISSUE_WITH_REF);
    let rendered = render_issue(&render_cfg(), &v);
    assert_eq!(v.github_ref().unwrap().external_id, "example/service#103");
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/103")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(103, "old title", "old body", &["security", "sc:state:ready"], "open", "2025-10-24T10:30:00Z")).insert_header("ETag", "W/\"a\""))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/103")))
        .and(body_partial_json(json!({"title": rendered.title, "body": rendered.body_markdown, "labels": ["security", "sc:state:cancelled"]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(103, &rendered.title, &rendered.body_markdown, &["security", "sc:state:cancelled"], "open", "2025-10-24T13:10:00Z")))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/search/issues")).respond_with(ResponseTemplate::new(500)).expect(0).mount(&server).await;

    let p = projector(&server, std::slice::from_ref(&v));
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Updated);
    assert!(events_of(&out.events, "ref.set").is_empty(), "the log already has the ref");
    let sy = events_of(&out.events, "adapter.synced");
    assert_eq!(content(sy[0])["external_version"], "2025-10-24T13:10:00Z");
    // the PATCH never carries `state`
    let patch = server.received_requests().await.unwrap().into_iter().find(|r| r.method == "PATCH").unwrap();
    let body: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
    assert!(body.get("state").is_none() && body.get("assignees").is_none());
}

#[tokio::test]
async fn unchanged_render_is_a_no_op_and_the_second_read_is_conditional() {
    let server = MockServer::start().await;
    let v = view(ISSUE_WITH_REF);
    let rendered = render_issue(&render_cfg(), &v);
    let same = issue_json(103, &rendered.title, &rendered.body_markdown, &["sc:state:cancelled"], "open", "2025-10-24T10:30:00Z");
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/103")))
        .and(header("If-None-Match", "W/\"a\""))
        .respond_with(ResponseTemplate::new(304))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/103")))
        .respond_with(ResponseTemplate::new(200).set_body_json(same).insert_header("ETag", "W/\"a\""))
        .mount(&server)
        .await;
    let p = projector(&server, std::slice::from_ref(&v));
    assert_eq!(p.project(&v).await.unwrap().action, Action::Unchanged);
    assert_eq!(p.project(&v).await.unwrap().action, Action::Unchanged);
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[1].headers.get("if-none-match").is_some(), "second read sends If-None-Match");
    assert!(reqs.iter().all(|r| r.method == "GET"));
}

#[tokio::test]
async fn parent_and_blockers_become_sub_issue_and_dependency_calls() {
    let server = MockServer::start().await;
    // a child of the epic, blocked by an already-projected issue
    let mut v = view(ISSUE_READY);
    v.parent = Some("tk_epic".into());
    v.open_blockers = vec!["tk_blocker".into()];
    v.dependency_blocked = true;
    let rendered = render_issue(&render_cfg(), &v);
    let mut epic = NodeView { id: "tk_epic".into(), kind: "epic".into(), ..Default::default() };
    epic.refs.insert("github".into(), sharedcontext::github::view::RefView { external_id: "example/service#1".into(), ..Default::default() });
    let mut blocker = NodeView { id: "tk_blocker".into(), kind: "issue".into(), ..Default::default() };
    blocker.refs.insert("github".into(), sharedcontext::github::view::RefView { external_id: "example/service#2".into(), ..Default::default() });

    mount_search_empty(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues")))
        .respond_with(ResponseTemplate::new(201).set_body_json(issue_json(120, &rendered.title, &rendered.body_markdown, &["sc:state:ready"], "open", "2025-10-24T13:00:00Z")))
        .mount(&server)
        .await;
    // sub-issue link on the parent, with the child's database id (2_000_120)
    Mock::given(method("POST"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/1/sub_issues")))
        .and(body_partial_json(json!({"sub_issue_id": 2_000_120})))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": 2_000_120, "number": 120})))
        .expect(1)
        .mount(&server)
        .await;
    // the blocker's database id is fetched, then the dependency is added (422 = already there)
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/2")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(2, "blocker", "b", &[], "open", "2025-10-24T09:00:00Z")))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/120/dependencies/blocked_by")))
        .and(body_partial_json(json!({"issue_id": 2_000_002})))
        .respond_with(ResponseTemplate::new(422).set_body_json(fixture_json("rest/relation.422.json")))
        .expect(1)
        .mount(&server)
        .await;

    let p = projector(&server, &[v.clone(), epic, blocker]);
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Created);
    assert_eq!(out.relations.len(), 2);
    assert_eq!(out.relations[0].relation, "parent");
    assert_eq!(out.relations[0].outcome, Some(RelationOutcome::Added));
    assert_eq!(out.relations[1].relation, "blocked_by");
    assert_eq!(out.relations[1].outcome, Some(RelationOutcome::AlreadyPresent));
    assert!(rendered.body_markdown.contains("**Blocked by (open):** `tk_blocker`"), "relation is also text");
}

#[tokio::test]
async fn secondary_rate_limit_retry_after_is_honoured() {
    // real time on purpose: tokio's paused clock auto-advances past reqwest's own timeout while a
    // socket is in flight, which makes the first request fail instead of being limited
    let server = MockServer::start().await;
    let v = view(ISSUE_READY);
    let rendered = render_issue(&render_cfg(), &v);
    mount_search_empty(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues")))
        .respond_with(ResponseTemplate::new(403).insert_header("Retry-After", "1").set_body_json(fixture_json("rest/secondary_limit.403.json")))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues")))
        .respond_with(ResponseTemplate::new(201).set_body_json(issue_json(120, &rendered.title, &rendered.body_markdown, &["sc:state:ready"], "open", "2025-10-24T13:00:00Z")))
        .expect(1)
        .mount(&server)
        .await;
    let p = projector(&server, std::slice::from_ref(&v));
    let t0 = std::time::Instant::now();
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Created);
    assert!(t0.elapsed() >= std::time::Duration::from_secs(1), "slept Retry-After");
    assert_eq!(server.received_requests().await.unwrap().iter().filter(|r| r.method == "POST").count(), 2);
}

#[tokio::test]
async fn primary_limit_exhaustion_gives_up_after_max_retries() {
    let server = MockServer::start().await;
    let v = view(ISSUE_READY);
    mount_search_empty(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues")))
        .respond_with(ResponseTemplate::new(403).insert_header("Retry-After", "0").insert_header("x-ratelimit-remaining", "0"))
        .mount(&server)
        .await;
    let p = projector(&server, std::slice::from_ref(&v));
    let err = p.project(&v).await.unwrap_err();
    assert!(err.to_string().contains("rate limited after 2 retries"), "{err}");
}

#[tokio::test]
async fn change_node_is_a_sticky_marker_comment_on_its_pr() {
    let server = MockServer::start().await;
    let v = view("tk_01JB000000000000000000018"); // change on example/service#41
    let rendered = sharedcontext::github::render_change(&render_cfg(), &v);
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/41/comments")))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("rest/comments.empty.json")))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/41/comments")))
        .and(body_partial_json(json!({"body": rendered.body_markdown})))
        .respond_with(ResponseTemplate::new(201).set_body_json(comment_json(5001, &rendered.body_markdown, "2025-10-24T13:00:00Z")))
        .expect(1)
        .mount(&server)
        .await;
    // second pass: the comment exists and is identical → no write
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/41/comments")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([comment_json(5001, &rendered.body_markdown, "2025-10-24T13:00:00Z")])))
        .mount(&server)
        .await;
    let p = projector(&server, std::slice::from_ref(&v));
    let first = p.project(&v).await.unwrap();
    assert_eq!(first.action, Action::CommentWritten);
    assert_eq!(first.external_id.as_deref(), Some("example/service#41"));
    assert_eq!(events_of(&first.events, "ref.set").len(), 1);
    assert_eq!(content(events_of(&first.events, "adapter.synced")[0])["fields"], json!(["comment"]));
    let second = p.project(&v).await.unwrap();
    assert_eq!(second.action, Action::Unchanged);
    assert!(second.events.is_empty());
}

#[tokio::test]
async fn capabilities_declare_marker_idempotency_and_the_inbound_stream() {
    let server = MockServer::start().await;
    let p = projector(&server, &[]);
    let c = p.capabilities();
    assert_eq!(c.backend, "github");
    assert_eq!(c.idempotency, "marker");
    assert_eq!(c.max_depth, 8);
    assert!(c.inbound.iter().any(|x| x.starts_with("change.")));
    assert!(c.inbound.contains(&"external.state_changed".to_string()));
    assert_eq!(c.fields_owned, vec!["labels".to_string()]);
    assert_eq!((c.goals.as_str(), c.goals_as.as_str()), ("mirror", "label:sc:goal:<slug>"), "GitHub mirrors goals as labels");
}

#[tokio::test]
async fn goal_nodes_are_not_projected() {
    // no mocks mounted: any HTTP call would fail the projection
    let server = MockServer::start().await;
    let p = projector(&server, &[]);
    let goal = common::views().into_iter().find(|v| v.is_goal()).expect("fixture goal");
    let out = p.project(&goal).await.unwrap();
    assert!(matches!(out.action, Action::Skipped(ref why) if why.starts_with("goal")), "{:?}", out.action);
    assert!(out.events.is_empty());
    assert!(server.received_requests().await.unwrap_or_default().is_empty(), "no GitHub call for a goal");
}

//! Periodic reconcile by `external_version` against wiremock.

mod common;

use common::*;
use serde_json::json;
use std::sync::Arc;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use sharedcontext::github::reconcile::{reconcile, Verdict};
use sharedcontext::github::render::render_issue;
use sharedcontext::github::view::{RefView, SyncedView};
use sharedcontext::github::{NodeView, Projector, SnapshotIndex};

fn with_ref(mut v: NodeView, number: u64, version: &str) -> NodeView {
    v.refs.insert(
        "github".into(),
        RefView {
            external_id: format!("{OWNER}/{REPO}#{number}"),
            url: Some(format!("https://github.com/{OWNER}/{REPO}/issues/{number}")),
            fields_owned: vec!["labels".into()],
            synced: Some(SyncedView { direction: "out".into(), fields: vec![], external_version: Some(version.into()), seq: 1 }),
        },
    );
    v
}

#[tokio::test]
async fn reconcile_rerenders_stale_nodes_and_signals_external_closes() {
    let server = MockServer::start().await;
    let cfg = render_cfg();

    // A: in sync — GitHub holds exactly the render at the known version
    let a = with_ref(view("tk_01JB000000000000000000008"), 201, "2025-10-24T13:00:00Z");
    let ra = render_issue(&cfg, &a);
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/201")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(201, &ra.title, &ra.body_markdown, &["sc:state:ready"], "open", "2025-10-24T13:00:00Z")))
        .mount(&server)
        .await;

    // B: stale — someone edited the body on GitHub (version moved) → whole-body re-render
    let b = with_ref(view("tk_01JB000000000000000000009"), 202, "2025-10-24T13:00:00Z");
    let rb = render_issue(&cfg, &b);
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/202")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(202, &rb.title, "edited by a human", &["sc:state:ready", "triage"], "open", "2025-10-24T14:00:00Z")))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/202")))
        .and(body_partial_json(json!({"body": rb.body_markdown, "labels": ["triage", "sc:state:ready"]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(202, &rb.title, &rb.body_markdown, &["triage", "sc:state:ready"], "open", "2025-10-24T14:05:00Z")))
        .expect(1)
        .mount(&server)
        .await;

    // C: externally closed while the fold says ready → signal + re-render (labels still say ready)
    let c = with_ref(view("tk_01JB000000000000000000013"), 203, "2025-10-24T13:00:00Z");
    let rc = render_issue(&cfg, &c);
    // GitHub holds the current render's labels (`sc:state:ready` and, since this issue serves a
    // goal through its epic, `sc:goal:<slug>`), so only the external close differs
    let rc_labels: Vec<&str> = rc.labels.iter().map(|l| l.as_str()).collect();
    assert!(rc_labels.contains(&"sc:state:ready"));
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/203")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(203, &rc.title, &rc.body_markdown, &rc_labels, "closed", "2025-10-24T15:00:00Z")))
        .mount(&server)
        .await;
    Mock::given(method("PATCH")).and(path(format!("/repos/{OWNER}/{REPO}/issues/203"))).respond_with(ResponseTemplate::new(500)).expect(0).mount(&server).await;

    // D: fold moved (state done) but GitHub still shows the old render at the known version
    let mut d = with_ref(view("tk_01JB000000000000000000014"), 204, "2025-10-24T13:00:00Z");
    d.state = "done".into();
    d.claimable = false;
    let rd = render_issue(&cfg, &d);
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/204")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(204, &rd.title, "previous render", &["sc:state:ready"], "open", "2025-10-24T13:00:00Z")))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/204")))
        .and(body_partial_json(json!({"labels": ["sc:state:done"]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(204, &rd.title, &rd.body_markdown, &["sc:state:done"], "open", "2025-10-24T16:00:00Z")))
        .expect(1)
        .mount(&server)
        .await;

    // E: closed in the fold, never projected → skipped (no create for history)
    let e = view("tk_01JB000000000000000000011");
    assert!(e.is_terminal() && e.github_ref().is_none());

    let views = vec![a, b, c, d, e];
    let idx = SnapshotIndex::from_views(views.iter(), &format!("{OWNER}/{REPO}"));
    let p = Projector::new(client(&server.uri()), cfg, author(), Arc::new(idx));
    let report = reconcile(&p, &views).await;
    assert_eq!(report.nodes.len(), 5);
    assert_eq!(report.nodes[0].verdict, Verdict::InSync);
    assert!(report.nodes[0].events.is_empty());
    assert_eq!(report.nodes[1].verdict, Verdict::Rerendered);
    assert_eq!(report.nodes[1].external_version.as_deref(), Some("2025-10-24T14:05:00Z"));
    assert_eq!(report.nodes[2].verdict, Verdict::ExternalStateDrift { github_state: "closed".into() });
    let sig = events_of(&report.nodes[2].events, "external.state_changed");
    assert_eq!(sig.len(), 1);
    assert_eq!(content(sig[0])["to"], "closed");
    assert_eq!(content(sig[0])["ref"], "reconcile:2025-10-24T15:00:00Z");
    assert_eq!(report.nodes[3].verdict, Verdict::Rerendered);
    assert!(matches!(report.nodes[4].verdict, Verdict::Skipped(_)));
    // every event is signed and node-tagged; none writes state
    for ev in report.events() {
        assert!(ev.id_matches());
        assert!(ev.node_id().is_some());
        assert!(matches!(ev.event_type(), Some("adapter.synced") | Some("ref.set") | Some("external.state_changed")));
    }
    assert_eq!(report.count(|v| matches!(v, Verdict::Rerendered)), 2);
}

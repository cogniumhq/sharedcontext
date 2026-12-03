//! Body ownership by origin, against wiremock. A runner's pull request body is never written (as
//! built, with the switch on or off); on an issue linked by someone else's `ref.set` the projector
//! writes only its marked section, appends it once, replaces it in place, restores it once if the
//! markers are removed, and keeps every other byte. Who opened an issue is read from the ref's
//! signer, never from its `fields_owned` alone, and a section marker quoted in node text is escaped
//! so it cannot close or open a section.

mod common;

use common::*;
use serde_json::json;
use std::sync::Arc;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use sharedcontext::github::outbound::{Action, OwnGithubRef, ProjectError, RefSigners, FIELDS_OWNED_ISSUE, FIELDS_OWNED_LINKED};
use sharedcontext::github::render::{escape_section_markers, marker, marker_outside_sections, parse_marker, render_issue, render_section, section_open, splice_section, Spliced, BODY_MAX_CHARS, SECTION_CLOSE, SECTION_MAX_BYTES};
use sharedcontext::github::{NodeView, Projector, SnapshotIndex};

const ISSUE_WITH_REF: &str = "tk_01JB000000000000000000007"; // refs.github = example/service#103
const CHANGE_WITH_PR: &str = "tk_01JB000000000000000000018"; // change on example/service#41

const OPENER_BODY: &str = "## What the runner found\n\nSteps to reproduce, written by a person.\n";

/// Someone else's key: a person or another service that linked the issue.
fn other_key() -> String {
    "0e".repeat(32)
}

/// The signer of the GitHub ref, as the service reads it from the log.
struct Signer(Option<String>);
impl RefSigners for Signer {
    fn github_ref_signer(&self, _node_id: &str) -> Option<String> {
        self.0.clone()
    }
}

/// The switch on with the ref signed by `signer`, or off (`None`).
fn projector_signed(server: &MockServer, views: &[NodeView], signer: Option<Option<String>>) -> Projector {
    let idx = SnapshotIndex::from_views(views.iter(), &format!("{OWNER}/{REPO}"));
    let p = Projector::new(client(&server.uri()), render_cfg(), author(), Arc::new(idx));
    match signer {
        Some(s) => p.with_body_sections(Arc::new(Signer(s))),
        None => p,
    }
}

/// The switch on (the ref signed as its `fields_owned` implies: the projector's own key when it
/// records `body_section` or `labels`, someone else's otherwise), or off.
fn projector(server: &MockServer, views: &[NodeView], on: bool) -> Projector {
    let own = views.first().and_then(|v| v.github_ref()).is_some_and(|r| r.fields_owned.iter().any(|f| f == "body_section" || f == "labels"));
    projector_signed(server, views, on.then(|| Some(if own { author().pubkey } else { other_key() })))
}

/// The fixture's issue #103, as if linked by someone else's `ref.set` (`fields_owned` without the
/// projector's `labels`), or by the projector's own earlier link (`body_section`).
fn linked_view(fields_owned: &[&str]) -> NodeView {
    let mut v = view(ISSUE_WITH_REF);
    let r = v.refs.get_mut("github").expect("the fixture links #103");
    r.fields_owned = fields_owned.iter().map(|s| s.to_string()).collect();
    v
}

/// A GitHub stand-in for issue #103 that keeps the body a PATCH sends.
struct IssueStore(Arc<std::sync::Mutex<String>>);
impl Respond for IssueStore {
    fn respond(&self, r: &Request) -> ResponseTemplate {
        let mut body = self.0.lock().unwrap();
        if r.method.as_str() == "PATCH" {
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["body"], "only the body is sent");
            *body = v["body"].as_str().unwrap().to_string();
        }
        ResponseTemplate::new(200).set_body_json(issue_json(103, "the opener's title", &body, &["bug"], "open", "2025-10-24T13:10:00Z"))
    }
}

async fn mount_issue(server: &MockServer, body: &str) -> Arc<std::sync::Mutex<String>> {
    let store = Arc::new(std::sync::Mutex::new(body.to_string()));
    Mock::given(path(format!("/repos/{OWNER}/{REPO}/issues/103"))).respond_with(IssueStore(store.clone())).mount(server).await;
    store
}

async fn patches(server: &MockServer) -> usize {
    server.received_requests().await.unwrap().iter().filter(|r| r.method.as_str() == "PATCH").count()
}

#[tokio::test]
async fn a_runner_opened_pull_request_body_is_never_written_with_the_switch_on_or_off() {
    for on in [false, true] {
        let server = MockServer::start().await;
        let v = view(CHANGE_WITH_PR);
        assert_eq!(v.kind, "change");
        Mock::given(method("GET"))
            .and(path(format!("/repos/{OWNER}/{REPO}/issues/41/comments")))
            .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("rest/comments.empty.json")))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/repos/{OWNER}/{REPO}/issues/41/comments")))
            .respond_with(ResponseTemplate::new(201).set_body_json(comment_json(5001, "x", "2025-10-24T13:00:00Z")))
            .expect(1)
            .mount(&server)
            .await;
        let out = projector(&server, std::slice::from_ref(&v), on).project(&v).await.unwrap();
        assert_eq!(out.action, Action::CommentWritten);
        for r in server.received_requests().await.unwrap() {
            let p = r.url.path().to_string();
            assert!(p.ends_with("/issues/41/comments"), "switch {on}: only the sticky comment is touched, got {} {p}", r.method);
            assert!(!p.contains("/pulls/"), "switch {on}: the pull request itself is never read or written");
        }
    }
}

#[tokio::test]
async fn off_a_linked_issue_gets_the_whole_body_as_before() {
    let server = MockServer::start().await;
    let v = linked_view(&[]);
    let rendered = render_issue(&render_cfg(), &v);
    let store = mount_issue(&server, OPENER_BODY).await;
    Mock::given(method("GET")).and(path("/search/issues")).respond_with(ResponseTemplate::new(500)).expect(0).mount(&server).await;
    // the whole-body PATCH carries title and labels: the IssueStore's body-only assert would fail,
    // so mount a plain PATCH ahead of it
    Mock::given(method("PATCH"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/103")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(103, &rendered.title, &rendered.body_markdown, &["bug"], "open", "2025-10-24T13:10:00Z")))
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    let out = projector(&server, std::slice::from_ref(&v), false).project(&v).await.unwrap();
    assert_eq!(out.action, Action::Updated);
    let _ = store;
}

#[tokio::test]
async fn on_a_linked_issue_gets_one_section_and_the_rest_stays_byte_identical() {
    let server = MockServer::start().await;
    let store = mount_issue(&server, OPENER_BODY).await;
    let v = linked_view(&[]);
    let p = projector(&server, std::slice::from_ref(&v), true);

    // first render: appended once, after a blank line; ref.set records body_section
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Updated);
    assert!(!out.section_restored);
    let rs = events_of(&out.events, "ref.set");
    assert_eq!(rs.len(), 1);
    assert_eq!(content(rs[0])["fields_owned"], json!(FIELDS_OWNED_LINKED));
    assert_eq!(content(events_of(&out.events, "adapter.synced")[0])["fields"], json!(["body_section"]));
    let after = store.lock().unwrap().clone();
    assert!(after.starts_with(OPENER_BODY), "the opener's text is kept byte for byte");
    assert_eq!(after, format!("{OPENER_BODY}\n{}\n", render_section(&render_cfg(), &v)));
    assert_eq!(after.matches(&section_open(ISSUE_WITH_REF)).count(), 1);

    // the log now records body_section, signed by the projector: no second ref.set, and an
    // unchanged render writes nothing
    let v = linked_view(&["body_section"]);
    let p = projector(&server, std::slice::from_ref(&v), true);
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Unchanged);
    assert!(out.events.is_empty());
    assert_eq!(patches(&server).await, 1);

    // the opener edits around the section: a changed render replaces it in place, nothing else moves
    let edited = format!("Preface added later.\n\n{}", after.replace("Steps to reproduce", "Steps to reproduce (edited)"));
    *store.lock().unwrap() = format!("{edited}Trailing note by the opener.\n");
    let mut moved = v.clone();
    moved.state = "in_progress".into();
    let out = p.project(&moved).await.unwrap();
    assert_eq!(out.action, Action::Updated);
    let now = store.lock().unwrap().clone();
    let open = now.find(&section_open(ISSUE_WITH_REF)).unwrap();
    let close = now.find(SECTION_CLOSE).unwrap() + SECTION_CLOSE.len();
    assert_eq!(&now[..open], &edited[..edited.find(&section_open(ISSUE_WITH_REF)).unwrap()]);
    assert_eq!(&now[close..], "\nTrailing note by the opener.\n");
    assert_eq!(&now[open..close], render_section(&render_cfg(), &moved));
    assert!(now.contains("`in_progress`"));
}

#[tokio::test]
async fn on_removed_markers_are_restored_once() {
    let server = MockServer::start().await;
    let v = linked_view(&["body_section"]);
    // the opener deleted the section, markers and all
    let store = mount_issue(&server, OPENER_BODY).await;
    let p = projector(&server, std::slice::from_ref(&v), true);
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Updated);
    assert!(out.section_restored, "counted as section_restored");
    assert!(events_of(&out.events, "ref.set").is_empty(), "the log already records body_section");
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Unchanged, "never more than once");
    assert!(!out.section_restored);
    assert_eq!(store.lock().unwrap().matches(&section_open(ISSUE_WITH_REF)).count(), 1);
}

#[tokio::test]
async fn on_a_body_past_the_host_limit_is_an_error_the_service_parks() {
    let server = MockServer::start().await;
    let big = "x".repeat(BODY_MAX_CHARS - 10);
    let store = mount_issue(&server, &big).await;
    let v = linked_view(&["body_section"]);
    let err = projector(&server, std::slice::from_ref(&v), true).project(&v).await.unwrap_err();
    assert!(matches!(err, ProjectError::BodyTooLong(..)), "{err}");
    assert_eq!(patches(&server).await, 0);
    assert_eq!(*store.lock().unwrap(), big);
}

#[test]
fn the_section_is_capped_with_a_link_to_the_node() {
    let mut v = linked_view(&[]);
    v.pinned_context = (0..400).map(|i| sharedcontext::github::view::PinView { node: v.id.clone(), text: Some(format!("pinned line {i} with some words to fill the section")), by: "p".into() }).collect();
    let s = render_section(&render_cfg(), &v);
    assert!(s.len() <= SECTION_MAX_BYTES, "{}", s.len());
    assert!(s.contains("truncated; the full record: "));
    assert!(s.starts_with(&section_open(&v.id)) && s.ends_with(SECTION_CLOSE));
}

#[test]
fn a_broken_section_is_left_as_text_and_a_new_one_appended() {
    let open = section_open("tk_1");
    let body = format!("a\n{open}\nhalf a section, closing marker removed\nb\n");
    let (out, how) = splice_section(&body, "tk_1", &format!("{open}\nnew\n{SECTION_CLOSE}"));
    assert_eq!(how, Spliced::Appended);
    assert!(out.starts_with(&body), "the opener's text after the broken marker is not swallowed");
    let (again, how) = splice_section(&out, "tk_1", &format!("{open}\nnewer\n{SECTION_CLOSE}"));
    assert_eq!(how, Spliced::Replaced);
    assert!(again.starts_with(&body) && again.contains("newer") && !again.contains("\nnew\n"));
}

#[tokio::test]
async fn on_a_ref_someone_else_signed_with_labels_still_gets_only_the_section() {
    // fields_owned says "opened by the projector", but the projector's key did not sign the ref
    for signer in [Some(other_key()), None] {
        let server = MockServer::start().await;
        let store = mount_issue(&server, OPENER_BODY).await;
        let v = linked_view(FIELDS_OWNED_ISSUE);
        let p = projector_signed(&server, std::slice::from_ref(&v), Some(signer.clone()));
        let out = p.project(&v).await.unwrap();
        assert_eq!(out.action, Action::Updated, "signer {signer:?}");
        let after = store.lock().unwrap().clone();
        assert_eq!(after, format!("{OPENER_BODY}\n{}\n", render_section(&render_cfg(), &v)), "signer {signer:?}: the opener's body is kept, only the section added");
        assert_eq!(content(events_of(&out.events, "ref.set")[0])["fields_owned"], json!(FIELDS_OWNED_LINKED), "signer {signer:?}: the projector records its own link");
    }
}

#[tokio::test]
async fn on_a_body_section_ref_someone_else_signed_is_not_the_projectors_own() {
    let server = MockServer::start().await;
    let store = mount_issue(&server, OPENER_BODY).await;
    let v = linked_view(&["body_section"]);
    let p = projector_signed(&server, std::slice::from_ref(&v), Some(Some(other_key())));
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Updated);
    assert!(!out.section_restored, "a first section, not a restore");
    assert_eq!(events_of(&out.events, "ref.set").len(), 1, "the projector signs its own link");
    assert_eq!(store.lock().unwrap().matches(&section_open(ISSUE_WITH_REF)).count(), 1);
}

#[tokio::test]
async fn on_the_projectors_own_ref_with_labels_renders_the_whole_body_as_opened() {
    let server = MockServer::start().await;
    let v = linked_view(FIELDS_OWNED_ISSUE);
    let rendered = render_issue(&render_cfg(), &v);
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/103")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(103, "old", OPENER_BODY, &["bug"], "open", "2025-10-24T13:00:00Z")))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/103")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(103, &rendered.title, &rendered.body_markdown, &["bug"], "open", "2025-10-24T13:10:00Z")))
        .expect(1)
        .mount(&server)
        .await;
    let out = projector_signed(&server, std::slice::from_ref(&v), Some(Some(author().pubkey))).project(&v).await.unwrap();
    assert_eq!(out.action, Action::Updated);
    let patch = server.received_requests().await.unwrap().into_iter().find(|r| r.method.as_str() == "PATCH").unwrap();
    let sent: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
    assert!(sent.get("title").is_some(), "an issue the projector opened gets the whole render");
    assert!(!sent["body"].as_str().unwrap().contains(&section_open(ISSUE_WITH_REF)));
}

#[test]
fn section_markers_in_node_text_are_escaped() {
    let mut v = linked_view(&[]);
    let close = SECTION_CLOSE.to_string();
    let open = section_open(&v.id);
    v.title = Some(format!("fix {close} then {open}"));
    v.pinned_context = vec![sharedcontext::github::view::PinView { node: v.id.clone(), text: Some(format!("quoted: {open}\nand {close}")), by: "p".into() }];
    let s = render_section(&render_cfg(), &v);
    assert_eq!(s.matches(&open).count(), 1, "only the projector's opening marker");
    assert_eq!(s.matches(SECTION_CLOSE).count(), 1, "only the projector's closing marker");
    assert!(s.starts_with(&open) && s.ends_with(SECTION_CLOSE));
    assert!(s.contains("&lt;!-- /sharedcontext:section -->"), "the quoted marker is shown as text");
    assert_eq!(escape_section_markers("no markers <!-- other -->"), "no markers <!-- other -->");
}

#[tokio::test]
async fn on_a_quoted_marker_in_node_text_never_spills_the_section_into_the_openers_text() {
    let server = MockServer::start().await;
    let store = mount_issue(&server, OPENER_BODY).await;
    let quoting = |mut v: NodeView| {
        let text = format!("a note quoting {SECTION_CLOSE} and {}", section_open(ISSUE_WITH_REF));
        v.pinned_context = vec![sharedcontext::github::view::PinView { node: v.id.clone(), text: Some(text), by: "p".into() }];
        v
    };
    let v = quoting(linked_view(&[]));
    let p = projector(&server, std::slice::from_ref(&v), true);
    p.project(&v).await.unwrap();
    let v = quoting(linked_view(&["body_section"]));
    let p = projector(&server, std::slice::from_ref(&v), true);
    for state in ["in_progress", "review", "in_progress"] {
        let mut moved = v.clone();
        moved.state = state.into();
        p.project(&moved).await.unwrap();
        let now = store.lock().unwrap().clone();
        assert_eq!(now, format!("{OPENER_BODY}\n{}\n", render_section(&render_cfg(), &moved)), "state {state}: one section, replaced in place, nothing left behind");
    }
}

// ── a later ref.set from another signer does not flip an issue the projector opened ──

/// The log as the service reads it: the last github ref's signer, and the projector's own last ref.
struct Log {
    last_signer: Option<String>,
    own: Option<OwnGithubRef>,
}
impl RefSigners for Log {
    fn github_ref_signer(&self, _node_id: &str) -> Option<String> {
        self.last_signer.clone()
    }
    fn own_github_ref(&self, _node_id: &str, pubkey: &str) -> Option<OwnGithubRef> {
        (pubkey == author().pubkey).then(|| self.own.clone()).flatten()
    }
}

fn projector_log(server: &MockServer, v: &NodeView, log: Log) -> Projector {
    let idx = SnapshotIndex::from_views(std::slice::from_ref(v), &format!("{OWNER}/{REPO}"));
    Projector::new(client(&server.uri()), render_cfg(), author(), Arc::new(idx)).with_body_sections(Arc::new(log))
}

fn ext_103() -> String {
    view(ISSUE_WITH_REF).github_ref().unwrap().external_id.clone()
}

fn own(fields: &[&str], external_id: &str) -> Option<OwnGithubRef> {
    Some(OwnGithubRef { external_id: external_id.to_string(), fields_owned: fields.iter().map(|s| s.to_string()).collect() })
}

/// Mount #103 for a whole-body render (GET, then exactly `patches` PATCHes).
async fn mount_whole(server: &MockServer, v: &NodeView, patches: u64) {
    let rendered = render_issue(&render_cfg(), v);
    Mock::given(method("GET"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/103")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(103, "old", "old body", &["bug"], "open", "2025-10-24T13:00:00Z")))
        .mount(server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("/repos/{OWNER}/{REPO}/issues/103")))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue_json(103, &rendered.title, &rendered.body_markdown, &["bug"], "open", "2025-10-24T13:10:00Z")))
        .expect(patches)
        .mount(server)
        .await;
}

#[tokio::test]
async fn on_a_later_foreign_ref_set_keeps_an_issue_the_projector_opened_whole() {
    // The projector opened #103 (its own ref: labels). Someone else then wrote a ref.set for the
    // node (a blocked_by update, say): the folded ref is theirs, listing no labels.
    let server = MockServer::start().await;
    let v = linked_view(&[]);
    mount_whole(&server, &v, 1).await;
    let p = projector_log(&server, &v, Log { last_signer: Some(other_key()), own: own(FIELDS_OWNED_ISSUE, &ext_103()) });
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Updated);
    let patch = server.received_requests().await.unwrap().into_iter().find(|r| r.method.as_str() == "PATCH").unwrap();
    let sent: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
    assert!(sent.get("title").is_some(), "still opened here: the whole render, not a section");
    assert!(!sent["body"].as_str().unwrap().contains(&section_open(ISSUE_WITH_REF)), "no section under its own render");
    assert!(events_of(&out.events, "ref.set").is_empty(), "no body_section ref signed, so ownership does not flip for good");
}

#[tokio::test]
async fn on_the_projectors_own_later_body_section_ref_changes_it_to_linked() {
    // The same signer changing its own claim is the one thing that changes it.
    let server = MockServer::start().await;
    let store = mount_issue(&server, OPENER_BODY).await;
    let v = linked_view(&["body_section"]);
    let p = projector_log(&server, &v, Log { last_signer: Some(author().pubkey), own: own(FIELDS_OWNED_LINKED, &ext_103()) });
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Updated);
    assert_eq!(store.lock().unwrap().clone(), format!("{OPENER_BODY}\n{}\n", render_section(&render_cfg(), &v)));
    assert!(events_of(&out.events, "ref.set").is_empty(), "already its own body_section ref");
}

#[tokio::test]
async fn on_a_foreign_ref_pointing_the_node_at_another_issue_is_linked_there() {
    // The projector's own labels ref was for another issue; #103 is someone else's.
    let server = MockServer::start().await;
    let store = mount_issue(&server, OPENER_BODY).await;
    let v = linked_view(&[]);
    let p = projector_log(&server, &v, Log { last_signer: Some(other_key()), own: own(FIELDS_OWNED_ISSUE, "example/service#7") });
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Updated);
    assert_eq!(store.lock().unwrap().clone(), format!("{OPENER_BODY}\n{}\n", render_section(&render_cfg(), &v)));
    assert_eq!(content(events_of(&out.events, "ref.set")[0])["fields_owned"], json!(FIELDS_OWNED_LINKED));
}

// ── a section never carries the node marker, and a marker inside one never heals as opened ──

#[test]
fn a_section_carries_no_node_marker_even_when_node_text_quotes_one() {
    let mut v = linked_view(&[]);
    v.pinned_context = vec![sharedcontext::github::view::PinView { node: v.id.clone(), text: Some(format!("see {}", marker(&v.id))), by: "p".into() }];
    let s = render_section(&render_cfg(), &v);
    assert_eq!(parse_marker(&s), None, "nothing in a section reads as the node's marker");
    assert!(!s.contains(&marker(&v.id)));
    assert!(s.contains("&lt;!-- sharedcontext:node="), "the quoted marker is shown as text");
    let body = format!("{OPENER_BODY}\n{s}\n");
    assert!(!marker_outside_sections(&body, &v.id));
    // an issue the projector opened still carries the marker, outside any section
    assert!(marker_outside_sections(&render_issue(&render_cfg(), &v).body_markdown, &v.id));
}

#[tokio::test]
async fn on_a_lost_ref_and_a_marker_only_inside_a_section_heals_as_linked_never_opened() {
    // An earlier render put the node marker inside the section on the opener's issue; the log then
    // lost the node's ref. The marker search finds the issue: it is healed as linked.
    let server = MockServer::start().await;
    let mut v = view(ISSUE_WITH_REF);
    v.refs.remove("github");
    let old_section = format!("{}\n{}\n> old render\n{SECTION_CLOSE}", section_open(&v.id), marker(&v.id));
    let found_body = format!("{OPENER_BODY}\n{old_section}\n");
    Mock::given(method("GET"))
        .and(path("/search/issues"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [issue_json(103, "the opener's title", &found_body, &["bug"], "open", "2025-10-24T13:00:00Z")]})))
        .mount(&server)
        .await;
    let store = mount_issue(&server, &found_body).await;
    let p = projector_log(&server, &v, Log { last_signer: None, own: None });
    let out = p.project(&v).await.unwrap();
    assert_eq!(out.action, Action::Healed);
    let refs = events_of(&out.events, "ref.set");
    assert_eq!(refs.len(), 1);
    assert_eq!(content(refs[0])["fields_owned"], json!(FIELDS_OWNED_LINKED), "linked, never labels (opened)");
    assert_eq!(store.lock().unwrap().clone(), format!("{OPENER_BODY}\n{}\n", render_section(&render_cfg(), &v)), "the opener's text kept; the section replaced in place");
}


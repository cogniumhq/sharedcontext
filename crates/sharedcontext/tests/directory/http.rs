//! The generic HTTP directory client (`directory::http`, feature `directory-http`) against an
//! in-process stub of the open contract `sharedcontext-directory/1`:
//! - the contract's example pages validate against the schemas the crate ships, and the client
//!   reads them as the core's members;
//! - paging follows `next_cursor` with `limit` and the bearer on every page;
//! - complete or error: a page that fails mid-listing, a repeated cursor, too many pages, a body
//!   off the schema, a member listed twice or of another org fail the whole read, never a short
//!   list;
//! - 401/403, 404, 5xx and a redirect map onto the port's errors; fields the contract does not
//!   name are ignored;
//! - memberships are optional: 404 or 501 is `Unsupported`;
//! - the token is never printed.

mod common;

use common::schema::{Schemas, MEMBERS, MEMBERSHIPS};
use serde_json::{json, Value};
use sharedcontext::directory::http::{HttpDirectory, HttpDirectoryConfig, Token};
use sharedcontext::directory::{Directory, DirectoryError, CUSTODY_DIRECTORY, CUSTODY_SELF};
use std::time::Duration;
use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "dir-token-0123456789-secret";
const ORG: &str = "org-a";
const MEMBERS_PATH: &str = "/sharedcontext-directory/v1/orgs/org-a/members";

const PAGE_1: &str = include_str!("../../contracts/sharedcontext-directory-1/examples/members-page-1.json");
const PAGE_2: &str = include_str!("../../contracts/sharedcontext-directory-1/examples/members-page-2.json");
const OMITTED: &str = include_str!("../../contracts/sharedcontext-directory-1/examples/members-omitted-fields.json");
const MEMBERSHIPS_PAGE: &str = include_str!("../../contracts/sharedcontext-directory-1/examples/memberships.json");

fn page(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn base(server: &MockServer) -> String {
    format!("{}/sharedcontext-directory/v1", server.uri())
}

fn client(server: &MockServer, edit: impl FnOnce(HttpDirectoryConfig) -> HttpDirectoryConfig) -> HttpDirectory {
    HttpDirectory::new(edit(HttpDirectoryConfig::new(base(server), Token::new(TOKEN)).timeout(Duration::from_secs(5))))
}

/// Run a blocking read off the runtime's workers.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

async fn members(server: &MockServer, edit: impl FnOnce(HttpDirectoryConfig) -> HttpDirectoryConfig + Send + 'static) -> Result<Vec<sharedcontext::directory::DirectoryMember>, DirectoryError> {
    let c = client(server, edit);
    blocking(move || c.members(ORG)).await
}

/// The first page (no cursor) answers `body`.
async fn first_page(server: &MockServer, resp: ResponseTemplate) {
    Mock::given(method("GET")).and(path(MEMBERS_PATH)).and(query_param_is_missing("cursor")).respond_with(resp).mount(server).await;
}

/// The page at `cursor` answers `resp`.
async fn page_at(server: &MockServer, cursor: &str, resp: ResponseTemplate) {
    Mock::given(method("GET")).and(path(MEMBERS_PATH)).and(query_param("cursor", cursor)).respond_with(resp).mount(server).await;
}

fn ok(v: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(v)
}

fn one_member(id: &str) -> Value {
    json!({"member_id": id, "org_id": ORG, "user_id": format!("u-{id}"), "kind": "person", "role": "member", "lifecycle": "active", "teams": [], "keys": []})
}

// ---- the schemas ----------------------------------------------------------------------------------

/// The example pages the contract ships are valid; documents off the contract are not.
#[test]
fn the_examples_validate_against_the_schemas() {
    let s = Schemas::load();
    for p in [PAGE_1, PAGE_2, OMITTED] {
        s.check(MEMBERS, &page(p)).unwrap();
    }
    s.check(MEMBERSHIPS, &page(MEMBERSHIPS_PAGE)).unwrap();
    // additive fields stay valid (no additionalProperties: false)
    let mut extra = page(PAGE_1);
    extra["total"] = 3.into();
    extra["members"][0]["avatar_url"] = "https://img.example.org/a.png".into();
    s.check(MEMBERS, &extra).unwrap();
    // off the contract
    let bad = |edit: &dyn Fn(&mut Value)| {
        let mut v = page(PAGE_1);
        edit(&mut v);
        s.check(MEMBERS, &v).is_err()
    };
    assert!(bad(&|v| *v = json!({"next_cursor": null})), "members is required");
    assert!(bad(&|v| v["members"][0]["kind"] = "robot".into()));
    assert!(bad(&|v| v["members"][0]["lifecycle"] = "invited".into()));
    assert!(bad(&|v| v["members"][0]["keys"][0]["pubkey"] = "AB".repeat(32).into()), "lowercase hex only");
    assert!(bad(&|v| v["members"][0]["keys"][0]["custody"] = "vendor".into()));
    assert!(bad(&|v| {
        v["members"][0].as_object_mut().unwrap().remove("teams");
    }));
    assert!(bad(&|v| v["next_cursor"] = 7.into()));
    assert!(bad(&|v| {
        v["members"][1].as_object_mut().unwrap().remove("sponsor_member_id");
    }), "an agent carries its sponsor");
    assert!(bad(&|v| v["members"][1]["sponsor_member_id"] = Value::Null), "an agent's sponsor is not null");
    assert!(!bad(&|v| {
        v["members"][0].as_object_mut().unwrap().remove("title");
    }), "a person's optional fields may be omitted");
}

/// A server that omits the optional fields (never null): the agent keeps its sponsor, the person
/// reads with none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn omitted_optional_fields_read_as_none() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/sharedcontext-directory/v1/orgs/org_a/members")).respond_with(ok(page(OMITTED))).mount(&server).await;
    let c = client(&server, |c| c);
    let ms = blocking(move || c.members("org_a")).await.unwrap();
    assert_eq!((ms[0].title.as_deref(), ms[0].sponsor_member_id.as_deref(), ms[0].sponsor_active), (None, None, None));
    assert_eq!((ms[1].sponsor_member_id.as_deref(), ms[1].sponsor_active), (Some("mem_helper"), Some(false)));
    assert!(ms[1].custodied_key().is_some());
}

// ---- paging -----------------------------------------------------------------------------------------

/// Two pages: `limit` on each, the cursor on the second, the bearer on both; the members are the
/// core's shape (custody, revocation, teams sorted, sponsor).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pages_are_followed_to_the_end() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(MEMBERS_PATH))
        .and(query_param("limit", "2"))
        .and(query_param_is_missing("cursor"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(header("accept", "application/json"))
        .respond_with(ok(page(PAGE_1)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(MEMBERS_PATH))
        .and(query_param("limit", "2"))
        .and(query_param("cursor", "page-2"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ok(page(PAGE_2)))
        .expect(1)
        .mount(&server)
        .await;
    let ms = members(&server, |c| c.page_size(2)).await.unwrap();
    let ids: Vec<&str> = ms.iter().map(|m| m.member_id.as_str()).collect();
    assert_eq!(ids, ["m-owner", "m-agent", "m-left"]);
    let agent = &ms[1];
    assert!(agent.is_agent());
    assert_eq!(agent.sponsor_member_id.as_deref(), Some("m-owner"));
    assert_eq!(agent.sponsor_active, Some(true));
    assert_eq!(agent.teams, ["team-a", "team-b"]);
    assert_eq!(agent.keys[0].custody, CUSTODY_DIRECTORY);
    assert_eq!(agent.custodied_key(), Some("b".repeat(64).as_str()));
    assert_eq!(ms[0].keys[0].custody, CUSTODY_SELF);
    assert_eq!(ms[0].title.as_deref(), Some("Engineering lead"));
    assert_eq!((ms[2].lifecycle.as_str(), ms[2].pubkey()), ("retired", None), "a revoked key maps to nothing");
    // the port
    let c = client(&server, |c| c.page_size(2));
    server.reset().await;
    first_page(&server, ok(json!({"members": [one_member("m-1")], "next_cursor": ""}))).await;
    let via_port = blocking(move || Directory::members(&c, ORG)).await.unwrap();
    assert_eq!(via_port.len(), 1, "an empty next_cursor ends the listing");
}

/// An absent `next_cursor` ends the listing; an org id is percent-encoded in the path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_absent_cursor_is_the_last_page_and_ids_are_encoded() {
    let server = MockServer::start().await;
    let mut m = one_member("m-1");
    m["org_id"] = "org a/b".into();
    Mock::given(method("GET")).and(path("/sharedcontext-directory/v1/orgs/org%20a%2Fb/members")).respond_with(ok(json!({"members": [m]}))).expect(1).mount(&server).await;
    let c = client(&server, |c| c);
    let ms = blocking(move || c.members("org a/b")).await.unwrap();
    assert_eq!(ms.len(), 1);
}

// ---- complete or error ---------------------------------------------------------------------------

/// A page that fails after a good one fails the read: never the first page alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_error_mid_listing_is_an_error_not_a_short_list() {
    let server = MockServer::start().await;
    first_page(&server, ok(page(PAGE_1))).await;
    page_at(&server, "page-2", ResponseTemplate::new(503).set_body_string("upstream busy")).await;
    assert_eq!(members(&server, |c| c).await, Err(DirectoryError::Http(503, "upstream busy".into())));
    // a body off the schema on page 2, likewise
    server.reset().await;
    first_page(&server, ok(page(PAGE_1))).await;
    page_at(&server, "page-2", ok(json!({"next_cursor": null}))).await;
    assert!(matches!(members(&server, |c| c).await, Err(DirectoryError::Decode(m)) if m.contains("page 2")));
}

/// A cursor seen before fails the read, whether at once or after a cycle; so do more pages than
/// `max_pages`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_cursor_and_too_many_pages_fail_the_read() {
    let server = MockServer::start().await;
    first_page(&server, ok(json!({"members": [one_member("m-1")], "next_cursor": "c1"}))).await;
    page_at(&server, "c1", ok(json!({"members": [one_member("m-2")], "next_cursor": "c1"}))).await;
    assert!(matches!(members(&server, |c| c).await, Err(DirectoryError::Decode(m)) if m.contains("repeats")));
    server.reset().await;
    first_page(&server, ok(json!({"members": [one_member("m-1")], "next_cursor": "c1"}))).await;
    page_at(&server, "c1", ok(json!({"members": [one_member("m-2")], "next_cursor": "c2"}))).await;
    page_at(&server, "c2", ok(json!({"members": [one_member("m-3")], "next_cursor": "c1"}))).await;
    assert!(matches!(members(&server, |c| c).await, Err(DirectoryError::Decode(m)) if m.contains("repeats")), "a cycle");
    // three pages, two allowed
    server.reset().await;
    first_page(&server, ok(json!({"members": [one_member("m-1")], "next_cursor": "c1"}))).await;
    page_at(&server, "c1", ok(json!({"members": [one_member("m-2")], "next_cursor": "c2"}))).await;
    page_at(&server, "c2", ok(json!({"members": [one_member("m-3")], "next_cursor": null}))).await;
    assert!(matches!(members(&server, |c| c.max_pages(2)).await, Err(DirectoryError::Decode(m)) if m.contains("max_pages")));
    assert_eq!(members(&server, |c| c.max_pages(3)).await.unwrap().len(), 3);
}

/// Bodies off the contract are `Decode`; a member listed twice or of another org fails the read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bodies_off_the_contract_fail_the_read() {
    let server = MockServer::start().await;
    let cases: Vec<(&str, ResponseTemplate)> = vec![
        ("not json", ResponseTemplate::new(200).set_body_string("<html>login</html>")),
        ("a bare array", ok(json!([one_member("m-1")]))),
        ("no kind", ok(json!({"members": [{"member_id": "m-1", "org_id": ORG, "user_id": "", "role": "", "lifecycle": "active", "teams": [], "keys": []}]}))),
        ("kind robot", ok(json!({"members": [one_member("m-1").as_object().cloned().map(|mut o| { o.insert("kind".into(), "robot".into()); o }).unwrap()]}))),
        ("lifecycle invited", ok(json!({"members": [one_member("m-1").as_object().cloned().map(|mut o| { o.insert("lifecycle".into(), "invited".into()); o }).unwrap()]}))),
        ("a bad pubkey", ok(json!({"members": [one_member("m-1").as_object().cloned().map(|mut o| { o.insert("keys".into(), json!([{"pubkey": "AB".repeat(32), "custody": "self"}])); o }).unwrap()]}))),
        ("a bad custody", ok(json!({"members": [one_member("m-1").as_object().cloned().map(|mut o| { o.insert("keys".into(), json!([{"pubkey": "ab".repeat(32), "custody": "vendor"}])); o }).unwrap()]}))),
        ("an empty member_id", ok(json!({"members": [one_member("")]}))),
        ("an agent without a sponsor", ok(json!({"members": [one_member("m-1").as_object().cloned().map(|mut o| { o.insert("kind".into(), "agent".into()); o }).unwrap()]}))),
        ("listed twice", ok(json!({"members": [one_member("m-1"), one_member("m-1")]}))),
    ];
    for (what, resp) in cases {
        server.reset().await;
        first_page(&server, resp).await;
        assert!(matches!(members(&server, |c| c).await, Err(DirectoryError::Decode(_))), "{what}");
    }
    server.reset().await;
    let mut foreign = one_member("m-2");
    foreign["org_id"] = "org-b".into();
    first_page(&server, ok(json!({"members": [one_member("m-1"), foreign]}))).await;
    assert_eq!(members(&server, |c| c).await, Err(DirectoryError::WrongOrg { org: ORG.into(), foreign: 1 }));
}

/// Fields the contract does not name are ignored, at every level.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_fields_are_ignored() {
    let server = MockServer::start().await;
    let mut p = page(PAGE_2);
    p["total"] = 1.into();
    p["links"] = json!({"self": "x"});
    p["members"][0]["avatar_url"] = "https://img.example.org/a.png".into();
    p["members"][0]["keys"][0]["label"] = "laptop".into();
    first_page(&server, ok(p.clone())).await;
    Schemas::load().check(MEMBERS, &p).unwrap();
    let ms = members(&server, |c| c).await.unwrap();
    assert_eq!(ms.len(), 1);
    assert_eq!(ms[0].member_id, "m-left");
}

// ---- statuses ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn statuses_map_onto_the_port_errors() {
    let server = MockServer::start().await;
    for (status, want) in [(400u16, DirectoryError::Http(400, "boom".into())), (401, DirectoryError::Unauthorized(401)), (403, DirectoryError::Unauthorized(403)), (500, DirectoryError::Http(500, "boom".into())), (501, DirectoryError::Http(501, "boom".into())), (502, DirectoryError::Http(502, "boom".into()))] {
        server.reset().await;
        first_page(&server, ResponseTemplate::new(status).set_body_string("boom")).await;
        assert_eq!(members(&server, |c| c).await, Err(want), "{status}");
    }
    server.reset().await;
    first_page(&server, ResponseTemplate::new(404)).await;
    match members(&server, |c| c).await {
        Err(DirectoryError::NotFound(u)) => assert!(u.ends_with(MEMBERS_PATH) && !u.contains('?'), "{u}"),
        other => panic!("{other:?}"),
    }
    // a redirect is not followed: the bearer goes only to base_url
    server.reset().await;
    first_page(&server, ResponseTemplate::new(302).insert_header("location", "https://elsewhere.example.org/x")).await;
    assert!(matches!(members(&server, |c| c).await, Err(DirectoryError::Http(302, _))));
    // a transport failure
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let c = HttpDirectory::new(HttpDirectoryConfig::new(format!("http://{closed}/v1"), Token::new(TOKEN)).timeout(Duration::from_secs(2)));
    let err = blocking(move || c.members(ORG)).await.unwrap_err();
    assert!(matches!(&err, DirectoryError::Transport(_)), "{err:?}");
    assert!(!err.to_string().contains(TOKEN));
}

// ---- memberships ------------------------------------------------------------------------------------

/// The optional read: served, it is decoded and paged; 404 or 501 is `Unsupported`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memberships_are_optional() {
    let server = MockServer::start().await;
    let p = "/sharedcontext-directory/v1/users/u-owner/memberships";
    Mock::given(method("GET")).and(path(p)).and(query_param("limit", "200")).and(header("authorization", format!("Bearer {TOKEN}").as_str())).respond_with(ok(page(MEMBERSHIPS_PAGE))).mount(&server).await;
    let c = client(&server, |c| c);
    let ms = blocking(move || Directory::memberships(&c, "u-owner")).await.unwrap();
    assert_eq!(ms.iter().map(|m| (m.org_id.as_str(), m.lifecycle.as_str())).collect::<Vec<_>>(), [("org-a", "active"), ("org-b", "paused")]);
    for status in [404u16, 501] {
        server.reset().await;
        Mock::given(method("GET")).and(path(p)).respond_with(ResponseTemplate::new(status)).mount(&server).await;
        let c = client(&server, |c| c);
        assert_eq!(blocking(move || c.memberships("u-owner")).await, Err(DirectoryError::Unsupported("memberships")), "{status}");
    }
    server.reset().await;
    Mock::given(method("GET")).and(path(p)).respond_with(ok(json!({"memberships": [{"org_id": "org-a", "member_id": "m-1", "kind": "person", "role": "member", "lifecycle": "gone"}]}))).mount(&server).await;
    let c = client(&server, |c| c);
    assert!(matches!(blocking(move || c.memberships("u-owner")).await, Err(DirectoryError::Decode(_))));
}

// ---- the token ----------------------------------------------------------------------------------------

/// The token appears in no `Debug` output and no error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_token_is_never_printed() {
    let server = MockServer::start().await;
    let c = client(&server, |c| c);
    for s in [format!("{c:?}"), format!("{:?}", c.config()), format!("{:?}", c.config().token)] {
        assert!(!s.contains(TOKEN) && s.contains("[redacted]"), "{s}");
    }
    first_page(&server, ResponseTemplate::new(401).set_body_string("bad token")).await;
    let err = members(&server, |c| c).await.unwrap_err();
    assert!(!format!("{err:?} {err}").contains(TOKEN));
}

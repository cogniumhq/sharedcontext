//! GitHub App installation tokens against wiremock: minted once and kept, re-minted after the
//! refresh age, re-minted once on a 401, the app JWT verifies with the app's public key. The app
//! key is a throwaway RSA key made when the tests run (`tests/common/test_rsa.rs`).

use serde_json::json;
use sharedcontext::github::app_auth::{rsa_der_from_pem, AppInstallation, REFRESH_AFTER_S};
use sharedcontext::github::client::{ClientConfig, Fetched, GitHubClient};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "../common/test_rsa.rs"]
mod test_rsa;

static RSA: std::sync::LazyLock<test_rsa::TestRsa> = std::sync::LazyLock::new(test_rsa::generate);

fn key() -> &'static str {
    &RSA.pem
}
const T0: u64 = 1_763_280_000; // 2025-11-16T08:00:00Z
const EXPIRES_T0_PLUS_1H: &str = "2025-11-16T09:00:00Z";

fn clock() -> (Arc<AtomicU64>, Arc<dyn Fn() -> u64 + Send + Sync>) {
    let t = Arc::new(AtomicU64::new(T0));
    let c = t.clone();
    (t, Arc::new(move || c.load(Ordering::SeqCst)))
}

fn app(server: &MockServer, clk: Arc<dyn Fn() -> u64 + Send + Sync>) -> Arc<AppInstallation> {
    Arc::new(AppInstallation::new(&server.uri(), "123456", "7890", key()).expect("app").with_clock(clk))
}

fn client(server: &MockServer, app: Arc<AppInstallation>, clk: Arc<dyn Fn() -> u64 + Send + Sync>) -> GitHubClient {
    GitHubClient::new(ClientConfig::new(&server.uri(), "", "example", "service")).expect("client").with_clock(clk).with_app(app)
}

fn issue(n: u64) -> serde_json::Value {
    json!({"number": n, "id": 1000 + n, "node_id": "I_x", "title": "t", "body": "b", "labels": [], "state": "open", "updated_at": "2025-10-24T13:00:00Z"})
}

async fn mint(server: &MockServer, token: &str, times: u64) {
    Mock::given(method("POST"))
        .and(path("/app/installations/7890/access_tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"token": token, "expires_at": EXPIRES_T0_PLUS_1H})))
        .up_to_n_times(times)
        .expect(times)
        .mount(server)
        .await;
}

#[test]
fn app_jwt_verifies_with_the_public_key_and_carries_the_app_claims() {
    let a = AppInstallation::new("http://127.0.0.1:9", "123456", "7890", key()).expect("app");
    let jwt = a.app_jwt(T0).expect("jwt");
    let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    v.validate_exp = false;
    v.required_spec_claims.clear();
    let d = jsonwebtoken::decode::<serde_json::Value>(&jwt, &jsonwebtoken::DecodingKey::from_rsa_raw_components(&RSA.n, &RSA.e), &v).expect("verifies");
    assert_eq!(d.claims["iss"], "123456");
    assert_eq!(d.claims["iat"], T0 - 60);
    assert_eq!(d.claims["exp"], T0 + 540);
    assert_eq!(d.header.alg, jsonwebtoken::Algorithm::RS256);
}

#[test]
fn bad_keys_and_ids_are_refused_without_echoing_the_key() {
    assert!(rsa_der_from_pem(key()).is_ok());
    let pkcs8 = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n";
    assert!(rsa_der_from_pem(pkcs8).unwrap_err().contains("PKCS#8"));
    assert!(rsa_der_from_pem("not a key").is_err());
    let e = AppInstallation::new("http://x", "12a", "7890", key()).unwrap_err().to_string();
    assert!(e.contains("app_id"));
    let e = AppInstallation::new("http://x", "1", "", key()).unwrap_err().to_string();
    assert!(e.contains("installation_id"));
    assert!(!format!("{:?}", AppInstallation::new("http://x", "1", "2", key()).unwrap()).contains("MII"));
}

#[tokio::test]
async fn token_is_minted_once_kept_and_re_minted_after_the_refresh_age() {
    let server = MockServer::start().await;
    let (t, clk) = clock();
    mint(&server, "ghs_first", 1).await;
    Mock::given(method("GET"))
        .and(path("/repos/example/service/issues/1"))
        .and(header("Authorization", "Bearer ghs_first"))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue(1)))
        .expect(2)
        .mount(&server)
        .await;
    let a = app(&server, clk.clone());
    let c = client(&server, a.clone(), clk);
    assert!(matches!(c.get_issue(1, None).await.expect("get"), Fetched::Modified(_)));
    t.store(T0 + REFRESH_AFTER_S - 1, Ordering::SeqCst);
    c.get_issue(1, None).await.expect("kept token");
    server.verify().await;

    // past the refresh age: one more mint, the new token is sent
    server.reset().await;
    mint(&server, "ghs_second", 1).await;
    Mock::given(method("GET"))
        .and(path("/repos/example/service/issues/1"))
        .and(header("Authorization", "Bearer ghs_second"))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue(1)))
        .expect(1)
        .mount(&server)
        .await;
    t.store(T0 + REFRESH_AFTER_S, Ordering::SeqCst);
    c.get_issue(1, None).await.expect("re-minted");
}

#[tokio::test]
async fn a_401_drops_the_token_and_retries_once_with_a_fresh_one() {
    let server = MockServer::start().await;
    let (_t, clk) = clock();
    // first mint answers ghs_revoked, the second ghs_fresh
    Mock::given(method("POST"))
        .and(path("/app/installations/7890/access_tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"token": "ghs_revoked"})))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    mint(&server, "ghs_fresh", 1).await;
    Mock::given(method("GET"))
        .and(path("/repos/example/service/issues/2"))
        .and(header("Authorization", "Bearer ghs_revoked"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"message": "Bad credentials"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/example/service/issues/2"))
        .and(header("Authorization", "Bearer ghs_fresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(issue(2)))
        .expect(1)
        .mount(&server)
        .await;
    let a = app(&server, clk.clone());
    let c = client(&server, a, clk);
    c.get_issue(2, None).await.expect("retried with a fresh token");
}

#[tokio::test]
async fn a_second_401_is_returned_not_looped() {
    let server = MockServer::start().await;
    let (_t, clk) = clock();
    mint(&server, "ghs_a", 2).await;
    Mock::given(method("GET"))
        .and(path("/repos/example/service/issues/3"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"message": "Bad credentials"})))
        .expect(2)
        .mount(&server)
        .await;
    let a = app(&server, clk.clone());
    let c = client(&server, a, clk);
    assert!(c.get_issue(3, None).await.is_err());
}

#[tokio::test]
async fn a_failed_mint_is_an_error_and_nothing_is_kept() {
    let server = MockServer::start().await;
    let (_t, clk) = clock();
    Mock::given(method("POST"))
        .and(path("/app/installations/7890/access_tokens"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"message": "Not Found"})))
        .expect(2)
        .mount(&server)
        .await;
    let a = app(&server, clk);
    assert!(a.token().await.is_err());
    assert!(a.token().await.is_err());
}

#[tokio::test]
async fn an_earlier_expires_at_brings_the_refresh_forward_and_an_expired_one_is_refused() {
    let server = MockServer::start().await;
    let (t, clk) = clock();
    // expires 10 minutes after T0: kept until 5 minutes before that
    Mock::given(method("POST"))
        .and(path("/app/installations/7890/access_tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"token": "ghs_short", "expires_at": "2025-11-16T08:10:00Z"})))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    mint(&server, "ghs_next", 1).await;
    let a = app(&server, clk);
    assert_eq!(a.token().await.unwrap(), "ghs_short");
    t.store(T0 + 299, Ordering::SeqCst);
    assert_eq!(a.token().await.unwrap(), "ghs_short");
    t.store(T0 + 300, Ordering::SeqCst);
    assert_eq!(a.token().await.unwrap(), "ghs_next");

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/app/installations/7890/access_tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"token": "ghs_old", "expires_at": "2025-11-16T07:00:00Z"})))
        .mount(&server)
        .await;
    let (_t, clk) = clock();
    assert!(app(&server, clk).token().await.is_err(), "a token already expired is not kept");
}

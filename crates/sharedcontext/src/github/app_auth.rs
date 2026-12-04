//! GitHub App installation tokens for a live run ([`docs/github-adapter.md`](https://github.com/cogniumhq/sharedcontext/blob/main/docs/github-adapter.md) §1, "the service
//! refreshes it (JWT → `POST /app/installations/{id}/access_tokens`)").
//!
//! An installation access token lives one hour. With a [`AppInstallation`] the client asks it for
//! a token before each request: the token is minted with an app JWT (RS256, `iss` = the app id,
//! `iat` 60 s in the past, `exp` 9 minutes ahead) and kept until [`REFRESH_AFTER_S`] after it was
//! minted; a request answered 401 drops it, and the next request mints a fresh one. The app's
//! private key is held here only; it is never sent, logged or echoed.
//!
//! The key is the PEM GitHub issues for an app (PKCS#1, `BEGIN RSA PRIVATE KEY`). It is decoded
//! to DER here, so no PEM feature is needed from `jsonwebtoken`.

use crate::github::client::GhError;
use base64::Engine;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, USER_AGENT};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;

/// How long a minted installation token is used: 50 minutes of its 60.
pub const REFRESH_AFTER_S: u64 = 50 * 60;
/// With the answer's `expires_at`, a token is also replaced this long before it expires.
pub const REFRESH_BEFORE_EXPIRY_S: u64 = 5 * 60;

/// One app installation: mints and keeps its installation access token.
pub struct AppInstallation {
    base_url: String,
    app_id: String,
    installation_id: String,
    key: jsonwebtoken::EncodingKey,
    http: reqwest::Client,
    user_agent: String,
    /// (token, the time from which a new one is minted)
    cache: tokio::sync::Mutex<Option<(String, u64)>>,
    now_unix: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl std::fmt::Debug for AppInstallation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // never the key or the token
        f.debug_struct("AppInstallation").field("app_id", &self.app_id).field("installation_id", &self.installation_id).finish()
    }
}

#[derive(Deserialize)]
struct AccessToken {
    token: String,
    #[serde(default)]
    expires_at: Option<String>,
}

/// The DER of a PKCS#1 RSA private key in PEM. A PKCS#8 key (`BEGIN PRIVATE KEY`) is refused
/// with a hint; nothing of the key is echoed.
pub fn rsa_der_from_pem(pem: &str) -> Result<Vec<u8>, String> {
    const BEGIN: &str = "-----BEGIN RSA PRIVATE KEY-----";
    const END: &str = "-----END RSA PRIVATE KEY-----";
    let pem = pem.trim();
    if pem.starts_with("-----BEGIN PRIVATE KEY-----") {
        return Err("the app key is PKCS#8; give the PKCS#1 PEM GitHub issues (BEGIN RSA PRIVATE KEY)".into());
    }
    let body = pem.strip_prefix(BEGIN).and_then(|r| r.strip_suffix(END)).ok_or("the app key is not a PEM RSA private key")?;
    let b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| "the app key's PEM body is not base64".to_string())
}

impl AppInstallation {
    /// `base_url` is the API root (`https://api.github.com`; a wiremock URI in tests).
    pub fn new(base_url: &str, app_id: &str, installation_id: &str, private_key_pem: &str) -> Result<Self, GhError> {
        if app_id.is_empty() || !app_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(GhError::Decode("app_id: the GitHub App's numeric id".into()));
        }
        if installation_id.is_empty() || !installation_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(GhError::Decode("installation_id: the installation's numeric id".into()));
        }
        let der = rsa_der_from_pem(private_key_pem).map_err(GhError::Decode)?;
        let key = jsonwebtoken::EncodingKey::from_rsa_der(&der);
        let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?;
        Ok(AppInstallation {
            base_url: base_url.trim_end_matches('/').to_string(),
            app_id: app_id.to_string(),
            installation_id: installation_id.to_string(),
            key,
            http,
            user_agent: concat!("sharedcontext/", env!("CARGO_PKG_VERSION")).into(),
            cache: tokio::sync::Mutex::new(None),
            now_unix: Arc::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)),
        })
    }

    pub fn with_clock(mut self, now_unix: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.now_unix = now_unix;
        self
    }

    /// The app's JWT at `now`: RS256, `{iat: now − 60, exp: now + 540, iss: app_id}`.
    pub fn app_jwt(&self, now: u64) -> Result<String, GhError> {
        #[derive(serde::Serialize)]
        struct Claims<'a> {
            iat: u64,
            exp: u64,
            iss: &'a str,
        }
        let claims = Claims { iat: now.saturating_sub(60), exp: now + 540, iss: &self.app_id };
        jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256), &claims, &self.key).map_err(|e| GhError::Decode(format!("app jwt: {e}")))
    }

    /// The installation token: the kept one until [`REFRESH_AFTER_S`] after it was minted, or
    /// [`REFRESH_BEFORE_EXPIRY_S`] before the answer's `expires_at` if that is sooner; then a
    /// freshly minted one.
    pub async fn token(&self) -> Result<String, GhError> {
        let now = (self.now_unix)();
        let mut cache = self.cache.lock().await;
        if let Some((t, refresh_at)) = cache.as_ref() {
            if now < *refresh_at {
                return Ok(t.clone());
            }
        }
        let jwt = self.app_jwt(now)?;
        let mut h = HeaderMap::new();
        h.insert(ACCEPT, HeaderValue::from_static("application/vnd.github+json"));
        h.insert("X-GitHub-Api-Version", HeaderValue::from_static("2022-11-28"));
        if let Ok(v) = HeaderValue::from_str(&format!("Bearer {jwt}")) {
            h.insert(AUTHORIZATION, v);
        }
        if let Ok(v) = HeaderValue::from_str(&self.user_agent) {
            h.insert(USER_AGENT, v);
        }
        let url = format!("{}/app/installations/{}/access_tokens", self.base_url, self.installation_id);
        let resp = self.http.post(&url).headers(h).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            // GitHub's error text names no secret; the token is never in it
            return Err(GhError::Status { status: status.as_u16(), call: format!("POST /app/installations/{}/access_tokens", self.installation_id), body: text.chars().take(300).collect() });
        }
        let t: AccessToken = serde_json::from_str(&text).map_err(|e| GhError::Decode(format!("access token answer: {e}")))?;
        if t.token.is_empty() {
            return Err(GhError::Decode("access token answer: an empty token".into()));
        }
        let mut refresh_at = now + REFRESH_AFTER_S;
        if let Some(exp) = t.expires_at.as_deref().and_then(crate::github::inbound::parse_rfc3339) {
            if exp <= now {
                return Err(GhError::Decode("access token answer: the token has already expired".into()));
            }
            refresh_at = refresh_at.min(exp.saturating_sub(REFRESH_BEFORE_EXPIRY_S).max(now + 1));
        }
        *cache = Some((t.token.clone(), refresh_at));
        Ok(t.token)
    }

    /// Drop the kept token (the API answered 401 with it).
    pub async fn invalidate(&self) {
        *self.cache.lock().await = None;
    }
}

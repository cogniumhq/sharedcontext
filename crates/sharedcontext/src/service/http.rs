//! The HTTP listener: hyper 1 on one loopback socket, serving `/mcp` (rmcp's
//! `StreamableHttpService`, stateless JSON responses), `/healthz`, `/readyz` and `/metrics` (the
//! Prometheus text format; module `metrics`).
//!
//! The listener starts **before** the store opens, so `/healthz` answers and `/readyz` says 503
//! while the open runs. `/mcp` answers 503 until the service hands it the tool server, which
//! happens only after the in-process part's recovery tick, when there is one (start order).
//!
//! **CORS on `/mcp`**: only the configured loopback origins (`cors.allowed_origins`,
//! empty by default) get CORS headers, and only they get a preflight answer (`OPTIONS`: `POST`,
//! the MCP request headers). A request whose `Origin` is not on the list is refused with 403 and
//! no CORS headers, and rmcp's own `Origin` validation is on as a second check. A request with no
//! `Origin` header (command-line clients, agents) is served as before. Every `/mcp` answer
//! carries `Vary: Origin`. The preflight advertises only `POST` and a fixed header list; it does
//! not inspect `Access-Control-Request-Method` or `-Headers`. An allowed origin trusts whatever
//! local process listens on that port.
//!
//! **`Host`**: `/mcp` answers a loopback `Host` (`127.0.0.1`, `localhost`, `[::1]`, any port) and
//! the names in `http.allowed_hosts` (empty by default); `/healthz`, `/readyz` and `/metrics`
//! answer a loopback or an **IP-literal** `Host` (health probes and a metrics scraper dial the
//! instance's IP; a DNS-rebinding page always sends a name, never an IP literal). Any other `Host` gets 403.
//! rmcp's own `Host` check on `/mcp` stays behind ours, given the same list.
//!
//! **Auth** (module `auth`): with an `auth` section, every `/mcp` request (a preflight aside) is
//! authenticated here, before rmcp sees it: the bearer is verified, then the JSON-RPC body is read
//! (at most [`MAX_MCP_BODY`] bytes) and each `tools/call` in it is checked against the caller's
//! scope and keys; the request goes on to rmcp with the same bytes. Under `test` a loopback peer
//! without an `Authorization` header is served unchecked.
//!
//! **The door's check on the signer key** (`directory.door`, off by default): beside the caller
//! binding, every claim or write whose signer the registry holds as `person` or `steward` is
//! checked against the directory loop's latest members view (`directory::DoorCell`), whatever
//! bearer carries it: unless the view lists the key, unrevoked, for an `active` member,
//! `403 signer_not_caller` before the log sees it. It runs wherever the bearer check runs; a
//! loopback request served unchecked under `test`, and in-process callers, are outside it.

use crate::service::auth::{Auth, Refusal};
use crate::service::health::Health;
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::{json, Value};
use std::convert::Infallible;
use crate::store::FjallStore;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use crate::mcp::TicketServer;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

type Body = BoxBody<Bytes, Infallible>;
type Mcp = StreamableHttpService<TicketServer, NeverSessionManager>;

/// What the listener routes to; `mcp` is set once the service is ready to serve tools.
pub struct Routes {
    pub health: Arc<Health>,
    pub mcp: OnceLock<Mcp>,
    pub cancel: CancellationToken,
    /// canonical loopback origins (`config::CorsSection::origins`)
    pub cors: Vec<String>,
    /// `http.allowed_hosts`, lower case (`config::HttpSection::hosts`): `/mcp` only
    pub allowed_hosts: Vec<String>,
    /// `/mcp` auth; `None`: no `auth` section
    pub auth: Option<Arc<Auth>>,
    /// the store, for the signer binding's registry check (set with `mcp`)
    store: OnceLock<Arc<FjallStore>>,
    /// `directory.door`: the members view the door checks person and steward signer keys against;
    /// unset: no such check (as before)
    door: OnceLock<Arc<crate::service::directory::DoorCell>>,
    /// the GitHub webhook intake (`adapters.github_webhook.enabled`), set once the projection loop
    /// runs; unset: `/webhooks/github` is not found, as before
    pub webhook: OnceLock<crate::service::projection::WebhookSink>,
}

/// The largest webhook body read (GitHub caps a delivery's payload at 25 MB).
pub const MAX_WEBHOOK_BODY: usize = 25 << 20;
/// The intake's path.
pub const WEBHOOK_PATH: &str = "/webhooks/github";

/// The largest `/mcp` body read when auth checks it (413 above).
pub const MAX_MCP_BODY: usize = 8 << 20;

/// The request headers a browser MCP client sends (preflight `Access-Control-Allow-Headers`).
pub const CORS_ALLOW_HEADERS: &str = "content-type, accept, authorization, mcp-protocol-version, mcp-session-id, last-event-id";
/// The response headers a browser client may read.
pub const CORS_EXPOSE_HEADERS: &str = "mcp-session-id, mcp-protocol-version";

impl Routes {
    pub fn new(health: Arc<Health>, cors: Vec<String>, allowed_hosts: Vec<String>, auth: Option<Arc<Auth>>) -> Arc<Routes> {
        if auth.is_some() {
            health.auth_enabled();
        }
        Arc::new(Routes { health, mcp: OnceLock::new(), cancel: CancellationToken::new(), cors, allowed_hosts, auth, store: OnceLock::new(), door: OnceLock::new(), webhook: OnceLock::new() })
    }
    /// Check person and steward signer keys at the door against `cell`'s view.
    pub fn set_door(&self, cell: Arc<crate::service::directory::DoorCell>) {
        let _ = self.door.set(cell);
    }
    fn origin_allowed(&self, origin: &str) -> bool {
        let o = origin.trim().to_ascii_lowercase();
        self.cors.contains(&o)
    }
    /// Start serving `/mcp` from `server`.
    pub fn serve_mcp(&self, server: TicketServer) {
        let mut cfg = StreamableHttpServerConfig::default();
        cfg.legacy_session_mode = false;
        cfg.json_response = true;
        cfg.sse_keep_alive = None;
        cfg.cancellation_token = self.cancel.child_token();
        // a second check behind ours: rmcp refuses any Origin not on the list, even an empty one
        let cfg = cfg.with_allowed_origins(self.cors.clone()).enforce_origin_validation();
        // and its own Host check: loopback and `http.allowed_hosts`, as ours
        let hosts = ["localhost", "127.0.0.1", "::1"].into_iter().map(String::from).chain(self.allowed_hosts.iter().cloned());
        let cfg = cfg.with_allowed_hosts(hosts);
        let _ = self.store.set(server.store().clone());
        let svc = StreamableHttpService::new(move || Ok(server.clone()), Arc::new(NeverSessionManager::default()), cfg);
        let _ = self.mcp.set(svc);
    }
}

fn json_response(status: StatusCode, v: &Value) -> Response<Body> {
    Response::builder().status(status).header("content-type", "application/json").body(Full::new(Bytes::from(v.to_string())).boxed()).expect("response")
}

async fn route(routes: Arc<Routes>, req: Request<Incoming>, peer: SocketAddr) -> Result<Response<Body>, Infallible> {
    // the `Host` rule: a DNS-rebound page sends a name, so it cannot read
    // `/readyz` (head seq, error text, parked node ids) or reach `/mcp`; ops detail never answers
    // a public name
    let path = req.uri().path().to_string();
    let host = HostKind::of(req.headers().get(hyper::header::HOST).and_then(|h| h.to_str().ok()), &routes.allowed_hosts);
    let allowed = match path.as_str() {
        "/mcp" | WEBHOOK_PATH => matches!(host, HostKind::Loopback | HostKind::Allowed),
        _ => matches!(host, HostKind::Loopback | HostKind::IpLiteral),
    };
    if !allowed {
        return Ok(json_response(StatusCode::FORBIDDEN, &json!({"error": "host not allowed"})));
    }
    if path == "/mcp" {
        // every /mcp answer varies by Origin: served, refused, preflight, or no Origin at all
        let mut resp = mcp_route(&routes, req, peer).await?;
        resp.headers_mut().append("vary", hyper::header::HeaderValue::from_static("Origin"));
        return Ok(resp);
    }
    if path == WEBHOOK_PATH {
        if let Some(sink) = routes.webhook.get() {
            return Ok(webhook_route(sink, req).await);
        }
    }
    match path.as_str() {
        "/healthz" => Ok(json_response(StatusCode::OK, &json!({"status": "up"}))),
        "/readyz" => {
            let (ready, body) = routes.health.readiness();
            Ok(json_response(if ready { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE }, &body))
        }
        "/metrics" => {
            let text = crate::service::metrics::render(&routes.health);
            Ok(Response::builder().status(StatusCode::OK).header("content-type", crate::service::metrics::CONTENT_TYPE).body(Full::new(Bytes::from(text)).boxed()).expect("response"))
        }
        _ => Ok(json_response(StatusCode::NOT_FOUND, &json!({"error": "not found"}))),
    }
}

/// `POST /webhooks/github`: the three GitHub headers and the raw body, handed to the
/// projection loop; its answer is the response. No CORS, no bearer: the delivery's own HMAC
/// signature (`X-Hub-Signature-256`, checked in the loop against `adapters.github_webhook`'s
/// secret) is its authentication.
async fn webhook_route(sink: &crate::service::projection::WebhookSink, req: Request<Incoming>) -> Response<Body> {
    if req.method() != hyper::Method::POST {
        return json_response(StatusCode::METHOD_NOT_ALLOWED, &json!({"error": "method not allowed"}));
    }
    let header = |n: &str| req.headers().get(n).and_then(|v| v.to_str().ok()).map(str::to_string);
    let (event, delivery_id, signature) = (header("x-github-event").unwrap_or_default(), header("x-github-delivery").unwrap_or_default(), header("x-hub-signature-256"));
    let body = match http_body_util::Limited::new(req.into_body(), MAX_WEBHOOK_BODY).collect().await {
        Ok(c) => c.to_bytes().to_vec(),
        Err(_) => return json_response(StatusCode::PAYLOAD_TOO_LARGE, &json!({"error": "body too large or unreadable"})),
    };
    let a = sink.deliver(crate::service::projection::WebhookDelivery { event, delivery_id, signature, body }).await;
    json_response(StatusCode::from_u16(a.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &a.body)
}

async fn mcp_route(routes: &Arc<Routes>, req: Request<Incoming>, peer: SocketAddr) -> Result<Response<Body>, Infallible> {
    let origin = req.headers().get(hyper::header::ORIGIN).map(|v| v.to_str().unwrap_or("\u{0}").to_string());
    if let Some(o) = &origin {
        if !routes.origin_allowed(o) {
            return Ok(json_response(StatusCode::FORBIDDEN, &json!({"error": "origin not allowed"})));
        }
    }
    if req.method() == hyper::Method::OPTIONS {
        // a preflight: only for an allowed origin, on a loopback Host
        let Some(o) = origin else { return Ok(json_response(StatusCode::METHOD_NOT_ALLOWED, &json!({"error": "method not allowed"}))) };
        let r = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header("access-control-allow-origin", o)
            .header("access-control-allow-methods", "POST")
            .header("access-control-allow-headers", CORS_ALLOW_HEADERS)
            .header("access-control-max-age", "600")
            .body(Full::new(Bytes::new()).boxed())
            .expect("response");
        return Ok(r);
    }
    let checked = match routes.auth.as_ref() {
        Some(auth) if !auth.exempt(peer.ip(), req.headers().contains_key(hyper::header::AUTHORIZATION)) => Some(auth.clone()),
        _ => None,
    };
    let mut resp = match (routes.mcp.get(), checked) {
        (Some(svc), None) => {
            let mut svc = svc.clone();
            tower_service::Service::call(&mut svc, req).await?
        }
        (svc, Some(auth)) => match authorized(routes, &auth, req).await {
            Err(refusal) => refused(routes, &refusal),
            Ok(req) => match svc {
                Some(svc) => {
                    let mut svc = svc.clone();
                    tower_service::Service::call(&mut svc, req).await?
                }
                None => json_response(StatusCode::SERVICE_UNAVAILABLE, &json!({"error": "starting"})),
            },
        },
        (None, None) => json_response(StatusCode::SERVICE_UNAVAILABLE, &json!({"error": "starting"})),
    };
    if let Some(o) = origin {
        let h = resp.headers_mut();
        if let Ok(v) = hyper::header::HeaderValue::from_str(&o) {
            h.insert("access-control-allow-origin", v);
        }
        h.insert("access-control-expose-headers", hyper::header::HeaderValue::from_static(CORS_EXPOSE_HEADERS));
    }
    Ok(resp)
}

/// Authenticate the request and check its `tools/call`s; the request rebuilt from the bytes read.
async fn authorized(routes: &Arc<Routes>, auth: &Auth, req: Request<Incoming>) -> Result<Request<Full<Bytes>>, Refusal> {
    let values: Vec<&[u8]> = req.headers().get_all(hyper::header::AUTHORIZATION).iter().map(|v| v.as_bytes()).collect();
    let now_s = routes.health.clock().now_ms() / 1000;
    let caller = auth.authenticate(&values, now_s).await?;
    let (parts, body) = req.into_parts();
    let bytes = match http_body_util::Limited::new(body, MAX_MCP_BODY).collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => return Err(Refusal { status: 413, reason: "body", detail: format!("the body is over {MAX_MCP_BODY} bytes or was cut off") }),
    };
    if parts.method == hyper::Method::POST {
        // fail closed: a body auth cannot read is not passed on
        let msg: Value = serde_json::from_slice(&bytes).map_err(|_| Refusal { status: 400, reason: "body", detail: "the body is not a JSON-RPC message".into() })?;
        let store = routes.store.get().cloned();
        // the registry in force, read once and only when a claim or write names a key
        let registry = std::cell::OnceCell::new();
        let reg = || registry.get_or_init(|| store.as_ref().and_then(|s| s.current_registry().ok())).as_ref();
        let in_registry = |k: &str| reg().is_some_and(|r| r.role_of(k).is_some());
        // the signer key against the directory's view, whatever the bearer
        let door = routes.door.get();
        let at_door = |k: &str| match door {
            Some(cell) => crate::service::auth::door_check(cell, reg().and_then(|r| r.role_of(k)), k),
            None => Ok(()),
        };
        crate::service::auth::authorize_with(&caller, &msg, &in_registry, &at_door)?;
    }
    Ok(Request::from_parts(parts, Full::new(bytes)))
}

/// The refusal's response: `401` with `WWW-Authenticate: Bearer`, or `403`/`400`/`413`; counted by
/// reason.
fn refused(routes: &Arc<Routes>, r: &Refusal) -> Response<Body> {
    routes.health.auth_refused(r.reason);
    let mut resp = json_response(StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN), &r.body());
    if r.status == 401 {
        let v = if r.reason == "missing" { "Bearer".to_string() } else { format!("Bearer error=\"invalid_token\", error_description=\"{}\"", r.reason) };
        if let Ok(v) = hyper::header::HeaderValue::from_str(&v) {
            resp.headers_mut().insert(hyper::header::WWW_AUTHENTICATE, v);
        }
    }
    resp
}

/// What a `Host` header names (any port).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKind {
    /// `127.0.0.1`, `localhost`, `[::1]`
    Loopback,
    /// another IPv4 or bracketed IPv6 literal (an instance's IP)
    IpLiteral,
    /// a name in `http.allowed_hosts`
    Allowed,
    /// anything else, or no `Host`
    Other,
}

impl HostKind {
    pub fn of(h: Option<&str>, allowed_hosts: &[String]) -> HostKind {
        let Some(h) = h.map(str::trim).filter(|h| !h.is_empty()) else { return HostKind::Other };
        let host = if let Some(rest) = h.strip_prefix('[') {
            match rest.split_once(']') {
                Some((ip, port)) if port.is_empty() || port.starts_with(':') => format!("[{ip}]"),
                _ => return HostKind::Other,
            }
        } else {
            match h.split_once(':') {
                Some((n, _)) => n.to_string(),
                None => h.to_string(),
            }
        }
        .to_ascii_lowercase();
        if matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
            return HostKind::Loopback;
        }
        let ip = match host.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            Some(v6) => v6.parse::<std::net::Ipv6Addr>().map(std::net::IpAddr::V6).ok(),
            None => host.parse::<std::net::Ipv4Addr>().map(std::net::IpAddr::V4).ok(),
        };
        match ip {
            Some(ip) if ip.is_loopback() => HostKind::Loopback,
            Some(_) => HostKind::IpLiteral,
            None if allowed_hosts.contains(&host) => HostKind::Allowed,
            None => HostKind::Other,
        }
    }
}

/// One request's route, boxed (see `serve`).
type RouteFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response<Body>, Infallible>> + Send>>;

/// Bind `addr` (loopback under `test`, checked by the config) and serve until `routes.cancel` fires.
pub async fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

pub async fn serve(listener: TcpListener, routes: Arc<Routes>) {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = routes.cancel.cancelled() => break,
            acc = listener.accept() => {
                let Ok((stream, peer)) = acc else { continue };
                let r = routes.clone();
                let cancel = routes.cancel.clone();
                conns.spawn(async move {
                    // Each request's future is boxed: the compiler proves `Send` for the spawned
                    // task through hyper's connection and dispatcher types, and with the route's
                    // future inlined that proof recurses past rustc's limit on nightly
                    // (`recursion_depth_exceeding_limit`, a future hard error). The box ends the
                    // recursion at `dyn Future`; one allocation per request.
                    let svc = hyper::service::service_fn(move |req| -> RouteFuture { Box::pin(route(r.clone(), req, peer)) });
                    let conn = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = cancel.cancelled() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), conn).await;
                        }
                    }
                });
            }
        }
    }
    drop(listener);
    while conns.join_next().await.is_some() {}
}

//! L1 Explicit Reverse Proxy Gateway (`l1_proxy.rs`, ARCHITECTURE_V2 §2.2, §6, §7.4).
//!
//! Real async HTTP/1.1 reverse proxy bound physically to a `(slot_id, world_id, daemon_epoch)`
//! listener (TCP loopback for isolated tests, UDS, or pre-bound `netns` listener fd via
//! [`GatewayListener::from_std_tcp`] / [`GatewayListener::from_owned_tcp_fd`]).
//!
//! A request names its upstream in the path, `/<host>[:<port>]/<path>`, and always travels to it
//! over TLS.
//!
//! Security properties:
//! - Everything a request uses belongs to the future that serves its client connection. No task
//!   is ever detached, so when the client leaves, the slot is revoked or the epoch advances, the
//!   upstream connection closes and the audit event is sent before the connection's place is free
//!   again.
//! - No request goes upstream without a reserved place for its audit event, and each such request
//!   yields exactly one event. Requests refused before that are summed up.
//! - Fine-grained route authorization: `host + port + path_prefix + allowed_methods` with strict
//!   traversal/smuggling validation (`..`, `%2e`, `%2f`, `CONNECT`, `CL+TE`, duplicate `Host`).
//! - Hop-by-hop headers (including all headers listed in `Connection`) are stripped on both
//!   request and response paths.
//! - Host-side credential injection (Bearer or custom header) occurs strictly on the host side;
//!   real secrets never enter sandbox memory. The sandbox's own credentials are removed there.
//! - Upstream response header names, header values and body streams pass through
//!   [`ReflectionScanner`] so reflected secrets (raw, Base64, URL-encoded, hex-encoded) across
//!   arbitrary chunk boundaries are immediately aborted (zero secret bytes leaked) or redacted.

use std::collections::HashSet;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::client::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, Sleep};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::audit::{AuditOutcome, EventDetail, GatewayEvent, MAX_EVENT_HOST};
use crate::epoch::{BindingKey, EpochFenceRegistry, SlotBinding};
use crate::error::{GwError, Result};
use crate::guard::{BudgetedBuf, StallGuard, TokenBucket};
use crate::policy::{
    AllowedMethod, CLIENT_CREDENTIAL_HEADERS, CredentialInjection, HOP_BY_HOP_HEADERS, ProxyLimits,
    RouteMatch, RouteRule, parse_http_host_header, split_target, validate_request_path,
};
use crate::reflection::{EncodingVariant, OwnedReflectionStream, ReflectionScanner};
use crate::upstream::{ConnectFailure, Connector, Io};

/// Pause after a failed `accept`, which is usually a lack of file descriptors.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
/// Read buffer of one upstream connection.
const UPSTREAM_BUFFER: usize = 64 * 1024;

/// Transport listener bound to a single `(slot_id, world_id, daemon_epoch)` gateway identity.
///
/// Supports:
/// - Local TCP bind (cross-platform tests and loopback `netns` listeners)
/// - Pre-bound `std::net::TcpListener` / Unix `OwnedFd` (§7.4 `netns` fd handoff without
///   relying on spoofable source IPs)
/// - Unix Domain Socket (`0600` on Unix)
pub enum GatewayListener {
    /// Async TCP listener (local bind or pre-bound `netns` loopback listener fd).
    Tcp(TcpListener),
    /// Async Unix Domain Socket listener (Unix only).
    #[cfg(unix)]
    Uds(tokio::net::UnixListener),
}

impl GatewayListener {
    /// Bind a TCP listener on `addr` (e.g. `127.0.0.1:0` for tests).
    pub async fn bind_tcp(addr: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self::Tcp(listener))
    }

    /// Wrap a pre-bound `std::net::TcpListener` (e.g. bound inside a sandbox's isolated `netns`
    /// loopback and handed to `aos-gw` per ARCHITECTURE_V2 §7.4).
    pub fn from_std_tcp(std_listener: std::net::TcpListener) -> Result<Self> {
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        Ok(Self::Tcp(listener))
    }

    /// Wrap a pre-bound TCP listener `OwnedFd` (§7.4 `netns` fd handoff, zero `unsafe`).
    #[cfg(unix)]
    pub fn from_owned_tcp_fd(fd: std::os::fd::OwnedFd) -> Result<Self> {
        let std_listener = std::net::TcpListener::from(fd);
        Self::from_std_tcp(std_listener)
    }

    /// Bind a Unix Domain Socket at `path` with `0600` permissions.
    #[cfg(unix)]
    pub fn bind_uds(path: &std::path::Path) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        let listener = tokio::net::UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self::Uds(listener))
    }

    /// Wrap a pre-bound `std::os::unix::net::UnixListener` (fd handoff).
    #[cfg(unix)]
    pub fn from_std_uds(std_listener: std::os::unix::net::UnixListener) -> Result<Self> {
        std_listener.set_nonblocking(true)?;
        let listener = tokio::net::UnixListener::from_std(std_listener)?;
        Ok(Self::Uds(listener))
    }

    /// Wrap a pre-bound UDS listener `OwnedFd` (zero `unsafe`).
    #[cfg(unix)]
    pub fn from_owned_uds_fd(fd: std::os::fd::OwnedFd) -> Result<Self> {
        let std_listener = std::os::unix::net::UnixListener::from(fd);
        Self::from_std_uds(std_listener)
    }

    /// Return the bound TCP socket address, if this is a TCP listener.
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(l) => l.local_addr().ok(),
            #[cfg(unix)]
            Self::Uds(_) => None,
        }
    }

    async fn accept(&self) -> io::Result<Box<dyn Io>> {
        Ok(match self {
            Self::Tcp(l) => {
                let (stream, _) = l.accept().await?;
                let _ = stream.set_nodelay(true);
                Box::new(stream)
            }
            #[cfg(unix)]
            Self::Uds(l) => Box::new(l.accept().await?.0),
        })
    }
}

/// What a proxy needs besides its policy.
#[derive(Clone)]
pub struct ProxyServices {
    /// Opens upstream connections.
    pub connector: Arc<dyn Connector>,
    /// TLS settings for every upstream ([`crate::client_tls_config`]).
    pub tls: Arc<ClientConfig>,
    /// Where audit events go. A request is served only after it has reserved a place here.
    pub audit: mpsc::Sender<GatewayEvent>,
}

/// Running handle for an [`L1ProxyServer`] bound to a single `(slot_id, world_id, epoch)`.
#[derive(Debug)]
pub struct L1ProxyHandle {
    local_tcp_addr: Option<SocketAddr>,
    shutdown: CancellationToken,
    drain: CancellationToken,
    join: JoinHandle<()>,
}

impl L1ProxyHandle {
    /// Bound TCP address if started on a TCP listener.
    #[must_use]
    pub const fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.local_tcp_addr
    }

    /// Cut every connection and wait for the server to end.
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let _ = self.join.await;
    }

    /// Stop accepting connections and requests, on open keep-alive connections as well, and let
    /// the requests in flight finish. [`Self::join`] returns once they have.
    pub fn drain(&self) {
        self.drain.cancel();
    }

    /// Await completion of the server task (e.g. after `advance_epoch` revokes its binding).
    pub async fn join(self) {
        let _ = self.join.await;
    }

    /// Returns `true` if the server has ended.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.join.is_finished()
    }
}

/// L1 Explicit HTTP/1.1 Reverse Proxy server bound to a single [`BindingKey`].
pub struct L1ProxyServer;

impl L1ProxyServer {
    /// Spawn an L1 reverse proxy listener physically bound to `binding_key`.
    ///
    /// Fails immediately if `binding_key` is not currently active in `registry`.
    pub fn spawn(
        listener: GatewayListener,
        binding_key: &BindingKey,
        registry: &EpochFenceRegistry,
        services: ProxyServices,
    ) -> Result<L1ProxyHandle> {
        let binding = registry.lookup(binding_key)?;
        let limits = binding.policy().limits;
        let shared = Arc::new(Shared {
            binding,
            services,
            limits,
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            body_budget: Arc::new(Semaphore::new(limits.request_body_budget)),
            bucket: Mutex::new(TokenBucket::new(
                limits.requests_per_second,
                limits.request_burst,
            )),
            refused: Default::default(),
            drain: CancellationToken::new(),
        });
        let local_tcp_addr = listener.local_tcp_addr();
        let shutdown = CancellationToken::new();
        let drain = shared.drain.clone();
        let join = tokio::spawn(run(listener, shared, shutdown.clone()));
        Ok(L1ProxyHandle {
            local_tcp_addr,
            shutdown,
            drain,
            join,
        })
    }
}

/// Reasons for refusing a request that are counted instead of recorded one by one.
const SUMMED_UP: [EventDetail; 6] = [
    EventDetail::Connections,
    EventDetail::RateLimited,
    EventDetail::QueueFull,
    EventDetail::AuditUnavailable,
    EventDetail::Malformed,
    EventDetail::Draining,
];

struct Shared {
    binding: Arc<SlotBinding>,
    services: ProxyServices,
    limits: ProxyLimits,
    connections: Arc<Semaphore>,
    body_budget: Arc<Semaphore>,
    bucket: Mutex<TokenBucket>,
    /// Refused requests since the last summary, by index in [`SUMMED_UP`].
    refused: [AtomicU64; SUMMED_UP.len()],
    drain: CancellationToken,
}

impl Shared {
    fn count_refused(&self, why: EventDetail) {
        if let Some(i) = SUMMED_UP.iter().position(|d| *d == why) {
            self.refused[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn send_summaries(&self) {
        for (why, n) in SUMMED_UP.iter().zip(&self.refused) {
            if n.load(Ordering::Relaxed) == 0 {
                continue;
            }
            let Ok(slot) = self.services.audit.reserve().await else {
                return;
            };
            slot.send(GatewayEvent::summary(*why, n.swap(0, Ordering::Relaxed)));
        }
    }
}

/// Accept until revoked, shut down or drained. Returning drops `conns`, which aborts every
/// connection still open.
async fn run(listener: GatewayListener, shared: Arc<Shared>, shutdown: CancellationToken) {
    let mut conns = JoinSet::new();
    let revoked = shared.binding.cancel_token().clone();
    let serve = async {
        accept_until_drained(listener, &shared, &mut conns).await;
        while conns.join_next().await.is_some() {}
        shared.send_summaries().await;
    };
    let summaries = async {
        loop {
            tokio::time::sleep(shared.limits.summary_interval).await;
            shared.send_summaries().await;
        }
    };
    tokio::select! {
        biased;
        () = revoked.cancelled() => {}
        () = shutdown.cancelled() => {}
        () = serve => {}
        () = summaries => {}
    }
    conns.shutdown().await;
}

async fn accept_until_drained(
    listener: GatewayListener,
    shared: &Arc<Shared>,
    conns: &mut JoinSet<()>,
) {
    loop {
        let accepted = tokio::select! {
            biased;
            () = shared.drain.cancelled() => return,
            Some(_) = conns.join_next() => continue,
            a = listener.accept() => a,
        };
        match accepted {
            Ok(stream) => {
                // Over the limit, close at once. Leaving connections in the backlog would keep
                // Firecracker's descriptors busy instead.
                if let Ok(permit) = Arc::clone(&shared.connections).try_acquire_owned() {
                    conns.spawn(serve_connection(stream, Arc::clone(shared), permit));
                } else {
                    shared.count_refused(EventDetail::Connections);
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "L1 accept error");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
        }
    }
}

/// Serve one client connection. Everything a request uses (its upstream connection, buffers and
/// pending audit event) is owned by this future, and nothing is spawned: when the client leaves
/// or the binding is revoked, dropping the future ends it all before `_permit` is returned.
async fn serve_connection(stream: Box<dyn Io>, shared: Arc<Shared>, _permit: OwnedSemaphorePermit) {
    let _active = shared.binding.track_connection();
    let limits = shared.limits;
    let svc_shared = Arc::clone(&shared);
    let service = service_fn(move |req: Request<Incoming>| {
        let shared = Arc::clone(&svc_shared);
        async move { Ok::<_, std::convert::Infallible>(handle_request(req, &shared).await) }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout)
        .max_buf_size(limits.max_header_bytes.max(8192))
        .serve_connection(
            TokioIo::new(StallGuard::new(stream, limits.client_write_timeout)),
            service,
        );
    tokio::pin!(conn);
    let mut draining = false;
    let res = loop {
        tokio::select! {
            biased;
            () = shared.drain.cancelled(), if !draining => {
                draining = true;
                // Closes an idle connection now, a busy one after its current response.
                conn.as_mut().graceful_shutdown();
            }
            res = conn.as_mut() => break res,
        }
    };
    if let Err(e) = res {
        if e.is_parse() {
            shared.count_refused(EventDetail::Malformed);
        }
        tracing::debug!(error = %e, "L1 HTTP/1.1 connection closed");
    }
}

/// The audit event of one request and its reserved place in the queue. Exactly one event comes
/// out: the one given to [`Self::finish`], or `ClientAborted` when the request is dropped first.
struct RequestAudit {
    slot: Option<mpsc::OwnedPermit<GatewayEvent>>,
    event: GatewayEvent,
    revoked: CancellationToken,
}

impl RequestAudit {
    fn finish(&mut self, outcome: AuditOutcome, detail: Option<EventDetail>) {
        if let Some(slot) = self.slot.take() {
            self.event.outcome = outcome;
            self.event.detail = detail;
            slot.send(self.event.clone());
        }
    }
}

impl Drop for RequestAudit {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            if self.revoked.is_cancelled() {
                self.event.outcome = AuditOutcome::EpochRevoked;
            }
            slot.send(self.event.clone());
        }
    }
}

/// A request that gets an error response instead of an upstream one.
struct Reject {
    status: StatusCode,
    msg: &'static str,
    outcome: AuditOutcome,
    detail: EventDetail,
}

impl Reject {
    const fn new(
        status: StatusCode,
        msg: &'static str,
        outcome: AuditOutcome,
        detail: EventDetail,
    ) -> Self {
        Self {
            status,
            msg,
            outcome,
            detail,
        }
    }

    const fn denied(status: StatusCode, msg: &'static str, detail: EventDetail) -> Self {
        Self::new(status, msg, AuditOutcome::Denied, detail)
    }

    const fn upstream(status: StatusCode, msg: &'static str, detail: EventDetail) -> Self {
        Self::new(status, msg, AuditOutcome::UpstreamError, detail)
    }

    const fn limit(msg: &'static str, detail: EventDetail) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            msg,
            AuditOutcome::LimitExceeded,
            detail,
        )
    }
}

/// Response body: an error text or a response that fits the scan window, nothing (the headers
/// speak for themselves), or a live upstream stream.
enum ProxyBody {
    Buffered(Option<Bytes>),
    Empty,
    Stream(Option<Bytes>, Box<UpstreamBody>, RequestAudit),
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Buffered(b) => Poll::Ready(
                b.take()
                    .filter(|b| !b.is_empty())
                    .map(|b| Ok(Frame::data(b))),
            ),
            Self::Empty => Poll::Ready(None),
            Self::Stream(first, body, audit) => {
                let next = match first.take() {
                    Some(b) => Some(Ok(b)),
                    None => ready!(body.poll_safe(cx)),
                };
                Poll::Ready(match next {
                    Some(Ok(b)) => {
                        audit.event.bytes_out += b.len() as u64;
                        Some(Ok(Frame::data(b)))
                    }
                    // An error here makes hyper cut the connection, so the client can never take
                    // a truncated response for a complete one.
                    Some(Err(rej)) => {
                        audit.finish(rej.outcome, Some(rej.detail));
                        Some(Err(io::Error::other(rej.msg)))
                    }
                    None => {
                        audit.finish(allowed(body.redacted), None);
                        None
                    }
                })
            }
        }
    }
}

fn plain_response(status: StatusCode, msg: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, msg.len())
        .body(ProxyBody::Buffered(Some(Bytes::from_static(
            msg.as_bytes(),
        ))))
        .expect("valid plain response")
}

/// Admit the request (or count it as refused), then serve it with an audit event reserved.
async fn handle_request(req: Request<Incoming>, shared: &Shared) -> Response<ProxyBody> {
    let refuse = |status, msg, why| {
        shared.count_refused(why);
        plain_response(status, msg)
    };
    // `graceful_shutdown` does not stop a connection that had sent part of a request header.
    if shared.drain.is_cancelled() {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway is shutting down",
            EventDetail::Draining,
        );
    }
    if !shared
        .bucket
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    {
        return refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests",
            EventDetail::RateLimited,
        );
    }
    let Ok(slot) = shared.services.audit.clone().try_reserve_owned() else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit queue is full",
            EventDetail::QueueFull,
        );
    };
    let mut audit = RequestAudit {
        slot: Some(slot),
        event: GatewayEvent::new(AllowedMethod::from_http(req.method()), "", req.uri().path()),
        revoked: shared.binding.cancel_token().clone(),
    };
    let rej = match proxy_request(req, shared, &mut audit.event).await {
        Ok(up) => {
            audit.event.status_code = Some(up.status.as_u16());
            let body = match up.body {
                UpstreamAnswer::Complete(bytes) => {
                    audit.event.bytes_out = bytes.as_ref().map_or(0, |b| b.len() as u64);
                    audit.finish(allowed(up.redacted), None);
                    bytes.map_or(ProxyBody::Empty, |b| ProxyBody::Buffered(Some(b)))
                }
                UpstreamAnswer::Stream(first, body) => ProxyBody::Stream(Some(first), body, audit),
            };
            let mut resp = Response::new(body);
            *resp.status_mut() = up.status;
            *resp.headers_mut() = up.headers;
            return resp;
        }
        Err(rej) => rej,
    };
    if rej.detail == EventDetail::AuditUnavailable {
        audit.slot = None;
        return refuse(rej.status, rej.msg, rej.detail);
    }
    audit.event.status_code = Some(rej.status.as_u16());
    audit.finish(rej.outcome, Some(rej.detail));
    plain_response(rej.status, rej.msg)
}

const fn allowed(redacted: bool) -> AuditOutcome {
    if redacted {
        AuditOutcome::ReflectionRedacted
    } else {
        AuditOutcome::Allowed
    }
}

/// An upstream response that has passed every check so far.
struct UpstreamResponse {
    status: StatusCode,
    headers: HeaderMap,
    redacted: bool,
    body: UpstreamAnswer,
}

enum UpstreamAnswer {
    /// The whole body, or `None` if this response never has one.
    Complete(Option<Bytes>),
    /// The first bytes that are safe to send, and the rest.
    Stream(Bytes, Box<UpstreamBody>),
}

/// Check the request against the policy, send it upstream and wait for the response to start.
async fn proxy_request(
    req: Request<Incoming>,
    shared: &Shared,
    event: &mut GatewayEvent,
) -> std::result::Result<UpstreamResponse, Reject> {
    let limits = &shared.limits;
    let policy = shared.binding.policy();
    let scanner = shared.binding.scanner();

    // An HTTP/1.0 client can only tell the end of a stream by the connection closing, so it would
    // take a response that was cut off for a complete one.
    if req.version() != Version::HTTP_11 {
        return Err(Reject::denied(
            StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            "the gateway speaks HTTP/1.1 only",
            EventDetail::HttpVersion,
        ));
    }
    let Some(method) = AllowedMethod::from_http(req.method()) else {
        return Err(Reject::denied(
            StatusCode::METHOD_NOT_ALLOWED,
            "HTTP method forbidden on L1 reverse proxy",
            EventDetail::MethodForbidden,
        ));
    };
    check_header_limits(req.headers(), limits).map_err(|msg| {
        Reject::denied(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            msg,
            EventDetail::HeadersTooLarge,
        )
    })?;
    let content_length = check_framing(req.headers())?;
    check_host_header(req.headers())?;
    if req.uri().authority().is_some() {
        return Err(Reject::denied(
            StatusCode::BAD_REQUEST,
            "absolute-form request target is not supported",
            EventDetail::AbsoluteForm,
        ));
    }

    let path = req.uri().path();
    validate_request_path(path).map_err(|_| {
        Reject::denied(
            StatusCode::BAD_REQUEST,
            "invalid or unsafe request path",
            EventDetail::BadPath,
        )
    })?;
    let (host, port, rest) = split_target(path).map_err(|_| {
        Reject::denied(
            StatusCode::BAD_REQUEST,
            "the request path must start with /<host>[:<port>]/",
            EventDetail::BadTarget,
        )
    })?;
    event.set_path(rest);
    event.host = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    event.host.truncate(MAX_EVENT_HOST);
    let (index, rule) = match policy.match_route(&host, port, rest, method) {
        RouteMatch::Allowed(i, r) => (i, r),
        RouteMatch::MethodNotAllowed => {
            return Err(Reject::denied(
                StatusCode::METHOD_NOT_ALLOWED,
                "HTTP method not permitted by capability policy",
                EventDetail::RouteMethod,
            ));
        }
        RouteMatch::Denied => {
            return Err(Reject::denied(
                StatusCode::FORBIDDEN,
                "host, port or path denied by capability policy",
                EventDetail::NoRoute,
            ));
        }
    };
    event.route = u32::try_from(index).ok();

    let too_large = || {
        Reject::denied(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds gateway limit",
            EventDetail::BodyTooLarge,
        )
    };
    if content_length.is_some_and(|n| n > limits.max_request_body_bytes as u64) {
        return Err(too_large());
    }
    let headers = build_upstream_headers(req.headers(), rule, scanner.has_secrets())?;
    let target = match req.uri().query() {
        Some(q) => format!("{rest}?{q}"),
        None => rest.to_owned(),
    };
    let target = Uri::try_from(target).map_err(|_| {
        Reject::denied(
            StatusCode::BAD_REQUEST,
            "invalid request target",
            EventDetail::BadPath,
        )
    })?;

    let (parts, body) = req.into_parts();
    let body = tokio::time::timeout(
        limits.body_total_timeout,
        collect_body(body, shared, too_large),
    )
    .await
    .unwrap_or_else(|_| Err(body_timeout()))?;
    event.bytes_in = body.len() as u64;

    let mut upstream_req = Request::new(Full::new(body));
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = target;
    *upstream_req.headers_mut() = headers;

    let stream = connect_tls(index, rule, shared).await?;
    let (conn, resp) = exchange(upstream_req, stream, limits).await?;
    let (resp, body) = resp.into_parts();

    if resp.status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(Reject::upstream(
            StatusCode::BAD_GATEWAY,
            "upstream switched protocols",
            EventDetail::UpstreamUpgrade,
        ));
    }
    check_header_limits(&resp.headers, limits).map_err(|_| {
        Reject::upstream(
            StatusCode::BAD_GATEWAY,
            "upstream response headers exceed gateway limit",
            EventDetail::ResponseHeaders,
        )
    })?;
    let (mut headers, redacted) = sanitize_response_headers(&resp.headers, scanner)?;
    if resp.status == StatusCode::NO_CONTENT {
        headers.remove(header::CONTENT_LENGTH);
    }
    // These never have a body; a `Content-Length` describes what a GET would have returned.
    if method == AllowedMethod::Head
        || matches!(
            resp.status,
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        )
    {
        return Ok(UpstreamResponse {
            status: resp.status,
            headers,
            redacted,
            body: UpstreamAnswer::Complete(None),
        });
    }
    if scanner.has_secrets() && has_non_identity_content_encoding(&resp.headers) {
        return Err(Reject::new(
            StatusCode::BAD_GATEWAY,
            "compressed upstream response blocked while secrets are active",
            AuditOutcome::CompressedResponseBlocked,
            EventDetail::Compressed,
        ));
    }
    if body
        .size_hint()
        .exact()
        .is_some_and(|n| n > limits.max_response_body_bytes as u64)
    {
        return Err(response_too_large());
    }
    headers.remove(header::CONTENT_LENGTH);

    let mut body = Box::new(UpstreamBody {
        conn,
        body,
        scan: scanner.new_owned_stream(),
        received: 0,
        max: limits.max_response_body_bytes,
        redacted,
        ended: false,
        idle: Box::pin(tokio::time::sleep(limits.response_idle_timeout)),
        idle_armed: false,
        idle_timeout: limits.response_idle_timeout,
    });
    // Up to the first bytes that may leave the scan window a problem can still be answered with a
    // clean error, and a response that ends within it gets an exact length.
    let mut first = Bytes::new();
    if let Some(b) = poll_fn(|cx| body.poll_safe(cx)).await {
        first = b?;
        if !body.ended {
            return Ok(UpstreamResponse {
                status: resp.status,
                headers,
                redacted: body.redacted,
                body: UpstreamAnswer::Stream(first, body),
            });
        }
    }
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(first.len()));
    Ok(UpstreamResponse {
        status: resp.status,
        headers,
        redacted: body.redacted,
        body: UpstreamAnswer::Complete(Some(first)),
    })
}

/// Refuse a request whose length is ambiguous; return the declared one.
fn check_framing(headers: &HeaderMap) -> std::result::Result<Option<u64>, Reject> {
    let bad = |msg| Reject::denied(StatusCode::BAD_REQUEST, msg, EventDetail::AmbiguousLength);
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(cl) = lengths.next() else {
        return Ok(None);
    };
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(bad("ambiguous Content-Length and Transfer-Encoding"));
    }
    if lengths.next().is_some() {
        return Err(bad("duplicate Content-Length header"));
    }
    let n = cl.to_str().ok().and_then(|s| s.trim().parse().ok());
    n.map(Some)
        .ok_or_else(|| bad("malformed Content-Length header"))
}

/// The target is in the path, so `Host` only names the gateway. It must still be well-formed.
fn check_host_header(headers: &HeaderMap) -> std::result::Result<(), Reject> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let ok = match (hosts.next(), hosts.next()) {
        (Some(h), None) => h.to_str().is_ok_and(|h| parse_http_host_header(h).is_ok()),
        _ => false,
    };
    if ok {
        return Ok(());
    }
    Err(Reject::denied(
        StatusCode::BAD_REQUEST,
        "exactly one valid Host header is required",
        EventDetail::BadHostHeader,
    ))
}

const fn body_timeout() -> Reject {
    Reject::new(
        StatusCode::REQUEST_TIMEOUT,
        "request body took too long",
        AuditOutcome::LimitExceeded,
        EventDetail::BodyTimeout,
    )
}

const fn response_too_large() -> Reject {
    Reject::upstream(
        StatusCode::BAD_GATEWAY,
        "upstream response body exceeds gateway limit",
        EventDetail::ResponseTooLarge,
    )
}

/// Read the whole request body. The caller bounds the total time.
async fn collect_body(
    mut body: Incoming,
    shared: &Shared,
    too_large: impl Fn() -> Reject,
) -> std::result::Result<Bytes, Reject> {
    let mut buf = BudgetedBuf::new(Arc::clone(&shared.body_budget));
    loop {
        let frame = tokio::time::timeout(shared.limits.body_read_timeout, body.frame())
            .await
            .map_err(|_| body_timeout())?;
        let frame = match frame {
            None => return Ok(buf.into_bytes()),
            Some(Ok(f)) => f,
            Some(Err(_)) => {
                return Err(Reject::new(
                    StatusCode::BAD_REQUEST,
                    "failed reading request body",
                    AuditOutcome::ClientAborted,
                    EventDetail::BodyRead,
                ));
            }
        };
        let Some(data) = frame.data_ref() else {
            continue;
        };
        if buf.len().saturating_add(data.len()) > shared.limits.max_request_body_bytes {
            return Err(too_large());
        }
        if !buf.extend(data) {
            return Err(Reject::limit(
                "too much request data in flight, try again later",
                EventDetail::BodyBudget,
            ));
        }
    }
}

type UpstreamStream = TlsStream<Box<dyn Io>>;
type UpstreamConn = Pin<Box<http1::Connection<TokioIo<UpstreamStream>, Full<Bytes>>>>;

/// Get a connection to the upstream and authenticate it.
async fn connect_tls(
    index: usize,
    rule: &RouteRule,
    shared: &Shared,
) -> std::result::Result<UpstreamStream, Reject> {
    let connect = shared.services.connector.connect(index, rule);
    let stream = match tokio::time::timeout(shared.limits.upstream_connect_timeout, connect).await {
        Ok(Ok(s)) => s,
        Err(_) => {
            return Err(Reject::upstream(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream connect timeout",
                EventDetail::ConnectTimeout,
            ));
        }
        Ok(Err(why)) => {
            return Err(match why {
                ConnectFailure::Busy => Reject::limit(
                    "too many upstream connections, try again later",
                    EventDetail::Connections,
                ),
                ConnectFailure::Dns => Reject::upstream(
                    StatusCode::BAD_GATEWAY,
                    "upstream DNS resolution failed",
                    EventDetail::DnsFailed,
                ),
                ConnectFailure::Ssrf => Reject::new(
                    StatusCode::FORBIDDEN,
                    "upstream IP blocked by SSRF policy",
                    AuditOutcome::SsrfBlocked,
                    EventDetail::ForbiddenAddress,
                ),
                ConnectFailure::Connect => Reject::upstream(
                    StatusCode::BAD_GATEWAY,
                    "upstream connect failed",
                    EventDetail::ConnectFailed,
                ),
                ConnectFailure::Audit => Reject::limit(
                    "audit records cannot be stored",
                    EventDetail::AuditUnavailable,
                ),
            });
        }
    };
    let failed = || {
        Reject::upstream(
            StatusCode::BAD_GATEWAY,
            "upstream TLS handshake failed",
            EventDetail::TlsFailed,
        )
    };
    let name = ServerName::try_from(rule.host.clone()).map_err(|_| failed())?;
    let tls = TlsConnector::from(Arc::clone(&shared.services.tls)).connect(name, stream);
    match tokio::time::timeout(shared.limits.tls_handshake_timeout, tls).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => {
            tracing::debug!(host = %rule.host, error = %e, "upstream TLS handshake failed");
            Err(failed())
        }
        Err(_) => Err(Reject::upstream(
            StatusCode::GATEWAY_TIMEOUT,
            "upstream TLS handshake timeout",
            EventDetail::TlsTimeout,
        )),
    }
}

/// Send the request and wait for the response header. Unless it has ended already, the connection
/// comes back too, because nothing but its owner makes it progress.
async fn exchange(
    req: Request<Full<Bytes>>,
    stream: UpstreamStream,
    limits: &ProxyLimits,
) -> std::result::Result<(Option<UpstreamConn>, Response<Incoming>), Reject> {
    let failed = || {
        Reject::upstream(
            StatusCode::BAD_GATEWAY,
            "upstream request failed",
            EventDetail::UpstreamRequest,
        )
    };
    let (mut sender, conn) = http1::Builder::new()
        .max_buf_size(UPSTREAM_BUFFER)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| failed())?;
    let mut conn = Some(Box::pin(conn));
    let resp = {
        let mut resp = std::pin::pin!(sender.send_request(req));
        let both = poll_fn(|cx| {
            drive(&mut conn, cx);
            resp.as_mut().poll(cx)
        });
        tokio::time::timeout(limits.upstream_response_timeout, both).await
    };
    match resp {
        Ok(Ok(r)) => Ok((conn, r)),
        Ok(Err(_)) => Err(failed()),
        Err(_) => Err(Reject::upstream(
            StatusCode::GATEWAY_TIMEOUT,
            "upstream response timeout",
            EventDetail::UpstreamTimeout,
        )),
    }
}

/// Let the upstream connection progress. Its errors also reach the response it belongs to.
fn drive(conn: &mut Option<UpstreamConn>, cx: &mut Context<'_>) {
    if let Some(c) = conn
        && c.as_mut().poll(cx).is_ready()
    {
        *conn = None;
    }
}

/// The body of an upstream response, scanned for secrets, together with the connection it comes
/// from.
struct UpstreamBody {
    conn: Option<UpstreamConn>,
    body: Incoming,
    scan: OwnedReflectionStream,
    received: usize,
    max: usize,
    /// A secret was replaced, in a header or in the body.
    redacted: bool,
    ended: bool,
    idle: Pin<Box<Sleep>>,
    idle_armed: bool,
    idle_timeout: Duration,
}

impl UpstreamBody {
    /// The next bytes that are certain not to belong to a secret. `None` or an error is final.
    fn poll_safe(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Bytes, Reject>>> {
        while !self.ended {
            drive(&mut self.conn, cx);
            let scanned = match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Pending => {
                    if !self.idle_armed {
                        self.idle_armed = true;
                        self.idle.as_mut().reset(Instant::now() + self.idle_timeout);
                    }
                    ready!(self.idle.as_mut().poll(cx));
                    return self.fail(Reject::upstream(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream went silent",
                        EventDetail::ResponseIdle,
                    ));
                }
                Poll::Ready(Some(Err(_))) => {
                    return self.fail(Reject::upstream(
                        StatusCode::BAD_GATEWAY,
                        "error reading upstream response body",
                        EventDetail::ResponseRead,
                    ));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    self.idle_armed = false;
                    // Trailers are not forwarded.
                    let Some(data) = frame.data_ref() else {
                        continue;
                    };
                    self.received = self.received.saturating_add(data.len());
                    if self.received > self.max {
                        return self.fail(response_too_large());
                    }
                    self.scan.push_chunk(data)
                }
                Poll::Ready(None) => {
                    self.ended = true;
                    self.conn = None;
                    self.scan.finish()
                }
            };
            self.redacted |= !self.scan.matches().is_empty();
            match scanned {
                Ok(safe) if safe.is_empty() => {}
                Ok(safe) => return Poll::Ready(Some(Ok(Bytes::from(safe)))),
                Err(e) => return self.fail(reflected(&e, EventDetail::BodyReflection)),
            }
        }
        Poll::Ready(None)
    }

    fn fail(&mut self, why: Reject) -> Poll<Option<std::result::Result<Bytes, Reject>>> {
        self.ended = true;
        self.conn = None;
        Poll::Ready(Some(Err(why)))
    }
}

/// Turn a scanner error into a response.
fn reflected(e: &GwError, detail: fn(EncodingVariant) -> EventDetail) -> Reject {
    match e {
        GwError::SecretReflected { variant, .. } => blocked(detail(*variant)),
        _ => Reject::upstream(
            StatusCode::BAD_GATEWAY,
            "upstream response scan error",
            EventDetail::ResponseRead,
        ),
    }
}

const fn blocked(detail: EventDetail) -> Reject {
    Reject::new(
        StatusCode::BAD_GATEWAY,
        "upstream response blocked: secret reflection detected",
        AuditOutcome::ReflectionBlocked,
        detail,
    )
}

fn check_header_limits(
    headers: &HeaderMap,
    limits: &ProxyLimits,
) -> std::result::Result<(), &'static str> {
    if headers.len() > limits.max_header_count {
        return Err("too many HTTP headers");
    }
    let total_bytes: usize = headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
        .sum();
    if total_bytes > limits.max_header_bytes {
        return Err("HTTP headers exceed maximum allowed size");
    }
    Ok(())
}

fn collect_connection_nominated_headers(headers: &HeaderMap) -> HashSet<String> {
    let mut extra = HashSet::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let name = token.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    extra.insert(name);
                }
            }
        }
    }
    extra
}

/// The sandbox must have sent the placeholder a credential asks for, once and exactly.
fn check_placeholder(
    incoming: &HeaderMap,
    cred: &CredentialInjection,
) -> std::result::Result<(), Reject> {
    let Some(expected) = &cred.require_placeholder else {
        return Ok(());
    };
    let mut vals = incoming.get_all(cred.header_name()).iter();
    match (vals.next(), vals.next()) {
        (Some(v), None) if v.to_str().is_ok_and(|v| v.trim() == expected) => Ok(()),
        _ => Err(Reject::denied(
            StatusCode::FORBIDDEN,
            "missing or wrong credential placeholder header",
            EventDetail::Placeholder,
        )),
    }
}

fn build_upstream_headers(
    incoming: &HeaderMap,
    rule: &RouteRule,
    has_secrets: bool,
) -> std::result::Result<HeaderMap, Reject> {
    let nominated = collect_connection_nominated_headers(incoming);
    if let Some(cred) = &rule.credential {
        check_placeholder(incoming, cred)?;
    }
    let mut out = HeaderMap::new();
    for (name, value) in incoming {
        let lower = name.as_str();
        // `Host` is replaced below. The gateway buffers the body, so it computes the length
        // itself and has already answered `Expect: 100-continue`.
        let dropped = HOP_BY_HOP_HEADERS.contains(&lower)
            || nominated.contains(lower)
            || matches!(lower, "host" | "content-length" | "expect")
            // A compressed response could carry a secret past the scanner.
            || (lower == "accept-encoding" && has_secrets)
            || rule
                .credential
                .as_ref()
                .is_some_and(|c| c.header_name() == lower || CLIENT_CREDENTIAL_HEADERS.contains(&lower));
        if !dropped {
            out.append(name.clone(), value.clone());
        }
    }

    // Route rules are validated when they are built, so none of these conversions fails.
    let unusable = || {
        Reject::denied(
            StatusCode::INTERNAL_SERVER_ERROR,
            "route cannot be expressed as HTTP headers",
            EventDetail::UpstreamRequest,
        )
    };
    let host = HeaderValue::from_str(&rule.upstream_host_header()).map_err(|_| unusable())?;
    out.insert(header::HOST, host);
    if has_secrets {
        out.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }
    if let Some(cred) = &rule.credential {
        let name = HeaderName::from_bytes(cred.header_name().as_bytes()).map_err(|_| unusable())?;
        let mut value = HeaderValue::from_str(cred.formatted_header_value().as_str())
            .map_err(|_| unusable())?;
        value.set_sensitive(true);
        out.insert(name, value);
    }
    Ok(out)
}

fn has_non_identity_content_encoding(headers: &HeaderMap) -> bool {
    for val in headers.get_all(header::CONTENT_ENCODING) {
        let Ok(s) = val.to_str() else {
            return true;
        };
        for tok in s.split(',') {
            let t = tok.trim().to_ascii_lowercase();
            if !t.is_empty() && t != "identity" {
                return true;
            }
        }
    }
    false
}

/// The headers to pass on, and whether a secret was replaced in one of them.
fn sanitize_response_headers(
    incoming: &HeaderMap,
    scanner: &ReflectionScanner,
) -> std::result::Result<(HeaderMap, bool), Reject> {
    let nominated = collect_connection_nominated_headers(incoming);
    let mut out = HeaderMap::new();
    let mut redacted = false;
    for (name, value) in incoming {
        let lower = name.as_str();
        if HOP_BY_HOP_HEADERS.contains(&lower) || nominated.contains(lower) {
            continue;
        }
        if let Some(m) = scanner.scan_header_name(lower) {
            return Err(blocked(EventDetail::HeaderReflection(m.variant)));
        }
        let mut value = value.clone();
        if scanner.has_secrets() {
            let (scanned, matches) = scanner
                .scan_complete(value.as_bytes())
                .map_err(|e| reflected(&e, EventDetail::HeaderReflection))?;
            if let Some(m) = matches.first() {
                redacted = true;
                value = HeaderValue::from_bytes(&scanned)
                    .map_err(|_| blocked(EventDetail::HeaderReflection(m.variant)))?;
            }
        }
        out.append(name.clone(), value);
    }
    Ok((out, redacted))
}

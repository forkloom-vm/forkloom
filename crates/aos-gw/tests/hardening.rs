//! What the L1 proxy does when a client, an upstream or the network misbehaves (R-023 design,
//! sections 3 and 7). Clients speak raw bytes here, so that nothing repairs a bad request.

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aos_gw::{
    AllowedMethod, AuditOutcome, BindingKey, CapabilityPolicy, ConnectFailure, ConnectResult,
    Connector, CredentialInjection, DirectConnector, EpochFenceRegistry, EventDetail, GatewayEvent,
    GatewayListener, L1ProxyHandle, L1ProxyServer, ProxyLimits, ProxyServices, Reporter, RouteRule,
    SecretValue, SlotBinding, SlotId, SsrfPolicy, client_tls_config,
};
use aos_types::{EpochId, WorldId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const SECRET: &str = "sk-hardening-0123456789abcdef";
/// Longer than anything here should take, shorter than any default timeout of the proxy.
const SOON: Duration = Duration::from_secs(5);

/// An upstream that answers the first request of each connection with fixed bytes.
#[derive(Clone)]
struct Upstream {
    addr: SocketAddr,
    /// TCP connections open now.
    open: Arc<AtomicUsize>,
    /// Connections that sent at least one byte of HTTP.
    requests: Arc<AtomicUsize>,
}

/// What the upstream does after its reply.
#[derive(Clone, Copy, PartialEq)]
enum Then {
    Close,
    /// Close the TCP connection without the TLS end marker, as an attacker on the path could.
    Cut,
    Hold,
}

impl Upstream {
    async fn start(pem: &'static [u8], reply: impl Into<Vec<u8>>, then: Then) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = Self {
            addr: l.local_addr().unwrap(),
            open: Arc::default(),
            requests: Arc::default(),
        };
        let (me, reply, tls) = (up.clone(), Arc::new(reply.into()), common::acceptor(pem));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = l.accept().await {
                let (me, reply, tls) = (me.clone(), Arc::clone(&reply), tls.clone());
                tokio::spawn(async move {
                    me.open.fetch_add(1, Ordering::SeqCst);
                    if let Ok(mut s) = tls.accept(tcp).await {
                        let mut b = [0u8; 4096];
                        if matches!(s.read(&mut b).await, Ok(n) if n > 0) {
                            me.requests.fetch_add(1, Ordering::SeqCst);
                            let _ = s.write_all(&reply).await;
                            let _ = s.flush().await;
                            match then {
                                Then::Close => drop(s.shutdown().await),
                                Then::Cut => {}
                                Then::Hold => {
                                    while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
                                }
                            }
                        }
                    }
                    me.open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        up
    }

    async fn reply(reply: impl Into<Vec<u8>>, then: Then) -> Self {
        Self::start(common::GOOD, reply, then).await
    }

    async fn closes_soon(&self) {
        until("the upstream connection to close", || {
            self.open.load(Ordering::SeqCst) == 0
        })
        .await;
    }
}

async fn until(what: &str, ok: impl Fn() -> bool) {
    let wait = async {
        while !ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    assert!(
        tokio::time::timeout(SOON, wait).await.is_ok(),
        "waited too long for {what}"
    );
}

struct Gw {
    proxy: L1ProxyHandle,
    addr: SocketAddr,
    registry: EpochFenceRegistry,
    binding: Arc<SlotBinding>,
    events: mpsc::Receiver<GatewayEvent>,
}

impl Gw {
    async fn with(
        limits: ProxyLimits,
        connector: Arc<dyn Connector>,
        route: RouteRule,
        queue: usize,
    ) -> Self {
        let registry = EpochFenceRegistry::new(EpochId::FIRST);
        let key = BindingKey::new(SlotId::new("s").unwrap(), WorldId::random(), EpochId::FIRST);
        let policy = CapabilityPolicy::deny_all()
            .with_limits(limits)
            .with_route(route);
        let binding = registry.register(key.clone(), policy).unwrap();
        let (tx, events) = mpsc::channel(queue);
        let services = ProxyServices {
            connector,
            tls: client_tls_config(Some(common::CA)).unwrap(),
            audit: Arc::new(Reporter::new(tx, &limits)),
        };
        let l = common::listen();
        let addr = l.local_addr().unwrap();
        let l = GatewayListener::Tcp(l, None);
        let proxy = L1ProxyServer::spawn(l, &key, &registry, services).unwrap();
        Self {
            addr,
            proxy,
            registry,
            binding,
            events,
        }
    }

    async fn new(up: &Upstream, limits: ProxyLimits) -> Self {
        Self::with(limits, loopback(), route(up.addr), 64).await
    }

    async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.addr).await.unwrap()
    }

    async fn send(&self, req: &str) -> TcpStream {
        let mut s = self.connect().await;
        s.write_all(req.as_bytes()).await.unwrap();
        s
    }

    async fn talk(&self, req: &str) -> String {
        read_all(self.send(req).await).await
    }

    async fn event(&mut self) -> GatewayEvent {
        tokio::time::timeout(SOON, self.events.recv())
            .await
            .expect("no audit event")
            .expect("gateway ended")
    }

    /// Stop the proxy; there must be no event the test has not taken.
    async fn finish(mut self) {
        self.proxy.shutdown().await;
        assert_eq!(self.events.recv().await, None);
    }
}

fn loopback() -> Arc<dyn Connector> {
    Arc::new(DirectConnector {
        ssrf: SsrfPolicy::allow_loopback_for_tests(),
    })
}

fn route(addr: SocketAddr) -> RouteRule {
    use AllowedMethod::{Get, Head, Post};
    let secret = SecretValue::new(SECRET).unwrap();
    RouteRule::new("api.test", 443, "/", vec![Get, Head, Post])
        .unwrap()
        .with_upstream_addr(addr)
        .with_credential(CredentialInjection::bearer("k", secret).unwrap())
}

/// Read until the gateway closes the connection.
async fn read_all(mut s: TcpStream) -> String {
    let mut out = Vec::new();
    let read = tokio::time::timeout(SOON, s.read_to_end(&mut out)).await;
    assert!(
        read.is_ok(),
        "connection still open after {:?}",
        String::from_utf8_lossy(&out)
    );
    String::from_utf8_lossy(&out).into_owned()
}

/// Read one response that has a `Content-Length`, leaving the connection open.
async fn read_one(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let read = async {
        loop {
            let text = String::from_utf8_lossy(&out).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "));
                if body.len() == len.unwrap().parse::<usize>().unwrap() {
                    return text;
                }
            }
            assert!(
                s.read_buf(&mut out).await.unwrap() > 0,
                "closed early: {text}"
            );
        }
    };
    tokio::time::timeout(SOON, read)
        .await
        .expect("no complete response")
}

fn get(path: &str) -> String {
    format!("GET /api.test{path} HTTP/1.1\r\nhost: gw\r\nconnection: close\r\n\r\n")
}

const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
/// Starts a chunked response with 2000 bytes, enough to pass the scan window.
fn stream_start() -> String {
    format!(
        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n7d0\r\n{}\r\n",
        "x".repeat(2000)
    )
}

fn status(resp: &str) -> &str {
    resp.get(9..12).unwrap_or(resp)
}

#[tokio::test]
async fn refused_requests_never_reach_the_upstream_and_each_yields_one_event() {
    let up = Upstream::reply(OK, Then::Close).await;
    let mut gw = Gw::new(&up, ProxyLimits::default()).await;
    let h = "host: gw\r\nconnection: close\r\n";
    for (req, code, detail) in [
        (
            format!("GET /api.test:9999/ HTTP/1.1\r\n{h}\r\n"),
            "403",
            EventDetail::NoRoute,
        ),
        (
            format!("GET /other.test/ HTTP/1.1\r\n{h}\r\n"),
            "403",
            EventDetail::NoRoute,
        ),
        (
            format!("PUT /api.test/ HTTP/1.1\r\n{h}\r\n"),
            "405",
            EventDetail::RouteMethod,
        ),
        (
            format!("TRACE /api.test/ HTTP/1.1\r\n{h}\r\n"),
            "405",
            EventDetail::MethodForbidden,
        ),
        (
            format!("CONNECT api.test:443 HTTP/1.1\r\n{h}\r\n"),
            "405",
            EventDetail::MethodForbidden,
        ),
        (
            "GET /api.test/ HTTP/1.0\r\nhost: gw\r\n\r\n".into(),
            "505",
            EventDetail::HttpVersion,
        ),
        (
            format!("GET http://api.test/ HTTP/1.1\r\n{h}\r\n"),
            "400",
            EventDetail::AbsoluteForm,
        ),
        (
            format!("GET / HTTP/1.1\r\n{h}\r\n"),
            "400",
            EventDetail::BadTarget,
        ),
        (
            format!("OPTIONS * HTTP/1.1\r\n{h}\r\n"),
            "400",
            EventDetail::BadPath,
        ),
        (
            format!("GET /api.test/a/%2e%2e/b HTTP/1.1\r\n{h}\r\n"),
            "400",
            EventDetail::BadPath,
        ),
        (
            "GET /api.test/ HTTP/1.1\r\nconnection: close\r\n\r\n".into(),
            "400",
            EventDetail::BadHostHeader,
        ),
        (
            format!("GET /api.test/ HTTP/1.1\r\nhost: b\r\n{h}\r\n"),
            "400",
            EventDetail::BadHostHeader,
        ),
        (
            format!("POST /api.test/ HTTP/1.1\r\n{h}content-length: 99999999\r\n\r\n"),
            "413",
            EventDetail::BodyTooLarge,
        ),
    ] {
        let resp = gw.talk(&req).await;
        assert_eq!(status(&resp), code, "{req} -> {resp}");
        let ev = gw.event().await;
        assert_eq!(
            (ev.outcome, ev.detail),
            (AuditOutcome::Denied, Some(detail)),
            "{req}"
        );
        assert_eq!(ev.status_code.unwrap().to_string(), code);
    }
    assert_eq!(up.requests.load(Ordering::SeqCst), 0);
    gw.finish().await;
}

#[tokio::test]
async fn the_event_names_the_upstream_and_never_the_query() {
    let up = Upstream::reply(OK, Then::Close).await;
    let mut gw = Gw::new(&up, ProxyLimits::default()).await;
    let resp = gw
        .talk("POST /API.test:443/v1/x?key=private HTTP/1.1\r\nhost: gw\r\nconnection: close\r\ncontent-length: 3\r\n\r\nabc")
        .await;
    assert!(resp.ends_with("\r\n\r\nok"), "{resp}");
    let ev = gw.event().await;
    assert_eq!(
        (ev.host.as_str(), ev.path.as_str(), ev.route),
        ("api.test", "/v1/x", Some(0))
    );
    assert_eq!((ev.bytes_in, ev.bytes_out, ev.count), (3, 2, 1));
    assert_eq!(
        (ev.outcome, ev.detail, ev.status_code),
        (AuditOutcome::Allowed, None, Some(200))
    );
    gw.finish().await;
}

#[tokio::test]
async fn responses_without_a_body_keep_the_right_length() {
    let head = "HEAD /api.test/ HTTP/1.1\r\nhost: gw\r\nconnection: close\r\n\r\n";
    for (reply, req, code, length) in [
        ("HTTP/1.1 204 No Content\r\n\r\n", get("/"), "204", None),
        (
            "HTTP/1.1 200 OK\r\ncontent-length: 1234\r\n\r\n",
            head.into(),
            "200",
            Some("1234"),
        ),
        (
            "HTTP/1.1 304 Not Modified\r\ncontent-length: 1234\r\n\r\n",
            get("/"),
            "304",
            Some("1234"),
        ),
        // Larger than the cap for bodies, but there is no body.
        (
            "HTTP/1.1 200 OK\r\ncontent-length: 99999999\r\n\r\n",
            head.into(),
            "200",
            Some("99999999"),
        ),
        (
            "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
            get("/"),
            "200",
            Some("0"),
        ),
    ] {
        let up = Upstream::reply(reply, Then::Close).await;
        let mut gw = Gw::new(&up, ProxyLimits::default()).await;
        let resp = gw.talk(&req).await;
        assert_eq!(status(&resp), code, "{resp}");
        let got = resp
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "));
        assert_eq!(got, length, "{resp}");
        assert!(resp.ends_with("\r\n\r\n"), "{resp}");
        assert_eq!(gw.event().await.outcome, AuditOutcome::Allowed);
        gw.finish().await;
    }
}

#[tokio::test]
async fn a_secret_in_a_response_header_name_is_blocked() {
    let reply = format!("HTTP/1.1 200 OK\r\nx-{SECRET}-y: 1\r\ncontent-length: 2\r\n\r\nok");
    let up = Upstream::reply(reply, Then::Close).await;
    let mut gw = Gw::new(&up, ProxyLimits::default()).await;
    let resp = gw.talk(&get("/")).await;
    assert_eq!(status(&resp), "502");
    assert!(!resp.contains(SECRET));
    assert_eq!(gw.event().await.outcome, AuditOutcome::ReflectionBlocked);
    gw.finish().await;
}

#[tokio::test]
async fn the_sandbox_cannot_use_its_own_credentials_on_a_route_with_an_injected_one() {
    // The upstream sends the request header back in the body, so read it from there.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = tokio::spawn(async move {
        let mut s = common::acceptor(common::GOOD)
            .accept(l.accept().await.unwrap().0)
            .await
            .unwrap();
        let mut b = Vec::new();
        while !b.windows(4).any(|w| w == b"\r\n\r\n") {
            s.read_buf(&mut b).await.unwrap();
        }
        s.write_all(OK.as_bytes()).await.unwrap();
        s.shutdown().await.unwrap();
        String::from_utf8(b).unwrap()
    });
    let mut gw = Gw::with(ProxyLimits::default(), loopback(), route(addr), 8).await;
    let resp = gw
        .talk(
            "GET /api.test/ HTTP/1.1\r\nhost: gw\r\nconnection: close, x-named\r\nx-named: 1\r\n\
             authorization: Bearer mine\r\nx-api-key: mine\r\napi-key: mine\r\nx-goog-api-key: mine\r\n\
             cookie: mine\r\nexpect: 100-continue\r\naccept-encoding: gzip\r\nx-kept: 1\r\n\r\n",
        )
        .await;
    assert!(resp.contains("200 OK"), "{resp}");
    let seen = seen.await.unwrap();
    let mut lines: Vec<&str> = seen.trim_end().lines().skip(1).collect();
    lines.sort_unstable();
    let auth = format!("authorization: Bearer {SECRET}");
    assert_eq!(
        lines,
        [
            "accept-encoding: identity",
            auth.as_str(),
            "host: api.test",
            "x-kept: 1"
        ]
    );
    gw.event().await;
    gw.finish().await;
}

#[tokio::test]
async fn when_the_client_leaves_everything_the_request_used_is_gone() {
    // Before the response, and inside it.
    for reply in [String::new(), stream_start()] {
        let started = !reply.is_empty();
        let up = Upstream::reply(reply, Then::Hold).await;
        let mut gw = Gw::new(&up, ProxyLimits::default()).await;
        let s = request_and_wait(&gw, &up, started, "").await;
        drop(s);
        let ev = gw.event().await;
        assert_eq!(ev.outcome, AuditOutcome::ClientAborted, "started {started}");
        assert_eq!(ev.status_code, started.then_some(200));
        up.closes_soon().await;
        until("the connection's place", || {
            gw.binding.active_connections() == 0
        })
        .await;
        gw.finish().await;
    }
}

/// With bytes of a next request in the pipe, hyper does not notice that the client has left, so
/// the request lives until the upstream has been silent for too long, but no longer.
#[tokio::test]
async fn a_client_that_leaves_an_extra_byte_keeps_its_place_only_until_the_timeout() {
    let quick = Duration::from_millis(300);
    let limits = ProxyLimits {
        upstream_response_timeout: quick,
        response_idle_timeout: quick,
        ..ProxyLimits::default()
    };
    for (reply, detail) in [
        (String::new(), EventDetail::UpstreamTimeout),
        (stream_start(), EventDetail::ResponseIdle),
    ] {
        let started = !reply.is_empty();
        let up = Upstream::reply(reply, Then::Hold).await;
        let mut gw = Gw::new(&up, limits).await;
        let s = request_and_wait(&gw, &up, started, "G").await;
        drop(s);
        assert_eq!(gw.event().await.detail, Some(detail));
        up.closes_soon().await;
        until("the connection's place", || {
            gw.binding.active_connections() == 0
        })
        .await;
        gw.finish().await;
    }
}

/// Send a request followed by `extra`, and wait until the upstream has it or has answered.
async fn request_and_wait(gw: &Gw, up: &Upstream, started: bool, extra: &str) -> TcpStream {
    let mut s = gw
        .send(&format!(
            "GET /api.test/ HTTP/1.1\r\nhost: gw\r\n\r\n{extra}"
        ))
        .await;
    if started {
        assert!(s.read(&mut [0u8; 64]).await.unwrap() > 0);
    } else {
        until("the request", || up.requests.load(Ordering::SeqCst) == 1).await;
    }
    s
}

#[tokio::test]
async fn revoking_the_epoch_ends_requests_and_says_so() {
    let up = Upstream::reply(stream_start(), Then::Hold).await;
    let mut gw = Gw::new(&up, ProxyLimits::default()).await;
    let mut s = gw.send(&get("/")).await;
    assert!(s.read(&mut [0u8; 64]).await.unwrap() > 0);
    gw.registry
        .advance_epoch(EpochId::FIRST.next().unwrap())
        .unwrap();
    let ev = gw.event().await;
    assert_eq!(
        (ev.outcome, ev.status_code),
        (AuditOutcome::EpochRevoked, Some(200))
    );
    up.closes_soon().await;
    gw.finish().await;
}

#[tokio::test]
async fn a_response_that_is_cut_off_never_looks_complete() {
    let quick = ProxyLimits {
        response_idle_timeout: Duration::from_millis(200),
        ..ProxyLimits::default()
    };
    let large = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: 5000\r\n\r\n{}",
        "x".repeat(4000)
    );
    let to_the_end = format!("HTTP/1.1 200 OK\r\n\r\n{}", "x".repeat(4000));
    for (reply, then, detail) in [
        (stream_start(), Then::Close, EventDetail::ResponseRead),
        (large, Then::Close, EventDetail::ResponseRead),
        (to_the_end, Then::Cut, EventDetail::ResponseRead),
        (stream_start(), Then::Hold, EventDetail::ResponseIdle),
    ] {
        let up = Upstream::reply(reply, then).await;
        let mut gw = Gw::new(&up, quick).await;
        let resp = gw.talk(&get("/")).await;
        // If the upstream is quick, the connection ends before the header has been written.
        if then == Then::Hold || !resp.is_empty() {
            assert_eq!(status(&resp), "200");
            assert!(resp.contains("transfer-encoding: chunked"), "{resp}");
            assert!(!resp.ends_with("0\r\n\r\n"), "looks complete");
        }
        let ev = gw.event().await;
        assert_eq!(
            (ev.outcome, ev.detail),
            (AuditOutcome::UpstreamError, Some(detail))
        );
        up.closes_soon().await;
        gw.finish().await;
    }
    // Within the scan window nothing has been sent yet, so the client gets a proper error.
    for (reply, code) in [
        ("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nok", "502"),
        (
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n",
            "502",
        ),
        (
            "HTTP/1.1 101 Switching Protocols\r\nupgrade: x\r\n\r\n",
            "502",
        ),
        ("HTTP/1.1 200 OK\r\ncontent-length: 99999999\r\n\r\n", "502"),
        (
            "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 2\r\n\r\nok",
            "502",
        ),
        ("nonsense", "502"),
    ] {
        let up = Upstream::reply(reply, Then::Close).await;
        let mut gw = Gw::new(&up, quick).await;
        assert_eq!(status(&gw.talk(&get("/")).await), code, "{reply}");
        assert_eq!(gw.event().await.status_code, Some(502));
        gw.finish().await;
    }
}

#[tokio::test]
async fn a_streamed_body_over_the_cap_is_cut() {
    let limits = ProxyLimits {
        max_response_body_bytes: 3000,
        ..ProxyLimits::default()
    };
    let reply = format!("{}7d0\r\n{}\r\n0\r\n\r\n", stream_start(), "y".repeat(2000));
    let up = Upstream::reply(reply, Then::Hold).await;
    let mut gw = Gw::new(&up, limits).await;
    let resp = gw.talk(&get("/")).await;
    assert!(!resp.contains('y') && !resp.ends_with("0\r\n\r\n"));
    assert_eq!(gw.event().await.detail, Some(EventDetail::ResponseTooLarge));
    gw.finish().await;
}

#[tokio::test]
async fn a_client_that_stops_reading_is_cut_off() {
    let limits = ProxyLimits {
        client_write_timeout: Duration::from_millis(300),
        ..ProxyLimits::default()
    };
    // More than the socket buffers of both directions can take.
    let body = "z".repeat(15 * 1024 * 1024);
    let reply = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let up = Upstream::reply(reply, Then::Close).await;
    let mut gw = Gw::new(&up, limits).await;
    let s = gw.send(&get("/")).await;
    assert_eq!(gw.event().await.outcome, AuditOutcome::ClientAborted);
    up.closes_soon().await;
    until("the connection's place", || {
        gw.binding.active_connections() == 0
    })
    .await;
    drop(s);
    gw.finish().await;
}

#[tokio::test]
async fn slow_requests_and_idle_connections_time_out() {
    let ms = Duration::from_millis;
    let limits = ProxyLimits {
        header_read_timeout: ms(200),
        body_read_timeout: ms(200),
        body_total_timeout: ms(500),
        ..ProxyLimits::default()
    };
    let up = Upstream::reply(OK, Then::Close).await;
    let mut gw = Gw::new(&up, limits).await;

    // No request, half a request header, and an idle connection after a served request.
    assert_eq!(read_all(gw.connect().await).await, "");
    read_all(gw.send("GET /api.test/ HTTP/1.1\r\nhost:").await).await;
    assert!(
        gw.talk("GET /api.test/ HTTP/1.1\r\nhost: gw\r\n\r\n")
            .await
            .ends_with("ok")
    );
    assert_eq!(gw.event().await.outcome, AuditOutcome::Allowed);

    // A silent body, and one that never stops for long but takes too much time in total.
    let post = "POST /api.test/ HTTP/1.1\r\nhost: gw\r\ncontent-length: 1000\r\n\r\nab";
    assert_eq!(status(&gw.talk(post).await), "408");
    assert_eq!(gw.event().await.detail, Some(EventDetail::BodyTimeout));
    let (mut r, mut w) = gw.send(post).await.into_split();
    let drip = tokio::spawn(async move {
        while w.write_all(b"x").await.is_ok() {
            tokio::time::sleep(ms(50)).await;
        }
    });
    let mut b = [0u8; 12];
    tokio::time::timeout(SOON, r.read_exact(&mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&b, b"HTTP/1.1 408");
    drip.abort();
    assert_eq!(gw.event().await.detail, Some(EventDetail::BodyTimeout));
    assert_eq!(up.requests.load(Ordering::SeqCst), 1);
    gw.finish().await;
}

#[tokio::test]
async fn slow_upstreams_time_out() {
    let quick = Duration::from_millis(200);
    let limits = ProxyLimits {
        upstream_response_timeout: quick,
        tls_handshake_timeout: quick,
        ..ProxyLimits::default()
    };
    // Accepts TCP, never speaks TLS.
    let mute = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut gw = Gw::with(limits, loopback(), route(mute.local_addr().unwrap()), 8).await;
    assert_eq!(status(&gw.talk(&get("/")).await), "504");
    assert_eq!(gw.event().await.detail, Some(EventDetail::TlsTimeout));
    gw.finish().await;

    let up = Upstream::reply("", Then::Hold).await;
    let mut gw = Gw::new(&up, limits).await;
    assert_eq!(status(&gw.talk(&get("/")).await), "504");
    assert_eq!(gw.event().await.detail, Some(EventDetail::UpstreamTimeout));
    up.closes_soon().await;
    gw.finish().await;
}

#[tokio::test]
async fn an_upstream_that_cannot_prove_its_name_gets_no_request() {
    for pem in [
        include_bytes!("tls/wrong-name.pem").as_slice(),
        include_bytes!("tls/expired.pem"),
        include_bytes!("tls/self-signed.pem"),
    ] {
        let up = Upstream::start(pem, OK, Then::Close).await;
        let mut gw = Gw::new(&up, ProxyLimits::default()).await;
        assert_eq!(status(&gw.talk(&get("/")).await), "502");
        assert_eq!(gw.event().await.detail, Some(EventDetail::TlsFailed));
        up.closes_soon().await;
        assert_eq!(
            up.requests.load(Ordering::SeqCst),
            0,
            "the credential was sent"
        );
        gw.finish().await;
    }
}

/// Answers every request for a connection with the same failure.
struct Refuses(ConnectFailure);

impl Connector for Refuses {
    fn connect<'a>(
        &'a self,
        _route: usize,
        _rule: &'a RouteRule,
    ) -> std::pin::Pin<Box<dyn Future<Output = ConnectResult> + Send + 'a>> {
        Box::pin(std::future::ready(Err(self.0)))
    }
}

#[tokio::test]
async fn connect_failures_are_told_apart() {
    let nowhere = "127.0.0.1:1".parse().unwrap();
    for (why, code, outcome) in [
        (ConnectFailure::Busy, "503", AuditOutcome::LimitExceeded),
        (ConnectFailure::Dns, "502", AuditOutcome::UpstreamError),
        (ConnectFailure::Ssrf, "403", AuditOutcome::SsrfBlocked),
        (ConnectFailure::Connect, "502", AuditOutcome::UpstreamError),
        (ConnectFailure::Proxy, "502", AuditOutcome::UpstreamError),
    ] {
        let mut gw = Gw::with(
            ProxyLimits::default(),
            Arc::new(Refuses(why)),
            route(nowhere),
            8,
        )
        .await;
        assert_eq!(status(&gw.talk(&get("/")).await), code);
        assert_eq!(gw.event().await.outcome, outcome);
        gw.finish().await;
    }
    // Records cannot be stored: only a summary, which needs no record per request.
    let limits = ProxyLimits {
        summary_interval: Duration::from_millis(100),
        ..ProxyLimits::default()
    };
    let refuses = Arc::new(Refuses(ConnectFailure::Audit));
    let mut gw = Gw::with(limits, refuses, route(nowhere), 8).await;
    assert_eq!(status(&gw.talk(&get("/")).await), "503");
    let ev = gw.event().await;
    assert_eq!(
        (ev.detail, ev.count),
        (Some(EventDetail::AuditUnavailable), 1)
    );
    gw.finish().await;
}

#[tokio::test]
async fn a_forbidden_address_is_refused() {
    let up = Upstream::reply(OK, Then::Close).await;
    let strict = Arc::new(DirectConnector {
        ssrf: SsrfPolicy::strict(),
    });
    let mut gw = Gw::with(ProxyLimits::default(), strict, route(up.addr), 8).await;
    assert_eq!(status(&gw.talk(&get("/")).await), "403");
    let ev = gw.event().await;
    assert_eq!(
        (ev.outcome, ev.detail),
        (
            AuditOutcome::SsrfBlocked,
            Some(EventDetail::ForbiddenAddress)
        )
    );
    assert_eq!(up.open.load(Ordering::SeqCst), 0);
    gw.finish().await;
}

#[tokio::test]
async fn without_a_place_for_its_event_no_request_goes_out() {
    let limits = ProxyLimits {
        summary_interval: Duration::from_millis(200),
        ..ProxyLimits::default()
    };
    let up = Upstream::reply(stream_start(), Then::Hold).await;
    let mut gw = Gw::with(limits, loopback(), route(up.addr), 1).await;
    let mut first = gw.send(&get("/")).await;
    assert!(first.read(&mut [0u8; 64]).await.unwrap() > 0);
    // The first request holds the only place.
    for _ in 0..3 {
        assert_eq!(status(&gw.talk(&get("/")).await), "503");
    }
    assert_eq!(up.requests.load(Ordering::SeqCst), 1);
    drop(first);
    assert_eq!(gw.event().await.outcome, AuditOutcome::ClientAborted);
    let ev = gw.event().await;
    assert_eq!(
        (ev.outcome, ev.detail, ev.count),
        (AuditOutcome::LimitExceeded, Some(EventDetail::QueueFull), 3)
    );
    gw.finish().await;
}

#[tokio::test]
async fn requests_over_the_rate_and_garbage_are_summed_up() {
    let limits = ProxyLimits {
        requests_per_second: 0,
        request_burst: 2,
        summary_interval: Duration::from_millis(500),
        ..ProxyLimits::default()
    };
    let up = Upstream::reply(OK, Then::Close).await;
    let mut gw = Gw::new(&up, limits).await;
    let mut codes = Vec::new();
    for _ in 0..5 {
        codes.push(status(&gw.talk(&get("/")).await).to_owned());
    }
    assert_eq!(codes, ["200", "200", "429", "429", "429"]);
    gw.talk("\0\0\0\0\r\n\r\n").await;
    for _ in 0..2 {
        assert_eq!(gw.event().await.outcome, AuditOutcome::Allowed);
    }
    let mut sums = [gw.event().await, gw.event().await];
    sums.sort_by_key(|e| e.count);
    let sums: Vec<_> = sums.iter().map(|e| (e.detail.unwrap(), e.count)).collect();
    assert_eq!(
        sums,
        [(EventDetail::Malformed, 1), (EventDetail::RateLimited, 3)]
    );
    gw.finish().await;
}

#[tokio::test]
async fn a_connection_over_the_limit_is_closed_and_its_place_comes_back() {
    let limits = ProxyLimits {
        max_connections: 1,
        summary_interval: Duration::from_millis(200),
        ..ProxyLimits::default()
    };
    let up = Upstream::reply(OK, Then::Close).await;
    let mut gw = Gw::new(&up, limits).await;
    let first = gw.connect().await;
    until("the connection", || gw.binding.active_connections() == 1).await;
    assert_eq!(read_all(gw.connect().await).await, "");
    let ev = gw.event().await;
    assert_eq!((ev.detail, ev.count), (Some(EventDetail::Connections), 1));
    drop(first);
    until("its end", || gw.binding.active_connections() == 0).await;
    assert_eq!(status(&gw.talk(&get("/")).await), "200");
    gw.event().await;
    gw.finish().await;
}

#[tokio::test]
async fn request_bodies_share_one_budget() {
    let limits = ProxyLimits {
        request_body_budget: 100_000,
        ..ProxyLimits::default()
    };
    let up = Upstream::reply("", Then::Hold).await;
    let mut gw = Gw::new(&up, limits).await;
    let post = format!(
        "POST /api.test/ HTTP/1.1\r\nhost: gw\r\ncontent-length: 60000\r\n\r\n{}",
        "b".repeat(60_000)
    );
    // The first body is kept while its request is on the way; it has not been read upstream.
    let half = gw.send(&post[..post.len() - 1]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let refused = gw.send(&post).await;
    let ev = gw.event().await;
    assert_eq!(
        (ev.outcome, ev.detail),
        (AuditOutcome::LimitExceeded, Some(EventDetail::BodyBudget))
    );
    drop((half, refused));
    assert_eq!(gw.event().await.outcome, AuditOutcome::ClientAborted);
    let _third = gw.send(&post).await;
    until("the third request", || {
        up.requests.load(Ordering::SeqCst) == 1
    })
    .await;
    gw.proxy.shutdown().await;
}

#[tokio::test]
async fn draining_finishes_what_runs_and_starts_nothing() {
    // One request in flight, one idle keep-alive connection, one with half a request header.
    let up = Upstream::reply(OK, Then::Close).await;
    let slow = Upstream::reply(stream_start(), Then::Hold).await;
    let limits = ProxyLimits {
        header_read_timeout: Duration::from_secs(2),
        response_idle_timeout: Duration::from_millis(700),
        ..ProxyLimits::default()
    };
    let registry = EpochFenceRegistry::new(EpochId::FIRST);
    let key = BindingKey::new(SlotId::new("s").unwrap(), WorldId::random(), EpochId::FIRST);
    let other = RouteRule::new("other.test", 443, "/", vec![AllowedMethod::Get]).unwrap();
    let policy = CapabilityPolicy::deny_all()
        .with_limits(limits)
        .with_route(route(up.addr))
        .with_route(other.with_upstream_addr(slow.addr));
    let binding = registry.register(key.clone(), policy).unwrap();
    let (tx, events) = mpsc::channel(8);
    let services = ProxyServices {
        connector: loopback(),
        tls: client_tls_config(Some(common::CA)).unwrap(),
        audit: Arc::new(Reporter::new(tx, &limits)),
    };
    let l = GatewayListener::bind_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let proxy = L1ProxyServer::spawn(l, &key, &registry, services).unwrap();
    let addr = proxy.local_tcp_addr().unwrap();
    let mut gw = Gw {
        proxy,
        addr,
        registry,
        binding,
        events,
    };

    let mut idle = gw.send("GET /api.test/ HTTP/1.1\r\nhost: gw\r\n\r\n").await;
    read_one(&mut idle).await;
    assert_eq!(gw.event().await.outcome, AuditOutcome::Allowed);
    let mut half = gw.send("GET /api.test/ HTTP/1.1\r\nhost: g").await;
    let mut busy = gw
        .send("GET /other.test/ HTTP/1.1\r\nhost: gw\r\n\r\n")
        .await;
    assert!(busy.read(&mut [0u8; 16]).await.unwrap() > 0);
    until("three connections", || gw.binding.active_connections() == 3).await;
    // The half header must have been read, not just sent.
    tokio::time::sleep(Duration::from_millis(100)).await;

    gw.proxy.drain();
    assert_eq!(
        read_all(idle).await,
        "",
        "an idle connection closes at once"
    );
    until("the listener to close", || {
        gw.binding.active_connections() == 2
    })
    .await;
    assert!(!gw.proxy.is_finished());
    half.write_all(b"w\r\n\r\n").await.unwrap();
    assert_eq!(status(&read_all(half).await), "503");
    // The running stream still ends the way it would have without the drain.
    read_all(busy).await;
    assert_eq!(gw.event().await.detail, Some(EventDetail::ResponseIdle));
    let ev = gw.event().await;
    assert_eq!((ev.detail, ev.count), (Some(EventDetail::Draining), 1));
    tokio::time::timeout(SOON, gw.proxy.join()).await.unwrap();
    assert!(TcpStream::connect(gw.addr).await.is_err());
    assert_eq!(gw.events.recv().await, None);
    assert_eq!(up.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_large_exact_response_streams_through_unchanged() {
    let body: String = (0..200_000)
        .map(|i| char::from(b'a' + (i % 23) as u8))
        .collect();
    let reply = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let up = Upstream::reply(reply, Then::Close).await;
    let mut gw = Gw::new(&up, ProxyLimits::default()).await;
    let resp = gw.talk(&get("/")).await;
    let (_, mut rest) = resp.split_once("\r\n\r\n").unwrap();
    let mut got = String::new();
    loop {
        let (len, tail) = rest.split_once("\r\n").unwrap();
        let len = usize::from_str_radix(len, 16).unwrap();
        got.push_str(&tail[..len]);
        rest = &tail[len + 2..];
        if len == 0 {
            break;
        }
    }
    assert!(got == body && rest.is_empty());
    let ev = gw.event().await;
    assert_eq!((ev.outcome, ev.bytes_out), (AuditOutcome::Allowed, 200_000));
    gw.finish().await;
}

/// A response of `n` bytes, and how much of one there is.
#[cfg(target_os = "linux")]
fn long_answer(n: usize) -> String {
    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n\r\n");
    head + &"x".repeat(n)
}

#[cfg(target_os = "linux")]
fn body_len(answer: &str) -> usize {
    let (_, body) = answer.split_once("\r\n\r\n").unwrap();
    // It comes in chunks.
    body.matches('x').count()
}

/// Every connection of the gateway's is discarded when it is closed, and here it is the one to
/// close first.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_slow_client_gets_all_of_the_answer_that_ends_its_connection() {
    const LONG: usize = 100_000;
    let up = Upstream::reply(long_answer(LONG), Then::Close).await;
    let mut gw = Gw::new(&up, ProxyLimits::default()).await;
    let last = "GET /api.test/ HTTP/1.1\r\nhost: gw\r\nconnection: close\r\n\r\n";
    let mut slow = common::slow_client(gw.addr).await;
    slow.write_all(last.as_bytes()).await.unwrap();
    assert_eq!(gw.event().await.outcome, AuditOutcome::Allowed);
    // More of them than may wait at a time.
    for _ in 0..70 {
        assert_eq!(body_len(&gw.talk(last).await), LONG);
        assert_eq!(gw.event().await.outcome, AuditOutcome::Allowed);
    }
    assert_eq!(body_len(&read_all(slow).await), LONG);
}

/// A client may read everything and then just keep its end.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_client_that_does_not_close_is_given_up() {
    let up = Upstream::reply(OK, Then::Close).await;
    let limits = ProxyLimits {
        max_connections: 1,
        linger: Duration::from_millis(500),
        ..ProxyLimits::default()
    };
    let mut gw = Gw::new(&up, limits).await;
    let last = "GET /api.test/ HTTP/1.1\r\nhost: gw\r\nconnection: close\r\n\r\n";
    let mut s = gw.send(last).await;
    assert!(read_one(&mut s).await.ends_with("ok"));
    // Its place is free at once.
    assert!(gw.talk(last).await.ends_with("ok"));
    for _ in 0..2 {
        assert_eq!(gw.event().await.outcome, AuditOutcome::Allowed);
    }
    gw.proxy.drain();
    tokio::time::timeout(SOON, gw.proxy.join()).await.unwrap();
    drop(s);
}

//! TLS and TCP connections passed through, and DNS, over real sockets (R-030 design, section 6;
//! R-042 design, section 7). The listeners discard closed connections as those in a World's network do.

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aos_gw::control::{RouteIndex, TcpRouteConfig, TlsRouteConfig};
use aos_gw::{
    AuditOutcome, ConnectFailure, ConnectResult, EventDetail, EventKind, GatewayEvent, ProxyLimits,
    Reporter, TunnelConnector, TunnelHandle, TunnelLimits, TunnelServer, client_tls_config,
};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

const SOON: Duration = Duration::from_secs(5);
const UNRECOGNIZED_NAME: [u8; 7] = [21, 3, 3, 0, 2, 2, 112];
const INTERNAL_ERROR: [u8; 7] = [21, 3, 3, 0, 2, 2, 80];

/// Connects every route to one address, or fails in the same way every time.
struct Upstream {
    to: Result<SocketAddr, ConnectFailure>,
    asked: Mutex<Vec<(RouteIndex, Option<String>)>>,
}

impl TunnelConnector for Upstream {
    fn connect<'a>(
        &'a self,
        route: RouteIndex,
        name: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = ConnectResult> + Send + 'a>> {
        self.asked
            .lock()
            .unwrap()
            .push((route, name.map(Into::into)));
        Box::pin(async move {
            let s = TcpStream::connect(self.to?).await.unwrap();
            // As `agentd` makes them.
            #[allow(deprecated)]
            s.set_linger(Some(Duration::ZERO)).unwrap();
            Ok(Box::new(s) as _)
        })
    }
}

struct Gw {
    server: TunnelHandle,
    dns: SocketAddr,
    /// Ports 443 and 8443.
    tls: [SocketAddr; 2],
    /// `db.test:5432`, `git.test:22` and `db.test:22`.
    tcp: [SocketAddr; 3],
    upstream: Arc<Upstream>,
    events: mpsc::Receiver<GatewayEvent>,
}

/// The TLS routes `a.test:8443`, `api.test:443` and those with wildcards, and the TCP routes, lead
/// to `to`.
fn gateway(to: Result<SocketAddr, ConnectFailure>, limits: TunnelLimits, queue: usize) -> Gw {
    let route = |host: &str, port| TlsRouteConfig {
        host: host.into(),
        port,
    };
    let upstream = Arc::new(Upstream {
        to,
        asked: Mutex::default(),
    });
    let (tx, events) = mpsc::channel(queue);
    let (dns, standard, other) = (common::listen(), common::listen(), common::listen());
    let tcp = [(); 3].map(|()| common::listen());
    let addr = |l: &TcpListener| l.local_addr().unwrap();
    let (dns_at, tls) = (addr(&dns), [addr(&standard), addr(&other)]);
    let tcp_at = tcp.each_ref().map(addr);
    let tcp_route = |(host, port): (&str, u16)| TcpRouteConfig {
        host: host.into(),
        port,
    };
    let tcp_routes = [("db.test", 5432), ("git.hub.test", 22), ("db.test", 22)];
    let server = TunnelServer {
        dns,
        tls: vec![(8443, other), (443, standard)],
        tls_routes: vec![
            route("a.test", 8443),
            route("api.test", 443),
            route("*.hub.test", 443),
            route("own.hub.test", 443),
            route("*.googleapis.com", 443),
        ],
        address: [198, 18, 0, 1],
        tcp: tcp.into(),
        tcp_routes: tcp_routes.map(tcp_route).into(),
        connector: Arc::clone(&upstream) as _,
        audit: Arc::new(Reporter::new(tx, &ProxyLimits::default())),
        limits,
    };
    Gw {
        server: server.spawn(),
        dns: dns_at,
        tls,
        tcp: tcp_at,
        upstream,
        events,
    }
}

impl Gw {
    async fn event(&mut self) -> (EventKind, String, AuditOutcome, Option<EventDetail>) {
        let e = timeout(SOON, self.events.recv()).await.unwrap().unwrap();
        (e.kind, e.host, e.outcome, e.detail)
    }

    /// The routes it was asked for, which had no wildcards.
    fn asked(&self) -> Vec<RouteIndex> {
        let asked = self.asked_names();
        assert!(asked.iter().all(|(_, name)| name.is_none()), "{asked:?}");
        asked.into_iter().map(|(route, _)| route).collect()
    }

    fn asked_names(&self) -> Vec<(RouteIndex, Option<String>)> {
        self.upstream.asked.lock().unwrap().clone()
    }
}

/// What a client sends first to reach `host`.
fn hello(host: &str) -> Vec<u8> {
    let name = ServerName::try_from(host.to_owned()).unwrap();
    let config = client_tls_config(None).unwrap();
    let mut raw = Vec::new();
    let mut client = rustls::ClientConnection::new(config, name).unwrap();
    client.write_tls(&mut raw).unwrap();
    raw
}

async fn connect(to: SocketAddr, first: &[u8]) -> TcpStream {
    let mut s = TcpStream::connect(to).await.unwrap();
    s.write_all(first).await.unwrap();
    s
}

/// Everything up to a clean end.
async fn rest(mut s: impl tokio::io::AsyncRead + Unpin) -> Vec<u8> {
    let mut out = Vec::new();
    let read = timeout(SOON, s.read_to_end(&mut out)).await;
    read.expect("an end").expect("a clean end");
    out
}

/// Whether nothing comes and the connection stays open.
async fn stays_open(s: &mut TcpStream) -> bool {
    timeout(Duration::from_millis(200), s.read(&mut [0]))
        .await
        .is_err()
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut q = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend(l.as_bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    let mut m = (q.len() as u16).to_be_bytes().to_vec();
    m.extend(q);
    m
}

#[tokio::test]
async fn tls_goes_through_to_the_real_server_and_is_recorded_twice() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut gw = gateway(Ok(l.local_addr().unwrap()), TunnelLimits::default(), 64);
    let server = tokio::spawn(async move {
        let tls = common::acceptor(common::GOOD);
        let mut s = tls.accept(l.accept().await.unwrap().0).await.unwrap();
        let mut b = [0; 4];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
        s.write_all(&vec![7; 300_000]).await.unwrap();
        s.shutdown().await.unwrap();
        // Until the client has gone too.
        let _ = s.read(&mut b).await;
    });
    let tls = tokio_rustls::TlsConnector::from(client_tls_config(Some(common::CA)).unwrap());
    let tcp = TcpStream::connect(gw.tls[0]).await.unwrap();
    // The certificate is checked against the test CA: nothing in between could have made it.
    let mut s = tls
        .connect("api.test".try_into().unwrap(), tcp)
        .await
        .unwrap();
    s.write_all(b"ping").await.unwrap();
    let api = |d| {
        (
            EventKind::Tls,
            "api.test".to_owned(),
            AuditOutcome::Allowed,
            Some(d),
        )
    };
    assert_eq!(gw.event().await, api(EventDetail::TunnelOpened));
    assert_eq!(rest(&mut s).await, vec![7; 300_000]);
    drop(s);
    server.await.unwrap();
    let e = timeout(SOON, gw.events.recv()).await.unwrap().unwrap();
    assert_eq!(
        (e.host.as_str(), e.detail),
        ("api.test", Some(EventDetail::TunnelClosed))
    );
    assert!(
        e.bytes_out > 300_000 && (200..10_000).contains(&e.bytes_in),
        "{e:?}"
    );
    assert_eq!(e.route, Some(1));
    assert_eq!(gw.asked(), [RouteIndex::Tls(1)]);
}

#[tokio::test]
async fn what_leads_to_no_route_gets_an_alert_and_reaches_nobody() {
    let limits = TunnelLimits {
        hello: Duration::from_millis(300),
        ..TunnelLimits::default()
    };
    let mut gw = gateway(Err(ConnectFailure::Connect), limits, 64);
    let whole = hello("api.test");
    for (port, first, host, why) in [
        (0, hello("a.test"), "a.test", EventDetail::NoRoute),
        (1, whole.clone(), "api.test:8443", EventDetail::NoRoute),
        (0, hello("x.api.test"), "x.api.test", EventDetail::NoRoute),
        (0, hello("192.0.2.1"), "", EventDetail::ServerNameMissing),
        (
            1,
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            ":8443",
            EventDetail::HelloMalformed,
        ),
        (0, whole[..100].to_vec(), "", EventDetail::HelloTimeout),
        (0, Vec::new(), "", EventDetail::HelloTimeout),
        (0, vec![22, 3, 1, 0x40, 0], "", EventDetail::HelloTooLong),
    ] {
        let s = connect(gw.tls[port], &first).await;
        assert_eq!(rest(s).await, UNRECOGNIZED_NAME, "{host} {why:?}");
        let want = (
            EventKind::Tls,
            host.to_owned(),
            AuditOutcome::Denied,
            Some(why),
        );
        assert_eq!(gw.event().await, want);
    }
    drop(connect(gw.tls[0], &whole[..100]).await);
    assert_eq!(gw.event().await.2, AuditOutcome::ClientAborted);
    assert_eq!(gw.asked(), Vec::<RouteIndex>::new());
}

#[tokio::test]
async fn a_failed_connection_is_told_apart_in_the_log_and_not_to_the_client() {
    for (failure, outcome, why) in [
        (
            ConnectFailure::Dns,
            AuditOutcome::UpstreamError,
            EventDetail::DnsFailed,
        ),
        (
            ConnectFailure::Ssrf,
            AuditOutcome::SsrfBlocked,
            EventDetail::ForbiddenAddress,
        ),
        (
            ConnectFailure::Connect,
            AuditOutcome::UpstreamError,
            EventDetail::ConnectFailed,
        ),
        (
            ConnectFailure::Proxy,
            AuditOutcome::UpstreamError,
            EventDetail::ProxyRefused,
        ),
        // These two only as a number.
        (
            ConnectFailure::Busy,
            AuditOutcome::LimitExceeded,
            EventDetail::Connections,
        ),
        (
            ConnectFailure::Audit,
            AuditOutcome::LimitExceeded,
            EventDetail::AuditUnavailable,
        ),
    ] {
        let limits = TunnelLimits {
            summary_interval: Duration::from_millis(100),
            ..TunnelLimits::default()
        };
        let mut gw = gateway(Err(failure), limits, 64);
        let s = connect(gw.tls[1], &hello("a.test")).await;
        assert_eq!(rest(s).await, INTERNAL_ERROR);
        let e = gw.event().await;
        assert_eq!((e.0, e.2, e.3), (EventKind::Tls, outcome, Some(why)));
        assert_eq!(gw.asked(), [RouteIndex::Tls(0)]);
    }
}

/// Whatever the alert is for: who does not close such a connection must not have many of them.
#[tokio::test]
async fn a_client_that_is_told_of_a_failure_keeps_its_place_until_it_leaves() {
    for name in ["a.test", "evil.test"] {
        let limits = TunnelLimits {
            tunnels: 1,
            summary_interval: Duration::from_millis(100),
            ..TunnelLimits::default()
        };
        let mut gw = gateway(Err(ConnectFailure::Connect), limits, 64);
        let mut held = connect(gw.tls[1], &hello(name)).await;
        let mut got = [0; 7];
        held.read_exact(&mut got).await.unwrap();
        gw.event().await;
        for to in [gw.tls[1], gw.tcp[0]] {
            assert!(is_broken_off(connect(to, b"").await).await, "{name}");
            assert_eq!(gw.event().await.3, Some(EventDetail::Connections));
        }
    }
}

/// Whether the connection ends without a byte.
async fn is_broken_off(mut s: TcpStream) -> bool {
    let end = timeout(SOON, s.read(&mut [0])).await.expect("an end");
    matches!(end, Ok(0) | Err(_))
}

#[tokio::test]
async fn a_wildcard_leads_to_the_name_that_was_asked_for() {
    let mut gw = gateway(Err(ConnectFailure::Connect), TunnelLimits::default(), 64);
    for (name, route) in [
        ("x.hub.test", 2),
        ("Y.x.HUB.test", 2),
        ("own.hub.test", 3),
        ("oauth2.googleapis.com", 4),
    ] {
        let s = connect(gw.tls[0], &hello(name)).await;
        assert_eq!(rest(s).await, INTERNAL_ERROR);
        let e = timeout(SOON, gw.events.recv()).await.unwrap().unwrap();
        assert_eq!((e.host, e.route), (name.to_lowercase(), Some(route)));
        let a = rest(connect(gw.dns, &dns_query(name)).await).await;
        assert_eq!((a[5], &a[a.len() - 4..]), (0x80, &[198, 18, 0, 1][..]));
    }
    // A route for just one name needs none.
    let asked = |i, name: &str| (RouteIndex::Tls(i), Some(name.to_owned()));
    let all = [
        asked(2, "x.hub.test"),
        asked(2, "y.x.hub.test"),
        (RouteIndex::Tls(3), None),
        asked(4, "oauth2.googleapis.com"),
    ];
    assert_eq!(gw.asked_names(), all);

    for name in ["hub.test", "xhub.test", "b.storage.googleapis.com"] {
        let s = connect(gw.tls[0], &hello(name)).await;
        assert_eq!(rest(s).await, UNRECOGNIZED_NAME, "{name}");
        assert_eq!(rest(connect(gw.dns, &dns_query(name)).await).await[5], 0x83);
        for kind in [EventKind::Tls, EventKind::Dns] {
            let denied = (AuditOutcome::Denied, Some(EventDetail::NoRoute));
            let want = (kind, name.to_owned(), denied.0, denied.1);
            assert_eq!(gw.event().await, want);
        }
    }
    assert_eq!(gw.asked_names(), all);
    // On its own port only.
    let s = connect(gw.tls[1], &hello("x.hub.test")).await;
    assert_eq!(rest(s).await, UNRECOGNIZED_NAME);
}

#[tokio::test]
async fn a_tcp_route_is_known_by_its_address_and_the_server_may_speak_first() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut gw = gateway(Ok(l.local_addr().unwrap()), TunnelLimits::default(), 64);
    for (i, host) in ["db.test:5432", "git.hub.test:22", "db.test:22"]
        .into_iter()
        .enumerate()
    {
        let mut client = TcpStream::connect(gw.tcp[i]).await.unwrap();
        let (mut up, _) = timeout(SOON, l.accept()).await.unwrap().unwrap();
        up.write_all(b"ready").await.unwrap();
        let mut b = [0; 5];
        client.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ready");
        // Nothing is made of what looks like a ClientHello.
        let sent = hello("evil.test");
        client.write_all(&sent).await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(rest(&mut up).await, sent);
        drop(up);
        assert_eq!(rest(client).await, b"");
        for (why, bytes) in [
            (EventDetail::TunnelOpened, (0, 0)),
            (EventDetail::TunnelClosed, (sent.len() as u64, 5)),
        ] {
            let e = timeout(SOON, gw.events.recv()).await.unwrap().unwrap();
            assert_eq!(
                (e.kind, e.host.as_str(), e.route, e.outcome, e.detail),
                (
                    EventKind::Tcp,
                    host,
                    Some(i as u32),
                    AuditOutcome::Allowed,
                    Some(why)
                )
            );
            assert_eq!((e.bytes_in, e.bytes_out), bytes);
        }
    }
    assert_eq!(gw.asked(), [0, 1, 2].map(RouteIndex::Tcp));
}

#[tokio::test]
async fn a_tcp_connection_that_leads_nowhere_is_broken_off() {
    for (failure, outcome, why) in [
        (
            ConnectFailure::Ssrf,
            AuditOutcome::SsrfBlocked,
            EventDetail::ForbiddenAddress,
        ),
        (
            ConnectFailure::Busy,
            AuditOutcome::LimitExceeded,
            EventDetail::Connections,
        ),
    ] {
        let limits = TunnelLimits {
            summary_interval: Duration::from_millis(100),
            ..TunnelLimits::default()
        };
        let mut gw = gateway(Err(failure), limits, 64);
        assert!(is_broken_off(connect(gw.tcp[1], b"hello").await).await);
        let e = gw.event().await;
        assert_eq!((e.0, e.2, e.3), (EventKind::Tcp, outcome, Some(why)));
    }
}

#[tokio::test]
async fn without_room_for_both_events_nothing_is_opened() {
    let mut gw = gateway(Err(ConnectFailure::Connect), TunnelLimits::default(), 1);
    let s = connect(gw.tls[0], &hello("api.test")).await;
    assert_eq!(rest(s).await, INTERNAL_ERROR);
    assert!(is_broken_off(connect(gw.tcp[0], b"").await).await);
    assert_eq!(gw.asked(), Vec::<RouteIndex>::new());
    gw.server.drain();
    assert_eq!(gw.event().await.3, Some(EventDetail::QueueFull));
}

/// An upstream that waits for the client's end and then sends `n` bytes.
async fn answers_after_the_end(n: usize) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut all = Vec::new();
                s.read_to_end(&mut all).await.unwrap();
                s.write_all(&vec![7; n]).await.unwrap();
            });
        }
    });
    addr
}

#[tokio::test]
async fn a_client_that_ends_first_and_reads_slowly_gets_everything() {
    let up = answers_after_the_end(1_000_000).await;
    let limits = TunnelLimits {
        tunnels: 1,
        linger: Duration::from_secs(2),
        ..TunnelLimits::default()
    };
    let mut gw = gateway(Ok(up), limits, 64);
    let mut s = connect(gw.tls[0], &hello("api.test")).await;
    s.shutdown().await.unwrap();
    let mut got = 0;
    let mut b = vec![0; 100_000];
    while got < 1_000_000 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let n = timeout(SOON, s.read(&mut b)).await.unwrap().unwrap();
        assert!(n > 0, "ended after {got} bytes");
        got += n;
    }
    assert_eq!(rest(&mut s).await, b"");
    assert_eq!(gw.event().await.3, Some(EventDetail::TunnelOpened));
    assert_eq!(gw.event().await.3, Some(EventDetail::TunnelClosed));
    // While that connection lingers, its place is free for another.
    let mut s = connect(gw.tls[0], &hello("api.test")).await;
    assert_eq!(gw.event().await.3, Some(EventDetail::TunnelOpened));
    assert!(stays_open(&mut s).await);
}

/// The client's end does not show that it has everything, wherever in the exchange it comes.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_upstream_that_ends_first_is_heard_to_its_end() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw = gateway(Ok(l.local_addr().unwrap()), TunnelLimits::default(), 64);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                s.write_all(&[7; 100_000]).await.unwrap();
                s.shutdown().await.unwrap();
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = s.read_to_end(&mut Vec::new()).await;
            });
        }
    });
    // Ends long after the upstream, or with an end that waits behind what nobody has read yet.
    for (upload, pause) in [(0, 200), (4_000_000, 0)] {
        let s = TcpSocket::new_v4().unwrap();
        s.set_recv_buffer_size(4096).unwrap();
        let mut s = s.connect(gw.tls[0]).await.unwrap();
        s.write_all(&hello("api.test")).await.unwrap();
        s.write_all(&vec![1; upload]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(pause)).await;
        s.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(rest(s).await.len(), 100_000, "{upload}");
    }
}

/// Closing would discard what it has not read yet.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_upstream_that_ends_first_and_reads_slowly_gets_everything() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut gw = gateway(Ok(l.local_addr().unwrap()), TunnelLimits::default(), 64);
    for (to, first) in [(gw.tls[0], hello("api.test")), (gw.tcp[0], Vec::new())] {
        let mut client = connect(to, &first).await;
        let (mut up, _) = timeout(SOON, l.accept()).await.unwrap().unwrap();
        up.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        let upload = async {
            client.write_all(&vec![1; 1_000_000]).await.unwrap();
            client.shutdown().await.unwrap();
        };
        let slow = async {
            let (mut got, mut b) = (0, vec![0; 20_000]);
            loop {
                tokio::time::sleep(Duration::from_millis(5)).await;
                match up.read(&mut b).await {
                    Ok(0) => return got,
                    Ok(n) => got += n,
                    Err(e) => panic!("{e} after {got} bytes"),
                }
            }
        };
        let ((), got) = tokio::join!(upload, slow);
        assert_eq!(got, first.len() + 1_000_000);
        assert_eq!(gw.event().await.3, Some(EventDetail::TunnelOpened));
        assert_eq!(gw.event().await.3, Some(EventDetail::TunnelClosed));
    }
}

/// A connection that both sides have ended, to an upstream that has not read what it was sent.
#[cfg(target_os = "linux")]
async fn ended_but_unread(limits: TunnelLimits) -> (Gw, TcpStream, TcpStream) {
    let l = TcpSocket::new_v4().unwrap();
    l.set_recv_buffer_size(4096).unwrap();
    l.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let l = l.listen(1).unwrap();
    let mut gw = gateway(Ok(l.local_addr().unwrap()), limits, 64);
    let mut client = connect(gw.tls[0], &hello("api.test")).await;
    let (mut up, _) = timeout(SOON, l.accept()).await.unwrap().unwrap();
    up.shutdown().await.unwrap();
    // More than the upstream's kernel takes, but not more than the gateway's.
    client.write_all(&[1; 10_000]).await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(gw.event().await.3, Some(EventDetail::TunnelOpened));
    let early = timeout(Duration::from_millis(300), gw.events.recv()).await;
    assert!(early.is_err(), "{early:?}");
    (gw, client, up)
}

/// What it did not take is lost, so the connection did not end well.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_upstream_that_never_reads_is_given_up() {
    let limits = TunnelLimits {
        linger: Duration::from_millis(600),
        ..TunnelLimits::default()
    };
    let (mut gw, _client, mut up) = ended_but_unread(limits).await;
    let e = gw.event().await;
    assert_eq!(
        (e.2, e.3),
        (AuditOutcome::UpstreamError, Some(EventDetail::TunnelClosed))
    );
    let end = timeout(SOON, up.read_to_end(&mut Vec::new()))
        .await
        .unwrap();
    assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn draining_gives_up_an_upstream_that_does_not_read() {
    let limits = TunnelLimits {
        linger: Duration::from_secs(60),
        drain: Duration::from_millis(100),
        ..TunnelLimits::default()
    };
    let (mut gw, _client, _up) = ended_but_unread(limits).await;
    gw.server.drain();
    let e = gw.event().await;
    assert_eq!(
        (e.2, e.3),
        (AuditOutcome::LimitExceeded, Some(EventDetail::Draining))
    );
}

/// A connection that is over, but whose client has not read the answer yet.
#[cfg(target_os = "linux")]
async fn over_but_unread(gw: &mut Gw) -> TcpStream {
    let mut s = common::slow_client(gw.tls[0]).await;
    s.write_all(&hello("api.test")).await.unwrap();
    s.shutdown().await.unwrap();
    for want in [EventDetail::TunnelOpened, EventDetail::TunnelClosed] {
        assert_eq!(gw.event().await.3, Some(want));
    }
    s
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_client_that_has_everything_does_not_take_the_place_of_one_that_reads_slowly() {
    let limits = TunnelLimits {
        lingering: 1,
        linger: Duration::from_secs(60),
        ..TunnelLimits::default()
    };
    let mut gw = gateway(Ok(answers_after_the_end(100_000).await), limits, 64);
    let slow = over_but_unread(&mut gw).await;
    for _ in 0..5 {
        let mut quick = connect(gw.tls[0], &hello("api.test")).await;
        quick.shutdown().await.unwrap();
        assert_eq!(rest(&mut quick).await.len(), 100_000);
        for want in [EventDetail::TunnelOpened, EventDetail::TunnelClosed] {
            assert_eq!(gw.event().await.3, Some(want));
        }
    }
    assert_eq!(rest(slow).await.len(), 100_000);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_oldest_lingering_connection_makes_room() {
    let limits = TunnelLimits {
        lingering: 1,
        linger: Duration::from_secs(60),
        ..TunnelLimits::default()
    };
    let mut gw = gateway(Ok(answers_after_the_end(100_000).await), limits, 64);
    let mut over = vec![
        over_but_unread(&mut gw).await,
        over_but_unread(&mut gw).await,
    ];
    assert_eq!(rest(over.pop().unwrap()).await.len(), 100_000);
    let mut lost = Vec::new();
    let end = timeout(SOON, over.pop().unwrap().read_to_end(&mut lost)).await;
    assert!(end.unwrap().is_err() && lost.len() < 100_000);
}

#[tokio::test]
async fn silence_ends_a_connection_and_traffic_in_one_direction_does_not() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let limits = TunnelLimits {
        idle: Duration::from_millis(400),
        ..TunnelLimits::default()
    };
    let mut gw = gateway(Ok(l.local_addr().unwrap()), limits, 64);
    let mut s = connect(gw.tls[0], &hello("api.test")).await;
    let (mut up, _) = l.accept().await.unwrap();
    for _ in 0..10 {
        up.write_all(b"x").await.unwrap();
        s.read_exact(&mut [0]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(gw.event().await.3, Some(EventDetail::TunnelOpened));
    assert!(gw.events.try_recv().is_err());
    let e = gw.event().await;
    assert_eq!(
        (e.2, e.3),
        (AuditOutcome::LimitExceeded, Some(EventDetail::TunnelIdle))
    );
    // Cut short, not ended.
    let end = timeout(SOON, s.read(&mut [0])).await.unwrap();
    assert!(cfg!(windows) || end.is_err(), "{end:?}");
}

#[tokio::test]
async fn draining_ends_the_server_and_its_reports() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let limits = TunnelLimits {
        drain: Duration::from_millis(500),
        ..TunnelLimits::default()
    };
    let mut gw = gateway(Ok(l.local_addr().unwrap()), limits, 64);
    let mut s = connect(gw.tls[0], &hello("api.test")).await;
    let (mut up, _) = l.accept().await.unwrap();
    gw.server.drain();
    // The open connection still works; new ones do not. In this order, because a refusal takes
    // longer than the drain on Windows.
    tokio::time::sleep(Duration::from_millis(100)).await;
    up.write_all(b"x").await.unwrap();
    s.read_exact(&mut [0]).await.unwrap();
    assert!(TcpStream::connect(gw.tls[0]).await.is_err());
    assert!(TcpStream::connect(gw.dns).await.is_err());
    timeout(SOON, gw.server.join()).await.unwrap();
    let mut seen = Vec::new();
    while let Some(e) = timeout(SOON, gw.events.recv()).await.unwrap() {
        seen.push((e.outcome, e.detail.unwrap()));
    }
    assert_eq!(
        seen,
        [
            (AuditOutcome::Allowed, EventDetail::TunnelOpened),
            (AuditOutcome::LimitExceeded, EventDetail::Draining)
        ]
    );
}

#[tokio::test]
async fn draining_does_not_wait_for_lingering_connections() {
    let limits = TunnelLimits {
        linger: Duration::from_secs(60),
        drain: Duration::from_millis(500),
        ..TunnelLimits::default()
    };
    let mut gw = gateway(Ok(answers_after_the_end(1).await), limits, 64);
    let mut s = connect(gw.tls[0], &hello("api.test")).await;
    s.shutdown().await.unwrap();
    for want in [EventDetail::TunnelOpened, EventDetail::TunnelClosed] {
        assert_eq!(gw.event().await.3, Some(want));
    }
    gw.server.drain();
    timeout(SOON, gw.server.join()).await.unwrap();
}

#[tokio::test]
async fn the_number_of_connections_is_limited() {
    let limits = TunnelLimits {
        tunnels: 2,
        queries: 1,
        summary_interval: Duration::from_millis(100),
        ..TunnelLimits::default()
    };
    let mut gw = gateway(Err(ConnectFailure::Connect), limits, 64);
    // Those of the TLS and TCP routes together.
    let mut held = Vec::new();
    for to in [gw.tls[0], gw.tls[1], gw.dns] {
        held.push(TcpStream::connect(to).await.unwrap());
        assert!(stays_open(held.last_mut().unwrap()).await);
    }
    for (to, kind) in [
        (gw.tls[0], EventKind::Tls),
        (gw.tcp[0], EventKind::Tcp),
        (gw.dns, EventKind::Dns),
    ] {
        assert!(is_broken_off(TcpStream::connect(to).await.unwrap()).await);
        let e = gw.event().await;
        assert_eq!((e.0, e.3), (kind, Some(EventDetail::Connections)));
    }
}

#[tokio::test]
async fn dns_answers_arrive_and_only_refusals_are_recorded() {
    let mut gw = gateway(Err(ConnectFailure::Connect), TunnelLimits::default(), 64);
    for (name, address) in [
        ("API.test", [198, 18, 0, 1]),
        ("DB.test", [198, 18, 1, 1]),
        ("git.hub.test", [198, 18, 1, 2]),
    ] {
        let a = rest(connect(gw.dns, &dns_query(name)).await).await;
        assert_eq!((a[5], &a[a.len() - 4..]), (0x80, &address[..]), "{name}");
    }
    // From a client that has nothing more to say.
    let mut s = connect(gw.dns, &dns_query("evil.test")).await;
    s.shutdown().await.unwrap();
    assert_eq!(rest(s).await[5], 0x83);
    let want = (
        EventKind::Dns,
        "evil.test".to_owned(),
        AuditOutcome::Denied,
        Some(EventDetail::NoRoute),
    );
    assert_eq!(gw.event().await, want);
    for bad in [&[0, 5, 1, 2, 3, 4, 5][..], &[2, 1], &[0xff, 0xff, 0]] {
        assert!(is_broken_off(connect(gw.dns, bad).await).await, "{bad:?}");
    }
    gw.server.drain();
    timeout(SOON, gw.server.join()).await.unwrap();
    let e = gw.events.recv().await.unwrap();
    assert_eq!((e.detail, e.count), (Some(EventDetail::Malformed), 3));
    assert!(gw.events.recv().await.is_none());
}

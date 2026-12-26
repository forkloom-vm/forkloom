//! What a World's network leads to (R-030 design, section 6; R-042 design, section 7): DNS for the
//! names of its TLS and TCP routes, and connections to them. Those are passed through as they are:
//! TLS ones by the name they ask for, all others by the address they come to.
//!
//! The listeners discard a connection that is closed (`SO_LINGER` of zero), so that a guest
//! cannot keep the network namespace of a destroyed World alive. Whatever is to arrive must
//! therefore be waited for: [`reply`] and `Lingering` do that for a limited time.
//!
//! As in the reverse proxy, a connection's future owns all it uses, and nothing is detached.

use std::future::pending;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tokio_util::sync::CancellationToken;

use crate::audit::{AuditOutcome, EventDetail, EventKind, GatewayEvent};
use crate::client_hello::{ClientHello, HelloError, MAX_CLIENT_HELLO};
use crate::control::{RouteIndex, TcpRouteConfig, TlsRouteConfig, tcp_addresses, tls_route};
use crate::dns;
use crate::linger::{CONFIRM_POLL, Lingering};
use crate::names::{leads_to, wildcard};
use crate::report::Reporter;
use crate::upstream::{ConnectFailure, Io, TunnelConnector};

/// Pause after a failed `accept`, which is usually a lack of file descriptors.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
/// Buffer of each direction. The first of them holds the ClientHello.
const BUFFER: usize = MAX_CLIENT_HELLO;

/// TLS alerts: the name is not one of the routes', and everything else.
const UNRECOGNIZED_NAME: u8 = 112;
const INTERNAL_ERROR: u8 = 80;

/// Limits on the connections from one World's network.
#[derive(Debug, Clone, Copy)]
pub struct TunnelLimits {
    /// TLS and TCP connections at a time, on all ports together. Further ones are closed at once.
    pub tunnels: usize,
    /// Time for a complete ClientHello.
    pub hello: Duration,
    /// Time for the upstream connection.
    pub connect: Duration,
    /// Longest silence in both directions.
    pub idle: Duration,
    /// How long a connection that has ended may take to deliver its last bytes, to the upstream
    /// and then to the client.
    pub linger: Duration,
    /// How many may do that at a time. The oldest makes room.
    pub lingering: usize,
    /// The same time for an alert or a DNS answer, whose connections keep their places.
    pub reply: Duration,
    /// DNS connections at a time.
    pub queries: usize,
    /// Time for a complete DNS query.
    pub query: Duration,
    /// How long connections may go on once the gateway drains.
    pub drain: Duration,
    /// How often refused connections are summed up in one audit event.
    pub summary_interval: Duration,
}

impl Default for TunnelLimits {
    fn default() -> Self {
        Self {
            tunnels: 64,
            hello: Duration::from_secs(10),
            connect: Duration::from_secs(10),
            idle: Duration::from_secs(600),
            linger: Duration::from_secs(10),
            lingering: 64,
            reply: Duration::from_secs(1),
            queries: 16,
            query: Duration::from_secs(5),
            drain: Duration::from_secs(60),
            summary_interval: Duration::from_secs(5),
        }
    }
}

/// Serves the listeners in one World's network.
pub struct TunnelServer {
    pub dns: TcpListener,
    /// By port.
    pub tls: Vec<(u16, TcpListener)>,
    pub tls_routes: Vec<TlsRouteConfig>,
    /// What the names of the TLS routes resolve to: where their listeners are.
    pub address: [u8; 4],
    /// One for each of `tcp_routes`. Their names resolve to [`tcp_addresses`].
    pub tcp: Vec<TcpListener>,
    pub tcp_routes: Vec<TcpRouteConfig>,
    pub connector: Arc<dyn TunnelConnector>,
    pub audit: Arc<Reporter>,
    pub limits: TunnelLimits,
}

/// A running [`TunnelServer`].
#[derive(Debug)]
pub struct TunnelHandle {
    drain: CancellationToken,
    join: JoinHandle<()>,
}

impl TunnelHandle {
    /// Accept nothing more, and give open connections [`TunnelLimits::drain`] to end.
    pub fn drain(&self) {
        self.drain.cancel();
    }

    /// Wait until the server has ended, which it only does after [`Self::drain`].
    pub async fn join(self) {
        let _ = self.join.await;
    }
}

struct Shared {
    tls_routes: Vec<TlsRouteConfig>,
    address: [u8; 4],
    tcp_routes: Vec<TcpRouteConfig>,
    connector: Arc<dyn TunnelConnector>,
    audit: Arc<Reporter>,
    limits: TunnelLimits,
    lingering: Lingering,
    drain: CancellationToken,
    /// The time to drain is over.
    cut: CancellationToken,
}

impl Shared {
    /// What `name` resolves to. A TCP route has its name to itself: also a wildcard of a TLS route
    /// gives way to it.
    fn address_of(&self, name: &str) -> Option<[u8; 4]> {
        if let Some(i) = self.tcp_routes.iter().position(|r| r.host == name) {
            return Some(tcp_addresses(&self.tcp_routes)[i].ip().octets());
        }
        let known = self.tls_routes.iter().any(|r| leads_to(&r.host, name));
        known.then_some(self.address)
    }
}

impl TunnelServer {
    /// Start serving, on the current runtime.
    #[must_use]
    pub fn spawn(self) -> TunnelHandle {
        let drain = CancellationToken::new();
        let limits = self.limits;
        let shared = Arc::new(Shared {
            tls_routes: self.tls_routes,
            address: self.address,
            tcp_routes: self.tcp_routes,
            connector: self.connector,
            audit: self.audit,
            limits,
            lingering: Lingering::new(limits.lingering, limits.linger),
            drain: drain.clone(),
            cut: CancellationToken::new(),
        });
        let dns = (Listener::Dns, self.dns);
        let tls = self.tls.into_iter().map(|(p, l)| (Listener::Tls(p), l));
        let tcp = self.tcp.into_iter().enumerate();
        let tcp = tcp.map(|(i, l)| (Listener::Tcp(i), l));
        let all = std::iter::once(dns).chain(tls).chain(tcp).collect();
        let join = tokio::spawn(run(shared, all));
        TunnelHandle { drain, join }
    }
}

/// What a listener is for.
#[derive(Clone, Copy)]
enum Listener {
    Dns,
    /// The TLS routes with this port.
    Tls(u16),
    /// The TCP route at this index.
    Tcp(usize),
}

impl Listener {
    const fn kind(self) -> EventKind {
        match self {
            Self::Dns => EventKind::Dns,
            Self::Tls(_) => EventKind::Tls,
            Self::Tcp(_) => EventKind::Tcp,
        }
    }
}

async fn run(shared: Arc<Shared>, all: Vec<(Listener, TcpListener)>) {
    let limits = shared.limits;
    let queries = Arc::new(Semaphore::new(limits.queries));
    let tunnels = Arc::new(Semaphore::new(limits.tunnels));
    let mut listeners = JoinSet::new();
    for (what, l) in all {
        let places = match what {
            Listener::Dns => &queries,
            Listener::Tls(_) | Listener::Tcp(_) => &tunnels,
        };
        listeners.spawn(accept(l, what, Arc::clone(places), Arc::clone(&shared)));
    }
    let serve = async { while listeners.join_next().await.is_some() {} };
    let summaries = async {
        loop {
            sleep(limits.summary_interval).await;
            shared.audit.send_summaries().await;
        }
    };
    let cut = async {
        shared.drain.cancelled().await;
        sleep(limits.drain).await;
        shared.cut.cancel();
        pending::<()>().await;
    };
    tokio::select! {
        () = serve => {}
        () = summaries => {}
        () = cut => {}
    }
    shared.audit.send_summaries().await;
}

/// Accept until drained, then wait for the connections.
async fn accept(
    listener: TcpListener,
    what: Listener,
    places: Arc<Semaphore>,
    shared: Arc<Shared>,
) {
    let mut conns = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            biased;
            () = shared.drain.cancelled() => break,
            Some(_) = conns.join_next() => continue,
            a = listener.accept() => a,
        };
        let Ok((client, _)) = accepted else {
            sleep(ACCEPT_BACKOFF).await;
            continue;
        };
        let Ok(place) = Arc::clone(&places).try_acquire_owned() else {
            shared.audit.count(what.kind(), EventDetail::Connections);
            continue;
        };
        let shared = Arc::clone(&shared);
        match what {
            Listener::Dns => conns.spawn(query(client, place, shared)),
            Listener::Tls(port) => conns.spawn(tls(client, port, place, shared)),
            Listener::Tcp(route) => conns.spawn(tcp(client, route, place, shared)),
        };
    }
    drop(listener);
    while conns.join_next().await.is_some() {}
}

/// Answer one DNS query.
async fn query(mut client: TcpStream, _place: OwnedSemaphorePermit, shared: Arc<Shared>) {
    let read = async {
        let len = usize::from(client.read_u16().await.ok()?);
        let mut q = vec![0; len.min(dns::MAX_QUERY)];
        if len > q.len() {
            return None;
        }
        client.read_exact(&mut q).await.ok()?;
        Some(q)
    };
    let query = timeout(shared.limits.query, read).await.ok().flatten();
    let Some(answer) = query.and_then(|q| dns::answer(&q, |name| shared.address_of(name))) else {
        return shared.audit.count(EventKind::Dns, EventDetail::Malformed);
    };
    if let Some(name) = answer.denied {
        let mut event = GatewayEvent::of(EventKind::Dns, &name);
        event.outcome = AuditOutcome::Denied;
        event.detail = Some(EventDetail::NoRoute);
        shared.audit.refused(event);
    }
    // At most 512 bytes and 28 more.
    let mut message = (answer.message.len() as u16).to_be_bytes().to_vec();
    message.extend(answer.message);
    reply(client, &message, shared.limits.reply).await;
}

/// Send `message` as the last thing and close, once the client has closed too or after `wait`.
async fn reply(mut client: TcpStream, message: &[u8], wait: Duration) {
    // A client that has already said it is done will not show when it has the message.
    let done = matches!(client.try_read(&mut [0]), Ok(0));
    let deliver = async {
        if client.write_all(message).await.is_err() || client.shutdown().await.is_err() {
            return;
        }
        if done {
            pending::<()>().await;
        }
        let mut rest = [0; 1024];
        while matches!(client.read(&mut rest).await, Ok(1..)) {}
    };
    let _ = timeout(wait, deliver).await;
}

async fn alert(client: TcpStream, what: u8, limits: &TunnelLimits) {
    // A fatal alert in a TLS 1.2 record, which every version understands.
    reply(client, &[21, 3, 3, 0, 2, 2, what], limits.reply).await;
}

/// Bytes a client has sent that nobody has read.
struct Buffer {
    bytes: Box<[u8]>,
    len: usize,
}

impl Buffer {
    fn new() -> Self {
        Self {
            bytes: vec![0; BUFFER].into(),
            len: 0,
        }
    }
}

enum NoHello {
    Closed,
    Bad(HelloError),
}

/// Read until the ClientHello is complete, and perhaps a little further.
async fn read_hello(client: &mut TcpStream, buf: &mut Buffer) -> Result<String, NoHello> {
    let mut hello = ClientHello::default();
    loop {
        // Never without room: a hello that fills the buffer is complete or too long.
        match client.read(&mut buf.bytes[buf.len..]).await {
            Ok(n @ 1..) => buf.len += n,
            _ => return Err(NoHello::Closed),
        }
        match hello.advance(&buf.bytes[..buf.len]) {
            Ok(Some(name)) => return Ok(name),
            Ok(None) if buf.len == buf.bytes.len() => {
                return Err(NoHello::Bad(HelloError::TooLong));
            }
            Ok(None) => {}
            Err(e) => return Err(NoHello::Bad(e)),
        }
    }
}

const fn hello_detail(e: HelloError) -> EventDetail {
    match e {
        HelloError::Malformed => EventDetail::HelloMalformed,
        HelloError::TooLong => EventDetail::HelloTooLong,
        HelloError::NoName => EventDetail::ServerNameMissing,
        HelloError::BadName => EventDetail::ServerNameInvalid,
        HelloError::Encrypted => EventDetail::ServerNameEncrypted,
    }
}

/// Record that something was refused.
fn refuse(audit: &Reporter, mut event: GatewayEvent, outcome: AuditOutcome, why: EventDetail) {
    event.outcome = outcome;
    event.detail = Some(why);
    audit.refused(event);
}

/// Serve one TLS connection to `port`: find out from its ClientHello whom it is for.
async fn tls(mut client: TcpStream, port: u16, place: OwnedSemaphorePermit, shared: Arc<Shared>) {
    let limits = &shared.limits;
    let audit = &shared.audit;
    let on_port = |host: &str| match port {
        443 => host.to_owned(),
        _ => format!("{host}:{port}"),
    };
    let refuse = |event, outcome, why| refuse(audit, event, outcome, why);

    let mut first = Buffer::new();
    let nameless = || GatewayEvent::of(EventKind::Tls, &on_port(""));
    let name = match timeout(limits.hello, read_hello(&mut client, &mut first)).await {
        Ok(Ok(name)) => name,
        Ok(Err(NoHello::Closed)) => {
            let why = EventDetail::HelloMalformed;
            return refuse(nameless(), AuditOutcome::ClientAborted, why);
        }
        Ok(Err(NoHello::Bad(e))) => {
            refuse(nameless(), AuditOutcome::Denied, hello_detail(e));
            return alert(client, UNRECOGNIZED_NAME, limits).await;
        }
        Err(_) => {
            refuse(nameless(), AuditOutcome::Denied, EventDetail::HelloTimeout);
            return alert(client, UNRECOGNIZED_NAME, limits).await;
        }
    };

    let mut event = GatewayEvent::of(EventKind::Tls, &on_port(&name));
    let Some(route) = tls_route(&shared.tls_routes, &name, port) else {
        refuse(event, AuditOutcome::Denied, EventDetail::NoRoute);
        return alert(client, UNRECOGNIZED_NAME, limits).await;
    };
    let name = wildcard(&shared.tls_routes[route].host).map(|_| &*name);
    let route = index(route);
    event.route = Some(route);
    let to = (RouteIndex::Tls(route), name);
    if let Err((client, _place)) = tunnel((client, place), first, event, to, &shared).await {
        alert(client, INTERNAL_ERROR, limits).await;
    }
}

/// Serve one connection to the TCP route at the index `route`. Who connected sees a failure as the
/// end of the connection, which was accepted before anything was known about the upstream.
async fn tcp(client: TcpStream, route: usize, place: OwnedSemaphorePermit, shared: Arc<Shared>) {
    let TcpRouteConfig { host, port } = &shared.tcp_routes[route];
    let mut event = GatewayEvent::of(EventKind::Tcp, &format!("{host}:{port}"));
    let route = index(route);
    event.route = Some(route);
    let to = (RouteIndex::Tcp(route), None);
    let _ = tunnel((client, place), Buffer::new(), event, to, &shared).await;
}

/// There are far fewer routes than this.
fn index(route: usize) -> u32 {
    u32::try_from(route).unwrap_or(u32::MAX)
}

/// A connection and its place among all of them.
type Client = (TcpStream, OwnedSemaphorePermit);

/// Connect a client, from which `first` has been read, to the upstream `to` (as for
/// [`TunnelConnector::connect`]) and serve it to its end. Gives it back when there is no connection
/// to the upstream, which `event` then says.
async fn tunnel(
    (mut client, place): Client,
    first: Buffer,
    mut event: GatewayEvent,
    to: (RouteIndex, Option<&str>),
    shared: &Shared,
) -> Result<(), Client> {
    let audit = &shared.audit;
    let kind = event.kind;
    // Both events of a connection have their places before the upstream hears of it.
    let (Some(opened), Some(closed)) = (audit.reserve(), audit.reserve()) else {
        audit.count(kind, EventDetail::QueueFull);
        return Err((client, place));
    };
    let connect = shared.connector.connect(to.0, to.1);
    let failure = match timeout(shared.limits.connect, connect).await {
        Ok(Ok(upstream)) => Ok(upstream),
        Ok(Err(e)) => Err(match e {
            ConnectFailure::Busy => (None, EventDetail::Connections),
            ConnectFailure::Audit => (None, EventDetail::AuditUnavailable),
            ConnectFailure::Dns => (Some(AuditOutcome::UpstreamError), EventDetail::DnsFailed),
            ConnectFailure::Ssrf => (
                Some(AuditOutcome::SsrfBlocked),
                EventDetail::ForbiddenAddress,
            ),
            ConnectFailure::Connect => (
                Some(AuditOutcome::UpstreamError),
                EventDetail::ConnectFailed,
            ),
            ConnectFailure::Proxy => (Some(AuditOutcome::UpstreamError), EventDetail::ProxyRefused),
        }),
        Err(_) => Err((
            Some(AuditOutcome::UpstreamError),
            EventDetail::ConnectTimeout,
        )),
    };
    let upstream = match failure {
        Ok(upstream) => upstream,
        Err((outcome, why)) => {
            drop((opened, closed));
            match outcome {
                Some(outcome) => refuse(audit, event, outcome, why),
                None => audit.count(kind, why),
            }
            return Err((client, place));
        }
    };

    event.outcome = AuditOutcome::Allowed;
    event.detail = Some(EventDetail::TunnelOpened);
    opened.send(event.clone());
    let mut end = EndEvent {
        place: Some(closed),
        event,
        up: AtomicU64::new(0),
        down: AtomicU64::new(0),
    };
    let how = pass_through(&mut client, upstream, first, &end, shared).await;
    // The upstream connection is closed by now.
    end.finish(&how);
    if let End::Complete = how {
        drop(place);
        tokio::select! {
            () = shared.lingering.close(Box::new(client)) => {}
            () = shared.cut.cancelled() => {}
        }
    }
    Ok(())
}

/// The last event of a connection and its reserved place. Exactly one event comes out, also when
/// the connection is dropped.
struct EndEvent {
    place: Option<mpsc::OwnedPermit<GatewayEvent>>,
    event: GatewayEvent,
    /// Bytes to the upstream and to the client.
    up: AtomicU64,
    down: AtomicU64,
}

impl EndEvent {
    fn finish(&mut self, how: &End) {
        let Some(place) = self.place.take() else {
            return;
        };
        let (outcome, why) = match how {
            End::Complete => (AuditOutcome::Allowed, EventDetail::TunnelClosed),
            End::Client => (AuditOutcome::ClientAborted, EventDetail::TunnelClosed),
            End::Upstream => (AuditOutcome::UpstreamError, EventDetail::TunnelClosed),
            End::Idle => (AuditOutcome::LimitExceeded, EventDetail::TunnelIdle),
            End::Cut => (AuditOutcome::LimitExceeded, EventDetail::Draining),
        };
        self.event.timestamp_ms = crate::AuditRecord::now_ms();
        self.event.outcome = outcome;
        self.event.detail = Some(why);
        self.event.bytes_in = self.up.load(Ordering::Relaxed);
        self.event.bytes_out = self.down.load(Ordering::Relaxed);
        place.send(self.event.clone());
    }
}

impl Drop for EndEvent {
    fn drop(&mut self) {
        self.finish(&End::Cut);
    }
}

/// How a connection ended.
enum End {
    /// Both sides have said all they had to.
    Complete,
    /// This side broke off.
    Client,
    /// This side did, or did not take everything in time.
    Upstream,
    Idle,
    /// The gateway is draining, or gone.
    Cut,
}

/// Copy both ways until both ends are reached or something fails.
async fn pass_through(
    client: &mut TcpStream,
    upstream: Box<dyn Io>,
    first: Buffer,
    end: &EndEvent,
    shared: &Shared,
) -> End {
    let (mut from_client, mut to_client) = client.split();
    let (mut from_upstream, mut to_upstream) = tokio::io::split(upstream);
    let start = Instant::now();
    // Milliseconds from `start` to the last progress.
    let active = AtomicU64::new(0);
    let progress = |count: &AtomicU64, n: usize| {
        count.fetch_add(n as u64, Ordering::Relaxed);
        active.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    };
    let up = async {
        copy(&mut from_client, &mut to_upstream, first, |n| {
            progress(&end.up, n);
        })
        .await
        .map_err(|side| match side {
            Side::Reader => End::Client,
            Side::Writer => End::Upstream,
        })
    };
    let down = async {
        copy(&mut from_upstream, &mut to_client, Buffer::new(), |n| {
            progress(&end.down, n);
        })
        .await
        .map_err(|side| match side {
            Side::Reader => End::Upstream,
            Side::Writer => End::Client,
        })
    };
    let idle = async {
        loop {
            let last = start + Duration::from_millis(active.load(Ordering::Relaxed));
            if last.elapsed() >= shared.limits.idle {
                return;
            }
            sleep_until(last + shared.limits.idle).await;
        }
    };
    let mut how = tokio::select! {
        r = async { tokio::try_join!(up, down) } => match r {
            Ok(_) => End::Complete,
            Err(end) => end,
        },
        () = idle => End::Idle,
        () = shared.cut.cancelled() => End::Cut,
    };
    if let End::Complete = how {
        // Closing discards what the upstream has not taken, and one that ended first may still be
        // reading.
        let upstream = from_upstream.unsplit(to_upstream);
        let confirmed = async move {
            while upstream.unconfirmed() {
                sleep(CONFIRM_POLL).await;
            }
        };
        how = tokio::select! {
            r = timeout(shared.limits.linger, confirmed) => match r {
                Ok(()) => End::Complete,
                Err(_) => End::Upstream,
            },
            () = shared.cut.cancelled() => End::Cut,
        };
    }
    how
}

enum Side {
    Reader,
    Writer,
}

/// Send what is in `buf`, then all that `from` has, then its end.
async fn copy(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    mut buf: Buffer,
    progress: impl Fn(usize),
) -> Result<(), Side> {
    loop {
        let mut rest = &buf.bytes[..buf.len];
        while !rest.is_empty() {
            match to.write(rest).await {
                Ok(n @ 1..) => {
                    progress(n);
                    rest = &rest[n..];
                }
                _ => return Err(Side::Writer),
            }
        }
        buf.len = from
            .read(&mut buf.bytes)
            .await
            .map_err(|_: io::Error| Side::Reader)?;
        if buf.len == 0 {
            return to.shutdown().await.map_err(|_| Side::Writer);
        }
    }
}

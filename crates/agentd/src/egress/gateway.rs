//! One world's gateway: starting it, its control channel, and the connections it asks for.
//!
//! The gateway parses what the guest and the upstreams send, so nothing it says is trusted. It
//! names a route by index and `agentd` connects to that route's own host and port, or for a
//! wildcard to a name that it stands for; anything a well-behaved gateway never does ends it.

use std::collections::HashSet;
use std::fmt;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc as std_mpsc};
use std::time::Duration;

use aos_gw::control::{
    CONNECT_RATE, FrameBuf, FromGateway, MAX_CONNECTS, MAX_EVENTS, MAX_FROM_GATEWAY_FRAME,
    RouteIndex, ToGateway, encode, tcp_addresses, tls_ports,
};
use aos_gw::names::{leads_to, wildcard};
use aos_gw::{
    BindingKey, ConnectFailure, CredentialInjection, RouteRule, SecretValue, SlotId, TokenBucket,
};
use aos_sandbox::SandboxError;
use aos_sandbox::egress::{EgressGuard, EgressLauncher, EgressListeners};
use aos_sandbox::gateway_worker::{
    GATEWAY_CGROUP_PREFIX, GATEWAY_SOCKETS_MEMORY, GatewayWorker, GatewayWorkerConfig,
};
use aos_sandbox::linux_sys::{discard_on_close, fix_socket_buffers, send_with_fd, send_with_fds};
use aos_types::WorldId;
use tokio::io::Interest;
use tokio::net::{TcpSocket, TcpStream, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use zeroize::Zeroizing;

use super::config::Way;
use super::held::Held;
use super::proxy::{At, may_be_at};
use super::{Approved, DEFAULT_GATEWAY_MEMORY_MAX, Egress, EgressStatus, Share, audit};

/// `clone3` to `execve` of the worker.
const SPAWN_TIMEOUT: Duration = Duration::from_secs(10);
/// `cgroup.kill` to an empty cgroup.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// How long `stop` waits for the records already received to be written.
const STORE_TIMEOUT: Duration = Duration::from_secs(30);
/// DNS and TCP for one `Connect`, waiting included; the gateway gives up after the same time.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// How long the gateway may leave a message to it unread.
const WRITE_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// This many over [`CONNECT_RATE`] within [`OVER_RATE_WINDOW`] end a gateway. It keeps to the
/// same rate by itself, so its bucket and the one here can only disagree by a little.
const MAX_OVER_RATE: u32 = 200;
const OVER_RATE_WINDOW: Duration = Duration::from_secs(10);

/// `SO_RCVBUF` and `SO_SNDBUF` of an upstream connection for a TLS or TCP route and for an HTTP
/// route; the kernel doubles them. A guest that stops reading fills these, and they are not charged
/// to its World: see [`GATEWAY_SOCKETS_MEMORY`]. Large downloads are for TLS and TCP routes.
const TUNNEL_BUFFERS: (i32, i32) = (512 * 1024, 128 * 1024);
const HTTP_BUFFERS: (i32, i32) = (128 * 1024, 64 * 1024);

/// The gateway's process.
trait Process: Send {
    /// Kill and reap it. Repeating this is harmless.
    fn stop(&mut self) -> Result<(), SandboxError>;
}

impl Process for GatewayWorker {
    fn stop(&mut self) -> Result<(), SandboxError> {
        GatewayWorker::stop(self)
    }
}

/// Where one route leads.
struct Upstream {
    /// A wildcard only in a TLS route.
    host: String,
    port: u16,
    way: Way,
}

/// The routes of one world, by [`RouteIndex`].
struct Upstreams {
    http: Vec<Upstream>,
    tls: Vec<Upstream>,
    tcp: Vec<Upstream>,
    /// See [`Approved::inside`].
    inside: Arc<HashSet<String>>,
}

impl Upstreams {
    /// The upstream of `route`, and its name. `name` as in [`FromGateway::Connect`]. `None` for what
    /// no gateway asks, whatever a guest asks of it.
    fn get<'a>(
        &'a self,
        route: RouteIndex,
        name: Option<&'a str>,
    ) -> Option<(&'a Upstream, &'a str)> {
        let (table, i) = match route {
            RouteIndex::Http(i) => (&self.http, i),
            RouteIndex::Tls(i) => (&self.tls, i),
            RouteIndex::Tcp(i) => (&self.tcp, i),
        };
        let to = table.get(usize::try_from(i).ok()?)?;
        match (wildcard(&to.host), name) {
            (None, None) => Some((to, &to.host)),
            (Some(_), Some(name)) if leads_to(&to.host, name) => Some((to, name)),
            _ => None,
        }
    }
}

/// What the driver needs to start one world's gateway.
pub struct WorldEgress {
    egress: Arc<Egress>,
    share: Arc<Share>,
    world: WorldId,
    upstreams: Arc<Upstreams>,
    /// The HTTP routes as audit records see them: labels, but no secrets.
    labels: Arc<[RouteRule]>,
    tls_ports: Vec<u16>,
    tcp: Vec<SocketAddrV4>,
    config: Zeroizing<Vec<u8>>,
    status: Arc<EgressStatus>,
}

impl fmt::Debug for WorldEgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorldEgress")
            .field("world", &self.world)
            .finish_non_exhaustive()
    }
}

impl WorldEgress {
    pub(super) fn new(
        egress: &Arc<Egress>,
        world: WorldId,
        share: Arc<Share>,
        approved: Approved,
        http_over_tcp: bool,
    ) -> aos_gw::Result<Self> {
        let config = approved.config(world, egress.settings.epoch, http_over_tcp);
        let mut labels = Vec::with_capacity(approved.routes.len());
        let mut http = Vec::with_capacity(approved.routes.len());
        for (r, way) in approved.routes {
            let mut rule = RouteRule::new(&r.host, r.port, &r.path_prefix, r.methods)?;
            if let Some(c) = r.credential {
                let hidden = SecretValue::new("not kept here")?;
                rule = rule.with_credential(CredentialInjection::bearer(c.label, hidden)?);
            }
            labels.push(rule);
            http.push(Upstream {
                host: r.host,
                port: r.port,
                way,
            });
        }
        let upstream = |host, port, way| Upstream { host, port, way };
        let tls = approved.tls_routes.into_iter();
        let tls = tls.map(|(r, way)| upstream(r.host, r.port, way)).collect();
        let tcp = approved.tcp_routes.into_iter();
        let tcp = tcp.map(|(r, way)| upstream(r.host, r.port, way)).collect();
        Ok(Self {
            egress: Arc::clone(egress),
            share,
            world,
            upstreams: Arc::new(Upstreams {
                http,
                tls,
                tcp,
                inside: approved.inside,
            }),
            labels: labels.into(),
            tls_ports: tls_ports(&config.tls_routes),
            tcp: tcp_addresses(&config.tcp_routes),
            config: encode(&ToGateway::Config(Box::new(config)))?,
            status: Arc::default(),
        })
    }

    /// Shared with the running gateway.
    #[must_use]
    pub fn status(&self) -> Arc<EgressStatus> {
        Arc::clone(&self.status)
    }

    /// Hand over the configuration and the listeners, and wait for `Ready`. Blocking, and before
    /// the gateway has seen a byte of anyone else's. Returns what it said after `Ready`.
    fn greet(&self, control: &StdUnixStream, listeners: Vec<OwnedFd>) -> io::Result<FrameBuf> {
        let limit = self.egress.settings.ready_timeout;
        let until = std::time::Instant::now() + limit;
        control.set_write_timeout(Some(limit))?;
        let fds: Vec<_> = listeners.iter().map(AsRawFd::as_raw_fd).collect();
        send_with_fds(control.as_raw_fd(), &self.config, &fds)?;
        // From now on the gateway has the only copies, so they end with it.
        drop(listeners);
        let (mut frames, mut chunk) = (FrameBuf::default(), [0; 4096]);
        loop {
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            control.set_read_timeout(Some(left))?;
            // A plain read: should the gateway send fds, the kernel drops them.
            match (&*control).read(&mut chunk) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => frames.push(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Err(e) => return Err(e),
            }
            match frames.next(MAX_FROM_GATEWAY_FRAME)? {
                None => {}
                Some(FromGateway::Ready) => return Ok(frames),
                Some(_) => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }
}

fn failed(what: &str, e: impl fmt::Display) -> SandboxError {
    SandboxError::spawn("egress_gateway", format!("{what}: {e}"))
}

impl EgressLauncher for WorldEgress {
    fn serves_http(&self) -> bool {
        !self.upstreams.http.is_empty()
    }

    fn tls_ports(&self) -> &[u16] {
        &self.tls_ports
    }

    fn tcp(&self) -> &[SocketAddrV4] {
        &self.tcp
    }

    fn launch(&self, listeners: EgressListeners) -> Result<Box<dyn EgressGuard>, SandboxError> {
        let settings = &self.egress.settings;
        let mut worker = GatewayWorker::spawn(
            &GatewayWorkerConfig {
                worker_bin: settings.worker_bin.clone(),
                cgroup_root: settings.cgroup_root.clone(),
                epoch: settings.epoch.get(),
                cgroup_name: format!("{GATEWAY_CGROUP_PREFIX}{}", self.world),
                // Without requests to scan there is room for the sockets in it.
                memory_max: if self.serves_http() {
                    DEFAULT_GATEWAY_MEMORY_MAX
                } else {
                    DEFAULT_GATEWAY_MEMORY_MAX - GATEWAY_SOCKETS_MEMORY
                },
                memory_total: settings.memory_total,
                spawn_timeout: SPAWN_TIMEOUT,
                stop_timeout: STOP_TIMEOUT,
            },
            &[],
        )
        .map_err(|e| match e {
            // The client may try again later.
            SandboxError::ResourceExhausted(_) => e,
            e => failed("spawn", e),
        })?;
        let control = worker
            .take_control()
            .ok_or_else(|| failed("spawn", "no control socket"))?;
        // In the order of `GatewayConfig::listeners`.
        let net = listeners.net.into_iter();
        let net = net.flat_map(|n| std::iter::once(n.dns).chain(n.tls).chain(n.tcp));
        let all = listeners.http.into_iter().chain(net).collect();
        self.start(worker, control.into(), all)
    }
}

impl WorldEgress {
    /// Serve `process`, whose end of the control channel is connected to `control`.
    fn start(
        &self,
        process: impl Process + 'static,
        control: StdUnixStream,
        listeners: Vec<OwnedFd>,
    ) -> Result<Box<dyn EgressGuard>, SandboxError> {
        // From here on an error drops, and so kills, the worker.
        let frames = self
            .greet(&control, listeners)
            .map_err(|e| failed("not ready", e))?;

        let runtime = tokio::runtime::Handle::try_current().map_err(|e| failed("no runtime", e))?;
        let stream = {
            let _in = runtime.enter();
            control
                .set_nonblocking(true)
                .and_then(|()| UnixStream::from_std(control))
                .map_err(|e| failed("control socket", e))?
        };
        let held = || Held::new().map_err(|e| failed("counting connections", e));
        let held = [held()?, held()?];
        let (out, outbox) = mpsc::unbounded_channel();
        let session = Arc::new(Session {
            egress: Arc::clone(&self.egress),
            share: Arc::clone(&self.share),
            world: self.world,
            upstreams: Arc::clone(&self.upstreams),
            labels: Arc::clone(&self.labels),
            status: Arc::clone(&self.status),
            process: Mutex::new(Box::new(process)),
            stopping: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            held,
            waiting: Mutex::default(),
            resolving: Arc::new(Semaphore::new(1)),
            out,
        });
        let (done, stored) = std_mpsc::channel();
        runtime.spawn({
            let session = Arc::clone(&session);
            async move {
                session.run(stream, frames, outbox).await;
                let _ = done.send(());
            }
        });
        Ok(Box::new(Guard {
            session,
            stored: Some(stored),
        }))
    }
}

/// The running gateway as the driver sees it.
struct Guard {
    session: Arc<Session>,
    /// Answers once everything the gateway said is dealt with.
    stored: Option<std_mpsc::Receiver<()>>,
}

impl EgressGuard for Guard {
    fn stop(&mut self) -> Result<(), SandboxError> {
        let s = &self.session;
        s.stopping.store(true, Ordering::Release);
        // The lock is released before the wait: the tasks may want it too.
        s.process().stop()?;
        // The process is gone, so the channel ends after what is still in it.
        if let Some(stored) = self.stored.take()
            && !s.egress.closing.load(Ordering::Acquire)
            && stored.recv_timeout(STORE_TIMEOUT) == Err(std_mpsc::RecvTimeoutError::Timeout)
        {
            eprintln!(
                "agentd: world {}: its last audit records were not stored in time",
                s.world
            );
        }
        Ok(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Err(e) = self.stop() {
            eprintln!(
                "agentd: world {}: stopping its egress gateway failed: {e}",
                self.session.world
            );
        }
    }
}

/// A message to the gateway.
enum Out {
    /// With its places among the connections of its owner and of all worlds, which it keeps until
    /// it is sent: until then `agentd` holds the socket.
    Connected(u32, OwnedFd, [OwnedSemaphorePermit; 2]),
    Failed(u32, ConnectFailure),
    Drain,
}

/// What the tasks of one gateway share.
pub(super) struct Session {
    pub(super) egress: Arc<Egress>,
    share: Arc<Share>,
    pub(super) world: WorldId,
    upstreams: Arc<Upstreams>,
    labels: Arc<[RouteRule]>,
    status: Arc<EgressStatus>,
    /// The only owner of the process, behind a lock because the tasks and the driver may both
    /// have to kill it. It is reaped once.
    process: Mutex<Box<dyn Process>>,
    /// The world is being destroyed, so the gateway's end is no failure.
    stopping: AtomicBool,
    draining: AtomicBool,
    /// The connections it has: for HTTP routes, and for all others.
    held: [Arc<Held>; 2],
    /// `Connect` requests whose answer has not been sent, [`MAX_CONNECTS`] at most.
    waiting: Mutex<HashSet<u32>>,
    /// One resolver thread per world.
    resolving: Arc<Semaphore>,
    /// Holds one message for each request in `waiting` at most, and one `Drain`.
    out: mpsc::UnboundedSender<Out>,
}

impl Session {
    fn process(&self) -> std::sync::MutexGuard<'_, Box<dyn Process>> {
        self.process.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// End the gateway for good; the world runs on without egress. `why` must not contain
    /// anything a request carried.
    pub(super) fn fail(self: &Arc<Self>, why: &str) {
        if self.stopping.load(Ordering::Acquire) {
            return;
        }
        if self.status.fail() {
            eprintln!(
                "agentd: world {} lost its egress gateway: {why}",
                self.world
            );
        }
        let s = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            // On failure the world's teardown tries again.
            if let Err(e) = s.process().stop() {
                eprintln!(
                    "agentd: world {}: killing its egress gateway failed: {e}",
                    s.world
                );
            }
        });
    }

    /// Let the gateway finish its requests, report them and exit. Killing it instead would lose
    /// the last records, which is what someone who filled the log on purpose is after.
    pub(super) fn drain(&self, why: &str) {
        if self.stopping.load(Ordering::Acquire) || self.draining.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.status.fail() {
            eprintln!(
                "agentd: world {} loses its egress gateway: {why}",
                self.world
            );
        }
        let _ = self.out.send(Out::Drain);
    }

    async fn run(
        self: &Arc<Self>,
        stream: UnixStream,
        frames: FrameBuf,
        outbox: mpsc::UnboundedReceiver<Out>,
    ) {
        let stream = Arc::new(stream);
        let writer = tokio::spawn(write(Arc::clone(self), Arc::clone(&stream), outbox));
        let (records, queue) = mpsc::channel(audit::QUEUE);
        let store = tokio::spawn(audit::store(Arc::clone(self), queue));
        let mut connects = JoinSet::new();
        let end = self.read(&stream, frames, &mut connects, records).await;
        self.fail(&match end {
            Ok(()) => "it exited".to_owned(),
            Err(e) => e.to_string(),
        });
        writer.abort();
        // Storing the last records may take a while; the places are for others by then.
        connects.abort_all();
        let _ = store.await;
    }

    /// Handle what the gateway says until it closes the channel. An error is a violation of the
    /// protocol. Ends with `records`, so that the task storing them ends too.
    async fn read(
        self: &Arc<Self>,
        stream: &UnixStream,
        mut frames: FrameBuf,
        connects: &mut JoinSet<()>,
        records: mpsc::Sender<Vec<aos_gw::AuditRecord>>,
    ) -> io::Result<()> {
        let slot = SlotId::new("gateway").map_err(io::Error::other)?;
        let key = BindingKey::new(slot, self.world, self.egress.settings.epoch);
        let (tls, tcp) = (self.upstreams.tls.len(), self.upstreams.tcp.len());
        let mut bucket = TokenBucket::new(CONNECT_RATE.0, CONNECT_RATE.1);
        let mut over_rate = (Instant::now(), 0);
        let mut chunk = vec![0; 16 * 1024];
        loop {
            while let Some(msg) = frames.next(MAX_FROM_GATEWAY_FRAME)? {
                match msg {
                    FromGateway::Connect {
                        req_id,
                        route,
                        name,
                    } => {
                        while connects.try_join_next().is_some() {}
                        if self.upstreams.get(route, name.as_deref()).is_none() {
                            return Err(violation("it asked for what no route of its leads to"));
                        }
                        {
                            let mut w = self.waiting();
                            if w.len() >= MAX_CONNECTS || !w.insert(req_id) {
                                return Err(violation("it asked for too many connections"));
                            }
                        }
                        if bucket.take() {
                            self.connect(req_id, route, name, connects);
                            continue;
                        }
                        if over_rate.0.elapsed() > OVER_RATE_WINDOW {
                            over_rate = (Instant::now(), 0);
                        }
                        over_rate.1 += 1;
                        if over_rate.1 > MAX_OVER_RATE {
                            return Err(violation("it asked for connections too fast"));
                        }
                        self.refuse(req_id, ConnectFailure::Busy);
                    }
                    FromGateway::Audit { events } => {
                        if events.is_empty() || events.len() > MAX_EVENTS {
                            return Err(violation("an audit message has a wrong length"));
                        }
                        let batch = events
                            .into_iter()
                            .map(|e| e.into_record(&key, &self.labels, tls, tcp))
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|_| violation("an audit record is malformed"))?;
                        // Waits while the queue is full, and the gateway with it.
                        if records.send(batch).await.is_err() {
                            return Err(violation("its audit records cannot be stored"));
                        }
                    }
                    FromGateway::Ready | FromGateway::Probes(_) => {
                        return Err(violation("it sent a message out of order"));
                    }
                }
            }
            stream.readable().await?;
            // A plain read, so any fds it sends are dropped.
            match stream.try_read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(n) => frames.push(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                // Killed with our answers unread.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }

    fn waiting(&self) -> std::sync::MutexGuard<'_, HashSet<u32>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every request gets one answer.
    fn refuse(&self, req_id: u32, kind: ConnectFailure) {
        let _ = self.out.send(Out::Failed(req_id, kind));
    }

    fn connect(
        self: &Arc<Self>,
        req_id: u32,
        route: RouteIndex,
        name: Option<String>,
        connects: &mut JoinSet<()>,
    ) {
        if self.draining.load(Ordering::Acquire) || !self.egress.has_space() {
            return self.refuse(req_id, ConnectFailure::Audit);
        }
        let place = |of: &Arc<Semaphore>| Arc::clone(of).try_acquire_owned();
        let places = place(&self.share.connects)
            .and_then(|owner| Ok([owner, place(&self.egress.connects)?]));
        let held = match route {
            RouteIndex::Http(_) => &self.held[0],
            RouteIndex::Tls(_) | RouteIndex::Tcp(_) => &self.held[1],
        };
        let (Ok(places), Some(held)) = (places, held.place()) else {
            return self.refuse(req_id, ConnectFailure::Busy);
        };
        let s = Arc::clone(self);
        connects.spawn(async move {
            // The answer goes out last, because the gateway may ask again as soon as it has it.
            let fd = match s.open(route, name.as_deref()).await {
                Ok(fd) => held
                    .take(&fd)
                    .map(|()| fd)
                    .map_err(|_| ConnectFailure::Connect),
                Err(kind) => {
                    drop(held);
                    Err(kind)
                }
            };
            match fd {
                Ok(fd) => {
                    let _ = s.out.send(Out::Connected(req_id, fd, places));
                }
                Err(kind) => s.refuse(req_id, kind),
            }
        });
    }

    async fn open(&self, route: RouteIndex, name: Option<&str>) -> Result<OwnedFd, ConnectFailure> {
        let to = self.upstreams.get(route, name);
        let (to, host) = to.ok_or(ConnectFailure::Connect)?;
        // The gateway does not know these names, so a guest can make it ask for one.
        if name.is_some_and(|n| self.upstreams.inside.contains(n)) {
            return Err(ConnectFailure::Ssrf);
        }
        let until = Instant::now() + CONNECT_TIMEOUT;
        let addrs = match &to.way {
            Way::Direct(_) => self.resolve(host, to.port, until).await?,
            Way::Proxy(p) => match &p.at {
                At::Name(host, port) => self.resolve(host, *port, until).await?,
                At::Address(a) => vec![*a],
            },
        };
        let allow = |ip| match &to.way {
            Way::Direct(a) => a.allow(ip),
            Way::Proxy(_) => may_be_at(ip),
        };
        let connect = async {
            let mut s = dial(&addrs, allow, route).await?;
            if let Way::Proxy(p) = &to.way {
                p.connect(&mut s, host, to.port).await?;
            }
            let s = s.into_std().map_err(|_| ConnectFailure::Connect)?;
            Ok(s.into())
        };
        let connect = timeout_at(until, connect);
        connect.await.unwrap_or(Err(ConnectFailure::Connect))
    }

    async fn resolve(
        &self,
        host: &str,
        port: u16,
        until: Instant,
    ) -> Result<Vec<SocketAddr>, ConnectFailure> {
        let addrs = timeout_at(until, async {
            let world = Arc::clone(&self.resolving).acquire_owned().await.ok()?;
            let owner = Arc::clone(&self.share.resolving);
            let places = [world, owner.acquire_owned().await.ok()?];
            let addrs = self.egress.resolver.resolve(host.to_owned(), port, places);
            addrs.await.ok()
        });
        addrs.await.ok().flatten().ok_or(ConnectFailure::Dns)
    }
}

/// Connect to the first address that answers, but to none if any is forbidden: a name that also
/// points somewhere private is an attack or a mistake.
async fn dial(
    addrs: &[SocketAddr],
    allow: impl Fn(IpAddr) -> bool,
    route: RouteIndex,
) -> Result<TcpStream, ConnectFailure> {
    if addrs.is_empty() {
        return Err(ConnectFailure::Dns);
    }
    if !addrs.iter().all(|a| allow(a.ip())) {
        return Err(ConnectFailure::Ssrf);
    }
    for addr in addrs {
        if let Ok(s) = open_socket(*addr, route).await {
            return Ok(s);
        }
    }
    Err(ConnectFailure::Connect)
}

async fn open_socket(addr: SocketAddr, route: RouteIndex) -> io::Result<TcpStream> {
    let s = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }?;
    // Closing it discards what the upstream has not taken. Otherwise the kernel would keep that for
    // minutes, at `agentd`'s expense, however many connections a guest breaks off. The gateway
    // waits before it closes one that has ended well.
    discard_on_close(s.as_raw_fd())?;
    let (receive, send) = match route {
        RouteIndex::Http(_) => HTTP_BUFFERS,
        RouteIndex::Tls(_) | RouteIndex::Tcp(_) => TUNNEL_BUFFERS,
    };
    // Before the connection, which settles how much the other side may send at once.
    fix_socket_buffers(s.as_raw_fd(), receive, send)?;
    let s: TcpStream = s.connect(addr).await?;
    // The gateway has no `setsockopt`.
    s.set_nodelay(true)?;
    Ok(s)
}

fn violation(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Send the answers, one at a time, until the gateway is gone.
async fn write(
    session: Arc<Session>,
    stream: Arc<UnixStream>,
    mut outbox: mpsc::UnboundedReceiver<Out>,
) {
    while let Some(msg) = outbox.recv().await {
        // An answered request stops counting just before the answer goes out, because the gateway
        // may ask again as soon as it has it.
        let (msg, fd, _places) = match msg {
            Out::Connected(req_id, fd, places) => {
                session.waiting().remove(&req_id);
                (ToGateway::Connected { req_id }, Some(fd), Some(places))
            }
            Out::Failed(req_id, kind) => {
                session.waiting().remove(&req_id);
                (ToGateway::Failed { req_id, kind }, None, None)
            }
            Out::Drain => (ToGateway::Drain, None, None),
        };
        match timeout(WRITE_TIMEOUT, send(&stream, &msg, fd)).await {
            Ok(Ok(())) => {}
            // It is gone; the reader finds out by itself, after the last records.
            Ok(Err(_)) => return,
            Err(_) => return session.fail("it does not read its messages"),
        }
    }
}

/// `fd` is closed on return: from then on the gateway's copy is the only one.
async fn send(stream: &UnixStream, msg: &ToGateway, fd: Option<OwnedFd>) -> io::Result<()> {
    let frame = encode(msg)?;
    let mut rest = &frame[..];
    if let Some(fd) = fd {
        // One byte is sent whole or not at all, so a full socket never splits this.
        retry(stream, || {
            send_with_fd(stream.as_raw_fd(), &rest[..1], fd.as_raw_fd())
        })
        .await?;
        rest = &rest[1..];
    }
    while !rest.is_empty() {
        let n = loop {
            stream.writable().await?;
            match stream.try_write(rest) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                r => break r?,
            }
        };
        rest = &rest[n..];
    }
    Ok(())
}

async fn retry(stream: &UnixStream, mut op: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    loop {
        stream.writable().await?;
        match stream.try_io(Interest::WRITABLE, &mut op) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            r => return r,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::AtomicU64;

    use aos_gw::{AuditRecord, AuditStore, EventKind, GatewayEvent};
    use aos_sandbox::linux_sys::recv_with_fds;
    use aos_types::EpochId;

    use super::super::{AuditLimits, EgressSettings, Resolve};
    use super::*;
    use crate::proto::{EgressRoute, TcpRoute, TlsRoute};

    const SOON: Duration = Duration::from_secs(10);
    const PASSWORD: &str = "only-the-proxy-knows";

    fn until(what: &str, mut ok: impl FnMut() -> bool) {
        let end = std::time::Instant::now() + SOON;
        while !ok() {
            assert!(
                std::time::Instant::now() < end,
                "waited too long for {what}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// An `Egress` whose DNS, free space and limits the test decides.
    struct Rig {
        egress: Arc<Egress>,
        free: Arc<AtomicU64>,
        audit: Arc<AuditStore>,
        runtime: tokio::runtime::Runtime,
        _dir: tempfile::TempDir,
    }

    impl Rig {
        fn new(limits: AuditLimits, resolve: Resolve) -> Self {
            Self::with(limits, resolve, "")
        }

        /// `more` is further JSON for the operator's file.
        fn with(limits: AuditLimits, resolve: Resolve, more: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let audit = AuditStore::open(dir.path().join("audit"), dir.path().join("keys"));
            let audit = Arc::new(audit.unwrap());
            let free = Arc::new(AtomicU64::new(u64::MAX));
            // `llm.test` may be private, `a.test` may not, but for one address.
            let config = dir.path().join("gw.json");
            let json = r#""private_upstreams": ["llm.test:443", "git.test:22", "db.hub.test:8443"],
                "upstream_addresses": {"a.test:443": ["127.0.0.9"], "at.hub.test:443": ["127.0.0.1"]},
                "credentials":
                {"key": {"kind": "bearer", "value": "0123456789abcdef", "host": "llm.test"}}"#;
            std::fs::write(&config, format!("{{{json}{more}}}")).unwrap();
            let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
            std::fs::set_permissions(&config, mode).unwrap();
            let mut settings = EgressSettings::new("".into(), "".into(), EpochId::FIRST, &audit);
            settings.config_file = Some(config);
            settings.limits = limits;
            settings.resolve = resolve;
            let f = Arc::clone(&free);
            settings.free_space = Box::new(move || Ok(f.load(Ordering::SeqCst)));
            Self {
                egress: Egress::unchecked(settings, Arc::clone(&audit)).unwrap(),
                free,
                audit,
                runtime: tokio::runtime::Runtime::new().unwrap(),
                _dir: dir,
            }
        }

        fn gateway(&self) -> Gateway {
            self.gateway_of("one")
        }

        /// The gateway of a new world of `owner`'s.
        fn gateway_of(&self, owner: &str) -> Gateway {
            let route = |host: &str, credential: &str| EgressRoute {
                host: host.into(),
                methods: vec!["GET".into()],
                credential: credential.into(),
                ..Default::default()
            };
            let routes = [route("llm.test", "key"), route("a.test", "")];
            self.gateway_with(owner, &routes, "llm.test")
        }

        /// With TCP routes to `tcp.test` and `git.test`, which may be private, and two TLS routes with
        /// wildcards as well.
        fn gateway_with(&self, owner: &str, routes: &[EgressRoute], tls: &str) -> Gateway {
            let world = WorldId::random();
            let tls = [tls, "*.hub.test", "*.googleapis.com"].map(|host| TlsRoute {
                host: host.into(),
                port: 0,
            });
            let tcp = ["tcp.test", "git.test"].map(|host| TcpRoute {
                host: host.into(),
                port: 22,
            });
            let approved = self.egress.approve(routes, &tls, &tcp, None).unwrap();
            let launcher = self.egress.world(world, owner, approved, false).unwrap();
            let (ours, theirs) = StdUnixStream::pair().unwrap();
            theirs.set_read_timeout(Some(SOON)).unwrap();
            (&theirs)
                .write_all(&encode(&FromGateway::Ready).unwrap())
                .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let stopped = Arc::new(AtomicBool::new(false));
            let agentds_end = ours.try_clone().unwrap();
            let process = FakeProcess(theirs.try_clone().unwrap(), Arc::clone(&stopped));
            let _in = self.runtime.enter();
            let guard = launcher
                .start(process, ours, vec![listener.into()])
                .unwrap();
            let mut gw = Gateway {
                world,
                status: launcher.status(),
                control: theirs,
                agentds_end,
                frames: FrameBuf::default(),
                guard,
                stopped,
            };
            let (msg, fds) = gw.hear();
            assert!(
                matches!(msg, ToGateway::Config(c) if c.routes.len() == routes.len() && c.world_id == world)
            );
            let config = String::from_utf8_lossy(&launcher.config);
            assert!(!config.contains(PASSWORD) && !config.contains("proxy"));
            assert_eq!(fds.len(), 1);
            gw
        }

        fn records(&self, gw: &Gateway) -> Vec<AuditRecord> {
            self.audit.read_records(gw.world).unwrap()
        }
    }

    /// Dies like a process does: its end of the channel closes, what it wrote stays readable.
    struct FakeProcess(StdUnixStream, Arc<AtomicBool>);

    impl Process for FakeProcess {
        fn stop(&mut self) -> Result<(), SandboxError> {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
            self.1.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    /// The test plays the gateway.
    struct Gateway {
        world: WorldId,
        status: Arc<EgressStatus>,
        control: StdUnixStream,
        agentds_end: StdUnixStream,
        frames: FrameBuf,
        guard: Box<dyn EgressGuard>,
        stopped: Arc<AtomicBool>,
    }

    impl Gateway {
        fn say(&self, msg: &FromGateway) {
            // Fails when it was killed meanwhile, which the tests check on their own.
            let _ = (&self.control).write_all(&encode(msg).unwrap());
        }

        /// Leave no room in the channel to the gateway. Returns how many bytes that took.
        fn fill(&self) -> usize {
            let mut sent = 0;
            for size in [4096, 1] {
                while let Ok(n) = (&self.agentds_end).write(&vec![0; size]) {
                    sent += n;
                }
            }
            sent
        }

        fn ask(&self, req_id: u32, route: u32) {
            let route = RouteIndex::Http(route);
            self.say(&FromGateway::Connect {
                req_id,
                route,
                name: None,
            });
        }

        fn ask_tls(&self, req_id: u32, route: u32) {
            let route = RouteIndex::Tls(route);
            self.say(&FromGateway::Connect {
                req_id,
                route,
                name: None,
            });
        }

        fn ask_tcp(&self, req_id: u32, route: u32) {
            let route = RouteIndex::Tcp(route);
            self.say(&FromGateway::Connect {
                req_id,
                route,
                name: None,
            });
        }

        /// For the TLS routes with wildcards.
        fn ask_name(&self, req_id: u32, route: u32, name: &str) {
            let (route, name) = (RouteIndex::Tls(route), Some(name.to_owned()));
            self.say(&FromGateway::Connect {
                req_id,
                route,
                name,
            });
        }

        fn report(&self, path: &str, n: usize) {
            let mut ev = GatewayEvent::new(None, "llm.test", path);
            ev.route = Some(0);
            self.say(&FromGateway::Audit {
                events: vec![ev; n],
            });
        }

        fn hear(&mut self) -> (ToGateway, Vec<OwnedFd>) {
            let (mut chunk, mut fds) = ([0; 4096], Vec::new());
            loop {
                if let Some(m) = self.frames.next(1 << 20).unwrap() {
                    return (m, fds);
                }
                // One fd per read at most, and it comes with the first byte of its frame.
                let (n, f) = recv_with_fds(self.control.as_raw_fd(), &mut chunk).unwrap();
                assert!(n > 0, "agentd closed the channel");
                self.frames.push(&chunk[..n]);
                fds.extend(f);
            }
        }

        /// The connection that is the next answer.
        fn connection(&mut self) -> std::net::TcpStream {
            match self.hear() {
                (ToGateway::Connected { .. }, mut fds) if fds.len() == 1 => fds.remove(0).into(),
                (ToGateway::Failed { kind, .. }, _) => panic!("refused: {kind:?}"),
                _ => panic!("expected a connection"),
            }
        }

        fn refusal(&mut self) -> (u32, ConnectFailure) {
            match self.hear() {
                (ToGateway::Failed { req_id, kind }, fds) if fds.is_empty() => (req_id, kind),
                _ => panic!("expected a refusal"),
            }
        }

        fn assert_killed(&self) {
            until("the gateway to be killed", || {
                self.stopped.load(Ordering::SeqCst)
            });
            assert!(self.status.failed());
        }

        fn assert_fine(&self) {
            assert!(!self.stopped.load(Ordering::SeqCst) && !self.status.failed());
        }
    }

    fn loopback() -> Resolve {
        Arc::new(|_, _| Ok(vec![(Ipv4Addr::LOCALHOST, 9).into()]))
    }

    #[test]
    fn what_no_gateway_does_ends_this_one_and_no_other() {
        let rig = Rig::new(AuditLimits::default(), loopback());
        let mut other = rig.gateway();
        type Act = fn(&Gateway);
        let cases: [(&str, Act); 21] = [
            ("a route it does not have", |g| g.ask(1, 2)),
            ("a TLS route it does not have", |g| g.ask_tls(1, 3)),
            ("an event of such a route", |g| {
                let mut ev = GatewayEvent::of(EventKind::Tls, "a.test");
                ev.route = Some(3);
                g.say(&FromGateway::Audit { events: vec![ev] });
            }),
            ("a TCP route it does not have", |g| g.ask_tcp(1, 2)),
            ("an event of that one", |g| {
                let mut ev = GatewayEvent::of(EventKind::Tcp, "tcp.test:22");
                ev.route = Some(2);
                g.say(&FromGateway::Audit { events: vec![ev] });
            }),
            ("no name for a wildcard", |g| g.ask_tls(1, 1)),
            ("a name for another route", |g| g.ask_name(1, 0, "llm.test")),
            ("a name for an HTTP route", |g| {
                g.say(&FromGateway::Connect {
                    req_id: 1,
                    route: RouteIndex::Http(0),
                    name: Some("llm.test".into()),
                });
            }),
            ("a name the wildcard is not for", |g| {
                g.ask_name(1, 1, "hub.test")
            }),
            ("a name that is not canonical", |g| {
                g.ask_name(1, 1, "X.hub.test")
            }),
            ("a wildcard as a name", |g| g.ask_name(1, 1, "*.x.hub.test")),
            ("two names", |g| {
                g.ask_name(1, 1, "a.test:22 HTTP/1.1\r\nX: x.hub.test")
            }),
            ("a name on a shared platform", |g| {
                g.ask_name(1, 2, "storage.googleapis.com")
            }),
            ("a huge route", |g| g.ask(1, u32::MAX)),
            ("a second Ready", |g| g.say(&FromGateway::Ready)),
            ("probes", |g| g.say(&FromGateway::Probes(vec![]))),
            ("an empty audit message", |g| g.report("/", 0)),
            ("too many events", |g| g.report("/", MAX_EVENTS + 1)),
            ("an event over its limits", |g| {
                let mut ev = GatewayEvent::new(None, "h", "/");
                ev.path = "x".repeat(513);
                g.say(&FromGateway::Audit { events: vec![ev] });
            }),
            ("a frame that is too long", |g| {
                (&g.control).write_all(&u32::MAX.to_be_bytes()).unwrap();
            }),
            ("no JSON", |g| {
                (&g.control).write_all(b"\0\0\0\x01x").unwrap()
            }),
        ];
        for (what, act) in cases {
            let gw = rig.gateway();
            act(&gw);
            until(what, || gw.stopped.load(Ordering::SeqCst));
            assert!(gw.status.failed(), "{what}");
        }
        other.assert_fine();
        other.ask(5, 1);
        assert_eq!(other.refusal(), (5, ConnectFailure::Ssrf));
        // Its world's destruction is no failure.
        other.guard.stop().unwrap();
        assert!(!other.status.failed());
    }

    #[test]
    fn a_connection_reaches_the_routes_own_target_and_belongs_to_the_gateway_alone() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        // The first address refuses connections.
        let rig = Rig::new(
            AuditLimits::default(),
            Arc::new(move |h, p| {
                seen.lock().unwrap().push((h.to_owned(), p));
                Ok(vec![
                    (Ipv4Addr::new(127, 0, 0, 77), addr.port()).into(),
                    addr,
                ])
            }),
        );
        let mut gw = rig.gateway();
        gw.ask(9, 0);
        let (msg, mut fds) = gw.hear();
        assert!(matches!(msg, ToGateway::Connected { req_id: 9 }));
        assert_eq!(*asked.lock().unwrap(), [("llm.test".to_owned(), 443)]);
        let upstream = std::net::TcpStream::from(fds.remove(0));
        assert!(fds.is_empty() && upstream.nodelay().unwrap());
        let (mut peer, _) = l.accept().unwrap();
        peer.set_read_timeout(Some(SOON)).unwrap();
        // No copy is left in agentd: closing this one ends the connection, and at once.
        drop(upstream);
        let end = peer.read(&mut [0; 1]).unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::ConnectionReset);
        gw.assert_fine();
    }

    /// The kernel lets a connection take megabytes, which no cgroup of the world's pays for.
    #[test]
    fn connections_have_small_fixed_buffers() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let rig = Rig::new(AuditLimits::default(), Arc::new(move |_, _| Ok(vec![addr])));
        let mut gw = rig.gateway();
        gw.ask_tls(1, 0);
        let tls = gw.connection();
        gw.ask_tcp(1, 1);
        let tcp = gw.connection();
        gw.ask(1, 0);
        for (s, receive, send) in [
            (tls, 1024, 256),
            (tcp, 1024, 256),
            (gw.connection(), 256, 128),
        ] {
            assert!(s.nodelay().unwrap());
            let s = TcpSocket::from_std_stream(s);
            assert_eq!(s.recv_buffer_size().unwrap(), receive << 10);
            assert_eq!(s.send_buffer_size().unwrap(), send << 10);
        }
        gw.assert_fine();
    }

    /// The memory `agentd` sets aside is for so many, and a gateway that has been broken into may
    /// just not close them.
    #[test]
    fn a_gateway_has_no_more_connections_than_its_places_even_if_it_never_closes_one() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let addrs = Arc::new(Mutex::new(vec![addr]));
        let a = Arc::clone(&addrs);
        let rig = Rig::new(
            AuditLimits::default(),
            Arc::new(move |_, _| Ok(a.lock().unwrap().clone())),
        );
        let mut gw = rig.gateway();
        let all = MAX_CONNECTS as u32;
        let mut have: Vec<_> = (1..all)
            .map(|i| {
                gw.ask(i, 0);
                gw.connection()
            })
            .collect();
        // They end, and the gateway keeps them.
        for s in &have {
            drop(l.accept().unwrap());
            s.shutdown(std::net::Shutdown::Both).unwrap();
        }
        // One place is left, and failures do not use it up.
        *addrs.lock().unwrap() = Vec::new();
        for _ in 0..3 {
            gw.ask(1, 0);
            assert_eq!(gw.refusal(), (1, ConnectFailure::Dns));
        }
        *addrs.lock().unwrap() = vec![addr];
        // The bucket is for others to test.
        std::thread::sleep(Duration::from_secs(1));
        for i in 0..all {
            gw.ask(i, 0);
        }
        let (mut made, mut busy) = (Vec::new(), 0);
        let mut fds = Vec::new();
        for _ in 0..all {
            let (msg, f) = gw.hear();
            // An fd may arrive with the end of the frame before its own.
            fds.extend(f);
            match msg {
                ToGateway::Connected { .. } => made.push(()),
                ToGateway::Failed { kind, .. } => {
                    assert_eq!(kind, ConnectFailure::Busy);
                    busy += 1;
                }
                _ => panic!("no answer"),
            }
        }
        assert_eq!((made.len(), fds.len(), busy), (1, 1, all - 1));
        // Those for TLS and TCP routes are counted on their own, and together.
        let ask = |gw: &Gateway, i| match i % 2 {
            0 => gw.ask_tls(i, 0),
            _ => gw.ask_tcp(i, 1),
        };
        let mut others = Vec::new();
        for i in 0..all {
            ask(&gw, i);
            others.push(gw.connection());
        }
        for i in 0..2 {
            ask(&gw, i);
            assert_eq!(gw.refusal(), (i, ConnectFailure::Busy));
        }
        // Closing them is all it takes.
        have.truncate(10);
        for i in 0..all - 11 {
            gw.ask(i, 0);
            have.push(gw.connection());
        }
        gw.ask(1, 0);
        assert_eq!(gw.refusal(), (1, ConnectFailure::Busy));
        gw.assert_fine();
    }

    /// As the gateway does it: it closes one and asks for another at once, and always has all.
    #[test]
    fn a_gateway_that_keeps_to_its_places_is_never_refused() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let rig = Rig::new(AuditLimits::default(), Arc::new(move |_, _| Ok(vec![addr])));
        let mut gw = rig.gateway();
        std::thread::spawn(move || {
            let mut peers = VecDeque::new();
            while let Ok((s, _)) = l.accept() {
                peers.push_back(s);
                peers.truncate(2 * MAX_CONNECTS);
            }
        });
        let mut have = VecDeque::new();
        for i in 0..5 * MAX_CONNECTS as u32 {
            if have.len() == MAX_CONNECTS {
                have.pop_front();
            }
            // Within the rate.
            std::thread::sleep(Duration::from_millis(5));
            gw.ask(i, 0);
            have.push_back(gw.connection());
        }
        gw.assert_fine();
    }

    #[test]
    fn failures_to_connect_are_told_apart() {
        let answer = Arc::new(Mutex::new(Vec::<SocketAddr>::new()));
        let a = Arc::clone(&answer);
        let rig = Rig::new(
            AuditLimits::default(),
            Arc::new(move |_, _| match a.lock().unwrap().clone() {
                v if v.is_empty() => Err(io::Error::other("no such name")),
                v => Ok(v),
            }),
        );
        let mut gw = rig.gateway();
        let set = |addrs: &[&str]| {
            *answer.lock().unwrap() = addrs.iter().map(|a| a.parse().unwrap()).collect();
        };
        let mut check = |route, want| {
            gw.ask(3, route);
            assert_eq!(gw.refusal(), (3, want));
        };
        check(0, ConnectFailure::Dns);
        // One forbidden address among good ones is enough.
        set(&["1.1.1.1:443", "10.0.0.1:443"]);
        check(1, ConnectFailure::Ssrf);
        set(&["127.0.0.1:443", "169.254.169.254:443"]);
        check(0, ConnectFailure::Ssrf);
        // Also next to a listed one, which alone is let through. Nothing listens there.
        set(&["127.0.0.9:1", "127.0.0.8:1"]);
        check(1, ConnectFailure::Ssrf);
        set(&["127.0.0.9:1"]);
        check(1, ConnectFailure::Connect);
        // A closed port.
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        set(&[&closed.to_string()]);
        check(0, ConnectFailure::Connect);
        // No space for audit records, until there is again.
        rig.free.store(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1100));
        check(0, ConnectFailure::Audit);
        assert!(matches!(
            rig.egress.approve(
                &[],
                &[TlsRoute {
                    host: "a.test".into(),
                    port: 0
                }],
                &[],
                None
            ),
            Err(super::super::EgressError::NoSpace(_))
        ));
        rig.free.store(u64::MAX, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1100));
        check(0, ConnectFailure::Connect);
        gw.assert_fine();
    }

    /// A guest can have the gateway ask for any name that a wildcard is for, so that is no violation.
    #[test]
    fn a_wildcard_leads_to_public_addresses_and_never_to_what_is_listed_as_inside() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        let resolve: Resolve = Arc::new(move |host, port| {
            seen.lock().unwrap().push(format!("{host}:{port}"));
            match host {
                "none.hub.test" => Err(io::Error::other("no such name")),
                _ => Ok(vec![(Ipv4Addr::LOCALHOST, port).into()]),
            }
        });
        let rig = Rig::new(AuditLimits::default(), resolve);
        let mut gw = rig.gateway();
        for (name, want) in [
            ("none.hub.test", ConnectFailure::Dns),
            ("x.y.hub.test", ConnectFailure::Ssrf),
            // On whatever port they are listed. They are not even looked up.
            ("db.hub.test", ConnectFailure::Ssrf),
            ("at.hub.test", ConnectFailure::Ssrf),
        ] {
            gw.ask_name(1, 1, name);
            assert_eq!(gw.refusal(), (1, want), "{name}");
        }
        gw.assert_fine();
        assert_eq!(
            *asked.lock().unwrap(),
            ["none.hub.test:443", "x.y.hub.test:443"]
        );
    }

    /// Routes of all kinds. What is behind the proxy is not looked up.
    #[test]
    fn a_proxy_is_asked_for_everything_that_is_not_listed_as_inside() {
        for address in ["proxy.test:P", "127.0.0.1:P", "[::1]:P"] {
            let ip = if address.starts_with('[') {
                "[::1]:0"
            } else {
                "127.0.0.1:0"
            };
            let (proxy, inside) = (
                TcpListener::bind(ip).unwrap(),
                TcpListener::bind("127.0.0.1:0").unwrap(),
            );
            let (at, to) = (proxy.local_addr().unwrap(), inside.local_addr().unwrap());
            let address = address.replace('P', &at.port().to_string());
            let more = format!(
                r#", "proxy": {{"address": "{address}", "username": "u", "password": "{PASSWORD}"}}"#
            );
            let resolve: Resolve = Arc::new(move |host, port| match (host, port) {
                ("llm.test", 443) => Ok(vec![to]),
                ("proxy.test", p) if p == at.port() => Ok(vec![at]),
                _ => panic!("{host} was looked up"),
            });
            let rig = Rig::with(AuditLimits::default(), resolve, &more);
            let route = |host: &str| EgressRoute {
                host: host.into(),
                methods: vec!["GET".into()],
                ..Default::default()
            };
            let routes = [route("x.test"), route("llm.test")];
            let mut gw = rig.gateway_with("one", &routes, "y.test");

            let answer = |with: &str| {
                let (mut s, _) = proxy.accept().unwrap();
                s.set_read_timeout(Some(SOON)).unwrap();
                let mut ask = Vec::new();
                while !ask.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    s.read_exact(&mut byte).unwrap();
                    ask.extend(byte);
                }
                s.write_all(with.as_bytes()).unwrap();
                String::from_utf8(ask).unwrap()
            };
            let ok = "HTTP/1.1 200 OK\r\n\r\nfirst";
            for (route, name, to) in [
                (RouteIndex::Http(0), None, "x.test:443"),
                (RouteIndex::Tls(0), None, "y.test:443"),
                (RouteIndex::Tcp(0), None, "tcp.test:22"),
                (RouteIndex::Tls(1), Some("a.hub.test"), "a.hub.test:443"),
            ] {
                gw.say(&FromGateway::Connect {
                    req_id: 1,
                    route,
                    name: name.map(Into::into),
                });
                let ask = answer(ok);
                assert!(
                    ask.starts_with(&format!("CONNECT {to} HTTP/1.1\r\n")),
                    "{ask}"
                );
                assert!(
                    ask.contains("\r\nProxy-Authorization: Basic dTpvbmx5"),
                    "{ask}"
                );
                // Its answer is not for the gateway, what comes after it is.
                let mut s = gw.connection();
                s.set_nonblocking(false).unwrap();
                s.set_read_timeout(Some(SOON)).unwrap();
                let mut first = String::new();
                s.read_to_string(&mut first).unwrap();
                assert_eq!(first, "first");
            }
            gw.ask(1, 1);
            inside.accept().unwrap();
            gw.connection();
            // The proxy would go there.
            gw.ask_name(1, 1, "db.hub.test");
            assert_eq!(gw.refusal(), (1, ConnectFailure::Ssrf));

            gw.ask(1, 0);
            answer("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
            assert_eq!(gw.refusal(), (1, ConnectFailure::Proxy));
            // Nobody there.
            drop(proxy);
            gw.ask(1, 0);
            assert_eq!(gw.refusal(), (1, ConnectFailure::Connect));
            gw.assert_fine();
        }
    }

    /// A proxy that says nothing, and a name for it that leads to where no proxy can be.
    #[test]
    fn a_proxy_has_as_long_as_an_upstream_and_must_be_where_one_can_be() {
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        let addrs = Arc::new(Mutex::new(vec![addr]));
        let a = Arc::clone(&addrs);
        let rig = Rig::with(
            AuditLimits::default(),
            Arc::new(move |_, _| Ok(a.lock().unwrap().clone())),
            r#", "proxy": {"address": "proxy.test:3128"}"#,
        );
        let mut gw = rig.gateway_with("one", &[], "x.test");
        for _ in 0..2 {
            for i in 0..MAX_CONNECTS as u32 {
                gw.ask_tls(i, 0);
            }
            for _ in 0..MAX_CONNECTS {
                assert_eq!(gw.refusal().1, ConnectFailure::Connect);
            }
        }
        for (ip, want) in [
            ("169.254.169.254:3128", ConnectFailure::Ssrf),
            ("100.100.100.200:3128", ConnectFailure::Ssrf),
        ] {
            *addrs.lock().unwrap() = vec![ip.parse().unwrap()];
            gw.ask_tls(1, 0);
            assert_eq!(gw.refusal(), (1, want));
        }
        *addrs.lock().unwrap() = Vec::new();
        gw.ask_tls(1, 0);
        assert_eq!(gw.refusal(), (1, ConnectFailure::Dns));
        gw.assert_fine();
    }

    #[test]
    fn a_dead_name_server_costs_a_world_one_thread_and_no_violation() {
        let busy = Arc::new(AtomicU64::new(0));
        let release = Arc::new(AtomicBool::new(false));
        let (b, r) = (Arc::clone(&busy), Arc::clone(&release));
        let rig = Rig::new(
            AuditLimits::default(),
            Arc::new(move |_, _| {
                b.fetch_add(1, Ordering::SeqCst);
                until("the test to end", || r.load(Ordering::SeqCst));
                Err(io::Error::other("too late"))
            }),
        );
        let mut gw = rig.gateway();
        let mut second = rig.gateway();
        // All places, twice over: each answer makes room for the next request.
        for round in 0..2 {
            for i in 0..MAX_CONNECTS as u32 {
                gw.ask(i, 0);
            }
            for _ in 0..MAX_CONNECTS {
                assert_eq!(gw.refusal().1, ConnectFailure::Dns, "round {round}");
            }
        }
        assert_eq!(busy.load(Ordering::SeqCst), 1);
        gw.assert_fine();
        second.ask(1, 0);
        until("a thread for the other world", || {
            busy.load(Ordering::SeqCst) == 2
        });
        assert_eq!(second.refusal(), (1, ConnectFailure::Dns));
        // One request more than there are places is not what a gateway does.
        for i in 0..=MAX_CONNECTS as u32 {
            gw.ask(i, 0);
        }
        gw.assert_killed();
        second.assert_fine();
        release.store(true, Ordering::SeqCst);
    }

    #[test]
    fn the_worlds_of_one_owner_leave_places_to_others() {
        let busy = Arc::new(AtomicU64::new(0));
        let release = Arc::new(AtomicBool::new(false));
        let (b, r) = (Arc::clone(&busy), Arc::clone(&release));
        let rig = Rig::new(
            AuditLimits::default(),
            Arc::new(move |_, _| {
                b.fetch_add(1, Ordering::SeqCst);
                until("the test to end", || r.load(Ordering::SeqCst));
                Err(io::Error::other("too late"))
            }),
        );
        let threads = || busy.load(Ordering::SeqCst);
        // Four worlds, two threads, 64 connections.
        let mut greedy: Vec<_> = (0..4).map(|_| rig.gateway_of("greedy")).collect();
        for gw in &greedy {
            for i in 0..MAX_CONNECTS as u32 / 4 {
                gw.ask(i, 0);
            }
        }
        let free = || rig.egress.connects.available_permits();
        until("the connections", || {
            free() == super::super::MAX_CONNECTS_TOTAL - MAX_CONNECTS && threads() == 2
        });
        greedy[0].ask(100, 0);
        assert_eq!(greedy[0].refusal(), (100, ConnectFailure::Busy));
        let mut other = rig.gateway_of("other");
        other.ask(1, 0);
        until("a thread for the other owner", || threads() == 3);
        assert_eq!(other.refusal(), (1, ConnectFailure::Dns));

        // The threads are still taken when the worlds are gone, and new ones get no more.
        for gw in &mut greedy {
            gw.guard.stop().unwrap();
        }
        drop(greedy);
        let mut again = rig.gateway_of("greedy");
        again.ask(1, 0);
        assert_eq!(again.refusal(), (1, ConnectFailure::Dns));
        assert_eq!(threads(), 3);
        release.store(true, Ordering::SeqCst);

        // Nothing is kept of owners without worlds.
        drop((again, other));
        until("the shares to end", || {
            rig.egress.share("last");
            rig.egress.shares.lock().unwrap().len() == 1
        });
    }

    #[test]
    fn a_repeated_request_id_ends_the_gateway() {
        let rig = Rig::new(
            AuditLimits::default(),
            Arc::new(|_, _| {
                std::thread::sleep(Duration::from_millis(500));
                Err(io::Error::other("no"))
            }),
        );
        let gw = rig.gateway();
        gw.ask(1, 0);
        gw.ask(1, 0);
        gw.assert_killed();
    }

    #[test]
    fn a_little_over_the_rate_is_refused_and_far_over_it_ends_the_gateway() {
        let rig = Rig::new(AuditLimits::default(), loopback());
        let mut gw = rig.gateway();
        let mut busy = 0;
        for i in 0..350 {
            gw.ask(i, 1);
            busy += u32::from(gw.refusal().1 == ConnectFailure::Busy);
        }
        assert!((1..=150).contains(&busy), "{busy}");
        gw.assert_fine();
        for i in 0..2000 {
            let msg = encode(&FromGateway::Connect {
                req_id: i,
                route: RouteIndex::Http(1),
                name: None,
            })
            .unwrap();
            if (&gw.control).write_all(&msg).is_err() {
                break;
            }
            // Read, so that this is not about unread messages.
            gw.control.set_nonblocking(true).unwrap();
            let _ = (&gw.control).read(&mut [0; 4096]);
            gw.control.set_nonblocking(false).unwrap();
        }
        gw.assert_killed();
    }

    #[test]
    fn a_gateway_that_does_not_read_is_ended() {
        let rig = Rig::new(AuditLimits::default(), loopback());
        let gw = rig.gateway();
        gw.fill();
        gw.ask(1, 1);
        gw.assert_killed();
    }

    /// A gateway that reads slowly enough to never hit the write timeout must not collect
    /// `agentd`'s file descriptors either.
    #[test]
    fn answers_that_are_not_sent_yet_keep_their_places() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let rig = Rig::new(AuditLimits::default(), Arc::new(move |_, _| Ok(vec![addr])));
        let mut gw = rig.gateway();
        let filled = gw.fill();
        for i in 0..MAX_CONNECTS as u32 {
            gw.ask(i, 0);
        }
        let _peers: Vec<_> = (0..MAX_CONNECTS).map(|_| l.accept().unwrap()).collect();
        std::thread::sleep(Duration::from_millis(100));
        let free = || rig.egress.connects.available_permits();
        assert_eq!(free(), super::super::MAX_CONNECTS_TOTAL - MAX_CONNECTS);

        // Reading gives them back, and the gateway may ask as many times again.
        gw.control.read_exact(&mut vec![0; filled]).unwrap();
        // An fd may arrive with the end of the frame before its own.
        let mut fds = Vec::new();
        for _ in 0..MAX_CONNECTS {
            let (msg, f) = gw.hear();
            assert!(matches!(msg, ToGateway::Connected { .. }));
            fds.extend(f);
        }
        assert_eq!(fds.len(), MAX_CONNECTS);
        until("the places", || free() == super::super::MAX_CONNECTS_TOTAL);
        gw.assert_fine();

        // One request more than there are places, all of them answered but none delivered.
        gw.fill();
        for i in 0..=MAX_CONNECTS as u32 {
            gw.ask(i, 1);
        }
        until("the end", || gw.stopped.load(Ordering::SeqCst));
        assert!(gw.status.failed());
    }

    #[test]
    fn a_gateway_that_is_gone_keeps_no_places_while_its_records_are_stored() {
        let release = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&release);
        let mut rig = Rig::new(
            AuditLimits::default(),
            Arc::new(move |_, _| {
                until("the test to end", || r.load(Ordering::SeqCst));
                Err(io::Error::other("too late"))
            }),
        );
        // Storing needs a blocking thread, and the only one is taken until `_hold` is dropped.
        rig.runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let gw = rig.gateway();
        let (_hold, held) = std::sync::mpsc::channel::<()>();
        rig.runtime.spawn_blocking(move || held.recv());

        let free = || rig.egress.connects.available_permits();
        gw.ask(1, 0);
        until("the request", || {
            free() == super::super::MAX_CONNECTS_TOTAL - 1
        });
        gw.report("/last", 1);
        gw.control.shutdown(std::net::Shutdown::Write).unwrap();
        // Well before the connection would time out by itself.
        std::thread::sleep(CONNECT_TIMEOUT / 5);
        let free = free();
        release.store(true, Ordering::SeqCst);
        assert_eq!(free, super::super::MAX_CONNECTS_TOTAL);
    }

    #[test]
    fn records_are_stored_in_batches_and_the_last_ones_before_stop_returns() {
        let limits = AuditLimits {
            flush_after: Duration::from_millis(300),
            ..Default::default()
        };
        let rig = Rig::new(limits, loopback());
        let mut gw = rig.gateway();
        let segments = |gw: &Gateway| rig.audit.verify_chain(gw.world).unwrap().segment_count;
        gw.report("/a", 1);
        gw.report("/b", 2);
        until("the timer", || segments(&gw) == 1);
        let r = rig.records(&gw);
        assert_eq!(r.len(), 3);
        assert_eq!((r[0].world_id, r[0].epoch), (gw.world, EpochId::FIRST));
        assert_eq!((r[0].path.as_str(), r[2].path.as_str()), ("/a", "/b"));
        assert_eq!(r[0].detail.as_deref(), Some("credential key"));

        // The last word of a gateway that is killed right after.
        gw.report("/last", 7);
        gw.guard.stop().unwrap();
        assert_eq!(rig.records(&gw).len(), 10);
        gw.guard.stop().unwrap();
        assert!(!gw.status.failed());
        rig.egress.forget(gw.world);
        assert!(rig.audit.read_records(gw.world).is_err());
        assert!(!rig.audit.world_audit_dir(gw.world).exists());

        // A full batch does not wait for the timer.
        let rig = Rig::new(
            AuditLimits {
                flush_after: Duration::from_secs(3600),
                ..Default::default()
            },
            loopback(),
        );
        let gw = rig.gateway();
        gw.report("/", MAX_EVENTS / 2);
        gw.report("/", MAX_EVENTS / 2);
        until("a full batch", || {
            rig.audit.verify_chain(gw.world).unwrap().total_records == MAX_EVENTS as u64
        });
    }

    #[test]
    fn an_almost_full_log_drains_the_gateway_and_a_full_one_kills_it() {
        let limits = AuditLimits {
            drain_at: 20_000,
            quota: 200_000,
            flush_after: Duration::from_millis(20),
            ..Default::default()
        };
        let rig = Rig::new(limits, loopback());
        let mut gw = rig.gateway();
        let mut other = rig.gateway();
        gw.report(&"p".repeat(400), 60);
        assert!(matches!(gw.hear().0, ToGateway::Drain));
        assert!(gw.status.failed());
        assert!(!gw.stopped.load(Ordering::SeqCst));
        gw.ask(1, 0);
        assert_eq!(gw.refusal(), (1, ConnectFailure::Audit));
        // Requests in flight still get their records.
        gw.report("/late", 1);
        until("the late record", || rig.records(&gw).len() == 61);
        // One that does not leave is made to.
        for _ in 0..10 {
            gw.report(&"p".repeat(400), 60);
        }
        gw.assert_killed();
        other.assert_fine();
        other.ask(1, 1);
        assert_eq!(other.refusal(), (1, ConnectFailure::Ssrf));

        // One that does leave is reaped.
        let mut gw = rig.gateway();
        gw.report(&"p".repeat(400), 60);
        assert!(matches!(gw.hear().0, ToGateway::Drain));
        gw.report("/bye", 1);
        gw.control.shutdown(std::net::Shutdown::Write).unwrap();
        gw.assert_killed();
        gw.guard.stop().unwrap();
        assert_eq!(rig.records(&gw).last().unwrap().path, "/bye");
    }

    #[test]
    fn a_failed_write_ends_the_gateway_but_does_not_stop_the_reading() {
        let limits = AuditLimits {
            flush_after: Duration::ZERO,
            ..Default::default()
        };
        let rig = Rig::new(limits, loopback());
        let mut gw = rig.gateway();
        let mut other = rig.gateway();
        // Not a directory: no segment can be created in it.
        let dir = rig.audit.world_audit_dir(gw.world);
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, b"").unwrap();
        gw.report("/", 1);
        gw.assert_killed();
        gw.guard.stop().unwrap();
        other.report("/", 1);
        until("the other world's record", || {
            rig.records(&other).len() == 1
        });
        other.ask(1, 1);
        assert_eq!(other.refusal(), (1, ConnectFailure::Ssrf));
        other.assert_fine();
    }

    #[test]
    fn a_gateway_that_dies_is_a_failure() {
        let rig = Rig::new(AuditLimits::default(), loopback());
        let gw = rig.gateway();
        gw.control.shutdown(std::net::Shutdown::Both).unwrap();
        gw.assert_killed();
    }
}

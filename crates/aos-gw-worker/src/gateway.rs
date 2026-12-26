//! The control channel's worker side, and the servers behind it.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use aos_gw::control::{
    CONNECT_RATE, FrameBuf, FromGateway, GatewayConfig, MAX_CONNECTS, MAX_EVENTS,
    MAX_TO_GATEWAY_FRAME, RouteIndex, ToGateway, encode, encode_events, tls_ports,
};
use aos_gw::{
    BindingKey, ConnectFailure, ConnectResult, Connector, EpochFenceRegistry, GatewayListener, Io,
    L1ProxyHandle, L1ProxyServer, ProxyServices, Reporter, RouteRule, SlotId, TokenBucket,
    TunnelConnector, TunnelHandle, TunnelLimits, TunnelServer, client_tls_config,
};
use aos_sandbox::linux_sys::{adopt_worker_fds, recv_with_fds, set_nonblocking, worker_lockdown};
use aos_sandbox::seccomp::{
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, build_x86_64_gateway_worker_filter,
};
use aos_sandbox::world_net::HOST_ADDR;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use zeroize::Zeroizing;

/// Exit codes. `agentd` treats any exit it did not ask for as a failed gateway.
const EXIT_OK: i32 = 0;
const EXIT_USAGE: i32 = 2;
const EXIT_LOCKDOWN: i32 = 3;
const EXIT_PROTOCOL: i32 = 4;

pub fn run() -> i32 {
    let (mut self_test, mut unlisted) = (false, SECCOMP_RET_ERRNO | libc::EPERM as u32);
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--self-test" => self_test = true,
            // For tests: a syscall missing from the allowlist must not go unnoticed.
            "--kill-on-unlisted-syscall" => unlisted = SECCOMP_RET_KILL_PROCESS,
            _ => return EXIT_USAGE,
        }
    }
    // The runtime needs syscalls the allowlist lacks (`epoll_create1`, `eventfd2`).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build();
    let Ok(rt) = rt else {
        return EXIT_LOCKDOWN;
    };
    if worker_lockdown(&build_x86_64_gateway_worker_filter(unlisted), false).is_err() {
        return EXIT_LOCKDOWN;
    }
    // A gateway has no input besides its control socket.
    let Some((control, _)) = adopt_worker_fds() else {
        return EXIT_PROTOCOL;
    };
    let done = rt.block_on(async {
        let stream = unix_stream(control.into())?;
        if self_test {
            let probes = FromGateway::Probes(crate::selftest::probes(stream.as_raw_fd()));
            return write_all(&stream, &encode(&probes)?).await;
        }
        serve(stream).await
    });
    if done.is_ok() { EXIT_OK } else { EXIT_PROTOCOL }
}

fn unix_stream(fd: OwnedFd) -> io::Result<UnixStream> {
    set_nonblocking(fd.as_raw_fd())?;
    UnixStream::from_std(fd.into())
}

/// Serve until `agentd` closes the channel, or until a drain is complete.
async fn serve(stream: UnixStream) -> io::Result<()> {
    let mut control = Reader::new(&stream);
    let (config, listeners) = match control.next().await? {
        None => return Ok(()),
        Some((ToGateway::Config(c), fds)) if fds.len() == c.listeners() => (c, fds),
        Some(_) => {
            return Err(protocol(
                "the first message must be Config with its listeners",
            ));
        }
    };
    let (events_tx, events) = mpsc::channel(MAX_EVENTS);
    let (connects_tx, connects) = mpsc::unbounded_channel();
    let broker = Arc::new(Broker {
        connects: connects_tx,
        http: Arc::new(Semaphore::new(MAX_CONNECTS)),
        tunnels: Arc::new(Semaphore::new(MAX_CONNECTS)),
        asking: Arc::new(Semaphore::new(MAX_CONNECTS)),
        rate: Mutex::new(TokenBucket::new(CONNECT_RATE.0, CONNECT_RATE.1)),
        waiting: Mutex::default(),
    });
    let servers = Servers::start(*config, listeners, &broker, events_tx)?;
    write_all(&stream, &encode(&FromGateway::Ready)?).await?;

    // Reading and writing go on independently: `agentd` may be slow to read audit events while
    // its answers keep coming. The writer ends when the servers have ended and every event is out.
    tokio::select! {
        r = read_control(&mut control, &broker, &servers) => r,
        r = write_control(&stream, connects, events) => r,
    }
}

/// What the gateway serves: HTTP routes, TLS and TCP routes with DNS, or both.
struct Servers {
    proxy: Option<L1ProxyHandle>,
    tunnels: Option<TunnelHandle>,
}

impl Servers {
    /// `listeners` are those of [`GatewayConfig::listeners`].
    fn start(
        config: GatewayConfig,
        listeners: Vec<OwnedFd>,
        broker: &Arc<Broker>,
        events: mpsc::Sender<aos_gw::GatewayEvent>,
    ) -> io::Result<Self> {
        let limits = config.policy().map_err(io::Error::other)?.limits;
        // Only the servers may keep this: the events end when both have ended.
        let audit = Arc::new(Reporter::new(events, &limits));
        for l in &listeners {
            set_nonblocking(l.as_raw_fd())?;
        }
        let mut listeners = listeners.into_iter();
        let mut next = || {
            listeners
                .next()
                .ok_or_else(|| protocol("a listener is missing"))
        };
        let http = (!config.routes.is_empty()).then(&mut next).transpose()?;
        let tunnels = if config.tls_routes.is_empty() && config.tcp_routes.is_empty() {
            None
        } else {
            let mut tcp = || TcpListener::from_std(next()?.into());
            let server = TunnelServer {
                dns: tcp()?,
                tls: tls_ports(&config.tls_routes)
                    .into_iter()
                    .map(|port| Ok((port, tcp()?)))
                    .collect::<io::Result<_>>()?,
                tls_routes: config.tls_routes.clone(),
                address: HOST_ADDR.octets(),
                tcp: (config.tcp_routes.iter())
                    .map(|_| tcp())
                    .collect::<io::Result<_>>()?,
                tcp_routes: config.tcp_routes.clone(),
                connector: Arc::clone(broker) as _,
                audit: Arc::clone(&audit),
                limits: TunnelLimits::default(),
            };
            Some(server.spawn())
        };
        let proxy = http
            .map(|l| start_proxy(config, l, Arc::clone(broker), audit))
            .transpose()?;
        Ok(Self { proxy, tunnels })
    }

    fn drain(&self) {
        if let Some(p) = &self.proxy {
            p.drain();
        }
        if let Some(t) = &self.tunnels {
            t.drain();
        }
    }
}

fn start_proxy(
    config: GatewayConfig,
    listener: OwnedFd,
    broker: Arc<Broker>,
    audit: Arc<Reporter>,
) -> io::Result<L1ProxyHandle> {
    let listener = if config.routes_over_tcp {
        // As it is: there is no `setsockopt` and no `getsockname` here, and an `ioctl` neither.
        GatewayListener::Tcp(TcpListener::from_std(listener.into())?, None)
    } else {
        GatewayListener::Uds(UnixListener::from_std(listener.into())?)
    };
    let registry = EpochFenceRegistry::new(config.epoch);
    let slot = SlotId::new("gateway").map_err(io::Error::other)?;
    let key = BindingKey::new(slot, config.world_id, config.epoch);
    let policy = config.policy().map_err(io::Error::other)?;
    registry
        .register(key.clone(), policy)
        .map_err(io::Error::other)?;
    let services = ProxyServices {
        connector: broker,
        tls: client_tls_config(config.extra_ca_pem.as_deref().map(str::as_bytes))
            .map_err(io::Error::other)?,
        audit,
    };
    L1ProxyServer::spawn(listener, &key, &registry, services).map_err(io::Error::other)
}

async fn read_control(
    control: &mut Reader<'_>,
    broker: &Broker,
    servers: &Servers,
) -> io::Result<()> {
    while let Some((msg, mut fds)) = control.next().await? {
        match msg {
            ToGateway::Connected { req_id } => {
                let fd = fds.pop().ok_or_else(|| protocol("no connection"))?;
                broker.answer(req_id, Ok(fd))?;
            }
            ToGateway::Failed { req_id, kind } => broker.answer(req_id, Err(kind))?,
            ToGateway::Drain => servers.drain(),
            ToGateway::Config(_) => return Err(protocol("a second Config")),
        }
    }
    Ok(())
}

async fn write_control(
    stream: &UnixStream,
    mut connects: mpsc::UnboundedReceiver<FromGateway>,
    mut events: mpsc::Receiver<aos_gw::GatewayEvent>,
) -> io::Result<()> {
    let mut batch = Vec::new();
    loop {
        tokio::select! {
            biased;
            Some(msg) = connects.recv() => write_all(stream, &encode(&msg)?).await?,
            n = events.recv_many(&mut batch, MAX_EVENTS) => {
                if n == 0 {
                    return Ok(());
                }
                for frame in encode_events(std::mem::take(&mut batch))? {
                    write_all(stream, &frame).await?;
                }
            }
        }
    }
}

async fn write_all(stream: &UnixStream, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        stream.writable().await?;
        match stream.try_write(bytes) {
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn protocol(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Reads frames and the fds that come with them. Every read is a `recvmsg`, because a plain
/// `read` of the byte that carries an fd would make the kernel drop the fd.
struct Reader<'a> {
    stream: &'a UnixStream,
    frames: FrameBuf,
    fds: VecDeque<OwnedFd>,
    chunk: Zeroizing<Vec<u8>>,
}

impl<'a> Reader<'a> {
    fn new(stream: &'a UnixStream) -> Self {
        Self {
            stream,
            frames: FrameBuf::default(),
            fds: VecDeque::new(),
            chunk: Zeroizing::new(vec![0; 16 * 1024]),
        }
    }

    /// The next message with its fds. `None` at a clean end.
    async fn next(&mut self) -> io::Result<Option<(ToGateway, Vec<OwnedFd>)>> {
        loop {
            if let Some(msg) = self.frames.next(MAX_TO_GATEWAY_FRAME)? {
                let fds = match msg {
                    // The first message, and nothing else is sent before it is answered.
                    ToGateway::Config(_) => self.fds.drain(..).collect(),
                    ToGateway::Connected { .. } => self.fds.pop_front().into_iter().collect(),
                    ToGateway::Failed { .. } | ToGateway::Drain => Vec::new(),
                };
                return Ok(Some((msg, fds)));
            }
            self.stream.readable().await?;
            let (stream, chunk) = (self.stream, &mut self.chunk);
            match stream.try_io(Interest::READABLE, || {
                recv_with_fds(stream.as_raw_fd(), chunk)
            }) {
                Ok((0, _)) => return Ok(None),
                Ok((n, fds)) => {
                    self.frames.push(&self.chunk[..n]);
                    self.fds.extend(fds);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// Asks `agentd` for upstream connections, for all kinds of routes.
///
/// `agentd` ends a gateway that asks for too many at once or too fast, so the guest must not be
/// able to make this one do that. Neither limit depends on whether the client still waits.
struct Broker {
    /// Holds at most [`MAX_CONNECTS`] messages, because each needs a place in `asking`.
    connects: mpsc::UnboundedSender<FromGateway>,
    /// Places for open connections, taken before the question is sent. Separate, so that long
    /// downloads over TLS and TCP routes do not keep HTTP requests out.
    http: Arc<Semaphore>,
    tunnels: Arc<Semaphore>,
    /// Questions without an answer.
    asking: Arc<Semaphore>,
    rate: Mutex<TokenBucket>,
    waiting: Mutex<Waiting>,
}

/// A question to `agentd`: who waits for the answer, the place for the connection and that for
/// the question itself.
type Asked = (
    oneshot::Sender<ConnectResult>,
    OwnedSemaphorePermit,
    OwnedSemaphorePermit,
);

#[derive(Default)]
struct Waiting {
    last_id: u32,
    by_id: HashMap<u32, Asked>,
}

impl Broker {
    /// `name` as in [`FromGateway::Connect`].
    fn ask(
        &self,
        route: RouteIndex,
        name: Option<&str>,
    ) -> Result<oneshot::Receiver<ConnectResult>, ConnectFailure> {
        let places = match route {
            RouteIndex::Http(_) => &self.http,
            RouteIndex::Tls(_) | RouteIndex::Tcp(_) => &self.tunnels,
        };
        let take = |s: &Arc<Semaphore>| Arc::clone(s).try_acquire_owned();
        let place = take(places).map_err(|_| ConnectFailure::Busy)?;
        let asking = take(&self.asking).map_err(|_| ConnectFailure::Busy)?;
        // Last: a request that fails for want of a place must not use up the rate as well.
        let mut rate = self.rate.lock().unwrap_or_else(PoisonError::into_inner);
        if !rate.take() {
            return Err(ConnectFailure::Busy);
        }
        drop(rate);
        let (tx, rx) = oneshot::channel();
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        // `agentd` answers every request, but not in order, so after a wrap an old one may still
        // be waiting.
        let mut req_id = waiting.last_id.wrapping_add(1);
        while waiting.by_id.contains_key(&req_id) {
            req_id = req_id.wrapping_add(1);
        }
        waiting.last_id = req_id;
        waiting.by_id.insert(req_id, (tx, place, asking));
        drop(waiting);
        let name = name.map(Into::into);
        let connect = FromGateway::Connect {
            req_id,
            route,
            name,
        };
        let _ = self.connects.send(connect);
        Ok(rx)
    }

    fn answer(&self, req_id: u32, answer: Result<OwnedFd, ConnectFailure>) -> io::Result<()> {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        let (tx, place, asking) = waiting
            .by_id
            .remove(&req_id)
            .ok_or_else(|| protocol("answer to a request that is not waiting"))?;
        drop((waiting, asking));
        let answer = answer.and_then(|fd| {
            let stream = upstream(fd).map_err(|_| ConnectFailure::Connect)?;
            Ok(Box::new(Held {
                stream,
                _place: place,
            }) as Box<dyn Io>)
        });
        // If the request is gone, this drops the connection and returns the place.
        let _ = tx.send(answer);
        Ok(())
    }

    async fn connected(&self, route: RouteIndex, name: Option<&str>) -> ConnectResult {
        // The sender is only dropped with the whole gateway.
        self.ask(route, name)?
            .await
            .unwrap_or(Err(ConnectFailure::Connect))
    }
}

/// Routes are far fewer than this. `agentd` would refuse such an index.
fn index(route: usize) -> u32 {
    u32::try_from(route).unwrap_or(u32::MAX)
}

fn upstream(fd: OwnedFd) -> io::Result<TcpStream> {
    set_nonblocking(fd.as_raw_fd())?;
    TcpStream::from_std(fd.into())
}

impl Connector for Broker {
    fn connect<'a>(
        &'a self,
        route: usize,
        _rule: &'a RouteRule,
    ) -> Pin<Box<dyn Future<Output = ConnectResult> + Send + 'a>> {
        Box::pin(self.connected(RouteIndex::Http(index(route)), None))
    }
}

impl TunnelConnector for Broker {
    fn connect<'a>(
        &'a self,
        route: RouteIndex,
        name: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = ConnectResult> + Send + 'a>> {
        Box::pin(self.connected(route, name))
    }
}

/// An upstream connection and its place. The fields drop in this order: first the connection
/// closes, then its place is free.
struct Held {
    stream: TcpStream,
    _place: OwnedSemaphorePermit,
}

impl Io for Held {
    fn unconfirmed(&self) -> bool {
        self.stream.unconfirmed()
    }
}

impl AsyncRead for Held {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Held {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn broker() -> (Broker, mpsc::UnboundedReceiver<FromGateway>) {
        let (connects, asked) = mpsc::unbounded_channel();
        let places = || Arc::new(Semaphore::new(MAX_CONNECTS));
        let broker = Broker {
            connects,
            http: places(),
            tunnels: places(),
            asking: places(),
            rate: Mutex::new(TokenBucket::new(CONNECT_RATE.0, CONNECT_RATE.1)),
            waiting: Mutex::default(),
        };
        (broker, asked)
    }

    fn drain(asked: &mut mpsc::UnboundedReceiver<FromGateway>) -> Vec<u32> {
        let mut ids = Vec::new();
        while let Ok(FromGateway::Connect { req_id, .. }) = asked.try_recv() {
            ids.push(req_id);
        }
        ids
    }

    /// Clients that ask while there is no place must not keep others out once there is.
    #[tokio::test]
    async fn a_request_without_a_place_does_not_use_up_the_rate() {
        let (b, mut asked) = broker();
        let mut sent = 0;
        // 192 requests are within the 200 that may come at once.
        for _ in 0..3 {
            for _ in 0..MAX_CONNECTS {
                assert!(b.ask(RouteIndex::Tls(0), None).is_ok());
            }
            for i in 0..1000 {
                let route = [RouteIndex::Tcp(0), RouteIndex::Http(0)][i % 2];
                assert!(matches!(b.ask(route, None), Err(ConnectFailure::Busy)));
            }
            let ids = drain(&mut asked);
            assert_eq!(ids.len(), MAX_CONNECTS);
            sent += ids.len();
            for id in ids {
                b.answer(id, Err(ConnectFailure::Dns)).unwrap();
            }
        }
        // Then the rate is what ends it, for both kinds together, and nobody is asked any more.
        while let Ok(_waiting) = b.ask(RouteIndex::Http(0), None) {
            for id in drain(&mut asked) {
                b.answer(id, Err(ConnectFailure::Dns)).unwrap();
            }
            sent += 1;
        }
        assert!((200..230).contains(&sent), "{sent}");
        assert!(matches!(
            b.ask(RouteIndex::Tls(0), None),
            Err(ConnectFailure::Busy)
        ));
        assert!(drain(&mut asked).is_empty());
    }

    #[tokio::test]
    async fn open_connections_of_one_kind_leave_room_for_the_other() {
        let (b, mut asked) = broker();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut open = Vec::new();
        for _ in 0..MAX_CONNECTS {
            let waiting = b.ask(RouteIndex::Tls(0), None).unwrap();
            let id = drain(&mut asked)[0];
            let s = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            b.answer(id, Ok(s.into())).unwrap();
            open.push(waiting.await.unwrap().ok().unwrap());
        }
        assert!(matches!(
            b.ask(RouteIndex::Tls(0), None),
            Err(ConnectFailure::Busy)
        ));
        let http: Vec<_> = (0..MAX_CONNECTS)
            .map(|_| b.ask(RouteIndex::Http(0), None).unwrap())
            .collect();
        // Whoever asked is gone, but the questions are not answered.
        drop(http);
        assert!(matches!(
            b.ask(RouteIndex::Http(0), None),
            Err(ConnectFailure::Busy)
        ));
        open.pop();
        // A place for the connection, but none for the question.
        assert!(matches!(
            b.ask(RouteIndex::Tls(0), None),
            Err(ConnectFailure::Busy)
        ));
        b.answer(drain(&mut asked)[0], Err(ConnectFailure::Dns))
            .unwrap();
        assert!(b.ask(RouteIndex::Tls(0), None).is_ok());
    }
}

//! The control channel's worker side, and the proxy behind it.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use aos_gw::control::{
    FrameBuf, FromGateway, GatewayConfig, MAX_CONNECTS, MAX_EVENTS, MAX_TO_GATEWAY_FRAME,
    ToGateway, encode, encode_events,
};
use aos_gw::{
    BindingKey, ConnectFailure, ConnectResult, Connector, EpochFenceRegistry, GatewayListener, Io,
    L1ProxyHandle, L1ProxyServer, ProxyServices, RouteRule, SlotId, client_tls_config,
};
use aos_sandbox::linux_sys::{adopt_worker_fds, recv_with_fds, set_nonblocking, worker_lockdown};
use aos_sandbox::seccomp::{
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, build_x86_64_gateway_worker_filter,
};
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::{TcpStream, UnixListener, UnixStream};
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
    let (config, listener) = match control.next().await? {
        None => return Ok(()),
        Some((ToGateway::Config(c), Some(fd))) => (c, fd),
        Some(_) => return Err(protocol("the first message must be Config with a listener")),
    };
    let (events_tx, events) = mpsc::channel(MAX_EVENTS);
    let (connects_tx, connects) = mpsc::unbounded_channel();
    let broker = Arc::new(Broker {
        connects: connects_tx,
        places: Arc::new(Semaphore::new(MAX_CONNECTS)),
        waiting: Mutex::default(),
    });
    let proxy = start_proxy(*config, listener, Arc::clone(&broker), events_tx)?;
    write_all(&stream, &encode(&FromGateway::Ready)?).await?;

    // Reading and writing go on independently: `agentd` may be slow to read audit events while
    // its answers keep coming. The writer ends when the proxy has ended and every event is out.
    tokio::select! {
        r = read_control(&mut control, &broker, &proxy) => r,
        r = write_control(&stream, connects, events) => r,
    }
}

fn start_proxy(
    config: GatewayConfig,
    listener: OwnedFd,
    broker: Arc<Broker>,
    audit: mpsc::Sender<aos_gw::GatewayEvent>,
) -> io::Result<L1ProxyHandle> {
    set_nonblocking(listener.as_raw_fd())?;
    let listener = GatewayListener::Uds(UnixListener::from_std(listener.into())?);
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
    proxy: &L1ProxyHandle,
) -> io::Result<()> {
    while let Some(msg) = control.next().await? {
        match msg {
            (ToGateway::Connected { req_id }, Some(fd)) => broker.answer(req_id, Ok(fd))?,
            (ToGateway::Failed { req_id, kind }, None) => broker.answer(req_id, Err(kind))?,
            (ToGateway::Drain, None) => proxy.drain(),
            _ => return Err(protocol("unexpected message")),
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

    /// The next message, with an fd if it is one that carries one. `None` at a clean end.
    async fn next(&mut self) -> io::Result<Option<(ToGateway, Option<OwnedFd>)>> {
        loop {
            if let Some(msg) = self.frames.next(MAX_TO_GATEWAY_FRAME)? {
                let fd = match msg {
                    ToGateway::Config(_) | ToGateway::Connected { .. } => self.fds.pop_front(),
                    ToGateway::Failed { .. } | ToGateway::Drain => None,
                };
                return Ok(Some((msg, fd)));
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

/// Asks `agentd` for upstream connections.
///
/// A place among the [`MAX_CONNECTS`] is taken before the question is sent and is returned only
/// when `agentd` has refused, or when the connection it handed over is closed. It does not
/// depend on whether the client still waits: otherwise a client that keeps asking and leaving
/// would make this gateway exceed what `agentd` tolerates.
struct Broker {
    /// Holds at most [`MAX_CONNECTS`] messages, because each needs a place.
    connects: mpsc::UnboundedSender<FromGateway>,
    places: Arc<Semaphore>,
    waiting: Mutex<Waiting>,
}

#[derive(Default)]
struct Waiting {
    last_id: u32,
    by_id: HashMap<u32, (oneshot::Sender<ConnectResult>, OwnedSemaphorePermit)>,
}

impl Broker {
    fn ask(&self, route: usize) -> Result<oneshot::Receiver<ConnectResult>, ConnectFailure> {
        let place = Arc::clone(&self.places)
            .try_acquire_owned()
            .map_err(|_| ConnectFailure::Busy)?;
        let route = u32::try_from(route).map_err(|_| ConnectFailure::Connect)?;
        let (tx, rx) = oneshot::channel();
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        // `agentd` answers every request, but not in order, so after a wrap an old one may still
        // be waiting.
        let mut req_id = waiting.last_id.wrapping_add(1);
        while waiting.by_id.contains_key(&req_id) {
            req_id = req_id.wrapping_add(1);
        }
        waiting.last_id = req_id;
        waiting.by_id.insert(req_id, (tx, place));
        drop(waiting);
        let _ = self.connects.send(FromGateway::Connect { req_id, route });
        Ok(rx)
    }

    fn answer(&self, req_id: u32, answer: Result<OwnedFd, ConnectFailure>) -> io::Result<()> {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        let (tx, place) = waiting
            .by_id
            .remove(&req_id)
            .ok_or_else(|| protocol("answer to a request that is not waiting"))?;
        drop(waiting);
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
        Box::pin(async move {
            // The sender is only dropped with the whole gateway.
            self.ask(route)?
                .await
                .unwrap_or(Err(ConnectFailure::Connect))
        })
    }
}

/// An upstream connection and its place. The fields drop in this order: first the connection
/// closes, then its place is free.
struct Held {
    stream: TcpStream,
    _place: OwnedSemaphorePermit,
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

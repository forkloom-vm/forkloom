//! Live tests of `aos-gw-worker` in its real sandbox (R-023 design, sections 4, 5 and 10). Root
//! only. The test plays `agentd`: it holds the control channel and opens the connections.
//!
//! Needs the static worker: `cargo build -p aos-gw-worker --release --target
//! x86_64-unknown-linux-musl`, or `FORKLOOM_GATEWAY_WORKER=<path>`. As root, a missing worker
//! fails the test instead of skipping it. Except for the self-test, the worker runs with
//! `--kill-on-unlisted-syscall`, so a syscall missing from the allowlist fails the test too.

#![cfg(target_os = "linux")]

#[path = "../../aos-gw/tests/common/mod.rs"]
mod tls;

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use aos_gw::control::{
    CredentialConfig, FrameBuf, FromGateway, GatewayConfig, MAX_CONNECTS, MAX_FROM_GATEWAY_FRAME,
    MAX_TOTAL_SECRET_BYTES, RouteConfig, ToGateway, encode,
};
use aos_gw::{AllowedMethod, AuditOutcome, ConnectFailure, GatewayEvent};
use aos_sandbox::gateway_worker::{DEFAULT_GATEWAY_MEMORY_MAX, GatewayWorker, GatewayWorkerConfig};
use aos_sandbox::linux_sys::{self, ChildExit, WorkerLaunchPlan, send_with_fd};
use aos_sandbox::{DEFAULT_CGROUP_SLICE_ROOT, DEFAULT_USERNS_HOST_BASE};
use aos_types::{EpochId, WorldId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const SOON: Duration = Duration::from_secs(10);
const SECRET: &str = "sk-live-worker-0123456789abcdef";

fn worker_bin() -> PathBuf {
    std::env::var_os("FORKLOOM_GATEWAY_WORKER")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/x86_64-unknown-linux-musl/release/aos-gw-worker")
        })
}

fn can_run() -> bool {
    if !cfg!(target_arch = "x86_64") || linux_sys::current_euid_egid().0 != 0 {
        eprintln!("skipping gateway worker test: needs root on x86_64");
        return false;
    }
    let bin = worker_bin();
    assert!(
        bin.is_file(),
        "root run without the gateway worker at {}",
        bin.display()
    );
    true
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + SOON;
    while !ok() {
        assert!(Instant::now() < end, "waited too long for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Directories of one test, removed at its end.
struct Scratch {
    dir: PathBuf,
    cfg: GatewayWorkerConfig,
}

impl Scratch {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("forkloom-gw-{tag}-{pid}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = GatewayWorkerConfig {
            worker_bin: worker_bin(),
            cgroup_root: Path::new(DEFAULT_CGROUP_SLICE_ROOT).join(format!("test-gw-{tag}-{pid}")),
            epoch: 5,
            cgroup_name: "g-test".into(),
            memory_max: DEFAULT_GATEWAY_MEMORY_MAX,
            spawn_timeout: Duration::from_secs(5),
            stop_timeout: Duration::from_secs(5),
        };
        Self { dir, cfg }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
        let _ = fs::remove_dir(
            self.cfg
                .cgroup_root
                .join(format!("epoch-{}", self.cfg.epoch)),
        );
        let _ = fs::remove_dir(&self.cfg.cgroup_root);
    }
}

fn config(credentials: &[(&str, &str)]) -> GatewayConfig {
    GatewayConfig {
        world_id: WorldId::random(),
        epoch: EpochId::FIRST,
        routes: credentials
            .iter()
            .enumerate()
            .map(|(i, (prefix, secret))| RouteConfig {
                host: "api.test".into(),
                port: 443,
                path_prefix: (*prefix).into(),
                methods: vec![AllowedMethod::Get, AllowedMethod::Post],
                credential: Some(CredentialConfig {
                    label: format!("c{i}"),
                    header: None,
                    value: Zeroizing::new((*secret).to_owned()),
                }),
            })
            .collect(),
        extra_ca_pem: Some(String::from_utf8(tls::CA.to_vec()).unwrap()),
    }
}

/// A running gateway, seen from `agentd`. `worker` comes before `scratch`, so that its cgroup is
/// gone before the directories above it are removed.
struct Gateway {
    worker: GatewayWorker,
    control: UnixStream,
    socket: PathBuf,
    /// Everything the gateway says, in order; ends with the channel.
    says: mpsc::Receiver<FromGateway>,
    _scratch: Scratch,
}

impl Gateway {
    fn spawn(tag: &str, config: GatewayConfig) -> Self {
        let scratch = Scratch::new(tag);
        let socket = scratch.dir.join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let mut worker =
            GatewayWorker::spawn(&scratch.cfg, &["--kill-on-unlisted-syscall"]).unwrap();
        let control = UnixStream::from(worker.take_control().unwrap());
        let frame = encode(&ToGateway::Config(Box::new(config))).unwrap();
        send_with_fd(control.as_raw_fd(), &frame, listener.as_raw_fd()).unwrap();
        let (tx, says) = mpsc::channel();
        let mut reader = control.try_clone().unwrap();
        std::thread::spawn(move || {
            let (mut frames, mut chunk) = (FrameBuf::default(), vec![0; 65536]);
            while let Ok(n @ 1..) = reader.read(&mut chunk) {
                frames.push(&chunk[..n]);
                while let Some(m) = frames.next(MAX_FROM_GATEWAY_FRAME).unwrap() {
                    let _ = tx.send(m);
                }
            }
        });
        Self {
            worker,
            control,
            socket,
            says,
            _scratch: scratch,
        }
    }

    fn ready(tag: &str, config: GatewayConfig) -> Self {
        let mut gw = Self::spawn(tag, config);
        assert!(matches!(gw.hear(), FromGateway::Ready));
        gw
    }

    fn hear(&mut self) -> FromGateway {
        match self.says.recv_timeout(SOON) {
            Ok(m) => m,
            Err(e) => panic!("{e}; worker: {:?}", self.worker.wait_exit(Duration::ZERO)),
        }
    }

    fn hear_connect(&mut self) -> (u32, u32) {
        match self.hear() {
            FromGateway::Connect { req_id, route } => (req_id, route),
            other => panic!("expected Connect, got {other:?}"),
        }
    }

    fn hear_event(&mut self) -> GatewayEvent {
        match self.hear() {
            FromGateway::Audit { mut events } if events.len() == 1 => events.remove(0),
            other => panic!("expected one event, got {other:?}"),
        }
    }

    fn tell(&self, msg: &ToGateway) {
        (&self.control).write_all(&encode(msg).unwrap()).unwrap();
    }

    fn connected(&self, req_id: u32, to: SocketAddr) {
        let upstream = TcpStream::connect(to).unwrap();
        upstream.set_nodelay(true).unwrap();
        upstream.set_nonblocking(true).unwrap();
        let frame = encode(&ToGateway::Connected { req_id }).unwrap();
        send_with_fd(self.control.as_raw_fd(), &frame, upstream.as_raw_fd()).unwrap();
    }

    fn send(&self, request: &str) -> UnixStream {
        let mut s = UnixStream::connect(&self.socket).unwrap();
        s.set_read_timeout(Some(SOON)).unwrap();
        s.write_all(request.as_bytes()).unwrap();
        s
    }

    fn exits_with(&mut self, code: i32) {
        assert_eq!(
            self.worker.wait_exit(SOON).unwrap(),
            Some(ChildExit::Exited(code))
        );
    }

    fn cgroup_file(&self, name: &str) -> String {
        fs::read_to_string(self.worker.cgroup().join(name)).unwrap()
    }
}

fn get(path: &str) -> String {
    format!("GET /api.test{path} HTTP/1.1\r\nhost: gw\r\nconnection: close\r\n\r\n")
}

fn read_all(mut s: UnixStream) -> String {
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

/// HTTPS server that chooses its behaviour by the end of the request path.
struct Upstream {
    addr: SocketAddr,
    /// Connections open now, and requests seen so far.
    open: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    _rt: tokio::runtime::Runtime,
}

impl Upstream {
    fn start() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let l = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = l.local_addr().unwrap();
        let (open, requests) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (o, r) = (Arc::clone(&open), Arc::clone(&requests));
        rt.spawn(async move {
            let tls = tls::acceptor(tls::GOOD);
            while let Ok((tcp, _)) = l.accept().await {
                let (o, r, tls) = (Arc::clone(&o), Arc::clone(&r), tls.clone());
                tokio::spawn(async move {
                    o.fetch_add(1, Ordering::SeqCst);
                    if let Ok(s) = tls.accept(tcp).await {
                        let _ = answer(s, &r).await;
                    }
                    o.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            addr,
            open,
            requests,
            _rt: rt,
        }
    }

    fn all_closed(&self) {
        until("the upstream connections to close", || {
            self.open.load(Ordering::SeqCst) == 0
        });
    }
}

async fn answer(
    mut s: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    requests: &AtomicUsize,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        if s.read_buf(&mut head).await? == 0 {
            return Ok(());
        }
    }
    requests.fetch_add(1, Ordering::SeqCst);
    let head = String::from_utf8_lossy(&head);
    let path = head.split(' ').nth(1).unwrap_or("");
    if path.ends_with("/never-reads") {
        std::future::pending::<()>().await;
    } else if path.ends_with("/big") {
        let len = 15 * 1024 * 1024;
        s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n").as_bytes())
            .await?;
        s.write_all(&vec![b'z'; len]).await?;
        s.flush().await?;
    } else if path.ends_with("/stream") {
        let start = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n7d0\r\n";
        s.write_all(format!("{start}{}\r\n", "x".repeat(2000)).as_bytes())
            .await?;
        s.flush().await?;
        let mut b = [0; 1];
        while s.read(&mut b).await? > 0 {}
    } else if path.ends_with("/finish") {
        tokio::time::sleep(Duration::from_millis(500)).await;
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\ndone")
            .await?;
    } else {
        // What the gateway really sent: the credential must be there, but never come back.
        let ok = head.contains(&format!("authorization: Bearer {SECRET}\r\n"));
        s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n{ok:<5}").as_bytes())
            .await?;
    }
    s.shutdown().await
}

#[test]
fn the_sandbox_refuses_what_a_compromised_gateway_would_try() {
    if !can_run() {
        return;
    }
    let scratch = Scratch::new("probe");
    let mut worker = GatewayWorker::spawn(&scratch.cfg, &["--self-test"]).unwrap();
    let mut control = UnixStream::from(worker.take_control().unwrap());
    let mut wire = Vec::new();
    control.read_to_end(&mut wire).unwrap();
    let mut frames = FrameBuf::default();
    frames.push(&wire);
    let Some(FromGateway::Probes(probes)) = frames.next(MAX_FROM_GATEWAY_FRAME).unwrap() else {
        panic!("no probes; worker: {:?}", worker.wait_exit(SOON));
    };
    let probes: BTreeMap<String, String> = probes.into_iter().collect();
    assert_eq!(probes.len(), 24, "{probes:?}");
    for (name, result) in &probes {
        assert_eq!(result, "errno 1", "probe {name:?}; all: {probes:?}");
    }
    assert_eq!(worker.wait_exit(SOON).unwrap(), Some(ChildExit::Exited(0)));
}

#[test]
fn a_request_goes_through_and_the_process_is_isolated() {
    if !can_run() {
        return;
    }
    let up = Upstream::start();
    let mut gw = Gateway::ready("request", config(&[("/", SECRET)]));

    let pid = gw.worker.pid();
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let field = |name: &str| {
        let line = status.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        line.split_whitespace().next().unwrap().to_owned()
    };
    let uid: u32 = field("Uid:").parse().unwrap();
    assert!(
        uid >= DEFAULT_USERNS_HOST_BASE && uid.is_multiple_of(65536),
        "runs as host uid {uid}"
    );
    for caps in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        assert_eq!(field(caps), "0000000000000000", "{caps}");
    }
    assert_eq!(
        (field("NoNewPrivs:"), field("Seccomp:")),
        ("1".into(), "2".into())
    );
    for ns in ["user", "mnt", "pid", "net", "ipc", "uts"] {
        let of = |p: &str| fs::read_link(format!("/proc/{p}/ns/{ns}")).unwrap();
        assert_ne!(of(&pid.to_string()), of("self"), "{ns} namespace");
    }
    let dev = fs::read_to_string(format!("/proc/{pid}/net/dev")).unwrap();
    assert_eq!(dev.lines().count(), 3, "only a loopback device: {dev}");
    assert_eq!(gw.cgroup_file("pids.max").trim(), "1");
    assert_eq!(gw.cgroup_file("memory.swap.max").trim(), "0");
    assert_eq!(
        gw.cgroup_file("memory.max").trim(),
        DEFAULT_GATEWAY_MEMORY_MAX.to_string()
    );

    let client = gw.send(&get("/v1/x?q=1"));
    let (req_id, route) = gw.hear_connect();
    assert_eq!(route, 0);
    gw.connected(req_id, up.addr);
    let resp = read_all(client);
    assert!(
        resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("true "),
        "{resp}"
    );
    let ev = gw.hear_event();
    assert_eq!(
        (ev.path.as_str(), ev.outcome, ev.bytes_out),
        ("/v1/x", AuditOutcome::Allowed, 5)
    );
    up.all_closed();

    // `agentd` goes away, with a stream still running.
    let client = gw.send(&get("/stream"));
    let (req_id, _) = gw.hear_connect();
    gw.connected(req_id, up.addr);
    (&client).read_exact(&mut [0; 64]).unwrap();
    gw.control.shutdown(std::net::Shutdown::Both).unwrap();
    gw.exits_with(0);
    up.all_closed();
}

/// `CreateWorld` runs on a pool thread that ends when it is idle.
#[test]
fn the_gateway_outlives_the_thread_that_started_it() {
    if !can_run() {
        return;
    }
    let up = Upstream::start();
    let mut gw = std::thread::spawn(|| Gateway::ready("thread", config(&[("/", SECRET)])))
        .join()
        .unwrap();
    assert_eq!(
        gw.worker.wait_exit(Duration::from_millis(300)).unwrap(),
        None
    );
    let client = gw.send(&get("/"));
    let (req_id, _) = gw.hear_connect();
    gw.connected(req_id, up.addr);
    assert!(read_all(client).ends_with("true "));
}

/// The other way out for a child whose parent dies: before `execve` it only has the sync pipe.
#[test]
fn a_child_that_never_gets_the_go_signal_exits_when_the_pipe_closes() {
    if !can_run() {
        return;
    }
    let scratch = Scratch::new("sync");
    let cgroup = scratch.cfg.cgroup_root.join("epoch-5");
    fs::create_dir_all(&cgroup).unwrap();
    let cg = linux_sys::open_dir_nofollow_cloexec(&cgroup).unwrap();
    let bin = linux_sys::clone_detached_mount(&worker_bin().canonicalize().unwrap(), true).unwrap();
    let filter = aos_sandbox::seccomp::build_x86_64_baseline_filter();
    let mut plan =
        WorkerLaunchPlan::new("aos-gw-worker", bin.as_raw_fd(), Vec::new(), &[], filter).unwrap();
    plan.die_with_parent_thread = false;
    let (_ours, theirs) = linux_sys::create_cloexec_socketpair().unwrap();
    let (sync_rd, sync_wr) = linux_sys::create_cloexec_pipe().unwrap();
    let (_err_rd, err_wr) = linux_sys::create_cloexec_pipe().unwrap();
    let sync = (sync_rd.as_raw_fd(), sync_wr.as_raw_fd());
    let pid = linux_sys::spawn_worker_child(
        &plan,
        cg.as_raw_fd(),
        theirs.as_raw_fd(),
        None,
        sync,
        err_wr.as_raw_fd(),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        linux_sys::wait_child(pid, true).unwrap(),
        None,
        "it waits for the signal"
    );
    drop(sync_wr);
    let end = Instant::now() + Duration::from_secs(3);
    let mut exit = None;
    while exit.is_none() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
        exit = linux_sys::wait_child(pid, true).unwrap();
    }
    if exit.is_none() {
        linux_sys::kill_pid_sigkill(pid).unwrap();
        linux_sys::wait_child(pid, false).unwrap();
    }
    assert!(
        matches!(exit, Some(ChildExit::Exited(c)) if c != 0),
        "{exit:?}"
    );
}

#[test]
fn drain_finishes_the_running_request_then_the_process_exits() {
    if !can_run() {
        return;
    }
    let up = Upstream::start();
    let mut gw = Gateway::ready("drain", config(&[("/", SECRET)]));
    let client = gw.send(&get("/finish"));
    let (req_id, _) = gw.hear_connect();
    gw.connected(req_id, up.addr);
    until("the request", || up.requests.load(Ordering::SeqCst) == 1);
    gw.tell(&ToGateway::Drain);
    assert!(read_all(client).ends_with("done"));
    assert_eq!(gw.hear_event().outcome, AuditOutcome::Allowed);
    gw.exits_with(0);
    assert!(UnixStream::connect(&gw.socket).is_err());
}

#[test]
fn clients_that_ask_and_leave_cannot_make_the_gateway_exceed_its_connects() {
    if !can_run() {
        return;
    }
    let up = Upstream::start();
    let mut gw = Gateway::ready("abandon", config(&[("/", SECRET)]));
    // `agentd` does not answer. Three rounds of clients ask and leave.
    let (mut waiting, mut events) = (Vec::new(), 0);
    for _ in 0..3 {
        let clients: Vec<UnixStream> = (0..40).map(|_| gw.send(&get("/"))).collect();
        std::thread::sleep(Duration::from_millis(200));
        drop(clients);
        std::thread::sleep(Duration::from_millis(200));
    }
    let mut take = |gw: &Gateway, waiting: &mut Vec<u32>| {
        while let Ok(m) = gw.says.recv_timeout(Duration::from_millis(300)) {
            match m {
                FromGateway::Connect { req_id, .. } => waiting.push(req_id),
                FromGateway::Audit { events: e } => {
                    for ev in &e {
                        let ok = matches!(
                            ev.outcome,
                            AuditOutcome::ClientAborted | AuditOutcome::LimitExceeded
                        );
                        assert!(ok, "{ev:?}");
                    }
                    events += e.len();
                }
                other => panic!("{other:?}"),
            }
        }
    };
    take(&gw, &mut waiting);
    assert_eq!(waiting.len(), MAX_CONNECTS);
    let mut ids = waiting.clone();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), MAX_CONNECTS, "a request id was used twice");

    // Late answers of both kinds. The connections nobody waits for are closed, unused.
    let (late, refused) = waiting.split_at(10);
    for &id in late {
        gw.connected(id, up.addr);
    }
    for &req_id in refused {
        gw.tell(&ToGateway::Failed {
            req_id,
            kind: ConnectFailure::Busy,
        });
    }
    up.all_closed();
    assert_eq!(up.requests.load(Ordering::SeqCst), 0);
    take(&gw, &mut Vec::new());
    assert_eq!(events, 120, "one event for each request");

    // Every place has come back.
    let clients: Vec<UnixStream> = (0..MAX_CONNECTS).map(|_| gw.send(&get("/"))).collect();
    for _ in 0..MAX_CONNECTS {
        let (req_id, _) = gw.hear_connect();
        gw.tell(&ToGateway::Failed {
            req_id,
            kind: ConnectFailure::Dns,
        });
    }
    for c in clients {
        assert!(read_all(c).starts_with("HTTP/1.1 502"));
    }
}

#[test]
fn a_control_channel_that_makes_no_sense_ends_the_gateway() {
    if !can_run() {
        return;
    }
    let good = || config(&[("/", SECRET)]);
    Gateway::spawn("noroute", config(&[])).exits_with(4);
    let mut gw = Gateway::ready("unasked", good());
    gw.tell(&ToGateway::Failed {
        req_id: 1,
        kind: ConnectFailure::Busy,
    });
    gw.exits_with(4);
    let mut gw = Gateway::ready("twice", good());
    gw.tell(&ToGateway::Config(Box::new(good())));
    gw.exits_with(4);
    let mut gw = Gateway::ready("huge", good());
    (&gw.control).write_all(&u32::MAX.to_be_bytes()).unwrap();
    gw.exits_with(4);
}

/// The most memory a client can make the gateway use: every connection taken, the whole budget
/// for request bodies stuck behind upstreams that do not read, responses stuck behind clients
/// that do not read, and the largest legal set of secrets in their longest encodings.
#[test]
fn full_load_with_the_largest_secrets_fits_into_the_memory_limit() {
    if !can_run() {
        return;
    }
    let up = Upstream::start();
    // Characters that every URL encoding expands.
    let symbols = b"!#$%&*+/=?@^";
    let n = MAX_TOTAL_SECRET_BYTES / 4096;
    let mut x = 7u32;
    let secrets: Vec<String> = (0..n)
        .map(|_| {
            let mut next = || {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                char::from(symbols[(x >> 16) as usize % symbols.len()])
            };
            (0..4096).map(|_| next()).collect()
        })
        .collect();
    let prefixes: Vec<String> = (0..n).map(|i| format!("/p{i}")).collect();
    let credentials: Vec<(&str, &str)> = prefixes
        .iter()
        .zip(&secrets)
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let mut gw = Gateway::ready("memory", config(&credentials));

    let body = "b".repeat(500_000);
    let half = MAX_CONNECTS / 2;
    let mut clients = Vec::new();
    for i in 0..MAX_CONNECTS {
        let client = if i < half {
            let len = body.len();
            gw.send(&format!("POST /api.test/p{}/never-reads HTTP/1.1\r\nhost: gw\r\ncontent-length: {len}\r\n\r\n{body}", i % n))
        } else {
            gw.send(&get(&format!("/p{}/big", i % n)))
        };
        clients.push(client);
        let (req_id, _) = gw.hear_connect();
        gw.connected(req_id, up.addr);
    }
    until("every request", || {
        up.requests.load(Ordering::SeqCst) == MAX_CONNECTS
    });
    std::thread::sleep(Duration::from_secs(1));
    let events = gw.cgroup_file("memory.events");
    for name in ["max", "oom", "oom_kill"] {
        assert!(
            events.lines().any(|l| l == format!("{name} 0")),
            "not enough memory: {events}"
        );
    }

    // Now the big responses all move at once.
    let readers: Vec<_> = clients
        .drain(half..)
        .map(|mut c| {
            std::thread::spawn(move || std::io::copy(&mut c, &mut std::io::sink()).unwrap())
        })
        .collect();
    for r in readers {
        assert!(r.join().unwrap() > 15 * 1024 * 1024);
    }
    let events = gw.cgroup_file("memory.events");
    assert!(
        events.lines().any(|l| l == "max 0"),
        "not enough memory: {events}"
    );
    drop(clients);
    assert_eq!(gw.worker.wait_exit(Duration::ZERO).unwrap(), None);
}

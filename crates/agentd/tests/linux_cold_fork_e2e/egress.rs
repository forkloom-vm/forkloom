//! Egress of real Firecracker worlds (R-023 design, section 10, G24): the guest's forwarder, the
//! gateway in its sandbox, and a local HTTPS upstream. Needs what the other Firecracker tests
//! here need and the static `aos-gw-worker` (or `FORKLOOM_GATEWAY_WORKER`).
//!
//! agentd runs in a mount namespace of its own, where `api.test`, `other.test`, `raw.test` and
//! `inner.test` lead to the loopback, `meta.test` to the metadata address and every other name to
//! a server that never answers. Its operator approved the first three, and the first for `alice`,
//! with one of its two credentials.

#[path = "namespace.rs"]
mod namespace;
#[path = "../../../aos-gw/tests/common/mod.rs"]
mod tls;
#[path = "tunnel.rs"]
mod tunnel;

use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const SECRET: &str = "sk-e2e-0123456789abcdef-only-the-gateway";
/// Values of `egress_state` in the CLI's JSON.
const ACTIVE: u64 = 1;
const FAILED: u64 = 2;

/// Bytes of the long answer.
const LONG: usize = 200_000;

/// An HTTPS server: `/stream` sends a line every 50 ms until the client goes away, `/lines` 200 of
/// them, `/long` [`LONG`] times `z`, `/stuck` as much as a gateway takes, without reading what
/// comes after the head, anything else answers `hello`.
struct Upstream {
    addr: SocketAddr,
    heads: Arc<Mutex<Vec<String>>>,
    conns: Arc<Mutex<Vec<Arc<Conn>>>>,
    /// The most connections there were at once.
    most: Arc<AtomicUsize>,
    /// All connections there ever were.
    total: Arc<AtomicUsize>,
    runtime: Option<tokio::runtime::Runtime>,
}

struct Conn {
    sock: std::net::TcpStream,
    /// The request is read, and the client has nothing more to say.
    asked: AtomicBool,
}

impl Conn {
    /// Whether the client has closed it. The kernel knows before the task that serves it does.
    fn left(&self) -> bool {
        let quiet = |e: std::io::Error| e.kind() == std::io::ErrorKind::WouldBlock;
        self.asked.load(Ordering::SeqCst) && !self.sock.peek(&mut [0]).is_err_and(quiet)
    }
}

impl Upstream {
    fn start() -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let heads = Arc::<Mutex<Vec<String>>>::default();
        let conns = Arc::<Mutex<Vec<Arc<Conn>>>>::default();
        let most = Arc::<AtomicUsize>::default();
        let total = Arc::<AtomicUsize>::default();
        let (h, c, m, t) = (heads.clone(), conns.clone(), most.clone(), total.clone());
        runtime.spawn(async move {
            let acceptor = tls::acceptor(tls::GOOD);
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                t.fetch_add(1, Ordering::SeqCst);
                let sock = sock.into_std().unwrap();
                let conn = Arc::new(Conn {
                    sock: sock.try_clone().unwrap(),
                    asked: AtomicBool::new(false),
                });
                let sock = tokio::net::TcpStream::from_std(sock).unwrap();
                {
                    let mut conns = c.lock().unwrap();
                    conns.push(conn.clone());
                    let now = conns.iter().filter(|c| !c.left()).count();
                    m.fetch_max(now, Ordering::SeqCst);
                }
                let (acceptor, heads, conns) = (acceptor.clone(), h.clone(), c.clone());
                tokio::spawn(async move {
                    let _ = answer(acceptor, sock, &heads, &conn.asked).await;
                    conns.lock().unwrap().retain(|c| !Arc::ptr_eq(c, &conn));
                });
            }
        });
        Self {
            addr,
            heads,
            conns,
            most,
            total,
            runtime: Some(runtime),
        }
    }

    fn open(&self) -> usize {
        self.conns.lock().unwrap().len()
    }

    /// `name:port`, as in the guest's URLs.
    fn target(&self, name: &str) -> String {
        format!("{name}:{}", self.addr.port())
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        // Asynchronous tests may not wait for it.
        self.runtime.take().unwrap().shutdown_background();
    }
}

async fn answer(
    acceptor: tokio_rustls::TlsAcceptor,
    sock: tokio::net::TcpStream,
    heads: &Mutex<Vec<String>>,
    asked: &AtomicBool,
) -> std::io::Result<()> {
    let mut sock = acceptor.accept(sock).await?;
    let (mut head, mut buf) = (Vec::new(), [0; 1024]);
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
    }
    asked.store(true, Ordering::SeqCst);
    let head = String::from_utf8(head).unwrap();
    let lines = match head.split(' ').nth(1) {
        Some("/stream") => usize::MAX,
        Some("/lines") => 200,
        _ => 0,
    };
    let body = match head.split(' ').nth(1) {
        Some("/long") => "z".repeat(LONG),
        _ => "hello\n".to_owned(),
    };
    let stuck = head.starts_with("POST /stuck ");
    heads.lock().unwrap().push(head);
    if stuck {
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16000000\r\n\r\n")
            .await?;
        sock.write_all(&vec![7; 16_000_000]).await?;
    }
    if lines == 0 {
        let len = body.len();
        let res = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n{body}");
        sock.write_all(res.as_bytes()).await?;
        return sock.shutdown().await;
    }
    sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await?;
    let (mut rd, mut wr) = tokio::io::split(sock);
    let send = async {
        for _ in 0..lines {
            wr.write_all(b"5\r\ntick\n\r\n").await?;
            wr.flush().await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        wr.write_all(b"0\r\n\r\n").await?;
        wr.shutdown().await
    };
    let mut one = [0];
    tokio::select! {
        r = send => r,
        _ = rd.read(&mut one) => Ok(()),
    }
}

/// agentd with gateways, an Alpine frame for worlds of `driver` and the upstream.
struct Rig {
    // Dropped first: agentd and its gateways go before the upstream.
    h: E2eHarness,
    up: Upstream,
    aos: PathBuf,
    driver: &'static str,
    /// Whose worlds the methods below are about; `e2e` where nothing else is said.
    owner: String,
    /// A block frame for Firecracker, else a tree.
    block: String,
    flags: Vec<String>,
    worker: PathBuf,
    /// Takes the queries for unknown names and never answers.
    dead_dns: UdpSocket,
    /// Where `raw.test` is; served by the tests that use it.
    raw: std::net::TcpListener,
}

impl Rig {
    fn new() -> Option<Self> {
        Self::with(firecracker_flags()?)
    }

    fn with(flags: Vec<String>) -> Option<Self> {
        Some(Self::start(E2eHarness::new()?, flags, "firecracker"))
    }

    fn start(mut h: E2eHarness, mut flags: Vec<String>, driver: &'static str) -> Self {
        let built = std::env::var_os("FORKLOOM_GATEWAY_WORKER").map_or_else(
            || {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../target/x86_64-unknown-linux-musl/release/aos-gw-worker")
            },
            PathBuf::from,
        );
        // A copy, which a test may replace.
        let worker = h.base_dir.join("aos-gw-worker");
        fs::copy(&built, &worker).unwrap_or_else(|e| panic!("{}: {e}", built.display()));

        let up = Upstream::start();
        let (hosts, resolv) = (h.base_dir.join("hosts"), h.base_dir.join("resolv.conf"));
        let dead_dns = (1..255)
            .find_map(|i| UdpSocket::bind((format!("127.9.9.{i}"), 53)).ok())
            .expect("a free loopback address");
        let raw = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // agentd asks for names as they are, which is with a dot at the end.
        let names = "127.0.0.1 api.test. other.test. raw.test. inner.test.\n\
                     169.254.169.254 meta.test.\n";
        fs::write(&hosts, names).unwrap();
        let ns = dead_dns.local_addr().unwrap().ip();
        fs::write(
            &resolv,
            format!("nameserver {ns}\noptions timeout:20 attempts:2\n"),
        )
        .unwrap();
        let script = format!(
            "set -e; mount --bind {} /etc/hosts; mount --bind {} /etc/resolv.conf; exec \"$@\"",
            hosts.display(),
            resolv.display()
        );
        h.agentd_wrapper
            .extend(["unshare", "-m", "sh", "-c", &script, "sh"].map(str::to_owned));

        let (ca, config) = (h.base_dir.join("ca.pem"), h.base_dir.join("gateway.json"));
        fs::write(&ca, tls::CA).unwrap();
        let json = serde_json::json!({
            "credentials": {
                "key": {
                    "kind": "bearer", "value": SECRET, "host": "api.test", "port": up.addr.port(),
                },
                "key2": {
                    "kind": "bearer", "value": "for-somebody-else", "host": "api.test",
                    "port": up.addr.port(),
                },
            },
            "private_upstreams": [
                up.target("api.test"),
                up.target("other.test"),
                format!("raw.test:{}", raw.local_addr().unwrap().port()),
            ],
            "owners": {"alice": {"upstreams": [up.target("api.test")], "credentials": ["key"]}},
            "extra_ca_file": ca,
        });
        fs::write(&config, json.to_string()).unwrap();
        for f in [&ca, &config] {
            fs::set_permissions(f, PermissionsExt::from_mode(0o600)).unwrap();
        }
        for (flag, path) in [
            ("--gateway-worker-bin", &worker),
            ("--gateway-config", &config),
        ] {
            flags.extend([flag.to_owned(), path.to_str().unwrap().to_owned()]);
        }
        let (aos, block) = match driver {
            "firecracker" => {
                let (aos, _, block) = start_with_block_frame(&mut h, &flags);
                (aos, block)
            }
            _ => {
                let args: Vec<&str> = flags.iter().map(String::as_str).collect();
                h.start_agentd_with(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")), &args);
                (build_aos(), String::new())
            }
        };
        Self {
            h,
            up,
            aos,
            driver,
            owner: "e2e".to_owned(),
            block,
            flags,
            worker,
            dead_dns,
            raw,
        }
    }

    fn run(&self, args: &[&str]) -> (bool, String, String) {
        run_aos_as(&self.owner, &self.aos, &self.h.sock_path, args)
    }

    /// The tree frame of the image in the directory that the variable `layout` names.
    fn import(&self, layout: &str) -> String {
        let layout = std::env::var(layout).unwrap_or_else(|_| panic!("needs {layout}"));
        let (ok, out, err) = self.run(&["--json", "frame", "import-oci", &layout]);
        assert!(ok, "import-oci: {err}");
        json_of(&out)["frame_id"].as_str().unwrap().to_owned()
    }

    /// The same as a block frame of `mib` MiB.
    fn import_block(&self, layout: &str, mib: &str) -> String {
        let tree = self.import(layout);
        let args = ["--json", "frame", "materialize-block", &tree];
        let (ok, out, err) = self.run(&[&args[..], &["--disk-size-mib", mib]].concat());
        assert!(ok, "materialize-block: {err}");
        json_of(&out)["frame_id"].as_str().unwrap().to_owned()
    }

    fn route(&self, name: &str, credential: &str) -> serde_json::Value {
        serde_json::json!({
            "host": name, "port": self.up.addr.port(), "methods": ["GET"], "credential": credential,
        })
    }

    fn try_create(
        &self,
        base: &str,
        routes: &[serde_json::Value],
        tls: &[String],
    ) -> Result<(String, String), String> {
        let file = self.h.base_dir.join("egress.json");
        fs::write(&file, serde_json::to_string(routes).unwrap()).unwrap();
        let args = [
            "--json",
            "world",
            "create",
            "--base",
            base,
            "--driver",
            self.driver,
        ];
        let mut args = args.to_vec();
        if !routes.is_empty() {
            args.extend(["--egress-file", file.to_str().unwrap()]);
        }
        args.extend(tls.iter().flat_map(|name| ["--allow-tls", name]));
        let (ok, out, err) = self.run(&args);
        if !ok {
            return Err(err);
        }
        let w = json_of(&out);
        let fence = w["fencing_token"].as_u64().unwrap().to_string();
        Ok((w["world_id"].as_str().unwrap().to_owned(), fence))
    }

    fn create(&self, base: &str, routes: &[serde_json::Value]) -> (String, String) {
        self.create_with(base, routes, &[])
    }

    fn create_with(
        &self,
        base: &str,
        routes: &[serde_json::Value],
        tls: &[String],
    ) -> (String, String) {
        self.try_create(base, routes, tls)
            .unwrap_or_else(|e| panic!("create: {e}\n{}", self.log()))
    }

    fn log(&self) -> String {
        fs::read_to_string(self.h.base_dir.join("agentd.log")).unwrap_or_default()
    }

    fn sh(&self, (wid, fence): &(String, String), script: &str) -> String {
        stdout_of(&fc_exec(&self.aos, &self.h, wid, fence, &[], script))
    }

    fn detach(&self, (wid, fence): &(String, String), script: &str) {
        let args = [
            "world", "exec", wid, "--fence", fence, "--detach", "--", "sh", "-c", script,
        ];
        let (ok, _, err) = self.run(&args);
        assert!(ok, "detach: {err}");
    }

    fn url(&self, name: &str, path: &str) -> String {
        format!("http://127.0.0.1:19080/{}{path}", self.up.target(name))
    }

    /// Body of one request from the world, or what wget says about its failure.
    fn get(&self, w: &(String, String), name: &str) -> String {
        self.sh(
            w,
            &format!("wget -T 20 -qO- {} 2>&1", self.url(name, "/ok")),
        )
    }

    fn state(&self, (wid, _): &(String, String)) -> u64 {
        let (ok, out, err) = self.run(&["--json", "world", "get", wid]);
        assert!(ok, "{err}");
        json_of(&out)["egress_state"].as_u64().unwrap()
    }

    fn destroy(&self, (wid, fence): &(String, String)) {
        let args = ["world", "destroy", wid, "--fence", fence];
        let (ok, _, err) = self.run(&args);
        assert!(ok, "destroy: {err}");
    }

    fn gateway_cgroup(&self, (wid, _): &(String, String)) -> PathBuf {
        self.h.cgroup_root.join(format!("epoch-1/g-{wid}"))
    }

    /// Path as agentd sees it.
    fn inside(&self, path: &Path) -> PathBuf {
        let pid = self.h.daemon.as_ref().unwrap().id();
        PathBuf::from(format!("/proc/{pid}/root{}", path.display()))
    }

    /// Nothing of any world is left.
    fn assert_nothing_left(&self, what: &str) {
        let none = Vec::<String>::new();
        let mut cgroups = dir_entries(&self.h.cgroup_root.join("epoch-1"));
        cgroups.retain(|n| n.starts_with("w-") || n.starts_with("g-"));
        assert_eq!(cgroups, none, "{what}");
        assert_eq!(dir_entries(&self.h.pool_dir.join("worlds")), none, "{what}");
        for dir in ["audit", "audit-keys"] {
            assert_eq!(
                dir_entries(&self.h.meta_dir.join(dir)),
                none,
                "{what}: {dir}"
            );
        }
        let jail = self.inside(&self.h.base_dir.join("run/jail"));
        for dir in ["firecracker", "netns"] {
            assert_eq!(dir_entries(&jail.join(dir)), none, "{what}: {dir}");
        }
    }
}

/// Files below `places` that contain `needle`, in whatever is around it.
fn files_with(needle: &str, places: &[PathBuf]) -> Vec<String> {
    let out = Command::new("grep")
        .args(["-rlazF", "--", needle])
        .args(places)
        .output()
        .unwrap();
    // 1: not found.
    assert!(matches!(out.status.code(), Some(0 | 1)), "{out:?}");
    let files = String::from_utf8(out.stdout).unwrap();
    files.lines().map(str::to_owned).collect()
}

#[test]
fn live_egress_keeps_the_secret_out_of_the_world_and_is_not_part_of_a_snapshot() {
    let Some(rig) = Rig::new() else { return };
    let bearer = format!("authorization: bearer {SECRET}");
    let last_head = || rig.up.heads.lock().unwrap().last().unwrap().to_lowercase();
    let w = rig.create(&rig.block, &[rig.route("api.test", "key")]);
    assert_eq!(rig.state(&w), ACTIVE);
    assert_eq!(rig.get(&w, "api.test"), "hello\n", "{}", rig.log());
    assert!(last_head().starts_with("get /ok ") && last_head().contains(&bearer));

    // The stream has no end, so these lines arrived while it ran.
    let stream = format!("wget -qO- {}", rig.url("api.test", "/stream"));
    assert_eq!(
        rig.sh(&w, &format!("{stream} | head -n 3")),
        "tick\n".repeat(3)
    );
    wait_until("the upstream connection to end", 20, || rig.up.open() == 0);

    // A Checkpoint cuts the requests it finds, and the world can send new ones.
    rig.detach(&w, &format!("{stream} > /tmp/s; echo cut > /tmp/s.end"));
    wait_until("the stream", 20, || rig.up.open() == 1);
    let marker = "in-the-memory-of-the-guest-only";
    rig.sh(&w, &format!("echo {marker} > /dev/fl-m"));
    let frame = checkpoint_as(&rig.aos, &rig.h, &w.0, &w.1, "durable");
    wait_until("the stream to be cut", 30, || {
        rig.sh(&w, "cat /tmp/s.end 2>/dev/null") == "cut\n"
    });
    wait_until("the upstream connection to end", 20, || rig.up.open() == 0);
    assert_eq!(rig.get(&w, "api.test"), "hello\n");
    assert_eq!(rig.state(&w), ACTIVE);

    // Neither the guest's memory and disk nor what agentd stores and prints has the secret.
    let pool = rig.h.pool_dir.clone();
    let found = files_with(marker, std::slice::from_ref(&pool));
    assert!(found.iter().any(|f| f.ends_with("mem.img")), "{found:?}");
    let places = [
        pool,
        rig.h.meta_dir.clone(),
        rig.h.base_dir.join("agentd.log"),
    ];
    assert_eq!(files_with(SECRET, &places), Vec::<String>::new());

    // Clones have the egress they were created with, or none.
    let none = create_fc_world(&rig.aos, &rig.h, &frame, "600000");
    assert_eq!(rig.state(&none), 0);
    assert!(!rig.gateway_cgroup(&none).exists());
    let said = rig.get(&none, "api.test");
    assert!(said.starts_with("wget: "), "{said}");
    let other = rig.create(&frame, &[rig.route("other.test", "")]);
    assert_eq!(rig.get(&other, "other.test"), "hello\n");
    assert!(!last_head().contains("authorization"), "{}", last_head());
    let said = rig.get(&other, "api.test");
    assert!(said.contains(" 403 "), "{said}");
    assert_eq!(rig.get(&w, "api.test"), "hello\n");

    for w in [&none, &other, &w] {
        rig.destroy(w);
    }
    rig.assert_nothing_left("after the last world");
}

#[test]
fn live_egress_connections_without_end_are_limited_and_given_back() {
    let Some(rig) = Rig::new() else { return };
    let routes = [rig.route("api.test", "key")];
    let w = rig.create(&rig.block, &routes);
    let threads = |w: &(String, String)| -> usize {
        let n = rig.sh(w, "sed -n 's/^Threads:[^0-9]*//p' /proc/1/status");
        n.trim().parse().unwrap()
    };
    let idle = threads(&w);

    // 400 clients that connect and say nothing: 64 are held, the others turned away.
    rig.detach(
        &w,
        "mkfifo /tmp/f; exec 3<>/tmp/f; i=0; while [ $i -lt 400 ]; do \
         nc 127.0.0.1 19080 <&3 >/dev/null & i=$((i+1)); done; echo all > /tmp/all; wait",
    );
    wait_until("400 clients", 30, || {
        rig.sh(&w, "cat /tmp/all 2>/dev/null") == "all\n"
    });
    wait_until("64 connections", 20, || threads(&w) == idle + 2 * 64);
    let frame = checkpoint_as(&rig.aos, &rig.h, &w.0, &w.1, "durable");
    let clone = rig.create(&frame, &routes);
    for w in [&w, &clone] {
        wait_until("the threads to end", 30, || threads(w) == idle);
        assert_eq!(rig.get(w, "api.test"), "hello\n");
    }
    rig.destroy(&clone);

    // Clients that ask for a stream and leave, faster than their connections can end.
    let ask = format!(
        "i=0; while [ $i -lt 320 ]; do wget -qO- {} 2>/dev/null | head -n 1 & \
         i=$((i+1)); [ $((i % 80)) = 0 ] && wait; done; wait",
        rig.url("api.test", "/stream")
    );
    let ticks = rig.sh(&w, &ask).lines().count();
    assert!(ticks >= 64, "only {ticks} streams");
    wait_until("the upstream connections to end", 30, || rig.up.open() == 0);
    let most = rig.up.most.load(Ordering::SeqCst);
    assert!(most <= 64, "{most} upstream connections at once");
    assert_eq!(ooms(&rig.gateway_cgroup(&w)), (0, 0));
    assert_eq!(rig.state(&w), ACTIVE, "{}", rig.log());
    wait_until("a request", 20, || rig.get(&w, "api.test") == "hello\n");
}

#[test]
fn live_egress_gateways_die_alone_and_with_agentd() {
    let Some(mut rig) = Rig::new() else { return };
    let routes = [rig.route("api.test", "key")];
    let worlds: Vec<_> = (0..3).map(|_| rig.create(&rig.block, &routes)).collect();
    let [lost, a, b] = &worlds[..] else {
        unreachable!()
    };

    fs::write(rig.gateway_cgroup(lost).join("cgroup.kill"), "1").unwrap();
    wait_until("the loss to be noticed", 20, || rig.state(lost) == FAILED);
    assert_eq!(rig.sh(lost, "echo alive"), "alive\n");
    let said = rig.get(lost, "api.test");
    assert!(said.starts_with("wget: "), "{said}");
    assert_eq!(rig.get(a, "api.test"), "hello\n");
    assert_eq!(rig.state(a), ACTIVE);

    // agentd is killed while two gateways work. Nobody tells them, and they still end, before
    // the next agentd starts.
    for w in [a, b] {
        rig.detach(
            w,
            &format!("wget -qO /dev/null {}", rig.url("api.test", "/stream")),
        );
    }
    wait_until("two streams", 20, || rig.up.open() == 2);
    let gateways = [rig.gateway_cgroup(a), rig.gateway_cgroup(b)];
    let alive = |cgroup: &PathBuf| {
        let procs = cgroup.join("cgroup.procs");
        !fs::read_to_string(procs).unwrap().trim().is_empty()
    };
    assert!(gateways.iter().all(alive));
    let audit = rig.h.meta_dir.join("audit");
    assert_eq!(dir_entries(&audit).len(), 3);
    fs::create_dir(audit.join("not-a-world")).unwrap();
    let mut daemon = rig.h.daemon.take().unwrap();
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    wait_until("the gateways to exit", 30, || !gateways.iter().any(alive));
    wait_until("the upstream connections to end", 20, || rig.up.open() == 0);

    let args: Vec<&str> = rig.flags.iter().map(String::as_str).collect();
    let agentd_bin = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    rig.h.start_agentd_with(&agentd_bin, &args);
    assert!(!rig.h.cgroup_root.join("epoch-1").exists());
    assert_eq!(dir_entries(&audit), ["not-a-world"]);
    assert_eq!(
        dir_entries(&rig.h.meta_dir.join("audit-keys")),
        Vec::<String>::new()
    );
    assert_eq!(rig.state(a), 0, "a lost world has no gateway");
    let w = rig.create(&rig.block, &routes);
    assert_eq!(rig.get(&w, "api.test"), "hello\n");
}

#[test]
fn live_egress_a_dead_name_server_holds_up_no_world_operation() {
    let Some(mut rig) = Rig::new() else { return };
    // More worlds than there are resolver threads, and no owner has more than two of these.
    let hang = serde_json::json!({"host": "hang.test", "methods": ["GET"]});
    let owner = |i: usize| ["e2e", "b", "c", "d", "e"][i % 5].to_owned();
    let mut blocks = vec![rig.block.clone()];
    for i in 1..5 {
        rig.owner = owner(i);
        blocks.push(rig.import_block("FORKLOOM_OCI_ALPINE_DIR", "128"));
    }
    let mut worlds = Vec::new();
    for i in 0..9 {
        rig.owner = owner(i);
        worlds.push(rig.create(&blocks[i % 5], std::slice::from_ref(&hang)));
    }
    let ask = "while :; do wget -qO- http://127.0.0.1:19080/hang.test/ >/dev/null 2>&1; done";
    for (i, w) in worlds.iter().enumerate() {
        rig.owner = owner(i);
        rig.detach(
            w,
            &format!("for i in 1 2 3 4; do {{ {ask}; }} & done; wait"),
        );
    }
    rig.owner = owner(0);
    // Eight queries at once, one per thread, are all there can be.
    rig.dead_dns
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    for _ in 0..8 {
        rig.dead_dns.recv(&mut [0; 512]).expect("a query");
    }

    let new = rig.create(&rig.block, &[rig.route("api.test", "key")]);
    assert_eq!(rig.sh(&new, "echo runs"), "runs\n");
    let frame = checkpoint_as(&rig.aos, &rig.h, &worlds[0].0, &worlds[0].1, "durable");
    let clone = rig.create(&frame, std::slice::from_ref(&hang));
    assert_eq!(rig.sh(&clone, "echo runs"), "runs\n");
    for w in [&new, &clone] {
        assert_eq!(rig.state(w), ACTIVE, "{}", rig.log());
        rig.destroy(w);
    }
    for (i, w) in worlds.iter().enumerate() {
        rig.owner = owner(i);
        assert_eq!(rig.state(w), ACTIVE, "{}", rig.log());
        rig.destroy(w);
    }
    rig.assert_nothing_left("after the last world");
}

#[test]
fn live_egress_a_world_that_does_not_start_leaves_nothing() {
    let Some(rig) = Rig::new() else { return };
    let routes = [rig.route("api.test", "key")];

    // The gateway ends before it is ready.
    let (real, broken) = (
        rig.worker.with_extension("real"),
        rig.worker.with_extension("broken"),
    );
    fs::rename(&rig.worker, &real).unwrap();
    fs::copy("/bin/false", &broken).unwrap();
    fs::rename(&broken, &rig.worker).unwrap();
    let err = rig.try_create(&rig.block, &routes, &[]).unwrap_err();
    assert!(err.contains("egress_gateway"), "{err}");
    rig.assert_nothing_left("after a gateway that did not start");
    fs::rename(&real, &rig.worker).unwrap();

    // The gateway runs, the VM does not come up.
    let epoch = rig.h.cgroup_root.join("epoch-1");
    let err = std::thread::scope(|s| {
        let create = s.spawn(|| rig.try_create(&rig.block, &routes, &[]));
        let mut vm = None;
        wait_until("the VM's process", 30, || {
            vm = dir_entries(&epoch).into_iter().find(|n| {
                let procs = fs::read_to_string(epoch.join(n).join("cgroup.procs"));
                n.starts_with("w-") && procs.is_ok_and(|p| !p.trim().is_empty())
            });
            vm.is_some()
        });
        let vm = vm.unwrap();
        let gateway = epoch.join(vm.replacen('w', "g", 1)).join("cgroup.procs");
        assert!(!fs::read_to_string(gateway).unwrap().trim().is_empty());
        fs::write(epoch.join(&vm).join("cgroup.kill"), "1").unwrap();
        create.join().unwrap().unwrap_err()
    });
    assert!(!err.contains("egress_gateway"), "{err}");
    rig.assert_nothing_left("after a VM that did not start");

    let w = rig.create(&rig.block, &routes);
    assert_eq!(rig.get(&w, "api.test"), "hello\n");
}

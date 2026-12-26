//! Egress of worlds as clients see it (R-023 design, sections 3 and 6; R-040 design, section 4). No
//! VM boots here: a stub driver starts the gateway the way the real one does, and the test speaks to the
//! gateway in the guest's place.
//!
//! Tests with a gateway need root and the static worker: `cargo build -p aos-gw-worker --release
//! --target x86_64-unknown-linux-musl`, or `FORKLOOM_GATEWAY_WORKER=<path>`. As root, a missing
//! worker fails them instead of skipping them.

#[path = "../../../aos-gw/tests/common/mod.rs"]
mod tls;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::{Duration, Instant};

use agentd::egress::{Egress, EgressSettings};
use agentd::proto::{EgressRoute, EgressState, TcpRoute, TlsRoute};
use aos_gw::{AuditOutcome, AuditStore};
use aos_sandbox::egress::{EgressGuard, EgressListeners, NetListeners};
use aos_types::EpochId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const SOON: Duration = Duration::from_secs(10);
const SECRET: &str = "sk-control-plane-0123456789abcdef";

fn worker_bin() -> Option<PathBuf> {
    if !cfg!(target_arch = "x86_64") || aos_sandbox::linux_sys::current_euid_egid().0 != 0 {
        eprintln!("skipped: gateways need root on x86_64");
        return None;
    }
    let built = "../../target/x86_64-unknown-linux-musl/release/aos-gw-worker";
    let bin = std::env::var_os("FORKLOOM_GATEWAY_WORKER").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join(built),
        Into::into,
    );
    assert!(
        bin.is_file(),
        "root run without the gateway worker at {}",
        bin.display()
    );
    Some(bin)
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + SOON;
    while !ok() {
        assert!(Instant::now() < end, "waited too long for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Starts the gateway on a socket of the test's, then the in-memory world.
#[derive(Default)]
struct GatewayVm {
    vm: FirecrackerStub,
    dir: PathBuf,
    gateways: Mutex<HashMap<WorldId, Box<dyn EgressGuard>>>,
    /// Fail once the gateway runs, as a VM that does not boot would.
    fail_boot: AtomicBool,
    /// Worlds have a network, and where the first TLS port or TCP route of each is served.
    net: AtomicBool,
    first: Mutex<HashMap<WorldId, SocketAddr>>,
}

impl SandboxBackend for GatewayVm {
    fn enabled_drivers(&self) -> Vec<String> {
        self.vm.enabled_drivers()
    }
    fn network(&self, _driver: DriverKind) -> Result<(), String> {
        let net = self.net.load(Ordering::SeqCst);
        net.then_some(()).ok_or("no --fc-net".into())
    }
    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<(), BackendError> {
        let id = spec.world_id;
        let gateway = spec.egress.as_ref().map(|egress| {
            let http = egress
                .serves_http()
                .then(|| UnixListener::bind(self.dir.join(id.to_string())).unwrap());
            let tcp = || TcpListener::bind("127.0.0.1:0").unwrap();
            let tls: Vec<_> = egress.tls_ports().iter().map(|_| tcp()).collect();
            let routes: Vec<_> = egress.tcp().iter().map(|_| tcp()).collect();
            let first = tls.iter().chain(&routes).next();
            let first = first.map(|l| (id, l.local_addr().unwrap()));
            self.first.lock().unwrap().extend(first);
            let listeners = EgressListeners {
                http: http.map(Into::into),
                net: first.map(|_| NetListeners {
                    dns: tcp().into(),
                    tls: tls.into_iter().map(Into::into).collect(),
                    tcp: routes.into_iter().map(Into::into).collect(),
                }),
            };
            let runtime = tokio::runtime::Handle::current();
            // The gateway must outlive the thread that starts it.
            std::thread::scope(|s| {
                let start = || {
                    let _in = runtime.enter();
                    egress.launch(listeners)
                };
                s.spawn(start).join().unwrap()
            })
        });
        let gateway = gateway
            .transpose()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        if self.fail_boot.load(Ordering::SeqCst) {
            // Dropping the gateway stops it.
            return Err(BackendError::Internal("injected boot failure".into()));
        }
        self.gateways
            .lock()
            .unwrap()
            .extend(gateway.map(|g| (id, g)));
        self.vm.spawn_world(spec)
    }
    fn exec(
        &self,
        world_id: WorldId,
        req: SandboxExecRequest,
        tx: tokio::sync::mpsc::Sender<SandboxOutputChunk>,
    ) -> Result<SandboxExecResult, BackendError> {
        self.vm.exec(world_id, req, tx)
    }
    fn freeze_and_sync(&self, world_id: WorldId, sync: bool) -> Result<bool, BackendError> {
        self.vm.freeze_and_sync(world_id, sync)
    }
    fn unfreeze(&self, world_id: WorldId) -> Result<(), BackendError> {
        self.vm.unfreeze(world_id)
    }
    fn destroy_world(&self, world_id: WorldId) -> Result<(), BackendError> {
        if let Some(mut g) = self.gateways.lock().unwrap().remove(&world_id) {
            g.stop().unwrap();
        }
        self.vm.destroy_world(world_id)
    }
}

fn route(host: &str, credential: &str) -> EgressRoute {
    EgressRoute {
        host: host.into(),
        methods: vec!["GET".into()],
        credential: credential.into(),
        ..Default::default()
    }
}

fn with_egress(disk: &str, key: &str, egress: Vec<EgressRoute>) -> CreateWorldRequest {
    CreateWorldRequest {
        driver: DriverKind::Firecracker as i32,
        egress,
        ..keyed_create(disk, key)
    }
}

#[allow(clippy::result_large_err)]
async fn create(
    svc: &AgentdService,
    req: &CreateWorldRequest,
) -> Result<proto::WorldInfo, tonic::Status> {
    let res = svc.create_world(Request::new(req.clone())).await?;
    Ok(res.into_inner().world.unwrap())
}

#[track_caller]
fn assert_refused(err: &tonic::Status, grpc: tonic::Code, code: ErrorCode, says: &str) {
    assert_eq!(
        (err.code(), error_code(err)),
        (grpc, code as i32),
        "{err:?}"
    );
    assert!(err.message().contains(says), "{}", err.message());
}

/// A service with gateways, and an HTTPS upstream they reach as `api.test`.
struct Live {
    env: TestEnv,
    svc: AgentdService,
    vm: Arc<GatewayVm>,
    audit: Arc<AuditStore>,
    cgroup_root: PathBuf,
    free: Arc<AtomicU64>,
    /// Requests as the upstream got them.
    seen: Arc<Mutex<Vec<String>>>,
    tree: String,
    disk: String,
}

impl Live {
    async fn new(tag: &str) -> Option<Self> {
        let bin = worker_bin()?;
        let env = TestEnv::new(tag);
        let vm = Arc::new(GatewayVm {
            dir: env.root.clone(),
            ..Default::default()
        });
        let audit = AuditStore::open(env.root.join("audit"), env.root.join("audit-keys"));
        let audit = Arc::new(audit.unwrap());

        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                let mut sock = tls::acceptor(tls::GOOD).accept(sock).await.unwrap();
                let (mut head, mut buf) = (Vec::new(), [0; 1024]);
                while !head.ends_with(b"\r\n\r\n") {
                    let n = sock.read(&mut buf).await.unwrap();
                    assert!(n > 0, "the request ended early");
                    head.extend_from_slice(&buf[..n]);
                }
                log.lock().unwrap().push(String::from_utf8(head).unwrap());
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                    .await
                    .unwrap();
                let _ = sock.shutdown().await;
            }
        });

        let ca = env.root.join("ca.pem");
        std::fs::write(&ca, tls::CA).unwrap();
        let config = env.root.join("gateway.json");
        let json = format!(
            r#"{{"credentials": {{"key": {{"kind": "bearer", "value": "{SECRET}", "host": "api.test"}}}},
                "private_upstreams": ["api.test:443"], "extra_ca_file": "{}"}}"#,
            ca.display()
        );
        std::fs::write(&config, json).unwrap();
        for f in [&ca, &config] {
            std::fs::set_permissions(f, PermissionsExt::from_mode(0o600)).unwrap();
        }

        let name = env.root.file_name().unwrap().to_str().unwrap();
        let cgroup_root = Path::new(aos_sandbox::DEFAULT_CGROUP_SLICE_ROOT).join(name);
        let mut settings = EgressSettings::new(bin, cgroup_root.clone(), EpochId::FIRST, &audit);
        settings.config_file = Some(config);
        settings.limits.flush_after = Duration::from_millis(50);
        let free = Arc::new(AtomicU64::new(u64::MAX));
        let f = Arc::clone(&free);
        settings.free_space = Box::new(move || Ok(f.load(Ordering::SeqCst)));
        settings.resolve = Arc::new(move |host, port| {
            assert_eq!((host, port), ("api.test", 443));
            Ok(vec![upstream])
        });
        let egress = Egress::new(settings, Arc::clone(&audit));
        assert!(egress.is_ok(), "{:?}", egress.err());
        let svc = env.boot_service_with(vm.clone()).with_egress(egress);
        let tree = import_base(&svc, "bob").await;
        let disk = materialized(&svc, &tree).await;
        Some(Self {
            env,
            svc,
            vm,
            audit,
            cgroup_root,
            free,
            seen,
            tree,
            disk,
        })
    }

    fn cgroup(&self, world: &str) -> PathBuf {
        self.cgroup_root.join(format!("epoch-1/g-{world}"))
    }

    /// Cgroups of gateways there are.
    fn cgroups(&self) -> usize {
        std::fs::read_dir(self.cgroup_root.join("epoch-1")).map_or(0, |d| {
            d.filter(|e| e.as_ref().unwrap().file_type().unwrap().is_dir())
                .count()
        })
    }

    /// What a world leaves behind here: disks, audit logs and keys, processes.
    fn assert_nothing_left(&self) {
        assert_eq!(world_entries(&self.env), Vec::<String>::new());
        for dir in ["audit", "audit-keys"] {
            let left: Vec<_> = std::fs::read_dir(self.env.root.join(dir))
                .unwrap()
                .collect();
            assert!(left.is_empty(), "{left:?}");
        }
        assert_eq!(self.cgroups(), 0);
    }

    async fn info(&self, world: &str) -> proto::WorldInfo {
        let req = GetWorldRequest {
            world_id: world.into(),
        };
        let res = self.svc.get_world(Request::new(req)).await.unwrap();
        res.into_inner().world.unwrap()
    }

    async fn destroy(&self, world: &proto::WorldInfo) {
        let req = DestroyWorldRequest {
            world_id: world.world_id.clone(),
            owner: "bob".into(),
            fencing_token: world.fencing_token,
            idempotency_key: None,
        };
        self.svc.destroy_world(Request::new(req)).await.unwrap();
    }

    /// One request of the guest's. Empty when the gateway is gone.
    async fn get(&self, world: &str, path: &str) -> String {
        let socket = self.vm.dir.join(world);
        let head = format!("GET {path} HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n");
        let ask = move || {
            let mut out = String::new();
            if let Ok(mut s) = UnixStream::connect(socket) {
                s.set_read_timeout(Some(SOON)).unwrap();
                s.write_all(head.as_bytes()).unwrap();
                s.read_to_string(&mut out).unwrap();
            }
            out
        };
        tokio::task::spawn_blocking(ask).await.unwrap()
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.vm.gateways.lock().unwrap().clear();
        let _ = std::fs::remove_dir(self.cgroup_root.join("epoch-1"));
        let _ = std::fs::remove_dir(&self.cgroup_root);
    }
}

#[tokio::test]
async fn egress_needs_a_gateway() {
    let env = TestEnv::new("egress-none");
    let svc = env
        .boot_service_with(Arc::new(FirecrackerStub::default()))
        .with_egress(Err("no worker here".into()));
    let tree = import_base(&svc, "bob").await;
    let disk = materialized(&svc, &tree).await;
    let unavailable = (tonic::Code::Unimplemented, ErrorCode::DriverUnavailable);

    let mut req = with_egress(&disk, "k", vec![route("a.test", "")]);
    let err = create(&svc, &req).await.unwrap_err();
    assert_refused(&err, unavailable.0, unavailable.1, "no worker here");
    req.base_frame_id = tree;
    req.driver = DriverKind::Namespace as i32;
    let err = create(&svc, &req).await.unwrap_err();
    assert_refused(&err, unavailable.0, unavailable.1, "no worker here");
    req.egress.clear();
    req.tls_routes = vec![TlsRoute {
        host: "a.test".into(),
        port: 0,
    }];
    let err = create(&svc, &req).await.unwrap_err();
    assert_refused(&err, unavailable.0, unavailable.1, "no worker here");
    assert_eq!(world_entries(&env), Vec::<String>::new());

    // The refusals did not use up the key, and a world without routes needs no gateway.
    let w = create(&svc, &with_egress(&disk, "k", vec![]))
        .await
        .unwrap();
    assert_eq!(w.egress_state(), EgressState::None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_request_and_a_wrong_configuration_are_told_apart_and_leave_nothing() {
    let Some(live) = Live::new("egress-refused").await else {
        return;
    };
    let ask =
        async |r: EgressRoute| create(&live.svc, &with_egress(&live.disk, "k", vec![r])).await;
    let invalid = ErrorCode::InvalidArgument;

    let err = ask(route("127.0.0.1", "")).await.unwrap_err();
    assert_refused(
        &err,
        tonic::Code::InvalidArgument,
        invalid,
        "not a DNS name",
    );
    // Whether a credential exists is not told.
    let unknown = ask(route("api.test", "nope")).await.unwrap_err();
    let elsewhere = ask(route("evil.test", "key")).await.unwrap_err();
    for err in [&unknown, &elsewhere] {
        assert_refused(err, tonic::Code::InvalidArgument, invalid, "credential");
        assert_eq!(
            err.message().replace("nope", "").replace("key", ""),
            unknown.message().replace("nope", "")
        );
    }

    live.free.store(0, Ordering::SeqCst);
    until("the last measurement to expire", || {
        std::thread::sleep(Duration::from_millis(1100));
        true
    });
    let err = ask(route("api.test", "key")).await.unwrap_err();
    let full = tonic::Code::ResourceExhausted;
    assert_refused(&err, full, ErrorCode::ResourceExhausted, "audit log");

    let config = live.env.root.join("gateway.json");
    std::fs::set_permissions(&config, PermissionsExt::from_mode(0o644)).unwrap();
    let err = ask(route("api.test", "key")).await.unwrap_err();
    assert_refused(
        &err,
        tonic::Code::FailedPrecondition,
        invalid,
        "--gateway-config",
    );
    live.assert_nothing_left();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owners_socket_gets_what_the_operator_listed_for_that_owner() {
    let Some(live) = Live::new("egress-owner").await else {
        return;
    };
    let path = live.env.root.join("gateway.json");
    let plain = std::fs::read_to_string(&path).unwrap();
    let owners = |json: &str| {
        let owners = format!(r#"{{"owners": {json}, "#);
        std::fs::write(&path, plain.replacen('{', &owners, 1)).unwrap();
    };
    let bob = live.svc.bound_to("bob");
    let ask = async |svc: &AgentdService, key: &str, label: &str| {
        let req = with_egress(&live.disk, key, vec![route("api.test", label)]);
        create(svc, &req).await
    };
    let (wrong, invalid) = (tonic::Code::InvalidArgument, ErrorCode::InvalidArgument);

    let nobody = ask(&bob, "k", "").await.unwrap_err();
    let says = "api.test:443 is not allowed for this owner";
    assert_refused(&nobody, wrong, invalid, says);
    owners(r#"{"eve": {"upstreams": ["api.test:443"], "credentials": ["key"]}}"#);
    let another = ask(&bob, "k", "key").await.unwrap_err();
    assert_eq!(another.message(), nobody.message());
    owners(r#"{"bob": {"upstreams": ["api.test:443"]}}"#);
    let err = ask(&bob, "k", "key").await.unwrap_err();
    assert_refused(&err, wrong, invalid, "no credential");
    let w = ask(&bob, "k", "").await.unwrap();
    assert_eq!(w.egress_state(), EgressState::Active);
    live.destroy(&w).await;

    // What is wrong with the file is for the administrator, who is not limited by it either.
    owners(r#"{"eve": {"upstreams": ["eves-server"]}}"#);
    let failed = tonic::Code::FailedPrecondition;
    let err = ask(&live.svc, "k2", "").await.unwrap_err();
    assert_refused(&err, failed, invalid, "eves-server");
    let err = ask(&bob, "k2", "").await.unwrap_err();
    assert_refused(&err, failed, invalid, "administrator");
    assert!(!err.message().contains("eve"), "{}", err.message());
    owners("{}");
    let w = ask(&live.svc, "k2", "key").await.unwrap();
    live.destroy(&w).await;
    live.assert_nothing_left();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_world_reaches_its_upstream_until_it_is_destroyed() {
    let Some(live) = Live::new("egress-live").await else {
        return;
    };
    let req = with_egress(&live.disk, "k", vec![route("api.test", "key")]);
    let w = create(&live.svc, &req).await.unwrap();
    assert_eq!(w.egress_state(), EgressState::Active);
    let id: WorldId = w.world_id.parse().unwrap();

    let res = live.get(&w.world_id, "/api.test/v1/x").await;
    assert!(
        res.starts_with("HTTP/1.1 200") && res.ends_with("hello"),
        "{res}"
    );
    let got = live.seen.lock().unwrap().remove(0).to_lowercase();
    assert!(got.starts_with("get /v1/x "), "{got}");
    assert!(
        got.contains(&format!("authorization: bearer {SECRET}")),
        "{got}"
    );
    let res = live.get(&w.world_id, "/other.test/").await;
    assert!(res.starts_with("HTTP/1.1 403"), "{res}");

    until("both records", || {
        live.audit.read_records(id).unwrap().len() == 2
    });
    let records = live.audit.read_records(id).unwrap();
    assert_eq!(records[0].outcome, AuditOutcome::Allowed);
    assert_eq!(
        (records[0].host.as_str(), records[0].path.as_str()),
        ("api.test", "/v1/x")
    );
    assert_eq!(records[0].world_id, id);
    assert_eq!(records[1].outcome, AuditOutcome::Denied);

    // The key returns this world, and no other egress under the same key.
    assert_eq!(create(&live.svc, &req).await.unwrap().world_id, w.world_id);
    let mut other = req.clone();
    other.egress[0].methods.push("POST".into());
    let err = create(&live.svc, &other).await.unwrap_err();
    assert_eq!(error_code(&err), ErrorCode::IdempotencyConflict as i32);

    // A second world has a gateway of its own; losing it costs that world its egress only.
    let req = with_egress(&live.disk, "k2", vec![route("api.test", "")]);
    let second = create(&live.svc, &req).await.unwrap();
    assert_eq!(live.cgroups(), 2);
    std::fs::write(live.cgroup(&second.world_id).join("cgroup.kill"), "1").unwrap();
    let end = Instant::now() + SOON;
    while live.info(&second.world_id).await.egress_state() != EgressState::Failed {
        assert!(Instant::now() < end, "the loss was not noticed");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let state = live.info(&second.world_id).await.state;
    assert_eq!(state, WorldStateKind::WorldStateRunning as i32);
    assert_eq!(live.get(&second.world_id, "/api.test/").await, "");
    assert_eq!(
        live.info(&w.world_id).await.egress_state(),
        EgressState::Active
    );
    assert!(live.get(&w.world_id, "/api.test/").await.ends_with("hello"));

    live.destroy(&w).await;
    assert_eq!(
        live.info(&w.world_id).await.egress_state(),
        EgressState::None
    );
    assert_eq!(live.get(&w.world_id, "/api.test/").await, "");
    assert!(!live.audit.key_slot_path(id).exists());
    assert!(live.cgroup(&second.world_id).parent().unwrap().exists());
    live.destroy(&second).await;
    live.assert_nothing_left();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_world_that_does_not_boot_leaves_no_gateway_and_a_free_key() {
    let Some(live) = Live::new("egress-rollback").await else {
        return;
    };
    let req = with_egress(&live.disk, "k", vec![route("api.test", "key")]);
    live.vm.fail_boot.store(true, Ordering::SeqCst);
    let err = create(&live.svc, &req).await.unwrap_err();
    assert!(err.message().contains("injected boot failure"), "{err:?}");
    live.assert_nothing_left();

    // Nor does one whose gateway does not start.
    live.vm.fail_boot.store(false, Ordering::SeqCst);
    let epoch = live.cgroup_root.join("epoch-1");
    let _ = std::fs::remove_dir(&epoch);
    std::fs::remove_dir(&live.cgroup_root).unwrap();
    std::fs::create_dir(&live.cgroup_root).unwrap();
    std::fs::write(live.cgroup_root.join("cgroup.max.descendants"), "0").unwrap();
    let err = create(&live.svc, &req).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Internal, "{err:?}");
    live.assert_nothing_left();
    std::fs::write(live.cgroup_root.join("cgroup.max.descendants"), "max").unwrap();

    let w = create(&live.svc, &req).await.unwrap();
    assert!(live.get(&w.world_id, "/api.test/").await.ends_with("hello"));
}

fn with_tls(disk: &str, key: &str, routes: &[(&str, u32)]) -> CreateWorldRequest {
    let route = |(host, port): &(&str, u32)| TlsRoute {
        host: (*host).into(),
        port: *port,
    };
    CreateWorldRequest {
        tls_routes: routes.iter().map(route).collect(),
        ..with_egress(disk, key, vec![])
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn routes_need_a_network_and_tls_routes_a_server_of_ones_own() {
    let Some(live) = Live::new("tls-refused").await else {
        return;
    };
    let ask =
        async |routes: &[(&str, u32)]| create(&live.svc, &with_tls(&live.disk, "k", routes)).await;
    let err = ask(&[("api.test", 0)]).await.unwrap_err();
    let unavailable = (tonic::Code::Unimplemented, ErrorCode::DriverUnavailable);
    assert_refused(&err, unavailable.0, unavailable.1, "--fc-net");
    // Only a FIRECRACKER world has another way to its HTTP routes.
    let mut http = with_egress(&live.disk, "k", vec![route("api.test", "")]);
    http.driver = DriverKind::Namespace as i32;
    let err = create(&live.svc, &http).await.unwrap_err();
    assert_refused(&err, unavailable.0, unavailable.1, "--fc-net");

    live.vm.net.store(true, Ordering::SeqCst);
    let ports: Vec<_> = (1..10).map(|p| ("a.test", p)).collect();
    let names: Vec<_> = (0..65).map(|i| format!("n{i}.test")).collect();
    let many: Vec<_> = names.iter().map(|n| (n.as_str(), 0)).collect();
    for (routes, says) in [
        (&[("10.0.0.1", 0)][..], "TLS route 0"),
        (&[("a.test", 0), ("x.github.io", 0)], "TLS route 1"),
        (
            &[("a.test", 0), ("A.test.", 443)],
            "TLS route 1 is there twice",
        ),
        (&[("a.test", 53)], "port"),
        (&[("a.test", 70_000)], "port 70000"),
        (&ports, "8 different ports"),
        (&many, "64"),
    ] {
        let err = ask(routes).await.unwrap_err();
        let invalid = (tonic::Code::InvalidArgument, ErrorCode::InvalidArgument);
        assert_refused(&err, invalid.0, invalid.1, says);
    }
    live.assert_nothing_left();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tls_route_leads_to_the_upstream_itself() {
    let Some(live) = Live::new("tls-live").await else {
        return;
    };
    live.vm.net.store(true, Ordering::SeqCst);
    let req = with_tls(&live.disk, "k", &[("api.test", 0)]);
    let w = create(&live.svc, &req).await.unwrap();
    assert_eq!(w.egress_state(), EgressState::Active);
    let id: WorldId = w.world_id.parse().unwrap();
    let gateway = live.vm.first.lock().unwrap()[&id];

    let ca = aos_gw::client_tls_config(Some(tls::CA)).unwrap();
    let connector = tokio_rustls::TlsConnector::from(ca);
    let tcp = tokio::net::TcpStream::connect(gateway).await.unwrap();
    let name = "api.test".try_into().unwrap();
    let mut s = connector.connect(name, tcp).await.unwrap();
    s.write_all(b"GET /secret-path HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut res = String::new();
    s.read_to_string(&mut res).await.unwrap();
    assert!(res.ends_with("hello"), "{res}");
    drop(s);
    // Nothing was added to the request.
    let seen = live.seen.lock().unwrap().remove(0);
    assert_eq!(seen, "GET /secret-path HTTP/1.1\r\n\r\n");

    let tcp = tokio::net::TcpStream::connect(gateway).await.unwrap();
    let name = "other.test".try_into().unwrap();
    let err = connector.connect(name, tcp).await.unwrap_err();
    assert!(err.to_string().to_lowercase().contains("alert"), "{err}");

    until("three records", || {
        live.audit.read_records(id).unwrap().len() == 3
    });
    let mut got: Vec<_> = live.audit.read_records(id).unwrap();
    got.sort_by(|a, b| a.detail.cmp(&b.detail));
    let got: Vec<_> = got
        .iter()
        .map(|r| {
            (
                r.method.as_str(),
                r.host.as_str(),
                r.path.as_str(),
                r.detail.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("TLS", "other.test", "", Some("NoRoute")),
            ("TLS", "api.test", "", Some("TunnelClosed")),
            ("TLS", "api.test", "", Some("TunnelOpened")),
        ]
    );

    // The routes are part of what the key stands for.
    let other = with_tls(&live.disk, "k", &[("api.test", 0), ("b.test", 0)]);
    let err = create(&live.svc, &other).await.unwrap_err();
    assert_eq!(error_code(&err), ErrorCode::IdempotencyConflict as i32);
    live.destroy(&w).await;
    live.assert_nothing_left();
}

fn with_tcp(tree: &str, key: &str, routes: &[(&str, u32)]) -> CreateWorldRequest {
    let route = |(host, port): &(&str, u32)| TcpRoute {
        host: (*host).into(),
        port: *port,
    };
    CreateWorldRequest {
        driver: DriverKind::Namespace as i32,
        tcp_routes: routes.iter().map(route).collect(),
        ..with_egress(tree, key, vec![])
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_namespace_world_can_have_tcp_routes_and_only_good_ones() {
    let Some(live) = Live::new("tcp-refused").await else {
        return;
    };
    let unavailable = (tonic::Code::Unimplemented, ErrorCode::DriverUnavailable);
    let one = with_tcp(&live.tree, "k", &[("api.test", 443)]);
    let err = create(&live.svc, &one).await.unwrap_err();
    assert_refused(&err, unavailable.0, unavailable.1, "--fc-net");
    live.vm.net.store(true, Ordering::SeqCst);
    let firecracker = CreateWorldRequest {
        driver: DriverKind::Firecracker as i32,
        ..with_tcp(&live.disk, "k", &[("api.test", 443)])
    };
    let err = create(&live.svc, &firecracker).await.unwrap_err();
    assert_refused(&err, unavailable.0, unavailable.1, "NAMESPACE");

    let ports: Vec<_> = (100..117).map(|p| ("a.test", p)).collect();
    for (tls, tcp, says) in [
        (&[][..], &[("10.0.0.1", 22)][..], "TCP route 0"),
        (&[], &[("a.test", 22), ("a.test", 0)], "TCP route 1"),
        (&[], &[("a.test", 65_536)], "port 65536"),
        (&[], &[("a.test", 53)], "port"),
        (&[], &[("a.test", 22), ("A.test.", 22)], "twice"),
        (&[("a.test", 443)], &[("A.test", 22)], "a.test"),
        (&[], &ports, "16"),
    ] {
        let req = CreateWorldRequest {
            tls_routes: with_tls("", "", tls).tls_routes,
            ..with_tcp(&live.tree, "k", tcp)
        };
        let err = create(&live.svc, &req).await.unwrap_err();
        let invalid = (tonic::Code::InvalidArgument, ErrorCode::InvalidArgument);
        assert_refused(&err, invalid.0, invalid.1, says);
    }
    live.assert_nothing_left();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tcp_route_leads_to_the_upstream_itself() {
    let Some(live) = Live::new("tcp-live").await else {
        return;
    };
    live.vm.net.store(true, Ordering::SeqCst);
    let req = with_tcp(&live.tree, "k", &[("api.test", 443)]);
    let w = create(&live.svc, &req).await.unwrap();
    assert_eq!(w.egress_state(), EgressState::Active);
    let id: WorldId = w.world_id.parse().unwrap();
    let gateway = live.vm.first.lock().unwrap()[&id];

    let ca = aos_gw::client_tls_config(Some(tls::CA)).unwrap();
    let connector = tokio_rustls::TlsConnector::from(ca);
    let tcp = tokio::net::TcpStream::connect(gateway).await.unwrap();
    let name = "api.test".try_into().unwrap();
    let mut s = connector.connect(name, tcp).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut res = String::new();
    s.read_to_string(&mut res).await.unwrap();
    assert!(res.ends_with("hello"), "{res}");
    drop(s);
    until("two records", || {
        live.audit.read_records(id).unwrap().len() == 2
    });
    for (r, why) in live
        .audit
        .read_records(id)
        .unwrap()
        .iter()
        .zip(["TunnelOpened", "TunnelClosed"])
    {
        assert_eq!(
            (r.method.as_str(), r.host.as_str()),
            ("TCP", "api.test:443")
        );
        assert_eq!(r.detail.as_deref(), Some(why));
    }

    // The key stands for these routes, and for their kind.
    let more = with_tcp(&live.tree, "k", &[("api.test", 443), ("b.test", 1)]);
    let tls = CreateWorldRequest {
        tcp_routes: vec![],
        tls_routes: with_tls("", "", &[("api.test", 443)]).tls_routes,
        ..req.clone()
    };
    let none = CreateWorldRequest {
        tcp_routes: vec![],
        ..req.clone()
    };
    for other in [more, tls, none] {
        let err = create(&live.svc, &other).await.unwrap_err();
        assert_eq!(error_code(&err), ErrorCode::IdempotencyConflict as i32);
    }
    assert_eq!(create(&live.svc, &req).await.unwrap().world_id, w.world_id);
    live.destroy(&w).await;
    live.assert_nothing_left();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_world_may_have_the_most_routes_of_both_kinds() {
    let Some(live) = Live::new("tls-most").await else {
        return;
    };
    live.vm.net.store(true, Ordering::SeqCst);
    let long = "x".repeat(60);
    let names: Vec<_> = (0..64)
        .map(|i| format!("{long}.{long}.{long}.n{i}.test"))
        .collect();
    let tls: Vec<_> = names
        .iter()
        .zip(0..)
        .map(|(n, i)| (n.as_str(), 1000 + i % 8))
        .collect();
    let http = |n: &String| EgressRoute {
        host: n.clone(),
        path_prefix: format!("/{}", "p".repeat(200)),
        methods: vec!["GET".into()],
        ..EgressRoute::default()
    };
    let req = CreateWorldRequest {
        egress: names.iter().map(http).collect(),
        ..with_tls(&live.disk, "k", &tls)
    };
    let w = create(&live.svc, &req).await.unwrap();
    assert_eq!(w.egress_state(), EgressState::Active);
    live.destroy(&w).await;
    live.assert_nothing_left();
}

//! The production backend against misbehaving, stalled and memory-starved unpack workers, and
//! what `ImportTar` writes through the real one (R-009 design-final §十一.3–§十一.7).
//!
//! Root only, except the precheck test; without root the others print `skipping`. The misbehaving worker is the
//! `aos-unpack-fake` binary (`cargo build -p aos-unpack --release --target
//! x86_64-unknown-linux-musl --features fake-worker`), told what to do by the first line of
//! the "archive" it is handed. As root, a missing worker binary fails the test.

#![cfg(target_os = "linux")]
#![allow(clippy::result_large_err)]

#[path = "../../aos-store/tests/oci_fixture/mod.rs"]
mod oci_fixture;
mod unpack_support;

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use agentd::backend::{InMemorySandboxBackend, ProductionRecoveryHooks, TreeStoreBackend};
use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::frame_service_server::FrameServiceServer;
use agentd::proto::{
    self, FrameDurability, ImportOciHeader, ImportOciRequest, ImportOciResponse, ImportTarHeader,
    ImportTarRequest, ImportTarResponse, ListFramesRequest,
};
use agentd::service::AgentdService;
use aos_meta::{ManualClock, MetaConfig, MetaEngine};
use aos_store::{TreeStore, TreeStoreConfig};
use aos_types::BootId;
use oci_fixture::{Image, Layer, RawTar};
use tonic::transport::Channel;
use tonic::{Code, Status};
use unpack_support::{TestCgroup, fake_worker_bin, is_root, worker_bin, worker_platform};

const BOOT: &str = "55555555-5555-4555-8555-555555555555";
const MIB: u64 = 1024 * 1024;

struct Env {
    root: PathBuf,
    cfg: MetaConfig,
    cgroup: TestCgroup,
}

impl Env {
    /// `None` (after printing `skipping`) unless root; as root, both worker binaries must exist.
    fn new(tag: &str) -> Option<Self> {
        if !worker_platform() || !is_root() {
            eprintln!("skipping unpack worker test {tag}: needs root on Linux x86_64");
            return None;
        }
        for bin in [worker_bin(), fake_worker_bin()] {
            assert!(bin.is_file(), "root run without {}", bin.display());
        }
        Some(Self::any_user(tag))
    }

    /// An environment for tests that never reach a worker.
    fn any_user(tag: &str) -> Self {
        let cgroup = TestCgroup::new(tag);
        let root = std::env::temp_dir().join(format!("forkloom-unpack-{}", cgroup.root.file_name().unwrap().to_string_lossy()));
        let _ = std::fs::remove_dir_all(&root);
        let mut cfg = MetaConfig::new(root.join("meta"), root.join("pool"));
        cfg.allow_same_fs_for_testing = true;
        Self { root, cfg, cgroup }
    }

    fn service(&self, bin: PathBuf, memory_max: u64, timeout: Duration) -> AgentdService {
        let store = TreeStore::open(TreeStoreConfig::for_testing(&self.cfg.pool_root)).unwrap();
        let hooks = Box::new(ProductionRecoveryHooks::new(store.clone(), self.root.join("cgroups")));
        let clock = Arc::new(ManualClock::new(1_760_000_000_000));
        let (engine, _) =
            MetaEngine::open_and_recover(self.cfg.clone(), BootId::parse(BOOT).unwrap(), hooks, clock).unwrap();
        let settings = self.cgroup.settings_with(engine.daemon_epoch().get(), bin, memory_max, timeout);
        let tree = TreeStoreBackend::new(store).with_unpack_worker(settings);
        AgentdService::new(engine, Arc::new(tree), Arc::new(InMemorySandboxBackend::new()))
    }

    fn objects(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.cfg.pool_root.join("objects"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect()
    }

    /// No live frame, no object and no worker cgroup is left for `owner`.
    async fn assert_clean(&self, client: &mut FrameServiceClient<Channel>, owner: &str, what: &str) {
        assert_eq!(self.objects(), Vec::<PathBuf>::new(), "{what}: objects left");
        assert_eq!(self.cgroup.leftover_workers(), Vec::<PathBuf>::new(), "{what}: worker cgroups left");
        let live: Vec<_> = frames(client, owner)
            .await
            .into_iter()
            .filter(|f| {
                f.state == proto::FrameStateKind::FrameStatePreparing as i32
                    || f.state == proto::FrameStateKind::FrameStateCommitted as i32
            })
            .collect();
        assert!(live.is_empty(), "{what}: frames left {live:?}");
    }

    /// Wait up to 10 s for [`Self::assert_clean`]'s conditions: the files and the cgroup go
    /// first, the Preparing record a little later.
    async fn wait_clean(&self, client: &mut FrameServiceClient<Channel>, owner: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let live = frames(client, owner).await.into_iter().any(|f| {
                f.state == proto::FrameStateKind::FrameStatePreparing as i32
                    || f.state == proto::FrameStateKind::FrameStateCommitted as i32
            });
            if !live && self.objects().is_empty() && self.cgroup.leftover_workers().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct Conn {
    client: FrameServiceClient<Channel>,
    shutdown: tokio::sync::oneshot::Sender<()>,
    server: tokio::task::JoinHandle<()>,
}

async fn connect(svc: &AgentdService) -> Conn {
    use hyper_util::rt::TokioIo;
    use tonic::transport::{Endpoint, Server, Uri};
    use tower::service_fn;

    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let svc = svc.clone();
    let server = tokio::spawn(async move {
        let incoming = tokio_stream::StreamExt::chain(
            tokio_stream::once(Ok::<_, std::io::Error>(server_io)),
            tokio_stream::pending(),
        );
        let _ = Server::builder()
            .add_service(FrameServiceServer::new(svc))
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    let mut io = Some(client_io);
    let channel = Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let io = io.take().expect("single connect");
            async move { Ok::<_, std::io::Error>(TokioIo::new(io)) }
        }))
        .await
        .unwrap();
    Conn {
        client: FrameServiceClient::new(channel),
        shutdown,
        server,
    }
}

impl Conn {
    async fn close(self) {
        drop(self.client);
        let _ = self.shutdown.send(());
        let _ = self.server.await;
    }
}

async fn frames(client: &mut FrameServiceClient<Channel>, owner: &str) -> Vec<proto::FrameInfo> {
    client
        .list_frames(ListFramesRequest {
            owner: owner.into(),
            include_non_committed: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .frames
}

fn tar_msgs(owner: &str, bytes: &[u8]) -> Vec<ImportTarRequest> {
    let mut out = vec![ImportTarRequest {
        chunk: Some(proto::import_tar_request::Chunk::Header(ImportTarHeader {
            owner: owner.into(),
            durability: FrameDurability::Durable as i32,
            ..Default::default()
        })),
    }];
    out.extend(bytes.chunks(64 * 1024).map(|c| ImportTarRequest {
        chunk: Some(proto::import_tar_request::Chunk::Data(c.to_vec())),
    }));
    out
}

fn oci_msgs(owner: &str, bytes: &[u8]) -> Vec<ImportOciRequest> {
    let mut out = vec![ImportOciRequest {
        chunk: Some(proto::import_oci_request::Chunk::Header(ImportOciHeader {
            owner: owner.into(),
            durability: FrameDurability::Durable as i32,
            ..Default::default()
        })),
    }];
    out.extend(bytes.chunks(64 * 1024).map(|c| ImportOciRequest {
        chunk: Some(proto::import_oci_request::Chunk::Data(c.to_vec())),
    }));
    out
}

async fn import_tar(client: &mut FrameServiceClient<Channel>, owner: &str, bytes: &[u8]) -> Result<ImportTarResponse, Status> {
    client
        .import_tar(tokio_stream::iter(tar_msgs(owner, bytes)))
        .await
        .map(tonic::Response::into_inner)
}

async fn import_oci(client: &mut FrameServiceClient<Channel>, owner: &str, bytes: &[u8]) -> Result<ImportOciResponse, Status> {
    client
        .import_oci(tokio_stream::iter(oci_msgs(owner, bytes)))
        .await
        .map(tonic::Response::into_inner)
}

/// The "archive" that tells the fake worker what to do.
fn fake(mode: &str) -> Vec<u8> {
    format!("FAKE {mode}\n").into_bytes()
}

/// R-009 design-final §八: a host that cannot run the worker answers `FailedPrecondition`
/// right after the header, before any data is sent. Runs as any user (without root the
/// precheck fails for that reason instead).
#[tokio::test]
async fn a_host_that_cannot_run_the_worker_says_so_before_any_data() {
    let env = Env::any_user("precheck");
    let svc = env.service(PathBuf::from("/nonexistent/aos-unpack"), 64 * MIB, Duration::from_secs(60));
    let conn = connect(&svc).await;
    let answer = Duration::from_secs(10);

    let (oci_tx, oci_rx) = tokio::sync::mpsc::channel(1);
    oci_tx.send(oci_msgs("pre", &[]).remove(0)).await.unwrap();
    let mut client = conn.client.clone();
    let call = client.import_oci(tokio_stream::wrappers::ReceiverStream::new(oci_rx));
    let e = tokio::time::timeout(answer, call).await.expect("ImportOci waited for data").unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e:?}");
    drop(oci_tx);

    let (tar_tx, tar_rx) = tokio::sync::mpsc::channel(1);
    tar_tx.send(tar_msgs("pre", &[]).remove(0)).await.unwrap();
    let mut client = conn.client.clone();
    let call = client.import_tar(tokio_stream::wrappers::ReceiverStream::new(tar_rx));
    let e = tokio::time::timeout(answer, call).await.expect("ImportTar waited for data").unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition, "{e:?}");
    drop(tar_tx);

    let mut client = conn.client.clone();
    assert!(frames(&mut client, "pre").await.is_empty());
    conn.close().await;
}

#[tokio::test]
async fn replies_a_worker_must_not_send_are_refused_and_leave_nothing_behind() {
    let Some(env) = Env::new("fake") else { return };
    let svc = env.service(fake_worker_bin(), 64 * MIB, Duration::from_secs(60));
    let mut conn = connect(&svc).await;
    for mode in ["bad-digest", "long-string", "huge-frame", "out-of-order", "exit-silent", "done-exit-1"] {
        let e = import_oci(&mut conn.client, "oci", &fake(mode)).await.unwrap_err();
        assert_eq!(e.code(), Code::Internal, "ImportOci {mode}: {e:?}");
        env.assert_clean(&mut conn.client, "oci", mode).await;
    }
    for mode in ["huge-frame", "out-of-order", "exit-silent", "done-exit-1"] {
        let e = import_tar(&mut conn.client, "tar", &fake(mode)).await.unwrap_err();
        assert_eq!(e.code(), Code::Internal, "ImportTar {mode}: {e:?}");
        env.assert_clean(&mut conn.client, "tar", mode).await;
    }
    conn.close().await;
}

#[tokio::test]
async fn a_worker_that_stalls_runs_into_the_deadline() {
    let Some(env) = Env::new("stall") else { return };
    let svc = env.service(fake_worker_bin(), 64 * MIB, Duration::from_secs(2));
    let mut conn = connect(&svc).await;
    // Stalled mid-frame; closed its socket but kept running; sent Done but kept running. The
    // last two must not wait out the 5 s exit grace past the 2 s deadline (R-010-C2).
    for mode in ["one-byte-hang", "close-hang", "done-hang"] {
        for oci in [true, false] {
            let started = Instant::now();
            let e = if oci {
                import_oci(&mut conn.client, "oci", &fake(mode)).await.map(|_| ())
            } else {
                import_tar(&mut conn.client, "tar", &fake(mode)).await.map(|_| ())
            }
            .unwrap_err();
            assert_eq!(e.code(), Code::DeadlineExceeded, "{mode} oci={oci}: {e:?}");
            assert!(started.elapsed() < Duration::from_secs(4), "{mode} oci={oci} took {:?}", started.elapsed());
        }
    }
    env.assert_clean(&mut conn.client, "oci", "oci stall").await;
    env.assert_clean(&mut conn.client, "tar", "tar stall").await;
    conn.close().await;
}

#[tokio::test]
async fn a_client_that_leaves_during_pass_2_gets_its_worker_killed() {
    let Some(env) = Env::new("cancel") else { return };
    let svc = env.service(fake_worker_bin(), 64 * MIB, Duration::from_secs(300));
    let mut conn = connect(&svc).await;
    for oci in [true, false] {
        let mut client = conn.client.clone();
        let call = tokio::spawn(async move {
            if oci {
                import_oci(&mut client, "gone", &fake("hang-on-write")).await.map(|_| ())
            } else {
                import_tar(&mut client, "gone", &fake("hang-on-write")).await.map(|_| ())
            }
        });
        // The target exists once T1 is done and Write is on its way.
        let deadline = Instant::now() + Duration::from_secs(10);
        while env.objects().is_empty() {
            assert!(Instant::now() < deadline, "the import never reached pass 2");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(env.cgroup.leftover_workers().len(), 1, "one worker hangs in pass 2");
        call.abort();
        env.wait_clean(&mut conn.client, "gone").await;
        env.assert_clean(&mut conn.client, "gone", if oci { "ImportOci" } else { "ImportTar" }).await;
    }
    conn.close().await;
}

#[tokio::test]
async fn fds_a_worker_attaches_never_reach_agentd() {
    let Some(env) = Env::new("scm") else { return };
    let svc = env.service(fake_worker_bin(), 64 * MIB, Duration::from_secs(60));
    let mut conn = connect(&svc).await;
    // The fake attaches its input: for ImportOci, the spool, an O_TMPFILE under this pool.
    import_oci(&mut conn.client, "scm", &fake("scm-rights")).await.unwrap();
    import_tar(&mut conn.client, "scm", &fake("scm-rights")).await.unwrap();
    let pool = env.cfg.pool_root.to_string_lossy().into_owned();
    for fd in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
        // The spool shows as "<pool>/#<ino> (deleted)"; the pool's own `.lock` stays open.
        if let Ok(target) = std::fs::read_link(fd.path()) {
            let t = target.to_string_lossy();
            assert!(!(t.starts_with(&pool) && t.ends_with("(deleted)")), "agentd holds {t}");
        }
    }
    assert_eq!(env.cgroup.leftover_workers(), Vec::<PathBuf>::new());
    conn.close().await;
}

#[tokio::test]
async fn a_worker_out_of_memory_is_resource_exhausted() {
    let Some(env) = Env::new("oom") else { return };
    // Long before the kernel, which would first slow it down, has to end it.
    let svc = env.service(worker_bin(), 16 * MIB, Duration::from_secs(10));
    let mut conn = connect(&svc).await;
    // Pass 1 holds the whole merge tree in memory: ~60 000 entries need well over 16 MiB.
    let mut t = RawTar::default();
    for d in 0..100 {
        t.dir(&format!("d{d:02}/"));
    }
    for i in 0..60_000u32 {
        t.file(&format!("d{:02}/{}{i:06}", i % 100, "n".repeat(40)), b"");
    }
    let archive = Image::new(vec![Layer::plain(t.finish())]).build().archive;
    let e = import_oci(&mut conn.client, "oom", &archive).await.unwrap_err();
    assert_eq!(e.code(), Code::ResourceExhausted, "{e:?}");
    assert!(e.message().contains("out of memory"), "{e:?}");
    env.assert_clean(&mut conn.client, "oom", "oom").await;
    conn.close().await;
}

#[tokio::test]
async fn import_tar_through_the_worker_writes_the_stream_owned_by_root() {
    let Some(env) = Env::new("tar") else { return };
    let svc = env.service(worker_bin(), 256 * MIB, Duration::from_secs(120));
    let mut conn = connect(&svc).await;
    let mut t = RawTar::default();
    t.dir("etc/")
        .file("etc/hello", b"hello from the memfd")
        .file_owned("etc/owned", b"o", 0o640, 1000, 1000)
        .hardlink("etc/owned-link", "etc/owned")
        .file_owned("etc/none", b"n", 0o000, 0, 0)
        .hardlink("etc/none-link", "etc/none")
        .file_owned("etc/exec-only", b"x", 0o111, 0, 0)
        .hardlink("etc/exec-only-link", "etc/exec-only");
    let tar = t.finish();
    let resp = import_tar(&mut conn.client, "tar", &tar).await.unwrap();
    assert_eq!(resp.bytes_received, tar.len() as u64);
    let frame = resp.frame.unwrap();
    let object = env.cfg.pool_root.join("objects").join(&frame.objects[0]);
    assert_eq!(std::fs::read(object.join("etc/hello")).unwrap(), b"hello from the memfd");
    for (name, mode) in [("etc/owned", 0o640), ("etc/none", 0o000), ("etc/exec-only", 0o111)] {
        let m = std::fs::metadata(object.join(name)).unwrap();
        assert_eq!((m.uid(), m.gid(), m.mode() & 0o777, m.nlink()), (0, 0, mode, 2), "{name}");
    }
    assert_eq!(env.cgroup.leftover_workers(), Vec::<PathBuf>::new());

    // An empty stream is refused before any worker runs.
    let e = import_tar(&mut conn.client, "tar", &[]).await.unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "{e:?}");
    conn.close().await;
}

/// The stream of an owner goes through an unnamed file of the pool instead of a `memfd`.
#[tokio::test]
async fn an_owner_imports_through_a_spool_and_exports_within_limits() {
    let Some(env) = Env::new("bound") else { return };
    let svc = env.service(worker_bin(), 256 * MIB, Duration::from_secs(120));
    let mut conn = connect(&svc.bound_to("bob")).await;
    let admin = connect(&svc).await;
    let big = vec![0xff; agentd::service::limits::MAX_PATCH_BYTES / 3 + 1];
    let mut ids = Vec::new();
    for content in [b"old".as_slice(), b"new", &big] {
        let mut t = RawTar::default();
        t.file("f", content);
        let r = import_tar(&mut conn.client, "bob", &t.finish()).await.unwrap();
        ids.push(r.frame.unwrap().frame_id);
    }
    let export = |target: &str| proto::ExportPatchRequest {
        base_frame_id: ids[0].clone(),
        target_frame_id: target.into(),
        ..Default::default()
    };
    let p = conn.client.export_patch(export(&ids[1])).await.unwrap().into_inner();
    assert_eq!(p.unified_diff, b"--- a/f\n+++ b/f\n+new\n");
    // Every byte becomes three.
    let e = conn.client.export_patch(export(&ids[2])).await.unwrap_err();
    assert_eq!(e.code(), Code::ResourceExhausted, "{e:?}");
    let mut client = admin.client.clone().max_decoding_message_size(usize::MAX);
    let p = client.export_patch(export(&ids[2])).await.unwrap().into_inner();
    assert!(p.unified_diff.len() > 3 * big.len());
    drop(client);
    admin.close().await;
    conn.close().await;
}

/// An owner who stops sending does not keep a permit for ever, and has only one for images.
#[tokio::test]
async fn an_owner_who_stops_sending_is_cut_off() {
    let Some(env) = Env::new("stalls") else { return };
    let svc = env
        .service(worker_bin(), 256 * MIB, Duration::from_secs(120))
        .with_owner_import_deadline(Duration::from_secs(2));
    let mut tar = RawTar::default();
    tar.file("a", b"a");
    let tar = tar.finish();
    let image = Image::new(vec![Layer::gzip(tar.clone())]).build().archive;
    let admin = connect(&svc).await;
    let (a, b, c) = (svc.bound_to("a"), svc.bound_to("b"), svc.bound_to("c"));
    let (mut a, mut b, mut c) = (connect(&a).await, connect(&b).await, connect(&c).await);

    // Something comes all the time, but never the end.
    let stall = |client: &FrameServiceClient<Channel>, bytes: &[u8]| {
        let mut client = client.clone();
        let first = oci_msgs("", &bytes[..512]);
        let more = empty_chunks();
        tokio::spawn(async move {
            client
                .import_oci(tokio_stream::StreamExt::chain(tokio_stream::iter(first), more))
                .await
                .map(drop)
        })
    };
    let began = Instant::now();
    let of_a = stall(&a.client, &image);
    let of_b = stall(&b.client, &image);
    tokio::time::sleep(Duration::from_millis(300)).await;
    for conn in [&mut a, &mut c] {
        let e = import_oci(&mut conn.client, "", &image).await.unwrap_err();
        assert_eq!(e.code(), Code::ResourceExhausted, "{e:?}");
    }
    import_oci(&mut admin.client.clone(), "c", &image).await.unwrap();
    for call in [of_a, of_b] {
        let e = call.await.unwrap().unwrap_err();
        assert_eq!(e.code(), Code::DeadlineExceeded, "{e:?}");
    }
    assert!(began.elapsed() >= Duration::from_secs(2));
    for conn in [&mut a, &mut b] {
        import_oci(&mut conn.client, "", &image).await.unwrap();
    }

    let (tx, rx) = tokio::sync::mpsc::channel(8);
    for m in tar_msgs("", &tar[..512]) {
        tx.try_send(m).unwrap();
    }
    let e = a
        .client
        .import_tar(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::DeadlineExceeded, "{e:?}");
    import_tar(&mut a.client, "", &tar).await.unwrap();
    for conn in [admin, a, b, c] {
        conn.close().await;
    }
}

/// Empty chunks, for as long as somebody asks.
fn empty_chunks() -> impl tokio_stream::Stream<Item = ImportOciRequest> {
    let ticks = tokio_stream::wrappers::IntervalStream::new(tokio::time::interval(Duration::from_millis(50)));
    tokio_stream::StreamExt::map(ticks, |_| ImportOciRequest {
        chunk: Some(proto::import_oci_request::Chunk::Data(Vec::new())),
    })
}

#[tokio::test]
async fn import_tar_permits_run_out_and_come_back() {
    let Some(env) = Env::new("permits") else { return };
    let svc = env
        .service(worker_bin(), 256 * MIB, Duration::from_secs(120))
        .with_max_concurrent_tar_imports(1);
    let mut conn = connect(&svc).await;
    let mut t = RawTar::default();
    t.file("a", b"a");
    let tar = t.finish();

    // Header and half the stream, then wait: it holds the only permit.
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    for m in tar_msgs("slow", &tar[..512]) {
        tx.try_send(m).unwrap();
    }
    let mut client = conn.client.clone();
    let first = tokio::spawn(async move {
        client
            .import_tar(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await
            .map(tonic::Response::into_inner)
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let e = import_tar(&mut conn.client, "other", &tar).await.unwrap_err();
    assert_eq!(e.code(), Code::ResourceExhausted, "{e:?}");

    for m in tar_msgs("slow", &tar[512..]).into_iter().skip(1) {
        tx.send(m).await.unwrap();
    }
    drop(tx);
    first.await.unwrap().unwrap();
    import_tar(&mut conn.client, "other", &tar).await.unwrap();
    conn.close().await;
}

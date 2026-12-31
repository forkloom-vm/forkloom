//! `FrameService.ImportOci` over a real tonic transport, on the production `TreeStoreBackend`
//! with a plain-directory test pool and the isolated unpack worker.
//!
//! Tests that reach the worker need root and print `skipping` otherwise; the header and label
//! checks, which answer before the worker is needed, run as any user.

#![cfg(target_os = "linux")]
#![allow(clippy::result_large_err)]

#[path = "../../aos-store/tests/oci_fixture/mod.rs"]
mod oci_fixture;
mod unpack_support;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use agentd::backend::{InMemorySandboxBackend, LocalDevTreeBackend, ProductionRecoveryHooks, TreeStoreBackend};
use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::frame_service_server::FrameServiceServer;
use agentd::proto::{
    self, FrameDurability, GetFrameRequest, IdempotencyKey, ImportOciHeader, ImportOciRequest,
    ImportOciResponse, ImportTarHeader, ImportTarRequest, ListFramesRequest,
};
use agentd::service::{AgentdService, LABEL_CONFIG_DIGEST, LABEL_MANIFEST_DIGEST};
use aos_meta::{FsArtifactBackend, ManualClock, MetaConfig, MetaEngine};
use aos_store::{TreeStore, TreeStoreConfig};
use aos_types::BootId;
use oci_fixture::{Image, Layer, RawTar, sha256_hex};
use unpack_support::{TestCgroup, can_unpack};
use tonic::transport::Channel;
use tonic::{Code, Status};

static SEQ: AtomicU32 = AtomicU32::new(0);
const BOOT: &str = "44444444-4444-4444-8444-444444444444";

struct Env {
    root: PathBuf,
    cfg: MetaConfig,
    tmpfs: PathBuf,
    clock: Arc<ManualClock>,
    cgroup: TestCgroup,
}

impl Env {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "forkloom-oci-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let tmpfs = root.join("tmpfs");
        std::fs::create_dir_all(&tmpfs).unwrap();
        let mut cfg = MetaConfig::new(root.join("meta"), root.join("pool"));
        cfg.allow_same_fs_for_testing = true;
        Self {
            root,
            cfg,
            tmpfs,
            clock: Arc::new(ManualClock::new(1_760_000_000_000)),
            cgroup: TestCgroup::new(tag),
        }
    }

    fn service(&self) -> AgentdService {
        let store = TreeStore::open(TreeStoreConfig::for_testing(&self.cfg.pool_root)).unwrap();
        let hooks = Box::new(ProductionRecoveryHooks::new(store.clone(), self.root.join("cgroups")));
        let (engine, _) =
            MetaEngine::open_and_recover(self.cfg.clone(), BootId::parse(BOOT).unwrap(), hooks, self.clock.clone())
                .unwrap();
        let tree = TreeStoreBackend::new(store).with_unpack_worker(self.cgroup.settings(engine.daemon_epoch().get()));
        AgentdService::new(engine, Arc::new(tree), Arc::new(InMemorySandboxBackend::new()))
    }

    /// Nothing of a finished import is left: no worker cgroup, no object.
    fn assert_no_leftovers(&self) {
        assert_eq!(self.cgroup.leftover_workers(), Vec::<PathBuf>::new());
        let objects: Vec<_> = std::fs::read_dir(self.cfg.pool_root.join("objects")).unwrap().collect();
        assert!(objects.is_empty(), "{objects:?}");
    }

    fn dev_service(&self) -> AgentdService {
        let (engine, _) = MetaEngine::open_and_recover(
            self.cfg.clone(),
            BootId::parse(BOOT).unwrap(),
            Box::new(FsArtifactBackend::new(&self.tmpfs)),
            self.clock.clone(),
        )
        .unwrap();
        AgentdService::new(
            engine,
            Arc::new(LocalDevTreeBackend::new(self.root.join("worlds"))),
            Arc::new(InMemorySandboxBackend::new()),
        )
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

fn header(owner: &str) -> ImportOciHeader {
    ImportOciHeader {
        owner: owner.into(),
        durability: FrameDurability::Durable as i32,
        ..Default::default()
    }
}

fn messages(h: ImportOciHeader, archive: &[u8]) -> Vec<ImportOciRequest> {
    let mut out = vec![ImportOciRequest {
        chunk: Some(proto::import_oci_request::Chunk::Header(h)),
    }];
    out.extend(archive.chunks(64 * 1024).map(|c| ImportOciRequest {
        chunk: Some(proto::import_oci_request::Chunk::Data(c.to_vec())),
    }));
    out
}

async fn import(client: &mut FrameServiceClient<Channel>, h: ImportOciHeader, archive: &[u8]) -> Result<ImportOciResponse, Status> {
    client
        .import_oci(tokio_stream::iter(messages(h, archive)))
        .await
        .map(tonic::Response::into_inner)
}

fn layer(f: impl FnOnce(&mut RawTar)) -> Vec<u8> {
    let mut t = RawTar::default();
    f(&mut t);
    t.finish()
}

fn image(marker: &str) -> Image {
    Image::new(vec![Layer::gzip(layer(|t| {
        t.dir("etc/")
            .file("etc/marker", marker.as_bytes())
            .file_owned("etc/owned", b"o", 0o640, 1000, 1000)
            .symlink("bin/sh", "/bin/busybox")
            .header(&oci_fixture::Hdr::new("dev/console", b'3'));
    }))])
}

/// An image whose layer blob does not match its digest.
fn tampered() -> Vec<u8> {
    let img = image("t");
    let built = img.build();
    let blob = &img.layers[0].blob;
    let pos = built.archive.windows(blob.len()).position(|w| w == &blob[..]).unwrap();
    let mut bad = built.archive;
    bad[pos + blob.len() / 2] ^= 0xff;
    bad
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

#[tokio::test]
async fn import_oci_commits_a_frame_labelled_with_its_digests() {
    if !can_unpack("ImportOci commit test") {
        return;
    }
    let env = Env::new("commit");
    let svc = env.service();
    let mut conn = connect(&svc).await;
    let built = image("one").build();
    let mut h = header("alice");
    h.labels = HashMap::from([("app".to_owned(), "demo".to_owned())]);
    h.timeline_name = "main".into();
    let resp = import(&mut conn.client, h, &built.archive).await.unwrap();

    let manifest = format!("sha256:{}", sha256_hex(&built.manifest));
    assert_eq!(resp.manifest_digest, manifest);
    assert_eq!(resp.config_digest, format!("sha256:{}", sha256_hex(&built.config)));
    assert_eq!(resp.skipped_special_entries, 1);
    assert_eq!(resp.bytes_received, built.archive.len() as u64);
    assert_eq!(resp.image_config.as_ref().unwrap().cmd, ["/bin/sh"]);
    let frame = resp.frame.unwrap();
    assert_eq!(frame.labels[LABEL_MANIFEST_DIGEST], manifest);
    assert_eq!(frame.labels[LABEL_CONFIG_DIGEST], resp.config_digest);
    assert_eq!(frame.labels["app"], "demo");
    assert_eq!(resp.timeline.unwrap().head_frame_id, frame.frame_id);
    let got = conn
        .client
        .get_frame(GetFrameRequest {
            frame_id: frame.frame_id.clone(),
        })
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap();
    assert_eq!(got.state, proto::FrameStateKind::FrameStateCommitted as i32);
    let object = env.cfg.pool_root.join("objects").join(&got.objects[0]);
    assert_eq!(std::fs::read(object.join("etc/marker")).unwrap(), b"one");
    // Image owners land on disk unshifted (R-009 design-final §十一.6).
    let owned = std::fs::metadata(object.join("etc/owned")).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!((owned.uid(), owned.gid(), owned.mode() & 0o7777), (1000, 1000, 0o640));
    assert_eq!(env.cgroup.leftover_workers(), Vec::<PathBuf>::new());
    conn.close().await;
}

#[tokio::test]
async fn replays_survive_a_restart_and_conflicts_are_caught_there_too() {
    if !can_unpack("ImportOci replay test") {
        return;
    }
    let env = Env::new("replay");
    let key = IdempotencyKey {
        owner: "bob".into(),
        request_id: "img-1".into(),
    };
    let with_key = || {
        let mut h = header("bob");
        h.idempotency_key = Some(key.clone());
        h
    };
    let first_image = image("a").build().archive;
    let first = {
        let svc = env.service();
        let mut conn = connect(&svc).await;
        let r = import(&mut conn.client, with_key(), &first_image).await.unwrap();
        conn.close().await;
        r
    };

    // A fresh agentd: the in-process digests are gone, only the redb record remains.
    let svc = env.service();
    let mut conn = connect(&svc).await;
    let again = import(&mut conn.client, with_key(), &first_image).await.unwrap();
    assert_eq!(again.frame.as_ref().unwrap().frame_id, first.frame.as_ref().unwrap().frame_id);
    assert_eq!(again.manifest_digest, first.manifest_digest);
    assert_eq!(again.config_digest, first.config_digest);
    assert_eq!(again.image_config, first.image_config);
    assert_eq!(again.skipped_special_entries, first.skipped_special_entries);

    let other = import(&mut conn.client, with_key(), &image("b").build().archive).await.unwrap_err();
    assert_eq!(other.code(), Code::AlreadyExists, "{other:?}");
    assert_eq!(frames(&mut conn.client, "bob").await.len(), 1);
    // The replay's worker (stopped after pass 1) is gone too.
    assert_eq!(env.cgroup.leftover_workers(), Vec::<PathBuf>::new());
    conn.close().await;
}

#[tokio::test]
async fn a_rejected_image_leaves_no_frame_and_no_object() {
    if !can_unpack("ImportOci rejection test") {
        return;
    }
    let env = Env::new("reject");
    let svc = env.service();
    let mut conn = connect(&svc).await;
    let err = import(&mut conn.client, header("carol"), &tampered()).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument, "{err:?}");
    assert!(err.message().contains("digest mismatch"), "{err:?}");
    assert!(frames(&mut conn.client, "carol").await.is_empty());
    env.assert_no_leftovers();
    conn.close().await;
}

#[tokio::test]
async fn reserved_labels_volatile_frames_and_too_many_labels_are_refused() {
    let env = Env::new("labels");
    let svc = env.service();
    let mut conn = connect(&svc).await;
    let archive = image("x").build().archive;

    let mut h = header("dan");
    h.labels = HashMap::from([(LABEL_MANIFEST_DIGEST.to_owned(), "sha256:forged".to_owned())]);
    let e = import(&mut conn.client, h, &archive).await.unwrap_err();
    assert!(e.code() == Code::InvalidArgument && e.message().contains("reserved"), "{e:?}");

    let mut h = header("dan");
    h.durability = FrameDurability::Volatile as i32;
    let e = import(&mut conn.client, h, &archive).await.unwrap_err();
    assert!(e.code() == Code::InvalidArgument && e.message().contains("DURABLE"), "{e:?}");

    let mut h = header("dan");
    h.labels = (0..31).map(|i| (format!("k{i}"), "v".to_owned())).collect();
    let e = import(&mut conn.client, h, &archive).await.unwrap_err();
    assert!(e.code() == Code::InvalidArgument && e.message().contains("at most 30"), "{e:?}");

    let mut h = header("dan");
    h.platform = "linux".into();
    let e = import(&mut conn.client, h, &archive).await.unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "{e:?}");

    // ImportTar refuses the reserved namespace too, so its idempotency records can never
    // pass for an ImportOci one.
    let tar = ImportTarRequest {
        chunk: Some(proto::import_tar_request::Chunk::Header(ImportTarHeader {
            owner: "dan".into(),
            durability: FrameDurability::Durable as i32,
            labels: HashMap::from([(LABEL_CONFIG_DIGEST.to_owned(), "x".to_owned())]),
            ..Default::default()
        })),
    };
    let data = ImportTarRequest {
        chunk: Some(proto::import_tar_request::Chunk::Data(layer(|t| {
            t.file("a", b"a");
        }))),
    };
    let e = conn.client.import_tar(tokio_stream::iter(vec![tar, data])).await.unwrap_err();
    assert!(e.code() == Code::InvalidArgument && e.message().contains("reserved"), "{e:?}");
    assert!(frames(&mut conn.client, "dan").await.is_empty());
    conn.close().await;
}

#[tokio::test]
async fn a_bad_header_is_refused_before_any_data_is_read() {
    let env = Env::new("header");
    let svc = env.service();
    let conn = connect(&svc).await;
    let pin = |pin_id: &str, owner: &str, lease_ttl_ms| {
        Some(proto::PinSpec {
            pin_id: pin_id.into(),
            owner: owner.into(),
            lease_ttl_ms,
        })
    };
    type Edit = Box<dyn Fn(&mut ImportOciHeader)>;
    let cases: Vec<(&str, Edit, Code)> = vec![
        ("empty owner", Box::new(|h| h.owner.clear()), Code::InvalidArgument),
        ("zero pin lease", Box::new(move |h| h.pin = pin("p", "jo", 0)), Code::InvalidArgument),
        ("pin of another owner", Box::new(move |h| h.pin = pin("p", "kim", 1000)), Code::PermissionDenied),
        ("timeline with a newline", Box::new(|h| h.timeline_name = "main\n".into()), Code::InvalidArgument),
        (
            "empty label key",
            Box::new(|h| h.labels = HashMap::from([(String::new(), "v".to_owned())])),
            Code::InvalidArgument,
        ),
        (
            "idempotency key of another owner",
            Box::new(|h| {
                h.idempotency_key = Some(IdempotencyKey {
                    owner: "kim".into(),
                    request_id: "r".into(),
                })
            }),
            Code::PermissionDenied,
        ),
    ];
    for (what, edit, code) in cases {
        let mut h = header("jo");
        edit(&mut h);
        // The stream stays open after the header: an answer proves nothing was waited for.
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.send(ImportOciRequest {
            chunk: Some(proto::import_oci_request::Chunk::Header(h)),
        })
        .await
        .unwrap();
        let mut client = conn.client.clone();
        let call = client.import_oci(tokio_stream::wrappers::ReceiverStream::new(rx));
        let e = tokio::time::timeout(Duration::from_secs(10), call)
            .await
            .unwrap_or_else(|_| panic!("{what}: no answer before the archive was sent"))
            .unwrap_err();
        assert_eq!(e.code(), code, "{what}: {e:?}");
        drop(tx);
    }
    let mut client = conn.client.clone();
    assert!(frames(&mut client, "jo").await.is_empty());
    conn.close().await;
}

#[tokio::test]
async fn the_dev_backend_does_not_offer_import_oci() {
    let env = Env::new("dev");
    let svc = env.dev_service();
    let mut conn = connect(&svc).await;
    let e = import(&mut conn.client, header("erin"), &image("x").build().archive).await.unwrap_err();
    assert_eq!(e.code(), Code::Unimplemented, "{e:?}");
    conn.close().await;
}

/// Start an import that sends its header and half an archive, or all of it, then waits.
fn open_import(
    client: &FrameServiceClient<Channel>,
    owner: &str,
    whole: bool,
) -> (
    tokio::sync::mpsc::Sender<ImportOciRequest>,
    tokio::task::JoinHandle<Result<tonic::Response<ImportOciResponse>, Status>>,
) {
    let archive = image("slow").build().archive;
    let len = if whole {
        archive.len()
    } else {
        archive.len() / 2
    };
    let msgs = messages(header(owner), &archive[..len]);
    let (tx, rx) = tokio::sync::mpsc::channel(msgs.len());
    for m in msgs {
        tx.try_send(m).unwrap();
    }
    let mut client = client.clone();
    let call = tokio::spawn(async move {
        client
            .import_oci(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await
    });
    (tx, call)
}

#[tokio::test]
async fn a_second_import_is_refused_while_one_is_running() {
    if !can_unpack("ImportOci concurrency test") {
        return;
    }
    let env = Env::new("concurrent");
    let svc = env.service();
    let mut conn = connect(&svc).await;
    let (tx, first) = open_import(&conn.client, "fay", false);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let e = import(&mut conn.client, header("gil"), &tampered()).await.unwrap_err();
    assert_eq!(e.code(), Code::ResourceExhausted, "{e:?}");

    // Ending the stream early leaves a truncated archive: the first import fails on its own.
    drop(tx);
    let first = first.await.unwrap().unwrap_err();
    assert_eq!(first.code(), Code::InvalidArgument, "{first:?}");
    let e = import(&mut conn.client, header("gil"), &tampered()).await.unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "the permit must be free again: {e:?}");
    conn.close().await;
}

#[tokio::test]
async fn a_client_that_disconnects_mid_stream_leaves_nothing_behind() {
    if !can_unpack("ImportOci disconnect test") {
        return;
    }
    let env = Env::new("disconnect");
    let svc = env.service();
    let mut conn = connect(&svc).await;
    let (tx, first) = open_import(&conn.client, "hal", false);
    tokio::time::sleep(Duration::from_millis(300)).await;
    first.abort();
    drop(tx);

    // The import task notices, gives the permit back, and the next import runs.
    let mut last = None;
    for _ in 0..100 {
        let e = import(&mut conn.client, header("ida"), &tampered()).await.unwrap_err();
        if e.code() != Code::ResourceExhausted {
            last = Some(e);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let e = last.expect("the permit was never released");
    assert_eq!(e.code(), Code::InvalidArgument, "{e:?}");
    assert!(frames(&mut conn.client, "hal").await.is_empty());

    // One that has sent everything but has not said so.
    let (_tx, call) = open_import(&conn.client, "jim", true);
    tokio::time::sleep(Duration::from_millis(300)).await;
    call.abort();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(frames(&mut conn.client, "jim").await.is_empty());
    env.assert_no_leftovers();
    conn.close().await;
}

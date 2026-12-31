//! What the tests of owners share.
#![allow(dead_code)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use agentd::backend::{
    Admission, InMemorySandboxBackend, LocalDevTreeBackend, SandboxBackend, SandboxExecRequest,
    SandboxExecResult, SandboxOutputChunk, SpawnWorldSpec, TreeBackend,
};
use agentd::error::{BackendError, decode_error_detail};
use agentd::proto::frame_service_server::FrameServiceServer;
use agentd::proto::world_service_server::WorldServiceServer;
use agentd::proto::{ErrorCode, IdempotencyKey};
use agentd::service::AgentdService;
use aos_meta::{FsArtifactBackend, ManualClock, MetaConfig, MetaEngine};
use aos_sandbox::{FileOp, FileReply};
use aos_types::{BootId, WorldId};
use hyper_util::rt::TokioIo;
use tokio::io::DuplexStream;
use tokio::sync::mpsc;
use tonic::Status;
use tonic::transport::{Channel, Endpoint, Server, Uri};

/// The dev backend on `root`.
pub fn open(root: &Path) -> AgentdService {
    open_with(root, Arc::new(InMemorySandboxBackend::new()))
}

pub fn open_with(root: &Path, sandbox: Arc<dyn SandboxBackend>) -> AgentdService {
    open_seeded(root, sandbox, |_| {})
}

/// `seed` puts records in before the service starts.
pub fn open_seeded(
    root: &Path,
    sandbox: Arc<dyn SandboxBackend>,
    seed: impl FnOnce(&mut MetaEngine),
) -> AgentdService {
    let tree = Arc::new(LocalDevTreeBackend::new(root.join("worlds")));
    let clock = Arc::new(ManualClock::new(1_760_000_000_000));
    open_on(root, tree, sandbox, clock, seed)
}

pub fn open_on(
    root: &Path,
    tree: Arc<dyn TreeBackend>,
    sandbox: Arc<dyn SandboxBackend>,
    clock: Arc<ManualClock>,
    seed: impl FnOnce(&mut MetaEngine),
) -> AgentdService {
    AgentdService::new(recover(root, clock, seed), tree, sandbox)
}

pub fn recover(
    root: &Path,
    clock: Arc<ManualClock>,
    seed: impl FnOnce(&mut MetaEngine),
) -> MetaEngine {
    let tmpfs = root.join("tmpfs");
    std::fs::create_dir_all(&tmpfs).unwrap();
    let mut cfg = MetaConfig::new(root.join("meta"), root.join("pool"));
    cfg.allow_same_fs_for_testing = true;
    let (mut engine, _) = MetaEngine::open_and_recover(
        cfg,
        BootId::parse("33333333-3333-4333-8333-333333333333").unwrap(),
        Box::new(FsArtifactBackend::new(&tmpfs)),
        clock,
    )
    .unwrap();
    seed(&mut engine);
    engine
}

/// A client of `svc`: calls that stream need a real transport.
pub async fn connect(svc: &AgentdService) -> Channel {
    let (client, server) = tokio::io::duplex(256 * 1024);
    connect_over(svc, client, server).await
}

/// Like [`connect`], over the two ends of something else.
pub async fn connect_over(
    svc: &AgentdService,
    client: DuplexStream,
    server: DuplexStream,
) -> Channel {
    let server = Server::builder()
        .add_service(FrameServiceServer::new(svc.clone()))
        .add_service(WorldServiceServer::new(svc.clone()))
        .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(server)));
    tokio::spawn(server);
    let mut client = Some(TokioIo::new(client));
    Endpoint::try_from("http://[::]:1")
        .unwrap()
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let c = client.take();
            async move { c.ok_or_else(|| std::io::Error::other("one connection only")) }
        }))
        .await
        .unwrap()
}

pub fn code(e: &Status) -> ErrorCode {
    decode_error_detail(e)
        .unwrap_or_else(|| panic!("no detail in {e:?}"))
        .code()
}

pub fn key(owner: &str, id: &str) -> Option<IdempotencyKey> {
    Some(IdempotencyKey {
        owner: owner.into(),
        request_id: id.into(),
    })
}

/// The dev sandbox with a guest that does not keep to what it was asked:
/// * `flood` returns 1 MiB of each stream, whatever the limit;
/// * `wait` runs until [`Unruly::release`], whatever the timeout;
/// * so does what is done with a file or directory of that name, before it starts.
#[derive(Default)]
pub struct Unruly {
    inner: InMemorySandboxBackend,
    waiting: AtomicUsize,
    /// Operations on files that were started.
    pub files: AtomicUsize,
    released: (Mutex<bool>, Condvar),
}

impl Unruly {
    pub fn release(&self) {
        *self.released.0.lock().unwrap() = true;
        self.released.1.notify_all();
    }

    fn wait(&self) {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let open = self.released.0.lock().unwrap();
        drop(self.released.1.wait_while(open, |open| !*open).unwrap());
        self.waiting.fetch_sub(1, Ordering::SeqCst);
    }

    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }
}

impl SandboxBackend for Unruly {
    fn enabled_drivers(&self) -> Vec<String> {
        self.inner.enabled_drivers()
    }

    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<(), BackendError> {
        self.inner.spawn_world(spec)
    }

    fn exec(
        &self,
        world: WorldId,
        mut req: SandboxExecRequest,
        chunks: mpsc::Sender<SandboxOutputChunk>,
    ) -> Result<SandboxExecResult, BackendError> {
        let command = req.argv[0].clone();
        if command == "wait" {
            self.wait();
        }
        if command == "flood" {
            req.argv = vec!["echo".into()];
        }
        let mut r = self.inner.exec(world, req, chunks)?;
        if command == "flood" {
            r.stdout.head = vec![b'x'; 1024 * 1024];
            r.stderr.tail = vec![b'x'; 1024 * 1024];
        }
        Ok(r)
    }

    fn files(
        &self,
        world: WorldId,
        op: FileOp<'_>,
        admission: &Admission,
    ) -> Result<FileReply, BackendError> {
        self.files.fetch_add(1, Ordering::SeqCst);
        let (FileOp::Read { path, .. }
        | FileOp::List { path, .. }
        | FileOp::Write { path, .. }
        | FileOp::Unpack {
            directory: path, ..
        }) = &op;
        if path.ends_with("/wait") {
            self.wait();
        }
        self.inner.files(world, op, admission)
    }

    fn freeze_and_sync(&self, world: WorldId, sync: bool) -> Result<bool, BackendError> {
        self.inner.freeze_and_sync(world, sync)
    }

    fn unfreeze(&self, world: WorldId) -> Result<(), BackendError> {
        self.inner.unfreeze(world)
    }

    fn destroy_world(&self, world: WorldId) -> Result<(), BackendError> {
        self.inner.destroy_world(world)
    }
}

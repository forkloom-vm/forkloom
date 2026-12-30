//! What the tests of owners share.
#![allow(dead_code)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use agentd::backend::{
    InMemorySandboxBackend, LocalDevTreeBackend, SandboxBackend, SandboxExecRequest,
    SandboxExecResult, SandboxOutputChunk, SpawnWorldSpec, TreeBackend,
};
use agentd::error::{BackendError, decode_error_detail};
use agentd::proto::{ErrorCode, IdempotencyKey};
use agentd::service::AgentdService;
use aos_meta::{FsArtifactBackend, ManualClock, MetaConfig, MetaEngine};
use aos_types::{BootId, WorldId};
use tokio::sync::mpsc;
use tonic::Status;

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
    AgentdService::new(engine, tree, sandbox)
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
/// * `wait` runs until [`Unruly::release`], whatever the timeout.
#[derive(Default)]
pub struct Unruly {
    inner: InMemorySandboxBackend,
    waiting: AtomicUsize,
    released: (Mutex<bool>, Condvar),
}

impl Unruly {
    pub fn release(&self) {
        *self.released.0.lock().unwrap() = true;
        self.released.1.notify_all();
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
            self.waiting.fetch_add(1, Ordering::SeqCst);
            let open = self.released.0.lock().unwrap();
            drop(self.released.1.wait_while(open, |open| !*open).unwrap());
            self.waiting.fetch_sub(1, Ordering::SeqCst);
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

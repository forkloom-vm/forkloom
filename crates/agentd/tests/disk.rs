//! What a pool that fills up means for requests (R-046 design, D8), with a pool that is as full as
//! the test says. The real ones are in `linux_cold_fork_e2e`.

#![allow(clippy::result_large_err)] // `tonic::Status`

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use agentd::backend::{
    Admission, ImportInput, InMemorySandboxBackend, LocalDevTreeBackend, MergeResult, PatchLimits,
    SandboxBackend, SandboxExecRequest, SandboxExecResult, SandboxOutputChunk, SpawnWorldSpec,
    TreeBackend, ValidatedPatchBundle,
};
use agentd::error::BackendError;
use agentd::proto::frame_service_server::FrameService;
use agentd::proto::system_service_server::SystemService;
use agentd::proto::world_service_server::WorldService;
use agentd::proto::*;
use agentd::service::AgentdService;
use agentd::space::{Floor, PoolStatus};
use aos_meta::{CommitFrameRequest, CommitProofBundle, MetaEngine};
use aos_meta::{FrameDurability as Durability, ManualClock, ObjectKind, PrepareFrameRequest};
use aos_sandbox::{FileOp, FileReply};
use aos_store::layered::KeptUntilDeleted;
use aos_store::quota::DiskUse;
use aos_types::{PersistProof, Persisted, WorldId};
use common::{code, connect, key};
use tokio::sync::mpsc;
use tonic::{Request, Status};

const MAX: u64 = 1 << 30;

struct Pool {
    inner: LocalDevTreeBackend,
    /// What is still left.
    left: Mutex<Option<Floor>>,
    /// Worlds that nobody deletes yet.
    trash: Mutex<Vec<Option<KeptUntilDeleted>>>,
    limits: Mutex<Vec<Option<u64>>>,
    /// How often layers were to be merged.
    merges: AtomicUsize,
}

impl TreeBackend for Pool {
    fn room(&self, floor: Floor) -> Result<(), BackendError> {
        match (*self.left.lock().unwrap(), floor) {
            (Some(Floor::Reserve), _) | (Some(Floor::Quarter), Floor::Quarter) => Ok(()),
            _ => Err(BackendError::ResourceExhausted("the pool is full".into())),
        }
    }
    fn merge_layers(&self, _: &Path, _: &str) -> Result<Option<MergeResult>, BackendError> {
        self.merges.fetch_add(1, Ordering::Relaxed);
        Ok(None)
    }
    fn pool_status(&self) -> Result<PoolStatus, BackendError> {
        Ok(PoolStatus {
            total: 100,
            free: 30,
            reserve: 10,
            accepts_worlds: self.room(Floor::Reserve).is_ok(),
        })
    }
    fn world_disk_limit(&self, asked: u64) -> Result<Option<u64>, BackendError> {
        match asked {
            0 => Ok(Some(MAX)),
            n if n <= MAX => Ok(Some(n)),
            _ => Err(BackendError::InvalidArgument("too much".into())),
        }
    }
    fn world_disk(&self, _: &Path) -> Result<Option<DiskUse>, BackendError> {
        let limit = self.limits.lock().unwrap().last().unwrap().unwrap();
        Ok(Some(DiskUse { used: 5, limit }))
    }
    fn import_tar(
        &self,
        to: &Path,
        input: &ImportInput,
        cancel: &AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        self.inner.import_tar(to, input, cancel)
    }
    fn create_writable_clone(
        &self,
        base: &Path,
        world: WorldId,
        limit: Option<u64>,
    ) -> Result<PathBuf, BackendError> {
        self.limits.lock().unwrap().push(limit);
        self.inner.create_writable_clone(base, world, limit)
    }
    fn snapshot_readonly(&self, live: &Path, to: &Path) -> Result<PersistProof, BackendError> {
        self.inner.snapshot_readonly(live, to)
    }
    fn destroy_subvolume(&self, path: &Path) -> Result<(), BackendError> {
        self.inner.destroy_subvolume(path)
    }
    fn destroy_world_root(
        &self,
        path: &Path,
        kept: Option<KeptUntilDeleted>,
    ) -> Result<(), BackendError> {
        self.trash.lock().unwrap().push(kept);
        self.inner.destroy_subvolume(path)
    }
    fn export_patch(
        &self,
        base: &Path,
        to: &Path,
        limits: &PatchLimits,
        cancel: &AtomicBool,
    ) -> Result<ValidatedPatchBundle, BackendError> {
        self.inner.export_patch(base, to, limits, cancel)
    }
}

/// The dev sandbox, in which worlds do not start if `broken`.
#[derive(Default)]
struct Sandbox {
    inner: InMemorySandboxBackend,
    broken: AtomicBool,
}

impl SandboxBackend for Sandbox {
    fn enabled_drivers(&self) -> Vec<String> {
        self.inner.enabled_drivers()
    }
    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<(), BackendError> {
        if self.broken.load(Ordering::Relaxed) {
            return Err(BackendError::Internal("no sandbox".into()));
        }
        self.inner.spawn_world(spec)
    }
    fn exec(
        &self,
        world: WorldId,
        req: SandboxExecRequest,
        chunks: mpsc::Sender<SandboxOutputChunk>,
    ) -> Result<SandboxExecResult, BackendError> {
        self.inner.exec(world, req, chunks)
    }
    fn files(
        &self,
        world: WorldId,
        op: FileOp<'_>,
        admission: &Admission,
    ) -> Result<FileReply, BackendError> {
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

struct Env {
    _root: tempfile::TempDir,
    pool: Arc<Pool>,
    sandbox: Arc<Sandbox>,
    clock: Arc<ManualClock>,
    svc: AgentdService,
    /// A frame of alice and one of bob.
    base: [String; 2],
}

fn frame(meta: &mut MetaEngine, owner: &str) -> String {
    let req = PrepareFrameRequest {
        owner: owner.into(),
        durability: Durability::Durable,
        parent: None,
        object_kinds: vec![ObjectKind::TreeSubvol],
        labels: Default::default(),
        source_world: None,
    };
    let f = meta.prepare_frame(&req, None).unwrap();
    let object = f.expected_objects[0];
    let dir = meta.config().objects_dir().join(object.name());
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("f"), "x").unwrap();
    let proof = PersistProof::fsync_subvolume(&dir).unwrap();
    let req = CommitFrameRequest {
        frame_id: f.frame_id,
        owner: owner.into(),
        disk_clean: true,
        fence: None,
        pin: None,
        timeline: None,
        vm_snapshot: None,
    };
    let proofs = CommitProofBundle::new().with_persisted(Persisted::new(object, proof));
    meta.commit_frame(&req, proofs, None).unwrap();
    f.frame_id.to_string()
}

impl Env {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let pool = Arc::new(Pool {
            inner: LocalDevTreeBackend::new(root.path().join("worlds")),
            left: Mutex::new(Some(Floor::Reserve)),
            trash: Mutex::default(),
            limits: Mutex::default(),
            merges: AtomicUsize::new(0),
        });
        let sandbox = Arc::<Sandbox>::default();
        let clock = Arc::new(ManualClock::new(1_760_000_000_000));
        let mut base = Default::default();
        let seed = |m: &mut MetaEngine| base = ["alice", "bob"].map(|o| frame(m, o));
        let svc = common::open_on(
            root.path(),
            pool.clone(),
            sandbox.clone(),
            clock.clone(),
            seed,
        );
        Self {
            _root: root,
            pool,
            sandbox,
            clock,
            svc,
            base,
        }
    }

    fn left(&self, floor: Option<Floor>) {
        *self.pool.left.lock().unwrap() = floor;
    }
}

async fn create(
    svc: &AgentdService,
    base: &str,
    id: &str,
    limit: u64,
) -> Result<WorldInfo, Status> {
    let req = CreateWorldRequest {
        base_frame_id: base.into(),
        lease_ttl_ms: 60_000,
        idempotency_key: key("", id),
        disk_limit_bytes: limit,
        ..Default::default()
    };
    let r = svc.create_world(Request::new(req)).await?;
    Ok(r.into_inner().world.unwrap())
}

async fn checkpoint(svc: &AgentdService, w: &WorldInfo, id: &str) -> Result<FrameInfo, Status> {
    let req = CheckpointRequest {
        world_id: w.world_id.clone(),
        fencing_token: w.fencing_token,
        perform_syncfs: true,
        idempotency_key: key("", id),
        ..Default::default()
    };
    let r = svc.checkpoint(Request::new(req)).await?;
    Ok(r.into_inner().frame.unwrap())
}

async fn destroy(svc: &AgentdService, w: &WorldInfo) {
    let req = DestroyWorldRequest {
        world_id: w.world_id.clone(),
        fencing_token: w.fencing_token,
        ..Default::default()
    };
    svc.destroy_world(Request::new(req)).await.unwrap();
}

async fn frames(svc: &AgentdService) -> usize {
    let req = ListFramesRequest {
        include_non_committed: true,
        ..Default::default()
    };
    let r = svc.list_frames(Request::new(req)).await.unwrap();
    r.into_inner().frames.len()
}

#[tokio::test]
async fn a_full_pool_takes_no_new_worlds_and_then_no_checkpoints() {
    let env = Env::new();
    let alice = env.svc.bound_to("alice");
    let w = create(&alice, &env.base[0], "w", 0).await.unwrap();
    let status = async || {
        let r = alice.get_pool_status(Request::new(GetPoolStatusRequest {}));
        r.await.unwrap().into_inner()
    };
    let s = status().await;
    assert_eq!(
        (s.total_bytes, s.free_bytes, s.reserve_bytes),
        (100, 30, 10)
    );
    assert!(s.accepts_worlds);

    env.left(Some(Floor::Quarter));
    assert!(!status().await.accepts_worlds);
    let e = create(&alice, &env.base[0], "w2", 0).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    assert_eq!(env.pool.limits.lock().unwrap().len(), 1, "it was begun");
    let merges = env.pool.merges.load(Ordering::Relaxed);
    assert_eq!(merges, 1, "it waited for layers to be merged");
    // Nor does a world wait that cannot have the routes it asks for.
    #[cfg(target_os = "linux")]
    {
        env.left(Some(Floor::Reserve));
        let req = CreateWorldRequest {
            base_frame_id: env.base[0].clone(),
            lease_ttl_ms: 60_000,
            idempotency_key: key("", "routes"),
            egress: vec![EgressRoute::default()],
            ..Default::default()
        };
        alice.create_world(Request::new(req)).await.unwrap_err();
        assert_eq!(env.pool.merges.load(Ordering::Relaxed), 1);
    }
    env.left(Some(Floor::Quarter));
    // The world there is, and what is known already.
    let again = create(&alice, &env.base[0], "w", 0).await.unwrap();
    assert_eq!(again, w);
    let one = checkpoint(&alice, &w, "one").await.unwrap();

    env.left(None);
    let before = frames(&alice).await;
    let e = checkpoint(&alice, &w, "two").await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    assert_eq!(frames(&alice).await, before);
    assert_eq!(checkpoint(&alice, &w, "one").await.unwrap(), one);

    // What was refused can be sent again as it was.
    env.left(Some(Floor::Reserve));
    checkpoint(&alice, &w, "two").await.unwrap();
    create(&alice, &env.base[0], "w2", 0).await.unwrap();
}

#[tokio::test]
async fn a_full_pool_still_lets_small_files_in() {
    use write_file_request::Chunk;
    let env = Env::new();
    let alice = env.svc.bound_to("alice");
    let w = create(&alice, &env.base[0], "w", 0).await.unwrap();
    let mut client = world_service_client::WorldServiceClient::new(connect(&alice).await);
    env.left(None);
    for (len, fits) in [(512 * 1024, true), (512 * 1024 + 1, false)] {
        let header = WriteFileHeader {
            world_id: w.world_id.clone(),
            fencing_token: w.fencing_token,
            path: "/f".into(),
            ..Default::default()
        };
        let msgs = [
            Chunk::Header(header),
            Chunk::Data(vec![0; len]),
            Chunk::End(true),
        ];
        let msgs = msgs.map(|c| WriteFileRequest { chunk: Some(c) });
        let r = client.write_file(tokio_stream::iter(msgs)).await;
        match r {
            Ok(r) => assert!(fits && r.into_inner().bytes_written == len as u64),
            Err(e) => assert!(!fits && code(&e) == ErrorCode::ResourceExhausted, "{e:?}"),
        }
    }
}

#[tokio::test]
async fn a_world_is_told_what_it_may_use() {
    let env = Env::new();
    let alice = env.svc.bound_to("alice");
    let w = create(&alice, &env.base[0], "w", 0).await.unwrap();
    assert_eq!((w.disk_used_bytes, w.disk_limit_bytes), (5, MAX));
    let w = create(&alice, &env.base[0], "small", MAX / 2)
        .await
        .unwrap();
    assert_eq!(w.disk_limit_bytes, MAX / 2);
    let get = async || {
        let world_id = w.world_id.clone();
        let r = alice.get_world(Request::new(GetWorldRequest { world_id }));
        r.await.unwrap().into_inner().world.unwrap()
    };
    assert_eq!(get().await, w);
    assert_eq!(*env.pool.limits.lock().unwrap(), [Some(MAX), Some(MAX / 2)]);

    let e = create(&alice, &env.base[0], "small", 0).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::IdempotencyConflict);
    let e = create(&alice, &env.base[0], "large", MAX + 1)
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::InvalidArgument);
    destroy(&alice, &w).await;
    assert_eq!(get().await.disk_limit_bytes, 0);

    // No limit is no answer to a wish for one.
    let root = tempfile::tempdir().unwrap();
    let svc = common::open(root.path()).bound_to("alice");
    let e = create(&svc, &env.base[0], "w", MAX).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::FailedPrecondition);
}

/// N15-3: whatever ends a world, its files count until they are deleted.
#[tokio::test]
async fn an_owner_has_only_so_many_worlds_that_are_still_being_deleted() {
    let mut env = Env::new();
    env.svc = env.svc.with_max_worlds_per_owner(2);
    let (alice, bob) = (env.svc.bound_to("alice"), env.svc.bound_to("bob"));
    let new = async |id: &str| create(&alice, &env.base[0], id, 0).await;

    // Two of them do not count as worlds: destroyed, and never begun.
    let w = new("1").await.unwrap();
    destroy(&alice, &w).await;
    env.sandbox.broken.store(true, Ordering::Relaxed);
    new("2").await.unwrap_err();
    env.sandbox.broken.store(false, Ordering::Relaxed);
    let three = new("3").await.unwrap();
    new("4").await.unwrap();
    // The third and fourth do.
    destroy(&alice, &three).await;
    let e = new("5").await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    assert!(e.message().contains("still being deleted"), "{e:?}");
    env.clock.advance(120_000);
    assert_eq!(env.svc.reap_expired_worlds().unwrap().len(), 1);
    assert_eq!(env.pool.trash.lock().unwrap().len(), 4);
    new("5").await.unwrap_err();
    create(&bob, &env.base[1], "b", 0).await.unwrap();

    // One is gone from the disk, one of those that counted as worlds.
    drop(env.pool.trash.lock().unwrap().remove(2));
    let five = new("5").await.unwrap();
    new("6").await.unwrap_err();
    destroy(&alice, &five).await;
    new("6").await.unwrap_err();
    env.pool.trash.lock().unwrap().clear();
    new("6").await.unwrap();
    new("7").await.unwrap();
    new("8").await.unwrap_err();
}

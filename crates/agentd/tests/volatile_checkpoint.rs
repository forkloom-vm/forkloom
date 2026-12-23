//! `Volatile` checkpoints of Firecracker worlds in `agentd` (R-016 design §四–§六) over a real
//! tmpfs, a real `<cgroup_root>/volatile` and a `TreeStore` pool, with a fake VM driver that
//! writes the memory into the world's tmpfs staging file the way Firecracker does.
//!
//! Needs root (mounts and cgroup v2); without it every test prints `skipped`.

#![cfg(target_os = "linux")]
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agentd::backend::{
    InMemorySandboxBackend, ProductionRecoveryHooks, SandboxBackend, SandboxExecRequest,
    SandboxExecResult, SandboxOutputChunk, SpawnWorldSpec, TreeStoreBackend, VmWorldStatus,
};
use agentd::error::{BackendError, decode_error_detail};
use agentd::proto::frame_service_server::FrameService;
use agentd::proto::world_service_server::WorldService;
use agentd::proto::{
    CheckpointRequest, CreateWorldRequest, DestroyWorldRequest, DriverKind, ErrorCode, ExecRequest,
    FrameDurability, FrameStateKind, GetFrameRequest, IdempotencyKey, ListFramesRequest, PinSpec,
    WorldInfo, exec_event,
};
use agentd::service::{AgentdService, VolatileResources};
use aos_meta::{
    CommitFrameRequest, CommitProofBundle, FrameDurability as MetaDurability, ManagedObject,
    MetaConfig, MetaEngine, ObjectKind, PrepareFrameRequest, RecoverySummary, SystemClock,
    VmSnapshotMeta,
};
use aos_store::{BlockStore, TreeStore, TreeStoreConfig, VolatileStore};
use aos_types::{BootId, FrameId, Persisted, WorldId};
use tokio_stream::StreamExt;
use tonic::Request;

const MIB: u64 = 1 << 20;
/// Guest memory of the fake VM.
const MEM_MIB: u64 = 4;
const MEM: u64 = MEM_MIB * MIB;
static SEQ: AtomicU32 = AtomicU32::new(0);

fn is_root() -> bool {
    aos_sandbox::linux_sys::current_euid_egid().0 == 0
}

fn run(cmd: &str, args: &[&str]) {
    let st = std::process::Command::new(cmd).args(args).status().unwrap();
    assert!(st.success(), "{cmd} {args:?}");
}

/// Fake Firecracker driver: worlds live in the in-memory sandbox, a snapshot writes a marker
/// into the tmpfs staging file and the `vmstate` staging file, then captures the pool files.
#[derive(Default)]
struct FakeVm {
    inner: InMemorySandboxBackend,
    /// Each world's tmpfs staging file, as the driver got it.
    vmem: Mutex<HashMap<WorldId, Option<Arc<fs::File>>>>,
    fail_spawn: AtomicBool,
    fail_snapshot: AtomicBool,
    /// Leave the staging file at half its size, as a compromised Firecracker could.
    shorten: AtomicBool,
    poisoned: AtomicBool,
    delay_ms: AtomicU32,
    snapshots: AtomicU32,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    /// Size and allocated bytes of the staging file at each snapshot's start and end.
    seen: Mutex<Vec<(u64, u64)>>,
    /// The memory file each world restored from a snapshot got.
    restored: Mutex<HashMap<WorldId, Arc<fs::File>>>,
    fingerprints: AtomicU32,
    /// No `firecracker` driver, as on a control plane without one.
    no_driver: AtomicBool,
    /// A `cgroup.freeze` file to write `1` into once a snapshot is taken.
    freeze: Mutex<Option<PathBuf>>,
    /// `spawn_world` waits while this is set, with the world in the meta store but not live.
    hold_spawn: AtomicBool,
    /// `vm_world_status` waits while this is set, after the Checkpoint looked for its lock.
    hold_status: AtomicBool,
    /// `checkpoint_vm` waits while this is set, once it captured the pool files.
    hold_captured: AtomicBool,
    /// Calls waiting in `spawn_world`, `vm_world_status` or `checkpoint_vm`.
    held: AtomicUsize,
    /// The world the last `spawn_world` started.
    spawned: Mutex<Option<WorldId>>,
}

impl FakeVm {
    fn marker(n: u32) -> Vec<u8> {
        format!("memory of snapshot {n}").into_bytes()
    }

    fn wait_while(&self, gate: &AtomicBool) {
        self.held.fetch_add(1, Ordering::SeqCst);
        while gate.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.held.fetch_sub(1, Ordering::SeqCst);
    }

    fn record(&self, f: &fs::File) {
        let md = f.metadata().unwrap();
        self.seen
            .lock()
            .unwrap()
            .push((md.len(), md.blocks() * 512));
    }
}

impl SandboxBackend for FakeVm {
    fn enabled_drivers(&self) -> Vec<String> {
        if self.no_driver.load(Ordering::SeqCst) {
            return Vec::new();
        }
        vec!["firecracker".into()]
    }
    fn spawn_world(&self, mut spec: SpawnWorldSpec) -> Result<(), BackendError> {
        if self.fail_spawn.load(Ordering::SeqCst) {
            return Err(BackendError::Internal("injected spawn failure".into()));
        }
        self.vmem
            .lock()
            .unwrap()
            .insert(spec.world_id, spec.vmem_staging.clone());
        *self.spawned.lock().unwrap() = Some(spec.world_id);
        self.wait_while(&self.hold_spawn);
        if let Some(snapshot) = spec.snapshot.take() {
            self.restored
                .lock()
                .unwrap()
                .insert(spec.world_id, snapshot.mem);
        }
        spec.driver = DriverKind::Namespace;
        spec.vmem_staging = None;
        self.inner.spawn_world(spec)
    }
    fn exec(
        &self,
        world_id: WorldId,
        req: SandboxExecRequest,
        tx: tokio::sync::mpsc::Sender<SandboxOutputChunk>,
    ) -> Result<SandboxExecResult, BackendError> {
        self.inner.exec(world_id, req, tx)
    }
    fn freeze_and_sync(&self, world_id: WorldId, sync: bool) -> Result<bool, BackendError> {
        self.inner.freeze_and_sync(world_id, sync)
    }
    fn unfreeze(&self, world_id: WorldId) -> Result<(), BackendError> {
        self.inner.unfreeze(world_id)
    }
    fn destroy_world(&self, world_id: WorldId) -> Result<(), BackendError> {
        self.vmem.lock().unwrap().remove(&world_id);
        self.inner.destroy_world(world_id)
    }
    fn vm_fingerprint(&self) -> Result<VmSnapshotMeta, BackendError> {
        self.fingerprints.fetch_add(1, Ordering::SeqCst);
        Ok(VmSnapshotMeta {
            firecracker_version: "v1.18.0".into(),
            kernel_sha256: "aa".into(),
            initrd_sha256: "bb".into(),
            vcpus: 1,
            mem_mib: MEM_MIB,
            cpu_id_sha256: "cc".into(),
            net: false,
        })
    }
    fn vm_world_status(&self, world_id: WorldId) -> Option<VmWorldStatus> {
        self.wait_while(&self.hold_status);
        self.vmem
            .lock()
            .unwrap()
            .contains_key(&world_id)
            .then(|| VmWorldStatus {
                poisoned: self.poisoned.load(Ordering::SeqCst),
                host_uid: 0,
            })
    }
    fn checkpoint_vm(
        &self,
        world_id: WorldId,
        store: &BlockStore,
        targets: &aos_store::SnapshotTargets,
        perform_syncfs: bool,
        vmem: Option<&fs::File>,
    ) -> Result<aos_sandbox::VmCheckpoint, BackendError> {
        let n = self.snapshots.fetch_add(1, Ordering::SeqCst);
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        let res = (|| {
            assert_eq!(vmem.is_some(), targets.is_volatile());
            if self.fail_snapshot.load(Ordering::SeqCst) {
                // What the driver does before `snapshot/create` is sent.
                if let Some(vmem) = vmem {
                    vmem.set_len(0).unwrap();
                }
                return Err(BackendError::Internal("injected snapshot failure".into()));
            }
            let world = format!("w-{world_id}");
            let worlds = store.tree_store().worlds_dir();
            let gone = |e: std::io::Error| BackendError::Internal(format!("world files: {e}"));
            // A Durable snapshot writes the memory into the pool staging file.
            let pool_mem;
            let mem = match vmem {
                Some(vmem) => vmem,
                None => {
                    pool_mem = fs::File::create(worlds.join(format!("{world}.mem.snap"))).unwrap();
                    pool_mem.set_len(MEM).unwrap();
                    &pool_mem
                }
            };
            self.record(mem);
            mem.write_all_at(&Self::marker(n), 0).unwrap();
            mem.write_all_at(&Self::marker(n), MEM - 64).unwrap();
            std::thread::sleep(Duration::from_millis(
                self.delay_ms.load(Ordering::SeqCst).into(),
            ));
            self.record(mem);
            if self.shorten.load(Ordering::SeqCst) {
                mem.set_len(MEM / 2).unwrap();
            }
            fs::write(worlds.join(format!("{world}.vmstate.snap")), b"vmstate").map_err(gone)?;
            let disk = fs::metadata(worlds.join(format!("{world}.disk.img")))
                .map_err(gone)?
                .len();
            let sizes = aos_store::SnapshotSizes { disk, mem: MEM };
            store
                .capture_world(&world, 0, targets, sizes)
                .map_err(|e| BackendError::Internal(e.to_string()))?;
            if let Some(freeze) = &*self.freeze.lock().unwrap() {
                fs::write(freeze, "1").unwrap();
            }
            self.wait_while(&self.hold_captured);
            Ok(aos_sandbox::VmCheckpoint {
                disk_clean: perform_syncfs,
                disk_bytes: disk,
                mem_bytes: MEM,
            })
        })();
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        res
    }
}

struct Env {
    root: PathBuf,
    vol: PathBuf,
    cgroup_root: PathBuf,
    store: TreeStore,
    volatile: VolatileStore,
    cgroup: Arc<OwnedFd>,
    /// `None` only inside [`Env::restart`].
    svc: Option<AgentdService>,
    vm: Arc<FakeVm>,
    base: String,
}

impl Env {
    /// `None` (after printing `skipped`) when not root.
    fn new(tag: &str, tmpfs_mib: u64) -> Option<Self> {
        Self::with(tag, tmpfs_mib, "", true)
    }

    fn with(tag: &str, tmpfs_mib: u64, extra_opts: &str, volatile_on: bool) -> Option<Self> {
        if !is_root() {
            eprintln!("skipped: needs root (tmpfs mount, cgroup v2)");
            return None;
        }
        let id = format!(
            "{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        );
        let root = std::env::temp_dir().join(format!("forkloom-volatile-{id}"));
        let _ = fs::remove_dir_all(&root);
        let vol = root.join("vol");
        fs::create_dir_all(&vol).unwrap();
        run(
            "mount",
            &[
                "-t",
                "tmpfs",
                "-o",
                &format!("size={tmpfs_mib}m,mode=0700,nosuid,nodev,noexec{extra_opts}"),
                "tmpfs",
                vol.to_str().unwrap(),
            ],
        );
        let cgroup_root =
            Path::new(aos_sandbox::DEFAULT_CGROUP_SLICE_ROOT).join(format!("test-agentd-vol-{id}"));
        let store = TreeStore::open(TreeStoreConfig::for_testing(root.join("pool"))).unwrap();
        let volatile = VolatileStore::open(&vol).unwrap();
        let cgroup = aos_sandbox::firecracker::prepare_volatile_cgroup(&cgroup_root).unwrap();
        let mut env = Self {
            root,
            vol,
            cgroup_root,
            store,
            volatile,
            cgroup: Arc::new(cgroup),
            svc: None,
            vm: Arc::default(),
            base: String::new(),
        };
        env.restart(volatile_on);
        Some(env)
    }

    /// Stop the service and start another on the same pool, tmpfs and cgroup (recovery runs),
    /// with a new fake driver; with `volatile_on` false as if the tmpfs check had failed.
    fn restart(&mut self, volatile_on: bool) {
        drop(self.svc.take());
        let mut meta = self.open_meta(volatile_on);
        if self.base.is_empty() {
            self.base = disk_image_frame(&mut meta, &self.store).to_string();
        }
        self.vm = Arc::default();
        let tree = Arc::new(TreeStoreBackend::new(self.store.clone()));
        self.svc = Some(
            AgentdService::new(meta, tree, self.vm.clone()).with_volatile(if volatile_on {
                Ok(VolatileResources {
                    store: self.volatile.clone(),
                    cgroup: self.cgroup.clone(),
                })
            } else {
                Err("the test turned Volatile off".into())
            }),
        );
    }

    fn open_meta(&self, volatile_on: bool) -> MetaEngine {
        self.recover(volatile_on).0
    }

    /// Recovery waits for the pool lock: a child another test forks (a helper child before
    /// its `close_range`, a `mount` before its `exec`) holds a copy of it for a moment.
    fn recover(&self, volatile_on: bool) -> (MetaEngine, RecoverySummary) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut hooks = ProductionRecoveryHooks::new(self.store.clone(), &self.cgroup_root);
            if volatile_on {
                hooks = hooks.with_volatile(self.volatile.clone());
            }
            let mut cfg = MetaConfig::new(self.root.join("meta"), self.root.join("pool"));
            cfg.allow_same_fs_for_testing = true;
            match MetaEngine::open_and_recover(
                cfg,
                BootId::current().unwrap(),
                Box::new(hooks),
                Arc::new(SystemClock),
            ) {
                Err(aos_meta::MetaError::PoolLocked { .. }) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                r => return r.unwrap(),
            }
        }
    }

    /// Stop the service where a crash in a `Volatile` Checkpoint after the reserve leaves it:
    /// a `Preparing` frame and its memory object in the tmpfs.
    fn crash_in_a_volatile_checkpoint(&mut self) -> FrameId {
        drop(self.svc.take());
        let mut meta = self.open_meta(true);
        let prep = meta
            .prepare_frame(
                &PrepareFrameRequest {
                    owner: "bob".into(),
                    durability: MetaDurability::Volatile,
                    parent: Some(self.base.parse().unwrap()),
                    object_kinds: vec![
                        ObjectKind::DiskImage,
                        ObjectKind::MemImage,
                        ObjectKind::VmState,
                    ],
                    labels: Default::default(),
                    source_world: None,
                },
                None,
            )
            .unwrap();
        self.volatile
            .create_object(prep.frame_id)
            .unwrap()
            .set_len(MEM)
            .unwrap();
        prep.frame_id
    }

    /// Stop the service where a crash in a `Volatile` Checkpoint after step 7 and before T2
    /// leaves it: a `Preparing` frame with sealed pool objects (disk, `vmstate`) and a sealed
    /// memory object in the tmpfs, made with the calls steps 3–7 make. The recovery that opens
    /// the meta store here has ended every world, so they are captured from stand-in files.
    fn crash_after_the_seal(&mut self) -> FrameId {
        drop(self.svc.take());
        let mut meta = self.open_meta(true);
        let frame = meta
            .prepare_frame(
                &PrepareFrameRequest {
                    owner: "bob".into(),
                    durability: MetaDurability::Volatile,
                    parent: Some(self.base.parse().unwrap()),
                    object_kinds: vec![
                        ObjectKind::DiskImage,
                        ObjectKind::MemImage,
                        ObjectKind::VmState,
                    ],
                    labels: Default::default(),
                    source_world: None,
                },
                None,
            )
            .unwrap()
            .frame_id;
        let block = BlockStore::new(self.store.clone());
        let targets = block.create_volatile_snapshot_targets(frame).unwrap();
        let world = "w-crashed";
        let worlds = self.store.worlds_dir();
        let files = [
            worlds.join(format!("{world}.disk.img")),
            worlds.join(format!("{world}.vmstate.snap")),
        ];
        fs::File::create(&files[0]).unwrap().set_len(MIB).unwrap();
        fs::write(&files[1], b"vmstate").unwrap();
        let sizes = aos_store::SnapshotSizes {
            disk: MIB,
            mem: MEM,
        };
        block.capture_world(world, 0, &targets, sizes).unwrap();
        for f in files {
            fs::remove_file(f).unwrap();
        }
        let object = self.volatile.create_object(frame).unwrap();
        object.write_all_at(&FakeVm::marker(0), 0).unwrap();
        object.set_len(MEM).unwrap();
        self.volatile.seal_object(frame, &object, MEM).unwrap();
        block.seal_snapshot(targets, sizes).unwrap();
        frame
    }

    fn svc(&self) -> &AgentdService {
        self.svc.as_ref().unwrap()
    }

    fn entries(&self, dir: &str) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.root.join(dir))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn staging(&self, w: &WorldInfo) -> PathBuf {
        self.vol.join(format!("worlds/w-{}.mem.vsnap", w.world_id))
    }

    async fn create(&self) -> Result<WorldInfo, tonic::Status> {
        self.create_from(&self.base).await
    }

    async fn create_from(&self, base: &str) -> Result<WorldInfo, tonic::Status> {
        self.svc()
            .create_world(Request::new(CreateWorldRequest {
                owner: "bob".into(),
                base_frame_id: base.into(),
                driver: DriverKind::Firecracker as i32,
                lease_ttl_ms: 60_000,
                ..Default::default()
            }))
            .await
            .map(|r| r.into_inner().world.unwrap())
    }

    async fn checkpoint(&self, w: &WorldInfo, key: &str) -> Result<String, tonic::Status> {
        self.svc()
            .checkpoint(Request::new(checkpoint_request(
                w,
                key,
                FrameDurability::Volatile,
            )))
            .await
            .map(|r| r.into_inner().frame.unwrap().frame_id)
    }

    async fn destroy(&self, w: &WorldInfo) {
        self.svc()
            .destroy_world(Request::new(DestroyWorldRequest {
                world_id: w.world_id.clone(),
                owner: "bob".into(),
                fencing_token: w.fencing_token,
                ..Default::default()
            }))
            .await
            .unwrap();
    }

    async fn frames(&self) -> Vec<agentd::proto::FrameInfo> {
        self.svc()
            .list_frames(Request::new(ListFramesRequest {
                owner: "bob".into(),
                include_non_committed: true,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner()
            .frames
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // The service still holds the tmpfs root fd: detach the mount now, it goes with the fd.
        let _ = std::process::Command::new("umount")
            .arg("-l")
            .arg(&self.vol)
            .status();
        let _ = fs::remove_dir(
            self.cgroup_root
                .join(aos_sandbox::firecracker::VOLATILE_CGROUP),
        );
        let _ = fs::remove_dir(&self.cgroup_root);
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A committed `Durable` frame holding a 1 MiB `DiskImage`, as `MaterializeBlock` makes one.
fn disk_image_frame(meta: &mut MetaEngine, store: &TreeStore) -> FrameId {
    let prep = meta
        .prepare_frame(
            &PrepareFrameRequest {
                owner: "bob".into(),
                durability: MetaDurability::Durable,
                parent: None,
                object_kinds: vec![ObjectKind::DiskImage],
                labels: Default::default(),
                source_world: None,
            },
            None,
        )
        .unwrap();
    let block = BlockStore::new(store.clone());
    drop(block.create_image_target(prep.frame_id, MIB).unwrap());
    let proof = block.seal_image(prep.frame_id, MIB).unwrap().into_parts().1;
    let bundle = CommitProofBundle::new().with_persisted(Persisted::new(
        ManagedObject::new(prep.frame_id, ObjectKind::DiskImage),
        proof,
    ));
    meta.commit_frame(
        &CommitFrameRequest {
            frame_id: prep.frame_id,
            owner: "bob".into(),
            disk_clean: true,
            fence: None,
            pin: None,
            timeline: None,
            vm_snapshot: None,
        },
        bundle,
        None,
    )
    .unwrap();
    prep.frame_id
}

fn checkpoint_request(w: &WorldInfo, key: &str, durability: FrameDurability) -> CheckpointRequest {
    CheckpointRequest {
        world_id: w.world_id.clone(),
        owner: "bob".into(),
        fencing_token: w.fencing_token,
        durability: durability as i32,
        idempotency_key: Some(IdempotencyKey {
            owner: "bob".into(),
            request_id: key.into(),
        }),
        perform_syncfs: true,
        ..Default::default()
    }
}

/// Thaws a frozen cgroup when the test ends, passed or failed.
struct Thaw(PathBuf);

impl Drop for Thaw {
    fn drop(&mut self) {
        let _ = fs::write(&self.0, "0");
    }
}

fn error_code(err: &tonic::Status) -> i32 {
    decode_error_detail(err).unwrap().code
}

/// R-016 design §四: the memory goes into a sealed tmpfs object, the disk and `vmstate` into the
/// pool, and the staging file is empty again afterwards; DestroyWorld removes the staging file.
#[tokio::test]
async fn a_volatile_checkpoint_keeps_the_memory_in_the_tmpfs() {
    let Some(env) = Env::new("basic", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    let staging = env.staging(&w);
    let md = fs::metadata(&staging).unwrap();
    assert_eq!((md.len(), md.uid(), md.mode() & 0o7777), (0, 0, 0o600));
    assert!(env.vm.vmem.lock().unwrap()[&w.world_id.parse().unwrap()].is_some());

    let frame = env.checkpoint(&w, "cp").await.unwrap();
    let info = env
        .frames()
        .await
        .into_iter()
        .find(|f| f.frame_id == frame)
        .unwrap();
    assert_eq!(info.durability, FrameDurability::Volatile as i32);
    let object = env.vol.join(format!("objects/f-{frame}-mem.img"));
    let md = fs::metadata(&object).unwrap();
    assert_eq!((md.len(), md.uid(), md.mode() & 0o7777), (MEM, 0, 0o444));
    let bytes = fs::read(&object).unwrap();
    assert!(bytes.starts_with(&FakeVm::marker(0)));
    assert_eq!(
        &bytes[(MEM - 64) as usize..][..FakeVm::marker(0).len()],
        FakeVm::marker(0)
    );
    assert_eq!(
        env.entries("pool/objects")
            .iter()
            .filter(|n| n.contains(&frame))
            .collect::<Vec<_>>(),
        [
            &format!("f-{frame}-disk.img"),
            &format!("f-{frame}-vmstate")
        ]
    );
    // Reserved before the driver ran (2 copies of the memory in the tmpfs), empty after.
    let seen = env.vm.seen.lock().unwrap()[0];
    assert_eq!(seen.0, MEM);
    assert!(seen.1 >= MEM, "the staging file was reserved: {seen:?}");
    assert_eq!(fs::metadata(&staging).unwrap().len(), 0);

    env.destroy(&w).await;
    assert!(!staging.exists());
    assert_eq!(env.entries("pool/worlds"), Vec::<String>::new());
    assert!(object.exists(), "the frame keeps its memory");
}

/// R-016 design §三.1, G12: a tmpfs too small for the memory twice is `RESOURCE_EXHAUSTED`
/// before the guest is touched; no frame, no object, an empty staging file. 3 MiB fails the
/// first `fallocate` of the reserve, 6 MiB the second.
#[tokio::test]
async fn a_full_tmpfs_is_resource_exhausted_before_the_guest_is_touched() {
    for tmpfs_mib in [3, 6] {
        full_tmpfs(tmpfs_mib).await;
    }
}

async fn full_tmpfs(tmpfs_mib: u64) {
    let Some(env) = Env::new("enospc", tmpfs_mib) else {
        return;
    };
    let w = env.create().await.unwrap();
    let frames = env.frames().await.len();
    let err = env.checkpoint(&w, "cp").await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted, "{err:?}");
    assert_eq!(error_code(&err), ErrorCode::ResourceExhausted as i32);
    assert_eq!(env.vm.snapshots.load(Ordering::SeqCst), 0);
    assert_eq!(env.frames().await.len(), frames);
    assert_eq!(env.entries("vol/objects"), Vec::<String>::new());
    assert_eq!(fs::metadata(env.staging(&w)).unwrap().len(), 0);
    // The key is free again.
    let err = env.checkpoint(&w, "cp").await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);
}

/// R-016 design §四 (C1/N1): two Checkpoints of one world with different keys run one after
/// the other: the second does not truncate or reserve the staging file under the first.
#[tokio::test]
async fn volatile_checkpoints_of_one_world_do_not_interleave() {
    let Some(env) = Env::new("concurrent", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    env.vm.delay_ms.store(300, Ordering::SeqCst);
    let (a, b) = tokio::join!(env.checkpoint(&w, "a"), env.checkpoint(&w, "b"));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(env.vm.max_in_flight.load(Ordering::SeqCst), 1);
    for (size, allocated) in env.vm.seen.lock().unwrap().iter() {
        assert_eq!(*size, MEM);
        assert!(*allocated >= MEM, "{allocated}");
    }
    let mut markers = Vec::new();
    for f in [a, b] {
        let bytes = fs::read(env.vol.join(format!("objects/f-{f}-mem.img"))).unwrap();
        markers.push(bytes[..FakeVm::marker(0).len()].to_vec());
    }
    markers.sort();
    assert_eq!(markers, [FakeVm::marker(0), FakeVm::marker(1)]);
}

/// R-016 design §四 failure table: a failed snapshot deletes the frame with its tmpfs and pool
/// objects; the driver left the staging file empty, and the key is free again.
#[tokio::test]
async fn a_failed_snapshot_leaves_no_frame_and_no_object() {
    let Some(env) = Env::new("fail", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    let frames = env.frames().await.len();
    env.vm.fail_snapshot.store(true, Ordering::SeqCst);
    let err = env.checkpoint(&w, "cp").await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Internal, "{err:?}");
    assert_eq!(env.frames().await.len(), frames);
    assert_eq!(env.entries("vol/objects"), Vec::<String>::new());
    assert!(
        env.entries("pool/objects").len() == 1,
        "only the base image: {:?}",
        env.entries("pool/objects")
    );
    assert_eq!(fs::metadata(env.staging(&w)).unwrap().len(), 0);
    env.vm.fail_snapshot.store(false, Ordering::SeqCst);
    env.checkpoint(&w, "cp").await.unwrap();
}

/// R-016 design §四 step 6: a staging file of the wrong size is not copied (a compromised
/// Firecracker can shorten it); the frame goes, the staging file is emptied.
#[tokio::test]
async fn a_shortened_staging_file_fails_the_copy() {
    let Some(env) = Env::new("short", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    let frames = env.frames().await.len();
    env.vm.shorten.store(true, Ordering::SeqCst);
    let err = env.checkpoint(&w, "cp").await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Internal, "{err:?}");
    assert!(
        err.message().contains("staging file has"),
        "{}",
        err.message()
    );
    assert_eq!(env.frames().await.len(), frames);
    assert_eq!(env.entries("vol/objects"), Vec::<String>::new());
    assert_eq!(fs::metadata(env.staging(&w)).unwrap().len(), 0);
}

/// Addition to R-016 design §三.1: a poisoned world's Firecracker may still be writing an
/// earlier snapshot into the staging file, so its Checkpoint is refused before T1 and before
/// the staging file is touched.
#[tokio::test]
async fn a_poisoned_world_is_refused_before_its_staging_file_is_touched() {
    let Some(env) = Env::new("poisoned", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    let frames = env.frames().await.len();
    fs::write(env.staging(&w), b"still being written").unwrap();
    env.vm.poisoned.store(true, Ordering::SeqCst);
    let err = env.checkpoint(&w, "cp").await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    assert_eq!(error_code(&err), ErrorCode::DriverUnavailable as i32);
    assert!(err.message().contains("unusable"), "{}", err.message());
    assert_eq!(env.frames().await.len(), frames);
    assert_eq!(fs::read(env.staging(&w)).unwrap(), b"still being written");
}

/// R-017 P2 C2/N2: a Volatile frame committed before its world was poisoned is still replayed
/// for its idempotency key, as a Durable one is. A new Volatile Checkpoint of the poisoned
/// world is refused and leaves its key free.
#[tokio::test]
async fn a_poisoned_world_still_replays_its_committed_volatile_checkpoint() {
    let Some(env) = Env::new("replay", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    let first = env.checkpoint(&w, "cp").await.unwrap();
    let frames = env.frames().await.len();
    env.vm.poisoned.store(true, Ordering::SeqCst);
    assert_eq!(env.checkpoint(&w, "cp").await.unwrap(), first);

    let err = env.checkpoint(&w, "new").await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    assert_eq!(error_code(&err), ErrorCode::DriverUnavailable as i32);
    assert!(err.message().contains("unusable"), "{}", err.message());
    assert_eq!(env.frames().await.len(), frames);
    assert_eq!(env.vm.snapshots.load(Ordering::SeqCst), 1);
    env.vm.poisoned.store(false, Ordering::SeqCst);
    assert_ne!(env.checkpoint(&w, "new").await.unwrap(), first);
}

/// R-017 P2 N1 (R-016 design §八): R6 deletes whatever the tmpfs object directory should not
/// hold but keeps a directory there, and reports it so agentd logs it.
#[tokio::test]
async fn r6_keeps_a_directory_in_the_tmpfs_objects_and_reports_it() {
    let Some(mut env) = Env::new("kept-dir", 64) else {
        return;
    };
    let objects = env.vol.join("objects");
    fs::create_dir(objects.join("stray")).unwrap();
    fs::write(objects.join("junk"), b"x").unwrap();
    drop(env.svc.take());
    let (_meta, s) = env.recover(true);
    let kept = objects.join("stray").is_dir();
    fs::remove_dir(objects.join("stray")).unwrap();
    assert!(kept);
    assert!(!objects.join("junk").exists());
    assert_eq!(s.volatile_orphans_removed, 1);
    assert_eq!(
        s.volatile_dirs_kept,
        vec![std::ffi::OsString::from("stray")]
    );
}

/// R-016 design §三.1, §六: with `Volatile` off a Firecracker world gets no staging file and
/// its `Volatile` Checkpoint is `FAILED_PRECONDITION` + `DRIVER_UNAVAILABLE` before T1.
#[tokio::test]
async fn with_volatile_off_a_world_gets_no_staging_file_and_no_volatile_checkpoint() {
    let Some(env) = Env::with("off", 64, "", false) else {
        return;
    };
    let w = env.create().await.unwrap();
    assert!(!env.staging(&w).exists());
    assert!(env.vm.vmem.lock().unwrap()[&w.world_id.parse().unwrap()].is_none());
    let frames = env.frames().await.len();
    let err = env.checkpoint(&w, "cp").await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    assert_eq!(error_code(&err), ErrorCode::DriverUnavailable as i32);
    assert!(
        err.message().contains("turned Volatile off"),
        "{}",
        err.message()
    );
    assert_eq!(env.frames().await.len(), frames);
}

/// R-016 design §六 (r2): wherever CreateWorld fails, neither the tmpfs staging file nor the
/// disk and pool staging files stay behind.
#[tokio::test]
async fn a_failed_create_world_leaves_no_staging_file() {
    // Few inodes, so the staging file can be made to fail.
    let Some(env) = Env::with("create-fail", 64, ",nr_inodes=16", true) else {
        return;
    };
    env.vm.fail_spawn.store(true, Ordering::SeqCst);
    env.create().await.unwrap_err();
    assert_eq!(env.entries("vol/worlds"), Vec::<String>::new());
    assert_eq!(env.entries("pool/worlds"), Vec::<String>::new());
    env.vm.fail_spawn.store(false, Ordering::SeqCst);

    let mut fillers = 0;
    while fs::write(env.vol.join(format!("objects/filler-{fillers}")), b"").is_ok() {
        fillers += 1;
    }
    assert!(fillers > 0);
    let err = env.create().await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted, "{err:?}");
    assert_eq!(env.entries("vol/worlds"), Vec::<String>::new());
    assert_eq!(env.entries("pool/worlds"), Vec::<String>::new());
    for i in 0..fillers {
        fs::remove_file(env.vol.join(format!("objects/filler-{i}"))).unwrap();
    }
    let w = env.create().await.unwrap();
    assert!(env.staging(&w).exists());
    assert_eq!(
        fs::metadata(env.vol.join("worlds"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
}

/// R-016 design §五: a Volatile frame of this boot is restored from its tmpfs object, and the
/// new world gets a staging file of its own, so its Volatile frames can follow (a chain).
#[tokio::test]
async fn a_volatile_frame_is_restored_from_the_tmpfs_and_checkpointed_again() {
    let Some(env) = Env::new("restore", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    let frame = env.checkpoint(&w, "cp").await.unwrap();
    let w2 = env.create_from(&frame).await.unwrap();
    let mem = env.vm.restored.lock().unwrap()[&w2.world_id.parse().unwrap()].clone();
    let object = fs::metadata(env.vol.join(format!("objects/f-{frame}-mem.img"))).unwrap();
    let md = mem.metadata().unwrap();
    assert_eq!((md.dev(), md.ino()), (object.dev(), object.ino()));
    let mut head = vec![0; FakeVm::marker(0).len()];
    mem.read_exact_at(&mut head, 0).unwrap();
    assert_eq!(head, FakeVm::marker(0));
    drop(mem);

    assert!(env.staging(&w2).exists());
    let frame2 = env.checkpoint(&w2, "cp2").await.unwrap();
    let info = env
        .frames()
        .await
        .into_iter()
        .find(|f| f.frame_id == frame2)
        .unwrap();
    assert_eq!(info.durability, FrameDurability::Volatile as i32);
    let bytes = fs::read(env.vol.join(format!("objects/f-{frame2}-mem.img"))).unwrap();
    assert!(bytes.starts_with(&FakeVm::marker(1)));
}

/// R-016 design §五.6 (r2) and D9: after a restart on which the tmpfs is unusable, a Volatile
/// frame of this boot stays Committed, and CreateWorld from it is FAILED_PRECONDITION +
/// DRIVER_UNAVAILABLE before the host fingerprint is read and before the world claims
/// anything. Once the tmpfs is usable again, the frame is restored.
#[tokio::test]
async fn after_a_restart_without_volatile_a_volatile_frame_waits_for_it() {
    let Some(mut env) = Env::new("restart-off", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    let frame = env.checkpoint(&w, "cp").await.unwrap();
    env.restart(false);
    let committed = |frames: Vec<agentd::proto::FrameInfo>| {
        frames
            .iter()
            .any(|f| f.frame_id == frame && f.state == FrameStateKind::FrameStateCommitted as i32)
    };
    assert!(committed(env.frames().await));
    let pool_worlds = env.entries("pool/worlds");
    let err = env.create_from(&frame).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    assert_eq!(error_code(&err), ErrorCode::DriverUnavailable as i32);
    assert!(
        err.message().contains("turned Volatile off"),
        "{}",
        err.message()
    );
    assert_eq!(env.vm.fingerprints.load(Ordering::SeqCst), 0);
    assert_eq!(env.entries("pool/worlds"), pool_worlds);
    assert!(env.vm.vmem.lock().unwrap().is_empty());
    assert!(committed(env.frames().await));
    // Nor is it SNAPSHOT_INCOMPATIBLE on a control plane without the Firecracker driver: the
    // S2 check of the driver comes first, with its UNIMPLEMENTED (R-014 D7).
    env.vm.no_driver.store(true, Ordering::SeqCst);
    let err = env.create_from(&frame).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unimplemented, "{err:?}");
    assert_eq!(
        error_code(&err),
        ErrorCode::DriverUnavailable as i32,
        "{err:?}"
    );
    assert_eq!(env.vm.fingerprints.load(Ordering::SeqCst), 0);

    env.restart(true);
    let w2 = env.create_from(&frame).await.unwrap();
    assert!(
        env.vm
            .restored
            .lock()
            .unwrap()
            .contains_key(&w2.world_id.parse().unwrap())
    );
}

/// R-016 design §四 step 6 (r2): the memory is copied out of the staging file after the guest
/// runs again, and an Exec in the world is not held up by the copy. The volatile cgroup is
/// frozen once the snapshot is taken, so the copy child waits there until the test thaws it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exec_is_not_held_up_while_the_memory_is_copied() {
    let Some(env) = Env::new("exec", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    let cgroup = env
        .cgroup_root
        .join(aos_sandbox::firecracker::VOLATILE_CGROUP);
    let freeze = cgroup.join("cgroup.freeze");
    *env.vm.freeze.lock().unwrap() = Some(freeze.clone());
    let _thaw = Thaw(freeze.clone());
    let svc = env.svc().clone();
    let req = checkpoint_request(&w, "cp", FrameDurability::Volatile);
    let checkpoint = tokio::spawn(async move { svc.checkpoint(Request::new(req)).await });

    // The snapshot is done (the reserve child is gone with it) and the copy child is held.
    let deadline = Instant::now() + Duration::from_secs(30);
    while env.vm.snapshots.load(Ordering::SeqCst) == 0
        || env.vm.in_flight.load(Ordering::SeqCst) != 0
        || fs::read_to_string(cgroup.join("cgroup.procs"))
            .unwrap()
            .trim()
            .is_empty()
    {
        assert!(Instant::now() < deadline, "no copy child");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let svc = env.svc().clone();
    let req = ExecRequest {
        world_id: w.world_id.clone(),
        owner: "bob".into(),
        fencing_token: w.fencing_token,
        argv: vec!["echo".into(), "hi".into()],
        timeout_ms: 5_000,
        max_output_bytes: 4096,
        ..Default::default()
    };
    let exec = tokio::spawn(async move {
        let mut stream = svc.exec(Request::new(req)).await.unwrap().into_inner();
        let mut result = None;
        while let Some(ev) = stream.next().await {
            if let exec_event::Event::Result(r) = ev.unwrap().event.unwrap() {
                result = Some(r);
            }
        }
        result.unwrap()
    });
    let result = tokio::time::timeout(Duration::from_secs(10), exec)
        .await
        .expect("the Exec waited for the copy")
        .unwrap();
    assert!(result.has_exit_code && result.exit_code == 0, "{result:?}");
    assert!(!checkpoint.is_finished(), "the copy was still held");

    fs::write(&freeze, "0").unwrap();
    let frame = checkpoint
        .await
        .unwrap()
        .unwrap()
        .into_inner()
        .frame
        .unwrap()
        .frame_id;
    let bytes = fs::read(env.vol.join(format!("objects/f-{frame}-mem.img"))).unwrap();
    assert!(bytes.starts_with(&FakeVm::marker(0)));
}

/// R-016 design §五 and §十一: a world restored from a Volatile frame is promoted with a
/// Durable Checkpoint. Once R1 deletes the Volatile parent (its tmpfs object went), the Durable
/// frame keeps its dangling parent id and its pin, is listed, and restores from the pool.
#[tokio::test]
async fn a_promoted_frame_outlives_its_volatile_parent() {
    let Some(mut env) = Env::new("promote", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    let volatile = env.checkpoint(&w, "cp").await.unwrap();
    let w2 = env.create_from(&volatile).await.unwrap();
    let mut req = checkpoint_request(&w2, "promote", FrameDurability::Durable);
    req.pin = Some(PinSpec {
        pin_id: "keep".into(),
        owner: "bob".into(),
        lease_ttl_ms: 3_600_000,
    });
    let durable = env
        .svc()
        .checkpoint(Request::new(req))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap()
        .frame_id;
    env.destroy(&w).await;
    env.destroy(&w2).await;
    fs::remove_file(env.vol.join(format!("objects/f-{volatile}-mem.img"))).unwrap();
    env.restart(true);

    let frames = env.frames().await;
    assert!(
        frames.iter().all(|f| f.frame_id != volatile),
        "R1 deleted the parent"
    );
    assert!(frames.iter().any(|f| f.frame_id == durable));
    let info = env
        .svc()
        .get_frame(Request::new(GetFrameRequest {
            frame_id: durable.clone(),
        }))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap();
    assert_eq!(info.durability, FrameDurability::Durable as i32);
    assert_eq!(info.state, FrameStateKind::FrameStateCommitted as i32);
    assert_eq!(info.parent_frame_id, volatile);
    assert!(
        info.holds
            .iter()
            .any(|h| h.kind == "pin" && h.detail.starts_with("keep")),
        "{:?}",
        info.holds
    );

    let w3 = env.create_from(&durable).await.unwrap();
    let mem = env.vm.restored.lock().unwrap()[&w3.world_id.parse().unwrap()].clone();
    let object = fs::metadata(env.root.join(format!("pool/objects/f-{durable}-mem.img"))).unwrap();
    let md = mem.metadata().unwrap();
    assert_eq!((md.dev(), md.ino()), (object.dev(), object.ino()));
    let mut head = vec![0; FakeVm::marker(1).len()];
    mem.read_exact_at(&mut head, 0).unwrap();
    assert_eq!(head, FakeVm::marker(1));
}

/// R-016 design §十一: agentd dies in a Volatile Checkpoint after the reserve and comes back
/// with a tmpfs that fails its checks. It starts, the Preparing frame is rolled back, and the
/// memory object is left for a usable tmpfs, where R6 deletes it.
#[tokio::test]
async fn a_checkpoint_cut_short_by_a_crash_is_rolled_back_without_the_tmpfs() {
    let Some(mut env) = Env::new("crash", 64) else {
        return;
    };
    env.create().await.unwrap();
    let frame = env.crash_in_a_volatile_checkpoint().to_string();
    env.restart(false);
    assert!(env.frames().await.iter().all(|f| f.frame_id != frame));
    let object = env.vol.join(format!("objects/f-{frame}-mem.img"));
    assert!(object.exists(), "an unusable tmpfs is left alone");
    env.create().await.unwrap();

    env.restart(true);
    assert!(!object.exists());
    assert_eq!(env.entries("vol/objects"), Vec::<String>::new());
}

/// R-017 P2 C1: a Checkpoint that came while `CreateWorld` was still starting the world found
/// no Checkpoint lock. The world is live by the time it checks again, but it holds no lock, so
/// it is refused: otherwise a second Checkpoint could take the free lock and run alongside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_that_came_before_the_world_was_live_is_refused() {
    let Some(env) = Env::new("early", 64) else {
        return;
    };
    let wait_held = |n: usize, what: &str| {
        let deadline = Instant::now() + Duration::from_secs(30);
        while env.vm.held.load(Ordering::SeqCst) != n {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    env.vm.hold_spawn.store(true, Ordering::SeqCst);
    env.vm.hold_status.store(true, Ordering::SeqCst);
    let create = {
        let svc = env.svc().clone();
        let base = env.base.clone();
        tokio::spawn(async move {
            svc.create_world(Request::new(CreateWorldRequest {
                owner: "bob".into(),
                base_frame_id: base,
                driver: DriverKind::Firecracker as i32,
                lease_ttl_ms: 60_000,
                ..Default::default()
            }))
            .await
        })
    };
    wait_held(1, "CreateWorld never reached the driver");
    let wid = env.vm.spawned.lock().unwrap().unwrap();
    let early = {
        let svc = env.svc().clone();
        let w = WorldInfo {
            world_id: wid.to_string(),
            fencing_token: Some(agentd::proto::FencingToken { value: 1 }),
            ..Default::default()
        };
        let req = checkpoint_request(&w, "early", FrameDurability::Volatile);
        tokio::spawn(async move { svc.checkpoint(Request::new(req)).await })
    };
    wait_held(2, "the Checkpoint never asked for the world's status");
    env.vm.hold_spawn.store(false, Ordering::SeqCst);
    let w = create.await.unwrap().unwrap().into_inner().world.unwrap();
    assert_eq!(w.fencing_token.unwrap().value, 1);
    env.vm.hold_status.store(false, Ordering::SeqCst);

    let err = early.await.unwrap().unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    assert_eq!(env.vm.snapshots.load(Ordering::SeqCst), 0);
    assert!(
        env.frames()
            .await
            .iter()
            .all(|f| f.durability != FrameDurability::Volatile as i32)
    );
    // The world takes Checkpoints once it is live.
    env.checkpoint(&w, "later").await.unwrap();
}

/// R-016 P2 C6.2: a Checkpoint that waited for the world's Checkpoint lock checks the world
/// again once it has the lock. The world was destroyed while the first Checkpoint ran, so the
/// second is refused before T1: it leaves no frame and never reaches the driver.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_that_waited_for_the_lock_finds_its_world_destroyed() {
    let Some(env) = Env::new("queued", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    env.vm.delay_ms.store(500, Ordering::SeqCst);
    let spawn = |key: &'static str| {
        let svc = env.svc().clone();
        let req = checkpoint_request(&w, key, FrameDurability::Volatile);
        tokio::spawn(async move { svc.checkpoint(Request::new(req)).await })
    };
    let first = spawn("a");
    let deadline = Instant::now() + Duration::from_secs(30);
    while env.vm.in_flight.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the first Checkpoint never reached the driver"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let second = spawn("b");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !second.is_finished(),
        "the second Checkpoint waits for the lock"
    );
    env.destroy(&w).await;

    let _ = first.await.unwrap();
    let err = second.await.unwrap().unwrap_err();
    assert!(
        matches!(
            err.code(),
            tonic::Code::FailedPrecondition | tonic::Code::NotFound
        ),
        "{err:?}"
    );
    assert_eq!(
        env.vm.snapshots.load(Ordering::SeqCst),
        1,
        "the second Checkpoint never reached the driver"
    );
    assert!(
        env.frames()
            .await
            .iter()
            .all(|f| f.state != FrameStateKind::FrameStatePreparing as i32)
    );
    assert_eq!(env.entries("vol/worlds"), Vec::<String>::new());
}

/// R-017 review, unverified item: DestroyWorld lands while a `Volatile` Checkpoint runs, once
/// the driver captured the pool files. Steps 6 and 7 do not look at the world, so the copy and
/// both seals still run and T2 is the first to see the world gone: it is refused, and the
/// frame goes with its sealed pool and tmpfs objects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_world_destroyed_before_t2_leaves_no_frame_and_no_object() {
    let Some(env) = Env::new("destroyed", 64) else {
        return;
    };
    let w = env.create().await.unwrap();
    let frames = env.frames().await.len();
    env.vm.hold_captured.store(true, Ordering::SeqCst);
    let cp = {
        let svc = env.svc().clone();
        let req = checkpoint_request(&w, "cp", FrameDurability::Volatile);
        tokio::spawn(async move { svc.checkpoint(Request::new(req)).await })
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while env.vm.held.load(Ordering::SeqCst) != 1 {
        assert!(
            Instant::now() < deadline,
            "the Checkpoint never captured the pool files"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    env.destroy(&w).await;
    env.vm.hold_captured.store(false, Ordering::SeqCst);

    let err = cp.await.unwrap().unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    assert_eq!(
        error_code(&err),
        ErrorCode::WorldNotRunning as i32,
        "{err:?}"
    );
    assert_eq!(env.frames().await.len(), frames);
    assert_eq!(env.entries("vol/objects"), Vec::<String>::new());
    assert_eq!(
        env.entries("pool/objects").len(),
        1,
        "only the base image: {:?}",
        env.entries("pool/objects")
    );
    assert_eq!(env.entries("vol/worlds"), Vec::<String>::new());
}

/// R-017 review, unverified item: agentd is killed in a `Volatile` Checkpoint after step 7
/// and before T2. A restart with an unusable tmpfs rolls the frame back and deletes its pool
/// objects but leaves its sealed memory object; the next restart with a usable tmpfs deletes
/// that too.
#[tokio::test]
async fn a_crash_after_the_seal_is_rolled_back() {
    let Some(mut env) = Env::new("sealed", 64) else {
        return;
    };
    let frame = env.crash_after_the_seal().to_string();
    let object = env.vol.join(format!("objects/f-{frame}-mem.img"));
    assert_eq!(fs::metadata(&object).unwrap().mode() & 0o7777, 0o444);
    let of_frame = |env: &Env| {
        env.entries("pool/objects")
            .into_iter()
            .filter(|n| n.contains(&frame))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        of_frame(&env),
        [format!("f-{frame}-disk.img"), format!("f-{frame}-vmstate")]
    );

    // R3 deletes the pool objects with the frame; none is left for R6 to quarantine.
    let (meta, summary) = env.recover(false);
    assert_eq!(
        (summary.preparing_rolled_back, summary.orphans_quarantined),
        (1, 0),
        "{summary:?}"
    );
    drop(meta);
    env.restart(false);
    assert!(env.frames().await.iter().all(|f| f.frame_id != frame));
    assert_eq!(of_frame(&env), Vec::<String>::new());
    assert!(object.exists(), "an unusable tmpfs is left alone");

    env.restart(true);
    assert!(env.frames().await.iter().all(|f| f.frame_id != frame));
    assert_eq!(env.entries("vol/objects"), Vec::<String>::new());
}

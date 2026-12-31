//! Comprehensive Phase 1 `agentd` control-plane integration tests:
//! * Full gRPC lifecycle (`NegotiateVersion`, `ImportTar`, `GetFrame`/`ListFrames`, `PinFrame`/`RenewPin`,
//!   `CreateWorld`, streaming `Exec` + idempotency cache + conflict detection, `AcquireFence` + `FencedOut`,
//!   `RenewWorldLease`, `Checkpoint` (`disk_clean` true/false), `ExportPatch` (`DiskNotClean` & `UnsafePatch`),
//!   `AdvanceTimeline` CAS + `DeleteTimeline`, `DestroyWorld`, `DeleteFrame`).
//! * Crash/restart `WorldLost` & `OutcomeUnknown` contract (never auto-replaying `Exec`).
//! * Zero-trust `ImportTar` path traversal / `.git` rejection with zero leaked `Preparing` frames.
//! * Real Unix `0600` UDS transport end-to-end test (`#[cfg(unix)]`) verifying permissions, symlink
//!   refusal, and clean socket teardown.

#[cfg(target_os = "linux")]
#[path = "control_plane/egress.rs"]
mod egress;
mod unpack_support;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use agentd::backend::{
    build_ustar_archive, ImportInput, InMemorySandboxBackend, LocalDevTreeBackend, SandboxBackend,
    SandboxExecRequest, SandboxExecResult, SandboxOutputChunk, SpawnWorldSpec,
    TreeBackend, ValidatedPatchBundle,
};
use agentd::error::{decode_error_detail, BackendError};
use agentd::proto::frame_service_server::FrameService;
use agentd::proto::system_service_server::SystemService;
use agentd::proto::world_service_server::WorldService;
use agentd::proto::{
    self, AcquireFenceRequest, AdvanceTimelineRequest, CheckpointRequest, CreateWorldRequest,
    DeleteFrameRequest, DeleteTimelineRequest, DestroyWorldRequest, DriverKind, ErrorCode,
    ExecRequest, ExportPatchRequest, FencingToken, FrameDurability, GetFrameRequest,
    GetWorldRequest, IdempotencyKey, ImportTarHeader, ImportTarRequest, ListFramesRequest,
    NegotiateVersionRequest, PinFrameRequest, PinSpec, RenewPinRequest, RenewWorldLeaseRequest,
    WorldStateKind,
};
use agentd::service::AgentdService;
use aos_meta::{FsArtifactBackend, ManualClock, MetaConfig, MetaEngine};
use aos_types::{BootId, PersistProof, WorldId};
use tokio_stream::StreamExt;
use tonic::Request;

static TEST_SEQ: AtomicU32 = AtomicU32::new(0);
const TEST_BOOT: &str = "33333333-3333-4333-8333-333333333333";

struct TestEnv {
    root: PathBuf,
    cfg: MetaConfig,
    tmpfs: PathBuf,
    clock: Arc<ManualClock>,
}

impl TestEnv {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "forkloom-agentd-{tag}-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let meta = root.join("meta");
        let pool = root.join("pool");
        let tmpfs = root.join("tmpfs");
        std::fs::create_dir_all(&tmpfs).unwrap();
        let mut cfg = MetaConfig::new(meta, pool);
        cfg.allow_same_fs_for_testing = true;
        Self {
            root,
            cfg,
            tmpfs,
            clock: Arc::new(ManualClock::new(1_760_000_000_000)),
        }
    }

    fn boot_service(&self) -> AgentdService {
        self.boot_service_with(Arc::new(InMemorySandboxBackend::new()))
    }

    fn boot_service_with(&self, sandbox: Arc<dyn SandboxBackend>) -> AgentdService {
        let tree = Arc::new(LocalDevTreeBackend::new(self.root.join("worlds")));
        self.boot_service_on(tree, sandbox)
    }

    fn boot_service_on(
        &self,
        tree: Arc<dyn TreeBackend>,
        sandbox: Arc<dyn SandboxBackend>,
    ) -> AgentdService {
        let boot = BootId::parse(TEST_BOOT).unwrap();
        // A test that starts a process shares this one's open files with it until its exec, and
        // with them the pool lock of a service that is already gone.
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let engine = loop {
            match MetaEngine::open_and_recover(
                self.cfg.clone(),
                boot,
                Box::new(FsArtifactBackend::new(&self.tmpfs)),
                self.clock.clone(),
            ) {
                Err(aos_meta::MetaError::PoolLocked { .. }) if std::time::Instant::now() < end => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                r => break r.expect("open_and_recover").0,
            }
        };
        AgentdService::new(engine, tree, sandbox)
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Drive `FrameService::import_tar` through a real `tokio::io::duplex` tonic transport so we test
/// actual client-streaming without opening any TCP port.
#[allow(clippy::result_large_err)]
async fn import_tar_over_duplex(
    svc: &AgentdService,
    header: ImportTarHeader,
    tar_bytes: Vec<u8>,
) -> Result<proto::ImportTarResponse, tonic::Status> {
    use agentd::proto::frame_service_client::FrameServiceClient;
    use agentd::proto::frame_service_server::FrameServiceServer;
    use hyper_util::rt::TokioIo;
    use tonic::transport::{Endpoint, Server, Uri};
    use tower::service_fn;

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let svc_clone = svc.clone();
    let server_task = tokio::spawn(async move {
        let incoming = tokio_stream::once(Ok::<_, std::io::Error>(server_io))
            .chain(tokio_stream::pending());
        let _ = Server::builder()
            .add_service(FrameServiceServer::new(svc_clone))
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let mut client_opt = Some(client_io);
    let channel = Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let io = client_opt.take().expect("single connect");
            async move { Ok::<_, std::io::Error>(TokioIo::new(io)) }
        }))
        .await
        .unwrap();

    let mut client = FrameServiceClient::new(channel);
    let mut chunks = vec![ImportTarRequest {
        chunk: Some(proto::import_tar_request::Chunk::Header(header)),
    }];
    for slice in tar_bytes.chunks(4096) {
        chunks.push(ImportTarRequest {
            chunk: Some(proto::import_tar_request::Chunk::Data(slice.to_vec())),
        });
    }
    let res = client
        .import_tar(tokio_stream::iter(chunks))
        .await
        .map(|r| r.into_inner());
    drop(client);
    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    res
}

#[tokio::test]
async fn full_phase1_control_plane_lifecycle_and_fencing() {
    let env = TestEnv::new("lifecycle");
    let svc = env.boot_service();

    // 1. NegotiateVersion
    let neg = svc
        .negotiate_version(Request::new(NegotiateVersionRequest {
            client_name: "test".into(),
            client_version: "0.1.0".into(),
            supported_api_major: 1,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(neg.api_major, 1);
    assert_eq!(neg.daemon_epoch, 1);
    assert!(neg.enabled_drivers.contains(&"namespace".to_owned()));

    // Version skew rejected
    let skew = svc
        .negotiate_version(Request::new(NegotiateVersionRequest {
            client_name: "future".into(),
            client_version: "2.0.0".into(),
            supported_api_major: 99,
        }))
        .await
        .unwrap_err();
    assert_eq!(skew.code(), tonic::Code::FailedPrecondition);

    // 2. ImportTar -> Base Frame + atomic Timeline advance
    let tar = build_ustar_archive(&[("README.md", b"hello v1\n"), ("src/main.rs", b"fn main() {}\n")]);
    let imported = import_tar_over_duplex(
        &svc,
        ImportTarHeader {
            owner: "alice".into(),
            durability: FrameDurability::Durable as i32,
            parent_frame_id: String::new(),
            labels: HashMap::from([("repo".into(), "demo".into())]),
            pin: Some(PinSpec {
                pin_id: "base-pin".into(),
                owner: "alice".into(),
                lease_ttl_ms: 60_000,
            }),
            timeline_name: "main".into(),
            expected_old_timeline_head: String::new(),
            idempotency_key: Some(IdempotencyKey {
                owner: "alice".into(),
                request_id: "import-1".into(),
            }),
        },
        tar,
    )
    .await
    .unwrap();
    let base_frame_id = imported.frame.as_ref().unwrap().frame_id.clone();
    assert_eq!(imported.timeline.as_ref().unwrap().head_frame_id, base_frame_id);

    // GetFrame & ListFrames & RenewPin
    let got = svc
        .get_frame(Request::new(GetFrameRequest {
            frame_id: base_frame_id.clone(),
        }))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap();
    assert!(got.disk_clean);
    assert_eq!(got.holds.len(), 2); // TimelineHead + Pin

    let listed = svc
        .list_frames(Request::new(ListFramesRequest {
            owner: "alice".into(),
            label_selector: HashMap::from([("repo".into(), "demo".into())]),
            include_non_committed: false,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(listed.frames.len(), 1);

    let renewed = svc
        .renew_pin(Request::new(RenewPinRequest {
            frame_id: base_frame_id.clone(),
            pin_id: "base-pin".into(),
            owner: "alice".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(renewed.expires_at_ms > 0);

    // 3. CreateWorld + Exec (streaming + idempotent replay + conflict)
    let created_world = svc
        .create_world(Request::new(CreateWorldRequest {
            egress: Vec::new(),
            tls_routes: Vec::new(),
            tcp_routes: Vec::new(),
            disk_limit_bytes: 0,
            owner: "alice".into(),
            base_frame_id: base_frame_id.clone(),
            driver: DriverKind::Namespace as i32,
            labels: HashMap::from([("task".into(), "patch".into())]),
            lease_ttl_ms: 60_000,
            idempotency_key: Some(IdempotencyKey {
                owner: "alice".into(),
                request_id: "world-1".into(),
            }),
        }))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    let wid = created_world.world_id.clone();
    let fence1 = created_world.fencing_token.unwrap().value;
    assert_eq!(fence1, 1);

    // Write a new file via streaming Exec with idempotency key
    let mut stream = svc
        .exec(Request::new(ExecRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence1 }),
            argv: vec!["write-file".into(), "src/new.rs".into(), "pub const X: i32 = 42;\n".into()],
            env: HashMap::new(),
            cwd: String::new(),
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            stream: true,
            idempotency_key: Some(IdempotencyKey {
                owner: "alice".into(),
                request_id: "exec-write-1".into(),
            }),
            detached: false,
        }))
        .await
        .unwrap()
        .into_inner();

    let mut saw_chunk = false;
    let mut exec_res = None;
    while let Some(ev) = stream.next().await {
        match ev.unwrap().event.unwrap() {
            proto::exec_event::Event::Chunk(c) => {
                saw_chunk = true;
                assert!(String::from_utf8_lossy(&c.data).contains("wrote src/new.rs"));
            }
            proto::exec_event::Event::Result(r) => exec_res = Some(r),
        }
    }
    assert!(saw_chunk);
    assert_eq!(exec_res.as_ref().unwrap().exit_code, 0);
    assert!(!exec_res.as_ref().unwrap().replayed_from_cache);

    // Idempotent Exec replay returns cached result without re-running
    let mut replay_stream = svc
        .exec(Request::new(ExecRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence1 }),
            argv: vec!["write-file".into(), "src/new.rs".into(), "pub const X: i32 = 42;\n".into()],
            env: HashMap::new(),
            cwd: String::new(),
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            stream: true,
            idempotency_key: Some(IdempotencyKey {
                owner: "alice".into(),
                request_id: "exec-write-1".into(),
            }),
            detached: false,
        }))
        .await
        .unwrap()
        .into_inner();
    let replayed = replay_stream.next().await.unwrap().unwrap();
    match replayed.event.unwrap() {
        proto::exec_event::Event::Result(r) => assert!(r.replayed_from_cache),
        other => panic!("expected cached Result, got {other:?}"),
    }

    // Reusing same request_id with different argv -> IdempotencyConflict
    let conflict = svc
        .exec(Request::new(ExecRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence1 }),
            argv: vec!["echo".into(), "different".into()],
            env: HashMap::new(),
            cwd: String::new(),
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            stream: false,
            idempotency_key: Some(IdempotencyKey {
                owner: "alice".into(),
                request_id: "exec-write-1".into(),
            }),
            detached: false,
        }))
        .await
        .unwrap_err();
    assert_eq!(
        decode_error_detail(&conflict).unwrap().code,
        ErrorCode::IdempotencyConflict as i32
    );

    // 4. AcquireFence bumps token and fences out old caller!
    let fence2 = svc
        .acquire_fence(Request::new(AcquireFenceRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
        }))
        .await
        .unwrap()
        .into_inner()
        .fencing_token
        .unwrap()
        .value;
    assert_eq!(fence2, 2);

    let fenced = svc
        .renew_world_lease(Request::new(RenewWorldLeaseRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence1 }),
        }))
        .await
        .unwrap_err();
    let fd = decode_error_detail(&fenced).unwrap();
    assert_eq!(fd.code, ErrorCode::FencedOut as i32);
    assert_eq!(fd.presented_fencing_token, 1);
    assert_eq!(fd.current_fencing_token, 2);

    // Renew with current fence succeeds
    svc.renew_world_lease(Request::new(RenewWorldLeaseRequest {
        world_id: wid.clone(),
        owner: "alice".into(),
        fencing_token: Some(FencingToken { value: fence2 }),
    }))
    .await
    .unwrap();

    // 5. Unclean Checkpoint (`perform_syncfs=false`) -> ExportPatch MUST reject with DiskNotClean!
    let unclean_cp = svc
        .checkpoint(Request::new(CheckpointRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence2 }),
            durability: FrameDurability::Durable as i32,
            labels: HashMap::new(),
            pin: None,
            timeline_name: String::new(),
            expected_old_timeline_head: String::new(),
            perform_syncfs: false,
            idempotency_key: None,
        }))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap();
    assert!(!unclean_cp.disk_clean);

    let unclean_err = svc
        .export_patch(Request::new(ExportPatchRequest {
            target_frame_id: unclean_cp.frame_id.clone(),
            base_frame_id: String::new(),
            owner: "alice".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(
        decode_error_detail(&unclean_err).unwrap().code,
        ErrorCode::DiskNotClean as i32
    );

    // 6. Clean Checkpoint (`perform_syncfs=true`) + atomic Timeline CAS -> ExportPatch succeeds!
    let clean_cp = svc
        .checkpoint(Request::new(CheckpointRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence2 }),
            durability: FrameDurability::Durable as i32,
            labels: HashMap::new(),
            pin: None,
            timeline_name: "main".into(),
            expected_old_timeline_head: base_frame_id.clone(),
            perform_syncfs: true,
            idempotency_key: None,
        }))
        .await
        .unwrap()
        .into_inner();
    let cp_frame_id = clean_cp.frame.unwrap().frame_id;
    assert_eq!(clean_cp.timeline.unwrap().head_frame_id, cp_frame_id);

    let patch = svc
        .export_patch(Request::new(ExportPatchRequest {
            target_frame_id: cp_frame_id.clone(),
            base_frame_id: String::new(),
            owner: "alice".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(patch.entries.len(), 1);
    assert_eq!(patch.entries[0].path, "src/new.rs");
    assert_eq!(patch.entries[0].kind, "add");
    assert!(String::from_utf8_lossy(&patch.unified_diff).contains("pub const X: i32 = 42;"));
    assert_eq!(patch.blake3_hex.len(), 64);

    // 7. Timeline CAS mismatch & DeleteTimeline & PinFrame & DestroyWorld & DeleteFrame
    let cas_err = svc
        .advance_timeline(Request::new(AdvanceTimelineRequest {
            timeline: "main".into(),
            owner: "alice".into(),
            expected_old_frame_id: base_frame_id.clone(), // stale head!
            new_head_frame_id: unclean_cp.frame_id.clone(),
            idempotency_key: None,
        }))
        .await
        .unwrap_err();
    assert_eq!(
        decode_error_detail(&cas_err).unwrap().code,
        ErrorCode::TimelineCasMismatch as i32
    );

    let del_tl = svc
        .delete_timeline(Request::new(DeleteTimelineRequest {
            timeline: "main".into(),
            owner: "alice".into(),
            idempotency_key: None,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(del_tl.released_head_frame_id, cp_frame_id);

    svc.pin_frame(Request::new(PinFrameRequest {
        frame_id: cp_frame_id.clone(),
        pin: Some(PinSpec {
            pin_id: "hold-cp".into(),
            owner: "alice".into(),
            lease_ttl_ms: 60_000,
        }),
    }))
    .await
    .unwrap();

    // Deleting pinned frame defers instead of destroying
    let deferred = svc
        .delete_frame(Request::new(DeleteFrameRequest {
            frame_id: cp_frame_id.clone(),
            owner: "alice".into(),
            idempotency_key: None,
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(!deferred.deleted && deferred.deferred && deferred.remaining_holds == 1);

    // Destroy world
    let destroyed = svc
        .destroy_world(Request::new(DestroyWorldRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence2 }),
            idempotency_key: None,
        }))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    assert_eq!(destroyed.state, WorldStateKind::WorldStateDestroyed as i32);

    // Delete unheld unclean checkpoint succeeds immediately
    let del_ok = svc
        .delete_frame(Request::new(DeleteFrameRequest {
            frame_id: unclean_cp.frame_id,
            owner: "alice".into(),
            idempotency_key: None,
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(del_ok.deleted && !del_ok.deferred);
}

#[tokio::test]
async fn daemon_restart_returns_explicit_world_lost_and_outcome_unknown() {
    let env = TestEnv::new("restart-lost");
    let svc1 = env.boot_service();

    let tar = build_ustar_archive(&[("app.txt", b"ok\n")]);
    let imp = import_tar_over_duplex(
        &svc1,
        ImportTarHeader {
            owner: "bob".into(),
            durability: FrameDurability::Durable as i32,
            parent_frame_id: String::new(),
            labels: HashMap::new(),
            pin: None,
            timeline_name: String::new(),
            expected_old_timeline_head: String::new(),
            idempotency_key: None,
        },
        tar,
    )
    .await
    .unwrap();
    let fid = imp.frame.unwrap().frame_id;

    let w = svc1
        .create_world(Request::new(CreateWorldRequest {
            egress: Vec::new(),
            tls_routes: Vec::new(),
            tcp_routes: Vec::new(),
            disk_limit_bytes: 0,
            owner: "bob".into(),
            base_frame_id: fid,
            driver: DriverKind::Namespace as i32,
            labels: HashMap::new(),
            lease_ttl_ms: 60_000,
            idempotency_key: None,
        }))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    let wid = w.world_id;
    let fence = w.fencing_token.unwrap().value;

    // Simulate agentd crash & restart into epoch 2!
    drop(svc1);
    let svc2 = env.boot_service();
    assert_eq!(svc2.daemon_epoch(), 2);

    // GetWorld returns Lost tombstone
    let tomb = svc2
        .get_world(Request::new(GetWorldRequest {
            world_id: wid.clone(),
        }))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    assert_eq!(tomb.state, WorldStateKind::WorldStateLost as i32);
    assert_eq!(tomb.origin_epoch, 1);
    assert_eq!(tomb.lost_in_epoch, 2);

    // Exec WITHOUT idempotency key -> explicit WorldLost
    let lost_err = svc2
        .exec(Request::new(ExecRequest {
            world_id: wid.clone(),
            owner: "bob".into(),
            fencing_token: Some(FencingToken { value: fence }),
            argv: vec!["echo".into(), "hi".into()],
            env: HashMap::new(),
            cwd: String::new(),
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            stream: false,
            idempotency_key: None,
            detached: false,
        }))
        .await
        .unwrap_err();
    let d1 = decode_error_detail(&lost_err).unwrap();
    assert_eq!(d1.code, ErrorCode::WorldLost as i32);
    assert_eq!(d1.origin_epoch, 1);
    assert_eq!(d1.lost_in_epoch, 2);

    // Exec WITH idempotency key -> explicit OutcomeUnknown (NEVER auto-replayed!)
    let unknown_err = svc2
        .exec(Request::new(ExecRequest {
            world_id: wid.clone(),
            owner: "bob".into(),
            fencing_token: Some(FencingToken { value: fence }),
            argv: vec!["echo".into(), "hi".into()],
            env: HashMap::new(),
            cwd: String::new(),
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            stream: false,
            idempotency_key: Some(IdempotencyKey {
                owner: "bob".into(),
                request_id: "maybe-ran-before-crash".into(),
            }),
            detached: false,
        }))
        .await
        .unwrap_err();
    let d2 = decode_error_detail(&unknown_err).unwrap();
    assert_eq!(d2.code, ErrorCode::OutcomeUnknown as i32);
}

#[tokio::test]
async fn import_tar_rejects_traversal_and_git_and_rolls_back_preparing_frame() {
    let env = TestEnv::new("unsafe-tar");
    let svc = env.boot_service();

    for bad_path in ["../escape.txt", ".git/config", "sub/.GIT/HEAD"] {
        let tar = build_ustar_archive(&[(bad_path, b"evil")]);
        let err = import_tar_over_duplex(
            &svc,
            ImportTarHeader {
                owner: "eve".into(),
                durability: FrameDurability::Durable as i32,
                parent_frame_id: String::new(),
                labels: HashMap::new(),
                pin: None,
                timeline_name: String::new(),
                expected_old_timeline_head: String::new(),
                idempotency_key: None,
            },
            tar,
        )
        .await
        .unwrap_err();
        assert_eq!(
            decode_error_detail(&err).unwrap().code,
            ErrorCode::UnsafePatch as i32,
            "expected UnsafePatch for {bad_path}"
        );
    }

    // Zero leaked Preparing frames!
    let all = svc
        .list_frames(Request::new(ListFramesRequest {
            owner: String::new(),
            label_selector: HashMap::new(),
            include_non_committed: true,
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(all.frames.is_empty(), "leaked frames: {:?}", all.frames);
}

#[tokio::test]
async fn idempotency_conflict_and_rollback_safety_across_import_checkpoint_world_and_exec() {
    let env = TestEnv::new("idem-hardening");
    let svc = env.boot_service();

    // 1. ImportTar idempotency: same key + same tar -> replay; same key + different tar -> IdempotencyConflict!
    let tar_a = build_ustar_archive(&[("a.txt", b"version-a\n")]);
    let tar_b = build_ustar_archive(&[("a.txt", b"version-b\n")]);
    let hdr = ImportTarHeader {
        owner: "alice".into(),
        durability: FrameDurability::Durable as i32,
        parent_frame_id: String::new(),
        labels: HashMap::new(),
        pin: None,
        timeline_name: String::new(),
        expected_old_timeline_head: String::new(),
        idempotency_key: Some(IdempotencyKey {
            owner: "alice".into(),
            request_id: "imp-idem-1".into(),
        }),
    };
    let imp1 = import_tar_over_duplex(&svc, hdr.clone(), tar_a.clone())
        .await
        .unwrap();
    let base_fid = imp1.frame.unwrap().frame_id;
    let imp_replay = import_tar_over_duplex(&svc, hdr.clone(), tar_a)
        .await
        .unwrap();
    assert_eq!(imp_replay.frame.unwrap().frame_id, base_fid);

    let imp_conflict = import_tar_over_duplex(&svc, hdr, tar_b).await.unwrap_err();
    assert_eq!(
        decode_error_detail(&imp_conflict).unwrap().code,
        ErrorCode::IdempotencyConflict as i32
    );

    // 2. CreateWorld with unsupported driver (Firecracker) must NOT poison idempotency key!
    let cw_idem = Some(IdempotencyKey {
        owner: "alice".into(),
        request_id: "cw-idem-1".into(),
    });
    let fc_err = svc
        .create_world(Request::new(CreateWorldRequest {
            egress: Vec::new(),
            tls_routes: Vec::new(),
            tcp_routes: Vec::new(),
            disk_limit_bytes: 0,
            owner: "alice".into(),
            base_frame_id: base_fid.clone(),
            driver: DriverKind::Firecracker as i32,
            labels: HashMap::new(),
            lease_ttl_ms: 60_000,
            idempotency_key: cw_idem.clone(),
        }))
        .await
        .unwrap_err();
    assert_eq!(
        decode_error_detail(&fc_err).unwrap().code,
        ErrorCode::DriverUnavailable as i32
    );

    // Retrying with the same key and Namespace driver succeeds and returns a RUNNING world!
    let w = svc
        .create_world(Request::new(CreateWorldRequest {
            egress: Vec::new(),
            tls_routes: Vec::new(),
            tcp_routes: Vec::new(),
            disk_limit_bytes: 0,
            owner: "alice".into(),
            base_frame_id: base_fid.clone(),
            driver: DriverKind::Namespace as i32,
            labels: HashMap::new(),
            lease_ttl_ms: 60_000,
            idempotency_key: cw_idem.clone(),
        }))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    assert_eq!(w.state, WorldStateKind::WorldStateRunning as i32);
    let wid = w.world_id;
    let fence = w.fencing_token.unwrap().value;

    // Replaying CreateWorld with same key and different driver -> IdempotencyConflict
    let cw_driver_conflict = svc
        .create_world(Request::new(CreateWorldRequest {
            egress: Vec::new(),
            tls_routes: Vec::new(),
            tcp_routes: Vec::new(),
            disk_limit_bytes: 0,
            owner: "alice".into(),
            base_frame_id: base_fid.clone(),
            driver: DriverKind::Firecracker as i32,
            labels: HashMap::new(),
            lease_ttl_ms: 60_000,
            idempotency_key: cw_idem,
        }))
        .await
        .unwrap_err();
    assert_eq!(
        decode_error_detail(&cw_driver_conflict).unwrap().code,
        ErrorCode::IdempotencyConflict as i32
    );

    // 3. Exec digest boundary collision check: argv=["echo", "A=1"], env={} vs argv=["echo"], env={"A":"1"}
    let mut s1 = svc
        .exec(Request::new(ExecRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence }),
            argv: vec!["echo".into(), "A=1".into()],
            env: HashMap::new(),
            cwd: String::new(),
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            stream: false,
            idempotency_key: Some(IdempotencyKey {
                owner: "alice".into(),
                request_id: "exec-boundary-1".into(),
            }),
            detached: false,
        }))
        .await
        .unwrap()
        .into_inner();
    while s1.next().await.is_some() {}

    let boundary_err = svc
        .exec(Request::new(ExecRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence }),
            argv: vec!["echo".into()],
            env: HashMap::from([("A".into(), "1".into())]),
            cwd: String::new(),
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            stream: false,
            idempotency_key: Some(IdempotencyKey {
                owner: "alice".into(),
                request_id: "exec-boundary-1".into(),
            }),
            detached: false,
        }))
        .await
        .unwrap_err();
    assert_eq!(
        decode_error_detail(&boundary_err).unwrap().code,
        ErrorCode::IdempotencyConflict as i32
    );

    // 4. Checkpoint idempotency conflict on different perform_syncfs
    let cp_idem = Some(IdempotencyKey {
        owner: "alice".into(),
        request_id: "cp-idem-1".into(),
    });
    let cp1 = svc
        .checkpoint(Request::new(CheckpointRequest {
            world_id: wid.clone(),
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence }),
            durability: FrameDurability::Durable as i32,
            labels: HashMap::new(),
            pin: None,
            timeline_name: String::new(),
            expected_old_timeline_head: String::new(),
            perform_syncfs: true,
            idempotency_key: cp_idem.clone(),
        }))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap();
    assert!(cp1.disk_clean);

    let cp_conflict = svc
        .checkpoint(Request::new(CheckpointRequest {
            world_id: wid,
            owner: "alice".into(),
            fencing_token: Some(FencingToken { value: fence }),
            durability: FrameDurability::Durable as i32,
            labels: HashMap::new(),
            pin: None,
            timeline_name: String::new(),
            expected_old_timeline_head: String::new(),
            perform_syncfs: false,
            idempotency_key: cp_idem,
        }))
        .await
        .unwrap_err();
    assert_eq!(
        decode_error_detail(&cp_conflict).unwrap().code,
        ErrorCode::IdempotencyConflict as i32
    );
}

#[tokio::test]
async fn tree_store_backend_and_production_recovery_hooks_roundtrip() {
    use agentd::backend::{ProductionRecoveryHooks, TreeStoreBackend};
    use aos_store::{TreeStore, TreeStoreConfig};

    // ImportTar on the production backend runs only through the unpack worker.
    if !unpack_support::can_unpack("TreeStoreBackend roundtrip") {
        return;
    }
    let cgroup = unpack_support::TestCgroup::new("treestore-prod-hooks");
    let env = TestEnv::new("treestore-prod-hooks");
    let store = TreeStore::open(TreeStoreConfig::for_testing(&env.cfg.pool_root)).unwrap();
    let hooks = Box::new(ProductionRecoveryHooks::new(store.clone(), env.root.join("cgroups")));
    let boot = BootId::parse(TEST_BOOT).unwrap();
    let (engine, _) = MetaEngine::open_and_recover(
        env.cfg.clone(),
        boot,
        hooks,
        env.clock.clone(),
    )
    .unwrap();
    let tree = Arc::new(TreeStoreBackend::new(store).with_unpack_worker(cgroup.settings(engine.daemon_epoch().get())));
    let sandbox = Arc::new(InMemorySandboxBackend::new());
    let svc = AgentdService::new(engine, tree, sandbox);

    let tar = build_ustar_archive(&[("hello.txt", b"v1\n")]);
    let imp = import_tar_over_duplex(
        &svc,
        ImportTarHeader {
            owner: "prod".into(),
            durability: FrameDurability::Durable as i32,
            parent_frame_id: String::new(),
            labels: HashMap::new(),
            pin: None,
            timeline_name: "main".into(),
            expected_old_timeline_head: String::new(),
            idempotency_key: None,
        },
        tar,
    )
    .await
    .unwrap();
    let base_fid = imp.frame.unwrap().frame_id;

    let w = svc
        .create_world(Request::new(CreateWorldRequest {
            egress: Vec::new(),
            tls_routes: Vec::new(),
            tcp_routes: Vec::new(),
            disk_limit_bytes: 0,
            owner: "prod".into(),
            base_frame_id: base_fid.clone(),
            driver: DriverKind::Namespace as i32,
            labels: HashMap::new(),
            lease_ttl_ms: 60_000,
            idempotency_key: None,
        }))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    let wid = w.world_id;
    let fence = w.fencing_token.unwrap().value;

    let mut s = svc
        .exec(Request::new(ExecRequest {
            world_id: wid.clone(),
            owner: "prod".into(),
            fencing_token: Some(FencingToken { value: fence }),
            argv: vec!["write-file".into(), "hello.txt".into(), "v2".into()],
            env: HashMap::new(),
            cwd: String::new(),
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            stream: false,
            idempotency_key: None,
            detached: false,
        }))
        .await
        .unwrap()
        .into_inner();
    while s.next().await.is_some() {}

    let cp = svc
        .checkpoint(Request::new(CheckpointRequest {
            world_id: wid.clone(),
            owner: "prod".into(),
            fencing_token: Some(FencingToken { value: fence }),
            durability: FrameDurability::Durable as i32,
            labels: HashMap::new(),
            pin: None,
            timeline_name: "main".into(),
            expected_old_timeline_head: base_fid.clone(),
            perform_syncfs: true,
            idempotency_key: None,
        }))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap();

    let patch = svc
        .export_patch(Request::new(ExportPatchRequest {
            target_frame_id: cp.frame_id,
            base_frame_id: base_fid,
            owner: "prod".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(patch.entries.len(), 1);
    assert_eq!(patch.entries[0].path, "hello.txt");
    assert_eq!(patch.entries[0].kind, "modify");
    let diff_str = String::from_utf8(patch.unified_diff).unwrap();
    assert!(diff_str.contains("+v2"));

    svc.destroy_world(Request::new(DestroyWorldRequest {
        world_id: wid,
        owner: "prod".into(),
        fencing_token: Some(FencingToken { value: fence }),
        idempotency_key: None,
    }))
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn uds_transport_enforces_0600_perms_and_serves_grpc_end_to_end() {
    use std::os::unix::fs::PermissionsExt;

    use agentd::proto::system_service_client::SystemServiceClient;
    use agentd::transport::serve_uds;
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixStream;
    use tonic::transport::{Endpoint, Uri};
    use tower::service_fn;

    let env = TestEnv::new("uds-0600");
    let svc = env.boot_service();
    let sock_dir = env.root.join("run");
    let sock_path = sock_dir.join("agentd.sock");

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let sp_server = sock_path.clone();
    let srv_handle = tokio::spawn(async move {
        serve_uds(&sp_server, svc, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // Wait for socket file
    for _ in 0..100 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let dir_mode = std::fs::symlink_metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
    let sock_mode = std::fs::symlink_metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "socket parent dir must be 0700");
    assert_eq!(sock_mode, 0o600, "agentd socket must be 0600");

    let sp_client = sock_path.clone();
    let channel = Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let p = sp_client.clone();
            async move {
                let s = UnixStream::connect(&p).await?;
                Ok::<_, std::io::Error>(TokioIo::new(s))
            }
        }))
        .await
        .unwrap();

    let mut sys = SystemServiceClient::new(channel);
    let resp = sys
        .negotiate_version(NegotiateVersionRequest {
            client_name: "uds-test".into(),
            client_version: "0.1.0".into(),
            supported_api_major: 1,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.api_major, 1);
    assert_eq!(resp.daemon_epoch, 1);

    let _ = shutdown_tx.send(());
    srv_handle.await.unwrap().unwrap();
    assert!(!sock_path.exists(), "socket file should be removed on shutdown");

    // Also verify serve_uds refuses a symlinked parent directory!
    let real_dir = env.root.join("real-run");
    std::fs::create_dir_all(&real_dir).unwrap();
    let symlink_parent = env.root.join("symlink-run");
    std::os::unix::fs::symlink(&real_dir, &symlink_parent).unwrap();
    let bad_sock = symlink_parent.join("agentd.sock");
    let svc2 = env.boot_service();
    let sym_err = serve_uds(&bad_sock, svc2, async {}).await.unwrap_err();
    assert!(
        sym_err.to_string().contains("symlinked socket parent"),
        "expected symlinked parent rejection, got: {sym_err:#}"
    );
}

/// Fails the first `spawn_world`, then behaves like [`InMemorySandboxBackend`].
#[derive(Default)]
struct FailFirstSpawn {
    inner: InMemorySandboxBackend,
    failed: std::sync::atomic::AtomicBool,
}

impl SandboxBackend for FailFirstSpawn {
    fn enabled_drivers(&self) -> Vec<String> {
        self.inner.enabled_drivers()
    }
    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<(), BackendError> {
        if !self.failed.swap(true, Ordering::SeqCst) {
            return Err(BackendError::Internal("injected spawn failure".into()));
        }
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
        self.inner.destroy_world(world_id)
    }
}

async fn import_base(svc: &AgentdService, owner: &str) -> String {
    import_tar_over_duplex(
        svc,
        ImportTarHeader {
            owner: owner.into(),
            durability: FrameDurability::Durable as i32,
            ..Default::default()
        },
        build_ustar_archive(&[("app.txt", b"ok\n")]),
    )
    .await
    .unwrap()
    .frame
    .unwrap()
    .frame_id
}

fn keyed_create(base: &str, request_id: &str) -> CreateWorldRequest {
    CreateWorldRequest {
        owner: "bob".into(),
        base_frame_id: base.into(),
        driver: DriverKind::Namespace as i32,
        lease_ttl_ms: 60_000,
        idempotency_key: Some(IdempotencyKey {
            owner: "bob".into(),
            request_id: request_id.into(),
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn create_world_replay_after_restart_returns_the_original_world() {
    let env = TestEnv::new("create-replay");
    let svc1 = env.boot_service();
    let base = import_base(&svc1, "bob").await;
    let req = keyed_create(&base, "cw-1");
    let first = svc1
        .create_world(Request::new(req.clone()))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();

    drop(svc1);
    let svc2 = env.boot_service();
    let replay = svc2
        .create_world(Request::new(req.clone()))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    assert_eq!(replay.world_id, first.world_id, "replay must not create a second world");
    assert_eq!(replay.state, WorldStateKind::WorldStateLost as i32);

    // The key still protects against reuse with other parameters, including the driver.
    for changed in [
        CreateWorldRequest {
            lease_ttl_ms: 61_000,
            ..req.clone()
        },
        CreateWorldRequest {
            driver: DriverKind::Firecracker as i32,
            ..req.clone()
        },
    ] {
        let err = svc2.create_world(Request::new(changed)).await.unwrap_err();
        assert_eq!(
            decode_error_detail(&err).unwrap().code,
            ErrorCode::IdempotencyConflict as i32
        );
    }

    // A fresh key creates a fresh, usable world.
    let fresh = svc2
        .create_world(Request::new(keyed_create(&base, "cw-2")))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    assert_ne!(fresh.world_id, first.world_id);
    assert_eq!(fresh.state, WorldStateKind::WorldStateRunning as i32);
}

#[tokio::test]
async fn failed_spawn_does_not_consume_the_create_world_key() {
    let env = TestEnv::new("create-fail");
    let svc1 = env.boot_service_with(Arc::new(FailFirstSpawn::default()));
    let base = import_base(&svc1, "bob").await;
    let req = keyed_create(&base, "cw-1");
    svc1.create_world(Request::new(req.clone()))
        .await
        .expect_err("injected spawn failure");
    // Neither the same daemon nor a restarted one may replay the failed attempt.
    let ok = svc1
        .create_world(Request::new(req.clone()))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    assert_eq!(ok.state, WorldStateKind::WorldStateRunning as i32);
    drop(svc1);

    let svc2 = env.boot_service_with(Arc::new(FailFirstSpawn::default()));
    let req = keyed_create(&base, "cw-2");
    svc2.create_world(Request::new(req.clone()))
        .await
        .expect_err("injected spawn failure");
    drop(svc2);
    let ok = env
        .boot_service()
        .create_world(Request::new(req))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    assert_eq!(ok.state, WorldStateKind::WorldStateRunning as i32);
}

#[tokio::test]
async fn detached_exec_rejects_timeouts_and_is_part_of_the_idempotency_digest() {
    let env = TestEnv::new("detached");
    let svc = env.boot_service();
    let base = import_base(&svc, "bob").await;
    let w = svc
        .create_world(Request::new(keyed_create(&base, "cw")))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    let req = ExecRequest {
        world_id: w.world_id,
        owner: "bob".into(),
        fencing_token: w.fencing_token,
        argv: vec!["server".into()],
        detached: true,
        idempotency_key: Some(IdempotencyKey {
            owner: "bob".into(),
            request_id: "srv".into(),
        }),
        ..Default::default()
    };

    let err = svc
        .exec(Request::new(ExecRequest {
            timeout_ms: 1_000,
            ..req.clone()
        }))
        .await
        .unwrap_err();
    assert_eq!(
        decode_error_detail(&err).unwrap().code,
        ErrorCode::InvalidArgument as i32
    );

    let mut stream = svc.exec(Request::new(req.clone())).await.unwrap().into_inner();
    let mut result = None;
    while let Some(ev) = stream.next().await {
        match ev.unwrap().event.unwrap() {
            proto::exec_event::Event::Result(r) => result = Some(r),
            proto::exec_event::Event::Chunk(c) => panic!("unexpected output {c:?}"),
        }
    }
    assert!(!result.expect("terminal result").has_exit_code);

    let err = svc
        .exec(Request::new(ExecRequest {
            detached: false,
            ..req
        }))
        .await
        .unwrap_err();
    assert_eq!(
        decode_error_detail(&err).unwrap().code,
        ErrorCode::IdempotencyConflict as i32
    );
}

async fn running_world(svc: &AgentdService, base: &str, request_id: &str) -> proto::WorldInfo {
    svc.create_world(Request::new(keyed_create(base, request_id)))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap()
}

fn exec_req(w: &proto::WorldInfo, timeout_ms: u64) -> ExecRequest {
    ExecRequest {
        world_id: w.world_id.clone(),
        owner: "bob".into(),
        fencing_token: w.fencing_token,
        argv: vec!["true".into()],
        timeout_ms,
        ..Default::default()
    }
}

fn destroy_req(w: &proto::WorldInfo, request_id: Option<&str>) -> DestroyWorldRequest {
    DestroyWorldRequest {
        world_id: w.world_id.clone(),
        owner: "bob".into(),
        fencing_token: w.fencing_token,
        idempotency_key: request_id.map(|id| IdempotencyKey {
            owner: "bob".into(),
            request_id: id.into(),
        }),
    }
}

/// An Exec in flight keeps the lease reaper away, so how long it may run is bounded.
#[tokio::test]
async fn exec_timeout_above_one_hour_is_rejected() {
    let env = TestEnv::new("exec-cap");
    let svc = env.boot_service();
    let base = import_base(&svc, "bob").await;
    let w = running_world(&svc, &base, "cw").await;
    let err = svc
        .exec(Request::new(exec_req(&w, 60 * 60 * 1000 + 1)))
        .await
        .unwrap_err();
    assert_eq!(
        decode_error_detail(&err).unwrap().code,
        ErrorCode::InvalidArgument as i32
    );
    let mut stream = svc
        .exec(Request::new(exec_req(&w, 60 * 60 * 1000)))
        .await
        .unwrap()
        .into_inner();
    while let Some(ev) = stream.next().await {
        ev.unwrap();
    }
}

/// Destroying a world that already ended returns its tombstone, with or without a key.
#[tokio::test]
async fn destroy_without_a_key_after_the_lease_expired_returns_the_tombstone() {
    let env = TestEnv::new("destroy-reaped");
    let svc = env.boot_service();
    let base = import_base(&svc, "bob").await;
    let w = running_world(&svc, &base, "cw").await;
    env.clock.advance(61_000);
    assert_eq!(svc.reap_expired_worlds().unwrap().len(), 1);
    let rec = svc
        .destroy_world(Request::new(destroy_req(&w, None)))
        .await
        .expect("tombstone")
        .into_inner()
        .world
        .unwrap();
    assert_eq!(rec.state, WorldStateKind::WorldStateDestroyed as i32);
}

/// Like `NamespaceSandboxBackend`: the first `destroy_world` blocks (an Exec still running, a slow
/// cgroup), later ones find nothing to do. Records whether the rootfs outlived the first one.
#[derive(Default)]
struct SlowTeardown {
    inner: InMemorySandboxBackend,
    rootfs: std::sync::Mutex<Option<PathBuf>>,
    calls: AtomicU32,
    entered: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    rootfs_kept: std::sync::atomic::AtomicBool,
}

impl SandboxBackend for SlowTeardown {
    fn enabled_drivers(&self) -> Vec<String> {
        self.inner.enabled_drivers()
    }
    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<(), BackendError> {
        *self.rootfs.lock().unwrap() = Some(spec.rootfs_path.clone());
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
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
            let rootfs = self.rootfs.lock().unwrap().clone().unwrap();
            self.rootfs_kept.store(rootfs.exists(), Ordering::SeqCst);
        }
        self.inner.destroy_world(world_id)
    }
}

/// A second teardown of the same world (a retried DestroyWorld, or one racing the lease reaper)
/// must wait for the first instead of deleting the rootfs under a live sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_destroys_remove_the_rootfs_only_after_the_sandbox() {
    let env = TestEnv::new("destroy-race");
    let (tx, rx) = std::sync::mpsc::channel();
    let sandbox = Arc::new(SlowTeardown {
        entered: std::sync::Mutex::new(Some(tx)),
        ..Default::default()
    });
    let svc = env.boot_service_with(sandbox.clone());
    let base = import_base(&svc, "bob").await;
    let w = running_world(&svc, &base, "cw").await;
    let destroy = |request_id: &str| {
        let svc = svc.clone();
        let req = destroy_req(&w, Some(request_id));
        tokio::spawn(async move { svc.destroy_world(Request::new(req)).await.map(|_| ()) })
    };
    let first = destroy("dw-1");
    tokio::task::spawn_blocking(move || rx.recv().unwrap())
        .await
        .unwrap();
    let second = destroy("dw-2");
    second.await.unwrap().unwrap();
    first.await.unwrap().unwrap();
    assert!(
        sandbox.rootfs_kept.load(Ordering::SeqCst),
        "rootfs was removed while the sandbox was still being torn down"
    );
}

/// `spawn_world` and `destroy_world` block, as a Firecracker boot or teardown does, until the
/// test releases them or 3 s pass; records whether they had to give up waiting.
#[derive(Default)]
struct GatedSandbox {
    inner: InMemorySandboxBackend,
    entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    gave_up: std::sync::atomic::AtomicBool,
}

impl GatedSandbox {
    fn hold(&self) {
        if let Some(tx) = self.entered.lock().unwrap().as_ref() {
            let _ = tx.send(());
        }
        let gate = self.gate.lock().unwrap();
        if let Some(rx) = gate.as_ref()
            && rx.recv_timeout(std::time::Duration::from_secs(3)).is_err()
        {
            self.gave_up.store(true, Ordering::SeqCst);
        }
    }
}

impl SandboxBackend for GatedSandbox {
    fn enabled_drivers(&self) -> Vec<String> {
        self.inner.enabled_drivers()
    }
    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<(), BackendError> {
        self.hold();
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
        self.hold();
        self.inner.freeze_and_sync(world_id, sync)
    }
    fn unfreeze(&self, world_id: WorldId) -> Result<(), BackendError> {
        self.inner.unfreeze(world_id)
    }
    fn destroy_world(&self, world_id: WorldId) -> Result<(), BackendError> {
        self.hold();
        self.inner.destroy_world(world_id)
    }
}

/// R-013-N3: a boot, capture or teardown that takes seconds must not hold an async worker
/// (R-014 D6 for the capture). On a single-threaded runtime, another RPC has to be answered
/// while `spawn_world`, then `freeze_and_sync`, then `destroy_world` are still blocked; that
/// RPC is what releases them.
#[tokio::test(flavor = "current_thread")]
async fn a_slow_boot_or_teardown_leaves_the_control_plane_responsive() {
    let env = TestEnv::new("slow-boot");
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let (release, gate) = std::sync::mpsc::channel();
    let sandbox = Arc::new(GatedSandbox::default());
    let svc = env.boot_service_with(sandbox.clone());
    let base = import_base(&svc, "bob").await;
    *sandbox.entered.lock().unwrap() = Some(entered_tx);
    *sandbox.gate.lock().unwrap() = Some(gate);
    let entered = Arc::new(Mutex::new(entered));
    let wait_entered = || {
        let entered = entered.clone();
        tokio::task::spawn_blocking(move || entered.lock().unwrap().recv().unwrap())
    };

    let create = {
        let svc = svc.clone();
        let req = keyed_create(&base, "cw");
        tokio::spawn(async move { svc.create_world(Request::new(req)).await })
    };
    wait_entered().await.unwrap();
    svc.get_frame(Request::new(GetFrameRequest {
        frame_id: base.clone(),
    }))
    .await
    .unwrap();
    release.send(()).unwrap();
    let w = create.await.unwrap().unwrap().into_inner().world.unwrap();
    assert!(
        !sandbox.gave_up.load(Ordering::SeqCst),
        "GetFrame waited for the boot"
    );

    let checkpoint = {
        let svc = svc.clone();
        let req = CheckpointRequest {
            world_id: w.world_id.clone(),
            owner: "bob".into(),
            fencing_token: w.fencing_token,
            durability: FrameDurability::Durable as i32,
            ..Default::default()
        };
        tokio::spawn(async move { svc.checkpoint(Request::new(req)).await })
    };
    wait_entered().await.unwrap();
    svc.get_world(Request::new(GetWorldRequest {
        world_id: w.world_id.clone(),
    }))
    .await
    .unwrap();
    release.send(()).unwrap();
    checkpoint.await.unwrap().unwrap();
    assert!(
        !sandbox.gave_up.load(Ordering::SeqCst),
        "GetWorld waited for the capture"
    );

    let destroy = {
        let svc = svc.clone();
        let req = destroy_req(&w, Some("dw"));
        tokio::spawn(async move { svc.destroy_world(Request::new(req)).await })
    };
    wait_entered().await.unwrap();
    svc.get_world(Request::new(GetWorldRequest {
        world_id: w.world_id.clone(),
    }))
    .await
    .unwrap();
    release.send(()).unwrap();
    destroy.await.unwrap().unwrap();
    assert!(
        !sandbox.gave_up.load(Ordering::SeqCst),
        "GetWorld waited for the teardown"
    );
}

/// Finishes an Exec in the sandbox, then holds its result until the test releases it.
#[derive(Default)]
struct LateExecResult {
    inner: InMemorySandboxBackend,
    finished: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl SandboxBackend for LateExecResult {
    fn enabled_drivers(&self) -> Vec<String> {
        self.inner.enabled_drivers()
    }
    fn spawn_world(&self, spec: SpawnWorldSpec) -> Result<(), BackendError> {
        self.inner.spawn_world(spec)
    }
    fn exec(
        &self,
        world_id: WorldId,
        req: SandboxExecRequest,
        tx: tokio::sync::mpsc::Sender<SandboxOutputChunk>,
    ) -> Result<SandboxExecResult, BackendError> {
        let res = self.inner.exec(world_id, req, tx);
        if let Some(done) = self.finished.lock().unwrap().take() {
            let _ = done.send(());
        }
        if let Some(release) = self.release.lock().unwrap().take() {
            let _ = release.recv();
        }
        res
    }
    fn freeze_and_sync(&self, world_id: WorldId, sync: bool) -> Result<bool, BackendError> {
        self.inner.freeze_and_sync(world_id, sync)
    }
    fn unfreeze(&self, world_id: WorldId) -> Result<(), BackendError> {
        self.inner.unfreeze(world_id)
    }
    fn destroy_world(&self, world_id: WorldId) -> Result<(), BackendError> {
        self.inner.destroy_world(world_id)
    }
}

/// The Exec cache lives as long as the world; a result arriving after teardown must not refill it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exec_result_arriving_after_destroy_is_not_cached() {
    let env = TestEnv::new("exec-cache-race");
    let (finished_tx, finished_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let sandbox = Arc::new(LateExecResult {
        finished: std::sync::Mutex::new(Some(finished_tx)),
        release: std::sync::Mutex::new(Some(release_rx)),
        ..Default::default()
    });
    let svc = env.boot_service_with(sandbox);
    let base = import_base(&svc, "bob").await;
    let w = running_world(&svc, &base, "cw").await;
    let req = ExecRequest {
        idempotency_key: Some(IdempotencyKey {
            owner: "bob".into(),
            request_id: "x".into(),
        }),
        ..exec_req(&w, 0)
    };
    let stream = svc.exec(Request::new(req)).await.unwrap().into_inner();
    tokio::task::spawn_blocking(move || finished_rx.recv().unwrap())
        .await
        .unwrap();
    svc.destroy_world(Request::new(destroy_req(&w, None)))
        .await
        .unwrap();
    release_tx.send(()).unwrap();
    let _: Vec<_> = stream.collect().await;
    assert_eq!(svc.cached_exec_count(), 0, "a destroyed world's Exec stayed cached");
}

/// An operation that waited for a world being destroyed reports it as not running.
#[test]
fn a_world_destroyed_under_an_operation_is_not_running() {
    let w = WorldId::random();
    let err = agentd::backend::map_sandbox_error(w, aos_sandbox::SandboxError::WorldDestroyed);
    assert!(matches!(err, BackendError::WorldNotRunning(id) if id == w), "{err:?}");
}

type Callback = Arc<Mutex<Option<Box<dyn Fn() + Send>>>>;
/// Gets the comparison's cancel flag.
type ExportHook = Arc<Mutex<Option<Arc<dyn Fn(&std::sync::atomic::AtomicBool) + Send + Sync>>>>;

/// Runs `during` after each patch was computed, before it is returned.
struct HookedExport {
    inner: LocalDevTreeBackend,
    during: ExportHook,
}

impl TreeBackend for HookedExport {
    fn import_tar(
        &self,
        target: &Path,
        input: &ImportInput,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        self.inner.import_tar(target, input, cancel)
    }
    fn create_writable_clone(
        &self,
        base: &Path,
        w: WorldId,
        max: Option<u64>,
    ) -> Result<PathBuf, BackendError> {
        self.inner.create_writable_clone(base, w, max)
    }
    fn snapshot_readonly(&self, live: &Path, to: &Path) -> Result<PersistProof, BackendError> {
        self.inner.snapshot_readonly(live, to)
    }
    fn destroy_subvolume(&self, path: &Path) -> Result<(), BackendError> {
        self.inner.destroy_subvolume(path)
    }
    fn export_patch(
        &self,
        base: &Path,
        to: &Path,
        limits: &agentd::backend::PatchLimits,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<ValidatedPatchBundle, BackendError> {
        let bundle = self.inner.export_patch(base, to, limits, cancel);
        let during = self.during.lock().unwrap().clone();
        if let Some(f) = during {
            f(cancel);
        }
        bundle
    }
}

#[tokio::test]
async fn export_patch_fails_when_a_frame_is_deleted_underneath_it() {
    let env = TestEnv::new("export-race");
    let during = ExportHook::default();
    let svc = env.boot_service_on(
        Arc::new(HookedExport {
            inner: LocalDevTreeBackend::new(env.root.join("worlds")),
            during: during.clone(),
        }),
        Arc::new(InMemorySandboxBackend::new()),
    );
    let base = import_base(&svc, "bob").await;
    let target = import_base(&svc, "bob").await;
    let export = || {
        svc.export_patch(Request::new(ExportPatchRequest {
            owner: "bob".into(),
            base_frame_id: base.clone(),
            target_frame_id: target.clone(),
        }))
    };
    export().await.expect("undisturbed export");

    let (s, f) = (svc.clone(), base.clone());
    *during.lock().unwrap() = Some(Arc::new(move |_| {
        let (s, f) = (s.clone(), f.clone());
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(s.delete_frame(Request::new(DeleteFrameRequest {
                    owner: "bob".into(),
                    frame_id: f,
                    ..Default::default()
                })))
                .unwrap();
        })
        .join()
        .unwrap();
    }));
    let err = export()
        .await
        .expect_err("the diff may have read a half-deleted tree");
    assert_eq!(
        decode_error_detail(&err).unwrap().code,
        ErrorCode::FrameNotFound as i32
    );
}

fn hooked_export(tag: &str) -> (TestEnv, AgentdService, ExportHook) {
    let env = TestEnv::new(tag);
    let during = ExportHook::default();
    let svc = env.boot_service_on(
        Arc::new(HookedExport {
            inner: LocalDevTreeBackend::new(env.root.join("worlds")),
            during: during.clone(),
        }),
        Arc::new(InMemorySandboxBackend::new()),
    );
    (env, svc, during)
}

fn export_of(tree: &str) -> Request<ExportPatchRequest> {
    Request::new(ExportPatchRequest {
        owner: "bob".into(),
        base_frame_id: tree.into(),
        target_frame_id: tree.into(),
    })
}

const SOON: std::time::Duration = std::time::Duration::from_secs(10);

/// The one runtime thread stays free while two trees are compared.
#[tokio::test]
async fn export_patch_of_trees_does_not_hold_up_the_runtime() {
    let (_env, svc, during) = hooked_export("export-off-runtime");
    let tree = import_base(&svc, "bob").await;
    let (tick, ticked) = std::sync::mpsc::channel();
    let (report, reported) = std::sync::mpsc::channel();
    let ticked = Mutex::new(ticked);
    *during.lock().unwrap() = Some(Arc::new(move |_| {
        let ran = ticked.lock().unwrap().recv_timeout(SOON);
        report.send(ran.is_ok()).unwrap();
    }));
    let (patch, _) = tokio::join!(svc.export_patch(export_of(&tree)), async {
        tick.send(())
    });
    patch.unwrap();
    assert!(
        reported.recv().unwrap(),
        "no other task ran during the comparison"
    );
}

/// Only so many trees are compared at once, and the rest wait instead of failing.
#[tokio::test]
async fn export_patches_of_trees_beyond_the_limit_wait_their_turn() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (_env, svc, during) = hooked_export("export-limit");
    let tree = import_base(&svc, "bob").await;
    let (enter, mut entered) = tokio::sync::mpsc::unbounded_channel();
    let (leave, left) = std::sync::mpsc::channel::<()>();
    let left = Mutex::new(left);
    let (running, most) = (AtomicUsize::new(0), Arc::new(AtomicUsize::new(0)));
    let seen = most.clone();
    *during.lock().unwrap() = Some(Arc::new(move |_| {
        seen.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        enter.send(()).unwrap();
        left.lock().unwrap().recv_timeout(SOON).unwrap();
        running.fetch_sub(1, Ordering::SeqCst);
    }));
    let exports: Vec<_> = (0..6)
        .map(|_| {
            let (svc, tree) = (svc.clone(), tree.clone());
            tokio::spawn(async move { svc.export_patch(export_of(&tree)).await })
        })
        .collect();
    for _ in 0..4 {
        entered.recv().await.unwrap();
    }
    let fifth = tokio::time::timeout(std::time::Duration::from_millis(300), entered.recv()).await;
    assert!(fifth.is_err(), "more than four at once");
    for _ in 0..6 {
        leave.send(()).unwrap();
    }
    for e in exports {
        e.await.unwrap().unwrap();
    }
    assert_eq!(most.load(Ordering::SeqCst), 4);
}

/// A comparison nobody waits for any more is told to stop.
#[tokio::test]
async fn export_patch_of_trees_is_cancelled_when_the_caller_goes_away() {
    let (_env, svc, during) = hooked_export("export-cancel");
    let tree = import_base(&svc, "bob").await;
    let (enter, mut entered) = tokio::sync::mpsc::unbounded_channel();
    let (report, mut reported) = tokio::sync::mpsc::unbounded_channel();
    *during.lock().unwrap() = Some(Arc::new(move |cancel| {
        enter.send(()).unwrap();
        let end = std::time::Instant::now() + SOON;
        while !cancel.load(std::sync::atomic::Ordering::SeqCst) && std::time::Instant::now() < end {
            std::thread::yield_now();
        }
        report
            .send(cancel.load(std::sync::atomic::Ordering::SeqCst))
            .unwrap();
    }));
    let export = tokio::spawn(async move { svc.export_patch(export_of(&tree)).await });
    entered.recv().await.unwrap();
    export.abort();
    assert!(reported.recv().await.unwrap(), "never cancelled");
}

#[tokio::test]
async fn gc_reclaims_a_deferred_frame_once_its_world_is_gone() {
    let env = TestEnv::new("gc-world");
    let svc = env.boot_service();
    let base = import_base(&svc, "bob").await;
    let world = svc
        .create_world(Request::new(keyed_create(&base, "cw")))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    let deleted = svc
        .delete_frame(Request::new(DeleteFrameRequest {
            owner: "bob".into(),
            frame_id: base.clone(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(deleted.deferred, "held by the world: {deleted:?}");
    let get = || {
        svc.get_frame(Request::new(GetFrameRequest {
            frame_id: base.clone(),
        }))
    };

    assert_eq!(svc.collect_garbage().unwrap().frames_deleted, 0);
    get().await.expect("a held frame must survive GC");
    assert_eq!(std::fs::read_dir(env.cfg.objects_dir()).unwrap().count(), 1);

    svc.destroy_world(Request::new(DestroyWorldRequest {
        world_id: world.world_id,
        owner: "bob".into(),
        fencing_token: world.fencing_token,
        ..Default::default()
    }))
    .await
    .unwrap();
    assert_eq!(svc.collect_garbage().unwrap().frames_deleted, 1);
    get().await.expect_err("reclaimed");
    assert_eq!(std::fs::read_dir(env.cfg.objects_dir()).unwrap().count(), 0);
}

// ---- MaterializeBlock (R-012 S1) on the dev backend: a sparse placeholder image ----

const MIB: u64 = 1024 * 1024;

fn materialize_req(frame: &str, disk_size_mib: u64, request_id: Option<&str>) -> proto::MaterializeBlockRequest {
    proto::MaterializeBlockRequest {
        owner: "bob".into(),
        frame_id: frame.into(),
        disk_size_mib,
        idempotency_key: request_id.map(|r| IdempotencyKey {
            owner: "bob".into(),
            request_id: r.into(),
        }),
        ..Default::default()
    }
}

fn error_code(err: &tonic::Status) -> i32 {
    decode_error_detail(err).unwrap().code
}

async fn frame_count(svc: &AgentdService) -> usize {
    svc.list_frames(Request::new(ListFramesRequest {
        owner: "bob".into(),
        include_non_committed: true,
        ..Default::default()
    }))
    .await
    .unwrap()
    .into_inner()
    .frames
    .len()
}

#[tokio::test]
async fn materialize_block_commits_a_disk_image_frame_with_pin_and_timeline() {
    let env = TestEnv::new("materialize");
    let svc = env.boot_service();
    let base = import_base(&svc, "bob").await;
    let mut req = materialize_req(&base, 0, None);
    req.labels = HashMap::from([("role".to_owned(), "rootfs".to_owned())]);
    req.pin = Some(PinSpec {
        pin_id: "keep".into(),
        owner: "bob".into(),
        lease_ttl_ms: 60_000,
    });
    req.timeline_name = "main".into();
    let res = svc.materialize_block(Request::new(req)).await.unwrap().into_inner();

    assert_eq!(res.disk_size_bytes, 8192 * MIB);
    let frame = res.frame.unwrap();
    assert_eq!(frame.parent_frame_id, base);
    assert!(frame.disk_clean);
    assert_eq!(frame.state, proto::FrameStateKind::FrameStateCommitted as i32);
    assert_eq!(frame.labels.get("role").map(String::as_str), Some("rootfs"));
    assert_eq!(frame.objects.len(), 1);
    assert!(frame.objects[0].ends_with("disk.img"), "{:?}", frame.objects);
    assert!(frame.holds.iter().any(|h| h.detail.contains("keep")), "{:?}", frame.holds);
    assert_eq!(res.timeline.unwrap().head_frame_id, frame.frame_id);
    let image = env.cfg.objects_dir().join(&frame.objects[0]);
    assert_eq!(std::fs::metadata(image).unwrap().len(), 8192 * MIB);

    // A DiskImage frame has no tree to materialize.
    let err = svc
        .materialize_block(Request::new(materialize_req(&frame.frame_id, 1, None)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert_eq!(frame_count(&svc).await, 2);
}

#[tokio::test]
async fn materialize_block_rejects_bad_requests_without_leaving_a_frame() {
    let env = TestEnv::new("materialize-bad");
    let svc = env.boot_service().with_max_disk_size_mib(64);
    let base = import_base(&svc, "bob").await;

    let err = svc
        .materialize_block(Request::new(materialize_req(&base, 65, None)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    // 0 means the 8192 MiB default, which is above this agentd's limit.
    let err = svc
        .materialize_block(Request::new(materialize_req(&base, 0, None)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    let mut req = materialize_req(&base, 1, None);
    req.labels = HashMap::from([("oci.manifest-digest".to_owned(), "x".to_owned())]);
    let err = svc.materialize_block(Request::new(req)).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    let err = svc
        .materialize_block(Request::new(materialize_req("not-a-frame", 1, None)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    let missing = aos_types::FrameId::random().to_string();
    let err = svc
        .materialize_block(Request::new(materialize_req(&missing, 1, None)))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err), ErrorCode::FrameNotFound as i32);

    let mut req = materialize_req(&base, 1, None);
    req.owner = "eve".into();
    let err = svc.materialize_block(Request::new(req)).await.unwrap_err();
    assert_eq!(error_code(&err), ErrorCode::OwnerMismatch as i32);

    assert_eq!(frame_count(&svc).await, 1);
    svc.materialize_block(Request::new(materialize_req(&base, 64, None)))
        .await
        .expect("at the limit");
}

#[tokio::test]
async fn materialize_block_replays_its_key_and_rejects_another_size_even_after_restart() {
    let env = TestEnv::new("materialize-idem");
    let svc = env.boot_service();
    let base = import_base(&svc, "bob").await;
    let first = svc
        .materialize_block(Request::new(materialize_req(&base, 16, Some("m1"))))
        .await
        .unwrap()
        .into_inner();
    let id = first.frame.unwrap().frame_id;
    let again = svc
        .materialize_block(Request::new(materialize_req(&base, 16, Some("m1"))))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.frame.unwrap().frame_id, id);
    let err = svc
        .materialize_block(Request::new(materialize_req(&base, 32, Some("m1"))))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err), ErrorCode::IdempotencyConflict as i32);
    drop(svc);

    // The in-process digest is gone; the image size still tells the sizes apart.
    let svc = env.boot_service();
    let err = svc
        .materialize_block(Request::new(materialize_req(&base, 32, Some("m1"))))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err), ErrorCode::IdempotencyConflict as i32);
    let replay = svc
        .materialize_block(Request::new(materialize_req(&base, 16, Some("m1"))))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(replay.frame.unwrap().frame_id, id);
    assert_eq!(replay.disk_size_bytes, 16 * MIB);
    assert_eq!(frame_count(&svc).await, 2);
}

#[tokio::test]
async fn materialize_block_needs_a_backend_that_supports_it() {
    let env = TestEnv::new("materialize-unsupported");
    let svc = env.boot_service_on(
        Arc::new(HookedExport {
            inner: LocalDevTreeBackend::new(env.root.join("worlds")),
            during: ExportHook::default(),
        }),
        Arc::new(InMemorySandboxBackend::new()),
    );
    let base = import_base(&svc, "bob").await;
    let err = svc
        .materialize_block(Request::new(materialize_req(&base, 1, None)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert_eq!(error_code(&err), ErrorCode::DriverUnavailable as i32);
    assert_eq!(frame_count(&svc).await, 1);
}

/// Runs `during` after each image was written, before it is returned.
struct HookedMaterialize {
    inner: LocalDevTreeBackend,
    during: Callback,
}

impl TreeBackend for HookedMaterialize {
    fn import_tar(
        &self,
        target: &Path,
        input: &ImportInput,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        self.inner.import_tar(target, input, cancel)
    }
    fn create_writable_clone(
        &self,
        base: &Path,
        w: WorldId,
        max: Option<u64>,
    ) -> Result<PathBuf, BackendError> {
        self.inner.create_writable_clone(base, w, max)
    }
    fn snapshot_readonly(&self, live: &Path, to: &Path) -> Result<PersistProof, BackendError> {
        self.inner.snapshot_readonly(live, to)
    }
    fn destroy_subvolume(&self, path: &Path) -> Result<(), BackendError> {
        self.inner.destroy_subvolume(path)
    }
    fn export_patch(
        &self,
        base: &Path,
        to: &Path,
        limits: &agentd::backend::PatchLimits,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<ValidatedPatchBundle, BackendError> {
        self.inner.export_patch(base, to, limits, cancel)
    }
    fn materialize_precheck(&self) -> Result<(), BackendError> {
        self.inner.materialize_precheck()
    }
    fn materialize_block(
        &self,
        src: &Path,
        target: &Path,
        frame: aos_types::FrameId,
        disk_size: u64,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        let proof = self.inner.materialize_block(src, target, frame, disk_size, cancel);
        if let Some(f) = self.during.lock().unwrap().take() {
            f();
        }
        proof
    }
}

#[tokio::test]
async fn deleting_the_source_during_materialize_block_is_deferred() {
    let env = TestEnv::new("materialize-race");
    let during = Callback::default();
    let svc = env.boot_service_on(
        Arc::new(HookedMaterialize {
            inner: LocalDevTreeBackend::new(env.root.join("worlds")),
            during: during.clone(),
        }),
        Arc::new(InMemorySandboxBackend::new()),
    );
    let base = import_base(&svc, "bob").await;
    let (s, f) = (svc.clone(), base.clone());
    *during.lock().unwrap() = Some(Box::new(move || {
        let (s, f) = (s.clone(), f.clone());
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(s.delete_frame(Request::new(DeleteFrameRequest {
                    owner: "bob".into(),
                    frame_id: f,
                    ..Default::default()
                })))
                .unwrap();
        })
        .join()
        .unwrap();
    }));
    // The Preparing child holds its source, so the delete is deferred, not carried out.
    svc.materialize_block(Request::new(materialize_req(&base, 1, Some("m"))))
        .await
        .expect("the source stayed intact");
    let src = svc
        .get_frame(Request::new(GetFrameRequest {
            frame_id: base.clone(),
        }))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap();
    assert!(src.marked_for_reclaim, "{src:?}");
}
/// Writes the placeholder image, then fails as an out-of-space mkfs would.
struct FailingMaterialize {
    inner: LocalDevTreeBackend,
}

impl TreeBackend for FailingMaterialize {
    fn import_tar(
        &self,
        target: &Path,
        input: &ImportInput,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        self.inner.import_tar(target, input, cancel)
    }
    fn create_writable_clone(
        &self,
        base: &Path,
        w: WorldId,
        max: Option<u64>,
    ) -> Result<PathBuf, BackendError> {
        self.inner.create_writable_clone(base, w, max)
    }
    fn snapshot_readonly(&self, live: &Path, to: &Path) -> Result<PersistProof, BackendError> {
        self.inner.snapshot_readonly(live, to)
    }
    fn destroy_subvolume(&self, path: &Path) -> Result<(), BackendError> {
        self.inner.destroy_subvolume(path)
    }
    fn export_patch(
        &self,
        base: &Path,
        to: &Path,
        limits: &agentd::backend::PatchLimits,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<ValidatedPatchBundle, BackendError> {
        self.inner.export_patch(base, to, limits, cancel)
    }
    fn materialize_precheck(&self) -> Result<(), BackendError> {
        Ok(())
    }
    fn materialize_block(
        &self,
        src: &Path,
        target: &Path,
        frame: aos_types::FrameId,
        disk_size: u64,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        drop(self.inner.materialize_block(src, target, frame, disk_size, cancel)?);
        Err(BackendError::ResourceExhausted("disk_size_mib is too small".into()))
    }
}

fn disk_images(env: &TestEnv) -> Vec<String> {
    std::fs::read_dir(env.cfg.objects_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with("disk.img"))
        .collect()
}

#[tokio::test]
async fn a_failed_materialize_block_leaves_no_frame_no_image_and_a_free_key() {
    let env = TestEnv::new("materialize-fail");
    let svc = env.boot_service_on(
        Arc::new(FailingMaterialize {
            inner: LocalDevTreeBackend::new(env.root.join("worlds")),
        }),
        Arc::new(InMemorySandboxBackend::new()),
    );
    let base = import_base(&svc, "bob").await;
    let err = svc
        .materialize_block(Request::new(materialize_req(&base, 1, Some("m"))))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);
    assert_eq!(frame_count(&svc).await, 1);
    assert_eq!(disk_images(&env), Vec::<String>::new());
    drop(svc);

    // The same key works once the backend does.
    let svc = env.boot_service();
    svc.materialize_block(Request::new(materialize_req(&base, 1, Some("m"))))
        .await
        .expect("the key was released");
    assert_eq!(disk_images(&env).len(), 1);
}

#[tokio::test]
async fn materialize_block_refuses_a_volatile_source() {
    let env = TestEnv::new("materialize-volatile");
    let svc = env.boot_service();
    let volatile = import_tar_over_duplex(
        &svc,
        ImportTarHeader {
            owner: "bob".into(),
            durability: FrameDurability::Volatile as i32,
            ..Default::default()
        },
        build_ustar_archive(&[("app.txt", b"ok\n")]),
    )
    .await
    .unwrap()
    .frame
    .unwrap()
    .frame_id;
    let err = svc
        .materialize_block(Request::new(materialize_req(&volatile, 1, None)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    assert_eq!(frame_count(&svc).await, 1);
    assert_eq!(disk_images(&env), Vec::<String>::new());
}

#[tokio::test]
async fn materialize_block_rejects_a_size_whose_byte_count_overflows() {
    let env = TestEnv::new("materialize-overflow");
    let svc = env.boot_service().with_max_disk_size_mib(u64::MAX);
    let base = import_base(&svc, "bob").await;
    let err = svc
        .materialize_block(Request::new(materialize_req(&base, u64::MAX / 1024, None)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    assert_eq!(frame_count(&svc).await, 1);
}

/// R-011-C1: every added `forkloom.v1` RPC or field bumps the minor version. 2 added
/// `MaterializeBlock` (and covers `ImportOci`, which was added under 1); 4 is `Volatile`
/// checkpoints of Firecracker worlds (R-016 design §十).
#[tokio::test]
async fn negotiate_version_reports_the_api_version() {
    let env = TestEnv::new("api-minor");
    let svc = env.boot_service();
    let resp = svc
        .negotiate_version(Request::new(NegotiateVersionRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((resp.api_major, resp.api_minor), (1, 12));
}

// ---- Firecracker worlds on the dev backend (R-012 §4.1, §4.5, C9) ----

/// Reports the Firecracker driver as enabled and records each spawn; the VM itself is the
/// in-memory sandbox. Fails spawns while `fail` is set.
#[derive(Default)]
struct FirecrackerStub {
    inner: InMemorySandboxBackend,
    spawned: Mutex<Vec<(DriverKind, PathBuf)>>,
    fail: std::sync::atomic::AtomicBool,
    fingerprint: Mutex<Option<aos_meta::VmSnapshotMeta>>,
}

impl SandboxBackend for FirecrackerStub {
    fn enabled_drivers(&self) -> Vec<String> {
        vec!["namespace".into(), "firecracker".into()]
    }
    fn spawn_world(&self, mut spec: SpawnWorldSpec) -> Result<(), BackendError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(BackendError::Internal("injected spawn failure".into()));
        }
        self.spawned
            .lock()
            .unwrap()
            .push((spec.driver, spec.rootfs_path.clone()));
        spec.driver = DriverKind::Namespace;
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
        self.inner.destroy_world(world_id)
    }
    fn vm_fingerprint(&self) -> Result<aos_meta::VmSnapshotMeta, BackendError> {
        self.fingerprint
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| BackendError::FailedPrecondition("no fingerprint".into()))
    }
}

fn fc_create(base: &str) -> CreateWorldRequest {
    CreateWorldRequest {
        owner: "bob".into(),
        base_frame_id: base.into(),
        driver: DriverKind::Firecracker as i32,
        lease_ttl_ms: 60_000,
        ..Default::default()
    }
}

async fn materialized(svc: &AgentdService, tree: &str) -> String {
    svc.materialize_block(Request::new(materialize_req(tree, 4, None)))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap()
        .frame_id
}

fn world_entries(env: &TestEnv) -> Vec<String> {
    match std::fs::read_dir(env.root.join("worlds")) {
        Ok(rd) => rd
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[tokio::test]
async fn create_world_checks_the_base_frame_kind_against_the_driver() {
    let env = TestEnv::new("fc-kinds");
    let svc = env.boot_service_with(Arc::new(FirecrackerStub::default()));
    let tree = import_base(&svc, "bob").await;
    let disk = materialized(&svc, &tree).await;

    let err = svc.create_world(Request::new(fc_create(&tree))).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert!(err.message().contains("MaterializeBlock"), "{}", err.message());

    let mut ns = fc_create(&disk);
    ns.driver = DriverKind::Namespace as i32;
    let err = svc.create_world(Request::new(ns)).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert!(err.message().contains("TreeSubvol"), "{}", err.message());
    assert_eq!(world_entries(&env), Vec::<String>::new());
}

#[tokio::test]
async fn a_firecracker_world_gets_its_own_disk_until_it_is_destroyed() {
    let env = TestEnv::new("fc-disk");
    let sandbox = Arc::new(FirecrackerStub::default());
    let svc = env.boot_service_with(sandbox.clone());
    let tree = import_base(&svc, "bob").await;
    let disk = materialized(&svc, &tree).await;

    let w = svc
        .create_world(Request::new(fc_create(&disk)))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    assert_eq!(w.driver, DriverKind::Firecracker as i32);
    let name = format!("w-{}.disk.img", w.world_id);
    assert_eq!(world_entries(&env), vec![name.clone()]);
    let image = env.root.join("worlds").join(&name);
    assert_eq!(std::fs::metadata(&image).unwrap().len(), 4 * MIB);
    assert_eq!(
        sandbox.spawned.lock().unwrap().clone(),
        vec![(DriverKind::Firecracker, image)]
    );

    svc.destroy_world(Request::new(destroy_req(&w, None)))
        .await
        .unwrap();
    assert_eq!(world_entries(&env), Vec::<String>::new());
}

#[tokio::test]
async fn a_failed_firecracker_spawn_leaves_no_disk() {
    let env = TestEnv::new("fc-spawn-fail");
    let sandbox = Arc::new(FirecrackerStub::default());
    let svc = env.boot_service_with(sandbox.clone());
    let tree = import_base(&svc, "bob").await;
    let disk = materialized(&svc, &tree).await;
    sandbox.fail.store(true, Ordering::SeqCst);
    svc.create_world(Request::new(fc_create(&disk)))
        .await
        .unwrap_err();
    assert_eq!(world_entries(&env), Vec::<String>::new());
}

/// The failure paths before a VM snapshot exists: no Preparing frame stays behind and the
/// idempotency key is free again.
#[tokio::test]
async fn a_firecracker_checkpoint_that_cannot_run_leaves_nothing() {
    let env = TestEnv::new("fc-checkpoint");
    let sandbox = Arc::new(FirecrackerStub::default());
    let svc = env.boot_service_with(sandbox.clone());
    let tree = import_base(&svc, "bob").await;
    let disk = materialized(&svc, &tree).await;
    let w = svc
        .create_world(Request::new(fc_create(&disk)))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    let checkpoint = |request_id: &str, durability: FrameDurability| CheckpointRequest {
        world_id: w.world_id.clone(),
        owner: "bob".into(),
        fencing_token: w.fencing_token,
        durability: durability as i32,
        idempotency_key: Some(IdempotencyKey {
            owner: "bob".into(),
            request_id: request_id.into(),
        }),
        ..Default::default()
    };

    // Volatile on an agentd without a tmpfs: refused before T1 (R-016 design §三.1).
    let err = svc
        .checkpoint(Request::new(checkpoint("cp", FrameDurability::Volatile)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert_eq!(error_code(&err), ErrorCode::DriverUnavailable as i32);
    let why = if cfg!(target_os = "linux") {
        "not set up"
    } else {
        "need Linux"
    };
    assert!(err.message().contains(why), "{}", err.message());
    assert_eq!(frame_count(&svc).await, 2);

    // Durable on a host that cannot fingerprint its VMs: refused, T1 rolled back.
    let err = svc
        .checkpoint(Request::new(checkpoint("cp", FrameDurability::Durable)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert!(
        err.message().contains("no fingerprint"),
        "{}",
        err.message()
    );
    assert_eq!(frame_count(&svc).await, 2);

    // Durable with a fingerprint: T1 runs, the capture fails (the dev tree backend keeps no
    // block images; off Linux there are no VM snapshots at all) and the Preparing frame is
    // deleted again. The same key gets the same answer, not a replay.
    *sandbox.fingerprint.lock().unwrap() = Some(aos_meta::VmSnapshotMeta {
        firecracker_version: "v1.18.0".into(),
        kernel_sha256: "aa".into(),
        initrd_sha256: "bb".into(),
        vcpus: 1,
        mem_mib: 512,
        cpu_id_sha256: "cc".into(),
        net: false,
    });
    let not_kept = if cfg!(target_os = "linux") {
        "block images"
    } else {
        "need Linux"
    };
    for _ in 0..2 {
        let err = svc
            .checkpoint(Request::new(checkpoint("cp", FrameDurability::Durable)))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        assert!(err.message().contains(not_kept), "{}", err.message());
        assert_eq!(frame_count(&svc).await, 2);
    }

    // A stale fencing token is still refused first.
    let mut stale = checkpoint("cp2", FrameDurability::Volatile);
    stale.fencing_token = Some(FencingToken { value: 999 });
    let err = svc.checkpoint(Request::new(stale)).await.unwrap_err();
    assert_ne!(error_code(&err), ErrorCode::DriverUnavailable as i32);
}

#[tokio::test]
async fn export_patch_pairs_trees_with_trees_and_disk_images_with_disk_images() {
    let env = TestEnv::new("fc-patch");
    let svc = env.boot_service();
    let tree = import_base(&svc, "bob").await;
    let disk = materialized(&svc, &tree).await;
    let disk2 = materialized(&svc, &tree).await;
    let export = |owner: &str, base: &str, target: &str| {
        svc.export_patch(Request::new(ExportPatchRequest {
            owner: owner.into(),
            base_frame_id: base.into(),
            target_frame_id: target.into(),
        }))
    };
    // R-020 design D3: a tree against a disk image, either way round, is refused.
    for (base, target) in [("", disk.as_str()), (disk.as_str(), tree.as_str())] {
        let err = export("bob", base, target).await.unwrap_err();
        assert_eq!(
            err.code(),
            tonic::Code::FailedPrecondition,
            "{base} -> {target}"
        );
        assert_eq!(error_code(&err), ErrorCode::InvalidArgument as i32);
        assert_eq!(decode_error_detail(&err).unwrap().resource_id, target);
    }
    // `ExportChanges` compares only trees (R-049 design D15).
    for (base, target) in [(&tree, &disk), (&disk, &tree), (&disk, &disk2)] {
        let req = proto::ExportChangesRequest {
            base_frame_id: base.clone(),
            target_frame_id: target.clone(),
            ..Default::default()
        };
        let err = svc.export_changes(Request::new(req)).await.err().unwrap();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        assert_eq!(error_code(&err), ErrorCode::DriverUnavailable as i32);
    }
    // Two disk images need the Inspector, which the dev backends do not have.
    let err = export("bob", &disk, &disk2).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unimplemented);
    assert_eq!(error_code(&err), ErrorCode::DriverUnavailable as i32);

    // D13: the two disk images must have one owner, even when the request names none.
    let other_tree = import_base(&svc, "alice").await;
    let other_disk = svc
        .materialize_block(Request::new(proto::MaterializeBlockRequest {
            owner: "alice".into(),
            ..materialize_req(&other_tree, 4, None)
        }))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap()
        .frame_id;
    for owner in ["", "bob"] {
        let err = export(owner, &other_disk, &disk).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied, "owner {owner:?}");
        assert_eq!(error_code(&err), ErrorCode::OwnerMismatch as i32);
        assert_eq!(decode_error_detail(&err).unwrap().resource_id, other_disk);
    }

    // R-020 design §十二 7: so must two trees.
    for owner in ["", "bob"] {
        let err = export(owner, &other_tree, &tree).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied, "owner {owner:?}");
        assert_eq!(error_code(&err), ErrorCode::OwnerMismatch as i32);
        assert_eq!(decode_error_detail(&err).unwrap().resource_id, other_tree);
    }
    export("", &tree, &tree)
        .await
        .expect("trees of one owner, which the request does not name");

    // The owner check still comes first.
    let err = svc
        .export_patch(Request::new(ExportPatchRequest {
            owner: "eve".into(),
            base_frame_id: String::new(),
            target_frame_id: disk.clone(),
        }))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err), ErrorCode::OwnerMismatch as i32);
}

//! Owners against each other (R-036 design §3.4): what a request through one owner's socket gets
//! when it names another owner, or something that belongs to one.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use agentd::backend::{InMemorySandboxBackend, LocalDevTreeBackend, build_ustar_archive};
use agentd::error::decode_error_detail;
use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::frame_service_server::{FrameService, FrameServiceServer};
use agentd::proto::system_service_server::SystemService;
use agentd::proto::world_service_server::WorldService;
use agentd::proto::*;
use agentd::service::AgentdService;
use aos_meta::{FsArtifactBackend, ManualClock, MetaConfig, MetaEngine};
use aos_types::{BootId, FrameId, WorldId};
use hyper_util::rt::TokioIo;
use prost::Message as _;
use tonic::transport::{Channel, Endpoint, Server, Uri};
use tonic::{Request, Status};

const MISMATCH: ErrorCode = ErrorCode::OwnerMismatch;

struct Env {
    root: tempfile::TempDir,
    svc: AgentdService,
}

fn open(root: &std::path::Path) -> AgentdService {
    let tmpfs = root.join("tmpfs");
    std::fs::create_dir_all(&tmpfs).unwrap();
    let mut cfg = MetaConfig::new(root.join("meta"), root.join("pool"));
    cfg.allow_same_fs_for_testing = true;
    let (engine, _) = MetaEngine::open_and_recover(
        cfg,
        BootId::parse("33333333-3333-4333-8333-333333333333").unwrap(),
        Box::new(FsArtifactBackend::new(&tmpfs)),
        Arc::new(ManualClock::new(1_760_000_000_000)),
    )
    .unwrap();
    AgentdService::new(
        engine,
        Arc::new(LocalDevTreeBackend::new(root.join("worlds"))),
        Arc::new(InMemorySandboxBackend::new()),
    )
}

impl Env {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let svc = open(root.path());
        Self { root, svc }
    }
}

/// A client of `svc`: the import calls stream, so they need a real transport.
async fn frames(svc: &AgentdService) -> FrameServiceClient<Channel> {
    let (client, server) = tokio::io::duplex(256 * 1024);
    let svc = FrameServiceServer::new(svc.clone());
    tokio::spawn(async move {
        Server::builder()
            .add_service(svc)
            .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(server)))
            .await
    });
    let mut client = Some(TokioIo::new(client));
    let channel = Endpoint::try_from("http://[::]:1")
        .unwrap()
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let c = client.take();
            async move { c.ok_or_else(|| std::io::Error::other("one connection only")) }
        }))
        .await
        .unwrap();
    FrameServiceClient::new(channel)
}

fn code(e: &Status) -> ErrorCode {
    decode_error_detail(e)
        .unwrap_or_else(|| panic!("no detail in {e:?}"))
        .code()
}

/// Refused by the socket itself, before the request took any lock or looked anything up.
fn assert_refused_at_the_door(e: &Status, what: &str) {
    assert_eq!(code(e), MISMATCH, "{what}: {e:?}");
    assert!(e.message().contains("this socket"), "{what}: {e:?}");
}

fn key(owner: &str, id: &str) -> Option<IdempotencyKey> {
    Some(IdempotencyKey {
        owner: owner.into(),
        request_id: id.into(),
    })
}

fn pin(owner: &str) -> Option<PinSpec> {
    Some(PinSpec {
        pin_id: "p".into(),
        owner: owner.into(),
        lease_ttl_ms: 60_000,
    })
}

async fn import(svc: &AgentdService, header: ImportTarHeader) -> Result<ImportTarResponse, Status> {
    use import_tar_request::Chunk;
    let tar = build_ustar_archive(&[("etc/hostname", b"x\n".as_slice())]);
    let msgs = [Chunk::Header(header), Chunk::Data(tar)].map(|c| ImportTarRequest { chunk: Some(c) });
    frames(svc)
        .await
        .import_tar(tokio_stream::iter(msgs))
        .await
        .map(tonic::Response::into_inner)
}

async fn import_oci(svc: &AgentdService, header: ImportOciHeader) -> Result<(), Status> {
    let msg = ImportOciRequest {
        chunk: Some(import_oci_request::Chunk::Header(header)),
    };
    frames(svc)
        .await
        .import_oci(tokio_stream::once(msg))
        .await
        .map(|_| ())
}

/// What alice has.
struct Alice {
    base: String,
    frame: String,
    world: String,
    fence: Option<FencingToken>,
}

async fn alice(svc: &AgentdService) -> Alice {
    let svc = svc.bound_to("alice");
    let base = import(&svc, ImportTarHeader::default()).await.unwrap();
    let base = base.frame.unwrap();
    assert_eq!(base.owner, "alice", "an empty owner is filled in");
    let world = svc
        .create_world(Request::new(CreateWorldRequest {
            base_frame_id: base.frame_id.clone(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    assert_eq!(world.owner, "alice");
    let frame = svc
        .checkpoint(Request::new(CheckpointRequest {
            world_id: world.world_id.clone(),
            fencing_token: world.fencing_token,
            perform_syncfs: true,
            timeline_name: "main".into(),
            pin: pin(""),
            idempotency_key: key("", "cp"),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap();
    Alice {
        base: base.frame_id,
        frame: frame.frame_id,
        world: world.world_id,
        fence: world.fencing_token,
    }
}

/// What `rpc` answers bob about alice's things when the owner fields say `named`.
async fn as_bob(rpc: &str, bob: &AgentdService, a: &Alice, named: &str) -> Vec<Status> {
    let owner = named.to_owned();
    let mut out = Vec::new();
    // The request goes out as built, and once more for each other owner field naming alice.
    macro_rules! call {
        ($method:ident, $req:expr $(, $field:ident = $other:expr)*) => {{
            let req = $req;
            $({
                let mut r = req.clone();
                r.owner = String::new();
                r.$field = $other;
                let e = bob.$method(Request::new(r)).await.map(|_| ()).expect_err(rpc);
                assert_refused_at_the_door(&e, stringify!($method $field));
            })*
            out.push(bob.$method(Request::new(req)).await.map(|_| ()).expect_err(rpc));
        }};
    }
    match rpc {
        "SystemService/NegotiateVersion" => {
            bob.negotiate_version(Request::new(NegotiateVersionRequest::default()))
                .await
                .unwrap();
        }
        "FrameService/ImportTar" => {
            let h = ImportTarHeader {
                owner,
                parent_frame_id: a.base.clone(),
                ..Default::default()
            };
            for h in [
                ImportTarHeader { pin: pin("alice"), ..Default::default() },
                ImportTarHeader { idempotency_key: key("alice", "k"), ..Default::default() },
            ] {
                assert_refused_at_the_door(&import(bob, h).await.unwrap_err(), rpc);
            }
            out.push(import(bob, h).await.unwrap_err());
        }
        "FrameService/ImportOci" => {
            // It has nothing to name but the owner; the dev backend refuses the rest later.
            for h in [
                ImportOciHeader { owner: "alice".into(), ..Default::default() },
                ImportOciHeader { pin: pin("alice"), ..Default::default() },
                ImportOciHeader { idempotency_key: key("alice", "k"), ..Default::default() },
            ] {
                assert_refused_at_the_door(&import_oci(bob, h).await.unwrap_err(), rpc);
            }
        }
        "FrameService/MaterializeBlock" => {
            for r in [
                MaterializeBlockRequest { owner: "alice".into(), ..Default::default() },
                MaterializeBlockRequest { pin: pin("alice"), ..Default::default() },
                MaterializeBlockRequest { idempotency_key: key("alice", "k"), ..Default::default() },
            ] {
                let e = bob.materialize_block(Request::new(r)).await.unwrap_err();
                assert_refused_at_the_door(&e, rpc);
            }
        }
        "FrameService/GetFrame" => {
            for id in [&a.base, &a.frame] {
                let e = bob
                    .get_frame(Request::new(GetFrameRequest { frame_id: id.clone() }))
                    .await
                    .unwrap_err();
                let unknown = FrameId::random().to_string();
                let none = bob
                    .get_frame(Request::new(GetFrameRequest { frame_id: unknown.clone() }))
                    .await
                    .unwrap_err();
                assert_eq!(code(&e), ErrorCode::FrameNotFound);
                assert_eq!(e.code(), none.code());
                assert_eq!(e.message().replace(id, &unknown), none.message());
            }
        }
        "FrameService/ListFrames" => {
            let mine = bob.list_frames(Request::new(ListFramesRequest {
                include_non_committed: true,
                ..Default::default()
            }));
            assert_eq!(mine.await.unwrap().into_inner().frames, []);
            let e = bob.list_frames(Request::new(ListFramesRequest {
                owner: "alice".into(),
                ..Default::default()
            }));
            assert_refused_at_the_door(&e.await.unwrap_err(), rpc);
        }
        "FrameService/PinFrame" => {
            let r = PinFrameRequest { frame_id: a.frame.clone(), pin: pin(named) };
            out.push(bob.pin_frame(Request::new(r)).await.unwrap_err());
        }
        "FrameService/RenewPin" => call!(
            renew_pin,
            RenewPinRequest { frame_id: a.frame.clone(), pin_id: "p".into(), owner }
        ),
        "FrameService/DeleteFrame" => call!(
            delete_frame,
            DeleteFrameRequest { frame_id: a.frame.clone(), owner, ..Default::default() },
            idempotency_key = key("alice", "k")
        ),
        "FrameService/AdvanceTimeline" => call!(
            advance_timeline,
            AdvanceTimelineRequest {
                timeline: "main".into(),
                owner,
                new_head_frame_id: a.base.clone(),
                expected_old_frame_id: a.frame.clone(),
                ..Default::default()
            },
            idempotency_key = key("alice", "k")
        ),
        "FrameService/DeleteTimeline" => call!(
            delete_timeline,
            DeleteTimelineRequest { timeline: "main".into(), owner, ..Default::default() },
            idempotency_key = key("alice", "k")
        ),
        "FrameService/ExportPatch" => call!(
            export_patch,
            ExportPatchRequest {
                target_frame_id: a.frame.clone(),
                base_frame_id: a.base.clone(),
                owner,
            }
        ),
        "WorldService/CreateWorld" => call!(
            create_world,
            CreateWorldRequest { owner, base_frame_id: a.base.clone(), ..Default::default() },
            idempotency_key = key("alice", "k")
        ),
        "WorldService/GetWorld" => {
            let unknown = WorldId::random().to_string();
            let get = |id: &str| bob.get_world(Request::new(GetWorldRequest { world_id: id.into() }));
            let (e, none) = (get(&a.world).await.unwrap_err(), get(&unknown).await.unwrap_err());
            assert_eq!(code(&e), ErrorCode::WorldNotFound);
            assert_eq!(e.code(), none.code());
            assert_eq!(e.message().replace(&a.world, &unknown), none.message());
        }
        "WorldService/DestroyWorld" => call!(
            destroy_world,
            DestroyWorldRequest {
                world_id: a.world.clone(),
                owner,
                fencing_token: a.fence,
                ..Default::default()
            },
            idempotency_key = key("alice", "k")
        ),
        "WorldService/AcquireFence" => call!(
            acquire_fence,
            AcquireFenceRequest { world_id: a.world.clone(), owner }
        ),
        "WorldService/RenewWorldLease" => call!(
            renew_world_lease,
            RenewWorldLeaseRequest { world_id: a.world.clone(), owner, fencing_token: a.fence }
        ),
        "WorldService/Exec" => call!(
            exec,
            ExecRequest {
                world_id: a.world.clone(),
                owner,
                fencing_token: a.fence,
                argv: vec!["write-file".into(), "stolen".into(), "x".into()],
                ..Default::default()
            },
            idempotency_key = key("alice", "k")
        ),
        "WorldService/Checkpoint" => call!(
            checkpoint,
            CheckpointRequest {
                world_id: a.world.clone(),
                owner,
                fencing_token: a.fence,
                ..Default::default()
            },
            idempotency_key = key("alice", "k"),
            pin = pin("alice")
        ),
        other => panic!("{other} has no case here: add one that shows owners cannot cross it"),
    }
    out
}

fn all_rpcs() -> BTreeSet<String> {
    let raw = include_bytes!(concat!(env!("OUT_DIR"), "/forkloom-descriptor.bin"));
    let set = prost_types::FileDescriptorSet::decode(raw.as_slice()).unwrap();
    let mut out = BTreeSet::new();
    for s in set.file.iter().flat_map(|f| &f.service) {
        for m in &s.method {
            out.insert(format!("{}/{}", s.name(), m.name()));
        }
    }
    out
}

/// Everything recorded about alice's frames and world, as the admin sees it.
async fn state(svc: &AgentdService, a: &Alice) -> (Vec<FrameInfo>, Option<WorldInfo>) {
    let frames = svc.list_frames(Request::new(ListFramesRequest {
        include_non_committed: true,
        ..Default::default()
    }));
    let world = svc.get_world(Request::new(GetWorldRequest {
        world_id: a.world.clone(),
    }));
    (
        frames.await.unwrap().into_inner().frames,
        world.await.unwrap().into_inner().world,
    )
}

#[tokio::test]
async fn no_rpc_crosses_from_one_owner_to_another() {
    let env = Env::new();
    let a = alice(&env.svc).await;
    let bob = env.svc.bound_to("bob");
    let before = state(&env.svc, &a).await;
    let rpcs = all_rpcs();
    assert!(rpcs.len() >= 19, "{rpcs:?}");
    for rpc in &rpcs {
        for named in ["", "bob"] {
            for e in as_bob(rpc, &bob, &a, named).await {
                let want: &[ErrorCode] = match rpc.as_str() {
                    // The timelines of bob: he has none.
                    "FrameService/DeleteTimeline" => &[ErrorCode::TimelineNotFound],
                    _ => &[MISMATCH],
                };
                assert!(want.contains(&code(&e)), "{rpc} as {named:?}: {e:?}");
            }
        }
        for e in as_bob(rpc, &bob, &a, "alice").await {
            assert_refused_at_the_door(&e, rpc);
            assert_eq!(e.code(), tonic::Code::PermissionDenied, "{rpc}");
        }
    }
    assert_eq!(state(&env.svc, &a).await, before, "bob changed something");
    assert!(!worlds(&env).iter().any(|w| w.join("stolen").exists()));
}

fn worlds(env: &Env) -> Vec<PathBuf> {
    std::fs::read_dir(env.root.path().join("worlds"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect()
}

#[tokio::test]
async fn two_owners_use_one_timeline_name() {
    let env = Env::new();
    let a = alice(&env.svc).await;
    let bob = env.svc.bound_to("bob");
    let r = import(
        &bob,
        ImportTarHeader {
            timeline_name: "main".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let t = r.timeline.unwrap();
    assert_eq!((t.name.as_str(), t.owner.as_str()), ("main", "bob"));
    let freed = env
        .svc
        .bound_to("alice")
        .delete_timeline(Request::new(DeleteTimelineRequest {
            timeline: "main".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(freed.released_head_frame_id, a.frame);
}

/// A key that deleted a frame still answers for it once the frame is gone.
#[tokio::test]
async fn an_owner_replays_a_finished_delete() {
    let env = Env::new();
    let bob = env.svc.bound_to("bob");
    let f = import(&bob, ImportTarHeader::default()).await.unwrap();
    let req = DeleteFrameRequest {
        frame_id: f.frame.unwrap().frame_id,
        idempotency_key: key("", "del"),
        ..Default::default()
    };
    for _ in 0..2 {
        let r = bob.delete_frame(Request::new(req.clone())).await.unwrap();
        assert!(r.into_inner().deleted);
    }
}

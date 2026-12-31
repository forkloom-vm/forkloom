//! Owners against each other (R-036 design §3.4): what a request through one owner's socket gets
//! when it names another owner, or something that belongs to one.

#![allow(clippy::result_large_err)] // `tonic::Status`

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use agentd::backend::{InMemorySandboxBackend, build_ustar_archive};
use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::frame_service_server::FrameService;
use agentd::proto::system_service_server::SystemService;
use agentd::proto::world_service_client::WorldServiceClient;
use agentd::proto::world_service_server::WorldService;
use agentd::proto::*;
use agentd::service::AgentdService;
use agentd::service::limits::*;
use aos_meta::{FrameDurability as Durability, MetaEngine, ObjectKind, PrepareFrameRequest};
use aos_types::{FrameId, WorldId};
use common::{code, connect, key, open, open_seeded};
use prost::Message as _;
use tonic::transport::Channel;
use tonic::{Request, Status};

const MISMATCH: ErrorCode = ErrorCode::OwnerMismatch;

struct Env {
    root: tempfile::TempDir,
    svc: AgentdService,
}

impl Env {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let svc = open(root.path());
        Self { root, svc }
    }
}

async fn frames(svc: &AgentdService) -> FrameServiceClient<Channel> {
    FrameServiceClient::new(connect(svc).await)
}

async fn world_client(svc: &AgentdService) -> WorldServiceClient<Channel> {
    WorldServiceClient::new(connect(svc).await)
}

/// Refused by the socket itself, before the request took any lock or looked anything up.
fn assert_refused_at_the_door(e: &Status, what: &str) {
    assert_eq!(code(e), MISMATCH, "{what}: {e:?}");
    assert!(e.message().contains("this socket"), "{what}: {e:?}");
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
    let msgs =
        [Chunk::Header(header), Chunk::Data(tar)].map(|c| ImportTarRequest { chunk: Some(c) });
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

async fn write_file(svc: &AgentdService, header: WriteFileHeader) -> Result<(), Status> {
    use write_file_request::Chunk;
    let msgs = [
        Chunk::Header(header),
        Chunk::Data(b"x".to_vec()),
        Chunk::End(true),
    ]
    .map(|c| WriteFileRequest { chunk: Some(c) });
    world_client(svc)
        .await
        .write_file(tokio_stream::iter(msgs))
        .await
        .map(|_| ())
}

async fn unpack_tar(svc: &AgentdService, header: UnpackTarHeader) -> Result<(), Status> {
    use unpack_tar_request::Chunk;
    let tar = build_ustar_archive(&[("stolen", b"x".as_slice())]);
    let msgs = [Chunk::Header(header), Chunk::Data(tar), Chunk::End(true)]
        .map(|c| UnpackTarRequest { chunk: Some(c) });
    world_client(svc)
        .await
        .unpack_tar(tokio_stream::iter(msgs))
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
        // The same bytes of the whole pool for everybody.
        "SystemService/GetPoolStatus" => {}
        "FrameService/ImportTar" => {
            let h = ImportTarHeader {
                owner,
                parent_frame_id: a.base.clone(),
                ..Default::default()
            };
            for h in [
                ImportTarHeader {
                    pin: pin("alice"),
                    ..Default::default()
                },
                ImportTarHeader {
                    idempotency_key: key("alice", "k"),
                    ..Default::default()
                },
            ] {
                assert_refused_at_the_door(&import(bob, h).await.unwrap_err(), rpc);
            }
            out.push(import(bob, h).await.unwrap_err());
        }
        "FrameService/ImportOci" => {
            // It has nothing to name but the owner; the dev backend refuses the rest later.
            for h in [
                ImportOciHeader {
                    owner: "alice".into(),
                    ..Default::default()
                },
                ImportOciHeader {
                    pin: pin("alice"),
                    ..Default::default()
                },
                ImportOciHeader {
                    idempotency_key: key("alice", "k"),
                    ..Default::default()
                },
            ] {
                assert_refused_at_the_door(&import_oci(bob, h).await.unwrap_err(), rpc);
            }
        }
        "FrameService/MaterializeBlock" => {
            for r in [
                MaterializeBlockRequest {
                    owner: "alice".into(),
                    ..Default::default()
                },
                MaterializeBlockRequest {
                    pin: pin("alice"),
                    ..Default::default()
                },
                MaterializeBlockRequest {
                    idempotency_key: key("alice", "k"),
                    ..Default::default()
                },
            ] {
                let e = bob.materialize_block(Request::new(r)).await.unwrap_err();
                assert_refused_at_the_door(&e, rpc);
            }
        }
        "FrameService/GetFrame" => {
            for id in [&a.base, &a.frame] {
                let e = bob
                    .get_frame(Request::new(GetFrameRequest {
                        frame_id: id.clone(),
                    }))
                    .await
                    .unwrap_err();
                let unknown = FrameId::random().to_string();
                let none = bob
                    .get_frame(Request::new(GetFrameRequest {
                        frame_id: unknown.clone(),
                    }))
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
            let r = PinFrameRequest {
                frame_id: a.frame.clone(),
                pin: pin(named),
            };
            out.push(bob.pin_frame(Request::new(r)).await.unwrap_err());
        }
        "FrameService/RenewPin" => call!(
            renew_pin,
            RenewPinRequest {
                frame_id: a.frame.clone(),
                pin_id: "p".into(),
                owner
            }
        ),
        "FrameService/DeleteFrame" => call!(
            delete_frame,
            DeleteFrameRequest {
                frame_id: a.frame.clone(),
                owner,
                ..Default::default()
            },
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
            DeleteTimelineRequest {
                timeline: "main".into(),
                owner,
                ..Default::default()
            },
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
        "FrameService/ExportChanges" => call!(
            export_changes,
            ExportChangesRequest {
                target_frame_id: a.frame.clone(),
                base_frame_id: a.base.clone(),
                owner,
                ..Default::default()
            }
        ),
        "WorldService/CreateWorld" => call!(
            create_world,
            CreateWorldRequest {
                owner,
                base_frame_id: a.base.clone(),
                ..Default::default()
            },
            idempotency_key = key("alice", "k")
        ),
        "WorldService/GetWorld" => {
            let unknown = WorldId::random().to_string();
            let get = |id: &str| {
                bob.get_world(Request::new(GetWorldRequest {
                    world_id: id.into(),
                }))
            };
            let (e, none) = (
                get(&a.world).await.unwrap_err(),
                get(&unknown).await.unwrap_err(),
            );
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
            AcquireFenceRequest {
                world_id: a.world.clone(),
                owner
            }
        ),
        "WorldService/RenewWorldLease" => call!(
            renew_world_lease,
            RenewWorldLeaseRequest {
                world_id: a.world.clone(),
                owner,
                fencing_token: a.fence
            }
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
        "WorldService/ReadFile" => call!(
            read_file,
            ReadFileRequest {
                world_id: a.world.clone(),
                owner,
                path: "/etc/hostname".into(),
                ..Default::default()
            }
        ),
        "WorldService/ListDirectory" => call!(
            list_directory,
            ListDirectoryRequest {
                world_id: a.world.clone(),
                owner,
                path: "/".into(),
                ..Default::default()
            }
        ),
        "WorldService/WriteFile" => {
            let header = |owner: &str, key| WriteFileHeader {
                world_id: a.world.clone(),
                owner: owner.into(),
                fencing_token: a.fence,
                path: "/stolen".into(),
                idempotency_key: key,
                ..Default::default()
            };
            let e = write_file(bob, header("", key("alice", "k"))).await;
            assert_refused_at_the_door(&e.unwrap_err(), rpc);
            out.push(write_file(bob, header(named, None)).await.unwrap_err());
        }
        "WorldService/UnpackTar" => {
            let header = |owner: &str, key| UnpackTarHeader {
                world_id: a.world.clone(),
                owner: owner.into(),
                fencing_token: a.fence,
                directory: "/".into(),
                idempotency_key: key,
                ..Default::default()
            };
            let e = unpack_tar(bob, header("", key("alice", "k"))).await;
            assert_refused_at_the_door(&e.unwrap_err(), rpc);
            out.push(unpack_tar(bob, header(named, None)).await.unwrap_err());
        }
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

/// `n` frames of `owner` that stay in preparation, with `labels` bytes of labels each.
fn prepare(meta: &mut MetaEngine, owner: &str, n: usize, labels: usize) {
    for i in 0..n {
        let mut l = aos_meta::Labels::new();
        for (k, chunk) in vec!["x".repeat(512); labels / 512].into_iter().enumerate() {
            l.insert(format!("k{k}"), chunk);
        }
        l.insert("n".into(), i.to_string());
        let req = PrepareFrameRequest {
            owner: owner.into(),
            durability: Durability::Durable,
            parent: None,
            object_kinds: vec![ObjectKind::TreeSubvol],
            labels: l,
            source_world: None,
        };
        meta.prepare_frame(&req, None).unwrap();
    }
}

fn seeded(root: &std::path::Path, seed: impl FnOnce(&mut MetaEngine)) -> AgentdService {
    open_seeded(
        root,
        std::sync::Arc::new(InMemorySandboxBackend::new()),
        seed,
    )
}

#[tokio::test]
async fn frames_of_an_owner_are_bounded() {
    let root = tempfile::tempdir().unwrap();
    let svc = seeded(root.path(), |m| {
        prepare(m, "alice", MAX_FRAMES_PER_OWNER - 1, 0)
    });
    let alice = svc.bound_to("alice");
    let header = |id: &str| ImportTarHeader {
        idempotency_key: key("alice", id),
        owner: "alice".into(),
        ..Default::default()
    };
    let last = import(&alice, header("last")).await.unwrap().frame.unwrap();
    let e = import(&alice, header("more")).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    // The answer to an earlier request is no new frame.
    let again = import(&alice, header("last")).await.unwrap().frame.unwrap();
    assert_eq!(again.frame_id, last.frame_id);
    import(&svc.bound_to("bob"), ImportTarHeader::default())
        .await
        .unwrap();
    import(&svc, header("admin")).await.unwrap();

    // As many as an owner can have fit into one reply, unless their labels are long.
    let all = ListFramesRequest {
        include_non_committed: true,
        ..Default::default()
    };
    let frames = alice.list_frames(Request::new(all)).await.unwrap();
    assert_eq!(frames.into_inner().frames.len(), MAX_FRAMES_PER_OWNER + 1);
}

#[tokio::test]
async fn a_list_that_is_too_long_has_to_be_narrowed() {
    let root = tempfile::tempdir().unwrap();
    let svc = seeded(root.path(), |m| prepare(m, "alice", 100, 15 * 1024));
    let alice = svc.bound_to("alice");
    let mut req = ListFramesRequest {
        owner: "alice".into(),
        include_non_committed: true,
        ..Default::default()
    };
    let e = alice
        .list_frames(Request::new(req.clone()))
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    let all = svc.list_frames(Request::new(req.clone())).await.unwrap();
    assert_eq!(all.into_inner().frames.len(), 100);
    req.label_selector.insert("n".into(), "7".into());
    let one = alice.list_frames(Request::new(req)).await.unwrap();
    assert_eq!(one.into_inner().frames.len(), 1);
}

#[tokio::test]
async fn pins_and_timelines_of_an_owner_are_bounded() {
    let env = Env::new();
    let alice = env.svc.bound_to("alice");
    let f = import(&alice, ImportTarHeader::default()).await.unwrap();
    let frame = f.frame.unwrap().frame_id;
    let pin_as = |id: usize| {
        let mut p = pin("alice").unwrap();
        p.pin_id = format!("{id}");
        PinFrameRequest {
            frame_id: frame.clone(),
            pin: Some(p),
        }
    };
    let advance = |name: usize, old: &str| AdvanceTimelineRequest {
        timeline: format!("{name}"),
        owner: "alice".into(),
        new_head_frame_id: frame.clone(),
        expected_old_frame_id: old.into(),
        idempotency_key: key("alice", &format!("{name}{old}")),
    };
    for i in 0..MAX_PINS_PER_OWNER {
        alice.pin_frame(Request::new(pin_as(i))).await.unwrap();
    }
    for i in 0..MAX_TIMELINES_PER_OWNER {
        alice
            .advance_timeline(Request::new(advance(i, "")))
            .await
            .unwrap();
    }
    let over = MAX_PINS_PER_OWNER;
    let e = alice
        .pin_frame(Request::new(pin_as(over)))
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    let e = alice
        .advance_timeline(Request::new(advance(over, "")))
        .await
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    for h in [
        ImportTarHeader {
            pin: pin(""),
            ..Default::default()
        },
        ImportTarHeader {
            timeline_name: "new".into(),
            ..Default::default()
        },
    ] {
        let e = import(&alice, h).await.unwrap_err();
        assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    }
    // What is there can still be renewed, moved and asked for again.
    alice.pin_frame(Request::new(pin_as(3))).await.unwrap();
    alice
        .advance_timeline(Request::new(advance(3, &frame)))
        .await
        .unwrap();
    alice
        .advance_timeline(Request::new(advance(4, "")))
        .await
        .unwrap();
    // The others have their own.
    env.svc.pin_frame(Request::new(pin_as(over))).await.unwrap();
    let bob = ImportTarHeader {
        timeline_name: "new".into(),
        pin: pin(""),
        ..Default::default()
    };
    import(&env.svc.bound_to("bob"), bob).await.unwrap();
}

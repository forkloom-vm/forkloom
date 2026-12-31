//! Owners with a socket each (R-036 design) and real worlds.

use std::sync::Arc;

use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::system_service_client::SystemServiceClient;
use agentd::proto::world_service_client::WorldServiceClient;
use agentd::proto::*;
use agentd::service::limits::*;
use http_body_util::StreamBody;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio_stream::StreamExt as _;
use tonic::codegen::{Bytes, Service as _, http};
use tonic::transport::{Channel, Endpoint, Uri};

use super::*;

/// The 1024 MiB that are kept for `agentd`, less 80 MiB for 64 owners' remembered request ids:
/// making those takes hundreds of thousands of requests.
const MEMORY_MIB: u64 = 1024 - 80;
/// Files in both trees of the patch, close to the limits of entries and path bytes.
const FILES: usize = 190_000;
/// More than an import may bring, so these are made in the world.
const MORE_FILES: usize = 90_000;
const CONTENT: usize = 62 * 1024 * 1024;

/// A cgroup for `agentd` alone; its worlds are in the harness's.
struct Reserve(PathBuf);

impl Reserve {
    fn new() -> Self {
        for dir in ["/sys/fs/cgroup", "/sys/fs/cgroup/forkloom.slice"] {
            fs::write(Path::new(dir).join("cgroup.subtree_control"), "+memory").unwrap();
        }
        let dir = format!(
            "/sys/fs/cgroup/forkloom.slice/reserve-{}",
            std::process::id()
        );
        fs::create_dir(&dir).unwrap();
        let mib =
            std::env::var("FORKLOOM_TEST_RESERVE_MIB").map_or(MEMORY_MIB, |v| v.parse().unwrap());
        fs::write(format!("{dir}/memory.max"), (mib << 20).to_string()).unwrap();
        let _ = fs::write(format!("{dir}/memory.swap.max"), "0");
        Self(dir.into())
    }

    fn wrapper(&self) -> Vec<String> {
        let join = format!("echo $$ > {}/cgroup.procs && exec \"$@\"", self.0.display());
        ["sh", "-c", &join, "sh"].map(str::to_owned).to_vec()
    }
}

impl Drop for Reserve {
    fn drop(&mut self) {
        let _ = fs::write(self.0.join("cgroup.kill"), "1");
        for _ in 0..50 {
            if fs::remove_dir(&self.0).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// A connection whose client takes in next to nothing it does not ask for.
pub(super) async fn connect(socket: PathBuf) -> Channel {
    Endpoint::try_from("http://[::]:1")
        .unwrap()
        .initial_stream_window_size(65_535)
        .initial_connection_window_size(65_535)
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let socket = socket.clone();
            async move { UnixStream::connect(socket).await.map(TokioIo::new) }
        }))
        .await
        .unwrap()
}

/// 16 connections, as many as one owner gets.
async fn connections(socket: &Path) -> Vec<Channel> {
    let mut all = Vec::new();
    for _ in 0..16 {
        all.push(connect(socket.to_owned()).await);
    }
    all
}

pub(super) fn tar_msgs(tar: &[u8]) -> Vec<ImportTarRequest> {
    let mut msgs = vec![ImportTarRequest {
        chunk: Some(import_tar_request::Chunk::Header(ImportTarHeader::default())),
    }];
    msgs.extend(tar.chunks(64 * 1024).map(|c| ImportTarRequest {
        chunk: Some(import_tar_request::Chunk::Data(c.to_vec())),
    }));
    msgs
}

pub(super) async fn import(c: &Channel, tar: Vec<u8>) -> String {
    FrameServiceClient::new(c.clone())
        .import_tar(tokio_stream::iter(tar_msgs(&tar)))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap()
        .frame_id
}

pub(super) async fn world(c: &Channel, base: &str) -> ExecRequest {
    let w = WorldServiceClient::new(c.clone())
        .create_world(CreateWorldRequest {
            base_frame_id: base.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    ExecRequest {
        world_id: w.world_id,
        fencing_token: w.fencing_token,
        max_output_bytes: MAX_EXEC_OUTPUT_BYTES as u32,
        ..Default::default()
    }
}

pub(super) async fn checkpoint(c: &Channel, w: &ExecRequest) -> String {
    WorldServiceClient::new(c.clone())
        .checkpoint(CheckpointRequest {
            world_id: w.world_id.clone(),
            fencing_token: w.fencing_token,
            perform_syncfs: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap()
        .frame_id
}

pub(super) fn sh(req: &ExecRequest, script: &str) -> ExecRequest {
    ExecRequest {
        argv: ["/bin/busybox", "sh", "-c", script]
            .map(str::to_owned)
            .to_vec(),
        ..req.clone()
    }
}

pub(super) async fn done(c: &Channel, req: ExecRequest) {
    let mut events = WorldServiceClient::new(c.clone())
        .exec(req)
        .await
        .unwrap()
        .into_inner();
    let mut last = None;
    while let Some(e) = events.message().await.unwrap() {
        last = e.event;
    }
    match last {
        Some(exec_event::Event::Result(r)) => {
            assert!(r.has_exit_code && r.exit_code == 0, "{r:?}");
        }
        other => panic!("{other:?}"),
    }
}

/// A request that announces a message of the largest size and never sends its last byte.
#[allow(clippy::result_large_err)] // `tonic::Status`
async fn unfinished(mut c: Channel) {
    let mut head = vec![0];
    head.extend_from_slice(&(MAX_REQUEST_MESSAGE_BYTES as u32).to_be_bytes());
    let rest = vec![Bytes::from(vec![0; 16 * 1024]); MAX_REQUEST_MESSAGE_BYTES / (16 * 1024) - 1];
    let data = tokio_stream::iter(std::iter::once(Bytes::from(head)).chain(rest))
        .map(|b| Ok::<_, tonic::Status>(http_body::Frame::data(b)))
        .chain(tokio_stream::pending());
    let req = http::Request::post("http://localhost/forkloom.v1.FrameService/ImportTar")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(tonic::body::boxed(StreamBody::new(data)))
        .unwrap();
    std::future::poll_fn(|cx| c.poll_ready(cx)).await.unwrap();
    let reply = c.call(req).await;
    panic!("an unfinished message was answered: {reply:?}");
}

/// `small` with `files` more files.
fn with_files(h: &E2eHarness, small: &Path, files: usize) -> Vec<u8> {
    let dir = h.base_dir.join("many");
    fs::create_dir_all(&dir).unwrap();
    let long = "n".repeat(80);
    for i in 0..files {
        let sub = dir.join(format!("d{}", i / 1000));
        if i % 1000 == 0 {
            fs::create_dir(&sub).unwrap();
        }
        fs::write(sub.join(format!("{long}{i:06}")), "").unwrap();
    }
    let tar = h.base_dir.join("large.tar");
    fs::copy(small, &tar).unwrap();
    let st = Command::new("tar")
        .args(["--format=gnu", "--owner=0", "--group=0", "-rf"])
        .arg(&tar)
        .arg("-C")
        .arg(&h.base_dir)
        .arg("many")
        .status()
        .unwrap();
    assert!(st.success());
    fs::remove_dir_all(&dir).unwrap();
    fs::read(&tar).unwrap()
}

/// Start `agentd` for `owners`, and wait for the socket of the last one.
pub(super) fn start(h: &mut E2eHarness, agentd: &Path, owners: &[&str]) {
    start_with(h, agentd, owners, &[]);
}

pub(super) fn start_with(h: &mut E2eHarness, agentd: &Path, owners: &[&str], more: &[&str]) {
    let file = h.base_dir.join("owners.json");
    fs::write(&file, serde_json::json!({ "owners": owners }).to_string()).unwrap();
    h.start_agentd_with(
        agentd,
        &[&["--owners-file", file.to_str().unwrap()], more].concat(),
    );
    let last = socket_of(h, owners.last().unwrap());
    // A killed agentd leaves its sockets behind.
    wait_until("the sockets", 10, || {
        std::os::unix::net::UnixStream::connect(&last).is_ok()
    });
}

pub(super) fn socket_of(h: &E2eHarness, owner: &str) -> PathBuf {
    let dir = h.sock_path.with_file_name("owners");
    dir.join(owner).join("agentd.sock")
}

/// SIGTERM is how Kubernetes stops a container. Neither a command nor a client may delay the end.
#[tokio::test(flavor = "multi_thread")]
async fn live_sigterm_ends_agentd_while_commands_run() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let file = h.base_dir.join("owners.json");
    fs::write(&file, r#"{"owners":["alice"]}"#).unwrap();
    let file = file.to_str().unwrap();
    let args = ["--owners-file", file, "--shutdown-grace-secs", "1"];
    h.start_agentd_with(&agentd, &args);
    let tar = fs::read(prepare_clean_rootfs_tar(&h.base_dir)).unwrap();
    let alice = connect(socket_of(&h, "alice")).await;
    let base = import(&alice, tar).await;
    let mut running = Vec::new();
    for c in [connect(h.sock_path.clone()).await, alice.clone()] {
        let w = ExecRequest {
            owner: "alice".into(),
            stream: true,
            ..world(&alice, &base).await
        };
        let mut events = WorldServiceClient::new(c)
            .exec(sh(&w, "echo started; exec /bin/busybox sleep 600"))
            .await
            .unwrap()
            .into_inner();
        events.message().await.unwrap().unwrap();
        running.push(events);
    }

    let mut daemon = h.daemon.take().unwrap();
    let term = Command::new("kill").arg(daemon.id().to_string()).status();
    assert!(term.unwrap().success());
    let mut status = None;
    wait_until("the end of agentd", 15, || {
        status = daemon.try_wait().unwrap();
        status.is_some()
    });
    assert!(status.unwrap().success(), "{status:?}");
    for mut events in running {
        while let Ok(Some(e)) = events.message().await {
            assert!(!matches!(e.event, Some(exec_event::Event::Result(_))));
        }
    }
    h.start_agentd_with(&agentd, &args);
}

#[tokio::test(flavor = "multi_thread")]
async fn live_an_owner_reaches_nothing_of_another() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    start(&mut h, &agentd, &["alice", "bob"]);
    let tar = fs::read(prepare_clean_rootfs_tar(&h.base_dir)).unwrap();
    let alice = connect(socket_of(&h, "alice")).await;
    let base = import(&alice, tar.clone()).await;
    let w = world(&alice, &base).await;
    // The world does not see the sockets of the host either.
    let run = h.sock_path.parent().unwrap().display();
    done(
        &alice,
        sh(
            &w,
            &format!("echo secret > /s && ! /bin/busybox test -e {run}"),
        ),
    )
    .await;
    let frame = checkpoint(&alice, &w).await;

    let bob = connect(socket_of(&h, "bob")).await;
    let own = import(&bob, tar).await;
    // As themself, and with alice's name in every request that has a place for it.
    for owner in ["", "alice"] {
        let owner = || owner.to_owned();
        let (id, fence) = (w.world_id.clone(), w.fencing_token);
        let mut worlds = WorldServiceClient::new(bob.clone());
        let mut frames = FrameServiceClient::new(bob.clone());
        let refused = [
            worlds
                .get_world(GetWorldRequest {
                    world_id: id.clone(),
                })
                .await
                .err(),
            worlds
                .exec(ExecRequest {
                    owner: owner(),
                    ..sh(&w, "echo changed > /s")
                })
                .await
                .err(),
            worlds
                .checkpoint(CheckpointRequest {
                    world_id: id.clone(),
                    owner: owner(),
                    fencing_token: fence,
                    perform_syncfs: true,
                    ..Default::default()
                })
                .await
                .err(),
            worlds
                .acquire_fence(AcquireFenceRequest {
                    world_id: id.clone(),
                    owner: owner(),
                })
                .await
                .err(),
            worlds
                .destroy_world(DestroyWorldRequest {
                    world_id: id.clone(),
                    owner: owner(),
                    fencing_token: fence,
                    ..Default::default()
                })
                .await
                .err(),
            worlds
                .create_world(CreateWorldRequest {
                    base_frame_id: frame.clone(),
                    owner: owner(),
                    ..Default::default()
                })
                .await
                .err(),
            frames
                .get_frame(GetFrameRequest {
                    frame_id: frame.clone(),
                })
                .await
                .err(),
            frames
                .export_patch(ExportPatchRequest {
                    base_frame_id: own.clone(),
                    target_frame_id: frame.clone(),
                    ..Default::default()
                })
                .await
                .err(),
            frames
                .delete_frame(DeleteFrameRequest {
                    frame_id: frame.clone(),
                    ..Default::default()
                })
                .await
                .err(),
        ];
        for (i, e) in refused.into_iter().enumerate() {
            let e = e.unwrap_or_else(|| panic!("request {i} as {:?} was served", owner()));
            assert!(
                matches!(
                    e.code(),
                    tonic::Code::NotFound | tonic::Code::PermissionDenied
                ),
                "request {i} as {:?}: {e:?}",
                owner()
            );
        }
    }
    let same = "/bin/busybox test \"$(/bin/busybox cat /s)\" = secret";
    done(&alice, sh(&w, same)).await;

    // The same after agentd was killed: the frame is alice's, whoever asks first.
    start(&mut h, &agentd, &["alice", "bob"]);
    let bob = connect(socket_of(&h, "bob")).await;
    let e = WorldServiceClient::new(bob)
        .create_world(CreateWorldRequest {
            base_frame_id: frame.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            e.code(),
            tonic::Code::NotFound | tonic::Code::PermissionDenied
        ),
        "{e:?}"
    );
    let alice = connect(socket_of(&h, "alice")).await;
    let w = world(&alice, &frame).await;
    done(&alice, sh(&w, same)).await;
}

/// Every limit reached at once, with `agentd` in a cgroup of the size it is meant to have for
/// itself (§3.6).
#[tokio::test(flavor = "multi_thread")]
async fn live_owners_at_every_limit_fit_into_the_memory_kept_for_agentd() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let reserve = Reserve::new();
    h.agentd_wrapper = reserve.wrapper();
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    start(&mut h, &agentd, &["a", "b", "c", "d"]);

    // The highest use of memory that cannot be given back.
    let stat = reserve.0.join("memory.stat");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped = stop.clone();
    let peak = std::thread::spawn(move || {
        let mut peak = (0, String::new());
        while !stopped.load(std::sync::atomic::Ordering::SeqCst) {
            // Gone if the test failed.
            let Ok(stat) = fs::read_to_string(&stat) else {
                break;
            };
            let of = |name: &str| {
                let line = stat.lines().find_map(|l| l.strip_prefix(name)).unwrap();
                line.trim().parse::<u64>().unwrap()
            };
            let now =
                of("anon ") + of("kernel ") + of("shmem ") + of("sock ") - of("slab_reclaimable ");
            if now > peak.0 {
                peak = (now, stat);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        peak
    });

    let small = prepare_clean_rootfs_tar(&h.base_dir);
    let large = with_files(&h, &small, FILES);
    let small = fs::read(small).unwrap();
    let conns = {
        let mut m = std::collections::BTreeMap::new();
        for o in ["a", "b", "c", "d"] {
            m.insert(o, connections(&socket_of(&h, o)).await);
        }
        m
    };
    let noise = "/bin/busybox head -c 262144 /dev/zero; /bin/busybox head -c 262144 /dev/zero >&2";

    // Remembered output: 16 MiB for each of four owners.
    let mut worlds = std::collections::BTreeMap::new();
    for o in ["a", "b", "c", "d"] {
        let c = &conns[o][0];
        let w = world(c, &import(c, small.clone()).await).await;
        for i in 0..MAX_CACHED_OUTPUT_PER_OWNER / (2 * MAX_EXEC_OUTPUT_BYTES) {
            let mut req = sh(&w, noise);
            req.idempotency_key = Some(IdempotencyKey {
                owner: String::new(),
                request_id: format!("{i}"),
            });
            done(c, req).await;
        }
        worlds.insert(o, w);
    }

    // The two frames of the patch.
    let c = &conns["c"][0];
    let w = world(c, &import(c, large).await).await;
    let more = format!(
        "i=0; while [ $i -lt {} ]; do /bin/mkdir -p /more/$i; j=0; while [ $j -lt 1000 ]; do \
         : > /more/$i/{}$j; j=$((j+1)); done; i=$((i+1)); done",
        MORE_FILES / 1000,
        "n".repeat(80)
    );
    done(c, sh(&w, &more)).await;
    let base = checkpoint(c, &w).await;
    let write =
        format!("/bin/busybox head -c {CONTENT} /dev/zero | /bin/busybox tr '\\0' x > /big");
    done(c, sh(&w, &write)).await;
    let target = checkpoint(c, &w).await;

    // Those of the changes. As much is left out as two trees can hold, and nothing twice: each
    // directory has files with all the names that a request can exclude. They are links to the
    // first 256, since small pools have no room for as many files.
    let names: Vec<_> = (0..256).map(|i| format!("{}{i}", "n".repeat(80))).collect();
    let changes_frame = async |dir: &str, more: &str| {
        let w = world(c, &import(c, small.clone()).await).await;
        let deep = format!(
            "set -e; /bin/mkdir -p {dir}/0; cd {dir}; j=0; while [ $j -lt 256 ]; do : > 0/{}$j; \
             j=$((j+1)); done; i=1; while [ $i -lt {} ]; do /bin/mkdir $i; \
             /bin/busybox ln 0/* $i; i=$((i+1)); done; {more}",
            "n".repeat(80),
            MAX_PATCH_TREE_ENTRIES / 258
        );
        done(c, sh(&w, &deep)).await;
        checkpoint(c, &w).await
    };
    let changes_base = changes_frame("/a/x", "true").await;
    let write = format!("{write}; /bin/busybox mv /big /a/big");
    let changes_target = changes_frame("/a/y", &write).await;

    // a: commands that wait for their turn, each with a request of almost the largest size.
    let mut held = tokio::task::JoinSet::new();
    let exec = |c: &Channel, req: ExecRequest| {
        let mut c = WorldServiceClient::new(c.clone());
        async move { c.exec(req).await.unwrap() }
    };
    let mut unread = Vec::new();
    unread.push(exec(&conns["a"][0], sh(&worlds["a"], "/bin/busybox sleep 600")).await);
    for i in 1..MAX_REQUESTS_PER_OWNER {
        let mut req = sh(&worlds["a"], "true");
        let big = "x".repeat(MAX_REQUEST_MESSAGE_BYTES - 1024);
        req.env.insert("BIG".into(), big);
        unread.push(exec(&conns["a"][i % 16], req).await);
    }
    // c: messages that never end, and one patch.
    for i in 1..MAX_REQUESTS_PER_OWNER {
        held.spawn(unfinished(conns["c"][i % 16].clone()));
    }
    // b: output nobody reads, both streamed and in the result.
    for i in 0..MAX_REQUESTS_PER_OWNER {
        let mut req = sh(&worlds["b"], noise);
        req.stream = true;
        unread.push(exec(&conns["b"][i % 16], req).await);
    }
    let mut grpc = tonic::client::Grpc::new(conns["c"][0].clone());
    grpc.ready().await.unwrap();
    let patch = grpc
        .server_streaming(
            tonic::Request::new(ExportPatchRequest {
                base_frame_id: base,
                target_frame_id: target,
                ..Default::default()
            }),
            "/forkloom.v1.FrameService/ExportPatch".parse().unwrap(),
            tonic::codec::ProstCodec::<ExportPatchRequest, ExportPatchResponse>::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    // The same with the changes in its place.
    drop(patch);
    let mut changes = None;
    for _ in 0..200 {
        grpc.ready().await.unwrap();
        let req = ExportChangesRequest {
            base_frame_id: changes_base.clone(),
            target_frame_id: changes_target.clone(),
            directory: "/a".into(),
            exclude: names.clone(),
            ..Default::default()
        };
        let reply = grpc.server_streaming(
            tonic::Request::new(req),
            "/forkloom.v1.FrameService/ExportChanges".parse().unwrap(),
            tonic::codec::ProstCodec::<ExportChangesRequest, ExportChangesResponse>::default(),
        );
        match reply.await {
            Ok(r) => {
                changes = Some(r);
                break;
            }
            Err(e) => assert_eq!(e.code(), tonic::Code::ResourceExhausted, "{e:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let changes = changes.expect("the place of the patch");
    tokio::time::sleep(Duration::from_secs(3)).await;

    // All 192 are in progress, and agentd is there.
    let admin = connect(h.sock_path.clone()).await;
    let ask = |c: &Channel| {
        let mut c = SystemServiceClient::new(c.clone());
        async move {
            c.negotiate_version(NegotiateVersionRequest::default())
                .await
        }
    };
    let d = conns["d"][0].clone();
    let e = ask(&d).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::ResourceExhausted, "{e:?}");
    ask(&admin).await.unwrap();
    assert!(held.try_join_next().is_none());
    drop((changes, unread, held));

    // The same with files, while the output is still remembered.
    const FILE: usize = 512 * 1024;
    let more = ["a", "b", "c"].map(|o| (o, w.clone()));
    let mut files = std::collections::BTreeMap::from(more);
    let destroy = |o: &str, w: &ExecRequest| {
        let req = DestroyWorldRequest {
            world_id: w.world_id.clone(),
            owner: o.into(),
            fencing_token: w.fencing_token,
            ..Default::default()
        };
        let mut c = WorldServiceClient::new(admin.clone());
        async move { c.destroy_world(req).await.unwrap() }
    };
    destroy("a", &worlds["a"]).await;
    let all_free = || async {
        for _ in 0..200 {
            if let Ok(r) = ask(&d).await {
                drop(r);
                tokio::time::sleep(Duration::from_secs(1)).await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the requests do not end");
    };
    all_free().await;
    for (o, w) in &mut files {
        let c = &conns[o][0];
        *w = world(c, &import(c, small.clone()).await).await;
        done(
            c,
            sh(w, &format!("/bin/busybox head -c {FILE} /dev/zero > /f")),
        )
        .await;
    }
    // Contents that nobody takes.
    let mut unread = Vec::new();
    for (o, w) in &files {
        for i in 0..MAX_REQUESTS_PER_OWNER {
            let mut grpc = tonic::client::Grpc::new(conns[o][i % 16].clone());
            let req = ReadFileRequest {
                world_id: w.world_id.clone(),
                path: "/f".into(),
                ..Default::default()
            };
            grpc.ready().await.unwrap();
            let reply = grpc.server_streaming(
                tonic::Request::new(req),
                "/forkloom.v1.WorldService/ReadFile".parse().unwrap(),
                tonic::codec::ProstCodec::<ReadFileRequest, ReadFileResponse>::default(),
            );
            unread.push(reply.await.unwrap());
        }
    }
    let e = ask(&d).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::ResourceExhausted, "{e:?}");
    drop(unread);
    all_free().await;
    // Contents that wait for their turn.
    let mut unread = Vec::new();
    let mut held = tokio::task::JoinSet::new();
    for (o, w) in &files {
        unread.push(exec(&conns[o][0], sh(w, "/bin/busybox sleep 600")).await);
        for i in 1..MAX_REQUESTS_PER_OWNER {
            use write_file_request::Chunk;
            let header = Chunk::Header(WriteFileHeader {
                world_id: w.world_id.clone(),
                fencing_token: w.fencing_token,
                path: format!("/{i}"),
                ..Default::default()
            });
            let msgs = [header, Chunk::Data(vec![1; FILE]), Chunk::End(true)]
                .map(|c| WriteFileRequest { chunk: Some(c) });
            let mut c = WorldServiceClient::new(conns[o][i % 16].clone());
            held.spawn(async move { c.write_file(tokio_stream::iter(msgs)).await });
        }
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let e = ask(&d).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::ResourceExhausted, "{e:?}");
    ask(&admin).await.unwrap();
    assert!(held.try_join_next().is_none());
    // Without their worlds they come to an end.
    for (o, w) in &files {
        destroy(o, w).await;
    }
    while let Some(r) = held.join_next().await {
        r.unwrap().unwrap_err();
    }
    let events = fs::read_to_string(reserve.0.join("memory.events")).unwrap();
    assert!(events.contains("oom_kill 0"), "{events}");

    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let peak = peak.join().unwrap();
    if std::env::var_os("FORKLOOM_TEST_SHOW_MEMORY").is_some() {
        eprintln!(
            "peak of unreclaimable memory: {} MiB\n{}",
            peak.0 >> 20,
            peak.1
        );
    }
}

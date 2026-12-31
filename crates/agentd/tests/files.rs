//! Files in and out of worlds (R-049 design, part A) as far as `agentd` decides about them, with
//! the dev backend. What `aos-guest` does is tested there and in `linux_cold_fork_e2e`.

#![allow(clippy::result_large_err)] // `tonic::Status`

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use agentd::backend::{LocalDevTreeBackend, build_ustar_archive};
use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::world_service_client::WorldServiceClient;
use agentd::proto::*;
use agentd::service::AgentdService;
use agentd::service::limits::*;
use aos_meta::{ManualClock, MetaEngine};
use common::{Unruly, code, connect, connect_over, key, open_on, recover};
use tokio::io::{copy_bidirectional, duplex};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use tonic::{Code, Status};

const KIB_512: usize = 512 * 1024;
const LEASE_MS: u64 = 60_000;

fn write_msgs(header: WriteFileHeader, data: &[u8]) -> Vec<WriteFileRequest> {
    use write_file_request::Chunk;
    let data = data.chunks(256 * 1024).map(|c| Chunk::Data(c.to_vec()));
    let all = std::iter::once(Chunk::Header(header)).chain(data);
    let all = all.chain([Chunk::End(true)]);
    all.map(|c| WriteFileRequest { chunk: Some(c) }).collect()
}

struct Env {
    root: tempfile::TempDir,
    sandbox: Arc<Unruly>,
    clock: Arc<ManualClock>,
    /// As the admin has it.
    svc: AgentdService,
    client: WorldServiceClient<Channel>,
    base: String,
    world: String,
    token: Option<FencingToken>,
}

impl Env {
    async fn new() -> Self {
        Self::with(|svc| svc).await
    }

    async fn with(change: impl FnOnce(AgentdService) -> AgentdService) -> Self {
        let root = tempfile::tempdir().unwrap();
        Self::on(root, |tree, sandbox, meta| {
            change(AgentdService::new(meta, tree, sandbox))
        })
        .await
    }

    /// A world of alice, whose client this is.
    async fn on(
        root: tempfile::TempDir,
        new: impl FnOnce(Arc<LocalDevTreeBackend>, Arc<Unruly>, MetaEngine) -> AgentdService,
    ) -> Self {
        let sandbox = Arc::new(Unruly::default());
        let clock = Arc::new(ManualClock::new(1_760_000_000_000));
        let tree = Arc::new(LocalDevTreeBackend::new(root.path().join("worlds")));
        let meta = recover(root.path(), clock.clone(), |_| {});
        let svc = new(tree, sandbox.clone(), meta);
        let channel = connect(&svc.bound_to("alice")).await;
        let tar = build_ustar_archive(&[("etc/hostname", b"x\n".as_slice())]);
        use import_tar_request::Chunk;
        let msgs = [Chunk::Header(ImportTarHeader::default()), Chunk::Data(tar)];
        let base = FrameServiceClient::new(channel.clone())
            .import_tar(tokio_stream::iter(
                msgs.map(|c| ImportTarRequest { chunk: Some(c) }),
            ))
            .await
            .unwrap()
            .into_inner()
            .frame
            .unwrap()
            .frame_id;
        let mut env = Self {
            root,
            sandbox,
            clock,
            svc,
            client: WorldServiceClient::new(channel),
            base,
            world: String::new(),
            token: None,
        };
        (env.world, env.token) = env.new_world().await;
        env
    }

    async fn new_world(&self) -> (String, Option<FencingToken>) {
        let req = CreateWorldRequest {
            base_frame_id: self.base.clone(),
            lease_ttl_ms: LEASE_MS,
            ..Default::default()
        };
        let world = self.client.clone().create_world(req).await.unwrap();
        let world = world.into_inner().world.unwrap();
        (world.world_id, world.fencing_token)
    }

    fn header(&self, path: &str) -> WriteFileHeader {
        WriteFileHeader {
            world_id: self.world.clone(),
            fencing_token: self.token,
            path: path.into(),
            ..Default::default()
        }
    }

    async fn send(&self, header: WriteFileHeader, data: &[u8]) -> Result<u64, Status> {
        let msgs = tokio_stream::iter(write_msgs(header, data));
        let r = self.client.clone().write_file(msgs).await?;
        Ok(r.into_inner().bytes_written)
    }

    async fn write(&self, path: &str, data: &[u8]) -> Result<u64, Status> {
        self.send(self.header(path), data).await
    }

    async fn unpack(&self, header: UnpackTarHeader, tar: Vec<u8>) -> Result<(u64, u64), Status> {
        use unpack_tar_request::Chunk;
        let msgs = [Chunk::Header(header), Chunk::Data(tar), Chunk::End(true)]
            .map(|c| UnpackTarRequest { chunk: Some(c) });
        let mut client = self.client.clone();
        let r = client.unpack_tar(tokio_stream::iter(msgs)).await?;
        let r = r.into_inner();
        Ok((r.entries, r.bytes))
    }

    fn read_request(&self, path: &str, offset: u64) -> ReadFileRequest {
        ReadFileRequest {
            world_id: self.world.clone(),
            path: path.into(),
            offset,
            ..Default::default()
        }
    }

    async fn read_at(&self, path: &str, offset: u64) -> Result<ReadFileResponse, Status> {
        let req = self.read_request(path, offset);
        let r = self.client.clone().read_file(req).await;
        r.map(tonic::Response::into_inner)
    }

    async fn read(&self, path: &str) -> Vec<u8> {
        self.read_at(path, 0).await.unwrap().data
    }

    async fn exec(&self, argv: &[&str], id: &str) -> Result<Option<ExecResult>, Status> {
        let req = ExecRequest {
            world_id: self.world.clone(),
            fencing_token: self.token,
            argv: argv.iter().map(|a| a.to_string()).collect(),
            idempotency_key: key("", id).filter(|_| !id.is_empty()),
            ..Default::default()
        };
        let mut events = self.client.clone().exec(req).await?.into_inner();
        while let Some(e) = events.message().await? {
            if let Some(exec_event::Event::Result(r)) = e.event {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    async fn take_over(&self) {
        let req = AcquireFenceRequest {
            world_id: self.world.clone(),
            ..Default::default()
        };
        self.client.clone().acquire_fence(req).await.unwrap();
    }

    async fn destroy(&self) {
        let req = DestroyWorldRequest {
            world_id: self.world.clone(),
            fencing_token: self.token,
            ..Default::default()
        };
        self.client.clone().destroy_world(req).await.unwrap();
    }

    async fn waits(&self, n: usize) {
        while self.sandbox.waiting() != n {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn start(&self, header: WriteFileHeader) -> Started {
        start(self.client.clone(), header)
    }
}

type Started = (
    mpsc::Sender<WriteFileRequest>,
    tokio::task::JoinHandle<Result<WriteFileResponse, Status>>,
);

/// An upload of which the header was sent, and what goes on with it.
fn start(mut client: WorldServiceClient<Channel>, header: WriteFileHeader) -> Started {
    let (tx, rx) = mpsc::channel(4);
    let header = write_msgs(header, b"").remove(0);
    tx.try_send(header).unwrap();
    let call = tokio::spawn(async move {
        let r = client.write_file(ReceiverStream::new(rx)).await;
        r.map(tonic::Response::into_inner)
    });
    (tx, call)
}

async fn data(to: &mpsc::Sender<WriteFileRequest>, data: Vec<u8>) {
    let chunk = Some(write_file_request::Chunk::Data(data));
    to.send(WriteFileRequest { chunk }).await.unwrap();
}

async fn end(to: mpsc::Sender<WriteFileRequest>) {
    let chunk = Some(write_file_request::Chunk::End(true));
    to.send(WriteFileRequest { chunk }).await.unwrap();
}

fn noise(len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    blake3::Hasher::new().finalize_xof().fill(&mut out);
    out
}

#[tokio::test]
async fn a_large_file_comes_back_as_it_was_sent() {
    let env = Env::new().await;
    for len in [0, 1, KIB_512, KIB_512 + 1, 20_000_000] {
        let sent = noise(len);
        assert_eq!(env.write("/f", &sent).await.unwrap(), len as u64);
        let mut back = Vec::new();
        loop {
            let r = env.read_at("/f", back.len() as u64).await.unwrap();
            assert_eq!(r.size, len as u64);
            assert!(r.eof || r.data.len() == KIB_512);
            back.extend(r.data);
            if r.eof {
                break;
            }
        }
        assert!(back == sent, "{len}");
    }
}

#[tokio::test]
async fn requests_that_make_no_sense_are_refused() {
    let env = Env::new().await;
    let long = format!("/{}", "x".repeat(4095));
    let mut errors = Vec::new();
    for path in ["", "f", "./f", "/a\0b", &long] {
        errors.push(env.write(path, b"").await.unwrap_err());
        errors.push(env.read_at(path, 0).await.unwrap_err());
        let list = ListDirectoryRequest {
            world_id: env.world.clone(),
            path: path.into(),
            ..Default::default()
        };
        errors.push(env.client.clone().list_directory(list).await.unwrap_err());
        let header = UnpackTarHeader {
            world_id: env.world.clone(),
            fencing_token: env.token,
            directory: path.into(),
            ..Default::default()
        };
        errors.push(env.unpack(header, vec![]).await.unwrap_err());
    }
    for path in ["/", "/d/", "/d/.", "/d/.."] {
        errors.push(env.write(path, b"").await.unwrap_err());
    }
    for header in [
        WriteFileHeader {
            create_parents: true,
            ..env.header("/a/../f")
        },
        WriteFileHeader {
            mode: 0o1000,
            ..env.header("/f")
        },
        WriteFileHeader {
            fencing_token: None,
            ..env.header("/f")
        },
    ] {
        errors.push(env.send(header, b"").await.unwrap_err());
    }
    let header = UnpackTarHeader {
        world_id: env.world.clone(),
        fencing_token: env.token,
        directory: "/a/..".into(),
        create_parents: true,
        ..Default::default()
    };
    errors.push(env.unpack(header, vec![]).await.unwrap_err());
    errors.push(env.read_at("/etc/hostname", 1 << 63).await.unwrap_err());
    let read = ReadFileRequest {
        length: KIB_512 as u32 + 1,
        ..env.read_request("/etc/hostname", 0)
    };
    errors.push(env.client.clone().read_file(read).await.unwrap_err());
    for (max_entries, after) in [(1001, vec![]), (0, vec![b'x'; 256])] {
        let list = ListDirectoryRequest {
            world_id: env.world.clone(),
            path: "/".into(),
            after,
            max_entries,
            ..Default::default()
        };
        errors.push(env.client.clone().list_directory(list).await.unwrap_err());
    }
    let header = || write_msgs(env.header("/f"), b"").remove(0);
    let no_header = write_msgs(env.header("/f"), b"x").remove(1);
    for msgs in [vec![], vec![no_header], vec![header(), header()]] {
        let r = env
            .client
            .clone()
            .write_file(tokio_stream::iter(msgs))
            .await;
        errors.push(r.unwrap_err());
    }
    for e in errors {
        assert_eq!(
            (e.code(), code(&e)),
            (Code::InvalidArgument, ErrorCode::InvalidArgument),
            "{e:?}"
        );
    }
    assert_eq!(env.sandbox.files.load(Ordering::SeqCst), 0);

    let e = env.read_at("/none", 0).await.unwrap_err();
    assert_eq!(
        (e.code(), code(&e)),
        (Code::NotFound, ErrorCode::FileNotFound)
    );
    let e = env.read_at("/etc", 0).await.unwrap_err();
    assert_eq!(
        (e.code(), code(&e)),
        (Code::FailedPrecondition, ErrorCode::FileRefused)
    );
}

#[tokio::test]
async fn a_directory_is_listed_page_by_page_and_a_tar_unpacked() {
    let env = Env::new().await;
    let tar = build_ustar_archive(&[("b", b"12".as_slice()), ("c/d", b"3"), ("a", b"")]);
    let header = UnpackTarHeader {
        world_id: env.world.clone(),
        fencing_token: env.token,
        directory: "/new/dir".into(),
        ..Default::default()
    };
    let e = env.unpack(header.clone(), tar.clone()).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::FileNotFound);
    let header = UnpackTarHeader {
        create_parents: true,
        ..header
    };
    assert_eq!(env.unpack(header, tar).await.unwrap(), (3, 3));
    let mut req = ListDirectoryRequest {
        world_id: env.world.clone(),
        path: "/new/dir".into(),
        max_entries: 2,
        ..Default::default()
    };
    let r = env
        .client
        .clone()
        .list_directory(req.clone())
        .await
        .unwrap()
        .into_inner();
    let seen: Vec<_> = r
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.kind(), e.size))
        .collect();
    assert_eq!(seen, [("a", FileKind::File, 0), ("b", FileKind::File, 2)]);
    assert_eq!(r.next, b"b");
    req.after = r.next;
    let r = env
        .client
        .clone()
        .list_directory(req)
        .await
        .unwrap()
        .into_inner();
    let seen: Vec<_> = r
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.kind()))
        .collect();
    assert_eq!((seen, r.next), (vec![("c", FileKind::Directory)], vec![]));
}

#[tokio::test]
async fn an_upload_is_done_once_per_key() {
    let env = Env::new().await;
    let keyed = |path: &str, id: &str| WriteFileHeader {
        idempotency_key: key("alice", id),
        ..env.header(path)
    };
    // An error is not remembered.
    let e = env.send(keyed("/d/f", "k"), b"one").await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::FileNotFound);
    env.exec(&["write-file", "d/x", "x"], "").await.unwrap();
    assert_eq!(env.send(keyed("/d/f", "k"), b"one").await.unwrap(), 3);
    env.write("/d/f", b"changed").await.unwrap();
    assert_eq!(env.send(keyed("/d/f", "k"), b"one").await.unwrap(), 3);
    assert_eq!(env.read("/d/f").await, b"changed");

    let other_mode = WriteFileHeader {
        mode: 0o600,
        ..keyed("/d/f", "k")
    };
    let unpack = UnpackTarHeader {
        world_id: env.world.clone(),
        fencing_token: env.token,
        directory: "/d/f".into(),
        idempotency_key: key("alice", "k"),
        ..Default::default()
    };
    for e in [
        env.send(keyed("/d/f", "k"), b"two").await.unwrap_err(),
        env.send(keyed("/d/g", "k"), b"one").await.unwrap_err(),
        env.send(other_mode, b"one").await.unwrap_err(),
        env.unpack(unpack, b"one".to_vec()).await.unwrap_err(),
        env.exec(&["echo"], "k").await.unwrap_err(),
    ] {
        assert_eq!(code(&e), ErrorCode::IdempotencyConflict, "{e:?}");
    }
    env.exec(&["echo"], "e").await.unwrap();
    let e = env.send(keyed("/d/f", "e"), b"").await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::IdempotencyConflict);

    // Two at once: the second waits for the first.
    let before = env.sandbox.files.load(Ordering::SeqCst);
    let first = env.start(keyed("/wait", "two"));
    let second = env.start(keyed("/wait", "two"));
    for (tx, _) in [&first, &second] {
        data(tx, b"x".to_vec()).await;
    }
    end(first.0).await;
    end(second.0).await;
    env.waits(1).await;
    env.sandbox.release();
    assert_eq!(first.1.await.unwrap().unwrap().bytes_written, 1);
    assert_eq!(second.1.await.unwrap().unwrap().bytes_written, 1);
    assert_eq!(env.sandbox.files.load(Ordering::SeqCst), before + 1);

    // Only as long as the world.
    assert!(env.svc.cached_exec_count() > 0);
    env.destroy().await;
    assert_eq!(env.svc.cached_exec_count(), 0);
}

/// What happens to a request while it waits for its world.
#[derive(Clone, Copy, Debug)]
enum Meanwhile {
    Expires,
    TakenOver,
    Destroyed,
}

impl Meanwhile {
    async fn happen(self, env: &Env) {
        match self {
            Self::Expires => {
                env.clock.advance(LEASE_MS + 1);
                assert_eq!(env.svc.reap_expired_worlds().unwrap(), []);
            }
            Self::TakenOver => env.take_over().await,
            Self::Destroyed => env.destroy().await,
        }
    }

    fn check<T: std::fmt::Debug>(self, r: Result<T, Status>, what: &str) {
        let expected = match self {
            Self::Expires => {
                assert!(r.is_ok(), "{what}: {r:?}");
                return;
            }
            Self::TakenOver => ErrorCode::FencedOut,
            Self::Destroyed => ErrorCode::WorldNotRunning,
        };
        assert_eq!(code(&r.unwrap_err()), expected, "{what}");
    }
}

#[tokio::test]
async fn a_request_that_waited_is_looked_at_again() {
    use Meanwhile::*;
    for what in [Expires, TakenOver, Destroyed] {
        for op in ["write", "unpack", "exec", "upload"] {
            let env = Arc::new(Env::new().await);
            if op == "upload" {
                let (tx, call) = env.start(env.header("/f"));
                data(&tx, vec![1; 10]).await;
                tokio::time::sleep(Duration::from_millis(30)).await;
                what.happen(&env).await;
                if matches!(what, Destroyed) {
                    // It does not wait for the rest.
                    let r = tokio::time::timeout(Duration::from_secs(5), call).await;
                    what.check(r.unwrap().unwrap(), op);
                    continue;
                }
                end(tx).await;
                what.check(call.await.unwrap(), op);
            } else {
                let e = env.clone();
                let call = tokio::spawn(async move {
                    match op {
                        "write" => e.write("/wait", b"1").await.map(|_| ()),
                        "exec" => e.exec(&["wait"], "").await.map(|_| ()),
                        _ => {
                            let header = UnpackTarHeader {
                                world_id: e.world.clone(),
                                fencing_token: e.token,
                                directory: "/wait".into(),
                                create_parents: true,
                                ..Default::default()
                            };
                            let tar = build_ustar_archive(&[("f", b"1".as_slice())]);
                            e.unpack(header, tar).await.map(|_| ())
                        }
                    }
                });
                env.waits(1).await;
                what.happen(&env).await;
                env.sandbox.release();
                what.check(call.await.unwrap(), op);
            }
            if matches!(what, Expires) {
                // Nothing new is let in, and nothing kept the world for longer.
                let e = env.write("/f", b"").await.unwrap_err();
                assert_eq!(code(&e), ErrorCode::WorldNotRunning);
                let e = env.read_at("/etc/hostname", 0).await.unwrap_err();
                assert_eq!(code(&e), ErrorCode::WorldNotRunning);
                assert_eq!(env.svc.reap_expired_worlds().unwrap().len(), 1);
            }
        }
    }
}

#[tokio::test]
async fn an_old_token_writes_nothing_but_reads_need_none() {
    let env = Env::new().await;
    env.take_over().await;
    let e = env.write("/f", b"").await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::FencedOut);
    assert_eq!(env.read("/etc/hostname").await, b"x\n");
}

#[tokio::test]
async fn an_upload_that_does_not_end_writes_nothing() {
    let env = Env::with(|svc| svc.with_owner_import_deadline(Duration::from_secs(1))).await;
    for len in [10, KIB_512 + 10] {
        let ((client, mut near), (mut far, server)) = (duplex(4096), duplex(4096));
        let relay = tokio::spawn(async move { copy_bidirectional(&mut near, &mut far).await });
        let channel = connect_over(&env.svc.bound_to("alice"), client, server).await;
        let (tx, call) = start(WorldServiceClient::new(channel), env.header("/f"));
        data(&tx, vec![1; len]).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        // The connection breaks.
        relay.abort();
        call.await.unwrap().unwrap_err();
        // The client cancels the call.
        let (tx, call) = env.start(env.header("/f"));
        data(&tx, vec![1; len]).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        call.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(env.sandbox.files.load(Ordering::SeqCst), 0, "{len}");
        drop(tx);
    }
    // One that is too slow, during which the world is free.
    let (tx, call) = env.start(env.header("/f"));
    data(&tx, vec![1; 10]).await;
    let started = Instant::now();
    let checkpoint = CheckpointRequest {
        world_id: env.world.clone(),
        fencing_token: env.token,
        perform_syncfs: true,
        ..Default::default()
    };
    env.client.clone().checkpoint(checkpoint).await.unwrap();
    assert!(!call.is_finished() || started.elapsed() > Duration::from_secs(1));
    let e = call.await.unwrap().unwrap_err();
    assert_eq!(e.code(), Code::DeadlineExceeded, "{e:?}");
    assert_eq!(env.sandbox.files.load(Ordering::SeqCst), 0);
    let e = env.read_at("/f", 0).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::FileNotFound);
}

/// The stream comes to its end, but nobody said that this was all: so it looks if a client that
/// uses Node cancels the call.
#[tokio::test]
async fn an_upload_without_an_end_does_nothing() {
    let env = Env::new().await;
    env.write("/f", b"old").await.unwrap();
    let files = env.sandbox.files.load(Ordering::SeqCst);
    let whole = write_msgs(env.header("/f"), b"new");
    let mut more = whole.clone();
    more.push(whole[1].clone());
    let not_the_end = WriteFileRequest {
        chunk: Some(write_file_request::Chunk::End(false)),
    };
    let without = [&whole[..2], &[not_the_end]].concat();
    for msgs in [&whole[..1], &whole[..2], &more, &without] {
        let msgs = tokio_stream::iter(msgs.to_vec());
        let e = env.client.clone().write_file(msgs).await.unwrap_err();
        assert_eq!(code(&e), ErrorCode::InvalidArgument, "{e:?}");
    }
    use unpack_tar_request::Chunk;
    let header = UnpackTarHeader {
        world_id: env.world.clone(),
        fencing_token: env.token,
        directory: "/".into(),
        ..Default::default()
    };
    let tar = build_ustar_archive(&[("f", b"new".as_slice())]);
    let msgs = [Chunk::Header(header), Chunk::Data(tar)];
    let msgs = msgs.map(|c| UnpackTarRequest { chunk: Some(c) });
    let r = env
        .client
        .clone()
        .unpack_tar(tokio_stream::iter(msgs))
        .await;
    let e = r.unwrap_err();
    assert_eq!(code(&e), ErrorCode::InvalidArgument, "{e:?}");
    assert_eq!(env.sandbox.files.load(Ordering::SeqCst), files);
    assert_eq!(env.read("/f").await, b"old");
}

/// Nor does an import of which everything was sent, but not that this was all.
#[tokio::test]
async fn an_import_that_is_cancelled_makes_no_frame() {
    let env = Env::new().await;
    let mut client = FrameServiceClient::new(connect(&env.svc.bound_to("bob")).await);
    let tar = build_ustar_archive(&[("f", b"1".as_slice())]);
    use import_tar_request::Chunk;
    let msgs = [Chunk::Header(ImportTarHeader::default()), Chunk::Data(tar)];
    let msgs = msgs.map(|c| ImportTarRequest { chunk: Some(c) });
    let mut other = client.clone();
    let call = tokio::spawn(async move {
        let msgs = tokio_stream::iter(msgs).chain(tokio_stream::pending());
        other.import_tar(msgs).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    call.abort();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let req = ListFramesRequest {
        include_non_committed: true,
        ..Default::default()
    };
    let frames = client.list_frames(req).await.unwrap().into_inner().frames;
    assert!(frames.is_empty(), "{frames:?}");
}

#[tokio::test]
async fn uploads_on_disk_are_counted() {
    let env = Env::new().await;
    let mut open = Vec::new();
    for i in 0..=MAX_SPOOLED_UPLOADS_PER_OWNER {
        let (tx, call) = env.start(env.header(&format!("/{i}")));
        data(&tx, vec![1; KIB_512]).await;
        data(&tx, vec![1; 1]).await;
        open.push((tx, call));
    }
    // One of them is too much, whichever came last.
    let refused = loop {
        tokio::time::sleep(Duration::from_millis(5)).await;
        if let Some(i) = open.iter().position(|(_, call)| call.is_finished()) {
            break open.swap_remove(i).1.await.unwrap().unwrap_err();
        }
    };
    assert_eq!(code(&refused), ErrorCode::ResourceExhausted, "{refused:?}");
    env.write("/small", &vec![1; KIB_512]).await.unwrap();
    for (tx, call) in open {
        end(tx).await;
        let r = call.await.unwrap().unwrap();
        assert_eq!(r.bytes_written, KIB_512 as u64 + 1);
    }
    env.write("/big", &vec![1; KIB_512 + 1]).await.unwrap();
}

#[tokio::test]
async fn an_upload_is_not_larger_than_an_import() {
    let root = tempfile::tempdir().unwrap();
    let env = Env::on(root, |tree, sandbox, meta| {
        AgentdService::with_max_import_bytes(meta, tree, sandbox, 4096)
    })
    .await;
    env.write("/f", &[1; 4096]).await.unwrap();
    let e = env.write("/f", &[1; 4097]).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
}

#[tokio::test]
async fn a_world_of_an_earlier_agentd_is_lost() {
    let env = Env::new().await;
    env.write("/f", b"1").await.unwrap();
    let Env {
        root,
        svc,
        client,
        world,
        token,
        clock,
        ..
    } = env;
    drop((svc, client));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let tree = Arc::new(LocalDevTreeBackend::new(root.path().join("worlds")));
    let svc = open_on(
        root.path(),
        tree,
        Arc::new(Unruly::default()),
        clock,
        |_| {},
    );
    let mut client = WorldServiceClient::new(connect(&svc.bound_to("alice")).await);
    let read = ReadFileRequest {
        world_id: world.clone(),
        path: "/f".into(),
        ..Default::default()
    };
    let e = client.read_file(read).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::WorldLost);
    for (id, expected) in [
        (None, ErrorCode::WorldLost),
        (key("", "k"), ErrorCode::OutcomeUnknown),
    ] {
        let header = WriteFileHeader {
            world_id: world.clone(),
            fencing_token: token,
            path: "/f".into(),
            idempotency_key: id,
            ..Default::default()
        };
        // Before the contents are sent.
        let (tx, rx) = mpsc::channel(4);
        tx.send(write_msgs(header, b"").remove(0)).await.unwrap();
        let e = client
            .write_file(ReceiverStream::new(rx))
            .await
            .unwrap_err();
        assert_eq!(code(&e), expected);
    }
}

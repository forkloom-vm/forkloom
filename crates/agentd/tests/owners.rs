//! Owners' sockets as the file system and a client see them (R-036 design §3.1–3.3).
#![cfg(target_os = "linux")]
#![allow(clippy::result_large_err)] // `tonic::Status`

mod common;

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentd::backend::build_ustar_archive;
use agentd::owners::{MAX_CONNECTIONS_PER_OWNER, OwnersFile, serve};
use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::system_service_client::SystemServiceClient;
use agentd::proto::world_service_client::WorldServiceClient;
use agentd::proto::*;
use agentd::service::AgentdService;
use agentd::service::limits::*;
use common::{Unruly, code, key, open_with};
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;
use tonic::transport::{Channel, Endpoint, Uri};

const RELOAD: Duration = Duration::from_millis(20);

struct Daemon {
    root: tempfile::TempDir,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
    sandbox: Arc<Unruly>,
    svc: Option<AgentdService>,
}

impl Daemon {
    /// A run directory with whatever `prepare` puts there before the daemon starts.
    async fn start(owners: &str, prepare: impl FnOnce(&Path)) -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("run")).unwrap();
        prepare(&root.path().join("run"));
        let mut d = Self {
            root,
            stop: None,
            task: None,
            sandbox: Arc::default(),
            svc: None,
        };
        d.write(owners);
        d.run().await;
        d
    }

    async fn run(&mut self) {
        let file = OwnersFile::load(&self.file()).unwrap();
        let svc = open_with(self.root.path(), self.sandbox.clone());
        self.svc = Some(svc.clone());
        let (stop, stopped) = oneshot::channel::<()>();
        let admin = self.admin();
        self.stop = Some(stop);
        self.task = Some(tokio::spawn(async move {
            serve(&admin, file, RELOAD, svc, async {
                let _ = stopped.await;
            })
            .await
        }));
        let admin = self.admin();
        until("the admin socket", || admin.exists()).await;
    }

    async fn stop(&mut self) {
        self.svc = None;
        let _ = self.stop.take().unwrap().send(());
        self.task.take().unwrap().await.unwrap().unwrap();
    }

    fn file(&self) -> PathBuf {
        self.root.path().join("owners.json")
    }

    /// As Kubernetes does it: the new file takes the place of the old one.
    fn write(&self, doc: &str) {
        let tmp = self.root.path().join("owners.new");
        fs::write(&tmp, doc).unwrap();
        fs::rename(&tmp, self.file()).unwrap();
    }

    fn admin(&self) -> PathBuf {
        self.root.path().join("run/agentd.sock")
    }

    fn dir(&self, owner: &str) -> PathBuf {
        self.root.path().join("run/owners").join(owner)
    }

    fn socket(&self, owner: &str) -> PathBuf {
        self.dir(owner).join("agentd.sock")
    }
}

impl Drop for Daemon {
    /// A test that failed must not wait for its commands for ever.
    fn drop(&mut self) {
        self.sandbox.release();
    }
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..500 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("waited in vain for {what}");
}

async fn connect(socket: impl Into<PathBuf>) -> Result<Channel, tonic::transport::Error> {
    let socket = socket.into();
    Endpoint::try_from("http://[::]:1")
        .unwrap()
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let socket = socket.clone();
            async move { UnixStream::connect(socket).await.map(TokioIo::new) }
        }))
        .await
}

async fn ping(c: &Channel) -> bool {
    SystemServiceClient::new(c.clone())
        .negotiate_version(NegotiateVersionRequest::default())
        .await
        .is_ok()
}

async fn answers(socket: impl Into<PathBuf>) -> bool {
    match connect(socket).await {
        Ok(c) => ping(&c).await,
        Err(_) => false,
    }
}

async fn list(socket: PathBuf, owner: &str) -> Result<ListFramesResponse, tonic::Status> {
    FrameServiceClient::new(connect(socket).await.unwrap())
        .list_frames(ListFramesRequest {
            owner: owner.into(),
            ..Default::default()
        })
        .await
        .map(tonic::Response::into_inner)
}

fn mode(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

#[tokio::test]
async fn a_socket_speaks_for_its_owner_only() {
    let d = Daemon::start(r#"{"owners":["alice","bob"]}"#, |_| {}).await;
    until("both sockets", || {
        d.socket("alice").exists() && d.socket("bob").exists()
    })
    .await;
    assert_eq!(mode(&d.root.path().join("run")), 0o700);
    assert_eq!(mode(&d.root.path().join("run/staging")), 0o700);
    assert_eq!(mode(&d.admin()), 0o600);
    assert_eq!(mode(&d.dir("bob")), 0o755);
    assert_eq!(mode(&d.socket("bob")), 0o666);

    list(d.socket("bob"), "").await.unwrap();
    list(d.socket("bob"), "bob").await.unwrap();
    let e = list(d.socket("bob"), "alice").await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::OwnerMismatch);
    list(d.admin(), "alice").await.unwrap();
}

#[tokio::test]
async fn owners_come_and_go_with_the_file() {
    let mut d = Daemon::start(r#"{"owners":["alice","bob"]}"#, |_| {}).await;
    until("bob's socket", || d.socket("bob").exists()).await;
    let alice = connect(d.socket("alice")).await.unwrap();
    let bob = connect(d.socket("bob")).await.unwrap();
    let mut idle = UnixStream::connect(d.socket("bob")).await.unwrap();
    // What a running container holds of its mount.
    let mounted = fs::File::open(d.dir("bob")).unwrap();

    d.write(r#"{"owners":["alice","bob","carol"]}"#);
    until("carol's socket", || d.socket("carol").exists()).await;
    assert!(answers(d.socket("carol")).await);

    for bad in [
        r#"{"owners":["alice""#,
        r#"{"owners":["alice","alice"]}"#,
        r#"{"owners":["alice","../bob"]}"#,
    ] {
        d.write(bad);
        tokio::time::sleep(RELOAD * 5).await;
        assert!(ping(&alice).await && ping(&bob).await, "{bad}");
        assert!(answers(d.socket("carol")).await, "{bad}");
    }
    fs::remove_file(d.file()).unwrap();
    tokio::time::sleep(RELOAD * 5).await;
    assert!(ping(&bob).await, "a missing file removes nobody");

    d.write(r#"{"owners":["alice","carol"]}"#);
    until("the end of bob's socket", || !d.socket("bob").exists()).await;
    assert!(d.dir("bob").is_dir());
    // The connections made before are closed, the one that never said anything too.
    let mut rest = Vec::new();
    let eof = tokio::io::AsyncReadExt::read_to_end(&mut idle, &mut rest);
    let _ = tokio::time::timeout(Duration::from_secs(5), eof)
        .await
        .expect("the idle connection stayed open");
    assert!(!ping(&bob).await);
    assert!(ping(&alice).await, "bob's end is not alice's");

    d.write(r#"{"owners":["alice","bob","carol"]}"#);
    until("bob's new socket", || d.socket("bob").exists()).await;
    let through_mount = format!("/proc/self/fd/{}/agentd.sock", mounted.as_raw_fd());
    assert!(answers(&through_mount).await, "the directory was replaced");

    d.stop().await;
    assert!(!d.admin().exists() && !d.socket("alice").exists() && !d.socket("bob").exists());
    d.run().await;
    until("bob's socket", || d.socket("bob").exists()).await;
    assert!(
        answers(&through_mount).await,
        "a restart replaced the directory"
    );
}

#[tokio::test]
async fn what_lies_in_the_place_of_a_socket() {
    let d = Daemon::start(
        r#"{"owners":["dir","file","link","linked","stale","swapped"]}"#,
        |run| {
            let owners = run.join("owners");
            for o in ["dir", "file", "link", "stale", "swapped"] {
                fs::create_dir_all(owners.join(o)).unwrap();
            }
            let victim = run.join("victim");
            fs::write(&victim, "v").unwrap();
            fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
            symlink(&victim, owners.join("link/agentd.sock")).unwrap();
            fs::write(owners.join("file/agentd.sock"), "x").unwrap();
            fs::create_dir(owners.join("dir/agentd.sock")).unwrap();
            fs::create_dir(run.join("elsewhere")).unwrap();
            symlink(run.join("elsewhere"), owners.join("linked")).unwrap();
            drop(std::os::unix::net::UnixListener::bind(
                owners.join("stale/agentd.sock"),
            ));
        },
    )
    .await;
    for o in ["file", "link", "stale", "swapped"] {
        assert!(answers(d.socket(o)).await, "{o}");
        let ty = fs::symlink_metadata(d.socket(o)).unwrap().file_type();
        assert!(ty.is_socket(), "{o}");
    }
    let victim = d.root.path().join("run/victim");
    assert_eq!(
        (mode(&victim), fs::read(&victim).unwrap()),
        (0o600, b"v".to_vec())
    );
    // A directory cannot be replaced: that owner waits, and gets its socket once it is gone.
    assert!(d.socket("dir").is_dir());
    fs::remove_dir(d.socket("dir")).unwrap();
    until("the socket in place of the directory", || {
        d.socket("dir").exists()
    })
    .await;
    assert!(answers(d.socket("dir")).await);
    // The directory of an owner is never looked for through a symlink.
    let elsewhere = d.root.path().join("run/elsewhere");
    assert_eq!(fs::read_dir(elsewhere).unwrap().count(), 0);

    // Only our own socket is deleted at the end.
    fs::remove_file(d.socket("swapped")).unwrap();
    fs::write(d.socket("swapped"), "mine").unwrap();
    let ino = fs::metadata(d.socket("swapped")).unwrap().ino();
    d.write(r#"{"owners":["file"]}"#);
    until("the end of the others", || !d.socket("stale").exists()).await;
    assert_eq!(fs::metadata(d.socket("swapped")).unwrap().ino(), ino);
}

#[tokio::test]
async fn one_owner_cannot_take_every_connection() {
    let d = Daemon::start(r#"{"owners":["alice","bob"]}"#, |_| {}).await;
    until("both sockets", || {
        d.socket("alice").exists() && d.socket("bob").exists()
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS_PER_OWNER {
        let c = connect(d.socket("bob")).await.unwrap();
        assert!(ping(&c).await);
        held.push(c);
    }
    assert!(!answers(d.socket("bob")).await);
    assert!(answers(d.socket("alice")).await);
    assert!(answers(d.admin()).await);
    held.pop();
    for _ in 0..100 {
        if answers(d.socket("bob")).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("a closed connection still counts");
}

/// Requests that are in progress until they are dropped: imports whose first message never comes.
async fn hold(socket: PathBuf, n: usize) -> (Channel, Vec<JoinHandle<()>>) {
    let c = connect(socket).await.unwrap();
    let held = (0..n)
        .map(|_| {
            let mut frames = FrameServiceClient::new(c.clone());
            tokio::spawn(async move {
                // Refused if `settles` has a request in progress just then.
                while frames.import_tar(tokio_stream::pending()).await.is_err() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        })
        .collect();
    (c, held)
}

async fn version(socket: PathBuf) -> Result<(), tonic::Status> {
    SystemServiceClient::new(connect(socket).await.unwrap())
        .negotiate_version(NegotiateVersionRequest::default())
        .await
        .map(|_| ())
}

/// Until `socket` answers as `ok` says.
async fn settles(socket: PathBuf, ok: bool) {
    let mut last = None;
    for _ in 0..300 {
        last = Some(version(socket.clone()).await);
        if last.as_ref().unwrap().is_ok() == ok {
            if let Err(e) = last.unwrap() {
                assert_eq!(code(&e), ErrorCode::ResourceExhausted);
            }
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{} still says {last:?}", socket.display());
}

#[tokio::test]
async fn requests_are_counted_before_they_are_read() {
    let d = Daemon::start(r#"{"owners":["a","b","c","d"]}"#, |_| {}).await;
    until("the sockets", || d.socket("d").exists()).await;
    let a = hold(d.socket("a"), MAX_REQUESTS_PER_OWNER).await;
    settles(d.socket("a"), false).await;
    settles(d.socket("b"), true).await;

    let b = hold(d.socket("b"), MAX_REQUESTS_PER_OWNER).await;
    let c = hold(d.socket("c"), MAX_REQUESTS_PER_OWNER).await;
    assert_eq!(MAX_REQUESTS, 3 * MAX_REQUESTS_PER_OWNER);
    settles(d.socket("d"), false).await;
    settles(d.admin(), true).await;

    drop(a.0);
    a.1.iter().for_each(JoinHandle::abort);
    settles(d.socket("a"), true).await;
    settles(d.socket("d"), true).await;
    settles(d.socket("b"), false).await;
    drop((b, c));
}

/// A world of `owner`, and a client of its socket.
async fn world(d: &Daemon, owner: &str) -> (WorldServiceClient<Channel>, ExecRequest) {
    let c = connect(d.socket(owner)).await.unwrap();
    let msgs = [
        import_tar_request::Chunk::Header(ImportTarHeader::default()),
        import_tar_request::Chunk::Data(build_ustar_archive(&[("f", b"x".as_slice())])),
    ]
    .map(|c| ImportTarRequest { chunk: Some(c) });
    let frame = FrameServiceClient::new(c.clone())
        .import_tar(tokio_stream::iter(msgs))
        .await
        .unwrap()
        .into_inner()
        .frame
        .unwrap();
    let mut worlds = WorldServiceClient::new(c);
    let w = worlds
        .create_world(CreateWorldRequest {
            base_frame_id: frame.frame_id,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap();
    let exec = ExecRequest {
        world_id: w.world_id,
        fencing_token: w.fencing_token,
        ..Default::default()
    };
    (worlds, exec)
}

fn argv(req: &ExecRequest, argv: &[&str]) -> ExecRequest {
    ExecRequest {
        argv: argv.iter().map(|&a| a.to_owned()).collect(),
        ..req.clone()
    }
}

async fn result(
    c: &mut WorldServiceClient<Channel>,
    req: ExecRequest,
) -> Result<ExecResult, tonic::Status> {
    let mut events = c.exec(req).await?.into_inner();
    loop {
        match events.message().await?.expect("a result").event.unwrap() {
            exec_event::Event::Result(r) => return Ok(r),
            exec_event::Event::Chunk(_) => {}
        }
    }
}

#[tokio::test]
async fn an_exec_counts_until_the_command_ends() {
    let d = Daemon::start(r#"{"owners":["a"]}"#, |_| {}).await;
    until("the socket", || d.socket("a").exists()).await;
    let (c, req) = world(&d, "a").await;
    let mut running = Vec::new();
    for _ in 0..MAX_REQUESTS_PER_OWNER {
        let (mut c, req) = (c.clone(), argv(&req, &["wait"]));
        running.push(tokio::spawn(async move { c.exec(req).await.map(drop) }));
    }
    until("the commands", || {
        d.sandbox.waiting() == MAX_REQUESTS_PER_OWNER
    })
    .await;
    // The client is gone, the commands are not.
    running.iter().for_each(JoinHandle::abort);
    drop((running, c));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let e = version(d.socket("a")).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    // Neither does it help to leave and come back.
    d.write(r#"{"owners":[]}"#);
    until("the end of the socket", || !d.socket("a").exists()).await;
    d.write(r#"{"owners":["a"]}"#);
    until("the socket", || d.socket("a").exists()).await;
    let e = version(d.socket("a")).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    d.sandbox.release();
    settles(d.socket("a"), true).await;
}

#[tokio::test]
async fn a_reply_nobody_reads_still_counts() {
    let d = Daemon::start(r#"{"owners":["a"]}"#, |_| {}).await;
    until("the socket", || d.socket("a").exists()).await;
    let (_, req) = world(&d, "a").await;
    let mut req = argv(&req, &["flood"]);
    req.max_output_bytes = MAX_EXEC_OUTPUT_BYTES as u32;
    let mut unread = Vec::new();
    for _ in 0..MAX_REQUESTS_PER_OWNER / 8 {
        let path = d.socket("a");
        let c = Endpoint::try_from("http://[::]:1")
            .unwrap()
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(65_535)
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let path = path.clone();
                async move { UnixStream::connect(path).await.map(TokioIo::new) }
            }))
            .await
            .unwrap();
        for _ in 0..8 {
            let mut c = WorldServiceClient::new(c.clone());
            unread.push(c.exec(req.clone()).await.unwrap());
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let e = version(d.socket("a")).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    drop(unread);
    settles(d.socket("a"), true).await;
}

#[tokio::test]
async fn messages_and_output_of_owners_are_bounded() {
    let d = Daemon::start(r#"{"owners":["a"]}"#, |_| {}).await;
    until("the socket", || d.socket("a").exists()).await;
    let (mut a, req) = world(&d, "a").await;
    let mut admin = WorldServiceClient::new(connect(d.admin()).await.unwrap());
    let by_admin = |r: &ExecRequest| ExecRequest {
        owner: "a".into(),
        ..r.clone()
    };

    let big = argv(&req, &["echo", &"x".repeat(MAX_REQUEST_MESSAGE_BYTES)]);
    let e = result(&mut a, big.clone()).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::OutOfRange, "{e:?}");
    result(&mut admin, by_admin(&big)).await.unwrap();

    let mut flood = argv(&req, &["flood"]);
    flood.max_output_bytes = MAX_EXEC_OUTPUT_BYTES as u32 + 1;
    let e = result(&mut a, flood.clone()).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::InvalidArgument);
    let r = result(&mut admin, by_admin(&flood)).await.unwrap();
    assert_eq!(
        r.stdout.unwrap().head.len(),
        1024 * 1024,
        "as the guest sent it"
    );

    flood.max_output_bytes = 1000;
    let r = result(&mut a, flood).await.unwrap();
    let (out, err) = (r.stdout.unwrap(), r.stderr.unwrap());
    assert!(out.head.len() + out.tail.len() <= 1000 && out.truncated);
    assert!(err.head.len() + err.tail.len() <= 1000 && err.truncated);
}

#[tokio::test]
async fn an_exec_whose_output_was_dropped_does_not_run_again() {
    let d = Daemon::start(r#"{"owners":["a","b"]}"#, |_| {}).await;
    until("the sockets", || d.socket("b").exists()).await;
    let (mut a, req) = world(&d, "a").await;
    let mut write = argv(&req, &["write-file", "made", "once"]);
    write.idempotency_key = key("", "first");
    result(&mut a, write.clone()).await.unwrap();
    assert!(
        result(&mut a, write.clone())
            .await
            .unwrap()
            .replayed_from_cache
    );

    let mut flood = argv(&req, &["flood"]);
    flood.max_output_bytes = MAX_EXEC_OUTPUT_BYTES as u32;
    for i in 0..MAX_CACHED_OUTPUT_PER_OWNER / MAX_EXEC_OUTPUT_BYTES {
        flood.idempotency_key = key("", &format!("flood-{i}"));
        result(&mut a, flood.clone()).await.unwrap();
    }
    let made = d.root.path().join("worlds");
    let made = fs::read_dir(made)
        .unwrap()
        .map(|e| e.unwrap().path().join("made"));
    let made = made.into_iter().find(|p| p.exists()).unwrap();
    fs::remove_file(&made).unwrap();
    let e = result(&mut a, write.clone()).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::OutcomeUnknown);
    assert!(!made.exists(), "it ran again");
    // Another command under the same key is still found out.
    write.argv[2] = "twice".into();
    let e = result(&mut a, write).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::IdempotencyConflict);
    assert!(result(&mut a, flood).await.unwrap().replayed_from_cache);
}

#[tokio::test(flavor = "multi_thread")]
async fn idempotency_locks_go_when_nobody_needs_them() {
    let d = Daemon::start(r#"{"owners":["a"]}"#, |_| {}).await;
    until("the socket", || d.socket("a").exists()).await;
    let (c, req) = world(&d, "a").await;
    let mut calls = tokio::task::JoinSet::new();
    for i in 0..60 {
        let (mut c, mut req) = (c.clone(), argv(&req, &["write-file", "n", "x"]));
        req.idempotency_key = key("", &format!("{}", i % 3));
        calls.spawn(async move { result(&mut c, req).await.unwrap().replayed_from_cache });
    }
    let replayed = calls.join_all().await.into_iter().filter(|r| *r).count();
    assert_eq!(replayed, 57, "a lock was given out twice");
    let svc = d.svc.as_ref().unwrap();
    until("the end of the locks", || svc.idem_lock_count() == 0).await;
}

/// An import that sent its header and then nothing more.
async fn stalled_import(
    socket: PathBuf,
) -> (
    mpsc::Sender<ImportTarRequest>,
    JoinHandle<Result<(), tonic::Status>>,
) {
    let (tx, rx) = mpsc::channel(4);
    let header = import_tar_request::Chunk::Header(ImportTarHeader {
        durability: FrameDurability::Durable as i32,
        ..Default::default()
    });
    let msg = ImportTarRequest {
        chunk: Some(header),
    };
    tx.send(msg).await.unwrap();
    let mut c = FrameServiceClient::new(connect(socket).await.unwrap());
    let call = async move { c.import_tar(ReceiverStream::new(rx)).await.map(drop) };
    (tx, tokio::spawn(call))
}

/// Try a small import until its outcome is as `wanted`.
async fn import_settles(socket: PathBuf, owner: &str, wanted: Result<(), ErrorCode>) {
    let mut c = FrameServiceClient::new(connect(socket).await.unwrap());
    let mut last = Ok(());
    for _ in 0..500 {
        let msgs = [
            import_tar_request::Chunk::Header(ImportTarHeader {
                owner: owner.into(),
                durability: FrameDurability::Durable as i32,
                ..Default::default()
            }),
            import_tar_request::Chunk::Data(build_ustar_archive(&[("f", b"x".as_slice())])),
        ]
        .map(|c| ImportTarRequest { chunk: Some(c) });
        last = c
            .import_tar(tokio_stream::iter(msgs))
            .await
            .map(drop)
            .map_err(|e| code(&e));
        if last == wanted {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("an import of {owner} ends with {last:?}, not {wanted:?}");
}

/// Two of the four imports that owners may run at once are the most one of them gets, and the
/// administrator needs none of them.
#[tokio::test]
async fn imports_that_stall_keep_nobody_else_out() {
    let d = Daemon::start(r#"{"owners":["a","b","c"]}"#, |_| {}).await;
    until("the sockets", || d.socket("c").exists()).await;
    let refused = Err(ErrorCode::ResourceExhausted);
    let mut of_a = Vec::new();
    for _ in 0..2 {
        of_a.push(stalled_import(d.socket("a")).await);
    }
    import_settles(d.socket("a"), "a", refused).await;
    import_settles(d.socket("b"), "b", Ok(())).await;

    let mut of_b = Vec::new();
    for _ in 0..2 {
        of_b.push(stalled_import(d.socket("b")).await);
    }
    import_settles(d.socket("c"), "c", refused).await;
    import_settles(d.admin(), "c", Ok(())).await;

    drop(of_a);
    import_settles(d.socket("c"), "c", Ok(())).await;
    for (tx, call) in of_b {
        assert!(!call.is_finished());
        drop(tx);
    }
}

#[tokio::test]
async fn an_owner_has_so_many_worlds_at_a_time() {
    let d = Daemon::start(r#"{"owners":["a","b"]}"#, |_| {}).await;
    until("the sockets", || d.socket("b").exists()).await;
    let (mut a, first) = world(&d, "a").await;
    let base = a
        .get_world(GetWorldRequest {
            world_id: first.world_id.clone(),
        })
        .await
        .unwrap()
        .into_inner()
        .world
        .unwrap()
        .base_frame_id;
    let create = |id: &str| CreateWorldRequest {
        base_frame_id: base.clone(),
        owner: "a".into(),
        idempotency_key: key("a", id),
        ..Default::default()
    };
    for i in 1..DEFAULT_MAX_WORLDS_PER_OWNER {
        a.create_world(create(&format!("w{i}"))).await.unwrap();
    }
    let e = a.create_world(create("more")).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    // Neither a repeated request, nor the administrator, nor another owner needs a place.
    a.create_world(create("w1")).await.unwrap();
    let mut admin = WorldServiceClient::new(connect(d.admin()).await.unwrap());
    admin.create_world(create("admin")).await.unwrap();
    world(&d, "b").await;

    a.destroy_world(DestroyWorldRequest {
        world_id: first.world_id,
        fencing_token: first.fencing_token,
        ..Default::default()
    })
    .await
    .unwrap();
    // The refused request may be sent again as it was.
    a.create_world(create("more")).await.unwrap();
    a.create_world(create("too many")).await.unwrap_err();
}

/// The reply of `export` as soon as it gets the permit.
async fn once_free<T>(mut export: impl AsyncFnMut() -> Result<tonic::Response<T>, Status>) -> T {
    for _ in 0..200 {
        if let Ok(r) = export().await {
            return r.into_inner();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the permit did not come back");
}

#[tokio::test]
async fn one_patch_at_a_time_until_it_was_read() {
    let d = Daemon::start(r#"{"owners":["a","b"]}"#, |_| {}).await;
    until("the sockets", || d.socket("b").exists()).await;
    let mut exports = Vec::new();
    for o in ["a", "b"] {
        let (mut c, req) = world(&d, o).await;
        let big = argv(&req, &["write-file", "big", &"x".repeat(900_000)]);
        result(&mut c, big).await.unwrap();
        let frame = c
            .checkpoint(CheckpointRequest {
                world_id: req.world_id,
                fencing_token: req.fencing_token,
                perform_syncfs: true,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .frame
            .unwrap();
        exports.push(ExportPatchRequest {
            target_frame_id: frame.frame_id,
            ..Default::default()
        });
    }
    // A raw connection, whose client never opens its window.
    let path = d.socket("a");
    let c = Endpoint::try_from("http://[::]:1")
        .unwrap()
        .initial_stream_window_size(65_535)
        .initial_connection_window_size(65_535)
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await
        .unwrap();
    let mut b = FrameServiceClient::new(connect(d.socket("b")).await.unwrap());
    let changes = |r: &ExportPatchRequest| ExportChangesRequest {
        target_frame_id: r.target_frame_id.clone(),
        ..Default::default()
    };
    // `ExportChanges` takes the same permit, and also until it was read.
    let mut a = FrameServiceClient::new(c.clone());
    let unread = a.export_changes(changes(&exports[0])).await.unwrap();
    let e = b.export_patch(exports[1].clone()).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    let e = b.export_changes(changes(&exports[1])).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    drop(unread);
    let mut read = once_free(async || b.export_changes(changes(&exports[1])).await).await;
    while read.message().await.unwrap().is_some() {}
    once_free(async || b.export_patch(exports[1].clone()).await).await;

    let mut grpc = tonic::client::Grpc::new(c);
    let unread = once_free(async || {
        grpc.ready().await.unwrap();
        grpc.server_streaming(
            tonic::Request::new(exports[0].clone()),
            "/forkloom.v1.FrameService/ExportPatch".parse().unwrap(),
            tonic::codec::ProstCodec::<ExportPatchRequest, ExportPatchResponse>::default(),
        )
        .await
    })
    .await;

    let e = b.export_patch(exports[1].clone()).await.unwrap_err();
    assert_eq!(code(&e), ErrorCode::ResourceExhausted);
    let mut admin = FrameServiceClient::new(connect(d.admin()).await.unwrap());
    admin.export_patch(exports[1].clone()).await.unwrap();
    drop((unread, grpc));
    once_free(async || b.export_patch(exports[1].clone()).await).await;
}

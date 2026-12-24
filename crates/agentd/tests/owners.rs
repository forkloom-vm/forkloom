//! Owners' sockets as the file system and a client see them (R-036 design §3.1–3.3).
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use agentd::owners::{MAX_CONNECTIONS_PER_OWNER, OwnersFile, serve};
use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::system_service_client::SystemServiceClient;
use agentd::proto::*;
use common::{code, open};
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint, Uri};

const RELOAD: Duration = Duration::from_millis(20);

struct Daemon {
    root: tempfile::TempDir,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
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
        };
        d.write(owners);
        d.run().await;
        d
    }

    async fn run(&mut self) {
        let file = OwnersFile::load(&self.file()).unwrap();
        let svc = open(self.root.path());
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

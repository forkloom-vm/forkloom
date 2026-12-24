//! One socket per owner (R-036 design §3.1–3.3).
//!
//! `<run dir>/owners/<owner>/agentd.sock` serves that owner alone, whatever a request says. Who
//! can reach the socket is decided by who can see the directory: the run directory is 0700, and a
//! container gets nothing but its owner's directory mounted. The socket itself is 0666, so that
//! programs in the container need not run as root.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as Cx, Poll};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use nix::fcntl::{AtFlags, renameat};
use nix::sys::stat::fstatat;
use nix::unistd::{UnlinkatFlags, unlinkat};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Server;
use tonic::transport::server::Connected;

use crate::proto::frame_service_server::FrameServiceServer;
use crate::proto::system_service_server::SystemServiceServer;
use crate::proto::world_service_server::WorldServiceServer;
use crate::service::AgentdService;
use crate::service::limits::MAX_REQUEST_MESSAGE_BYTES;
use crate::transport;

mod guard;
use guard::Guarded;

/// How often the owners file is read again.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(5);
/// Owners one `agentd` serves.
pub const MAX_OWNERS: usize = 64;
/// Connections of one owner; more are closed as they come.
pub const MAX_CONNECTIONS_PER_OWNER: usize = 16;
/// Connections of all owners together.
pub const MAX_CONNECTIONS: usize = 256;
const MAX_STREAMS_PER_CONNECTION: u32 = 64;
/// What a connection may send ahead of the handlers. Together the connections of all owners fill
/// 64 MiB with it.
const CONNECTION_WINDOW: u32 = 256 * 1024;
const STREAM_WINDOW: u32 = 128 * 1024;
/// [`MAX_OWNERS`] names of 63 bytes are far below it.
const MAX_FILE_BYTES: u64 = 64 * 1024;
const SOCKET_NAME: &str = "agentd.sock";
/// Pause after a failed `accept`, which is most likely out of file descriptors.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// The owners file, as last read.
#[derive(Debug)]
pub struct OwnersFile {
    path: PathBuf,
    raw: Vec<u8>,
    owners: BTreeSet<String>,
}

impl OwnersFile {
    /// Read the file for the first time. Later a bad file only keeps the last good one.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = read(path)?;
        let owners =
            parse(&raw).with_context(|| format!("owners file {} is invalid", path.display()))?;
        Ok(Self {
            path: path.to_owned(),
            raw,
            owners,
        })
    }

    /// Read it again; an error leaves the owners as they were.
    fn reload(&mut self) -> Result<()> {
        let raw = read(&self.path)?;
        if raw != self.raw {
            self.owners = parse(&raw)
                .with_context(|| format!("owners file {} is invalid", self.path.display()))?;
            self.raw = raw;
        }
        Ok(())
    }
}

/// Kubernetes replaces a mounted `ConfigMap` through symlinks, so they are followed.
fn read(path: &Path) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut raw))
        .with_context(|| format!("read owners file {}", path.display()))?;
    ensure!(
        raw.len() as u64 <= MAX_FILE_BYTES,
        "owners file {} is larger than {MAX_FILE_BYTES} bytes",
        path.display()
    );
    Ok(raw)
}

fn parse(raw: &[u8]) -> Result<BTreeSet<String>> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Doc {
        owners: Vec<String>,
    }
    let doc: Doc = serde_json::from_slice(raw)?;
    ensure!(
        doc.owners.len() <= MAX_OWNERS,
        "{} owners; at most {MAX_OWNERS} are allowed",
        doc.owners.len()
    );
    let mut out = BTreeSet::new();
    for name in doc.owners {
        ensure!(is_dns_label(&name), "{name:?} is not a DNS label");
        ensure!(!out.contains(&name), "{name:?} is listed twice");
        out.insert(name);
    }
    Ok(out)
}

/// What Kubernetes takes as the name of a namespace. No such name is a path of its own.
fn is_dns_label(s: &str) -> bool {
    let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let b = s.as_bytes();
    b.len() <= 63
        && b.first().copied().is_some_and(word)
        && b.last().copied().is_some_and(word)
        && b.iter().all(|&c| word(c) || c == b'-')
}

/// Serve the admin socket at `socket`, and next to it one socket for each owner of `file`, which
/// is read again every `reload`, until `shutdown` completes.
pub async fn serve<F>(
    socket: &Path,
    file: OwnersFile,
    reload: Duration,
    service: AgentdService,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    // First the admin socket: it is what finds another agentd running here.
    let listener = transport::bind_admin(socket)?;
    let run_dir = socket.parent().context("socket path has no parent")?;
    let mut sockets = Sockets::open(run_dir, file, service.clone())?;
    sockets.reconcile();
    let (stop, mut stopped) = oneshot::channel::<()>();
    let owners = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                () = tokio::time::sleep(reload) => sockets.reload(),
            }
        }
        // Dropped here: every owner's socket goes.
    });
    let served = transport::serve_admin(listener, socket, service, async move {
        shutdown.await;
        let _ = stop.send(());
    })
    .await;
    let _ = owners.await;
    served
}

struct Sockets {
    staging: PathBuf,
    owners_dir: PathBuf,
    file: OwnersFile,
    service: AgentdService,
    running: BTreeMap<String, OwnerSocket>,
    connections: Arc<Semaphore>,
    /// The last warning about the file (`None`) or an owner, so that each is printed once.
    warned: BTreeMap<Option<String>, String>,
}

impl Sockets {
    fn open(run_dir: &Path, file: OwnersFile, service: AgentdService) -> Result<Self> {
        let staging = run_dir.join("staging");
        let owners_dir = run_dir.join("owners");
        own_dir(&staging, 0o700)?;
        own_dir(&owners_dir, 0o755)?;
        Ok(Self {
            staging,
            owners_dir,
            file,
            service,
            running: BTreeMap::new(),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            warned: BTreeMap::new(),
        })
    }

    fn reload(&mut self) {
        let r = self.file.reload();
        self.report(None, r.err());
        self.reconcile();
    }

    /// Bring the sockets in line with the file. What fails is tried again next time.
    fn reconcile(&mut self) {
        let owners = self.file.owners.clone();
        self.warned
            .retain(|k, _| k.as_ref().is_none_or(|o| owners.contains(o)));
        self.running.retain(|owner, _| {
            let keep = owners.contains(owner);
            if !keep {
                eprintln!("agentd: owner {owner} was removed: its socket is closed");
            }
            keep
        });
        for owner in owners {
            if self.running.contains_key(&owner) {
                continue;
            }
            let r = self.start(&owner);
            let failed = match r {
                Ok(s) => {
                    eprintln!("agentd: serving owner {owner}");
                    self.running.insert(owner.clone(), s);
                    None
                }
                Err(e) => Some(e),
            };
            self.report(Some(owner), failed);
        }
    }

    fn start(&self, owner: &str) -> Result<OwnerSocket> {
        let all = self.connections.clone();
        OwnerSocket::start(&self.staging, &self.owners_dir, owner, &self.service, all)
    }

    fn report(&mut self, what: Option<String>, failed: Option<anyhow::Error>) {
        let Some(e) = failed else {
            self.warned.remove(&what);
            return;
        };
        let msg = format!("{e:#}");
        if self.warned.get(&what) != Some(&msg) {
            match &what {
                None => eprintln!("agentd: warning: the owners stay as they were: {msg}"),
                Some(o) => eprintln!("agentd: warning: owner {o} has no socket: {msg}"),
            }
            self.warned.insert(what, msg);
        }
    }
}

/// Create `path` or take over the one that is there: a container that mounted it before a restart
/// still holds that very directory.
fn own_dir(path: &Path, mode: u32) -> Result<File> {
    let what = || format!("directory {}", path.display());
    match fs::create_dir(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e).with_context(what),
        _ => {}
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .with_context(what)?;
    let me = aos_sandbox::linux_sys::current_euid_egid().0;
    let uid = dir.metadata().with_context(what)?.uid();
    ensure!(uid == me, "{} belongs to uid {uid}, not to {me}", what());
    dir.set_permissions(fs::Permissions::from_mode(mode))
        .with_context(what)?;
    Ok(dir)
}

/// The socket of one owner. Dropping it closes the socket and every connection made through it.
struct OwnerSocket {
    dir: File,
    /// Device and inode of the socket file.
    id: (u64, u64),
    _open: watch::Sender<()>,
}

impl OwnerSocket {
    fn start(
        staging: &Path,
        owners: &Path,
        owner: &str,
        service: &AgentdService,
        connections: Arc<Semaphore>,
    ) -> Result<Self> {
        let dir = own_dir(&owners.join(owner), 0o755)?;
        let tmp = staging.join(owner);
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("remove {}", tmp.display()));
            }
            _ => {}
        }
        let listener =
            UnixListener::bind(&tmp).with_context(|| format!("bind {}", tmp.display()))?;
        // Nobody else gets into `staging`, so this is the socket and no symlink. Where it goes,
        // the owner may have put anything: a rename replaces it without following it.
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o666))
            .with_context(|| format!("chmod 0666 {}", tmp.display()))?;
        let md = fs::symlink_metadata(&tmp)?;
        renameat(None, &tmp, Some(dir.as_raw_fd()), SOCKET_NAME)
            .with_context(|| format!("put {SOCKET_NAME} into the directory of {owner}"))?;
        let (open, closed) = watch::channel(());
        tokio::spawn(run(listener, service.bound_to(owner), connections, closed));
        Ok(Self {
            dir,
            id: (md.dev(), md.ino()),
            _open: open,
        })
    }
}

impl Drop for OwnerSocket {
    fn drop(&mut self) {
        let fd = Some(self.dir.as_raw_fd());
        let ours = fstatat(fd, SOCKET_NAME, AtFlags::AT_SYMLINK_NOFOLLOW)
            .is_ok_and(|st| (st.st_dev, st.st_ino) == self.id);
        if ours {
            let _ = unlinkat(fd, SOCKET_NAME, UnlinkatFlags::NoRemoveDir);
        }
    }
}

/// Accept for one owner until `closed` loses its sender.
async fn run(
    listener: UnixListener,
    service: AgentdService,
    all: Arc<Semaphore>,
    mut closed: watch::Receiver<()>,
) {
    let (tx, rx) = mpsc::channel::<io::Result<OwnerIo>>(1);
    let server = Server::builder()
        .initial_connection_window_size(CONNECTION_WINDOW)
        .initial_stream_window_size(STREAM_WINDOW)
        .max_concurrent_streams(MAX_STREAMS_PER_CONNECTION)
        .add_service(Guarded::new(service.clone(), |s| {
            SystemServiceServer::new(s).max_decoding_message_size(MAX_REQUEST_MESSAGE_BYTES)
        }))
        .add_service(Guarded::new(service.clone(), |s| {
            FrameServiceServer::new(s).max_decoding_message_size(MAX_REQUEST_MESSAGE_BYTES)
        }))
        .add_service(Guarded::new(service, |s| {
            WorldServiceServer::new(s).max_decoding_message_size(MAX_REQUEST_MESSAGE_BYTES)
        }))
        .serve_with_incoming(ReceiverStream::new(rx));
    let own = Arc::new(Semaphore::new(MAX_CONNECTIONS_PER_OWNER));
    let gone = closed.clone();
    let accept = async move {
        loop {
            match listener.accept().await {
                Ok((io, _)) => {
                    // Over the limit it is dropped, which closes it.
                    if let Ok(own) = own.clone().try_acquire_owned()
                        && let Ok(all) = all.clone().try_acquire_owned()
                    {
                        let io = OwnerIo::new(io, gone.clone(), [own, all]);
                        if tx.send(Ok(io)).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("agentd: warning: accept on an owner's socket failed: {e}");
                    tokio::time::sleep(ACCEPT_RETRY).await;
                }
            }
        }
    };
    tokio::select! {
        _ = closed.changed() => {}
        r = server => {
            if let Err(e) = r {
                eprintln!("agentd: warning: an owner's server failed: {e}");
            }
        }
        () = accept => {}
    }
}

/// A connection that ends with its owner. tonic gives every connection a task of its own, which
/// outlives the server that accepted it.
struct OwnerIo {
    io: UnixStream,
    gone: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    _permits: [OwnedSemaphorePermit; 2],
}

impl OwnerIo {
    fn new(
        io: UnixStream,
        mut closed: watch::Receiver<()>,
        permits: [OwnedSemaphorePermit; 2],
    ) -> Self {
        Self {
            io,
            gone: Some(Box::pin(async move {
                let _ = closed.changed().await;
            })),
            _permits: permits,
        }
    }

    fn check(&mut self, cx: &mut Cx<'_>) -> io::Result<()> {
        if let Some(gone) = &mut self.gone
            && gone.as_mut().poll(cx).is_pending()
        {
            return Ok(());
        }
        self.gone = None;
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "the owner was removed",
        ))
    }
}

impl Connected for OwnerIo {
    type ConnectInfo = ();
    fn connect_info(&self) {}
}

impl AsyncRead for OwnerIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Cx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for OwnerIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Cx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owners_are_dns_labels_named_once() {
        let ok = |s: &str| parse(s.as_bytes()).unwrap().into_iter().collect::<Vec<_>>();
        assert_eq!(ok(r#"{"owners":[]}"#), Vec::<String>::new());
        assert_eq!(ok(r#"{"owners":["b","a-1","0"]}"#), ["0", "a-1", "b"]);
        let longest = "a".repeat(63);
        assert_eq!(ok(&format!(r#"{{"owners":["{longest}"]}}"#)), [longest]);

        let long = "a".repeat(64);
        for bad in [
            "", ".", "..", "a/b", "/a", "A", "-a", "a-", "a.b", "a b", "a_b", "é", "a\\u0000",
            &long,
        ] {
            let doc = format!(r#"{{"owners":["{bad}"]}}"#);
            assert!(parse(doc.as_bytes()).is_err(), "{bad:?}");
        }
        for bad in [
            "",
            "{}",
            "[]",
            r#"["a"]"#,
            r#"{"owners":["a","a"]}"#,
            r#"{"owners":["a"],"owner":["b"]}"#,
            r#"{"owners":["a"]} x"#,
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
        let many = |n: usize| {
            let names: Vec<String> = (0..n).map(|i| format!("o{i}")).collect();
            serde_json::to_vec(&serde_json::json!({ "owners": names })).unwrap()
        };
        assert_eq!(parse(&many(MAX_OWNERS)).unwrap().len(), MAX_OWNERS);
        assert!(parse(&many(MAX_OWNERS + 1)).is_err());
    }
}

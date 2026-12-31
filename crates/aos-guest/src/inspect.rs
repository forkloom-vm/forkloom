//! Inspector mode (`aos-guest --inspect`, R-020 design §五): mount the base and target disks,
//! walk both trees and stream their differences to the host.
//!
//! The comparison follows the host's `aos_store::patch` (`scan_tree` plus
//! `export_patch_between_roots`): leaves are regular files and symlinks, directories are only
//! descended, and other file types, non-UTF-8 names and non-UTF-8 symlink targets are errors.
//! A file changed when its size, contents or executable bit (`mode & 0o111 != 0`) differ; a
//! symlink when its target text differs. Symlinks are never followed.
//!
//! Frames, in order: one `InspectDevices` (before any mount); the base's leaves in
//! `InspectBase` batches (none for an empty base), all sent before the target is mounted;
//! `InspectChange`s, each `File` followed by its full-size `InspectData` chunks; then
//! `InspectDone` or `InspectError`. The guest stops early at the host's limits, but the host
//! does not rely on it.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::codec::{CodecError, FrameCodec};
use crate::linux_sys;
use crate::protocol::{
    AgentState, ErrorCode, GuestRequest, GuestResponse, InspectBaseEntry, InspectChangeKind,
    InspectStage, MAX_INSPECT_CHUNK_BYTES, PROTOCOL_VERSION, RequestEnvelope, ResponseEnvelope,
};

/// Linux `PATH_MAX` counts the terminating NUL: relative paths of this many bytes or more are
/// not entered or reported.
const PATH_LIMIT: usize = 4096;
/// Longest symlink target accepted (the host's `MAX_PATH_BYTES`).
const MAX_TARGET_BYTES: usize = 4096;
/// JSON budget of one `InspectBase` frame, far below the 4 MiB frame limit.
const BASE_BATCH_JSON_BYTES: usize = 1 << 20;
/// Buffer of the content comparison.
const COMPARE_CHUNK: usize = 64 << 10;

/// The block devices and mounts of one inspection; tests supply plain directories.
pub trait InspectEnv {
    /// Sizes in bytes of the base and target devices, read before anything is mounted.
    fn device_bytes(&mut self) -> io::Result<(u64, u64)>;
    /// Mount the base disk and return its root.
    fn mount_base(&mut self) -> io::Result<PathBuf>;
    /// Mount the target disk and return its root.
    fn mount_target(&mut self) -> io::Result<PathBuf>;
}

/// The Inspector VM: `vda` is the base disk, `vdb` the target.
#[derive(Debug, Default)]
pub struct VirtioEnv;

impl InspectEnv for VirtioEnv {
    fn device_bytes(&mut self) -> io::Result<(u64, u64)> {
        Ok((block_device_bytes("vda")?, block_device_bytes("vdb")?))
    }

    fn mount_base(&mut self) -> io::Result<PathBuf> {
        linux_sys::mount_ext4_readonly("/dev/vda", linux_sys::INSPECT_BASE_MOUNT)?;
        Ok(PathBuf::from(linux_sys::INSPECT_BASE_MOUNT))
    }

    fn mount_target(&mut self) -> io::Result<PathBuf> {
        linux_sys::mount_ext4_readonly("/dev/vdb", linux_sys::INSPECT_TARGET_MOUNT)?;
        Ok(PathBuf::from(linux_sys::INSPECT_TARGET_MOUNT))
    }
}

/// `/sys/block/<name>/size` (512-byte sectors) in bytes.
fn block_device_bytes(name: &str) -> io::Result<u64> {
    let text = std::fs::read_to_string(format!("/sys/block/{name}/size"))?;
    let sectors: u64 = text
        .trim()
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    sectors
        .checked_mul(512)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "device size overflows"))
}

/// Two directories standing in for the mounted disks (tests and host-side equivalence checks).
#[derive(Debug, Clone)]
pub struct DirEnv {
    /// Root of the base tree.
    pub base: PathBuf,
    /// Root of the target tree.
    pub target: PathBuf,
    /// What [`InspectEnv::device_bytes`] reports.
    pub sizes: (u64, u64),
}

impl InspectEnv for DirEnv {
    fn device_bytes(&mut self) -> io::Result<(u64, u64)> {
        Ok(self.sizes)
    }

    fn mount_base(&mut self) -> io::Result<PathBuf> {
        Ok(self.base.clone())
    }

    fn mount_target(&mut self) -> io::Result<PathBuf> {
        Ok(self.target.clone())
    }
}

/// The limits of one inspection, as the `Inspect` request gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectLimits {
    /// Most changes.
    pub max_changes: u64,
    /// Most bytes of file contents, change paths and symlink targets together.
    pub max_bytes: u64,
    /// Most leaves in either tree.
    pub max_base_entries: u64,
    /// Bytes per `InspectData`, `1..=`[`MAX_INSPECT_CHUNK_BYTES`].
    pub chunk_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Leaf {
    File { size: u64, executable: bool },
    Symlink { target: String },
}

struct Tree {
    root: OwnedFd,
    leaves: BTreeMap<String, Leaf>,
}

/// Why [`run_inspect`] stopped early.
enum Stop {
    /// The inspection failed; reported to the host as `InspectError`.
    Fail {
        stage: InspectStage,
        errno: Option<i32>,
        message: String,
    },
    /// Sending a frame failed; the connection is gone.
    Emit(io::Error),
}

fn fail(stage: InspectStage, message: impl Into<String>) -> Stop {
    Stop::Fail {
        stage,
        errno: None,
        message: message.into(),
    }
}

fn fail_mount(stage: InspectStage, what: &str, e: &io::Error) -> Stop {
    Stop::Fail {
        stage,
        errno: Some(e.raw_os_error().unwrap_or(libc::EIO)),
        message: format!("{what}: {e}"),
    }
}

/// `ENAMETOOLONG` is a limit; anything else a walk error.
fn fail_walk(rel: &str, what: &str, e: &io::Error) -> Stop {
    let stage = if e.raw_os_error() == Some(libc::ENAMETOOLONG) {
        InspectStage::Limit
    } else {
        InspectStage::Walk
    };
    fail(stage, format!("{what} {rel:?}: {e}"))
}

/// Run one inspection, sending every frame through `emit`. Failures of the inspection itself
/// are sent as `InspectError`; only `emit`'s own error is returned.
pub fn run_inspect(
    env: &mut dyn InspectEnv,
    limits: InspectLimits,
    emit: &mut dyn FnMut(GuestResponse) -> io::Result<()>,
) -> io::Result<()> {
    match inspect(env, limits, emit) {
        Ok(()) => Ok(()),
        Err(Stop::Emit(e)) => Err(e),
        Err(Stop::Fail {
            stage,
            errno,
            message,
        }) => emit(GuestResponse::InspectError {
            stage,
            errno,
            message,
        }),
    }
}

fn inspect(
    env: &mut dyn InspectEnv,
    limits: InspectLimits,
    emit: &mut dyn FnMut(GuestResponse) -> io::Result<()>,
) -> Result<(), Stop> {
    let mut send = |r: GuestResponse| emit(r).map_err(Stop::Emit);
    let (base_bytes, target_bytes) = env
        .device_bytes()
        .map_err(|e| fail_mount(InspectStage::MountBase, "reading the device sizes", &e))?;
    send(GuestResponse::InspectDevices {
        base_bytes,
        target_bytes,
    })?;

    let base_root = env
        .mount_base()
        .map_err(|e| fail_mount(InspectStage::MountBase, "mounting the base disk", &e))?;
    let base = walk(&base_root, limits.max_base_entries)?;
    let mut batch = Vec::new();
    let mut batch_json = 0usize;
    for (path, leaf) in &base.leaves {
        let entry = InspectBaseEntry {
            path: path.clone(),
            symlink: matches!(leaf, Leaf::Symlink { .. }),
        };
        let n = serde_json::to_vec(&entry)
            .map_or(usize::MAX, |v| v.len())
            .saturating_add(1);
        if !batch.is_empty() && batch_json + n > BASE_BATCH_JSON_BYTES {
            send(GuestResponse::InspectBase {
                entries: std::mem::take(&mut batch),
            })?;
            batch_json = 0;
        }
        batch_json += n;
        batch.push(entry);
    }
    if !batch.is_empty() {
        send(GuestResponse::InspectBase { entries: batch })?;
    }

    let target_root = env
        .mount_target()
        .map_err(|e| fail_mount(InspectStage::MountTarget, "mounting the target disk", &e))?;
    let target = walk(&target_root, limits.max_base_entries)?;

    let mut changes = 0u64;
    let mut charged = 0u64;
    let mut data_bytes = 0u64;
    let mut count = |path: &str, extra: u64| -> Result<(), Stop> {
        changes += 1;
        charged = charged
            .saturating_add(path.len() as u64)
            .saturating_add(extra);
        if changes > limits.max_changes {
            return Err(fail(
                InspectStage::Limit,
                format!("more than {} changes", limits.max_changes),
            ));
        }
        if charged > limits.max_bytes {
            return Err(fail(
                InspectStage::Limit,
                format!("more than {} bytes", limits.max_bytes),
            ));
        }
        Ok(())
    };
    for path in base.leaves.keys() {
        if !target.leaves.contains_key(path) {
            count(path, 0)?;
            send(GuestResponse::InspectChange {
                path: path.clone(),
                change: InspectChangeKind::Remove,
            })?;
        }
    }
    for (path, leaf) in &target.leaves {
        let old = base.leaves.get(path);
        let modified = old.is_some();
        match leaf {
            Leaf::Symlink { target: link } => {
                if old == Some(leaf) {
                    continue;
                }
                count(path, link.len() as u64)?;
                send(GuestResponse::InspectChange {
                    path: path.clone(),
                    change: InspectChangeKind::Symlink {
                        target: link.clone(),
                        modified,
                    },
                })?;
            }
            Leaf::File { size, executable } => {
                if old == Some(leaf) && same_contents(&base, &target, path, *size)? {
                    continue;
                }
                count(path, *size)?;
                send(GuestResponse::InspectChange {
                    path: path.clone(),
                    change: InspectChangeKind::File {
                        executable: *executable,
                        size: *size,
                        modified,
                    },
                })?;
                send_contents(&target, path, *size, limits.chunk_bytes, &mut send)?;
                data_bytes += size;
            }
        }
    }
    send(GuestResponse::InspectDone {
        changes,
        bytes: data_bytes,
    })
}

/// Walk the tree under `root` without following symlinks: an explicit stack of relative
/// directory paths, each directory opened from the root fd and closed once listed.
fn walk(root: &Path, max_entries: u64) -> Result<Tree, Stop> {
    let root_fd = linux_sys::open_dir_nofollow(root).map_err(|e| {
        fail(
            InspectStage::Walk,
            format!("opening {}: {e}", root.display()),
        )
    })?;
    let mut leaves = BTreeMap::new();
    let mut stack = vec![String::new()];
    while let Some(rel) = stack.pop() {
        let at = if rel.is_empty() { "." } else { rel.as_str() };
        let dir = linux_sys::openat2_beneath(&root_fd, at, libc::O_RDONLY | libc::O_DIRECTORY)
            .map_err(|e| fail_walk(&rel, "opening directory", &e))?;
        let names = linux_sys::read_dir_names(&dir).map_err(|e| fail_walk(&rel, "listing", &e))?;
        for raw in names {
            let Some(name) = raw.to_str() else {
                return Err(fail(
                    InspectStage::Walk,
                    format!("non-UTF-8 filename in {rel:?}: {}", raw.to_string_lossy()),
                ));
            };
            let child = if rel.is_empty() {
                name.to_owned()
            } else {
                format!("{rel}/{name}")
            };
            if child.len() >= PATH_LIMIT {
                return Err(fail(
                    InspectStage::Limit,
                    format!("a path in {rel:?} is longer than {} bytes", PATH_LIMIT - 1),
                ));
            }
            let st = linux_sys::lstat_at(&dir, &raw).map_err(|e| fail_walk(&child, "lstat", &e))?;
            match st.st_mode & libc::S_IFMT {
                libc::S_IFDIR => stack.push(child),
                libc::S_IFREG => {
                    let leaf = Leaf::File {
                        size: u64::try_from(st.st_size).unwrap_or(0),
                        executable: st.st_mode & 0o111 != 0,
                    };
                    leaves.insert(child, leaf);
                }
                libc::S_IFLNK => {
                    let raw_target = linux_sys::readlink_at(&dir, &raw, MAX_TARGET_BYTES + 1)
                        .map_err(|e| fail_walk(&child, "readlinkat", &e))?;
                    if raw_target.len() > MAX_TARGET_BYTES {
                        return Err(fail(
                            InspectStage::Limit,
                            format!(
                                "symlink target of {child:?} is longer than {MAX_TARGET_BYTES} bytes"
                            ),
                        ));
                    }
                    let Ok(target) = String::from_utf8(raw_target) else {
                        return Err(fail(
                            InspectStage::Walk,
                            format!("non-UTF-8 symlink target: {child:?}"),
                        ));
                    };
                    leaves.insert(child, Leaf::Symlink { target });
                }
                other => {
                    return Err(fail(
                        InspectStage::Walk,
                        format!("unsupported special file type (mode=0o{other:o}): {child:?}"),
                    ));
                }
            }
            if leaves.len() as u64 > max_entries {
                return Err(fail(
                    InspectStage::Limit,
                    format!("more than {max_entries} leaves in a tree"),
                ));
            }
        }
    }
    Ok(Tree {
        root: root_fd,
        leaves,
    })
}

fn open_leaf(tree: &Tree, path: &str) -> Result<File, Stop> {
    linux_sys::openat2_beneath(&tree.root, path, libc::O_RDONLY)
        .map(File::from)
        .map_err(|e| fail(InspectStage::Read, format!("opening {path:?}: {e}")))
}

/// Read until `buf` is full or EOF; returns the bytes read.
fn read_full(f: &mut File, buf: &mut [u8], path: &str) -> Result<usize, Stop> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(fail(InspectStage::Read, format!("reading {path:?}: {e}"))),
        }
    }
    Ok(n)
}

/// Exactly `size` bytes must be readable, then EOF.
fn expect_eof(f: &mut File, path: &str, size: u64) -> Result<(), Stop> {
    if read_full(f, &mut [0u8; 1], path)? != 0 {
        return Err(fail(
            InspectStage::Read,
            format!("{path:?} is longer than its size {size}"),
        ));
    }
    Ok(())
}

fn short(path: &str, size: u64) -> Stop {
    fail(
        InspectStage::Read,
        format!("{path:?} is shorter than its size {size}"),
    )
}

/// Whether the files at `path` (both `size` bytes) have the same contents.
fn same_contents(base: &Tree, target: &Tree, path: &str, size: u64) -> Result<bool, Stop> {
    let (mut a, mut b) = (open_leaf(base, path)?, open_leaf(target, path)?);
    let (mut ba, mut bb) = (vec![0u8; COMPARE_CHUNK], vec![0u8; COMPARE_CHUNK]);
    let mut left = size;
    while left > 0 {
        let want = usize::try_from(left.min(COMPARE_CHUNK as u64)).unwrap_or(COMPARE_CHUNK);
        if read_full(&mut a, &mut ba[..want], path)? != want
            || read_full(&mut b, &mut bb[..want], path)? != want
        {
            return Err(short(path, size));
        }
        if ba[..want] != bb[..want] {
            return Ok(false);
        }
        left -= want as u64;
    }
    expect_eof(&mut a, path, size)?;
    expect_eof(&mut b, path, size)?;
    Ok(true)
}

/// Send the `size` bytes of the target file at `path` in chunks of exactly `chunk` bytes (the
/// last one shorter).
fn send_contents(
    target: &Tree,
    path: &str,
    size: u64,
    chunk: u64,
    send: &mut dyn FnMut(GuestResponse) -> Result<(), Stop>,
) -> Result<(), Stop> {
    let mut f = open_leaf(target, path)?;
    let mut buf = vec![0u8; usize::try_from(chunk.min(size)).unwrap_or(0)];
    let mut left = size;
    while left > 0 {
        let want = usize::try_from(left.min(chunk)).unwrap_or(buf.len());
        if read_full(&mut f, &mut buf[..want], path)? != want {
            return Err(short(path, size));
        }
        send(GuestResponse::InspectData {
            data: buf[..want].to_vec().into(),
        })?;
        left -= want as u64;
    }
    expect_eof(&mut f, path, size)
}

/// One Inspector VM's request state across host connections: one `Inspect` per VM.
#[derive(Debug)]
pub struct InspectSession {
    started_at: Instant,
    inspected: bool,
}

impl Default for InspectSession {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            inspected: false,
        }
    }
}

/// Serve one host connection in inspect mode until clean EOF: `Ping` (state `Ready`) and a
/// single `Inspect`; every other request gets `InvalidRequest`.
pub fn serve_inspect_connection<R: Read, W: Write>(
    codec: &FrameCodec,
    reader: &mut R,
    writer: &mut W,
    env: &mut dyn InspectEnv,
    session: &mut InspectSession,
) -> Result<(), CodecError> {
    while let Some(req) = codec.read_frame::<R, RequestEnvelope>(reader)? {
        let req_id = req.req_id;
        let mut reply =
            |payload| codec.write_frame(writer, &ResponseEnvelope::new(req_id, payload));
        let refuse = |code: ErrorCode, message: String| GuestResponse::Error { code, message };
        if req.protocol_version != PROTOCOL_VERSION {
            reply(refuse(
                ErrorCode::UnsupportedProtocolVersion,
                format!(
                    "unsupported protocol_version {}, expected {PROTOCOL_VERSION}",
                    req.protocol_version
                ),
            ))?;
            continue;
        }
        match req.payload {
            GuestRequest::Ping { nonce } => reply(GuestResponse::Pong {
                features: 0,
                nonce,
                state: AgentState::Ready,
                uptime_ms: u64::try_from(session.started_at.elapsed().as_millis())
                    .unwrap_or(u64::MAX),
                pid: std::process::id(),
                epoch_generation: 0,
            })?,
            GuestRequest::Inspect {
                max_changes,
                max_bytes,
                max_base_entries,
                chunk_bytes,
            } => {
                if session.inspected {
                    reply(refuse(
                        ErrorCode::InvalidStateTransition,
                        "this VM has already inspected".into(),
                    ))?;
                    continue;
                }
                if !(1..=MAX_INSPECT_CHUNK_BYTES).contains(&chunk_bytes) {
                    reply(refuse(
                        ErrorCode::InvalidRequest,
                        format!("chunk_bytes must be 1..={MAX_INSPECT_CHUNK_BYTES}"),
                    ))?;
                    continue;
                }
                session.inspected = true;
                let limits = InspectLimits {
                    max_changes,
                    max_bytes,
                    max_base_entries,
                    chunk_bytes,
                };
                let mut emit = |r| {
                    reply(r).map_err(|e| match e {
                        CodecError::Io(e) => e,
                        other => io::Error::other(other.to_string()),
                    })
                };
                run_inspect(env, limits, &mut emit)?;
            }
            _ => reply(refuse(
                ErrorCode::InvalidRequest,
                "an Inspector VM serves only Ping and Inspect".into(),
            ))?,
        }
    }
    Ok(())
}

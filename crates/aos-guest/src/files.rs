//! Files in and out of a running world (R-049 design, D1 and D2).
//!
//! Paths are resolved here, in the world, with the rights that its commands have. Symlinks are
//! followed and cannot leave the root; the magic links of `/proc` are not, because for this
//! process they lead to its own files.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt::Display;
use std::fs::{File, Metadata, Permissions};
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::time::{Duration, Instant};

use crate::linux_sys::{self, RESOLVE_NO_MAGICLINKS};
use crate::protocol::{BytesPayload, DirEntry, ErrorCode, FileKind};
use crate::server::{BackendError, FileChunk, Listing, Pieces};

/// Permissions of a directory nobody gave any for.
pub(crate) const NEW_DIR_MODE: u32 = 0o755;
const NEW_FILE_MODE: u32 = 0o644;
/// Links followed to where a file is written, as many as the kernel follows.
const MAX_LINKS: usize = 40;
/// `PATH_MAX`, with the NUL.
pub(crate) const PATH_MAX: usize = 4096;
/// How often a path is tried whose directories somebody keeps renaming.
const RETRIES: usize = 100;
const LIST_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn fail(e: &io::Error, what: impl Display) -> BackendError {
    let code = match e.raw_os_error() {
        Some(libc::ENOENT) => ErrorCode::FileNotFound,
        Some(libc::ENOSPC | libc::EDQUOT) => ErrorCode::NoSpace,
        Some(
            libc::EACCES
            | libc::EPERM
            | libc::EROFS
            | libc::ENOTDIR
            | libc::EISDIR
            | libc::EEXIST
            | libc::EBUSY
            | libc::ETXTBSY
            | libc::ELOOP
            | libc::EXDEV
            | libc::EMLINK
            | libc::ENXIO
            | libc::ENAMETOOLONG
            | libc::EAGAIN,
        ) => ErrorCode::FileRefused,
        _ => ErrorCode::Internal,
    };
    BackendError::new(code, format!("{what}: {e}"))
}

/// The beginning of a path, for an error: the host reads only so much of one.
pub(crate) fn shown(path: &[u8]) -> String {
    let start = String::from_utf8_lossy(&path[..path.len().min(200)]);
    let more = if path.len() > 200 { "..." } else { "" };
    format!("{start:?}{more}")
}

pub(crate) fn refuse<T>(what: impl Display) -> Result<T, BackendError> {
    Err(BackendError::new(ErrorCode::FileRefused, what.to_string()))
}

/// [`linux_sys::openat2`], again when a rename got in the way of a `..`.
pub(crate) fn open_at(
    dir: Option<&OwnedFd>,
    path: &[u8],
    flags: libc::c_int,
    resolve: u64,
) -> io::Result<OwnedFd> {
    let mut tries = 0;
    loop {
        match linux_sys::openat2(dir, path, flags, 0, resolve) {
            Err(e) if e.raw_os_error() == Some(libc::EAGAIN) && tries < RETRIES => tries += 1,
            r => return r,
        }
    }
}

fn open(dir: Option<&OwnedFd>, path: &[u8], flags: libc::c_int) -> io::Result<OwnedFd> {
    open_at(dir, path, flags, RESOLVE_NO_MAGICLINKS)
}

/// What `/proc/self` shows is this agent, not the world.
fn not_proc(fd: &OwnedFd, path: &str) -> Result<(), BackendError> {
    if linux_sys::is_on_procfs(fd).map_err(|e| fail(&e, shown(path.as_bytes())))? {
        return refuse(format_args!(
            "{} is in /proc; use Exec",
            shown(path.as_bytes())
        ));
    }
    Ok(())
}

fn permissions(m: &Metadata) -> u32 {
    m.mode() & 0o7777
}

pub fn read_file(path: &str, offset: u64, len: usize) -> Result<FileChunk, BackendError> {
    let at = |e: io::Error| fail(&e, shown(path.as_bytes()));
    let check = |fd: OwnedFd| -> Result<(File, Metadata), BackendError> {
        not_proc(&fd, path)?;
        let file = File::from(fd);
        let meta = file.metadata().map_err(at)?;
        if meta.is_dir() {
            return refuse(format_args!("{} is a directory", shown(path.as_bytes())));
        }
        if !meta.is_file() {
            return refuse(format_args!(
                "{} is not a regular file",
                shown(path.as_bytes())
            ));
        }
        Ok((file, meta))
    };
    // Looked at first, because opening a device does something. Then again: it may be another now.
    check(open(None, path.as_bytes(), libc::O_PATH).map_err(at)?)?;
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY;
    let (file, meta) = check(open(None, path.as_bytes(), flags).map_err(at)?)?;

    // The kernel reads nothing that would end beyond `i64::MAX`.
    let left = i64::MAX.unsigned_abs().saturating_sub(offset);
    let mut data = vec![0; len.min(usize::try_from(left).unwrap_or(usize::MAX))];
    let mut n = 0;
    while n < data.len() {
        match file.read_at(&mut data[n..], offset + n as u64) {
            Ok(0) => break,
            Ok(m) => n += m,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(at(e)),
        }
    }
    data.truncate(n);
    Ok(FileChunk {
        eof: n < len,
        data,
        size: meta.len(),
        mode: permissions(&meta),
        ctime_ns: meta
            .ctime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.ctime_nsec()),
    })
}

pub fn list_directory(path: &str, after: &[u8], max: usize) -> Result<Listing, BackendError> {
    let deadline = Instant::now() + LIST_TIMEOUT;
    let at = |e: io::Error| fail(&e, shown(path.as_bytes()));
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK;
    let dir = open(None, path.as_bytes(), flags).map_err(at)?;
    not_proc(&dir, path)?;

    // The least names of all: what this takes does not depend on the size of the directory.
    let mut names = BTreeSet::new();
    let mut has_more = false;
    let mut seen = 0u32;
    linux_sys::for_each_dir_name(&dir, |name| {
        seen = seen.wrapping_add(1);
        if seen.is_multiple_of(1024) && Instant::now() >= deadline {
            return Err(io::Error::other(
                "the directory is too large to be read in time",
            ));
        }
        if name > after && (names.len() < max || names.last().is_some_and(|l: &Vec<u8>| name < l)) {
            names.insert(name.to_vec());
            if names.len() > max {
                names.pop_last();
                has_more = true;
            }
        } else if name > after && !names.contains(name) {
            has_more = true;
        }
        Ok(())
    })
    .map_err(at)?;

    let mut entries = Vec::with_capacity(names.len());
    for name in names {
        let (kind, size, mode) = match linux_sys::lstat_at(&dir, OsStr::from_bytes(&name)) {
            Ok(st) => (
                match st.st_mode & libc::S_IFMT {
                    libc::S_IFREG => FileKind::File,
                    libc::S_IFDIR => FileKind::Directory,
                    libc::S_IFLNK => FileKind::Symlink,
                    _ => FileKind::Other,
                },
                u64::try_from(st.st_size).unwrap_or(0),
                st.st_mode & 0o7777,
            ),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => (FileKind::Gone, 0, 0),
            Err(e) => return Err(at(e)),
        };
        entries.push(DirEntry {
            name: BytesPayload::new(name),
            kind,
            size,
            mode,
        });
    }
    Ok(Listing { entries, has_more })
}

/// `path` as the directory something is in and its name there. `None` if it names nothing by
/// itself: `/`, `..`, or with a slash at the end.
fn split(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let start = path.iter().rposition(|b| *b == b'/').map_or(0, |i| i + 1);
    let (dir, name) = path.split_at(start);
    (!matches!(name, b"" | b"." | b"..")).then_some((dir, name))
}

/// Open the directory `path`. With `create`, those of the directories written in it that are
/// missing are made; there is no `..` in it then.
pub(crate) fn open_dir(path: &[u8], create: bool) -> io::Result<OwnedFd> {
    let flags = libc::O_PATH | libc::O_DIRECTORY;
    match open(None, path, flags) {
        Err(e) if create && e.raw_os_error() == Some(libc::ENOENT) => {}
        r => return r,
    }
    let mut dir = open(None, b"/", flags)?;
    for name in path.split(|b| *b == b'/') {
        if matches!(name, b"" | b".") {
            continue;
        }
        dir = match open(Some(&dir), name, flags) {
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                // A link that leads nowhere is there, and `make_dir` finds it.
                make_dir(&dir, name, NEW_DIR_MODE)?
                    .map_or_else(|| open(Some(&dir), name, flags), |f| Ok(OwnedFd::from(f)))?
            }
            r => r?,
        };
    }
    Ok(dir)
}

/// Make a directory with exactly these permissions; `None` if there is something at its place.
pub(crate) fn make_dir(parent: &OwnedFd, name: &[u8], mode: u32) -> io::Result<Option<File>> {
    match linux_sys::mkdir_at(parent, name, 0o700) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => return Ok(None),
        r => r?,
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let dir = File::from(open(Some(parent), name, flags)?);
    dir.set_permissions(Permissions::from_mode(mode))?;
    Ok(Some(dir))
}

/// A file next to the one it is to replace. Without [`Self::replace`] it goes again.
struct Temporary<'a> {
    dir: &'a OwnedFd,
    name: String,
    file: File,
    renamed: bool,
}

impl<'a> Temporary<'a> {
    fn new(dir: &'a OwnedFd) -> io::Result<Self> {
        let name = format!(".aos-{}.tmp", linux_sys::random_hex()?);
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
        let fd = linux_sys::openat2(
            Some(dir),
            name.as_bytes(),
            flags,
            0o600,
            RESOLVE_NO_MAGICLINKS,
        )?;
        Ok(Self {
            dir,
            name,
            file: fd.into(),
            renamed: false,
        })
    }

    fn replace(mut self, name: &[u8]) -> io::Result<()> {
        linux_sys::rename_at(self.dir, self.name.as_bytes(), name)?;
        self.renamed = true;
        Ok(())
    }
}

impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        if !self.renamed {
            let _ = linux_sys::unlink_at(self.dir, self.name.as_bytes());
        }
    }
}

pub fn write_file(
    path: &str,
    mode: u32,
    create_parents: bool,
    data: &mut Pieces<'_>,
) -> Result<u64, BackendError> {
    let at = |e: io::Error| fail(&e, shown(path.as_bytes()));
    let nameless = || {
        refuse(format_args!(
            "{} does not lead to the name of a file",
            shown(path.as_bytes())
        ))
    };
    let Some((parent, name)) = split(path.as_bytes()) else {
        return nameless();
    };
    let mut dir = open_dir(parent, create_parents).map_err(at)?;
    let mut name = name.to_vec();
    // To where the links at the end lead, so that the links stay.
    let mut links = 0;
    let old_mode = loop {
        not_proc(&dir, path)?;
        let st = match linux_sys::lstat_at(&dir, OsStr::from_bytes(&name)) {
            Ok(st) => st,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break NEW_FILE_MODE,
            Err(e) => return Err(at(e)),
        };
        match st.st_mode & libc::S_IFMT {
            libc::S_IFREG => break st.st_mode & 0o777,
            libc::S_IFLNK if links < MAX_LINKS => links += 1,
            libc::S_IFLNK => {
                return refuse(format_args!("{}: too many links", shown(path.as_bytes())));
            }
            libc::S_IFDIR => {
                return refuse(format_args!("{} is a directory", shown(path.as_bytes())));
            }
            _ => {
                return refuse(format_args!(
                    "{} is not a regular file",
                    shown(path.as_bytes())
                ));
            }
        }
        let target =
            linux_sys::readlink_at(&dir, OsStr::from_bytes(&name), PATH_MAX).map_err(at)?;
        let Some((parent, next)) = split(&target) else {
            return nameless();
        };
        if !parent.is_empty() {
            let flags = libc::O_PATH | libc::O_DIRECTORY;
            dir = open(Some(&dir), parent, flags).map_err(at)?;
        }
        name = next.to_vec();
    };

    let mut tmp = Temporary::new(&dir).map_err(at)?;
    let mut bytes = 0;
    while let Some(piece) =
        data().map_err(|e| BackendError::new(ErrorCode::Internal, e.to_string()))?
    {
        tmp.file.write_all(&piece).map_err(at)?;
        bytes += piece.len() as u64;
    }
    let mode = if mode == 0 { old_mode } else { mode };
    tmp.file
        .set_permissions(Permissions::from_mode(mode))
        .map_err(at)?;
    tmp.replace(&name).map_err(at)?;
    Ok(bytes)
}

#[cfg(test)]
#[path = "files_tests.rs"]
pub(crate) mod tests;

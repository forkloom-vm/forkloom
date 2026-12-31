//! Unpacking a tar into a directory of the world (R-049 design, D5).
//!
//! Every path of the archive, that of a hard link's source too, is resolved below the directory:
//! links that stay in it are followed, and nothing outside it is written or linked to. What is
//! already unpacked when an error comes up stays there.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fmt::Display;
use std::fs::{File, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tar::{Archive, EntryType, Header};

use crate::files::{NEW_DIR_MODE, PATH_MAX, fail, make_dir, open_at, open_dir, refuse, shown};
use crate::linux_sys::{self, RESOLVE_BENEATH, RESOLVE_NO_MAGICLINKS};
use crate::protocol::ErrorCode;
use crate::server::{BackendError, Pieces, Unpacked};

/// Longest PAX header or GNU long name of an entry. Global headers are skipped unread.
const MAX_EXTENSION_BYTES: u64 = 64 * 1024;
/// What the directories that get their permissions at the end may take to remember.
const MAX_LATER_BYTES: usize = 16 * 1024 * 1024;
const COPY_BYTES: usize = 64 * 1024;

fn invalid(what: impl Display) -> BackendError {
    BackendError::new(ErrorCode::InvalidArchive, format!("the tar: {what}"))
}

/// What the host sends, as a stream.
struct Source<'a, 'b> {
    next: &'a mut Pieces<'b>,
    piece: Vec<u8>,
    used: usize,
}

impl Read for Source<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.used == self.piece.len() {
            self.used = 0;
            self.piece = (self.next)()?.unwrap_or_default();
        }
        let n = buf.len().min(self.piece.len() - self.used);
        buf[..n].copy_from_slice(&self.piece[self.used..self.used + n]);
        self.used += n;
        Ok(n)
    }
}

/// What the extension headers before an entry say about it.
#[derive(Default)]
struct Extended {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    mtime: Option<SystemTime>,
}

impl Extended {
    fn pax(&mut self, text: &[u8]) -> Result<(), BackendError> {
        for item in tar::PaxExtensions::new(text) {
            let item = item.map_err(|e| invalid(format_args!("a PAX header: {e}")))?;
            let value = item.value_bytes();
            match item.key_bytes() {
                b"path" => self.path = Some(value.to_vec()),
                b"linkpath" => self.link = Some(value.to_vec()),
                b"size" => {
                    let n = item.value().ok().and_then(|v| v.parse().ok());
                    self.size = Some(n.ok_or_else(|| invalid("a PAX size is not a number"))?);
                }
                b"mtime" => {
                    let t = item.value().ok().and_then(pax_time);
                    self.mtime = Some(t.ok_or_else(|| invalid("a PAX mtime is not a time"))?);
                }
                key if key.starts_with(b"GNU.sparse.") => {
                    return Err(invalid("sparse files are not supported"));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Seconds since 1970, with a fraction or without.
fn pax_time(text: &str) -> Option<SystemTime> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos: u32 = format!("{fraction:0<9.9}").parse().ok()?;
    let nanos = Duration::from_nanos(u64::from(nanos));
    let whole_seconds = seconds(whole.parse().ok()?)?;
    if whole.starts_with('-') {
        whole_seconds.checked_sub(nanos)
    } else {
        whole_seconds.checked_add(nanos)
    }
}

fn seconds(n: i64) -> Option<SystemTime> {
    let d = Duration::from_secs(n.unsigned_abs());
    if n < 0 {
        UNIX_EPOCH.checked_sub(d)
    } else {
        UNIX_EPOCH.checked_add(d)
    }
}

/// A path below the directory, without `.` and doubled slashes; empty for the directory itself.
fn normal(path: &[u8], what: &str) -> Result<Vec<u8>, BackendError> {
    if path.is_empty() || path.starts_with(b"/") || path.contains(&0) || path.len() >= PATH_MAX {
        return Err(invalid(format_args!(
            "{what} {} is empty, absolute, too long or not a path",
            shown(path)
        )));
    }
    let mut out = Vec::with_capacity(path.len());
    for name in path.split(|b| *b == b'/') {
        match name {
            b"" | b"." => {}
            b".." => {
                return Err(invalid(format_args!("{what} {} has a ..", shown(path))));
            }
            _ => {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(name);
            }
        }
    }
    Ok(out)
}

/// `path`, which is [`normal`] and not empty, as its directory and its name there.
fn split(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|b| *b == b'/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (b"", path),
    }
}

/// A directory of this archive that has more permissions than it is to have in the end.
struct Later {
    path: Vec<u8>,
    mode: u32,
    id: (u64, u64),
}

struct Unpacker {
    root: OwnedFd,
    later: Vec<Later>,
    later_bytes: usize,
    done: Unpacked,
}

impl Unpacker {
    fn open(&self, path: &[u8], flags: libc::c_int) -> io::Result<OwnedFd> {
        let path = if path.is_empty() { b"." } else { path };
        let resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
        open_at(Some(&self.root), path, flags, resolve)
    }

    /// Open the directory `path`, making what is missing of it.
    fn parent(&self, path: &[u8]) -> io::Result<OwnedFd> {
        let flags = libc::O_PATH | libc::O_DIRECTORY;
        match self.open(path, flags) {
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            r => return r,
        }
        let mut dir = self.open(b"", flags)?;
        let ends = path.iter().enumerate().filter(|(_, b)| **b == b'/');
        for end in ends.map(|(i, _)| i).chain([path.len()]) {
            // From the root each time: what a link on the way may lead to is decided from there.
            dir = match self.open(&path[..end], flags) {
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                    let made = make_dir(&dir, split(&path[..end]).1, NEW_DIR_MODE)?;
                    // There is something: a link that leads nowhere.
                    made.ok_or(e)?.into()
                }
                r => r?,
            };
        }
        Ok(dir)
    }

    /// Make room for an entry that is not a directory.
    fn clear(&self, dir: &OwnedFd, name: &[u8], at: &str) -> Result<(), BackendError> {
        match linux_sys::unlink_at(dir, name) {
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EISDIR) => {
                refuse(format_args!("{at} is a directory already"))
            }
            r => r.map_err(|e| fail(&e, at)),
        }
    }

    fn directory(&mut self, path: Vec<u8>, mode: u32, at: &str) -> Result<(), BackendError> {
        if path.is_empty() {
            return Ok(());
        }
        let failed = |e: io::Error| fail(&e, at);
        let (parent, name) = split(&path);
        let parent = self.parent(parent).map_err(failed)?;
        // Until the end the agent has to get into it and to open it.
        let Some(dir) = make_dir(&parent, name, mode | 0o700).map_err(failed)? else {
            // What is there stays as it is, if it is a directory below the root.
            let flags = libc::O_PATH | libc::O_DIRECTORY;
            return self.open(&path, flags).map(drop).map_err(failed);
        };
        if mode & 0o700 != 0o700 {
            let meta = dir.metadata().map_err(failed)?;
            self.later_bytes += path.len() + size_of::<Later>();
            // Remembered even if it is too much: it was made.
            self.later.push(Later {
                path,
                mode,
                id: (meta.dev(), meta.ino()),
            });
            if self.later_bytes > MAX_LATER_BYTES {
                return refuse("the tar has too many directories that their owner cannot use");
            }
        }
        Ok(())
    }

    fn file(
        &mut self,
        path: &[u8],
        mode: u32,
        mtime: SystemTime,
        size: u64,
        data: &mut dyn Read,
        at: &str,
    ) -> Result<(), BackendError> {
        let failed = |e: io::Error| fail(&e, at);
        let (parent, name) = split(path);
        let parent = self.parent(parent).map_err(failed)?;
        self.clear(&parent, name, at)?;
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
        let file = linux_sys::openat2(Some(&parent), name, flags, 0o600, RESOLVE_NO_MAGICLINKS);
        let mut file = File::from(file.map_err(failed)?);
        let mut buf = vec![0; COPY_BYTES];
        let mut left = size;
        while left > 0 {
            let most = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            let n = match data.read(&mut buf[..most]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => r.map_err(invalid)?,
            };
            if n == 0 {
                return Err(invalid(format_args!("it ends within {at}")));
            }
            file.write_all(&buf[..n]).map_err(failed)?;
            left -= n as u64;
            self.done.bytes += n as u64;
        }
        file.set_modified(mtime).map_err(failed)?;
        file.set_permissions(Permissions::from_mode(mode))
            .map_err(failed)
    }

    fn symlink(&self, path: &[u8], target: &[u8], at: &str) -> Result<(), BackendError> {
        if target.is_empty() || target.contains(&0) || target.len() >= PATH_MAX {
            return Err(invalid(format_args!("{at} has no usable target")));
        }
        let (parent, name) = split(path);
        let parent = self.parent(parent).map_err(|e| fail(&e, at))?;
        self.clear(&parent, name, at)?;
        linux_sys::symlink_at(target, &parent, name).map_err(|e| fail(&e, at))
    }

    fn hard_link(&self, path: &[u8], source: &[u8], at: &str) -> Result<(), BackendError> {
        let source = normal(source, "the link target")?;
        if source.is_empty() {
            return Err(invalid(format_args!("{at} links to a directory")));
        }
        let from = |e: io::Error| fail(&e, format_args!("{at}: what it links to"));
        // First what it links to: that may be the file it is to replace.
        let (source_dir, source_name) = split(&source);
        let flags = libc::O_PATH | libc::O_DIRECTORY;
        let source_dir = self.open(source_dir, flags).map_err(from)?;
        let old = linux_sys::lstat_at(&source_dir, OsStr::from_bytes(source_name)).map_err(from)?;
        if old.st_mode & libc::S_IFMT != libc::S_IFREG {
            return refuse(format_args!("{at} links to what is not a regular file"));
        }
        let (parent, name) = split(path);
        let parent = self.parent(parent).map_err(|e| fail(&e, at))?;
        if let Ok(new) = linux_sys::lstat_at(&parent, OsStr::from_bytes(name))
            && (new.st_dev, new.st_ino) == (old.st_dev, old.st_ino)
        {
            return Ok(());
        }
        self.clear(&parent, name, at)?;
        linux_sys::link_at((&source_dir, source_name), (&parent, name)).map_err(|e| fail(&e, at))
    }

    /// Give the directories the permissions that they are to have, the last one made first: what
    /// is in another one was made after it. All are tried; the first error is returned.
    fn restore(&mut self) -> Result<(), BackendError> {
        let mut first = Ok(());
        while let Some(d) = self.later.pop() {
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
            let r = self.open(&d.path, flags).map(File::from).and_then(|dir| {
                let meta = dir.metadata()?;
                if (meta.dev(), meta.ino()) != d.id {
                    return Err(io::Error::from_raw_os_error(libc::EBUSY));
                }
                dir.set_permissions(Permissions::from_mode(d.mode))
            });
            if let Err(e) = r
                && first.is_ok()
            {
                first = Err(fail(
                    &e,
                    format_args!("the permissions of {}", shown(&d.path)),
                ));
            }
        }
        first
    }

    fn entry(
        &mut self,
        header: &Header,
        ext: Extended,
        size: u64,
        data: &mut dyn Read,
    ) -> Result<(), BackendError> {
        let raw = ext.path.unwrap_or_else(|| header.path_bytes().into_owned());
        let path = normal(&raw, "the path")?;
        let at = shown(&raw);
        if ext.size.is_some_and(|n| n != size) {
            return Err(invalid(format_args!("{at} has two sizes")));
        }
        let mut kind = header.entry_type();
        // As the first tars had them.
        if kind == EntryType::Regular && raw.ends_with(b"/") {
            kind = EntryType::Directory;
        }
        if kind != EntryType::Regular && size != 0 {
            return Err(invalid(format_args!("{at} is no file and has contents")));
        }
        if kind != EntryType::Directory && path.is_empty() {
            return Err(invalid(format_args!("{at} is not a directory")));
        }
        let bad = |e: io::Error| invalid(format_args!("{at}: {e}"));
        let mode = header.mode().map_err(bad)? & 0o777;
        let link = || {
            ext.link
                .or_else(|| header.link_name_bytes().map(|l| l.into_owned()))
                .unwrap_or_default()
        };
        match kind {
            EntryType::Directory => self.directory(path, mode, &at)?,
            EntryType::Regular => {
                let mtime = match ext.mtime {
                    Some(t) => t,
                    // A time before 1970 is in there as a negative number.
                    None => seconds(header.mtime().map_err(bad)?.cast_signed())
                        .ok_or_else(|| invalid(format_args!("{at} has no usable mtime")))?,
                };
                self.file(&path, mode, mtime, size, data, &at)?;
            }
            EntryType::Symlink => self.symlink(&path, &link(), &at)?,
            EntryType::Link => self.hard_link(&path, &link(), &at)?,
            other => {
                return Err(invalid(format_args!(
                    "{at} is of the kind {other:?}, which is not supported"
                )));
            }
        }
        self.done.entries += 1;
        Ok(())
    }

    fn unpack(&mut self, source: &mut dyn Read) -> Result<(), BackendError> {
        let mut archive = Archive::new(source);
        // Raw, so that the size of the extension headers is seen before they are read.
        let entries = archive.entries().map_err(invalid)?.raw(true);
        let mut ext = Extended::default();
        let mut pending = false;
        for entry in entries {
            let mut entry = entry.map_err(invalid)?;
            let header = entry.header().clone();
            let size = header.entry_size().map_err(invalid)?;
            let kind = header.entry_type();
            match kind {
                EntryType::XGlobalHeader => continue,
                EntryType::XHeader | EntryType::GNULongName | EntryType::GNULongLink => {}
                _ => {
                    pending = false;
                    self.entry(&header, std::mem::take(&mut ext), size, &mut entry)?;
                    continue;
                }
            }
            pending = true;
            if size > MAX_EXTENSION_BYTES {
                return Err(invalid(format_args!("an extension header of {size} bytes")));
            }
            let mut text = Vec::new();
            entry.read_to_end(&mut text).map_err(invalid)?;
            if text.len() as u64 != size {
                return Err(invalid("it ends within an extension header"));
            }
            if kind == EntryType::XHeader {
                ext.pax(&text)?;
                continue;
            }
            if text.last() == Some(&0) {
                text.pop();
            }
            if kind == EntryType::GNULongName {
                ext.path = Some(text);
            } else {
                ext.link = Some(text);
            }
        }
        if pending {
            return Err(invalid("it ends after an extension header"));
        }
        Ok(())
    }
}

/// Unpack what `data` has into `directory`. What comes after the end of the tar is not looked at.
pub fn unpack_tar(
    directory: &str,
    create_parents: bool,
    data: &mut Pieces<'_>,
) -> Result<Unpacked, BackendError> {
    let at = |e: io::Error| fail(&e, shown(directory.as_bytes()));
    let root = open_dir(directory.as_bytes(), create_parents).map_err(at)?;
    if linux_sys::is_on_procfs(&root).map_err(at)? {
        return refuse(format_args!("{} is in /proc", shown(directory.as_bytes())));
    }
    let mut u = Unpacker {
        root,
        later: Vec::new(),
        later_bytes: 0,
        done: Unpacked::default(),
    };
    let r = u.unpack(&mut Source {
        next: data,
        piece: Vec::new(),
        used: 0,
    });
    let restored = u.restore();
    r.and(restored).map(|()| u.done)
}

#[cfg(test)]
#[path = "untar_tests.rs"]
mod tests;

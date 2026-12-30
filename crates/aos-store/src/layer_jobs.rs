//! Copying, merging and deleting the trees of layers (R-046 design, D4 and D9). `aos-unpack` does it:
//! `agentd` may lack the rights to what the uids of a world own, and a tree is as hostile as the
//! world that left it.
//!
//! Nothing here follows a symlink or leaves the directory it was given, or needs more memory or
//! descriptors for a deeper tree, except that a copy remembers the names on its way.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::OwnedFd;

use crate::error::{Result, StoreError};

/// Longest path from the root of a tree that is copied. The kernel takes no longer one.
const MAX_PATH: usize = libc::PATH_MAX as usize - 1;
/// Most bytes in one system call, after which a copy can report how far it is. Some kernels
/// hold the worker to its `memory.high` only after a system call, so this has to fit in between that
/// and `memory.max`.
const CHUNK: u64 = 16 << 20;
/// Entries between two reports.
const REPORT_ENTRIES: u64 = 1000;
/// Entries after which a copy waits until they are on disk. Until then the kernel keeps what it
/// knows of each in memory, which counts as the worker's, whose limit is soon reached on ext4.
const SYNC_ENTRIES: u64 = 10_000;

/// How far a copy is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Copied {
    /// Files, directories and others.
    pub entries: u64,
    /// Of file contents, without holes.
    pub bytes: u64,
}

/// Whom a [`copy_tree`] tells how far it is.
pub type Report<'a> = dyn FnMut(Copied) -> io::Result<()> + 'a;

struct Copy<'a> {
    /// The source is an overlay.
    merged: bool,
    report: &'a mut Report<'a>,
    done: Copied,
    reported: Copied,
    dst_root: OwnedFd,
    /// The path of `src` and `dst` below the roots, without a slash at the end.
    path: Vec<u8>,
    /// By inode: where the first name of a file is, and how many names are still to come.
    links: HashMap<u64, (Box<CStr>, u64)>,
}

/// Copy everything in the directory `src` into the empty directory `dst` of the same filesystem,
/// and the attributes of `src` itself: contents with their holes, owners, modes, modification
/// times, hard links, `user.*` attributes and POSIX ACLs. An entry of any other kind than a world
/// can make, and an attribute it cannot set, is an error.
pub fn copy_tree(src: &OwnedFd, dst: &OwnedFd, report: &mut Report<'_>) -> Result<Copied> {
    copy(src, dst, false, report)
}

/// [`copy_tree`] of layers, which the kernel shows as one tree at `src`: `dst` becomes a layer that
/// looks the same without them. No marks of OverlayFS are visible in `src`, and a world's own have
/// to be renamed as OverlayFS does it.
pub fn merge_tree(src: &CStr, dst: &OwnedFd, report: &mut Report<'_>) -> Result<Copied> {
    let src = sys::open_root(src).map_err(|e| StoreError::io("opening the layers", e))?;
    copy(&src, dst, true, report)
}

fn copy(src: &OwnedFd, dst: &OwnedFd, merged: bool, report: &mut Report<'_>) -> Result<Copied> {
    let open = |d: &OwnedFd| sys::open_dir(d, c".").map_err(|e| StoreError::io("opening", e));
    let mut c = Copy {
        merged,
        report,
        done: Copied::default(),
        reported: Copied::default(),
        dst_root: open(dst)?,
        path: Vec::new(),
        links: HashMap::new(),
    };
    c.tree(open(src)?, open(dst)?).map_err(|e| {
        let at = String::from_utf8_lossy(&c.path);
        StoreError::io_or_enospc(format!("copying /{at}"), e)
    })?;
    Ok(c.done)
}

fn invalid(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.into())
}

impl Copy<'_> {
    fn tree(&mut self, mut src: OwnedFd, mut dst: OwnedFd) -> io::Result<()> {
        // For every directory on the way: the subdirectories that are left, and the length of its
        // path.
        let mut left = vec![(self.files(&src, &dst)?, 0)];
        while let Some((dirs, len)) = left.last_mut() {
            self.path.truncate(*len);
            if let Some(name) = dirs.pop() {
                self.enter(&name)?;
                sys::mkdir(&dst, &name)?;
                src = sys::open_dir(&src, &name)?;
                dst = sys::open_dir(&dst, &name)?;
                let dirs = self.files(&src, &dst)?;
                left.push((dirs, self.path.len()));
                continue;
            }
            // Only now, for what is made in a directory changes its time, and its default ACL
            // would go to what is made in it.
            let st = sys::fstat(&src)?;
            sys::chown(&dst, st.st_uid, st.st_gid)?;
            self.xattrs(&Open(&src), &Open(&dst))?;
            sys::chmod(&dst, st.st_mode & 0o7777)?;
            sys::set_mtime(&dst, None, &st)?;
            left.pop();
            if !left.is_empty() {
                src = sys::open_dir(&src, c"..")?;
                dst = sys::open_dir(&dst, c"..")?;
            }
        }
        (self.report)(self.done)
    }

    fn enter(&mut self, name: &CStr) -> io::Result<()> {
        if !self.path.is_empty() {
            self.path.push(b'/');
        }
        self.path.extend(name.to_bytes());
        if self.path.len() > MAX_PATH {
            self.path.truncate(256);
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        Ok(())
    }

    /// Copy what is in `src` except directories, whose names are returned.
    fn files(&mut self, src: &OwnedFd, dst: &OwnedFd) -> io::Result<Vec<CString>> {
        let mut dirs = Vec::new();
        let len = self.path.len();
        sys::list(sys::open_dir(src, c".")?, |name| {
            let st = sys::stat(src, name)?;
            if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                dirs.push(name.to_owned());
            } else {
                self.enter(name)?;
                self.file(src, dst, name, &st)?;
                self.path.truncate(len);
            }
            self.done.entries += 1;
            if self.done.entries.is_multiple_of(SYNC_ENTRIES) {
                sys::syncfs(&self.dst_root)?;
            }
            if self.done.entries - self.reported.entries >= REPORT_ENTRIES {
                self.tell()?;
            }
            Ok(true)
        })?;
        Ok(dirs)
    }

    fn tell(&mut self) -> io::Result<()> {
        self.reported = self.done;
        (self.report)(self.done)
    }

    fn file(
        &mut self,
        src: &OwnedFd,
        dst: &OwnedFd,
        name: &CStr,
        st: &libc::stat,
    ) -> io::Result<()> {
        let kind = st.st_mode & libc::S_IFMT;
        let whiteout = kind == libc::S_IFCHR && st.st_rdev == 0 && !self.merged;
        // OverlayFS makes many names for one whiteout, some in its work directory.
        if st.st_nlink > 1 && !whiteout {
            if let Some((first, more)) = self.links.get_mut(&st.st_ino) {
                sys::link(&self.dst_root, first, dst, name)?;
                *more -= 1;
                if *more == 0 {
                    self.links.remove(&st.st_ino);
                }
                return Ok(());
            }
            let path = CString::new(self.path.as_slice())?.into_boxed_c_str();
            self.links.insert(st.st_ino, (path, st.st_nlink - 1));
        }
        match kind {
            libc::S_IFREG => return self.regular(src, dst, name),
            libc::S_IFLNK => sys::symlink(&sys::readlink(src, name)?, dst, name)?,
            libc::S_IFIFO | libc::S_IFSOCK => sys::mknod(dst, name, kind | 0o600)?,
            _ if whiteout => sys::mknod(dst, name, kind | 0o600)?,
            _ => return Err(invalid("a device")),
        }
        sys::chown_at(dst, name, st.st_uid, st.st_gid)?;
        self.xattrs(&Named(src, name), &Named(dst, name))?;
        if kind != libc::S_IFLNK {
            sys::chmod_at(dst, name, st.st_mode & 0o7777)?;
        }
        sys::set_mtime(dst, Some(name), st)
    }

    fn regular(&mut self, src: &OwnedFd, dst: &OwnedFd, name: &CStr) -> io::Result<()> {
        let src = sys::open_file(src, name)?;
        let dst = sys::create_file(dst, name)?;
        // What was opened, not what was listed.
        let st = sys::fstat(&src)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(invalid("it has changed meanwhile"));
        }
        let size = st.st_size as u64;
        if size > 0 {
            sys::truncate(&dst, size)?;
        }
        let mut at = 0;
        // `None`: nothing but a hole is left.
        while let Some(start) = sys::seek(&src, at, libc::SEEK_DATA)? {
            at = start;
            let end = sys::seek(&src, at, libc::SEEK_HOLE)?.unwrap_or(size);
            while at < end {
                let copy = match self.merged {
                    // There is no `copy_file_range` from an overlay to the filesystem below it.
                    true => sys::send_range,
                    false => sys::copy_range,
                };
                let n = copy(&src, &dst, at, (end - at).min(CHUNK))?;
                if n == 0 {
                    return Err(invalid("it has become shorter meanwhile"));
                }
                at += n;
                self.done.bytes += n;
                if self.done.bytes - self.reported.bytes >= CHUNK {
                    self.tell()?;
                }
            }
        }
        // An owner takes the set-user-ID and set-group-ID bits away, and an ACL has a part of the
        // mode.
        sys::chown(&dst, st.st_uid, st.st_gid)?;
        self.xattrs(&Open(&src), &Open(&dst))?;
        sys::chmod(&dst, st.st_mode & 0o7777)?;
        sys::set_mtime(&dst, None, &st)
    }

    fn xattrs(&self, src: &impl Attrs, dst: &impl Attrs) -> io::Result<()> {
        for name in src.list()?.split_inclusive(|b| *b == 0) {
            let name = CStr::from_bytes_with_nul(name).map_err(io::Error::other)?;
            match name.to_bytes() {
                // The pool's own label is the right one for the copy.
                b"security.selinux" => {}
                // Set by a world, under the name that OverlayFS shows it. In a layer it would be a
                // mark of OverlayFS.
                n if self.merged && n.starts_with(OVERLAY_ATTR) => {
                    let escaped = [OVERLAY_ATTR, b"overlay.", &n[OVERLAY_ATTR.len()..]].concat();
                    dst.set(&CString::new(escaped)?, &src.get(name)?)?;
                }
                // `user.overlay.*` are the marks of OverlayFS, and those a world has set, which it
                // renames: both have to stay as they are.
                n if n.starts_with(b"user.")
                    || n == b"system.posix_acl_access"
                    || n == b"system.posix_acl_default" =>
                {
                    dst.set(name, &src.get(name)?)?;
                }
                n => return Err(invalid(format!("the attribute {}", n.escape_ascii()))),
            }
        }
        Ok(())
    }
}

const OVERLAY_ATTR: &[u8] = b"user.overlay.";

/// Something with attributes.
trait Attrs {
    fn list(&self) -> io::Result<Vec<u8>>;
    fn get(&self, name: &CStr) -> io::Result<Vec<u8>>;
    fn set(&self, name: &CStr, value: &[u8]) -> io::Result<()>;
}

struct Open<'a>(&'a OwnedFd);
/// What cannot be opened without consequences.
struct Named<'a>(&'a OwnedFd, &'a CStr);

/// Most directories below each other that a delete is in at a time. Each stays in the kernel's
/// memory, which counts as the worker's, as long as one further down is open.
const MAX_INSIDE: usize = 64;

/// Delete everything in the directory `dir`, which has to be the caller's own.
///
/// It takes neither more memory for a deeper tree nor any free space: a world may have left none. A
/// call goes on with what an earlier one left.
pub fn delete_tree(dir: &OwnedFd) -> Result<()> {
    let delete = || {
        let mut n = 0;
        // Some name that `dir` does not have.
        let spare = loop {
            let name = CString::new(format!("{n}")).map_err(io::Error::other)?;
            match sys::open_dir(dir, &name) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => break name,
                Err(e) if e.kind() != io::ErrorKind::NotADirectory => return Err(e),
                _ => n += 1,
            }
        };
        match (Delete { root: dir, spare }).inside(dir, 0)? {
            Left::Nothing => Ok(()),
            _ => Err(io::ErrorKind::DirectoryNotEmpty.into()),
        }
    };
    delete().map_err(|e| StoreError::io_or_enospc("deleting a tree", e))
}

struct Delete<'a> {
    root: &'a OwnedFd,
    /// A name in `root` for what is on its way to another place.
    spare: CString,
}

/// The subdirectories of a directory that could not be deleted from there.
enum Left {
    Nothing,
    One(CString),
    More,
}

impl Delete<'_> {
    /// Delete what is in `dir`, which is `depth` levels below the root.
    fn inside(&self, dir: &OwnedFd, depth: usize) -> io::Result<Left> {
        let mut left = Left::Nothing;
        sys::list(sys::open_dir(dir, c".")?, |name| {
            if sys::unlink(dir, name, false)?
                || sys::unlink(dir, name, true)?
                || (depth < MAX_INSIDE && self.subdir(dir, name, depth + 1)?)
            {
                return Ok(true);
            }
            let first = matches!(left, Left::Nothing);
            left = match first {
                true => Left::One(name.to_owned()),
                false => Left::More,
            };
            Ok(first)
        })?;
        Ok(left)
    }

    /// Delete the directory `name` in `parent`, unless two of its subdirectories cannot be deleted
    /// from there. Each of those has two such again, and so on down to [`MAX_INSIDE`], so there is
    /// no tree large enough for that to be true of a directory in the root.
    fn subdir(&self, parent: &OwnedFd, name: &CStr, depth: usize) -> io::Result<bool> {
        loop {
            let dir = sys::open_dir(parent, name)?;
            match self.inside(&dir, depth)? {
                Left::Nothing if sys::unlink(parent, name, true)? => return Ok(true),
                Left::Nothing => return Err(io::ErrorKind::DirectoryNotEmpty.into()),
                // Nothing else is in `dir`, so this can have its place, one level up. No directory
                // gets a longer list by that, except the root, which has few entries, for a moment.
                Left::One(sub) => {
                    sys::rename(&dir, &sub, self.root, &self.spare)?;
                    sys::rename(self.root, &self.spare, parent, name)?;
                }
                Left::More => return Ok(false),
            }
        }
    }
}

/// System calls on open directories and files, and on names in them. None follows a symlink.
#[allow(unsafe_code)]
mod sys {
    use std::ffi::{CStr, CString, c_int};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

    use super::{Attrs, Named, Open};

    fn ok(rc: c_int) -> io::Result<()> {
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn len(n: isize) -> io::Result<usize> {
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    }

    fn open(dir: &OwnedFd, name: &CStr, flags: c_int) -> io::Result<OwnedFd> {
        open_at(dir.as_raw_fd(), name, flags)
    }

    /// The directory at the absolute `path`. `File::open` would make another system call for that
    /// than all of the rest here.
    pub fn open_root(path: &CStr) -> io::Result<OwnedFd> {
        open_at(libc::AT_FDCWD, path, libc::O_RDONLY | libc::O_DIRECTORY)
    }

    fn open_at(dir: c_int, name: &CStr, flags: c_int) -> io::Result<OwnedFd> {
        let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `name` ends with NUL. A descriptor that is returned is new.
        unsafe {
            let fd = libc::openat(dir, name.as_ptr(), flags, 0o600 as libc::mode_t);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(OwnedFd::from_raw_fd(fd))
        }
    }

    pub fn open_dir(dir: &OwnedFd, name: &CStr) -> io::Result<OwnedFd> {
        open(dir, name, libc::O_RDONLY | libc::O_DIRECTORY)
    }

    pub fn open_file(dir: &OwnedFd, name: &CStr) -> io::Result<OwnedFd> {
        open(dir, name, libc::O_RDONLY | libc::O_NONBLOCK)
    }

    pub fn create_file(dir: &OwnedFd, name: &CStr) -> io::Result<OwnedFd> {
        open(dir, name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
    }

    /// Hand `f` the name of every entry until it returns `false`.
    pub fn list(dir: OwnedFd, mut f: impl FnMut(&CStr) -> io::Result<bool>) -> io::Result<()> {
        struct Dir(*mut libc::DIR);
        impl Drop for Dir {
            fn drop(&mut self) {
                // SAFETY: opened by `fdopendir`, closed here only.
                unsafe { libc::closedir(self.0) };
            }
        }
        // SAFETY: `dir` is open; on success the stream owns it.
        let stream = unsafe { libc::fdopendir(dir.as_raw_fd()) };
        if stream.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _ = dir.into_raw_fd();
        let stream = Dir(stream);
        loop {
            nix::errno::Errno::clear();
            // SAFETY: the stream is open. The entry stays valid until the next call.
            let name = unsafe {
                let entry = libc::readdir(stream.0);
                if entry.is_null() {
                    break;
                }
                CStr::from_ptr((*entry).d_name.as_ptr())
            };
            if name != c"." && name != c".." && !f(name)? {
                return Ok(());
            }
        }
        match io::Error::last_os_error() {
            e if e.raw_os_error() == Some(0) => Ok(()),
            e => Err(e),
        }
    }

    pub fn stat(dir: &OwnedFd, name: &CStr) -> io::Result<libc::stat> {
        // SAFETY: zeroes are a valid `stat`, which the kernel fills; `name` ends with NUL.
        unsafe {
            let mut st = std::mem::zeroed();
            let flags = libc::AT_SYMLINK_NOFOLLOW;
            ok(libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                flags,
            ))?;
            Ok(st)
        }
    }

    pub fn fstat(fd: &OwnedFd) -> io::Result<libc::stat> {
        // SAFETY: zeroes are a valid `stat`, which the kernel fills.
        unsafe {
            let mut st = std::mem::zeroed();
            ok(libc::fstat(fd.as_raw_fd(), &mut st))?;
            Ok(st)
        }
    }

    pub fn mkdir(dir: &OwnedFd, name: &CStr) -> io::Result<()> {
        // SAFETY: `name` ends with NUL.
        ok(unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) })
    }

    pub fn mknod(dir: &OwnedFd, name: &CStr, mode: libc::mode_t) -> io::Result<()> {
        // SAFETY: `name` ends with NUL.
        ok(unsafe { libc::mknodat(dir.as_raw_fd(), name.as_ptr(), mode, 0) })
    }

    pub fn symlink(target: &CStr, dir: &OwnedFd, name: &CStr) -> io::Result<()> {
        // SAFETY: both strings end with NUL.
        ok(unsafe { libc::symlinkat(target.as_ptr(), dir.as_raw_fd(), name.as_ptr()) })
    }

    pub fn readlink(dir: &OwnedFd, name: &CStr) -> io::Result<CString> {
        // No filesystem has longer ones.
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: the kernel writes at most the length of `buf`.
        let n = len(unsafe {
            let (to, max) = (buf.as_mut_ptr().cast(), buf.len());
            libc::readlinkat(dir.as_raw_fd(), name.as_ptr(), to, max)
        })?;
        if n == buf.len() {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        buf.truncate(n);
        Ok(CString::new(buf)?)
    }

    pub fn link(from: &OwnedFd, path: &CStr, dir: &OwnedFd, name: &CStr) -> io::Result<()> {
        let (from, dir) = (from.as_raw_fd(), dir.as_raw_fd());
        // SAFETY: both strings end with NUL.
        ok(unsafe { libc::linkat(from, path.as_ptr(), dir, name.as_ptr(), 0) })
    }

    /// `false` if it is a directory, and with `is_dir`, if it is not empty.
    pub fn unlink(dir: &OwnedFd, name: &CStr, is_dir: bool) -> io::Result<bool> {
        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: `name` ends with NUL.
        match ok(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) }) {
            Ok(()) => Ok(true),
            Err(e) => match e.raw_os_error() {
                Some(libc::EISDIR) if !is_dir => Ok(false),
                Some(libc::ENOTEMPTY) if is_dir => Ok(false),
                _ => Err(e),
            },
        }
    }

    pub fn rename(dir: &OwnedFd, name: &CStr, to: &OwnedFd, new: &CStr) -> io::Result<()> {
        let (dir, to) = (dir.as_raw_fd(), to.as_raw_fd());
        // SAFETY: both strings end with NUL.
        ok(unsafe { libc::renameat(dir, name.as_ptr(), to, new.as_ptr()) })
    }

    pub fn chown(fd: &OwnedFd, uid: u32, gid: u32) -> io::Result<()> {
        // SAFETY: no pointers.
        ok(unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) })
    }

    pub fn chown_at(dir: &OwnedFd, name: &CStr, uid: u32, gid: u32) -> io::Result<()> {
        let flags = libc::AT_SYMLINK_NOFOLLOW;
        // SAFETY: `name` ends with NUL.
        ok(unsafe { libc::fchownat(dir.as_raw_fd(), name.as_ptr(), uid, gid, flags) })
    }

    pub fn chmod(fd: &OwnedFd, mode: libc::mode_t) -> io::Result<()> {
        // SAFETY: no pointers.
        ok(unsafe { libc::fchmod(fd.as_raw_fd(), mode) })
    }

    /// Follows a symlink, so not for one.
    pub fn chmod_at(dir: &OwnedFd, name: &CStr, mode: libc::mode_t) -> io::Result<()> {
        // SAFETY: `name` ends with NUL.
        ok(unsafe { libc::fchmodat(dir.as_raw_fd(), name.as_ptr(), mode, 0) })
    }

    /// Give `fd`, or `name` in it, the modification time in `st`.
    pub fn set_mtime(fd: &OwnedFd, name: Option<&CStr>, st: &libc::stat) -> io::Result<()> {
        let time = |tv_sec, tv_nsec| libc::timespec { tv_sec, tv_nsec };
        let times = [
            time(0, libc::UTIME_OMIT),
            time(st.st_mtime, st.st_mtime_nsec),
        ];
        let fd = fd.as_raw_fd();
        // SAFETY: `times` are two, and `name` ends with NUL.
        ok(unsafe {
            match name {
                None => libc::futimens(fd, times.as_ptr()),
                Some(name) => {
                    let flags = libc::AT_SYMLINK_NOFOLLOW;
                    libc::utimensat(fd, name.as_ptr(), times.as_ptr(), flags)
                }
            }
        })
    }

    pub fn syncfs(fd: &OwnedFd) -> io::Result<()> {
        // SAFETY: no pointers.
        ok(unsafe { libc::syncfs(fd.as_raw_fd()) })
    }

    pub fn truncate(fd: &OwnedFd, size: u64) -> io::Result<()> {
        // SAFETY: no pointers.
        ok(unsafe { libc::ftruncate(fd.as_raw_fd(), size as libc::off_t) })
    }

    /// `None` where there is no such place up to the end.
    pub fn seek(fd: &OwnedFd, from: u64, whence: c_int) -> io::Result<Option<u64>> {
        // SAFETY: no pointers.
        let at = unsafe { libc::lseek(fd.as_raw_fd(), from as libc::off_t, whence) };
        if at >= 0 {
            return Ok(Some(at as u64));
        }
        match io::Error::last_os_error() {
            e if e.raw_os_error() == Some(libc::ENXIO) => Ok(None),
            e => Err(e),
        }
    }

    pub fn copy_range(src: &OwnedFd, dst: &OwnedFd, at: u64, n: u64) -> io::Result<u64> {
        let (mut from, mut to) = (at as libc::off_t, at as libc::off_t);
        let (src, dst) = (src.as_raw_fd(), dst.as_raw_fd());
        // SAFETY: both offsets are live for the call.
        let n = unsafe { libc::copy_file_range(src, &mut from, dst, &mut to, n as usize, 0) };
        len(n).map(|n| n as u64)
    }

    /// [`copy_range`] between any two filesystems.
    pub fn send_range(src: &OwnedFd, dst: &OwnedFd, at: u64, n: u64) -> io::Result<u64> {
        seek(dst, at, libc::SEEK_SET)?;
        let mut from = at as libc::off_t;
        let (src, dst) = (src.as_raw_fd(), dst.as_raw_fd());
        // SAFETY: the offset is live for the call.
        len(unsafe { libc::sendfile(dst, src, &mut from, n as usize) }).map(|n| n as u64)
    }

    /// Ask `f` for the length first, and then for a list or value of this length.
    fn attr(f: impl Fn(*mut u8, usize) -> isize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; len(f(std::ptr::null_mut(), 0))?];
        if !buf.is_empty() {
            let n = len(f(buf.as_mut_ptr(), buf.len()))?;
            buf.truncate(n);
        }
        Ok(buf)
    }

    // SAFETY, for both: the names end with NUL, the buffers are live and as long as is said.
    impl Attrs for Open<'_> {
        fn list(&self) -> io::Result<Vec<u8>> {
            let fd = self.0.as_raw_fd();
            attr(|to, max| unsafe { libc::flistxattr(fd, to.cast(), max) })
        }
        fn get(&self, name: &CStr) -> io::Result<Vec<u8>> {
            let fd = self.0.as_raw_fd();
            attr(|to, max| unsafe { libc::fgetxattr(fd, name.as_ptr(), to.cast(), max) })
        }
        fn set(&self, name: &CStr, value: &[u8]) -> io::Result<()> {
            let (fd, from) = (self.0.as_raw_fd(), value.as_ptr().cast());
            ok(unsafe { libc::fsetxattr(fd, name.as_ptr(), from, value.len(), 0) })
        }
    }

    impl Named<'_> {
        /// There are no calls that take a directory, and no `/proc`.
        fn path(&self) -> io::Result<*const libc::c_char> {
            // SAFETY: no pointers.
            ok(unsafe { libc::fchdir(self.0.as_raw_fd()) })?;
            Ok(self.1.as_ptr())
        }
    }

    impl Attrs for Named<'_> {
        fn list(&self) -> io::Result<Vec<u8>> {
            let path = self.path()?;
            attr(|to, max| unsafe { libc::llistxattr(path, to.cast(), max) })
        }
        fn get(&self, name: &CStr) -> io::Result<Vec<u8>> {
            let path = self.path()?;
            attr(|to, max| unsafe { libc::lgetxattr(path, name.as_ptr(), to.cast(), max) })
        }
        fn set(&self, name: &CStr, value: &[u8]) -> io::Result<()> {
            let (path, from) = (self.path()?, value.as_ptr().cast());
            ok(unsafe { libc::lsetxattr(path, name.as_ptr(), from, value.len(), 0) })
        }
    }
}

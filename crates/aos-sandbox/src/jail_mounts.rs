//! Tearing down mounts under the Firecracker jail root (R-012 design §4.4, §4.6 R2 step 2).
//!
//! Mount points come from `/proc/self/mountinfo` through `aos_store::btrfs`'s parser (the
//! ` - ` separator and octal escapes). Each is unmounted with `umount2(UMOUNT_NOFOLLOW)`, never
//! `MNT_DETACH`, deepest first and, for mounts stacked on one path, top first. `EBUSY` is an
//! error: something still holds the mount, and hiding it would leak it.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::linux_sys::umount_nofollow;

/// `path` as mountinfo names it: its parent resolved (`/var/run/x` is `/run/x`, a relative
/// path is made absolute), its last component kept and not followed (R-013-C1). `None` when
/// the parent does not exist, so nothing can be mounted at `path`.
pub fn resolve_parent(path: &Path) -> io::Result<Option<PathBuf>> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} does not end in a name", path.display()),
        )
    })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match fs::canonicalize(parent) {
        Ok(p) => Ok(Some(p.join(name))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Unmount every mount at or below `root`, including `root` itself. Returns how many mounts
/// were unmounted; 0 when `root`'s parent does not exist. `root`'s parent may be named
/// through symlinks ([`resolve_parent`], R-013-C10), so it must not be writable by anyone
/// less trusted than the caller.
pub fn unmount_all_at_or_below(root: &Path) -> io::Result<usize> {
    let Some(root) = resolve_parent(root)? else {
        return Ok(0);
    };
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    let order = aos_store::btrfs::unmount_order_at_or_below(&mountinfo, &root);
    for mp in &order {
        umount_nofollow(mp)
            .map_err(|e| io::Error::new(e.kind(), format!("umount {}: {e}", mp.display())))?;
    }
    Ok(order.len())
}

/// Unmount everything at or below `root`, then delete the directory tree at `root` without
/// following symlinks. A missing `root` is already removed; a `root` that is a symlink is
/// refused. `root`'s parent may be named through symlinks ([`resolve_parent`]).
pub fn remove_jail_root(root: &Path) -> io::Result<()> {
    let Some(root) = resolve_parent(root)? else {
        return Ok(());
    };
    let root = root.as_path();
    unmount_all_at_or_below(root)?;
    match fs::symlink_metadata(root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(md) if !md.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("jail root {} is not a directory", root.display()),
            ));
        }
        Ok(_) => {}
    }
    // `remove_dir_all` does not follow symlinks below `root`.
    fs::remove_dir_all(root)
        .map_err(|e| io::Error::new(e.kind(), format!("removing {}: {e}", root.display())))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn only_the_parent_is_resolved() {
        let base = std::env::temp_dir().join(format!("jail-resolve-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("run")).unwrap();
        symlink(base.join("run"), base.join("var-run")).unwrap();
        symlink(base.join("run"), base.join("run/last")).unwrap();
        let real = fs::canonicalize(base.join("run")).unwrap();

        let got = resolve_parent(&base.join("var-run/jail")).unwrap();
        assert_eq!(
            got,
            Some(real.join("jail")),
            "a symlinked parent is resolved"
        );
        let got = resolve_parent(&base.join("var-run/last")).unwrap();
        assert_eq!(
            got,
            Some(real.join("last")),
            "the last component is not followed"
        );
        assert_eq!(resolve_parent(&base.join("none/jail")).unwrap(), None);
        assert!(resolve_parent(Path::new("/")).is_err());
        assert!(resolve_parent(&base.join("run/..")).is_err());
        fs::remove_dir_all(&base).unwrap();
    }

    /// R-013-C10: a caller of the public `unmount_all_at_or_below` may name the root through
    /// a symlinked parent; the mounts must still be found under the resolved path.
    #[test]
    fn unmount_all_resolves_a_symlinked_parent_itself() {
        if crate::linux_sys::current_euid_egid().0 != 0 {
            eprintln!("skipping: needs root to mount");
            return;
        }
        let base = std::env::temp_dir().join(format!("jail-unmount-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("run/jail")).unwrap();
        symlink(base.join("run"), base.join("var-run")).unwrap();
        let real = fs::canonicalize(base.join("run/jail")).unwrap();
        crate::linux_sys::mount_private_tmpfs(&real, 1).unwrap();

        let got = unmount_all_at_or_below(&base.join("var-run/jail"));
        if !matches!(got, Ok(1)) {
            let _ = umount_nofollow(&real);
        }
        assert_eq!(
            got.unwrap(),
            1,
            "the tmpfs under the resolved path is unmounted"
        );
        assert_eq!(
            unmount_all_at_or_below(&base.join("none/jail")).unwrap(),
            0,
            "a missing parent has nothing mounted below it"
        );
        fs::remove_dir_all(&base).unwrap();
    }
}

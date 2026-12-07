//! Tearing down mounts under the Firecracker jail root (R-012 design §4.4, §4.6 R2 step 2).
//!
//! Mount points come from `/proc/self/mountinfo` through `aos_store::btrfs`'s parser (the
//! ` - ` separator and octal escapes). Each is unmounted with `umount2(UMOUNT_NOFOLLOW)`, never
//! `MNT_DETACH`, deepest first and, for mounts stacked on one path, top first. `EBUSY` is an
//! error: something still holds the mount, and hiding it would leak it.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::Path;

use crate::linux_sys::umount_nofollow;

/// Unmount every mount at or below `root`, including `root` itself. Returns how many mounts
/// were unmounted.
pub fn unmount_all_at_or_below(root: &Path) -> io::Result<usize> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    let order = aos_store::btrfs::unmount_order_at_or_below(&mountinfo, root);
    for mp in &order {
        umount_nofollow(mp).map_err(|e| {
            io::Error::new(e.kind(), format!("umount {}: {e}", mp.display()))
        })?;
    }
    Ok(order.len())
}

/// Unmount everything at or below `root`, then delete the directory tree at `root` without
/// following symlinks. A missing `root` is already removed; a `root` that is a symlink is
/// refused.
pub fn remove_jail_root(root: &Path) -> io::Result<()> {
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

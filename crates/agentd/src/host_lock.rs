//! One production `agentd` per host (R-012 design §4.4, §4.6 R0; C14/N8).
//!
//! `forkloom.slice/epoch-<n>` and the Firecracker jail root are host-wide, and R2 kills and
//! unmounts whatever an older epoch left there. The pool's own `.lock` only keeps a second
//! instance off the same pool; one on another pool would run R2 against the first instance's
//! worlds. So `main` takes an exclusive `flock` on `/run/forkloom/host.lock` before it opens the
//! pool (lock order: host, then pool) and holds it for the life of the process.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;

/// Default host lock path.
pub const DEFAULT_HOST_LOCK_PATH: &str = "/run/forkloom/host.lock";

/// Create the lock's directory (`0700`) and file (`0600`) if needed and take an exclusive,
/// non-blocking `flock` on it. Keep the returned file open for as long as the lock must be
/// held; it is close-on-exec, so no child inherits it. Fails with `WouldBlock` when another
/// process holds the lock, and refuses a lock path or directory that is a symlink.
pub fn acquire_host_lock(path: &Path) -> io::Result<File> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("host lock {} has no directory", path.display()),
        )
    })?;
    fs::create_dir_all(dir)?;
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(not_a("directory", dir));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    // `std` opens with `O_CLOEXEC`. A symlink planted at the path is caught by comparing the
    // opened file with what `lstat` sees there.
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    let at_path = fs::symlink_metadata(path)?;
    if !at_path.is_file() || !opened.is_file() || !same_file(&opened, &at_path) {
        return Err(not_a("regular file", path));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "another agentd on this host holds {}; only one may run per host",
                path.display()
            ),
        )),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

fn not_a(what: &str, path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} must be a {what}, not a symlink", path.display()),
    )
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_holder_is_refused_until_the_first_closes() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("run/forkloom/host.lock");
        let first = acquire_host_lock(&path).unwrap();
        let err = acquire_host_lock(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "{err}");
        drop(first);
        acquire_host_lock(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn modes_are_0700_and_0600_and_symlinks_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("forkloom");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.join("host.lock");
        let lock = acquire_host_lock(&path).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&path), 0o600);
        drop(lock);

        let target = tmp.path().join("elsewhere");
        fs::write(&target, b"").unwrap();
        let link = dir.join("link.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(acquire_host_lock(&link).is_err(), "a symlinked lock file");
        let link_dir = tmp.path().join("link-dir");
        std::os::unix::fs::symlink(&dir, &link_dir).unwrap();
        assert!(acquire_host_lock(&link_dir.join("host.lock")).is_err(), "a symlinked directory");
    }
}

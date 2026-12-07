//! Waiting for a cgroup v2 directory to empty (`cgroup.events` `populated 0`).
//!
//! The authority on whether anything still runs in a cgroup is its `populated` flag, which
//! counts every descendant cgroup as well; `cgroup.procs` lists only the directory's own
//! members. R2, Firecracker world teardown and the materialize worker's reaping all wait on it
//! (R-012 design §4.2, §4.4, §4.6).

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

/// Whether `cg` (or a cgroup below it) holds a process. A missing directory is empty.
pub fn cgroup_populated(cg: &Path) -> io::Result<bool> {
    let text = match fs::read_to_string(cg.join("cgroup.events")) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound && !cg.exists() => return Ok(false),
        Err(e) => return Err(e),
    };
    parse_populated(&text).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}/cgroup.events has no populated line", cg.display()),
        )
    })
}

/// The `populated` value in `cgroup.events` text.
#[must_use]
pub fn parse_populated(events: &str) -> Option<bool> {
    events
        .lines()
        .find_map(|l| match l.trim().strip_prefix("populated ") {
            Some("0") => Some(false),
            Some("1") => Some(true),
            _ => None,
        })
}

/// Wait up to `timeout` for `cg` to empty. `Ok(true)` once empty, `Ok(false)` on timeout.
pub fn wait_cgroup_empty(cg: &Path, timeout: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        if !cgroup_populated(cg)? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// Remove `cg` and every cgroup below it, deepest first. Only call it once `cg` is empty:
/// `rmdir` of a populated cgroup fails with `EBUSY`, which is returned. A missing directory is
/// already removed.
pub fn remove_cgroup_tree(cg: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(cg) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_cgroup_tree(&entry.path())?;
        }
    }
    match fs::remove_dir(cg) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Write `cgroup.kill` (when populated) and wait up to `timeout` for `cg` to empty. Fails
/// with `TimedOut` when something is still there.
pub fn kill_cgroup_and_wait(cg: &Path, timeout: Duration) -> io::Result<()> {
    if !cgroup_populated(cg)? {
        return Ok(());
    }
    fs::write(cg.join("cgroup.kill"), b"1")?;
    if wait_cgroup_empty(cg, timeout)? {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "{} still populated {timeout:?} after cgroup.kill",
                cg.display()
            ),
        ))
    }
}

//! `agentd` as the first process of a container on cgroup v2 (R-036 design §4, §6).
//!
//! The container runtime gives a container its cgroup read-only, with every process at its root,
//! and hides parts of `/proc`. Worlds need cgroups of their own and a `/proc` of their own, which
//! the kernel only allows where a whole one is mounted already. [`Container::check`] says whether
//! this is such a container and changes nothing; [`Container::enter`] makes the changes.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use nix::mount::{MsFlags, mount};
use nix::sys::statfs::{CGROUP2_SUPER_MAGIC, statfs};
use nix::sys::statvfs::{FsFlags, statvfs};

const CGROUP: &str = "/sys/fs/cgroup";
/// What worlds and workers get their cgroups in.
const WORLDS: &str = "/sys/fs/cgroup/forkloom";
/// What the workers that copy and delete layers get theirs in: worlds that use all of their memory
/// must not keep checkpoints from being made and space from being freed.
const LAYER_WORKERS: &str = "/sys/fs/cgroup/workers";
/// Where `agentd` itself goes: only a cgroup without processes can have controllers for others.
const INIT: &str = "/sys/fs/cgroup/init";
/// Mounted for the kernel's sake only. No world sees it: each has a root of its own.
const PROC: &str = "/run/forkloom-proc";
/// How long processes may keep appearing at the root, as those of `kubectl exec` do.
const SETTLE: Duration = Duration::from_secs(2);

/// A container that `agentd` can work in.
#[derive(Debug)]
pub struct Container {
    /// Bytes of memory for all worlds and workers.
    worlds_memory: u64,
    /// The same for [`LAYER_WORKERS`]; 0 if there are none.
    layer_workers: u64,
}

/// The cgroups made by [`Container::enter`].
#[derive(Debug)]
pub struct Roots {
    /// To be used as the cgroup root.
    pub worlds: PathBuf,
    /// The same for the workers that copy and delete layers.
    pub layer_workers: Option<PathBuf>,
}

impl Container {
    /// `reserve` bytes stay with `agentd` and `layer_workers` are for the workers that copy and
    /// delete layers; `largest` is the most one world or other worker may use.
    pub fn check(reserve: u64, layer_workers: u64, largest: u64) -> Result<Self> {
        let fs_type = statfs(CGROUP).with_context(|| CGROUP.to_owned())?;
        ensure!(
            fs_type.filesystem_type() == CGROUP2_SUPER_MAGIC,
            "{CGROUP} is not cgroup v2"
        );
        let own = fs::read_to_string("/proc/self/cgroup").context("/proc/self/cgroup")?;
        ensure!(
            own.trim_end() == "0::/",
            "agentd is not at the root of a cgroup namespace; this is no container: {own:?}"
        );
        ensure!(
            Path::new(CGROUP).join("cgroup.events").exists(),
            "{CGROUP} is the root cgroup of the host; this is no container"
        );
        let max = Path::new(CGROUP).join("memory.max");
        let max = fs::read_to_string(&max).with_context(|| max.display().to_string())?;
        Ok(Self {
            worlds_memory: worlds_memory(&max, reserve, layer_workers, largest)?,
            layer_workers,
        })
    }

    #[must_use]
    pub fn worlds_memory(&self) -> u64 {
        self.worlds_memory
    }

    /// Make the cgroups and mount a whole `/proc`.
    pub fn enter(&self) -> Result<Roots> {
        make_writable(CGROUP).context("remount the container's cgroup read-write")?;
        let mut limited = vec![(WORLDS, self.worlds_memory)];
        if self.layer_workers > 0 {
            limited.push((LAYER_WORKERS, self.layer_workers));
        }
        create_dir(INIT)?;
        for (dir, _) in &limited {
            create_dir(dir)?;
        }
        delegate()?;
        for (dir, memory) in &limited {
            write(dir, "memory.max", &memory.to_string())?;
            if Path::new(dir).join("memory.swap.max").exists() {
                write(dir, "memory.swap.max", "0")?;
            }
            // Not all worlds for the sake of one.
            write(dir, "memory.oom.group", "0")?;
        }

        create_dir(PROC)?;
        let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
        mount(Some("proc"), PROC, Some("proc"), flags, None::<&str>)
            .with_context(|| format!("mount proc at {PROC}"))?;
        Ok(Roots {
            worlds: WORLDS.into(),
            layer_workers: (self.layer_workers > 0).then(|| LAYER_WORKERS.into()),
        })
    }
}

/// What is left of the container's `memory.max` for worlds and workers.
fn worlds_memory(max: &str, reserve: u64, layer_workers: u64, largest: u64) -> Result<u64> {
    let max = max.trim();
    let Ok(bytes) = max.parse::<u64>() else {
        bail!("the container has no memory limit (memory.max is {max:?})");
    };
    let left = bytes.saturating_sub(reserve).saturating_sub(layer_workers);
    ensure!(
        left >= largest,
        "the container's {} MiB of memory are too little: {} MiB are kept for agentd{}, and one \
         world or worker may use {} MiB",
        bytes >> 20,
        reserve >> 20,
        match layer_workers >> 20 {
            0 => String::new(),
            mib => format!(", {mib} MiB for copying and deleting layers"),
        },
        largest >> 20
    );
    Ok(left)
}

/// Only this mount: the file system belongs to the whole node.
fn make_writable(path: &str) -> Result<()> {
    let old = statvfs(path)?.flags();
    // The kernel keeps the atime option if none is given.
    let mut flags = MsFlags::MS_REMOUNT | MsFlags::MS_BIND;
    for (is, keep) in [
        (FsFlags::ST_NOSUID, MsFlags::MS_NOSUID),
        (FsFlags::ST_NODEV, MsFlags::MS_NODEV),
        (FsFlags::ST_NOEXEC, MsFlags::MS_NOEXEC),
    ] {
        if old.contains(is) {
            flags |= keep;
        }
    }
    mount(None::<&str>, path, None::<&str>, flags, None::<&str>)?;
    Ok(())
}

fn create_dir(path: &str) -> Result<()> {
    match fs::create_dir(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            Err(e).with_context(|| format!("create {path}"))
        }
        _ => Ok(()),
    }
}

fn write(dir: &str, file: &str, value: &str) -> Result<()> {
    let path = Path::new(dir).join(file);
    fs::write(&path, value).with_context(|| format!("write {value:?} to {}", path.display()))
}

/// Move every process out of the root and turn the controllers on for its children.
fn delegate() -> Result<()> {
    let deadline = Instant::now() + SETTLE;
    loop {
        let procs = Path::new(CGROUP).join("cgroup.procs");
        for pid in fs::read_to_string(&procs)?.lines() {
            match fs::write(Path::new(INIT).join("cgroup.procs"), pid) {
                // It has ended.
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                r => r.with_context(|| format!("move process {pid} to {INIT}"))?,
            }
        }
        match fs::write(
            Path::new(CGROUP).join("cgroup.subtree_control"),
            "+memory +pids +cpu",
        ) {
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            r => return r.context("turn on the memory, pids and cpu controllers"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worlds_get_what_agentd_leaves() {
        const MIB: u64 = 1 << 20;
        let with = |max: u64, workers: u64| {
            worlds_memory(
                &format!("{}\n", max * MIB),
                1024 * MIB,
                workers * MIB,
                2048 * MIB,
            )
        };
        let of = |max| with(max, 0);
        assert_eq!(of(3072).unwrap(), 2048 * MIB);
        assert_eq!(of(48 * 1024).unwrap(), 47 * 1024 * MIB);
        for too_little in [0, 1024, 3071] {
            let e = of(too_little).unwrap_err().to_string();
            assert!(e.contains("too little"), "{e}");
        }
        assert_eq!(with(3392, 320).unwrap(), 2048 * MIB);
        let e = with(3391, 320).unwrap_err().to_string();
        assert!(e.contains("for agentd, 320 MiB for copying"), "{e}");
        let e = worlds_memory("max\n", 0, 0, 0).unwrap_err().to_string();
        assert!(e.contains("no memory limit"), "{e}");
    }
}

//! Running the isolated unpack worker from the agentd tests (R-009 design-final §十一.9).
//!
//! The worker is `FORKLOOM_UNPACK_WORKER`, or the release musl build in `target/`. Tests that
//! unpack need root; without it they print `skipping`. As root a missing worker fails the
//! test, so a regression run cannot go green without it.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use agentd::unpack::UnpackSettings;
use aos_sandbox::DEFAULT_CGROUP_SLICE_ROOT;
use aos_sandbox::unpack_worker::UnpackWorkerConfig;

static SEQ: AtomicU32 = AtomicU32::new(0);

pub fn worker_bin() -> PathBuf {
    std::env::var_os("FORKLOOM_UNPACK_WORKER").map(PathBuf::from).unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/x86_64-unknown-linux-musl/release/aos-unpack")
    })
}

/// The misbehaving test worker (`--features fake-worker`), or `FORKLOOM_UNPACK_FAKE_WORKER`.
pub fn fake_worker_bin() -> PathBuf {
    std::env::var_os("FORKLOOM_UNPACK_FAKE_WORKER").map(PathBuf::from).unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/x86_64-unknown-linux-musl/release/aos-unpack-fake")
    })
}

pub fn is_root() -> bool {
    let out = std::process::Command::new("id").arg("-u").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim() == "0"
}

/// Whether this test can run the worker: `false` (after printing `skipping`) when not root.
pub fn can_unpack(what: &str) -> bool {
    if !is_root() {
        eprintln!("skipping {what}: the unpack worker needs root");
        return false;
    }
    let bin = worker_bin();
    assert!(bin.is_file(), "root run without the unpack worker at {}", bin.display());
    true
}

/// A test-only cgroup root under the real cgroup v2 tree; removed (leaf first) on drop.
pub struct TestCgroup {
    pub root: PathBuf,
}

impl TestCgroup {
    pub fn new(tag: &str) -> Self {
        let root = Path::new(DEFAULT_CGROUP_SLICE_ROOT).join(format!(
            "test-agentd-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        Self { root }
    }

    /// Worker settings for a daemon at `epoch`.
    pub fn settings(&self, epoch: u64) -> UnpackSettings {
        UnpackSettings {
            worker: UnpackWorkerConfig {
                worker_bin: worker_bin(),
                cgroup_root: self.root.clone(),
                epoch,
                memory_max: 256 * 1024 * 1024,
                spawn_timeout: Duration::from_secs(10),
            },
            timeout: Duration::from_secs(120),
        }
    }

    /// [`Self::settings`] with another worker binary, memory limit and timeout.
    pub fn settings_with(&self, epoch: u64, bin: PathBuf, memory_max: u64, timeout: Duration) -> UnpackSettings {
        let mut s = self.settings(epoch);
        s.worker.worker_bin = bin;
        s.worker.memory_max = memory_max;
        s.timeout = timeout;
        s
    }

    /// Worker cgroups still present (there should be none between imports).
    pub fn leftover_workers(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for epoch in fs::read_dir(&self.root).into_iter().flatten().flatten() {
            for w in fs::read_dir(epoch.path()).into_iter().flatten().flatten() {
                if w.file_type().is_ok_and(|t| t.is_dir()) {
                    out.push(w.path());
                }
            }
        }
        out
    }
}

impl Drop for TestCgroup {
    fn drop(&mut self) {
        for w in self.leftover_workers() {
            let _ = fs::write(w.join("cgroup.kill"), b"1\n");
            let _ = fs::remove_dir(&w);
        }
        for epoch in fs::read_dir(&self.root).into_iter().flatten().flatten() {
            let _ = fs::remove_dir(epoch.path());
        }
        let _ = fs::remove_dir(&self.root);
    }
}

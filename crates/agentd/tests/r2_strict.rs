//! R2 refuses to go on while a stale epoch cgroup still holds anything (R-012 design §4.6
//! step 1, C1/N3): it writes `cgroup.kill`, waits for `populated 0` in `cgroup.events` for at
//! most the stale-kill timeout, and returns `Err` (agentd refuses to start) instead of
//! swallowing the failure.
//!
//! A plain directory stands in for the cgroup root: a regular `cgroup.events` file that keeps
//! saying `populated 1` is a cgroup that never empties.

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::fs;
use std::time::{Duration, Instant};

use agentd::backend::ProductionRecoveryHooks;
use aos_meta::RecoveryHooks;
use aos_store::{TreeStore, TreeStoreConfig};
use aos_types::EpochId;

fn hooks(root: &std::path::Path, timeout: Duration) -> ProductionRecoveryHooks {
    let store = TreeStore::open(TreeStoreConfig::for_testing(root.join("pool"))).unwrap();
    ProductionRecoveryHooks::new(store, root.join("tmpfs"), root.join("cgroups"))
        .with_stale_kill_timeout(timeout)
}

fn fake_cgroup(dir: &std::path::Path, populated: bool) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("cgroup.events"),
        format!("populated {}\nfrozen 0\n", u8::from(populated)),
    )
    .unwrap();
}

#[test]
fn a_stale_epoch_that_never_empties_fails_r2_after_the_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let mut h = hooks(tmp.path(), Duration::from_millis(300));
    let epoch1 = tmp.path().join("cgroups/epoch-1");
    fake_cgroup(&epoch1, true);
    fake_cgroup(&epoch1.join("w-a"), true);

    let start = Instant::now();
    let err = h
        .kill_stale_epochs(EpochId::new(2).unwrap())
        .expect_err("R2 must not go on while epoch-1 is populated");
    assert!(start.elapsed() >= Duration::from_millis(300), "it waited for the timeout");
    assert!(err.to_string().contains("epoch-1"), "{err}");
    assert_eq!(
        fs::read_to_string(epoch1.join("cgroup.kill")).unwrap().trim(),
        "1",
        "cgroup.kill was written on the epoch directory"
    );
    assert!(epoch1.join("w-a").exists(), "nothing is removed while populated");
}

#[test]
fn an_unreadable_populated_flag_fails_r2() {
    let tmp = tempfile::tempdir().unwrap();
    let mut h = hooks(tmp.path(), Duration::from_millis(50));
    let epoch1 = tmp.path().join("cgroups/epoch-1");
    fs::create_dir_all(&epoch1).unwrap();
    fs::write(epoch1.join("cgroup.events"), "frozen 0\n").unwrap();

    h.kill_stale_epochs(EpochId::new(2).unwrap())
        .expect_err("a cgroup.events without a populated line is an error");
}

#[test]
fn the_current_and_newer_epochs_are_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let mut h = hooks(tmp.path(), Duration::from_millis(50));
    for n in [2, 3] {
        fake_cgroup(&tmp.path().join(format!("cgroups/epoch-{n}")), true);
    }
    fs::create_dir_all(tmp.path().join("cgroups/not-an-epoch")).unwrap();

    h.kill_stale_epochs(EpochId::new(2).unwrap()).unwrap();
    for n in [2, 3] {
        assert!(!tmp.path().join(format!("cgroups/epoch-{n}/cgroup.kill")).exists());
    }
}

//! What limits the disk space of worlds and of the pool (R-046 design, D8).

use super::layers::{Cgroups, MANY_FILES, destroy, exec, names, refused};
use super::*;

const MIB: u64 = 1 << 20;

fn json_as(
    owner: &str,
    aos: &Path,
    sock: &Path,
    args: &[&str],
) -> Result<serde_json::Value, String> {
    let args = [&["--json"], args].concat();
    let (ok, out, err) = run_aos_as(owner, aos, sock, &args);
    if ok { Ok(json_of(&out)) } else { Err(err) }
}

fn create_as(
    owner: &str,
    aos: &Path,
    sock: &Path,
    base: &str,
    more: &[&str],
) -> Result<(String, String), String> {
    let args = [
        "world",
        "create",
        "--lease-ttl-ms",
        "600000",
        "--base",
        base,
    ];
    let w = json_as(owner, aos, sock, &[&args, more].concat())?;
    let id = w["world_id"].as_str().unwrap().to_owned();
    Ok((id, w["fencing_token"].to_string()))
}

fn exec_as(owner: &str, aos: &Path, sock: &Path, w: &(String, String), script: &str) {
    let args = [
        "world", "exec", &w.0, "--fence", &w.1, "--", "/bin/sh", "-c", script,
    ];
    let (ok, _, err) = run_aos_as(owner, aos, sock, &args);
    assert!(ok, "{script}: {err}");
}

fn import_as(owner: &str, aos: &Path, h: &E2eHarness, sock: &Path) -> String {
    let tar = h.base_dir.join("rootfs.tar");
    let frame = json_as(
        owner,
        aos,
        sock,
        &["frame", "import", tar.to_str().unwrap()],
    )
    .unwrap();
    frame["frame_id"].as_str().unwrap().to_owned()
}

/// Takes up all of the pool but what is wanted.
struct Filler<'a> {
    pool: &'a Path,
    file: PathBuf,
}

impl<'a> Filler<'a> {
    fn of(h: &'a E2eHarness) -> Self {
        let pool = h.pool_dir.as_path();
        let file = pool.join("filler");
        Self { pool, file }
    }

    fn free(&self) -> u64 {
        let st = nix::sys::statvfs::statvfs(self.pool).unwrap();
        st.blocks_available() * st.fragment_size()
    }

    fn leave(&self, bytes: u64) {
        let _ = fs::remove_file(&self.file);
        let sync = || {
            assert!(
                Command::new("sync")
                    .arg("-f")
                    .arg(self.pool)
                    .status()
                    .unwrap()
                    .success()
            )
        };
        sync();
        // What was deleted comes back bit by bit.
        let mut before = 0;
        wait_until("the free space settled", 60, || {
            std::thread::sleep(Duration::from_millis(500));
            before == std::mem::replace(&mut before, self.free())
        });
        let mut fill = Command::new("fallocate");
        fill.arg("-l").arg((before - bytes).to_string());
        assert!(fill.arg(&self.file).status().unwrap().success());
        sync();
        assert!(self.free().abs_diff(bytes) < 3 * MIB, "{}", self.free());
    }
}

/// The two wishes of issue 3: a pool says when it fills up, and a world that writes too much gets an
/// error while the others go on.
fn a_world_fills_what_it_may_use(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    let sock = h.sock_path.clone();
    let small = create_as("e2e", &aos, &sock, &base, &["--disk-limit-mib", "64"]).unwrap();
    let other = create_world(&aos, &h, &base, "600000");
    let disk = |w: &(String, String)| {
        let w = json_as("e2e", &aos, &sock, &["world", "get", &w.0]).unwrap();
        ["disk_used_bytes", "disk_limit_bytes"].map(|f| w[f].as_u64().unwrap())
    };
    assert_eq!(disk(&other)[1], 10240 * MIB);
    let fill = "dd if=/dev/zero of=/workspace/big bs=1M count=200 && exit 0; echo x > /workspace/x && \
                /bin/busybox dd if=/dev/zero of=/workspace/y bs=1M count=1; exit 7";
    let out = spawn_exec(&aos, &h, &small.0, &small.1, fill)
        .wait_with_output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(7), "{err}");
    let why = if pool_fs == "xfs" {
        "No space left"
    } else {
        "Disk quota exceeded"
    };
    assert!(err.contains(why), "{err}");
    let [used, limit] = disk(&small);
    assert!(
        limit == 64 * MIB && (60 * MIB..=limit).contains(&used),
        "{used}"
    );

    // The others go on, and so can it.
    exec(
        &aos,
        &h,
        &other,
        "dd if=/dev/zero of=/workspace/big bs=1M count=100 conv=fsync",
    );
    checkpoint_as(&aos, &h, &other.0, &other.1, "durable");
    let frame = checkpoint_as(&aos, &h, &small.0, &small.1, "durable");
    exec(
        &aos,
        &h,
        &small,
        "rm /workspace/big && echo again > /workspace/again",
    );
    let fork = create_world(&aos, &h, &frame, "600000");
    exec(
        &aos,
        &h,
        &fork,
        "ls /workspace/big && dd if=/dev/zero of=/workspace/more bs=1M count=80",
    );
    assert!(
        disk(&fork)[0] < 90 * MIB,
        "it pays for what it was made from"
    );

    // Empty files take up space as well, though XFS does not count it.
    let many = spawn_exec(&aos, &h, &small.0, &small.1, MANY_FILES)
        .wait_with_output()
        .unwrap();
    assert!(!many.status.success());
    exec(&aos, &h, &other, MANY_FILES);

    for (mib, code) in [("15", "INVALID_ARGUMENT"), ("10241", "INVALID_ARGUMENT")] {
        let e = create_as("e2e", &aos, &sock, &base, &["--disk-limit-mib", mib]).unwrap_err();
        assert!(e.contains("disk_limit_bytes"), "{code}: {e}");
    }
    assert_eq!(names(&h, "worlds").len(), 3);
}

#[test]
fn live_a_world_on_xfs_fills_what_it_may_use() {
    a_world_fills_what_it_may_use("xfs");
}

#[test]
fn live_a_world_on_ext4_fills_what_it_may_use() {
    a_world_fills_what_it_may_use("ext4");
}

/// First there are no new worlds and imports, then no checkpoints.
fn a_pool_keeps_a_reserve(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let (aos, _) = start_with_base_frame(&mut h);
    let sock = h.sock_path.clone();
    let world = |owner: &'static str| {
        let base = import_as(owner, &aos, &h, &sock);
        let w = create_as(owner, &aos, &sock, &base, &[]).unwrap();
        let write = "dd if=/dev/zero of=/workspace/big bs=1M count=100 conv=fsync";
        exec_as(owner, &aos, &sock, &w, write);
        (owner, base, w)
    };
    let (a, b) = (world("a"), world("b"));
    // XFS shares the large file, which is no work that could be stopped in the middle.
    exec_as("a", &aos, &sock, &a.2, MANY_FILES);
    let spawn = |(owner, _, w): &(&str, String, (String, String))| {
        let mut cmd = Command::new(&aos);
        cmd.arg("--socket").arg(&sock).args(["--owner", owner]);
        cmd.args(["world", "checkpoint", &w.0, "--fence", &w.1]);
        cmd.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let status = || json_as("a", &aos, &sock, &["pool"]).unwrap();
    let s = status();
    let [total, reserve] = ["total_bytes", "reserve_bytes"].map(|f| s[f].as_u64().unwrap());
    assert_eq!(reserve, total / 10);
    assert_eq!(s["accepts_worlds"], true);

    let filler = Filler::of(&h);
    // An import that needs more than there is ends when it has got so far. Btrfs counts what is
    // written once it is on disk.
    filler.leave(reserve + 30 * MIB);
    let large = h.base_dir.join("large");
    fs::create_dir(&large).unwrap();
    fs::write(large.join("f"), vec![7; 60 * MIB as usize]).unwrap();
    let tar = h.base_dir.join("large.tar");
    let made = Command::new("tar")
        .arg("-cf")
        .arg(&tar)
        .arg("-C")
        .arg(&large)
        .arg("f")
        .status();
    assert!(made.unwrap().success());
    let import = ["frame", "import", tar.to_str().unwrap()];
    if pool_fs != "btrfs" {
        let frames = names(&h, "objects").len();
        let e = json_as("a", &aos, &sock, &import).unwrap_err();
        assert!(e.contains("the pool is full"), "{e}");
        assert_eq!(names(&h, "objects").len(), frames);
    }

    filler.leave(reserve - 10 * MIB);
    let s = status();
    assert_eq!(s["accepts_worlds"], false);
    assert!(s["free_bytes"].as_u64().unwrap() < reserve);
    let e = create_as("a", &aos, &sock, &a.1, &[]).unwrap_err();
    assert!(e.contains("the pool is full"), "{e}");
    let small = h.base_dir.join("rootfs.tar");
    let e = json_as(
        "a",
        &aos,
        &sock,
        &["frame", "import", small.to_str().unwrap()],
    )
    .unwrap_err();
    assert!(e.contains("the pool is full"), "{e}");
    assert!(spawn(&a).wait_with_output().unwrap().status.success());

    let quarter = reserve / 4;
    if pool_fs != "btrfs" {
        // Either of them fits, but not both.
        filler.leave(quarter + 150 * MIB);
        let mut first = spawn(&a);
        let (thaw, _) = Cgroups::of(&h).hold(&a.2.0, &mut first);
        let e = refused(spawn(&b));
        assert!(e.contains("checkpoints in progress"), "{e}");
        drop(thaw);
        assert!(first.wait_with_output().unwrap().status.success());
        filler.leave(quarter + 150 * MIB);
        assert!(spawn(&b).wait_with_output().unwrap().status.success());
    }
    filler.leave(quarter - 5 * MIB);
    let e = refused(spawn(&a));
    assert!(e.contains("the pool is full"), "{e}");
    exec_as("a", &aos, &sock, &a.2, "echo x > /workspace/again");
    fs::remove_file(&filler.file).unwrap();
    // Btrfs counts it as free with its next transaction, which may be half a minute away.
    let sync = Command::new("sync").arg("-f").arg(&h.pool_dir).status();
    assert!(sync.unwrap().success());
    wait_until("new worlds are accepted", 20, || {
        status()["accepts_worlds"] == true
    });
    create_as("a", &aos, &sock, &a.1, &[]).unwrap();
    assert!(names(&h, "staging").is_empty());
}

#[test]
fn live_a_pool_on_xfs_keeps_a_reserve() {
    a_pool_keeps_a_reserve("xfs");
}

#[test]
fn live_a_pool_on_ext4_keeps_a_reserve() {
    a_pool_keeps_a_reserve("ext4");
}

#[test]
fn live_a_pool_on_btrfs_keeps_a_reserve() {
    a_pool_keeps_a_reserve("btrfs");
}

/// An owner cannot get around its limits by destroying worlds faster than they are deleted.
#[test]
fn live_destroyed_worlds_count_until_they_are_deleted() {
    let Some(mut h) = E2eHarness::with_pool("xfs") else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let aos = build_aos();
    prepare_clean_rootfs_tar(&h.base_dir);
    let owners = h.base_dir.join("owners.json");
    fs::write(&owners, r#"{"owners":["a","b"]}"#).unwrap();
    let args = [
        "--max-worlds-per-owner",
        "1",
        "--owners-file",
        owners.to_str().unwrap(),
    ];
    h.start_agentd_with(&agentd, &args);
    let sock = |o: &str| {
        h.sock_path
            .with_file_name("owners")
            .join(o)
            .join("agentd.sock")
    };
    let (a, b) = (sock("a"), sock("b"));
    wait_until("the owners' sockets", 10, || a.exists() && b.exists());
    let base = import_as("a", &aos, &h, &a);
    let create = || create_as("a", &aos, &a, &base, &[]);
    let destroy = |w: &(String, String)| {
        json_as("a", &aos, &a, &["world", "destroy", &w.0, "--fence", &w.1]).unwrap();
    };

    let one = create().unwrap();
    exec_as("a", &aos, &a, &one, MANY_FILES);
    destroy(&one);
    let mut worker = Vec::new();
    wait_until("the deletion", 10, || {
        worker = Cgroups::below(&Cgroups::of(&h).workers, "u-");
        !worker.is_empty()
    });
    let stopped = Thaw(worker[0].join("cgroup.freeze"));
    fs::write(&stopped.0, "1").unwrap();
    let two = create().expect("one world is being deleted, and none runs");
    assert!(create().is_err());
    destroy(&two);
    assert_eq!(names(&h, "trash").len(), 2, "too late");
    let e = create().unwrap_err();
    assert!(e.contains("still being deleted"), "{e}");
    let theirs = import_as("b", &aos, &h, &b);
    create_as("b", &aos, &b, &theirs, &[]).unwrap();
    drop(stopped);
    wait_until("the worlds deleted", 60, || names(&h, "trash").is_empty());
    destroy(&create().unwrap());
    create().unwrap();
}

#[test]
fn live_a_pool_that_cannot_limit_worlds_says_so() {
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let limit = ["--disk-limit-mib", "64"];
    let Some(mut h) = E2eHarness::with_pool("btrfs") else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    let e = create_as("e2e", &aos, &h.sock_path, &base, &limit).unwrap_err();
    assert!(e.contains("XFS or ext4"), "{e}");
    let w = create_world(&aos, &h, &base, "600000");
    let info = json_as("e2e", &aos, &h.sock_path, &["world", "get", &w.0]).unwrap();
    assert_eq!(info["disk_limit_bytes"], 0);
    h.stop_agentd();
    let refuses = |h: &E2eHarness, args: &[&str], why: &str| {
        let out = h.production_command(&agentd, args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains(why), "{err}");
    };
    refuses(&h, &["--world-disk-max-mib", "64"], "project quotas");
    drop(h);

    let mut h = E2eHarness::with_pool("xfs").unwrap();
    refuses(&h, &["--world-disk-max-mib", "15"], "at least 16");
    let run = |cmd: &mut Command| assert!(cmd.status().unwrap().success());
    run(Command::new("umount").arg(&h.pool_dir));
    run(Command::new("mount")
        .args(["-o", "loop"])
        .arg(&h.img_path)
        .arg(&h.pool_dir));
    refuses(&h, &[], "prjquota");
    prepare_clean_rootfs_tar(&h.base_dir);
    h.start_agentd_with(&agentd, &["--allow-unlimited-disk"]);
    let log = fs::read_to_string(h.base_dir.join("agentd.log")).unwrap();
    assert!(log.contains("one world can fill it"), "{log}");
    let base = import_as("e2e", &aos, &h, &h.sock_path);
    let e = create_as("e2e", &aos, &h.sock_path, &base, &limit).unwrap_err();
    assert!(e.contains("prjquota"), "{e}");
    let w = create_world(&aos, &h, &base, "600000");
    exec(&aos, &h, &w, "echo x > /workspace/x");
    checkpoint_as(&aos, &h, &w.0, &w.1, "durable");
    destroy(&aos, &h, &w);
}

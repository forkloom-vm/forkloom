//! What only pools on XFS and ext4 do (R-046 design). The tests above cover them as well, with
//! `FORKLOOM_E2E_POOL`.

use super::merge::{deepen, hold_merge};
use super::*;

/// The names in `dir` of the pool.
pub(super) fn names(h: &E2eHarness, dir: &str) -> Vec<String> {
    dir_entries(&h.pool_dir.join(dir))
}

pub(super) fn exec(
    aos: &Path,
    h: &E2eHarness,
    (wid, fence): &(String, String),
    script: &str,
) -> String {
    let out = spawn_exec(aos, h, wid, fence, script)
        .wait_with_output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_owned();
    let status = out.status;
    assert!(
        status.success(),
        "{status}: {script}: {}",
        text(&out.stderr)
    );
    text(&out.stdout)
}

fn worlds_share_a_layer_and_leave_nothing(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    assert_eq!(names(&h, "layers").len(), 1);
    let log = fs::read_to_string(h.base_dir.join("agentd.log")).unwrap();
    assert!(!log.contains("ballast"), "{log}");
    let (one, two) = (
        create_world(&aos, &h, &base, "600000"),
        create_world(&aos, &h, &base, "600000"),
    );
    let mess = "echo one > /workspace/app.txt; mkdir -p /workspace/a/b/c; echo x > /workspace/a/b/c/f; \
                /bin/busybox chmod 0 /workspace/a/b/c/f /workspace/a/b/c /workspace/a/b; \
                /bin/busybox ln -s / /workspace/l; rm /bin/hostname; ls /bin";
    let before = exec(&aos, &h, &two, "cat /workspace/app.txt");
    assert!(!exec(&aos, &h, &one, mess).contains("hostname"));
    assert_eq!(exec(&aos, &h, &one, "cat /workspace/app.txt"), "one");
    assert_eq!(
        exec(
            &aos,
            &h,
            &two,
            "cat /workspace/app.txt && ls /bin/hostname > /dev/null"
        ),
        before
    );
    assert_eq!(names(&h, "worlds").len(), 2);

    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "destroy", &one.0, "--fence", &one.1],
    );
    assert!(ok, "{err}");
    assert_eq!(names(&h, "worlds").len(), 1);
    wait_until("the world's files deleted", 20, || {
        names(&h, "trash").is_empty()
    });
    assert_eq!(exec(&aos, &h, &two, "cat /workspace/app.txt"), before);

    // What a killed agentd left behind goes at the next start; the frame stays.
    exec(&aos, &h, &two, "echo two > /workspace/two");
    h.start_agentd(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")));
    assert!(names(&h, "worlds").is_empty());
    wait_until("the lost world's files deleted", 20, || {
        names(&h, "trash").is_empty()
    });
    let three = create_world(&aos, &h, &base, "600000");
    assert_eq!(exec(&aos, &h, &three, "cat /workspace/app.txt"), before);

    // A layer lives as long as a frame or a world has it.
    let (ok, _, err) = run_aos(
        &aos,
        &h.sock_path,
        &["world", "destroy", &three.0, "--fence", &three.1],
    );
    assert!(ok, "{err}");
    let (ok, _, err) = run_aos(&aos, &h.sock_path, &["frame", "delete", &base]);
    assert!(ok, "{err}");
    wait_until("the frame and its layer deleted", 60, || {
        ["objects", "layers", "trash", "staging"]
            .iter()
            .all(|d| names(&h, d).is_empty())
    });
}

#[test]
fn live_worlds_on_xfs_share_a_layer_and_leave_nothing() {
    worlds_share_a_layer_and_leave_nothing("xfs");
}

#[test]
fn live_worlds_on_ext4_share_a_layer_and_leave_nothing() {
    worlds_share_a_layer_and_leave_nothing("ext4");
}

/// Where the cgroups of worlds and of the workers that copy them are.
pub(super) struct Cgroups {
    pub(super) worlds: PathBuf,
    pub(super) workers: PathBuf,
}

impl Cgroups {
    pub(super) fn of(h: &E2eHarness) -> Self {
        let (worlds, workers) = (h.cgroup_root.clone(), h.cgroup_root.clone());
        Self { worlds, workers }
    }

    pub(super) fn below(root: &Path, prefix: &str) -> Vec<PathBuf> {
        let epochs = fs::read_dir(root).into_iter().flatten().flatten();
        let all = epochs.flat_map(|e| fs::read_dir(e.path()).into_iter().flatten().flatten());
        all.map(|e| e.path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(prefix))
            .collect()
    }

    fn world(&self, wid: &str) -> PathBuf {
        Self::below(&self.worlds, &format!("w-{wid}")).remove(0)
    }

    /// Stop the worker that copies the frozen world `wid` for the checkpoint `cp`.
    pub(super) fn hold(&self, wid: &str, cp: &mut Child) -> (Thaw, PathBuf) {
        let world = self.world(wid);
        wait_until("the world frozen", 60, || {
            if let Some(status) = cp.try_wait().unwrap() {
                let err = std::io::read_to_string(cp.stderr.take().unwrap());
                panic!("over before it was seen, {status}: {err:?}");
            }
            is_frozen(&world)
        });
        let worker = Self::below(&self.workers, "u-").remove(0);
        let thaw = Thaw(worker.join("cgroup.freeze"));
        fs::write(&thaw.0, "1").unwrap();
        wait_until("the worker frozen", 5, || is_frozen(&worker));
        assert!(!pids(&worker).is_empty() && is_frozen(&world), "too late");
        (thaw, worker)
    }
}

pub(super) fn is_frozen(cgroup: &Path) -> bool {
    let events = fs::read_to_string(cgroup.join("cgroup.events"));
    events.is_ok_and(|e| e.contains("frozen 1"))
}

pub(super) fn pids(cgroup: &Path) -> Vec<String> {
    let procs = fs::read_to_string(cgroup.join("cgroup.procs")).unwrap();
    procs.lines().map(str::to_owned).collect()
}

/// So many files that the copy can be stopped in the middle.
pub(super) const MANY_FILES: &str = "i=0; while [ $i -lt 30 ]; do mkdir -p /workspace/many/$i; j=0; \
    while [ $j -lt 1000 ]; do : > /workspace/many/$i/$j; j=$((j+1)); done; i=$((i+1)); done";

fn large_world(aos: &Path, h: &E2eHarness, base: &str, ttl_ms: &str) -> (String, String) {
    let w = create_world(aos, h, base, ttl_ms);
    exec(aos, h, &w, MANY_FILES);
    w
}

/// Tell `agentd` to end; how long that took.
pub(super) fn terminate(h: &mut E2eHarness) -> Duration {
    let daemon = h.daemon.as_mut().unwrap();
    let start = std::time::Instant::now();
    let term = Command::new("kill").arg(daemon.id().to_string()).status();
    assert!(term.unwrap().success());
    daemon.wait().unwrap();
    start.elapsed()
}

pub(super) fn refused(cp: Child) -> String {
    let out = cp.wait_with_output().unwrap();
    assert!(!out.status.success(), "a frame was made");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

pub(super) fn destroy(aos: &Path, h: &E2eHarness, (wid, fence): &(String, String)) {
    let args = ["world", "destroy", wid, "--fence", fence];
    let (ok, _, err) = run_aos(aos, &h.sock_path, &args);
    assert!(ok, "{err}");
}

/// Nothing but these frames, and what they and `worlds` worlds are made of.
pub(super) fn assert_only(h: &E2eHarness, frames: usize, worlds: usize, what: &str) {
    assert_eq!(names(h, "objects").len(), frames, "{what}");
    assert_eq!(names(h, "worlds").len(), worlds, "{what}");
    wait_until(what, 60, || {
        names(h, "staging").is_empty() && names(h, "trash").is_empty()
    });
}

/// The frame is what was there at one moment. Commands wait for that, processes just stand still.
fn a_checkpoint_is_one_moment_of_the_world(pool_fs: &str) {
    use std::os::unix::fs::MetadataExt;
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let aos = build_aos();
    let tar = prepare_clean_rootfs_tar(&h.base_dir);
    let more = h.base_dir.join("more");
    fs::create_dir_all(more.join("theirs")).unwrap();
    fs::write(more.join("theirs/f"), "before").unwrap();
    fs::write(more.join("theirs/gone"), "").unwrap();
    fs::write(more.join("theirs/s"), "").unwrap();
    let mut append = Command::new("tar");
    append
        .args(["--mode=a+rwx", "--format=ustar", "-rf"])
        .arg(&tar);
    append.arg("-C").arg(&more).arg("theirs");
    assert!(append.status().unwrap().success());
    h.start_agentd(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")));
    let import = ["--json", "frame", "import", tar.to_str().unwrap()];
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &import);
    assert!(ok, "{err}");
    let base = json_of(&out)["frame_id"].as_str().unwrap().to_owned();
    // Files of someone else, to be changed in a world. `ImportTar` makes them all root's.
    let layer = h
        .pool_dir
        .join("layers")
        .join(&names(&h, "layers")[0])
        .join("t/theirs");
    for path in [layer.join("f"), layer] {
        std::os::unix::fs::chown(path, Some(1000), Some(1001)).unwrap();
    }

    let w = large_world(&aos, &h, &base, "600000");
    let change = "set -e; B=/bin/busybox; echo -n after > /theirs/f; rm /theirs/gone /bin/hostname
        $B truncate -s 1000000000 /workspace/sparse; echo end >> /workspace/sparse
        $B ln /theirs/f /theirs/link; mkdir /workspace/closed; echo x > /workspace/closed/f
        $B chmod 0 /workspace/closed/f /workspace/closed; $B chmod 4711 /workspace/app.txt; $B chmod 555 /";
    exec(&aos, &h, &w, change);
    let count = "n=0; while :; do n=$((n+1)); echo $n > /workspace/count.new; \
                 /bin/busybox mv /workspace/count.new /workspace/count; done";
    let args = [
        "world", "exec", &w.0, "--fence", &w.1, "--detach", "--", "/bin/sh", "-c", count,
    ];
    let (ok, _, err) = run_aos(&aos, &h.sock_path, &args);
    assert!(ok, "{err}");
    let live = h
        .pool_dir
        .join(format!("worlds/w-{}/up/workspace/count", w.0));
    wait_until("the process counts", 10, || live.exists());

    let mut cp = spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable");
    let (thaw, _) = Cgroups::of(&h).hold(&w.0, &mut cp);
    let then = fs::read_to_string(&live).unwrap();
    let mut late = spawn_exec(&aos, &h, &w.0, &w.1, "echo late > /workspace/late");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(fs::read_to_string(&live).unwrap(), then);
    assert!(late.try_wait().unwrap().is_none() && cp.try_wait().unwrap().is_none());
    drop(thaw);
    let frame = checkpoint_frame(cp);
    assert!(late.wait().unwrap().success());
    wait_until("the process counts on", 10, || {
        fs::read_to_string(&live).is_ok_and(|n| n != then)
    });
    assert_only(&h, 2, 1, "after the checkpoint");

    let fork = create_world(&aos, &h, &frame, "600000");
    assert_eq!(exec(&aos, &h, &fork, "cat /workspace/count"), then.trim());
    let same = "B=/bin/busybox; $B test ! -e /workspace/late || exit 1
        [ $($B find /workspace/many -type f | $B wc -l) = 30000 ] || exit 2
        [ $(cat /theirs/f) = after ] && [ $(cat /theirs/link) = after ] || exit 3
        $B test ! -e /theirs/gone -a ! -e /bin/hostname || exit 4
        [ $($B stat -c %u:%g:%a:%h /theirs/f) = 1000:1001:777:2 ] || exit 5
        [ $($B stat -c %u:%g:%a /theirs) = 1000:1001:777 ] || exit 6
        [ $($B stat -c %s:%b /workspace/sparse) != 1000000004:0 ] || exit 7
        [ $($B stat -c %b /workspace/sparse) -lt 1000 ] || exit 8
        [ $($B stat -c %s /workspace/sparse) = 1000000004 ] || exit 9
        [ $($B stat -c %a /workspace/closed /workspace/app.txt / | $B tr '\\n' ' ' | $B tr -d ' ') = 04711555 ] || exit 10";
    exec(&aos, &h, &fork, same);
    // Two frames share the first layer; what was copied is a second one.
    assert_eq!(names(&h, "layers").len(), 2);
    assert_eq!(
        fs::metadata(h.pool_dir.join("layers")).unwrap().mode() & 0o77,
        0
    );
    destroy(&aos, &h, &fork);
    destroy(&aos, &h, &w);
    for f in [&base, &frame] {
        let (ok, _, err) = run_aos(&aos, &h.sock_path, &["frame", "delete", f]);
        assert!(ok, "{err}");
    }
    wait_until("the frames deleted", 60, || names(&h, "layers").is_empty());
    assert_only(&h, 0, 0, "in the end");
}

#[test]
fn live_a_checkpoint_on_xfs_is_one_moment_of_the_world() {
    a_checkpoint_is_one_moment_of_the_world("xfs");
}

#[test]
fn live_a_checkpoint_on_ext4_is_one_moment_of_the_world() {
    a_checkpoint_is_one_moment_of_the_world("ext4");
}

/// Whatever ends a copy: the world runs on, and there is nothing of the frame.
fn a_checkpoint_that_fails_leaves_nothing(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let (aos, base) = start_with_base_frame(&mut h);
    h.start_agentd_with(&agentd, &["--checkpoint-freeze-max-seconds", "5"]);
    let cgroups = Cgroups::of(&h);
    let w = large_world(&aos, &h, &base, "600000");
    let check = |h: &E2eHarness, what: &str| {
        assert!(!is_frozen(&cgroups.world(&w.0)), "{what}");
        exec(&aos, h, &w, "echo x > /workspace/again");
        assert_only(h, 1, 1, what);
        assert_eq!(names(h, "layers").len(), 1, "{what}");
    };

    let mut cp = spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable");
    let (thaw, worker) = cgroups.hold(&w.0, &mut cp);
    fs::write(worker.join("cgroup.kill"), "1").unwrap();
    let err = refused(cp);
    assert!(err.contains("worker ended without a reply"), "{err}");
    drop(thaw);
    check(&h, "worker killed");

    let mut cp = spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable");
    let (thaw, _) = cgroups.hold(&w.0, &mut cp);
    let err = refused(cp);
    for part in [
        "longer than 5 s",
        "it runs on",
        "files and",
        "--checkpoint-freeze-max-seconds",
    ] {
        assert!(err.contains(part), "{part}: {err}");
    }
    drop(thaw);
    check(&h, "too slow");

    let mut cp = spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable");
    let (thaw, _) = cgroups.hold(&w.0, &mut cp);
    let st = nix::sys::statvfs::statvfs(&h.pool_dir).unwrap();
    let left = st.blocks_available() * st.fragment_size() - (20 << 20);
    let filler = h.pool_dir.join("staging/filler");
    let fill = Command::new("fallocate")
        .arg("-l")
        .arg(left.to_string())
        .arg(&filler)
        .status();
    assert!(fill.unwrap().success());
    let err = refused(cp);
    assert!(err.contains("the pool is full"), "{err}");
    drop(thaw);
    fs::remove_file(filler).unwrap();
    check(&h, "pool full");

    // Nobody waits for a copy of a world that is to go, or for an agentd that is to end.
    let gone = large_world(&aos, &h, &base, "600000");
    let mut cp = spawn_checkpoint(&aos, &h, &gone.0, &gone.1, "durable");
    let (thaw, _) = cgroups.hold(&gone.0, &mut cp);
    let start = std::time::Instant::now();
    destroy(&aos, &h, &gone);
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "waited for the copy"
    );
    let err = refused(cp);
    assert!(err.contains("not running"), "{err}");
    drop(thaw);
    check(&h, "world destroyed");

    let mut cp = spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable");
    let (thaw, _) = cgroups.hold(&w.0, &mut cp);
    assert!(
        terminate(&mut h) < Duration::from_secs(4),
        "waited for the copy"
    );
    refused(cp);
    drop(thaw);
    assert!(names(&h, "staging").is_empty(), "not cleaned up");
    h.start_agentd(&agentd);
    assert_only(&h, 1, 0, "told to end");

    let w = large_world(&aos, &h, &base, "600000");
    let mut cp = spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable");
    let (_thaw, worker) = cgroups.hold(&w.0, &mut cp);
    let pid = pids(&worker).remove(0);
    h.stop_agentd();
    refused(cp);
    h.start_agentd(&agentd);
    assert_only(&h, 1, 0, "killed");
    assert!(!worker.exists() && !Path::new("/proc").join(pid).exists());
    assert_eq!(names(&h, "layers").len(), 1);
}

#[test]
fn live_a_checkpoint_on_xfs_that_fails_leaves_nothing() {
    a_checkpoint_that_fails_leaves_nothing("xfs");
}

#[test]
fn live_a_checkpoint_on_ext4_that_fails_leaves_nothing() {
    a_checkpoint_that_fails_leaves_nothing("ext4");
}

/// A world has taken all the space there is. Destroying it, or the next start after a crash, gives
/// that back, though nothing can be added to `trash/` at first.
fn a_full_pool_empties_with_its_world(pool_fs: &str, crash: bool) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    let w = create_world(&aos, &h, &base, "600000");
    exec(
        &aos,
        &h,
        &w,
        "mkdir /d; for i in $(seq 500); do mkdir -p /d/$i/s; echo > /d/$i/s/f; done",
    );
    // XFS keeps a short directory in its inode. Full, it takes a block for one more name.
    let trash = h.pool_dir.join("trash");
    let names = (0..200).map(|i| trash.join(format!("{i:026}")));
    let mut made = Vec::new();
    for name in names {
        fs::create_dir(&name).unwrap();
        made.push(name);
        if fs::metadata(&trash).unwrap().len() >= 4096 {
            break;
        }
    }
    if pool_fs == "xfs" {
        fs::remove_dir(made.pop().unwrap()).unwrap();
        assert!(fs::metadata(&trash).unwrap().len() < 4096);
    }
    exec(
        &aos,
        &h,
        &w,
        "for m in 512 64 8 1; do i=0; while fallocate -l ${m}M /d/1/s/$m.$i; do i=$((i+1)); done; \
         done 2>/dev/null; dd if=/dev/zero of=/d/1/s/last bs=4k 2>/dev/null; sync; true",
    );
    let free = |h: &E2eHarness| {
        let st = nix::sys::statvfs::statvfs(&h.pool_dir).unwrap();
        st.blocks_available() * st.fragment_size()
    };
    assert!(free(&h) < 1 << 20, "{} bytes are free", free(&h));

    if crash {
        let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
        h.start_agentd(&agentd);
    } else {
        destroy(&aos, &h, &w);
    }
    wait_until("the space is back", 90, || free(&h) > 1 << 30);
    assert_only(&h, 1, 0, "destroyed");
}

#[test]
fn live_a_full_pool_on_xfs_empties_with_its_world() {
    a_full_pool_empties_with_its_world("xfs", false);
}

#[test]
fn live_a_full_pool_on_ext4_empties_with_its_world() {
    a_full_pool_empties_with_its_world("ext4", false);
}

#[test]
fn live_a_full_pool_on_xfs_empties_after_a_crash() {
    a_full_pool_empties_with_its_world("xfs", true);
}

#[test]
fn live_a_full_pool_on_ext4_empties_after_a_crash() {
    a_full_pool_empties_with_its_world("ext4", true);
}

/// Owners that keep their worlds or the copying busy do not keep others from it.
#[test]
fn live_checkpoints_of_layers_wait_in_line() {
    let Some(mut h) = E2eHarness::with_pool("xfs") else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let (aos, base) = start_with_base_frame(&mut h);
    let cgroups = Cgroups::of(&h);
    let as_owner = |h: &E2eHarness, owner: &str, args: &[&str]| {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let (ok, out, err) = run_aos_as(owner, &aos, &h.sock_path, &all);
        assert!(ok, "{owner} {args:?}: {err}");
        out
    };
    let spawn_as = |h: &E2eHarness, owner: &str, args: &[&str]| {
        let mut cmd = Command::new(&aos);
        cmd.arg("--socket")
            .arg(&h.sock_path)
            .args(["--owner", owner])
            .args(args);
        cmd.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let tar = h.base_dir.join("rootfs.tar");
    let world_of = |h: &E2eHarness, owner: &str| {
        let out = as_owner(h, owner, &["frame", "import", tar.to_str().unwrap()]);
        let frame = json_of(&out)["frame_id"].as_str().unwrap().to_owned();
        let args = [
            "world",
            "create",
            "--base",
            &frame,
            "--lease-ttl-ms",
            "600000",
        ];
        let w = json_of(&as_owner(h, owner, &args));
        let id = w["world_id"].as_str().unwrap().to_owned();
        (id, w["fencing_token"].as_u64().unwrap().to_string())
    };
    drop(base);

    // A merge takes nobody's turn.
    let d = world_of(&h, "d");
    let args = ["world", "exec", &d.0, "--fence", &d.1, "--", "/bin/sh"];
    as_owner(&h, "d", &[&args[..], &["-c", MANY_FILES]].concat());
    let deep = as_owner(&h, "d", &["world", "checkpoint", &d.0, "--fence", &d.1]);
    let deep = json_of(&deep)["frame_id"].as_str().unwrap().to_owned();
    h.stop_agentd();
    deepen(&h, &deep);
    h.start_agentd(&agentd);
    let mut merging = spawn_as(&h, "d", &["world", "create", "--base", &deep]);
    let merge = hold_merge(&h);

    // Both could copy at a time, but wait for a command of their own world.
    let (a, b, c) = (world_of(&h, "a"), world_of(&h, "b"), world_of(&h, "c"));
    let mut busy = Vec::new();
    for (owner, w) in [("a", &a), ("b", &b)] {
        let sleep = [
            "world",
            "exec",
            &w.0,
            "--fence",
            &w.1,
            "--",
            "/bin/busybox",
            "sleep",
            "8",
        ];
        busy.push(spawn_as(&h, owner, &sleep));
        let exec = cgroups.world(&w.0).join("exec");
        wait_until("a command runs", 10, || {
            exec.exists() && !pids(&exec).is_empty()
        });
        busy.push(spawn_as(
            &h,
            owner,
            &["world", "checkpoint", &w.0, "--fence", &w.1],
        ));
    }
    std::thread::sleep(Duration::from_millis(500));
    as_owner(&h, "c", &["world", "checkpoint", &c.0, "--fence", &c.1]);
    for child in &mut busy {
        assert!(child.try_wait().unwrap().is_none(), "it was not busy");
    }
    assert!(merging.try_wait().unwrap().is_none());
    drop(merge);
    assert!(merging.wait_with_output().unwrap().status.success());
    for child in busy {
        assert!(child.wait_with_output().unwrap().status.success());
    }

    // More than there are turns, all at once.
    let all = [("a", &a), ("b", &b), ("c", &c)];
    for (owner, w) in all {
        let args = [
            "world", "exec", &w.0, "--fence", &w.1, "--", "/bin/sh", "-c", MANY_FILES,
        ];
        as_owner(&h, owner, &args);
    }
    let checkpoint = |(o, w): (&str, &(String, String))| {
        spawn_as(&h, o, &["world", "checkpoint", &w.0, "--fence", &w.1])
    };
    let mut running = all.map(checkpoint);
    let mut most = 0;
    while running.iter_mut().any(|c| c.try_wait().unwrap().is_none()) {
        most = most.max(Cgroups::below(&cgroups.workers, "u-").len());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(most, 2);
    for child in running {
        assert!(child.wait_with_output().unwrap().status.success());
    }

    // One at a time.
    h.start_agentd_with(&agentd, &["--max-concurrent-copies", "1"]);
    let (a, b, c) = (world_of(&h, "a"), world_of(&h, "b"), world_of(&h, "c"));
    for w in [&a, &c] {
        let owner = if w == &a { "a" } else { "c" };
        let args = [
            "world", "exec", &w.0, "--fence", &w.1, "--", "/bin/sh", "-c", MANY_FILES,
        ];
        as_owner(&h, owner, &args);
    }
    let mut first = spawn_as(&h, "a", &["world", "checkpoint", &a.0, "--fence", &a.1]);
    let (thaw, _) = cgroups.hold(&a.0, &mut first);
    let second = spawn_as(&h, "b", &["world", "checkpoint", &b.0, "--fence", &b.1]);
    std::thread::sleep(Duration::from_millis(500));
    let mut third = spawn_as(&h, "c", &["world", "checkpoint", &c.0, "--fence", &c.1]);
    std::thread::sleep(Duration::from_millis(500));
    // It waits, but is not frozen for that.
    assert!(!is_frozen(&cgroups.world(&b.0)) && !is_frozen(&cgroups.world(&c.0)));
    assert_eq!(Cgroups::below(&cgroups.workers, "u-").len(), 1);
    let start = std::time::Instant::now();
    as_owner(&h, "b", &["world", "destroy", &b.0, "--fence", &b.1]);
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "waited for its turn"
    );
    let err = refused(second);
    assert!(err.contains("not running"), "{err}");
    assert!(third.try_wait().unwrap().is_none());
    drop(thaw);
    for child in [first, third] {
        assert!(child.wait_with_output().unwrap().status.success());
    }

    // An agentd that is to end ends those that wait, too.
    let mut first = spawn_as(&h, "a", &["world", "checkpoint", &a.0, "--fence", &a.1]);
    let _held = cgroups.hold(&a.0, &mut first);
    let second = spawn_as(&h, "c", &["world", "checkpoint", &c.0, "--fence", &c.1]);
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        terminate(&mut h) < Duration::from_secs(4),
        "waited for its turn"
    );
    refused(first);
    refused(second);
}

/// A checkpoint is as good as the lease it was begun with, but keeps nobody's world alive.
#[test]
fn live_a_lease_that_ends_during_a_copy_ends_the_world_after_it() {
    let Some(mut h) = E2eHarness::with_pool("xfs") else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    let cgroups = Cgroups::of(&h);
    let w = create_world(&aos, &h, &base, "3000");
    let renew = || {
        let args = ["world", "renew-lease", &w.0, "--fence", &w.1];
        let (ok, _, err) = run_aos(&aos, &h.sock_path, &args);
        assert!(ok, "{err}");
    };
    let mut files = spawn_exec(&aos, &h, &w.0, &w.1, MANY_FILES);
    while files.try_wait().unwrap().is_none() {
        renew();
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(files.wait().unwrap().success());
    renew();
    let mut cp = spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable");
    let (thaw, _) = cgroups.hold(&w.0, &mut cp);
    std::thread::sleep(Duration::from_secs(5));
    assert!(cp.try_wait().unwrap().is_none());
    drop(thaw);
    let frame = checkpoint_frame(cp);
    wait_until("the world reaped", 20, || names(&h, "worlds").is_empty());
    let fork = create_world(&aos, &h, &frame, "600000");
    exec(&aos, &h, &fork, "ls /workspace/many/29/999");
}

/// The frame is whole when the world cannot go on.
#[test]
fn live_a_world_that_does_not_thaw_is_unusable_but_its_frame_is_not() {
    let Some(mut h) = E2eHarness::with_pool("xfs") else {
        return;
    };
    let pod = container::Pod::new(&(4096u64 << 20).to_string());
    h.agentd_wrapper = pod.wrapper(true);
    h.in_container = true;
    let aos = build_aos();
    let tar = prepare_clean_rootfs_tar(&h.base_dir);
    #[rustfmt::skip]
    let flags = [
        "--container-cgroup", "--agentd-memory-reserve-mib", "512",
        "--unpack-memory-max-mib", "512", "--materialize-memory-max-mib", "512",
    ];
    h.start_agentd_with(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")), &flags);
    let import = ["--json", "frame", "import", tar.to_str().unwrap()];
    let (ok, out, err) = run_aos(&aos, &h.sock_path, &import);
    assert!(ok, "{err}");
    let base = json_of(&out)["frame_id"].as_str().unwrap().to_owned();
    let cgroups = Cgroups {
        worlds: pod.0.join("forkloom"),
        workers: pod.0.join("workers"),
    };
    let w = large_world(&aos, &h, &base, "600000");
    let mut cp = spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable");
    let (thaw, _) = cgroups.hold(&w.0, &mut cp);
    // With the parent frozen, thawing the world does nothing.
    let all = Thaw(cgroups.worlds.join("cgroup.freeze"));
    fs::write(&all.0, "1").unwrap();
    drop(thaw);
    let frame = checkpoint_frame(cp);
    drop(all);
    let out = spawn_exec(&aos, &h, &w.0, &w.1, ":")
        .wait_with_output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("destroy it"), "{err}");
    let err = refused(spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable"));
    assert!(err.contains("destroy it"), "{err}");
    destroy(&aos, &h, &w);
    let fork = create_world(&aos, &h, &frame, "600000");
    exec(&aos, &h, &fork, "ls /workspace/many/29/999");
    assert_only(&h, 2, 1, "in the end");
}

/// A patch between frames is one between what they show, whatever layers they have in common.
fn patches_between_frames(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    let step = |from: &str, script: &str| {
        let w = create_world(&aos, &h, from, "600000");
        exec(&aos, &h, &w, script);
        let frame = checkpoint_as(&aos, &h, &w.0, &w.1, "durable");
        destroy(&aos, &h, &w);
        frame
    };
    let one = step(
        &base,
        "mkdir -p /workspace/d/e; echo 1 > /workspace/d/a; echo 1 > /workspace/d/e/b; \
         echo 1 > /workspace/x; rm /workspace/app.txt",
    );
    // `d` is another directory now, which hides the one below it.
    let two = step(
        &one,
        "rm -r /workspace/d; mkdir /workspace/d; echo 2 > /workspace/d/c; \
         echo back > /workspace/app.txt; rm /bin/hostname",
    );
    let paths = |target: &str, base: &str| {
        let p = patch(&aos, &h, target, base).unwrap();
        let of = |e: &serde_json::Value| {
            let text = |k: &str| e[k].as_str().unwrap().to_owned();
            format!("{} {}", text("kind"), text("path"))
        };
        let mut all: Vec<_> = p["entries"].as_array().unwrap().iter().map(of).collect();
        all.sort();
        all
    };
    #[rustfmt::skip]
    let expected: [(&str, &str, &[&str]); 6] = [
        (&base, &base, &[]),
        (&two, &two, &[]),
        (&one, &base, &["add workspace/d/a", "add workspace/d/e/b", "add workspace/x", "delete workspace/app.txt"]),
        (&two, &one, &["add workspace/app.txt", "add workspace/d/c", "delete bin/hostname", "delete workspace/d/a", "delete workspace/d/e/b"]),
        (&two, &base, &["add workspace/d/c", "add workspace/x", "delete bin/hostname", "modify workspace/app.txt"]),
        (&base, &two, &["add bin/hostname", "delete workspace/d/c", "delete workspace/x", "modify workspace/app.txt"]),
    ];
    for (target, base, all) in expected {
        assert_eq!(paths(target, base), all, "{target} {base}");
    }
}

#[test]
fn live_patches_between_frames_on_xfs() {
    patches_between_frames("xfs");
}

#[test]
fn live_patches_between_frames_on_ext4() {
    patches_between_frames("ext4");
}

/// Frames are mounted for a patch where nobody sees it, and even `kill -9` leaves nothing.
#[test]
fn live_nobody_sees_the_mounts_of_a_patch() {
    let Some(mut h) = E2eHarness::with_pool("xfs") else {
        return;
    };
    // What is mounted in its namespace would show up in one made from it, and the other way
    // round.
    h.agentd_wrapper = ["unshare", "--mount", "--propagation", "shared"]
        .map(str::to_owned)
        .into();
    let (aos, base) = start_with_base_frame(&mut h);
    let w = large_world(&aos, &h, &base, "600000");
    let one = checkpoint_as(&aos, &h, &w.0, &w.1, "durable");
    exec(&aos, &h, &w, "echo x > /workspace/many/0/0");
    let two = checkpoint_as(&aos, &h, &w.0, &w.1, "durable");
    destroy(&aos, &h, &w);

    let proc = PathBuf::from(format!("/proc/{}", h.daemon.as_ref().unwrap().id()));
    let mounts = |of: &Path| fs::read_to_string(of.join("mountinfo")).unwrap_or_default();
    // Other tests come and go; this one's paths are its own.
    let dir = h.base_dir.to_str().unwrap().to_owned();
    let ours = |all: String| {
        let mine = |l: &&str| {
            let at = l.split(' ').nth(4).unwrap();
            at.starts_with("/tmp") || l.contains(&dir) || l.contains(" - overlay ")
        };
        all.lines()
            .filter(mine)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let host = Path::new("/proc/self");
    let (before, on_host) = (ours(mounts(&proc)), ours(mounts(host)));
    let trees = || {
        let tasks = fs::read_dir(proc.join("task"))
            .unwrap()
            .flatten()
            .map(|t| t.path());
        let ours = |t: &PathBuf| {
            fs::read_to_string(t.join("comm")).is_ok_and(|c| c.trim() == "frame-trees")
                && mounts(t).contains(" /tmp/b ro,")
        };
        tasks.filter(ours).count()
    };
    let start = || {
        let mut all: Vec<_> = (0..4).map(|_| spawn_patch(&aos, &h, &two, &one)).collect();
        wait_until("frames mounted", 20, || {
            assert!(
                all.iter_mut().all(|p| p.try_wait().unwrap().is_none()),
                "too late"
            );
            trees() == 4
        });
        assert_eq!(ours(mounts(&proc)), before);
        all
    };
    for p in start() {
        let entries = patch_result(p).unwrap()["entries"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(entries, 1);
    }
    assert_eq!(trees(), 0);
    // `DeleteFrame` does not wait, and what is being read stays until then.
    let running = start();
    for f in [&one, &two] {
        let (ok, _, err) = run_aos(&aos, &h.sock_path, &["frame", "delete", f]);
        assert!(ok, "{err}");
    }
    assert_eq!((names(&h, "layers").len(), trees()), (3, 4), "too late");
    for p in running {
        let err = patch_result(p).unwrap_err();
        assert!(err.contains("not found"), "{err}");
    }
    wait_until("the frames deleted", 60, || names(&h, "layers").len() == 1);

    let w = large_world(&aos, &h, &base, "600000");
    let one = checkpoint_as(&aos, &h, &w.0, &w.1, "durable");
    exec(&aos, &h, &w, "echo x > /workspace/many/0/0");
    let two = checkpoint_as(&aos, &h, &w.0, &w.1, "durable");
    destroy(&aos, &h, &w);
    let running: Vec<_> = (0..4).map(|_| spawn_patch(&aos, &h, &two, &one)).collect();
    wait_until("frames mounted", 20, || trees() >= 2);
    h.stop_agentd();
    for p in running {
        patch_result(p).unwrap_err();
    }
    assert_eq!(ours(mounts(host)), on_host);
    // Nothing holds the pool either.
    let umount = Command::new("umount").arg(&h.pool_dir).status().unwrap();
    assert!(umount.success());
    h.mounted = false;
}

/// Lets a file system be written to again when dropped.
struct Unfreeze(PathBuf);

impl Drop for Unfreeze {
    fn drop(&mut self) {
        let _ = Command::new("fsfreeze").arg("-u").arg(&self.0).status();
    }
}

/// The limit holds even if the worker is stuck in the kernel and cannot be killed.
#[test]
fn live_a_world_thaws_in_time_though_the_disk_does_not_answer() {
    let Some(mut h) = E2eHarness::with_pool("xfs") else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let (aos, base) = start_with_base_frame(&mut h);
    h.start_agentd_with(&agentd, &["--checkpoint-freeze-max-seconds", "5"]);
    let cgroups = Cgroups::of(&h);
    let w = large_world(&aos, &h, &base, "600000");
    let mut cp = spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable");
    let (thaw, worker) = cgroups.hold(&w.0, &mut cp);
    let stuck = Unfreeze(h.pool_dir.clone());
    let freeze = Command::new("fsfreeze").arg("-f").arg(&stuck.0).status();
    assert!(freeze.unwrap().success());
    drop(thaw);
    let world = cgroups.world(&w.0);
    wait_until("the world thawed", 8, || !is_frozen(&world));
    assert!(!pids(&worker).is_empty(), "the worker was not stuck");
    drop(stuck);
    let err = refused(cp);
    assert!(err.contains("longer than 5 s"), "{err}");
    exec(&aos, &h, &w, "echo x > /workspace/again");
    assert_only(&h, 1, 1, "in the end");
}

/// Everything in the pool. Its own directory may have had a trial in it.
fn listing(pool: &Path) -> std::collections::BTreeMap<PathBuf, (u64, u32, u64, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let mut all = std::collections::BTreeMap::new();
    let mut dirs = vec![pool.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for e in fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            let m = path.symlink_metadata().unwrap();
            let time = (m.mtime(), m.mtime_nsec());
            all.insert(path.clone(), (m.ino(), m.mode(), m.size(), time.0, time.1));
            if m.is_dir() {
                dirs.push(path);
            }
        }
    }
    all
}

/// Until `agentd` is sure that this is its pool, it leaves everything as it is.
#[test]
fn live_a_refused_start_changes_nothing_in_the_pool() {
    let Some(mut h) = E2eHarness::with_pool("xfs") else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    // Options for what there is only on Btrfs, on a new pool.
    for option in [
        "--no-userns",
        "--guest-kernel=/x",
        "--fc-inspector-initrd=/x",
    ] {
        let out = h.production_command(&agentd, &[option]).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let name = option.split('=').next().unwrap();
        assert!(
            !out.status.success() && err.contains("on XFS or ext4"),
            "{err}"
        );
        assert!(err.contains(name), "{err}");
        assert!(listing(&h.pool_dir).is_empty());
    }
    // The pool was not mounted.
    let run = |cmd: &mut Command| assert!(cmd.status().unwrap().success(), "{cmd:?}");
    run(Command::new("umount").arg(&h.pool_dir));
    let out = h.production_command(&agentd, &["--allow-unlimited-disk"]);
    let out = { out }.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("outside the pool"),
        "{err}"
    );
    assert!(listing(&h.pool_dir).is_empty());
    let mount = ["-o", "loop,prjquota"];
    run(Command::new("mount")
        .args(mount)
        .arg(&h.img_path)
        .arg(&h.pool_dir));

    let (aos, base) = start_with_base_frame(&mut h);
    let w = create_world(&aos, &h, &base, "600000");
    exec(&aos, &h, &w, "echo x > /workspace/x");
    let frame = checkpoint_as(&aos, &h, &w.0, &w.1, "durable");
    let twice_refused = |h: &E2eHarness, lock: &str, why: &str| {
        let lock = h.base_dir.join(lock);
        let before = listing(&h.pool_dir);
        for _ in 0..2 {
            let args = ["--host-lock", lock.to_str().unwrap()];
            let mut cmd = Command::new("timeout");
            cmd.arg("20").arg(&agentd);
            let full = h.production_command(&agentd, &[]);
            let mut skip = false;
            for a in full.get_args() {
                if a == "--host-lock" {
                    skip = true;
                } else if !std::mem::take(&mut skip) {
                    cmd.arg(a);
                }
            }
            let out = cmd.args(args).output().unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success() && err.contains(why), "{why}: {err}");
            assert!(listing(&h.pool_dir) == before, "{why}");
        }
    };
    twice_refused(&h, "another.lock", "pool is locked");

    // Killed in the middle of everything.
    h.stop_agentd();
    let unused = format!("layers/l-{}/t", "0".repeat(26));
    for dir in ["staging/half/t", "trash/w-old/up", &unused] {
        let dir = h.pool_dir.join(dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file"), "x").unwrap();
    }
    let (meta, aside) = (h.meta_dir.clone(), h.base_dir.join("aside"));
    fs::rename(&meta, &aside).unwrap();
    twice_refused(&h, "run/host.lock", "is missing");
    let _ = fs::remove_dir_all(&meta);
    fs::rename(&aside, &meta).unwrap();

    let id = h.pool_dir.join("POOL_UUID");
    let right = fs::read_to_string(&id).unwrap();
    let other = if right.starts_with('0') { "1" } else { "0" };
    fs::write(&id, format!("{other}{}", &right[1..])).unwrap();
    twice_refused(&h, "run/host.lock", "POOL_UUID mismatch");
    fs::write(&id, right).unwrap();

    let strange = |n| h.pool_dir.join(format!("objects/f-{n:026}-subvol"));
    for n in 0..20 {
        fs::create_dir(strange(n)).unwrap();
        fs::write(strange(n).join("layers"), "x").unwrap();
    }
    twice_refused(&h, "run/host.lock", "orphan");
    for n in 0..20 {
        fs::remove_dir_all(strange(n)).unwrap();
    }

    // And when it is sure, it tidies up.
    h.start_agentd(&agentd);
    assert_only(&h, 2, 0, "after the right start");
    assert_eq!(names(&h, "layers").len(), 2);
    let w = create_world(&aos, &h, &frame, "600000");
    assert_eq!(exec(&aos, &h, &w, "cat /workspace/x"), "x");
}

/// Everything that `MaterializeBlock` takes on Btrfs is there, and a pool of layers has none of it.
#[test]
fn live_a_pool_of_layers_makes_no_disk_images() {
    use sha2::{Digest, Sha256};

    let Some(mkfs) = std::env::var_os("FORKLOOM_MKE2FS") else {
        eprintln!("skipping: FORKLOOM_MKE2FS is not set");
        return;
    };
    let Some(mut h) = E2eHarness::with_pool("xfs") else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    let sum = Sha256::digest(fs::read(&mkfs).unwrap());
    let sum: String = sum.iter().map(|b| format!("{b:02x}")).collect();
    let (bin, sum) = (
        format!("--mkfs-ext4-bin={}", mkfs.to_str().unwrap()),
        format!("--mkfs-ext4-sha256={sum}"),
    );
    for args in [&[][..], &[bin.as_str(), sum.as_str()]] {
        fs::remove_file(h.base_dir.join("agentd.log")).unwrap();
        h.start_agentd_with(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")), args);
        let log = fs::read_to_string(h.base_dir.join("agentd.log")).unwrap();
        let why = "MaterializeBlock needs a pool on Btrfs";
        assert!(log.contains(why) && !log.contains("mke2fs"), "{log}");
        let make = ["frame", "materialize-block", &base, "--disk-size-mib", "64"];
        let (ok, _, err) = run_aos(&aos, &h.sock_path, &make);
        assert!(!ok && err.contains(why), "{err}");
    }
    let w = create_world(&aos, &h, &base, "600000");
    exec(&aos, &h, &w, "cat /workspace/app.txt");
}

/// Kill `agentd` again and again while it saves worlds, each time a little later.
fn killed_at_any_moment(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let (aos, mut frame) = start_with_base_frame(&mut h);
    let (mut depth, mut lost) = (1, 0);
    let mut whole = Duration::ZERO;
    for round in 0..16 {
        let w = create_world(&aos, &h, &frame, "600000");
        let write = format!(
            "mkdir /workspace/r{round}; cd /workspace/r{round}; i=0; \
             while [ $i -lt 2000 ]; do echo {round} > $i; i=$((i+1)); done; echo {depth} > /workspace/depth"
        );
        exec(&aos, &h, &w, &write);
        let start = std::time::Instant::now();
        let mut cp = spawn_checkpoint(&aos, &h, &w.0, &w.1, "durable");
        if round == 0 {
            assert!(cp.wait().unwrap().success());
            whole = start.elapsed();
        }
        std::thread::sleep(whole * round / 12);
        h.stop_agentd();
        let _ = cp.wait_with_output();
        h.start_agentd(&agentd);
        let (ok, out, err) = run_aos(&aos, &h.sock_path, &["--json", "frame", "list"]);
        assert!(ok, "{err}");
        let all = json_of(&out);
        let all = all["frames"].as_array().or(all.as_array()).unwrap().clone();
        let id = |f: &serde_json::Value| f["frame_id"].as_str().unwrap().to_owned();
        let known = names(&h, "objects");
        assert_eq!(all.len(), known.len(), "round {round}: {known:?}");
        assert_only(&h, all.len(), 0, "after a kill");
        assert_eq!(names(&h, "layers").len(), all.len(), "round {round}");
        if all.len() == depth {
            lost += 1;
            continue;
        }
        // The new frame is whole.
        let new: Vec<_> = all.iter().map(id).collect();
        for f in new {
            let w = create_world(&aos, &h, &f, "600000");
            let check = "cat /workspace/depth 2> /dev/null; for d in /workspace/r*; do \
                         [ -d $d ] || continue; [ $(ls $d | /bin/busybox wc -l) = 2000 ] || exit 1; \
                         [ $(cat $d/1999) = ${d#/workspace/r} ] || exit 2; done";
            if exec(&aos, &h, &w, check) == depth.to_string() {
                frame = f;
            }
            destroy(&aos, &h, &w);
        }
        depth += 1;
    }
    eprintln!("{pool_fs}: {lost} of 16 checkpoints were lost");
    assert!((1..16).contains(&lost), "{lost}: never in the middle");
}

#[test]
fn live_killed_at_any_moment_frames_on_xfs_are_whole() {
    killed_at_any_moment("xfs");
}

#[test]
fn live_killed_at_any_moment_frames_on_ext4_are_whole() {
    killed_at_any_moment("ext4");
}

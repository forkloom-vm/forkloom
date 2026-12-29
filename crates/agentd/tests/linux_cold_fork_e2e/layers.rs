//! What only pools on XFS and ext4 do (R-046 design). The tests above cover them as well, with
//! `FORKLOOM_E2E_POOL`.

use super::*;

/// The names in `dir` of the pool.
fn names(h: &E2eHarness, dir: &str) -> Vec<String> {
    dir_entries(&h.pool_dir.join(dir))
}

fn exec(aos: &Path, h: &E2eHarness, (wid, fence): &(String, String), script: &str) -> String {
    let out = spawn_exec(aos, h, wid, fence, script)
        .wait_with_output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_owned();
    assert!(out.status.success(), "{script}: {}", text(&out.stderr));
    text(&out.stdout)
}

fn worlds_share_a_layer_and_leave_nothing(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    assert_eq!(names(&h, "layers").len(), 1);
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

//! `ExportChanges` of real worlds (R-049 design, part B): applied to a copy of the base frame's
//! directory as the proto says, they make that of the target frame.

use std::collections::BTreeMap;

use agentd::error::decode_error_detail;
use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::world_service_client::WorldServiceClient;
use agentd::proto::*;
use tonic::Status;
use tonic::transport::Channel;

use super::container::Pod;
use super::files::World;
use super::owners::{checkpoint, connect, import, socket_of, start_with, world};
use super::*;

/// The changes with their contents, and the end.
struct Export {
    changes: Vec<(FrameChange, Vec<u8>)>,
    left_out: Vec<String>,
    end: ExportEnd,
}

#[allow(clippy::result_large_err)]
async fn export(
    c: &Channel,
    [base, target]: [&str; 2],
    directory: &str,
    exclude: &[&str],
) -> Result<Export, Status> {
    use export_changes_response::Event;
    let req = ExportChangesRequest {
        target_frame_id: target.into(),
        base_frame_id: base.into(),
        directory: directory.into(),
        exclude: exclude.iter().map(|r| (*r).to_owned()).collect(),
        ..Default::default()
    };
    let mut events = FrameServiceClient::new(c.clone())
        .export_changes(req)
        .await?
        .into_inner();
    let mut changes: Vec<(FrameChange, Vec<u8>)> = Vec::new();
    let mut left_out = Vec::new();
    loop {
        match events.message().await?.unwrap().event.unwrap() {
            Event::Begin(b) => {
                assert_eq!((&*b.base_frame_id, &*b.target_frame_id), (base, target));
            }
            Event::Change(c) => changes.push((c, Vec::new())),
            Event::Data(d) => changes.last_mut().unwrap().1.extend(d),
            Event::LeftOut(l) => left_out.extend(l.paths),
            Event::End(end) => {
                assert!(events.message().await?.is_none());
                assert_eq!(end.changes, changes.len() as u64);
                assert!(changes.iter().all(|(c, d)| c.size == d.len() as u64));
                return Ok(Export {
                    changes,
                    left_out,
                    end,
                });
            }
        }
    }
}

#[track_caller]
fn refused(r: Result<Export, Status>) -> (ErrorCode, String) {
    let e = r.err().expect("an error");
    let detail = decode_error_detail(&e).unwrap_or_else(|| panic!("{e:?}"));
    (detail.code(), e.message().to_owned())
}

/// `add a`, `delete b`.
fn lines(e: &Export) -> Vec<String> {
    let line = |c: &FrameChange| {
        let kind = match c.kind() {
            ChangeKind::Add => "add",
            ChangeKind::Modify => "modify",
            ChangeKind::Delete => "delete",
            ChangeKind::Unspecified => panic!("{c:?}"),
        };
        format!("{kind} {}", c.path)
    };
    e.changes.iter().map(|(c, _)| line(c)).collect()
}

fn only_dirs(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().all(|e| {
        let e = e.unwrap();
        e.file_type().unwrap().is_dir() && only_dirs(&e.path())
    })
}

/// The steps that the proto gives.
fn apply(root: &Path, e: &Export) {
    for (c, contents) in &e.changes {
        let at = root.join(&c.path);
        if c.kind() == ChangeKind::Delete {
            fs::remove_file(&at).unwrap();
            let mut dir = at.parent().unwrap();
            while dir != root && fs::remove_dir(dir).is_ok() {
                dir = dir.parent().unwrap();
            }
            continue;
        }
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        match fs::symlink_metadata(&at) {
            Ok(m) if m.is_dir() => {
                assert!(only_dirs(&at), "{}", c.path);
                fs::remove_dir_all(&at).unwrap();
            }
            Ok(_) => fs::remove_file(&at).unwrap(),
            Err(_) => {}
        }
        if c.file_kind() == FileKind::Symlink {
            std::os::unix::fs::symlink(&c.symlink_target, &at).unwrap();
        } else {
            fs::write(&at, contents).unwrap();
            let mode = if c.executable { 0o755 } else { 0o644 };
            fs::set_permissions(&at, fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}

/// Files and symlinks below `root`, without the directories named `exclude`.
fn leaves(root: &Path, exclude: &[&str]) -> BTreeMap<PathBuf, (bool, Vec<u8>)> {
    fn walk(at: &Path, exclude: &[&str], all: &mut Vec<PathBuf>) {
        for e in fs::read_dir(at).unwrap() {
            let e = e.unwrap();
            if exclude.iter().any(|x| e.file_name() == **x) {
                continue;
            } else if e.file_type().unwrap().is_dir() {
                walk(&e.path(), exclude, all);
            } else {
                all.push(e.path());
            }
        }
    }
    let mut all = Vec::new();
    walk(root, exclude, &mut all);
    let of = |p: PathBuf| {
        let m = fs::symlink_metadata(&p).unwrap();
        let what = if m.is_symlink() {
            let to = fs::read_link(&p).unwrap();
            (false, format!("-> {}", to.display()).into_bytes())
        } else {
            (m.permissions().mode() & 0o100 != 0, fs::read(&p).unwrap())
        };
        (p.strip_prefix(root).unwrap().to_owned(), what)
    };
    all.into_iter().map(of).collect()
}

/// `/src` of a frame, as a world sees it.
async fn copy_of(c: &Channel, frame: &str, to: &Path) {
    let w = World {
        w: world(c, frame).await,
        c: c.clone(),
    };
    w.sh("/bin/busybox tar -cf /src.tar -C /src .").await;
    let tar = to.with_extension("tar");
    fs::write(&tar, w.read("/src.tar").await.unwrap()).unwrap();
    fs::create_dir(to).unwrap();
    let st = Command::new("tar")
        .args(["-xf", tar.to_str().unwrap(), "-C", to.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success());
    WorldServiceClient::new(c.clone())
        .destroy_world(DestroyWorldRequest {
            world_id: w.w.world_id,
            fencing_token: w.w.fencing_token,
            ..Default::default()
        })
        .await
        .unwrap();
}

/// The usual root, and the `git` of this machine with its libraries.
fn rootfs_with_git(h: &E2eHarness) -> Vec<u8> {
    let tar = prepare_clean_rootfs_tar(&h.base_dir);
    let ldd = Command::new("ldd").arg("/usr/bin/git").output().unwrap();
    assert!(ldd.status.success(), "these tests need git: {ldd:?}");
    let ldd = String::from_utf8(ldd.stdout).unwrap();
    let libs = ldd.split_whitespace().filter_map(|w| w.strip_prefix('/'));
    let st = Command::new("tar")
        .args(["--format=ustar", "--dereference", "-rf"])
        .arg(&tar)
        .args(["-C", "/", "usr/bin/git"])
        .args(libs)
        .status()
        .unwrap();
    assert!(st.success());
    fs::read(tar).unwrap()
}

const GIT: &str = "set -e; alias b=/bin/busybox; export HOME=/tmp \
    GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@example.com \
    GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@example.com; \
    commit() { /usr/bin/git add -A; /usr/bin/git -c maintenance.auto=false commit -qm \"$1\"; }; \
    mkdir -p /src; cd /src; ";

/// The list of issue 2.
async fn changes(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    start_with(
        &mut h,
        &PathBuf::from(env!("CARGO_BIN_EXE_agentd")),
        &["alice"],
        &[],
    );
    let c = connect(socket_of(&h, "alice")).await;
    let image = import(&c, rootfs_with_git(&h)).await;
    let w = World {
        w: world(&c, &image).await,
        c: c.clone(),
    };
    let one = r"/usr/bin/git init -q; echo node_modules > .gitignore
        mkdir -p dir/deep turns node_modules/dep empty/deep
        printf 'a\r\nb\r\n' > crlf.txt; printf 'no end' > no-newline; printf '\000\377\r\n\001' > bin.dat
        echo x > dir/deep/f; echo old > old; echo same > same; b ln -s bin.dat link; echo t > turns/f
        echo j > becomes-dir; echo x > node_modules/dep/index; echo '#!/bin/sh' > tool; commit one";
    w.sh(&format!("{GIT}{one}")).await;
    let base = checkpoint(&c, &w.w).await;
    let two = r"printf 'a\r\nB\r\n' > crlf.txt; printf 'no end!' > no-newline
        printf '\377\000\n\r\001\002' > bin.dat; b ln -sfn dir/deep/f link
        printf '\177ELF\000' > run; b chmod 755 run tool; rm old
        rm -r turns empty; b ln -s dir turns; echo e > empty
        rm becomes-dir; mkdir becomes-dir; echo z > becomes-dir/z
        echo y > node_modules/dep/index; commit two
        mkdir -p /root/.cache; b head -c 100000000 /dev/urandom > /root/.cache/big";
    w.sh(&format!("{GIT}{two}")).await;
    let target = checkpoint(&c, &w.w).await;

    let frames = [&*base, &*target];
    let exclude = [".git", "node_modules"];
    let e = export(&c, frames, "/src", &exclude).await.unwrap();
    let expected = [
        "delete becomes-dir",
        "delete old",
        "delete turns/f",
        "add becomes-dir/z",
        "modify bin.dat",
        "modify crlf.txt",
        "add empty",
        "modify link",
        "modify no-newline",
        "add run",
        "modify tool",
        "add turns",
    ];
    assert_eq!(lines(&e), expected);
    assert_eq!(e.left_out, exclude);
    let counts: Vec<_> = e.end.excluded.iter().map(|x| x.left_out).collect();
    assert_eq!(counts, [1, 1]);

    let [there, here] = ["target", "copy"].map(|d| h.base_dir.join(d));
    copy_of(&c, &target, &there).await;
    copy_of(&c, &base, &here).await;
    assert_ne!(leaves(&here, &exclude), leaves(&there, &exclude));
    apply(&here, &e);
    assert_eq!(leaves(&here, &exclude), leaves(&there, &exclude));

    // It is only the directory that keeps what is outside from mattering, and only the exclusion
    // that keeps git's own files from it.
    let (_, why) = refused(export(&c, frames, "", &exclude).await);
    assert!(why.contains("root/.cache/big"), "{why}");
    let (code, why) = refused(export(&c, frames, "/src", &exclude[1..]).await);
    assert_eq!(code, ErrorCode::UnsafePatch, "{why}");
    assert!(why.contains(".git/"), "{why}");

    // In one frame only, in none, and behind a symlink.
    let new = export(&c, [&image, &target], "/src", &exclude)
        .await
        .unwrap();
    assert!(lines(&new).iter().all(|l| l.starts_with("add ")));
    fs::create_dir(h.base_dir.join("new")).unwrap();
    apply(&h.base_dir.join("new"), &new);
    assert_eq!(
        leaves(&h.base_dir.join("new"), &[]),
        leaves(&there, &exclude)
    );
    let (code, _) = refused(export(&c, frames, "/srv", &[]).await);
    assert_eq!(code, ErrorCode::FileNotFound);
    let (code, _) = refused(export(&c, frames, "/src/turns", &[]).await);
    assert_eq!(code, ErrorCode::FileRefused);

    // With `aos`, which lists them.
    let aos = build_aos();
    let sock = socket_of(&h, "alice");
    #[rustfmt::skip]
    let args = [
        "frame", "changes", &target, "--base", &base, "--directory", "/src",
        "--exclude", ".git", "--exclude", "node_modules", "--exclude", "/typo",
    ];
    let (ok, out, err) = run_aos_as("alice", &aos, &sock, &args);
    assert!(ok, "{out}{err}");
    let out: Vec<_> = out.lines().collect();
    assert_eq!(out.len(), expected.len() + 2, "{out:?}");
    assert!(out.contains(&"add      run (executable)"), "{out:?}");
    assert!(out.contains(&"modify   link -> dir/deep/f"), "{out:?}");
    assert_eq!(out[12..], ["left out .git", "left out node_modules"]);
    assert_eq!(err, "nothing matched --exclude /typo\n");
    let (ok, out, err) = run_aos_as("alice", &aos, &sock, &[&["--json"], &args[..]].concat());
    assert!(ok, "{out}{err}");
    let out = json_of(&out);
    assert_eq!(out["changes"].as_array().unwrap().len(), expected.len());
    assert_eq!(out["left_out_by_rule"][2]["left_out"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn live_changes_of_a_directory_can_be_applied_on_btrfs() {
    changes("btrfs").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn live_changes_of_a_directory_can_be_applied_on_xfs() {
    changes("xfs").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn live_changes_of_a_directory_can_be_applied_on_ext4() {
    changes("ext4").await;
}

/// `agentd` with the capabilities that it has in Kubernetes cannot read what its owner may not. (In
/// images there are also files of other users.) It says so, and the rest it can read.
async fn few_capabilities(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let pod = Pod::new(&(2048u64 << 20).to_string());
    h.agentd_wrapper = pod.wrapper(true);
    let caps = "--bounding-set=-all,+sys_admin,+setuid,+setgid";
    h.agentd_wrapper
        .extend(["setpriv", caps, "--inh-caps=-all"].map(str::to_owned));
    h.in_container = true;
    h.world_memory_max_mib = "512";
    #[rustfmt::skip]
    let args = [
        "--container-cgroup", "--agentd-memory-reserve-mib", "512",
        "--unpack-memory-max-mib", "512", "--materialize-memory-max-mib", "512",
    ];
    let tar = prepare_clean_rootfs_tar(&h.base_dir);
    start_with(
        &mut h,
        &PathBuf::from(env!("CARGO_BIN_EXE_agentd")),
        &["alice"],
        &args,
    );
    let status = fs::read_to_string(format!("/proc/{}/status", h.daemon.as_ref().unwrap().id()));
    // SETGID, SETUID and SYS_ADMIN.
    assert!(status.unwrap().contains("CapEff:\t00000000002000c0"));
    let c = connect(socket_of(&h, "alice")).await;
    let image = import(&c, fs::read(tar).unwrap()).await;
    let w = World {
        w: world(&c, &image).await,
        c: c.clone(),
    };
    w.sh("mkdir -p /src/dir; echo k > /src/key; /bin/busybox chmod 0 /src/key /src/dir")
        .await;
    let base = checkpoint(&c, &w.w).await;
    w.sh("umask 077; cd /src; echo mine > mine; rm -f key; echo l > key; /bin/busybox chmod 0 key")
        .await;
    let target = checkpoint(&c, &w.w).await;
    let frames = [&*base, &*target];
    for (exclude, path) in [("key", "dir"), ("dir", "key")] {
        let (code, why) = refused(export(&c, frames, "/src", &[exclude]).await);
        assert_eq!(code, ErrorCode::FileRefused, "{why}");
        assert!(why.contains(path) && why.contains("leave it out"), "{why}");
    }
    let e = export(&c, frames, "/src", &["key", "dir"]).await.unwrap();
    assert_eq!(lines(&e), ["add mine"]);
    assert_eq!(e.changes[0].1, b"mine\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn live_agentd_with_few_capabilities_exports_changes_on_btrfs() {
    few_capabilities("btrfs").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn live_agentd_with_few_capabilities_exports_changes_on_xfs() {
    few_capabilities("xfs").await;
}

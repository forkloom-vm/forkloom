//! Inspector mode (`aos-guest --inspect`, R-020 design §五) on plain directories standing in for
//! the mounted disks. Equivalence with the host's tree diff is tested in `agentd`.

#![cfg(target_os = "linux")]

use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use aos_guest::codec::FrameCodec;
use aos_guest::inspect::{
    DirEnv, InspectLimits, InspectSession, run_inspect, serve_inspect_connection,
};
use aos_guest::protocol::{
    AgentState, ErrorCode, GuestRequest, GuestResponse, InspectChangeKind, InspectStage,
    RequestEnvelope, ResponseEnvelope,
};

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "aos-guest-inspect-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(root: &Path, rel: &str, data: &[u8], mode: u32) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, data).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
}

fn link(root: &Path, rel: &str, target: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(target, p).unwrap();
}

const ROOMY: InspectLimits = InspectLimits {
    max_changes: 1000,
    max_bytes: 1 << 20,
    max_base_entries: 1000,
    chunk_bytes: 3,
};

fn frames(base: &Path, target: &Path, limits: InspectLimits) -> Vec<GuestResponse> {
    let mut env = DirEnv {
        base: base.into(),
        target: target.into(),
        sizes: (4096, 8192),
    };
    let mut out = Vec::new();
    run_inspect(&mut env, limits, &mut |r| {
        out.push(r);
        Ok(())
    })
    .unwrap();
    out
}

fn error_stage(frames: &[GuestResponse]) -> Option<(InspectStage, Option<i32>)> {
    match frames.last()? {
        GuestResponse::InspectError { stage, errno, .. } => Some((*stage, *errno)),
        _ => None,
    }
}

#[test]
fn frames_come_in_order_with_full_size_data_chunks() {
    let (base, target) = (temp_dir("b"), temp_dir("t"));
    write(&base, "same.txt", b"same", 0o644);
    write(&base, "d/changed", b"old", 0o644);
    write(&base, "gone.txt", b"bye", 0o644);
    write(&base, "chmod.sh", b"#!", 0o644);
    link(&base, "ln", "same.txt");
    write(&target, "same.txt", b"same", 0o644);
    write(&target, "d/changed", b"new content", 0o644); // 11 bytes: 3 + 3 + 3 + 2
    write(&target, "chmod.sh", b"#!", 0o755);
    link(&target, "ln", "d/changed");
    write(&target, "new/empty", b"", 0o644);
    fs::create_dir_all(target.join("emptydir")).unwrap();

    let f = frames(&base, &target, ROOMY);
    assert_eq!(
        f[0],
        GuestResponse::InspectDevices {
            base_bytes: 4096,
            target_bytes: 8192
        }
    );
    let GuestResponse::InspectBase { entries } = &f[1] else {
        panic!("{:?}", f[1])
    };
    let mut base_paths: Vec<_> = entries
        .iter()
        .map(|e| (e.path.as_str(), e.symlink))
        .collect();
    base_paths.sort_unstable();
    assert_eq!(
        base_paths,
        [
            ("chmod.sh", false),
            ("d/changed", false),
            ("gone.txt", false),
            ("ln", true),
            ("same.txt", false)
        ]
    );

    let mut changes = Vec::new();
    let mut i = 2;
    while let GuestResponse::InspectChange { path, change } = &f[i] {
        i += 1;
        let mut data = Vec::new();
        let mut chunks = Vec::new();
        while let GuestResponse::InspectData { data: d } = &f[i] {
            chunks.push(d.len());
            data.extend_from_slice(d.as_slice());
            i += 1;
        }
        if let InspectChangeKind::File { size, .. } = change {
            assert_eq!(data.len() as u64, *size);
            // Every chunk but the last is exactly chunk_bytes; none is empty.
            if let Some((last, rest)) = chunks.split_last() {
                assert!(
                    rest.iter().all(|&n| n == 3) && (1..=3).contains(last),
                    "{chunks:?}"
                );
            }
        } else {
            assert!(chunks.is_empty());
        }
        changes.push((path.clone(), change.clone(), data));
    }
    changes.sort_by(|a, b| a.0.cmp(&b.0));
    use InspectChangeKind as K;
    assert_eq!(
        changes,
        [
            (
                "chmod.sh".into(),
                K::File {
                    executable: true,
                    size: 2,
                    modified: true
                },
                b"#!".to_vec()
            ),
            (
                "d/changed".into(),
                K::File {
                    executable: false,
                    size: 11,
                    modified: true
                },
                b"new content".to_vec()
            ),
            ("gone.txt".into(), K::Remove, vec![]),
            (
                "ln".into(),
                K::Symlink {
                    target: "d/changed".into(),
                    modified: true
                },
                vec![]
            ),
            (
                "new/empty".into(),
                K::File {
                    executable: false,
                    size: 0,
                    modified: false
                },
                vec![]
            ),
        ]
    );
    assert_eq!(
        f[i],
        GuestResponse::InspectDone {
            changes: 5,
            bytes: 13
        }
    );
    assert_eq!(i + 1, f.len());
}

#[test]
fn an_empty_base_sends_no_base_frames() {
    let (base, target) = (temp_dir("eb"), temp_dir("et"));
    write(&target, "a", b"x", 0o644);
    let f = frames(&base, &target, ROOMY);
    assert!(matches!(f[0], GuestResponse::InspectDevices { .. }));
    assert!(matches!(&f[1], GuestResponse::InspectChange { path, .. } if path == "a"));
    assert_eq!(
        f.last(),
        Some(&GuestResponse::InspectDone {
            changes: 1,
            bytes: 1
        })
    );
}

#[test]
fn special_files_and_non_utf8_names_fail_the_walk_after_the_base_is_sent() {
    use std::os::unix::ffi::OsStrExt;
    let (base, target) = (temp_dir("sb"), temp_dir("st"));
    write(&base, "keep", b"k", 0o644);
    let fifo = std::ffi::CString::new(target.join("pipe").as_os_str().as_bytes()).unwrap();
    // SAFETY: NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let f = frames(&base, &target, ROOMY);
    assert!(matches!(f[1], GuestResponse::InspectBase { .. }));
    assert_eq!(error_stage(&f), Some((InspectStage::Walk, None)));

    let target = temp_dir("nt");
    fs::write(target.join(std::ffi::OsStr::from_bytes(b"bad\xff")), b"x").unwrap();
    assert_eq!(
        error_stage(&frames(&base, &target, ROOMY)),
        Some((InspectStage::Walk, None))
    );

    let target = temp_dir("lt");
    std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(b"to\xff"), target.join("l")).unwrap();
    assert_eq!(
        error_stage(&frames(&base, &target, ROOMY)),
        Some((InspectStage::Walk, None))
    );
}

#[test]
fn the_guest_stops_at_the_hosts_limits() {
    let (base, target) = (temp_dir("lb"), temp_dir("lt"));
    for i in 0..5 {
        write(&base, &format!("f{i}"), b"x", 0o644);
        write(&target, &format!("g{i}"), b"0123456789", 0o644);
    }
    let lim = |c, b, e| InspectLimits {
        max_changes: c,
        max_bytes: b,
        max_base_entries: e,
        chunk_bytes: 4,
    };
    // 10 changes (5 removes, 5 adds).
    assert!(matches!(
        frames(&base, &target, lim(10, 1000, 10)).last(),
        Some(GuestResponse::InspectDone { .. })
    ));
    assert_eq!(
        error_stage(&frames(&base, &target, lim(9, 1000, 10))),
        Some((InspectStage::Limit, None))
    );
    // Bytes count paths and contents: 5 * 2 + 5 * (2 + 10) = 70.
    assert!(matches!(
        frames(&base, &target, lim(10, 70, 10)).last(),
        Some(GuestResponse::InspectDone { .. })
    ));
    assert_eq!(
        error_stage(&frames(&base, &target, lim(10, 69, 10))),
        Some((InspectStage::Limit, None))
    );
    // Leaves per tree: the base is walked first, so nothing follows the devices frame.
    let f = frames(&base, &target, lim(10, 1000, 4));
    assert_eq!(f.len(), 2);
    assert_eq!(error_stage(&f), Some((InspectStage::Limit, None)));
}

#[test]
fn a_mount_failure_carries_its_errno_and_comes_after_the_base() {
    struct NoTarget(PathBuf);
    impl aos_guest::inspect::InspectEnv for NoTarget {
        fn device_bytes(&mut self) -> std::io::Result<(u64, u64)> {
            Ok((1, 2))
        }
        fn mount_base(&mut self) -> std::io::Result<PathBuf> {
            Ok(self.0.clone())
        }
        fn mount_target(&mut self) -> std::io::Result<PathBuf> {
            Err(std::io::Error::from_raw_os_error(libc::EUCLEAN))
        }
    }
    let base = temp_dir("mb");
    write(&base, "a", b"x", 0o644);
    let mut out = Vec::new();
    run_inspect(&mut NoTarget(base), ROOMY, &mut |r| {
        out.push(r);
        Ok(())
    })
    .unwrap();
    assert_eq!(out.len(), 3, "{out:?}");
    assert!(matches!(out[1], GuestResponse::InspectBase { .. }));
    assert_eq!(
        error_stage(&out),
        Some((InspectStage::MountTarget, Some(libc::EUCLEAN)))
    );
}

/// Make `levels` nested directories named by 255 `c`s under `root` with `*at` calls (the
/// absolute path is longer than `PATH_MAX`); returns the innermost directory fd.
fn deep_dirs(root: &Path, levels: usize) -> std::os::fd::OwnedFd {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let name = std::ffi::CString::new("c".repeat(255)).unwrap();
    let mut fd: OwnedFd = fs::File::open(root).unwrap().into();
    for _ in 0..levels {
        let raw = fd.as_raw_fd();
        // SAFETY: valid fd and NUL-terminated name.
        assert_eq!(unsafe { libc::mkdirat(raw, name.as_ptr(), 0o755) }, 0);
        // SAFETY: as above; a new fd is returned or -1.
        let next = unsafe { libc::openat(raw, name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        assert!(next >= 0);
        // SAFETY: freshly returned fd.
        fd = unsafe { OwnedFd::from_raw_fd(next) };
    }
    fd
}

#[test]
fn paths_of_path_max_bytes_or_more_are_a_limit() {
    let (base, target) = (temp_dir("pb"), temp_dir("pt"));
    // 15 levels: "c…c/" * 15 = 3,840 bytes; a 255-byte leaf name makes 4,095 bytes: allowed.
    let inner = deep_dirs(&target, 15);
    let leaf = std::ffi::CString::new("f".repeat(255)).unwrap();
    // SAFETY: valid fd, NUL-terminated name.
    let fd = unsafe {
        libc::openat(
            std::os::fd::AsRawFd::as_raw_fd(&inner),
            leaf.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY,
            0o644,
        )
    };
    assert!(fd >= 0);
    // SAFETY: fd just opened.
    unsafe { libc::close(fd) };
    let f = frames(&base, &target, ROOMY);
    assert!(
        matches!(
            f.last(),
            Some(GuestResponse::InspectDone { changes: 1, .. })
        ),
        "{:?}",
        f.last()
    );

    // 16 levels: the innermost directory's path is 4,095 bytes, so it is entered (empty: done).
    let target = temp_dir("pt2");
    drop(deep_dirs(&target, 16));
    let f = frames(&base, &target, ROOMY);
    assert!(
        matches!(
            f.last(),
            Some(GuestResponse::InspectDone { changes: 0, .. })
        ),
        "{:?}",
        f.last()
    );
    // Anything inside it would be 4,097 bytes or more.
    let target = temp_dir("pt3");
    let inner = deep_dirs(&target, 16);
    let name = std::ffi::CString::new("x").unwrap();
    // SAFETY: valid fd, NUL-terminated name.
    assert_eq!(
        unsafe {
            libc::mkdirat(
                std::os::fd::AsRawFd::as_raw_fd(&inner),
                name.as_ptr(),
                0o755,
            )
        },
        0
    );
    assert_eq!(
        error_stage(&frames(&base, &target, ROOMY)),
        Some((InspectStage::Limit, None))
    );
}

fn serve(requests: &[RequestEnvelope], base: &Path, target: &Path) -> Vec<ResponseEnvelope> {
    let codec = FrameCodec::default();
    let mut wire = Vec::new();
    for r in requests {
        codec.write_frame(&mut wire, r).unwrap();
    }
    let mut out = Vec::new();
    let mut env = DirEnv {
        base: base.into(),
        target: target.into(),
        sizes: (1, 2),
    };
    let mut session = InspectSession::default();
    serve_inspect_connection(
        &codec,
        &mut Cursor::new(wire),
        &mut out,
        &mut env,
        &mut session,
    )
    .unwrap();
    let mut reader = Cursor::new(out);
    let mut resp = Vec::new();
    while let Some(r) = codec
        .read_frame::<_, ResponseEnvelope>(&mut reader)
        .unwrap()
    {
        resp.push(r);
    }
    resp
}

#[test]
fn inspect_mode_serves_ping_and_one_inspect_only() {
    let (base, target) = (temp_dir("vb"), temp_dir("vt"));
    let inspect = |chunk_bytes| GuestRequest::Inspect {
        max_changes: 10,
        max_bytes: 10,
        max_base_entries: 10,
        chunk_bytes,
    };
    let resp = serve(
        &[
            RequestEnvelope::new(1, GuestRequest::Ping { nonce: 7 }),
            RequestEnvelope::new(
                2,
                GuestRequest::FreezeAndSync {
                    pre_freeze_hook: None,
                    freeze_timeout_ms: None,
                    sync_paths: vec![],
                    perform_syncfs: true,
                },
            ),
            RequestEnvelope::new(3, inspect(0)),
            RequestEnvelope::new(4, inspect((2 << 20) + 1)),
            RequestEnvelope::new(5, inspect(1)),
            RequestEnvelope::new(6, inspect(1)),
        ],
        &base,
        &target,
    );
    assert!(matches!(
        resp[0].payload,
        GuestResponse::Pong {
            nonce: 7,
            state: AgentState::Ready,
            ..
        }
    ));
    let code = |r: &ResponseEnvelope| match r.payload {
        GuestResponse::Error { code, .. } => Some(code),
        _ => None,
    };
    assert_eq!(code(&resp[1]), Some(ErrorCode::InvalidRequest));
    assert_eq!(code(&resp[2]), Some(ErrorCode::InvalidRequest));
    assert_eq!(code(&resp[3]), Some(ErrorCode::InvalidRequest));
    // The accepted inspection: devices, then done (both trees empty).
    assert_eq!(
        (resp[4].req_id, &resp[4].payload),
        (
            5,
            &GuestResponse::InspectDevices {
                base_bytes: 1,
                target_bytes: 2
            }
        )
    );
    assert_eq!(
        resp[5].payload,
        GuestResponse::InspectDone {
            changes: 0,
            bytes: 0
        }
    );
    assert_eq!(
        (resp[6].req_id, code(&resp[6])),
        (6, Some(ErrorCode::InvalidStateTransition))
    );
    assert_eq!(resp.len(), 7);
}

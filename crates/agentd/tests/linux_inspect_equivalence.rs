//! The Inspector path against the tree path (R-020 design §十 1, 2): the guest walker
//! (`aos-guest --inspect` over plain directories) followed by the host's receive loop must
//! render exactly the patch `export_patch_between_roots` renders for the same two trees.
//! Also the receive loop over a real socket, with a fake guest that serves or stays silent.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use agentd::backend::{ValidatedPatchBundle, render_patch};
use agentd::inspect::{InspectFailure, InspectLimits, receive_patch};
use aos_guest::FrameCodec;
use aos_guest::inspect::{self as guest, DirEnv, InspectSession, serve_inspect_connection};
use aos_sandbox::firecracker::InspectStream;
use aos_store::ExportPatchOptions;
use aos_store::patch::export_patch_between_roots;

const SIZES: (u64, u64) = (4096, 8192);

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

fn host_limits() -> InspectLimits {
    InspectLimits::new(&ExportPatchOptions::default())
}

fn guest_limits(l: &InspectLimits) -> guest::InspectLimits {
    let r = l.request();
    guest::InspectLimits {
        max_changes: r.max_changes,
        max_bytes: r.max_bytes,
        max_base_entries: r.max_base_entries,
        chunk_bytes: r.chunk_bytes,
    }
}

/// The guest walker's frames for `base` → `target`, through the host's receive loop.
fn inspector_path(base: &Path, target: &Path) -> Result<ValidatedPatchBundle, InspectFailure> {
    let limits = host_limits();
    let mut frames = Vec::new();
    let mut env = DirEnv {
        base: base.to_path_buf(),
        target: target.to_path_buf(),
        sizes: SIZES,
    };
    guest::run_inspect(&mut env, guest_limits(&limits), &mut |r| {
        frames.push(r);
        Ok(())
    })
    .unwrap();
    let mut it = frames.into_iter();
    let mut next = || {
        it.next()
            .ok_or_else(|| aos_sandbox::SandboxError::Io(std::io::ErrorKind::UnexpectedEof.into()))
    };
    receive_patch(&mut next, SIZES, &limits, &ExportPatchOptions::default())
        .map(|b| render_patch(b, usize::MAX).unwrap())
}

fn tree_path(base: &Path, target: &Path) -> Result<ValidatedPatchBundle, aos_store::StoreError> {
    export_patch_between_roots(base, target, &ExportPatchOptions::default())
        .map(|b| render_patch(b, usize::MAX).unwrap())
}

/// A fresh `(base, target)` pair of directories.
fn pair() -> (tempfile::TempDir, tempfile::TempDir) {
    (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap())
}

#[track_caller]
fn assert_same(base: &Path, target: &Path) -> ValidatedPatchBundle {
    let tree = tree_path(base, target).expect("tree path");
    let inspector = inspector_path(base, target).expect("Inspector path");
    assert_eq!(inspector, tree);
    tree
}

#[test]
fn adds_modifies_deletes_and_mode_changes_render_identically() {
    let (b, t) = pair();
    let (b, t) = (b.path(), t.path());
    write(b, "a.txt", b"one\ntwo\n", 0o644);
    write(b, "d/x", b"x", 0o644);
    write(b, "keep", b"same", 0o644);
    write(b, "run.sh", b"#!/bin/sh\n", 0o644);
    write(b, "gone/deep/f", b"f", 0o644);
    write(t, "a.txt", b"one\nthree\n", 0o644);
    write(t, "keep", b"same", 0o644);
    write(t, "run.sh", b"#!/bin/sh\n", 0o755);
    write(t, "new/nested/deep/f", b"nested", 0o600);
    fs::create_dir_all(t.join("d")).unwrap();
    fs::create_dir_all(t.join("empty/dir")).unwrap();
    let bundle = assert_same(b, t);
    let kinds: Vec<_> = bundle
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e.kind))
        .collect();
    assert_eq!(
        kinds,
        [
            ("a.txt", "modify"),
            ("d/x", "delete"),
            ("gone/deep/f", "delete"),
            ("new/nested/deep/f", "add"),
            ("run.sh", "modify"),
        ]
    );
}

#[test]
fn files_and_symlinks_swapping_places_render_identically() {
    let (b, t) = pair();
    let (b, t) = (b.path(), t.path());
    write(b, "f", b"file", 0o644);
    link(b, "l", "f");
    link(b, "same", "f");
    link(b, "retarget", "f");
    write(t, "g", b"g", 0o644);
    link(t, "f", "g");
    write(t, "l", b"now a file", 0o644);
    link(t, "same", "f");
    link(t, "retarget", "g");
    assert_same(b, t);
}

#[test]
fn hard_links_and_large_files_render_identically() {
    let (b, t) = pair();
    let (b, t) = (b.path(), t.path());
    write(b, "old", b"o", 0o644);
    write(t, "h1", b"shared", 0o644);
    fs::hard_link(t.join("h1"), t.join("h2")).unwrap();
    // Several InspectData chunks, the last one short.
    let big: Vec<u8> = (0..(3u32 << 20) + 17).map(|i| (i % 251) as u8).collect();
    write(t, "big.bin", &big, 0o644);
    let bundle = assert_same(b, t);
    assert!(
        bundle
            .entries
            .iter()
            .any(|e| e.path == "big.bin" && e.size_bytes == big.len() as u64)
    );
}

#[test]
fn identical_and_empty_trees_render_identically() {
    let (b, t) = pair();
    assert!(assert_same(b.path(), t.path()).entries.is_empty());
    write(b.path(), "a/b", b"x", 0o644);
    write(t.path(), "a/b", b"x", 0o644);
    assert!(assert_same(b.path(), t.path()).entries.is_empty());
}

#[test]
fn special_files_and_non_utf8_names_fail_both_paths() {
    let (b, t) = pair();
    // A FIFO through mkfifo(1): no unsafe in this crate.
    let st = std::process::Command::new("mkfifo")
        .arg(t.path().join("fifo"))
        .status()
        .unwrap();
    assert!(st.success());
    assert!(tree_path(b.path(), t.path()).is_err());
    assert!(matches!(
        inspector_path(b.path(), t.path()),
        Err(InspectFailure::Guest { .. })
    ));

    let (b, t) = pair();
    let name = std::ffi::OsStr::from_bytes(b"bad\xff");
    fs::write(t.path().join(name), b"x").unwrap();
    assert!(tree_path(b.path(), t.path()).is_err());
    assert!(matches!(
        inspector_path(b.path(), t.path()),
        Err(InspectFailure::Guest { .. })
    ));
}

/// The same comparison through a socket: framing, base64 and the `InspectStream` reads.
#[test]
fn over_a_socket_the_fake_guest_renders_identically() {
    let (b, t) = pair();
    write(b.path(), "a", b"base", 0o644);
    write(t.path(), "a", b"target", 0o755);
    link(t.path(), "l", "a");
    let tree = tree_path(b.path(), t.path()).unwrap();

    let (host, guest_end) = UnixStream::pair().unwrap();
    let (base, target) = (b.path().to_path_buf(), t.path().to_path_buf());
    let fake = thread::spawn(move || {
        let (mut r, mut w) = (guest_end.try_clone().unwrap(), guest_end);
        let mut env = DirEnv {
            base,
            target,
            sizes: SIZES,
        };
        let _ = serve_inspect_connection(
            &FrameCodec::default(),
            &mut r,
            &mut w,
            &mut env,
            &mut InspectSession::default(),
        );
    });
    let limits = host_limits();
    let cancel = Arc::new(AtomicBool::new(false));
    let mut s = InspectStream::over_socket(
        host,
        limits.request(),
        SIZES,
        Instant::now() + Duration::from_secs(60),
        cancel,
    )
    .unwrap();
    let devices = s.device_bytes();
    let bundle = receive_patch(
        &mut || s.next_frame(),
        devices,
        &limits,
        &ExportPatchOptions::default(),
    )
    .unwrap();
    s.finish().unwrap();
    fake.join().unwrap();
    assert_eq!(render_patch(bundle, usize::MAX).unwrap(), tree);
}

/// A guest that accepts `Inspect` and never answers.
fn silent_guest() -> (UnixStream, thread::JoinHandle<()>) {
    let (host, guest_end) = UnixStream::pair().unwrap();
    let fake = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut r = guest_end;
        // Read until the host hangs up.
        while std::io::Read::read(&mut r, &mut buf).is_ok_and(|n| n > 0) {}
    });
    (host, fake)
}

/// R-020-N2: with a silent guest, setting the cancel flag ends the receive loop within a
/// slice or two, far below the deadline.
#[test]
fn a_silent_guest_is_ended_by_the_cancel_flag() {
    let (host, fake) = silent_guest();
    let limits = host_limits();
    let cancel = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut s =
        InspectStream::over_socket(host, limits.request(), SIZES, deadline, Arc::clone(&cancel))
            .unwrap();
    let flag = Arc::clone(&cancel);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(500));
        flag.store(true, Ordering::SeqCst);
    });
    let r = receive_patch(
        &mut || s.next_frame(),
        SIZES,
        &limits,
        &ExportPatchOptions::default(),
    );
    assert!(matches!(r, Err(InspectFailure::Transport(_))), "{r:?}");
    assert!(cancel.load(Ordering::SeqCst));
    assert!(
        Instant::now() + Duration::from_secs(30) < deadline,
        "far below the deadline"
    );
    s.finish().unwrap();
    fake.join().unwrap();
}

/// With a silent guest and no cancel, the deadline ends the receive loop.
#[test]
fn a_silent_guest_is_ended_by_the_deadline() {
    let (host, fake) = silent_guest();
    let limits = host_limits();
    let deadline = Instant::now() + Duration::from_millis(600);
    let mut s = InspectStream::over_socket(
        host,
        limits.request(),
        SIZES,
        deadline,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let r = receive_patch(
        &mut || s.next_frame(),
        SIZES,
        &limits,
        &ExportPatchOptions::default(),
    );
    assert!(matches!(r, Err(InspectFailure::Transport(_))), "{r:?}");
    assert!(Instant::now() >= deadline);
    s.finish().unwrap();
    fake.join().unwrap();
}

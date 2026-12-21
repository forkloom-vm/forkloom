//! `BlockStore` (R-012 design §4.2, §4.3) on a plain-directory pool. The `FICLONE` path is
//! covered on a real Btrfs pool in `linux_btrfs_live.rs`.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use aos_meta::ObjectKind;
use aos_store::{
    BlockImageHandle, BlockStore, MAX_VMSTATE_BYTES, SnapshotSizes, StoreError, TreeStore,
    TreeStoreConfig,
};
use aos_types::{FrameId, ProofKind};

const SIZE: u64 = 1 << 20;

fn is_root() -> bool {
    fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

fn store() -> (tempfile::TempDir, BlockStore) {
    let dir = tempfile::tempdir().unwrap();
    let tree = TreeStore::open(TreeStoreConfig::for_testing(dir.path().join("pool"))).unwrap();
    (dir, BlockStore::new(tree))
}

fn written_image(bs: &BlockStore) -> FrameId {
    let frame = FrameId::random();
    let f = bs.create_image_target(frame, SIZE).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&f, b"ext4 bytes", 4096).unwrap();
    frame
}

#[test]
fn a_target_is_a_new_sparse_0600_file_of_the_disk_size() {
    let (_d, bs) = store();
    let frame = FrameId::random();
    drop(bs.create_image_target(frame, SIZE).unwrap());
    let md = fs::symlink_metadata(bs.frame_image_path(frame)).unwrap();
    assert!(md.is_file());
    assert_eq!(md.len(), SIZE);
    assert_eq!(md.permissions().mode() & 0o7777, 0o600);
    assert!(md.blocks() * 512 < SIZE, "sparse");
    assert!(matches!(
        bs.create_image_target(frame, SIZE),
        Err(StoreError::AlreadyExists { .. })
    ));
}

#[test]
fn a_symlink_planted_at_the_target_name_is_not_followed() {
    let (d, bs) = store();
    let frame = FrameId::random();
    let victim = d.path().join("victim");
    fs::write(&victim, b"keep").unwrap();
    std::os::unix::fs::symlink(&victim, bs.frame_image_path(frame)).unwrap();
    assert!(bs.create_image_target(frame, SIZE).is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"keep");
}

#[test]
fn sealing_makes_it_root_0444_and_proves_file_and_parent() {
    if !is_root() {
        eprintln!("skipped: needs root (fchown)");
        return;
    }
    let (_d, bs) = store();
    let frame = written_image(&bs);
    let path = bs.frame_image_path(frame);
    std::os::unix::fs::chown(&path, Some(4242), Some(4242)).unwrap();

    let sealed = bs.seal_image(frame, SIZE).unwrap();
    let md = fs::symlink_metadata(&path).unwrap();
    assert_eq!((md.uid(), md.gid()), (0, 0));
    assert_eq!(md.permissions().mode() & 0o7777, 0o444);
    assert_eq!(sealed.proof().kind(), ProofKind::FileAndParent);
    let obj = BlockImageHandle::into_managed_proof(sealed).unwrap().into_parts().0;
    assert_eq!(obj.kind, ObjectKind::DiskImage);
    assert_eq!(obj.frame, frame);
}

#[test]
fn sealing_refuses_a_resized_hardlinked_or_replaced_image() {
    if !is_root() {
        eprintln!("skipped: needs root (fchown)");
        return;
    }
    let (d, bs) = store();

    let grown = written_image(&bs);
    fs::OpenOptions::new()
        .write(true)
        .open(bs.frame_image_path(grown))
        .unwrap()
        .set_len(SIZE + 4096)
        .unwrap();
    let err = bs.seal_image(grown, SIZE).unwrap_err();
    assert!(err.to_string().contains("refused"), "{err}");

    let linked = written_image(&bs);
    fs::hard_link(bs.frame_image_path(linked), d.path().join("extra-link")).unwrap();
    let err = bs.seal_image(linked, SIZE).unwrap_err();
    assert!(err.to_string().contains("2 links"), "{err:?}");

    let swapped = written_image(&bs);
    let path = bs.frame_image_path(swapped);
    fs::remove_file(&path).unwrap();
    let elsewhere = d.path().join("elsewhere.img");
    fs::write(&elsewhere, vec![0u8; SIZE as usize]).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    assert!(bs.seal_image(swapped, SIZE).is_err(), "a symlink is never followed");
    assert_ne!(fs::metadata(&elsewhere).unwrap().permissions().mode() & 0o777, 0o444);

    let dir = written_image(&bs);
    let path = bs.frame_image_path(dir);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(bs.seal_image(dir, SIZE).is_err(), "a directory");
}

#[test]
fn a_world_disk_is_a_copy_owned_by_the_world_and_destroy_removes_both() {
    if !is_root() {
        eprintln!("skipped: needs root (fchown)");
        return;
    }
    let (_d, bs) = store();
    let frame = written_image(&bs);
    drop(bs.seal_image(frame, SIZE).unwrap());

    let world = bs.clone_image_for_world(frame, "w-abc", 4242).unwrap();
    assert_eq!(world.path(), bs.world_image_path("w-abc").unwrap());
    let md = fs::symlink_metadata(world.path()).unwrap();
    assert_eq!((md.uid(), md.gid()), (4242, 4242));
    assert_eq!(md.permissions().mode() & 0o7777, 0o600);
    assert_eq!(fs::read(world.path()).unwrap(), fs::read(bs.frame_image_path(frame)).unwrap());
    assert!(matches!(
        bs.clone_image_for_world(frame, "w-abc", 4242),
        Err(StoreError::AlreadyExists { .. })
    ));
    assert!(bs.clone_image_for_world(frame, "../escape", 4242).is_err());
    assert!(bs.clone_image_for_world(FrameId::random(), "w-nobase", 4242).is_err());
    assert!(!bs.world_image_path("w-nobase").unwrap().exists());

    bs.destroy_image(world.path()).unwrap();
    bs.destroy_image(&bs.frame_image_path(frame)).unwrap();
    assert!(!world.path().exists());
    assert!(!bs.frame_image_path(frame).exists());
    bs.destroy_image(world.path()).unwrap();
}

// ---- Snapshot frames and staging files (R-014 design §四, §六) ----

const MEM: u64 = 2 << 20;
const SIZES: SnapshotSizes = SnapshotSizes {
    disk: SIZE,
    mem: MEM,
};
const H: u32 = 4242;

/// A world `w-<n>` owned by `H` whose disk, memory and `vmstate` hold recognizable bytes.
fn snapshotted_world(bs: &BlockStore, world: &str) {
    let frame = written_image(bs);
    drop(bs.seal_image(frame, SIZE).unwrap());
    drop(bs.clone_image_for_world(frame, world, H).unwrap());
    let [mem, vmstate] = bs.create_world_staging(world).unwrap();
    for p in [&mem, &vmstate] {
        std::os::unix::fs::chown(p, Some(H), Some(H)).unwrap();
    }
    let f = fs::OpenOptions::new().write(true).open(&mem).unwrap();
    f.set_len(MEM).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&f, b"guest memory", 8192).unwrap();
    fs::write(&vmstate, b"vmstate bytes").unwrap();
}

fn object(bs: &BlockStore, frame: FrameId, kind: ObjectKind) -> std::path::PathBuf {
    bs.frame_object_path(frame, kind)
}

const KINDS: [ObjectKind; 3] = [
    ObjectKind::DiskImage,
    ObjectKind::MemImage,
    ObjectKind::VmState,
];

#[test]
fn snapshot_targets_are_three_new_empty_0600_objects() {
    let (_d, bs) = store();
    let frame = FrameId::random();
    let t = bs.create_snapshot_targets(frame).unwrap();
    assert_eq!(t.frame(), frame);
    for kind in KINDS {
        let md = fs::symlink_metadata(object(&bs, frame, kind)).unwrap();
        assert!(md.is_file());
        assert_eq!(md.len(), 0);
        assert_eq!(md.permissions().mode() & 0o7777, 0o600);
    }
    drop(t);
    assert!(matches!(
        bs.create_snapshot_targets(frame),
        Err(StoreError::AlreadyExists { .. })
    ));
    for kind in KINDS {
        assert!(
            object(&bs, frame, kind).exists(),
            "an existing object is left alone"
        );
    }

    // A planted `vmstate` fails the call; the disk and memory it made are removed again.
    let other = FrameId::random();
    fs::write(object(&bs, other, ObjectKind::VmState), b"planted").unwrap();
    assert!(matches!(
        bs.create_snapshot_targets(other),
        Err(StoreError::AlreadyExists { .. })
    ));
    assert!(!object(&bs, other, ObjectKind::DiskImage).exists());
    assert!(!object(&bs, other, ObjectKind::MemImage).exists());
    assert_eq!(
        fs::read(object(&bs, other, ObjectKind::VmState)).unwrap(),
        b"planted"
    );
}

#[test]
fn a_captured_snapshot_is_a_sealed_copy_of_disk_memory_and_vmstate() {
    if !is_root() {
        eprintln!("skipped: needs root (fchown)");
        return;
    }
    let (_d, bs) = store();
    snapshotted_world(&bs, "w-snap");
    let frame = FrameId::random();
    let t = bs.create_snapshot_targets(frame).unwrap();
    bs.capture_world("w-snap", H, &t, SIZES).unwrap();
    let sealed = bs.seal_snapshot(t, SIZES).unwrap();

    let [mem, vmstate] = bs.world_staging_paths("w-snap").unwrap();
    let sources = [
        bs.world_image_path("w-snap").unwrap(),
        mem.clone(),
        vmstate.clone(),
    ];
    let handles = [sealed.disk, sealed.mem.unwrap(), sealed.vmstate];
    for ((kind, src), h) in KINDS.into_iter().zip(&sources).zip(handles) {
        let path = object(&bs, frame, kind);
        assert_eq!(fs::read(&path).unwrap(), fs::read(src).unwrap(), "{kind:?}");
        let md = fs::symlink_metadata(&path).unwrap();
        assert_eq!((md.uid(), md.gid()), (0, 0));
        assert_eq!(md.permissions().mode() & 0o7777, 0o444);
        assert_eq!(h.proof().kind(), ProofKind::FileAndParent);
        let obj = BlockImageHandle::into_managed_proof(h)
            .unwrap()
            .into_parts()
            .0;
        assert_eq!((obj.frame, obj.kind), (frame, kind));
    }

    // Writes to the world after the capture do not reach the frame.
    let before = fs::read(object(&bs, frame, ObjectKind::MemImage)).unwrap();
    bs.truncate_world_staging("w-snap").unwrap();
    assert_eq!(fs::metadata(&mem).unwrap().len(), 0);
    assert_eq!(fs::metadata(&vmstate).unwrap().len(), 0);
    assert_eq!(
        fs::read(object(&bs, frame, ObjectKind::MemImage)).unwrap(),
        before
    );
}

/// R-016 design §四: a `Volatile` snapshot keeps only the disk and `vmstate` in the pool and
/// never reads the pool memory staging file.
#[test]
fn a_volatile_capture_takes_only_the_disk_and_the_vmstate() {
    if !is_root() {
        eprintln!("skipped: needs root (fchown)");
        return;
    }
    let (_d, bs) = store();
    snapshotted_world(&bs, "w-vol");
    let [mem, _] = bs.world_staging_paths("w-vol").unwrap();
    fs::remove_file(&mem).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", &mem).unwrap();
    let frame = FrameId::random();
    let t = bs.create_volatile_snapshot_targets(frame).unwrap();
    assert!(t.is_volatile());
    assert!(!object(&bs, frame, ObjectKind::MemImage).exists());
    bs.capture_world("w-vol", H, &t, SIZES).unwrap();
    let sealed = bs.seal_snapshot(t, SIZES).unwrap();
    assert!(sealed.mem.is_none());
    assert!(!object(&bs, frame, ObjectKind::MemImage).exists());
    for kind in [ObjectKind::DiskImage, ObjectKind::VmState] {
        let md = fs::symlink_metadata(object(&bs, frame, kind)).unwrap();
        assert_eq!(md.permissions().mode() & 0o7777, 0o444, "{kind:?}");
    }
    assert_eq!(
        fs::read(object(&bs, frame, ObjectKind::VmState)).unwrap(),
        b"vmstate bytes"
    );

    // A planted `vmstate` fails the call; the disk it made is removed again.
    let other = FrameId::random();
    fs::write(object(&bs, other, ObjectKind::VmState), b"planted").unwrap();
    assert!(matches!(
        bs.create_volatile_snapshot_targets(other),
        Err(StoreError::AlreadyExists { .. })
    ));
    assert!(!object(&bs, other, ObjectKind::DiskImage).exists());
}

#[test]
fn capture_refuses_sources_the_world_could_have_swapped_and_sizes_it_could_have_changed() {
    if !is_root() {
        eprintln!("skipped: needs root (fchown)");
        return;
    }
    let (d, bs) = store();
    let capture = |world: &str| {
        let t = bs.create_snapshot_targets(FrameId::random()).unwrap();
        bs.capture_world(world, H, &t, SIZES).map(|()| t)
    };
    let refused = |world: &str, want: &str| {
        let err = capture(world).unwrap_err().to_string();
        assert!(err.contains(want), "{world}: {err}");
    };

    snapshotted_world(&bs, "w-owner");
    let [mem, _] = bs.world_staging_paths("w-owner").unwrap();
    std::os::unix::fs::chown(&mem, Some(H + 1), None).unwrap();
    refused("w-owner", "owned by uid 4243");

    snapshotted_world(&bs, "w-link");
    let [_, vmstate] = bs.world_staging_paths("w-link").unwrap();
    fs::hard_link(&vmstate, d.path().join("extra")).unwrap();
    refused("w-link", "2 links");

    snapshotted_world(&bs, "w-symlink");
    let [mem, _] = bs.world_staging_paths("w-symlink").unwrap();
    fs::remove_file(&mem).unwrap();
    std::os::unix::fs::symlink(d.path().join("extra"), &mem).unwrap();
    refused("w-symlink", "open");

    snapshotted_world(&bs, "w-dir");
    let [_, vmstate] = bs.world_staging_paths("w-dir").unwrap();
    fs::remove_file(&vmstate).unwrap();
    fs::create_dir(&vmstate).unwrap();
    std::os::unix::fs::chown(&vmstate, Some(H), None).unwrap();
    refused("w-dir", "not a regular file");

    snapshotted_world(&bs, "w-shortmem");
    let [mem, _] = bs.world_staging_paths("w-shortmem").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&mem)
        .unwrap()
        .set_len(MEM - 1)
        .unwrap();
    refused("w-shortmem", &format!("{} bytes, expected {MEM}", MEM - 1));

    snapshotted_world(&bs, "w-novmstate");
    let [_, vmstate] = bs.world_staging_paths("w-novmstate").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&vmstate)
        .unwrap()
        .set_len(0)
        .unwrap();
    refused("w-novmstate", "0 bytes, expected 1..=");

    snapshotted_world(&bs, "w-bigvmstate");
    let [_, vmstate] = bs.world_staging_paths("w-bigvmstate").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&vmstate)
        .unwrap()
        .set_len(MAX_VMSTATE_BYTES + 1)
        .unwrap();
    refused("w-bigvmstate", &format!("{} bytes", MAX_VMSTATE_BYTES + 1));

    snapshotted_world(&bs, "w-bigdisk");
    let disk = bs.world_image_path("w-bigdisk").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&disk)
        .unwrap()
        .set_len(SIZE + 1)
        .unwrap();
    refused("w-bigdisk", &format!("expected {SIZE}"));

    refused("w-missing", "open");
    assert!(capture("../escape").is_err());
}

#[test]
fn the_fallback_copy_stops_one_byte_past_the_largest_allowed_size() {
    if !is_root() {
        eprintln!("skipped: needs root (fchown)");
        return;
    }
    let (_d, bs) = store();
    snapshotted_world(&bs, "w-huge");
    let [mem, _] = bs.world_staging_paths("w-huge").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&mem)
        .unwrap()
        .set_len(1 << 40)
        .unwrap();
    let frame = FrameId::random();
    let t = bs.create_snapshot_targets(frame).unwrap();
    assert!(bs.capture_world("w-huge", H, &t, SIZES).is_err());
    assert_eq!(
        fs::metadata(object(&bs, frame, ObjectKind::MemImage))
            .unwrap()
            .len(),
        MEM + 1
    );
}

#[test]
fn sealing_a_snapshot_rechecks_every_size() {
    if !is_root() {
        eprintln!("skipped: needs root (fchown)");
        return;
    }
    let (_d, bs) = store();
    snapshotted_world(&bs, "w-reseal");
    let frame = FrameId::random();
    let t = bs.create_snapshot_targets(frame).unwrap();
    bs.capture_world("w-reseal", H, &t, SIZES).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(object(&bs, frame, ObjectKind::VmState))
        .unwrap()
        .set_len(0)
        .unwrap();
    let err = bs.seal_snapshot(t, SIZES).unwrap_err().to_string();
    assert!(err.contains("refused") && err.contains("vmstate"), "{err}");
}

/// R-015-N1: a sealed object is opened through the pool root fd, so no component below the
/// pool root, `objects/` included, may be a symlink.
#[test]
fn a_frame_object_opens_only_through_the_pool_root() {
    let (d, bs) = store();
    let frame = FrameId::random();
    let path = object(&bs, frame, ObjectKind::MemImage);
    fs::write(&path, b"mem").unwrap();
    let mut s = String::new();
    std::io::Read::read_to_string(
        &mut bs.open_frame_object(frame, ObjectKind::MemImage).unwrap(),
        &mut s,
    )
    .unwrap();
    assert_eq!(s, "mem");

    // The object itself a symlink.
    let other = FrameId::random();
    std::os::unix::fs::symlink(&path, object(&bs, other, ObjectKind::MemImage)).unwrap();
    assert!(bs.open_frame_object(other, ObjectKind::MemImage).is_err());

    // `objects/` a symlink to a directory holding the same object.
    let pool = d.path().join("pool");
    fs::rename(pool.join("objects"), pool.join("objects.real")).unwrap();
    std::os::unix::fs::symlink(pool.join("objects.real"), pool.join("objects")).unwrap();
    assert!(path.exists(), "the path still resolves through the symlink");
    assert!(bs.open_frame_object(frame, ObjectKind::MemImage).is_err());
}

#[test]
fn staging_files_are_new_root_0600_files_and_go_with_the_world() {
    let (_d, bs) = store();
    let paths = bs.create_world_staging("w-stage").unwrap();
    assert_eq!(paths, bs.world_staging_paths("w-stage").unwrap());
    assert!(paths[0].ends_with("w-stage.mem.snap"));
    assert!(paths[1].ends_with("w-stage.vmstate.snap"));
    for p in &paths {
        let md = fs::symlink_metadata(p).unwrap();
        assert!(md.is_file());
        assert_eq!(md.len(), 0);
        assert_eq!(md.permissions().mode() & 0o7777, 0o600);
    }
    assert!(matches!(
        bs.create_world_staging("w-stage"),
        Err(StoreError::AlreadyExists { .. })
    ));
    assert!(bs.create_world_staging("../escape").is_err());

    // A planted `vmstate` staging file fails the call and the memory one is removed again.
    let [mem, vmstate] = bs.world_staging_paths("w-planted").unwrap();
    fs::write(&vmstate, b"planted").unwrap();
    assert!(bs.create_world_staging("w-planted").is_err());
    assert!(!mem.exists());
    assert_eq!(fs::read(&vmstate).unwrap(), b"planted");

    // Truncation never follows a symlink and never touches a non-regular file.
    let victim = _d.path().join("victim");
    fs::write(&victim, b"keep").unwrap();
    fs::remove_file(&vmstate).unwrap();
    std::os::unix::fs::symlink(&victim, &vmstate).unwrap();
    assert!(bs.truncate_world_staging("w-planted").is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"keep");
    fs::remove_file(&vmstate).unwrap();
    nix_mkfifo(&vmstate);
    // `O_NONBLOCK`: with no reader the open fails at once (`ENXIO`) instead of blocking.
    assert!(bs.truncate_world_staging("w-planted").is_err());
    fs::remove_file(&vmstate).unwrap();
    bs.truncate_world_staging("w-planted").unwrap();

    // Destroy takes the disk and both staging files and is idempotent.
    fs::write(bs.world_image_path("w-stage").unwrap(), b"disk").unwrap();
    bs.destroy_world_files("w-stage").unwrap();
    assert!(!bs.world_image_path("w-stage").unwrap().exists());
    assert!(paths.iter().all(|p| !p.exists()));
    bs.destroy_world_files("w-stage").unwrap();

    // R2 step 3 reclaims every entry under `worlds/` with `destroy_subvolume`.
    let left = bs.create_world_staging("w-crashed").unwrap();
    for p in &left {
        bs.tree_store().destroy_subvolume(p).unwrap();
        assert!(!p.exists());
    }
}

fn nix_mkfifo(path: &std::path::Path) {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
}

/// A frame disk of `len` bytes whose first bytes are `tag`, opened as the Inspector does.
fn frame_disk(bs: &BlockStore, len: u64, tag: &[u8]) -> (FrameId, fs::File) {
    let frame = FrameId::random();
    let f = bs.create_image_target(frame, len).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&f, tag, 0).unwrap();
    drop(f);
    (
        frame,
        bs.open_frame_object(frame, ObjectKind::DiskImage).unwrap(),
    )
}

fn no_stop() -> std::io::Result<()> {
    Ok(())
}

#[test]
fn inspect_scratch_copies_are_root_0600_and_the_target_is_padded_when_sizes_match() {
    let (_d, bs) = store();
    let (_, base) = frame_disk(&bs, SIZE, b"base");
    let (_, target) = frame_disk(&bs, SIZE, b"target");
    let s = bs
        .create_inspect_scratch("i-1", base, target, &no_stop)
        .unwrap();
    assert_eq!(s.base, bs.inspect_scratch_paths("i-1").unwrap()[0]);
    assert!(s.base.ends_with("worlds/i-1.base.img") && s.target.ends_with("worlds/i-1.target.img"));
    assert_eq!(
        (s.base_len, s.target_len),
        (SIZE, SIZE + aos_store::INSPECT_TARGET_PAD)
    );
    for (p, tag, len) in [
        (&s.base, &b"base"[..], s.base_len),
        (&s.target, &b"target"[..], s.target_len),
    ] {
        let md = fs::symlink_metadata(p).unwrap();
        assert!(md.is_file());
        assert_eq!(md.len(), len);
        assert_eq!(md.permissions().mode() & 0o7777, 0o600);
        assert_eq!(md.uid(), nix_euid());
        assert!(fs::read(p).unwrap().starts_with(tag));
    }

    // Different sizes: no padding.
    let (_, base) = frame_disk(&bs, SIZE, b"b");
    let (_, target) = frame_disk(&bs, 2 * SIZE, b"t");
    let s = bs
        .create_inspect_scratch("i-2", base, target, &no_stop)
        .unwrap();
    assert_eq!((s.base_len, s.target_len), (SIZE, 2 * SIZE));

    bs.destroy_inspect_scratch("i-1").unwrap();
    assert!(!s.base.with_file_name("i-1.base.img").exists());
    assert!(!s.base.with_file_name("i-1.target.img").exists());
    bs.destroy_inspect_scratch("i-1").unwrap(); // missing is success
}

/// R-020 design §四 step 1: a frame deleted after its fd was opened still yields the committed
/// content.
#[test]
fn an_unlinked_frame_still_copies_its_committed_content() {
    let (_d, bs) = store();
    let (frame, base) = frame_disk(&bs, SIZE, b"committed");
    let (_, target) = frame_disk(&bs, SIZE, b"t");
    bs.destroy_image(&bs.frame_image_path(frame)).unwrap();
    let s = bs
        .create_inspect_scratch("i-u", base, target, &no_stop)
        .unwrap();
    assert!(fs::read(&s.base).unwrap().starts_with(b"committed"));
}

#[test]
fn inspect_scratch_failures_leave_nothing_of_their_own_behind() {
    let (_d, bs) = store();
    let [base_p, target_p] = bs.inspect_scratch_paths("i-x").unwrap();

    // The target name exists: the base copy goes again; the existing file is left alone.
    fs::write(&target_p, b"keep").unwrap();
    let (_, base) = frame_disk(&bs, SIZE, b"b");
    let (_, target) = frame_disk(&bs, SIZE, b"t");
    assert!(matches!(
        bs.create_inspect_scratch("i-x", base, target, &no_stop),
        Err(StoreError::AlreadyExists { .. })
    ));
    assert!(!base_p.exists());
    assert_eq!(fs::read(&target_p).unwrap(), b"keep");
    fs::remove_file(&target_p).unwrap();

    // The check fails (cancel or deadline) during the second copy: both copies go.
    let calls = std::cell::Cell::new(0);
    let stop = || {
        calls.set(calls.get() + 1);
        if calls.get() > 3 {
            Err(std::io::Error::other("cancelled"))
        } else {
            Ok(())
        }
    };
    let (_, base) = frame_disk(&bs, SIZE, b"b");
    let (_, target) = frame_disk(&bs, SIZE, b"t");
    assert!(
        bs.create_inspect_scratch("i-x", base, target, &stop)
            .is_err()
    );
    assert!(calls.get() > 3);
    assert!(!base_p.exists() && !target_p.exists());

    // A symlink planted at a scratch name is not followed.
    let victim = target_p.with_file_name("victim");
    fs::write(&victim, b"keep").unwrap();
    std::os::unix::fs::symlink(&victim, &base_p).unwrap();
    let (_, base) = frame_disk(&bs, SIZE, b"b");
    let (_, target) = frame_disk(&bs, SIZE, b"t");
    assert!(
        bs.create_inspect_scratch("i-x", base, target, &no_stop)
            .is_err()
    );
    assert_eq!(fs::read(&victim).unwrap(), b"keep");
    assert!(!target_p.exists());

    // Names must be single path components.
    let (_, base) = frame_disk(&bs, SIZE, b"b");
    let (_, target) = frame_disk(&bs, SIZE, b"t");
    assert!(
        bs.create_inspect_scratch("../i", base, target, &no_stop)
            .is_err()
    );
}

fn nix_euid() -> u32 {
    fs::metadata("/proc/self").unwrap().uid()
}

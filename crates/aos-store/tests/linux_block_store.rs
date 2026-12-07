//! `BlockStore` (R-012 design §4.2, §4.3) on a plain-directory pool. The `FICLONE` path is
//! covered on a real Btrfs pool in `linux_btrfs_live.rs`.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use aos_meta::ObjectKind;
use aos_store::{BlockImageHandle, BlockStore, StoreError, TreeStore, TreeStoreConfig};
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

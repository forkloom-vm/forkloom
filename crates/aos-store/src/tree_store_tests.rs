//! File-object deletes in the pool (R-012 design §4.3, C4/N3): a full pool releases the ballast
//! and retries once, and the parent directory is `fsync`ed after the unlink.

use std::fs;
use std::path::{Path, PathBuf};

use aos_meta::{ManagedObject, ObjectKind, RecoveryHooks};
use aos_types::FrameId;

use super::{TreeStore, TreeStoreConfig, TreeStoreRecoveryHooks};
use crate::test_fault;

fn pool(label: &str) -> (tempfile::TempDir, TreeStore) {
    let dir = tempfile::Builder::new()
        .prefix(&format!("aos-store-{label}-"))
        .tempdir()
        .unwrap();
    let mut cfg = TreeStoreConfig::for_testing(dir.path().join("pool"));
    cfg.ballast_bytes = 4096;
    let store = TreeStore::open(cfg).unwrap();
    assert!(store.ballast_status().unwrap().present);
    (dir, store)
}

fn file_at(path: &Path) -> PathBuf {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, b"image bytes").unwrap();
    path.to_path_buf()
}

#[test]
fn r3_rollback_of_a_disk_image_on_a_full_pool_releases_the_ballast_and_fsyncs_objects() {
    let (_dir, store) = pool("r3-disk");
    let obj = ManagedObject::new(FrameId::random(), ObjectKind::DiskImage);
    let path = file_at(&store.objects_dir().join(obj.name()));
    let mut hooks = TreeStoreRecoveryHooks::new(store.clone(), store.pool_root().join("volatile"));

    test_fault::take_trace();
    test_fault::fail_unlinks_with_enospc(1);
    hooks.destroy_pool_object(&path, &obj).unwrap();

    assert!(!path.exists(), "the image must be gone");
    assert!(!store.ballast_status().unwrap().present, "the ballast was spent");
    let rel = format!("objects/{}", obj.name());
    assert_eq!(
        test_fault::take_trace(),
        [
            format!("unlink {rel}: ENOSPC"),
            "release_ballast".to_owned(),
            format!("unlink {rel}"),
            "fsync_dir objects".to_owned(),
        ]
    );
}

#[test]
fn every_file_object_kind_goes_through_the_same_delete() {
    for kind in [ObjectKind::DiskImage, ObjectKind::MemImage, ObjectKind::VmState] {
        let (_dir, store) = pool("kinds");
        let obj = ManagedObject::new(FrameId::random(), kind);
        let path = file_at(&store.objects_dir().join(obj.name()));
        let mut hooks =
            TreeStoreRecoveryHooks::new(store.clone(), store.pool_root().join("volatile"));
        test_fault::take_trace();
        hooks.destroy_pool_object(&path, &obj).unwrap();
        assert!(!path.exists());
        assert_eq!(
            test_fault::take_trace(),
            [format!("unlink objects/{}", obj.name()), "fsync_dir objects".to_owned()],
            "{kind:?}"
        );
    }
}

#[test]
fn purging_a_quarantined_file_on_a_full_pool_releases_the_ballast_and_fsyncs_its_directory() {
    let (_dir, store) = pool("purge");
    let name = ManagedObject::new(FrameId::random(), ObjectKind::DiskImage).name();
    let path = file_at(&store.quarantine_dir().join("q-1").join(&name));

    test_fault::take_trace();
    test_fault::fail_unlinks_with_enospc(1);
    store.destroy_subvolume(&path).unwrap();

    assert!(!path.exists());
    assert!(!store.ballast_status().unwrap().present);
    let rel = format!("quarantine/q-1/{name}");
    assert_eq!(
        test_fault::take_trace(),
        [
            format!("unlink {rel}: ENOSPC"),
            "release_ballast".to_owned(),
            format!("unlink {rel}"),
            "fsync_dir quarantine/q-1".to_owned(),
        ]
    );
}

#[test]
fn a_second_enospc_after_the_ballast_is_spent_is_reported() {
    let (_dir, store) = pool("twice");
    let path = file_at(&store.worlds_dir().join("w-1.disk.img"));

    test_fault::take_trace();
    test_fault::fail_unlinks_with_enospc(2);
    let err = store.destroy_subvolume(&path).unwrap_err();

    assert!(matches!(err, crate::StoreError::NoSpace { .. }), "{err:?}");
    assert!(path.exists(), "nothing was deleted");
    assert_eq!(
        test_fault::take_trace(),
        [
            "unlink worlds/w-1.disk.img: ENOSPC".to_owned(),
            "release_ballast".to_owned(),
            "unlink worlds/w-1.disk.img: ENOSPC".to_owned(),
        ]
    );
}

#[test]
fn a_missing_file_object_is_already_deleted() {
    let (_dir, store) = pool("missing");
    let obj = ManagedObject::new(FrameId::random(), ObjectKind::DiskImage);
    let mut hooks = TreeStoreRecoveryHooks::new(store.clone(), store.pool_root().join("volatile"));
    hooks
        .destroy_pool_object(&store.objects_dir().join(obj.name()), &obj)
        .unwrap();
    store
        .destroy_subvolume(&store.worlds_dir().join("w-gone.disk.img"))
        .unwrap();
    assert!(store.ballast_status().unwrap().present);
}

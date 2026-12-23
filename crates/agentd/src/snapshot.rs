//! Which Firecracker base frames are restored from a snapshot, and whether this host may restore
//! them (R-014 design §三.2, D3, N3; R-016 design §五 for `Volatile` frames).

use aos_meta::{
    FrameDurability, FrameRecord, FrameState, ManagedObject, ObjectKind, VmSnapshotMeta,
};
use aos_types::BootId;

use crate::error::BackendError;

/// The memory and device-state objects of a snapshot frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotObjects {
    /// The `MemImage` object.
    pub mem: ManagedObject,
    /// The `VmState` object.
    pub vmstate: ManagedObject,
    /// The `MemImage` object is in the tmpfs (a `Volatile` frame of this boot), not the pool.
    pub volatile: bool,
}

/// What a Firecracker world created from `base` starts from: `None` for a cold boot from its
/// `DiskImage` (no `MemImage` or `VmState` object, or a frame `meta.create_world` refuses anyway
/// because it is not `Committed`), else the objects to restore from.
///
/// A frame with either snapshot object must be a whole snapshot: all three objects, `Durable` or
/// `Volatile` from `current_boot`, and a recorded fingerprint equal to `host` field by field.
/// Anything else is [`BackendError::SnapshotIncompatible`], never a cold boot. A `Volatile`
/// frame of this boot on an agentd that takes no `Volatile` checkpoints (`volatile_unavailable`
/// says why) is [`BackendError::FailedPrecondition`]. `host` is only called for a snapshot frame
/// that passed every other check.
pub fn restore_objects(
    base: &FrameRecord,
    current_boot: BootId,
    volatile_unavailable: Option<&str>,
    host: impl FnOnce() -> Result<VmSnapshotMeta, BackendError>,
) -> Result<Option<SnapshotObjects>, BackendError> {
    let FrameState::Committed {
        durability,
        boot_id,
        objects,
        vm_snapshot,
        ..
    } = &base.state
    else {
        return Ok(None);
    };
    let find = |kind| objects.iter().copied().find(|o| o.kind == kind);
    let (mem, vmstate) = (find(ObjectKind::MemImage), find(ObjectKind::VmState));
    if mem.is_none() && vmstate.is_none() {
        return Ok(None);
    }
    let refuse = |why: String| {
        Err(BackendError::SnapshotIncompatible(format!(
            "frame {} cannot be restored: {why}",
            base.frame_id
        )))
    };
    let (Some(mem), Some(vmstate), Some(_)) = (mem, vmstate, find(ObjectKind::DiskImage)) else {
        return refuse("it does not have all of DiskImage, MemImage and VmState".into());
    };
    let volatile = match durability {
        FrameDurability::Durable => false,
        // R1 has already moved other boots' Volatile frames to Deleting; this does not depend
        // on that (R-016 design §五.1).
        FrameDurability::Volatile if *boot_id != current_boot => {
            return refuse(format!(
                "it is a Volatile frame of another boot ({boot_id}), its memory is gone"
            ));
        }
        FrameDurability::Volatile => {
            // Before the host fingerprint: a control plane without a Firecracker driver would
            // otherwise answer SNAPSHOT_INCOMPATIBLE (R-016 design §五.6).
            if let Some(why) = volatile_unavailable {
                return Err(BackendError::FailedPrecondition(format!(
                    "frame {} is a Volatile snapshot: {why}",
                    base.frame_id
                )));
            }
            true
        }
    };
    let Some(frame) = vm_snapshot else {
        return refuse("it records no VM fingerprint".into());
    };
    let host = match host() {
        Ok(h) => h,
        Err(e) => return refuse(e.to_string()),
    };
    let diff = fingerprint_mismatches(frame, &host);
    if !diff.is_empty() {
        return refuse(format!("the host differs in {}", diff.join("; ")));
    }
    Ok(Some(SnapshotObjects {
        mem,
        vmstate,
        volatile,
    }))
}

/// `field: frame <a>, host <b>` for each field in which `frame` and `host` differ.
fn fingerprint_mismatches(frame: &VmSnapshotMeta, host: &VmSnapshotMeta) -> Vec<String> {
    let mut out = Vec::new();
    let mut cmp = |name: &str, a: String, b: String| {
        if a != b {
            out.push(format!("{name}: frame {a}, host {b}"));
        }
    };
    cmp(
        "firecracker_version",
        frame.firecracker_version.clone(),
        host.firecracker_version.clone(),
    );
    cmp(
        "kernel_sha256",
        frame.kernel_sha256.clone(),
        host.kernel_sha256.clone(),
    );
    cmp(
        "initrd_sha256",
        frame.initrd_sha256.clone(),
        host.initrd_sha256.clone(),
    );
    cmp("vcpus", frame.vcpus.to_string(), host.vcpus.to_string());
    cmp(
        "mem_mib",
        frame.mem_mib.to_string(),
        host.mem_mib.to_string(),
    );
    cmp(
        "cpu_id_sha256",
        frame.cpu_id_sha256.clone(),
        host.cpu_id_sha256.clone(),
    );
    cmp("net", frame.net.to_string(), host.net.to_string());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_meta::Labels;
    use aos_types::{EpochId, FrameId};

    fn meta() -> VmSnapshotMeta {
        VmSnapshotMeta {
            firecracker_version: "v1.18.0".into(),
            kernel_sha256: "aa".into(),
            initrd_sha256: "bb".into(),
            vcpus: 1,
            mem_mib: 512,
            cpu_id_sha256: "cc".into(),
            net: false,
        }
    }

    fn boot() -> BootId {
        BootId::parse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap()
    }

    fn other_boot() -> BootId {
        BootId::parse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").unwrap()
    }

    /// `restore_objects` on this boot with `Volatile` available.
    fn restore(
        f: &FrameRecord,
        host: impl FnOnce() -> Result<VmSnapshotMeta, BackendError>,
    ) -> Result<Option<SnapshotObjects>, BackendError> {
        restore_objects(f, boot(), None, host)
    }

    fn frame(
        durability: FrameDurability,
        kinds: &[ObjectKind],
        vm_snapshot: Option<VmSnapshotMeta>,
    ) -> FrameRecord {
        let frame_id = FrameId::random();
        FrameRecord {
            frame_id,
            state: FrameState::Committed {
                durability,
                boot_id: boot(),
                parent: None,
                objects: kinds
                    .iter()
                    .map(|k| ManagedObject::new(frame_id, *k))
                    .collect(),
                disk_clean: true,
                created_epoch: EpochId::new(1).unwrap(),
                committed_at_ms: 0,
                labels: Labels::default(),
                owner: "bob".into(),
                vm_snapshot,
            },
        }
    }

    const ALL: [ObjectKind; 3] = [
        ObjectKind::DiskImage,
        ObjectKind::MemImage,
        ObjectKind::VmState,
    ];

    fn host_unused() -> Result<VmSnapshotMeta, BackendError> {
        panic!("the host fingerprint is only read for a snapshot frame")
    }

    fn refused(r: Result<Option<SnapshotObjects>, BackendError>) -> String {
        match r {
            Err(BackendError::SnapshotIncompatible(m)) => m,
            other => panic!("expected SnapshotIncompatible, got {other:?}"),
        }
    }

    #[test]
    fn a_disk_only_frame_is_cold_booted_without_reading_the_host() {
        let f = frame(FrameDurability::Durable, &[ObjectKind::DiskImage], None);
        assert_eq!(restore(&f, host_unused).unwrap(), None);
    }

    #[test]
    fn a_whole_matching_snapshot_is_restored_from_its_objects() {
        let f = frame(FrameDurability::Durable, &ALL, Some(meta()));
        let got = restore(&f, || Ok(meta())).unwrap().unwrap();
        assert_eq!(
            got.mem,
            ManagedObject::new(f.frame_id, ObjectKind::MemImage)
        );
        assert_eq!(
            got.vmstate,
            ManagedObject::new(f.frame_id, ObjectKind::VmState)
        );
        assert!(!got.volatile);
        // Whether this agentd takes Volatile checkpoints does not matter to a Durable frame.
        let got = restore_objects(&f, other_boot(), Some("off"), || Ok(meta()));
        assert!(!got.unwrap().unwrap().volatile);
    }

    /// R-016 design §五.1.
    #[test]
    fn a_volatile_frame_of_this_boot_is_restored_from_the_tmpfs() {
        let f = frame(FrameDurability::Volatile, &ALL, Some(meta()));
        let got = restore(&f, || Ok(meta())).unwrap().unwrap();
        assert!(got.volatile);
        assert_eq!(
            got.mem,
            ManagedObject::new(f.frame_id, ObjectKind::MemImage)
        );
        let mut host = meta();
        host.vcpus = 2;
        assert!(refused(restore(&f, || Ok(host))).contains("vcpus: frame 1, host 2"));
    }

    /// R-016 design §五.1: a second line of defence behind R1.
    #[test]
    fn a_volatile_frame_of_another_boot_is_refused_before_the_host_is_read() {
        let f = frame(FrameDurability::Volatile, &ALL, Some(meta()));
        for unavailable in [None, Some("off")] {
            let m = refused(restore_objects(&f, other_boot(), unavailable, host_unused));
            assert!(m.contains("another boot"), "{m}");
        }
    }

    /// R-016 design §五.6 (r2): FAILED_PRECONDITION, and before the host fingerprint.
    #[test]
    fn with_volatile_off_a_volatile_frame_of_this_boot_is_a_failed_precondition() {
        let f = frame(FrameDurability::Volatile, &ALL, Some(meta()));
        match restore_objects(&f, boot(), Some("no tmpfs here"), host_unused) {
            Err(BackendError::FailedPrecondition(m)) => {
                assert!(m.contains("no tmpfs here"), "{m}")
            }
            other => panic!("expected FailedPrecondition, got {other:?}"),
        }
    }

    #[test]
    fn a_partial_snapshot_frame_is_refused_not_cold_booted() {
        for kinds in [
            &[ObjectKind::DiskImage, ObjectKind::MemImage][..],
            &[ObjectKind::DiskImage, ObjectKind::VmState][..],
            &[ObjectKind::MemImage, ObjectKind::VmState][..],
        ] {
            let f = frame(FrameDurability::Durable, kinds, Some(meta()));
            let m = refused(restore(&f, || Ok(meta())));
            assert!(m.contains("all of DiskImage"), "{kinds:?}: {m}");
        }
        let f = frame(FrameDurability::Durable, &ALL, None);
        assert!(refused(restore(&f, || Ok(meta()))).contains("no VM fingerprint"));
        let f = frame(FrameDurability::Volatile, &ALL, None);
        assert!(refused(restore(&f, || Ok(meta()))).contains("no VM fingerprint"));
    }

    #[test]
    fn every_differing_field_is_named() {
        let f = frame(FrameDurability::Durable, &ALL, Some(meta()));
        let mut host = meta();
        host.mem_mib = 256;
        host.cpu_id_sha256 = "dd".into();
        let m = refused(restore(&f, || Ok(host)));
        assert!(m.contains("mem_mib: frame 512, host 256"), "{m}");
        assert!(m.contains("cpu_id_sha256: frame cc, host dd"), "{m}");
        assert!(!m.contains("net: "), "{m}");
        let host = VmSnapshotMeta {
            net: true,
            ..meta()
        };
        let m = fingerprint_mismatches(&meta(), &host).join("; ");
        assert!(m.contains("net: frame false, host true"), "{m}");
        assert!(!m.contains("vcpus"), "{m}");
    }

    #[test]
    fn a_host_without_a_fingerprint_refuses_every_snapshot() {
        let f = frame(FrameDurability::Durable, &ALL, Some(meta()));
        let m = refused(restore(&f, || {
            Err(BackendError::FailedPrecondition("no cpu identity".into()))
        }));
        assert!(m.contains("no cpu identity"), "{m}");
    }
}

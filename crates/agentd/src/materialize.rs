//! `MaterializeBlock`: an ext4 disk image of a sealed tree frame, written by the isolated
//! materialize worker running a pinned static `mke2fs` (R-012 design §4.2).

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use aos_sandbox::materialize_worker::{MaterializeConfig, materialize_worker_unavailable};
use aos_types::FrameId;
use sha2::{Digest, Sha256};

use crate::error::BackendError;

/// Default size of a materialized image when the request gives none (8 GiB, sparse).
pub const DEFAULT_DISK_SIZE_MIB: u64 = 8192;
/// Default upper bound on `disk_size_mib` (`--max-disk-size-mib`).
pub const DEFAULT_MAX_DISK_SIZE_MIB: u64 = 65536;
/// Default wall-clock limit on one materialize worker.
pub const DEFAULT_MATERIALIZE_TIMEOUT: Duration = Duration::from_secs(3600);

/// How the production tree backend runs `MaterializeBlock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializeSettings {
    /// Worker spawn parameters; `worker.mkfs_bin` is `--mkfs-ext4-bin`.
    pub worker: MaterializeConfig,
    /// Expected SHA-256 of `worker.mkfs_bin` (`--mkfs-ext4-sha256`, hex).
    pub mkfs_sha256: Option<String>,
    /// Wall-clock limit on one worker.
    pub timeout: Duration,
}

impl MaterializeSettings {
    /// `FailedPrecondition` unless the worker can run here and `mkfs_bin` is a static x86-64
    /// ELF (no `PT_INTERP`) whose SHA-256 is `mkfs_sha256`. Checked at startup and before
    /// every request.
    pub fn precheck(&self) -> Result<(), BackendError> {
        let fail = |why: String| Err(BackendError::FailedPrecondition(why));
        if let Some(why) = materialize_worker_unavailable(&self.worker) {
            return fail(why);
        }
        let bin = &self.worker.mkfs_bin;
        let Some(want) = &self.mkfs_sha256 else {
            return fail("--mkfs-ext4-sha256 must pin the mke2fs binary".into());
        };
        let bytes = match fs::read(bin) {
            Ok(b) => b,
            Err(e) => return fail(format!("reading {}: {e}", bin.display())),
        };
        if let Err(why) = check_static_x86_64_elf(&bytes) {
            return fail(format!("{}: {why}", bin.display()));
        }
        let got = hex(&Sha256::digest(&bytes));
        if !got.eq_ignore_ascii_case(want.trim()) {
            return fail(format!(
                "{} has SHA-256 {got}, --mkfs-ext4-sha256 expects {want}",
                bin.display()
            ));
        }
        Ok(())
    }
}

/// The ext4 filesystem UUID and directory hash seed of the image materialized as `frame`.
///
/// Both are derived from the frame id, so the same frame always gets the same image identity:
/// BLAKE3 in key-derivation mode, context `"forkloom mke2fs <what> v1"`, over the frame id's
/// base32 text, first 16 bytes, formatted as an RFC 4122 version 4 UUID.
#[must_use]
pub fn filesystem_ids(frame: FrameId) -> (String, String) {
    let derive = |what: &str| {
        let key = blake3::derive_key(
            &format!("forkloom mke2fs {what} v1"),
            frame.to_base32().as_bytes(),
        );
        let mut b = [0u8; 16];
        b.copy_from_slice(&key[..16]);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        let h = hex(&b);
        format!(
            "{}-{}-{}-{}-{}",
            &h[..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..]
        )
    };
    (derive("uuid"), derive("hash_seed"))
}

/// `Ok` for a 64-bit little-endian x86-64 ELF without a `PT_INTERP` program header (static or
/// static-pie), `Err` with the reason otherwise.
pub fn check_static_x86_64_elf(bytes: &[u8]) -> Result<(), String> {
    const PT_INTERP: u32 = 3;
    const EM_X86_64: u16 = 62;
    let u16_at = |o: usize| {
        bytes
            .get(o..o + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
    };
    let u32_at = |o: usize| {
        bytes
            .get(o..o + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let u64_at = |o: usize| {
        bytes
            .get(o..o + 8)
            .map(|s| u64::from_le_bytes(s.try_into().expect("8 bytes")))
    };
    if bytes.get(..6) != Some(&[0x7f, b'E', b'L', b'F', 2, 1][..]) {
        return Err("not a 64-bit little-endian ELF file".into());
    }
    if u16_at(0x12) != Some(EM_X86_64) {
        return Err("not an x86-64 executable".into());
    }
    let (Some(phoff), Some(phentsize), Some(phnum)) = (u64_at(0x20), u16_at(0x36), u16_at(0x38))
    else {
        return Err("truncated ELF header".into());
    };
    for i in 0..u64::from(phnum) {
        let off = phoff
            .checked_add(i * u64::from(phentsize))
            .and_then(|o| usize::try_from(o).ok())
            .ok_or("program header offset out of range")?;
        match u32_at(off) {
            Some(PT_INTERP) => {
                return Err("dynamically linked (has PT_INTERP); a static build is required".into());
            }
            Some(_) => {}
            None => return Err("truncated program headers".into()),
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Default `--mkfs-ext4-bin`: `mke2fs` next to the `agentd` executable.
pub fn default_mkfs_bin() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|d| d.join("mke2fs"))
}

#[cfg(target_os = "linux")]
pub(crate) use linux::materialize;

#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use aos_sandbox::SandboxError;
    use aos_sandbox::materialize_worker::{
        MKE2FS_NO_MTAB_WARNING, MaterializeJob, run_materialize,
    };
    use aos_store::{BlockStore, TreeStore};
    use aos_types::{FrameId, PersistProof};

    use super::{MaterializeSettings, filesystem_ids};
    use crate::backend::map_store_error;
    use crate::error::BackendError;

    /// Write the image of the sealed tree at `src_path` into `target_path`
    /// (`objects/f-<frame>-disk.img`) and seal it. On failure the image is deleted.
    pub(crate) fn materialize(
        settings: &MaterializeSettings,
        store: &TreeStore,
        src_path: &Path,
        target_path: &Path,
        frame: FrameId,
        disk_size: u64,
        cancel: &AtomicBool,
    ) -> Result<PersistProof, BackendError> {
        settings.precheck()?;
        let blocks = BlockStore::new(store.clone());
        if blocks.frame_image_path(frame) != target_path {
            return Err(BackendError::Internal(format!(
                "materialize target {} is not the frame's image path",
                target_path.display()
            )));
        }
        let src = aos_store::btrfs::linux_impl::open_dir_nofollow(src_path).map_err(|e| {
            BackendError::Internal(format!("opening source tree {}: {e}", src_path.display()))
        })?;
        let out = blocks
            .create_image_target(frame, disk_size)
            .map_err(map_store_error)?;
        let written = (|| {
            let (uuid, hash_seed) = filesystem_ids(frame);
            let cgroup_name = format!("m-{frame}");
            let job = MaterializeJob {
                src: &src,
                out: &out,
                disk_size,
                uuid: &uuid,
                hash_seed: &hash_seed,
                cgroup_name: &cgroup_name,
                deadline: Instant::now() + settings.timeout,
            };
            let outcome =
                run_materialize(&settings.worker, &job, &|| cancel.load(Ordering::Relaxed))
                    .map_err(|e| match e {
                        SandboxError::ResourceExhausted(why) => {
                            BackendError::ResourceExhausted(why)
                        }
                        e => BackendError::Internal(format!("materialize worker: {e}")),
                    })?;
            if outcome.succeeded() {
                return Ok(());
            }
            let stderr = outcome.stderr.replace(MKE2FS_NO_MTAB_WARNING, "");
            let stderr = stderr.trim();
            Err(if outcome.cancelled {
                BackendError::Internal("MaterializeBlock cancelled: the client went away".into())
            } else if outcome.timed_out {
                BackendError::DeadlineExceeded(format!(
                    "materialize worker ran past {:?}",
                    settings.timeout
                ))
            } else if outcome.oom_killed {
                BackendError::ResourceExhausted(
                    "the materialize worker ran out of memory (--materialize-memory-max-mib)"
                        .into(),
                )
            } else if outcome.out_of_space() {
                BackendError::ResourceExhausted(format!(
                    "the tree does not fit in a {} MiB image; raise disk_size_mib: {stderr}",
                    disk_size / (1024 * 1024)
                ))
            } else {
                BackendError::Internal(format!(
                    "mke2fs failed ({:?}){}: {stderr}",
                    outcome.exit,
                    if outcome.stderr_truncated {
                        ", stderr truncated"
                    } else {
                        ""
                    }
                ))
            })
        })();
        drop(out);
        drop(src);
        let sealed = written.and_then(|()| {
            blocks
                .seal_image(frame, disk_size)
                .map_err(|e| BackendError::Internal(format!("sealing the image: {e}")))
        });
        match sealed {
            Ok(p) => Ok(p.into_parts().1),
            Err(e) => {
                if let Err(d) = blocks.destroy_image(target_path) {
                    eprintln!(
                        "agentd: deleting the failed image {} failed (R3/R6 retry): {d}",
                        target_path.display()
                    );
                }
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_ids_are_stable_distinct_v4_uuids() {
        let f = FrameId::random();
        let (uuid, seed) = filesystem_ids(f);
        assert_eq!(filesystem_ids(f), (uuid.clone(), seed.clone()));
        assert_ne!(uuid, seed);
        assert_ne!(filesystem_ids(FrameId::random()).0, uuid);
        for u in [&uuid, &seed] {
            let parts: Vec<_> = u.split('-').map(str::len).collect();
            assert_eq!(parts, [8, 4, 4, 4, 12], "{u}");
            assert_eq!(&u[14..15], "4", "version 4: {u}");
            assert!(
                matches!(&u[19..20], "8" | "9" | "a" | "b"),
                "RFC 4122 variant: {u}"
            );
        }
    }

    fn elf(interp: bool) -> Vec<u8> {
        let mut b = vec![0u8; 64 + 2 * 56];
        b[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
        b[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&2u16.to_le_bytes());
        b[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[120..124].copy_from_slice(&(if interp { 3u32 } else { 6 }).to_le_bytes());
        b
    }

    #[test]
    fn only_static_x86_64_elf_files_pass() {
        check_static_x86_64_elf(&elf(false)).unwrap();
        assert!(
            check_static_x86_64_elf(&elf(true))
                .unwrap_err()
                .contains("PT_INTERP")
        );
        assert!(check_static_x86_64_elf(b"#!/bin/sh\n").is_err());
        let mut arm = elf(false);
        arm[0x12..0x14].copy_from_slice(&183u16.to_le_bytes());
        assert!(check_static_x86_64_elf(&arm).is_err());
        let mut short = elf(false);
        short.truncate(100);
        assert!(
            check_static_x86_64_elf(&short)
                .unwrap_err()
                .contains("truncated")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_real_static_mke2fs_passes_and_a_dynamic_binary_does_not() {
        if let Some(bin) = std::env::var_os("FORKLOOM_MKE2FS") {
            check_static_x86_64_elf(&fs::read(bin).unwrap()).unwrap();
        }
        let dynamic = fs::read("/bin/sh").unwrap();
        assert!(check_static_x86_64_elf(&dynamic).is_err());
    }
}

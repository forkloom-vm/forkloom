//! Live tests of the materialize worker (R-012 design §4.2; gate G7). Root only.
//!
//! Needs the static `mke2fs` from `guest-image/build-mke2fs.sh`: by default
//! `guest-image/dist/mke2fs/mke2fs`, or `FORKLOOM_MKE2FS=<path>`. As root, a missing binary
//! fails the test instead of skipping it. The checks read the image with the host's
//! `dumpe2fs`, `e2fsck` and `debugfs` (userspace only; nothing is mounted).
//!
//! Every run uses `kill_on_unlisted_syscall`, so a syscall missing from the allowlist kills
//! `mke2fs` and fails the test instead of degrading it silently.

#![cfg(target_os = "linux")]

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use aos_sandbox::DEFAULT_CGROUP_SLICE_ROOT;
use aos_sandbox::linux_sys;
use aos_sandbox::materialize_worker::{
    MKE2FS_FEATURES, MKE2FS_NO_MTAB_WARNING, MaterializeConfig, MaterializeExit, MaterializeJob,
    materialize_worker_unavailable, run_materialize,
};

const MIB: u64 = 1024 * 1024;
const UUID: &str = "6f1c2a3e-0000-4000-8000-000000000001";
const HASH_SEED: &str = "6f1c2a3e-0000-4000-8000-000000000002";

fn mkfs_bin() -> PathBuf {
    std::env::var_os("FORKLOOM_MKE2FS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guest-image/dist/mke2fs/mke2fs")
        })
}

struct Scratch {
    cfg: MaterializeConfig,
    dir: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Option<Self> {
        if !cfg!(target_arch = "x86_64") || linux_sys::current_euid_egid().0 != 0 {
            eprintln!("skipping materialize worker test: needs root on x86_64");
            return None;
        }
        let bin = mkfs_bin();
        assert!(
            bin.is_file(),
            "root run without the static mke2fs at {}",
            bin.display()
        );
        let cgroup_root = Path::new(DEFAULT_CGROUP_SLICE_ROOT)
            .join(format!("test-materialize-{tag}-{}", std::process::id()));
        let dir =
            std::env::temp_dir().join(format!("forkloom-materialize-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = MaterializeConfig {
            mkfs_bin: bin,
            cgroup_root,
            epoch: 7,
            memory_max: 256 * MIB,
            memory_total: None,
            spawn_timeout: Duration::from_secs(5),
            reap_timeout: Duration::from_secs(5),
            kill_on_unlisted_syscall: true,
        };
        assert_eq!(materialize_worker_unavailable(&cfg), None);
        Some(Self { cfg, dir })
    }

    /// A tree with every inode kind `mke2fs -d` handles, in canonical ids.
    fn mixed_tree(&self, big_mib: u64) -> PathBuf {
        let src = self.dir.join("src");
        fs::create_dir(&src).unwrap();
        let w = |p: &Path, data: &[u8], mode: u32| {
            fs::write(p, data).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        };
        fs::create_dir(src.join("a")).unwrap();
        w(&src.join("a/f"), b"hello\n", 0o644);
        w(&src.join("a/setuid"), b"#!/bin/sh\n", 0o4755);
        w(&src.join("empty"), b"", 0o644);
        fs::hard_link(src.join("a/f"), src.join("hard")).unwrap();
        symlink("a/f", src.join("sym")).unwrap();
        symlink("/nonexistent", src.join("dangling")).unwrap();
        mknod(&src.join("fifo"), libc::S_IFIFO | 0o600, 0);
        mknod(
            &src.join("null"),
            libc::S_IFCHR | 0o666,
            libc::makedev(1, 3),
        );
        xattr(&src.join("a/f"), "user.k", b"v");
        // Sparse: 1 GiB long, one MiB of data at 100 MiB.
        let sparse = File::create(src.join("sparse")).unwrap();
        sparse.set_len(1024 * MIB).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&sparse, &vec![0xAB; MIB as usize], 100 * MIB)
            .unwrap();
        let mut big = File::create(src.join("big")).unwrap();
        let chunk: Vec<u8> = (0..MIB).map(|i| (i * 7 % 251) as u8).collect();
        for _ in 0..big_mib {
            big.write_all(&chunk).unwrap();
        }
        let mut deep = src.join("deep");
        for i in 0..40 {
            deep.push(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        w(&deep.join("leaf"), b"x\n", 0o644);
        // A database-style private directory owned by 999.
        let private = src.join("priv");
        fs::create_dir(&private).unwrap();
        w(&private.join("secret"), b"s3cret\n", 0o000);
        w(&private.join("data"), b"rows\n", 0o600);
        for p in [&private, &private.join("secret"), &private.join("data")] {
            chown(p, Some(999), Some(999)).unwrap();
        }
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        src
    }

    /// The target as `BlockStore` hands it over: `0600`, sized, opened read-write.
    fn target(&self, name: &str, len: u64) -> (PathBuf, File) {
        let p = self.dir.join(name);
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&p)
            .unwrap();
        f.set_len(len).unwrap();
        (p, f)
    }

    fn job<'a>(
        &self,
        src: &'a File,
        out: &'a File,
        disk_size: u64,
        name: &'a str,
    ) -> MaterializeJob<'a> {
        MaterializeJob {
            src,
            out,
            disk_size,
            uuid: UUID,
            hash_seed: HASH_SEED,
            cgroup_name: name,
            deadline: Instant::now() + Duration::from_secs(120),
        }
    }

    fn worker_cgroup(&self, name: &str) -> PathBuf {
        self.cfg
            .cgroup_root
            .join(format!("epoch-{}", self.cfg.epoch))
            .join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
        let _ = fs::remove_dir(
            self.cfg
                .cgroup_root
                .join(format!("epoch-{}", self.cfg.epoch)),
        );
        let _ = fs::remove_dir(&self.cfg.cgroup_root);
    }
}

fn mknod(p: &Path, mode: libc::mode_t, dev: libc::dev_t) {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `c` is a valid NUL-terminated path.
    assert_eq!(
        unsafe { libc::mknod(c.as_ptr(), mode, dev) },
        0,
        "mknod {}",
        p.display()
    );
}

fn xattr(p: &Path, name: &str, value: &[u8]) {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
    let n = std::ffi::CString::new(name).unwrap();
    // SAFETY: valid NUL-terminated strings and a live buffer of `value.len()` bytes.
    let rc = unsafe {
        libc::lsetxattr(
            c.as_ptr(),
            n.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    assert_eq!(rc, 0, "lsetxattr {}", p.display());
}

fn open_dir(p: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(p)
        .unwrap()
}

fn tool(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{cmd}: {e}"));
    // stderr (debugfs's banner) first, so the last line is the tool's own output.
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    )
}

fn debugfs(img: &Path, request: &str) -> String {
    tool("debugfs", &["-R", request, img.to_str().unwrap()])
}

#[test]
fn g7_a_mixed_tree_materializes_under_the_strict_allowlist() {
    let Some(s) = Scratch::new("mixed") else {
        return;
    };
    let src = s.mixed_tree(8);
    let (img, out) = s.target("f-1-disk.img", 256 * MIB);
    let src_dir = open_dir(&src);
    let outcome =
        run_materialize(&s.cfg, &s.job(&src_dir, &out, 256 * MIB, "m-1"), &|| false).unwrap();
    assert!(outcome.succeeded(), "{outcome:?}");
    assert_eq!(outcome.stderr, MKE2FS_NO_MTAB_WARNING, "{outcome:?}");
    assert!(
        !s.worker_cgroup("m-1").exists(),
        "worker cgroup left behind"
    );

    // The image is root's again before the worker's host ids are released (R-013-C7/N4);
    // its size is unchanged.
    let meta = out.metadata().unwrap();
    assert_eq!(
        (
            meta.uid(),
            meta.gid(),
            meta.len(),
            meta.nlink(),
            meta.mode() & 0o7777
        ),
        (0, 0, 256 * MIB, 1, 0o600)
    );

    let img_s = img.to_str().unwrap();
    let header = tool("dumpe2fs", &["-h", img_s]);
    let features = header
        .lines()
        .find_map(|l| l.strip_prefix("Filesystem features:"))
        .unwrap()
        .trim();
    let want: Vec<&str> = MKE2FS_FEATURES
        .split(',')
        .filter(|f| *f != "none")
        .collect();
    let mut got: Vec<&str> = features.split_whitespace().collect();
    let mut want_sorted = want.clone();
    got.sort_unstable();
    want_sorted.sort_unstable();
    assert_eq!(got, want_sorted, "features: {features}");
    assert!(
        header.contains(&format!("Filesystem UUID:          {UUID}")),
        "{header}"
    );
    assert!(
        header.contains("Filesystem volume name:   forkloom"),
        "{header}"
    );
    assert!(
        header.contains(&format!("Directory Hash Seed:      {HASH_SEED}")),
        "{header}"
    );
    let fsck = Command::new("e2fsck")
        .args(["-fn", img_s])
        .output()
        .unwrap();
    assert!(
        fsck.status.success(),
        "e2fsck: {}",
        String::from_utf8_lossy(&fsck.stdout)
    );

    // Owners and modes as the tree had them, contents intact.
    // Whitespace-collapsed, so field alignment does not matter.
    let stat = |p: &str| {
        debugfs(&img, &format!("stat {p}"))
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    for (path, uid, mode) in [
        ("/priv", 999, "0700"),
        ("/priv/secret", 999, "0000"),
        ("/priv/data", 999, "0600"),
        ("/a/f", 0, "0644"),
        ("/a/setuid", 0, "04755"),
    ] {
        let st = stat(path);
        assert!(
            st.contains(&format!("User: {uid} Group: {uid} ")),
            "{path}: {st}"
        );
        assert!(st.contains(&format!("Mode: {mode} ")), "{path}: {st}");
    }
    assert_eq!(
        debugfs(&img, "cat /priv/secret").lines().last(),
        Some("s3cret")
    );
    assert_eq!(debugfs(&img, "cat /deep/d0/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/d12/d13/d14/d15/d16/d17/d18/d19/d20/d21/d22/d23/d24/d25/d26/d27/d28/d29/d30/d31/d32/d33/d34/d35/d36/d37/d38/d39/leaf").lines().last(), Some("x"));
    assert!(stat("/hard").contains("Links: 2"), "{}", stat("/hard"));
    assert!(stat("/sym").contains("Type: symlink"));
    assert!(stat("/fifo").contains("Type: FIFO"));
    assert!(stat("/null").contains("Type: character special"));
    assert!(
        debugfs(&img, "ea_list /a/f").contains("user.k"),
        "{}",
        debugfs(&img, "ea_list /a/f")
    );
    let sparse = stat("/sparse");
    assert!(sparse.contains("Size: 1073741824"), "{sparse}");
    // Holes stay holes: ~1 MiB of blocks, not 1 GiB.
    let blocks: u64 = sparse
        .split("Blockcount: ")
        .nth(1)
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .unwrap();
    assert!(blocks < 4096, "sparse file took {blocks} sectors");
    let dumped = s.dir.join("big.out");
    debugfs(&img, &format!("dump /big {}", dumped.display()));
    assert_eq!(
        fs::read(&dumped).unwrap(),
        fs::read(src.join("big")).unwrap()
    );
}

#[test]
fn g7_an_image_too_small_for_the_tree_reports_out_of_space() {
    let Some(s) = Scratch::new("small") else {
        return;
    };
    let src = s.mixed_tree(32);
    let (_img, out) = s.target("f-2-disk.img", 16 * MIB);
    let src_dir = open_dir(&src);
    let outcome =
        run_materialize(&s.cfg, &s.job(&src_dir, &out, 16 * MIB, "m-2"), &|| false).unwrap();
    assert!(!outcome.succeeded());
    assert_eq!(outcome.exit, MaterializeExit::Exited(1), "{outcome:?}");
    assert!(outcome.out_of_space(), "{outcome:?}");
    assert!(!s.worker_cgroup("m-2").exists());
    let meta = out.metadata().unwrap();
    assert_eq!((meta.uid(), meta.gid()), (0, 0), "a failed image is root's");
}

#[test]
fn g7_writing_past_rlimit_fsize_fails_with_efbig_not_sigxfsz() {
    let Some(s) = Scratch::new("fsize") else {
        return;
    };
    let src = s.mixed_tree(1);
    // The file is 64 MiB but the limit says 512 KiB: the inode table and the tree's data lie
    // past it.
    let (_img, out) = s.target("f-3-disk.img", 64 * MIB);
    let src_dir = open_dir(&src);
    let outcome =
        run_materialize(&s.cfg, &s.job(&src_dir, &out, 512 * 1024, "m-3"), &|| false).unwrap();
    assert!(
        matches!(outcome.exit, MaterializeExit::Exited(c) if c != 0),
        "{outcome:?}"
    );
    assert!(outcome.stderr.contains("File too large"), "{outcome:?}");
    assert_eq!(out.metadata().unwrap().len(), 64 * MIB);
}

#[test]
fn g7_a_cancelled_run_is_killed_and_cleaned_up() {
    let Some(s) = Scratch::new("cancel") else {
        return;
    };
    let src = s.mixed_tree(64);
    let (_img, out) = s.target("f-4-disk.img", 512 * MIB);
    let src_dir = open_dir(&src);
    let outcome =
        run_materialize(&s.cfg, &s.job(&src_dir, &out, 512 * MIB, "m-4"), &|| true).unwrap();
    assert!(outcome.cancelled, "{outcome:?}");
    assert!(!outcome.succeeded());
    assert_eq!(
        outcome.exit,
        MaterializeExit::Signaled(libc::SIGKILL),
        "{outcome:?}"
    );
    assert!(!s.worker_cgroup("m-4").exists());
    let meta = out.metadata().unwrap();
    assert_eq!(
        (meta.uid(), meta.gid()),
        (0, 0),
        "a cancelled image is root's"
    );
}

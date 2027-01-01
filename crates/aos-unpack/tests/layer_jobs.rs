//! Copying, merging and deleting the trees of layers through the sandboxed worker (R-046 design, D4,
//! D9 and section 11). Root only.
//!
//! Needs the static worker like `worker_jobs.rs`. The trees are made in `FORKLOOM_LAYER_TEST_DIR`,
//! by default the temporary directory: XFS and ext4 both matter.

#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CString, OsStr};
use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt, lchown, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use aos_sandbox::DEFAULT_CGROUP_SLICE_ROOT;
use aos_sandbox::linux_sys;
use aos_sandbox::unpack_worker::{
    ChildExit, UnpackWorker, UnpackWorkerConfig, WorkerJob, unpack_worker_unavailable,
};
use aos_store::TarImportOptions;
use aos_store::unpack_ipc::{FailKind, FromWorker, Job, ToWorker, encode, read_frame};

const MIB: u64 = 1024 * 1024;

struct Scratch {
    cfg: UnpackWorkerConfig,
    dir: PathBuf,
}

impl Scratch {
    /// Workers get `memory` MiB, as those of `agentd`.
    fn new(tag: &str, memory: u64) -> Option<Self> {
        if !cfg!(target_arch = "x86_64") || linux_sys::current_euid_egid().0 != 0 {
            eprintln!("skipping layer job test: needs root on x86_64");
            return None;
        }
        let env = |name| std::env::var_os(name).map(PathBuf::from);
        let bin = env("FORKLOOM_UNPACK_WORKER").unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/x86_64-unknown-linux-musl/release/aos-unpack")
        });
        assert!(bin.is_file(), "root run without {}", bin.display());
        let name = format!("forkloom-layer-job-{tag}-{}", std::process::id());
        let dir = env("FORKLOOM_LAYER_TEST_DIR").unwrap_or_else(std::env::temp_dir);
        let dir = dir.join(&name);
        fs::create_dir_all(&dir).unwrap();
        let cfg = UnpackWorkerConfig {
            worker_bin: bin,
            cgroup_root: Path::new(DEFAULT_CGROUP_SLICE_ROOT).join(name),
            epoch: 3,
            memory_max: memory * MIB,
            memory_total: None,
            spawn_timeout: Duration::from_secs(5),
        };
        assert_eq!(unpack_worker_unavailable(&cfg), None);
        Some(Self { cfg, dir })
    }

    fn dir(&self, name: &str) -> PathBuf {
        let d = self.dir.join(name);
        fs::create_dir(&d).unwrap();
        d
    }

    fn ready(&self, job: WorkerJob) -> (UnpackWorker, File) {
        let w = UnpackWorker::spawn(&self.cfg, None, job).unwrap();
        let mut ipc = w.ipc_file().unwrap();
        assert_eq!(next(&mut ipc).unwrap(), FromWorker::Ready);
        (w, ipc)
    }

    fn copy(&self, src: &Path, dst: &Path) -> FromWorker {
        let (w, ipc) = self.ready(WorkerJob::Copy);
        let mounts = [w.source_mount(src).unwrap(), w.target_mount(dst).unwrap()];
        send_write(&w, &mounts);
        last(w, ipc)
    }

    fn merging(&self, layers: &Layers) -> (UnpackWorker, File) {
        let w = UnpackWorker::spawn_merge(&self.cfg, &layers.dir, &layers.trees).unwrap();
        let mut ipc = w.ipc_file().unwrap();
        assert_eq!(next(&mut ipc).unwrap(), FromWorker::Ready);
        (w, ipc)
    }

    fn merge(&self, layers: &Layers, dst: &Path) -> FromWorker {
        let (w, ipc) = self.merging(layers);
        send_write(&w, &[w.target_mount(dst).unwrap()]);
        last(w, ipc)
    }

    fn import(&self, image: &Path, dst: &Path) -> FromWorker {
        let image = File::open(image).unwrap();
        let w = UnpackWorker::spawn(&self.cfg, Some(&image), WorkerJob::Import).unwrap();
        let mut ipc = w.ipc_file().unwrap();
        let job = Job::Tar((&TarImportOptions::default()).into());
        let start = encode(&ToWorker::Start(job)).unwrap();
        ipc.write_all(&start).unwrap();
        send_write(&w, &[w.target_mount(dst).unwrap()]);
        last(w, ipc)
    }

    fn delete(&self, dir: &Path) -> FromWorker {
        let (w, ipc) = self.ready(WorkerJob::Delete);
        send_write(&w, &[w.target_mount(dir).unwrap()]);
        last(w, ipc)
    }
}

/// Layers as a pool has them.
struct Layers {
    dir: PathBuf,
    /// Top first.
    trees: Vec<String>,
}

impl Layers {
    /// Two in `dir`, of which the lower one is empty.
    fn on_nothing(dir: PathBuf) -> (Self, PathBuf) {
        let top = dir.join("l-2/t");
        fs::create_dir_all(&top).unwrap();
        fs::create_dir_all(dir.join("l-1/t")).unwrap();
        let trees = ["l-2/t", "l-1/t"].map(String::from).into();
        (Self { dir, trees }, top)
    }

    fn mount(&self, at: &Path, options: &str) {
        let trees: Vec<_> = self.trees.iter().map(|t| self.dir.join(t)).collect();
        let trees: Vec<_> = trees.iter().map(|t| t.to_str().unwrap()).collect();
        let options = format!("lowerdir={},userxattr{options}", trees.join(":"));
        let mount = ["-t", "overlay", "overlay", "-o", &options];
        run(Command::new("mount").args(mount).arg(at));
    }

    /// Let `f` see the layers as one tree.
    fn seen<T>(&self, s: &Scratch, f: impl FnOnce(&Path) -> T) -> T {
        let at = s.dir("seen");
        self.mount(&at, "");
        let seen = f(&at);
        run(Command::new("umount").arg(&at));
        fs::remove_dir(&at).unwrap();
        seen
    }

    /// Put another layer on top: what `f` changes in the tree of those so far.
    fn add(&mut self, s: &Scratch, f: impl FnOnce(&Path)) {
        let name = format!("l-{}/t", self.trees.len() + 1);
        let (at, work, up) = (s.dir("at"), s.dir("work"), self.dir.join(&name));
        fs::create_dir_all(&up).unwrap();
        // As the first process of a world does it.
        let below = fs::metadata(self.dir.join(&self.trees[0])).unwrap();
        own(&up, below.uid(), below.gid(), below.mode() & 0o7777);
        let (up, w) = (up.to_str().unwrap(), work.to_str().unwrap());
        self.mount(&at, &format!(",upperdir={up},workdir={w},index=off"));
        f(&at);
        run(Command::new("umount").arg(&at));
        fs::remove_dir(&at).unwrap();
        fs::remove_dir_all(&work).unwrap();
        self.trees.insert(0, name);
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
        let _ = fs::remove_dir(self.cfg.cgroup_root.join("epoch-3"));
        let _ = fs::remove_dir(&self.cfg.cgroup_root);
    }
}

fn next(ipc: &mut File) -> io::Result<FromWorker> {
    read_frame(ipc, 64 * 1024)
}

fn send_write(w: &UnpackWorker, mounts: &[OwnedFd]) {
    let fds: Vec<_> = mounts.iter().map(AsRawFd::as_raw_fd).collect();
    let msg = encode(&ToWorker::Write).unwrap();
    linux_sys::send_with_fds(w.ipc_fd(), &msg, &fds).unwrap();
}

/// The last message of a worker, which has to end by itself.
fn last(mut w: UnpackWorker, mut ipc: File) -> FromWorker {
    let mut before = (0, 0);
    let msg = loop {
        match next(&mut ipc) {
            Ok(FromWorker::Progress { entries, bytes }) => {
                assert!(entries >= before.0 && bytes >= before.1);
                before = (entries, bytes);
            }
            Ok(msg) => break msg,
            Err(e) => panic!("{e}; worker: {:?}, oom: {}", w.wait(false), w.oom_killed()),
        }
    };
    let exit = w.wait_for(Duration::from_secs(5)).unwrap();
    assert_eq!(exit, Some(ChildExit::Exited(0)));
    msg
}

fn c(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).unwrap()
}

fn ok(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set_xattr(path: &Path, name: &str, value: &[u8]) -> io::Result<()> {
    let (path, name) = (c(path), CString::new(name).unwrap());
    let from = value.as_ptr().cast();
    // SAFETY: live strings that end with NUL, and a live value.
    ok(unsafe { libc::lsetxattr(path.as_ptr(), name.as_ptr(), from, value.len(), 0) })
}

fn xattrs(path: &Path) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let path = c(path);
    let mut buf = vec![0u8; 65536];
    // SAFETY, twice: the kernel writes at most the length of `buf`.
    let n = unsafe { libc::llistxattr(path.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    let names = buf[..n.max(0) as usize].to_vec();
    let names = names.split_inclusive(|b| *b == 0);
    let value = |name: &[u8]| {
        let (to, max) = (buf.as_mut_ptr().cast(), buf.len());
        let n = unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr().cast(), to, max) };
        (name.to_vec(), buf[..n as usize].to_vec())
    };
    names.map(value).collect()
}

fn mknod(path: &Path, mode: u32, dev: u64) {
    // SAFETY: a live string that ends with NUL.
    ok(unsafe { libc::mknod(c(path).as_ptr(), mode, dev) }).unwrap();
}

/// An ACL that lets user 1000 do `perm`.
fn acl(perm: u16) -> Vec<u8> {
    let none = u32::MAX;
    let entries = [
        (1u16, 7u16, none),
        (2, perm, 1000),
        (4, 5, none),
        (16, 7, none),
        (32, 0, none),
    ];
    let mut v = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        v.extend(tag.to_le_bytes());
        v.extend(perm.to_le_bytes());
        v.extend(id.to_le_bytes());
    }
    v
}

fn own(path: &Path, uid: u32, gid: u32, mode: u32) {
    lchown(path, Some(uid), Some(gid)).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn old(path: &Path) {
    let t = [
        libc::timespec {
            tv_sec: 1,
            tv_nsec: 2,
        },
        libc::timespec {
            tv_sec: 1_000_000_007,
            tv_nsec: 123_456_789,
        },
    ];
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    // SAFETY: two times and a live string that ends with NUL.
    ok(unsafe { libc::utimensat(libc::AT_FDCWD, c(path).as_ptr(), t.as_ptr(), flags) }).unwrap();
}

/// All there is to know about an entry, except where the filesystem keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    mode: u32,
    owner: (u32, u32),
    size: u64,
    dev: u64,
    time: (i64, i64),
    xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Of a file, its contents without zeroes; of a symlink, its target.
    content: Vec<u8>,
    /// The first of its names, and how many there are.
    links: (PathBuf, u64),
}

fn entries(root: &Path) -> BTreeMap<PathBuf, Entry> {
    fn walk(
        root: &Path,
        path: &Path,
        first: &mut HashMap<u64, PathBuf>,
        all: &mut BTreeMap<PathBuf, Entry>,
    ) {
        let m = fs::symlink_metadata(path).unwrap();
        let rel = path.strip_prefix(root).unwrap().to_path_buf();
        let whiteout = m.mode() & libc::S_IFMT == libc::S_IFCHR;
        let links = if m.is_dir() || whiteout {
            (rel.clone(), 1)
        } else {
            let first = first.entry(m.ino()).or_insert(rel.clone()).clone();
            (first, m.nlink())
        };
        let content = if m.is_symlink() {
            fs::read_link(path).unwrap().into_os_string().into_vec()
        } else if m.is_file() {
            data(path)
        } else {
            Vec::new()
        };
        let entry = Entry {
            mode: m.mode(),
            owner: (m.uid(), m.gid()),
            size: if m.is_dir() { 0 } else { m.len() },
            dev: m.rdev(),
            time: (m.mtime(), m.mtime_nsec()),
            xattrs: xattrs(path),
            content,
            links,
        };
        all.insert(rel, entry);
        if m.is_dir() {
            let list = fs::read_dir(path).unwrap();
            let mut list: Vec<_> = list.map(|e| e.unwrap().path()).collect();
            list.sort();
            for p in list {
                walk(root, &p, first, all);
            }
        }
    }
    use std::os::unix::ffi::OsStringExt;
    let mut all = BTreeMap::new();
    walk(root, root, &mut HashMap::new(), &mut all);
    all
}

/// The blocks of a file that are not zero, each behind its offset.
fn data(path: &Path) -> Vec<u8> {
    let f = File::open(path).unwrap();
    let (mut out, mut at, mut buf) = (Vec::new(), 0u64, vec![0u8; 65536]);
    loop {
        // SAFETY: no pointers.
        let next = unsafe { libc::lseek(f.as_raw_fd(), at as i64, libc::SEEK_DATA) };
        if next < 0 {
            return out;
        }
        at = next as u64 / 65536 * 65536;
        let n = f.read_at(&mut buf, at).unwrap();
        if n == 0 {
            return out;
        }
        if buf[..n].iter().any(|b| *b != 0) {
            out.extend(at.to_le_bytes());
            out.extend(&buf[..n]);
        }
        at += n as u64;
    }
}

/// D4 and tests 2 to 4 of section 11: all a world and an image can leave comes out the same.
#[test]
fn a_copy_is_the_same_down_to_the_last_attribute() {
    let Some(s) = Scratch::new("same", 128) else {
        return;
    };
    let (src, dst) = (s.dir("src"), s.dir("dst"));
    let at = |p: &str| src.join(p);

    fs::create_dir_all(at("a/b/c")).unwrap();
    fs::create_dir(at("shared")).unwrap();
    fs::create_dir(at("closed")).unwrap();
    fs::write(at("a/empty"), "").unwrap();
    fs::write(at("a/text"), "text").unwrap();
    fs::write(at("closed/in"), "in").unwrap();
    fs::write(src.join(OsStr::from_bytes(b"\xff\xfe\n")), "name").unwrap();
    fs::write(at(&"n".repeat(255)), "long").unwrap();
    fs::write(at("suid"), "suid").unwrap();
    fs::write(at("sgid"), "sgid").unwrap();
    // Names of one file in several directories, one of a symlink, one of a FIFO.
    fs::hard_link(at("a/text"), at("a/b/c/text")).unwrap();
    fs::hard_link(at("a/text"), at("shared/text")).unwrap();
    symlink("nowhere/at all", at("a/link")).unwrap();
    fs::hard_link(at("a/link"), at("shared/link")).unwrap();
    mknod(&at("pipe"), libc::S_IFIFO | 0o640, 0);
    fs::hard_link(at("pipe"), at("shared/pipe")).unwrap();
    drop(UnixListener::bind(at("socket")).unwrap());
    // OverlayFS gives one whiteout many names.
    mknod(&at("a/gone"), libc::S_IFCHR, 0);
    fs::hard_link(at("a/gone"), at("a/b/gone")).unwrap();
    // Holes in front, in the middle and at the end, and nothing but a hole.
    let sparse = File::create(at("sparse")).unwrap();
    sparse.write_all_at(b"data", 700 * MIB + 5).unwrap();
    sparse.write_all_at(b"more", 900 * MIB).unwrap();
    sparse.set_len(1024 * MIB + 1).unwrap();
    File::create(at("hole"))
        .unwrap()
        .set_len(300 * MIB)
        .unwrap();
    let mut big = File::create(at("big")).unwrap();
    for i in 0..150u8 {
        big.write_all(&vec![i | 1; MIB as usize]).unwrap();
    }
    drop((big, sparse));

    for (path, uid, gid, mode) in [
        ("a", 1000, 1000, 0o755),
        ("a/b", 1000, 100, 0o2770),
        ("a/text", 1000, 1000, 0o600),
        ("shared", 0, 0, 0o1777),
        ("closed/in", 7, 7, 0),
        ("closed", 7, 7, 0),
        ("suid", 5, 5, 0o6755),
        ("sgid", 0, 42, 0o2755),
        ("socket", 9, 9, 0o700),
        ("", 5, 6, 0o555),
    ] {
        own(&at(path), uid, gid, mode);
    }
    lchown(at("a/link"), Some(8), Some(9)).unwrap();
    set_xattr(&at("a"), "system.posix_acl_default", &acl(6)).unwrap();
    for path in ["a/text", "a", "closed", "pipe", ""] {
        set_xattr(&at(path), "system.posix_acl_access", &acl(3)).unwrap();
    }
    set_xattr(&at("a"), "user.overlay.opaque", b"y").unwrap();
    set_xattr(&at("a/text"), "user.overlay.overlay.opaque", b"y").unwrap();
    set_xattr(&at(""), "user.empty", b"").unwrap();
    // The most the kernel takes. ext4 has room for less.
    let most = [65536, 3000].into_iter();
    let set = |n: &usize| set_xattr(&at("suid"), "user.big", &vec![b'x'; *n]).is_ok();
    most.clone().find(set).unwrap();
    for path in entries(&src).keys() {
        old(&src.join(path));
    }

    let before = entries(&src);
    assert_eq!(before.len(), 25);
    // On a node with SELinux everything has a label, which the worker may not set.
    let label = b"system_u:object_r:container_file_t:s0\0";
    for path in ["a", "a/text", "a/link", "pipe", ""] {
        set_xattr(&at(path), "security.selinux", label).unwrap();
    }
    assert_eq!(s.copy(&src, &dst), FromWorker::Done);
    let copied = entries(&dst);
    for (path, entry) in &before {
        let copy = copied.get(path);
        assert!(copy == Some(entry), "{}", path.display());
    }
    assert_eq!(copied.len(), before.len());
    let mut after = entries(&src);
    // With SELinux the kernel had given each file a label before.
    for (path, entry) in &mut after {
        let name = &b"security.selinux\0"[..];
        entry.xattrs.remove(name);
        if let Some(label) = before[path].xattrs.get(name) {
            entry.xattrs.insert(name.to_vec(), label.clone());
        }
    }
    assert!(after == before);
    for path in ["sparse", "hole"] {
        let used = |d: &Path| fs::metadata(d.join(path)).unwrap().blocks() * 512;
        assert!(used(&dst) <= used(&src) + MIB, "{path}: {}", used(&dst));
    }
    assert_eq!(s.delete(&dst), FromWorker::Done);
    assert_eq!(fs::read_dir(&dst).unwrap().count(), 0);
}

/// D9: what the kernel makes of many layers, it makes of the one they are merged into.
#[test]
fn merged_layers_look_the_same() {
    let Some(s) = Scratch::new("merged", 128) else {
        return;
    };
    let (mut layers, image) = Layers::on_nothing(s.dir("layers"));
    let make = |path: PathBuf, text: &str| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    for f in [
        "kept/a",
        "kept/b",
        "gone/in",
        "replaced/old",
        "both/one",
        "file",
        "dir/in",
    ] {
        make(image.join(f), f);
    }
    make(image.join("names/1"), "three names");
    for n in ["names/2", "kept/3"] {
        fs::hard_link(image.join("names/1"), image.join(n)).unwrap();
    }
    own(&image.join("kept/a"), 1000, 1001, 0o4751);
    own(&image, 0, 1002, 0o1775);
    old(&image.join("kept/a"));
    set_xattr(&image.join("both"), "system.posix_acl_default", &acl(5)).unwrap();

    // Whether this kernel lets a world have such an attribute at all.
    let mut marks = false;
    layers.add(&s, |at| {
        fs::remove_file(at.join("kept/b")).unwrap();
        fs::remove_dir_all(at.join("gone")).unwrap();
        // Another directory, a file, and a directory again, in the place of what was there.
        fs::remove_dir_all(at.join("replaced")).unwrap();
        make(at.join("replaced/new"), "new");
        fs::remove_dir_all(at.join("dir")).unwrap();
        make(at.join("dir"), "a file now");
        fs::remove_file(at.join("file")).unwrap();
        make(at.join("file/in"), "a directory now");
        make(at.join("both/two"), "two");
        fs::remove_file(at.join("names/1")).unwrap();
        fs::hard_link(at.join("both/two"), at.join("kept/two")).unwrap();
        symlink("kept/a", at.join("link")).unwrap();
        mknod(&at.join("pipe"), libc::S_IFIFO | 0o640, 0);
        drop(UnixListener::bind(at.join("socket")).unwrap());
        set_xattr(&at.join("kept/a"), "user.name", b"value").unwrap();
        set_xattr(&at.join("both/one"), "system.posix_acl_access", &acl(4)).unwrap();
        marks = set_xattr(&at.join("both"), "user.overlay.opaque", b"y").is_ok();
        if marks {
            set_xattr(&at.join("both/two"), "user.overlay.overlay.x", b"z").unwrap();
            set_xattr(at, "user.overlay.opaque", b"y").unwrap();
        }
        let sparse = File::create(at.join("sparse")).unwrap();
        sparse.write_all_at(b"data", 70 * MIB + 5).unwrap();
        sparse
            .write_all_at(&vec![7; 40 * MIB as usize], 90 * MIB)
            .unwrap();
        sparse.set_len(1024 * MIB + 1).unwrap();
    });
    layers.add(&s, |at| {
        let f = File::options().write(true).open(at.join("sparse")).unwrap();
        f.write_all_at(b"later", 400 * MIB).unwrap();
        make(at.join("both/three"), "three");
        fs::rename(at.join("replaced/new"), at.join("gone")).unwrap();
        own(at, 0, 1002, 0o1770);
        old(&at.join("both"));
        old(at);
    });
    assert!(marks || kernel_is_older_than(6, 7));
    let before = layers.seen(&s, entries);
    assert!(before.len() > 15 && !before.contains_key(Path::new("names/1")));

    let (one, dst) = Layers::on_nothing(s.dir("one"));
    assert_eq!(s.merge(&layers, &dst), FromWorker::Done);
    let after = one.seen(&s, entries);
    for (path, entry) in &before {
        let mut expected = entry.clone();
        // One of its names is not visible, and no copy could know about it.
        if path.ends_with("names/2") || path.ends_with("kept/3") {
            assert_eq!(expected.links.1, 3);
            expected.links.1 = 2;
        }
        assert_eq!(after.get(path), Some(&expected), "{path:?}");
    }
    assert_eq!(after.len(), before.len());
    let blocks = fs::metadata(dst.join("sparse")).unwrap().blocks() / 2048;
    assert!(blocks < 60, "{blocks} MiB for a file with holes");
    if marks {
        let raw = xattrs(&dst.join("both/two"));
        assert!(raw.contains_key(&b"user.overlay.overlay.overlay.x\0"[..]));
    }
    let mut again = one;
    again.add(&s, |at| fs::remove_dir_all(at.join("both")).unwrap());
    let left = again.seen(&s, entries);
    assert!(!left.keys().any(|p| p.starts_with("both")) && left.len() > 10);
}

fn kernel_is_older_than(major: u32, minor: u32) -> bool {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut n = release.split(['.', '-']).map(|n| n.parse().unwrap_or(0));
    (n.next().unwrap(), n.next().unwrap()) < (major, minor)
}

#[test]
fn a_copy_refuses_what_no_world_can_have_made() {
    let Some(s) = Scratch::new("refuse", 128) else {
        return;
    };
    type Make = fn(&Path);
    let cases: [(&str, Make); 3] = [
        ("a device", |d| {
            mknod(&d.join("null"), libc::S_IFCHR | 0o666, 0x103);
        }),
        ("security.capability", |d| {
            fs::write(d.join("f"), "").unwrap();
            let mut caps = vec![0u8; 20];
            caps[3] = 2;
            caps[4] = 1;
            set_xattr(&d.join("f"), "security.capability", &caps).unwrap();
        }),
        ("too long", |d| {
            chain(d, 17, &"d".repeat(250));
        }),
    ];
    for (i, (why, make)) in cases.into_iter().enumerate() {
        let (src, dst) = (s.dir(&format!("src{i}")), s.dir(&format!("dst{i}")));
        make(&src);
        match s.copy(&src, &dst) {
            FromWorker::Failed { kind, message } => {
                assert_eq!(kind, FailKind::Io);
                assert!(message.contains(why), "{why}: {message}");
            }
            other => panic!("{why}: {other:?}"),
        }
    }
    // One less is copied.
    let (src, dst) = (s.dir("src"), s.dir("dst"));
    chain(&src, 16, &"d".repeat(250));
    assert_eq!(s.copy(&src, &dst), FromWorker::Done);
}

/// Make `depth` directories inside each other, longer than a path can be.
fn chain(dir: &Path, depth: usize, name: &str) {
    let mut at = OwnedFd::from(File::open(dir).unwrap());
    let name = CString::new(name).unwrap();
    for _ in 0..depth {
        // SAFETY: a live string that ends with NUL; the descriptor is new.
        at = unsafe {
            ok(libc::mkdirat(at.as_raw_fd(), name.as_ptr(), 0o755)).unwrap();
            let fd = libc::openat(at.as_raw_fd(), name.as_ptr(), libc::O_RDONLY);
            assert!(fd >= 0, "{}", io::Error::last_os_error());
            OwnedFd::from_raw_fd(fd)
        };
    }
}

/// As deep, wide and unwilling as a tree can be, with names that `delete_tree` itself uses. The
/// kernel would need more than the worker may have to be in all of the deepest one's directories.
#[test]
fn a_delete_leaves_nothing_whatever_the_tree_is_like() {
    let Some(s) = Scratch::new("delete", 64) else {
        return;
    };
    let dir = s.dir("trash");
    chain(&dir, 20_000, "0");
    chain(&dir, 60_000, "deep");
    let wide = dir.join("deep/deep/wide");
    fs::create_dir(&wide).unwrap();
    for i in 0..20_000 {
        fs::create_dir_all(wide.join(format!("{i}/2-{i}"))).unwrap();
    }
    let sticky = dir.join("sticky");
    fs::create_dir_all(sticky.join("closed/in")).unwrap();
    fs::write(sticky.join("closed/in/file"), "").unwrap();
    own(&sticky.join("closed/in/file"), 1000, 1000, 0);
    own(&sticky.join("closed/in"), 1000, 1000, 0);
    own(&sticky.join("closed"), 1001, 1001, 0);
    own(&sticky, 0, 0, 0o1777);
    symlink(&s.dir, dir.join("link")).unwrap();
    mknod(&dir.join("gone"), libc::S_IFCHR, 0);

    // Killed on the way, and again from where that left it.
    let (mut w, _ipc) = s.ready(WorkerJob::Delete);
    send_write(&w, &[w.target_mount(&dir).unwrap()]);
    std::thread::sleep(Duration::from_millis(50));
    w.kill();
    w.wait(false).unwrap();
    drop(w);
    assert!(fs::read_dir(&dir).unwrap().count() > 0, "nothing was left");
    assert_eq!(s.delete(&dir), FromWorker::Done);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    assert!(s.dir.join("trash").exists());
}

/// A pool on a disk that can stand still. On ext4 a copy shares nothing with what it is of.
struct StallingPool {
    name: String,
    disk: String,
    dir: PathBuf,
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{cmd:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

impl StallingPool {
    /// `None` without `dmsetup`.
    fn new(s: &Scratch, size: u64) -> Option<Self> {
        let dmsetup = Command::new("dmsetup").arg("version").output();
        if !dmsetup.is_ok_and(|o| o.status.success()) {
            eprintln!("skipping test of a disk that stands still: needs dmsetup");
            return None;
        }
        let (img, dir) = (s.dir.join("img"), s.dir("stalling"));
        File::create(&img).unwrap().set_len(size).unwrap();
        run(Command::new("mkfs.ext4").arg("-q").arg(&img));
        let disk = run(Command::new("losetup").args(["-f", "--show"]).arg(&img));
        let name = s.dir.file_name().unwrap().to_str().unwrap().to_owned();
        let pool = Self { name, disk, dir };
        let table = format!("0 {} linear {} 0", size / 512, pool.disk);
        run(Command::new("dmsetup").args(["create", &pool.name, "--table", &table]));
        let device = Path::new("/dev/mapper").join(&pool.name);
        run(Command::new("mount").arg(device).arg(&pool.dir));
        Some(pool)
    }
}

impl Drop for StallingPool {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(&self.dir).status();
        let remove = ["remove", &self.name];
        let _ = Command::new("dmsetup").args(remove).status();
        let _ = Command::new("losetup").args(["-d", &self.disk]).status();
    }
}

/// What is on its way to the disk cannot be thrown out of memory, and counts as the worker's.
fn a_job_waits_for_the_disk(job: WorkerJob, tag: &str, files: u32, kib: usize) {
    // As much as `agentd` gives it, and then more than twice that to write.
    let memory = if job == WorkerJob::Import { 1024 } else { 128 };
    let Some(s) = Scratch::new(tag, memory) else {
        return;
    };
    let Some(pool) = StallingPool::new(&s, 8 * memory * MIB) else {
        return;
    };
    let (layers, src) = Layers::on_nothing(pool.dir.join("layers"));
    let dst = pool.dir.join("dst");
    fs::create_dir(&dst).unwrap();
    for i in 0..files {
        fs::write(src.join(i.to_string()), vec![1; kib << 10]).unwrap();
    }
    let image = s.dir.join("image");
    if job == WorkerJob::Import {
        let tar = ["-C", src.to_str().unwrap(), "."];
        run(Command::new("tar").arg("-cf").arg(&image).args(tar));
    }
    run(Command::new("sync").arg("-f").arg(&pool.dir));
    let stall = ["suspend", "--nolockfs", "--noflush", &pool.name];
    run(Command::new("dmsetup").args(stall));
    std::thread::scope(|t| {
        t.spawn(|| {
            std::thread::sleep(Duration::from_secs(10));
            run(Command::new("dmsetup").args(["resume", &pool.name]));
        });
        let done = match job {
            WorkerJob::Import => s.import(&image, &dst),
            WorkerJob::Merge => s.merge(&layers, &dst),
            _ => s.copy(&src, &dst),
        };
        assert_eq!(done, FromWorker::Done);
    });
    assert_eq!(fs::read_dir(&dst).unwrap().count(), files as usize);
}

#[test]
fn a_copy_of_a_large_file_waits_for_the_disk() {
    a_job_waits_for_the_disk(WorkerJob::Copy, "large", 1, 300 << 10);
}

#[test]
fn a_copy_of_small_files_waits_for_the_disk() {
    a_job_waits_for_the_disk(WorkerJob::Copy, "small", 5000, 60);
}

#[test]
fn a_merge_with_a_large_file_waits_for_the_disk() {
    a_job_waits_for_the_disk(WorkerJob::Merge, "merge-large", 1, 300 << 10);
}

#[test]
fn a_merge_of_small_files_waits_for_the_disk() {
    a_job_waits_for_the_disk(WorkerJob::Merge, "merge-small", 5000, 60);
}

#[test]
fn an_import_of_a_large_file_waits_for_the_disk() {
    a_job_waits_for_the_disk(WorkerJob::Import, "import-large", 2, 1 << 20);
}

#[test]
fn an_import_of_small_files_waits_for_the_disk() {
    a_job_waits_for_the_disk(WorkerJob::Import, "import-small", 23_000, 100);
}

/// A filesystem of its own that can be filled up.
struct SmallPool(PathBuf);

impl SmallPool {
    fn new(s: &Scratch, pool_fs: &str) -> Self {
        let (img, dir) = (s.dir.join(format!("{pool_fs}.img")), s.dir(pool_fs));
        File::create(&img).unwrap().set_len(400 * MIB).unwrap();
        let options: &[&str] = match pool_fs {
            "ext4" => &["-q", "-b", "4096", "-i", "4096"],
            _ => &["-q"],
        };
        run(Command::new(format!("mkfs.{pool_fs}"))
            .args(options)
            .arg(&img));
        let mount = ["-o", "loop,noatime"];
        run(Command::new("mount").args(mount).arg(&img).arg(&dir));
        Self(dir)
    }

    /// Write to `file` until there is no room for one more block.
    fn fill(&self, file: &Path) {
        let mut f = File::create(file).unwrap();
        for size in [MIB as usize, 4096] {
            while f.write_all(&vec![1; size]).is_ok() {}
        }
        // What is only in memory so far may take less in the end.
        while f.sync_all().is_ok() && f.write_all(&[1; 4096]).is_ok() {}
    }
}

impl Drop for SmallPool {
    fn drop(&mut self) {
        // Lazily: a process that another test starts just now can hold a file here open.
        let _ = Command::new("umount").arg("-l").arg(&self.0).status();
    }
}

/// Not even a block is left. A world can leave its pool like this, and deleting it is what makes
/// room again.
fn a_delete_needs_no_free_space(pool_fs: &str) {
    let Some(s) = Scratch::new(&format!("full-{pool_fs}"), 64) else {
        return;
    };
    let pool = SmallPool::new(&s, pool_fs);
    // More directories than one block has names for, each with one that is not empty.
    let wide = pool.0.join("wide");
    for i in 0..2000 {
        let sub = wide.join(format!("up/d/{i}/s"));
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("f"), "").unwrap();
    }
    pool.fill(&wide.join("up/d/0/s/big"));
    assert_eq!(s.delete(&wide), FromWorker::Done);
    assert_eq!(fs::read_dir(&wide).unwrap().count(), 0);

    // Deep, and at every level another deep one, listed before the first or after it.
    for (on, aside) in [("a", "b"), ("b", "a")] {
        let deep = pool.0.join(on);
        let mut at = deep.join("up");
        for _ in 0..400 {
            fs::create_dir_all(at.join(aside)).unwrap();
            chain(&at.join(aside), 70, "c");
            at.push(on);
        }
        fs::create_dir(&at).unwrap();
        pool.fill(&at.join("big"));
        assert_eq!(s.delete(&deep), FromWorker::Done);
        assert_eq!(fs::read_dir(&deep).unwrap().count(), 0);
    }
}

#[test]
fn a_delete_on_ext4_needs_no_free_space() {
    a_delete_needs_no_free_space("ext4");
}

#[test]
fn a_delete_on_xfs_needs_no_free_space() {
    a_delete_needs_no_free_space("xfs");
}

/// Memory for a tree with very many hard links, and for a file much larger than the limit.
#[test]
fn copies_and_merges_fit_into_their_memory() {
    let Some(s) = Scratch::new("memory", 128) else {
        return;
    };
    let (layers, src) = Layers::on_nothing(s.dir("layers"));
    let (a, b) = (src.join("a"), src.join("b"));
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    for i in 0..100_000 {
        let a = a.join(i.to_string());
        fs::write(&a, "").unwrap();
        fs::hard_link(&a, b.join(i.to_string())).unwrap();
    }
    let mut big = File::create(src.join("big")).unwrap();
    for _ in 0..512 {
        big.write_all(&vec![1; MIB as usize]).unwrap();
    }
    let copied = s.dir("copied");
    assert_eq!(s.copy(&src, &copied), FromWorker::Done);
    let merged = s.dir("merged");
    assert_eq!(s.merge(&layers, &merged), FromWorker::Done);
    for dst in [copied, merged] {
        let m = fs::metadata(dst.join("b/77")).unwrap();
        assert_eq!(m.ino(), fs::metadata(dst.join("a/77")).unwrap().ino());
        assert_eq!(m.nlink(), 2);
        assert_eq!(fs::metadata(dst.join("big")).unwrap().len(), 512 * MIB);
    }
}

/// Each worker has the rights of its job, one more filter than it was started with, and before it
/// is given a mount nothing to use them on.
#[test]
fn a_worker_waits_with_no_more_than_its_rights() {
    let Some(s) = Scratch::new("rights", 64) else {
        return;
    };
    let (layers, _) = Layers::on_nothing(s.dir("layers"));
    for (job, caps) in [
        (WorkerJob::Copy, 0b11011),
        (WorkerJob::Merge, 0b11011),
        (WorkerJob::Delete, 0b1010),
    ] {
        let (w, ipc) = match job {
            WorkerJob::Merge => s.merging(&layers),
            job => s.ready(job),
        };
        let proc = |f: &str| fs::read_to_string(format!("/proc/{}/{f}", w.pid())).unwrap();
        let status = proc("status");
        let field = |name: &str| {
            let line = status.lines().find_map(|l| l.strip_prefix(name)).unwrap();
            line.trim().to_owned()
        };
        for set in ["CapEff:", "CapPrm:", "CapBnd:"] {
            let got = u64::from_str_radix(&field(set), 16).unwrap();
            assert_eq!(got, caps, "{job:?} {set}");
        }
        assert_eq!(field("Seccomp:"), "2");
        assert_eq!(field("Seccomp_filters:"), "2");
        assert_eq!(field("NoNewPrivs:"), "1");
        let mounts = proc("mountinfo");
        for line in mounts.lines() {
            // Merging needs the layers, but only as one tree, and not to write to it.
            let merged = job == WorkerJob::Merge
                && line.contains(" - overlay ")
                && line.contains(" /src ro,nosuid,nodev,noexec");
            assert!(
                line.contains(" - tmpfs ") || line.contains(" /aos-unpack ") || merged,
                "{mounts}"
            );
        }
        assert_eq!(
            mounts.lines().count(),
            2 + usize::from(job == WorkerJob::Merge)
        );
        // Another number of mounts than the job takes.
        let wrong = if job == WorkerJob::Copy { 1 } else { 2 };
        let mounts: Vec<_> = (0..wrong)
            .map(|_| w.target_mount(&s.dir).unwrap())
            .collect();
        send_write(&w, &mounts);
        let mut w = w;
        let exit = w.wait_for(Duration::from_secs(5)).unwrap();
        assert_eq!(exit, Some(ChildExit::Exited(4)), "{job:?}");
        drop(ipc);
    }
}

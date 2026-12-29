//! Worlds whose root is an overlay (R-046 design, D3). The layers are made in
//! `FORKLOOM_LAYER_TEST_DIR`, by default the temporary directory: XFS and ext4 both matter.

#![allow(unsafe_code)]

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, chown, symlink};

use aos_sandbox::layers::probe_layers;
use aos_store::layered::WorldLayers;

use super::*;

const NO_ATTRIBUTE: &str = "no such attribute";

struct Layers {
    scratch: Scratch,
    dir: PathBuf,
    lower: Vec<String>,
}

impl Layers {
    /// One layer with the test image, and a world.
    fn new(prefix: &str) -> Option<Self> {
        let dir = std::env::var_os("FORKLOOM_LAYER_TEST_DIR");
        let scratch = Scratch::new_in(prefix, &dir.map_or_else(std::env::temp_dir, PathBuf::from))?;
        let mut new = Self {
            dir: scratch.base.join("layers"),
            lower: Vec::new(),
            scratch,
        };
        fs::create_dir(&new.dir).unwrap();
        let image = new.layer("l-image");
        fs::remove_dir(&image).unwrap();
        fs::rename(new.scratch.rootfs(), image).unwrap();
        for dir in ["up", "wk", "root"] {
            fs::create_dir_all(new.world().join(dir)).unwrap();
        }
        Some(new)
    }

    /// An empty layer on top of the others.
    fn layer(&mut self, name: &str) -> PathBuf {
        let tree = self.dir.join(name).join("t");
        fs::create_dir_all(&tree).unwrap();
        fs::set_permissions(self.dir.join(name), fs::Permissions::from_mode(0o700)).unwrap();
        self.lower.insert(0, format!("{name}/t"));
        tree
    }

    fn world(&self) -> PathBuf {
        self.scratch.base.join("world")
    }

    fn spec(&self) -> SpawnWorldSpec {
        let mut spec = self.scratch.spec();
        spec.rootfs_dir = self.world();
        spec.layers = Some(WorldLayers {
            dir: self.dir.clone(),
            lower: self.lower.clone(),
        });
        spec
    }

    fn spawn(&self) -> Result<WorldHandle, SandboxError> {
        NamespaceDriver::new().spawn_world(self.spec())
    }
}

fn c_path(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).unwrap()
}

fn set_attribute(path: &Path, name: &str, value: &[u8]) {
    let (path, name) = (c_path(path), CString::new(name).unwrap());
    // SAFETY: both strings end with NUL, and the value comes with its size.
    let rc = unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
}

fn attribute(path: &Path, name: &str) -> String {
    let (path, name) = (c_path(path), CString::new(name).unwrap());
    let mut value = vec![0u8; 100];
    // SAFETY: both strings end with NUL, and the buffer comes with its size.
    let n = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    value.truncate(n.max(0) as usize);
    if n < 0 {
        NO_ATTRIBUTE.to_owned()
    } else {
        String::from_utf8(value).unwrap()
    }
}

#[test]
fn a_world_changes_only_its_own_layer() {
    let Some(mut l) = Layers::new("layers") else {
        return;
    };
    let image = l.dir.join("l-image/t");
    fs::write(image.join("low"), "low").unwrap();
    fs::write(image.join("gone"), "gone").unwrap();
    chown(image.join("low"), Some(7), Some(8)).unwrap();
    // A world's root user has no capabilities: this file is not its own.
    fs::set_permissions(image.join("low"), fs::Permissions::from_mode(0o666)).unwrap();
    let second = l.layer("l-second");
    fs::write(second.join("over"), "second").unwrap();

    let mut world = l.spawn().unwrap();
    assert_unprivileged_on_host(world.info().host_pid.unwrap());
    let r = sh(
        &mut world,
        "change",
        "stat -c %u:%g /low; cat /low /gone /over; echo; echo more >> /low && rm /gone && \
         echo new > /new && mkdir /tmp/x && touch /tmp/x/not-kept && stat -c %u:%g /new; pwd; ls -A /",
    );
    let out = stdout(&r);
    assert!(
        out.starts_with("7:8\nlowgonesecond\n0:0\n/\n"),
        "{out} {r:?}"
    );
    assert_eq!(
        out.lines()
            .filter(|l| ["r", "w", "m", "gone"].contains(l))
            .count(),
        0,
        "{out}"
    );
    // Nothing of the host and nobody else's layer can be reached or seen.
    let r = sh(
        &mut world,
        "mounts",
        "cat /proc/self/mountinfo; ls /proc/self/fd | wc -l",
    );
    let host = l.scratch.base.to_str().unwrap();
    assert!(
        stdout(&r).contains("userxattr") && !stdout(&r).contains(host),
        "{r:?}"
    );
    let host_mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(
        !host_mounts.contains(host),
        "mounts leaked to the host:\n{host_mounts}"
    );
    world.destroy().unwrap();

    let up = l.world().join("up");
    assert_eq!(fs::read_to_string(up.join("low")).unwrap(), "lowmore\n");
    let ids = |path: PathBuf| fs::metadata(path).map(|m| (m.uid(), m.gid())).unwrap();
    assert_eq!(ids(up.join("low")), (7, 8));
    assert_eq!(ids(up.join("new")), (0, 0));
    assert!(
        up.join("gone")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_char_device()
    );
    assert!(!up.join("tmp/x").exists());
    assert_eq!(fs::read_to_string(image.join("low")).unwrap(), "low");
    assert!(image.join("gone").exists() && !image.join("new").exists());
    assert_eq!(fs::read_dir(l.world().join("root")).unwrap().count(), 0);
}

#[test]
fn the_root_directory_of_a_world_has_the_attributes_of_the_frame() {
    let Some(mut l) = Layers::new("layers-root") else {
        return;
    };
    let top = l.layer("l-top");
    set_attribute(&top, "user.mine", b"kept");
    set_attribute(&top, "user.overlay.opaque", b"y");
    set_attribute(&top, "user.overlay.overlay.opaque", b"escaped");
    let acl = |path: &Path| {
        let out = Command::new("getfacl")
            .args(["-n", "-p", "-c"])
            .arg(path)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let set = Command::new("setfacl")
        .args(["-m", "u:1000:rx,d:g:42:rwx"])
        .arg(&top)
        .status();
    assert!(set.unwrap().success());
    chown(&top, Some(5), Some(6)).unwrap();
    fs::set_permissions(&top, fs::Permissions::from_mode(0o3555)).unwrap();

    let mut world = l.spawn().unwrap();
    let r = sh(&mut world, "stat", "stat -c %u:%g:%a /");
    assert_eq!(stdout(&r), "5:6:3555", "{r:?}");
    world.destroy().unwrap();

    let up = l.world().join("up");
    let m = fs::metadata(&up).unwrap();
    assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (5, 6, 0o3555));
    assert!(acl(&up).contains("user:1000:r-x") && acl(&up).contains("default:group:42:rwx"));
    assert_eq!(acl(&up), acl(&top));
    assert_eq!(attribute(&up, "user.mine"), "kept");
    assert_eq!(attribute(&up, "user.overlay.opaque"), NO_ATTRIBUTE);
    assert_eq!(attribute(&up, "user.overlay.overlay.opaque"), "escaped");
}

#[test]
fn a_world_may_have_64_layers() {
    let Some(mut l) = Layers::new("layers-64") else {
        return;
    };
    for i in 1..64 {
        let tree = l.layer(&format!("l-{i:026}"));
        fs::write(tree.join(format!("f{i}")), "x").unwrap();
    }
    let mut world = l.spawn().unwrap();
    let r = sh(&mut world, "ls", "ls -d /f* | wc -l");
    assert_eq!(stdout(&r), "63", "{r:?}");
    world.destroy().unwrap();
}

#[test]
fn a_link_in_place_of_a_mount_point_is_refused() {
    for name in ["proc", "tmp", "dev"] {
        let Some(mut l) = Layers::new(&format!("layers-link-{name}")) else {
            return;
        };
        let top = l.layer("l-top");
        symlink("/run", top.join(name)).unwrap();
        let err = l.spawn().err();
        assert!(
            matches!(&err, Some(SandboxError::InvalidConfig(m)) if m.contains("symlink")),
            "{name}: {err:?}"
        );
    }
}

#[test]
fn the_guest_agent_has_to_be_in_dev_on_layers() {
    let Some(l) = Layers::new("layers-agent") else {
        return;
    };
    let host_path = l.scratch.base.join("aos-guest");
    fs::copy(l.dir.join("l-image/t/sbin/init"), &host_path).unwrap();
    let spawn = |inside: &str| {
        let mut spec = l.spec();
        spec.guest_agent = GuestAgentSource::BindMountHostBinary {
            host_path: host_path.clone(),
            guest_mount_path: PathBuf::from(inside),
        };
        NamespaceDriver::new().spawn_world(spec)
    };
    let err = spawn("/sbin/init").err();
    assert!(
        matches!(&err, Some(SandboxError::InvalidConfig(m)) if m.contains("below /dev")),
        "{err:?}"
    );
    let mut world = spawn("/dev/.forkloom-guest").unwrap();
    assert_eq!(world.ping(7).unwrap().nonce, 7);
    world.destroy().unwrap();
}

#[test]
fn a_pool_is_tried_out_before_worlds_run_on_it() {
    let Some(l) = Layers::new("layers-probe") else {
        return;
    };
    let pool = l.scratch.base.join("pool");
    fs::create_dir(&pool).unwrap();
    probe_layers(&pool).unwrap();
    assert_eq!(fs::read_dir(&pool).unwrap().count(), 0, "it cleans up");

    // A file system that knows neither idmapped mounts nor extended attributes.
    let mount = |args: &[&str]| {
        Command::new(args[0])
            .args(&args[1..])
            .arg(&pool)
            .status()
            .unwrap()
    };
    assert!(mount(&["mount", "-t", "ramfs", "ramfs"]).success());
    let tried = probe_layers(&pool);
    let left = fs::read_dir(&pool).unwrap().count();
    assert!(mount(&["umount"]).success());
    assert!(
        matches!(tried, Err(SandboxError::SpawnFailed { .. })),
        "{tried:?}"
    );
    assert_eq!(left, 0, "it cleans up");
}

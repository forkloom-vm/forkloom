//! The root of a world on a pool without Btrfs: an overlay of the layers of its frame below a
//! directory of its own, mounted by the world's first process in its user namespace.

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::ffi::CString;
use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aos_store::layered::{
    HeldLayers, LAYERS_DIR, MOUNT_DIR, PROBE_PREFIX, TREE_DIR, UPPER_DIR, WORK_DIR, WorldLayers,
};
use aos_types::WorldId;

use crate::config::{DEFAULT_USERNS_ID_COUNT, IdMapRange};
use crate::error::SandboxError;
use crate::linux_sys::{self, ChildLaunchPlan, ChildStage, LayersPlan, XATTR_BUFFER};
use crate::namespace::linux_impl::{HostIdRange, configure_userns_maps, idmap_detached_mounts};
use crate::world_net::on_own_thread;

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Everything the first process needs to mount the root of the world in `world_dir`. The mounts it
/// refers to by number are added to `mounts`, to be idmapped like the others.
pub(crate) fn layers_plan(
    layers: &WorldLayers,
    world_dir: &Path,
    mounts: &mut Vec<OwnedFd>,
) -> Result<LayersPlan, SandboxError> {
    let invalid = |m: &str| SandboxError::InvalidConfig(m.to_owned());
    let top = layers
        .lower
        .first()
        .ok_or_else(|| invalid("a world without layers"))?;
    let options = format!(
        "lowerdir={},upperdir=../w/{UPPER_DIR},workdir=../w/{WORK_DIR},userxattr,index=off",
        layers.lower.join(":")
    );
    // The kernel takes one page and cuts off the rest.
    if options.len() >= 4096 {
        return Err(invalid("the names of a world's layers are too long"));
    }
    let nul = |e: std::ffi::NulError| SandboxError::InvalidConfig(e.to_string());
    let mut clone = |path: &Path, readonly| {
        let mount = linux_sys::clone_detached_mount(path, readonly)
            .map_err(|e| SandboxError::spawn("clone_layers_mount", e))?;
        let fd = mount.as_raw_fd();
        mounts.push(mount);
        Ok::<_, SandboxError>(fd)
    };
    Ok(LayersPlan {
        layers_fd: clone(&layers.dir, true)?,
        world_fd: clone(world_dir, false)?,
        mount_dir: ChildLaunchPlan::path_to_cstr(&world_dir.join(MOUNT_DIR))?,
        top: CString::new(top.as_str()).map_err(nul)?,
        options: CString::new(options).map_err(nul)?,
        buffers: [(); 2].map(|()| vec![Cell::new(0); XATTR_BUFFER].into()),
    })
}

/// Whether worlds can run on this pool: mount an overlay in a directory of its own there, exactly
/// as a world does, and change something in it.
pub fn probe_layers(pool: &Path) -> Result<(), SandboxError> {
    let dir = pool.join(format!("{PROBE_PREFIX}{}", WorldId::random()));
    let tried = probe_in(&dir);
    // Overlay leaves a directory that nobody may enter, not even `agentd` in a container.
    let _ = fs::set_permissions(
        dir.join(WORK_DIR).join("work"),
        Permissions::from_mode(0o700),
    );
    // What stays, the next start removes.
    let _ = fs::remove_dir_all(&dir);
    tried
}

fn probe_in(dir: &Path) -> Result<(), SandboxError> {
    let layers = WorldLayers {
        dir: dir.join(LAYERS_DIR),
        lower: ["l-2", "l-1"].map(|l| format!("{l}/{TREE_DIR}")).into(),
    };
    let make = |path: &Path| {
        fs::create_dir(path)?;
        fs::set_permissions(path, Permissions::from_mode(0o700))
    };
    make(dir)?;
    for name in [UPPER_DIR, WORK_DIR, MOUNT_DIR, LAYERS_DIR] {
        make(&dir.join(name))?;
    }
    for tree in &layers.lower {
        let tree = layers.dir.join(tree);
        fs::create_dir_all(tree.join("dir"))?;
        fs::write(tree.join("file"), "x")?;
    }

    let mut mounts = Vec::new();
    let plan = ChildLaunchPlan {
        layers: Some(layers_plan(&layers, dir, &mut mounts)?),
        probe: true,
        enable_userns: true,
        drop_groups: true,
        ..ChildLaunchPlan::default()
    };
    let (_host_sock, guest_sock) = linux_sys::create_cloexec_socketpair()?;
    let (sync_rd, sync_wr) = linux_sys::create_cloexec_pipe()?;
    let (err_rd, err_wr) = linux_sys::create_cloexec_pipe()?;
    let host_ids = HostIdRange::claim()?;
    let child = linux_sys::spawn_isolated_child(
        &plan,
        None,
        guest_sock.as_raw_fd(),
        sync_rd.as_raw_fd(),
        err_wr.as_raw_fd(),
    )
    .map_err(|e| SandboxError::spawn("clone3", e))?;
    drop((sync_rd, err_wr));
    let reported = (|| {
        let map = [IdMapRange::new(
            0,
            host_ids.first_id(),
            DEFAULT_USERNS_ID_COUNT,
        )];
        configure_userns_maps(child, &map, &map, true)?;
        idmap_detached_mounts(child, &mounts)?;
        File::from(sync_wr).write_all(b"G")?;
        Ok::<_, SandboxError>(linux_sys::read_to_end_within(err_rd, PROBE_TIMEOUT)?)
    })();
    if reported.is_err() {
        let _ = linux_sys::kill_pid_sigkill(child);
    }
    linux_sys::reap_child_blocking(child)?;
    child_error(&reported?)?;

    let upper = dir.join(UPPER_DIR);
    let new = upper.join("new").symlink_metadata()?;
    let hidden = upper.join("file").symlink_metadata()?;
    if (new.uid(), new.gid(), new.len()) != (0, 0, 1)
        || !(hidden.file_type().is_char_device() && hidden.rdev() == 0)
    {
        let what = io::Error::other("the changes did not arrive on the pool as they should");
        return Err(SandboxError::spawn("probe_layers", what));
    }
    Ok(())
}

/// Run `f` with the trees of two frames of one pool. It runs on a thread with mounts of its own:
/// this process and the host see none of them, and they are gone with it, however it ends.
pub fn with_trees<T: Send>(
    frames: [&HeldLayers; 2],
    f: impl FnOnce(&Path, &Path) -> T + Send,
) -> io::Result<T> {
    on_own_thread("frame-trees", || {
        linux_sys::move_to_new_mount_namespace()?;
        // Not before: the kernel mounts no layers from another namespace.
        let dir = File::open(frames[0].dir())?;
        let tree = |l: &String| format!("/proc/self/fd/{}/{l}/{TREE_DIR}", dir.as_raw_fd());
        // In a container nothing but this may be writable.
        let tmp = Path::new("/tmp");
        linux_sys::mount_private_tmpfs(tmp, 1)?;
        let mount = |name: &str, frame: &HeldLayers| {
            if let [only] = frame.names() {
                return Ok(PathBuf::from(tree(only)));
            }
            let at = tmp.join(name);
            fs::create_dir(&at)?;
            let lower: Vec<_> = frame.names().iter().map(tree).collect();
            let options = format!("lowerdir={},userxattr", lower.join(":"));
            linux_sys::mount_overlay_readonly(&at, &options)?;
            Ok::<_, io::Error>(at)
        };
        let (a, b) = (mount("a", frames[0])?, mount("b", frames[1])?);
        Ok(f(&a, &b))
    })
}

/// What a child reported before it could start its program, if anything.
pub(crate) fn child_error(report: &[u8]) -> Result<(), SandboxError> {
    let word = |at: usize| {
        report
            .get(at..at + 4)
            .map(|b| b.try_into().expect("four bytes"))
    };
    match (word(0), word(4)) {
        _ if report.is_empty() => Ok(()),
        (Some(stage), Some(errno)) => {
            let stage = u32::from_ne_bytes(stage);
            let errno = i32::from_ne_bytes(errno);
            if stage == ChildStage::SymlinkInRoot as u32 {
                return Err(SandboxError::InvalidConfig(
                    "refusing symlink in rootfs mount path: /proc, /tmp or /dev is one".to_owned(),
                ));
            }
            let os_err = io::Error::from_raw_os_error(errno);
            Err(SandboxError::SpawnFailed {
                stage: ChildStage::from_u32(stage),
                message: format!("{os_err} (errno={errno})"),
            })
        }
        _ => Err(SandboxError::spawn(
            "child_setup",
            format!("unexpected {} bytes on child error pipe", report.len()),
        )),
    }
}

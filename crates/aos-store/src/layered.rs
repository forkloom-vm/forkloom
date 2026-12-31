//! Pools without Btrfs: a frame is a list of layers, which OverlayFS puts on top of each other
//! (R-046 design, section 4).
//!
//! ```text
//! layers/l-<id>/t/           the tree of one layer, never changed again
//! objects/f-<frame>-subvol/  one file, `layers`: what the frame consists of, top first
//! worlds/w-<world>/          `up` (what the world changed), `wk` and `root` for its overlay
//! staging/                   what is not finished yet
//! trash/                     what somebody has to delete
//! ```
//!
//! Every directory above is `agentd`'s own, with mode 0700. The trees in `t` and `up` belong to
//! images and worlds: `agentd` may lack the rights to read, change or even rename them, so it only
//! ever moves the directory around them. Everything appears and disappears with one rename.
//!
//! Who uses which layer is kept in memory ([`Layered`]). A layer nobody uses goes to `trash/`.

use std::any::Any;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aos_meta::{ManagedObject, ObjectKind};
use aos_types::{PersistProof, WorldId};
use sha2::{Digest, Sha256};

use crate::error::{Result, StoreError};
use crate::quota::{DEFAULT_WORLD_DISK_BYTES, DiskUse, Projects};
use crate::tree_store::{OBJECTS_DIR, QUARANTINE_DIR, WORLDS_DIR};

/// The layers.
pub const LAYERS_DIR: &str = "layers";
/// Layers and frames that are not finished.
pub const STAGING_DIR: &str = "staging";
/// What is to be deleted.
pub const TRASH_DIR: &str = "trash";
/// Start of the names of directories the start-up trial works in.
pub const PROBE_PREFIX: &str = "probe-";
/// The tree inside the directory of a layer.
pub const TREE_DIR: &str = "t";
/// The writable layer of a world.
pub const UPPER_DIR: &str = "up";
/// OverlayFS's own directory of a world.
pub const WORK_DIR: &str = "wk";
/// Where a world's child builds its root.
pub const MOUNT_DIR: &str = "root";
/// Most layers of one frame.
pub const MAX_LAYERS: usize = 64;

/// `statfs` types of XFS, and of ext4 with its predecessors. Whether the kernel can do what is
/// needed there is for the start-up trial to find out.
#[cfg(target_os = "linux")]
pub(crate) fn supports(fs_magic: u64) -> bool {
    [0x5846_5342, 0xef53].contains(&fs_magic)
}

/// Whether a pool at `pool`, of which not even the directory need exist, would be made of layers.
#[cfg(target_os = "linux")]
pub fn is_for(pool: &Path) -> io::Result<bool> {
    let there = pool.ancestors().find(|p| p.exists());
    let st = nix::sys::statfs::statfs(there.unwrap_or(Path::new("/")))?;
    Ok(supports(st.filesystem_type().0 as u64))
}

/// The file that lists the layers of a frame.
const LIST_FILE: &str = "layers";
const LIST_HEADER: &str = "forkloom-layers 1";
const LAYER_PREFIX: &str = "l-";

/// Layers from top to bottom.
type Layers = Arc<[String]>;

/// Whatever is to be dropped once a world's directory is gone from the disk.
pub type KeptUntilDeleted = Box<dyn Any + Send>;

#[derive(Debug, Default)]
struct State {
    /// The layers of every frame and world, by the path of its directory in the pool.
    lists: HashMap<PathBuf, Layers>,
    /// How many lists and [`HeldLayers`] name a layer.
    users: HashMap<String, usize>,
    /// The list of some frame is unreadable, so no layer is known to be unused.
    keep_all: bool,
}

/// The layers of a pool and who uses them.
#[derive(Debug)]
pub struct Layered {
    pool_root: PathBuf,
    /// Held for look-ups and renames only.
    state: Mutex<State>,
    /// Counts what went to `trash/`.
    trashed: Mutex<u64>,
    more_trash: Condvar,
    /// What is to go to `trash/` as soon as there is space for its name there.
    waiting: Mutex<Vec<(PathBuf, Option<KeptUntilDeleted>)>>,
    /// By the path in `trash/`.
    kept: Mutex<HashMap<PathBuf, KeptUntilDeleted>>,
    /// What limits the space of worlds, if anything does.
    projects: Option<Projects>,
}

/// Keeps layers from being deleted until dropped.
#[derive(Debug)]
pub struct HeldLayers {
    of: Arc<Layered>,
    layers: Layers,
}

impl HeldLayers {
    /// Names in `layers/`, top first.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.layers
    }

    /// Their trees, top first, relative to [`Self::dir`].
    #[must_use]
    pub fn trees(&self) -> Vec<String> {
        self.layers.iter().map(|l| tree_of(l)).collect()
    }

    /// The directory they are in.
    #[must_use]
    pub fn dir(&self) -> PathBuf {
        self.of.dir(LAYERS_DIR)
    }
}

impl Drop for HeldLayers {
    fn drop(&mut self) {
        self.of.release(&mut self.of.lock(), &self.layers);
    }
}

/// What the root of a world consists of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldLayers {
    /// The directory all layers are in.
    pub dir: PathBuf,
    /// The trees below the world's own layer, top first, relative to [`Self::dir`].
    pub lower: Vec<String>,
}

impl Layered {
    pub(crate) fn new(pool_root: &Path, projects: Option<Projects>) -> Arc<Self> {
        Arc::new(Self {
            pool_root: pool_root.to_path_buf(),
            state: Mutex::default(),
            trashed: Mutex::default(),
            more_trash: Condvar::new(),
            waiting: Mutex::default(),
            kept: Mutex::default(),
            projects,
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.pool_root.join(name)
    }

    fn key(&self, path: &Path) -> PathBuf {
        path.strip_prefix(&self.pool_root)
            .unwrap_or(path)
            .to_path_buf()
    }

    /// Sweep what an earlier run left and learn who uses which layer. To be called once recovery
    /// has succeeded: until then nothing but renames of frames and worlds is safe.
    pub(crate) fn start(&self) -> Result<()> {
        if let Some(projects) = &self.projects {
            for dir in [WORLDS_DIR, TRASH_DIR] {
                for path in entries(&self.dir(dir))? {
                    if path.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                        projects.note(&path).map_err(|e| {
                            StoreError::io(format!("project of {}", path.display()), e)
                        })?;
                    }
                }
            }
        }
        for dir in [STAGING_DIR, ""] {
            for path in entries(&self.dir(dir))? {
                let probe = file_name(&path).is_some_and(|n| n.starts_with(PROBE_PREFIX));
                if dir == STAGING_DIR || probe {
                    self.trash(&path, None)?;
                }
            }
        }
        let mut frames = entries(&self.dir(OBJECTS_DIR))?;
        for epoch in entries(&self.dir(QUARANTINE_DIR))? {
            if epoch.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                frames.extend(entries(&epoch)?);
            }
        }
        let mut state = self.lock();
        for frame in frames {
            let kind = file_name(&frame).and_then(ManagedObject::parse_name);
            if kind.is_none_or(|o| o.kind != ObjectKind::TreeSubvol) {
                continue;
            }
            match self.read_list(&frame) {
                Ok(layers) => self.enter(&mut state, self.key(&frame), layers),
                Err(e) => {
                    state.keep_all = true;
                    eprintln!(
                        "aos-store: warning: frame {} is damaged ({e}); no layer is deleted in \
                         this run. Delete the frame and start again to change that",
                        frame.display()
                    );
                }
            }
        }
        for layer in entries(&self.dir(LAYERS_DIR))? {
            let used = file_name(&layer).is_some_and(|n| state.users.contains_key(n));
            if !used && !state.keep_all {
                self.trash(&layer, None)?;
            }
        }
        Ok(())
    }

    fn enter(&self, state: &mut State, key: PathBuf, layers: Layers) {
        for l in &*layers {
            *state.users.entry(l.clone()).or_default() += 1;
        }
        state.lists.insert(key, layers);
    }

    /// Take one user away from each of `layers`. The unused go to `trash/`.
    fn release(&self, state: &mut State, layers: &[String]) {
        for l in layers {
            let Some(n) = state.users.get_mut(l) else {
                continue;
            };
            *n -= 1;
            if *n > 0 {
                continue;
            }
            state.users.remove(l);
            if state.keep_all {
                continue;
            }
            // Left where it is, the next start finds it unused.
            if let Err(e) = self.trash(&self.dir(LAYERS_DIR).join(l), None) {
                eprintln!("aos-store: warning: layer {l} is not used any more, but: {e}");
            }
        }
    }

    /// Keep the layers of the frame or world at `path`.
    pub(crate) fn hold(self: &Arc<Self>, path: &Path) -> Result<HeldLayers> {
        let mut state = self.lock();
        let layers = state.lists.get(&self.key(path)).cloned();
        let layers = layers.ok_or_else(|| match path.symlink_metadata() {
            Ok(_) => StoreError::io(
                format!("layers of {}", path.display()),
                io::Error::new(io::ErrorKind::InvalidData, "the frame is damaged"),
            ),
            Err(_) => StoreError::NotFound {
                path: path.to_path_buf(),
            },
        })?;
        Ok(self.held(&mut state, layers))
    }

    fn held(self: &Arc<Self>, state: &mut State, layers: Layers) -> HeldLayers {
        for l in &*layers {
            *state.users.entry(l.clone()).or_default() += 1;
        }
        HeldLayers {
            of: self.clone(),
            layers,
        }
    }

    /// Move the frame or world at `path` out of the way and let go of its layers, at once or as
    /// soon as there is space for that. There may be no such directory. `kept` is dropped when what
    /// was in it is deleted.
    pub(crate) fn remove(&self, path: &Path, kept: Option<KeptUntilDeleted>) -> Result<()> {
        let mut state = self.lock();
        if self.trash(path, kept)?
            && let Some(layers) = state.lists.remove(&self.key(path))
        {
            self.release(&mut state, &layers);
        }
        Ok(())
    }

    /// The directory `from` moves to `to`, with its layers.
    pub(crate) fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let mut state = self.lock();
        fs::rename(from, to)?;
        if let Some(layers) = state.lists.remove(&self.key(from)) {
            state.lists.insert(self.key(to), layers);
        }
        Ok(())
    }

    /// Make the directories of a new world at `path`, on top of the frame at `base`. It can use
    /// `limit` bytes, or [`DEFAULT_WORLD_DISK_BYTES`]; asking for a limit where there are none is an
    /// error.
    pub(crate) fn create_world(
        self: &Arc<Self>,
        base: &Path,
        path: &Path,
        limit: Option<u64>,
    ) -> Result<()> {
        let layers = self.hold(base)?;
        let fail = |e| StoreError::io_or_enospc("limiting the space of a world", e);
        let number = match (&self.projects, limit) {
            (Some(p), limit) => {
                let bytes = limit.unwrap_or(DEFAULT_WORLD_DISK_BYTES);
                Some((p, p.take(bytes).map_err(fail)?))
            }
            (None, None) => None,
            (None, Some(_)) => return Err(fail(io::ErrorKind::Unsupported.into())),
        };
        let made = (|| {
            let made = make_dir(path);
            if let Some((p, number)) = number {
                // From here on the directory has it, also in `trash/`.
                made.and_then(|()| p.assign(path, number).map_err(fail))
                    .inspect_err(|_| p.give_back(number))?;
            } else {
                made?;
            }
            for dir in [UPPER_DIR, WORK_DIR, MOUNT_DIR] {
                make_dir(&path.join(dir))?;
            }
            Ok(())
        })();
        if let Err(e) = made {
            if !matches!(e, StoreError::AlreadyExists { .. }) {
                let _ = self.trash(path, None);
            }
            return Err(e);
        }
        let mut state = self.lock();
        self.enter(&mut state, self.key(path), layers.layers.clone());
        Ok(())
    }

    /// What the world at `path` uses, where that is limited.
    pub(crate) fn disk(&self, path: &Path) -> Result<Option<DiskUse>> {
        let usage = self.projects.as_ref().map(|p| p.usage(path));
        let usage = usage.transpose();
        Ok(usage
            .map_err(|e| StoreError::io(format!("disk usage of {}", path.display()), e))?
            .flatten())
    }

    /// Whether the space of worlds is limited.
    pub(crate) fn has_limits(&self) -> bool {
        self.projects.is_some()
    }

    /// The root of the world at `path`.
    pub(crate) fn world(self: &Arc<Self>, path: &Path) -> Result<WorldLayers> {
        let held = self.hold(path)?;
        Ok(WorldLayers {
            dir: self.dir(LAYERS_DIR),
            lower: held.trees(),
        })
    }

    /// Make `staging/<name>/t`, to be filled and then given to [`Self::publish`].
    pub(crate) fn stage(&self, name: &str) -> Result<PathBuf> {
        let dir = self.dir(STAGING_DIR).join(name);
        make_dir(&dir)?;
        let tree = dir.join(TREE_DIR);
        let made = make_dir(&tree).and_then(|()| {
            // As a new subvolume has it.
            #[cfg(unix)]
            fs::set_permissions(&tree, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .map_err(|e| StoreError::io(format!("chmod {}", tree.display()), e))?;
            Ok(())
        });
        if let Err(e) = made {
            self.discard(name);
            return Err(e);
        }
        Ok(tree)
    }

    /// Give up what [`Self::stage`] made.
    pub(crate) fn discard(&self, name: &str) {
        if let Err(e) = self.trash(&self.dir(STAGING_DIR).join(name), None) {
            eprintln!("aos-store: warning: {name} stays in {STAGING_DIR}: {e}");
        }
    }

    /// Turn `staging/<name>` into a layer, which the caller holds. The data is on disk already
    /// (`syncfs`), and so is the layer when this returns. `staging/<name>` can be made again.
    fn add_layer(self: &Arc<Self>, name: &str) -> Result<HeldLayers> {
        let layer = format!("{LAYER_PREFIX}{}", WorldId::random());
        let layers_dir = self.dir(LAYERS_DIR);
        let staged = self.dir(STAGING_DIR).join(name);
        let new = {
            let mut state = self.lock();
            move_to(&staged, &layers_dir.join(&layer))?;
            self.held(&mut state, [layer].into())
        };
        fsync_dir(&layers_dir)?;
        Ok(new)
    }

    /// Turn `staging/<name>` into a layer and `objects/<name>` into the frame that has it on top of
    /// `below`. The data is on disk already (`syncfs`). What the frame refers to is durable before
    /// the frame appears.
    pub(crate) fn publish(
        self: &Arc<Self>,
        name: &str,
        below: Option<&HeldLayers>,
    ) -> Result<PersistProof> {
        // Released at the end of this function, when the frame has it or has failed.
        let new = self.add_layer(name)?;
        let staged = self.dir(STAGING_DIR).join(name);
        let below = below.map_or(&[][..], HeldLayers::names);
        let layers: Layers = new.names().iter().chain(below).cloned().collect();
        let text = list_text(&layers)?;
        make_dir(&staged)?;
        let frame = self.dir(OBJECTS_DIR).join(name);
        let written = write_synced(&staged.join(LIST_FILE), &text)
            .and_then(|()| fsync_dir(&staged))
            .and_then(|()| {
                let mut state = self.lock();
                if frame.symlink_metadata().is_ok() {
                    return Err(StoreError::AlreadyExists {
                        path: frame.clone(),
                    });
                }
                move_to(&staged, &frame)?;
                self.enter(&mut state, self.key(&frame), layers);
                Ok(())
            });
        if let Err(e) = written {
            self.discard(name);
            return Err(e);
        }
        PersistProof::fsync_subvolume(&frame).map_err(|e| {
            let _ = self.remove(&frame, None);
            StoreError::io_or_enospc(format!("fsync_subvolume {}", frame.display()), e)
        })
    }

    /// Turn `staging/<name>` into a layer and the only one of `frame`, which consists of `old` and
    /// looks the same as before. The data is on disk already (`syncfs`). At any moment the disk has
    /// a list of layers that are all there. If the frame is deleted meanwhile, it stays so.
    pub(crate) fn merge(
        self: &Arc<Self>,
        name: &str,
        frame: &Path,
        old: &HeldLayers,
    ) -> Result<()> {
        let new = self.add_layer(name)?;
        let staged = self.dir(STAGING_DIR).join(name);
        let list = staged.join(LIST_FILE);
        make_dir(&staged)?;
        write_synced(&list, &list_text(new.names())?)?;
        {
            let mut state = self.lock();
            let key = self.key(frame);
            if state.lists.get(&key) != Some(&old.layers) {
                return Ok(());
            }
            move_to(&list, &frame.join(LIST_FILE))?;
            self.enter(&mut state, key, new.layers.clone());
        }
        // As long as the disk may still have the old list, the frame's use of the old layers is not
        // given up: the next start will know.
        match fsync_dir(frame) {
            Err(e) if frame.symlink_metadata().is_ok() => return Err(e),
            _ => self.release(&mut self.lock(), old.names()),
        }
        Ok(())
    }

    /// The layers named by the frame directory `frame`, all of which must exist.
    fn read_list(&self, frame: &Path) -> io::Result<Layers> {
        let mut text = String::new();
        // More than the longest list has.
        fs::File::open(frame.join(LIST_FILE))?
            .take(8192)
            .read_to_string(&mut text)?;
        let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_owned());
        let layers = parse_list(&text).ok_or_else(|| bad("its list of layers is not valid"))?;
        for l in &*layers {
            if !self.dir(LAYERS_DIR).join(l).join(TREE_DIR).is_dir() {
                return Err(bad(&format!("layer {l} is missing")));
            }
        }
        Ok(layers)
    }

    /// Move `path` to `trash/`; nothing if it does not exist. `false` if there is no space for that
    /// yet: [`Self::trash_waiting`] tries again.
    fn trash(&self, path: &Path, kept: Option<KeptUntilDeleted>) -> Result<bool> {
        let to = self.dir(TRASH_DIR).join(WorldId::random().to_string());
        // Before somebody can find it there and delete it.
        if let Some(kept) = kept {
            self.kept().insert(to.clone(), kept);
        }
        #[cfg(not(test))]
        let moved = fs::rename(path, &to);
        #[cfg(test)]
        let moved = match crate::test_fault::take_enospc() {
            true => Err(io::ErrorKind::StorageFull.into()),
            false => fs::rename(path, &to),
        };
        match moved {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.kept().remove(&to);
                return Ok(true);
            }
            // Not an error: a full pool has to stay usable, for that is how it gets space again.
            Err(e) if crate::error::is_enospc(&e) => {
                let kept = self.kept().remove(&to);
                self.waiting().push((path.to_owned(), kept));
                return Ok(false);
            }
            // It takes up space for as long as this process runs, and `kept` says so.
            Err(e) => {
                let what = format!("moving {} to {TRASH_DIR}", path.display());
                return Err(StoreError::io_or_enospc(what, e));
            }
        }
        #[cfg(test)]
        crate::test_fault::step();
        *self.trashed.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        self.more_trash.notify_all();
        Ok(true)
    }

    fn waiting(&self) -> MutexGuard<'_, Vec<(PathBuf, Option<KeptUntilDeleted>)>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn kept(&self) -> MutexGuard<'_, HashMap<PathBuf, KeptUntilDeleted>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Try again to move to `trash/` what there was no space for.
    pub fn trash_waiting(&self) {
        let waiting = std::mem::take(&mut *self.waiting());
        for (path, kept) in waiting {
            if let Err(e) = self.remove(&path, kept) {
                eprintln!("aos-store: warning: {e}");
            }
        }
    }

    /// What is in `trash/`.
    pub fn trashed(&self) -> Result<Vec<PathBuf>> {
        entries(&self.dir(TRASH_DIR))
    }

    /// Wait until something was put into `trash/` since this returned `seen`, or for `timeout`.
    pub fn wait_for_trash(&self, seen: u64, timeout: Duration) -> u64 {
        let n = self.trashed.lock().unwrap_or_else(PoisonError::into_inner);
        let n = self
            .more_trash
            .wait_timeout_while(n, timeout, |n| *n == seen);
        *n.unwrap_or_else(PoisonError::into_inner).0
    }

    /// Delete `path` in `trash/` if it holds nothing, or nothing but the list of a frame. `false`
    /// if there is more, which takes rights that `agentd` may not have.
    pub fn delete_empty(&self, path: &Path) -> Result<bool> {
        let fail = |e| StoreError::io(format!("deleting {}", path.display()), e);
        let is_dir = path.symlink_metadata().map_err(fail)?.is_dir();
        let gone = |r: io::Result<()>| match r {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(fail(e)),
            _ => Ok(()),
        };
        if !is_dir {
            return gone(fs::remove_file(path)).map(|()| true);
        }
        let list = path.join(LIST_FILE);
        if list.symlink_metadata().is_ok_and(|m| m.is_file()) {
            gone(fs::remove_file(list))?;
        }
        let projects = self.projects.as_ref();
        let number = projects.and_then(|p| Some((p, p.number_of(path).ok()??)));
        match fs::remove_dir(path) {
            Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => return Ok(false),
            r => gone(r)?,
        }
        if let Some((projects, number)) = number {
            projects.give_back(number);
        }
        self.kept().remove(path);
        Ok(true)
    }
}

/// The tree of a layer, relative to `layers/`.
fn tree_of(layer: &str) -> String {
    format!("{layer}/{TREE_DIR}")
}

fn file_name(path: &Path) -> Option<&str> {
    path.file_name().and_then(|n| n.to_str())
}

fn entries(dir: &Path) -> Result<Vec<PathBuf>> {
    let fail = |e| StoreError::io(format!("listing {}", dir.display()), e);
    let list = fs::read_dir(dir).map_err(fail)?;
    list.map(|e| e.map(|e| e.path()).map_err(fail)).collect()
}

/// `mkdir` with mode 0700, whatever the umask is.
fn make_dir(path: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            StoreError::AlreadyExists {
                path: path.to_path_buf(),
            }
        } else {
            StoreError::io_or_enospc(format!("creating {}", path.display()), e)
        }
    })?;
    #[cfg(test)]
    crate::test_fault::step();
    Ok(())
}

fn move_to(from: &Path, to: &Path) -> Result<()> {
    fs::rename(from, to).map_err(|e| {
        let what = format!("renaming {} to {}", from.display(), to.display());
        StoreError::io_or_enospc(what, e)
    })?;
    #[cfg(test)]
    crate::test_fault::step();
    Ok(())
}

fn fsync_dir(dir: &Path) -> Result<()> {
    PersistProof::fsync_dir(dir)
        .map(drop)
        .map_err(|e| StoreError::io_or_enospc(format!("fsync {}", dir.display()), e))
}

fn write_synced(path: &Path, text: &str) -> Result<()> {
    let write = || {
        let mut f = fs::File::create_new(path)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    };
    write().map_err(|e| StoreError::io_or_enospc(format!("writing {}", path.display()), e))?;
    #[cfg(test)]
    crate::test_fault::step();
    Ok(())
}

fn sum(body: &str) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(body.as_bytes());
    digest.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn list_text(layers: &[String]) -> Result<String> {
    if layers.is_empty() || layers.len() > MAX_LAYERS {
        return Err(StoreError::InvalidName {
            name: format!("{} layers", layers.len()),
            reason: format!("a frame has 1 to {MAX_LAYERS} layers"),
        });
    }
    let body = format!("{LIST_HEADER}\n{}\n", layers.join("\n"));
    let sum = sum(&body);
    Ok(format!("{body}sha256 {sum}\n"))
}

/// Exactly what [`list_text`] writes, or `None`.
fn parse_list(text: &str) -> Option<Layers> {
    let mut lines = text.lines();
    lines.next_back()?;
    let layers: Layers = lines.skip(1).map(str::to_owned).collect();
    let is_name = |l: &String| {
        let id = l.strip_prefix(LAYER_PREFIX);
        id.is_some_and(|id| WorldId::from_base32(id).is_ok())
    };
    let same = layers.iter().all(is_name) && list_text(&layers).is_ok_and(|t| t == text);
    same.then_some(layers)
}

#[cfg(test)]
#[path = "layered_tests.rs"]
mod tests;

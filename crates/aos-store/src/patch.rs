//! Zero-trust patch export (`export_patch`) with unconditional `Untrusted<RawPatchBundle>`
//! validation through [`aos_types::PatchPathValidator`] (ARCHITECTURE_V2 §3.4).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use aos_types::{
    BaseKind, BaseTree, ExcludeRules, ExportScope, PatchEntry, PatchPathError, PatchPathValidator, PatchSet, PathPolicy,
    Untrusted, Validator,
};
use serde::{Deserialize, Serialize};

use crate::error::{Result, StoreError};

/// Default cumulative byte limit for exported patch payloads (256 MiB).
pub const DEFAULT_MAX_PATCH_BYTES: u64 = 256 * 1024 * 1024;
/// Default maximum number of diff entries in a single exported patch.
pub const DEFAULT_MAX_PATCH_ENTRIES: usize = 100_000;
/// Symlink-expansion work allowed for one exported patch, as for an Inspector's
/// (`PatchPathValidator::with_symlink_work_budget`).
const MAX_PATCH_SYMLINK_WORK: u64 = 256 << 20;
/// Default most entries (files, symlinks and directories) in each tree compared.
pub const DEFAULT_MAX_TREE_ENTRIES: u64 = 1_000_000;
/// Default most bytes of relative paths and symlink targets in each tree compared (128 MiB).
pub const DEFAULT_MAX_TREE_PATH_BYTES: u64 = 128 << 20;
/// Longest relative path the scan accepts: `PATH_MAX` counts the terminating NUL.
#[cfg(target_os = "linux")]
const MAX_SCAN_PATH_BYTES: usize = 4095;

/// Options for [`crate::TreeStore::export_patch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportPatchOptions {
    /// Target path validation policy (defaults to [`PathPolicy::CrossPlatform`]).
    pub policy: PathPolicy,
    /// Explicit gitlink paths permitted in the patch (empty by default).
    pub allowed_gitlinks: Vec<String>,
    /// Maximum cumulative byte size of `PutFile` contents in the exported patch.
    pub max_patch_bytes: u64,
    /// Maximum number of change entries in the exported patch.
    pub max_patch_entries: usize,
    /// Maximum number of files, symlinks and directories in each of the two trees.
    pub max_tree_entries: u64,
    /// Maximum bytes of the relative paths of those entries and of symlink targets, per tree.
    pub max_tree_path_bytes: u64,
}

impl Default for ExportPatchOptions {
    fn default() -> Self {
        Self {
            policy: PathPolicy::CrossPlatform,
            allowed_gitlinks: Vec::new(),
            max_patch_bytes: DEFAULT_MAX_PATCH_BYTES,
            max_patch_entries: DEFAULT_MAX_PATCH_ENTRIES,
            max_tree_entries: DEFAULT_MAX_TREE_ENTRIES,
            max_tree_path_bytes: DEFAULT_MAX_TREE_PATH_BYTES,
        }
    }
}

/// One file or symlink change inside an exported patch bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PatchFileChange {
    /// Create or replace a regular file.
    PutFile {
        /// Repository-relative `/`-separated path.
        path: String,
        /// Exact file contents.
        contents: Vec<u8>,
        /// Whether the executable bit (`0o111`) is set.
        executable: bool,
        /// `true` if `path` existed in the base tree, `false` if newly added.
        modified: bool,
    },
    /// Create or replace a symbolic link.
    PutSymlink {
        /// Repository-relative `/`-separated path.
        path: String,
        /// Link target text.
        target: String,
        /// `true` if `path` existed in the base tree, `false` if newly added.
        modified: bool,
    },
    /// Remove an entry that existed in the base tree.
    Remove {
        /// Repository-relative `/`-separated path.
        path: String,
    },
}

impl PatchFileChange {
    /// Repository-relative path affected by this change.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            PatchFileChange::PutFile { path, .. }
            | PatchFileChange::PutSymlink { path, .. }
            | PatchFileChange::Remove { path } => path,
        }
    }

    fn to_patch_entry(&self) -> PatchEntry {
        match self {
            PatchFileChange::PutFile { path, .. } => PatchEntry::file(path.clone()),
            PatchFileChange::PutSymlink { path, target, .. } => {
                PatchEntry::symlink(path.clone(), target.clone())
            }
            PatchFileChange::Remove { path } => PatchEntry::remove(path.clone()),
        }
    }
}

/// Raw (unvalidated) patch bundle extracted from a sandbox tree.
///
/// Always wrapped in [`Untrusted<RawPatchBundle>`] at the trust boundary and consumed exclusively
/// through [`PatchBundleValidator`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawPatchBundle {
    /// Unvalidated changes.
    pub changes: Vec<PatchFileChange>,
}

/// A validated patch bundle that has unconditionally passed [`PatchPathValidator`].
///
/// Cannot be constructed outside [`PatchBundleValidator::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchBundle {
    changes: Vec<PatchFileChange>,
}

impl PatchBundle {
    /// Validated changes in deterministic path order.
    #[must_use]
    pub fn changes(&self) -> &[PatchFileChange] {
        &self.changes
    }

    /// Consume the bundle into its validated changes.
    #[must_use]
    pub fn into_changes(self) -> Vec<PatchFileChange> {
        self.changes
    }

    /// `true` iff the patch contains no changes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Number of changes in the patch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.changes.len()
    }
}

/// Zero-trust validator converting [`Untrusted<RawPatchBundle>`] into [`PatchBundle`] using
/// [`aos_types::PatchPathValidator`].
#[derive(Debug, Clone)]
pub struct PatchBundleValidator {
    path_validator: PatchPathValidator,
}

impl PatchBundleValidator {
    /// Construct from a configured [`PatchPathValidator`].
    #[must_use]
    pub fn new(path_validator: PatchPathValidator) -> Self {
        Self { path_validator }
    }
}

impl Validator<RawPatchBundle> for PatchBundleValidator {
    type Output = PatchBundle;
    type Error = PatchPathError;

    fn validate(&self, input: RawPatchBundle) -> std::result::Result<PatchBundle, PatchPathError> {
        let patch_set = PatchSet {
            entries: input
                .changes
                .iter()
                .map(PatchFileChange::to_patch_entry)
                .collect(),
        };
        let _validated = Untrusted::new(patch_set).validate(&self.path_validator)?;
        Ok(PatchBundle {
            changes: input.changes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TreeLeaf {
    File {
        size: u64,
        blake3: [u8; 32],
        executable: bool,
    },
    Symlink {
        target: String,
    },
}

/// Compute a diff between `base_root` and `target_root`, wrap it in `Untrusted<RawPatchBundle>`,
/// and validate unconditionally through `PatchPathValidator` (with `BaseTree`).
///
/// Neither tree walk ever follows symlinks or opens symlink targets, preventing host file
/// exfiltration via malicious symlinks inside `target_root`.
pub fn export_patch_between_roots(
    base_root: &Path,
    target_root: &Path,
    opts: &ExportPatchOptions,
) -> Result<PatchBundle> {
    export_patch_cancellable(base_root, target_root, opts, &AtomicBool::new(false))
}

/// [`export_patch_between_roots`], which gives up with [`StoreError::Cancelled`] once `cancel`
/// is set.
pub fn export_patch_cancellable(
    base_root: &Path,
    target_root: &Path,
    opts: &ExportPatchOptions,
    cancel: &AtomicBool,
) -> Result<PatchBundle> {
    let Compared {
        changes, base_tree, ..
    } = compare(base_root, target_root, opts, &ExportScope::default(), cancel)?;
    validate_raw_bundle(
        changes,
        patch_path_validator(opts)
            .with_symlink_work_budget(MAX_PATCH_SYMLINK_WORK)
            .with_base_tree(base_tree),
    )
}

/// The result of [`export_changes`]. All paths are relative to the directory of the export.
#[derive(Debug)]
pub struct ExportedChanges {
    /// Everything to remove, then everything to put, each by path. Applied in this order.
    pub changes: PatchBundle,
    /// What was left out, in one of the trees or both, by path. Whether it differs is not known.
    /// NOT validated: the names are as the sandbox chose them.
    pub left_out: Vec<String>,
    /// How many of `left_out` are due to each rule.
    pub left_out_by_rule: Vec<u64>,
}

/// Compare the directory of `scope` in two trees, except for what it leaves out, which is not
/// looked at. The result can be applied to a copy of that directory in the base, one that may have
/// anything where something was left out: validated as in [`export_patch_between_roots`], and
/// against that.
pub fn export_changes(
    base_root: &Path,
    target_root: &Path,
    opts: &ExportPatchOptions,
    scope: &ExportScope,
    cancel: &AtomicBool,
) -> Result<ExportedChanges> {
    let found = compare(base_root, target_root, opts, scope, cancel)?;
    let validator = patch_path_validator(opts)
        .with_symlink_work_budget(MAX_PATCH_SYMLINK_WORK)
        .with_base_tree(found.base_tree)
        .removes_before_puts()
        .leaving_out(scope.exclude());
    let raw = RawPatchBundle {
        changes: found.changes,
    };
    let changes = Untrusted::new(raw).validate(&PatchBundleValidator::new(validator))?;
    let mut left_out_by_rule = vec![0; scope.exclude().rules().len()];
    for rule in found.left_out.values() {
        left_out_by_rule[*rule] += 1;
    }
    Ok(ExportedChanges {
        changes,
        left_out: found.left_out.into_keys().collect(),
        left_out_by_rule,
    })
}

struct Compared {
    /// Not validated yet. Removals come first, then the rest, each by path.
    changes: Vec<PatchFileChange>,
    /// For base-collision and base-symlink checks.
    base_tree: BaseTree,
    /// To the index of the rule.
    left_out: BTreeMap<String, usize>,
}

fn compare(
    base_root: &Path,
    target_root: &Path,
    opts: &ExportPatchOptions,
    scope: &ExportScope,
    cancel: &AtomicBool,
) -> Result<Compared> {
    let base_dir = open_tree(base_root, scope.directory())?;
    let target_dir = open_tree(target_root, scope.directory())?;
    if base_dir.is_none() && target_dir.is_none() {
        return Err(StoreError::NoSuchDirectory {
            directory: scope.directory().to_owned(),
        });
    }
    let mut left_out = BTreeMap::new();
    let mut scan = |dir: &Option<TreeRoot>| match dir {
        Some(dir) => scan_tree(dir, opts, scope.exclude(), &mut left_out, cancel),
        None => Ok(BTreeMap::new()),
    };
    let base_map = scan(&base_dir)?;
    let target_map = scan(&target_dir)?;

    let mut base_tree = BaseTree::new();
    for (path, leaf) in &base_map {
        let kind = match leaf {
            TreeLeaf::File { .. } => BaseKind::File,
            TreeLeaf::Symlink { .. } => BaseKind::Symlink,
        };
        base_tree.insert(path.clone(), kind);
    }

    let mut changes: Vec<PatchFileChange> = Vec::new();
    let mut total_bytes: u64 = 0;

    // 1. Removals: leaves present in base but absent in target.
    for path in base_map.keys() {
        if !target_map.contains_key(path) {
            if changes.len() >= opts.max_patch_entries {
                return Err(StoreError::PatchTooLarge {
                    path: path.clone(),
                    reason: format!(
                        "patch exceeds max_patch_entries ({})",
                        opts.max_patch_entries
                    ),
                });
            }
            changes.push(PatchFileChange::Remove { path: path.clone() });
        }
    }

    // 2. Additions and modifications: leaves present in target.
    for (path, t_leaf) in &target_map {
        check_cancel(cancel)?;
        let base_leaf = base_map.get(path);
        if base_leaf == Some(t_leaf) {
            continue;
        }
        if changes.len() >= opts.max_patch_entries {
            return Err(StoreError::PatchTooLarge {
                path: path.clone(),
                reason: format!(
                    "patch exceeds max_patch_entries ({})",
                    opts.max_patch_entries
                ),
            });
        }
        let modified = base_leaf.is_some();
        match t_leaf {
            TreeLeaf::File {
                size, executable, ..
            } => {
                if total_bytes.saturating_add(*size) > opts.max_patch_bytes {
                    return Err(StoreError::PatchTooLarge {
                        path: path.clone(),
                        reason: format!(
                            "patch exceeds max_patch_bytes ({})",
                            opts.max_patch_bytes
                        ),
                    });
                }
                let budget = opts.max_patch_bytes - total_bytes;
                let dir = target_dir.as_ref().expect("it has a file");
                let contents = read_file_bytes_safe(dir, path, budget, cancel)?;
                total_bytes = total_bytes.saturating_add(contents.len() as u64);
                changes.push(PatchFileChange::PutFile {
                    path: path.clone(),
                    contents,
                    executable: *executable,
                    modified,
                });
            }
            TreeLeaf::Symlink { target } => {
                changes.push(PatchFileChange::PutSymlink {
                    path: path.clone(),
                    target: target.clone(),
                    modified,
                });
            }
        }
    }

    // Not needed any more: free them before validation, which has large tables of its own.
    drop(base_map);
    drop(target_map);
    Ok(Compared {
        changes,
        base_tree,
        left_out,
    })
}

/// The [`PatchPathValidator`] for `opts` (policy and allowed gitlinks), without a base tree.
#[must_use]
pub fn patch_path_validator(opts: &ExportPatchOptions) -> PatchPathValidator {
    let mut path_validator = PatchPathValidator::new(opts.policy);
    for gl in &opts.allowed_gitlinks {
        path_validator = path_validator.allow_gitlink(gl.clone());
    }
    path_validator
}

/// Sort `changes` by path, wrap them in [`Untrusted<RawPatchBundle>`] and validate them through
/// `path_validator` (configured with the base tree). Shared by the tree path and the
/// Firecracker Inspector path (R-020 design §六 1).
pub fn validate_raw_bundle(
    mut changes: Vec<PatchFileChange>,
    path_validator: PatchPathValidator,
) -> Result<PatchBundle> {
    changes.sort_by(|a, b| a.path().cmp(b.path()));
    let untrusted = Untrusted::new(RawPatchBundle { changes });
    Ok(untrusted.validate(&PatchBundleValidator::new(path_validator))?)
}

/// Bytes read between two looks at the cancel flag.
const READ_CHUNK: usize = 64 * 1024;

fn check_cancel(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(StoreError::Cancelled);
    }
    Ok(())
}

fn hash_file_reader<R: Read>(
    reader: &mut R,
    path: &str,
    cancel: &AtomicBool,
) -> Result<(u64, [u8; 32])> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; READ_CHUNK];
    let mut total = 0u64;
    loop {
        check_cancel(cancel)?;
        let n = reader
            .read(&mut buf)
            .map_err(|e| StoreError::io(format!("reading {path:?} for diff"), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, *hasher.finalize().as_bytes()))
}

/// What one tree may still hold: whatever the scan keeps in memory is charged here first.
struct TreeBudget<'a> {
    opts: &'a ExportPatchOptions,
    entries: u64,
    path_bytes: u64,
}

impl<'a> TreeBudget<'a> {
    fn new(opts: &'a ExportPatchOptions) -> Self {
        Self {
            opts,
            entries: 0,
            path_bytes: 0,
        }
    }

    /// Charge an entry of directory `dir` whose name has `name_len` bytes.
    fn charge_entry(&mut self, dir: &str, name_len: usize) -> Result<()> {
        self.entries += 1;
        if self.entries > self.opts.max_tree_entries {
            return Err(StoreError::PatchTooLarge {
                path: dir.to_owned(),
                reason: format!(
                    "tree exceeds max_tree_entries ({})",
                    self.opts.max_tree_entries
                ),
            });
        }
        let parent = if dir.is_empty() { 0 } else { dir.len() + 1 };
        self.charge_bytes(dir, parent + name_len)
    }

    fn charge_bytes(&mut self, path: &str, n: usize) -> Result<()> {
        self.path_bytes += n as u64;
        if self.path_bytes > self.opts.max_tree_path_bytes {
            return Err(StoreError::PatchTooLarge {
                path: path.to_owned(),
                reason: format!(
                    "tree exceeds max_tree_path_bytes ({})",
                    self.opts.max_tree_path_bytes
                ),
            });
        }
        Ok(())
    }
}

/// What went wrong with `path`: the sandbox may have made something that this process cannot read.
fn failed(what: &str, path: &str, source: std::io::Error) -> StoreError {
    if source.kind() == std::io::ErrorKind::PermissionDenied {
        return StoreError::Unreadable {
            path: path.to_owned(),
            source,
        };
    }
    StoreError::io(format!("{what} {path:?}"), source)
}

/// The directory that is compared, open.
#[cfg(target_os = "linux")]
type TreeRoot = std::os::fd::OwnedFd;
#[cfg(not(target_os = "linux"))]
type TreeRoot = std::path::PathBuf;

/// `directory` of the tree at `root`, which nothing but directories may lead to; `None` if there is
/// nothing.
#[cfg(target_os = "linux")]
fn open_tree(root: &Path, directory: &str) -> Result<Option<TreeRoot>> {
    use crate::openat2::linux_impl;

    let root_fd = linux_impl::open_root_dir(root)
        .map_err(|e| StoreError::io(format!("opening tree root {}", root.display()), e))?;
    if directory.is_empty() {
        return Ok(Some(root_fd));
    }
    match linux_impl::open_dir_in_root(&root_fd, directory) {
        Ok(fd) => Ok(Some(fd)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) => {
            Err(StoreError::NotADirectory {
                directory: directory.to_owned(),
            })
        }
        Err(e) => Err(failed("openat2 dir", directory, e)),
    }
}

#[cfg(not(target_os = "linux"))]
fn open_tree(root: &Path, directory: &str) -> Result<Option<TreeRoot>> {
    let mut at = root.to_path_buf();
    for name in directory.split('/').filter(|n| !n.is_empty()) {
        at.push(name);
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(StoreError::NotADirectory {
                    directory: directory.to_owned(),
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(failed("lstat", directory, e)),
        }
    }
    Ok(Some(at))
}

/// The leaves of the tree under `root_fd`, except for what `exclude` leaves out: that is not even
/// looked at, and only listed in `left_out`, with the index of the rule. The depth of the tree is up
/// to whoever wrote it, so this walks with an explicit stack of relative directory paths and keeps
/// one directory open at a time.
#[cfg(target_os = "linux")]
fn scan_tree(
    root_fd: &TreeRoot,
    opts: &ExportPatchOptions,
    exclude: &ExcludeRules,
    left_out: &mut BTreeMap<String, usize>,
    cancel: &AtomicBool,
) -> Result<BTreeMap<String, TreeLeaf>> {
    use crate::openat2::linux_impl;

    let mut out = BTreeMap::new();
    let mut budget = TreeBudget::new(opts);
    let mut stack = vec![String::new()];
    while let Some(dir) = stack.pop() {
        let dir_fd = linux_impl::open_dir_in_root(root_fd, &dir)
            .map_err(|e| failed("openat2 dir", &dir, e))?;
        // Charged while listing: one directory may hold more names than fit in memory.
        let mut names = Vec::new();
        let mut refused = None;
        let listed = linux_impl::for_each_dir_name(&dir_fd, |name| {
            match check_cancel(cancel).and_then(|()| budget.charge_entry(&dir, name.len())) {
                Ok(()) => names.push(name),
                Err(e) => {
                    refused = Some(e);
                    return Err(std::io::ErrorKind::Other.into());
                }
            }
            Ok(())
        });
        if let Some(e) = refused {
            return Err(e);
        }
        listed.map_err(|e| StoreError::io(format!("reading directory {dir:?}"), e))?;
        for raw_name in names {
            check_cancel(cancel)?;
            let join = |name: &str| {
                if dir.is_empty() {
                    name.to_owned()
                } else {
                    format!("{dir}/{name}")
                }
            };
            let name = raw_name.to_str().ok_or_else(|| StoreError::DiffError {
                path: join(&raw_name.to_string_lossy()),
                reason: "non-UTF-8 filename in tree".into(),
            })?;
            let rel = join(name);
            if let Some(rule) = exclude.find(&rel) {
                left_out.insert(rel, rule);
                continue;
            }
            if rel.len() > MAX_SCAN_PATH_BYTES {
                return Err(StoreError::DiffError {
                    path: rel,
                    reason: format!("path longer than {MAX_SCAN_PATH_BYTES} bytes"),
                });
            }
            let st = linux_impl::lstat_in_dir(&dir_fd, &raw_name)
                .map_err(|e| failed("lstat", &rel, e))?;
            match st.st_mode & libc::S_IFMT {
                libc::S_IFDIR => stack.push(rel),
                libc::S_IFREG => {
                    let mut f = linux_impl::open_child_file_readonly(&dir_fd, name)
                        .map_err(|e| failed("openat2 file", &rel, e))?;
                    let (size, blake3) = hash_file_reader(&mut f, &rel, cancel)?;
                    let executable = (st.st_mode & 0o111) != 0;
                    out.insert(
                        rel,
                        TreeLeaf::File {
                            size,
                            blake3,
                            executable,
                        },
                    );
                }
                libc::S_IFLNK => {
                    let raw_target = linux_impl::readlink_in_dir(&dir_fd, &raw_name)
                        .map_err(|e| StoreError::io(format!("readlinkat {rel:?}"), e))?;
                    let target = raw_target
                        .into_string()
                        .map_err(|os| StoreError::DiffError {
                            path: rel.clone(),
                            reason: format!("non-UTF-8 symlink target: {}", os.to_string_lossy()),
                        })?;
                    budget.charge_bytes(&rel, target.len())?;
                    out.insert(rel, TreeLeaf::Symlink { target });
                }
                other => {
                    return Err(StoreError::DiffError {
                        path: rel,
                        reason: format!("unsupported special file type (mode=0o{other:o})"),
                    });
                }
            }
        }
    }
    Ok(out)
}

#[cfg(not(target_os = "linux"))]
fn scan_tree(
    root: &TreeRoot,
    opts: &ExportPatchOptions,
    exclude: &ExcludeRules,
    left_out: &mut BTreeMap<String, usize>,
    cancel: &AtomicBool,
) -> Result<BTreeMap<String, TreeLeaf>> {
    let mut out = BTreeMap::new();
    let mut leave_out = |rel: &str| {
        let rule = exclude.find(rel);
        if let Some(rule) = rule {
            left_out.insert(rel.to_owned(), rule);
        }
        rule.is_some()
    };
    let budget = &mut TreeBudget::new(opts);
    scan_dir_portable(root, "", budget, &mut leave_out, cancel, &mut out)?;
    Ok(out)
}

#[cfg(not(target_os = "linux"))]
fn scan_dir_portable(
    dir: &Path,
    prefix: &str,
    budget: &mut TreeBudget<'_>,
    leave_out: &mut dyn FnMut(&str) -> bool,
    cancel: &AtomicBool,
    out: &mut BTreeMap<String, TreeLeaf>,
) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| StoreError::io(format!("reading dir {}", dir.display()), e))?
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| StoreError::io(format!("iterating dir {}", dir.display()), e))?;
    entries.sort_by_key(std::fs::DirEntry::file_name);

    for ent in entries {
        check_cancel(cancel)?;
        let raw_name = ent.file_name();
        budget.charge_entry(prefix, raw_name.len())?;
        let name = raw_name.to_str().ok_or_else(|| StoreError::DiffError {
            path: if prefix.is_empty() {
                raw_name.to_string_lossy().into_owned()
            } else {
                format!("{prefix}/{}", raw_name.to_string_lossy())
            },
            reason: "non-UTF-8 filename in tree".into(),
        })?;
        let rel = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        if leave_out(&rel) {
            continue;
        }
        let child_path = ent.path();
        let md = std::fs::symlink_metadata(&child_path)
            .map_err(|e| StoreError::io(format!("lstat {}", child_path.display()), e))?;
        let ft = md.file_type();
        if ft.is_symlink() {
            let target_path = std::fs::read_link(&child_path)
                .map_err(|e| StoreError::io(format!("read_link {}", child_path.display()), e))?;
            let target = target_path
                .to_str()
                .ok_or_else(|| StoreError::DiffError {
                    path: rel.clone(),
                    reason: "non-UTF-8 symlink target".into(),
                })?
                .to_owned();
            budget.charge_bytes(&rel, target.len())?;
            out.insert(rel, TreeLeaf::Symlink { target });
        } else if ft.is_dir() {
            scan_dir_portable(&child_path, &rel, budget, leave_out, cancel, out)?;
        } else if ft.is_file() {
            let mut f = std::fs::File::open(&child_path)
                .map_err(|e| StoreError::io(format!("opening {}", child_path.display()), e))?;
            let (size, blake3) = hash_file_reader(&mut f, &rel, cancel)?;
            #[cfg(unix)]
            let executable = {
                use std::os::unix::fs::PermissionsExt;
                (md.permissions().mode() & 0o111) != 0
            };
            #[cfg(not(unix))]
            let executable = false;
            out.insert(
                rel,
                TreeLeaf::File {
                    size,
                    blake3,
                    executable,
                },
            );
        } else {
            return Err(StoreError::DiffError {
                path: rel,
                reason: "unsupported special file in tree".into(),
            });
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_file_bytes_safe(
    root_fd: &TreeRoot,
    rel_path: &str,
    limit: u64,
    cancel: &AtomicBool,
) -> Result<Vec<u8>> {
    let f = crate::openat2::linux_impl::open_file_in_root_readonly(root_fd, rel_path)
        .map_err(|e| StoreError::io(format!("openat2 read {rel_path:?}"), e))?;
    read_bounded(f, rel_path, limit, cancel)
}

#[cfg(not(target_os = "linux"))]
fn read_file_bytes_safe(
    root: &TreeRoot,
    rel_path: &str,
    limit: u64,
    cancel: &AtomicBool,
) -> Result<Vec<u8>> {
    let mut p = root.clone();
    for seg in rel_path.split('/') {
        p.push(seg);
    }
    let md = std::fs::symlink_metadata(&p)
        .map_err(|e| StoreError::io(format!("lstat {}", p.display()), e))?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(StoreError::DiffError {
            path: rel_path.to_owned(),
            reason: "entry changed to non-regular file during patch export".into(),
        });
    }
    let f = std::fs::File::open(&p)
        .map_err(|e| StoreError::io(format!("opening {}", p.display()), e))?;
    read_bounded(f, rel_path, limit, cancel)
}

fn read_bounded<R: Read>(
    reader: R,
    path: &str,
    limit: u64,
    cancel: &AtomicBool,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut limited = reader.take(limit.saturating_add(1));
    loop {
        check_cancel(cancel)?;
        let n = limited
            .by_ref()
            .take(READ_CHUNK as u64)
            .read_to_end(&mut out)
            .map_err(|e| StoreError::io(format!("reading file {path:?}"), e))?;
        if n == 0 {
            break;
        }
    }
    if out.len() as u64 > limit {
        return Err(StoreError::PatchTooLarge {
            path: path.to_owned(),
            reason: format!("file grew past max_patch_bytes limit ({limit})"),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Endless; sets `cancel` once `after` bytes were read.
    struct CancelledMeanwhile<'a> {
        cancel: &'a AtomicBool,
        after: usize,
        read: &'a mut usize,
    }

    impl Read for CancelledMeanwhile<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            *self.read += buf.len();
            if *self.read >= self.after {
                self.cancel.store(true, Ordering::Relaxed);
            }
            Ok(buf.len())
        }
    }

    #[test]
    fn reading_one_large_file_stops_once_cancelled() {
        let (cancel, mut read) = (AtomicBool::new(false), 0);
        let file = CancelledMeanwhile {
            cancel: &cancel,
            after: 3 * READ_CHUNK,
            read: &mut read,
        };
        let r = read_bounded(file, "f", 64 << 20, &cancel);
        assert!(matches!(r, Err(StoreError::Cancelled)));
        assert!(read <= 4 * READ_CHUNK, "{read} bytes read");
    }

    #[test]
    fn a_file_is_read_whole_up_to_the_limit_and_refused_beyond_it() {
        let data: Vec<u8> = (0..3 * READ_CHUNK + 7).map(|i| i as u8).collect();
        let len = data.len() as u64;
        let go = AtomicBool::new(false);
        assert_eq!(read_bounded(&data[..], "f", len, &go).unwrap(), data);
        assert!(matches!(
            read_bounded(&data[..], "f", len - 1, &go),
            Err(StoreError::PatchTooLarge { .. })
        ));
    }

    /// The names of one directory are not all collected before the limit applies.
    #[cfg(target_os = "linux")]
    #[test]
    fn listing_a_directory_ends_at_the_first_error() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..10 {
            std::fs::write(dir.path().join(i.to_string()), b"").unwrap();
        }
        let fd = crate::openat2::linux_impl::open_root_dir(dir.path()).unwrap();
        let mut seen = 0;
        let r = crate::openat2::linux_impl::for_each_dir_name(&fd, |_| {
            seen += 1;
            if seen == 3 {
                return Err(std::io::ErrorKind::Other.into());
            }
            Ok(())
        });
        assert!(r.is_err());
        assert_eq!(seen, 3);
    }
}

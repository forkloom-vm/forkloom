//! Path validation for patches exported from untrusted sandboxes.
//!
//! A sandbox hands back a *set of tree changes* ([`PatchSet`]); before any of it is applied to a
//! host-side tree the paths and entry kinds must pass [`PatchPathValidator`]. The validator
//! rejects:
//!
//! * empty / over-long paths and components, NUL bytes, absolute paths, backslashes,
//!   non-canonical components (`.`, `..`, empty);
//! * every spelling of `.git` (case, trailing dots/spaces, NTFS `GIT~1`, NTFS alternate data
//!   streams, HFS+ ignorable code points) at **any** depth;
//! * Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0-9`, `LPT0-9`, including
//!   the superscript digits `¹²³`) and reserved characters (`<>:"|?*`, control chars) [cross-platform];
//! * Gitlinks (submodules) unless the exact path is explicitly allowed;
//! * duplicate entries;
//! * symlinks that escape the tree, point into `.git`, or *are* `.gitmodules`, and any entry whose
//!   path traverses a symlink created by the same patch (or already present in the base tree);
//! * case-folding / Unicode-NFD collisions inside the patch **and** against the base tree
//!   (a pure case rename that removes the old spelling is allowed; collisions that already exist in
//!   the base tree and are not touched by the patch are not blamed on the patch).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;

use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

use crate::export_scope::ExcludeRules;
use crate::untrusted::Validator;

/// Maximum accepted total path length in bytes (`PATH_MAX`).
pub const MAX_PATH_BYTES: usize = 4096;
/// Maximum accepted single path component length in bytes (`NAME_MAX`).
pub const MAX_COMPONENT_BYTES: usize = 255;

/// Which filesystems the patch must be safe to materialise on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PathPolicy {
    /// Linux-only consumers: byte-exact names; only structural attacks and exact `.git` are blocked.
    PosixOnly,
    /// (default) Also safe on Windows/NTFS and macOS (HFS+/APFS): reserved names/characters,
    /// `.git` aliases and case/Unicode folding collisions are blocked.
    #[default]
    CrossPlatform,
}

/// Kind of tree entry a patch creates or replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    /// Regular file.
    File,
    /// Symbolic link with the given (untrusted) target.
    Symlink {
        /// Link target text.
        target: String,
    },
    /// Gitlink / submodule commit pointer.
    Gitlink,
}

/// Operation on one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchOp {
    /// Create or replace the entry at the path.
    Put(EntryKind),
    /// Delete the entry at the path.
    Remove,
}

/// One path + operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchEntry {
    /// Repository-relative, `/`-separated path.
    pub path: String,
    /// What to do at `path`.
    pub op: PatchOp,
}

impl PatchEntry {
    /// `Put(File)` at `path`.
    pub fn file(path: impl Into<String>) -> Self {
        Self { path: path.into(), op: PatchOp::Put(EntryKind::File) }
    }
    /// `Put(Symlink)` at `path`.
    pub fn symlink(path: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            op: PatchOp::Put(EntryKind::Symlink { target: target.into() }),
        }
    }
    /// `Put(Gitlink)` at `path`.
    pub fn gitlink(path: impl Into<String>) -> Self {
        Self { path: path.into(), op: PatchOp::Put(EntryKind::Gitlink) }
    }
    /// `Remove` at `path`.
    pub fn remove(path: impl Into<String>) -> Self {
        Self { path: path.into(), op: PatchOp::Remove }
    }
}

/// Unvalidated set of changes (wrap in `Untrusted` at the boundary).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PatchSet {
    /// All changes.
    pub entries: Vec<PatchEntry>,
}

/// A patch that passed [`PatchPathValidator`]; can only be built by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPatch {
    entries: Vec<PatchEntry>,
}

impl ValidatedPatch {
    /// Validated entries.
    #[must_use]
    pub fn entries(&self) -> &[PatchEntry] {
        &self.entries
    }
    /// Consume into the entries.
    #[must_use]
    pub fn into_entries(self) -> Vec<PatchEntry> {
        self.entries
    }
}

/// Kind of a leaf in the (trusted) base tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseKind {
    /// Regular file.
    File,
    /// Symbolic link.
    Symlink,
    /// Gitlink.
    Gitlink,
}

/// The trusted tree a patch will be applied on (leaves only; directories are implied).
#[derive(Debug, Clone, Default)]
pub struct BaseTree {
    leaves: BTreeMap<String, BaseKind>,
    dirs: BTreeSet<String>,
}

impl BaseTree {
    /// Empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a leaf (parent directories are created implicitly).
    pub fn insert(&mut self, path: impl Into<String>, kind: BaseKind) {
        let path = path.into();
        // Bottom-up: `dirs` is prefix-closed, so the first existing parent ends the walk.
        let mut end = path.len();
        while let Some(pos) = path[..end].rfind('/') {
            if !self.dirs.insert(path[..pos].to_owned()) {
                break;
            }
            end = pos;
        }
        self.leaves.insert(path, kind);
    }

    /// Insert a leaf reported by an untrusted source, charging it and every directory prefix it
    /// newly creates to `budget`. `path` must be a canonical relative path; it must not already
    /// be a leaf, and no leaf may be a directory of another. Nothing is inserted on error.
    pub fn try_insert(
        &mut self,
        path: impl Into<String>,
        kind: BaseKind,
        budget: &mut BaseBudget,
    ) -> Result<(), BaseTreeError> {
        let path = path.into();
        check_canonical_base_path(&path)?;
        if self.leaves.contains_key(&path) {
            return Err(BaseTreeError::Duplicate);
        }
        if self.dirs.contains(&path) {
            return Err(BaseTreeError::LeafDirConflict);
        }
        let over = |entries: u64, bytes: u64| entries > budget.entries || bytes > budget.bytes;
        let mut entries = 1u64;
        let mut bytes = path.len() as u64;
        if over(entries, bytes) {
            return Err(BaseTreeError::BudgetExceeded);
        }
        let mut new_dirs: Vec<usize> = Vec::new();
        let mut end = path.len();
        while let Some(pos) = path[..end].rfind('/') {
            let prefix = &path[..pos];
            if self.dirs.contains(prefix) {
                break;
            }
            if self.leaves.contains_key(prefix) {
                return Err(BaseTreeError::LeafDirConflict);
            }
            entries += 1;
            bytes += pos as u64;
            if over(entries, bytes) {
                return Err(BaseTreeError::BudgetExceeded);
            }
            new_dirs.push(pos);
            end = pos;
        }
        budget.entries -= entries;
        budget.bytes -= bytes;
        for pos in new_dirs {
            self.dirs.insert(path[..pos].to_owned());
        }
        self.leaves.insert(path, kind);
        Ok(())
    }

    /// Build from `(path, kind)` pairs.
    pub fn from_entries<I, S>(iter: I) -> Self
    where
        I: IntoIterator<Item = (S, BaseKind)>,
        S: Into<String>,
    {
        let mut t = Self::new();
        for (p, k) in iter {
            t.insert(p, k);
        }
        t
    }

    /// Kind of the leaf at exactly `path`.
    #[must_use]
    pub fn leaf(&self, path: &str) -> Option<BaseKind> {
        self.leaves.get(path).copied()
    }

    fn leaves_under<'a>(&'a self, dir: &str) -> impl Iterator<Item = &'a String> + 'a {
        let lo = format!("{dir}/");
        let hi = format!("{dir}0"); // '0' == '/' + 1
        self.leaves
            .range::<str, _>((Bound::Included(lo.as_str()), Bound::Excluded(hi.as_str())))
            .map(|(k, _)| k)
            .collect::<Vec<_>>()
            .into_iter()
    }
}

/// Remaining allowance for [`BaseTree::try_insert`]. Leaves and the directory prefixes they
/// newly create share one entry count and one byte count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseBudget {
    /// Entries (leaves plus new directories) still allowed.
    pub entries: u64,
    /// Path bytes (leaves plus new directories) still allowed.
    pub bytes: u64,
}

/// Why [`BaseTree::try_insert`] or [`PatchPathValidator::try_with_base_tree`] refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BaseTreeError {
    /// Not a canonical relative path.
    #[error("non-canonical base path: {0}")]
    NonCanonical(&'static str),
    /// The leaf is already present.
    #[error("duplicate base path")]
    Duplicate,
    /// The path would be both a leaf and a directory.
    #[error("base path is both a leaf and a directory")]
    LeafDirConflict,
    /// Entry, byte or fold-key budget exhausted.
    #[error("base tree budget exceeded")]
    BudgetExceeded,
}

/// Canonical relative path: non-empty, at most [`MAX_PATH_BYTES`], no NUL, no empty, `.` or `..`
/// component (so no leading, trailing or doubled `/`), components at most
/// [`MAX_COMPONENT_BYTES`]. No cross-platform naming rules: base trees may contain `.git`.
pub(crate) fn check_canonical_base_path(path: &str) -> Result<(), BaseTreeError> {
    let bad = |r| Err(BaseTreeError::NonCanonical(r));
    if path.is_empty() {
        return bad("empty");
    }
    if path.len() > MAX_PATH_BYTES {
        return bad("too long");
    }
    if path.contains('\0') {
        return bad("NUL byte");
    }
    for c in path.split('/') {
        if c.is_empty() || c == "." || c == ".." {
            return bad("empty, '.' or '..' component");
        }
        if c.len() > MAX_COMPONENT_BYTES {
            return bad("component too long");
        }
    }
    Ok(())
}

/// Why a path/entry was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PatchPathViolation {
    /// Empty path.
    #[error("empty path")]
    Empty,
    /// Path longer than [`MAX_PATH_BYTES`].
    #[error("path too long ({len} > {max} bytes)")]
    PathTooLong {
        /// Observed length.
        len: usize,
        /// Maximum.
        max: usize,
    },
    /// A component longer than [`MAX_COMPONENT_BYTES`].
    #[error("path component too long ({len} > {max} bytes)")]
    ComponentTooLong {
        /// Observed length.
        len: usize,
        /// Maximum.
        max: usize,
    },
    /// NUL byte.
    #[error("NUL byte in path")]
    NulByte,
    /// Absolute path (leading `/` or drive letter).
    #[error("absolute path")]
    Absolute,
    /// Backslash.
    #[error("backslash in path")]
    Backslash,
    /// `.`, `..` or empty component.
    #[error("non-canonical path component {component:?}")]
    NonCanonical {
        /// The component.
        component: String,
    },
    /// Some spelling of `.git`.
    #[error("reserved .git component {component:?}")]
    DotGit {
        /// The component.
        component: String,
    },
    /// Windows reserved device name.
    #[error("Windows reserved device name {component:?}")]
    ReservedDeviceName {
        /// The component.
        component: String,
    },
    /// Windows reserved or control character.
    #[error("reserved character {ch:?}")]
    ReservedChar {
        /// The character.
        ch: char,
    },
    /// Component ends in `.` or space (NTFS strips it).
    #[error("component {component:?} ends with '.' or ' '")]
    TrailingDotOrSpace {
        /// The component.
        component: String,
    },
    /// Gitlink not on the allow-list.
    #[error("gitlink (submodule) not explicitly allowed")]
    GitlinkNotAllowed,
    /// Same path listed twice.
    #[error("duplicate entry")]
    DuplicateEntry,
    /// Malformed symlink target.
    #[error("invalid symlink target: {reason}")]
    SymlinkTargetInvalid {
        /// Reason.
        reason: &'static str,
    },
    /// Symlink target leaves the tree.
    #[error("symlink target {target:?} escapes the tree")]
    SymlinkEscape {
        /// The target.
        target: String,
    },
    /// Symlink target mentions `.git`.
    #[error("symlink target {target:?} points into .git")]
    SymlinkToDotGit {
        /// The target.
        target: String,
    },
    /// The symlink itself is named `.gitmodules`.
    #[error("symlinked .gitmodules")]
    SymlinkedGitmodules,
    /// The path goes through a symlink.
    #[error("path traverses symlink {symlink:?}")]
    PathThroughSymlink {
        /// The symlink being traversed.
        symlink: String,
    },
    /// A path is both a file and a directory.
    #[error("file/directory conflict with {other:?}")]
    FileDirectoryConflict {
        /// The conflicting path.
        other: String,
    },
    /// Two entries in the patch collide on a case-insensitive / normalising filesystem.
    #[error("case/Unicode-fold collision with {other:?} in the same patch")]
    FoldCollision {
        /// The colliding path.
        other: String,
    },
    /// The path is another spelling of something that is left out.
    #[error("on some systems the same as what {rule:?} leaves out")]
    SpelledAsExcluded {
        /// The rule.
        rule: String,
    },
    /// The symlink leads to something that is left out, so nobody knows where it ends.
    #[error("symlink target {target:?} leads to what {rule:?} leaves out; leave out the symlink too")]
    SymlinkToExcluded {
        /// The target.
        target: String,
        /// The rule.
        rule: String,
    },
    /// Something is left out, and Windows may know it by this name too.
    #[error("{component:?} can be a second name on Windows for something that is left out")]
    MaybeExcluded {
        /// The component.
        component: String,
    },
    /// An entry collides with an existing, untouched base-tree path.
    #[error("case/Unicode-fold collision with existing base path {existing:?}")]
    BaseCollision {
        /// Existing path.
        existing: String,
    },
}

/// A violation together with the offending path.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("rejected path {path:?}: {kind}")]
pub struct PatchPathError {
    /// The offending path (as supplied).
    pub path: String,
    /// What is wrong with it.
    pub kind: PatchPathViolation,
}

fn err(path: &str, kind: PatchPathViolation) -> PatchPathError {
    PatchPathError { path: path.to_owned(), kind }
}

/// HFS+ ignores these code points when comparing names (same list as git's `is_hfs_dotgit`).
fn is_hfs_ignorable(c: char) -> bool {
    matches!(c,
        '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}')
}

/// NTFS/HFS+-style normalisation of a component for dot-file alias detection.
fn alias_normalize(component: &str) -> String {
    // NTFS alternate data streams: `.git::$INDEX_ALLOCATION`, `.git:foo`.
    let head = component.split(':').next().unwrap_or("");
    let stripped: String = head.chars().filter(|c| !is_hfs_ignorable(*c)).collect();
    stripped.trim_end_matches(['.', ' ']).to_lowercase()
}

fn is_short_name(normalized: &str, prefix: &str) -> bool {
    normalized
        .strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_windows_reserved_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or("").trim_end_matches(' ');
    let up = stem.to_ascii_uppercase();
    if matches!(up.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = up.strip_prefix(prefix) {
            let mut it = rest.chars();
            if let (Some(d), None) = (it.next(), it.next())
                && (d.is_ascii_digit() || matches!(d, '\u{b9}' | '\u{b2}' | '\u{b3}'))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
thread_local! {
    /// Number of `fold_component` calls on this thread (CPU-cost observable for tests).
    static FOLD_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Number of base index entries looked at on this thread.
    static BASE_VISITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn count_base_visit() {
    #[cfg(test)]
    BASE_VISITS.with(|c| c.set(c.get() + 1));
}

fn fold_component(component: &str) -> String {
    #[cfg(test)]
    FOLD_CALLS.with(|c| c.set(c.get() + 1));
    let no_ignorable: String = component
        .chars()
        .filter(|c| !is_hfs_ignorable(*c))
        .map(|c| if c == '\u{017f}' { 's' } else { c })
        .collect();
    let decomposed: String = no_ignorable.nfd().collect();
    let lowered = decomposed.to_lowercase();
    lowered.nfd().collect()
}

/// Whether Windows may take `component` for another name: `x.`, `x `, `x:stream`, or the short
/// `LONGNA~1.EXT` that a name can have besides its own.
fn may_be_second_name(component: &str) -> bool {
    let c: String = component.chars().filter(|c| !is_hfs_ignorable(*c)).collect();
    let (stem, ext) = c.split_once('.').unwrap_or((&c, ""));
    let short = stem.chars().count() <= 8
        && ext.chars().count() <= 3
        && !ext.contains('.')
        && stem
            .rsplit_once('~')
            .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    short || c.contains(':') || c.ends_with(['.', ' '])
}

/// The [`ExcludeRules`] of an export by what they are folded to; to the rule as it was given.
#[derive(Debug, Clone)]
struct Excluded {
    paths: HashMap<String, String>,
    names: HashMap<String, String>,
}

impl Excluded {
    /// The rule for exactly this folded path.
    fn rule(&self, key: &str) -> Option<&String> {
        let name = || key.rsplit('/').next().unwrap_or(key);
        self.paths.get(key).or_else(|| self.names.get(name()))
    }
}

#[derive(Debug, Clone)]
struct BaseIndex {
    tree: BaseTree,
    /// fold key -> [(exact path, is_dir)]
    fold: HashMap<String, Vec<(String, bool)>>,
}

/// Validates the paths and entry kinds of a [`PatchSet`].
#[derive(Debug, Clone)]
pub struct PatchPathValidator {
    policy: PathPolicy,
    allowed_gitlinks: BTreeSet<String>,
    base: Option<BaseIndex>,
    symlink_work_budget: Option<u64>,
    removes_before_puts: bool,
    excluded: Option<Excluded>,
}

/// Upper bound on the work of expanding one symlink target across all its hops. Work is
/// charged per pushed component as the byte length of the resolved path that is then built and
/// looked up. The largest legal hop-free expansion, a 4 KiB target of 1-byte components under a
/// directory of 15 components that NFD triples (`U+0390`, 2 → 6 bytes, under
/// [`PathPolicy::CrossPlatform`]), costs about 27.6 M, below this bound.
pub const MAX_SYMLINK_EXPANSION_WORK: u64 = 32 << 20;

/// A partially resolved symlink target as the `/`-joined folded key, maintained incrementally.
struct FoldedStack {
    key: String,
    /// Length of `key` before each component was pushed.
    marks: Vec<usize>,
}

impl FoldedStack {
    fn joined_len_with(&self, comp: &str) -> usize {
        self.key.len() + usize::from(!self.marks.is_empty()) + comp.len()
    }

    fn push(&mut self, comp: &str) {
        self.marks.push(self.key.len());
        if self.marks.len() > 1 {
            self.key.push('/');
        }
        self.key.push_str(comp);
    }

    fn pop(&mut self) -> Option<()> {
        self.key.truncate(self.marks.pop()?);
        Some(())
    }
}

/// Folded directory prefixes whose checks have passed, so that entries sharing directories check
/// each of them once. A prefix check may depend on nothing but the folded prefix.
#[derive(Default)]
struct CheckedDirs<'a>(HashSet<&'a str>);

impl<'a> CheckedDirs<'a> {
    /// The directory prefixes of the folded path `key` not returned before, shortest first.
    fn unchecked(&mut self, key: &'a str) -> Vec<&'a str> {
        let mut new = Vec::new();
        let mut end = key.len();
        // Bottom-up: the set is prefix-closed, so the first known prefix ends the walk.
        while let Some(pos) = key[..end].rfind('/') {
            if !self.0.insert(&key[..pos]) {
                break;
            }
            new.push(&key[..pos]);
            end = pos;
        }
        new.reverse();
        new
    }
}

/// Remaining symlink-expansion work: per expansion, and (optionally) for the whole patch.
struct ExpansionWork<'a> {
    left: u64,
    total_left: &'a mut Option<u64>,
}

impl ExpansionWork<'_> {
    /// Charge `n`; `false` once either budget is exhausted.
    fn charge(&mut self, n: usize) -> bool {
        let n = n as u64;
        let Some(left) = self.left.checked_sub(n) else {
            return false;
        };
        self.left = left;
        match self.total_left {
            Some(total) => match total.checked_sub(n) {
                Some(t) => {
                    *total = t;
                    true
                }
                None => false,
            },
            None => true,
        }
    }
}

impl Default for PatchPathValidator {
    fn default() -> Self {
        Self::new(PathPolicy::CrossPlatform)
    }
}

impl PatchPathValidator {
    /// New validator with the given policy, no allowed gitlinks and no base tree.
    #[must_use]
    pub fn new(policy: PathPolicy) -> Self {
        Self {
            policy,
            allowed_gitlinks: BTreeSet::new(),
            base: None,
            symlink_work_budget: None,
            removes_before_puts: false,
            excluded: None,
        }
    }

    /// Explicitly allow a gitlink at exactly `path`.
    #[must_use]
    pub fn allow_gitlink(mut self, path: impl Into<String>) -> Self {
        self.allowed_gitlinks.insert(path.into());
        self
    }

    /// Check collisions against this base tree as well (policy must already be final).
    #[must_use]
    pub fn with_base_tree(self, tree: BaseTree) -> Self {
        self.build_base_index(tree, None).expect("no fold budget")
    }

    /// Like [`Self::with_base_tree`], but refuses once the fold keys of the base index exceed
    /// `max_fold_bytes` in total (folding can grow a path under [`PathPolicy::CrossPlatform`]).
    pub fn try_with_base_tree(
        self,
        tree: BaseTree,
        max_fold_bytes: u64,
    ) -> Result<Self, BaseTreeError> {
        self.build_base_index(tree, Some(max_fold_bytes))
    }

    fn build_base_index(
        mut self,
        tree: BaseTree,
        max_fold_bytes: Option<u64>,
    ) -> Result<Self, BaseTreeError> {
        let mut fold: HashMap<String, Vec<(String, bool)>> = HashMap::new();
        let mut left = max_fold_bytes;
        let entries = tree
            .leaves
            .keys()
            .map(|p| (p, false))
            .chain(tree.dirs.iter().map(|d| (d, true)));
        for (p, is_dir) in entries {
            let key = self.fold_path(p);
            if let Some(l) = left.as_mut() {
                *l = l
                    .checked_sub(key.len() as u64)
                    .ok_or(BaseTreeError::BudgetExceeded)?;
            }
            fold.entry(key).or_default().push((p.clone(), is_dir));
        }
        self.base = Some(BaseIndex { tree, fold });
        Ok(self)
    }

    /// Byte length of `path` folded under the active policy (what the validator keys on).
    #[must_use]
    pub fn fold_len(&self, path: &str) -> usize {
        self.fold_path(path).len()
    }

    /// Cap the total symlink-expansion work of one [`Self::validate_entries`] call, summed over
    /// all `Put(Symlink)` entries (same unit as [`MAX_SYMLINK_EXPANSION_WORK`]). Exceeding it
    /// rejects the entry being expanded with [`PatchPathViolation::PathThroughSymlink`].
    #[must_use]
    pub fn with_symlink_work_budget(mut self, budget: u64) -> Self {
        self.symlink_work_budget = Some(budget);
        self
    }

    /// The patch will be applied with everything it removes first, and only then what it puts. So
    /// `a/y` can be removed and `a` become a symlink.
    #[must_use]
    pub fn removes_before_puts(mut self) -> Self {
        self.removes_before_puts = true;
        self
    }

    /// The patch does not have what `rules` leave out, and nobody has looked at it. Refuse whatever
    /// could meet it where the patch is applied: another spelling of it, and symlinks that lead to
    /// it, since it could be a symlink to anywhere. Policy must already be final.
    #[must_use]
    pub fn leaving_out(mut self, rules: &ExcludeRules) -> Self {
        let (mut paths, mut names) = (HashMap::new(), HashMap::new());
        for rule in rules.rules() {
            let (map, what) = match rule.strip_prefix('/') {
                Some(path) => (&mut paths, path),
                None => (&mut names, rule.as_str()),
            };
            map.insert(self.fold_path(what), rule.clone());
        }
        self.excluded = (!rules.rules().is_empty()).then_some(Excluded { paths, names });
        self
    }

    /// Active policy.
    #[must_use]
    pub fn policy(&self) -> PathPolicy {
        self.policy
    }

    fn cross(&self) -> bool {
        self.policy == PathPolicy::CrossPlatform
    }

    fn fold_path(&self, path: &str) -> String {
        if self.cross() {
            path.split('/').map(fold_component).collect::<Vec<_>>().join("/")
        } else {
            path.to_owned()
        }
    }

    /// One component of [`Self::fold_path`]; folding never produces `/`, so
    /// `fold_path(a/b) == fold_one(a) + "/" + fold_one(b)`.
    fn fold_one(&self, component: &str) -> String {
        if self.cross() {
            fold_component(component)
        } else {
            component.to_owned()
        }
    }

    pub(crate) fn is_dotgit(&self, component: &str) -> bool {
        if self.cross() {
            let n = alias_normalize(component);
            n == ".git" || is_short_name(&n, "git~")
        } else {
            component == ".git"
        }
    }

    fn is_gitmodules(&self, component: &str) -> bool {
        if self.cross() {
            let n = alias_normalize(component);
            n == ".gitmodules"
                || is_short_name(&n, "gitmod~")
                || is_short_name(&n, "gi7eba~")
        } else {
            component == ".gitmodules"
        }
    }

    /// Purely syntactic check of one path; returns its components.
    pub fn check_path_syntax<'a>(&self, path: &'a str) -> Result<Vec<&'a str>, PatchPathError> {
        if path.is_empty() {
            return Err(err(path, PatchPathViolation::Empty));
        }
        if path.len() > MAX_PATH_BYTES {
            return Err(err(
                path,
                PatchPathViolation::PathTooLong { len: path.len(), max: MAX_PATH_BYTES },
            ));
        }
        if path.contains('\0') {
            return Err(err(path, PatchPathViolation::NulByte));
        }
        if path.starts_with('/') {
            return Err(err(path, PatchPathViolation::Absolute));
        }
        if path.contains('\\') {
            return Err(err(path, PatchPathViolation::Backslash));
        }
        let cross = self.cross();
        if cross {
            let b = path.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                return Err(err(path, PatchPathViolation::Absolute));
            }
        }
        let comps: Vec<&str> = path.split('/').collect();
        for c in &comps {
            if c.is_empty() || *c == "." || *c == ".." {
                return Err(err(
                    path,
                    PatchPathViolation::NonCanonical { component: (*c).to_owned() },
                ));
            }
            if c.len() > MAX_COMPONENT_BYTES {
                return Err(err(
                    path,
                    PatchPathViolation::ComponentTooLong { len: c.len(), max: MAX_COMPONENT_BYTES },
                ));
            }
            if self.is_dotgit(c) {
                return Err(err(path, PatchPathViolation::DotGit { component: (*c).to_owned() }));
            }
            if cross {
                if let Some(ch) = c.chars().find(|ch| {
                    matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*')
                        || (*ch as u32) < 0x20
                        || *ch == '\u{7f}'
                }) {
                    return Err(err(path, PatchPathViolation::ReservedChar { ch }));
                }
                if c.ends_with('.') || c.ends_with(' ') {
                    return Err(err(
                        path,
                        PatchPathViolation::TrailingDotOrSpace { component: (*c).to_owned() },
                    ));
                }
                if is_windows_reserved_name(c) {
                    return Err(err(
                        path,
                        PatchPathViolation::ReservedDeviceName { component: (*c).to_owned() },
                    ));
                }
            }
        }
        Ok(comps)
    }

    fn check_entry_kind(&self, entry: &PatchEntry, comps: &[&str]) -> Result<(), PatchPathError> {
        let path = entry.path.as_str();
        match &entry.op {
            PatchOp::Remove | PatchOp::Put(EntryKind::File) => Ok(()),
            PatchOp::Put(EntryKind::Gitlink) => {
                if self.allowed_gitlinks.contains(path) {
                    Ok(())
                } else {
                    Err(err(path, PatchPathViolation::GitlinkNotAllowed))
                }
            }
            PatchOp::Put(EntryKind::Symlink { target }) => {
                if comps.last().is_some_and(|c| self.is_gitmodules(c)) {
                    return Err(err(path, PatchPathViolation::SymlinkedGitmodules));
                }
                self.check_symlink_target(path, comps, target)
            }
        }
    }

    fn check_symlink_target(
        &self,
        path: &str,
        comps: &[&str],
        target: &str,
    ) -> Result<(), PatchPathError> {
        let invalid = |reason| err(path, PatchPathViolation::SymlinkTargetInvalid { reason });
        let escape = || err(path, PatchPathViolation::SymlinkEscape { target: target.to_owned() });
        if target.is_empty() {
            return Err(invalid("empty target"));
        }
        if target.contains('\0') {
            return Err(invalid("NUL byte in target"));
        }
        if target.len() > MAX_PATH_BYTES {
            return Err(invalid("target too long"));
        }
        if target.starts_with('/') {
            return Err(escape());
        }
        if self.cross() {
            if target.contains('\\') {
                return Err(invalid("backslash in target"));
            }
            let b = target.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                return Err(escape());
            }
        }
        let mut stack: Vec<&str> = comps[..comps.len() - 1].to_vec();
        for t in target.split('/') {
            if self.is_dotgit(t) {
                return Err(err(
                    path,
                    PatchPathViolation::SymlinkToDotGit { target: target.to_owned() },
                ));
            }
            match t {
                "" | "." => {}
                ".." => {
                    if stack.pop().is_none() {
                        return Err(escape());
                    }
                }
                other => stack.push(other),
            }
        }
        Ok(())
    }

    /// The base symlinks except those to `skip`, by folded path (the first spelling of each).
    fn base_symlinks(&self, skip: impl Fn(&str) -> bool) -> HashMap<&str, &str> {
        let mut active = HashMap::new();
        let Some(base) = &self.base else {
            return active;
        };
        for (key, entries) in &base.fold {
            for (q, is_dir) in entries {
                count_base_visit();
                if !is_dir
                    && base.tree.leaf(q) == Some(BaseKind::Symlink)
                    && !skip(q)
                {
                    active.insert(key.as_str(), q.as_str());
                    break;
                }
            }
        }
        active
    }

    fn check_second_name(&self, path: &str, component: &str) -> Result<(), PatchPathError> {
        if self.cross() && may_be_second_name(component) {
            let component = component.to_owned();
            return Err(err(path, PatchPathViolation::MaybeExcluded { component }));
        }
        Ok(())
    }

    /// No entry is another spelling of something that is left out, or below one.
    fn check_not_excluded(&self, parsed: &[(&PatchEntry, String)]) -> Result<(), PatchPathError> {
        let Some(excluded) = &self.excluded else {
            return Ok(());
        };
        let mut dirs = CheckedDirs::default();
        for (e, key) in parsed {
            for at in dirs.unchecked(key).into_iter().chain([key.as_str()]) {
                if let Some(rule) = excluded.rule(at) {
                    let rule = rule.clone();
                    return Err(err(&e.path, PatchPathViolation::SpelledAsExcluded { rule }));
                }
            }
            for component in e.path.split('/') {
                self.check_second_name(&e.path, component)?;
            }
        }
        Ok(())
    }

    fn check_symlink_chain(
        &self,
        origin_path: &str,
        origin_key: &str,
        origin_target: &str,
        patch_symlinks: &HashMap<&str, (&str, &str)>,
        base_symlinks: &HashMap<&str, &str>,
        total_work_left: &mut Option<u64>,
    ) -> Result<(), PatchPathError> {
        let mut stack = FoldedStack {
            key: String::new(),
            marks: Vec::new(),
        };
        if let Some((dir, _)) = origin_key.rsplit_once('/') {
            for c in dir.split('/') {
                stack.push(c);
            }
        }
        let mut active: HashSet<String> = HashSet::new();
        active.insert(origin_key.to_owned());
        let mut first_traversed: Option<String> = None;
        let mut hops = 0usize;
        let mut work = ExpansionWork {
            left: MAX_SYMLINK_EXPANSION_WORK,
            total_left: total_work_left,
        };
        self.expand_symlink_target(
            origin_path,
            origin_target,
            origin_target,
            &mut stack,
            patch_symlinks,
            base_symlinks,
            &mut active,
            &mut first_traversed,
            &mut hops,
            &mut work,
        )?;
        if let Some(symlink) = first_traversed {
            return Err(err(
                origin_path,
                PatchPathViolation::PathThroughSymlink { symlink },
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_symlink_target(
        &self,
        origin_path: &str,
        origin_target: &str,
        current_target: &str,
        stack: &mut FoldedStack,
        patch_symlinks: &HashMap<&str, (&str, &str)>,
        base_symlinks: &HashMap<&str, &str>,
        active: &mut HashSet<String>,
        first_traversed: &mut Option<String>,
        hops: &mut usize,
        work: &mut ExpansionWork<'_>,
    ) -> Result<(), PatchPathError> {
        const MAX_SYMLINK_HOPS: usize = 64;
        let escape = || {
            err(
                origin_path,
                PatchPathViolation::SymlinkEscape {
                    target: origin_target.to_owned(),
                },
            )
        };
        if current_target.starts_with('/') {
            return Err(escape());
        }
        for t in current_target.split('/') {
            if self.is_dotgit(t) {
                return Err(err(
                    origin_path,
                    PatchPathViolation::SymlinkToDotGit {
                        target: origin_target.to_owned(),
                    },
                ));
            }
            match t {
                "" | "." => {}
                ".." => {
                    if stack.pop().is_none() {
                        return Err(escape());
                    }
                }
                other => {
                    let folded = self.fold_one(other);
                    // Charge before building and looking up the resolved path (`R-020-N7`).
                    if !work.charge(stack.joined_len_with(&folded)) {
                        return Err(err(
                            origin_path,
                            PatchPathViolation::PathThroughSymlink {
                                symlink: first_traversed
                                    .clone()
                                    .unwrap_or_else(|| origin_path.to_owned()),
                            },
                        ));
                    }
                    stack.push(&folded);
                    if let Some(excluded) = &self.excluded {
                        if let Some(rule) = excluded.rule(&stack.key) {
                            return Err(err(
                                origin_path,
                                PatchPathViolation::SymlinkToExcluded {
                                    target: origin_target.to_owned(),
                                    rule: rule.clone(),
                                },
                            ));
                        }
                        self.check_second_name(origin_path, other)?;
                    }
                    if let Some((link_path, link_target)) = patch_symlinks.get(stack.key.as_str()) {
                        let key = stack.key.clone();
                        if first_traversed.is_none() {
                            *first_traversed = Some((*link_path).to_owned());
                        }
                        *hops += 1;
                        if *hops > MAX_SYMLINK_HOPS || !active.insert(key.clone()) {
                            return Err(err(
                                origin_path,
                                PatchPathViolation::PathThroughSymlink {
                                    symlink: first_traversed
                                        .clone()
                                        .unwrap_or_else(|| (*link_path).to_owned()),
                                },
                            ));
                        }
                        stack.pop();
                        self.expand_symlink_target(
                            origin_path,
                            origin_target,
                            link_target,
                            stack,
                            patch_symlinks,
                            base_symlinks,
                            active,
                            first_traversed,
                            hops,
                            work,
                        )?;
                        active.remove(&key);
                    } else if let Some(base_link) = base_symlinks.get(stack.key.as_str()) {
                        return Err(err(
                            origin_path,
                            PatchPathViolation::PathThroughSymlink {
                                symlink: (*base_link).to_owned(),
                            },
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Validate every entry and the relations between them (and the base tree, if configured).
    pub fn validate_entries(&self, entries: &[PatchEntry]) -> Result<(), PatchPathError> {
        // 1. per-entry syntax, duplicates, entry-kind rules
        //    (`key` is the folded path; its directory prefixes are the folded prefixes)
        let mut parsed: Vec<(&PatchEntry, String)> = Vec::with_capacity(entries.len());
        let mut seen: HashSet<&str> = HashSet::with_capacity(entries.len());
        for e in entries {
            let comps = self.check_path_syntax(&e.path)?;
            if !seen.insert(e.path.as_str()) {
                return Err(err(&e.path, PatchPathViolation::DuplicateEntry));
            }
            self.check_entry_kind(e, &comps)?;
            parsed.push((e, self.fold_path(&e.path)));
        }

        let ops: HashMap<&str, &PatchOp> =
            parsed.iter().map(|(e, _)| (e.path.as_str(), &e.op)).collect();
        let removed: HashSet<&str> = parsed
            .iter()
            .filter(|(e, _)| e.op == PatchOp::Remove)
            .map(|(e, _)| e.path.as_str())
            .collect();

        self.check_not_excluded(&parsed)?;

        // 2. no path (or symlink target) may traverse a symlink (created by this patch, or
        //    existing in the base)
        let mut patch_symlinks: HashMap<&str, (&str, &str)> = HashMap::new();
        for (e, key) in &parsed {
            if let PatchOp::Put(EntryKind::Symlink { target }) = &e.op {
                patch_symlinks.insert(key, (e.path.as_str(), target.as_str()));
            }
        }
        let base_symlinks = self.base_symlinks(|q| ops.contains_key(q));
        // What is removed first meets every symlink of the base, also those that the patch removes
        // or replaces, and none of its own.
        let at_first = self.removes_before_puts.then(|| self.base_symlinks(|_| false));
        let mut dirs = CheckedDirs::default();
        let mut remove_dirs = CheckedDirs::default();
        for (e, key) in &parsed {
            let early = at_first.as_ref().filter(|_| e.op == PatchOp::Remove);
            let seen = match early {
                Some(_) => &mut remove_dirs,
                None => &mut dirs,
            };
            for dir in seen.unchecked(key) {
                let link = match early {
                    Some(links) => links.get(dir),
                    None => patch_symlinks
                        .get(dir)
                        .map(|(link, _)| link)
                        .or_else(|| base_symlinks.get(dir)),
                };
                if let Some(link) = link {
                    return Err(err(
                        &e.path,
                        PatchPathViolation::PathThroughSymlink { symlink: (*link).to_owned() },
                    ));
                }
            }
        }
        let mut total_work_left = self.symlink_work_budget;
        for (e, key) in &parsed {
            if let PatchOp::Put(EntryKind::Symlink { target }) = &e.op {
                self.check_symlink_chain(
                    &e.path,
                    key,
                    target,
                    &patch_symlinks,
                    &base_symlinks,
                    &mut total_work_left,
                )?;
            }
        }

        // 3. collisions and file/directory conflicts among the patch's own `Put`s
        let mut put_keys: HashMap<&str, &str> = HashMap::new();
        for (e, key) in &parsed {
            if matches!(e.op, PatchOp::Put(_))
                && let Some(prev) = put_keys.insert(key, e.path.as_str())
            {
                return Err(err(
                    &e.path,
                    PatchPathViolation::FoldCollision { other: prev.to_owned() },
                ));
            }
        }
        let mut dirs = CheckedDirs::default();
        for (e, key) in &parsed {
            if !matches!(e.op, PatchOp::Put(_)) {
                continue;
            }
            for dir in dirs.unchecked(key) {
                if let Some(other) = put_keys.get(dir) {
                    return Err(err(
                        &e.path,
                        PatchPathViolation::FileDirectoryConflict { other: (*other).to_owned() },
                    ));
                }
            }
        }

        // 4. new entries against the base tree
        if let Some(base) = &self.base {
            let mut dirs = CheckedDirs::default();
            for (e, key) in &parsed {
                if !matches!(e.op, PatchOp::Put(_)) {
                    continue;
                }
                if base.tree.leaf(&e.path).is_some() {
                    // Modification of an existing leaf: it cannot introduce a *new* collision.
                    continue;
                }
                for (q, is_dir) in base.fold.get(key).into_iter().flatten() {
                    count_base_visit();
                    if *is_dir {
                        if base.tree.leaves_under(q).all(|l| removed.contains(l.as_str())) {
                            continue;
                        }
                        let kind = if *q == e.path {
                            PatchPathViolation::FileDirectoryConflict { other: q.clone() }
                        } else {
                            PatchPathViolation::BaseCollision { existing: q.clone() }
                        };
                        return Err(err(&e.path, kind));
                    }
                    if removed.contains(q.as_str()) {
                        continue; // pure rename: the old spelling is going away
                    }
                    return Err(err(
                        &e.path,
                        PatchPathViolation::BaseCollision { existing: q.clone() },
                    ));
                }
                for dir in dirs.unchecked(key) {
                    for (q, is_dir) in base.fold.get(dir).into_iter().flatten() {
                        count_base_visit();
                        if !is_dir && !removed.contains(q.as_str()) {
                            return Err(err(
                                &e.path,
                                PatchPathViolation::FileDirectoryConflict { other: q.clone() },
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl Validator<PatchSet> for PatchPathValidator {
    type Output = ValidatedPatch;
    type Error = PatchPathError;

    fn validate(&self, input: PatchSet) -> Result<ValidatedPatch, PatchPathError> {
        self.validate_entries(&input.entries)?;
        Ok(ValidatedPatch { entries: input.entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::untrusted::Untrusted;
    use super::PatchPathViolation as V;

    fn cross() -> PatchPathValidator {
        PatchPathValidator::new(PathPolicy::CrossPlatform)
    }
    fn posix() -> PatchPathValidator {
        PatchPathValidator::new(PathPolicy::PosixOnly)
    }
    fn kind_of(v: &PatchPathValidator, entries: &[PatchEntry]) -> Option<V> {
        v.validate_entries(entries).err().map(|e| e.kind)
    }
    fn files(paths: &[&str]) -> Vec<PatchEntry> {
        paths.iter().map(|p| PatchEntry::file(*p)).collect()
    }
    fn syntax_kind(v: &PatchPathValidator, p: &str) -> Option<V> {
        v.check_path_syntax(p).err().map(|e| e.kind)
    }

    #[test]
    fn t01_structural_rejections() {
        for v in [cross(), posix()] {
            assert_eq!(syntax_kind(&v, ""), Some(V::Empty));
            assert!(matches!(
                syntax_kind(&v, &"a/".repeat(2100)),
                Some(V::PathTooLong { .. })
            ));
            assert!(matches!(
                syntax_kind(&v, &format!("dir/{}", "x".repeat(256))),
                Some(V::ComponentTooLong { len: 256, max: 255 })
            ));
            assert!(syntax_kind(&v, &format!("dir/{}", "x".repeat(255))).is_none());
            assert_eq!(syntax_kind(&v, "a\0b"), Some(V::NulByte));
            assert_eq!(syntax_kind(&v, "/etc/passwd"), Some(V::Absolute));
            assert_eq!(syntax_kind(&v, "a\\b"), Some(V::Backslash));
            assert_eq!(syntax_kind(&v, "..\\..\\x"), Some(V::Backslash));
            for p in ["./a", "a/./b", "a/../b", "..", "../a", "a//b", "a/", "a/.."] {
                assert!(
                    matches!(syntax_kind(&v, p), Some(V::NonCanonical { .. })),
                    "{p:?} must be non-canonical"
                );
            }
        }
        assert_eq!(syntax_kind(&cross(), "C:/Windows/x"), Some(V::Absolute));
    }

    #[test]
    fn t02_accepts_ordinary_paths() {
        let ok = [
            "src/lib.rs",
            "README.md",
            ".gitignore",
            ".gitattributes",
            ".github/workflows/ci.yml",
            "a b/c d.txt",
            "git",
            "gitx",
            "foo.git",
            "dir/.hidden",
            "\u{4e2d}\u{6587}/\u{6587}\u{4ef6}.txt",
            "CONSOLE.txt",
            "COM10",
            "com",
            "lpt",
            ".gitmodules",
            "a/b/c/d/e/f/g",
        ];
        for p in ok {
            assert!(syntax_kind(&cross(), p).is_none(), "cross rejected {p:?}");
            assert!(syntax_kind(&posix(), p).is_none(), "posix rejected {p:?}");
        }
        assert!(cross().validate_entries(&files(&ok)).is_ok());
    }

    #[test]
    fn t03_dotgit_variants_cross_platform() {
        let bad = [
            ".git",
            ".GIT",
            ".Git",
            ".gIt/config",
            "a/.git/hooks/pre-commit",
            "a/b/.GIT",
            ".git.",
            ".git ",
            ".git. .",
            ".git...",
            "GIT~1",
            "git~1/config",
            "GIT~2",
            "x/Git~12",
            ".gi\u{200c}t",
            ".\u{200d}git",
            "\u{feff}.git",
            ".git\u{200e}",
            ".\u{202e}g\u{202c}it",
            ".\u{206a}git",
            ".git::$INDEX_ALLOCATION",
            ".git:stream",
        ];
        for p in bad {
            let k = syntax_kind(&cross(), p);
            assert!(
                matches!(k, Some(V::DotGit { .. })),
                "{p:?} must be DotGit, got {k:?}"
            );
        }
        for p in [".gitx", "x.git", ".gitt", ".gi", "git~", "git~a", ".git-keep", "gith~1"] {
            assert!(
                !matches!(syntax_kind(&cross(), p), Some(V::DotGit { .. })),
                "{p:?} wrongly flagged as .git"
            );
        }
    }

    #[test]
    fn t04_posix_policy_is_exact_and_lenient() {
        for p in [".git", "a/.git/config", "x/y/.git"] {
            assert!(matches!(syntax_kind(&posix(), p), Some(V::DotGit { .. })), "{p:?}");
        }
        // Valid byte-exact POSIX names that CrossPlatform refuses:
        for p in [".GIT", "GIT~1", "con", "NUL.txt", "a:b", "a?b", "trail.", "trail ", "x\u{1}y", ".git."] {
            assert!(syntax_kind(&posix(), p).is_none(), "posix must allow {p:?}");
            assert!(syntax_kind(&cross(), p).is_some(), "cross must reject {p:?}");
        }
        // structural attacks stay blocked under PosixOnly
        assert_eq!(syntax_kind(&posix(), "a\\b"), Some(V::Backslash));
        assert_eq!(syntax_kind(&posix(), "a\0"), Some(V::NulByte));
        assert_eq!(PatchPathValidator::default().policy(), PathPolicy::CrossPlatform);
    }

    #[test]
    fn t05_windows_reserved_device_names() {
        let bad = [
            "CON", "con", "Prn", "AUX", "nul", "con.txt", "NUL.tar.gz", "dir/aux.c", "COM0", "COM1",
            "com9", "LPT0", "lpt7", "LPT9.log", "COM\u{b9}", "com\u{b2}", "LPT\u{b3}.txt", "CONIN$",
            "conout$", "con .txt",
        ];
        for p in bad {
            let k = syntax_kind(&cross(), p);
            assert!(
                matches!(k, Some(V::ReservedDeviceName { .. })),
                "{p:?} must be a reserved device name, got {k:?}"
            );
        }
        for p in ["CON", "COM1", "lpt\u{b9}"] {
            assert!(syntax_kind(&posix(), p).is_none(), "posix allows {p:?}");
        }
    }

    #[test]
    fn t06_reserved_chars_and_trailing_dot_space() {
        for ch in ['<', '>', ':', '"', '|', '?', '*', '\u{1}', '\u{1f}', '\u{7f}', '\n', '\t'] {
            let p = format!("dir/a{ch}b");
            assert!(
                matches!(syntax_kind(&cross(), &p), Some(V::ReservedChar { .. })),
                "{p:?}"
            );
            assert!(syntax_kind(&posix(), &p).is_none(), "posix allows {p:?}");
        }
        for p in ["a.", "a ", "dir./file", "dir /file", "...", "a. ."] {
            assert!(
                matches!(syntax_kind(&cross(), p), Some(V::TrailingDotOrSpace { .. })),
                "{p:?}"
            );
        }
        assert!(syntax_kind(&cross(), "a.b").is_none());
    }

    #[test]
    fn t07_gitlink_requires_explicit_allowance() {
        let e = vec![PatchEntry::gitlink("vendor/lib")];
        assert_eq!(kind_of(&cross(), &e), Some(V::GitlinkNotAllowed));
        assert_eq!(kind_of(&posix(), &e), Some(V::GitlinkNotAllowed));
        let allowed = cross().allow_gitlink("vendor/lib");
        assert!(allowed.validate_entries(&e).is_ok());
        assert_eq!(
            kind_of(&allowed, &[PatchEntry::gitlink("vendor/other")]),
            Some(V::GitlinkNotAllowed)
        );
        assert_eq!(
            kind_of(&allowed, &[PatchEntry::gitlink("VENDOR/LIB")]),
            Some(V::GitlinkNotAllowed),
            "allow-list is exact"
        );
    }

    #[test]
    fn t08_duplicate_entries() {
        assert_eq!(
            kind_of(&cross(), &files(&["a/b", "c", "a/b"])),
            Some(V::DuplicateEntry)
        );
        assert_eq!(
            kind_of(&posix(), &[PatchEntry::remove("x"), PatchEntry::file("x")]),
            Some(V::DuplicateEntry)
        );
    }

    #[test]
    fn t09_symlink_target_rules() {
        let v = cross();
        let one = |p: &str, t: &str| kind_of(&v, &[PatchEntry::symlink(p, t)]);
        assert!(one("link", "target").is_none());
        assert!(one("a/link", "../x").is_none());
        assert!(one("a/b/link", "../../x").is_none());
        assert!(one("a/b/link", "sibling/./deep").is_none());
        assert!(matches!(one("link", "/etc/passwd"), Some(V::SymlinkEscape { .. })));
        assert!(matches!(one("link", "../x"), Some(V::SymlinkEscape { .. })));
        assert!(matches!(one("a/link", "../../x"), Some(V::SymlinkEscape { .. })));
        assert!(matches!(one("a/link", "b/../../../x"), Some(V::SymlinkEscape { .. })));
        assert!(matches!(one("link", "C:/Windows"), Some(V::SymlinkEscape { .. })));
        assert!(matches!(one("link", ""), Some(V::SymlinkTargetInvalid { .. })));
        assert!(matches!(one("link", "a\0b"), Some(V::SymlinkTargetInvalid { .. })));
        assert!(matches!(one("link", "a\\b"), Some(V::SymlinkTargetInvalid { .. })));
        // pointing into .git, in every spelling
        for t in [".git", ".git/config", "a/.git/hooks", "sub/../.GIT", "GIT~1", ".git.", ".gi\u{200c}t/x"] {
            assert!(
                matches!(one("a/link", t), Some(V::SymlinkToDotGit { .. })),
                "target {t:?}"
            );
        }
        assert!(
            matches!(
                kind_of(&posix(), &[PatchEntry::symlink("l", ".git/config")]),
                Some(V::SymlinkToDotGit { .. })
            )
        );
        // posix allows a backslash in a target (valid byte name)
        assert!(kind_of(&posix(), &[PatchEntry::symlink("l", "a\\b")]).is_none());
    }

    #[test]
    fn t10_symlinked_gitmodules() {
        for p in [".gitmodules", ".GITMODULES", "sub/.gitmodules", "GITMOD~1", ".gitmodules.", ".git\u{200b}modules"] {
            let k = kind_of(&cross(), &[PatchEntry::symlink(p, "target")]);
            // `.git\u{200b}modules` (ZERO WIDTH SPACE) is not HFS-ignorable => not an alias.
            if p.contains('\u{200b}') {
                assert!(k.is_none() || !matches!(k, Some(V::SymlinkedGitmodules)));
                continue;
            }
            assert!(
                matches!(k, Some(V::SymlinkedGitmodules) | Some(V::TrailingDotOrSpace { .. })),
                "{p:?}: {k:?}"
            );
        }
        assert_eq!(
            kind_of(&posix(), &[PatchEntry::symlink(".gitmodules", "x")]),
            Some(V::SymlinkedGitmodules)
        );
        // a regular .gitmodules file is fine
        assert!(kind_of(&cross(), &[PatchEntry::file(".gitmodules")]).is_none());
        assert_eq!(
            kind_of(&cross(), &[PatchEntry::symlink(".gitmodules", "x")]),
            Some(V::SymlinkedGitmodules)
        );
    }

    #[test]
    fn t11_path_through_symlink_created_by_patch() {
        let v = cross();
        let e = vec![PatchEntry::symlink("link", "dir"), PatchEntry::file("link/evil")];
        assert!(matches!(kind_of(&v, &e), Some(V::PathThroughSymlink { .. })));
        // order independent
        let e = vec![PatchEntry::file("link/a/b/evil"), PatchEntry::symlink("link", "dir")];
        assert!(matches!(kind_of(&v, &e), Some(V::PathThroughSymlink { .. })));
        // even deletions through the link
        let e = vec![PatchEntry::symlink("link", "dir"), PatchEntry::remove("link/x")];
        assert!(matches!(kind_of(&v, &e), Some(V::PathThroughSymlink { .. })));
        // case-insensitive FS: `LINK/x` is `link/x`
        let e = vec![PatchEntry::symlink("link", "dir"), PatchEntry::file("LINK/x")];
        assert!(matches!(kind_of(&v, &e), Some(V::PathThroughSymlink { .. })));
        assert!(kind_of(&posix(), &e).is_none(), "byte-exact fs: different name");
        // the symlink alone, and siblings, are fine
        let e = vec![PatchEntry::symlink("link", "dir"), PatchEntry::file("links/x")];
        assert!(kind_of(&v, &e).is_none());
    }

    #[test]
    fn t12_path_through_base_symlink() {
        let base = BaseTree::from_entries([
            ("bl", BaseKind::Symlink),
            ("d/inner", BaseKind::Symlink),
            ("f", BaseKind::File),
        ]);
        let v = cross().with_base_tree(base);
        assert!(matches!(
            kind_of(&v, &files(&["bl/x"])),
            Some(V::PathThroughSymlink { .. })
        ));
        assert!(matches!(
            kind_of(&v, &files(&["d/inner/x/y"])),
            Some(V::PathThroughSymlink { .. })
        ));
        assert!(matches!(
            kind_of(&v, &files(&["BL/x"])),
            Some(V::PathThroughSymlink { .. })
        ));
        // replacing the base symlink first (remove) makes the path ordinary again
        let e = vec![PatchEntry::remove("bl"), PatchEntry::file("bl/x")];
        assert!(kind_of(&v, &e).is_none());
        // unrelated stuff is untouched
        assert!(kind_of(&v, &files(&["d/other", "f"])).is_none());
    }

    #[test]
    fn t13_file_directory_conflicts_inside_patch() {
        let v = cross();
        assert!(matches!(
            kind_of(&v, &files(&["a", "a/b"])),
            Some(V::FileDirectoryConflict { .. })
        ));
        assert!(matches!(
            kind_of(&v, &files(&["a/b/c", "a/b"])),
            Some(V::FileDirectoryConflict { .. })
        ));
        assert!(matches!(
            kind_of(&v, &files(&["A", "a/b"])),
            Some(V::FileDirectoryConflict { .. })
        ));
        assert!(kind_of(&posix(), &files(&["A", "a/b"])).is_none());
        // replacing a (base) file by a directory is expressed with an explicit Remove
        let e = vec![PatchEntry::remove("a"), PatchEntry::file("a/b")];
        assert!(v.validate_entries(&e).is_ok());
        // gitlink is a leaf too
        let g = cross().allow_gitlink("m");
        assert!(matches!(
            kind_of(&g, &[PatchEntry::gitlink("m"), PatchEntry::file("m/x")]),
            Some(V::FileDirectoryConflict { .. })
        ));
    }

    #[test]
    fn t14_fold_collisions_inside_patch() {
        let v = cross();
        assert!(matches!(
            kind_of(&v, &files(&["README", "readme"])),
            Some(V::FoldCollision { .. })
        ));
        assert!(matches!(
            kind_of(&v, &files(&["Dir/File.TXT", "dir/file.txt"])),
            Some(V::FoldCollision { .. })
        ));
        // NFC vs NFD
        assert!(matches!(
            kind_of(&v, &files(&["caf\u{e9}", "cafe\u{301}"])),
            Some(V::FoldCollision { .. })
        ));
        // HFS+ ignorable code point
        assert!(matches!(
            kind_of(&v, &files(&["ab", "a\u{200c}b"])),
            Some(V::FoldCollision { .. })
        ));
        // KELVIN SIGN lower-cases to ASCII k
        assert!(matches!(
            kind_of(&v, &files(&["k", "\u{212a}"])),
            Some(V::FoldCollision { .. })
        ));
        // same directory spelled differently is fine when the leaf names differ
        assert!(kind_of(&v, &files(&["Dir/a", "dir/b"])).is_none());
        // byte-exact policy: all of the above are distinct names
        assert!(kind_of(&posix(), &files(&["README", "readme", "caf\u{e9}", "cafe\u{301}"])).is_none());
    }

    #[test]
    fn t15_collisions_against_base_tree() {
        let base = BaseTree::from_entries([
            ("Docs/Guide.md", BaseKind::File),
            ("Readme.md", BaseKind::File),
            ("caf\u{e9}.txt", BaseKind::File),
            ("Foo", BaseKind::File),
            ("A", BaseKind::File),
            ("a", BaseKind::File), // pre-existing conflict in the base tree
            ("src/main.rs", BaseKind::File),
        ]);
        let v = cross().with_base_tree(base);

        // new spelling that folds onto an untouched base path
        assert!(matches!(
            kind_of(&v, &files(&["docs/guide.md"])),
            Some(V::BaseCollision { existing }) if existing == "Docs/Guide.md"
        ));
        assert!(matches!(
            kind_of(&v, &files(&["cafe\u{301}.txt"])),
            Some(V::BaseCollision { .. })
        ));
        assert!(matches!(
            kind_of(&v, &files(&["README.md"])),
            Some(V::BaseCollision { .. })
        ));
        // base file `Foo` vs new directory `foo/`
        assert!(matches!(
            kind_of(&v, &files(&["foo/bar"])),
            Some(V::FileDirectoryConflict { .. })
        ));
        // base *directory* `Docs/` vs new file `docs`
        assert!(matches!(
            kind_of(&v, &files(&["docs"])),
            Some(V::BaseCollision { .. })
        ));

        // PURE CASE RENAME (old spelling removed) is allowed
        let rename = vec![PatchEntry::remove("Readme.md"), PatchEntry::file("README.md")];
        assert!(v.validate_entries(&rename).is_ok());
        let rename_nfd = vec![PatchEntry::remove("caf\u{e9}.txt"), PatchEntry::file("cafe\u{301}.txt")];
        assert!(v.validate_entries(&rename_nfd).is_ok());
        // ... but not if the old spelling is merely *added to*
        assert!(v.validate_entries(&files(&["README.md"])).is_err());

        // modifying an existing path is allowed even though the base has an old A/a conflict
        assert!(v.validate_entries(&files(&["A"])).is_ok());
        assert!(v.validate_entries(&files(&["a"])).is_ok());
        // unrelated, untouched pre-existing conflicts are not blamed on the patch
        assert!(v.validate_entries(&files(&["src/main.rs", "src/new.rs", "brand_new"])).is_ok());
        // directory-level case differences merge harmlessly on case-insensitive filesystems
        assert!(v.validate_entries(&files(&["docs/Other.md"])).is_ok());

        // under PosixOnly none of these folds apply
        let base = BaseTree::from_entries([("Docs/Guide.md", BaseKind::File)]);
        let p = posix().with_base_tree(base);
        assert!(p.validate_entries(&files(&["docs/guide.md"])).is_ok());
    }

    #[test]
    fn t16_dir_replace_requires_removing_all_children() {
        let base = BaseTree::from_entries([("dir/a", BaseKind::File), ("dir/b/c", BaseKind::File)]);
        let v = cross().with_base_tree(base);
        // file `dir` on top of a populated directory
        assert!(matches!(
            kind_of(&v, &files(&["dir"])),
            Some(V::FileDirectoryConflict { .. })
        ));
        let partial = vec![PatchEntry::remove("dir/a"), PatchEntry::file("dir")];
        assert!(v.validate_entries(&partial).is_err());
        let full = vec![
            PatchEntry::remove("dir/a"),
            PatchEntry::remove("dir/b/c"),
            PatchEntry::file("dir"),
        ];
        assert!(v.validate_entries(&full).is_ok());
    }

    #[test]
    fn t17_untrusted_pipeline_end_to_end() {
        let v = cross();
        let good = PatchSet { entries: files(&["src/a.rs", "src/b.rs"]) };
        let u = Untrusted::new(good.clone());
        assert_eq!(format!("{u:?}"), "Untrusted(<redacted>)");
        let validated = u.validate(&v).expect("valid patch");
        assert_eq!(validated.entries(), good.entries.as_slice());
        assert_eq!(validated.into_entries().len(), 2);

        let evil = PatchSet {
            entries: vec![PatchEntry::file("ok.txt"), PatchEntry::file("sub/.git/hooks/post-checkout")],
        };
        let e = Untrusted::new(evil).validate(&v).unwrap_err();
        assert_eq!(e.path, "sub/.git/hooks/post-checkout");
        assert!(matches!(e.kind, V::DotGit { .. }));
        assert!(e.to_string().contains("post-checkout"));
    }

    #[test]
    fn t18_remove_ops_are_path_checked_too() {
        assert!(matches!(
            kind_of(&cross(), &[PatchEntry::remove(".git/HEAD")]),
            Some(V::DotGit { .. })
        ));
        assert!(matches!(
            kind_of(&cross(), &[PatchEntry::remove("../outside")]),
            Some(V::NonCanonical { .. })
        ));
        assert!(kind_of(&cross(), &[PatchEntry::remove("obsolete.txt")]).is_none());
    }

    #[test]
    fn t19_empty_patch_and_large_valid_patch() {
        assert!(cross().validate_entries(&[]).is_ok());
        let many: Vec<PatchEntry> = (0..5000).map(|i| PatchEntry::file(format!("d{}/f{i}.txt", i % 50))).collect();
        assert!(cross().validate_entries(&many).is_ok());
    }

    #[test]
    fn t20_multihop_symlink_chain_escape_and_cycles_are_rejected() {
        let v = cross();
        // Two-hop escape out of repo root: `a/up -> ..` (resolves to root), `esc -> a/up/../etc/passwd`.
        let escape_chain = vec![
            PatchEntry::symlink("a/up", ".."),
            PatchEntry::symlink("esc", "a/up/../etc/passwd"),
        ];
        assert!(matches!(
            kind_of(&v, &escape_chain),
            Some(V::SymlinkEscape { .. })
        ));
        // Order-independent: `esc` listed before `a/up`.
        let escape_chain_rev = vec![
            PatchEntry::symlink("esc", "a/up/../etc/passwd"),
            PatchEntry::symlink("a/up", ".."),
        ];
        assert!(matches!(
            kind_of(&v, &escape_chain_rev),
            Some(V::SymlinkEscape { .. })
        ));
        // Case-folded multi-hop escape (`A/UP` vs `a/up`).
        let escape_folded = vec![
            PatchEntry::symlink("a/up", ".."),
            PatchEntry::symlink("esc", "A/UP/../etc/passwd"),
        ];
        assert!(matches!(
            kind_of(&v, &escape_folded),
            Some(V::SymlinkEscape { .. })
        ));
        // Three-hop escape through nested symlinks (`s3` listed first -> SymlinkEscape; `s2` first -> PathThroughSymlink).
        let three_hop = vec![
            PatchEntry::symlink("a/b/s3", "s2/../outside"),
            PatchEntry::symlink("a/b/s2", "s1/.."),
            PatchEntry::symlink("a/b/s1", ".."),
        ];
        assert!(matches!(
            kind_of(&v, &three_hop),
            Some(V::SymlinkEscape { .. })
        ));
        // Multi-hop symlink into `.git`.
        let dotgit_chain = vec![
            PatchEntry::symlink("a/up", ".."),
            PatchEntry::symlink("esc", "a/up/.git/hooks/pre-commit"),
        ];
        assert!(matches!(
            kind_of(&v, &dotgit_chain),
            Some(V::SymlinkToDotGit { .. })
        ));
        // Symlink target traversing a patch symlink without escaping is still rejected as PathThroughSymlink.
        let in_tree_chain = vec![
            PatchEntry::symlink("a/up", ".."),
            PatchEntry::symlink("esc", "a/up/src/lib.rs"),
        ];
        assert!(matches!(
            kind_of(&v, &in_tree_chain),
            Some(V::PathThroughSymlink { symlink }) if symlink == "a/up"
        ));
        // Symlink cycle (`a -> b`, `b -> a` and self-loop `s -> s`).
        let cycle = vec![
            PatchEntry::symlink("a", "b"),
            PatchEntry::symlink("b", "a"),
        ];
        assert!(matches!(
            kind_of(&v, &cycle),
            Some(V::PathThroughSymlink { .. })
        ));
        let self_cycle = vec![PatchEntry::symlink("s", "s")];
        assert!(matches!(
            kind_of(&v, &self_cycle),
            Some(V::PathThroughSymlink { .. })
        ));

        // BaseTree symlink traversed by a patch symlink target.
        let base = BaseTree::from_entries([
            ("a/up", BaseKind::Symlink),
            ("dir/sub", BaseKind::File),
        ]);
        let vb = cross().with_base_tree(base);
        assert!(matches!(
            kind_of(&vb, &[PatchEntry::symlink("esc", "a/up/../etc/passwd")]),
            Some(V::PathThroughSymlink { symlink }) if symlink == "a/up"
        ));
        assert!(matches!(
            kind_of(&vb, &[PatchEntry::symlink("esc", "A/UP/foo")]),
            Some(V::PathThroughSymlink { symlink }) if symlink == "a/up"
        ));
        assert!(matches!(
            kind_of(&vb, &[PatchEntry::symlink("esc", "a/up/../.git/hooks/pre-commit")]),
            Some(V::SymlinkToDotGit { .. } | V::PathThroughSymlink { .. })
        ));
        // Removing the base symlink first allows targeting under that path.
        let replaced = vec![
            PatchEntry::remove("a/up"),
            PatchEntry::file("a/up/real.txt"),
            PatchEntry::symlink("ok", "a/up/real.txt"),
        ];
        assert!(vb.validate_entries(&replaced).is_ok());

        // Long-S (`\u{017f}`) case-folding collision and NTFS `.gitmodules` short-name alias.
        assert!(matches!(
            kind_of(&v, &files(&["ma\u{017f}s", "mass"])),
            Some(V::FoldCollision { .. })
        ));
        assert_eq!(
            kind_of(&v, &[PatchEntry::symlink("GI7EBA~1", "target")]),
            Some(V::SymlinkedGitmodules)
        );
    }

    fn fold_calls() -> u64 {
        FOLD_CALLS.with(std::cell::Cell::get)
    }

    /// `R-020-N7` construction A: `l{i} -> "l{i+1}/a/a/…/a"`. Every hop leaves its tail of `a`s
    /// on the shared stack, so it grows to `links × tail` components.
    fn chained_links(links: usize, tail: usize) -> Vec<PatchEntry> {
        let a_tail = "/a".repeat(tail);
        let mut v: Vec<PatchEntry> = (0..links)
            .map(|i| PatchEntry::symlink(format!("l{i}"), format!("l{}{a_tail}", i + 1)))
            .collect();
        v.push(PatchEntry::symlink(
            format!("l{links}"),
            format!("a{a_tail}"),
        ));
        v
    }

    #[test]
    fn t21_symlink_expansion_folds_each_pushed_component_once() {
        // Scaled-down construction A: 9 links, stack grows to ~900 components.
        let entries = chained_links(8, 100);
        let before = fold_calls();
        assert!(matches!(
            kind_of(&cross(), &entries),
            Some(V::PathThroughSymlink { symlink }) if symlink == "l1"
        ));
        let folds = fold_calls() - before;
        // Linear: each pushed component is folded once (plus per-entry path folds).
        assert!(folds < 5_000, "{folds} fold_component calls");
    }

    /// `R-020-N7` construction B: `n` one-component symlinks, each with a deep target that
    /// traverses nothing.
    fn deep_targets(n: usize, comps: usize) -> Vec<PatchEntry> {
        let target = vec!["a"; comps].join("/");
        (0..n)
            .map(|i| PatchEntry::symlink(format!("s{i:05}"), target.clone()))
            .collect()
    }

    #[test]
    fn t22_total_symlink_work_budget_rejects_many_deep_targets() {
        let entries = deep_targets(300, 100);
        // No budget (tree path): accepted as before.
        assert!(cross().validate_entries(&entries).is_ok());
        // ~10 KB of work per target; 300 targets far exceed 100 KB.
        assert!(matches!(
            kind_of(&cross().with_symlink_work_budget(100_000), &entries),
            Some(V::PathThroughSymlink { .. })
        ));
        // A budget that covers the whole patch accepts it.
        assert!(
            cross()
                .with_symlink_work_budget(10_000_000)
                .validate_entries(&entries)
                .is_ok()
        );
    }

    #[test]
    fn t23_full_scale_n7_constructions_are_rejected_cheaply() {
        // Construction A as reported: 65 links, 4,095-byte targets (stack would reach ~133k
        // components). The per-expansion cap stops it after a few thousand pushes.
        let entries = chained_links(64, 2046);
        assert_eq!(entries[0].path, "l0");
        let before = fold_calls();
        assert!(matches!(
            kind_of(&cross(), &entries),
            Some(V::PathThroughSymlink { symlink }) if symlink == "l1"
        ));
        let folds = fold_calls() - before;
        assert!(folds < 20_000, "{folds} fold_component calls");

        // Construction B with the Inspector's budget (256 Mi): each 4,095-byte target costs ~4 Mi,
        // so 200 of them exceed it (the full 60,000 would too).
        let entries = deep_targets(200, 2048);
        let before = fold_calls();
        assert!(matches!(
            kind_of(&cross().with_symlink_work_budget(256 << 20), &entries),
            Some(V::PathThroughSymlink { .. })
        ));
        let folds = fold_calls() - before;
        assert!(folds < 200 * 2100, "{folds} fold_component calls");
    }

    #[test]
    fn t24_largest_legal_hop_free_symlink_passes_the_expansion_cap() {
        // A 3,841-byte path (15 components of 255 bytes) with a 4,095-byte target of 1-byte
        // components: the worst hop-free expansion stays under MAX_SYMLINK_EXPANSION_WORK.
        let dir = vec!["x".repeat(255); 15].join("/");
        let target = vec!["a"; 2048].join("/");
        assert_eq!(target.len(), 4095);
        let e = [PatchEntry::symlink(format!("{dir}/s"), target.clone())];
        assert!(cross().validate_entries(&e).is_ok());
        assert!(posix().validate_entries(&e).is_ok());

        // The same under a directory whose folded form is three times longer: 15 components
        // of 127 × U+0390 (254 bytes each, 762 once decomposed), ~27.6 M of work.
        let dir = vec!["\u{390}".repeat(127); 15].join("/");
        assert_eq!(cross().fold_len(&dir), 15 * 762 + 14);
        let e = [PatchEntry::symlink(format!("{dir}/s"), target)];
        assert!(cross().validate_entries(&e).is_ok());
    }

    /// The pre-R-021 top-down `BaseTree::insert`, kept as a reference.
    fn insert_top_down(t: &mut BaseTree, path: &str, kind: BaseKind) {
        let mut idx = 0;
        while let Some(pos) = path[idx..].find('/') {
            idx += pos;
            t.dirs.insert(path[..idx].to_owned());
            idx += 1;
        }
        t.leaves.insert(path.to_owned(), kind);
    }

    #[test]
    fn t25_bottom_up_insert_matches_top_down() {
        let paths = [
            "f",
            "a/b/c/d",
            "a/b/x",
            "a/y",
            "a/b/c/e",
            "z/z/z",
            "a",
            "q/r",
            "q/r/s",
            "a/b/c/d",
            ".git/HEAD",
            "d/ſ/É",
        ];
        for order in [paths.to_vec(), paths.iter().rev().copied().collect()] {
            let mut new = BaseTree::new();
            let mut old = BaseTree::new();
            for (i, p) in order.iter().enumerate() {
                let k = if i % 2 == 0 {
                    BaseKind::File
                } else {
                    BaseKind::Symlink
                };
                new.insert(*p, k);
                insert_top_down(&mut old, p, k);
                assert_eq!(new.leaves, old.leaves);
                assert_eq!(new.dirs, old.dirs);
            }
        }
    }

    fn big() -> BaseBudget {
        BaseBudget {
            entries: 1_000_000,
            bytes: 64 << 20,
        }
    }

    #[test]
    fn t26_try_insert_rules_and_atomicity() {
        use BaseTreeError as E;
        let mut t = BaseTree::new();
        let mut b = big();
        for p in ["", "/a", "a/", "a//b", "./a", "a/../b", "a/.", "a\0b"] {
            assert!(
                matches!(
                    t.try_insert(p, BaseKind::File, &mut b),
                    Err(E::NonCanonical(_))
                ),
                "{p:?}"
            );
        }
        let long_comp = "c".repeat(MAX_COMPONENT_BYTES + 1);
        assert!(matches!(
            t.try_insert(long_comp, BaseKind::File, &mut b),
            Err(E::NonCanonical(_))
        ));
        let long_path = vec!["d"; MAX_PATH_BYTES / 2 + 1].join("/");
        assert!(matches!(
            t.try_insert(long_path, BaseKind::File, &mut b),
            Err(E::NonCanonical(_))
        ));
        assert_eq!(b, big());

        // No cross-platform rules: `.git`, `:` and reserved names are ordinary base leaves.
        for p in [".git/HEAD", "a:b", "CON", "x/aux.txt"] {
            t.try_insert(p, BaseKind::File, &mut b).unwrap();
        }
        assert!(matches!(
            t.try_insert(".git/HEAD", BaseKind::File, &mut b),
            Err(E::Duplicate)
        ));

        // Leaf/directory conflicts, both arrival orders.
        t.try_insert("leaf", BaseKind::File, &mut b).unwrap();
        assert!(matches!(
            t.try_insert("leaf/child", BaseKind::File, &mut b),
            Err(E::LeafDirConflict)
        ));
        t.try_insert("dir/child", BaseKind::File, &mut b).unwrap();
        assert!(matches!(
            t.try_insert("dir", BaseKind::Symlink, &mut b),
            Err(E::LeafDirConflict)
        ));

        // Atomic: a conflict found deep in the walk leaves no new prefixes behind.
        let (dirs, budget) = (t.dirs.clone(), b);
        assert!(matches!(
            t.try_insert("leaf/b/c/d", BaseKind::File, &mut b),
            Err(E::LeafDirConflict)
        ));
        assert_eq!((&t.dirs, b), (&dirs, budget));

        // Budget: leaf + new prefixes; existing prefixes are free; failure charges nothing.
        let mut t = BaseTree::new();
        let mut b = BaseBudget {
            entries: 4,
            bytes: 100,
        };
        t.try_insert("p/q/f1", BaseKind::File, &mut b).unwrap(); // f1, p/q, p
        assert_eq!(
            b,
            BaseBudget {
                entries: 1,
                bytes: 100 - 6 - 3 - 1
            }
        );
        let snapshot = (t.leaves.clone(), t.dirs.clone(), b);
        assert!(matches!(
            t.try_insert("p/r/f", BaseKind::File, &mut b),
            Err(E::BudgetExceeded)
        ));
        assert_eq!((t.leaves.clone(), t.dirs.clone(), b), snapshot);
        t.try_insert("p/q/f2", BaseKind::File, &mut b).unwrap(); // existing prefixes
        assert_eq!(
            b,
            BaseBudget {
                entries: 0,
                bytes: 84
            }
        );
    }

    #[test]
    fn t27_deep_prefix_bomb_hits_the_budget_within_a_few_paths() {
        // `R-020-C1`/`R-020-N1`: 16,384 non-sharing 4,095-byte deep paths. Each brings ~2,046
        // new prefixes (~4 MiB of prefix bytes), so 64 MiB is gone after a handful.
        let mut t = BaseTree::new();
        let mut b = big();
        let mut accepted = 0usize;
        for i in 0..16_384usize {
            let head = format!("{i:05}");
            let path = format!("{head}{}", "/a".repeat((4095 - head.len()) / 2));
            match t.try_insert(path, BaseKind::File, &mut b) {
                Ok(()) => accepted += 1,
                Err(BaseTreeError::BudgetExceeded) => break,
                Err(e) => panic!("{e}"),
            }
        }
        assert!(accepted < 20, "accepted {accepted}");
        let stored: usize = t.leaves.keys().chain(t.dirs.iter()).map(String::len).sum();
        assert!(stored as u64 <= 64 << 20);
    }

    #[test]
    fn t28_fold_key_budget_and_fold_len() {
        let tree =
            BaseTree::from_entries([("Docs/Readme.md", BaseKind::File), ("É", BaseKind::File)]);
        // Keys: "docs/readme.md" (14), "e\u{301}" (3), "docs" (4).
        assert!(matches!(
            cross().try_with_base_tree(tree.clone(), 20),
            Err(BaseTreeError::BudgetExceeded)
        ));
        let v = cross().try_with_base_tree(tree.clone(), 21).unwrap();
        // Same behaviour as `with_base_tree`.
        let entries = [PatchEntry::file("docs/README.md")];
        assert_eq!(
            kind_of(&v, &entries),
            kind_of(&cross().with_base_tree(tree), &entries)
        );
        assert!(kind_of(&v, &entries).is_some());

        assert_eq!(cross().fold_len("É"), 3);
        assert_eq!(posix().fold_len("É"), 2);
        assert_eq!(cross().fold_len("A/ſ"), 3);
    }

    /// Entries that share directories check each directory once, not once per entry and level.
    #[test]
    fn t29_shared_directories_are_folded_and_checked_once() {
        let dir = vec!["d"; 60].join("/");
        let base = BaseTree::from_entries([(format!("{dir}/old"), BaseKind::File)]);
        let v = cross().with_base_tree(base);
        let paths: Vec<String> = (0..300).map(|i| format!("{dir}/f{i}")).collect();
        let entries: Vec<PatchEntry> = paths.into_iter().map(PatchEntry::file).collect();
        let (folds, visits) = (fold_calls(), base_visits());
        assert!(v.validate_entries(&entries).is_ok());
        let (folds, visits) = (fold_calls() - folds, base_visits() - visits);
        // 61 components in each path.
        assert!(folds <= 300 * 61, "{folds} fold_component calls");
        assert!(visits < 1_000, "{visits} base entries looked at");
    }

    fn base_visits() -> u64 {
        BASE_VISITS.with(std::cell::Cell::get)
    }

    /// `n` spellings of one name that differ only in case.
    fn spellings(n: usize) -> Vec<String> {
        (0..n)
            .map(|i| {
                (0..10)
                    .map(|b| if i >> b & 1 == 1 { 'A' } else { 'a' })
                    .collect()
            })
            .collect()
    }

    /// A base tree may hold many spellings of one name, all under one fold key: they are looked
    /// at once per patch, not once per entry whose path or target has that name.
    #[test]
    fn t30_many_base_spellings_are_not_searched_for_every_entry() {
        const N: usize = 500;
        let names = spellings(N);
        // Symlinks that point at the name.
        let base = BaseTree::from_entries(names.iter().map(|n| (n.clone(), BaseKind::File)));
        let v = cross().with_base_tree(base);
        let links: Vec<PatchEntry> = (0..N)
            .map(|i| PatchEntry::symlink(format!("l{i}"), names[0].clone()))
            .collect();
        let before = base_visits();
        assert!(v.validate_entries(&links).is_ok());
        let visits = base_visits() - before;
        assert!(visits <= 4 * N as u64, "{visits} base entries looked at");

        // New files in directories of that name.
        let base =
            BaseTree::from_entries(names.iter().map(|n| (format!("{n}/old"), BaseKind::File)));
        let v = cross().with_base_tree(base);
        let files: Vec<PatchEntry> = names
            .iter()
            .enumerate()
            .map(|(i, n)| PatchEntry::file(format!("{n}/new{i}")))
            .collect();
        let before = base_visits();
        assert!(v.validate_entries(&files).is_ok());
        let visits = base_visits() - before;
        assert!(visits <= 4 * N as u64, "{visits} base entries looked at");
    }

    /// The base has the directory `a`, which becomes a symlink. That works if what was in it is
    /// removed first.
    #[test]
    fn t31_a_directory_becomes_a_symlink_if_removals_come_first() {
        let base = || BaseTree::from_entries([("a/y", BaseKind::File)]);
        let first = || cross().with_base_tree(base()).removes_before_puts();
        let swap = [PatchEntry::remove("a/y"), PatchEntry::symlink("a", "t")];
        assert_eq!(first().validate_entries(&swap), Ok(()));
        let through = |k| matches!(k, Some(V::PathThroughSymlink { .. }));
        assert!(through(kind_of(&cross().with_base_tree(base()), &swap)));
        // Nothing is put below the new symlink, in whatever order the entries come.
        let mut below = swap.to_vec();
        below.push(PatchEntry::file("a/z"));
        for _ in 0..3 {
            below.rotate_left(1);
            assert!(through(kind_of(&first(), &below)), "{below:?}");
        }
        // Something else is still in the directory.
        let two = BaseTree::from_entries([("a/y", BaseKind::File), ("a/x", BaseKind::File)]);
        let v = cross().with_base_tree(two).removes_before_puts();
        assert!(v.validate_entries(&swap).is_err());
    }

    /// Removals come before the patch replaces or removes a symlink of the base, so they must not
    /// go through it.
    #[test]
    fn t32_early_removals_do_not_go_through_any_base_symlink() {
        let link = BaseTree::from_entries([("a", BaseKind::Symlink)]);
        let v = cross().with_base_tree(link).removes_before_puts();
        let through = |k| matches!(k, Some(V::PathThroughSymlink { .. }));
        for a in [PatchEntry::file("a"), PatchEntry::remove("a")] {
            assert!(through(kind_of(&v, &[PatchEntry::remove("a/y"), a])));
        }
        // On a system where case does not matter `A/y` is behind `a`.
        let base = BaseTree::from_entries([("a", BaseKind::Symlink), ("A/y", BaseKind::File)]);
        let v = cross().with_base_tree(base).removes_before_puts();
        for a in [PatchEntry::file("a"), PatchEntry::remove("a")] {
            assert!(through(kind_of(&v, &[PatchEntry::remove("A/y"), a])));
        }
        // A symlink becomes a directory.
        let link = BaseTree::from_entries([("a", BaseKind::Symlink)]);
        let v = cross().with_base_tree(link).removes_before_puts();
        let dir = [PatchEntry::remove("a"), PatchEntry::file("a/y")];
        assert_eq!(v.validate_entries(&dir), Ok(()));
    }

    fn without(rules: &[&str]) -> PatchPathValidator {
        let rules = rules.iter().map(|r| (*r).to_owned()).collect();
        let scope = crate::ExportScope::new("", rules).unwrap();
        cross().leaving_out(scope.exclude())
    }

    #[test]
    fn t33_symlinks_do_not_lead_to_what_is_left_out() {
        let v = without(&["node_modules", "/build/out", "Caf\u{e9}"]);
        for (link, to, rule) in [
            ("l", "node_modules", "node_modules"),
            ("l", "node_modules/.bin/tsc", "node_modules"),
            ("bin/l", "../node_modules/x", "node_modules"),
            ("l", "a/b/node_modules", "node_modules"),
            ("l", "node_modules/../src", "node_modules"),
            ("l", "Node_Modules/x", "node_modules"),
            ("l", "build/out", "/build/out"),
            ("l", "./build//out/x", "/build/out"),
            ("build/l", "out/x", "/build/out"),
            ("l", "x/../BUILD/out", "/build/out"),
            ("l", "cafe\u{301}/x", "Caf\u{e9}"),
        ] {
            let (target, rule) = (to.to_owned(), rule.to_owned());
            assert_eq!(
                kind_of(&v, &[PatchEntry::symlink(link, to)]),
                Some(V::SymlinkToExcluded { target, rule }),
                "{link} -> {to}"
            );
        }
        for to in [
            "node_modules.", "node_modules /x", "a/node_modules::$INDEX_ALLOCATION",
            "NODE_M~1/x", "NO1A2B~1.X", "build./out", "a/.. /x",
        ] {
            let k = kind_of(&v, &[PatchEntry::symlink("l", to)]);
            assert!(matches!(k, Some(V::MaybeExcluded { .. })), "{to}: {k:?}");
        }
        for (link, to) in [
            ("l", "build"), ("l", "out"), ("build/l", "x"), ("l", "a/build/out"),
            ("l", "node_modules2/x"), ("l", "longer_name~1"), ("l", "x~1.html.erb"),
            ("l", ".x.~1~"), ("a/b/l", "../../src"),
        ] {
            assert_eq!(kind_of(&v, &[PatchEntry::symlink(link, to)]), None, "{link} -> {to}");
        }
        assert_eq!(kind_of(&v, &[PatchEntry::remove("l")]), None);
        // Without rules everything is as it was.
        for v in [cross(), without(&[])] {
            assert_eq!(kind_of(&v, &[PatchEntry::symlink("l", "NODE_M~1/x.")]), None);
        }
    }

    #[test]
    fn t34_other_spellings_of_what_is_left_out_are_refused() {
        let v = without(&["build", "/a/b"]);
        for (path, rule) in [
            ("Build", "build"), ("BUILD/x", "build"), ("x/Build/y", "build"),
            ("A/b", "/a/b"), ("a/B/c/d", "/a/b"),
        ] {
            let kind = Some(V::SpelledAsExcluded { rule: rule.to_owned() });
            for e in [PatchEntry::file(path), PatchEntry::remove(path), PatchEntry::symlink(path, "x")] {
                assert_eq!(kind_of(&v, &[PatchEntry::file("a/z"), e]), kind, "{path}");
            }
        }
        for path in ["x/BUIL~1", "x~2.txt/y"] {
            let k = kind_of(&v, &files(&[path]));
            assert!(matches!(k, Some(V::MaybeExcluded { .. })), "{path}: {k:?}");
        }
        assert_eq!(kind_of(&v, &files(&["a/c", "x/a/b", "builds", "a.b", "b"])), None);
    }
}

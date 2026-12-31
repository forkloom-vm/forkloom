//! `export_changes` (R-049 design, part B): what it reports, applied to a copy of the base as the
//! proto says, makes the target.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;

use aos_store::PatchFileChange as Change;
use aos_store::{ExportPatchOptions, ExportedChanges, StoreError, export_changes};
use aos_types::ExportScope;

fn scope(directory: &str, exclude: &[&str]) -> ExportScope {
    ExportScope::new(directory, exclude.iter().map(|r| (*r).to_owned()).collect()).unwrap()
}

fn export_with(
    [base, target]: [&Path; 2],
    opts: &ExportPatchOptions,
    scope: &ExportScope,
) -> Result<ExportedChanges, StoreError> {
    export_changes(base, target, opts, scope, &AtomicBool::new(false))
}

fn export(trees: [&Path; 2], scope: &ExportScope) -> Result<ExportedChanges, StoreError> {
    export_with(trees, &ExportPatchOptions::default(), scope)
}

/// `a`, `-a` for one that is removed.
fn paths(e: &ExportedChanges) -> Vec<String> {
    let path = |c: &Change| match c {
        Change::Remove { path } => format!("-{path}"),
        _ => c.path().to_owned(),
    };
    e.changes.changes().iter().map(path).collect()
}

fn mode_of(executable: bool) -> fs::Permissions {
    fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 })
}

/// A directory with nothing in it but directories, however deep.
fn only_dirs(at: &Path) -> bool {
    fs::read_dir(at).unwrap().all(|e| {
        let e = e.unwrap();
        e.file_type().unwrap().is_dir() && only_dirs(&e.path())
    })
}

/// What somebody does who follows the description of `ExportChanges` in the proto.
fn apply(root: &Path, changes: &[Change]) -> Result<(), String> {
    for c in changes {
        let path = c.path();
        let removed = matches!(c, Change::Remove { .. });
        let mut at = root.to_path_buf();
        for dir in Path::new(path).parent().unwrap() {
            at.push(dir);
            match fs::symlink_metadata(&at) {
                Ok(m) if m.is_dir() => {}
                Err(_) if !removed => fs::create_dir(&at).unwrap(),
                other => return Err(format!("the way to {path} is {other:?}")),
            }
        }
        let mut at = root.join(path);
        if removed {
            fs::remove_file(&at).map_err(|e| format!("removing {path}: {e}"))?;
            while at.pop() && at != root && fs::remove_dir(&at).is_ok() {}
            continue;
        }
        match fs::symlink_metadata(&at) {
            Ok(m) if m.is_dir() && only_dirs(&at) => fs::remove_dir_all(&at).unwrap(),
            Ok(m) if m.is_dir() => return Err(format!("conflict {path}")),
            Ok(_) => fs::remove_file(&at).unwrap(),
            Err(_) => {}
        }
        match c {
            Change::PutFile {
                contents,
                executable,
                ..
            } => {
                fs::write(&at, contents).unwrap();
                fs::set_permissions(&at, mode_of(*executable)).unwrap();
            }
            Change::PutSymlink { target, .. } => symlink(target, &at).unwrap(),
            Change::Remove { .. } => unreachable!(),
        }
    }
    Ok(())
}

/// The files and symlinks of a tree, without what `scope` leaves out.
fn leaves(root: &Path, scope: &ExportScope) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &str, scope: &ExportScope, all: &mut BTreeMap<String, String>) {
        for e in fs::read_dir(root.join(dir)).unwrap() {
            let e = e.unwrap();
            let name = e.file_name().into_string().unwrap();
            let path = if dir.is_empty() {
                name
            } else {
                format!("{dir}/{name}")
            };
            let kind = e.file_type().unwrap();
            if scope.exclude().find(&path).is_some() {
                continue;
            } else if kind.is_dir() {
                walk(root, &path, scope, all);
            } else if kind.is_symlink() {
                let to = fs::read_link(e.path()).unwrap();
                all.insert(path, format!("-> {}", to.display()));
            } else {
                let executable = e.metadata().unwrap().permissions().mode() & 0o111 != 0;
                let contents = fs::read(e.path()).unwrap();
                all.insert(path, format!("{executable} {contents:?}"));
            }
        }
    }
    let mut all = BTreeMap::new();
    walk(root, "", scope, &mut all);
    all
}

/// Whether the kernel would leave `root` on the way to `path`.
fn leads_outside(root: &Path, path: &str) -> bool {
    let mut at: Vec<String> = Vec::new();
    let mut todo: Vec<String> = path.split('/').rev().map(str::to_owned).collect();
    let mut links = 0;
    while let Some(name) = todo.pop() {
        if name == ".." {
            if at.pop().is_none() {
                return true;
            }
            continue;
        }
        at.push(name);
        if let Ok(to) = fs::read_link(root.join(at.join("/"))) {
            links += 1;
            if links > 40 {
                return false;
            }
            let to = to.to_str().unwrap();
            if to.starts_with('/') {
                return true;
            }
            at.pop();
            todo.extend(to.split('/').rev().map(str::to_owned));
        }
    }
    false
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % n
    }
}

type Dir = BTreeMap<&'static str, Node>;

#[derive(Clone, Debug)]
enum Node {
    File(u8, bool),
    Link(&'static str),
    Dir(Dir),
}

const NAMES: [&str; 4] = ["a", "b", "c", "B"];
const LINKS: [&str; 9] = [
    "a", "b", "c", "../a", "a/b", "b/c", "c/a", "../../a", "/etc",
];

fn random_node(r: &mut Rng, depth: u32) -> Node {
    match r.below(if depth == 0 { 6 } else { 12 }) {
        0..=2 => Node::File(r.below(2) as u8, r.below(4) == 0),
        3..=5 => Node::Link(LINKS[r.below(9) as usize]),
        _ => Node::Dir(random_dir(r, depth - 1)),
    }
}

fn random_dir(r: &mut Rng, depth: u32) -> Dir {
    let mut dir = Dir::new();
    for name in NAMES {
        // Names that only differ in case are refused most of the time.
        if r.below(if name == "B" { 20 } else { 2 }) == 0 {
            dir.insert(name, random_node(r, depth));
        }
    }
    dir
}

fn change_some(r: &mut Rng, dir: &mut Dir, depth: u32) {
    for name in NAMES {
        if name == "B" && r.below(10) != 0 {
            continue;
        }
        match r.below(6) {
            0 => {
                dir.remove(name);
            }
            1 => {
                dir.insert(name, random_node(r, depth));
            }
            2..=4 => {
                if let Some(Node::Dir(d)) = dir.get_mut(name) {
                    change_some(r, d, depth.saturating_sub(1));
                }
            }
            _ => {}
        }
    }
}

fn write(at: &Path, dir: &Dir) {
    fs::create_dir_all(at).unwrap();
    for (name, node) in dir {
        let at = at.join(name);
        match node {
            Node::File(contents, executable) => {
                fs::write(&at, [*contents]).unwrap();
                fs::set_permissions(&at, mode_of(*executable)).unwrap();
            }
            Node::Link(to) => symlink(to, &at).unwrap(),
            Node::Dir(d) => write(&at, d),
        }
    }
}

/// Whoever applies the changes has their own things where something was left out: here a symlink
/// that leads outside.
fn own_things(root: &Path, dir: &str, scope: &ExportScope) {
    for name in NAMES {
        let path = if dir.is_empty() {
            name.to_owned()
        } else {
            format!("{dir}/{name}")
        };
        let at = root.join(&path);
        let there = fs::symlink_metadata(&at);
        if scope.exclude().find(&path).is_some() {
            if there.is_err() {
                symlink("/etc", at).unwrap();
            }
        } else if there.is_ok_and(|m| m.is_dir()) {
            own_things(root, &path, scope);
        }
    }
}

/// Random trees; how many exports were applied, and how many became a conflict.
fn random_trees(seed: u64, exclude: &[&str]) -> [u32; 2] {
    let scope = scope("", exclude);
    let tmp = tempfile::tempdir().unwrap();
    let mut r = Rng(0x9e37_79b9_7f4a_7c15 ^ (seed << 20));
    let (mut applied, mut conflicts) = (0, 0);
    for _ in 0..4000 {
        let old = random_dir(&mut r, 3);
        let mut new = old.clone();
        change_some(&mut r, &mut new, 3);
        let [base, target] = ["base", "target"].map(|n| tmp.path().join(n));
        write(&base, &old);
        write(&target, &new);
        if let Ok(e) = export([&base, &target], &scope) {
            own_things(&base, "", &scope);
            let changes = e.changes.changes();
            match apply(&base, changes) {
                Ok(()) => {
                    let same = leaves(&base, &scope) == leaves(&target, &scope);
                    assert!(same, "{old:?}\n{new:?}\n{changes:?}");
                    for c in changes {
                        let new_link = matches!(c, Change::PutSymlink { .. });
                        let bad = new_link && leads_outside(&base, c.path());
                        assert!(!bad, "{} leads outside: {old:?}\n{new:?}", c.path());
                    }
                    applied += 1;
                }
                Err(why) => {
                    // Something was left out in a directory that is no longer one.
                    let at = why.strip_prefix("conflict ").unwrap_or_else(|| {
                        panic!("{why}: {old:?}\n{new:?}\n{changes:?}");
                    });
                    let inside = |p: &String| p.starts_with(&format!("{at}/"));
                    let kept = leaves(&base, &scope).into_keys().find(inside);
                    assert_eq!(kept, None, "{old:?}\n{new:?}\n{changes:?}");
                    conflicts += 1;
                }
            }
        }
        fs::remove_dir_all(&base).unwrap();
        fs::remove_dir_all(&target).unwrap();
    }
    [applied, conflicts]
}

/// Not refused so often that nothing is tested.
fn check_random(seed: u64, exclude: &[&str], can_conflict: bool) {
    let [applied, conflicts] = random_trees(seed, exclude);
    assert!(applied > 600, "{applied} applied");
    assert_eq!(conflicts > 0, can_conflict, "{conflicts} conflicts");
}

#[test]
fn random_changes_make_the_target() {
    check_random(1, &[], false);
}

#[test]
fn random_changes_without_a_name_make_the_target() {
    check_random(2, &["c"], true);
}

#[test]
fn random_changes_without_some_paths_make_the_target() {
    check_random(3, &["/a/b", "/c", "/b/a/c"], true);
}

#[test]
fn random_changes_without_names_in_another_case_make_the_target() {
    check_random(4, &["B", "/a/c"], true);
}

struct Trees(tempfile::TempDir);

impl Trees {
    fn new() -> Self {
        let t = Self(tempfile::tempdir().unwrap());
        for root in t.roots() {
            fs::create_dir(root).unwrap();
        }
        t
    }

    fn roots(&self) -> [std::path::PathBuf; 2] {
        ["base", "target"].map(|n| self.0.path().join(n))
    }

    fn export(&self, scope: &ExportScope) -> Result<ExportedChanges, StoreError> {
        let [base, target] = self.roots();
        export([&base, &target], scope)
    }
}

fn put(root: &Path, path: &str, contents: &[u8]) {
    let at = root.join(path);
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    fs::write(at, contents).unwrap();
}

fn put_link(root: &Path, path: &str, to: &str) {
    let at = root.join(path);
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    symlink(to, at).unwrap();
}

fn fifo(at: &Path) {
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    assert!(Command::new("mkfifo").arg(at).status().unwrap().success());
}

#[test]
fn contents_arrive_as_they_are() {
    let t = Trees::new();
    let [base, target] = &t.roots();
    for (path, old, new) in [
        ("binary", Some(&b"\0\xff"[..]), Some(&b"\0\xfe\r\n\0"[..])),
        ("crlf", Some(b"a\r\nb\r\n"), Some(b"a\r\nc\r\n")),
        ("no-newline", Some(b"a\n"), Some(b"a")),
        ("empty", None, Some(b"")),
        ("tool", Some(b"#!"), Some(b"#!")),
        ("gone", Some(b"x"), None),
        ("same", Some(b"x"), Some(b"x")),
    ] {
        for (root, contents) in [(base, old), (target, new)] {
            if let Some(contents) = contents {
                put(root, path, contents);
            }
        }
    }
    fs::set_permissions(target.join("tool"), mode_of(true)).unwrap();
    put_link(base, "link", "same");
    put_link(target, "link", "tool");
    let all = scope("", &[]);
    let e = t.export(&all).unwrap();
    let want = ["-gone", "binary", "crlf", "empty", "link", "no-newline", "tool"];
    assert_eq!(paths(&e), want);
    let modified = |c: &Change| match c {
        Change::PutFile { modified, .. } | Change::PutSymlink { modified, .. } => *modified,
        Change::Remove { .. } => false,
    };
    let modified: Vec<bool> = e.changes.changes().iter().map(modified).collect();
    assert_eq!(modified, [false, true, true, false, true, true, true]);
    apply(base, e.changes.changes()).unwrap();
    assert_eq!(leaves(base, &all), leaves(target, &all));
}

/// Each of a file, a symlink, a directory and nested empty ones becomes each of the others.
#[test]
fn kinds_can_change() {
    let make = |root: &Path, kind: &str| match kind {
        "file" => put(root, "a", b"file"),
        "link" => put_link(root, "a", "other"),
        "dir" => put(root, "a/x/y", b"in a directory"),
        _ => fs::create_dir_all(root.join("a/b/c")).unwrap(),
    };
    let all = scope("", &[]);
    let kinds = ["file", "link", "dir", "empty"];
    for old in kinds {
        for new in kinds {
            let t = Trees::new();
            let [base, target] = &t.roots();
            make(base, old);
            make(target, new);
            let e = t.export(&all).unwrap();
            apply(base, e.changes.changes()).unwrap();
            assert_eq!(leaves(base, &all), leaves(target, &all), "{old} -> {new}");
        }
    }
    // `ExportPatch` does not say in which order to apply it.
    let t = Trees::new();
    let [base, target] = &t.roots();
    make(base, "dir");
    make(target, "link");
    let opts = ExportPatchOptions::default();
    let never = AtomicBool::new(false);
    let r = aos_store::export_patch_cancellable(base, target, &opts, &never);
    assert!(matches!(r, Err(StoreError::PatchValidation(_))));
}

/// What is outside is not opened, nor does it count.
#[test]
fn only_the_directory_is_compared() {
    let t = Trees::new();
    let [base, target] = &t.roots();
    for root in t.roots() {
        fifo(&root.join("var/cache/fifo"));
        for i in 0..50 {
            put(&root, &format!("var/cache/{i}"), b"x");
        }
        put(&root, "work/src/same", b"x");
    }
    put(target, "var/cache/0", &[0; 100_000]);
    put(base, "work/src/old", b"x");
    put(target, "work/src/new", b"y");
    put_link(target, "work/src/up", "../src/same");
    let opts = ExportPatchOptions {
        max_tree_entries: 4,
        max_tree_path_bytes: 100,
        max_patch_bytes: 10,
        ..ExportPatchOptions::default()
    };
    let small = |directory| export_with([base, target], &opts, &scope(directory, &[]));
    // A symlink out of the directory is one out of the export.
    let e = small("/work/src").unwrap_err();
    assert!(matches!(e, StoreError::PatchValidation(_)), "{e}");
    fs::remove_file(target.join("work/src/up")).unwrap();
    assert_eq!(paths(&small("/work/src").unwrap()), ["-old", "new"]);
    let e = small("/work").unwrap();
    assert_eq!(paths(&e), ["-src/old", "src/new"]);
    assert!(matches!(small("/"), Err(StoreError::PatchTooLarge { .. })));
}

#[test]
fn the_directory_is_one_wherever_it_exists() {
    let t = Trees::new();
    let [base, target] = &t.roots();
    put(base, "gone/x", b"x");
    put(target, "new/x", b"x");
    let of = |directory: &str| t.export(&scope(directory, &[]));
    assert_eq!(paths(&of("/gone").unwrap()), ["-x"]);
    assert_eq!(paths(&of("/new").unwrap()), ["x"]);
    let e = of("/none").unwrap_err();
    assert!(matches!(e, StoreError::NoSuchDirectory { .. }), "{e}");
    for (i, root) in t.roots().iter().enumerate() {
        put(root, &format!("file{i}"), b"x");
        put_link(root, &format!("link{i}"), "../base/gone");
        for other in t.roots() {
            fs::create_dir_all(other.join("dir")).unwrap();
        }
        put_link(root, &format!("dir/link{i}"), "/etc");
        for at in ["file", "link", "dir/link"] {
            for below in ["", "/x"] {
                let e = of(&format!("/{at}{i}{below}")).unwrap_err();
                assert!(matches!(e, StoreError::NotADirectory { .. }), "{e}");
            }
        }
    }
}

/// Opening a FIFO, or a name that is not UTF-8, ends an export. Not if it is left out.
#[test]
fn what_is_left_out_is_not_looked_at() {
    let t = Trees::new();
    let odd = std::ffi::OsStr::from_bytes(b"\xff");
    for root in t.roots() {
        fifo(&root.join("node_modules/fifo"));
        fs::write(root.join("node_modules").join(odd), b"").unwrap();
        fifo(&root.join("run/socket"));
        fifo(&root.join("run/lock"));
    }
    let [base, target] = &t.roots();
    put(target, "new", b"x");
    put(target, "a/node_modules/x", b"x");
    put(base, "b/node_modules", b"a file");
    let rules = ["nothing", "node_modules", "/run/socket", "/run/lock", "lock"];
    let e = t.export(&scope("", &rules)).unwrap();
    assert_eq!(paths(&e), ["new"]);
    let left_out = ["a/node_modules", "b/node_modules", "node_modules", "run/lock", "run/socket"];
    assert_eq!(e.left_out, left_out);
    assert_eq!(e.left_out_by_rule, [0, 3, 1, 1, 0]);
    for fewer in [&rules[1..3], &["/node_modules", "/run"]] {
        let r = t.export(&scope("", fewer));
        let ok = fewer.contains(&"/run");
        assert_eq!(r.is_ok(), ok, "{fewer:?}: {r:?}");
    }
    let e = t.export(&scope("", &["/run/socket", "/run/lock"]));
    assert!(matches!(e, Err(StoreError::DiffError { .. })), "{e:?}");
}

#[test]
fn everything_left_out_is_listed_and_counts() {
    let t = Trees::new();
    let [base, target] = &t.roots();
    for i in 0..300 {
        let root = [base, target][i % 2];
        put(root, &format!("{i:03}/skip/a/b"), b"x");
    }
    let e = t.export(&scope("", &["skip"])).unwrap();
    assert_eq!((e.left_out.len(), e.changes.len()), (300, 0));
    assert!(e.left_out.is_sorted());
    // The directory and what is left out in it, but not what that holds.
    let opts = |max_tree_entries| ExportPatchOptions {
        max_tree_entries,
        ..ExportPatchOptions::default()
    };
    let with = |n| export_with([base, target], &opts(n), &scope("", &["skip"]));
    assert!(with(300).is_ok());
    assert!(matches!(with(299), Err(StoreError::PatchTooLarge { .. })));
}

#[test]
fn links_to_what_is_left_out_are_refused() {
    let t = Trees::new();
    let [base, target] = &t.roots();
    put_link(base, "old", "node_modules/x");
    put_link(base, "gone", "node_modules/x");
    put_link(target, "old", "node_modules/x");
    put(target, "new", b"x");
    let rules = scope("", &["node_modules"]);
    // One that did not change, and one that is removed.
    assert_eq!(paths(&t.export(&rules).unwrap()), ["-gone", "new"]);
    put_link(target, "bin/tsc", "../node_modules/.bin/tsc");
    let e = t.export(&rules).unwrap_err().to_string();
    assert!(e.contains("bin/tsc") && e.contains("\"node_modules\""), "{e}");
    assert!(t.export(&scope("", &["node_modules", "/bin/tsc"])).is_ok());
}

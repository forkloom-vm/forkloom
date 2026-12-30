//! Frames made of layers, and who keeps which layer (R-046 design, D1, D2, D6 and section 6). What
//! needs a kernel that mounts them is tested with `agentd`.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aos_meta::{ManagedObject, ObjectKind, RecoveryHooks};
use aos_types::{FrameId, WorldId};

use super::*;
use crate::kind::SubvolHandle;
use crate::test_fault;
use crate::tree_store::{TreeStore, TreeStoreConfig, TreeStoreRecoveryHooks, copy_tree_nofollow};

struct Pool {
    dir: tempfile::TempDir,
    store: TreeStore,
}

fn open(pool: &Path) -> Result<TreeStore> {
    let mut cfg = TreeStoreConfig::new(pool);
    cfg.ballast_bytes = 4096;
    TreeStore::open_layered_for_testing(cfg)
}

fn started(pool: &Path) -> TreeStore {
    let store = open(pool).unwrap();
    store.start_layers().unwrap();
    store
}

fn pool() -> Pool {
    let dir = tempfile::Builder::new()
        .prefix("aos-store-layers-")
        .tempdir()
        .unwrap();
    let store = started(&dir.path().join("pool"));
    Pool { dir, store }
}

fn object() -> String {
    ManagedObject::new(FrameId::random(), ObjectKind::TreeSubvol).name()
}

fn import(store: &TreeStore, text: &str) -> SubvolHandle {
    let staged = store.stage_tree(&object()).unwrap();
    fs::write(staged.path().join("f"), text).unwrap();
    staged.seal().unwrap().into_parts().0
}

fn world(store: &TreeStore, base: &SubvolHandle) -> SubvolHandle {
    let name = format!("w-{}", WorldId::random());
    store.create_writable_clone(base, &name).unwrap()
}

fn checkpoint(store: &TreeStore, world: &SubvolHandle, text: &str) -> SubvolHandle {
    let staged = store.stage_checkpoint(world.path(), &object()).unwrap();
    fs::write(staged.path().join("f"), text).unwrap();
    staged.seal().unwrap().into_parts().0
}

/// Merge the layers of `frame` into one with `text`.
fn merge(store: &TreeStore, frame: &SubvolHandle, text: &str) {
    let staged = store
        .stage_merge(frame, store.frame_layers(frame).unwrap())
        .unwrap();
    fs::write(staged.path().join("f"), text).unwrap();
    staged.seal().unwrap();
}

/// The contents of `f` in every layer of the world or frame, top first.
fn contents(store: &TreeStore, path: &Path) -> Vec<String> {
    let l = store.world_layers(path).unwrap().unwrap();
    let read = |t: &String| fs::read_to_string(l.dir.join(t).join("f")).unwrap();
    l.lower.iter().map(read).collect()
}

fn names(dir: PathBuf) -> BTreeSet<String> {
    let all = entries(&dir).unwrap();
    all.iter().map(|p| file_name(p).unwrap().into()).collect()
}

fn count(store: &TreeStore, dir: &str) -> usize {
    names(store.pool_root().join(dir)).len()
}

#[test]
fn a_checkpoint_puts_a_layer_on_top_and_takes_none_away() {
    let p = pool();
    let base = import(&p.store, "base");
    let w = world(&p.store, &base);
    let first = checkpoint(&p.store, &w, "first");
    let second = checkpoint(&p.store, &w, "second");
    let child = world(&p.store, &second);
    let third = checkpoint(&p.store, &child, "third");

    assert_eq!(contents(&p.store, first.path()), ["first", "base"]);
    assert_eq!(contents(&p.store, second.path()), ["second", "base"]);
    assert_eq!(contents(&p.store, child.path()), ["second", "base"]);
    assert_eq!(
        contents(&p.store, third.path()),
        ["third", "second", "base"]
    );
    assert_eq!(count(&p.store, LAYERS_DIR), 4);
    assert_eq!(count(&p.store, STAGING_DIR), 0);
    assert_eq!(
        names(w.path().into()),
        ["root", "up", "wk"].map(String::from).into()
    );
    let hold = |h: &SubvolHandle| p.store.layered().unwrap().hold(h.path()).unwrap();
    let (one, two) = (hold(&base), hold(&first));
    assert!(one.dir().join(&one.names()[0]).join("t/f").is_file());
    assert_eq!(two.names()[1..], *one.names());
    // Neither a second object of this name, nor a snapshot of what only a worker can read.
    let name = first.name();
    assert!(matches!(
        p.store.stage_tree(name),
        Err(StoreError::AlreadyExists { .. })
    ));
    p.store.snapshot_readonly(&w, &object()).unwrap_err();
}

/// D2: a layer goes when the last frame, world or operation that uses it does.
#[test]
fn a_layer_goes_with_its_last_user() {
    let p = pool();
    let destroy = |h: &SubvolHandle| p.store.destroy_subvolume(h.path()).unwrap();
    let base = import(&p.store, "base");
    let w = world(&p.store, &base);
    let child = checkpoint(&p.store, &w, "child");
    destroy(&base);
    destroy(&base);
    destroy(&w);
    assert_eq!(contents(&p.store, child.path()), ["child", "base"]);
    assert_eq!(count(&p.store, LAYERS_DIR), 2);

    let held = p.store.layered().unwrap().hold(child.path()).unwrap();
    destroy(&child);
    let gone = p.store.create_writable_clone(&child, "w-x").unwrap_err();
    assert!(matches!(gone, StoreError::NotFound { .. }), "{gone}");
    assert_eq!(count(&p.store, LAYERS_DIR), 2);
    drop(held);
    assert_eq!(count(&p.store, LAYERS_DIR), 0);
    // The frames, the world and the layers.
    assert_eq!(count(&p.store, TRASH_DIR), 5);
}

#[test]
fn a_tree_that_is_not_finished_leaves_nothing_but_trash() {
    let p = pool();
    let w = world(&p.store, &import(&p.store, "base"));
    let name = object();
    let staged = p.store.stage_checkpoint(w.path(), &name).unwrap();
    fs::write(staged.path().join("f"), "half").unwrap();
    // The world may go meanwhile.
    p.store.destroy_subvolume(w.path()).unwrap();
    drop(staged);
    assert_eq!(count(&p.store, STAGING_DIR), 0);
    assert_eq!(count(&p.store, TRASH_DIR), 2);
    assert_eq!(count(&p.store, LAYERS_DIR), 1);
    // Its name is free again.
    drop(p.store.stage_tree(&name).unwrap());
}

/// Section 6: nothing is swept before `start_layers`; afterwards only what is in use is left, to
/// which frames in quarantine belong.
#[test]
fn the_next_start_sweeps_what_nobody_uses() {
    let p = pool();
    let root = p.store.pool_root().to_path_buf();
    let base = import(&p.store, "base");
    let w = world(&p.store, &base);
    let kept = checkpoint(&p.store, &w, "kept");
    let orphan = checkpoint(&p.store, &w, "orphan");
    let epoch = root.join(QUARANTINE_DIR).join("epoch-1");
    fs::create_dir(&epoch).unwrap();
    let quarantined = epoch.join(orphan.name());
    TreeStoreRecoveryHooks::new(p.store.clone())
        .quarantine_object(orphan.path(), &quarantined)
        .unwrap();
    drop(p.store.layered().unwrap().hold(&quarantined).unwrap());
    // As a kill leaves them.
    std::mem::forget(p.store.stage_tree(&object()).unwrap());
    fs::create_dir_all(root.join(LAYERS_DIR).join("l-unused").join(TREE_DIR)).unwrap();
    fs::create_dir(root.join(format!("{PROBE_PREFIX}1"))).unwrap();

    let store = open(&root).unwrap();
    assert_eq!(count(&store, STAGING_DIR), 1);
    assert_eq!(count(&store, LAYERS_DIR), 4);
    assert_eq!(count(&store, TRASH_DIR), 0);
    // Recovery does this for worlds of the run before.
    store.destroy_subvolume(w.path()).unwrap();
    store.start_layers().unwrap();
    assert_eq!(count(&store, STAGING_DIR), 0);
    assert_eq!(count(&store, LAYERS_DIR), 3);
    assert_eq!(count(&store, TRASH_DIR), 4);
    assert!(!names(root).iter().any(|n| n.starts_with(PROBE_PREFIX)));

    store.destroy_subvolume(base.path()).unwrap();
    assert_eq!(contents(&store, kept.path()), ["kept", "base"]);
    TreeStoreRecoveryHooks::new(store.clone())
        .purge_quarantined(&quarantined)
        .unwrap();
    assert_eq!(count(&store, LAYERS_DIR), 2);
}

/// I3: with a list that cannot be read, nobody knows which layers are unused.
#[test]
fn a_damaged_frame_keeps_every_layer_until_it_is_deleted() {
    type Damage = fn(&Path);
    let damages: [Damage; 4] = [
        |f| fs::remove_file(f.join(LIST_FILE)).unwrap(),
        |f| fs::write(f.join(LIST_FILE), "").unwrap(),
        |f| {
            let text = fs::read_to_string(f.join(LIST_FILE)).unwrap();
            let mut lines: Vec<_> = text.lines().collect();
            lines.remove(1);
            fs::write(f.join(LIST_FILE), lines.join("\n") + "\n").unwrap();
        },
        |f| {
            let text = fs::read_to_string(f.join(LIST_FILE)).unwrap();
            let layers = f.parent().unwrap().with_file_name(LAYERS_DIR);
            fs::remove_dir_all(layers.join(text.lines().nth(1).unwrap())).unwrap();
        },
    ];
    for (i, damage) in damages.into_iter().enumerate() {
        let p = pool();
        let good = import(&p.store, "good");
        let bad = checkpoint(&p.store, &world(&p.store, &good), "bad");
        damage(bad.path());

        let layers = names(p.store.pool_root().join(LAYERS_DIR));
        let store = started(p.store.pool_root());
        let refused = store.create_writable_clone(&bad, "w-bad").unwrap_err();
        assert!(refused.to_string().contains("damaged"), "{i}: {refused}");
        let w = world(&store, &good);
        let next = checkpoint(&store, &w, "next");
        for h in [&w, &next, &good] {
            store.destroy_subvolume(h.path()).unwrap();
        }
        let left = names(store.pool_root().join(LAYERS_DIR));
        assert!(left.is_superset(&layers), "{i}: {left:?}");
        assert_eq!(left.len(), layers.len() + 1, "{i}");
        store.destroy_subvolume(bad.path()).unwrap();

        let store = started(store.pool_root());
        assert_eq!(count(&store, LAYERS_DIR), 0, "{i}");
    }
}

/// The pool as it was after each change on disk that `f` made.
fn copies_at_every_step(p: &Pool, f: impl FnOnce()) -> Vec<PathBuf> {
    let copies = Rc::new(RefCell::new(Vec::new()));
    let (c, dir) = (copies.clone(), p.dir.path().to_path_buf());
    let root = p.store.pool_root().to_path_buf();
    test_fault::on_step(Some(Box::new(move || {
        let to = dir.join(format!("at-{}", c.borrow().len()));
        copy_tree_nofollow(&root, &to).unwrap();
        c.borrow_mut().push(to);
    })));
    f();
    test_fault::on_step(None);
    copies.take()
}

/// I1 and I4: whatever moment `agentd` is killed at, a frame is there with all of its layers or not
/// at all, and the next start leaves no layer that nobody uses.
#[test]
fn killed_at_any_step_a_frame_is_whole_or_absent() {
    let p = pool();
    let mut made = None;
    let copies = copies_at_every_step(&p, || {
        let base = import(&p.store, "base");
        let w = world(&p.store, &base);
        let child = checkpoint(&p.store, &w, "child");
        p.store.destroy_subvolume(w.path()).unwrap();
        p.store.destroy_subvolume(base.path()).unwrap();
        p.store.destroy_subvolume(child.path()).unwrap();
        made = Some((base, child));
    });
    let (base, child) = made.unwrap();

    let mut seen = BTreeSet::new();
    assert!(copies.len() > 15, "{}", copies.len());
    for (i, copy) in copies.iter().enumerate() {
        let store = open(copy).unwrap();
        for w in entries(&store.worlds_dir()).unwrap() {
            store.destroy_subvolume(&w).unwrap();
        }
        store.start_layers().unwrap();
        let mut used = BTreeSet::new();
        let mut frames = Vec::new();
        for (h, expected) in [(&base, &["base"][..]), (&child, &["child", "base"])] {
            let path = store.objects_dir().join(h.name());
            if path.exists() {
                assert_eq!(contents(&store, &path), expected, "step {i}");
                let held = store.layered().unwrap().hold(&path).unwrap();
                used.extend(held.names().iter().cloned());
                frames.push(expected.len());
            }
        }
        assert_eq!(names(store.pool_root().join(LAYERS_DIR)), used, "step {i}");
        assert_eq!(count(&store, STAGING_DIR), 0, "step {i}");
        seen.insert(frames);
    }
    let all: [&[usize]; 4] = [&[], &[1], &[1, 2], &[2]];
    assert_eq!(seen, all.map(<[usize]>::to_vec).into());
}

/// D9: worlds and frames that have the old layers keep them, and the merged frame is as good as any.
#[test]
fn a_merged_frame_has_one_layer_and_takes_none_from_others() {
    let p = pool();
    let base = import(&p.store, "base");
    let w = world(&p.store, &base);
    let frame = checkpoint(&p.store, &w, "child");
    let above = world(&p.store, &frame);
    let read = p.store.frame_layers(&frame).unwrap();
    p.store.destroy_subvolume(w.path()).unwrap();
    p.store.destroy_subvolume(base.path()).unwrap();
    merge(&p.store, &frame, "merged");
    assert_eq!(contents(&p.store, frame.path()), ["merged"]);
    assert_eq!(contents(&p.store, above.path()), ["child", "base"]);
    assert_eq!(count(&p.store, STAGING_DIR), 0);
    let next = checkpoint(&p.store, &world(&p.store, &frame), "next");
    assert_eq!(contents(&p.store, next.path()), ["next", "merged"]);
    let old = checkpoint(&p.store, &above, "old");
    assert_eq!(contents(&p.store, old.path()), ["old", "child", "base"]);
    for h in [&above, &old] {
        p.store.destroy_subvolume(h.path()).unwrap();
    }
    // Somebody reads it still.
    assert_eq!(count(&p.store, LAYERS_DIR), 4);
    drop(read);
    assert_eq!(count(&p.store, LAYERS_DIR), 2);
    let store = started(p.store.pool_root());
    assert_eq!(contents(&store, frame.path()), ["merged"]);

    // Given up, it has changed nothing.
    let layers = store.frame_layers(&next).unwrap();
    drop(store.stage_merge(&next, layers).unwrap());
    assert_eq!(contents(&store, next.path()), ["next", "merged"]);
    assert_eq!(count(&store, STAGING_DIR), 0);
}

/// N13: a frame that is deleted while its layers are merged leaves nothing.
#[test]
fn a_frame_deleted_during_its_merge_is_gone() {
    let p = pool();
    let frame = checkpoint(&p.store, &world(&p.store, &import(&p.store, "a")), "b");
    let layers = p.store.frame_layers(&frame).unwrap();
    let staged = p.store.stage_merge(&frame, layers).unwrap();
    p.store.destroy_subvolume(frame.path()).unwrap();
    let before = count(&p.store, LAYERS_DIR);
    staged.seal().unwrap();
    assert!(!frame.path().exists());
    assert_eq!((before, count(&p.store, LAYERS_DIR)), (2, 1));
    assert_eq!(count(&p.store, STAGING_DIR), 0);
}

/// D9: at whatever moment `agentd` is killed, the frame has either the old layers or the new one.
#[test]
fn killed_at_any_step_of_a_merge_the_frame_is_whole() {
    let p = pool();
    let frame = checkpoint(&p.store, &world(&p.store, &import(&p.store, "a")), "b");
    let copies = copies_at_every_step(&p, || merge(&p.store, &frame, "merged"));
    // Until the list is replaced, that itself, and the old layers' way to the trash.
    let mut seen = Vec::new();
    for (i, copy) in copies.iter().enumerate() {
        let store = open(copy).unwrap();
        for w in entries(&store.worlds_dir()).unwrap() {
            store.destroy_subvolume(&w).unwrap();
        }
        store.start_layers().unwrap();
        for f in entries(&store.objects_dir()).unwrap() {
            if file_name(&f) != Some(frame.name()) {
                store.destroy_subvolume(&f).unwrap();
            }
        }
        let text = contents(&store, &store.objects_dir().join(frame.name()));
        assert_eq!(count(&store, LAYERS_DIR), text.len(), "step {i}");
        assert_eq!(count(&store, STAGING_DIR), 0, "step {i}");
        seen.push(text);
    }
    seen.dedup();
    assert_eq!(seen, [vec!["b", "a"], vec!["merged"]]);
}

/// I2 and I5: nobody finds a frame whose layers are gone already.
#[test]
fn worlds_and_reads_race_with_deletes() {
    let p = pool();
    let store = &p.store;
    let done = &AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    for frame in entries(&store.objects_dir()).unwrap() {
                        let Ok(held) = store.layered().unwrap().hold(&frame) else {
                            continue;
                        };
                        let name = format!("w-{}", WorldId::random());
                        let base = SubvolHandle::new(frame, String::new(), None, true);
                        let made = store.create_writable_clone(&base, &name);
                        for l in held.names() {
                            let f = store
                                .pool_root()
                                .join(LAYERS_DIR)
                                .join(tree_of(l))
                                .join("f");
                            assert!(f.is_file(), "{l}");
                        }
                        if let Ok(w) = made {
                            drop(held);
                            let text = contents(store, w.path());
                            assert_eq!(text.last().unwrap(), "base");
                            store.destroy_subvolume(w.path()).unwrap();
                        }
                    }
                }
            });
        }
        for _ in 0..40 {
            let base = import(store, "base");
            let w = world(store, &base);
            let child = checkpoint(store, &w, "child");
            merge(store, &child, "base");
            for h in [&base, &w, &child] {
                store.destroy_subvolume(h.path()).unwrap();
            }
        }
        done.store(true, Ordering::Relaxed);
    });
    assert_eq!(count(store, LAYERS_DIR), 0);
    assert_eq!(store.layered().unwrap().lock().users.len(), 0);
}

#[test]
fn trash_waits_for_somebody_who_may_delete_it() {
    let p = pool();
    let l = p.store.layered().unwrap();
    let seen = l.wait_for_trash(0, Duration::ZERO);
    let base = import(&p.store, "base");
    let w = world(&p.store, &base);
    p.store.destroy_subvolume(w.path()).unwrap();
    let seen = l.wait_for_trash(seen, Duration::from_secs(60));
    p.store.destroy_subvolume(base.path()).unwrap();
    // The frame, which held nothing but its list, and not the world and the layer.
    let left = l.trashed().unwrap();
    assert_eq!(left.len(), 3);
    let deleted = left.iter().filter(|t| l.delete_empty(t).unwrap());
    assert_eq!(deleted.count(), 1);
    assert_eq!(l.trashed().unwrap().len(), 2);
    assert!(l.wait_for_trash(seen, Duration::from_secs(60)) > seen);
}

/// Whatever counts a destroyed world is told when its files are gone, not when it is out of the way.
#[test]
fn what_is_kept_for_a_world_goes_with_its_files() {
    let p = pool();
    let base = import(&p.store, "base");
    let layered = p.store.layered().unwrap();
    let destroy = || {
        let w = world(&p.store, &base);
        fs::write(w.path().join("up/f"), "x").unwrap();
        let kept = Arc::new(());
        p.store
            .destroy_world(w.path(), Some(Box::new(kept.clone())))
            .unwrap();
        kept
    };
    let is_kept = |k: &Arc<()>| Arc::strong_count(k) == 2;
    let delete = || {
        for t in layered.trashed().unwrap() {
            assert!(!layered.delete_empty(&t).unwrap(), "it has files");
            for d in ["up", "wk", "root"] {
                fs::remove_dir_all(t.join(d)).unwrap();
            }
            assert!(layered.delete_empty(&t).unwrap());
        }
    };
    let one = destroy();
    assert!(is_kept(&one));
    delete();
    assert!(!is_kept(&one));

    // There was no space to move it out of the way.
    test_fault::fail_unlinks_with_enospc(1);
    let two = destroy();
    assert!(is_kept(&two) && layered.trashed().unwrap().is_empty());
    layered.trash_waiting();
    assert!(is_kept(&two));
    delete();
    assert!(!is_kept(&two));

    // Nothing to delete.
    let none = Arc::new(());
    let gone = p.store.pool_root().join("worlds/w-gone");
    p.store
        .destroy_world(&gone, Some(Box::new(none.clone())))
        .unwrap();
    assert!(!is_kept(&none));
}

#[test]
fn a_frame_has_64_layers_at_most() {
    let p = pool();
    let mut top = import(&p.store, "0");
    for n in 2..=MAX_LAYERS {
        let w = world(&p.store, &top);
        top = checkpoint(&p.store, &w, "");
        assert_eq!(
            p.store
                .world_layers(top.path())
                .unwrap()
                .unwrap()
                .lower
                .len(),
            n
        );
    }
    let w = world(&p.store, &top);
    let staged = p.store.stage_checkpoint(w.path(), &object()).unwrap();
    staged.seal().unwrap_err();
    assert_eq!(count(&p.store, LAYERS_DIR), MAX_LAYERS);
    assert_eq!(count(&p.store, STAGING_DIR), 0);
    started(p.store.pool_root());
    assert_eq!(count(&p.store, LAYERS_DIR), MAX_LAYERS);
}

/// D8: an owner who makes and deletes worlds for ever does not use up the project numbers, of which
/// there are four in this build.
#[cfg(target_os = "linux")]
#[test]
fn a_deleted_world_gives_its_project_number_back() {
    let run = |cmd: &str, args: &[&str]| {
        let out = std::process::Command::new(cmd).args(args).output().unwrap();
        assert!(out.status.success(), "{cmd} {args:?}: {out:?}");
        out.stdout
    };
    if run("id", &["-u"]) != b"0\n" {
        eprintln!("skipping project number test: needs root");
        return;
    }
    struct Mounted(PathBuf);
    impl Drop for Mounted {
        fn drop(&mut self) {
            let _ = std::process::Command::new("umount").arg(&self.0).status();
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let (img, pool) = (dir.path().join("img"), dir.path().join("pool"));
    let file = fs::File::create(&img).unwrap();
    file.set_len(64 << 20).unwrap();
    fs::create_dir(&pool).unwrap();
    let [i, p] = [&img, &pool].map(|p| p.to_str().unwrap());
    let quota = ["-q", "-O", "quota,project", "-E", "quotatype=prjquota", i];
    run("mkfs.ext4", &quota);
    run("mount", &["-o", "loop,prjquota", i, p]);
    let mounted = Mounted(pool.clone());

    let store = TreeStore::open(TreeStoreConfig::new(&pool)).unwrap();
    store.start_layers().unwrap();
    let layered = store.layered().unwrap();
    let base = import(&store, "base");
    let delete = |w: &SubvolHandle| {
        store.destroy_subvolume(w.path()).unwrap();
        for old in layered.trashed().unwrap() {
            for dir in [UPPER_DIR, WORK_DIR, MOUNT_DIR] {
                fs::remove_dir_all(old.join(dir)).unwrap();
            }
            assert!(layered.delete_empty(&old).unwrap());
        }
    };
    for _ in 0..10 {
        delete(&world(&store, &base));
    }
    let worlds: Vec<_> = (0..4).map(|_| world(&store, &base)).collect();
    let e = store.create_writable_clone(&base, "w-5").unwrap_err();
    assert!(e.to_string().contains("in use"), "{e}");
    delete(&worlds[2]);
    world(&store, &base);
    drop(store);
    drop(mounted);
}

/// D7: each kind of pool leaves the other's alone.
#[test]
fn a_pool_of_the_other_kind_is_refused_untouched() {
    let p = pool();
    let layers = p.store.pool_root();
    let plain = p.dir.path().join("plain");
    let other = TreeStore::open(TreeStoreConfig::for_testing(&plain)).unwrap();
    // Without anything in it a pool has no kind.
    drop(open(&plain).unwrap());
    fs::remove_dir(plain.join(LAYERS_DIR)).unwrap();
    drop(other.stage_tree(&object()).unwrap().seal().unwrap());
    let before = names(plain.clone());
    let refused = open(&plain).unwrap_err();
    assert!(
        matches!(refused, StoreError::OtherLayout { .. }),
        "{refused}"
    );
    assert_eq!(names(plain), before);
    let refused = TreeStore::open(TreeStoreConfig::for_testing(layers)).unwrap_err();
    assert!(
        matches!(refused, StoreError::OtherLayout { .. }),
        "{refused}"
    );
    assert!(!p.store.ballast_path().exists());
}

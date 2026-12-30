//! Merging the layers of a frame that has as many as one can have (R-046 design, D9).

use std::sync::mpsc;

use agentd::backend::{MergeResult, TreeBackend, TreeStoreBackend};
use agentd::error::BackendError;
use agentd::layers::Merges;
use agentd::unpack::UnpackSettings;
use aos_meta::{ManagedObject, ObjectKind};
use aos_sandbox::unpack_worker::UnpackWorkerConfig;
use aos_store::layered::MAX_LAYERS;
use aos_store::{SubvolHandle, TreeStore, TreeStoreConfig};
use aos_types::{FrameId, WorldId};
use sha2::{Digest, Sha256};

use super::layers::{
    Cgroups, MANY_FILES, assert_only, destroy, exec, is_frozen, names, pids, terminate,
};
use super::*;

/// The layers of `frame`, top first.
fn list(h: &E2eHarness, frame: &str) -> Vec<String> {
    let path = h.pool_dir.join(format!("objects/f-{frame}-subvol/layers"));
    let text = fs::read_to_string(path).unwrap();
    let layers = text.lines().filter(|l| l.starts_with("l-"));
    layers.map(str::to_owned).collect()
}

/// Everything in a world but what every step wrote. `/` is as old as the world, and directories made of several layers have no
/// count of their links.
const LISTING: &str = "cd /; /bin/busybox find . -xdev ! -path . ! -path './proc*' ! -path './dev*' \
    ! -path './tmp*' ! -name app.txt -exec /bin/busybox stat -c '%n %F %a %u %g %Y' {} + \
    | /bin/busybox sort; /bin/busybox find . -xdev -type f -links +1 | /bin/busybox sort; /bin/busybox find . -xdev -type f ! -path './proc*' ! -path './dev*' \
    ! -path './tmp*' ! -name app.txt -exec /bin/busybox md5sum {} + | /bin/busybox sort -k 2";

/// Checkpoints of checkpoints go on for ever, and nothing changes when their layers are merged.
fn a_chain_of_checkpoints_has_no_end(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    let mut frames = vec![base.clone()];
    let mut listing = String::new();
    for n in 2..=MAX_LAYERS {
        let w = create_world(&aos, &h, frames.last().unwrap(), "600000");
        let more = match n {
            5 => "mkdir -p /workspace/d/e; echo 5 > /workspace/d/e/f; echo 5 > /workspace/x",
            20 => {
                "rm -r /workspace/d; rm /workspace/x; mkdir /workspace/d; echo 20 > /workspace/d/g"
            }
            40 => "ln /workspace/d/g /workspace/h; ln -s h /workspace/i; chmod 4711 /workspace/h",
            _ => ":",
        };
        exec(
            &aos,
            &h,
            &w,
            &format!("echo {n} >> /workspace/app.txt; {more}"),
        );
        if n == MAX_LAYERS {
            listing = exec(&aos, &h, &w, LISTING);
        }
        frames.push(checkpoint_as(&aos, &h, &w.0, &w.1, "durable"));
        destroy(&aos, &h, &w);
    }
    let (last, below) = (&frames[MAX_LAYERS - 1], &frames[MAX_LAYERS - 2]);
    assert_eq!(list(&h, last).len(), MAX_LAYERS);
    let old = patch(&aos, &h, last, &base).unwrap();
    assert_only(&h, MAX_LAYERS, 0, "before");
    assert_eq!(names(&h, "layers").len(), MAX_LAYERS);

    let running = create_world(&aos, &h, below, "600000");
    let w = create_world(&aos, &h, last, "600000");
    assert_eq!(list(&h, last).len(), 1);
    // The other frames need all of the layers below, and so does a world.
    assert_only(&h, MAX_LAYERS, 2, "merged");
    assert_eq!(names(&h, "layers").len(), MAX_LAYERS);
    assert_eq!(exec(&aos, &h, &w, LISTING), listing);
    let lines = "/bin/busybox wc -l < /workspace/app.txt";
    assert_eq!(exec(&aos, &h, &w, lines), MAX_LAYERS.to_string());
    assert_eq!(patch(&aos, &h, last, &base).unwrap(), old);

    exec(
        &aos,
        &h,
        &w,
        "echo more >> /workspace/app.txt; rm /workspace/i",
    );
    let next = checkpoint_as(&aos, &h, &w.0, &w.1, "durable");
    assert_eq!(list(&h, &next).len(), 2);
    let entries = |to: &str| patch(&aos, &h, to, last).unwrap()["entries"].clone();
    assert_eq!(entries(&next).as_array().unwrap().len(), 2);
    let read = exec(&aos, &h, &running, lines);
    assert_eq!(read, (MAX_LAYERS - 1).to_string());
    checkpoint_as(&aos, &h, &running.0, &running.1, "durable");
    for w in [&w, &running] {
        destroy(&aos, &h, w);
    }

    h.start_agentd(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")));
    let w = create_world(&aos, &h, &next, "600000");
    assert_eq!(exec(&aos, &h, &w, lines), (MAX_LAYERS + 1).to_string());
    assert_only(&h, MAX_LAYERS + 2, 1, "after a restart");
}

#[test]
fn live_a_chain_of_checkpoints_on_xfs_has_no_end() {
    a_chain_of_checkpoints_has_no_end("xfs");
}

#[test]
fn live_a_chain_of_checkpoints_on_ext4_has_no_end() {
    a_chain_of_checkpoints_has_no_end("ext4");
}

/// Give `frame` as many layers as it can have, without waiting for as many checkpoints: the others
/// are empty. `agentd` must not be running.
pub(super) fn deepen(h: &E2eHarness, frame: &str) {
    let mut layers = list(h, frame);
    for _ in layers.len()..MAX_LAYERS {
        let layer = format!("l-{}", WorldId::random());
        let dir = h.pool_dir.join("layers").join(&layer);
        fs::create_dir_all(dir.join("t")).unwrap();
        layers.insert(1, layer);
    }
    let body = format!("forkloom-layers 1\n{}\n", layers.join("\n"));
    let sum: String = (Sha256::digest(&body).iter())
        .map(|b| format!("{b:02x}"))
        .collect();
    let path = h.pool_dir.join(format!("objects/f-{frame}-subvol/layers"));
    fs::write(path, format!("{body}sha256 {sum}\n")).unwrap();
}

/// Stop the worker that merges, somewhere in the middle.
pub(super) fn hold_merge(h: &E2eHarness) -> Thaw {
    let mut found = Vec::new();
    wait_until("a merge", 60, || {
        found = Cgroups::below(&h.cgroup_root, "u-");
        !found.is_empty() && names(h, "staging").iter().any(|n| n.starts_with("merge-"))
    });
    let worker = found.remove(0);
    let thaw = Thaw(worker.join("cgroup.freeze"));
    fs::write(&thaw.0, "1").unwrap();
    wait_until("the worker frozen", 5, || is_frozen(&worker));
    assert!(!pids(&worker).is_empty(), "too late");
    thaw
}

fn spawn_create(aos: &Path, h: &E2eHarness, base: &str, ttl_ms: &str) -> Child {
    let args = ["--owner", "e2e", "--json", "world", "create"];
    let mut cmd = Command::new(aos);
    cmd.arg("--socket").arg(&h.sock_path).args(args);
    cmd.args(["--base", base, "--lease-ttl-ms", ttl_ms]);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.spawn().unwrap()
}

/// Who wants the frame waits, together with others and however long it takes; nobody else does.
#[test]
fn live_a_merge_holds_up_only_those_who_want_it() {
    let Some(mut h) = E2eHarness::with_pool("xfs") else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let (aos, base) = start_with_base_frame(&mut h);
    let w = create_world(&aos, &h, &base, "600000");
    exec(&aos, &h, &w, MANY_FILES);
    let frames = [(); 3].map(|()| checkpoint_as(&aos, &h, &w.0, &w.1, "durable"));
    destroy(&aos, &h, &w);
    h.stop_agentd();
    for f in &frames {
        deepen(&h, f);
    }
    h.start_agentd(&agentd);
    assert_only(&h, 4, 0, "deep");
    let whole = |h: &E2eHarness, w: &(String, String)| {
        exec(&aos, h, w, "ls /workspace/many/0/0 /workspace/many/29/999")
    };

    // The lease would be over before the merge is.
    let mut gone = spawn_create(&aos, &h, &frames[0], "3000");
    let thaw = hold_merge(&h);
    let waits = spawn_create(&aos, &h, &frames[0], "3000");
    let other = create_world(&aos, &h, &base, "600000");
    exec(&aos, &h, &other, "echo x > /workspace/new");
    let frame = checkpoint_as(&aos, &h, &other.0, &other.1, "durable");
    destroy(&aos, &h, &other);
    assert!(gone.try_wait().unwrap().is_none());
    gone.kill().unwrap();
    gone.wait().unwrap();
    std::thread::sleep(Duration::from_secs(4));
    // They read the old layers.
    let patches = [(); 2].map(|()| spawn_patch(&aos, &h, &frames[1], &frames[0]));
    drop(thaw);
    for p in patches {
        assert_eq!(patch_result(p).unwrap()["entries"], serde_json::json!([]));
    }
    let out = waits.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let w = json_of(&String::from_utf8_lossy(&out.stdout));
    let id = w["world_id"].as_str().unwrap().to_owned();
    let w = (id, w["fencing_token"].to_string());
    whole(&h, &w);
    destroy(&aos, &h, &w);
    assert_eq!(list(&h, &frames[0]).len(), 1);
    assert_only(&h, 5, 0, "merged once");

    // Deleted meanwhile, it is not there, and nor is what was made of it.
    let layers = names(&h, "layers").len();
    let create = spawn_create(&aos, &h, &frames[1], "600000");
    let thaw = hold_merge(&h);
    let (ok, _, err) = run_aos(&aos, &h.sock_path, &["frame", "delete", &frames[1]]);
    assert!(ok, "{err}");
    drop(thaw);
    let out = create.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains(&frames[1]), "{err}");
    assert_only(&h, 4, 0, "deleted");
    // Its own, and those that were made for it alone.
    assert_eq!(names(&h, "layers").len(), layers - (MAX_LAYERS - 1));

    // Whoever stops `agentd` does not wait either.
    let create = spawn_create(&aos, &h, &frames[2], "600000");
    let thaw = hold_merge(&h);
    let took = terminate(&mut h);
    assert!(took < Duration::from_secs(10), "{took:?}");
    drop(thaw);
    assert!(!create.wait_with_output().unwrap().status.success());
    assert_eq!(list(&h, &frames[2]).len(), MAX_LAYERS);
    h.start_agentd(&agentd);
    assert_only(&h, 4, 0, "stopped");
    for f in [&frames[2], &frame] {
        let w = create_world(&aos, &h, f, "600000");
        if f != &frame {
            whole(&h, &w);
        }
        destroy(&aos, &h, &w);
    }
}

fn result_of(mut merge: MergeResult) -> Result<(), BackendError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let ended = runtime.block_on(merge.wait_for(Option::is_some)).unwrap();
    ended.clone().unwrap()
}

/// Without `agentd`: what its limits are, and who is next.
#[test]
fn live_merges_end_in_time_and_owners_take_turns() {
    let Some(h) = E2eHarness::with_pool("xfs") else {
        return;
    };
    let store = TreeStore::open(TreeStoreConfig::new(&h.pool_dir)).unwrap();
    store.start_layers().unwrap();
    let object = || ManagedObject::new(FrameId::random(), ObjectKind::TreeSubvol).name();
    let staged = store.stage_tree(&object()).unwrap();
    for i in 0..30_000 {
        let dir = staged.path().join((i / 1000).to_string());
        if i % 1000 == 0 {
            fs::create_dir(&dir).unwrap();
        }
        fs::write(dir.join(i.to_string()), "").unwrap();
    }
    let base = staged.seal().unwrap().into_parts().0;
    let above = |frame: &SubvolHandle| {
        let name = format!("w-{}", WorldId::random());
        let w = store.create_writable_clone(frame, &name).unwrap();
        let top = store.stage_checkpoint(w.path(), &object()).unwrap();
        fs::write(top.path().join("top"), name).unwrap();
        store.destroy_subvolume(w.path()).unwrap();
        top.seal().unwrap().into_parts().0
    };
    let below = (2..MAX_LAYERS).fold(base, |frame, _| above(&frame));
    let [a1, a2, a3, b1] = [(); 4].map(|()| above(&below));
    let depth = |f: &SubvolHandle| store.frame_layers(f).unwrap().names().len();

    let backend = |timeout, reserve| {
        let worker = UnpackWorkerConfig {
            worker_bin: unpack_support::worker_bin(),
            cgroup_root: h.cgroup_root.clone(),
            epoch: 1,
            memory_max: 128 << 20,
            memory_total: None,
            spawn_timeout: Duration::from_secs(5),
        };
        let timeout = Duration::from_secs(timeout);
        TreeStoreBackend::new(store.clone())
            .with_disk_limits(reserve, 1 << 30)
            .with_merges(Merges::new(UnpackSettings { worker, timeout }))
    };
    let quick = backend(2, 10);
    assert!(quick.merge_layers(below.path(), "a").unwrap().is_none());
    let late = quick.merge_layers(a1.path(), "a").unwrap().unwrap();
    let thaw = hold_merge(&h);
    let e = result_of(late).unwrap_err();
    assert!(matches!(e, BackendError::DeadlineExceeded(_)), "{e}");
    assert!(e.to_string().contains("64 layers"), "{e}");
    drop(thaw);

    // Merging may not take what is reserved for checkpoints.
    let filler = h.pool_dir.join("filler");
    run_ok(Command::new("fallocate").args(["-l", "1G"]).arg(&filler));
    let full = backend(60, 60).merge_layers(a1.path(), "a").unwrap();
    let e = result_of(full.unwrap()).unwrap_err();
    assert!(matches!(e, BackendError::ResourceExhausted(_)), "{e}");
    fs::remove_file(filler).unwrap();
    assert_eq!(depth(&a1), MAX_LAYERS);
    wait_until("nothing half done", 5, || names(&h, "staging").is_empty());

    let backend = backend(60, 10);
    let ask = |f: &SubvolHandle, owner| backend.merge_layers(f.path(), owner).unwrap().unwrap();
    let (ended, order) = mpsc::channel();
    let tell = |name: &'static str, merge: MergeResult| {
        let ended = ended.clone();
        std::thread::spawn(move || {
            result_of(merge).unwrap();
            ended.send(name).unwrap();
        });
    };
    tell("a1", ask(&a1, "a"));
    let thaw = hold_merge(&h);
    // Nobody waits for this one.
    drop(ask(&a3, "a"));
    tell("a2", ask(&a2, "a"));
    tell("b1", ask(&b1, "b"));
    tell("a1 again", ask(&a1, "a"));
    drop(thaw);
    let next = || order.recv_timeout(Duration::from_secs(60)).unwrap();
    let mut first = [next(), next()];
    first.sort_unstable();
    assert_eq!(first, ["a1", "a1 again"]);
    assert_eq!([next(), next()], ["b1", "a2"]);
    assert_eq!([&a1, &a2, &a3, &b1].map(depth), [1, 1, MAX_LAYERS, 1]);
    assert!(backend.merge_layers(a1.path(), "a").unwrap().is_none());
}

fn run_ok(cmd: &mut Command) {
    assert!(cmd.status().unwrap().success(), "{cmd:?}");
}

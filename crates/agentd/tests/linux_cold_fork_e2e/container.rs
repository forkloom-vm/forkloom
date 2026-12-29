//! `agentd --container-cgroup` (R-036 design §4, §6) in what a container runtime gives a
//! container: a cgroup namespace at whose root it sits, that cgroup read-only, and a `/proc` with
//! hidden parts.

use std::sync::atomic::{AtomicU32, Ordering};

use agentd::error::decode_error_detail;
use agentd::proto::frame_service_client::FrameServiceClient;
use agentd::proto::world_service_client::WorldServiceClient;
use agentd::proto::*;
use tonic::transport::Channel;

use super::owners::{checkpoint, connect, done, import, sh, socket_of, tar_msgs, world};
use super::*;

const MIB: u64 = 1 << 20;

/// A container's cgroup, on the host.
pub(super) struct Pod(pub(super) PathBuf);

impl Pod {
    pub(super) fn new(memory_max: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        for dir in ["/sys/fs/cgroup", "/sys/fs/cgroup/forkloom.slice"] {
            fs::write(
                Path::new(dir).join("cgroup.subtree_control"),
                "+memory +pids +cpu",
            )
            .unwrap();
        }
        let dir = PathBuf::from(format!(
            "/sys/fs/cgroup/forkloom.slice/pod-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("memory.max"), memory_max).unwrap();
        fs::write(dir.join("memory.swap.max"), "0").unwrap();
        // As the kubelet has it. What systemd then does to a container is not to be seen here:
        // deploy/k8s/50-forkloom.conf.
        fs::write(dir.join("memory.oom.group"), "1").unwrap();
        Self(dir)
    }

    /// Runs the command after it in this cgroup; with `namespace` as in a container.
    /// (In WSL 2 worlds start even if `agentd` does not mount a whole `/proc`. On a node they do
    /// not.)
    pub(super) fn wrapper(&self, namespace: bool) -> Vec<String> {
        const SETUP: &str = r#"
            umount /sys/fs/cgroup && mount -t cgroup2 cgroup2 /sys/fs/cgroup &&
            mount -o remount,bind,ro,nosuid,nodev,noexec /sys/fs/cgroup &&
            mount --bind /dev/null /proc/kcore &&
            exec "$@""#;
        let procs = self.0.join("cgroup.procs");
        let join = format!("echo $$ > {} && exec \"$@\"", procs.display());
        let mut all = vec!["sh", "-c", &join, "sh"];
        if namespace {
            all.extend(["unshare", "--cgroup", "--mount", "sh", "-c", SETUP, "sh"]);
        }
        all.into_iter().map(str::to_owned).collect()
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.0.join(file)).unwrap()
    }
}

impl Drop for Pod {
    fn drop(&mut self) {
        thaw_cgroup_tree(&self.0);
        let _ = aos_sandbox::cgroup_wait::kill_cgroup_and_wait(&self.0, Duration::from_secs(10));
        let _ = aos_sandbox::cgroup_wait::remove_cgroup_tree(&self.0);
    }
}

fn no_memory(e: &tonic::Status) {
    let code = decode_error_detail(e).unwrap().code();
    assert_eq!(code, ErrorCode::ResourceExhausted, "{e:?}");
    assert!(e.message().contains("no memory for another"), "{e:?}");
}

#[allow(clippy::result_large_err)] // `tonic::Status`
async fn create(c: &Channel, base: &str) -> Result<(), tonic::Status> {
    let req = CreateWorldRequest {
        base_frame_id: base.into(),
        ..Default::default()
    };
    WorldServiceClient::new(c.clone())
        .create_world(req)
        .await
        .map(drop)
}

#[allow(clippy::result_large_err)]
async fn try_import(c: &Channel, tar: &[u8]) -> Result<(), tonic::Status> {
    FrameServiceClient::new(c.clone())
        .import_tar(tokio_stream::iter(tar_msgs(tar)))
        .await
        .map(drop)
}

/// Room for `agentd` and two worlds.
#[tokio::test(flavor = "multi_thread")]
async fn live_a_container_shares_its_memory_out() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let pod = Pod::new(&((768 + h.layer_workers_mib()) * MIB).to_string());
    h.agentd_wrapper = pod.wrapper(true);
    h.in_container = true;
    h.world_memory_max_mib = "256";
    let file = h.base_dir.join("owners.json");
    fs::write(&file, r#"{"owners":["alice","bob"]}"#).unwrap();
    #[rustfmt::skip]
    let args = [
        "--container-cgroup", "--agentd-memory-reserve-mib", "256",
        "--unpack-memory-max-mib", "256", "--materialize-memory-max-mib", "256",
        "--owners-file", file.to_str().unwrap(),
    ];
    h.start_agentd_with(&PathBuf::from(env!("CARGO_BIN_EXE_agentd")), &args);

    let pid = h.daemon.as_ref().unwrap().id().to_string();
    assert_eq!(pod.read("init/cgroup.procs").trim(), pid);
    assert_eq!(pod.read("cgroup.procs"), "");
    let total = (512 * MIB).to_string();
    assert_eq!(pod.read("forkloom/memory.max").trim(), total);
    assert_eq!(pod.read("forkloom/memory.swap.max").trim(), "0");

    let tar = fs::read(prepare_clean_rootfs_tar(&h.base_dir)).unwrap();
    let alice = connect(socket_of(&h, "alice")).await;
    let bob = connect(socket_of(&h, "bob")).await;
    let (of_a, of_b) = (
        import(&alice, tar.clone()).await,
        import(&bob, tar.clone()).await,
    );
    let a = world(&alice, &of_a).await;
    // The world has a `/proc` of its own and sees nothing of the container.
    let run = h.sock_path.parent().unwrap().display();
    let inside = format!(
        "B=/bin/busybox; for p in {run} /run/forkloom-proc /sys/fs/cgroup/init; do ! $B test -e $p || exit 1; done
         $B grep -q Name /proc/self/status || exit 2
         ! $B grep -q forkloom-proc /proc/self/mountinfo || exit 3
         ! $B grep -l agentd /proc/[0-9]*/comm || exit 4"
    );
    done(&alice, sh(&a, &inside)).await;
    // An import needs the place of a world too, and gives it back.
    try_import(&alice, &tar).await.unwrap();
    let b = world(&bob, &of_b).await;
    no_memory(&create(&alice, &of_a).await.unwrap_err());
    no_memory(&try_import(&alice, &tar).await.unwrap_err());

    // One world takes all it can get. The other one does not notice.
    let hold = "echo $$ > /pid; /bin/busybox head -c 50000000 /dev/zero > /dev/shm/held; exec /bin/busybox sleep 600";
    let hold = ExecRequest {
        detached: true,
        ..sh(&b, hold)
    };
    start(&bob, hold).await;
    let held = "until [ $(/bin/busybox stat -c %s /dev/shm/held) = 50000000 ]; do /bin/busybox sleep 0.1; done
                kill -0 $(/bin/busybox cat /pid)";
    done(&bob, sh(&b, held)).await;
    let all = "/bin/busybox awk 'BEGIN { s = \"x\"; while (1) s = s s }'";
    let mut events = WorldServiceClient::new(alice.clone())
        .exec(sh(&a, all))
        .await
        .unwrap()
        .into_inner();
    match events.message().await.unwrap().unwrap().event {
        Some(exec_event::Event::Result(r)) => assert_eq!(r.signal, 9, "{r:?}"),
        other => panic!("{other:?}"),
    }
    done(&bob, sh(&b, held)).await;
    assert_eq!(pod.read("init/cgroup.procs").trim(), pid);
    let oom = |file: &str| {
        let events = pod.read(file);
        let n = events.lines().find_map(|l| l.strip_prefix("oom_kill "));
        n.unwrap().parse::<u64>().unwrap()
    };
    assert_eq!(oom("init/memory.events"), 0);
    assert_eq!(oom("memory.events.local"), 0);
    assert_eq!(oom("forkloom/memory.events.local"), 0);

    // Worlds use all there is for them. To save one and to delete another there is still enough.
    let stat = pod.read("forkloom/memory.stat");
    let of = |name: &str| {
        let line = stat.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        line.trim().parse::<u64>().unwrap()
    };
    let held = of("anon ") + of("shmem ") + of("kernel ") + MIB;
    fs::write(pod.0.join("forkloom/memory.max"), held.to_string()).unwrap();
    checkpoint(&bob, &b).await;
    WorldServiceClient::new(alice.clone())
        .destroy_world(DestroyWorldRequest {
            world_id: a.world_id,
            fencing_token: a.fencing_token,
            ..Default::default()
        })
        .await
        .unwrap();
    wait_until("the world's files deleted", 20, || {
        dir_entries(&h.pool_dir.join("trash")).is_empty()
    });
    fs::write(pod.0.join("forkloom/memory.max"), total).unwrap();
    try_import(&alice, &tar).await.unwrap();
    create(&alice, &of_a).await.unwrap();
    no_memory(&create(&bob, &of_b).await.unwrap_err());
}

/// The start of a detached command.
async fn start(c: &Channel, req: ExecRequest) {
    let mut events = WorldServiceClient::new(c.clone())
        .exec(req)
        .await
        .unwrap()
        .into_inner();
    while events.message().await.unwrap().is_some() {}
}

/// Every check comes before every change.
#[test]
fn live_agentd_changes_nothing_where_it_is_in_no_container() {
    let Some(h) = E2eHarness::new() else {
        return;
    };
    let agentd = env!("CARGO_BIN_EXE_agentd");
    let empty = dir_entries(&h.pool_dir);
    let refused = |memory_max: &str, namespace: bool, args: &[&str], why: &str| {
        let pod = Pod::new(memory_max);
        let mut wrapper = pod.wrapper(namespace);
        let compare = r#"
            # Without the pools of other tests.
            mounts() { grep -v /phase1-e2e-test/ /proc/self/mountinfo; }
            a=$(mounts); "$@"; r=$?
            [ "$a" = "$(mounts)" ] || echo "mounts changed" >&2
            exit $r"#;
        wrapper.extend(["sh", "-c", compare, "sh", agentd].map(str::to_owned));
        let out = Command::new(&wrapper[0])
            .args(&wrapper[1..])
            .args(["--backend", "production", "--container-cgroup"])
            .arg("--socket")
            .arg(&h.sock_path)
            .arg("--meta-dir")
            .arg(&h.meta_dir)
            .arg("--pool-dir")
            .arg(&h.pool_dir)
            .arg("--host-lock")
            .arg(h.host_lock())
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(stderr.contains(why), "expected {why:?}: {stderr}");
        assert!(!stderr.contains("mounts changed"), "{stderr}");
        assert!(!pod.0.join("init").exists() && !pod.0.join("forkloom").exists());
        assert_eq!(dir_entries(&h.pool_dir), empty);
        assert!(!h.host_lock().exists());
    };
    let plenty = (8192 * MIB).to_string();
    refused(&plenty, false, &[], "not at the root of a cgroup namespace");
    refused("max", true, &[], "no memory limit");
    let workers = h.layer_workers_mib();
    let kept = match workers {
        0 => String::new(),
        n => format!(", {n} MiB for copying and deleting layers"),
    };
    refused(
        &((3071 + workers) * MIB).to_string(),
        true,
        &[],
        &format!(
            "{} MiB of memory are too little: 1024 MiB are kept for agentd{kept}, and one world \
             or worker may use 2048 MiB",
            3071 + workers
        ),
    );
    let unlimited = ["--world-memory-max-mib", "0"];
    refused(&plenty, true, &unlimited, "needs a memory limit for worlds");
    for other in ["--cgroup-root", "--guest-kernel"] {
        refused(&plenty, true, &[other, "/x"], "cannot be used with");
    }
}

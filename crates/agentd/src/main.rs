//! `agentd` binary entrypoint: opens `MetaEngine::open_and_recover` and serves `forkloom.v1`
//! gRPC strictly over a `0600` Unix Domain Socket.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use aos_gw::AuditStore;
use aos_meta::{FsArtifactBackend, MetaConfig, MetaEngine, RecoveryHooks, SystemClock};
use aos_sandbox::{
    GuestAgentSource, ResourceLimits, DEFAULT_CGROUP_SLICE_ROOT, DEFAULT_DEV_TMPFS_AGENT_PATH,
    DEFAULT_FC_JAIL_ROOT,
};
use aos_store::quota::{DEFAULT_WORLD_DISK_BYTES, MIN_WORLD_DISK_BYTES};
use aos_store::{TreeStore, TreeStoreConfig};
use aos_types::BootId;
use clap::{Parser, ValueEnum};

use agentd::backend::{
    InMemorySandboxBackend, LocalDevTreeBackend, NamespaceSandboxBackend, NamespaceSandboxConfig,
    ProductionRecoveryHooks, SandboxBackend, TreeBackend, TreeStoreBackend,
    DEFAULT_STALE_KILL_TIMEOUT,
};
#[cfg(target_os = "linux")]
use agentd::container::Container;
#[cfg(target_os = "linux")]
use agentd::egress::{Egress, EgressSettings};
use agentd::host_lock::{acquire_host_lock, DEFAULT_HOST_LOCK_PATH};
#[cfg(target_os = "linux")]
use agentd::layers::{Copies, MERGE_TIMEOUT, Merges, delete_in_background};
#[cfg(target_os = "linux")]
use agentd::owners::{self, OwnersFile, RELOAD_INTERVAL};
use agentd::materialize::{
    default_mkfs_bin, MaterializeSettings, DEFAULT_MATERIALIZE_TIMEOUT, DEFAULT_MAX_DISK_SIZE_MIB,
};
use aos_sandbox::firecracker::{
    DEFAULT_FC_HANDSHAKE_TIMEOUT, DEFAULT_FC_SNAPSHOT_TIMEOUT, FirecrackerConfig, InspectorConfig, NetConfig,
};
#[cfg(target_os = "linux")]
use aos_sandbox::layers::probe_layers;
use aos_sandbox::materialize_worker::MaterializeConfig;
#[cfg(target_os = "linux")]
use agentd::service::VolatileResources;
#[cfg(target_os = "linux")]
use agentd::service::limits::DEFAULT_MAX_WORLDS_PER_OWNER;
use agentd::service::{
    AgentdService, DEFAULT_MAX_CONCURRENT_INSPECTIONS, DEFAULT_MAX_CONCURRENT_TAR_IMPORTS,
};
use agentd::space::DEFAULT_RESERVE_PERCENT;
#[cfg(target_os = "linux")]
use agentd::space::pool_is_full;
use agentd::unpack::UnpackSettings;
use aos_sandbox::unpack_worker::{on_cgroup2, UnpackWorkerConfig};
use agentd::transport::{serve_uds, DEFAULT_SOCKET_PATH};

/// How often expired world leases are looked for (pure memory unless one is due).
const LEASE_REAP_INTERVAL: Duration = Duration::from_secs(1);
/// How long the end of the process waits for work that no longer has a client.
const BLOCKING_GRACE: Duration = Duration::from_secs(5);
/// How often expired pins, deferred deletions, quarantine and old records are collected.
const GC_INTERVAL: Duration = Duration::from_secs(30);
/// How long an unpack worker may take from `clone3` to `execve`.
const UNPACK_SPAWN_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a materialize worker may take from `clone3` to `execve`.
const MATERIALIZE_SPAWN_TIMEOUT: Duration = Duration::from_secs(10);
/// `memory.max` of a worker that copies the layer of a world, or merges those of a frame.
#[cfg(target_os = "linux")]
const COPY_WORKER_MEMORY: u64 = 128 << 20;
/// `memory.max` of the worker that deletes trees of layers, and how long it may take for one.
#[cfg(target_os = "linux")]
const DELETE_WORKER_MEMORY: u64 = 64 << 20;
#[cfg(target_os = "linux")]
const DELETE_TIMEOUT: Duration = Duration::from_secs(3600);
/// How long a reaped materialize worker's cgroup may take to empty.
const MATERIALIZE_REAP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BackendMode {
    /// Local directory + in-memory sandbox backend (cross-platform tests & development).
    Dev,
    /// Production Linux Btrfs `TreeStore` + hardened `NamespaceDriver` (`clone3` + `seccomp-bpf`).
    Production,
}

#[derive(Parser, Debug)]
#[command(
    name = "agentd",
    version,
    about = "Forkloom control-plane daemon (gRPC over Unix Domain Sockets only)"
)]
struct Cli {
    /// Unix Domain Socket path (created with 0600 permissions inside a 0700 directory).
    #[arg(long, env = "FORKLOOM_SOCKET", default_value = DEFAULT_SOCKET_PATH)]
    socket: PathBuf,
    /// JSON file `{"owners": ["team-a"]}`, read again every 5 seconds. Each owner gets a socket of
    /// its own, `owners/<owner>/agentd.sock` next to `--socket`, through which requests act for
    /// that owner only. Reaching the socket takes access to its directory: mount it, read-only,
    /// into that owner's containers and nobody else's.
    #[cfg(target_os = "linux")]
    #[arg(long)]
    owners_file: Option<PathBuf>,
    /// Running worlds of one owner of `--owners-file` (`0` = as many as fit). Those made through
    /// the admin socket are not counted.
    #[cfg(target_os = "linux")]
    #[arg(long, default_value_t = DEFAULT_MAX_WORLDS_PER_OWNER)]
    max_worlds_per_owner: usize,
    /// Execution & storage backend mode (`dev` or `production`).
    #[arg(long, value_enum, env = "FORKLOOM_BACKEND", default_value_t = BackendMode::Dev)]
    backend: BackendMode,
    /// Metadata directory holding `forkloom.redb` (MUST be ext4/XFS outside Btrfs pool).
    #[arg(long, default_value = "/var/lib/forkloom/meta")]
    meta_dir: PathBuf,
    /// Storage pool root (`POOL_UUID`, `objects/`, `worlds/`, `quarantine/`, `ballast`, `.lock`).
    #[arg(long, default_value = "/var/lib/forkloom/pool")]
    pool_dir: PathBuf,
    /// Quota-limited tmpfs directory for volatile memory objects.
    #[arg(long, default_value = "/var/lib/forkloom/volatile")]
    tmpfs_dir: PathBuf,
    /// Allow `meta_dir` and `pool_dir` on the same filesystem (development/testing ONLY).
    #[arg(long, default_value_t = false)]
    allow_same_fs: bool,
    /// Allow `TreeStore` on a non-Btrfs filesystem in `production` mode (testing ONLY).
    #[arg(long, default_value_t = false)]
    allow_non_btrfs: bool,
    /// Accept a pool on XFS or ext4 that is mounted without project quotas (`prjquota`), so that
    /// nothing limits how much of it a world fills. One can then keep all others from writing
    /// anything. With project quotas the limits hold all the same.
    #[arg(long, default_value_t = false)]
    allow_unlimited_disk: bool,
    /// Most that the changes of one world may take up on disk, in MiB, and what a world gets for
    /// which less was not asked (default 10240). It may have one file for every 16 KiB. Only for a
    /// pool on XFS or ext4 with project quotas.
    #[arg(long)]
    world_disk_max_mib: Option<u64>,
    /// Percent of the pool that new worlds and imports leave free. Checkpoints may use three
    /// quarters of that.
    #[arg(long, default_value_t = DEFAULT_RESERVE_PERCENT, value_parser = clap::value_parser!(u8).range(1..=90))]
    pool_reserve_percent: u8,
    /// On a pool on XFS or ext4: how long, in seconds, a checkpoint may keep a world frozen to copy
    /// what it changed. One that takes longer fails, and the world runs on.
    #[arg(long, default_value_t = 60)]
    checkpoint_freeze_max_seconds: u64,
    /// On a pool on XFS or ext4: how many worlds may be copied for checkpoints at once, one of each
    /// owner. The others wait. Each takes 128 MiB of memory.
    #[arg(long, default_value_t = 2)]
    max_concurrent_copies: usize,
    /// Emergency Btrfs ballast file size in MiB for `production` mode (`0` disables pre-allocation).
    #[arg(long, default_value_t = 64)]
    ballast_mib: u64,
    /// Path to `aos-guest` inside the sandbox rootfs (default `/sbin/init`), or its mount target
    /// when `--guest-agent-host-bin` is set (default `/dev/.forkloom-guest`, created in the
    /// sandbox's own `/dev` tmpfs so images need no mountpoint).
    #[arg(long)]
    guest_agent: Option<PathBuf>,
    /// Optional host static `aos-guest` binary to bind-mount read-only onto `--guest-agent`.
    #[arg(long)]
    guest_agent_host_bin: Option<PathBuf>,
    /// Host cgroup v2 slice root for `NamespaceDriver` and R2 stale-epoch cleanup.
    #[arg(long, default_value = DEFAULT_CGROUP_SLICE_ROOT)]
    cgroup_root: PathBuf,
    /// `agentd` is the first process of a container that has a cgroup v2 namespace and a memory
    /// limit: use the container's own cgroup, and share its memory out so that every world and
    /// worker can have its `memory.max`; more are refused. Needs CAP_SYS_ADMIN. FIRECRACKER worlds
    /// are not available.
    #[cfg(target_os = "linux")]
    #[arg(long, conflicts_with_all = ["cgroup_root", "no_cgroup", "guest_kernel", "fc_inspector_initrd"])]
    container_cgroup: bool,
    /// What `agentd` keeps for itself of the container's memory, in MiB.
    #[cfg(target_os = "linux")]
    #[arg(long, default_value_t = 1024, requires = "container_cgroup")]
    agentd_memory_reserve_mib: u64,
    /// Start worlds and workers even if all of them together may use more memory than the container
    /// has. Then one owner's worlds can get another's processes killed.
    #[cfg(target_os = "linux")]
    #[arg(long, requires = "container_cgroup")]
    allow_memory_overcommit: bool,
    /// Disable cgroup v2 `CLONE_INTO_CGROUP` in `production` mode (testing ONLY).
    #[arg(long, default_value_t = false)]
    no_cgroup: bool,
    /// Disable `CLONE_NEWUSER` in `production` mode (testing ONLY).
    #[arg(long, default_value_t = false)]
    no_userns: bool,
    /// Per-world memory limit in MiB for `production` mode; swap is disabled along with it
    /// (`0` = unlimited memory and swap).
    #[arg(long, default_value_t = 2048)]
    world_memory_max_mib: u64,
    /// Per-world limit on processes and threads for `production` mode (`0` = unlimited).
    #[arg(long, default_value_t = 512)]
    world_pids_max: u64,
    /// Per-world CPU limit in percent of one CPU for `production` mode (`0` = unlimited).
    #[arg(long, default_value_t = 0)]
    world_cpu_max_percent: u32,
    /// Maximum `ImportTar` streaming payload in MiB.
    #[arg(long, default_value_t = 256)]
    max_import_mib: usize,
    /// Maximum `ImportOci` archive in MiB, spooled to an anonymous file in the pool.
    #[arg(long, default_value_t = 4096)]
    max_oci_mib: u64,
    /// Maximum decompressed `ImportOci` layer bytes in MiB, per pass over the layers.
    #[arg(long, default_value_t = 8192)]
    max_oci_unpacked_mib: u64,
    /// Static `aos-unpack` worker binary that parses every `ImportTar` / `ImportOci` stream in
    /// `production` mode (default: `aos-unpack` next to the `agentd` executable).
    #[arg(long)]
    unpack_worker_bin: Option<PathBuf>,
    /// Memory limit in MiB of each unpack worker's cgroup (no swap).
    #[arg(long, default_value_t = 1024)]
    unpack_memory_max_mib: u64,
    /// Wall-clock limit in seconds on each unpack worker.
    #[arg(long, default_value_t = 3600)]
    unpack_timeout_secs: u64,
    /// How many `ImportTar` and `MaterializeBlock` requests may run at once; more are refused.
    /// Requests through owners' sockets have as many of their own, half of them per owner.
    #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_TAR_IMPORTS)]
    max_concurrent_tar_imports: usize,
    /// Host-wide lock taken in `production` mode before the pool is opened: one `agentd` per
    /// host (change it only for tests that run several instances).
    #[arg(long, default_value = DEFAULT_HOST_LOCK_PATH)]
    host_lock: PathBuf,
    /// How long R2 waits, in seconds, for a stale epoch's cgroup to empty after `cgroup.kill`;
    /// if it does not, `agentd` refuses to start.
    #[arg(long, default_value_t = DEFAULT_STALE_KILL_TIMEOUT.as_secs())]
    stale_kill_timeout_secs: u64,
    /// Firecracker jail root (a dedicated tmpfs). In `production` mode R2 unmounts and removes
    /// whatever an earlier run left there, whether or not the Firecracker driver is enabled.
    #[arg(long, default_value = DEFAULT_FC_JAIL_ROOT)]
    fc_jail_root: PathBuf,
    /// Static `mke2fs` that `MaterializeBlock` runs in its isolated worker in `production` mode
    /// (default: `mke2fs` next to the `agentd` executable).
    #[arg(long)]
    mkfs_ext4_bin: Option<PathBuf>,
    /// SHA-256 (hex) that `--mkfs-ext4-bin` must have; `MaterializeBlock` is unavailable
    /// without it.
    #[arg(long)]
    mkfs_ext4_sha256: Option<String>,
    /// Memory limit in MiB of each materialize worker's cgroup (no swap).
    #[arg(long, default_value_t = 1024)]
    materialize_memory_max_mib: u64,
    /// Wall-clock limit in seconds on each materialize worker.
    #[arg(long, default_value_t = DEFAULT_MATERIALIZE_TIMEOUT.as_secs())]
    materialize_timeout_secs: u64,
    /// Largest `MaterializeBlock.disk_size_mib` accepted.
    #[arg(long, default_value_t = DEFAULT_MAX_DISK_SIZE_MIB)]
    max_disk_size_mib: u64,
    /// `firecracker` v1.18.0 for `FIRECRACKER` worlds in `production` mode (default:
    /// `firecracker` next to the `agentd` executable).
    #[arg(long)]
    firecracker_bin: Option<PathBuf>,
    /// `jailer` v1.18.0 (default: `jailer` next to the `agentd` executable).
    #[arg(long)]
    jailer_bin: Option<PathBuf>,
    /// Guest kernel (`vmlinux`) of `FIRECRACKER` worlds; the driver is off without it.
    #[arg(long)]
    guest_kernel: Option<PathBuf>,
    /// SHA-256 (hex) that `--guest-kernel` must have; the driver is off without it.
    #[arg(long)]
    guest_kernel_sha256: Option<String>,
    /// Guest initramfs with `aos-guest` as `/init` (`guest-image/build-guest-initramfs.sh`).
    #[arg(long)]
    guest_initrd: Option<PathBuf>,
    /// SHA-256 (hex) that `--guest-initrd` must have; the driver is off without it.
    #[arg(long)]
    guest_initrd_sha256: Option<String>,
    /// Size cap in MiB of the Firecracker jail tmpfs (`--fc-jail-root`).
    #[arg(long, default_value_t = 1024)]
    fc_jail_size_mib: u64,
    /// vCPUs of every `FIRECRACKER` world.
    #[arg(long, default_value_t = 1)]
    fc_vcpus: u32,
    /// Guest memory in MiB of every `FIRECRACKER` world.
    #[arg(long, default_value_t = 512)]
    fc_mem_mib: u64,
    /// Give every `FIRECRACKER` world a network interface that reaches nothing by itself. Needs
    /// `/dev/net/tun`, nf_tables (families inet and arp), the `nft` command and a guest initramfs
    /// of this version: with an older one no world starts. Checkpoints taken with and without this
    /// option cannot be restored into each other's worlds.
    #[arg(long)]
    fc_net: bool,
    /// Added to `--fc-mem-mib` for the world cgroup's `memory.max` (Firecracker's own memory).
    #[arg(long, default_value_t = 128)]
    fc_vmm_overhead_mib: u64,
    /// How long, in seconds, a `FIRECRACKER` world may take from `InstanceStart` to the guest's
    /// first answer.
    #[arg(long, default_value_t = DEFAULT_FC_HANDSHAKE_TIMEOUT.as_secs())]
    fc_handshake_timeout_secs: u64,
    /// How long, in seconds, a `FIRECRACKER` world's `FreezeAndSync`, snapshot or snapshot load
    /// may take.
    #[arg(long, default_value_t = DEFAULT_FC_SNAPSHOT_TIMEOUT.as_secs())]
    fc_snapshot_timeout_secs: u64,
    /// Initramfs of the Inspector VM that `ExportPatch` boots for `DiskImage` frames (may be
    /// the `--guest-initrd` file); `ExportPatch` of disk images is off without it.
    #[arg(long)]
    fc_inspector_initrd: Option<PathBuf>,
    /// SHA-256 (hex) that `--fc-inspector-initrd` must have.
    #[arg(long)]
    fc_inspector_initrd_sha256: Option<String>,
    /// Guest memory in MiB of the Inspector VM.
    #[arg(long, default_value_t = 256)]
    fc_inspector_mem_mib: u64,
    /// vCPUs of the Inspector VM.
    #[arg(long, default_value_t = 1)]
    fc_inspector_vcpus: u32,
    /// How long, in seconds, one `ExportPatch` of disk images may take, boot included.
    #[arg(long, default_value_t = 600)]
    fc_inspect_timeout_secs: u64,
    /// How many Inspector VMs may run at once; more `ExportPatch` requests are refused.
    #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_INSPECTIONS)]
    max_concurrent_inspections: usize,
    /// Static `aos-gw-worker` binary that serves the egress of each `FIRECRACKER` world that has
    /// routes (default: `aos-gw-worker` next to the `agentd` executable).
    #[arg(long)]
    gateway_worker_bin: Option<PathBuf>,
    /// JSON file with the credentials and private upstreams egress routes may use, owned by root
    /// and closed to everyone else. It is read again for every `CreateWorld` with routes.
    #[arg(long)]
    gateway_config: Option<PathBuf>,
    /// Directory of the encrypted egress audit log, best on a disk of its own (default:
    /// `<meta-dir>/audit`). What an earlier run left there is deleted at the start.
    #[arg(long)]
    audit_dir: Option<PathBuf>,
    /// How long, in seconds, requests through the admin socket may go on after SIGTERM or SIGINT.
    /// Owners' sockets close at once. `agentd` ends at most 5 seconds later.
    #[arg(long, default_value_t = 10)]
    shutdown_grace_secs: u64,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // Its memory has the proxy's password and, for a time, the credentials of new worlds.
    #[cfg(target_os = "linux")]
    if let Err(e) = aos_sandbox::linux_sys::refuse_core_dumps() {
        eprintln!(
            "agentd: warning: if agentd crashes, a core dump may have credentials in it: RLIMIT_CORE cannot be 1: {e}"
        );
    }
    let runtime = tokio::runtime::Runtime::new()?;
    let served = runtime.block_on(run(cli));
    // A command that runs for an hour holds a thread for as long. Recovery takes care of its world.
    runtime.shutdown_timeout(BLOCKING_GRACE);
    served
}

/// Wait for SIGTERM or SIGINT. As the first process of a container `agentd` would ignore a SIGTERM
/// nobody waits for.
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
async fn run(mut cli: Cli) -> Result<()> {
    if cli.max_concurrent_inspections == 0 {
        return Err(anyhow!("--max-concurrent-inspections must be at least 1"));
    }
    if cli.max_concurrent_copies == 0 || cli.checkpoint_freeze_max_seconds == 0 {
        return Err(anyhow!(
            "--max-concurrent-copies and --checkpoint-freeze-max-seconds must be at least 1"
        ));
    }
    #[cfg(target_os = "linux")]
    let layers = cli.backend == BackendMode::Production
        && !cli.allow_non_btrfs
        && aos_store::layered::is_for(&cli.pool_dir)
            .map_err(|e| anyhow!("file system of {}: {e}", cli.pool_dir.display()))?;
    #[cfg(not(target_os = "linux"))]
    let layers = false;
    #[cfg(target_os = "linux")]
    if layers && (cli.no_userns || cli.guest_kernel.is_some() || cli.fc_inspector_initrd.is_some())
    {
        return Err(anyhow!(
            "{} is on XFS or ext4: --no-userns, --guest-kernel and --fc-inspector-initrd need a pool \
             on Btrfs",
            cli.pool_dir.display()
        ));
    }
    #[cfg(target_os = "linux")]
    let owners = cli.owners_file.as_deref().map(OwnersFile::load).transpose()?;
    #[cfg(target_os = "linux")]
    let in_container = cli.container_cgroup;
    #[cfg(not(target_os = "linux"))]
    let in_container = false;
    // Most that all worlds and workers may be promised.
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut memory_total = None;
    // Where the workers that copy and delete layers get their cgroups, if not in the same place.
    #[cfg(target_os = "linux")]
    let mut layer_workers = None;
    #[cfg(target_os = "linux")]
    if in_container {
        let (container, root) =
            enter_container(&mut cli, layers).map_err(|e| anyhow!("--container-cgroup: {e:#}"))?;
        layer_workers = root;
        if !cli.allow_memory_overcommit {
            memory_total = Some(container.worlds_memory());
        }
    }
    if cli.backend == BackendMode::Production && !cli.no_cgroup && !on_cgroup2(&cli.cgroup_root) {
        return Err(anyhow!(
            "{} is not on cgroup v2, which the production backend needs",
            cli.cgroup_root.display()
        ));
    }
    // Production mode: the host lock comes before anything touches the pool or the metadata
    // (lock order host, then pool; R0 and R2 run inside `open_and_recover`). Held (open) for
    // the life of the process.
    let host_lock = match cli.backend {
        BackendMode::Production => Some(
            acquire_host_lock(&cli.host_lock)
                .map_err(|e| anyhow!("host lock {}: {e}", cli.host_lock.display()))?,
        ),
        BackendMode::Dev => None,
    };

    let mut cfg = MetaConfig::new(&cli.meta_dir, &cli.pool_dir);
    cfg.allow_same_fs_for_testing = cli.allow_same_fs;

    let boot_id = current_boot_id()?;
    let audit_store = Arc::new(
        AuditStore::open(
            cli.audit_dir.clone().unwrap_or_else(|| cli.meta_dir.join("audit")),
            cli.meta_dir.join("audit-keys"),
        )
        .map_err(|e| anyhow!("AuditStore::open failed: {e}"))?,
    );

    // Why worlds can have no egress, or what runs their gateways.
    #[cfg(target_os = "linux")]
    let mut egress: std::result::Result<Arc<Egress>, String> =
        Err("the dev backend runs no egress gateways".into());
    // Why `Volatile` checkpoints are off, or what they use (R-016 design §六).
    #[cfg(target_os = "linux")]
    let mut volatile: Result<VolatileResources, String> =
        Err("the dev backend takes no Volatile checkpoints of Firecracker worlds".into());

    let (meta, summary, tree, sandbox): (
        MetaEngine,
        _,
        Arc<dyn TreeBackend>,
        Arc<dyn SandboxBackend>,
    ) = match cli.backend {
        BackendMode::Dev => {
            std::fs::create_dir_all(&cli.tmpfs_dir)?;
            let hooks: Box<dyn RecoveryHooks> = Box::new(FsArtifactBackend::new(&cli.tmpfs_dir));
            let (meta, summary) =
                MetaEngine::open_and_recover(cfg, boot_id, hooks, Arc::new(SystemClock))
                    .map_err(|e| anyhow!("MetaEngine::open_and_recover failed: {e}"))?;
            let worlds_dir = cli.pool_dir.join("worlds");
            let tree: Arc<dyn TreeBackend> = Arc::new(LocalDevTreeBackend::new(worlds_dir));
            let sandbox: Arc<dyn SandboxBackend> = Arc::new(InMemorySandboxBackend::new());
            (meta, summary, tree, sandbox)
        }
        BackendMode::Production => {
            let mut store_cfg = TreeStoreConfig::new(&cli.pool_dir)
                .with_ballast_bytes(cli.ballast_mib.saturating_mul(1024 * 1024));
            store_cfg.allow_non_btrfs_for_testing = cli.allow_non_btrfs;
            store_cfg.allow_unlimited_disk = cli.allow_unlimited_disk;
            let world_disk_max = match cli.world_disk_max_mib {
                None => DEFAULT_WORLD_DISK_BYTES,
                Some(mib) => mib.saturating_mul(1024 * 1024),
            };
            if world_disk_max < MIN_WORLD_DISK_BYTES {
                return Err(anyhow!(
                    "--world-disk-max-mib must be at least {}",
                    MIN_WORLD_DISK_BYTES >> 20
                ));
            }
            // Before that makes directories in what may only be where the pool is to be mounted.
            if cli.pool_dir.is_dir() {
                cfg.check_filesystems()?;
            }
            let store = TreeStore::open(store_cfg)
                .map_err(|e| anyhow!("TreeStore::open failed: {e}"))?;
            if !store.has_disk_limits() {
                if cli.world_disk_max_mib.is_some() {
                    return Err(anyhow!(
                        "--world-disk-max-mib needs a pool on XFS or ext4 with project quotas"
                    ));
                }
                if store.layered().is_some() {
                    eprintln!(
                        "agentd: warning: the pool has no project quotas, so one world can fill it"
                    );
                }
            }
            // A pool made of layers has none.
            let wanted = if store.layered().is_some() {
                0
            } else {
                cli.ballast_mib
            };
            let ballast = store.ballast_status().map_or(0, |b| b.actual_bytes);
            if ballast < wanted.saturating_mul(1024 * 1024) {
                eprintln!(
                    "agentd: warning: pool is too full for its {} MiB ballast; running with {} MiB until the next start",
                    cli.ballast_mib,
                    ballast / (1024 * 1024)
                );
            }
            #[cfg(target_os = "linux")]
            if store.layered().is_some() {
                match probe_layers(&cli.pool_dir) {
                    // Only a running agentd gets space back.
                    Err(e) if pool_is_full(&store) => eprintln!(
                        "agentd: warning: the pool is full, so whether worlds can run on it is not \
                         known: {e}"
                    ),
                    r => r.map_err(|e| {
                        anyhow!(
                            "worlds cannot run on the file system of {}: {e}. This takes Linux 5.19 \
                             or a distribution's kernel with idmapped layers for overlayfs, or a \
                             pool on Btrfs",
                            cli.pool_dir.display()
                        )
                    })?,
                }
            }
            // The operator-mounted tmpfs is checked before recovery, which deletes volatile
            // objects through it; a failed check disables Volatile only (R-016 design §六, D6).
            let hooks = ProductionRecoveryHooks::new(store.clone(), &cli.cgroup_root)
                .with_stale_kill_timeout(Duration::from_secs(cli.stale_kill_timeout_secs))
                .with_fc_jail_root(&cli.fc_jail_root);
            #[cfg(target_os = "linux")]
            let hooks = {
                let hooks = hooks.with_layer_workers(layer_workers.clone());
                volatile = if in_container {
                    Err("--container-cgroup is set".into())
                } else {
                    open_volatile(&cli.tmpfs_dir, &cli.cgroup_root, cli.no_cgroup)
                };
                match &volatile {
                    Ok(v) => hooks.with_volatile(v.store.clone()),
                    Err(why) => {
                        eprintln!("agentd: warning: Volatile checkpoints are unavailable: {why}");
                        hooks
                    }
                }
            };
            let hooks: Box<dyn RecoveryHooks> = Box::new(hooks);
            let (meta, summary) =
                MetaEngine::open_and_recover(cfg, boot_id, hooks, Arc::new(SystemClock))
                    .map_err(|e| anyhow!("MetaEngine::open_and_recover failed: {e}"))?;
            // Only now is it known which frames there are.
            store
                .start_layers()
                .map_err(|e| anyhow!("TreeStore::start_layers failed: {e}"))?;

            let guest_source = match cli.guest_agent_host_bin {
                Some(host_path) => GuestAgentSource::BindMountHostBinary {
                    host_path,
                    guest_mount_path: cli
                        .guest_agent
                        .unwrap_or_else(|| PathBuf::from(DEFAULT_DEV_TMPFS_AGENT_PATH)),
                },
                None => GuestAgentSource::InRootfs(
                    cli.guest_agent.unwrap_or_else(|| PathBuf::from("/sbin/init")),
                ),
            };
            let worker_bin = match cli.unpack_worker_bin {
                Some(p) => p,
                None => std::env::current_exe()?
                    .parent()
                    .map(|d| d.join("aos-unpack"))
                    .ok_or_else(|| anyhow!("agentd executable has no parent directory"))?,
            };
            let unpack = UnpackSettings {
                worker: UnpackWorkerConfig {
                    worker_bin,
                    cgroup_root: cli.cgroup_root.clone(),
                    epoch: meta.daemon_epoch().get(),
                    memory_max: cli.unpack_memory_max_mib.saturating_mul(1024 * 1024),
                    memory_total,
                    spawn_timeout: UNPACK_SPAWN_TIMEOUT,
                },
                timeout: Duration::from_secs(cli.unpack_timeout_secs),
            };
            if let Err(e) = unpack.precheck() {
                eprintln!("agentd: warning: ImportTar and ImportOci are unavailable: {e}");
            }
            #[cfg(target_os = "linux")]
            let (copies, merges) = {
                let settings = |memory_max, timeout| {
                    let mut worker = unpack.worker.clone();
                    if let Some(root) = &layer_workers {
                        worker.cgroup_root = root.clone();
                    }
                    worker.memory_max = memory_max;
                    worker.memory_total = None;
                    UnpackSettings { worker, timeout }
                };
                if let Some(layered) = store.layered() {
                    let settings = settings(DELETE_WORKER_MEMORY, DELETE_TIMEOUT);
                    delete_in_background(layered.clone(), settings)?;
                }
                let freeze_max = Duration::from_secs(cli.checkpoint_freeze_max_seconds);
                let copies = settings(COPY_WORKER_MEMORY, freeze_max);
                (
                    Copies::new(copies, cli.max_concurrent_copies),
                    Merges::new(settings(COPY_WORKER_MEMORY, MERGE_TIMEOUT)),
                )
            };
            let mkfs_bin = match cli.mkfs_ext4_bin {
                Some(p) => p,
                None => default_mkfs_bin()
                    .ok_or_else(|| anyhow!("agentd executable has no parent directory"))?,
            };
            let materialize = MaterializeSettings {
                worker: MaterializeConfig {
                    mkfs_bin,
                    cgroup_root: cli.cgroup_root.clone(),
                    epoch: meta.daemon_epoch().get(),
                    memory_max: cli.materialize_memory_max_mib.saturating_mul(1024 * 1024),
                    memory_total,
                    spawn_timeout: MATERIALIZE_SPAWN_TIMEOUT,
                    reap_timeout: MATERIALIZE_REAP_TIMEOUT,
                    kill_on_unlisted_syscall: false,
                },
                mkfs_sha256: cli.mkfs_ext4_sha256,
                timeout: Duration::from_secs(cli.materialize_timeout_secs),
            };
            if layers {
                eprintln!("agentd: warning: MaterializeBlock needs a pool on Btrfs");
            } else if let Err(e) = materialize.precheck() {
                eprintln!("agentd: warning: MaterializeBlock is unavailable: {e}");
            }

            let next_to_agentd = |name: &str| -> Result<PathBuf> {
                std::env::current_exe()?
                    .parent()
                    .map(|d| d.join(name))
                    .ok_or_else(|| anyhow!("agentd executable has no parent directory"))
            };
            let fc_cfg = FirecrackerConfig {
                firecracker_bin: match cli.firecracker_bin {
                    Some(p) => p,
                    None => next_to_agentd("firecracker")?,
                },
                jailer_bin: match cli.jailer_bin {
                    Some(p) => p,
                    None => next_to_agentd("jailer")?,
                },
                kernel: cli.guest_kernel.unwrap_or_default(),
                kernel_sha256: cli.guest_kernel_sha256,
                initrd: cli.guest_initrd.unwrap_or_default(),
                initrd_sha256: cli.guest_initrd_sha256,
                jail_root: cli.fc_jail_root.clone(),
                jail_size_mib: cli.fc_jail_size_mib,
                vcpus: cli.fc_vcpus,
                mem_mib: cli.fc_mem_mib,
                vmm_overhead_mib: cli.fc_vmm_overhead_mib,
                cgroup_root: cli.cgroup_root.clone(),
                epoch: meta.daemon_epoch(),
                handshake_timeout: Duration::from_secs(cli.fc_handshake_timeout_secs),
                snapshot_timeout: Duration::from_secs(cli.fc_snapshot_timeout_secs),
                inspector: cli.fc_inspector_initrd.map(|initrd| InspectorConfig {
                    initrd,
                    initrd_sha256: cli.fc_inspector_initrd_sha256,
                    mem_mib: cli.fc_inspector_mem_mib,
                    vcpus: cli.fc_inspector_vcpus,
                    timeout: Duration::from_secs(cli.fc_inspect_timeout_secs),
                }),
                net: cli.fc_net.then(|| NetConfig { nft: "nft".into() }),
            };

            #[cfg(target_os = "linux")]
            {
                let bin = match cli.gateway_worker_bin {
                    Some(p) => p,
                    None => next_to_agentd("aos-gw-worker")?,
                };
                let mut settings = EgressSettings::new(
                    bin,
                    cli.cgroup_root.clone(),
                    meta.daemon_epoch(),
                    &audit_store,
                );
                settings.memory_total = memory_total;
                settings.config_file = cli.gateway_config;
                settings.ready_timeout = Duration::from_secs(cli.fc_handshake_timeout_secs);
                egress = Egress::new(settings, audit_store.clone());
                if let Err(why) = &egress {
                    eprintln!("agentd: warning: egress routes are unavailable: {why}");
                }
            }

            let mut sbx_cfg = NamespaceSandboxConfig::new(meta.daemon_epoch());
            sbx_cfg.guest_agent = guest_source;
            sbx_cfg.cgroup_root = cli.cgroup_root;
            sbx_cfg.enable_cgroup = !cli.no_cgroup;
            sbx_cfg.enable_userns = !cli.no_userns;
            sbx_cfg.limits = ResourceLimits {
                memory_max_bytes: (cli.world_memory_max_mib > 0)
                    .then(|| cli.world_memory_max_mib.saturating_mul(1024 * 1024)),
                pids_max: (cli.world_pids_max > 0).then_some(cli.world_pids_max),
                cpu_max_percent: (cli.world_cpu_max_percent > 0)
                    .then_some(cli.world_cpu_max_percent),
            };
            sbx_cfg.memory_total = memory_total;

            let mut tree = TreeStoreBackend::new(store)
                .with_disk_limits(cli.pool_reserve_percent, world_disk_max)
                .with_unpack_worker(unpack)
                .with_materialize_worker(materialize);
            if in_container {
                tree = tree.with_imports_on_disk();
            }
            #[cfg(target_os = "linux")]
            {
                tree = tree.with_copies(copies).with_merges(merges);
            }
            let tree: Arc<dyn TreeBackend> = Arc::new(tree);
            let sandbox = NamespaceSandboxBackend::new(sbx_cfg);
            // After recovery: R2 has removed any jail root an earlier run left mounted.
            let sandbox = with_firecracker(sandbox, fc_cfg);
            let sandbox: Arc<dyn SandboxBackend> = Arc::new(sandbox);
            (meta, summary, tree, sandbox)
        }
    };

    eprintln!(
        "agentd: recovered backend={:?} epoch={} boot_changed={} preparing_rolled_back={} deleting_completed={} worlds_marked_lost={} orphans_quarantined={} volatile_orphans_removed={}",
        cli.backend,
        summary.new_epoch,
        summary.boot_changed,
        summary.preparing_rolled_back,
        summary.deleting_completed,
        summary.worlds_marked_lost,
        summary.orphans_quarantined,
        summary.volatile_orphans_removed,
    );
    // R-016 design §八: only root makes a directory there; R6 keeps it and says so.
    for dir in &summary.volatile_dirs_kept {
        eprintln!(
            "agentd: warning: R6 kept the directory {:?} in the Volatile tmpfs objects/",
            dir
        );
    }

    // Every world of an earlier run is `Lost` by now, and none of this run exists yet.
    match audit_store.remove_all_worlds() {
        Ok(kept) => {
            for why in kept {
                eprintln!("agentd: warning: audit cleanup kept {why}");
            }
        }
        Err(e) => eprintln!("agentd: warning: audit cleanup failed: {e}"),
    }

    let service = AgentdService::with_max_import_bytes(
        meta,
        tree,
        sandbox,
        cli.max_import_mib.saturating_mul(1024 * 1024),
    )
    .with_oci_limits(
        cli.max_oci_mib.saturating_mul(1024 * 1024),
        cli.max_oci_unpacked_mib.saturating_mul(1024 * 1024),
    )
    .with_max_concurrent_tar_imports(cli.max_concurrent_tar_imports)
    .with_max_concurrent_inspections(cli.max_concurrent_inspections)
    .with_max_disk_size_mib(cli.max_disk_size_mib);
    #[cfg(target_os = "linux")]
    let service = service
        .with_max_worlds_per_owner(cli.max_worlds_per_owner)
        .with_volatile(volatile)
        .with_egress(egress.clone());

    let reaper = service.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(LEASE_REAP_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let svc = reaper.clone();
            match tokio::task::spawn_blocking(move || svc.reap_expired_worlds()).await {
                Ok(Ok(expired)) => {
                    for wid in expired {
                        eprintln!("agentd: reaped world {wid} (lease expired)");
                    }
                }
                Ok(Err(e)) => eprintln!("agentd: lease reaper failed: {e}"),
                Err(e) => eprintln!("agentd: lease reaper panicked: {e}"),
            }
        }
    });

    let collector = service.clone();
    tokio::spawn(async move {
        let mut tick =
            tokio::time::interval_at(tokio::time::Instant::now() + GC_INTERVAL, GC_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_failures = Vec::new();
        loop {
            tick.tick().await;
            let svc = collector.clone();
            match tokio::task::spawn_blocking(move || svc.collect_garbage()).await {
                Ok(Ok(r)) => {
                    if r.pins_expired + r.frames_deleted + r.quarantine_purged > 0 {
                        eprintln!(
                            "agentd: gc pins_expired={} frames_deleted={} quarantine_purged={}",
                            r.pins_expired, r.frames_deleted, r.quarantine_purged
                        );
                    }
                    if r.failures != last_failures {
                        for f in &r.failures {
                            eprintln!("agentd: gc could not delete {f} (will retry)");
                        }
                        last_failures = r.failures;
                    }
                }
                Ok(Err(e)) => eprintln!("agentd: gc failed: {e}"),
                Err(e) => eprintln!("agentd: gc panicked: {e}"),
            }
        }
    });

    eprintln!(
        "agentd: listening on unix://{} (mode 0600, epoch {})",
        cli.socket.display(),
        service.daemon_epoch()
    );
    let grace = Duration::from_secs(cli.shutdown_grace_secs);
    let (stopping, stopped) = tokio::sync::oneshot::channel();
    let stopper = service.clone();
    let shutdown = async move {
        stop_signal().await;
        eprintln!("agentd: stopping");
        stopper.stop_copies();
        let _ = stopping.send(());
    };
    let serving = async {
        #[cfg(target_os = "linux")]
        if let Some(file) = owners {
            return owners::serve(&cli.socket, file, RELOAD_INTERVAL, service, shutdown).await;
        }
        serve_uds(&cli.socket, service, shutdown).await
    };
    let served = tokio::select! {
        r = serving => r,
        Ok(()) = async { stopped.await?; tokio::time::sleep(grace).await; anyhow::Ok(()) } => {
            eprintln!("agentd: warning: requests were cut off after {} s", grace.as_secs());
            Ok(())
        }
    };
    #[cfg(target_os = "linux")]
    if let Ok(egress) = &egress {
        egress.close();
    }
    drop(host_lock);
    served
}

/// What `--container-cgroup` asks for, and the cgroup root of the workers for layers if there are to
/// be any. Nothing is changed if it returns an error of its checks.
#[cfg(target_os = "linux")]
fn enter_container(cli: &mut Cli, layers: bool) -> Result<(Container, Option<PathBuf>)> {
    if cli.backend != BackendMode::Production {
        return Err(anyhow!("needs --backend production"));
    }
    if cli.world_memory_max_mib == 0 {
        return Err(anyhow!("needs a memory limit for worlds (--world-memory-max-mib)"));
    }
    let mib = |n: u64| n.saturating_mul(1024 * 1024);
    let largest = cli
        .world_memory_max_mib
        .max(cli.unpack_memory_max_mib)
        .max(cli.materialize_memory_max_mib);
    let layer_workers = match layers {
        // One merge at a time.
        true => (cli.max_concurrent_copies as u64 + 1) * COPY_WORKER_MEMORY + DELETE_WORKER_MEMORY,
        false => 0,
    };
    let container = Container::check(
        mib(cli.agentd_memory_reserve_mib),
        layer_workers,
        mib(largest),
    )?;
    let roots = container.enter()?;
    cli.cgroup_root = roots.worlds;
    Ok((container, roots.layer_workers))
}

/// The `Volatile` checks of R-016 design §六: `--tmpfs-dir` (checks 1–8, `VolatileStore::open`),
/// then `<cgroup_root>/volatile` (check 9).
#[cfg(target_os = "linux")]
fn open_volatile(
    tmpfs_dir: &std::path::Path,
    cgroup_root: &std::path::Path,
    no_cgroup: bool,
) -> std::result::Result<VolatileResources, String> {
    let store = aos_store::VolatileStore::open(tmpfs_dir)?;
    if no_cgroup {
        return Err("--no-cgroup is set: Volatile memory needs its own cgroup".into());
    }
    let cgroup = aos_sandbox::firecracker::prepare_volatile_cgroup(cgroup_root)
        .map_err(|e| format!("its cgroup cannot be set up: {e}"))?;
    Ok(VolatileResources {
        store,
        cgroup: Arc::new(cgroup),
    })
}

/// Enable `FIRECRACKER` worlds when the host, the pinned binaries and the guest kernel and
/// initramfs pass the driver's checks; otherwise warn and run without them.
#[cfg(target_os = "linux")]
fn with_firecracker(sandbox: NamespaceSandboxBackend, cfg: FirecrackerConfig) -> NamespaceSandboxBackend {
    if cfg.kernel.as_os_str().is_empty() || cfg.initrd.as_os_str().is_empty() {
        eprintln!(
            "agentd: warning: FIRECRACKER worlds are unavailable: --guest-kernel and --guest-initrd are not set"
        );
        return sandbox;
    }
    match aos_sandbox::firecracker::FirecrackerDriver::init(cfg) {
        Ok(driver) => {
            if let Some(why) = driver.net_error() {
                eprintln!("agentd: warning: FIRECRACKER worlds have no network: {why}");
            }
            sandbox.with_firecracker(driver)
        }
        Err(e) => {
            eprintln!("agentd: warning: FIRECRACKER worlds are unavailable: {e}");
            sandbox
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn with_firecracker(sandbox: NamespaceSandboxBackend, _cfg: FirecrackerConfig) -> NamespaceSandboxBackend {
    sandbox
}

fn current_boot_id() -> Result<BootId> {
    #[cfg(target_os = "linux")]
    {
        BootId::current().map_err(|e| anyhow!("reading host boot_id: {e}"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        BootId::parse("00000000-0000-4000-8000-000000000001")
            .map_err(|e| anyhow!("fallback dev boot_id: {e}"))
    }
}

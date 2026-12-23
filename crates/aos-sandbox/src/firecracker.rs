//! Firecracker driver (R-012 S1, design §4.4): cold-boots a World from its disk image inside
//! the jailer, with `aos-guest` as `/init` of a pinned initramfs.
//!
//! This module holds the parts that need no KVM: configuration, the pinned-version check, the
//! boot arguments, the Firecracker API's HTTP framing and the `v.sock` handshake reader.

#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::path::PathBuf;
use std::time::Duration;

use sha2::{Digest, Sha256};

/// The Firecracker and jailer release the driver is tested against (`--version` must match).
pub const FIRECRACKER_VERSION: &str = "v1.18.0";
/// Guest vsock port `aos-guest` listens on.
pub const GUEST_VSOCK_PORT: u32 = 5000;
/// Guest CID of every World (each VM has its own vsock device).
pub const GUEST_CID: u32 = 3;
/// Default wait for the guest's first `Ping` after `InstanceStart` (kernel boot included).
pub const DEFAULT_FC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default deadline of `FreezeAndSync`, `snapshot/create` and `snapshot/load` (R-014 D5).
pub const DEFAULT_FC_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(120);
/// Longest `v.sock` handshake reply line accepted, newline included.
pub const MAX_VSOCK_REPLY: usize = 64;
/// Largest Firecracker API response accepted (head and body together).
pub const MAX_API_RESPONSE: usize = 64 * 1024;

/// How the driver runs Firecracker worlds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirecrackerConfig {
    /// `firecracker` executable (`--firecracker-bin`).
    pub firecracker_bin: PathBuf,
    /// `jailer` executable (`--jailer-bin`).
    pub jailer_bin: PathBuf,
    /// Guest kernel (`--guest-kernel`).
    pub kernel: PathBuf,
    /// Expected SHA-256 (hex) of `kernel`.
    pub kernel_sha256: Option<String>,
    /// Guest initramfs with `aos-guest` as `/init` (`--guest-initrd`).
    pub initrd: PathBuf,
    /// Expected SHA-256 (hex) of `initrd`.
    pub initrd_sha256: Option<String>,
    /// Dedicated tmpfs for the jails (`--fc-jail-root`).
    pub jail_root: PathBuf,
    /// Size cap of that tmpfs in MiB (`--fc-jail-size-mib`).
    pub jail_size_mib: u64,
    /// vCPUs per World (`--fc-vcpus`).
    pub vcpus: u32,
    /// Guest memory per World in MiB (`--fc-mem-mib`).
    pub mem_mib: u64,
    /// Added to `mem_mib` for the World cgroup's `memory.max` (`--fc-vmm-overhead-mib`).
    pub vmm_overhead_mib: u64,
    /// Host cgroup v2 slice root holding `epoch-<e>`.
    pub cgroup_root: PathBuf,
    /// `agentd`'s current epoch.
    pub epoch: aos_types::EpochId,
    /// Wait for the guest's first `Ping` after `InstanceStart`, and for the reconnect,
    /// `Ping` and `PostForkReseed` after a snapshot is taken or loaded (R-014 D4).
    pub handshake_timeout: Duration,
    /// Deadline of `FreezeAndSync`, `snapshot/create` and `snapshot/load`
    /// (`--fc-snapshot-timeout-secs`, R-014 D5).
    pub snapshot_timeout: Duration,
    /// The Inspector VM of `ExportPatch` on `DiskImage` frames (R-020 design §三 5); `None`
    /// disables it.
    pub inspector: Option<InspectorConfig>,
    /// Give every World a network interface (`--fc-net`, R-030 design §4.2).
    pub net: Option<NetConfig>,
}

/// How the driver sets up the network of its worlds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetConfig {
    /// The `nft` command; a bare name is looked up in `PATH`.
    pub nft: PathBuf,
}

/// How the driver runs Inspector VMs (R-020 design §三 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectorConfig {
    /// Initramfs with `aos-guest` as `/init` (`--fc-inspector-initrd`); may be the World's.
    pub initrd: PathBuf,
    /// Expected SHA-256 (hex) of `initrd`.
    pub initrd_sha256: Option<String>,
    /// Guest memory in MiB (`--fc-inspector-mem-mib`).
    pub mem_mib: u64,
    /// vCPUs (`--fc-inspector-vcpus`).
    pub vcpus: u32,
    /// Whole-request limit: boot, handshake and the stream (`--fc-inspect-timeout-secs`).
    pub timeout: Duration,
}

/// The files of one Firecracker World in the pool: its disk and the two staging files its
/// Firecracker writes snapshots into (R-014 design §六), and its tmpfs staging file when
/// `Volatile` checkpoints are available (R-016 design §六). All are handed to the World's host
/// id while it runs and back to root when it is destroyed.
#[derive(Debug)]
pub struct WorldFiles {
    /// `worlds/w-<id>.disk.img`.
    pub disk: PathBuf,
    /// `worlds/w-<id>.mem.snap`.
    pub mem_staging: PathBuf,
    /// `worlds/w-<id>.vmstate.snap`.
    pub vmstate_staging: PathBuf,
    /// `VOL/worlds/w-<id>.mem.vsnap` in the tmpfs, opened read-write by the caller through
    /// the `VOL` root fd (`VolatileStore::open_world_staging`, R-016-N4) and bound to
    /// [`SNAPSHOT_STAGING_VMEM`]; `None` when `Volatile` checkpoints are unavailable.
    pub vmem_staging: Option<std::fs::File>,
}

/// Kernel command line of every World: serial off, the initramfs's `/init` is `aos-guest`,
/// and the arguments after `--` reach it as argv (design §4.4, N6). `net` tells it that there is
/// a network interface.
#[must_use]
pub fn boot_args(net: bool) -> String {
    format!(
        "console=ttyS0 reboot=k panic=1 pci=off rdinit=/init 8250.nr_uarts=0 -- \
         --root-device /dev/vda --vsock-port {GUEST_VSOCK_PORT}{}",
        if net { " --net" } else { "" }
    )
}

/// Kernel command line of every Inspector VM: `aos-guest --inspect` stays in the initramfs
/// (R-020 design §五 1).
#[must_use]
pub fn inspect_boot_args() -> String {
    format!(
        "console=ttyS0 reboot=k panic=1 pci=off rdinit=/init 8250.nr_uarts=0 -- \
         --inspect --vsock-port {GUEST_VSOCK_PORT}"
    )
}

/// `Ok` when `stdout` of `<bin> --version` names `product` at [`FIRECRACKER_VERSION`]
/// (`"Firecracker v1.18.0"`, `"Jailer v1.18.0"`), `Err` with what was found otherwise.
pub fn check_version_output(product: &str, stdout: &str) -> Result<(), String> {
    let first = stdout.lines().next().unwrap_or("").trim();
    if first == format!("{product} {FIRECRACKER_VERSION}") {
        Ok(())
    } else {
        Err(format!(
            "{product} {FIRECRACKER_VERSION} is required, found {first:?}"
        ))
    }
}

/// One Firecracker API request over its Unix socket.
#[must_use]
pub fn api_request(method: &str, path: &str, body: &str) -> Vec<u8> {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body.as_bytes());
    req
}

/// Read one Firecracker API response: `(status, body)`. Bounded by [`MAX_API_RESPONSE`];
/// the body is exactly `Content-Length` bytes (none if absent).
pub fn read_api_response<R: Read>(r: &mut R) -> io::Result<(u16, Vec<u8>)> {
    let bad = |msg: String| io::Error::new(io::ErrorKind::InvalidData, msg);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_API_RESPONSE {
            return Err(bad("Firecracker API response head is too long".into()));
        }
        let n = r.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Firecracker API closed before the response head ended",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| bad("Firecracker API response head is not UTF-8".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .strip_prefix("HTTP/1.1 ")
        .and_then(|s| s.get(..3))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| bad(format!("bad Firecracker API status line {status_line:?}")))?;
    let mut len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            len = v
                .trim()
                .parse()
                .map_err(|_| bad(format!("bad Content-Length {:?}", v.trim())))?;
        }
    }
    if (head_end + 4)
        .checked_add(len)
        .is_none_or(|total| total > MAX_API_RESPONSE)
    {
        return Err(bad(format!(
            "Firecracker API response body of {len} bytes is too long"
        )));
    }
    let mut body = buf.split_off(head_end + 4);
    if body.len() > len {
        return Err(bad("Firecracker API sent more than Content-Length".into()));
    }
    while body.len() < len {
        let want = (len - body.len()).min(chunk.len());
        let n = r.read(&mut chunk[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Firecracker API closed inside the response body",
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok((status, body))
}

/// Read the reply to `CONNECT <port>\n` on Firecracker's `v.sock` one byte at a time, so no
/// byte of the guest protocol that follows is consumed. It must be `OK <n>\n` within
/// [`MAX_VSOCK_REPLY`] bytes; returns the host-side port `n`.
pub fn read_vsock_reply<R: Read>(r: &mut R) -> io::Result<u32> {
    let bad = |msg: String| io::Error::new(io::ErrorKind::InvalidData, msg);
    let mut line = Vec::with_capacity(MAX_VSOCK_REPLY);
    let mut byte = [0u8; 1];
    loop {
        if line.len() == MAX_VSOCK_REPLY {
            return Err(bad(format!(
                "v.sock reply longer than {MAX_VSOCK_REPLY} bytes"
            )));
        }
        match r.read(&mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "v.sock closed before the CONNECT reply",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    std::str::from_utf8(&line)
        .ok()
        .and_then(|s| s.strip_prefix("OK "))
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| {
            bad(format!(
                "unexpected v.sock reply {:?}",
                String::from_utf8_lossy(&line)
            ))
        })
}

/// Where the World's Firecracker writes a snapshot inside its chroot (bound staging files).
pub const SNAPSHOT_STAGING_VMSTATE: &str = "/snap.vmstate";
/// See [`SNAPSHOT_STAGING_VMSTATE`].
pub const SNAPSHOT_STAGING_MEM: &str = "/snap.mem";
/// Where the World's Firecracker writes the memory of a `Volatile` snapshot: the World's
/// tmpfs staging file (R-016 design §四 step 5.2).
pub const SNAPSHOT_STAGING_VMEM: &str = "/snap.vmem";
/// Where a restoring Firecracker reads the frame's `vmstate` inside its chroot (read-only bind).
pub const RESTORE_VMSTATE: &str = "/vmstate";
/// Where a restoring Firecracker reads the frame's memory inside its chroot (read-only bind).
pub const RESTORE_MEM: &str = "/mem";

/// `PUT /network-interfaces/eth0`.
#[cfg(target_os = "linux")]
fn network_interface_body() -> serde_json::Value {
    use crate::world_net::{GUEST_MAC, MAX_GUEST_PACKETS_PER_SEC, TAP};
    serde_json::json!({
        "iface_id": "eth0",
        "host_dev_name": TAP,
        "guest_mac": GUEST_MAC,
        "tx_rate_limiter": {"ops": {"size": MAX_GUEST_PACKETS_PER_SEC, "refill_time": 1000}},
    })
}

/// What a Firecracker snapshot depends on (R-014 design §七, D3): a snapshot is restored only
/// where every field is equal. `agentd` stores it with the frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmFingerprint {
    /// [`FIRECRACKER_VERSION`].
    pub firecracker_version: String,
    /// SHA-256 (lowercase hex) of the verified guest kernel.
    pub kernel_sha256: String,
    /// SHA-256 (lowercase hex) of the verified guest initramfs.
    pub initrd_sha256: String,
    /// vCPUs per World.
    pub vcpus: u32,
    /// Guest memory per World in MiB.
    pub mem_mib: u64,
    /// [`cpu_identity_sha256`] of this host.
    pub cpu_id_sha256: String,
    /// Whether every World has a network interface. One cannot be added or removed on restore.
    pub net: bool,
}

/// The `/proc/cpuinfo` fields that make up the host CPU identity, in hashing order.
const CPU_ID_FIELDS: [&str; 5] = ["vendor_id", "cpu family", "model", "stepping", "flags"];

/// SHA-256 (lowercase hex) of the first processor's `vendor_id`, `cpu family`, `model`,
/// `stepping` and `flags` in `cpuinfo` (`/proc/cpuinfo`). Fails if any is missing or empty, so a
/// host whose identity cannot be read never matches a snapshot (R-014 N3).
pub fn cpu_identity_sha256(cpuinfo: &str) -> Result<String, String> {
    let first = cpuinfo
        .lines()
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect::<Vec<_>>();
    let mut canonical = String::new();
    for field in CPU_ID_FIELDS {
        let value = first
            .iter()
            .find(|(k, _)| *k == field)
            .map(|(_, v)| *v)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("/proc/cpuinfo has no {field:?} for the first processor"))?;
        canonical.push_str(&format!("{field}: {value}\n"));
    }
    Ok(hex(&Sha256::digest(canonical.as_bytes())))
}

/// Body of `PUT /snapshot/create`: a full snapshot into the bound staging files, the memory
/// into `mem_file_path` ([`SNAPSHOT_STAGING_MEM`] or [`SNAPSHOT_STAGING_VMEM`]).
#[must_use]
pub fn snapshot_create_body(mem_file_path: &str) -> serde_json::Value {
    serde_json::json!({
        "snapshot_type": "Full",
        "snapshot_path": SNAPSHOT_STAGING_VMSTATE,
        "mem_file_path": mem_file_path,
    })
}

/// Body of `PUT /snapshot/load`: the frame's read-only objects, resumed at once.
#[must_use]
pub fn snapshot_load_body() -> serde_json::Value {
    serde_json::json!({
        "snapshot_path": RESTORE_VMSTATE,
        "mem_backend": {"backend_type": "File", "backend_path": RESTORE_MEM},
        "resume_vm": true,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Why the Firecracker driver cannot run on this host, if it cannot: not root, not x86-64,
/// no cgroup v2, no `/dev/kvm`, `firecracker`/`jailer` not at [`FIRECRACKER_VERSION`], or
/// World sizes out of range. The kernel and initramfs digests are checked by
/// [`FirecrackerDriver::init`].
#[cfg(target_os = "linux")]
pub fn host_unavailable(cfg: &FirecrackerConfig) -> Option<String> {
    linux_impl::host_unavailable(cfg)
}

#[cfg(target_os = "linux")]
pub use linux_impl::{
    FirecrackerDriver, InspectStream, check_frame_object, prepare_volatile_cgroup,
};

/// The cgroup below `--cgroup-root` that `Volatile` checkpoint memory is charged to: the
/// helper children run there (R-016 design §七). Outside every `epoch-<n>`.
pub const VOLATILE_CGROUP: &str = "volatile";

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};

    use aos_guest::{AgentState, CodecError, GuestResponse, RESEED_ENTROPY_LEN};
    use aos_store::openat2::linux_impl::open_child_path_nofollow;
    use aos_store::{BlockStore, MAX_VMSTATE_BYTES, SnapshotSizes, SnapshotTargets, StoreError};
    use aos_types::WorldId;

    use super::*;
    use crate::cgroup_wait::{cgroup_populated, kill_cgroup_and_wait, remove_cgroup_tree};
    use crate::client::GuestRpcClient;
    use crate::config::{
        ExecOutputChunk, ExecReply, ExecRequest, FreezeOptions, FreezeReply, InspectRequest,
        PingReply, ResourceLimits, VmCheckpoint, WorldInfo,
    };
    use crate::driver::{WorldBackend, WorldHandle};
    use crate::egress::{
        EGRESS_VSOCK_PORT, EgressGuard, EgressLauncher, EgressListeners, NetListeners,
    };
    use crate::error::SandboxError;
    use crate::jail_mounts::unmount_all_at_or_below;
    use crate::linux_sys::{self, ChildExit, ChildStage, ExecPlan};
    use crate::namespace::linux_impl::{
        HostIdRange, enable_cgroup_controllers, write_cgroup_limits,
    };
    use crate::world_net;

    const CGROUP2_MOUNT: &str = "/sys/fs/cgroup";
    const HANDSHAKE_NONCE: u64 = 0x464C_4F4F_4D02;
    /// Threads of the jailer and of Firecracker (API, VMM, one per vCPU) in the World cgroup.
    const WORLD_PIDS_MAX: u64 = 64;
    /// `--resource-limit no-file` for Firecracker.
    const FIRECRACKER_NOFILE: u64 = 256;
    /// Jailer `execve` up to `api.sock`.
    const JAILER_START_TIMEOUT: Duration = Duration::from_secs(10);
    const API_TIMEOUT: Duration = Duration::from_secs(10);
    const KILL_TIMEOUT: Duration = Duration::from_secs(10);
    const EXEC_SOCKET_TIMEOUT_GRACE: Duration = Duration::from_secs(2);
    const POLL: Duration = Duration::from_millis(5);
    /// Longest wait for one `CONNECT` reply on `v.sock` during the handshake.
    const VSOCK_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
    /// Jail tmpfs space a World needs beyond the `firecracker` copy (sockets, directories).
    const JAIL_WORLD_MARGIN: u64 = 1 << 20;
    /// Connections of a guest that may wait for its gateway to accept them.
    const EGRESS_BACKLOG: i32 = 64;

    fn unavailable(why: impl Into<String>) -> SandboxError {
        SandboxError::InvalidConfig(why.into())
    }

    pub(super) fn host_unavailable(cfg: &FirecrackerConfig) -> Option<String> {
        if linux_sys::current_euid_egid().0 != 0 {
            return Some("the Firecracker driver needs a root agentd".into());
        }
        if !cfg!(target_arch = "x86_64") {
            return Some("the Firecracker driver supports x86-64 only".into());
        }
        if !Path::new(CGROUP2_MOUNT).join("cgroup.controllers").exists() {
            return Some(format!("no cgroup v2 at {CGROUP2_MOUNT}"));
        }
        if cfg.cgroup_root.strip_prefix(CGROUP2_MOUNT).is_err() {
            return Some(format!(
                "cgroup root {} is not under {CGROUP2_MOUNT}",
                cfg.cgroup_root.display()
            ));
        }
        // Firecracker's vsock is a userspace device behind `v.sock`; only KVM is needed.
        if let Err(e) = OpenOptions::new().read(true).write(true).open("/dev/kvm") {
            return Some(format!("/dev/kvm: {e}"));
        }
        for (product, bin) in [
            ("Firecracker", &cfg.firecracker_bin),
            ("Jailer", &cfg.jailer_bin),
        ] {
            let out = match Command::new(bin).arg("--version").env_clear().output() {
                Ok(o) => o,
                Err(e) => return Some(format!("{}: {e}", bin.display())),
            };
            if let Err(why) = check_version_output(product, &String::from_utf8_lossy(&out.stdout)) {
                return Some(format!("{}: {why}", bin.display()));
            }
        }
        if cfg.vcpus == 0 || cfg.mem_mib == 0 {
            return Some("--fc-vcpus and --fc-mem-mib must be at least 1".into());
        }
        if world_memory_max(cfg).is_none() {
            return Some("--fc-mem-mib plus --fc-vmm-overhead-mib is too large".into());
        }
        if let Some(i) = &cfg.inspector {
            if i.vcpus == 0 || i.mem_mib == 0 {
                return Some(
                    "--fc-inspector-vcpus and --fc-inspector-mem-mib must be at least 1".into(),
                );
            }
            if inspector_memory_max(cfg, i).is_none() {
                return Some(
                    "--fc-inspector-mem-mib plus --fc-vmm-overhead-mib is too large".into(),
                );
            }
            if i.timeout < Duration::from_secs(1) {
                return Some("--fc-inspect-timeout-secs must be at least 1".into());
            }
        }
        None
    }

    /// `memory.max` of an Inspector cgroup in bytes; `None` on overflow.
    fn inspector_memory_max(cfg: &FirecrackerConfig, i: &InspectorConfig) -> Option<u64> {
        i.mem_mib
            .checked_add(cfg.vmm_overhead_mib)?
            .checked_mul(1 << 20)
    }

    /// `memory.max` of a World cgroup in bytes; `None` on overflow (R-013-N7).
    fn world_memory_max(cfg: &FirecrackerConfig) -> Option<u64> {
        cfg.mem_mib
            .checked_add(cfg.vmm_overhead_mib)?
            .checked_mul(1 << 20)
    }

    /// Read `path` and check its SHA-256 against `want`.
    fn read_pinned(path: &Path, want: Option<&str>, flag: &str) -> Result<Vec<u8>, SandboxError> {
        let Some(want) = want else {
            return Err(unavailable(format!("{flag} must pin {}", path.display())));
        };
        let bytes = fs::read(path).map_err(|e| unavailable(format!("{}: {e}", path.display())))?;
        let got = hex(&Sha256::digest(&bytes));
        if !got.eq_ignore_ascii_case(want.trim()) {
            return Err(unavailable(format!(
                "{} has SHA-256 {got}, {flag} expects {want}",
                path.display()
            )));
        }
        Ok(bytes)
    }

    /// Runs Firecracker worlds. One per `agentd`; built after crash recovery (R2 removed any
    /// old jail root).
    #[derive(Debug)]
    pub struct FirecrackerDriver {
        cfg: FirecrackerConfig,
        /// Jail tmpfs bytes one World needs: the jailer's copy of `firecracker` plus a margin.
        world_jail_bytes: u64,
        /// What snapshots taken here depend on; an error if `/proc/cpuinfo` lacks a field, so
        /// no snapshot is taken or restored on such a host (S1 cold boots still work).
        fingerprint: Result<VmFingerprint, String>,
        /// The file under `<jail>/boot` an Inspector binds as its initramfs; `None` without
        /// an Inspector.
        inspector_initrd: Option<&'static str>,
        /// Why worlds have no network although [`FirecrackerConfig::net`] asks for one.
        net_error: Option<String>,
    }

    /// Verified initramfs copies under `<jail>/boot`.
    const INITRD: &str = "initrd";
    const INSPECTOR_INITRD: &str = "inspector-initrd";

    impl FirecrackerDriver {
        /// Check the host and the pinned binaries, read and verify the kernel and initramfs,
        /// mount the jail tmpfs (`MS_PRIVATE`) and copy the verified kernel and initramfs into
        /// it. Every World binds those copies read-only, so a later change to the files under
        /// `--guest-kernel`/`--guest-initrd` cannot reach a World unverified.
        pub fn init(mut cfg: FirecrackerConfig) -> Result<Self, SandboxError> {
            if let Some(why) = host_unavailable(&cfg) {
                return Err(unavailable(why));
            }
            let kernel = read_pinned(
                &cfg.kernel,
                cfg.kernel_sha256.as_deref(),
                "--guest-kernel-sha256",
            )?;
            let initrd = read_pinned(
                &cfg.initrd,
                cfg.initrd_sha256.as_deref(),
                "--guest-initrd-sha256",
            )?;

            // The digests of the bytes just verified, lowercase whatever case the pins use.
            let fingerprint = fs::read_to_string("/proc/cpuinfo")
                .map_err(|e| format!("/proc/cpuinfo: {e}"))
                .and_then(|c| cpu_identity_sha256(&c))
                .map(|cpu_id_sha256| VmFingerprint {
                    firecracker_version: FIRECRACKER_VERSION.to_owned(),
                    kernel_sha256: hex(&Sha256::digest(&kernel)),
                    initrd_sha256: hex(&Sha256::digest(&initrd)),
                    vcpus: cfg.vcpus,
                    mem_mib: cfg.mem_mib,
                    cpu_id_sha256,
                    net: false,
                });

            // The Inspector's initramfs, verified like the World's; the World's copy serves
            // both when the digests match (R-020 design §三 5).
            let inspector_initrd = match &cfg.inspector {
                None => None,
                Some(i) => {
                    let bytes = read_pinned(
                        &i.initrd,
                        i.initrd_sha256.as_deref(),
                        "--fc-inspector-initrd-sha256",
                    )?;
                    if Sha256::digest(&bytes) == Sha256::digest(&initrd) {
                        Some((INITRD, None))
                    } else {
                        Some((INSPECTOR_INITRD, Some(bytes)))
                    }
                }
            };
            let staged_inspector = inspector_initrd
                .as_ref()
                .and_then(|(_, b)| b.as_ref())
                .map_or(0, |b| b.len() as u64);

            let world_jail_bytes = fs::metadata(&cfg.firecracker_bin)?.len() + JAIL_WORLD_MARGIN;
            let need =
                kernel.len() as u64 + initrd.len() as u64 + staged_inspector + world_jail_bytes;
            if cfg.jail_size_mib.saturating_mul(1 << 20) < need {
                return Err(unavailable(format!(
                    "--fc-jail-size-mib {} cannot hold the kernel, the initramfs files and one \
                     World ({} MiB needed)",
                    cfg.jail_size_mib,
                    need.div_ceil(1 << 20)
                )));
            }

            // From here on the jail root is named as mountinfo names it, so every mount check,
            // the jailer's `--chroot-base-dir` and each World's paths agree (R-013-C1).
            fs::create_dir_all(&cfg.jail_root)?;
            cfg.jail_root = crate::jail_mounts::resolve_parent(&cfg.jail_root)?
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            let jail = &cfg.jail_root;
            let md = fs::symlink_metadata(jail)?;
            if !md.is_dir() {
                return Err(unavailable(format!(
                    "jail root {} is not a directory",
                    jail.display()
                )));
            }
            let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
            if !aos_store::btrfs::unmount_order_at_or_below(&mountinfo, jail).is_empty() {
                return Err(unavailable(format!(
                    "jail root {} is already mounted (crash recovery removes it)",
                    jail.display()
                )));
            }
            linux_sys::mount_private_tmpfs(jail, cfg.jail_size_mib).map_err(|e| {
                SandboxError::spawn("mount_jail_tmpfs", format!("{}: {e}", jail.display()))
            })?;
            let fill = || -> io::Result<()> {
                for dir in ["boot", "firecracker", "netns"] {
                    fs::create_dir(jail.join(dir))?;
                }
                let staged = inspector_initrd
                    .as_ref()
                    .and_then(|(name, b)| b.as_ref().map(|b| (*name, b)));
                for (name, bytes) in [("vmlinux", &kernel), (INITRD, &initrd)]
                    .into_iter()
                    .chain(staged)
                {
                    let path = jail.join("boot").join(name);
                    let mut f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o444)
                        .open(&path)?;
                    f.write_all(bytes)?;
                    f.set_permissions(fs::Permissions::from_mode(0o444))?;
                }
                Ok(())
            };
            if let Err(e) = fill() {
                let _ = crate::jail_mounts::remove_jail_root(jail);
                return Err(SandboxError::Io(e));
            }
            let mut driver = Self {
                cfg,
                world_jail_bytes,
                fingerprint,
                inspector_initrd: inspector_initrd.map(|(name, _)| name),
                net_error: None,
            };
            if driver.cfg.net.is_some()
                && let Err(e) = driver.try_net()
            {
                driver.net_error = Some(e.to_string());
                driver.cfg.net = None;
            }
            if let Ok(f) = &mut driver.fingerprint {
                f.net = driver.cfg.net.is_some();
            }
            Ok(driver)
        }

        /// Why worlds have no network although the configuration asks for one. The driver works
        /// without.
        pub fn net_error(&self) -> Option<&str> {
            self.net_error.as_deref()
        }

        /// Whether Worlds have a network.
        pub fn has_net(&self) -> bool {
            self.cfg.net.is_some()
        }

        /// Set up the network of a World once, with a listener, and remove it.
        fn try_net(&self) -> Result<(), SandboxError> {
            let path = self.cfg.jail_root.join("netns").join("probe");
            // The listeners are closed before the namespace is unmounted.
            let res = self.create_netns(&path, 0, &[443]).map(drop);
            res.and(remove_netns(&path))
        }

        /// A network namespace bound at `path`, with a network if worlds have one: a tap for `h`
        /// and listeners on `tls_ports`.
        fn create_netns(
            &self,
            path: &Path,
            h: u32,
            tls_ports: &[u16],
        ) -> Result<Option<NetListeners>, SandboxError> {
            if self.cfg.net.is_none() && !tls_ports.is_empty() {
                return Err(unavailable(
                    "worlds have no network on this host (--fc-net)",
                ));
            }
            create_netns_file(path)?;
            match &self.cfg.net {
                Some(net) => world_net::set_up(path, h, &net.nft, tls_ports)
                    .map_err(|e| SandboxError::spawn("world_net", e)),
                None => create_empty_netns(path).map(|()| None),
            }
        }

        /// What a snapshot taken on this host depends on (R-014 D3); an error when the host
        /// CPU identity cannot be read.
        pub fn fingerprint(&self) -> Result<VmFingerprint, SandboxError> {
            self.fingerprint.clone().map_err(|e| {
                SandboxError::InvalidConfig(format!("this host cannot take VM snapshots: {e}"))
            })
        }

        /// Bytes of guest memory of every World.
        fn mem_bytes(&self) -> u64 {
            self.cfg.mem_mib.saturating_mul(1 << 20)
        }

        /// Cold-boot World `world_id` from its disk image and wait for the guest's `Ping`.
        /// `files` are regular files in the pool, handed to the World's host uid here. Without
        /// `egress` the World reaches nothing outside itself.
        pub fn spawn(
            &self,
            world_id: WorldId,
            files: &WorldFiles,
            egress: Option<&dyn EgressLauncher>,
        ) -> Result<WorldHandle, SandboxError> {
            self.start(world_id, files, egress, None)
        }

        /// Restore World `world_id` from a snapshot frame (R-014 design §五 steps 2–7): its
        /// disk in `files` is already a copy of the frame's, `frame_mem` and `frame_vmstate`
        /// are the frame's sealed objects, opened read-only by the caller through the pool
        /// root (`BlockStore::open_frame_object`, R-015-N1). They must be root-owned `0444`
        /// regular files with one link and the snapshot sizes; they are bound read-only into
        /// the chroot. The caller has checked the frame's fingerprint against
        /// [`Self::fingerprint`]. `egress` is this World's own, whatever the snapshotted World
        /// had.
        pub fn restore(
            &self,
            world_id: WorldId,
            files: &WorldFiles,
            egress: Option<&dyn EgressLauncher>,
            frame_mem: &File,
            frame_vmstate: &File,
        ) -> Result<WorldHandle, SandboxError> {
            self.fingerprint()?;
            check_frame_object(frame_mem, "mem", self.mem_bytes(), self.mem_bytes())?;
            check_frame_object(frame_vmstate, "vmstate", 1, MAX_VMSTATE_BYTES)?;
            self.start(
                world_id,
                files,
                egress,
                Some(Restore {
                    mem: frame_mem,
                    vmstate: frame_vmstate,
                }),
            )
        }

        /// The whole-request limit of an Inspector; `None` when none is configured.
        pub fn inspect_timeout(&self) -> Option<Duration> {
            self.cfg.inspector.as_ref().map(|i| i.timeout)
        }

        /// Boot a one-shot Inspector VM over the scratch copies `base` and `target` (R-020
        /// design §四 steps 4–6): `aos-guest --inspect` with `base` as `vda` and `target` as
        /// `vdb`, no network. The copies are regular, singly linked files that root owns; they
        /// are handed to the VM's host uid here and back to root by the teardown. `id` names
        /// the VM `i-<id>` (ASCII letters, digits and `-`). Every wait ends at `deadline` or
        /// once `cancel` is set, in slices of at most 250 ms (D16). After the handshake sends
        /// `req`; the frames are read from the returned stream, which tears the VM down when
        /// finished or dropped.
        #[allow(clippy::too_many_arguments)]
        pub fn inspect(
            &self,
            id: &str,
            base: &Path,
            target: &Path,
            req: InspectRequest,
            deadline: Instant,
            cancel: Arc<AtomicBool>,
        ) -> Result<InspectStream, SandboxError> {
            let (Some(icfg), Some(initrd)) = (&self.cfg.inspector, self.inspector_initrd) else {
                return Err(unavailable("no Inspector initramfs is configured"));
            };
            if id.is_empty()
                || id.len() > 60
                || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(unavailable(format!("bad Inspector id {id:?}")));
            }
            let abort = Abort {
                deadline: Some(deadline),
                cancel: Some(cancel),
            };
            abort.check()?;
            let ids =
                HostIdRange::claim().map_err(|e| SandboxError::ResourceExhausted(e.to_string()))?;
            let h = ids.first_id();
            let name = format!("i-{id}");
            let cfg = &self.cfg;
            let mut world = WorldPaths {
                cgroup: cfg
                    .cgroup_root
                    .join(cfg.epoch.cgroup_dir_name())
                    .join(&name),
                dir: cfg.jail_root.join("firecracker").join(&name),
                netns: cfg.jail_root.join("netns").join(&name),
                disks: Vec::new(),
                staging: Vec::new(),
                vmem: None,
                disk_size: 0,
                jailer: None,
                egress: None,
            };
            let booted = self
                .boot_inspector(&mut world, &name, h, icfg, initrd, [base, target], &abort)
                .and_then(|(mut conn, device_bytes)| {
                    conn.deadline.set(Some(deadline));
                    let req_id = conn.client.send_inspect(req)?;
                    Ok((conn, req_id, device_bytes))
                });
            match booted {
                Ok((conn, req_id, device_bytes)) => Ok(InspectStream {
                    conn,
                    req_id,
                    device_bytes,
                    vm: Some((world, ids)),
                }),
                Err(e) => {
                    if world.teardown().is_err() {
                        ids.keep_reserved();
                    }
                    Err(e)
                }
            }
        }

        /// [`Self::inspect`] up to the guest's `Ready`: the VM's connection and the byte
        /// lengths of `[base, target]`, read while root still owned them.
        #[allow(clippy::too_many_arguments)]
        fn boot_inspector(
            &self,
            world: &mut WorldPaths,
            name: &str,
            h: u32,
            icfg: &InspectorConfig,
            initrd: &str,
            disks: [&Path; 2],
            abort: &Abort,
        ) -> Result<(VsockConn, (u64, u64)), SandboxError> {
            let cfg = &self.cfg;
            let avail = linux_sys::statvfs_available(&cfg.jail_root)?;
            if avail < self.world_jail_bytes {
                return Err(SandboxError::ResourceExhausted(format!(
                    "the Firecracker jail tmpfs {} has {avail} bytes free, an Inspector needs {} \
                     (--fc-jail-size-mib)",
                    cfg.jail_root.display(),
                    self.world_jail_bytes
                )));
            }
            // The copies: their sizes read while root owns them (once H does, a compromised
            // Firecracker can resize them); they bound `fsize` and are checked against what
            // the guest reports (D14).
            let mut files = Vec::with_capacity(2);
            let mut sizes = [0u64; 2];
            for (size, path) in sizes.iter_mut().zip(disks) {
                let f = open_singly_linked(path, true, "open_inspect_disk")?;
                *size = f.metadata()?.len();
                world.disks.push(path.to_path_buf());
                std::os::unix::fs::fchown(&f, Some(h), Some(h))?;
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
                files.push(f);
            }
            let boot_dir = cfg.jail_root.join("boot");
            let kernel = open_singly_linked(&boot_dir.join("vmlinux"), false, "open_boot_file")?;
            let initrd = open_singly_linked(&boot_dir.join(initrd), false, "open_boot_file")?;

            let limits = ResourceLimits {
                memory_max_bytes: Some(
                    inspector_memory_max(cfg, icfg)
                        .ok_or_else(|| unavailable("Inspector memory overflows"))?,
                ),
                pids_max: Some(WORLD_PIDS_MAX),
                cpu_max_percent: Some(icfg.vcpus.saturating_mul(100)),
            };
            let binds = vec![
                (Bind::Fd(&files[0], false), "base.img"),
                (Bind::Fd(&files[1], false), "target.img"),
                (Bind::Fd(&kernel, true), "vmlinux"),
                (Bind::Fd(&initrd, true), "initrd"),
            ];
            abort.check()?;
            self.make_cgroup_and_chroot(world, &limits, binds)?;
            drop((files, kernel, initrd));
            create_netns_file(&world.netns)?;
            create_empty_netns(&world.netns)?;
            let fsize = sizes[0]
                .max(sizes[1])
                .max(icfg.mem_mib.saturating_mul(1 << 20));
            let root_fd = self.start_jailer(world, name, h, &limits, fsize, abort)?;
            configure_and_start(
                &root_fd,
                h,
                (icfg.vcpus, icfg.mem_mib),
                &inspect_boot_args(),
                &[("base", "/base.img"), ("target", "/target.img")],
                false,
                abort,
            )?;

            let handshake_by = abort.cap(Instant::now() + cfg.handshake_timeout);
            let (conn, pong) =
                connect_guest_with(world, &root_fd, h, handshake_by, abort.cancel.as_ref())?;
            if pong.state != AgentState::Ready {
                return Err(SandboxError::HandshakeFailed(format!(
                    "expected the Inspector Ready, got {:?}",
                    pong.state
                )));
            }
            Ok((conn, (sizes[0], sizes[1])))
        }

        fn start(
            &self,
            world_id: WorldId,
            files: &WorldFiles,
            egress: Option<&dyn EgressLauncher>,
            restore: Option<Restore<'_>>,
        ) -> Result<WorldHandle, SandboxError> {
            let ids = HostIdRange::claim()?;
            let h = ids.first_id();
            let name = format!("w-{world_id}");
            let cfg = &self.cfg;
            let mut world = WorldPaths {
                cgroup: cfg
                    .cgroup_root
                    .join(cfg.epoch.cgroup_dir_name())
                    .join(&name),
                dir: cfg.jail_root.join("firecracker").join(&name),
                netns: cfg.jail_root.join("netns").join(&name),
                disks: Vec::new(),
                staging: Vec::new(),
                vmem: None,
                disk_size: 0,
                jailer: None,
                egress: None,
            };
            match self.boot(&mut world, world_id, &name, h, files, egress, restore) {
                Ok(conn) => {
                    let info = WorldInfo {
                        world_id,
                        epoch: cfg.epoch,
                        driver_name: "firecracker",
                        host_pid: None,
                        cgroup_path: Some(world.cgroup.clone()),
                        seccomp_enabled: true,
                        userns_enabled: false,
                        netns_isolated: true,
                    };
                    Ok(WorldHandle::from_backend(Box::new(
                        FirecrackerWorldBackend::new(
                            info,
                            conn,
                            world,
                            Some(ids),
                            h,
                            cfg.handshake_timeout,
                            cfg.snapshot_timeout,
                            self.mem_bytes(),
                        ),
                    )))
                }
                Err(e) => {
                    if world.teardown().is_err() {
                        ids.keep_reserved();
                    }
                    Err(e)
                }
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn boot(
            &self,
            world: &mut WorldPaths,
            world_id: WorldId,
            name: &str,
            h: u32,
            files: &WorldFiles,
            egress: Option<&dyn EgressLauncher>,
            restore: Option<Restore<'_>>,
        ) -> Result<VsockConn, SandboxError> {
            let disk = files.disk.as_path();
            let cfg = &self.cfg;
            let avail = linux_sys::statvfs_available(&cfg.jail_root)?;
            if avail < self.world_jail_bytes {
                return Err(SandboxError::ResourceExhausted(format!(
                    "the Firecracker jail tmpfs {} has {avail} bytes free, a World needs {} \
                     (--fc-jail-size-mib)",
                    cfg.jail_root.display(),
                    self.world_jail_bytes
                )));
            }
            // The disk: a regular, singly linked file, now owned by H.
            let disk_file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(disk)
                .map_err(|e| {
                    SandboxError::spawn("open_world_disk", format!("{}: {e}", disk.display()))
                })?;
            let md = disk_file.metadata()?;
            if !md.is_file() || md.nlink() != 1 {
                return Err(SandboxError::spawn(
                    "open_world_disk",
                    format!("{} is not a singly linked regular file", disk.display()),
                ));
            }
            // Read while root still owns it: once H does, a compromised Firecracker can resize
            // it, and this size bounds `fsize` and every later snapshot of the World.
            let disk_size = md.len();
            world.disks.push(disk.to_path_buf());
            world.disk_size = disk_size;
            std::os::unix::fs::fchown(&disk_file, Some(h), Some(h))?;
            disk_file.set_permissions(fs::Permissions::from_mode(0o600))?;

            // The staging files Firecracker writes snapshots into (R-014 design §六), checked
            // and handed to H like the disk.
            let mut staging = Vec::with_capacity(2);
            for path in [&files.mem_staging, &files.vmstate_staging] {
                let f = open_singly_linked(path, true, "open_staging_file")?;
                world.staging.push(path.clone());
                std::os::unix::fs::fchown(&f, Some(h), Some(h))?;
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
                staging.push(f);
            }
            // The tmpfs staging file of `Volatile` snapshots, checked and handed to H the same
            // way on the fd the caller opened (R-016 design §六). The World keeps a duplicate,
            // so its teardown hands this inode back to root without a path lookup.
            if let Some(f) = &files.vmem_staging {
                let md = f.metadata()?;
                if !md.is_file() || md.nlink() != 1 {
                    return Err(SandboxError::spawn(
                        "open_volatile_staging_file",
                        "the tmpfs staging file is not a singly linked regular file".to_owned(),
                    ));
                }
                world.vmem = Some(f.try_clone()?);
                std::os::unix::fs::fchown(f, Some(h), Some(h))?;
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
            }

            let limits = ResourceLimits {
                // Checked by `init`; never run a World without the limit.
                memory_max_bytes: Some(
                    world_memory_max(cfg).ok_or_else(|| unavailable("World memory overflows"))?,
                ),
                pids_max: Some(WORLD_PIDS_MAX),
                cpu_max_percent: Some(cfg.vcpus.saturating_mul(100)),
            };

            // A cold boot binds the verified kernel and initramfs; a restore binds the frame's
            // memory and `vmstate` read-only instead.
            let boot_dir = cfg.jail_root.join("boot");
            let mut binds = vec![
                (Bind::Fd(&disk_file, false), "disk.img"),
                (Bind::Fd(&staging[0], false), &SNAPSHOT_STAGING_MEM[1..]),
                (Bind::Fd(&staging[1], false), &SNAPSHOT_STAGING_VMSTATE[1..]),
            ];
            if let Some(f) = &files.vmem_staging {
                binds.push((Bind::Fd(f, false), &SNAPSHOT_STAGING_VMEM[1..]));
            }
            match &restore {
                None => binds.extend([
                    (Bind::Path(boot_dir.join("vmlinux")), "vmlinux"),
                    (Bind::Path(boot_dir.join("initrd")), "initrd"),
                ]),
                Some(r) => binds.extend([
                    (Bind::Fd(r.mem, true), &RESTORE_MEM[1..]),
                    (Bind::Fd(r.vmstate, true), &RESTORE_VMSTATE[1..]),
                ]),
            }
            self.make_cgroup_and_chroot(world, &limits, binds)?;
            drop((disk_file, staging));
            let tls_ports = egress.map_or(&[][..], |e| e.tls_ports());
            let net = self.create_netns(&world.netns, h, tls_ports)?;
            if let Some(egress) = egress {
                // Before the jailer: no process of H exists yet that could swap the socket.
                let vsock = egress
                    .serves_http()
                    .then(|| bind_egress_socket(&world.dir.join("root"), h))
                    .transpose()
                    .map_err(|e| SandboxError::spawn("bind_egress_socket", e))?
                    .map(Into::into);
                world.egress = Some(egress.launch(EgressListeners { vsock, net })?);
            }
            let fsize = disk_size.max(cfg.mem_mib.saturating_mul(1 << 20));
            let root_fd = self.start_jailer(world, name, h, &limits, fsize, &Abort::default())?;

            if restore.is_some() {
                api_call(
                    &root_fd,
                    h,
                    "PUT",
                    "/snapshot/load",
                    &snapshot_load_body().to_string(),
                    cfg.snapshot_timeout,
                )
                .map_err(|e| SandboxError::spawn("snapshot_load", e.to_string()))?;
                let deadline = Instant::now() + cfg.handshake_timeout;
                return reseed_guest(
                    world,
                    &root_fd,
                    h,
                    deadline,
                    true,
                    Some(world_id.to_string()),
                );
            }

            configure_and_start(
                &root_fd,
                h,
                (cfg.vcpus, cfg.mem_mib),
                &boot_args(cfg.net.is_some()),
                &[("disk", "/disk.img")],
                cfg.net.is_some(),
                &Abort::default(),
            )?;

            let deadline = Instant::now() + cfg.handshake_timeout;
            let (conn, pong) = connect_guest(world, &root_fd, h, deadline)?;
            if pong.state != AgentState::Ready {
                return Err(SandboxError::HandshakeFailed(format!(
                    "expected the guest Ready, got {:?}",
                    pong.state
                )));
            }
            Ok(conn)
        }

        /// The VM's cgroup, its limits in place before the jailer is born in it, and the
        /// chroot with `binds` mounted into it.
        fn make_cgroup_and_chroot(
            &self,
            world: &WorldPaths,
            limits: &ResourceLimits,
            binds: Vec<(Bind<'_>, &str)>,
        ) -> Result<(), SandboxError> {
            let epoch_dir = world.cgroup.parent().expect("world cgroup has a parent");
            fs::create_dir_all(epoch_dir).map_err(|e| SandboxError::cgroup(epoch_dir, e))?;
            enable_cgroup_controllers(epoch_dir, limits)?;
            fs::create_dir(&world.cgroup).map_err(|e| SandboxError::cgroup(&world.cgroup, e))?;
            write_cgroup_limits(&world.cgroup, limits)?;

            let root = world.dir.join("root");
            fs::create_dir(&world.dir)?;
            fs::create_dir(&root)?;
            for (src, target) in binds {
                let target = root.join(target);
                File::create_new(&target)?;
                match src {
                    Bind::Fd(f, readonly) => {
                        linux_sys::clone_detached_mount_fd(f.as_raw_fd(), readonly)
                    }
                    Bind::Path(src) => linux_sys::clone_detached_mount(&src, true),
                }
                .and_then(|m| linux_sys::lock_down_mount(m.as_raw_fd()).map(|()| m))
                .and_then(|m| linux_sys::attach_detached_mount(m.as_raw_fd(), &target))
                .map_err(|e| {
                    SandboxError::spawn("bind_into_chroot", format!("{}: {e}", target.display()))
                })?;
            }
            Ok(())
        }

        /// The jailer, born in the VM's cgroup, then its `api.sock`.
        /// Returns the chroot's directory fd. Every wait also ends at `abort`.
        fn start_jailer(
            &self,
            world: &mut WorldPaths,
            name: &str,
            h: u32,
            limits: &ResourceLimits,
            fsize: u64,
            abort: &Abort,
        ) -> Result<OwnedFd, SandboxError> {
            let cfg = &self.cfg;
            let root_fd = linux_sys::open_dir_nofollow_cloexec(&world.dir.join("root"))?;

            let epoch_dir = world.cgroup.parent().expect("world cgroup has a parent");
            let parent_cgroup = epoch_dir
                .strip_prefix(CGROUP2_MOUNT)
                .expect("checked by host_unavailable")
                .to_string_lossy()
                .into_owned();
            // Without swap accounting the file is absent and the jailer must not write it.
            let swap = world.cgroup.join("memory.swap.max").exists();
            let args = jailer_args(
                cfg,
                name,
                h,
                &parent_cgroup,
                limits,
                swap,
                &world.netns,
                fsize,
            );
            let plan = ExecPlan::new(&cfg.jailer_bin, &args)?;
            let cg_fd = linux_sys::open_dir_nofollow_cloexec(&world.cgroup)
                .map_err(|e| SandboxError::cgroup(&world.cgroup, e))?;
            let null = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/null")?;
            let (err_rd, err_wr) = linux_sys::create_cloexec_pipe()?;
            abort.check()?;
            let pid = linux_sys::spawn_exec_in_cgroup(
                &plan,
                cg_fd.as_raw_fd(),
                null.as_raw_fd(),
                err_wr.as_raw_fd(),
            )
            .map_err(|e| SandboxError::spawn("clone3_jailer", e))?;
            world.jailer = Some(pid);
            drop((err_wr, cg_fd, null));
            let start_by = abort.cap(Instant::now() + JAILER_START_TIMEOUT);
            let wait = start_by.saturating_duration_since(Instant::now());
            let check = || abort.check();
            let sliced = abort
                .cancel
                .is_some()
                .then_some((CANCEL_SLICE, &check as &dyn Fn() -> io::Result<()>));
            let err_buf = linux_sys::read_to_end_checked(err_rd, wait, sliced)
                .map_err(|e| SandboxError::spawn("jailer_err_pipe", e))?;
            if err_buf.len() >= 8 {
                let stage = u32::from_ne_bytes(err_buf[0..4].try_into().expect("4 bytes"));
                let errno = i32::from_ne_bytes(err_buf[4..8].try_into().expect("4 bytes"));
                return Err(SandboxError::SpawnFailed {
                    stage: ChildStage::from_u32(stage),
                    message: format!("{} (jailer)", io::Error::from_raw_os_error(errno)),
                });
            }

            // `api.sock`, reaping the jailer once it has started Firecracker.
            let deadline = abort.cap(Instant::now() + JAILER_START_TIMEOUT);
            loop {
                world.reap_jailer()?;
                if open_socket(&root_fd, "api.sock", h).is_ok() {
                    break;
                }
                abort.check()?;
                if Instant::now() >= deadline {
                    return Err(SandboxError::spawn(
                        "jailer",
                        format!("no api.sock within {JAILER_START_TIMEOUT:?}"),
                    ));
                }
                thread::sleep(POLL);
            }
            Ok(root_fd)
        }
    }

    /// Create the socket Firecracker connects to when the guest dials [`EGRESS_VSOCK_PORT`],
    /// inside the chroot `root` and owned by `h`, which alone may connect to it.
    pub(super) fn bind_egress_socket(root: &Path, h: u32) -> io::Result<UnixListener> {
        let dir = linux_sys::open_dir_nofollow_cloexec(root)?;
        // Through the directory fd: the full path may be too long for a socket address.
        let path = format!(
            "/proc/self/fd/{}/v.sock_{EGRESS_VSOCK_PORT}",
            dir.as_raw_fd()
        );
        let listener = UnixListener::bind(&path)?;
        linux_sys::set_backlog(listener.as_raw_fd(), EGRESS_BACKLOG)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        std::os::unix::fs::lchown(&path, Some(h), Some(h))?;
        Ok(listener)
    }

    /// Configure a cold boot through the API and start the VM: `(vcpus, mem_mib)`, the
    /// kernel and initramfs bound at `/vmlinux` and `/initrd`, `drives` as `(id, path in the
    /// chroot)` in guest order (`vda`, `vdb`, ...), all writable (ext4 replays its journal even
    /// on a read-only mount), the vsock, the entropy device and, with `net`, the network
    /// interface.
    fn configure_and_start(
        root_fd: &OwnedFd,
        h: u32,
        (vcpus, mem_mib): (u32, u64),
        boot_args: &str,
        drives: &[(&str, &str)],
        net: bool,
        abort: &Abort,
    ) -> Result<(), SandboxError> {
        let api = |method: &str, path: &str, body: serde_json::Value| -> Result<(), SandboxError> {
            api_call_with(
                root_fd,
                h,
                method,
                path,
                &body.to_string(),
                API_TIMEOUT,
                abort,
            )
            .map_err(|e| SandboxError::spawn("firecracker_api", format!("{method} {path}: {e}")))
        };
        api(
            "PUT",
            "/machine-config",
            serde_json::json!({"vcpu_count": vcpus, "mem_size_mib": mem_mib}),
        )?;
        api(
            "PUT",
            "/boot-source",
            serde_json::json!({
                "kernel_image_path": "/vmlinux",
                "initrd_path": "/initrd",
                "boot_args": boot_args,
            }),
        )?;
        for (id, path) in drives {
            api(
                "PUT",
                &format!("/drives/{id}"),
                serde_json::json!({
                    "drive_id": id,
                    "path_on_host": path,
                    "is_root_device": false,
                    "is_read_only": false,
                }),
            )?;
        }
        api(
            "PUT",
            "/vsock",
            serde_json::json!({"guest_cid": GUEST_CID, "uds_path": "/v.sock"}),
        )?;
        api("PUT", "/entropy", serde_json::json!({}))?;
        if net {
            api("PUT", "/network-interfaces/eth0", network_interface_body())?;
        }
        api(
            "PUT",
            "/actions",
            serde_json::json!({"action_type": "InstanceStart"}),
        )
    }

    /// What a restore binds into the chroot besides the disk and staging files.
    #[derive(Clone, Copy)]
    struct Restore<'a> {
        mem: &'a File,
        vmstate: &'a File,
    }

    /// The source of one bind mount into a chroot.
    enum Bind<'a> {
        /// An open file, read-only or not.
        Fd(&'a File, bool),
        /// A root-owned path, always read-only.
        Path(PathBuf),
    }

    /// Open `path` (`O_NOFOLLOW`), read-write or read-only, and require a regular file with
    /// one link.
    fn open_singly_linked(
        path: &Path,
        write: bool,
        stage: &'static str,
    ) -> Result<File, SandboxError> {
        let f = OpenOptions::new()
            .read(true)
            .write(write)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| SandboxError::spawn(stage, format!("{}: {e}", path.display())))?;
        let md = f.metadata()?;
        if !md.is_file() || md.nlink() != 1 {
            return Err(SandboxError::spawn(
                stage,
                format!("{} is not a singly linked regular file", path.display()),
            ));
        }
        Ok(f)
    }

    /// Make `<cgroup_root>/volatile` ready for the `Volatile` helper children (R-016 design §六
    /// check 9, §七): `memory` enabled in `cgroup_root` and its ancestors, the directory made
    /// if missing (never removed), `memory.max` `max` (the tmpfs size is the budget) and
    /// `memory.swap.max` `0` where the kernel has it, and thawed if something outside agentd
    /// froze it (R-017 P2 C3). It holds processes, so its own
    /// `cgroup.subtree_control` is not written. Fails when the `memory` controller does not
    /// reach it. Returns its directory fd for `clone3(CLONE_INTO_CGROUP)`.
    pub fn prepare_volatile_cgroup(cgroup_root: &Path) -> Result<OwnedFd, SandboxError> {
        fs::create_dir_all(cgroup_root).map_err(|e| SandboxError::cgroup(cgroup_root, e))?;
        let memory = ResourceLimits {
            memory_max_bytes: Some(0),
            pids_max: None,
            cpu_max_percent: None,
        };
        enable_cgroup_controllers(cgroup_root, &memory)?;
        let cg = cgroup_root.join(VOLATILE_CGROUP);
        match fs::create_dir(&cg) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                return Err(SandboxError::cgroup(&cg, e));
            }
            _ => {}
        }
        // Never created: a missing file means no `memory` controller (or no cgroup at all).
        let write = |file: &str, value: &str| {
            let path = cg.join(file);
            OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|mut f| f.write_all(value.as_bytes()))
                .map_err(|e| SandboxError::cgroup(&path, e))
        };
        write("memory.max", "max")?;
        if cg.join("memory.swap.max").exists() {
            write("memory.swap.max", "0")?;
        }
        if cg.join("cgroup.freeze").exists() {
            write("cgroup.freeze", "0")?;
        }
        linux_sys::open_dir_nofollow_cloexec(&cg).map_err(|e| SandboxError::cgroup(&cg, e))
    }

    /// Check a sealed frame object opened for a restore: a root-owned `0444` regular file
    /// with one link of `min..=max` bytes.
    pub fn check_frame_object(
        f: &File,
        what: &str,
        min: u64,
        max: u64,
    ) -> Result<(), SandboxError> {
        let md = f.metadata()?;
        let problem = if !md.is_file() || md.nlink() != 1 {
            Some("not a singly linked regular file".to_owned())
        } else if md.uid() != 0 || md.gid() != 0 {
            Some(format!("owned by {}:{}, expected 0:0", md.uid(), md.gid()))
        } else if md.mode() & 0o7777 != 0o444 {
            Some(format!("mode {:o}, expected 444", md.mode() & 0o7777))
        } else if !(min..=max).contains(&md.len()) {
            Some(format!("{} bytes, expected {min}..={max}", md.len()))
        } else {
            None
        };
        match problem {
            Some(p) => Err(SandboxError::spawn(
                "check_frame_object",
                format!("frame {what}: {p}"),
            )),
            None => Ok(()),
        }
    }

    /// 64 bytes from the host's `/dev/urandom` for `PostForkReseed`.
    fn host_entropy() -> io::Result<[u8; RESEED_ENTROPY_LEN]> {
        let mut buf = [0u8; RESEED_ENTROPY_LEN];
        File::open("/dev/urandom")?.read_exact(&mut buf)?;
        Ok(buf)
    }

    /// Reconnect to a guest whose workload is frozen (a snapshot was just taken or loaded):
    /// its first `Ping` must say `Frozen` (nothing ran since), then `PostForkReseed` must thaw
    /// it, all by `deadline` (R-014 design §四 step 3.7, §五 step 6).
    fn reseed_guest(
        world: &mut WorldPaths,
        root_fd: &OwnedFd,
        h: u32,
        deadline: Instant,
        kill_external_tcp: bool,
        world_id: Option<String>,
    ) -> Result<VsockConn, SandboxError> {
        let (mut conn, pong) = connect_guest(world, root_fd, h, deadline)?;
        if !matches!(pong.state, AgentState::Frozen { .. }) {
            return Err(SandboxError::HandshakeFailed(format!(
                "expected the guest Frozen after a snapshot, got {:?}",
                pong.state
            )));
        }
        let entropy = host_entropy()?;
        let ack = conn
            .until(Some(deadline), |c| {
                c.post_fork_reseed(entropy, SystemTime::now(), kill_external_tcp, world_id)
            })
            .map_err(|e| SandboxError::HandshakeFailed(format!("PostForkReseed: {e}")))?;
        if !ack.unfrozen {
            return Err(SandboxError::HandshakeFailed(
                "the guest acknowledged PostForkReseed but stayed frozen".into(),
            ));
        }
        Ok(conn)
    }

    /// Connect to the guest through `v.sock` until it answers a first `Ping` by `deadline`,
    /// failing early once the VM has ended (cgroup `populated 0`).
    fn connect_guest(
        world: &mut WorldPaths,
        root_fd: &OwnedFd,
        h: u32,
        deadline: Instant,
    ) -> Result<(VsockConn, PingReply), SandboxError> {
        connect_guest_with(world, root_fd, h, deadline, None)
    }

    /// [`connect_guest`], also ending once `cancel` is set: checked before every attempt and
    /// before every retry, and by every wait in between (R-020-N8).
    fn connect_guest_with(
        world: &mut WorldPaths,
        root_fd: &OwnedFd,
        h: u32,
        deadline: Instant,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<(VsockConn, PingReply), SandboxError> {
        let cancelled = || cancel.is_some_and(|c| c.load(Ordering::SeqCst));
        let mut last = String::from("no attempt");
        loop {
            if cancelled() {
                return Err(SandboxError::Io(self::cancelled()));
            }
            world.reap_jailer()?;
            if !cgroup_populated(&world.cgroup)
                .map_err(|e| SandboxError::cgroup(&world.cgroup, e))?
            {
                return Err(SandboxError::HandshakeFailed(format!(
                    "the guest exited before the handshake: the VM ended ({last})"
                )));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(SandboxError::HandshakeFailed(format!(
                    "no guest answer by the handshake deadline ({last})"
                )));
            }
            let attempt = Instant::now() + left.min(VSOCK_ATTEMPT_TIMEOUT);
            match vsock_connect(root_fd, h, attempt, cancel) {
                Ok(sock) => {
                    let mut conn = VsockConn::with_cancel(sock, cancel)?;
                    // The first Ping gets what is left of the handshake (R-013-C6).
                    match conn.until(Some(deadline), |c| c.ping(HANDSHAKE_NONCE)) {
                        Ok(pong) => return Ok((conn, pong)),
                        // A connection the guest closed or reset is retried on a new one: a
                        // restored VM may reset its vsock transport after accepting it, and
                        // the first Ping is idempotent (R-015-C1). Whatever the guest did say
                        // is not retried.
                        Err(e @ (SandboxError::Io(_) | SandboxError::Codec(CodecError::Io(_)))) => {
                            last = format!("first Ping: {e}");
                        }
                        Err(e) => return Err(SandboxError::HandshakeFailed(e.to_string())),
                    }
                }
                Err(e) => last = e.to_string(),
            }
            if cancelled() {
                return Err(SandboxError::Io(self::cancelled()));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// `jailer` argv after `argv[0]` (design §4.4). `fsize` caps every file Firecracker writes:
    /// the disk and the two staging files (R-014 design D9).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn jailer_args(
        cfg: &FirecrackerConfig,
        name: &str,
        h: u32,
        parent_cgroup: &str,
        limits: &ResourceLimits,
        swap_max: bool,
        netns: &Path,
        fsize: u64,
    ) -> Vec<String> {
        let mut a: Vec<String> = vec![
            "--id".into(),
            name.into(),
            "--exec-file".into(),
            cfg.firecracker_bin.display().to_string(),
            "--uid".into(),
            h.to_string(),
            "--gid".into(),
            h.to_string(),
            "--cgroup-version".into(),
            "2".into(),
            "--parent-cgroup".into(),
            parent_cgroup.into(),
        ];
        if let Some(bytes) = limits.memory_max_bytes {
            a.extend(["--cgroup".into(), format!("memory.max={bytes}")]);
            if swap_max {
                a.extend(["--cgroup".into(), "memory.swap.max=0".into()]);
            }
        }
        if let Some(n) = limits.pids_max {
            a.extend(["--cgroup".into(), format!("pids.max={n}")]);
        }
        if let Some(p) = limits.cpu_max_percent {
            a.extend([
                "--cgroup".into(),
                format!("cpu.max={} 100000", u64::from(p) * 1000),
            ]);
        }
        a.extend([
            "--chroot-base-dir".into(),
            cfg.jail_root.display().to_string(),
            "--netns".into(),
            netns.display().to_string(),
            "--new-pid-ns".into(),
            "--resource-limit".into(),
            format!("no-file={FIRECRACKER_NOFILE}"),
            "--resource-limit".into(),
            format!("fsize={fsize}"),
            "--".into(),
            "--api-sock".into(),
            "/api.sock".into(),
        ]);
        a
    }

    /// Open `name` in the chroot without following symlinks, check it is a socket owned by
    /// `h`, and connect to exactly that inode through `/proc/self/fd` (design §4.4, N2).
    pub(super) fn open_socket(root_fd: &OwnedFd, name: &str, h: u32) -> io::Result<UnixStream> {
        let fd = open_child_path_nofollow(root_fd, name)?;
        let file = File::from(fd);
        let md = file.metadata()?;
        use std::os::unix::fs::FileTypeExt;
        if !md.file_type().is_socket() || md.uid() != h {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{name} is not a socket owned by uid {h}"),
            ));
        }
        UnixStream::connect(format!("/proc/self/fd/{}", file.as_raw_fd()))
    }

    fn api_call(
        root_fd: &OwnedFd,
        h: u32,
        method: &str,
        path: &str,
        body: &str,
        timeout: Duration,
    ) -> io::Result<()> {
        api_call_with(root_fd, h, method, path, body, timeout, &Abort::default())
    }

    /// [`api_call`], also ending at `abort`'s deadline or cancel flag.
    fn api_call_with(
        root_fd: &OwnedFd,
        h: u32,
        method: &str,
        path: &str,
        body: &str,
        timeout: Duration,
        abort: &Abort,
    ) -> io::Result<()> {
        abort.check()?;
        let s = open_socket(root_fd, "api.sock", h)?;
        let (status, resp) =
            api_exchange_with(s, &api_request(method, path, body), timeout, abort)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "HTTP {status}: {}",
                String::from_utf8_lossy(&resp)
            )))
        }
    }

    /// Send one API request on `s` and read its response, all within `timeout`.
    /// It also ends at `abort`'s deadline or cancel flag.
    fn api_exchange_with(
        s: UnixStream,
        req: &[u8],
        timeout: Duration,
        abort: &Abort,
    ) -> io::Result<(u16, Vec<u8>)> {
        let deadline = Deadline::default();
        deadline.set(Some(abort.cap(Instant::now() + timeout)));
        let mut s = DeadlineStream {
            sock: s,
            deadline,
            cancel: abort.cancel.clone(),
        };
        s.write_all(req)?;
        read_api_response(&mut s)
    }

    /// `CONNECT` through `v.sock`, the reply read by `at` (and before `cancel` is set).
    fn vsock_connect(
        root_fd: &OwnedFd,
        h: u32,
        at: Instant,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> io::Result<UnixStream> {
        let deadline = Deadline::default();
        deadline.set(Some(at));
        let mut s = DeadlineStream {
            sock: open_socket(root_fd, "v.sock", h)?,
            deadline,
            cancel: cancel.cloned(),
        };
        s.write_all(format!("CONNECT {GUEST_VSOCK_PORT}\n").as_bytes())?;
        read_vsock_reply(&mut s)?;
        s.sock.set_read_timeout(None)?;
        s.sock.set_write_timeout(None)?;
        Ok(s.sock)
    }

    /// The file a namespace is bound onto.
    fn create_netns_file(path: &Path) -> io::Result<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map(drop)
    }

    fn create_empty_netns(path: &Path) -> Result<(), SandboxError> {
        linux_sys::bind_new_netns(path).map_err(|e| SandboxError::spawn("create_netns", e))
    }

    /// Unmount and delete a netns file. The namespace ends once no process or socket uses it.
    fn remove_netns(path: &Path) -> Result<(), SandboxError> {
        unmount_all_at_or_below(path)?;
        match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Host resources of one World.
    struct WorldPaths {
        cgroup: PathBuf,
        /// `<jail>/firecracker/w-<id>`, the chroot's parent.
        dir: PathBuf,
        netns: PathBuf,
        /// The disks handed to H so far: the World's, or an Inspector's two scratch copies.
        disks: Vec<PathBuf>,
        /// The staging files handed to H so far.
        staging: Vec<PathBuf>,
        /// The tmpfs staging file bound to [`SNAPSHOT_STAGING_VMEM`], once handed to H.
        vmem: Option<File>,
        /// Bytes of the disk, read while root owned it.
        disk_size: u64,
        /// The jailer while not yet reaped.
        jailer: Option<i32>,
        /// The World's egress gateway, if it has one.
        egress: Option<Box<dyn EgressGuard>>,
    }

    impl WorldPaths {
        /// Reap the jailer if it has exited; a failed exit is an error.
        fn reap_jailer(&mut self) -> Result<(), SandboxError> {
            let Some(pid) = self.jailer else {
                return Ok(());
            };
            match linux_sys::wait_child(pid, true)? {
                None => Ok(()),
                Some(ChildExit::Exited(0)) => {
                    self.jailer = None;
                    Ok(())
                }
                Some(other) => {
                    self.jailer = None;
                    Err(SandboxError::spawn(
                        "jailer",
                        format!("jailer ended with {other:?}"),
                    ))
                }
            }
        }

        /// The egress gateway first, so that its credentials are gone before anything else is,
        /// then the VM. A gateway that would not stop does not keep the VM alive.
        fn teardown(&mut self) -> Result<(), SandboxError> {
            let gateway = self.egress.take().map_or(Ok(()), |mut g| g.stop());
            self.teardown_vm().and(gateway)
        }

        /// Design §4.4 "destroy" steps 1–2: `cgroup.kill` and `populated 0`, reap the jailer,
        /// remove the cgroup, unmount (non-lazy, deepest first) and delete the chroot tree and
        /// the netns file; hand the disk and staging files back to root (R-014 N2).
        fn teardown_vm(&mut self) -> Result<(), SandboxError> {
            kill_cgroup_and_wait(&self.cgroup, KILL_TIMEOUT)
                .map_err(|e| SandboxError::cgroup(&self.cgroup, e))?;
            if let Some(pid) = self.jailer.take() {
                // It was in the cgroup, so it is gone; this only collects it.
                linux_sys::wait_child(pid, false)?;
            }
            remove_cgroup_tree(&self.cgroup).map_err(|e| SandboxError::cgroup(&self.cgroup, e))?;
            // On its own, so that the network goes even when the chroot does not.
            let netns = remove_netns(&self.netns);
            unmount_all_at_or_below(&self.dir)?;
            match fs::remove_dir_all(&self.dir) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
            netns?;
            // Back to root before H's id range is released: the caller deletes the files later,
            // and a failure there must not leave a file owned by an id that gets reused. Every
            // file is tried; the first error is returned.
            let mut first = None;
            if let Some(f) = &self.vmem
                && let Err(e) = std::os::unix::fs::fchown(f, Some(0), Some(0))
            {
                first.get_or_insert(e);
            }
            for path in self.disks.iter().chain(&self.staging) {
                let res = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(path)
                    .and_then(|f| std::os::unix::fs::fchown(&f, Some(0), Some(0)));
                match res {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        first.get_or_insert(e);
                    }
                    _ => {}
                }
            }
            first.map_or(Ok(()), |e| Err(e.into()))
        }

        /// The chroot of the running World.
        fn open_root(&self) -> io::Result<OwnedFd> {
            linux_sys::open_dir_nofollow_cloexec(&self.dir.join("root"))
        }
    }

    /// A wall-clock deadline shared by the reader and the writer of one connection.
    #[derive(Clone, Default)]
    struct Deadline(Arc<Mutex<Option<Instant>>>);

    impl Deadline {
        fn set(&self, at: Option<Instant>) {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner) = at;
        }

        fn get(&self) -> Option<Instant> {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    /// Longest single wait of a cancellable operation before it checks its cancel flag and
    /// overall deadline again (R-020 design D16).
    const CANCEL_SLICE: Duration = Duration::from_millis(250);

    /// The error a cancelled operation returns. Not `Interrupted`, which `read_exact`,
    /// `io::copy` and [`DeadlineStream::io`] retry.
    fn cancelled() -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled")
    }

    /// The overall deadline and cancel flag of an Inspector (R-020 design D16). World
    /// operations use [`Abort::default`]: no deadline, no flag.
    #[derive(Debug, Clone, Default)]
    struct Abort {
        deadline: Option<Instant>,
        cancel: Option<Arc<AtomicBool>>,
    }

    impl Abort {
        fn is_cancelled(&self) -> bool {
            self.cancel
                .as_ref()
                .is_some_and(|c| c.load(Ordering::SeqCst))
        }

        /// `Err` once cancelled ([`cancelled`]) or past the deadline (`TimedOut`).
        fn check(&self) -> io::Result<()> {
            if self.is_cancelled() {
                return Err(cancelled());
            }
            if self.deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the deadline passed",
                ));
            }
            Ok(())
        }

        /// The earlier of `at` and the overall deadline.
        fn cap(&self, at: Instant) -> Instant {
            self.deadline.map_or(at, |d| d.min(at))
        }
    }

    /// A `UnixStream` whose reads and writes all end at its [`Deadline`] (R-013-N2): before
    /// each one the socket timeout is set to the time left, so a peer that dribbles bytes
    /// cannot stretch the wait. An expired deadline is `TimedOut`; `EINTR` is retried. With a
    /// cancel flag, each wait lasts at most [`CANCEL_SLICE`]; a slice that ends without data is
    /// retried here (never returned) after checking the flag, and a set flag ends the operation
    /// with [`cancelled`].
    struct DeadlineStream {
        sock: UnixStream,
        deadline: Deadline,
        cancel: Option<Arc<AtomicBool>>,
    }

    impl DeadlineStream {
        fn io<T>(
            &mut self,
            read: bool,
            mut op: impl FnMut(&mut UnixStream) -> io::Result<T>,
        ) -> io::Result<T> {
            let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "the deadline passed");
            loop {
                if self
                    .cancel
                    .as_ref()
                    .is_some_and(|c| c.load(Ordering::SeqCst))
                {
                    return Err(cancelled());
                }
                let left = match self.deadline.get() {
                    None => None,
                    Some(at) => {
                        let left = at.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            return Err(timed_out());
                        }
                        Some(left)
                    }
                };
                let wait = match (&self.cancel, left) {
                    (None, left) => left,
                    (Some(_), left) => Some(left.map_or(CANCEL_SLICE, |l| l.min(CANCEL_SLICE))),
                };
                if read {
                    self.sock.set_read_timeout(wait)?;
                } else {
                    self.sock.set_write_timeout(wait)?;
                }
                match op(&mut self.sock) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        // Nothing was transferred: a slice ended (check again) or, without a
                        // flag, the deadline passed.
                        if self.cancel.is_none() {
                            return Err(timed_out());
                        }
                    }
                    r => return r,
                }
            }
        }
    }

    impl io::Read for DeadlineStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.io(true, |s| s.read(buf))
        }
    }

    impl Write for DeadlineStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.io(false, |s| s.write(buf))
        }

        fn flush(&mut self) -> io::Result<()> {
            self.sock.flush()
        }
    }

    /// The `v.sock` connection to `aos-guest`; every call on `client` ends at `deadline`.
    struct VsockConn {
        client: GuestRpcClient<DeadlineStream, DeadlineStream>,
        sock: UnixStream,
        deadline: Deadline,
    }

    impl VsockConn {
        /// A connection whose every wait also ends once `cancel` is set.
        fn with_cancel(sock: UnixStream, cancel: Option<&Arc<AtomicBool>>) -> io::Result<Self> {
            let deadline = Deadline::default();
            let stream = |s: UnixStream| DeadlineStream {
                sock: s,
                deadline: deadline.clone(),
                cancel: cancel.cloned(),
            };
            let client = GuestRpcClient::new(stream(sock.try_clone()?), stream(sock.try_clone()?));
            Ok(Self {
                client,
                sock,
                deadline,
            })
        }

        /// Run `f` with every read and write ending by `at` (none: no limit).
        fn until<T>(
            &mut self,
            at: Option<Instant>,
            f: impl FnOnce(&mut GuestRpcClient<DeadlineStream, DeadlineStream>) -> T,
        ) -> T {
            self.deadline.set(at);
            let r = f(&mut self.client);
            self.deadline.set(None);
            r
        }
    }

    /// The reply frames of one `Inspect` (R-020 design §四 step 6), read through a connection
    /// whose every wait ends at the request's deadline or once its cancel flag is set. Owns the
    /// Inspector VM: [`Self::finish`] or dropping it tears the VM down (step 7).
    pub struct InspectStream {
        conn: VsockConn,
        req_id: u64,
        device_bytes: (u64, u64),
        /// `None` over a plain socket ([`Self::over_socket`]) or once torn down.
        vm: Option<(WorldPaths, HostIdRange)>,
    }

    impl std::fmt::Debug for InspectStream {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("InspectStream")
                .field("req_id", &self.req_id)
                .field("device_bytes", &self.device_bytes)
                .field("vm", &self.vm.is_some())
                .finish()
        }
    }

    impl InspectStream {
        /// A stream over `sock`, already connected to a guest in inspect mode, with no VM
        /// behind it (for tests against a fake guest): sends `req` and reads its replies the
        /// way [`FirecrackerDriver::inspect`] does. `device_bytes` stands for the lengths of
        /// the two copies.
        pub fn over_socket(
            sock: UnixStream,
            req: InspectRequest,
            device_bytes: (u64, u64),
            deadline: Instant,
            cancel: Arc<AtomicBool>,
        ) -> Result<Self, SandboxError> {
            let mut conn = VsockConn::with_cancel(sock, Some(&cancel))?;
            conn.deadline.set(Some(deadline));
            let req_id = conn.client.send_inspect(req)?;
            Ok(Self {
                conn,
                req_id,
                device_bytes,
                vm: None,
            })
        }

        /// Byte lengths of the `base` and `target` copies, read while root owned them; the
        /// guest's `InspectDevices` must report the same (D14).
        pub fn device_bytes(&self) -> (u64, u64) {
            self.device_bytes
        }

        /// The next reply frame, unchecked: the caller enforces the order and every limit.
        /// Past the deadline the error is `TimedOut`; once cancelled, `ConnectionAborted`
        /// (the caller tells a cancel by its own flag, not by the error).
        pub fn next_frame(&mut self) -> Result<GuestResponse, SandboxError> {
            self.conn.client.read_inspect_frame(self.req_id)
        }

        /// Tear the VM down and return its host ids, or keep them reserved if the teardown
        /// failed.
        pub fn finish(mut self) -> Result<(), SandboxError> {
            self.shut_down()
        }

        fn shut_down(&mut self) -> Result<(), SandboxError> {
            let _ = self.conn.sock.shutdown(std::net::Shutdown::Both);
            let Some((mut world, ids)) = self.vm.take() else {
                return Ok(());
            };
            let r = world.teardown();
            if r.is_err() {
                ids.keep_reserved();
            }
            r
        }
    }

    impl Drop for InspectStream {
        fn drop(&mut self) {
            let _ = self.shut_down();
        }
    }

    /// How far pausing the VM for a snapshot got.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Pause {
        /// `Paused` was never sent.
        NotSent,
        /// `Paused` was sent without an answer: the VM may be paused.
        Unanswered,
        /// Firecracker answered `Paused`.
        Paused,
    }

    struct FirecrackerWorldBackend {
        info: WorldInfo,
        /// `None` once a snapshot closed it and no reseed opened a new one.
        conn: Option<VsockConn>,
        world: WorldPaths,
        host_ids: Option<HostIdRange>,
        /// The World's host id `H`.
        h: u32,
        /// Longest wait for a `Pong`; also the reconnect after a snapshot (R-014 D4).
        ping_timeout: Duration,
        /// Deadline of `FreezeAndSync` and `snapshot/create` (R-014 D5).
        snapshot_timeout: Duration,
        mem_bytes: u64,
        poisoned: bool,
        destroyed: bool,
    }

    impl FirecrackerWorldBackend {
        #[allow(clippy::too_many_arguments)]
        fn new(
            info: WorldInfo,
            conn: VsockConn,
            world: WorldPaths,
            host_ids: Option<HostIdRange>,
            h: u32,
            ping_timeout: Duration,
            snapshot_timeout: Duration,
            mem_bytes: u64,
        ) -> Self {
            Self {
                info,
                conn: Some(conn),
                world,
                host_ids,
                h,
                ping_timeout,
                snapshot_timeout,
                mem_bytes,
                poisoned: false,
                destroyed: false,
            }
        }

        fn check_usable(&self) -> Result<(), SandboxError> {
            if self.destroyed {
                return Err(SandboxError::WorldDestroyed);
            }
            if self.poisoned || self.conn.is_none() {
                return Err(SandboxError::ProtocolViolation(
                    "the v.sock connection was poisoned after an I/O or timeout error".into(),
                ));
            }
            Ok(())
        }

        fn poison_on_transport_error<T>(
            &mut self,
            r: Result<T, SandboxError>,
        ) -> Result<T, SandboxError> {
            // A protocol violation leaves the stream out of step too (R-013-N7).
            if matches!(
                r,
                Err(SandboxError::Codec(_)
                    | SandboxError::Io(_)
                    | SandboxError::ProtocolViolation(_))
            ) {
                self.poisoned = true;
            }
            r
        }

        fn conn(&mut self) -> Result<&mut VsockConn, SandboxError> {
            self.check_usable()?;
            Ok(self.conn.as_mut().expect("checked by check_usable"))
        }

        /// Step 3.1: `FreezeAndSync` by the snapshot deadline. A guest `Error` means the guest
        /// rolled back to `Ready`; a transport, codec or protocol error poisons (R-014 N3).
        fn freeze_for_snapshot(&mut self, opts: FreezeOptions) -> Result<bool, SandboxError> {
            let at = Instant::now() + self.snapshot_timeout;
            let r = self.conn()?.until(Some(at), |c| c.freeze_and_sync(opts));
            Ok(self.poison_on_transport_error(r)?.disk_clean)
        }

        /// Steps 3.3–3.5 while the guest is frozen and its connection closed, the memory
        /// written to `mem_path`. Records in `pause` how far pausing the VM got and in
        /// `create_sent` whether `snapshot/create` was sent.
        #[allow(clippy::too_many_arguments)]
        fn snapshot_frozen(
            &self,
            root_fd: &OwnedFd,
            store: &BlockStore,
            targets: &SnapshotTargets,
            sizes: SnapshotSizes,
            mem_path: &str,
            pause: &mut Pause,
            create_sent: &mut bool,
        ) -> Result<(), SandboxError> {
            let failed = |stage, e: io::Error| SandboxError::SnapshotFailed {
                stage,
                message: e.to_string(),
            };
            // Without an answer the VM may be paused or not.
            *pause = Pause::Unanswered;
            api_call(
                root_fd,
                self.h,
                "PATCH",
                "/vm",
                r#"{"state":"Paused"}"#,
                API_TIMEOUT,
            )
            .map_err(|e| failed("pause", e))?;
            *pause = Pause::Paused;
            *create_sent = true;
            api_call(
                root_fd,
                self.h,
                "PUT",
                "/snapshot/create",
                &snapshot_create_body(mem_path).to_string(),
                self.snapshot_timeout,
            )
            .map_err(|e| failed("snapshot_create", e))?;
            store
                .capture_world(&format!("w-{}", self.info.world_id), self.h, targets, sizes)
                .map_err(|e| match e {
                    StoreError::NoSpace { .. } => SandboxError::ResourceExhausted(e.to_string()),
                    other => SandboxError::SnapshotFailed {
                        stage: "capture",
                        message: other.to_string(),
                    },
                })
        }

        /// Step 3.7, first half: resume the VM unless it was surely never paused. After a
        /// `Paused` without an answer a refused `Resumed` (the VM was running) is no error:
        /// the reconnect decides.
        fn resume_vm(
            &self,
            root_fd: &io::Result<OwnedFd>,
            pause: Pause,
        ) -> Result<(), SandboxError> {
            let root_fd = root_fd.as_ref().map_err(|e| SandboxError::SnapshotFailed {
                stage: "resume",
                message: format!("opening the chroot: {e}"),
            })?;
            if pause == Pause::NotSent {
                return Ok(());
            }
            let res = api_call(
                root_fd,
                self.h,
                "PATCH",
                "/vm",
                r#"{"state":"Resumed"}"#,
                API_TIMEOUT,
            );
            match (res, pause) {
                (Err(e), Pause::Paused) => Err(SandboxError::SnapshotFailed {
                    stage: "resume",
                    message: e.to_string(),
                }),
                _ => Ok(()),
            }
        }

        /// Step 3.7, second half: reconnect and thaw the guest with
        /// `PostForkReseed(kill_external_tcp = false)` (R-014 D2).
        fn reconnect_after_snapshot(
            &mut self,
            root_fd: &io::Result<OwnedFd>,
        ) -> Result<VsockConn, SandboxError> {
            let root_fd = root_fd.as_ref().map_err(|e| SandboxError::SnapshotFailed {
                stage: "resume",
                message: format!("opening the chroot: {e}"),
            })?;
            let deadline = Instant::now() + self.ping_timeout;
            let world_id = self.info.world_id.to_string();
            reseed_guest(
                &mut self.world,
                root_fd,
                self.h,
                deadline,
                false,
                Some(world_id),
            )
        }
    }

    impl WorldBackend for FirecrackerWorldBackend {
        fn info(&self) -> &WorldInfo {
            &self.info
        }

        fn host_uid(&self) -> Option<u32> {
            Some(self.h)
        }

        fn is_poisoned(&self) -> bool {
            self.poisoned
        }

        fn ping(&mut self, nonce: u64) -> Result<PingReply, SandboxError> {
            let at = Instant::now() + self.ping_timeout;
            let r = self.conn()?.until(Some(at), |c| c.ping(nonce));
            self.poison_on_transport_error(r)
        }

        fn exec_streaming(
            &mut self,
            req: ExecRequest,
            on_chunk: &mut dyn FnMut(ExecOutputChunk),
        ) -> Result<ExecReply, SandboxError> {
            // The whole Exec, not each read, ends by timeout + grace.
            let at = req
                .timeout
                .map(|t| Instant::now() + t.saturating_add(EXEC_SOCKET_TIMEOUT_GRACE));
            let r = self.conn()?.until(at, |c| c.exec_streaming(req, on_chunk));
            self.poison_on_transport_error(r)
        }

        fn freeze_and_sync(&mut self, _opts: FreezeOptions) -> Result<FreezeReply, SandboxError> {
            Err(SandboxError::UnsupportedPlatform(
                "Checkpoint of Firecracker worlds is not in S1",
            ))
        }

        fn unfreeze(&mut self, _timeout: Duration) -> Result<(), SandboxError> {
            Err(SandboxError::UnsupportedPlatform(
                "Checkpoint of Firecracker worlds is not in S1",
            ))
        }

        fn checkpoint_vm(
            &mut self,
            store: &BlockStore,
            targets: &SnapshotTargets,
            freeze: FreezeOptions,
            vmem: Option<&File>,
        ) -> Result<VmCheckpoint, SandboxError> {
            // R-016 design §四 failure table: on failure the tmpfs staging file the caller
            // reserved is truncated here, but only where Firecracker no longer writes it:
            // `snapshot/create` was never sent (R-016 P2 C6), or `Resumed` was answered, so a
            // `snapshot/create` given up on has finished. Pages written after an earlier
            // truncation would be charged to the World. If `Resumed` fails it keeps its pages
            // until DestroyWorld. On success the caller copies it and truncates it.
            let truncate_vmem = || vmem.map(|f| f.set_len(0));
            let refused = if targets.is_volatile() != vmem.is_some() {
                Some(
                    "a Volatile snapshot takes the tmpfs staging file, a Durable one does not"
                        .into(),
                )
            } else if vmem.is_some() && self.world.vmem.is_none() {
                Some(format!(
                    "World {} was spawned without a tmpfs staging file",
                    self.info.world_id
                ))
            } else {
                None
            };
            if let Some(why) = refused {
                let _ = truncate_vmem();
                return Err(SandboxError::InvalidConfig(why));
            }
            let disk_clean = match self.freeze_for_snapshot(freeze) {
                Ok(clean) => clean,
                Err(e) => {
                    let _ = truncate_vmem();
                    return Err(e);
                }
            };
            // 3.2: the snapshot must not carry a live connection; the guest is frozen and
            // waits for a new one.
            if let Some(conn) = self.conn.take() {
                let _ = conn.sock.shutdown(std::net::Shutdown::Both);
            }
            let sizes = SnapshotSizes {
                disk: self.world.disk_size,
                mem: self.mem_bytes,
            };
            let root_fd = self.world.open_root();
            let mut pause = Pause::NotSent;
            let mut create_sent = false;
            let mem_path = if vmem.is_some() {
                SNAPSHOT_STAGING_VMEM
            } else {
                SNAPSHOT_STAGING_MEM
            };
            let snapshot = match &root_fd {
                Ok(fd) => self.snapshot_frozen(
                    fd,
                    store,
                    targets,
                    sizes,
                    mem_path,
                    &mut pause,
                    &mut create_sent,
                ),
                Err(e) => Err(SandboxError::SnapshotFailed {
                    stage: "open_chroot",
                    message: e.to_string(),
                }),
            };
            // 3.6 on success (D10), and on every failure so no snapshot is left behind (N2).
            let world = format!("w-{}", self.info.world_id);
            let truncated = store.truncate_world_staging(&world);
            let resumed = self.resume_vm(&root_fd, pause);
            let resumed_ok = resumed.is_ok();
            if resumed_ok && snapshot.is_err() {
                // Firecracker answers its API one request at a time: once it has answered
                // `Resumed`, a `snapshot/create` given up on has finished, and what it wrote
                // after the truncation above goes too. If `Resumed` fails, the World is
                // poisoned and its staging files go with it at DestroyWorld.
                let _ = store.truncate_world_staging(&world);
            }
            let result = match resumed.and_then(|()| self.reconnect_after_snapshot(&root_fd)) {
                Ok(conn) => {
                    self.conn = Some(conn);
                    snapshot.and_then(|()| {
                        truncated.map_err(|e| SandboxError::SnapshotFailed {
                            stage: "truncate_staging",
                            message: e.to_string(),
                        })
                    })
                }
                Err(e) => {
                    // D11: the World stays up but unusable until DestroyWorld.
                    self.poisoned = true;
                    Err(match snapshot {
                        Err(first) => first,
                        Ok(()) => e,
                    })
                }
            };
            if result.is_err() && (resumed_ok || !create_sent) {
                let _ = truncate_vmem();
            }
            result.map(|()| VmCheckpoint {
                disk_clean,
                disk_bytes: sizes.disk,
                mem_bytes: sizes.mem,
            })
        }

        fn destroy(&mut self) -> Result<(), SandboxError> {
            if self.destroyed {
                return Ok(());
            }
            self.destroyed = true;
            if let Some(conn) = &self.conn {
                let _ = conn.sock.shutdown(std::net::Shutdown::Both);
            }
            let res = self.world.teardown();
            if let (Err(_), Some(ids)) = (&res, &self.host_ids) {
                ids.keep_reserved();
            }
            self.host_ids = None;
            res
        }
    }

    #[cfg(test)]
    mod tests {
        use std::os::unix::fs::symlink;

        use super::*;

        fn cfg() -> FirecrackerConfig {
            FirecrackerConfig {
                firecracker_bin: "/opt/fc/firecracker".into(),
                jailer_bin: "/opt/fc/jailer".into(),
                kernel: "/k".into(),
                kernel_sha256: None,
                initrd: "/i".into(),
                initrd_sha256: None,
                jail_root: "/run/forkloom/jail".into(),
                jail_size_mib: 1024,
                vcpus: 2,
                mem_mib: 512,
                vmm_overhead_mib: 128,
                cgroup_root: "/sys/fs/cgroup/forkloom.slice".into(),
                epoch: aos_types::EpochId::new(3).unwrap(),
                handshake_timeout: Duration::from_secs(10),
                snapshot_timeout: Duration::from_secs(120),
                inspector: None,
                net: None,
            }
        }

        #[test]
        fn jailer_args_follow_the_design() {
            let limits = ResourceLimits {
                memory_max_bytes: Some(640 << 20),
                pids_max: Some(WORLD_PIDS_MAX),
                cpu_max_percent: Some(200),
            };
            let a = jailer_args(
                &cfg(),
                "w-x",
                300_000,
                "forkloom.slice/epoch-3",
                &limits,
                true,
                Path::new("/run/forkloom/jail/netns/w-x"),
                1 << 30,
            )
            .join(" ");
            assert_eq!(
                a,
                "--id w-x --exec-file /opt/fc/firecracker --uid 300000 --gid 300000 \
                 --cgroup-version 2 --parent-cgroup forkloom.slice/epoch-3 \
                 --cgroup memory.max=671088640 --cgroup memory.swap.max=0 --cgroup pids.max=64 \
                 --cgroup cpu.max=200000 100000 --chroot-base-dir /run/forkloom/jail \
                 --netns /run/forkloom/jail/netns/w-x --new-pid-ns --resource-limit no-file=256 \
                 --resource-limit fsize=1073741824 -- --api-sock /api.sock"
            );
        }

        #[test]
        fn sockets_are_connected_only_as_non_symlink_sockets_of_the_world_uid() {
            let dir = std::env::temp_dir().join(format!("fc-sock-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            let _listener = UnixListener::bind(dir.join("api.sock")).unwrap();
            let me = linux_sys::current_euid_egid().0;
            symlink("api.sock", dir.join("v.sock")).unwrap();
            fs::write(dir.join("file"), b"x").unwrap();
            let root = linux_sys::open_dir_nofollow_cloexec(&dir).unwrap();

            open_socket(&root, "api.sock", me).expect("the real socket");
            let err = open_socket(&root, "api.sock", me + 1).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "wrong owner");
            let err = open_socket(&root, "v.sock", me).unwrap_err();
            // The link points at a good socket: had it been followed, this would connect.
            assert_eq!(
                err.kind(),
                io::ErrorKind::PermissionDenied,
                "a symlink is opened itself and refused: {err}"
            );
            let err = open_socket(&root, "file", me).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "not a socket");
            assert!(
                open_socket(&root, "../x", me).is_err(),
                "nothing outside the chroot"
            );
            fs::remove_dir_all(&dir).unwrap();
        }

        /// R-016 design §六 check 9: a `cgroup_root` the `memory` controller does not reach
        /// (here not a cgroup at all) fails, so `Volatile` stays off.
        #[test]
        fn the_egress_socket_belongs_to_the_world_and_is_reached_by_its_name() {
            if linux_sys::current_euid_egid().0 != 0 {
                eprintln!("skipped: needs root to give the socket away");
                return;
            }
            let dir = std::env::temp_dir().join(format!("fc-egress-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            // Longer than a socket address may be.
            let root = dir.join("x".repeat(120));
            fs::create_dir_all(&root).unwrap();
            let listener = bind_egress_socket(&root, 1_234_567).unwrap();
            let md = fs::symlink_metadata(root.join("v.sock_1080")).unwrap();
            assert_eq!((md.uid(), md.gid()), (1_234_567, 1_234_567));
            assert_eq!(md.permissions().mode() & 0o777, 0o600);
            let fd = linux_sys::open_dir_nofollow_cloexec(&root).unwrap();
            open_socket(&fd, "v.sock_1080", 1_234_567).unwrap();
            listener.accept().unwrap();
            assert!(bind_egress_socket(&root, 1_234_567).is_err());
            fs::remove_dir_all(&dir).unwrap();
        }

        struct StopRecorder(Arc<Mutex<Vec<bool>>>, PathBuf);
        impl EgressGuard for StopRecorder {
            fn stop(&mut self) -> Result<(), SandboxError> {
                // The chroot must still be there: the gateway goes first.
                self.0.lock().unwrap().push(self.1.exists());
                Err(SandboxError::Io(io::Error::other("still there")))
            }
        }

        #[test]
        fn teardown_stops_the_gateway_first_and_goes_on_when_that_fails() {
            let dir = std::env::temp_dir().join(format!("fc-gwstop-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("w/root")).unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let mut world = WorldPaths {
                cgroup: dir.join("no-cgroup"),
                dir: dir.join("w"),
                netns: dir.join("no-netns"),
                disks: Vec::new(),
                staging: Vec::new(),
                vmem: None,
                disk_size: 0,
                jailer: None,
                egress: Some(Box::new(StopRecorder(Arc::clone(&seen), dir.join("w")))),
            };
            assert!(world.teardown().is_err());
            assert_eq!(*seen.lock().unwrap(), [true]);
            assert!(!dir.join("w").exists());
            fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn the_network_goes_even_when_the_chroot_cannot_be_deleted() {
            let dir = std::env::temp_dir().join(format!("fc-nsstop-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            // Not a directory, so deleting it as one fails.
            fs::write(dir.join("w"), "").unwrap();
            fs::write(dir.join("netns"), "").unwrap();
            let mut world = WorldPaths {
                cgroup: dir.join("no-cgroup"),
                dir: dir.join("w"),
                netns: dir.join("netns"),
                disks: Vec::new(),
                staging: Vec::new(),
                vmem: None,
                disk_size: 0,
                jailer: None,
                egress: None,
            };
            assert!(world.teardown().is_err());
            assert!(!dir.join("netns").exists());
            fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn a_volatile_cgroup_without_the_memory_controller_is_refused() {
            let dir = fake_vm_dir("volatile-no-cgroup");
            let err = prepare_volatile_cgroup(&dir.join("forkloom.slice")).unwrap_err();
            assert!(matches!(err, SandboxError::Cgroup { .. }), "{err:?}");
            assert!(
                !dir.join("forkloom.slice/volatile/memory.max").exists(),
                "no file is made up"
            );
            fs::remove_dir_all(&dir).unwrap();
        }

        /// R-016 design §七: `<cgroup_root>/volatile` gets `memory.max` `max` and keeps working
        /// when it already exists. Needs root and cgroup v2.
        #[test]
        fn the_volatile_cgroup_is_set_up_and_reused() {
            if linux_sys::current_euid_egid().0 != 0 {
                eprintln!("skipped: needs root for cgroup v2");
                return;
            }
            let root = Path::new(crate::DEFAULT_CGROUP_SLICE_ROOT)
                .join(format!("test-volatile-{}", std::process::id()));
            for _ in 0..2 {
                let fd = prepare_volatile_cgroup(&root).unwrap();
                drop(fd);
                let cg = root.join(VOLATILE_CGROUP);
                assert_eq!(
                    fs::read_to_string(cg.join("memory.max")).unwrap().trim(),
                    "max"
                );
                assert!(
                    fs::read_to_string(root.join("cgroup.subtree_control"))
                        .unwrap()
                        .split_whitespace()
                        .any(|c| c == "memory")
                );
            }
            fs::remove_dir(root.join(VOLATILE_CGROUP)).unwrap();
            fs::remove_dir(&root).unwrap();
        }

        /// R-017 P2 C3: a `<cgroup_root>/volatile` left frozen (only root outside agentd can do
        /// that) is thawed when it is reused, or the first helper child would hang in it.
        /// Needs root and cgroup v2.
        #[test]
        fn a_frozen_volatile_cgroup_is_thawed_when_reused() {
            if linux_sys::current_euid_egid().0 != 0 {
                eprintln!("skipped: needs root for cgroup v2");
                return;
            }
            let root = Path::new(crate::DEFAULT_CGROUP_SLICE_ROOT)
                .join(format!("test-volatile-frozen-{}", std::process::id()));
            let cg = root.join(VOLATILE_CGROUP);
            drop(prepare_volatile_cgroup(&root).unwrap());
            fs::write(cg.join("cgroup.freeze"), "1").unwrap();
            drop(prepare_volatile_cgroup(&root).unwrap());
            let freeze = fs::read_to_string(cg.join("cgroup.freeze")).unwrap();
            fs::remove_dir(&cg).unwrap();
            fs::remove_dir(&root).unwrap();
            assert_eq!(freeze.trim(), "0");
        }

        /// A backend over one end of a socketpair; nothing on the host is ever torn down.
        fn backend_over(sock: UnixStream, ping_timeout: Duration) -> FirecrackerWorldBackend {
            let world_id = WorldId::try_random().unwrap();
            let info = WorldInfo {
                world_id,
                epoch: aos_types::EpochId::new(3).unwrap(),
                driver_name: "firecracker",
                host_pid: None,
                cgroup_path: None,
                seccomp_enabled: true,
                userns_enabled: false,
                netns_isolated: true,
            };
            let world = WorldPaths {
                cgroup: "/nonexistent/cgroup".into(),
                dir: "/nonexistent/dir".into(),
                netns: "/nonexistent/netns".into(),
                disks: Vec::new(),
                staging: Vec::new(),
                vmem: None,
                disk_size: 0,
                jailer: None,
                egress: None,
            };
            FirecrackerWorldBackend::new(
                info,
                VsockConn::with_cancel(sock, None).unwrap(),
                world,
                None,
                300_000,
                ping_timeout,
                // The tests below use the ping timeout as the snapshot deadline.
                ping_timeout,
                512 << 20,
            )
        }

        /// R-014 N3: a `FreezeAndSync` that never gets an answer ends at the snapshot deadline
        /// and poisons the handle; nothing else may use the connection afterwards.
        #[test]
        fn a_silent_guest_freeze_ends_at_the_snapshot_deadline_and_poisons() {
            let (a, b) = UnixStream::pair().unwrap();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(3));
                drop(b);
            });
            let mut be = backend_over(a, Duration::from_millis(500));
            let start = Instant::now();
            assert!(be.freeze_for_snapshot(FreezeOptions::disk_clean()).is_err());
            assert!(start.elapsed() < Duration::from_secs(2));
            assert!(be.poisoned);
            assert!(be.ping(1).is_err());
        }

        /// R-014 N3: a guest that refuses `FreezeAndSync` has rolled back to `Ready`; the
        /// handle stays usable.
        #[test]
        fn a_refused_freeze_leaves_the_handle_usable() {
            use aos_guest::{
                ErrorCode, FrameCodec, GuestResponse, RequestEnvelope, ResponseEnvelope,
            };
            let (a, b) = UnixStream::pair().unwrap();
            thread::spawn(move || {
                let codec = FrameCodec::default();
                let (mut r, mut w) = (b.try_clone().unwrap(), b);
                let req: RequestEnvelope = codec.read_frame(&mut r).unwrap().unwrap();
                let resp = GuestResponse::Error {
                    code: ErrorCode::InvalidStateTransition,
                    message: "busy".into(),
                };
                codec
                    .write_frame(&mut w, &ResponseEnvelope::new(req.req_id, resp))
                    .unwrap();
                thread::sleep(Duration::from_secs(1));
            });
            let mut be = backend_over(a, Duration::from_millis(500));
            let err = be
                .freeze_for_snapshot(FreezeOptions::disk_clean())
                .unwrap_err();
            assert!(matches!(err, SandboxError::GuestError { .. }), "{err:?}");
            assert!(!be.poisoned);
            assert!(be.conn.is_some());
        }

        #[test]
        fn a_closed_connection_makes_the_handle_unusable() {
            let (a, _b) = UnixStream::pair().unwrap();
            let mut be = backend_over(a, Duration::from_millis(500));
            be.conn = None;
            assert!(matches!(
                be.ping(1),
                Err(SandboxError::ProtocolViolation(_))
            ));
        }

        /// A guest on the other end of `sock` that acknowledges one `FreezeAndSync`.
        fn guest_that_freezes(sock: UnixStream) {
            use aos_guest::{FrameCodec, GuestResponse, RequestEnvelope, ResponseEnvelope};
            thread::spawn(move || {
                let codec = FrameCodec::default();
                let (mut r, mut w) = (sock.try_clone().unwrap(), sock);
                let req: RequestEnvelope = codec.read_frame(&mut r).unwrap().unwrap();
                let resp = GuestResponse::FrozenAck {
                    disk_clean: true,
                    frozen_elapsed_ms: 0,
                    syncfs_elapsed_ms: 0,
                    synced_paths: 0,
                };
                codec
                    .write_frame(&mut w, &ResponseEnvelope::new(req.req_id, resp))
                    .unwrap();
                thread::sleep(Duration::from_secs(1));
            });
        }

        /// A Firecracker API on `<dir>/root/api.sock` that answers up to `n` requests with the
        /// status `answer` gives for `"<method> <path> <body>"`, or closes the connection
        /// unanswered for `None`. Returns those request lines, once `n` came or 3 s passed.
        fn fake_api(
            dir: &Path,
            n: usize,
            mut answer: impl FnMut(&str) -> Option<u16> + Send + 'static,
        ) -> thread::JoinHandle<Vec<String>> {
            fs::create_dir_all(dir.join("root")).unwrap();
            let listener = UnixListener::bind(dir.join("root/api.sock")).unwrap();
            listener.set_nonblocking(true).unwrap();
            thread::spawn(move || {
                let end = Instant::now() + Duration::from_secs(3);
                let mut seen = Vec::new();
                while seen.len() < n && Instant::now() < end {
                    let mut s = match listener.accept() {
                        Ok((s, _)) => s,
                        Err(_) => {
                            thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                    };
                    s.set_nonblocking(false).unwrap();
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    let head = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i;
                        }
                        let k = s.read(&mut chunk).unwrap();
                        buf.extend_from_slice(&chunk[..k]);
                    };
                    let text = String::from_utf8_lossy(&buf[..head]).into_owned();
                    let len: usize = text
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .map_or(0, |v| v.trim().parse().unwrap());
                    while buf.len() < head + 4 + len {
                        let k = s.read(&mut chunk).unwrap();
                        buf.extend_from_slice(&chunk[..k]);
                    }
                    let first = text.lines().next().unwrap_or("");
                    let line = format!(
                        "{} {}",
                        first.trim_end_matches(" HTTP/1.1"),
                        String::from_utf8_lossy(&buf[head + 4..head + 4 + len])
                    );
                    if let Some(status) = answer(&line) {
                        let _ = s.write_all(format!("HTTP/1.1 {status} \r\n\r\n").as_bytes());
                    }
                    seen.push(line);
                }
                seen
            })
        }

        /// A backend whose chroot is `<dir>/root` with its API answered by [`fake_api`], its
        /// guest by [`guest_that_freezes`], and a block store over `<dir>/pool` that holds the
        /// World's staging files. Its cgroup does not exist, so the reconnect after the
        /// snapshot fails and poisons the handle.
        fn backend_with_fake_vm(dir: &Path) -> (FirecrackerWorldBackend, BlockStore, PathBuf) {
            let (a, b) = UnixStream::pair().unwrap();
            guest_that_freezes(b);
            let mut be = backend_over(a, Duration::from_millis(500));
            be.world.dir = dir.to_path_buf();
            be.h = linux_sys::current_euid_egid().0;
            let tree = aos_store::TreeStore::open(aos_store::TreeStoreConfig::for_testing(
                dir.join("pool"),
            ))
            .unwrap();
            let store = BlockStore::new(tree);
            let [mem, _] = store
                .create_world_staging(&format!("w-{}", be.info.world_id))
                .unwrap();
            (be, store, mem)
        }

        fn fake_vm_dir(name: &str) -> PathBuf {
            let dir = std::env::temp_dir().join(format!("fc-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            dir
        }

        /// Firecracker answers its API one request at a time, so once it answers `Resumed`, a
        /// `snapshot/create` the driver gave up on has finished writing; what it wrote after
        /// the first truncation must not stay in the staging file.
        #[test]
        fn a_snapshot_written_after_the_driver_gave_up_is_truncated_once_resumed() {
            let dir = fake_vm_dir("late-snapshot");
            let (mut be, store, mem) = backend_with_fake_vm(&dir);
            let late = mem.clone();
            let api = fake_api(&dir, 3, move |line| {
                if line.contains("/snapshot/create") {
                    None
                } else {
                    if line.contains("Resumed") {
                        fs::write(&late, b"memory written late").unwrap();
                    }
                    Some(204)
                }
            });
            let targets = store
                .create_snapshot_targets(aos_types::FrameId::random())
                .unwrap();
            let err = be
                .checkpoint_vm(&store, &targets, FreezeOptions::disk_clean(), None)
                .unwrap_err();
            let seen = api.join().unwrap();
            assert!(
                matches!(
                    err,
                    SandboxError::SnapshotFailed {
                        stage: "snapshot_create",
                        ..
                    }
                ),
                "{err:?}"
            );
            assert_eq!(seen.len(), 3, "{seen:?}");
            assert!(seen[2].contains("Resumed"), "{seen:?}");
            assert_eq!(
                fs::metadata(&mem).unwrap().len(),
                0,
                "the late snapshot stayed"
            );
            assert!(be.poisoned, "the fake guest cannot be reconnected");
            fs::remove_dir_all(&dir).unwrap();
        }

        /// A `Paused` request without an answer may still have paused the VM: `Resumed` is
        /// sent anyway, and its refusal (the VM was running) is not an error by itself.
        #[test]
        fn a_pause_without_an_answer_is_still_resumed() {
            let dir = fake_vm_dir("unanswered-pause");
            let (mut be, store, _) = backend_with_fake_vm(&dir);
            let api = fake_api(&dir, 2, |line| (!line.contains("Paused")).then_some(400));
            let targets = store
                .create_snapshot_targets(aos_types::FrameId::random())
                .unwrap();
            let err = be
                .checkpoint_vm(&store, &targets, FreezeOptions::disk_clean(), None)
                .unwrap_err();
            let seen = api.join().unwrap();
            assert!(
                matches!(err, SandboxError::SnapshotFailed { stage: "pause", .. }),
                "{err:?}"
            );
            assert_eq!(seen.len(), 2, "{seen:?}");
            assert!(seen[0].contains("Paused"), "{seen:?}");
            assert!(
                seen[1].starts_with("PATCH /vm") && seen[1].contains("Resumed"),
                "{seen:?}"
            );
            fs::remove_dir_all(&dir).unwrap();
        }

        /// Bytes of the reserved tmpfs staging file in the tests below.
        const RESERVED: u64 = 1 << 20;

        /// [`backend_with_fake_vm`] spawned with a tmpfs staging file: `<dir>/vsnap`, already
        /// reserved to [`RESERVED`] bytes, and `Volatile` targets.
        fn volatile_backend(
            dir: &Path,
        ) -> (FirecrackerWorldBackend, BlockStore, File, SnapshotTargets) {
            let (mut be, store, _) = backend_with_fake_vm(dir);
            let vmem = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(dir.join("vsnap"))
                .unwrap();
            vmem.set_len(RESERVED).unwrap();
            be.world.vmem = Some(vmem.try_clone().unwrap());
            let targets = store
                .create_volatile_snapshot_targets(aos_types::FrameId::random())
                .unwrap();
            (be, store, vmem, targets)
        }

        /// R-016 P2 C6: Firecracker writes the tmpfs staging file only after `snapshot/create`,
        /// so a refused `FreezeAndSync` frees the reserved pages at once.
        #[test]
        fn a_refused_freeze_truncates_the_tmpfs_staging_file_at_once() {
            use aos_guest::{FrameCodec, GuestResponse, RequestEnvelope, ResponseEnvelope};
            let dir = fake_vm_dir("volatile-refused-freeze");
            let (a, b) = UnixStream::pair().unwrap();
            thread::spawn(move || {
                let codec = FrameCodec::default();
                let (mut r, mut w) = (b.try_clone().unwrap(), b);
                let req: RequestEnvelope = codec.read_frame(&mut r).unwrap().unwrap();
                let resp = GuestResponse::Error {
                    code: aos_guest::ErrorCode::InvalidStateTransition,
                    message: "busy".into(),
                };
                codec
                    .write_frame(&mut w, &ResponseEnvelope::new(req.req_id, resp))
                    .unwrap();
                thread::sleep(Duration::from_secs(1));
            });
            let (_, store, vmem, targets) = volatile_backend(&dir);
            let mut be = backend_over(a, Duration::from_millis(500));
            be.world.vmem = Some(vmem.try_clone().unwrap());
            let err = be
                .checkpoint_vm(&store, &targets, FreezeOptions::disk_clean(), Some(&vmem))
                .unwrap_err();
            assert!(matches!(err, SandboxError::GuestError { .. }), "{err:?}");
            assert_eq!(vmem.metadata().unwrap().len(), 0);
            assert!(!be.poisoned);
            fs::remove_dir_all(&dir).unwrap();
        }

        /// R-016 P2 C6: a `Paused` without an answer means `snapshot/create` was never sent,
        /// so the tmpfs staging file is truncated.
        #[test]
        fn a_failed_pause_truncates_the_tmpfs_staging_file() {
            let dir = fake_vm_dir("volatile-failed-pause");
            let (mut be, store, vmem, targets) = volatile_backend(&dir);
            let api = fake_api(&dir, 2, |_| Some(400));
            let err = be
                .checkpoint_vm(&store, &targets, FreezeOptions::disk_clean(), Some(&vmem))
                .unwrap_err();
            let seen = api.join().unwrap();
            assert!(
                matches!(err, SandboxError::SnapshotFailed { stage: "pause", .. }),
                "{err:?}"
            );
            assert_eq!(seen.len(), 2, "{seen:?}");
            assert!(
                !seen.iter().any(|l| l.contains("/snapshot/create")),
                "{seen:?}"
            );
            assert_eq!(vmem.metadata().unwrap().len(), 0);
            fs::remove_dir_all(&dir).unwrap();
        }

        /// R-016 P2 C6: when the chroot cannot be opened, `snapshot/create` is never sent and
        /// `Resumed` cannot be, so the World is poisoned, yet the tmpfs staging file is
        /// truncated: Firecracker never writes it.
        #[test]
        fn an_unopenable_chroot_still_truncates_the_tmpfs_staging_file() {
            let dir = fake_vm_dir("volatile-no-chroot");
            let (mut be, store, vmem, targets) = volatile_backend(&dir);
            be.world.dir = dir.join("gone");
            let err = be
                .checkpoint_vm(&store, &targets, FreezeOptions::disk_clean(), Some(&vmem))
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    SandboxError::SnapshotFailed {
                        stage: "open_chroot",
                        ..
                    }
                ),
                "{err:?}"
            );
            assert!(be.poisoned);
            assert_eq!(vmem.metadata().unwrap().len(), 0);
            fs::remove_dir_all(&dir).unwrap();
        }

        /// R-016 design §四 (R-016-C3): after a `snapshot/create` given up on, the tmpfs
        /// staging file keeps its pages until `Resumed` is answered, then is truncated.
        #[test]
        fn a_volatile_snapshot_given_up_on_is_truncated_only_once_resumed() {
            let dir = fake_vm_dir("volatile-late-snapshot");
            let (mut be, store, vmem, targets) = volatile_backend(&dir);
            let at_resume = Arc::new(Mutex::new(None));
            let (seen_len, path) = (at_resume.clone(), dir.join("vsnap"));
            let api = fake_api(&dir, 3, move |line| {
                if line.contains("/snapshot/create") {
                    None
                } else {
                    if line.contains("Resumed") {
                        *seen_len.lock().unwrap() = Some(fs::metadata(&path).unwrap().len());
                    }
                    Some(204)
                }
            });
            let err = be
                .checkpoint_vm(&store, &targets, FreezeOptions::disk_clean(), Some(&vmem))
                .unwrap_err();
            let seen = api.join().unwrap();
            assert!(
                matches!(
                    err,
                    SandboxError::SnapshotFailed {
                        stage: "snapshot_create",
                        ..
                    }
                ),
                "{err:?}"
            );
            assert!(
                seen[1].contains("\"mem_file_path\":\"/snap.vmem\""),
                "{seen:?}"
            );
            assert_eq!(
                *at_resume.lock().unwrap(),
                Some(RESERVED),
                "truncated before Resumed"
            );
            assert_eq!(vmem.metadata().unwrap().len(), 0);
            fs::remove_dir_all(&dir).unwrap();
        }

        /// R-016 design §四: if `Resumed` fails after `snapshot/create` was sent, Firecracker
        /// may still write the tmpfs staging file, so it keeps its reserved pages and the
        /// handle is poisoned.
        #[test]
        fn a_failed_resume_keeps_the_tmpfs_staging_file_reserved() {
            let dir = fake_vm_dir("volatile-failed-resume");
            let (mut be, store, vmem, targets) = volatile_backend(&dir);
            let api = fake_api(&dir, 3, |line| {
                if line.contains("/snapshot/create") {
                    None
                } else if line.contains("Resumed") {
                    Some(400)
                } else {
                    Some(204)
                }
            });
            let err = be
                .checkpoint_vm(&store, &targets, FreezeOptions::disk_clean(), Some(&vmem))
                .unwrap_err();
            assert_eq!(api.join().unwrap().len(), 3);
            assert!(
                matches!(
                    err,
                    SandboxError::SnapshotFailed {
                        stage: "snapshot_create",
                        ..
                    }
                ),
                "{err:?}"
            );
            assert!(be.is_poisoned());
            assert_eq!(be.host_uid(), Some(be.h));
            assert_eq!(vmem.metadata().unwrap().len(), RESERVED);
            fs::remove_dir_all(&dir).unwrap();
        }

        /// The memory target and the tmpfs staging file must agree, and a World spawned
        /// without one takes no `Volatile` snapshot; nothing reaches the guest, and a staging
        /// file passed in is truncated (nothing can write it).
        #[test]
        fn a_mismatched_memory_target_is_refused_before_the_freeze() {
            let dir = fake_vm_dir("volatile-mismatch");
            let (mut be, store, vmem, targets) = volatile_backend(&dir);
            let durable = store
                .create_snapshot_targets(aos_types::FrameId::random())
                .unwrap();
            let err = be
                .checkpoint_vm(&store, &targets, FreezeOptions::disk_clean(), None)
                .unwrap_err();
            assert!(matches!(err, SandboxError::InvalidConfig(_)), "{err:?}");
            assert_eq!(vmem.metadata().unwrap().len(), RESERVED);
            let unbound = be.world.vmem.take();
            for (t, bound) in [(&durable, unbound), (&targets, None)] {
                be.world.vmem = bound;
                vmem.set_len(RESERVED).unwrap();
                let err = be
                    .checkpoint_vm(&store, t, FreezeOptions::disk_clean(), Some(&vmem))
                    .unwrap_err();
                assert!(matches!(err, SandboxError::InvalidConfig(_)), "{err:?}");
                assert_eq!(vmem.metadata().unwrap().len(), 0);
            }
            assert!(
                be.conn.is_some() && !be.poisoned,
                "the guest was not asked to freeze"
            );
            fs::remove_dir_all(&dir).unwrap();
        }

        /// A guest behind `<dir>/root/v.sock` (cgroup `<dir>/cg` populated) that accepts one
        /// connection per entry of `nonce_offsets`: `None` closes it right after `OK`, `Some(d)`
        /// answers the first `Ping` with a `Pong` whose nonce is off by `d`.
        fn fake_vsock_guest(
            dir: &Path,
            nonce_offsets: Vec<Option<u64>>,
        ) -> (WorldPaths, OwnedFd, thread::JoinHandle<()>) {
            use aos_guest::{
                FrameCodec, GuestRequest, GuestResponse, RequestEnvelope, ResponseEnvelope,
            };
            fs::create_dir_all(dir.join("root")).unwrap();
            fs::create_dir_all(dir.join("cg")).unwrap();
            fs::write(dir.join("cg/cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
            let listener = UnixListener::bind(dir.join("root/v.sock")).unwrap();
            let guest = thread::spawn(move || {
                for (i, offset) in nonce_offsets.into_iter().enumerate() {
                    let (mut s, _) = listener.accept().unwrap();
                    let mut line = Vec::new();
                    let mut b = [0u8; 1];
                    while b[0] != b'\n' {
                        s.read_exact(&mut b).unwrap();
                        line.push(b[0]);
                    }
                    assert_eq!(line, format!("CONNECT {GUEST_VSOCK_PORT}\n").as_bytes());
                    s.write_all(format!("OK {}\n", 1000 + i).as_bytes())
                        .unwrap();
                    let Some(offset) = offset else {
                        continue; // reset: closed right after OK
                    };
                    let codec = FrameCodec::default();
                    let req: RequestEnvelope = codec.read_frame(&mut s).unwrap().unwrap();
                    let GuestRequest::Ping { nonce } = req.payload else {
                        panic!("expected Ping, got {:?}", req.payload);
                    };
                    let pong = GuestResponse::Pong {
                        nonce: nonce.wrapping_add(offset),
                        state: AgentState::Ready,
                        uptime_ms: 0,
                        pid: 1,
                        epoch_generation: 0,
                    };
                    codec
                        .write_frame(&mut s, &ResponseEnvelope::new(req.req_id, pong))
                        .unwrap();
                    thread::sleep(Duration::from_millis(200));
                }
            });
            let world = WorldPaths {
                cgroup: dir.join("cg"),
                dir: dir.to_path_buf(),
                netns: "/nonexistent/netns".into(),
                disks: Vec::new(),
                staging: Vec::new(),
                vmem: None,
                disk_size: 0,
                jailer: None,
                egress: None,
            };
            let root_fd = OwnedFd::from(File::open(dir.join("root")).unwrap());
            (world, root_fd, guest)
        }

        /// R-015-C1: the guest may reset a vsock connection it already accepted (a restored
        /// VM handles its transport reset late). The first `Ping` is retried on a new
        /// connection until the handshake deadline.
        #[test]
        fn a_connection_reset_after_ok_is_retried_until_the_deadline() {
            let dir = fake_vm_dir("vsock-reset");
            let (mut world, root_fd, guest) = fake_vsock_guest(&dir, vec![None, Some(0)]);
            let h = linux_sys::current_euid_egid().0;
            let deadline = Instant::now() + Duration::from_secs(5);
            let (_conn, pong) = connect_guest(&mut world, &root_fd, h, deadline).unwrap();
            assert_eq!(pong.state, AgentState::Ready);
            guest.join().unwrap();
            fs::remove_dir_all(&dir).unwrap();
        }

        /// What the guest does say is not retried: a wrong `Pong` ends the handshake at once.
        #[test]
        fn a_wrong_answer_to_the_first_ping_is_not_retried() {
            let dir = fake_vm_dir("vsock-wrong-pong");
            let (mut world, root_fd, guest) = fake_vsock_guest(&dir, vec![Some(1)]);
            let h = linux_sys::current_euid_egid().0;
            let deadline = Instant::now() + Duration::from_secs(30);
            let Err(err) = connect_guest(&mut world, &root_fd, h, deadline) else {
                panic!("the handshake succeeded");
            };
            assert!(
                matches!(&err, SandboxError::HandshakeFailed(m) if m.contains("nonce mismatch")),
                "{err:?}"
            );
            assert!(
                Instant::now() + Duration::from_secs(25) < deadline,
                "retried"
            );
            guest.join().unwrap();
            fs::remove_dir_all(&dir).unwrap();
        }

        /// R-013-N2: a reply dribbled one byte at a time, each within the per-read timeout,
        /// must still end at the request's deadline.
        #[test]
        fn a_dribbled_api_response_ends_at_the_deadline() {
            let (a, mut b) = UnixStream::pair().unwrap();
            thread::spawn(move || {
                for byte in b"HTTP/1.1 204 \r\n\r\n" {
                    thread::sleep(Duration::from_millis(150));
                    if b.write_all(&[*byte]).is_err() {
                        return;
                    }
                }
            });
            let start = Instant::now();
            let r = api_exchange_with(
                a,
                b"PUT /x HTTP/1.1\r\n\r\n",
                Duration::from_secs(1),
                &Abort::default(),
            );
            let took = start.elapsed();
            assert!(r.is_err(), "the dribble outlasts the deadline: {r:?}");
            assert!(took < Duration::from_secs(2), "ended after {took:?}");
        }

        /// R-020 D16: a set cancel flag ends a wait on a silent peer long before the overall
        /// deadline, as `ConnectionAborted` (never `Interrupted`, which callers retry); a
        /// silent slice alone is not an error.
        #[test]
        fn a_cancel_flag_ends_a_silent_api_exchange_as_aborted() {
            let (a, b) = UnixStream::pair().unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&cancel);
            thread::spawn(move || {
                // Silent for several slices, then cancel.
                thread::sleep(CANCEL_SLICE * 3);
                flag.store(true, Ordering::SeqCst);
            });
            let abort = Abort {
                deadline: Some(Instant::now() + Duration::from_secs(60)),
                cancel: Some(cancel),
            };
            let start = Instant::now();
            let r = api_exchange_with(
                a,
                b"PUT /x HTTP/1.1\r\n\r\n",
                Duration::from_secs(60),
                &abort,
            );
            let took = start.elapsed();
            let e = r.expect_err("cancelled");
            assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted, "{e}");
            assert!(took < Duration::from_secs(30), "far below the deadline");
            drop(b);
        }

        /// R-020 D16, N2: an `InspectStream` sends `Inspect` with the host's limits, passes the
        /// guest's frames through, and a guest that then goes silent is ended by the cancel
        /// flag far below the deadline, as `ConnectionAborted`.
        #[test]
        fn an_inspect_stream_passes_frames_and_a_silent_guest_ends_on_cancel() {
            use aos_guest::{FrameCodec, GuestRequest, RequestEnvelope, ResponseEnvelope};
            let (host, guest) = UnixStream::pair().unwrap();
            let req = InspectRequest {
                max_changes: 7,
                max_bytes: 8,
                max_base_entries: 9,
                chunk_bytes: 10,
            };
            let fake = thread::spawn(move || {
                let codec = FrameCodec::default();
                let (mut r, mut w) = (guest.try_clone().unwrap(), guest);
                let env: RequestEnvelope = codec.read_frame(&mut r).unwrap().unwrap();
                let GuestRequest::Inspect {
                    max_changes,
                    max_bytes,
                    max_base_entries,
                    chunk_bytes,
                } = env.payload
                else {
                    panic!("expected Inspect, got {:?}", env.payload);
                };
                assert_eq!(
                    (max_changes, max_bytes, max_base_entries, chunk_bytes),
                    (7, 8, 9, 10)
                );
                let devices = GuestResponse::InspectDevices {
                    base_bytes: 4096,
                    target_bytes: 8192,
                };
                codec
                    .write_frame(&mut w, &ResponseEnvelope::new(env.req_id, devices))
                    .unwrap();
                // Silent until the host hangs up.
                let mut buf = [0u8; 1];
                let _ = r.read(&mut buf);
            });
            let cancel = Arc::new(AtomicBool::new(false));
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut s =
                InspectStream::over_socket(host, req, (4096, 8192), deadline, Arc::clone(&cancel))
                    .unwrap();
            assert_eq!(s.device_bytes(), (4096, 8192));
            match s.next_frame().unwrap() {
                GuestResponse::InspectDevices {
                    base_bytes: 4096,
                    target_bytes: 8192,
                } => {}
                other => panic!("unexpected {other:?}"),
            }
            let flag = Arc::clone(&cancel);
            thread::spawn(move || {
                thread::sleep(CANCEL_SLICE * 2);
                flag.store(true, Ordering::SeqCst);
            });
            let start = Instant::now();
            let e = s.next_frame().expect_err("cancelled");
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "far below the deadline"
            );
            let kind = match &e {
                SandboxError::Io(e) | SandboxError::Codec(CodecError::Io(e)) => e.kind(),
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(kind, io::ErrorKind::ConnectionAborted);
            s.finish().unwrap();
            fake.join().unwrap();
        }

        /// R-020 D16: with a cancel flag that stays clear, the overall deadline still ends the
        /// wait, as `TimedOut`.
        #[test]
        fn an_abort_deadline_ends_a_silent_api_exchange_as_timed_out() {
            let (a, b) = UnixStream::pair().unwrap();
            let abort = Abort {
                deadline: Some(Instant::now() + CANCEL_SLICE * 2),
                cancel: Some(Arc::new(AtomicBool::new(false))),
            };
            let r = api_exchange_with(
                a,
                b"PUT /x HTTP/1.1\r\n\r\n",
                Duration::from_secs(60),
                &abort,
            );
            let e = r.expect_err("timed out");
            assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
            drop(b);
        }

        /// R-013-N2/C6: a guest that never answers `Ping` must not hang the caller.
        #[test]
        fn a_silent_guest_ping_ends_at_its_timeout_and_poisons() {
            let (a, b) = UnixStream::pair().unwrap();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(3));
                drop(b);
            });
            let mut be = backend_over(a, Duration::from_millis(500));
            let start = Instant::now();
            assert!(be.ping(7).is_err());
            let took = start.elapsed();
            assert!(took < Duration::from_secs(2), "ended after {took:?}");
            assert!(be.poisoned);
        }

        /// R-013-N2: an `Exec` whose guest keeps sending output past the timeout ends at
        /// timeout + grace, not when the guest stops.
        #[test]
        fn exec_output_past_the_timeout_ends_at_timeout_plus_grace() {
            use aos_guest::{
                BytesPayload, FrameCodec, GuestResponse, OutputStream, RequestEnvelope,
                ResponseEnvelope,
            };
            let (a, mut b) = UnixStream::pair().unwrap();
            thread::spawn(move || {
                let codec = FrameCodec::default();
                let mut r = b.try_clone().unwrap();
                let Ok(Some(req)) = codec.read_frame::<_, RequestEnvelope>(&mut r) else {
                    return;
                };
                for seq in 0..20 {
                    thread::sleep(Duration::from_millis(250));
                    let chunk = GuestResponse::OutputChunk {
                        exec_id: "e".into(),
                        stream: OutputStream::Stdout,
                        seq,
                        data: BytesPayload::new(b"x".to_vec()),
                    };
                    let env = ResponseEnvelope::new(req.req_id, chunk);
                    if codec.write_frame(&mut b, &env).is_err() {
                        return;
                    }
                }
            });
            let mut be = backend_over(a, Duration::from_secs(10));
            let mut req = ExecRequest::new("e", vec!["true".into()]);
            req.timeout = Some(Duration::from_millis(100));
            let start = Instant::now();
            assert!(be.exec_streaming(req, &mut |_| {}).is_err());
            let took = start.elapsed();
            assert!(
                took < EXEC_SOCKET_TIMEOUT_GRACE + Duration::from_millis(1500),
                "ended after {took:?}"
            );
            assert!(be.poisoned);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    /// Hands out its data `step` bytes per `read`.
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn the_vsock_reply_is_read_byte_by_byte_and_leaves_the_rest() {
        let data = b"OK 1073741824\n\x00\x00\x00\x05hello";
        let mut r = Trickle { data, step: 4096 };
        assert_eq!(read_vsock_reply(&mut r).unwrap(), 1_073_741_824);
        assert_eq!(
            r.data, b"\x00\x00\x00\x05hello",
            "nothing after the newline is consumed"
        );
    }

    #[test]
    fn bad_vsock_replies_are_refused() {
        for data in [
            &b"FAILURE\n"[..],
            b"OK\n",
            b"OK \n",
            b"OK 12x\n",
            b"ok 12\n",
            b"OK -1\n",
            b"OK 99999999999\n",
            b"\xffOK 1\n",
        ] {
            let mut r = Trickle { data, step: 1 };
            assert_eq!(
                read_vsock_reply(&mut r).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{data:?}"
            );
        }
        let long = [b'7'; 200];
        let mut r = Trickle {
            data: &long,
            step: 1,
        };
        assert_eq!(
            read_vsock_reply(&mut r).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            r.data.len(),
            200 - MAX_VSOCK_REPLY,
            "it stops reading at the cap"
        );
        let mut r = Trickle {
            data: b"OK 5",
            step: 1,
        };
        assert_eq!(
            read_vsock_reply(&mut r).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn api_responses_are_parsed_across_partial_reads() {
        let data = b"HTTP/1.1 400 Bad Request\r\nServer: Firecracker API\r\ncontent-length: 21\r\n\r\n{\"fault_message\":\"x\"}";
        for step in [1, 7, 4096] {
            let mut r = Trickle { data, step };
            let (status, body) = read_api_response(&mut r).unwrap();
            assert_eq!(status, 400);
            assert_eq!(body, b"{\"fault_message\":\"x\"}");
        }
        let mut r = Trickle {
            data: b"HTTP/1.1 204 \r\n\r\n",
            step: 3,
        };
        assert_eq!(read_api_response(&mut r).unwrap(), (204, Vec::new()));
    }

    #[test]
    fn bad_api_responses_are_refused() {
        let cases: [&[u8]; 5] = [
            b"HTTP/1.0 200 OK\r\n\r\n",
            b"garbage\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxy",
        ];
        for data in cases {
            let mut r = Trickle { data, step: 4096 };
            assert_eq!(
                read_api_response(&mut r).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{:?}",
                String::from_utf8_lossy(data)
            );
        }
        let endless = vec![b'a'; MAX_API_RESPONSE * 2];
        let mut r = Trickle {
            data: &endless,
            step: 4096,
        };
        assert_eq!(
            read_api_response(&mut r).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut r = Trickle {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
            step: 1,
        };
        assert_eq!(
            read_api_response(&mut r).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn a_content_length_near_usize_max_is_refused_not_wrapped() {
        // R-013-N1: head + 4 + len must not wrap around past the cap.
        let head = "HTTP/1.1 200 OK\r\nContent-Length: ";
        for len in [usize::MAX, usize::MAX - (head.len() + 20 + 4) + 1] {
            let data = format!("{head}{len:0>20}\r\n\r\nxyz");
            let mut r = Trickle {
                data: data.as_bytes(),
                step: 4096,
            };
            assert_eq!(
                read_api_response(&mut r).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "Content-Length {len}"
            );
        }
    }

    #[test]
    fn the_request_carries_its_body_length() {
        let req = api_request("PUT", "/actions", r#"{"action_type":"InstanceStart"}"#);
        let text = String::from_utf8(req).unwrap();
        assert!(text.starts_with("PUT /actions HTTP/1.1\r\n"));
        assert!(text.contains("Content-Length: 31\r\n"));
        assert!(text.ends_with("\r\n\r\n{\"action_type\":\"InstanceStart\"}"));
    }

    #[test]
    fn only_the_pinned_release_passes_the_version_check() {
        check_version_output("Firecracker", "Firecracker v1.18.0\n\nmore\n").unwrap();
        check_version_output("Jailer", "Jailer v1.18.0\n").unwrap();
        for out in [
            "Firecracker v1.10.1\n",
            "Firecracker v1.18.0-dev\n",
            "",
            "Jailer v1.18.0\n",
        ] {
            check_version_output("Firecracker", out).unwrap_err();
        }
    }

    #[test]
    fn boot_args_hand_the_root_device_and_port_to_init() {
        assert!(boot_args(true).ends_with(" --net"));
        let args = boot_args(false);
        assert!(!args.contains("--net"));
        assert!(args.contains("rdinit=/init"));
        assert!(args.contains("8250.nr_uarts=0"));
        assert!(args.ends_with(" -- --root-device /dev/vda --vsock-port 5000"));
    }

    #[test]
    fn inspect_boot_args_start_the_inspect_mode_without_a_root_device() {
        assert_eq!(
            inspect_boot_args(),
            "console=ttyS0 reboot=k panic=1 pci=off rdinit=/init 8250.nr_uarts=0 -- \
             --inspect --vsock-port 5000"
        );
    }
    const CPUINFO: &str = "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\n\
        model\t\t: 85\nmodel name\t: Intel(R) Xeon(R)\nstepping\t: 7\n\
        flags\t\t: fpu vme sse2 avx512f\n\nprocessor\t: 1\nvendor_id\t: Other\n";

    #[test]
    fn the_cpu_identity_hashes_the_first_processors_fields() {
        let id = cpu_identity_sha256(CPUINFO).unwrap();
        let want = hex(&Sha256::digest(
            "vendor_id: GenuineIntel\ncpu family: 6\nmodel: 85\nstepping: 7\n\
             flags: fpu vme sse2 avx512f\n"
                .as_bytes(),
        ));
        assert_eq!(id, want);
        assert_eq!(id.len(), 64);
        // `model name` is not `model`, and the second processor is never read.
        let renamed = CPUINFO.replace("model name\t: Intel(R) Xeon(R)", "model name\t: Other");
        assert_eq!(cpu_identity_sha256(&renamed).unwrap(), id);
        let other_flags = CPUINFO.replace("avx512f", "avx2");
        assert_ne!(cpu_identity_sha256(&other_flags).unwrap(), id);
    }

    #[test]
    fn a_cpu_identity_with_a_missing_or_empty_field_fails_closed() {
        for field in ["vendor_id", "cpu family", "model\t\t", "stepping", "flags"] {
            let without = CPUINFO
                .lines()
                .filter(|l| !l.starts_with(field))
                .collect::<Vec<_>>()
                .join("\n");
            let err = cpu_identity_sha256(&without).unwrap_err();
            assert!(err.contains("first processor"), "{field}: {err}");
        }
        let empty_flags = CPUINFO.replace("fpu vme sse2 avx512f", "");
        assert!(cpu_identity_sha256(&empty_flags).is_err());
        assert!(cpu_identity_sha256("").is_err());
        // Fields of a later processor do not stand in for the first one's.
        let split = "processor\t: 0\n\nvendor_id\t: X\ncpu family\t: 6\nmodel\t: 1\n\
                     stepping\t: 1\nflags\t: fpu\n";
        assert!(cpu_identity_sha256(split).is_err());
    }

    #[test]
    fn snapshot_bodies_name_the_bound_files() {
        assert_eq!(
            snapshot_create_body(SNAPSHOT_STAGING_MEM),
            serde_json::json!({
                "snapshot_type": "Full",
                "snapshot_path": "/snap.vmstate",
                "mem_file_path": "/snap.mem",
            })
        );
        assert_eq!(
            snapshot_create_body(SNAPSHOT_STAGING_VMEM)["mem_file_path"],
            "/snap.vmem"
        );
        assert_eq!(
            snapshot_load_body(),
            serde_json::json!({
                "snapshot_path": "/vmstate",
                "mem_backend": {"backend_type": "File", "backend_path": "/mem"},
                "resume_vm": true,
            })
        );
    }
}

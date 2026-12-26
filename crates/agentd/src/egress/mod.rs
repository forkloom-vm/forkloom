//! Egress of worlds: `agentd`'s side of the per-world gateway (R-023 design, sections 3 to 6;
//! R-030 design, section 6; R-040 design, section 4; R-042 design, section 7).
//!
//! | module | purpose |
//! | --- | --- |
//! | `config` | request routes, the operator's credentials and what each owner may use |
//! | `gateway` | one gateway process, its control channel and its connections |
//! | `held` | how many of these connections still exist |
//! | `proxy` | the way out through the operator's proxy |
//! | `audit` | what a gateway reports, stored in batches within a quota |
//! | `resolver` | DNS on threads of its own |

#![forbid(unsafe_code)]

mod audit;
mod config;
mod gateway;
mod held;
mod proxy;
mod resolver;

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aos_gw::AuditStore;
use aos_gw::control::{
    GatewayConfig, MAX_CONNECTS, MAX_TO_GATEWAY_FRAME, RouteConfig, TcpRouteConfig, TlsRouteConfig,
    ToGateway, encode,
};
use aos_sandbox::gateway_worker::{DEFAULT_GATEWAY_MEMORY_MAX, gateway_worker_unavailable};
use aos_types::{EpochId, WorldId};
use tokio::sync::Semaphore;

pub use gateway::WorldEgress;
pub use resolver::Resolve;

use crate::proto;

/// Most `Connect` requests being worked on for all worlds together.
const MAX_CONNECTS_TOTAL: usize = 256;
/// Most of them for the worlds of one owner, as many as one world may have.
const MAX_CONNECTS_PER_OWNER: usize = MAX_CONNECTS;
/// Most resolver threads for the worlds of one owner.
const MAX_RESOLVING_PER_OWNER: usize = 2;
/// Open files `agentd` must be allowed: four times the connections above, for everything else.
const MIN_OPEN_FILES: u64 = 1024;
/// How long a measurement of the audit file system's free space is used.
const SPACE_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Limits on the audit data of the gateways.
#[derive(Debug, Clone, Copy)]
pub struct AuditLimits {
    /// Bytes at which a world's gateway stops taking requests.
    pub drain_at: u64,
    /// Bytes at which it is killed.
    pub quota: u64,
    /// Free bytes the file system must keep for any gateway to open connections.
    pub min_free: u64,
    /// Longest time a record waits to be written.
    pub flush_after: Duration,
}

impl Default for AuditLimits {
    fn default() -> Self {
        Self {
            drain_at: 63 << 20,
            quota: 64 << 20,
            min_free: 1 << 30,
            flush_after: Duration::from_secs(5),
        }
    }
}

type FreeSpace = Box<dyn Fn() -> io::Result<u64> + Send + Sync>;

/// How `agentd` runs gateways.
pub struct EgressSettings {
    /// Static `aos-gw-worker` binary.
    pub worker_bin: PathBuf,
    /// Directory of the `epoch-<e>` cgroups, shared with the worlds.
    pub cgroup_root: PathBuf,
    pub epoch: EpochId,
    /// See [`aos_sandbox::SpawnWorldSpec::memory_total`].
    pub memory_total: Option<u64>,
    /// `--gateway-config`; without it no route can have a credential.
    pub config_file: Option<PathBuf>,
    /// How long a gateway may take to start.
    pub ready_timeout: Duration,
    pub limits: AuditLimits,
    /// Free bytes where the audit log is.
    pub free_space: FreeSpace,
    pub resolve: Resolve,
}

impl EgressSettings {
    /// Settings with the system's resolver, the real file system and the limits of the design.
    #[must_use]
    pub fn new(
        worker_bin: PathBuf,
        cgroup_root: PathBuf,
        epoch: EpochId,
        audit: &AuditStore,
    ) -> Self {
        let dir = audit.audit_dir().to_owned();
        Self {
            worker_bin,
            cgroup_root,
            epoch,
            memory_total: None,
            config_file: None,
            ready_timeout: Duration::from_secs(10),
            limits: AuditLimits::default(),
            free_space: Box::new(move || aos_sandbox::linux_sys::statvfs_available(&dir)),
            resolve: resolver::system(),
        }
    }
}

/// Why a world cannot have the egress it asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressError {
    /// The request is wrong.
    Invalid(String),
    /// The operator's configuration is.
    Config(String),
    /// Audit records may not fit.
    NoSpace(String),
}

/// Whether a world's gateway still works. It never recovers.
#[derive(Debug, Default)]
pub struct EgressStatus(AtomicBool);

impl EgressStatus {
    #[must_use]
    pub fn failed(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Returns whether this was the first failure.
    fn fail(&self) -> bool {
        !self.0.swap(true, Ordering::AcqRel)
    }
}

/// Starts gateways, and holds what they share.
pub struct Egress {
    settings: EgressSettings,
    audit: Arc<AuditStore>,
    resolver: resolver::Pool,
    connects: Arc<Semaphore>,
    shares: Mutex<HashMap<String, Arc<Share>>>,
    space: Mutex<Option<(Instant, bool)>>,
    closing: AtomicBool,
}

/// The places the worlds of one owner have together, so that they cannot take everybody's.
struct Share {
    connects: Arc<Semaphore>,
    resolving: Arc<Semaphore>,
}

impl Share {
    fn new() -> Self {
        Self {
            connects: Arc::new(Semaphore::new(MAX_CONNECTS_PER_OWNER)),
            resolving: Arc::new(Semaphore::new(MAX_RESOLVING_PER_OWNER)),
        }
    }

    /// A place may be taken for longer than there is a world.
    fn in_use(self: &Arc<Self>) -> bool {
        Arc::strong_count(self) > 1
            || self.connects.available_permits() < MAX_CONNECTS_PER_OWNER
            || self.resolving.available_permits() < MAX_RESOLVING_PER_OWNER
    }
}

/// Egress a world may have: checked, and ready to be told to its gateway.
pub struct Approved {
    routes: Vec<(RouteConfig, config::Way)>,
    tls_routes: Vec<(TlsRouteConfig, config::Way)>,
    tcp_routes: Vec<(TcpRouteConfig, config::Way)>,
    /// Names that no wildcard leads to.
    inside: Arc<HashSet<String>>,
    extra_ca_pem: Option<String>,
}

impl Egress {
    /// Fails, with the reason, when gateways cannot run on this host as configured.
    pub fn new(settings: EgressSettings, audit: Arc<AuditStore>) -> Result<Arc<Self>, String> {
        if let Some(why) = gateway_worker_unavailable(&settings.worker_bin, &settings.cgroup_root) {
            return Err(why);
        }
        let files = open_file_limit().map_err(|e| format!("reading the open file limit: {e}"))?;
        if files < MIN_OPEN_FILES {
            return Err(format!(
                "agentd may open {files} files, gateways need at least {MIN_OPEN_FILES}"
            ));
        }
        Self::unchecked(settings, audit)
    }

    fn unchecked(settings: EgressSettings, audit: Arc<AuditStore>) -> Result<Arc<Self>, String> {
        let resolver = resolver::Pool::start(Arc::clone(&settings.resolve))
            .map_err(|e| format!("starting the resolver threads: {e}"))?;
        Ok(Arc::new(Self {
            settings,
            audit,
            resolver,
            connects: Arc::new(Semaphore::new(MAX_CONNECTS_TOTAL)),
            shares: Mutex::default(),
            space: Mutex::new(None),
            closing: AtomicBool::new(false),
        }))
    }

    /// Check a request's routes against the operator's configuration, read anew, before
    /// anything of the world exists. `bound` is the owner whose socket it came through; it only
    /// gets what the configuration lists for it.
    pub fn approve(
        &self,
        routes: &[proto::EgressRoute],
        tls_routes: &[proto::TlsRoute],
        tcp_routes: &[proto::TcpRoute],
        bound: Option<&str>,
    ) -> Result<Approved, EgressError> {
        let routes = config::Routes::parse(routes)?;
        let cfg = match &self.settings.config_file {
            Some(path) => config::OperatorConfig::load(path)?,
            None => config::OperatorConfig::default(),
        };
        let approved = Approved {
            routes: routes.resolve(&cfg, bound)?,
            tls_routes: config::tls_routes(tls_routes, &cfg, bound)?,
            tcp_routes: config::tcp_routes(tcp_routes, &cfg, bound)?,
            inside: cfg.inside,
            extra_ca_pem: cfg.extra_ca_pem,
        };
        // Whatever the gateway would refuse must be found here, where it can be explained. The
        // ids do not matter.
        let msg = approved.config(WorldId::from_bytes([0; 16]), EpochId::FIRST, false);
        msg.policy()
            .map_err(|e| EgressError::Invalid(e.to_string()))?;
        let frame = encode(&ToGateway::Config(Box::new(msg)));
        if frame.map_or(true, |f| f.len() > MAX_TO_GATEWAY_FRAME) {
            return Err(EgressError::Invalid(
                "the egress routes are too large".into(),
            ));
        }
        if !self.has_space() {
            return Err(EgressError::NoSpace(
                "the audit log's file system is almost full".into(),
            ));
        }
        Ok(approved)
    }

    /// Create the audit key of `owner`'s world and what the driver needs to start its gateway.
    /// `http_over_tcp`: see [`GatewayConfig::routes_over_tcp`].
    pub fn world(
        self: &Arc<Self>,
        world: WorldId,
        owner: &str,
        approved: Approved,
        http_over_tcp: bool,
    ) -> aos_gw::Result<WorldEgress> {
        let egress = WorldEgress::new(self, world, self.share(owner), approved, http_over_tcp)?;
        self.audit.ensure_world(world)?;
        Ok(egress)
    }

    fn share(&self, owner: &str) -> Arc<Share> {
        let mut shares = self.shares.lock().unwrap_or_else(PoisonError::into_inner);
        shares.retain(|_, s| s.in_use());
        let new = || Arc::new(Share::new());
        Arc::clone(shares.entry(owner.to_owned()).or_insert_with(new))
    }

    /// Destroy the world's audit key, then its records. Only once its gateway is stopped.
    pub fn forget(&self, world: WorldId) {
        if let Err(e) = self.audit.remove_world(world) {
            eprintln!("agentd: removing the audit log of world {world} failed: {e}");
        }
    }

    /// `agentd` is about to exit: gateways are still killed, but nobody waits for their last
    /// records any more, because the next start deletes them unread.
    pub fn close(&self) {
        self.closing.store(true, Ordering::Release);
    }

    /// Whether audit records may still be written. Unknown means no.
    fn has_space(&self) -> bool {
        let mut last = self.space.lock().unwrap_or_else(PoisonError::into_inner);
        match *last {
            Some((at, ok)) if at.elapsed() < SPACE_CHECK_INTERVAL => ok,
            _ => {
                let ok = (self.settings.free_space)()
                    .is_ok_and(|free| free >= self.settings.limits.min_free);
                *last = Some((Instant::now(), ok));
                ok
            }
        }
    }
}

impl Approved {
    fn config(&self, world_id: WorldId, epoch: EpochId, http_over_tcp: bool) -> GatewayConfig {
        GatewayConfig {
            world_id,
            epoch,
            routes: self.routes.iter().map(|(r, _)| r.clone()).collect(),
            routes_over_tcp: http_over_tcp,
            tls_routes: self.tls_routes.iter().map(|(r, _)| r.clone()).collect(),
            tcp_routes: self.tcp_routes.iter().map(|(r, _)| r.clone()).collect(),
            extra_ca_pem: self.extra_ca_pem.clone(),
        }
    }
}

/// The soft `RLIMIT_NOFILE` of this process.
fn open_file_limit() -> io::Result<u64> {
    let limits = std::fs::read_to_string("/proc/self/limits")?;
    let soft = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))
        .and_then(|l| l.split_whitespace().next())
        .ok_or_else(|| io::Error::other("no such line in /proc/self/limits"))?;
    if soft == "unlimited" {
        return Ok(u64::MAX);
    }
    soft.parse().map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_open_file_limit_is_read() {
        assert!(super::open_file_limit().unwrap() > 0);
    }
}

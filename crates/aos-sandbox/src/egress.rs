//! What a driver needs to know about a World's egress gateway (R-023 design, section 5).
//!
//! DNS, address checks and audit belong to `agentd`, which implements these traits. The driver
//! only creates the listening socket, at the one moment when that is safe, and stops the
//! gateway before anything else of the World goes away.

#![forbid(unsafe_code)]

use std::fmt;
use std::net::SocketAddrV4;
use std::os::fd::OwnedFd;

use crate::error::SandboxError;

/// Host vsock port `aos-guest` connects to for egress. Firecracker turns such a connection into
/// one to the Unix socket `v.sock_1080` in the World's chroot.
pub const EGRESS_VSOCK_PORT: u32 = 1080;

/// Starts a World's gateway.
pub trait EgressLauncher: Send + Sync + fmt::Debug {
    /// Whether the World has HTTP routes, so that `launch` gets [`EgressListeners::http`].
    fn serves_http(&self) -> bool;

    /// Ports of the World's TLS routes, each once and none of them 53. With any, the World needs
    /// a network, and `launch` gets [`EgressListeners::net`].
    fn tls_ports(&self) -> &[u16];

    /// Where the World finds each of its TCP routes: addresses in its own network, which it gets
    /// for them, and none of them twice. Only for Namespace Worlds. With any, `launch` gets
    /// [`EgressListeners::net`] as well.
    fn tcp(&self) -> &[SocketAddrV4];

    /// Start the gateway on `listeners` and return once it accepts connections. Called before
    /// the VM exists, so a World never runs without the gateway it was promised.
    fn launch(&self, listeners: EgressListeners) -> Result<Box<dyn EgressGuard>, SandboxError>;
}

/// The sockets a World's connections arrive at. Nobody else holds them.
#[derive(Debug)]
pub struct EgressListeners {
    /// The reverse proxy's, if the World has HTTP routes. For a Firecracker World a Unix socket,
    /// `v.sock_1080`: connections through [`EGRESS_VSOCK_PORT`]. For a Namespace World TCP, on
    /// [`HTTP_ADDR`](crate::world_net::HTTP_ADDR).
    pub http: Option<OwnedFd>,
    /// Those in the World's network namespace, if it has TLS or TCP routes.
    pub net: Option<NetListeners>,
}

/// TCP listeners in a World's network namespace (R-030 design, section 5), at the host's address
/// except for those of TCP routes.
#[derive(Debug)]
pub struct NetListeners {
    /// DNS over TCP.
    pub dns: OwnedFd,
    /// One for each of [`EgressLauncher::tls_ports`], in that order.
    pub tls: Vec<OwnedFd>,
    /// One for each of [`EgressLauncher::tcp`], in that order.
    pub tcp: Vec<OwnedFd>,
}

/// Owns a World's running gateway. Dropping it stops the gateway too.
pub trait EgressGuard: Send {
    /// Kill the gateway, wait until it is gone and store what it reported. May block; may be
    /// called on any thread that is not driving an async runtime, and more than once.
    fn stop(&mut self) -> Result<(), SandboxError>;
}

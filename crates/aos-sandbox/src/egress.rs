//! What a driver needs to know about a World's egress gateway (R-023 design, section 5).
//!
//! DNS, address checks and audit belong to `agentd`, which implements these traits. The driver
//! only creates the listening socket, at the one moment when that is safe, and stops the
//! gateway before anything else of the World goes away.

#![forbid(unsafe_code)]

use std::fmt;
use std::os::fd::OwnedFd;

use crate::error::SandboxError;

/// Host vsock port `aos-guest` connects to for egress. Firecracker turns such a connection into
/// one to the Unix socket `v.sock_1080` in the World's chroot.
pub const EGRESS_VSOCK_PORT: u32 = 1080;

/// Starts a World's gateway.
pub trait EgressLauncher: Send + Sync + fmt::Debug {
    /// Start the gateway on `listener` and return once it accepts connections. Called before
    /// the VM exists, so a World never runs without the gateway it was promised.
    fn launch(&self, listener: OwnedFd) -> Result<Box<dyn EgressGuard>, SandboxError>;
}

/// Owns a World's running gateway. Dropping it stops the gateway too.
pub trait EgressGuard: Send {
    /// Kill the gateway, wait until it is gone and store what it reported. May block; may be
    /// called on any thread that is not driving an async runtime, and more than once.
    fn stop(&mut self) -> Result<(), SandboxError>;
}

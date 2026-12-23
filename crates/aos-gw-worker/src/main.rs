//! `aos-gw-worker`: the egress gateway of one World (R-023 design, section 4).
//!
//! `agentd` execs this binary inside its own user, mount, pid, network, ipc and uts namespaces,
//! with an empty read-only root, no capability, `no_new_privs` and the baseline seccomp filter.
//! `main` builds the runtime, installs the narrower allowlist and only then reads its first
//! message from the control socket (fd 3).
//!
//! It cannot open a connection. It gets its listeners with `Config`, and asks `agentd` for every
//! upstream connection by the index of an approved route.

#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
mod gateway;
#[cfg(target_os = "linux")]
mod selftest;

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(gateway::run());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("aos-gw-worker runs only on Linux");
    std::process::exit(2);
}

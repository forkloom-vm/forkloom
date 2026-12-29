//! The network of a World, all inside its own network namespace, so that everything goes away with
//! that. For a Firecracker World (R-030 design, section 5): a tap, one address and a constant
//! nftables table. The guest's packets end there; the host neither forwards them nor changes its
//! own firewall. For a Namespace World (R-040 design, section 3) the address is on `lo`, the only
//! interface there is, and no packet leaves it. There its HTTP routes have a listener too, while a
//! Firecracker World reaches them through vsock, and its TCP routes have addresses of their own.
//!
//! The only way out of the namespace are the listening sockets made here, which the driver
//! hands to the World's gateway.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::egress::{EgressLauncher, EgressListeners, NetListeners};
use crate::linux_sys;

/// The tap Firecracker opens. A snapshot names it, so it never changes.
pub const TAP: &str = "tap0";
/// The host's end. The ARP entry in a restored guest names it, so it never changes either.
pub const HOST_MAC: [u8; 6] = [0x06, 0x00, 0xc6, 0x12, 0x00, 0x01];
/// The guest's end.
pub const GUEST_MAC: &str = "06:00:c6:12:00:02";
/// Where a World finds its gateway. Every World uses the same two addresses (RFC 2544, never on
/// the internet); they exist only inside its namespace.
pub const HOST_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
/// Packets per second Firecracker takes from the guest: part of the host's work on a packet may
/// not be charged to the World's cgroup.
pub const MAX_GUEST_PACKETS_PER_SEC: u32 = 50_000;

/// Port of the DNS listener.
pub const DNS_PORT: u16 = 53;
/// Where a Namespace World finds its HTTP routes: the same address as in a Firecracker World, whose
/// `aos-guest` listens there.
pub const HTTP_ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 19080);
/// Connections of a guest that may wait for its gateway to accept them.
const BACKLOG: i32 = 64;
/// `SO_RCVBUF` and `SO_SNDBUF` of a connection; the kernel doubles it. A guest that does not
/// read must not hold much of the host's memory.
const SOCKET_BUFFER: libc::c_int = 128 * 1024;

const NFT_TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(2);
/// Longest error text of `nft` that is kept.
const MAX_NFT_STDERR: u64 = 1024;

/// The same for every World. Ports are not listed: nothing but the listeners below uses the
/// address, and the kernel refuses other ports at once.
///
/// The kernel may have one limit on its ICMP errors for the whole host, so a guest gets few of
/// them. Some come before the later hooks: for bad IP options or a lifetime that is over. So
/// whatever is not a plain packet for the gateway is dropped as it arrives, and fragments with it,
/// before the kernel collects them.
///
/// ARP is only taken from the guest's address: the kernel remembers who asks, in one table for all
/// namespaces, which a guest that asks from many addresses could fill for the whole host.
const RULES: &str = "\
table inet forkloom {
  chain arriving {
    type filter hook prerouting priority 0; policy drop;
    iifname \"tap0\" ip saddr 198.18.0.2 ip daddr 198.18.0.1 ip hdrlength 5 ip frag-off & 0x3fff == 0 accept
  }
  chain incoming {
    type filter hook input priority 0; policy drop;
    iifname \"tap0\" ip saddr 198.18.0.2 ip daddr 198.18.0.1 jump guest
  }
  chain guest {
    meta l4proto tcp accept
    meta l4proto udp limit rate 5/second reject
  }
  chain forwarded { type filter hook forward priority 0; policy drop; }
}
table arp forkloom {
  chain incoming {
    type filter hook input priority 0; policy drop;
    arp saddr ip 198.18.0.2 accept
  }
}
";

/// Create a network namespace, bind it at `netns` (an existing empty file) and set up the network
/// in it, with the tap for `owner`. With `tls_ports` it also listens there on [`DNS_PORT`] and on
/// each of them. On an error the caller unmounts `netns`, and whatever was done goes with it.
pub(crate) fn set_up(
    netns: &Path,
    owner: u32,
    nft: &Path,
    tls_ports: &[u16],
) -> io::Result<Option<NetListeners>> {
    // A thread of its own, because it stays in the namespace until it ends. It makes the namespace
    // itself instead of opening `netns`: children that other threads start meanwhile would have
    // a copy of that fd until their `exec`, and the file could not be unmounted for so long.
    on_own_thread("world-net", || {
        linux_sys::move_to_new_netns(netns).map_err(|e| at("namespace", e))?;
        load_rules(nft).map_err(|e| at("nft", e))?;
        linux_sys::create_tap(TAP, owner, HOST_MAC, HOST_ADDR, NETMASK)
            .map_err(|e| at("tap", e))?;
        if tls_ports.is_empty() {
            return Ok(None);
        }
        listen_all(tls_ports, &[]).map(Some)
    })
}

/// Listen in the network namespace of the child `pid` for `egress`, on its `lo`: on [`HTTP_ADDR`]
/// for HTTP routes; for others on [`DNS_PORT`] and the ports of the TLS routes at [`HOST_ADDR`],
/// and at the address of each TCP route. The child must be waiting to be let go: later it can no
/// longer be looked into, and until then nobody can connect or take a port.
pub(crate) fn set_up_loopback(
    pid: i32,
    egress: &dyn EgressLauncher,
) -> io::Result<EgressListeners> {
    let (tls_ports, tcp) = (egress.tls_ports(), egress.tcp());
    let mut addrs = vec![HOST_ADDR];
    for a in tcp {
        if !addrs.contains(a.ip()) {
            addrs.push(*a.ip());
        }
    }
    on_own_thread("world-net", || {
        File::open(format!("/proc/{pid}/ns/net"))
            .and_then(|ns| linux_sys::enter_netns(&ns))
            .map_err(|e| at("namespace", e))?;
        linux_sys::add_loopback_addresses(&addrs).map_err(|e| at("lo", e))?;
        let http = egress.serves_http().then(|| listen(HTTP_ADDR));
        let net = !tls_ports.is_empty() || !tcp.is_empty();
        Ok(EgressListeners {
            http: http.transpose()?,
            net: net.then(|| listen_all(tls_ports, tcp)).transpose()?,
        })
    })
}

/// Run `f`, which moves its thread to another namespace, on a thread that then ends.
pub(crate) fn on_own_thread<T: Send>(
    name: &str,
    f: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    thread::scope(|s| {
        thread::Builder::new()
            .name(name.to_owned())
            .spawn_scoped(s, f)?
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the thread panicked")))
    })
}

fn at(what: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

fn listen_all(tls_ports: &[u16], tcp: &[SocketAddrV4]) -> io::Result<NetListeners> {
    Ok(NetListeners {
        dns: listen(SocketAddrV4::new(HOST_ADDR, DNS_PORT))?,
        tls: tls_ports
            .iter()
            .map(|p| listen(SocketAddrV4::new(HOST_ADDR, *p)))
            .collect::<io::Result<_>>()?,
        tcp: tcp.iter().map(|a| listen(*a)).collect::<io::Result<_>>()?,
    })
}

/// The guest cannot connect yet: it does not run. So the options are in place before the
/// first connection, which inherits them.
///
/// Closing a connection discards it at once (`SO_LINGER` of zero). Otherwise a guest that stops
/// reading could keep a closed connection, and with it the namespace of a destroyed World, in
/// the kernel for minutes.
fn listen(addr: SocketAddrV4) -> io::Result<OwnedFd> {
    let open = || {
        let l = TcpListener::bind(addr)?;
        linux_sys::discard_on_close(l.as_raw_fd())?;
        linux_sys::set_socket_buffers(l.as_raw_fd(), SOCKET_BUFFER)?;
        // The gateway passes on what others wrote, and has no `setsockopt`.
        linux_sys::set_nodelay(l.as_raw_fd())?;
        linux_sys::set_backlog(l.as_raw_fd(), BACKLOG)?;
        Ok(l.into())
    };
    open().map_err(|e| at(&addr.to_string(), e))
}

/// Run `nft -f -` in this thread's namespace. It is in no World's cgroup, so it is killed here
/// when it takes too long, and by the kernel when `agentd` dies.
fn load_rules(nft: &Path) -> io::Result<()> {
    let mut cmd = Command::new(nft);
    cmd.args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    linux_sys::die_with_this_thread(&mut cmd);
    let mut child = cmd.spawn()?;
    // Smaller than a pipe holds, so this does not block. A child that has ended says why below.
    let _ = child
        .stdin
        .take()
        .map(|mut i| i.write_all(RULES.as_bytes()));
    let end = Instant::now() + NFT_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < end => thread::sleep(POLL),
            other => {
                let _ = child.kill();
                let _ = child.wait();
                other?;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("no result within {NFT_TIMEOUT:?}"),
                ));
            }
        }
    };
    if status.success() {
        return Ok(());
    }
    let mut why = Vec::new();
    if let Some(err) = child.stderr.take() {
        // Whatever is there: a process it left behind could keep the pipe open.
        linux_sys::set_nonblocking(err.as_raw_fd())?;
        let _ = err.take(MAX_NFT_STDERR).read_to_end(&mut why);
    }
    Err(io::Error::other(format!(
        "{status}: {}",
        String::from_utf8_lossy(&why).trim()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An Ethernet frame from the guest with an IPv4 packet, behind the tap's empty offload header.
    fn frame(dst: [u8; 4], ttl: u8, options: &[u8], protocol: u8, payload: &[u8]) -> Vec<u8> {
        let header = 20 + options.len();
        let len = u16::try_from(header + payload.len()).unwrap().to_be_bytes();
        let mut ip = vec![0x40 | (header / 4) as u8, 0, len[0], len[1], 0, 0, 0, 0];
        ip.extend([ttl, protocol, 0, 0, 198, 18, 0, 2]);
        ip.extend(dst);
        ip.extend(options);
        let sum: u32 = ip
            .chunks(2)
            .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
            .sum();
        let sum = !(((sum & 0xffff) + (sum >> 16)) as u16);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut f = vec![0; 10];
        f.extend(HOST_MAC);
        f.extend([6, 0, 0xc6, 0x12, 0, 2, 8, 0]);
        f.extend(ip);
        f.extend(payload);
        f
    }

    /// Some of the kernel's ICMP errors come before the `input` and `forward` hooks. None may be
    /// a guest's to cause but the limited one for UDP. Needs root, `/dev/net/tun` and `nft`.
    #[test]
    fn live_the_kernel_answers_nothing_but_udp_with_an_icmp_error() {
        if std::env::var_os("FORKLOOM_FC_LIVE").is_none() {
            eprintln!("skipped: FORKLOOM_FC_LIVE is not set");
            return;
        }
        let netns = std::env::temp_dir().join(format!("world-net-{}", std::process::id()));
        std::fs::write(&netns, "").unwrap();
        let run = || {
            linux_sys::move_to_new_netns(&netns).unwrap();
            load_rules(Path::new("nft")).unwrap();
            linux_sys::create_tap(TAP, 0, HOST_MAC, HOST_ADDR, NETMASK).unwrap();
            // As on a host that forwards, for example for containers; and no limit of the kernel.
            for (name, value) in [
                ("ip_forward", "1"),
                ("icmp_ratelimit", "0"),
                ("conf/all/rp_filter", "0"),
            ] {
                std::fs::write(format!("/proc/sys/net/ipv4/{name}"), value).unwrap();
            }
            let mut tap = linux_sys::open_tap(TAP).unwrap();
            let errors = || {
                let all = std::fs::read_to_string("/proc/thread-self/net/snmp").unwrap();
                let mut rows = all.lines().filter(|l| l.starts_with("Icmp:"));
                let (names, values) = (rows.next().unwrap(), rows.next().unwrap());
                let mut all = names.split(' ').zip(values.split(' '));
                let sent = all.find(|(n, _)| *n == "OutMsgs").unwrap().1;
                sent.parse::<u32>().unwrap()
            };
            let udp = [0x30, 0x39, 0, 9, 0, 8, 0, 0];
            let gateway = HOST_ADDR.octets();
            let mut wrong = Vec::new();
            for (what, f) in [
                // "Record route" with an impossible length.
                ("options", frame(gateway, 64, &[7, 2, 0, 0], 17, &udp)),
                ("no route", frame([1, 1, 1, 1], 64, &[], 17, &udp)),
                ("lifetime", frame([198, 18, 0, 2], 1, &[], 17, &udp)),
                ("protocol", frame(gateway, 64, &[], 99, &udp)),
            ] {
                let before = errors();
                tap.write_all(&f).unwrap();
                thread::sleep(Duration::from_millis(100));
                if errors() != before {
                    wrong.push(what);
                }
            }
            assert_eq!(wrong, Vec::<&str>::new());
            // The frames do arrive.
            let before = errors();
            tap.write_all(&frame(gateway, 64, &[], 17, &udp)).unwrap();
            thread::sleep(Duration::from_millis(100));
            assert_eq!(errors() - before, 1);
        };
        let res = thread::scope(|s| s.spawn(run).join());
        crate::jail_mounts::unmount_all_at_or_below(&netns).unwrap();
        std::fs::remove_file(&netns).unwrap();
        res.unwrap();
    }
}

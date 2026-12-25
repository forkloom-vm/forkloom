//! Static PID-1 / socketpair binary entrypoint for `aos-guest`.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::PathBuf;
    use std::thread;
    use std::time::Duration;

    use aos_guest::cgroup::DEFAULT_WORKLOAD_CGROUP;
    use aos_guest::linux_backend::LinuxGuestBackend;
    use aos_guest::linux_sys;
    use aos_guest::server::AgentServer;

    linux_sys::set_non_dumpable()?;

    let mut vsock_port: u32 = 5000;
    let mut socketpair_fd: Option<i32> = None;
    let mut workload_cgroup = PathBuf::from(DEFAULT_WORKLOAD_CGROUP);
    let mut no_cgroup = false;
    let mut exec_cgroup_fds: Option<[i32; 3]> = None;
    let mut pid1_mode = std::process::id() == 1;
    let mut root_device: Option<String> = None;
    let mut inspect = false;
    let mut net = false;
    let mut dns_fds: Option<[i32; 2]> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vsock-port" => {
                let val = args
                    .next()
                    .ok_or("missing value for --vsock-port")?;
                vsock_port = val.parse()?;
            }
            "--socketpair-fd" => {
                let val = args
                    .next()
                    .ok_or("missing value for --socketpair-fd")?;
                socketpair_fd = Some(val.parse()?);
            }
            "--workload-cgroup" => {
                let val = args
                    .next()
                    .ok_or("missing value for --workload-cgroup")?;
                workload_cgroup = PathBuf::from(val);
            }
            "--no-cgroup" => {
                no_cgroup = true;
            }
            "--exec-cgroup-fds" => {
                let val = args
                    .next()
                    .ok_or("missing value for --exec-cgroup-fds")?;
                let fds = val
                    .split(',')
                    .map(str::parse)
                    .collect::<Result<Vec<i32>, _>>()?;
                exec_cgroup_fds = Some(
                    fds.try_into()
                        .map_err(|_| "--exec-cgroup-fds expects PROCS_FD,KILL_FD,DETACHED_FD")?,
                );
            }
            "--dns-fds" => {
                let val = args.next().ok_or("missing value for --dns-fds")?;
                let fds = val
                    .split(',')
                    .map(str::parse)
                    .collect::<Result<Vec<i32>, _>>()?;
                dns_fds = Some(
                    fds.try_into()
                        .map_err(|_| "--dns-fds expects UDP_FD,TCP_FD")?,
                );
            }
            "--pid1" => {
                pid1_mode = true;
            }
            "--root-device" => {
                let val = args
                    .next()
                    .ok_or("missing value for --root-device")?;
                root_device = Some(val);
            }
            "--inspect" => {
                inspect = true;
            }
            "--net" => {
                net = true;
            }
            "--help" | "-h" => {
                eprintln!(
                    "aos-guest [--vsock-port PORT | --socketpair-fd FD] [--workload-cgroup PATH] [--no-cgroup] [--exec-cgroup-fds PROCS_FD,KILL_FD,DETACHED_FD] [--dns-fds UDP_FD,TCP_FD] [--pid1] [--root-device DEV [--net] | --inspect]"
                );
                return Ok(());
            }
            other => {
                return Err(format!("unknown argument: {other}").into());
            }
        }
    }

    if net && root_device.is_none() {
        return Err("--net needs --root-device".into());
    }
    if inspect {
        // Inspector VM (R-020 design §五 1): stay in the initramfs, mount only proc, sysfs and
        // devtmpfs, no cgroups, no loopback, no reaper. Any setup failure exits PID 1.
        if root_device.is_some() || socketpair_fd.is_some() {
            return Err("--inspect excludes --root-device and --socketpair-fd".into());
        }
        if std::process::id() != 1 {
            return Err("--inspect is only valid as PID 1".into());
        }
        // As in the World flow: devtmpfs first, then fds 0..=2 filled from its `/dev/null`
        // (mounting opens no fds that could land on them).
        linux_sys::mount_inspect_filesystems()?;
        linux_sys::ensure_std_fds_open()?;
        let codec = aos_guest::FrameCodec::default();
        let mut env = aos_guest::inspect::VirtioEnv;
        let mut session = aos_guest::inspect::InspectSession::default();
        let listener = linux_sys::VsockListener::bind(vsock_port)?;
        loop {
            match listener.accept() {
                Ok((mut reader, mut writer)) => {
                    if let Err(err) = aos_guest::inspect::serve_inspect_connection(
                        &codec,
                        &mut reader,
                        &mut writer,
                        &mut env,
                        &mut session,
                    ) {
                        eprintln!("aos-guest: inspect connection closed with error: {err}");
                    }
                }
                Err(err) => {
                    eprintln!("aos-guest: vsock accept error: {err}");
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    if let Some(dev) = &root_device {
        // Firecracker: we are the initramfs's /init. Any failure exits PID 1, which ends the
        // VM before the host's handshake (R-012 design §4.4).
        if std::process::id() != 1 {
            return Err("--root-device is only valid as PID 1".into());
        }
        linux_sys::switch_to_root_device(dev)?;
        linux_sys::ensure_std_fds_open()?;
    }

    if pid1_mode {
        if root_device.is_none() {
            linux_sys::mount_pid1_filesystems();
        }
        if let Err(err) = linux_sys::bring_up_loopback() {
            eprintln!("aos-guest: warning: failed to bring up loopback interface lo: {err}");
        }
        if root_device.is_some()
            && let Err(err) = start_egress_forwarder()
        {
            eprintln!("aos-guest: warning: no egress port in this world: {err}");
        }
        if net {
            start_network();
        }
        // Background orphan reaper for orphaned grandchildren when running as PID 1.
        // Coordinates with `ActiveChildren` so direct Exec/hook children are never stolen.
        thread::Builder::new()
            .name("aos-guest-reaper".to_owned())
            .spawn(|| loop {
                linux_sys::reap_orphans_nonblocking();
                thread::sleep(Duration::from_millis(50));
            })?;
    }

    // Namespace worlds with egress: `127.0.0.1:53` was bound before the capability for it was
    // dropped. A world without name service would be of no use, so an error ends it.
    if let Some([udp, tcp]) = dns_fds {
        use aos_guest::dns::{DNS_GATEWAY, serve};
        let udp = linux_sys::file_from_inherited_fd(udp)?;
        let tcp = linux_sys::file_from_inherited_fd(tcp)?;
        serve(
            std::os::fd::OwnedFd::from(udp).into(),
            std::os::fd::OwnedFd::from(tcp).into(),
            DNS_GATEWAY,
        )?;
    }

    let backend = match exec_cgroup_fds {
        Some([procs, kill, detached]) => {
            LinuxGuestBackend::with_inherited_exec_cgroup(procs, kill, detached)?
        }
        None => LinuxGuestBackend::new(workload_cgroup, !no_cgroup),
    };
    if !no_cgroup && exec_cgroup_fds.is_none() {
        let _ = backend.cgroup().ensure_root();
    }

    let mut server = AgentServer::new(backend);

    if let Some(fd) = socketpair_fd {
        let (mut reader, mut writer) = linux_sys::stream_from_inherited_fd(fd)?;
        server.serve_connection(&mut reader, &mut writer)?;
        return Ok(());
    }

    // Firecracker vsock loop: accepts repeated host connections so snapshot-restored
    // clones seamlessly reconnect while AgentServer preserves Frozen state.
    let listener = linux_sys::VsockListener::bind(vsock_port)?;
    loop {
        match listener.accept() {
            Ok((mut reader, mut writer)) => {
                if let Err(err) = server.serve_connection(&mut reader, &mut writer) {
                    eprintln!("aos-guest: vsock connection closed with error: {err}");
                }
            }
            Err(err) => {
                eprintln!("aos-guest: vsock accept error: {err}");
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Serve `127.0.0.1:19080` on a thread of its own. The port exists in every Firecracker world;
/// without a gateway on the host its connections are closed at once.
#[cfg(target_os = "linux")]
fn start_egress_forwarder() -> std::io::Result<()> {
    use aos_guest::forward::{EGRESS_LISTEN, EGRESS_VSOCK_PORT, serve};

    let listener = std::net::TcpListener::bind(EGRESS_LISTEN)?;
    std::thread::Builder::new()
        .name("aos-guest-egress".to_owned())
        .spawn(move || {
            serve(&listener, &std::sync::Arc::default(), || {
                aos_guest::linux_sys::vsock_connect_host(EGRESS_VSOCK_PORT).map(Into::into)
            })
        })?;
    Ok(())
}

/// Configure `eth0` and serve DNS (R-030 design, section 7). Each step helps without the others,
/// and the world is of use without any of them.
#[cfg(target_os = "linux")]
fn start_network() {
    use aos_guest::dns::{DNS_GATEWAY, DNS_LISTEN, serve};
    use aos_guest::linux_sys;

    let dns = || {
        let udp = std::net::UdpSocket::bind(DNS_LISTEN)?;
        serve(udp, std::net::TcpListener::bind(DNS_LISTEN)?, DNS_GATEWAY)
    };
    for (what, res) in [
        ("eth0", linux_sys::bring_up_eth0()),
        ("DNS", dns()),
        ("/etc/resolv.conf", linux_sys::cover_resolv_conf()),
    ] {
        if let Err(err) = res {
            eprintln!("aos-guest: warning: network of this world: {what}: {err}");
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    Err("aos-guest runtime daemon targets Linux guests (use `cargo test -p aos-guest` on host platforms)".into())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("aos-guest fatal: {err}");
        std::process::exit(1);
    }
}

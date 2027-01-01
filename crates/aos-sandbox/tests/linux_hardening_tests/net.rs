//! The network of a Namespace World (R-040 design, section 3): its listeners, its name server and
//! `/etc/resolv.conf`, with a stand-in for the gateway. Also needs `ip` and the static `aos-guest`:
//! `cargo build -p aos-guest --release --target x86_64-unknown-linux-musl`.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use aos_sandbox::egress::{EgressGuard, EgressLauncher, EgressListeners};
use aos_sandbox::{DEFAULT_DEV_TMPFS_AGENT_PATH, NetnsMode};

use super::*;

const COVERED: &str = "nameserver 127.0.0.1";
const DNS: &str = "dns";

type Hook = Box<dyn Fn() -> Result<(), SandboxError> + Send + Sync>;

/// Knows the name `a.test`, and says on every other listener which one that is.
struct Gateway {
    ports: Vec<u16>,
    tcp: Vec<SocketAddrV4>,
    http: bool,
    /// Runs once the listeners are served.
    hook: Hook,
    /// `cgroup.procs` of the World.
    procs: PathBuf,
    /// What was in it when the gateway was stopped, each time.
    stopped: Arc<Mutex<Vec<io::Result<String>>>>,
}

impl fmt::Debug for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Gateway")
    }
}

struct Guard {
    over: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    procs: PathBuf,
    stopped: Arc<Mutex<Vec<io::Result<String>>>>,
}

impl EgressGuard for Guard {
    fn stop(&mut self) -> Result<(), SandboxError> {
        self.over.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            t.join().unwrap();
        }
        let procs = fs::read_to_string(&self.procs);
        self.stopped.lock().unwrap().push(procs);
        Ok(())
    }
}

impl EgressLauncher for Gateway {
    fn serves_http(&self) -> bool {
        self.http
    }

    fn tls_ports(&self) -> &[u16] {
        &self.ports
    }

    fn tcp(&self) -> &[SocketAddrV4] {
        &self.tcp
    }

    fn launch(&self, listeners: EgressListeners) -> Result<Box<dyn EgressGuard>, SandboxError> {
        assert_eq!(listeners.http.is_some(), self.http);
        let mut all = Vec::new();
        all.extend(listeners.http.map(|l| (l, "port 19080".to_owned())));
        if let Some(net) = listeners.net {
            assert_eq!(net.tls.len(), self.ports.len());
            assert_eq!(net.tcp.len(), self.tcp.len());
            all.push((net.dns, DNS.to_owned()));
            let names = self.ports.iter().map(|p| format!("port {p}"));
            all.extend(net.tls.into_iter().zip(names));
            let names = self.tcp.iter().map(ToString::to_string);
            all.extend(net.tcp.into_iter().zip(names));
        }
        let over = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        for (l, name) in all {
            let (l, over) = (TcpListener::from(l), Arc::clone(&over));
            l.set_nonblocking(true).unwrap();
            threads.push(thread::spawn(move || {
                while !over.load(Ordering::SeqCst) {
                    match l.accept() {
                        Ok((c, _)) => {
                            let name = name.clone();
                            drop(thread::spawn(move || serve(c, &name)));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(5)),
                    }
                }
            }));
        }
        let guard = Guard {
            over,
            threads,
            procs: self.procs.clone(),
            stopped: Arc::clone(&self.stopped),
        };
        (self.hook)()?;
        Ok(Box::new(guard))
    }
}

fn serve(mut c: TcpStream, name: &str) -> io::Result<()> {
    c.set_nonblocking(false)?;
    c.set_read_timeout(Some(Duration::from_secs(10)))?;
    if name != DNS {
        writeln!(c, "{name}")?;
        c.shutdown(std::net::Shutdown::Write)?;
        return io::copy(&mut c, &mut io::sink()).map(drop);
    }
    loop {
        let mut len = [0; 2];
        c.read_exact(&mut len)?;
        let mut m = vec![0; u16::from_be_bytes(len).into()];
        c.read_exact(&mut m)?;
        // The question alone, without what a resolver adds after it.
        let end = 12 + m[12..].iter().position(|b| *b == 0).unwrap() + 5;
        m.truncate(end);
        let (known, a) = (m[12..end - 4] == *b"\x01a\x04test\0", m[end - 3] == 1);
        let code = if known { 0 } else { 3 };
        m[2..12].copy_from_slice(&[0x81, 0x80 | code, 0, 1, 0, u8::from(known && a), 0, 0, 0, 0]);
        if known && a {
            m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 198, 18, 0, 1]);
        }
        c.write_all(&u16::try_from(m.len()).unwrap().to_be_bytes())?;
        c.write_all(&m)?;
    }
}

struct Rig {
    scratch: Scratch,
    tcp: Vec<SocketAddrV4>,
    stopped: Arc<Mutex<Vec<io::Result<String>>>>,
}

impl Rig {
    fn new(prefix: &str) -> Option<Self> {
        Some(Self {
            scratch: Scratch::new(prefix)?,
            tcp: Vec::new(),
            stopped: Arc::default(),
        })
    }

    fn spec(&self, ports: &[u16], hook: Hook) -> SpawnWorldSpec {
        self.spec_with(false, ports, hook)
    }

    fn spec_with(&self, http: bool, ports: &[u16], hook: Hook) -> SpawnWorldSpec {
        let agent = "../../target/x86_64-unknown-linux-musl/release/aos-guest";
        let mut spec = self.scratch.spec();
        spec.guest_agent = GuestAgentSource::BindMountHostBinary {
            host_path: Path::new(env!("CARGO_MANIFEST_DIR")).join(agent),
            guest_mount_path: DEFAULT_DEV_TMPFS_AGENT_PATH.into(),
        };
        spec.egress = Some(Arc::new(Gateway {
            ports: ports.to_vec(),
            tcp: self.tcp.clone(),
            http,
            hook,
            procs: spec.world_cgroup_path().join("cgroup.procs"),
            stopped: Arc::clone(&self.stopped),
        }));
        spec
    }

    fn spawn(&self, ports: &[u16]) -> Result<WorldHandle, SandboxError> {
        NamespaceDriver::new().spawn_world(self.spec(ports, Box::new(|| Ok(()))))
    }

    /// The gateway was stopped once since the last call, before the World's cgroup was removed.
    /// Returns the processes that were in it.
    #[track_caller]
    fn assert_stopped_first(&self) -> String {
        let mut stopped = std::mem::take(&mut *self.stopped.lock().unwrap());
        assert_eq!(stopped.len(), 1, "{stopped:?}");
        stopped.remove(0).unwrap()
    }

    #[track_caller]
    fn assert_no_world(&self) {
        let epoch = self.scratch.cgroup_root.join("epoch-98");
        let left: Vec<_> = fs::read_dir(epoch)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_str().unwrap().starts_with("w-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    /// Run `script` on the host, in the World's root directory.
    fn host(&self, script: &str) -> String {
        let out = Command::new("sh")
            .args(["-ec", script])
            .current_dir(self.scratch.rootfs())
            .output()
            .unwrap();
        assert!(out.status.success(), "{script}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }
}

fn out(world: &mut WorldHandle, script: &str) -> String {
    stdout(&sh(world, "x", &format!("{{ {script}; }} 2>&1")))
}

#[test]
fn a_world_reaches_its_listeners_and_nothing_else() {
    let Some(rig) = Rig::new("net") else { return };
    rig.host("echo nameserver 192.0.2.1 > etc/resolv.conf; chmod 600 etc/resolv.conf");
    let mut w = rig.spawn(&[443, 8443]).unwrap();

    let works = |w: &mut WorldHandle| {
        let said = out(w, "nslookup -type=a a.test");
        assert!(said.contains("Address: 198.18.0.1"), "{said}");
        let said = out(
            w,
            "for p in 443 8443; do nc 198.18.0.1 $p < /dev/null; done",
        );
        assert_eq!(said, "port 443\nport 8443");
    };
    works(&mut w);
    assert!(out(&mut w, "nslookup -type=a b.test").contains("NXDOMAIN"));
    // Over TCP, two queries on one connection.
    let query = r"\000\030\001\002\001\000\000\001\000\000\000\000\000\000\001a\004test\000\000\001\000\001";
    let ask =
        format!("{{ printf '{query}{query}'; sleep 1; }} | nc 127.0.0.1 53 | xxd -p | tr -d '\\n'");
    assert_eq!(out(&mut w, &ask).matches("c0a81200").count(), 0);
    assert_eq!(out(&mut w, &ask).matches("0004c6120001").count(), 2);

    let addrs = out(&mut w, "ip -o -4 addr show; ip -o link show");
    assert!(
        addrs.contains("127.0.0.1/8 ") && addrs.contains("198.18.0.1/32 "),
        "{addrs}"
    );
    assert_eq!(addrs.lines().count(), 3, "{addrs}");
    for (target, why) in [
        ("198.18.0.1 444", "refused"),
        ("198.18.0.2 443", "unreachable"),
        ("1.1.1.1 443", "unreachable"),
        ("169.254.169.254 80", "unreachable"),
    ] {
        let said = out(&mut w, &format!("nc -w 5 {target} < /dev/null"));
        assert!(said.contains(why), "{target}: {said}");
    }
    for cmd in [
        "ip addr add 198.18.0.2/32 dev lo",
        "ip link set lo down",
        "ip link add d0 type dummy",
        "nc -l -s 127.0.0.1 -p 80",
        "echo x > /etc/resolv.conf",
        "umount /etc/resolv.conf",
        "rm -f /etc/resolv.conf",
    ] {
        assert!(sh(&mut w, "no", cmd).exit_code != Some(0), "{cmd}");
    }
    assert_eq!(
        out(&mut w, "cat /etc/resolv.conf; ls -a /dev | grep resolv"),
        COVERED
    );
    assert_eq!(out(&mut w, "stat -c %a /etc/resolv.conf"), "444");
    // An Exec has none of the guest agent's sockets: these are its own and that of `ls`.
    assert_eq!(out(&mut w, "ls /proc/self/fd | wc -l"), "4");

    w.freeze_and_sync(FreezeOptions::disk_clean()).unwrap();
    w.unfreeze(Duration::from_secs(5)).unwrap();
    works(&mut w);
    assert_eq!(
        rig.host("cat etc/resolv.conf; ls -A etc dev | grep -c '^\\.' || :"),
        "nameserver 192.0.2.1\n0\n"
    );

    // The other end of a veth pair ends with the World's network namespace.
    let probe = format!("flt{}", std::process::id());
    let pid = w.info().host_pid.unwrap();
    rig.host(&format!(
        "ip link add {probe} type veth peer name probe netns {pid}"
    ));
    let probe = Path::new("/sys/class/net").join(probe);
    assert!(probe.exists());
    w.destroy().unwrap();
    assert_eq!(rig.assert_stopped_first(), format!("{pid}\n"));
    rig.assert_no_world();
    let end = Instant::now() + Duration::from_secs(10);
    while probe.exists() {
        assert!(Instant::now() < end, "the network namespace is still there");
        thread::sleep(Duration::from_millis(10));
    }
}

/// HTTP routes need no names, so the image's own `/etc/resolv.conf` stays in sight, whatever it is.
#[test]
fn http_routes_have_a_listener_of_their_own() {
    let Some(rig) = Rig::new("http") else { return };
    rig.host("mkdir etc/resolv.conf");
    let spec = rig.spec_with(true, &[], Box::new(|| Ok(())));
    let mut w = NamespaceDriver::new().spawn_world(spec).unwrap();
    let ask = "nc 127.0.0.1 19080 < /dev/null";
    assert_eq!(out(&mut w, ask), "port 19080");
    assert_eq!(out(&mut w, "stat -c %F /etc/resolv.conf"), "directory");
    // Not even root in the World can listen there as well, or in its place.
    for cmd in [
        "nc -l -s 127.0.0.1 -p 19080",
        "nc -l -s 0.0.0.0 -p 19080",
        "nc 127.0.0.1 53 < /dev/null",
        "nc 198.18.0.1 53 < /dev/null",
        "nc 198.18.0.1 19080 < /dev/null",
    ] {
        assert!(sh(&mut w, "no", cmd).exit_code != Some(0), "{cmd}");
    }
    assert_eq!(out(&mut w, ask), "port 19080");
    w.destroy().unwrap();
    rig.assert_stopped_first();
    rig.assert_no_world();

    rig.host("rmdir etc/resolv.conf");
    let spec = rig.spec_with(true, &[443], Box::new(|| Ok(())));
    let mut w = NamespaceDriver::new().spawn_world(spec).unwrap();
    assert_eq!(out(&mut w, ask), "port 19080");
    assert_eq!(out(&mut w, "nc 198.18.0.1 443 < /dev/null"), "port 443");
    assert!(out(&mut w, "nslookup -type=a a.test").contains("Address: 198.18.0.1"));
    w.destroy().unwrap();
    rig.assert_stopped_first();
}

/// They need names, and nothing else of the network.
#[test]
fn tcp_routes_have_addresses_of_their_own() {
    let Some(mut rig) = Rig::new("tcp") else {
        return;
    };
    rig.host("echo mine > etc/resolv.conf");
    let all = ["198.18.1.1:22", "198.18.1.2:22", "198.18.1.1:5432"];
    rig.tcp = all.map(|a| a.parse().unwrap()).into();
    let mut w = rig.spawn(&[]).unwrap();
    for addr in all {
        let ask = format!("nc {} < /dev/null", addr.replace(':', " "));
        assert_eq!(out(&mut w, &ask), addr);
    }
    assert_eq!(out(&mut w, "cat /etc/resolv.conf"), COVERED);
    assert!(out(&mut w, "nslookup -type=a a.test").contains("Address: 198.18.0.1"));
    let addrs = out(&mut w, "ip -o -4 addr show | awk '{print $4}'");
    assert_eq!(
        addrs.lines().collect::<Vec<_>>(),
        [
            "127.0.0.1/8",
            "198.18.0.1/32",
            "198.18.1.1/32",
            "198.18.1.2/32"
        ]
    );
    for (target, why) in [
        ("198.18.1.2 5432", "refused"),
        ("198.18.0.1 22", "refused"),
        ("198.18.1.3 22", "unreachable"),
    ] {
        let said = out(&mut w, &format!("nc -w 5 {target} < /dev/null"));
        assert!(said.contains(why), "{target}: {said}");
    }
    for cmd in ["nc -l -s 198.18.1.1 -p 22", "nc -l -s 198.18.1.1 -p 80"] {
        assert!(sh(&mut w, "no", cmd).exit_code != Some(0), "{cmd}");
    }
    w.destroy().unwrap();
    rig.assert_stopped_first();
    rig.assert_no_world();
}

/// What an image may have as `/etc/resolv.conf` (the table in section 3 of the design).
#[test]
fn an_image_cannot_have_a_file_outside_its_root_covered() {
    let Some(rig) = Rig::new("resolv") else {
        return;
    };
    rig.host("cp -a etc ../etc");
    let start = |make: &str| {
        rig.host(&format!(
            "rm -rf etc real run; cp -a ../etc etc; mkdir run; echo mine > run/r; {make}"
        ));
        let all = "tar c $(ls -d etc real run 2>/dev/null) | sha256sum";
        let before = rig.host(all);
        let world = rig.spawn(&[443]);
        assert_eq!(rig.host(all), before, "{make}");
        world
    };
    for (make, covered) in [
        ("echo mine > etc/resolv.conf", true),
        ("ln -s ../run/r etc/resolv.conf", true),
        ("ln -s /run/r etc/resolv.conf", true),
        ("ln -s ../../../../run/r etc/resolv.conf", true),
        (
            "ln -s /etc/a etc/resolv.conf; ln -s b etc/a; echo mine > etc/b",
            true,
        ),
        (
            "echo mine > etc/resolv.conf; mv etc real; ln -s real etc",
            true,
        ),
        (":", false),
        ("ln -s ../run/nothing/r etc/resolv.conf", false),
    ] {
        let mut w = start(make).unwrap_or_else(|e| panic!("{make}: {e}"));
        let want = if covered { COVERED } else { "" };
        assert_eq!(
            out(&mut w, "cat /etc/resolv.conf 2>/dev/null"),
            want,
            "{make}"
        );
        let said = out(&mut w, "nslookup -type=a a.test");
        assert!(said.contains("Address: 198.18.0.1"), "{make}: {said}");
        w.destroy().unwrap();
        rig.assert_stopped_first();
    }
    // The gateway runs when these fail, and has to be stopped.
    for make in [
        "ln -s /proc/self/fd/0 etc/resolv.conf",
        "ln -s /proc/self/fd/10 etc/resolv.conf",
        "ln -s /proc/self/root/etc/passwd etc/resolv.conf",
        "ln -s /proc/version etc/resolv.conf",
        "ln -s /dev/null etc/resolv.conf",
        "ln -s /dev/.resolv.conf etc/resolv.conf",
        "ln -s /tmp/nothing etc/resolv.conf",
        "ln -s resolv.conf etc/resolv.conf",
        "mkdir etc/resolv.conf",
        "mkfifo etc/resolv.conf",
        "mknod etc/resolv.conf c 1 3",
    ] {
        match start(make) {
            Err(SandboxError::SpawnFailed { stage, .. }) => {
                assert_eq!(stage, "cover_etc_resolv_conf", "{make}");
            }
            Err(e) => panic!("{make}: {e}"),
            Ok(_) => panic!("{make}: the World runs"),
        }
        rig.assert_stopped_first();
        rig.assert_no_world();
    }
}

#[test]
fn a_world_or_a_gateway_that_does_not_start_leaves_neither() {
    let Some(rig) = Rig::new("nogw") else { return };
    // The gateway runs, and what is started as the guest agent says nothing.
    let mut spec = rig.spec(&[443], Box::new(|| Ok(())));
    spec.guest_agent = GuestAgentSource::InRootfs("/bin/busybox".into());
    let e = NamespaceDriver::new().spawn_world(spec).err().unwrap();
    let why = "/bin/busybox of the image must be aos-guest";
    assert!(
        matches!(&e, SandboxError::HandshakeFailed(m) if m.contains(why)),
        "{e}"
    );
    rig.assert_stopped_first();
    rig.assert_no_world();

    // The reason stays what it is: a client may try again when there is no room.
    let hook = || Err(SandboxError::ResourceExhausted("no room".into()));
    let e = NamespaceDriver::new().spawn_world(rig.spec(&[443], Box::new(hook)));
    let e = e.err().unwrap();
    assert!(
        matches!(&e, SandboxError::ResourceExhausted(m) if m == "no room"),
        "{e}"
    );
    rig.assert_no_world();
}

/// Others wait for the end of pipes and sockets that a World's first process has copies of, and a
/// gateway may take long to start.
#[test]
fn a_world_that_waits_for_its_gateway_holds_nobody_elses_files() {
    let Some(rig) = Rig::new("fds") else { return };
    let path = rig.scratch.base.join("somebody-elses");
    fs::write(&path, "").unwrap();
    let _held = fs::File::open(&path).unwrap();
    let mut spec = rig.spec(&[443], Box::new(|| Ok(())));
    let procs = spec.world_cgroup_path().join("cgroup.procs");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let hook = move || {
        let pid = fs::read_to_string(&procs).unwrap();
        let files = || -> Vec<PathBuf> {
            fs::read_dir(format!("/proc/{}/fd", pid.trim()))
                .unwrap()
                .filter_map(|e| fs::read_link(e.unwrap().path()).ok())
                .collect()
        };
        let end = Instant::now() + Duration::from_secs(5);
        while files().contains(&path) && Instant::now() < end {
            thread::sleep(Duration::from_millis(5));
        }
        *log.lock().unwrap() = files();
        Ok(())
    };
    spec.egress = rig.spec(&[443], Box::new(hook)).egress;
    NamespaceDriver::new().spawn_world(spec).unwrap();
    let seen = seen.lock().unwrap();
    // Standard streams, three pipes and sockets, two mounts, three cgroup files, two places.
    assert_eq!(seen.len(), 13, "{seen:?}");
    assert!(
        !seen.iter().any(|p| p.ends_with("somebody-elses")),
        "{seen:?}"
    );
}

#[test]
fn egress_needs_namespaces_of_the_worlds_own() {
    let Some(rig) = Rig::new("args") else { return };
    let refused = |change: &dyn Fn(&mut SpawnWorldSpec), says: &str| {
        let mut spec = rig.spec(&[443], Box::new(|| panic!("a gateway was started")));
        change(&mut spec);
        match NamespaceDriver::new().spawn_world(spec) {
            Err(SandboxError::InvalidConfig(m)) => assert!(m.contains(says), "{m}"),
            r => panic!("{says}: {:?}", r.err()),
        }
    };
    refused(
        &|s| s.netns_mode = NetnsMode::InheritHost,
        "isolated network",
    );
    refused(&|s| s.enable_userns = false, "user namespace");
}

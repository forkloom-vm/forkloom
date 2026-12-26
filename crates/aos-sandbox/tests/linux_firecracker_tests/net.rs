//! The network of worlds (R-030 design, section 5), with a stand-in for the gateway: threads of
//! this process that hold the listeners the driver made. Also needs `nft`, `ip` and `nsenter`.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use std::thread;

use aos_sandbox::WorldHandle;
use aos_sandbox::egress::{EgressGuard, EgressLauncher, EgressListeners};

use super::*;

fn with_nft(tag: &str, nft: &Path) -> Option<Live> {
    let jail = PathBuf::from(format!(
        "/run/forkloom-test/jail-{tag}-{}",
        std::process::id()
    ));
    let net = NetConfig { nft: nft.into() };
    Live::with_devices(tag, 256, jail, 256, None, Some(net))
}

fn networked(tag: &str) -> Option<Live> {
    let live = with_nft(tag, Path::new("nft"))?;
    assert_eq!(live.driver.net_error(), None);
    Some(live)
}

fn host(cmd: &str) -> String {
    let out = Command::new("sh").args(["-c", cmd]).output().unwrap();
    assert!(
        out.status.success(),
        "{cmd}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// `cmd` in the network namespace of `world`.
fn in_netns(live: &Live, world: WorldId, cmd: &str) -> String {
    let ns = live.cfg.jail_root.join(format!("netns/w-{world}"));
    host(&format!("nsenter --net={} {cmd}", ns.display()))
}

/// A gateway: says its name and its port to each connection; answers every DNS query with its address.
/// Connections are kept until the guest has ended its side or the gateway stops.
#[derive(Debug, Default)]
struct Gateway {
    name: &'static str,
    open: Arc<Mutex<Vec<TcpStream>>>,
    accepted: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl Gateway {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            ..Default::default()
        }
    }
}

struct Running(
    Vec<thread::JoinHandle<()>>,
    Arc<AtomicBool>,
    Arc<Mutex<Vec<TcpStream>>>,
);

impl EgressGuard for Running {
    fn stop(&mut self) -> Result<(), SandboxError> {
        self.1.store(true, Ordering::SeqCst);
        for t in self.0.drain(..) {
            t.join().unwrap();
        }
        // Without `shutdown`, so that this is what killing the gateway does.
        self.2.lock().unwrap().clear();
        Ok(())
    }
}

impl EgressLauncher for Gateway {
    fn serves_http(&self) -> bool {
        false
    }

    fn tls_ports(&self) -> &[u16] {
        &[443, 8443]
    }

    fn tcp(&self) -> &[SocketAddrV4] {
        &[]
    }

    fn launch(&self, listeners: EgressListeners) -> Result<Box<dyn EgressGuard>, SandboxError> {
        assert!(listeners.http.is_none());
        let net = listeners.net.expect("a World with TLS ports has a network");
        assert_eq!(net.tls.len(), 2);
        let mut threads = Vec::new();
        for (dns, fd) in [(true, net.dns)]
            .into_iter()
            .chain(net.tls.into_iter().map(|t| (false, t)))
        {
            let l = TcpListener::from(fd);
            let port = l.local_addr().unwrap().port();
            l.set_nonblocking(true).unwrap();
            let (name, open, stop) = (self.name, Arc::clone(&self.open), Arc::clone(&self.stop));
            let accepted = Arc::clone(&self.accepted);
            threads.push(thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let ended = |c: &TcpStream| matches!(c.peek(&mut [0]), Ok(0));
                    open.lock().unwrap().retain(|c| !ended(c));
                    let Ok((mut c, peer)) = l.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    assert_eq!(peer.ip().to_string(), "198.18.0.2");
                    c.set_nonblocking(false).unwrap();
                    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    if dns {
                        let _ = answer(&mut c);
                    } else {
                        c.write_all(format!("{name}:{port}\n").as_bytes()).unwrap();
                        c.set_nonblocking(true).unwrap();
                        accepted.fetch_add(1, Ordering::SeqCst);
                        open.lock().unwrap().push(c);
                    }
                }
            }));
        }
        Ok(Box::new(Running(
            threads,
            Arc::clone(&self.stop),
            Arc::clone(&self.open),
        )))
    }
}

fn answer(c: &mut TcpStream) -> std::io::Result<()> {
    let mut len = [0; 2];
    c.read_exact(&mut len)?;
    let mut q = vec![0; usize::from(u16::from_be_bytes(len))];
    c.read_exact(&mut q)?;
    let mut end = 12;
    while q[end] != 0 {
        end += 1 + usize::from(q[end]);
    }
    let a = q[end + 1..end + 3] == [0, 1];
    let mut m = q[..end + 5].to_vec();
    (m[2], m[3]) = (0x81, 0x80);
    m[4..12].copy_from_slice(&[0, 1, 0, u8::from(a), 0, 0, 0, 0]);
    if a {
        m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 18, 0, 1]);
    }
    c.write_all(&(m.len() as u16).to_be_bytes())?;
    c.write_all(&m)?;
    c.shutdown(Shutdown::Write)?;
    let _ = c.read(&mut [0]);
    Ok(())
}

/// One end of a veth pair whose other end is in a World's namespace: it is there for as long as
/// that is.
struct Probe(String);

impl Probe {
    fn new(live: &Live, world: WorldId, n: u32) -> Self {
        let name = format!("flp{}{n}", std::process::id() % 100_000);
        // `ip` takes a namespace by pid.
        let pid = in_netns(live, world, "sh -c 'sleep 20 >/dev/null 2>&1 & echo $!'");
        host(&format!(
            "ip link add {name} type veth peer name probe netns {pid} && kill {pid}"
        ));
        Self(name)
    }

    fn gone_within(&self, wait: Duration) -> bool {
        let end = Instant::now() + wait;
        while Path::new("/sys/class/net").join(&self.0).exists() {
            if Instant::now() >= end {
                return false;
            }
            thread::sleep(Duration::from_millis(50));
        }
        true
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", &self.0]).output();
    }
}

/// Connect and print the greeting.
const ASK: &str = "nc -w 5 198.18.0.1 443 </dev/null";

fn detached(w: &mut WorldHandle, id: &str, script: &str) {
    let argv = vec!["/bin/sh".into(), "-c".into(), script.into()];
    let mut req = ExecRequest::new(id, argv);
    req.detached = true;
    w.exec(req).expect("detached exec");
}

#[test]
fn live_a_world_with_a_network_reaches_its_gateway_and_nothing_else() {
    let Some(live) = networked("net") else {
        return;
    };
    let host_state = || host("nft list ruleset; cat /proc/sys/net/ipv4/ip_forward");
    let before = host_state();
    let id = WorldId::random();
    let files = live.world_disk("w.disk.img");
    let gw = Gateway::new("one");
    let mut w = live.driver.spawn(id, &files, Some(&gw)).expect("spawn");
    let probe = Probe::new(&live, id, 0);

    let (_, out) = sh(
        &mut w,
        "cat /sys/class/net/eth0/address; ip -4 -o addr show eth0; ip route; ip -6 addr show eth0",
    );
    assert!(out.starts_with("06:00:c6:12:00:02\n"), "{out}");
    assert!(out.contains("198.18.0.2/30"), "{out}");
    assert!(!out.contains("default") && !out.contains("inet6"), "{out}");

    // Through the guest's resolver, by name.
    assert_eq!(
        sh(
            &mut w,
            "nc -w 5 any.example 443 </dev/null; nc -w 5 any.example 8443 </dev/null"
        )
        .1,
        "one:443\none:8443"
    );
    let asked = Instant::now();
    let (_, out) = sh(
        &mut w,
        "nc -w 9 198.18.0.1 80 2>&1; echo $?; nc -w 9 1.1.1.1 443 2>&1; echo $?; \
         nslookup -type=a any.example 198.18.0.1 2>&1 | grep -c refused",
    );
    let out: Vec<_> = out.lines().filter(|l| l.len() == 1).collect();
    assert!(out[..2] == ["1", "1"] && out[2] != "0", "{out:?}");
    assert!(asked.elapsed() < Duration::from_secs(9));

    // Root in the guest sends whatever it likes. The namespace forwards and has a route, so that
    // only the rules stand in the way.
    in_netns(&live, id, "sysctl -qw net.ipv4.ip_forward=1");
    in_netns(&live, id, "ip route add default dev tap0");
    let host_ip = host("hostname -I").split(' ').next().unwrap().to_owned();
    let on_host = TcpListener::bind("0.0.0.0:0").unwrap();
    on_host.set_nonblocking(true).unwrap();
    let port = on_host.local_addr().unwrap().port();
    let seen = gw.accepted.load(Ordering::SeqCst);
    let (_, out) = sh(
        &mut w,
        &format!(
            "ip route add default via 198.18.0.1; \
             for t in '{host_ip} {port}' '1.1.1.1 443' '169.254.169.254 80'; do nc -w 2 $t </dev/null; echo $?; done; \
             ip route del default; ip addr flush dev eth0; ip addr add 10.9.9.9/32 dev eth0; \
             ip route add 198.18.0.1 dev eth0; {ASK}; echo $?; \
             ip addr flush dev eth0; ip addr add 198.18.0.2/30 dev eth0"
        ),
    );
    assert_eq!(out, "1\n1\n1\n1");
    assert!(on_host.accept().is_err());
    assert_eq!(
        gw.accepted.load(Ordering::SeqCst),
        seen,
        "from another address"
    );
    // Three fragments, none of which the kernel collects.
    sh(&mut w, "ping -c 1 -W 1 -s 4000 198.18.0.1");
    let snmp = in_netns(&live, id, "grep ^Ip: /proc/net/snmp");
    let mut rows = snmp.lines().map(str::split_whitespace);
    let (names, values) = (rows.next().unwrap(), rows.next().unwrap());
    let reassembled = names.zip(values).find(|(n, _)| *n == "ReasmReqds");
    assert_eq!(reassembled, Some(("ReasmReqds", "0")));
    // The host has one table of neighbours for all its namespaces.
    let (_, out) = sh(
        &mut w,
        "sent=/sys/class/net/eth0/statistics/tx_packets; before=$(cat $sent); \
         for i in $(seq 20); do ip addr add 10.9.9.$i/32 dev eth0; \
         arping -c 1 -w 1 -I eth0 -s 10.9.9.$i 198.18.0.1 >/dev/null & done; wait; \
         echo $(($(cat $sent) - before)); \
         for i in $(seq 20); do ip addr del 10.9.9.$i/32 dev eth0; done",
    );
    assert!(out.parse::<u32>().unwrap() >= 20, "{out}");
    let known = in_netns(&live, id, "ip neigh show dev tap0");
    assert!(
        known.lines().all(|l| l.starts_with("198.18.0.2 ")),
        "{} neighbours: {known}",
        known.lines().count()
    );
    // The host's end has a link-local address, but does not answer.
    let addr = in_netns(&live, id, "ip -6 -o addr show dev tap0");
    let addr = addr.split_whitespace().nth(3).unwrap();
    let (_, out) = sh(
        &mut w,
        &format!(
            "echo 0 >/proc/sys/net/ipv6/conf/eth0/disable_ipv6; sleep 3; \
             ip -6 addr show dev eth0 | grep -c fe80; \
             ping -6 -c 1 -W 1 {}%eth0 >/dev/null 2>&1; echo $?",
            addr.split('/').next().unwrap()
        ),
    );
    assert_eq!(out, "1\n1");
    assert_eq!(sh(&mut w, ASK).1, "one:443", "still works");

    assert_eq!(host_state(), before);
    w.destroy().unwrap();
    assert!(probe.gone_within(Duration::from_secs(5)));
    assert_eq!(host_state(), before);
}

/// The image's own `resolv.conf` names servers no World reaches. It is covered, never changed.
#[test]
fn live_the_resolver_asks_the_gateway_whatever_the_image_says() {
    let Some(live) = networked("netresolv") else {
        return;
    };
    let files = live.world_disk("w.disk.img");
    let find = "nc -w 5 any.example 443 </dev/null";
    for (left, make) in [
        // Without the file, as the test image is, and with a link to nowhere.
        ("", "ln -s /run/none /etc/resolv.conf"),
        (
            "",
            "rm /etc/resolv.conf; echo nameserver 192.0.2.1 >/etc/resolv.conf",
        ),
        (
            "nameserver 192.0.2.1",
            "mv /etc/resolv.conf /etc/real; ln -s ../../etc/real /etc/resolv.conf",
        ),
        ("nameserver 192.0.2.1", "true"),
    ] {
        let gw = Gateway::new("one");
        let mut w = live
            .driver
            .spawn(WorldId::random(), &files, Some(&gw))
            .expect("spawn");
        assert_eq!(sh(&mut w, find).1, "one:443", "before: {make}");
        if !left.is_empty() {
            let (_, out) = sh(
                &mut w,
                "cat /etc/resolv.conf; echo x 2>/dev/null >>/etc/resolv.conf || echo read-only; \
                 umount /etc/resolv.conf 2>&1; cat /etc/resolv.conf",
            );
            assert_eq!(out, format!("nameserver 127.0.0.1\nread-only\n{left}"));
        }
        let (rc, out) = sh(&mut w, &format!("({make}) 2>&1 && sync"));
        assert_eq!(rc, Some(0), "{out}");
        w.destroy().unwrap();
    }
}

/// The guest decides what a connection is doing when its World ends.
#[test]
fn live_no_connection_of_the_guest_outlives_its_world() {
    let Some(live) = networked("netstuck") else {
        return;
    };
    let id = WorldId::random();
    let files = live.world_disk("w.disk.img");
    let gw = Gateway::new("one");
    let mut w = live.driver.spawn(id, &files, Some(&gw)).expect("spawn");
    let probe = Probe::new(&live, id, 1);
    // One that has read nothing since it was opened, and one the gateway has ended.
    detached(
        &mut w,
        "stuck",
        "sleep 600 | nc 198.18.0.1 443 >/dev/null & sleep 1; kill -STOP $(pidof nc)",
    );
    detached(
        &mut w,
        "ended",
        "sleep 3; sleep 600 | nc 198.18.0.1 8443 >/dev/null",
    );
    let end = Instant::now() + Duration::from_secs(20);
    while gw.open.lock().unwrap().len() < 2 {
        assert!(Instant::now() < end, "the guest did not connect");
        thread::sleep(Duration::from_millis(50));
    }
    thread::sleep(Duration::from_secs(1));
    {
        let mut open = gw.open.lock().unwrap();
        let mut sent = 0;
        while let Ok(n) = open[0].write(&[7; 65536]) {
            sent += n;
        }
        assert!(sent > 0);
        open[1].shutdown(Shutdown::Write).unwrap();
    }
    thread::sleep(Duration::from_secs(2));
    let unsent = in_netns(&live, id, "ss -Htn state established");
    assert!(
        unsent
            .lines()
            .any(|l| l.split_whitespace().nth(1).is_some_and(|q| q != "0")),
        "nothing is stuck: {unsent}"
    );
    w.destroy().unwrap();
    assert!(probe.gone_within(Duration::from_secs(5)));
}

#[test]
fn live_clones_share_the_address_but_not_the_gateway() {
    let Some(live) = networked("netclone") else {
        return;
    };
    let bs = pool(&live);
    let src = WorldId::random();
    let files = pool_world(&bs, src);
    let gw = Gateway::new("source");
    let mut w = live.driver.spawn(src, &files, Some(&gw)).expect("spawn");
    detached(&mut w, "old", "sleep 600 | nc 198.18.0.1 443 >/tmp/old");
    let end = Instant::now() + Duration::from_secs(20);
    while sh(&mut w, "cat /tmp/old").1 != "source:443" {
        assert!(Instant::now() < end, "no connection");
        thread::sleep(Duration::from_millis(50));
    }
    let (frame, _sealed) = checkpoint(&bs, &mut w).expect("checkpoint");
    // The connection goes on in the source.
    gw.open.lock().unwrap()[0].write_all(b"after\n").unwrap();
    thread::sleep(Duration::from_millis(500));
    assert_eq!(sh(&mut w, "cat /tmp/old").1, "source:443\nafter");

    let restore = |gw: Option<&dyn EgressLauncher>| {
        let id = WorldId::random();
        let name = format!("w-{id}");
        drop(bs.clone_image_for_world(frame, &name, 0).unwrap());
        let [mem_staging, vmstate_staging] = bs.create_world_staging(&name).unwrap();
        let files = WorldFiles {
            disk: bs.world_image_path(&name).unwrap(),
            mem_staging,
            vmstate_staging,
            vmem_staging: None,
        };
        let mem = bs.open_frame_object(frame, ObjectKind::MemImage).unwrap();
        let vmstate = bs.open_frame_object(frame, ObjectKind::VmState).unwrap();
        let w = live.driver.restore(id, &files, gw, &mem, &vmstate);
        (id, w.expect("restore"))
    };
    let (one, two) = (Gateway::new("one"), Gateway::new("two"));
    let (_, mut a) = restore(Some(&one));
    let (_, mut b) = restore(Some(&two));
    let (c_id, mut c) = restore(None);
    // Before anything else connects: the source has its connection, the clones do not.
    let open = "grep -c :01BB /proc/net/tcp";
    assert_eq!(sh(&mut w, open).1, "1");
    for w in [&mut a, &mut b, &mut c] {
        assert_eq!(sh(w, open).1, "0");
    }
    for (w, name) in [(&mut a, "one:443"), (&mut b, "two:443")] {
        assert_eq!(sh(w, "nc -w 5 any.example 443 </dev/null").1, name);
    }
    assert_eq!(sh(&mut w, ASK).1, "source:443");
    // Without routes: an interface, but nobody there. Everything fails at once.
    let asked = Instant::now();
    let (_, out) = sh(
        &mut c,
        "nc -w 20 198.18.0.1 443 </dev/null; echo $?; nc -w 20 any.example 443 </dev/null 2>/dev/null; echo $?",
    );
    assert_eq!(out, "1\n1");
    assert!(asked.elapsed() < Duration::from_secs(5));
    assert_eq!(in_netns(&live, c_id, "ss -Htln"), "");
    for mut w in [a, b, c, w] {
        w.destroy().unwrap();
    }
}

/// 8 MiB each way at once over one connection; both ends compare.
fn transfer(gw: &Gateway, w: &mut WorldHandle) {
    let up = "nc 198.18.0.1 443 </dev/up >/dev/down; (echo ready; sha256sum </dev/down; rm /dev/down) >/dev/done";
    let (_, sum) = sh(
        w,
        "rm -f /dev/done; head -c 8388608 /dev/urandom >/dev/up; sha256sum </dev/up",
    );
    let before = gw.accepted.load(Ordering::SeqCst);
    detached(w, &format!("up{before}"), up);
    let end = Instant::now() + Duration::from_secs(30);
    while gw.accepted.load(Ordering::SeqCst) == before {
        assert!(Instant::now() < end, "the guest did not connect");
        thread::sleep(Duration::from_millis(20));
    }
    let c = gw.open.lock().unwrap().pop().unwrap();
    c.set_nonblocking(false).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    c.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
    let down: Vec<u8> = (0..8u32 << 20)
        .map(|i| (i.wrapping_mul(i) >> 7) as u8)
        .collect();
    let mut got = Vec::new();
    thread::scope(|s| {
        s.spawn(|| {
            (&c).write_all(&down).unwrap();
            c.shutdown(Shutdown::Write).unwrap();
        });
        (&c).read_to_end(&mut got).unwrap();
    });
    let hex = |parts: &[&[u8]]| {
        let mut h = Sha256::new();
        parts.iter().for_each(|p| h.update(p));
        h.finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    assert_eq!(got.len(), 8 << 20);
    assert_eq!(format!("{}  -", hex(&[&got])), sum);
    let greeting = format!("{}:443\n", gw.name);
    let want = format!("ready\n{}  -", hex(&[greeting.as_bytes(), &down]));
    while sh(w, "cat /dev/done").1 != want {
        assert!(
            Instant::now() < end + Duration::from_secs(30),
            "{}",
            sh(w, "cat /dev/done").1
        );
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn live_a_flood_stops_neither_the_world_nor_its_neighbour() {
    let Some(live) = networked("netflood") else {
        return;
    };
    let (one, two) = (Gateway::new("one"), Gateway::new("two"));
    let id = WorldId::random();
    let files = live.world_disk("a.disk.img");
    let mut a = live.driver.spawn(id, &files, Some(&one)).expect("spawn");
    let files = live.world_disk("b.disk.img");
    let mut b = live
        .driver
        .spawn(WorldId::random(), &files, Some(&two))
        .expect("spawn");
    // Then only the rules limit what the kernel says to refused datagrams.
    in_netns(
        &live,
        id,
        "sysctl -qw net.ipv4.icmp_ratelimit=0 net.ipv4.icmp_msgs_per_sec=1000000 \
         net.ipv4.icmp_msgs_burst=1000000",
    );
    let counter = |file: &str, row: &str, name: &str| {
        let all = in_netns(&live, id, &format!("cat {file}"));
        let mut rows = all.lines().filter(|l| l.starts_with(row));
        let (names, values) = (rows.next().unwrap(), rows.next().unwrap());
        let mut all = names.split_whitespace().zip(values.split_whitespace());
        let value = all.find(|(n, _)| *n == name).unwrap().1;
        value.parse::<u64>().unwrap()
    };
    let refused = || counter("/proc/net/snmp", "Icmp:", "OutDestUnreachs");
    let rx = || {
        let tap = in_netns(&live, id, "grep tap0: /proc/net/dev");
        let packets = tap.split_whitespace().nth(2).unwrap();
        packets.parse::<u64>().unwrap()
    };
    let (began, refused0, rx0) = (Instant::now(), refused(), rx());
    detached(
        &mut a,
        "flood",
        "while :; do dd if=/dev/zero bs=100 count=200000 2>/dev/null | nc -u -w 1 198.18.0.1 9; done",
    );
    thread::sleep(Duration::from_secs(2));
    assert!(rx() - rx0 > 5000, "no flood");

    let (_, out) = sh(
        &mut b,
        "nslookup -type=a any.example 198.18.0.1 2>&1 | grep -c refused",
    );
    assert_ne!(out, "0", "the neighbour is told that UDP is refused");
    let flooded = rx();
    transfer(&two, &mut b);
    transfer(&one, &mut a);
    assert!(rx() - flooded > 5000 + (8 << 20) / 1500, "the flood ended");
    let said = refused() - refused0;
    let limit = 5 * (began.elapsed().as_secs() + 1) + 5;
    assert!((1..=limit).contains(&said), "{said} refusals");
    for mut w in [a, b] {
        w.destroy().unwrap();
    }
}

fn script(live_dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = live_dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn live_a_host_without_a_working_nft_runs_worlds_without_a_network() {
    if !fc_live() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("fc-nft-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    // Closing the pipes shows that the wait is for the process.
    let hangs = script(
        &dir,
        "hangs",
        "exec >/dev/null 2>&1 </dev/null; exec sleep 987654",
    );
    let fails = script(&dir, "fails", "echo no such table >&2; exit 3");
    for (tag, nft, want) in [
        ("nftmissing", dir.join("missing"), "nft: "),
        ("nftfails", fails, "no such table"),
        ("nfthangs", hangs, "no result within"),
    ] {
        let live = with_nft(tag, &nft).unwrap();
        let why = live.driver.net_error().unwrap().to_owned();
        assert!(why.contains(want), "{why}");
        assert!(!live.driver.fingerprint().unwrap().net);
        let netns = live.cfg.jail_root.join("netns");
        assert_eq!(fs::read_dir(&netns).unwrap().count(), 0);
        assert!(mounts_at_or_below(&netns).is_empty());
        if tag != "nftmissing" {
            continue;
        }
        let files = live.world_disk("w.disk.img");
        let gw = Gateway::new("one");
        let err = live.driver.spawn(WorldId::random(), &files, Some(&gw));
        let err = err.err().expect("TLS ports need a network").to_string();
        assert!(err.contains("--fc-net"), "{err}");
        let mut w = live
            .driver
            .spawn(WorldId::random(), &files, None)
            .expect("spawn");
        assert_eq!(sh(&mut w, "ls /sys/class/net | grep -c eth").1, "0");
        w.destroy().unwrap();
    }
    assert!(!host("ps ax").contains("sleep 987654"));
    fs::remove_dir_all(&dir).unwrap();
}

/// Each step can fail once the driver runs; nothing of the World may be left.
#[test]
fn live_a_world_whose_network_fails_leaves_nothing() {
    if !fc_live() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("fc-nft2-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let mode = dir.join("mode");
    // The real rules first, so that the namespace is not empty when a step fails.
    let nft = script(
        &dir,
        "nft",
        &format!(
            "nft \"$@\" || exit; case $(cat {0} 2>/dev/null) in \
             nft) echo broken >&2; exit 1;; \
             tap) ip tuntap add dev tap0 mode tun;; \
             listen) ip link add x type dummy && ip addr add 198.18.0.1/32 dev x && ip link set x up && \
             (nc -l -s 198.18.0.1 -p 8443 >/dev/null 2>&1 </dev/null & echo $! >{0}.pid; sleep 1);; esac",
            mode.display()
        ),
    );
    let live = with_nft("netfail", &nft).unwrap();
    assert_eq!(live.driver.net_error(), None);
    let files = live.world_disk("w.disk.img");
    let gw = Gateway::new("one");
    for (step, want) in [
        ("nft", "broken"),
        ("tap", "tap"),
        ("listen", "198.18.0.1:8443"),
    ] {
        fs::write(&mode, step).unwrap();
        let id = WorldId::random();
        let err = live.driver.spawn(id, &files, Some(&gw)).err();
        let err = err.expect("spawn must fail").to_string();
        assert!(err.contains(want), "{step}: {err}");
        let name = format!("w-{id}");
        assert!(!live.epoch_cgroup().join(&name).exists(), "{step}");
        for sub in ["firecracker", "netns"] {
            let sub = live.cfg.jail_root.join(sub);
            assert_eq!(fs::read_dir(&sub).unwrap().count(), 0, "{step}");
            assert!(mounts_at_or_below(&sub).is_empty(), "{step}");
        }
        assert_eq!(fs::metadata(&files.disk).unwrap().uid(), 0, "{step}");
    }
    let _ = host(&format!(
        "kill $(cat {}.pid) 2>/dev/null; true",
        mode.display()
    ));
    fs::remove_file(&mode).unwrap();
    let mut w = live
        .driver
        .spawn(WorldId::random(), &files, Some(&gw))
        .expect("spawn");
    assert_eq!(sh(&mut w, ASK).1, "one:443");
    w.destroy().unwrap();
    fs::remove_dir_all(&dir).unwrap();
}

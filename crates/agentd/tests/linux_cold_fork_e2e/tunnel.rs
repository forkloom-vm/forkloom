//! TLS connections of real Firecracker worlds (R-030 design, section 9.3, G29): the guest's own
//! resolver and clients, the world's network, the gateway in its sandbox and a local upstream.
//! Also needs `nft` and the Python image (`FORKLOOM_OCI_PYTHON_DIR`).

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};

use super::*;

/// The gateway's address in every world.
pub(super) const GATEWAY: &str = "198.18.0.1";
/// What `raw.test` sends after the client's last byte.
pub(super) const RAW_BYTES: usize = 8 << 20;

/// Python for the guest. `hello` is a ClientHello without the rest of a handshake.
pub(super) const PRELUDE: &str = r#"
import hashlib, http.client, resource, socket, ssl, threading, time
resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
def hello(name):
    c = ssl.create_default_context()
    c.check_hostname = False
    out = ssl.MemoryBIO()
    s = c.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try: s.do_handshake()
    except ssl.SSLWantReadError: pass
    return out.read()
def with_ech(hello):
    b = bytearray(hello)
    p = 5 + 4 + 2 + 32
    p += 1 + b[p]
    p += 2 + int.from_bytes(b[p:p+2], 'big')
    p += 1 + b[p]
    b += bytes([0xfe, 0x0d, 0, 1, 1])
    for at, n in ((3, 2), (7, 2), (p, 2)):
        b[at:at+n] = (int.from_bytes(b[at:at+n], 'big') + 5).to_bytes(n, 'big')
    return bytes(b)
def dial(host, port, data=b''):
    s = socket.create_connection((host, port), 20)
    s.sendall(data)
    return s
def answer(host, port, data):
    """The alert's code, or how the connection failed."""
    try:
        s = dial(host, port, data)
        got = b''
        while more := s.recv(100): got += more
        return got[6] if got[:1] == b'\x15' and len(got) == 7 else got
    except OSError as e: return type(e).__name__
"#;

/// Counts its connections. A client sends a TLS record and then `h` and any number of bytes until
/// it closes its side, for their number and `RAW_BYTES` bytes, `s` for bytes without end, `w` for a
/// server that never reads again, or `e` for one that ends first and then reads slowly.
pub(super) struct Raw {
    pub(super) port: u16,
    open: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    /// Bytes after an `e`, once the client has ended too.
    late: Arc<AtomicUsize>,
}

impl Raw {
    pub(super) fn start(rig: &Rig) -> Self {
        let raw = Self {
            port: rig.raw.local_addr().unwrap().port(),
            open: Arc::default(),
            total: Arc::default(),
            late: Arc::default(),
        };
        let listener = rig.raw.try_clone().unwrap();
        let (open, total) = (raw.open.clone(), raw.total.clone());
        let late = raw.late.clone();
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let (sock, open, late) = (sock.unwrap(), open.clone(), late.clone());
                total.fetch_add(1, Ordering::SeqCst);
                open.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let _ = serve(sock, &late);
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        raw
    }

    pub(super) fn open(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }
}

fn serve(mut sock: TcpStream, late: &AtomicUsize) -> std::io::Result<()> {
    let mut head = [0; 5];
    sock.read_exact(&mut head)?;
    let len = u16::from_be_bytes([head[3], head[4]]).into();
    std::io::copy(&mut (&sock).take(len), &mut std::io::sink())?;
    let mut what = [0];
    sock.read_exact(&mut what)?;
    if what == *b"s" {
        loop {
            sock.write_all(&[7; 4096])?;
        }
    }
    if what == *b"w" {
        std::thread::sleep(Duration::from_secs(600));
    }
    if what == *b"e" {
        sock.shutdown(Shutdown::Write)?;
        let (mut got, mut some) = (0, vec![0; 20_000]);
        loop {
            std::thread::sleep(Duration::from_millis(5));
            match sock.read(&mut some)? {
                0 => break,
                n => got += n,
            }
        }
        late.store(got, Ordering::SeqCst);
        return Ok(());
    }
    let got = std::io::copy(&mut sock, &mut std::io::sink())?;
    sock.write_all(&got.to_be_bytes())?;
    sock.write_all(&vec![7; RAW_BYTES])?;
    sock.shutdown(Shutdown::Write)
}

impl Rig {
    fn with_net() -> Option<Self> {
        let mut flags = firecracker_flags()?;
        flags.push("--fc-net".into());
        Self::with(flags)
    }

    /// A block frame of the Python image.
    fn python_block(&self) -> String {
        self.import_block("FORKLOOM_OCI_PYTHON_DIR", "512")
    }

    fn write_ca(&self, w: &(String, String)) {
        let ca = std::str::from_utf8(tls::CA).unwrap();
        self.sh(w, &format!("cat > /root/ca.pem <<'E'\n{ca}\nE"));
    }

    pub(super) fn py(&self, w: &(String, String), code: &str) -> String {
        let script = format!("/usr/local/bin/python3 - 2>&1 <<'E'\n{PRELUDE}\n{code}\nE");
        self.sh(w, &script)
    }

    /// Fetch `path` of `api.test` with busybox, which checks the certificate.
    pub(super) fn wget(&self, w: &(String, String), path: &str) -> String {
        let url = self.up.target("api.test");
        self.sh(w, &format!("wget -T 20 -qO- https://{url}{path} 2>&1"))
    }

    /// Alpine's own CA list, with the test CA.
    pub(super) fn trust_ca(&self, w: &(String, String)) {
        self.write_ca(w);
        self.sh(w, "cat /root/ca.pem >> /etc/ssl/cert.pem");
    }
}

#[test]
fn live_tls_leads_to_approved_names_only_and_the_guest_checks_the_certificate() {
    let Some(rig) = Rig::with_net() else { return };
    names_and_certificates(&rig, &rig.python_block(), &[rig.route("api.test", "key")]);
}

/// In a world of the Python image `base`, which also has the HTTP `routes`.
pub(super) fn names_and_certificates(rig: &Rig, base: &str, routes: &[serde_json::Value]) {
    let raw = Raw::start(rig);
    let (https, port) = (rig.up.addr.port(), raw.port);
    let tls = [
        format!("api.test:{https}"),
        format!("inner.test:{https}"),
        format!("meta.test:{https}"),
        format!("raw.test:{port}"),
    ];
    let w = rig.create_with(base, routes, &tls);
    rig.write_ca(&w);

    let get = |ca: &str| {
        rig.py(
            &w,
            &format!(
                "try:\n c = http.client.HTTPSConnection('api.test', {https}, timeout=20, \
                 context=ssl.create_default_context(cafile={ca}))\n c.request('GET', '/ok')\n \
                 print(c.getresponse().read())\nexcept Exception as e: print(type(e).__name__)"
            ),
        )
    };
    assert_eq!(get("'/root/ca.pem'"), "b'hello\\n'\n", "{}", rig.log());
    let head = rig.up.heads.lock().unwrap().last().unwrap().to_lowercase();
    assert!(!head.contains("authorization"), "{head}");
    // It is the upstream's certificate: without its CA the guest does not accept it.
    assert_eq!(get("None"), "SSLCertVerificationError\n");
    if !routes.is_empty() {
        // The other way into the network works next to it.
        let l1 = format!(
            "c = http.client.HTTPConnection('127.0.0.1', 19080, timeout=20)\n\
             c.request('GET', '/{}/ok')\nprint(c.getresponse().read())",
            rig.up.target("api.test")
        );
        assert_eq!(rig.py(&w, &l1), "b'hello\\n'\n");
    }

    let before = rig.up.total.load(Ordering::SeqCst);
    let said = rig.py(
        &w,
        &format!(
            r"
def resolve(name):
    try: return socket.gethostbyname(name)
    except OSError as e: return type(e).__name__
print(*map(resolve, ['api.test', 'inner.test', 'other.test', 'nothing.example']))
gw, https, raw = '{GATEWAY}', {https}, {port}
print(answer(gw, https, hello('other.test')), answer(gw, https, hello(None)),
      answer(gw, https, with_ech(hello('api.test'))), answer(gw, https, hello('raw.test')),
      answer(gw, raw, hello('api.test')), answer(gw, https, hello('sub.api.test')))
print(answer(gw, https, hello('inner.test')), answer(gw, https, hello('meta.test')))
print(answer(gw, 443, hello('api.test')))
socket.setdefaulttimeout(2)
for ip in ('127.9.9.9', '192.0.2.1', '169.254.169.254'):
    try: socket.create_connection((ip, https), 2); print('connected to', ip)
    except OSError: pass
"
        ),
    );
    assert_eq!(
        said,
        format!(
            "{GATEWAY} {GATEWAY} gaierror gaierror\n112 112 112 112 112 112\n80 80\n\
             ConnectionRefusedError\n"
        ),
        "{}",
        rig.log()
    );
    assert_eq!(rig.up.total.load(Ordering::SeqCst), before);
    assert_eq!(raw.total.load(Ordering::SeqCst), 0);

    // The client is done first and then reads slowly.
    let said = rig.py(
        &w,
        &format!(
            r"
s = dial('raw.test', {port}, hello('raw.test') + b'h' + b'x' * (1 << 20))
s.shutdown(socket.SHUT_WR)
time.sleep(1)
got = b''
while more := s.recv(65536):
    got += more
    time.sleep(0.005)
print(int.from_bytes(got[:8], 'big'), len(got) - 8, set(got[8:]))
"
        ),
    );
    assert_eq!(said, format!("{} {RAW_BYTES} {{7}}\n", 1 << 20));
    // The server is done first and then reads slowly.
    let code = format!(
        "s = dial('raw.test', {port}, hello('raw.test') + b'e')\nprint(s.recv(1))\n\
         s.sendall(bytes(1 << 20)); s.close()"
    );
    assert_eq!(rig.py(&w, &code), "b''\n");
    wait_until("the upstream connection to end", 20, || raw.open() == 0);
    assert_eq!(raw.late.load(Ordering::SeqCst), 1 << 20);
    assert_eq!(rig.state(&w), ACTIVE);
    rig.destroy(&w);
    rig.assert_nothing_left("after the world");
}

#[test]
fn live_tls_downloads_survive_a_checkpoint_and_clones_have_their_own_routes() {
    let Some(rig) = Rig::with_net() else { return };
    let api = [rig.up.target("api.test")];
    let w = rig.create_with(&rig.block, &[], &api);
    rig.trust_ca(&w);
    assert_eq!(rig.wget(&w, "/ok"), "hello\n", "{}", rig.log());

    let url = format!("https://{}/lines", api[0]);
    rig.detach(&w, &format!("wget -qO /tmp/l {url}; echo $? > /tmp/l.end"));
    wait_until("the download", 20, || rig.up.open() == 1);
    let frame = checkpoint_as(&rig.aos, &rig.h, &w.0, &w.1, "durable");
    let state = "cat /tmp/l.end 2>/dev/null; wc -l < /tmp/l";
    assert_eq!(rig.up.open(), 1, "the Checkpoint took too long");
    wait_until("the download to end", 60, || rig.up.open() == 0);
    wait_until("the client to end", 20, || rig.sh(&w, state) == "0\n200\n");

    // In a clone the connection is gone, and the client learns of it.
    let same = rig.create_with(&frame, &[], &api);
    let cut = || {
        let said = rig.sh(&same, state);
        let v: Vec<u32> = said.lines().map(|l| l.parse().unwrap()).collect();
        v.len() == 2 && v[0] != 0 && v[1] < 200
    };
    wait_until("the clone's download to be cut", 30, cut);
    assert_eq!(rig.wget(&same, "/ok"), "hello\n");

    let none = create_fc_world(&rig.aos, &rig.h, &frame, "600000");
    assert_eq!(rig.state(&none), 0);
    let raw = [format!("raw.test:{}", rig.raw.local_addr().unwrap().port())];
    let other = rig.create_with(&frame, &[], &raw);
    assert_eq!(rig.state(&other), ACTIVE);
    let before = rig.up.total.load(Ordering::SeqCst);
    for w in [&none, &other] {
        let said = rig.wget(w, "/ok");
        assert!(said.starts_with("wget: "), "{said}");
    }
    assert!(rig.sh(&other, "nslookup raw.test").contains(GATEWAY));
    assert_eq!(rig.up.total.load(Ordering::SeqCst), before);

    for w in [&none, &other, &same, &w] {
        rig.destroy(w);
    }
    rig.assert_nothing_left("after the last world");
}

#[test]
fn live_tls_connections_without_end_leave_the_world_its_other_ways() {
    let Some(rig) = Rig::with_net() else { return };
    let raw = Raw::start(&rig);
    let (https, port) = (rig.up.addr.port(), raw.port);
    let tls = [format!("api.test:{https}"), format!("raw.test:{port}")];
    let routes = [rig.route("api.test", "key")];
    let w = rig.create_with(&rig.python_block(), &routes, &tls);
    let l1 = "def l1():\n c = http.client.HTTPConnection('127.0.0.1', 19080, timeout=20)\n \
              c.request('GET', L1)\n r = c.getresponse(); r.read(); return r.status\n";
    let l1 = format!("L1 = '/{}/ok'\n{l1}", rig.up.target("api.test"));
    let fetch = format!("{l1}print(l1(), answer('api.test', {https}, hello('other.test')))");
    let hold = |code: &str| {
        rig.detach(
            &w,
            &format!("/usr/local/bin/python3 - <<'E'\n{PRELUDE}\n{code}\nE"),
        );
    };
    let release = "import os; os.path.exists('/tmp/go') or time.sleep(0.1)";
    let release =
        format!("while not __import__('os').path.exists('/tmp/go'): time.sleep(0.1) # {release}");

    // 64 clients that read nothing: whatever the upstream has sent stays on the way.
    hold(&format!(
        "h = hello('raw.test') + b's'\nkeep = [dial('raw.test', {port}, h) for _ in range(64)]\n{release}"
    ));
    wait_until("64 tunnels", 30, || raw.open() == 64);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(raw.open(), 64, "{}", rig.log());
    // One more is refused; the proxy still works.
    let said = rig.py(
        &w,
        &format!("{l1}print(l1(), answer('raw.test', {port}, hello('raw.test')))"),
    );
    assert!(said.starts_with("200 "), "{said}");
    assert_eq!(raw.total.load(Ordering::SeqCst), 64, "{said}");
    assert_eq!(ooms(&rig.gateway_cgroup(&w)), (0, 0));
    assert_eq!(rig.state(&w), ACTIVE);
    rig.sh(&w, "touch /tmp/go");
    wait_until("the tunnels to end", 30, || raw.open() == 0);
    wait_until("both ways", 20, || rig.py(&w, &fetch) == "200 112\n");

    // 400 clients that say nothing.
    rig.sh(&w, "rm /tmp/go");
    hold(&format!(
        "keep = []\nfor _ in range(400):\n try: keep.append(dial('raw.test', {port}))\n except OSError: pass\n\
         open('/tmp/all', 'w').close()\n{release}"
    ));
    wait_until("400 clients", 40, || {
        rig.sh(&w, "ls /tmp/all 2>/dev/null") == "/tmp/all\n"
    });
    assert!(rig.py(&w, &format!("{l1}print(l1())")).starts_with("200"));
    let frame = checkpoint_as(&rig.aos, &rig.h, &w.0, &w.1, "durable");
    let clone = rig.create_with(&frame, &routes, &tls);
    rig.sh(&w, "touch /tmp/go");
    for w in [&w, &clone] {
        wait_until("both ways", 30, || rig.py(w, &fetch) == "200 112\n");
    }
    rig.destroy(&clone);
    assert_eq!(rig.state(&w), ACTIVE, "{}", rig.log());
}

/// The gateway asks agentd for connections only as fast as agentd permits, however fast the guest
/// asks in both ways at once.
#[test]
fn live_tls_a_flood_of_connections_does_not_end_the_gateway() {
    let Some(rig) = Rig::with_net() else { return };
    let https = rig.up.addr.port();
    let api = rig.up.target("api.test");
    let routes = [rig.route("api.test", "key")];
    let w = rig.create_with(&rig.python_block(), &routes, std::slice::from_ref(&api));
    let said = rig.py(
        &w,
        &format!(
            r"
h, end, done = hello('api.test'), time.monotonic() + 12, [0, 0]
def tunnels():
    while time.monotonic() < end:
        try: dial('{GATEWAY}', {https}, h).close(); done[0] += 1
        except OSError: pass
def requests():
    while time.monotonic() < end:
        try:
            s = dial('127.0.0.1', 19080, b'GET /{api}/ok HTTP/1.1\r\nHost: x\r\n\r\n')
            s.recv(1); s.close(); done[1] += 1
        except OSError: pass
all = [threading.Thread(target=f) for f in [tunnels] * 6 + [requests] * 6]
for t in all: t.start()
for t in all: t.join()
print(*done)
",
        ),
    );
    assert_eq!(rig.state(&w), ACTIVE, "{}", rig.log());
    let done: Vec<u32> = said
        .split_whitespace()
        .map(|n| n.parse().unwrap())
        .collect();
    // More than agentd would have borne: a burst of 200 and 100 a second.
    assert!(done[0] > 2000 && done[1] > 100, "{done:?}");
    let get = format!(
        "print(answer('api.test', {https}, hello('other.test')), \
         dial('api.test', {https}, hello('api.test')).recv(1), \
         dial('127.0.0.1', 19080, b'GET /{api}/ok HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n').recv(12))"
    );
    wait_until("a connection", 20, || {
        rig.py(&w, &get) == "112 b'\\x16' b'HTTP/1.1 200'\n"
    });
    assert_eq!(rig.state(&w), ACTIVE);
}

#[test]
fn live_tls_worlds_end_with_their_gateway_and_leave_no_network() {
    let Some(mut rig) = Rig::with_net() else {
        return;
    };
    let api = [rig.up.target("api.test")];
    let worlds: Vec<_> = (0..3)
        .map(|_| rig.create_with(&rig.block, &[], &api))
        .collect();
    let stream = format!("wget -qO /dev/null https://{}/stream", api[0]);
    for w in &worlds {
        rig.trust_ca(w);
        rig.detach(w, &format!("{stream}; echo cut > /tmp/end"));
    }
    wait_until("three streams", 20, || rig.up.open() == 3);
    let [lost, gone, left] = &worlds[..] else {
        unreachable!()
    };

    fs::write(rig.gateway_cgroup(lost).join("cgroup.kill"), "1").unwrap();
    wait_until("the loss to be noticed", 20, || rig.state(lost) == FAILED);
    wait_until("the client to notice", 20, || {
        rig.sh(lost, "cat /tmp/end 2>/dev/null") == "cut\n"
    });
    let said = rig.wget(lost, "/ok");
    assert!(said.starts_with("wget: "), "{said}");
    wait_until("its upstream connection to end", 20, || rig.up.open() == 2);
    rig.destroy(gone);
    wait_until("its upstream connection to end", 20, || rig.up.open() == 1);
    assert_eq!(rig.wget(left, "/ok"), "hello\n");

    let netns = rig.h.base_dir.join("run/jail/netns");
    assert_eq!(dir_entries(&rig.inside(&netns)).len(), 2);
    let mut daemon = rig.h.daemon.take().unwrap();
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    wait_until("the last upstream connection to end", 20, || {
        rig.up.open() == 0
    });
    let args: Vec<&str> = rig.flags.iter().map(String::as_str).collect();
    let agentd_bin = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    rig.h.start_agentd_with(&agentd_bin, &args);
    assert!(!rig.h.cgroup_root.join("epoch-1").exists());
    assert_eq!(dir_entries(&rig.inside(&netns)), Vec::<String>::new());
    let w = rig.create_with(&rig.block, &[], &api);
    rig.trust_ca(&w);
    assert_eq!(rig.wget(&w, "/ok"), "hello\n");
}

#[test]
fn live_tls_names_resolve_whatever_the_image_has_as_resolv_conf() {
    let Some(mut flags) = inspector_flags(120, 2) else {
        return;
    };
    flags.push("--fc-net".into());
    let Some(rig) = Rig::with(flags) else { return };
    let tree = rig.import("FORKLOOM_OCI_ALPINE_DIR");
    let api = [rig.up.target("api.test")];
    for before in [
        "rm -f /etc/resolv.conf",
        "rm -f /etc/resolv.conf; echo nameserver 192.0.2.1 > /etc/resolv.conf",
        "rm -f /etc/resolv.conf; echo nameserver 192.0.2.1 > /etc/r; ln -s r /etc/resolv.conf",
        "rm -f /etc/resolv.conf; ln -s ../run/nothing/resolv.conf /etc/resolv.conf",
    ] {
        let image = create_world(&rig.aos, &rig.h, &tree, "600000");
        rig.sh(&image, before);
        let image_frame = checkpoint_as(&rig.aos, &rig.h, &image.0, &image.1, "durable");
        rig.destroy(&image);
        let block = materialize_again(&rig.aos, &rig.h, &image_frame);
        let w = rig.create_with(&block, &[], &api);
        rig.trust_ca(&w);
        assert_eq!(rig.wget(&w, "/ok"), "hello\n", "{before}");
        let frame = checkpoint_as(&rig.aos, &rig.h, &w.0, &w.1, "durable");
        let patch = patch(&rig.aos, &rig.h, &frame, "").unwrap();
        let paths: Vec<&str> = patch["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert!(paths.contains(&"root/ca.pem"), "{paths:?}");
        assert!(
            !paths.iter().any(|p| p.contains("resolv") || *p == "etc/r"),
            "{before}: {paths:?}"
        );
        rig.destroy(&w);
    }
}

//! Egress of real Namespace worlds (R-040 design, section 9; R-042 design, section 11): listeners on
//! the world's own loopback, `aos-guest`'s name server, the gateway in its sandbox and a local
//! upstream. Needs the
//! static `aos-gw-worker` and `aos-guest`, and the images in `FORKLOOM_OCI_ALPINE_DIR` (musl) and
//! `FORKLOOM_OCI_PYTHON_DIR` (glibc); no KVM.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::Instant;

use agentd::error::decode_error_detail;
use agentd::proto::world_service_client::WorldServiceClient;
use agentd::proto::*;
use aos_sandbox::gateway_worker::GATEWAY_SOCKETS_MEMORY;
use tonic::transport::Channel;

use super::container::Pod;
use super::owners::{connect, done, import, sh, socket_of};
use super::*;

/// `None` for a world without a gateway.
const NONE: u64 = 0;

impl Rig {
    fn namespace() -> Option<Self> {
        let mut rig = Self::namespace_with(E2eHarness::new()?, &[])?;
        rig.block = rig.import("FORKLOOM_OCI_ALPINE_DIR");
        Some(rig)
    }

    fn namespace_with(h: E2eHarness, flags: &[&str]) -> Option<Self> {
        if std::env::var_os("FORKLOOM_OCI_ALPINE_DIR").is_none() {
            eprintln!("skipping: FORKLOOM_OCI_ALPINE_DIR is not set");
            return None;
        }
        let agent = "../../target/x86_64-unknown-linux-musl/release/aos-guest";
        let agent = Path::new(env!("CARGO_MANIFEST_DIR")).join(agent);
        let mut all = vec!["--guest-agent-host-bin", agent.to_str().unwrap()];
        all.extend(flags);
        let all = all.into_iter().map(str::to_owned).collect();
        Some(Self::start(h, all, "namespace"))
    }
}

#[test]
fn live_namespace_tls_leads_to_approved_names_only_and_the_world_checks_the_certificate() {
    let Some(rig) = Rig::namespace() else { return };
    let base = rig.import("FORKLOOM_OCI_PYTHON_DIR");
    tunnel::names_and_certificates(&rig, &base, &[rig.route("api.test", "key")]);
}

/// Says `hi` first, as an SSH server or a database does, then what it is told, then `bye`.
fn echo(listener: TcpListener, hi: &'static str) {
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            std::thread::spawn(move || -> std::io::Result<()> {
                let mut sock = sock?;
                sock.write_all(hi.as_bytes())?;
                std::io::copy(&mut sock.try_clone()?, &mut sock)?;
                sock.write_all(b"bye\n")
            });
        }
    });
}

/// Two servers with the same port, HTTP that is not encrypted, and TLS next to them.
#[test]
fn live_namespace_tcp_routes_lead_to_the_server_of_their_name() {
    let Some(rig) = Rig::namespace() else { return };
    let git = TcpListener::bind("127.0.0.2:0").unwrap();
    let port = git.local_addr().unwrap().port();
    let db = TcpListener::bind(("127.0.0.3", port)).unwrap();
    echo(git, "git\n");
    echo(db, "db\n");
    let web = rig.raw.try_clone().unwrap();
    let web_port = web.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for sock in web.incoming() {
            let (mut sock, mut head) = (sock.unwrap(), Vec::new());
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                sock.read_exact(&mut byte).unwrap();
                head.extend(byte);
            }
            let res = format!("HTTP/1.0 200 OK\r\n\r\n{}", "z".repeat(LONG));
            sock.write_all(res.as_bytes()).unwrap();
        }
    });
    // Both files are read again for each name and each world.
    let hosts = rig.h.base_dir.join("hosts");
    let names = fs::read_to_string(&hosts).unwrap() + "127.0.0.2 git.test.\n127.0.0.3 db.test.\n";
    fs::write(&hosts, names).unwrap();
    let file = rig.h.base_dir.join("gateway.json");
    let mut json = json_of(&fs::read_to_string(&file).unwrap());
    let inside = json["private_upstreams"].as_array_mut().unwrap();
    inside.extend(["git", "db"].map(|n| format!("{n}.test:{port}").into()));
    fs::write(&file, json.to_string()).unwrap();

    let create = |base: &str, routes: &[(&str, String)]| {
        let mut args = vec!["--json", "world", "create", "--base", base];
        args.extend(routes.iter().flat_map(|(flag, to)| [*flag, to]));
        let (ok, out, err) = rig.run(&args);
        assert!(ok, "create: {err}\n{}", rig.log());
        let w = json_of(&out);
        let fence = w["fencing_token"].as_u64().unwrap().to_string();
        (w["world_id"].as_str().unwrap().to_owned(), fence)
    };
    let git = ("--allow-tcp", format!("git.test:{port}"));
    let routes = [
        git.clone(),
        ("--allow-tcp", format!("db.test:{port}")),
        ("--allow-tcp", format!("raw.test:{web_port}")),
        ("--allow-tls", rig.up.target("api.test")),
    ];
    let w = create(&rig.block, &routes);
    assert_eq!(rig.state(&w), ACTIVE);
    let nc = |w: &(String, String), to: &str| {
        rig.sh(w, &format!("echo x | nc {to} 2>&1 || echo failed"))
    };
    let works = |w: &(String, String)| {
        for name in ["git", "db"] {
            let said = nc(w, &format!("{name}.test {port}"));
            assert_eq!(said, format!("{name}\nx\nbye\n"), "{}", rig.log());
        }
    };
    works(&w);
    let get = format!("wget -T 20 -qO- http://raw.test:{web_port}/ | tr -cd z | wc -c");
    assert_eq!(rig.sh(&w, &get), format!("{LONG}\n"));
    rig.trust_ca(&w);
    assert_eq!(rig.wget(&w, "/ok"), "hello\n");
    // Each name has only its own port, and other names none.
    for (to, why) in [
        (format!("git.test {web_port}"), "failed"),
        (format!("other.test {port}"), "bad address"),
        (format!("127.0.0.2 {port}"), "failed"),
    ] {
        let said = nc(&w, &to);
        assert!(said.contains(why) && !said.contains('x'), "{to}: {said}");
    }

    // A clone has the routes it was created with, whatever the frame's world had.
    let frame = checkpoint_as(&rig.aos, &rig.h, &w.0, &w.1, "durable");
    works(&w);
    let clone = create(&frame, &[git]);
    assert_eq!(nc(&clone, &format!("git.test {port}")), "git\nx\nbye\n");
    let none = create(&frame, &[]);
    for (w, name) in [(&clone, "db"), (&none, "git")] {
        let said = nc(w, &format!("{name}.test {port}"));
        assert!(said.contains("bad address"), "{said}");
    }
    for w in [&w, &clone, &none] {
        rig.destroy(w);
    }
    rig.assert_nothing_left("after the last world");
}

#[test]
fn live_namespace_http_routes_keep_the_secret_out_of_the_world() {
    let Some(rig) = Rig::namespace() else { return };
    let bearer = format!("authorization: bearer {SECRET}");
    let last_head = || rig.up.heads.lock().unwrap().last().unwrap().to_lowercase();
    let routes = [rig.route("api.test", "key")];
    let w = rig.create(&rig.block, &routes);
    assert_eq!(rig.state(&w), ACTIVE);
    assert_eq!(rig.get(&w, "api.test"), "hello\n", "{}", rig.log());
    assert!(last_head().starts_with("get /ok ") && last_head().contains(&bearer));
    // Nor do its processes know the secret.
    let all = "env; cat /proc/[0-9]*/environ /proc/[0-9]*/cmdline";
    let said = rig.sh(&w, all);
    assert!(
        said.contains("PATH=") && said.contains("forkloom-guest"),
        "{said}"
    );
    assert!(!said.contains(SECRET));
    let said = rig.get(&w, "other.test");
    assert!(said.contains(" 403 "), "{said}");
    // Without TLS routes there are no names, and the image keeps its files.
    let names = "ls /etc/resolv.conf 2>&1; netstat -lntu | grep -c :53";
    let said = rig.sh(&w, names);
    assert!(
        said.contains("No such file") && said.ends_with("\n0\n"),
        "{said}"
    );

    // The gateway stays with its world during a Checkpoint, and is not part of the frame.
    let url = rig.url("api.test", "/lines");
    rig.detach(&w, &format!("wget -qO /tmp/l {url}; echo $? > /tmp/l.end"));
    wait_until("the download", 20, || rig.up.open() == 1);
    let marker = "in-the-files-of-the-world-only";
    rig.sh(&w, &format!("echo {marker} > /root/m"));
    let frame = checkpoint_as(&rig.aos, &rig.h, &w.0, &w.1, "durable");
    assert_eq!(rig.up.open(), 1, "the Checkpoint took too long");
    let state = "cat /tmp/l.end 2>/dev/null; wc -l < /tmp/l";
    wait_until("the client to end", 60, || rig.sh(&w, state) == "0\n200\n");
    assert_eq!(rig.get(&w, "api.test"), "hello\n");
    let pool = rig.h.pool_dir.clone();
    assert!(!files_with(marker, std::slice::from_ref(&pool)).is_empty());
    let places = [
        pool,
        rig.h.meta_dir.clone(),
        rig.h.base_dir.join("agentd.log"),
    ];
    assert_eq!(files_with(SECRET, &places), Vec::<String>::new());
    // Nor will it be there after a crash: 1 is what makes the kernel drop the memory.
    let limits = fs::read_to_string(format!(
        "/proc/{}/limits",
        rig.h.daemon.as_ref().unwrap().id()
    ))
    .unwrap();
    let core = limits.lines().find(|l| l.starts_with("Max core file size"));
    assert_eq!(core.unwrap().split_whitespace().nth(4), Some("1"));

    // Clones have the egress they were created with, or none.
    let none = rig.create(&frame, &[]);
    assert_eq!(rig.state(&none), NONE);
    let said = rig.get(&none, "api.test");
    assert!(said.starts_with("wget: "), "{said}");
    let other = rig.create(&frame, &[rig.route("other.test", "")]);
    assert_eq!(rig.get(&other, "other.test"), "hello\n");
    assert!(!last_head().contains("authorization"), "{}", last_head());
    let both = rig.create_with(&frame, &routes, &[rig.up.target("api.test")]);
    rig.trust_ca(&both);
    assert_eq!(rig.wget(&both, "/ok"), "hello\n");
    assert!(!last_head().contains("authorization"), "{}", last_head());
    assert_eq!(rig.get(&both, "api.test"), "hello\n");
    assert!(last_head().contains(&bearer));

    // A gateway that is gone takes the way out with it, and the credential.
    fs::write(rig.gateway_cgroup(&both).join("cgroup.kill"), "1").unwrap();
    wait_until("the loss to be noticed", 20, || rig.state(&both) == FAILED);
    let said = rig.get(&both, "api.test");
    assert!(said.starts_with("wget: "), "{said}");
    // A client that keeps its connection does not hold up the end of the world.
    let api = rig.up.target("api.test");
    let ask = format!("printf 'GET /{api}/ok HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n'; sleep 600");
    rig.detach(&w, &format!("({ask}) | nc 127.0.0.1 19080 > /tmp/k"));
    wait_until("the answer", 20, || {
        rig.sh(&w, "cat /tmp/k").ends_with("hello\n")
    });
    // The gateway would close it after 10 seconds.
    let start = Instant::now();
    rig.destroy(&w);
    assert!(start.elapsed() < Duration::from_secs(5));
    for w in [&none, &other, &both] {
        rig.destroy(w);
    }
    rig.assert_nothing_left("after the last world");
}

/// The operator's proxy: it wants `PROXY_LOGIN`, connects to `upstream` whatever it is asked for,
/// and remembers what clients sent to it.
struct Proxy {
    heads: Arc<Mutex<Vec<String>>>,
    sent: Arc<Mutex<Vec<u8>>>,
}

const PROXY_PASSWORD: &str = "only-agentd-and-the-proxy";
/// `forkloom:` and the password.
const PROXY_LOGIN: &str = "Zm9ya2xvb206b25seS1hZ2VudGQtYW5kLXRoZS1wcm94eQ==";

impl Proxy {
    fn start(listener: &TcpListener, upstream: SocketAddr) -> Self {
        let proxy = Self {
            heads: Arc::default(),
            sent: Arc::default(),
        };
        let listener = listener.try_clone().unwrap();
        let (heads, sent) = (proxy.heads.clone(), proxy.sent.clone());
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let (sock, heads, sent) = (sock.unwrap(), heads.clone(), sent.clone());
                std::thread::spawn(move || Self::serve(sock, upstream, &heads, &sent));
            }
        });
        proxy
    }

    fn serve(
        mut client: TcpStream,
        upstream: SocketAddr,
        heads: &Mutex<Vec<String>>,
        sent: &Arc<Mutex<Vec<u8>>>,
    ) -> std::io::Result<()> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            client.read_exact(&mut byte)?;
            head.extend(byte);
        }
        let head = String::from_utf8(head).unwrap();
        let known = head.contains(&format!("\r\nProxy-Authorization: Basic {PROXY_LOGIN}\r\n"));
        heads.lock().unwrap().push(head);
        if !known {
            return client.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
        }
        let mut server = TcpStream::connect(upstream)?;
        client.write_all(b"HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\n")?;
        let (mut from, mut to) = (client.try_clone()?, server.try_clone()?);
        let sent = sent.clone();
        std::thread::spawn(move || {
            let mut some = [0; 4096];
            while let Ok(n @ 1..) = from.read(&mut some) {
                sent.lock().unwrap().extend(&some[..n]);
                if to.write_all(&some[..n]).is_err() {
                    break;
                }
            }
            let _ = to.shutdown(Shutdown::Write);
        });
        std::io::copy(&mut server, &mut client)?;
        client.shutdown(Shutdown::Write)
    }
}

#[test]
fn live_namespace_a_proxy_is_the_way_to_everything_not_listed_as_inside() {
    let Some(rig) = Rig::namespace() else { return };
    let port = rig.up.addr.port();
    let proxy = Proxy::start(&rig.raw, rig.up.addr);
    let asked = || proxy.heads.lock().unwrap().len();
    // Read again for each world.
    let config = |password: &str| {
        let file = rig.h.base_dir.join("gateway.json");
        let mut json = json_of(&fs::read_to_string(&file).unwrap());
        json["private_upstreams"] =
            serde_json::json!([rig.up.target("api.test"), rig.up.target("in.hub.test")]);
        json["credentials"]["away"] = serde_json::json!({
            "kind": "bearer", "value": SECRET, "host": "other.test", "port": port,
        });
        json["proxy"] = serde_json::json!({
            "address": format!("raw.test:{}", rig.raw.local_addr().unwrap().port()),
            "username": "forkloom", "password": password,
        });
        fs::write(&file, json.to_string()).unwrap();
    };
    config(PROXY_PASSWORD);
    let last_head = || rig.up.heads.lock().unwrap().last().unwrap().to_lowercase();
    let bearer = format!("authorization: bearer {SECRET}\r\n");

    let routes = [
        rig.route("api.test", "key"),
        rig.route("other.test", "away"),
    ];
    let w = rig.create_with(&rig.block, &routes, &[rig.up.target("other.test")]);
    assert_eq!(rig.get(&w, "api.test"), "hello\n", "{}", rig.log());
    assert_eq!(asked(), 0);
    assert_eq!(rig.get(&w, "other.test"), "hello\n", "{}", rig.log());
    assert!(last_head().contains(&bearer));
    assert_eq!(asked(), 1);
    rig.trust_ca(&w);
    let get = |path: &str| {
        let url = rig.up.target("other.test");
        rig.sh(&w, &format!("wget -T 20 -qO- https://{url}{path} 2>&1"))
    };
    assert_eq!(get("/ok"), "hello\n");
    assert!(!last_head().contains("authorization"));
    // More than the output of a command may be.
    assert_eq!(get("/long | tr -cd z | wc -c"), format!("{LONG}\n"));
    assert_eq!(asked(), 3);
    let ask = format!("CONNECT other.test:{port} HTTP/1.1\r\nHost: other.test:{port}\r\n");
    assert!((proxy.heads.lock().unwrap().iter()).all(|h| h.starts_with(&ask)));
    // It passes the credential on and cannot read it.
    let sent = proxy.sent.lock().unwrap().clone();
    assert!(sent.len() > 500);
    assert!(!sent.windows(SECRET.len()).any(|s| s == SECRET.as_bytes()));

    // Whatever name the world asks for, but not one that is inside.
    let all = rig.create_with(&rig.block, &[], &[rig.up.target("*.hub.test")]);
    let get = |host: &str| {
        let url = rig.up.target(host);
        let get = format!("wget --no-check-certificate -T 20 -qO- https://{url}/ok 2>&1");
        rig.sh(&all, &get)
    };
    assert_eq!(get("a.b.hub.test"), "hello\n", "{}", rig.log());
    let last = proxy.heads.lock().unwrap().last().unwrap().clone();
    let ask = format!("CONNECT a.b.hub.test:{port} HTTP/1.1\r\n");
    assert!(last.starts_with(&ask), "{last}");
    for (host, why) in [("in.hub.test", "error"), ("hub.test", "bad address")] {
        let said = get(host);
        assert!(said.contains(why), "{said}");
    }
    assert_eq!((asked(), rig.state(&all)), (4, ACTIVE));

    config("another-password");
    let refused = rig.create(&rig.block, &routes);
    let said = rig.get(&refused, "other.test");
    assert!(said.contains(" 502 "), "{said}");
    assert_eq!(asked(), 5);
    assert_eq!(rig.get(&refused, "api.test"), "hello\n");
    assert_eq!(rig.get(&w, "other.test"), "hello\n");

    let places = [
        rig.h.pool_dir.clone(),
        rig.h.meta_dir.clone(),
        rig.h.base_dir.join("agentd.log"),
    ];
    for secret in [PROXY_PASSWORD, PROXY_LOGIN, "another-password", SECRET] {
        assert_eq!(files_with(secret, &places), Vec::<String>::new());
    }
    for w in [&w, &all, &refused] {
        rig.destroy(w);
    }
    rig.assert_nothing_left("after the last world");
}

/// A client that reads slowly gets all of an answer, although the gateway closes first and others
/// come and go meanwhile.
#[test]
fn live_namespace_a_slow_client_gets_all_of_an_answer() {
    let Some(rig) = Rig::namespace() else { return };
    let base = rig.import("FORKLOOM_OCI_PYTHON_DIR");
    let w = rig.create(&base, &[rig.route("api.test", "key")]);
    let api = rig.up.target("api.test");
    let code = format!(
        "def ask(path, size):\n \
         s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)\n \
         s.settimeout(20); s.connect(('127.0.0.1', 19080))\n \
         s.sendall(b'GET /{api}' + path + b' HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n')\n \
         return s\n\
         def rest(s):\n all = b''\n \
         while True:\n  d = s.recv(65536)\n  if not d: return all\n  all += d\n\
         slow = ask(b'/long', 4096)\ntime.sleep(1)\n\
         ok = [rest(ask(b'/ok', 65536)).count(b'hello') for _ in range(100)]\n\
         print(sum(ok), rest(slow).count(b'z'))"
    );
    let said = rig.py(&w, &code);
    assert_eq!(said, format!("100 {LONG}\n"), "{}", rig.log());
}

#[test]
fn live_namespace_downloads_survive_a_checkpoint_and_clones_have_their_own_routes() {
    let Some(rig) = Rig::namespace() else { return };
    let api = [rig.up.target("api.test")];
    let w = rig.create_with(&rig.block, &[], &api);
    rig.trust_ca(&w);
    assert_eq!(rig.wget(&w, "/ok"), "hello\n", "{}", rig.log());
    assert_eq!(rig.state(&w), ACTIVE);

    let url = format!("https://{}/lines", api[0]);
    rig.detach(&w, &format!("wget -qO /tmp/l {url}; echo $? > /tmp/l.end"));
    wait_until("the download", 20, || rig.up.open() == 1);
    let frame = checkpoint_as(&rig.aos, &rig.h, &w.0, &w.1, "durable");
    assert_eq!(rig.up.open(), 1, "the Checkpoint took too long");
    let state = "cat /tmp/l.end 2>/dev/null; wc -l < /tmp/l";
    wait_until("the client to end", 60, || rig.sh(&w, state) == "0\n200\n");

    // Only the disk is in the frame, and nothing of the network is on that.
    let same = rig.create_with(&frame, &[], &api);
    assert_eq!(rig.wget(&same, "/ok"), "hello\n");
    let none = rig.create_with(&frame, &[], &[]);
    let other = rig.create_with(&frame, &[], &[rig.up.target("other.test")]);
    assert_eq!((rig.state(&none), rig.state(&other)), (NONE, ACTIVE));
    let before = rig.up.total.load(Ordering::SeqCst);
    for w in [&none, &other] {
        let said = rig.wget(w, "/ok");
        assert!(said.starts_with("wget: "), "{said}");
    }
    assert_eq!(rig.up.total.load(Ordering::SeqCst), before);
    assert!(
        rig.sh(&other, "nslookup other.test")
            .contains(tunnel::GATEWAY)
    );
    let resolv = "cat /etc/resolv.conf 2>&1; ss -lntu 2>/dev/null; netstat -lntu | grep -c :53";
    assert!(rig.sh(&none, resolv).contains("No such file"));
    assert!(rig.sh(&none, resolv).ends_with("\n0\n"));
    let (ok, patch, err) = rig.run(&["frame", "patch", &frame, "--base", &rig.block]);
    assert!(ok, "{err}");
    assert!(
        patch.contains("root/ca.pem") && !patch.contains("resolv"),
        "{patch}"
    );

    for w in [&none, &other, &same, &w] {
        rig.destroy(w);
    }
    rig.assert_nothing_left("after the last world");
}

#[test]
fn live_namespace_gateways_die_alone_and_with_agentd() {
    let Some(mut rig) = Rig::namespace() else {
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
    assert_eq!(rig.state(left), ACTIVE);
    rig.destroy(lost);

    // agentd is killed, and the last gateway and world end before the next one starts.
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
    let w = rig.create_with(&rig.block, &[], &api);
    rig.trust_ca(&w);
    assert_eq!(rig.wget(&w, "/ok"), "hello\n");
}

async fn create(
    c: &Channel,
    base: &str,
    host: &str,
    port: u16,
) -> Result<ExecRequest, (ErrorCode, String)> {
    let tls = TlsRoute {
        host: host.into(),
        port: port.into(),
    };
    let tls_routes = (!host.is_empty()).then_some(tls).into_iter().collect();
    create_as(
        c,
        CreateWorldRequest {
            base_frame_id: base.into(),
            tls_routes,
            ..Default::default()
        },
    )
    .await
}

fn http(host: &str, port: u16, credential: &str) -> EgressRoute {
    EgressRoute {
        host: host.into(),
        port: port.into(),
        methods: vec!["GET".into()],
        credential: credential.into(),
        ..Default::default()
    }
}

async fn create_with(
    c: &Channel,
    base: &str,
    egress: Vec<EgressRoute>,
) -> Result<ExecRequest, (ErrorCode, String)> {
    let req = CreateWorldRequest {
        base_frame_id: base.into(),
        egress,
        ..Default::default()
    };
    create_as(c, req).await
}

async fn create_as(
    c: &Channel,
    req: CreateWorldRequest,
) -> Result<ExecRequest, (ErrorCode, String)> {
    let res = WorldServiceClient::new(c.clone()).create_world(req).await;
    let res = res.map_err(|e| (decode_error_detail(&e).unwrap().code(), e.message().into()))?;
    let w = res.into_inner().world.unwrap();
    Ok(ExecRequest {
        world_id: w.world_id,
        fencing_token: w.fencing_token,
        ..Default::default()
    })
}

async fn destroy(c: &Channel, w: ExecRequest) {
    let req = DestroyWorldRequest {
        world_id: w.world_id,
        fencing_token: w.fencing_token,
        ..Default::default()
    };
    let mut c = WorldServiceClient::new(c.clone());
    c.destroy_world(req).await.unwrap();
}

/// The rootfs of most tests, and the same with a directory as `/etc/resolv.conf`. (The TLS client
/// of its busybox gets no answer from the upstream here, with or without a gateway.)
fn tars(h: &E2eHarness) -> [Vec<u8>; 2] {
    let tar = prepare_clean_rootfs_tar(&h.base_dir);
    let good = fs::read(&tar).unwrap();
    let dir = h.base_dir.join("bad");
    fs::create_dir_all(dir.join("etc/resolv.conf")).unwrap();
    let st = Command::new("tar")
        .args(["--owner=0", "--group=0", "-rf"])
        .arg(&tar)
        .arg("-C")
        .arg(&dir)
        .arg("./etc/resolv.conf")
        .status()
        .unwrap();
    assert!(st.success());
    [good, fs::read(&tar).unwrap()]
}

/// Nothing is allowed that is not listed, and a world that does not start gives everything back:
/// here an owner has only one.
#[tokio::test(flavor = "multi_thread")]
async fn live_namespace_owners_reach_what_is_listed_for_them() {
    let Some(h) = E2eHarness::new() else { return };
    let file = h.base_dir.join("owners.json");
    fs::write(&file, r#"{"owners":["alice","bob"]}"#).unwrap();
    let flags = ["--max-worlds-per-owner", "1", "--owners-file"];
    let flags = [&flags[..], &[file.to_str().unwrap()]].concat();
    let rig = tokio::task::block_in_place(|| Rig::namespace_with(h, &flags));
    let Some(mut rig) = rig else { return };
    let port = rig.up.addr.port();
    let [good, bad] = tars(&rig.h);
    rig.owner = "alice".to_owned();
    let a = rig.import("FORKLOOM_OCI_ALPINE_DIR");
    let alice = connect(socket_of(&rig.h, "alice")).await;
    let bob = connect(socket_of(&rig.h, "bob")).await;
    let a_bad = import(&alice, bad).await;
    let b = import(&bob, good).await;

    for (c, base, host, port) in [
        (&alice, &a, "other.test", port),
        (&alice, &a, "api.test", 443),
        (&bob, &b, "api.test", port),
    ] {
        // Routes of the other kind need the same permission.
        let route = http(host, port, "");
        let (code, why) = create_with(c, base, vec![route]).await.unwrap_err();
        assert_eq!(code, ErrorCode::InvalidArgument);
        let says = format!("{host}:{port} is not allowed for this owner");
        assert!(why.contains(&says), "{why}");
        let (code, why) = create(c, base, host, port).await.unwrap_err();
        assert_eq!(code, ErrorCode::InvalidArgument);
        let says = format!("{host}:{port} is not allowed for this owner");
        assert!(why.contains(&says), "{why}");
    }
    // What is listed for these is not for any other protocol.
    let req = CreateWorldRequest {
        base_frame_id: a.clone(),
        tcp_routes: vec![TcpRoute {
            host: "api.test".into(),
            port: port.into(),
        }],
        ..Default::default()
    };
    let (code, why) = create_as(&alice, req).await.unwrap_err();
    assert_eq!(code, ErrorCode::InvalidArgument);
    assert!(why.contains("over plain TCP"), "{why}");
    for _ in 0..2 {
        let (_, why) = create(&alice, &a_bad, "api.test", port).await.unwrap_err();
        assert!(why.contains("cover_etc_resolv_conf"), "{why}");
        rig.assert_nothing_left("after a world that did not start");
    }
    // Without a network it is no matter what the image has there.
    let w = create(&alice, &a_bad, "", 0).await.unwrap();
    destroy(&alice, w).await;

    let w = create(&alice, &a, "api.test", port).await.unwrap();
    let get = format!(
        "[ \"$(wget --no-check-certificate -T 20 -qO- https://api.test:{port}/ok)\" = hello ]"
    );
    done(&alice, sh(&w, &get)).await;
    destroy(&alice, w).await;

    // Two credentials for the same upstream, of which one is Alice's.
    let route = http("api.test", port, "key2");
    let (code, why) = create_with(&alice, &a, vec![route]).await.unwrap_err();
    assert_eq!(code, ErrorCode::InvalidArgument);
    assert!(why.contains("no credential \"key2\" for this"), "{why}");
    let route = http("api.test", port, "key");
    let w = create_with(&alice, &a, vec![route]).await.unwrap();
    let get =
        format!("[ \"$(wget -T 20 -qO- http://127.0.0.1:19080/api.test:{port}/ok)\" = hello ]");
    done(&alice, sh(&w, &get)).await;
    let head = rig.up.heads.lock().unwrap().last().unwrap().to_lowercase();
    assert!(
        head.contains(&format!("authorization: bearer {SECRET}\r\n")),
        "{head}"
    );
    destroy(&alice, w).await;
    rig.assert_nothing_left("after the last world");
}

/// Room for `agentd`, a world and a gateway.
#[tokio::test(flavor = "multi_thread")]
async fn live_namespace_gateways_count_as_memory_of_the_container() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let pod = Pod::new(&((768 + h.layer_workers_mib()) << 20).to_string());
    h.agentd_wrapper = pod.wrapper(true);
    h.in_container = true;
    h.world_memory_max_mib = "256";
    let file = h.base_dir.join("owners.json");
    fs::write(&file, r#"{"owners":["alice"]}"#).unwrap();
    #[rustfmt::skip]
    let flags = [
        "--container-cgroup", "--agentd-memory-reserve-mib", "256",
        "--unpack-memory-max-mib", "256", "--materialize-memory-max-mib", "256",
        "--owners-file", file.to_str().unwrap(),
    ];
    let rig = tokio::task::block_in_place(|| Rig::namespace_with(h, &flags));
    let Some(rig) = rig else { return };
    let port = rig.up.addr.port();
    let [good, _] = tars(&rig.h);
    let c = connect(socket_of(&rig.h, "alice")).await;
    let base = import(&c, good).await;
    let cgroups = || {
        let mut all = dir_entries(&pod.0.join("forkloom/epoch-1"));
        all.retain(|n| n.starts_with("w-") || n.starts_with("g-"));
        all.len()
    };

    let plain = create(&c, &base, "", 0).await.unwrap();
    // There is room for this world, but not for its gateway.
    let (code, why) = create(&c, &base, "api.test", port).await.unwrap_err();
    assert_eq!(code, ErrorCode::ResourceExhausted, "{why}");
    assert!(why.contains("no memory for another"), "{why}");
    assert_eq!(cgroups(), 1);
    destroy(&c, plain).await;
    let w = create(&c, &base, "api.test", port).await.unwrap();
    assert_eq!(cgroups(), 2);
    let (code, why) = create(&c, &base, "", 0).await.unwrap_err();
    assert_eq!(code, ErrorCode::ResourceExhausted);
    assert!(why.contains("512 of 512 MiB are in use"), "{why}");
    done(&c, sh(&w, "/bin/busybox nslookup -type=a api.test")).await;
    destroy(&c, w).await;
    // The gateway of HTTP routes needs more than there is next to a world.
    let routes = vec![http("api.test", port, "")];
    let (code, why) = create_with(&c, &base, routes).await.unwrap_err();
    assert_eq!(code, ErrorCode::ResourceExhausted, "{why}");
    assert!(why.contains("no memory for another"), "{why}");
    assert_eq!(cgroups(), 0);
}

/// `agentd` in a container that has room for one world with a network.
fn in_a_small_pod() -> Option<(Pod, Rig)> {
    let mut h = E2eHarness::new()?;
    let pod = Pod::new(&(2048u64 << 20).to_string());
    h.agentd_wrapper = pod.wrapper(true);
    h.in_container = true;
    h.world_memory_max_mib = "512";
    #[rustfmt::skip]
    let flags = [
        "--container-cgroup", "--agentd-memory-reserve-mib", "512",
        "--unpack-memory-max-mib", "512", "--materialize-memory-max-mib", "512",
    ];
    let rig = Rig::namespace_with(h, &flags)?;
    Some((pod, rig))
}

/// Bytes the kernel charges to `cgroup` for the buffers of sockets.
fn sockets_of(pod: &Pod, cgroup: &str) -> u64 {
    let stat = fs::read_to_string(pod.0.join(cgroup).join("memory.stat")).unwrap();
    let sock = stat.lines().find_map(|l| l.strip_prefix("sock "));
    sock.unwrap().parse().unwrap()
}

/// A guest may break off any number of connections whose last bytes the upstream does not take.
#[test]
fn live_namespace_connections_that_were_broken_off_take_no_memory() {
    let Some((pod, rig)) = in_a_small_pod() else {
        return;
    };
    let raw = tunnel::Raw::start(&rig);
    let base = rig.import("FORKLOOM_OCI_PYTHON_DIR");
    let w = rig.create_with(&base, &[], &[format!("raw.test:{}", raw.port)]);
    // Few enough at a time that none is refused.
    let code = format!(
        "import struct\nh = hello('raw.test')\nnow = struct.pack('ii', 1, 0)\n\
         for _ in range(30):\n \
         all = [dial('raw.test', {}, h + b'w' + bytes(260 << 10)) for _ in range(60)]\n \
         time.sleep(.5)\n \
         for s in all: s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, now); s.close()\n \
         time.sleep(.3)\n\
         print('done')",
        raw.port
    );
    assert_eq!(rig.py(&w, &code), "done\n");
    assert_eq!((raw.open(), rig.state(&w)), (1800, ACTIVE));
    let left = sockets_of(&pod, "init");
    assert!(left < 1 << 20, "{left}");
}

/// `agentd` makes the connections to upstreams, so the kernel charges their buffers to it. They are
/// part of what is promised for a gateway, those for routes of both kinds together. Those of the
/// connections from the world are charged to the gateway, which accepts them, although `agentd`
/// made the listeners.
#[test]
fn live_namespace_connections_take_no_more_of_agentds_memory_than_was_promised() {
    let Some((pod, rig)) = in_a_small_pod() else {
        return;
    };
    let raw = tunnel::Raw::start(&rig);
    let base = rig.import("FORKLOOM_OCI_PYTHON_DIR");
    let mut http = rig.route("api.test", "key");
    http["methods"] = serde_json::json!(["POST"]);
    let w = rig.create_with(&base, &[http], &[format!("raw.test:{}", raw.port)]);
    // First as many as there may be that have ended, but whose last bytes nobody reads. Then every
    // connection is read fast, which would make the kernel give it large buffers, and then not at
    // all, and the upstream does not read either. The client's own buffers stay small: some kernels
    // give them more than the world has, and an HTTP answer has an end, so buffers that take all of
    // it would never be full.
    let code = format!(
        "h = hello('raw.test')\n\
         def take(s, n):\n    while n > 0:\n        got = len(s.recv(min(n, 1 << 20)))\n        assert got, 'closed'\n        n -= got\n\
         ended = [dial('raw.test', {port}, h + b'h') for _ in range(64)]\n\
         for s in ended: s.shutdown(socket.SHUT_WR)\n\
         for s in ended: take(s, {})\n\
         keep = [dial('raw.test', {port}, h + b's') for _ in range(64)]\n\
         ask = b'POST /{api}/stuck HTTP/1.1\\r\\nHost: x\\r\\nContent-Length: 500000\\r\\n\\r\\n'\n\
         keep += [dial('127.0.0.1', 19080, ask + bytes(500000)) for _ in range(64)]\n\
         for s in keep: s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 18)\n\
         for s in keep: take(s, 4 << 20)\n\
         for s in keep: s.settimeout(.05)\n\
         for s in keep:\n    try:\n        while True: s.send(bytes(1 << 16))\n    except TimeoutError: pass\n\
         open('/tmp/full', 'w')\ntime.sleep(600)",
        tunnel::RAW_BYTES - (200 << 10),
        port = raw.port,
        api = rig.up.target("api.test"),
    );
    let script = format!(
        "/usr/local/bin/python3 - > /tmp/out 2>&1 <<'E'\n{}\n{code}\nE",
        tunnel::PRELUDE
    );
    rig.detach(&w, &script);
    let gateway = format!("forkloom/epoch-1/g-{}", w.0);
    let mut most = 0;
    let mut look = || {
        let now = [sockets_of(&pod, "init"), sockets_of(&pod, &gateway)];
        most = now[0].max(most);
        now
    };
    let mut last = [0; 2];
    wait_until("connections that nobody reads", 60, || {
        last = look();
        let said = rig.sh(&w, "ls /tmp/full 2>/dev/null; cat /tmp/out");
        assert!(
            ["", "/tmp/full\n"].contains(&&*said),
            "{said}\n{}",
            rig.log()
        );
        !said.is_empty()
    });
    wait_until("their buffers to be full", 20, || {
        std::thread::sleep(Duration::from_millis(500));
        let before = std::mem::replace(&mut last, look());
        last == before
    });
    assert_eq!((raw.open(), rig.up.open(), rig.state(&w)), (64, 64, ACTIVE));
    assert_eq!(ooms(&pod.0.join(&gateway)), (0, 0));
    assert!(last.iter().all(|n| *n > 16 << 20), "{last:?}");
    assert!(most <= GATEWAY_SOCKETS_MEMORY, "{most}");
}

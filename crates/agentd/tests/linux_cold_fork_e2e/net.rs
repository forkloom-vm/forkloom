//! `--fc-net` across restarts of agentd (R-030 design, sections 4.2 and 5). What the network lets
//! through is tested with the driver, in `aos-sandbox`. Also needs `nft`, `ip` and `nsenter`.

use super::*;

/// What the script in front of the real `nft` does instead.
const FAIL: &str = "fail";
const HANG: &str = "hang";

fn host(cmd: &str) -> String {
    let out = Command::new("sh").args(["-c", cmd]).output().unwrap();
    assert!(
        out.status.success(),
        "{cmd}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn restore(h: &E2eHarness, aos: &Path, base: &str) -> Result<(), String> {
    let args = ["world", "create", "--base", base, "--driver", "firecracker"];
    let (ok, _, err) = run_aos(aos, &h.sock_path, &args);
    if ok { Ok(()) } else { Err(err) }
}

#[test]
fn live_fc_net_is_part_of_a_snapshot_and_a_crash_leaves_no_network() {
    let Some(flags) = firecracker_flags() else {
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    let bin = h.base_dir.join("bin");
    let mode = h.base_dir.join("nft-mode");
    fs::create_dir(&bin).unwrap();
    fs::write(
        bin.join("nft"),
        format!(
            "#!/bin/sh\ncase $(cat {} 2>/dev/null) in\n{FAIL}) echo no tables here >&2; exit 1;;\n\
             {HANG}) exec sleep 876543;;\nesac\nexec {} \"$@\"\n",
            mode.display(),
            host("command -v nft")
        ),
    )
    .unwrap();
    fs::set_permissions(bin.join("nft"), PermissionsExt::from_mode(0o755)).unwrap();
    let path = std::env::var("PATH").unwrap();
    h.agentd_wrapper = vec!["env".into(), format!("PATH={}:{path}", bin.display())];
    let netns = h.base_dir.join("run/jail/netns");
    let log = |h: &E2eHarness| fs::read_to_string(h.base_dir.join("agentd.log")).unwrap();
    let nic = "grep -c eth0 /proc/net/dev";

    let with_net = [&flags[..], &["--fc-net".to_owned()]].concat();
    let (aos, _, block) = start_with_block_frame(&mut h, &with_net);
    assert!(!log(&h).contains("have no network"), "{}", log(&h));
    let with_net: Vec<&str> = with_net.iter().map(String::as_str).collect();
    let without: Vec<&str> = flags.iter().map(String::as_str).collect();

    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let r = fc_exec(&aos, &h, &wid, &fence, &[], nic);
    assert_eq!(stdout_of(&r), "1\n", "{r}");
    let net_frame = checkpoint_as(&aos, &h, &wid, &fence, "durable");
    restore(&h, &aos, &net_frame).unwrap();

    // One end of a veth pair whose other end is in the world's namespace shows how long that is
    // there.
    let probe = format!("fle{}", std::process::id());
    let ns = netns.join(format!("w-{wid}"));
    let pid = host(&format!(
        "nsenter --net={} sh -c 'sleep 20 >/dev/null 2>&1 & echo $!'",
        ns.display()
    ));
    host(&format!(
        "ip link add {probe} type veth peer name probe netns {pid} && kill {pid}"
    ));
    let probe = Path::new("/sys/class/net").join(probe);
    assert!(probe.exists());

    // kill -9 with two worlds running, and a restart without the option.
    let said = log(&h).len();
    h.start_agentd_with(&agentd, &without);
    assert!(
        !log(&h)[said..].contains("have no network"),
        "not asked for"
    );
    assert_eq!(dir_entries(&netns), Vec::<String>::new());
    wait_until("the namespace is gone", 5, || !probe.exists());
    let err = restore(&h, &aos, &net_frame).unwrap_err();
    assert!(err.contains("ERROR_CODE_SNAPSHOT_INCOMPATIBLE"), "{err}");
    assert!(err.contains("net: frame true, host false"), "{err}");
    let (wid, fence) = create_fc_world(&aos, &h, &block, "600000");
    let r = fc_exec(&aos, &h, &wid, &fence, &[], nic);
    assert_eq!(stdout_of(&r), "0\n", "{r}");
    let plain_frame = checkpoint_as(&aos, &h, &wid, &fence, "durable");

    // Asked for, but not possible: as without.
    fs::write(&mode, FAIL).unwrap();
    h.start_agentd_with(&agentd, &with_net);
    let said = log(&h);
    assert!(
        said.contains("FIRECRACKER worlds have no network") && said.contains("no tables here"),
        "{said}"
    );
    restore(&h, &aos, &plain_frame).unwrap();

    fs::remove_file(&mode).unwrap();
    h.start_agentd_with(&agentd, &with_net);
    let err = restore(&h, &aos, &plain_frame).unwrap_err();
    assert!(err.contains("net: frame false, host true"), "{err}");
    restore(&h, &aos, &net_frame).unwrap();

    // kill -9 while `nft` runs for a new world: it is in no cgroup that recovery empties.
    fs::write(&mode, HANG).unwrap();
    let mut create = Command::new(&aos)
        .arg("--socket")
        .arg(&h.sock_path)
        .args(["--owner", "e2e", "world", "create", "--base", &block])
        .args(["--driver", "firecracker"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let nft = || host("ps axo args").contains("sleep 876543");
    wait_until("nft runs", 9, nft);
    h.stop_agentd();
    let _ = create.wait();
    wait_until("nft is gone", 5, || !nft());
    fs::remove_file(&mode).unwrap();
    h.start_agentd_with(&agentd, &with_net);
    assert_eq!(dir_entries(&netns), Vec::<String>::new());
    restore(&h, &aos, &net_frame).unwrap();
}

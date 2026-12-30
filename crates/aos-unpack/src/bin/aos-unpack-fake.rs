//! Test-only stand-in for `aos-unpack` that misbehaves on purpose (R-009 design-final §十一.3).
//!
//! Built only with `--features fake-worker`, so a plain build never ships it. `agentd` spawns
//! it exactly like the real worker (same sandbox; the environment is cleared), so the mode
//! comes from the first line of the input, `FAKE <mode>\n`, which the test sends as its
//! "archive"; one that is to delete a layer gets none and reports progress, which only a copy may.
//! It skips the worker allowlist so it can do what a compromised worker might
//! (for example `sendmsg` with `SCM_RIGHTS`).

#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(linux::run());
}

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    use aos_sandbox::linux_sys::{adopt_worker_fds, recv_with_fds, send_with_fd};
    use aos_store::unpack_ipc::{FromWorker, Job, MAX_TO_WORKER_FRAME, ToWorker, encode, read_frame};
    use aos_store::{OciImageConfig, OciPlanSummary};

    fn summary(digest: &str, env: Vec<String>) -> FromWorker {
        FromWorker::Planned(OciPlanSummary {
            manifest_digest: digest.to_owned(),
            config_digest: digest.to_owned(),
            image_config: OciImageConfig {
                env,
                ..OciImageConfig::default()
            },
            skipped_special_entries: 0,
        })
    }

    fn valid_digest() -> String {
        format!("sha256:{}", "0".repeat(64))
    }

    fn send(ipc: &mut File, msg: &FromWorker) {
        let _ = ipc.write_all(&encode(msg).expect("encode"));
    }

    /// Wait for `Write`; drop whatever fds came with it.
    fn wait_write(ipc: &mut File) {
        let mut len = [0u8; 4];
        let Ok((n, _fds)) = recv_with_fds(ipc.as_raw_fd(), &mut len) else { return };
        if n == 0 || ipc.read_exact(&mut len[n..]).is_err() {
            return;
        }
        let mut body = vec![0u8; (u32::from_be_bytes(len) as usize).min(MAX_TO_WORKER_FRAME)];
        let _ = ipc.read_exact(&mut body);
    }

    fn hang() -> ! {
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }

    pub fn run() -> i32 {
        let Some((mut ipc, mut input)) = adopt_worker_fds() else { return 4 };
        if std::env::args().nth(1).as_deref() == Some("delete") {
            send(&mut ipc, &FromWorker::Ready);
            wait_write(&mut ipc);
            send(
                &mut ipc,
                &FromWorker::Progress {
                    entries: 1,
                    bytes: 1,
                },
            );
            send(&mut ipc, &FromWorker::Done);
            return 0;
        }
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while line.len() < 64 && input.read(&mut b).unwrap_or(0) == 1 && b[0] != b'\n' {
            line.push(b[0]);
        }
        let line = String::from_utf8_lossy(&line).into_owned();
        let mode = line.strip_prefix("FAKE ").unwrap_or("");
        let Ok(ToWorker::Start(job)) = read_frame::<ToWorker>(&mut ipc, MAX_TO_WORKER_FRAME) else { return 4 };
        let oci = matches!(job, Job::Oci { .. });
        let planned = |ipc: &mut File| {
            if oci {
                send(ipc, &summary(&valid_digest(), Vec::new()));
            }
        };
        match mode {
            "bad-digest" => send(&mut ipc, &summary("sha256:XYZ", Vec::new())),
            "long-string" => send(&mut ipc, &summary(&valid_digest(), vec!["x".repeat(70 * 1024)])),
            "huge-frame" => {
                let _ = ipc.write_all(&u32::MAX.to_be_bytes());
                hang();
            }
            "out-of-order" => send(&mut ipc, &FromWorker::Probes(Vec::new())),
            "one-byte-hang" => {
                let _ = ipc.write_all(&[0]);
                hang();
            }
            "exit-silent" => {}
            "close-hang" => {
                drop(ipc);
                hang();
            }
            "done-hang" => {
                planned(&mut ipc);
                wait_write(&mut ipc);
                send(&mut ipc, &FromWorker::Done);
                hang();
            }
            "hang-on-write" => {
                planned(&mut ipc);
                wait_write(&mut ipc);
                hang();
            }
            "done-exit-1" => {
                planned(&mut ipc);
                wait_write(&mut ipc);
                send(&mut ipc, &FromWorker::Done);
                return 1;
            }
            "scm-rights" => {
                // Attach our input fd to the first reply: the parent must not receive it.
                let first = if oci { summary(&valid_digest(), Vec::new()) } else { FromWorker::Done };
                if oci {
                    let _ = send_with_fd(ipc.as_raw_fd(), &encode(&first).expect("encode"), input.as_raw_fd());
                    wait_write(&mut ipc);
                    send(&mut ipc, &FromWorker::Done);
                } else {
                    wait_write(&mut ipc);
                    let _ = send_with_fd(ipc.as_raw_fd(), &encode(&first).expect("encode"), input.as_raw_fd());
                }
            }
            _ => return 5,
        }
        0
    }
}

//! Firecracker driver (R-012 S1, design §4.4): cold-boots a World from its disk image inside
//! the jailer, with `aos-guest` as `/init` of a pinned initramfs.
//!
//! This module holds the parts that need no KVM: configuration, the pinned-version check, the
//! boot arguments, the Firecracker API's HTTP framing and the `v.sock` handshake reader.

#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::path::PathBuf;
use std::time::Duration;

/// The Firecracker and jailer release the driver is tested against (`--version` must match).
pub const FIRECRACKER_VERSION: &str = "v1.18.0";
/// Guest vsock port `aos-guest` listens on.
pub const GUEST_VSOCK_PORT: u32 = 5000;
/// Guest CID of every World (each VM has its own vsock device).
pub const GUEST_CID: u32 = 3;
/// Default wait for the guest's first `Ping` after `InstanceStart` (kernel boot included).
pub const DEFAULT_FC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest `v.sock` handshake reply line accepted, newline included.
pub const MAX_VSOCK_REPLY: usize = 64;
/// Largest Firecracker API response accepted (head and body together).
pub const MAX_API_RESPONSE: usize = 64 * 1024;

/// How the driver runs Firecracker worlds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirecrackerConfig {
    /// `firecracker` executable (`--firecracker-bin`).
    pub firecracker_bin: PathBuf,
    /// `jailer` executable (`--jailer-bin`).
    pub jailer_bin: PathBuf,
    /// Guest kernel (`--guest-kernel`).
    pub kernel: PathBuf,
    /// Expected SHA-256 (hex) of `kernel`.
    pub kernel_sha256: Option<String>,
    /// Guest initramfs with `aos-guest` as `/init` (`--guest-initrd`).
    pub initrd: PathBuf,
    /// Expected SHA-256 (hex) of `initrd`.
    pub initrd_sha256: Option<String>,
    /// Dedicated tmpfs for the jails (`--fc-jail-root`).
    pub jail_root: PathBuf,
    /// Size cap of that tmpfs in MiB (`--fc-jail-size-mib`).
    pub jail_size_mib: u64,
    /// vCPUs per World (`--fc-vcpus`).
    pub vcpus: u32,
    /// Guest memory per World in MiB (`--fc-mem-mib`).
    pub mem_mib: u64,
    /// Added to `mem_mib` for the World cgroup's `memory.max` (`--fc-vmm-overhead-mib`).
    pub vmm_overhead_mib: u64,
    /// Host cgroup v2 slice root holding `epoch-<e>`.
    pub cgroup_root: PathBuf,
    /// `agentd`'s current epoch.
    pub epoch: u64,
    /// Wait for the guest's first `Ping` after `InstanceStart`.
    pub handshake_timeout: Duration,
}

/// Kernel command line of every World: serial off, the initramfs's `/init` is `aos-guest`,
/// and the arguments after `--` reach it as argv (design §4.4, N6).
#[must_use]
pub fn boot_args() -> String {
    format!(
        "console=ttyS0 reboot=k panic=1 pci=off rdinit=/init 8250.nr_uarts=0 -- \
         --root-device /dev/vda --vsock-port {GUEST_VSOCK_PORT}"
    )
}

/// `Ok` when `stdout` of `<bin> --version` names `product` at [`FIRECRACKER_VERSION`]
/// (`"Firecracker v1.18.0"`, `"Jailer v1.18.0"`), `Err` with what was found otherwise.
pub fn check_version_output(product: &str, stdout: &str) -> Result<(), String> {
    let first = stdout.lines().next().unwrap_or("").trim();
    if first == format!("{product} {FIRECRACKER_VERSION}") {
        Ok(())
    } else {
        Err(format!(
            "{product} {FIRECRACKER_VERSION} is required, found {first:?}"
        ))
    }
}

/// One Firecracker API request over its Unix socket.
#[must_use]
pub fn api_request(method: &str, path: &str, body: &str) -> Vec<u8> {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body.as_bytes());
    req
}

/// Read one Firecracker API response: `(status, body)`. Bounded by [`MAX_API_RESPONSE`];
/// the body is exactly `Content-Length` bytes (none if absent).
pub fn read_api_response<R: Read>(r: &mut R) -> io::Result<(u16, Vec<u8>)> {
    let bad = |msg: String| io::Error::new(io::ErrorKind::InvalidData, msg);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_API_RESPONSE {
            return Err(bad("Firecracker API response head is too long".into()));
        }
        let n = r.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Firecracker API closed before the response head ended",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| bad("Firecracker API response head is not UTF-8".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .strip_prefix("HTTP/1.1 ")
        .and_then(|s| s.get(..3))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| bad(format!("bad Firecracker API status line {status_line:?}")))?;
    let mut len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            len = v
                .trim()
                .parse()
                .map_err(|_| bad(format!("bad Content-Length {:?}", v.trim())))?;
        }
    }
    if head_end + 4 + len > MAX_API_RESPONSE {
        return Err(bad(format!(
            "Firecracker API response body of {len} bytes is too long"
        )));
    }
    let mut body = buf.split_off(head_end + 4);
    if body.len() > len {
        return Err(bad("Firecracker API sent more than Content-Length".into()));
    }
    while body.len() < len {
        let want = (len - body.len()).min(chunk.len());
        let n = r.read(&mut chunk[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Firecracker API closed inside the response body",
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok((status, body))
}

/// Read the reply to `CONNECT <port>\n` on Firecracker's `v.sock` one byte at a time, so no
/// byte of the guest protocol that follows is consumed. It must be `OK <n>\n` within
/// [`MAX_VSOCK_REPLY`] bytes; returns the host-side port `n`.
pub fn read_vsock_reply<R: Read>(r: &mut R) -> io::Result<u32> {
    let bad = |msg: String| io::Error::new(io::ErrorKind::InvalidData, msg);
    let mut line = Vec::with_capacity(MAX_VSOCK_REPLY);
    let mut byte = [0u8; 1];
    loop {
        if line.len() == MAX_VSOCK_REPLY {
            return Err(bad(format!(
                "v.sock reply longer than {MAX_VSOCK_REPLY} bytes"
            )));
        }
        match r.read(&mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "v.sock closed before the CONNECT reply",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    std::str::from_utf8(&line)
        .ok()
        .and_then(|s| s.strip_prefix("OK "))
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| {
            bad(format!(
                "unexpected v.sock reply {:?}",
                String::from_utf8_lossy(&line)
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hands out its data `step` bytes per `read`.
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn the_vsock_reply_is_read_byte_by_byte_and_leaves_the_rest() {
        let data = b"OK 1073741824\n\x00\x00\x00\x05hello";
        let mut r = Trickle { data, step: 4096 };
        assert_eq!(read_vsock_reply(&mut r).unwrap(), 1_073_741_824);
        assert_eq!(
            r.data, b"\x00\x00\x00\x05hello",
            "nothing after the newline is consumed"
        );
    }

    #[test]
    fn bad_vsock_replies_are_refused() {
        for data in [
            &b"FAILURE\n"[..],
            b"OK\n",
            b"OK \n",
            b"OK 12x\n",
            b"ok 12\n",
            b"OK -1\n",
            b"OK 99999999999\n",
            b"\xffOK 1\n",
        ] {
            let mut r = Trickle { data, step: 1 };
            assert_eq!(
                read_vsock_reply(&mut r).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{data:?}"
            );
        }
        let long = [b'7'; 200];
        let mut r = Trickle {
            data: &long,
            step: 1,
        };
        assert_eq!(
            read_vsock_reply(&mut r).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            r.data.len(),
            200 - MAX_VSOCK_REPLY,
            "it stops reading at the cap"
        );
        let mut r = Trickle {
            data: b"OK 5",
            step: 1,
        };
        assert_eq!(
            read_vsock_reply(&mut r).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn api_responses_are_parsed_across_partial_reads() {
        let data = b"HTTP/1.1 400 Bad Request\r\nServer: Firecracker API\r\ncontent-length: 21\r\n\r\n{\"fault_message\":\"x\"}";
        for step in [1, 7, 4096] {
            let mut r = Trickle { data, step };
            let (status, body) = read_api_response(&mut r).unwrap();
            assert_eq!(status, 400);
            assert_eq!(body, b"{\"fault_message\":\"x\"}");
        }
        let mut r = Trickle {
            data: b"HTTP/1.1 204 \r\n\r\n",
            step: 3,
        };
        assert_eq!(read_api_response(&mut r).unwrap(), (204, Vec::new()));
    }

    #[test]
    fn bad_api_responses_are_refused() {
        let cases: [&[u8]; 5] = [
            b"HTTP/1.0 200 OK\r\n\r\n",
            b"garbage\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxy",
        ];
        for data in cases {
            let mut r = Trickle { data, step: 4096 };
            assert_eq!(
                read_api_response(&mut r).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{:?}",
                String::from_utf8_lossy(data)
            );
        }
        let endless = vec![b'a'; MAX_API_RESPONSE * 2];
        let mut r = Trickle {
            data: &endless,
            step: 4096,
        };
        assert_eq!(
            read_api_response(&mut r).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut r = Trickle {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
            step: 1,
        };
        assert_eq!(
            read_api_response(&mut r).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn the_request_carries_its_body_length() {
        let req = api_request("PUT", "/actions", r#"{"action_type":"InstanceStart"}"#);
        let text = String::from_utf8(req).unwrap();
        assert!(text.starts_with("PUT /actions HTTP/1.1\r\n"));
        assert!(text.contains("Content-Length: 31\r\n"));
        assert!(text.ends_with("\r\n\r\n{\"action_type\":\"InstanceStart\"}"));
    }

    #[test]
    fn only_the_pinned_release_passes_the_version_check() {
        check_version_output("Firecracker", "Firecracker v1.18.0\n\nmore\n").unwrap();
        check_version_output("Jailer", "Jailer v1.18.0\n").unwrap();
        for out in [
            "Firecracker v1.10.1\n",
            "Firecracker v1.18.0-dev\n",
            "",
            "Jailer v1.18.0\n",
        ] {
            check_version_output("Firecracker", out).unwrap_err();
        }
    }

    #[test]
    fn boot_args_hand_the_root_device_and_port_to_init() {
        let args = boot_args();
        assert!(args.contains("rdinit=/init"));
        assert!(args.contains("8250.nr_uarts=0"));
        assert!(args.ends_with(" -- --root-device /dev/vda --vsock-port 5000"));
    }
}

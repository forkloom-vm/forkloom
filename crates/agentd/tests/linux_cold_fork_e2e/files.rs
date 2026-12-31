//! Files in and out of real worlds (R-049 design, part A): what only the kernel, a world without
//! privileges and the disk limits can show.

#![allow(clippy::result_large_err)]

use agentd::error::decode_error_detail;
use agentd::proto::world_service_client::WorldServiceClient;
use agentd::proto::*;
use tonic::Status;
use tonic::transport::Channel;

use super::owners::{checkpoint, connect, done, import, sh, socket_of, start_with, world};
use super::*;

const MIB: usize = 1 << 20;

/// A world, and the socket of its owner.
pub(super) struct World {
    pub(super) c: Channel,
    pub(super) w: ExecRequest,
}

impl World {
    fn client(&self) -> WorldServiceClient<Channel> {
        WorldServiceClient::new(self.c.clone())
    }

    fn header(&self, path: &str) -> WriteFileHeader {
        WriteFileHeader {
            world_id: self.w.world_id.clone(),
            owner: self.w.owner.clone(),
            fencing_token: self.w.fencing_token,
            path: path.into(),
            ..Default::default()
        }
    }

    async fn send(&self, header: WriteFileHeader, data: &[u8]) -> Result<u64, Status> {
        use write_file_request::Chunk;
        let data = data.chunks(256 * 1024).map(|c| Chunk::Data(c.to_vec()));
        let msgs: Vec<_> = std::iter::once(Chunk::Header(header))
            .chain(data)
            .chain([Chunk::End(true)])
            .map(|c| WriteFileRequest { chunk: Some(c) })
            .collect();
        let r = self.client().write_file(tokio_stream::iter(msgs)).await?;
        Ok(r.into_inner().bytes_written)
    }

    async fn write(&self, path: &str, data: &[u8]) -> Result<u64, Status> {
        self.send(self.header(path), data).await
    }

    async fn unpack(&self, directory: &str, tar: &[u8]) -> Result<UnpackTarResponse, Status> {
        use unpack_tar_request::Chunk;
        let header = UnpackTarHeader {
            world_id: self.w.world_id.clone(),
            owner: self.w.owner.clone(),
            fencing_token: self.w.fencing_token,
            directory: directory.into(),
            ..Default::default()
        };
        let data = tar.chunks(100_000).map(|c| Chunk::Data(c.to_vec()));
        let msgs: Vec<_> = std::iter::once(Chunk::Header(header))
            .chain(data)
            .chain([Chunk::End(true)])
            .map(|c| UnpackTarRequest { chunk: Some(c) })
            .collect();
        let r = self.client().unpack_tar(tokio_stream::iter(msgs)).await?;
        Ok(r.into_inner())
    }

    pub(super) async fn read(&self, path: &str) -> Result<Vec<u8>, Status> {
        let mut all = Vec::new();
        loop {
            let req = ReadFileRequest {
                world_id: self.w.world_id.clone(),
                owner: self.w.owner.clone(),
                path: path.into(),
                offset: all.len() as u64,
                ..Default::default()
            };
            let r = self.client().read_file(req).await?.into_inner();
            all.extend(r.data);
            if r.eof {
                return Ok(all);
            }
        }
    }

    async fn names(&self, path: &str) -> Result<Vec<String>, Status> {
        let req = ListDirectoryRequest {
            world_id: self.w.world_id.clone(),
            owner: self.w.owner.clone(),
            path: path.into(),
            ..Default::default()
        };
        let r = self.client().list_directory(req).await?.into_inner();
        Ok(r.entries.into_iter().map(|e| e.name).collect())
    }

    pub(super) async fn sh(&self, script: &str) {
        done(&self.c, sh(&self.w, script)).await;
    }
}

#[track_caller]
fn code<T: std::fmt::Debug>(r: Result<T, Status>) -> ErrorCode {
    let e = r.unwrap_err();
    decode_error_detail(&e)
        .unwrap_or_else(|| panic!("{e:?}"))
        .code()
}

fn noise(len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    blake3::Hasher::new().finalize_xof().fill(&mut out);
    out
}

fn tar_of(dir: &Path, more: &[&str]) -> Vec<u8> {
    let out = Command::new("tar")
        .args(["--owner=4711", "--group=4711", "-cf", "-"])
        .args(more)
        .arg("-C")
        .arg(dir)
        .arg(".")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    out.stdout
}

async fn files(pool_fs: &str) {
    let Some(mut h) = E2eHarness::with_pool(pool_fs) else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    // From outside, for an image in which there is nothing.
    let agent = Path::new(DEFAULT_ROOTFS_STAGE).join("sbin/init");
    let agent = ["--guest-agent-host-bin", agent.to_str().unwrap()];
    start_with(&mut h, &agentd, &["alice"], &agent);
    let c = connect(socket_of(&h, "alice")).await;
    let base = import(&c, fs::read(prepare_clean_rootfs_tar(&h.base_dir)).unwrap()).await;
    let w = World {
        w: world(&c, &base).await,
        c,
    };

    // The wish of issue 1: 20 MB there and back.
    let big = noise(20_000_000);
    assert_eq!(w.write("/big", &big).await.unwrap(), 20_000_000);
    assert!(w.read("/big").await.unwrap() == big);
    w.sh("test $(/bin/busybox stat -c %a:%u:%s /big) = 644:0:20000000")
        .await;

    // Links lead where they lead in the world, and no further.
    fs::write(h.base_dir.join("outside"), "outside").unwrap();
    let up = "../".repeat(30);
    let outside = h.base_dir.join("outside");
    w.sh(&format!(
        "ln -s {up}{o} /up; ln -s {up}etc/new /made; ln -s /proc/self/fd/0 /fd; \
         ln -s /proc/self/root/big /root-link; ln -s /proc/1/environ /environ",
        o = outside.display()
    ))
    .await;
    assert_eq!(code(w.read("/up").await), ErrorCode::FileNotFound);
    assert_eq!(
        code(w.write("/up", b"changed").await),
        ErrorCode::FileNotFound
    );
    assert_eq!(fs::read(&outside).unwrap(), b"outside");
    w.write("/made", b"1").await.unwrap();
    w.sh("test $(/bin/busybox cat /etc/new) = 1 && test -L /made")
        .await;
    for link in ["/fd", "/root-link", "/environ"] {
        assert_eq!(code(w.read(link).await), ErrorCode::FileRefused, "{link}");
        assert_eq!(
            code(w.write(link, b"").await),
            ErrorCode::FileRefused,
            "{link}"
        );
    }

    for path in ["/dev/null", "/dev/zero"] {
        assert_eq!(
            code(w.write(path, b"").await),
            ErrorCode::FileRefused,
            "{path}"
        );
    }

    // A directory that its owner cannot write, one in another through a link, and hard links.
    let dir = h.base_dir.join("tree");
    fs::create_dir_all(dir.join("bin/ro/none/deep")).unwrap();
    fs::write(dir.join("bin/ro/none/deep/f"), "deep").unwrap();
    fs::hard_link(dir.join("bin/ro/none/deep/f"), dir.join("bin/ro/same")).unwrap();
    for (path, mode) in [
        ("bin/ro/none/deep", 0o070),
        ("bin/ro/none", 0),
        ("bin/ro", 0o555),
    ] {
        fs::set_permissions(dir.join(path), fs::Permissions::from_mode(mode)).unwrap();
    }
    let tar = tar_of(&dir, &[]);
    w.sh(
        "/bin/busybox mkdir -p /un/usr/bin && ln -s usr/bin /un/bin && \
         /bin/busybox chmod 711 /un/usr/bin && /bin/busybox chmod 1777 /un",
    )
    .await;
    let r = w.unpack("/un", &tar).await.unwrap();
    assert_eq!((r.entries, r.bytes), (7, 4));
    let check = "set -e; cd /un; s='/bin/busybox stat -c %a'; test $($s .) = 1777; \
        test $($s usr/bin) = 711; test -L bin; test $($s bin/ro) = 555; \
        test $($s bin/ro/none) = 0; ! /bin/busybox ls bin/ro/none 2>/dev/null; \
        test $(/bin/busybox cat bin/ro/same) = deep; test $(/bin/busybox stat -c %h bin/ro/same) = 2; \
        /bin/busybox chmod 700 bin/ro/none; test $($s bin/ro/none/deep) = 70";
    w.sh(check).await;
    // The same after an error.
    w.sh("/bin/busybox chmod -R 777 /un/usr/bin/ro && /bin/busybox rm -r /un/usr/bin/ro")
        .await;
    let mut bad = tar.clone();
    let end = bad.len() - bad.iter().rev().position(|b| *b != 0).unwrap();
    bad.truncate(end.next_multiple_of(512));
    bad.extend([b'x'; 512]);
    assert_eq!(
        code(w.unpack("/un", &bad).await),
        ErrorCode::InvalidArgument
    );
    w.sh(check).await;

    // Nothing is left of what did not fit: the old file is there, and no other.
    let small = CreateWorldRequest {
        base_frame_id: base.clone(),
        disk_limit_bytes: 32 * MIB as u64,
        ..Default::default()
    };
    if pool_fs != "btrfs" {
        let small = w
            .client()
            .create_world(small)
            .await
            .unwrap()
            .into_inner()
            .world
            .unwrap();
        let small = World {
            c: w.c.clone(),
            w: ExecRequest {
                world_id: small.world_id,
                fencing_token: small.fencing_token,
                ..Default::default()
            },
        };
        small.sh("/bin/busybox mkdir /d").await;
        small.write("/d/f", b"old").await.unwrap();
        assert_eq!(
            code(small.write("/d/f", &noise(40 * MIB)).await),
            ErrorCode::ResourceExhausted
        );
        assert_eq!(small.names("/d").await.unwrap(), ["f"]);
        assert_eq!(small.read("/d/f").await.unwrap(), b"old");
        // It gave the space back.
        small.write("/d/g", &noise(16 * MIB)).await.unwrap();
    }

    // Files that are written belong to the world's tree like others.
    let frame = checkpoint(&w.c, &w.w).await;
    let next = World {
        w: world(&w.c, &frame).await,
        c: w.c.clone(),
    };
    assert!(next.read("/big").await.unwrap() == big);

    // An image without a shell, or anything else: only the agent is in it.
    let none = h.base_dir.join("none");
    fs::create_dir(&none).unwrap();
    fs::write(none.join("only"), "x").unwrap();
    let bare = World {
        w: world(&w.c, &import(&w.c, tar_of(&none, &[])).await).await,
        c: w.c.clone(),
    };
    bare.write("/f", b"\0\r\n").await.unwrap();
    assert_eq!(bare.read("/f").await.unwrap(), b"\0\r\n");
    let r = bare.unpack("/", &tar_of(&none, &[])).await.unwrap();
    assert_eq!((r.entries, r.bytes), (2, 1));
    let names = bare.names("/").await.unwrap();
    assert!(
        names.contains(&"f".into()) && names.contains(&"only".into()),
        "{names:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn live_files_go_in_and_out_of_worlds_on_btrfs() {
    files("btrfs").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn live_files_go_in_and_out_of_worlds_on_xfs() {
    files("xfs").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn live_files_go_in_and_out_of_worlds_on_ext4() {
    files("ext4").await;
}

/// Files of a virtual machine come over another connection, and from another file system.
#[tokio::test(flavor = "multi_thread")]
async fn live_firecracker_files_go_in_and_out() {
    let Some(flags) = firecracker_flags() else {
        return;
    };
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let (aos, _, block) = start_with_block_frame(&mut h, &flags);
    let (world_id, fence) = create_fc_world(&aos, &h, &block, "600000");
    let w = World {
        c: connect(h.sock_path.clone()).await,
        w: ExecRequest {
            world_id,
            owner: "e2e".into(),
            fencing_token: Some(FencingToken {
                value: fence.parse().unwrap(),
            }),
            ..Default::default()
        },
    };
    let big = noise(20_000_000);
    assert_eq!(w.write("/root/big", &big).await.unwrap(), 20_000_000);
    assert!(w.read("/root/big").await.unwrap() == big);
    let dir = h.base_dir.join("tree");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("f"), "unpacked").unwrap();
    let r = w.unpack("/srv", &tar_of(&dir, &[])).await.unwrap();
    assert_eq!((r.entries, r.bytes), (2, 8));
    assert_eq!(w.names("/srv").await.unwrap(), ["f"]);
    assert_eq!(
        code(w.read("/proc/1/environ").await),
        ErrorCode::FileRefused
    );
    // The connection is as it was.
    assert_eq!(w.read("/srv/f").await.unwrap(), b"unpacked");
}

/// Wait until the guest has some of what is written to a file in `/`.
async fn begun(h: &E2eHarness, w: &World) {
    let world = h
        .pool_dir
        .join("worlds")
        .join(format!("w-{}", w.w.world_id));
    // On a pool of layers, what the world changed is in a directory of its own.
    let up = world.join("up");
    let dir = if up.is_dir() { up } else { world };
    let temporary = || {
        let mut names = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name());
        names.any(|n| n.to_string_lossy().starts_with(".aos-"))
    };
    while !temporary() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// A frame has a file that is being written as a whole.
#[tokio::test(flavor = "multi_thread")]
async fn live_a_checkpoint_waits_for_a_file_that_is_written() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    start_with(&mut h, &agentd, &["alice"], &[]);
    let c = connect(socket_of(&h, "alice")).await;
    let base = import(&c, fs::read(prepare_clean_rootfs_tar(&h.base_dir)).unwrap()).await;
    let w = World {
        w: world(&c, &base).await,
        c,
    };
    let big = noise(100 * MIB);
    let frame = async {
        begun(&h, &w).await;
        checkpoint(&w.c, &w.w).await
    };
    let (written, frame) = tokio::join!(w.write("/big", &big), frame);
    written.unwrap();
    let next = World {
        w: world(&w.c, &frame).await,
        c: w.c.clone(),
    };
    let names = next.names("/").await.unwrap();
    assert!(!names.iter().any(|n| n.starts_with(".aos-")), "{names:?}");
    next.sh(&format!(
        "test $(/bin/busybox stat -c %s /big) = {}",
        big.len()
    ))
    .await;
}

/// Ending a world does not wait for what is written into it.
#[tokio::test(flavor = "multi_thread")]
async fn live_a_world_ends_while_it_is_written_to() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let agentd = PathBuf::from(env!("CARGO_BIN_EXE_agentd"));
    start_with(&mut h, &agentd, &["alice"], &[]);
    let c = connect(socket_of(&h, "alice")).await;
    let base = import(&c, fs::read(prepare_clean_rootfs_tar(&h.base_dir)).unwrap()).await;
    let w = World {
        w: world(&c, &base).await,
        c,
    };
    // More than is written before the world is gone.
    let (big, mut other) = (noise(200 * MIB), w.client());
    let destroy = DestroyWorldRequest {
        world_id: w.w.world_id.clone(),
        fencing_token: w.w.fencing_token,
        ..Default::default()
    };
    let end = async {
        begun(&h, &w).await;
        other.destroy_world(destroy).await.unwrap();
    };
    let (written, ()) = tokio::join!(w.write("/big", &big), end);
    written.unwrap_err();
    // agentd goes on.
    let next = World {
        w: world(&w.c, &base).await,
        c: w.c.clone(),
    };
    next.write("/f", b"1").await.unwrap();
}

/// With `aos`, whose worlds here are made by the admin.
#[test]
fn live_aos_reads_writes_lists_and_unpacks() {
    let Some(mut h) = E2eHarness::new() else {
        return;
    };
    let (aos, base) = start_with_base_frame(&mut h);
    let (wid, fence) = create_world(&aos, &h, &base, "600000");
    let sock = h.sock_path.clone();
    let world = |args: &[&str]| {
        let args: Vec<_> = std::iter::once("world")
            .chain(args.iter().copied())
            .collect();
        run_aos(&aos, &sock, &args)
    };
    let local = h.base_dir.join("local");
    fs::write(&local, "from here").unwrap();
    let from = local.to_str().unwrap();
    let upload = ["--fence", fence.as_str(), "--from", from];
    let (ok, out, err) = world(
        &[
            &[
                "write",
                wid.as_str(),
                "/new/f",
                "--create-parents",
                "--mode",
                "600",
            ],
            &upload[..],
        ]
        .concat(),
    );
    assert!(ok, "{out}{err}");
    let (ok, out, err) = world(&["read", &wid, "/new/f"]);
    assert!(ok && out == "from here", "{out}{err}");
    let (ok, out, _) = world(&["ls", &wid, "/new"]);
    assert!(
        ok && out.split_whitespace().eq(["file", "0600", "9", "f"]),
        "{out}"
    );
    let tar = h.base_dir.join("rootfs.tar");
    let (ok, out, err) = world(&[
        "unpack",
        &wid,
        "/new",
        "--fence",
        &fence,
        "--from",
        tar.to_str().unwrap(),
    ]);
    assert!(ok && out.starts_with("unpacked "), "{out}{err}");
    let (ok, _, err) = world(&["read", &wid, "/none"]);
    assert!(!ok && err.contains("ERROR_CODE_FILE_NOT_FOUND"), "{err}");
    // Nothing is written if what is to be sent cannot be read.
    let (ok, _, err) = world(&["write", &wid, "/dir", "--fence", &fence, "--from", "/"]);
    assert!(!ok, "{err}");
    let (ok, _, _) = world(&["read", &wid, "/dir"]);
    assert!(!ok);
}

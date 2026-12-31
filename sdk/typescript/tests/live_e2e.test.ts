import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import {
  closeSync,
  copyFileSync,
  createWriteStream,
  existsSync,
  ftruncateSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmdirSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { release, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DriverKind,
  ForkloomClient,
  FrameDurability,
  InvalidArgumentError,
  idempotencyKey,
} from "../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOTFS_STAGE = "/var/lib/forkloom/guest-image/rootfs-stage";
const GUEST_AGENT = "/var/lib/forkloom/guest-image/out/aos-guest";

// cgroup directories also hold control files, so only descend into real subdirectories.
function removeCgroupTree(dir: string): void {
  // A test that failed mid-Checkpoint can leave a world frozen.
  const thaw = (d: string): void => {
    writeFileSync(join(d, "cgroup.freeze"), "0\n");
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      if (entry.isDirectory()) thaw(join(d, entry.name));
    }
  };
  thaw(dir);
  writeFileSync(join(dir, "cgroup.kill"), "1\n");
  const remove = (d: string): void => {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      if (entry.isDirectory()) remove(join(d, entry.name));
    }
    // Killed processes leave the cgroup asynchronously.
    for (let i = 0; ; i += 1) {
      try {
        return rmdirSync(d);
      } catch (e) {
        if (i === 100) throw e;
        execFileSync("sleep", ["0.02"]);
      }
    }
  };
  remove(dir);
}

const isLiveE2e = process.env.FORKLOOM_LIVE_E2E === "1";
const isLinux = process.platform === "linux";
const isFcLive = process.env.FORKLOOM_FC_LIVE === "1";

function sha256Hex(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function requiredEnv(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`FORKLOOM_FC_LIVE=1 needs ${name}`);
  return v;
}

// agentd flags for the Firecracker driver, from the same variables as the Rust live tests.
function firecrackerArgs(): string[] {
  const mkfs = requiredEnv("FORKLOOM_MKE2FS");
  const bins = requiredEnv("FORKLOOM_FC_BIN_DIR");
  const kernel = requiredEnv("FORKLOOM_GUEST_KERNEL");
  const initrd = requiredEnv("FORKLOOM_GUEST_INITRD");
  return [
    "--mkfs-ext4-bin", mkfs,
    "--mkfs-ext4-sha256", sha256Hex(mkfs),
    "--firecracker-bin", join(bins, "firecracker"),
    "--jailer-bin", join(bins, "jailer"),
    "--guest-kernel", kernel,
    "--guest-kernel-sha256", sha256Hex(kernel),
    "--guest-initrd", initrd,
    "--guest-initrd-sha256", sha256Hex(initrd),
    "--fc-jail-size-mib", "256",
    "--fc-mem-mib", "256",
    "--fc-handshake-timeout-secs", "30",
    // The Inspector VM of ExportPatch, on the World's initramfs.
    "--fc-inspector-initrd", initrd,
    "--fc-inspector-initrd-sha256", sha256Hex(initrd),
  ];
}

describe("TypeScript SDK Live agentd E2E", { skip: !isLiveE2e || !isLinux }, () => {
  let sockPath = process.env.FORKLOOM_LIVE_SOCKET ?? "";
  let baseDir = "";
  let poolDir = "";
  let imgPath = "";
  let cgroupRoot = "";
  let jailRoot = "";
  let daemonProc: ChildProcess | undefined;
  let mounted = false;
  let tmpfsDir = "";
  let tmpfsMounted = false;

  before(() => {
    if (sockPath && existsSync(sockPath)) {
      baseDir = mkdtempSync(join(tmpdir(), "forkloom-ts-live-"));
      return;
    }
    if (!existsSync(ROOTFS_STAGE) || !existsSync("/sys/fs/cgroup/cgroup.controllers")) {
      return;
    }

    const nanos = Date.now() * 1_000_000 + (process.hrtime()[1] % 1_000_000);
    const pid = process.pid;
    baseDir = `/tmp/forkloom-ts-e2e-${pid}-${nanos}`;
    poolDir = join(baseDir, "pool");
    const metaDir = join(baseDir, "meta");
    tmpfsDir = join(baseDir, "volatile");
    imgPath = join(baseDir, "pool.btrfs.img");
    cgroupRoot = `/sys/fs/cgroup/forkloom.slice/ts-e2e-${pid}-${nanos}`;
    sockPath = join(baseDir, "run", "agentd.sock");
    jailRoot = join(baseDir, "run", "jail");

    mkdirSync(poolDir, { recursive: true });
    mkdirSync(metaDir, { recursive: true });
    mkdirSync(tmpfsDir, { recursive: true });
    mkdirSync(cgroupRoot, { recursive: true });
    if (isFcLive) {
      // A sized tmpfs at `--tmpfs-dir` turns on Volatile checkpoints (R-016 design §六): twice
      // the 256 MiB of guest memory while a checkpoint runs, and some room.
      execFileSync("mount", [
        "-t", "tmpfs",
        "-o", "size=640m,mode=0700,nosuid,nodev,noexec",
        "tmpfs", tmpfsDir,
      ]);
      tmpfsMounted = true;
    }
    mkdirSync(dirname(sockPath), { recursive: true, mode: 0o700 });

    const fd = openSync(imgPath, "w");
    // Sparse; room for two Durable Firecracker checkpoints (256 MiB of memory each).
    ftruncateSync(fd, 1024 * 1024 * 1024);
    closeSync(fd);
    execFileSync("mkfs.btrfs", ["-f", "-q", imgPath]);
    execFileSync("mount", ["-o", "loop,noatime", imgPath, poolDir]);
    mounted = true;

    let repoRoot = resolve(__dirname, "..");
    for (let i = 0; i < 8; i += 1) {
      if (existsSync(join(repoRoot, "target", "debug", "agentd")) || existsSync(join(repoRoot, "Cargo.toml"))) {
        break;
      }
      repoRoot = dirname(repoRoot);
    }
    const agentdBin = join(repoRoot, "target", "debug", "agentd");
    if (!existsSync(agentdBin)) {
      const cargoEnv = {
        ...process.env,
        PATH: `/root/.cargo/bin:/usr/local/cargo/bin:${process.env.PATH ?? ""}`,
      };
      execFileSync("cargo", ["build", "-p", "agentd"], { cwd: repoRoot, env: cargoEnv });
    }

    const logFile = openSync(join(baseDir, "agentd.log"), "w");
    const args = [
      "--backend",
      "production",
      "--socket",
      sockPath,
      "--meta-dir",
      metaDir,
      "--pool-dir",
      poolDir,
      "--tmpfs-dir",
      tmpfsDir,
      "--cgroup-root",
      cgroupRoot,
      // Keep the host lock and the Firecracker jail out of /run/forkloom.
      "--host-lock",
      join(baseDir, "run", "host.lock"),
      "--fc-jail-root",
      jailRoot,
      "--ballast-mib",
      "32",
      // ImportTar runs in the isolated unpack worker (static musl build).
      "--unpack-worker-bin",
      process.env.FORKLOOM_UNPACK_WORKER ??
        join(repoRoot, "target", "x86_64-unknown-linux-musl", "release", "aos-unpack"),
    ];
    if (existsSync(GUEST_AGENT)) {
      args.push("--guest-agent-host-bin", GUEST_AGENT);
    }
    if (isFcLive) {
      args.push(...firecrackerArgs());
    }

    daemonProc = spawn(agentdBin, args, { stdio: ["ignore", logFile, logFile] });
    closeSync(logFile);

    for (let i = 0; i < 120; i += 1) {
      if (existsSync(sockPath)) {
        const mode = statSync(sockPath).mode & 0o777;
        if (mode === 0o600) return;
      }
      execFileSync("sleep", ["0.05"]);
    }
    throw new Error(`agentd failed to bind 0600 socket at ${sockPath}`);
  });

  after(async () => {
    if (daemonProc) {
      if (daemonProc.exitCode === null && daemonProc.signalCode === null) {
        const exited = once(daemonProc, "exit");
        daemonProc.kill("SIGKILL");
        await exited;
      }
      daemonProc = undefined;
    }
    let cgroupError: unknown;
    if (cgroupRoot && existsSync(cgroupRoot)) {
      try {
        removeCgroupTree(cgroupRoot);
      } catch (e) {
        cgroupError = e;
      }
    }
    // The jail tmpfs (and any world mounts below it) outlives a killed agentd; its world disk
    // binds keep the pool busy.
    if (jailRoot && existsSync(jailRoot)) {
      try {
        execFileSync("umount", ["-R", jailRoot]);
      } catch {}
    }
    if (tmpfsMounted) {
      try {
        execFileSync("umount", [tmpfsDir]);
      } catch {
        try {
          execFileSync("umount", ["-l", tmpfsDir]);
        } catch {}
      }
      tmpfsMounted = false;
    }
    if (mounted) {
      for (let i = 0; i < 10; i += 1) {
        try {
          execFileSync("umount", [poolDir]);
          mounted = false;
          break;
        } catch {
          execFileSync("sleep", ["0.1"]);
        }
      }
      if (mounted) {
        try {
          execFileSync("umount", ["-l", poolDir]);
          mounted = false;
        } catch {}
      }
    }
    if (imgPath && existsSync(imgPath)) {
      try {
        unlinkSync(imgPath);
      } catch {}
    }
    if (baseDir && existsSync(baseDir)) {
      try {
        rmSync(baseDir, { recursive: true, force: true });
      } catch {}
    }
    if (cgroupError) throw cgroupError;
  });

  it("completes full cold-fork lifecycle against production agentd", async () => {
    if (!sockPath || !existsSync(sockPath)) {
      return;
    }

    const t0 = performance.now();
    const client = await ForkloomClient.connect({ target: `unix://${sockPath}` });
    try {
      assert.equal(client.serverInfo?.apiMajor, 1);
      assert.ok(client.serverInfo!.daemonEpoch >= 1n);

      // Create minimal rootfs tar
      const prepDir = join(baseDir, "rootfs-prep");
      for (const d of ["bin", "sbin", "usr/bin", "proc", "sys", "dev", "tmp", "etc", "workspace"]) {
        mkdirSync(join(prepDir, d), { recursive: true });
      }
      copyFileSync(join(ROOTFS_STAGE, "sbin/init"), join(prepDir, "sbin/init"));
      copyFileSync(join(ROOTFS_STAGE, "bin/busybox"), join(prepDir, "bin/busybox"));
      execFileSync("chmod", ["0755", join(prepDir, "sbin/init"), join(prepDir, "bin/busybox")]);
      for (const app of ["sh", "cat", "echo", "ls", "grep", "hostname", "mkdir", "rm"]) {
        symlinkSync("busybox", join(prepDir, "bin", app));
      }
      symlinkSync("../../sbin/init", join(prepDir, "usr/bin/aos-guest"));
      writeFileSync(join(prepDir, "workspace/app.txt"), "hello-live-ts\n");

      const tarPath = join(baseDir, "rootfs.tar");
      execFileSync("tar", ["--format=ustar", "-cf", tarPath, "-C", prepDir, "."]);
      const tarData = readFileSync(tarPath);

      // 1. importTar
      const imp = await client.importTar({
        owner: "ts-live",
        tarData,
        durability: FrameDurability.DURABLE,
        timelineName: "main",
        idempotencyKey: idempotencyKey("ts-live", "imp-1"),
      });
      const baseFid = imp.frame.frameId;
      assert.ok(baseFid.length > 0);
      assert.equal(imp.frame.diskClean, true);

      // 2. createWorld
      const { world } = await client.createWorld({
        owner: "ts-live",
        baseFrameId: baseFid,
        driver: DriverKind.NAMESPACE,
        idempotencyKey: idempotencyKey("ts-live", "cw-1"),
      });
      const wid = world.worldId;
      const tok = world.fencingToken;

      // 3. exec file mutation
      const execRes = await client.execCollect({
        worldId: wid,
        owner: "ts-live",
        fencingToken: tok,
        argv: [
          "/bin/sh",
          "-c",
          "printf 'ts-mutation-ok\\n' > /workspace/ts-out.txt && cat /workspace/ts-out.txt",
        ],
      });
      assert.equal(execRes.exitCode, 0);
      assert.match(Buffer.from(execRes.stdout.head).toString("utf8"), /ts-mutation-ok/);

      // Files in and out.
      const at = { worldId: wid, owner: "ts-live", path: "/workspace/a/big" };
      const put = { ...at, fencingToken: tok, createParents: true };
      const big = randomBytes(20_000_000);
      const { bytesWritten } = await client.writeFile({ ...put, data: big });
      assert.equal(bytesWritten, 20_000_000n);
      assert.ok(big.equals(await client.readFile(at)));
      async function* broken() {
        yield Buffer.from("half");
        throw new Error("the disk is gone");
      }
      await assert.rejects(() => client.writeFile({ ...put, data: broken() }), /the disk is gone/);
      assert.ok(big.equals(await client.readFile(at)));
      const listed = await client.listDirectory({ ...at, path: "/workspace/a" });
      assert.deepEqual(listed.map((e) => e.name), ["big"]);
      // ExportPatch, below, has no room for it.
      const rm = { ...at, fencingToken: tok, argv: ["/bin/busybox", "rm", "-r", "/workspace/a"] };
      assert.equal((await client.execCollect(rm)).exitCode, 0);

      // 4. checkpoint
      const ckpt = await client.checkpoint({
        worldId: wid,
        owner: "ts-live",
        fencingToken: tok,
        durability: FrameDurability.DURABLE,
        timelineName: "main",
        expectedOldTimelineHead: baseFid,
        performSyncfs: true,
        idempotencyKey: idempotencyKey("ts-live", "ckpt-1"),
      });
      assert.equal(ckpt.frame.diskClean, true);

      // 5. post-checkpoint exec: verify unfreeze
      const postExec = await client.execCollect({
        worldId: wid,
        owner: "ts-live",
        fencingToken: tok,
        argv: ["/bin/sh", "-c", "cat /workspace/ts-out.txt && echo POST_UNFREEZE_TS"],
      });
      assert.equal(postExec.exitCode, 0);
      assert.match(Buffer.from(postExec.stdout.head).toString("utf8"), /POST_UNFREEZE_TS/);

      // 6. exportPatch
      const patch = await client.exportPatch({
        targetFrameId: ckpt.frame.frameId,
        baseFrameId: baseFid,
        owner: "ts-live",
      });
      const diffText = Buffer.from(patch.unifiedDiff).toString("utf8");
      assert.match(diffText, /ts-out\.txt/);
      assert.equal(patch.blake3Hex.length, 64);

      const changes = await client.exportChanges({
        targetFrameId: ckpt.frame.frameId,
        baseFrameId: baseFid,
        owner: "ts-live",
        directory: "/workspace",
        exclude: [".git"],
      });
      assert.deepEqual(
        changes.changes.map((c) => [c.path, c.contents.toString()]),
        [["ts-out.txt", "ts-mutation-ok\n"]],
      );
      assert.deepEqual(changes.leftOutByRule, [{ rule: ".git", leftOut: 0n }]);

      // 7. destroyWorld
      const dw = await client.destroyWorld({
        worldId: wid,
        owner: "ts-live",
        fencingToken: tok,
        idempotencyKey: idempotencyKey("ts-live", "dw-1"),
      });
      assert.equal(dw.world.state, "WORLD_STATE_DESTROYED");

      const elapsed = (performance.now() - t0) / 1000;
      console.log(`\n[AdvisoryWsl2] TypeScript live E2E completed in ${elapsed.toFixed(2)}s`);
    } finally {
      client.close();
    }
  });

  it("runs a FIRECRACKER world from an OCI image", { skip: !isFcLive }, async () => {
    if (!sockPath || !existsSync(sockPath)) {
      return;
    }
    const layout = requiredEnv("FORKLOOM_OCI_ALPINE_DIR");
    const owner = "ts-fc-live";
    const client = await ForkloomClient.connect({ target: `unix://${sockPath}` });
    try {
      assert.ok(client.serverInfo!.enabledDrivers.includes("firecracker"));

      const tarPath = join(baseDir, "alpine-oci.tar");
      execFileSync("tar", ["--format=ustar", "-cf", tarPath, "-C", layout, "oci-layout", "index.json", "blobs"]);
      const image = await client.importOci({
        owner,
        archive: readFileSync(tarPath),
        timelineName: "images",
      });
      const block = await client.materializeBlock({
        owner,
        frameId: image.frame.frameId,
        diskSizeMib: 128,
        idempotencyKey: idempotencyKey(owner, "mb-1"),
      });
      assert.equal(block.diskSizeBytes, 128n << 20n);

      const { world } = await client.createWorld({
        owner,
        baseFrameId: block.frame.frameId,
        driver: DriverKind.FIRECRACKER,
        idempotencyKey: idempotencyKey(owner, "cw-1"),
      });

      // The guest runs its own kernel (6.18), not the host's, and sees the image's files.
      const res = await client.execCollect({
        worldId: world.worldId,
        owner,
        fencingToken: world.fencingToken,
        argv: ["/bin/sh", "-c", "uname -r; cat /etc/alpine-release; echo fc-ok > /root/out; cat /root/out"],
      });
      assert.equal(res.exitCode, 0, Buffer.from(res.stderr.head).toString("utf8"));
      const [kernel = "", alpine = "", marker = ""] = Buffer.from(res.stdout.head)
        .toString("utf8")
        .trim()
        .split("\n");
      assert.match(kernel, /^6\.18\./);
      assert.notEqual(kernel, release());
      assert.match(alpine, /^\d/);
      assert.equal(marker, "fc-ok");

      // A Checkpoint of the running world, restored into a new one (R-014).
      const cp = await client.checkpoint({
        worldId: world.worldId,
        owner,
        fencingToken: world.fencingToken,
        idempotencyKey: idempotencyKey(owner, "cp-1"),
      });
      assert.equal(cp.frame.objects.length, 3, String(cp.frame.objects));
      const { world: restored } = await client.createWorld({
        owner,
        baseFrameId: cp.frame.frameId,
        driver: DriverKind.FIRECRACKER,
        idempotencyKey: idempotencyKey(owner, "cw-2"),
      });
      const out = await client.execCollect({
        worldId: restored.worldId,
        owner,
        fencingToken: restored.fencingToken,
        argv: ["/bin/cat", "/root/out"],
      });
      assert.equal(out.exitCode, 0, Buffer.from(out.stderr.head).toString("utf8"));
      assert.equal(Buffer.from(out.stdout.head).toString("utf8"), "fc-ok\n");
      const dr = await client.destroyWorld({
        worldId: restored.worldId,
        owner,
        fencingToken: restored.fencingToken,
        idempotencyKey: idempotencyKey(owner, "dw-2"),
      });
      assert.equal(dr.world.state, "WORLD_STATE_DESTROYED");

      const dw = await client.destroyWorld({
        worldId: world.worldId,
        owner,
        fencingToken: world.fencingToken,
        idempotencyKey: idempotencyKey(owner, "dw-1"),
      });
      assert.equal(dw.world.state, "WORLD_STATE_DESTROYED");
    } finally {
      client.close();
    }
  });

  // R-016 design §十一: a Volatile Checkpoint keeps the memory in the tmpfs; a new world is
  // restored from it.
  it("restores a FIRECRACKER world from a Volatile checkpoint", { skip: !isFcLive }, async () => {
    if (!sockPath || !existsSync(sockPath)) {
      return;
    }
    const layout = requiredEnv("FORKLOOM_OCI_ALPINE_DIR");
    const owner = "ts-fc-volatile";
    const client = await ForkloomClient.connect({ target: `unix://${sockPath}` });
    try {
      const tarPath = join(baseDir, "alpine-oci-volatile.tar");
      execFileSync("tar", ["--format=ustar", "-cf", tarPath, "-C", layout, "oci-layout", "index.json", "blobs"]);
      const image = await client.importOci({
        owner,
        archive: readFileSync(tarPath),
        timelineName: "volatile-images",
      });
      const block = await client.materializeBlock({
        owner,
        frameId: image.frame.frameId,
        diskSizeMib: 128,
        idempotencyKey: idempotencyKey(owner, "mb-1"),
      });
      const { world } = await client.createWorld({
        owner,
        baseFrameId: block.frame.frameId,
        driver: DriverKind.FIRECRACKER,
        idempotencyKey: idempotencyKey(owner, "cw-1"),
      });
      const res = await client.execCollect({
        worldId: world.worldId,
        owner,
        fencingToken: world.fencingToken,
        argv: ["/bin/sh", "-c", "echo volatile-ok > /root/out"],
      });
      assert.equal(res.exitCode, 0, Buffer.from(res.stderr.head).toString("utf8"));

      const { frame } = await client.checkpoint({
        worldId: world.worldId,
        owner,
        fencingToken: world.fencingToken,
        durability: FrameDurability.VOLATILE,
        idempotencyKey: idempotencyKey(owner, "cp-1"),
      });
      assert.equal(frame.durability, FrameDurability.VOLATILE);
      assert.equal(frame.objects.length, 3, String(frame.objects));
      // The memory is a sealed tmpfs object, not a pool object.
      const memName = `f-${frame.frameId}-mem.img`;
      const st = statSync(join(tmpfsDir, "objects", memName));
      assert.deepEqual([st.size, st.uid, st.mode & 0o7777], [256 * 1024 * 1024, 0, 0o444]);
      assert.equal(existsSync(join(poolDir, "objects", memName)), false);

      const { world: restored } = await client.createWorld({
        owner,
        baseFrameId: frame.frameId,
        driver: DriverKind.FIRECRACKER,
        idempotencyKey: idempotencyKey(owner, "cw-2"),
      });
      const out = await client.execCollect({
        worldId: restored.worldId,
        owner,
        fencingToken: restored.fencingToken,
        argv: ["/bin/cat", "/root/out"],
      });
      assert.equal(out.exitCode, 0, Buffer.from(out.stderr.head).toString("utf8"));
      assert.equal(Buffer.from(out.stdout.head).toString("utf8"), "volatile-ok\n");

      for (const [w, key] of [
        [restored, "dw-2"],
        [world, "dw-1"],
      ] as const) {
        const dw = await client.destroyWorld({
          worldId: w.worldId,
          owner,
          fencingToken: w.fencingToken,
          idempotencyKey: idempotencyKey(owner, key),
        });
        assert.equal(dw.world.state, "WORLD_STATE_DESTROYED");
      }
      assert.deepEqual(readdirSync(join(tmpfsDir, "worlds")), []);
    } finally {
      client.close();
    }
  });

  // R-020 design §九: ExportPatch of a Firecracker Checkpoint against its disk image runs in an
  // Inspector VM; a tree is not compared with a disk image.
  it("exports the patch of a FIRECRACKER checkpoint", { skip: !isFcLive }, async () => {
    if (!sockPath || !existsSync(sockPath)) {
      return;
    }
    const layout = requiredEnv("FORKLOOM_OCI_ALPINE_DIR");
    const owner = "ts-fc-patch";
    const client = await ForkloomClient.connect({ target: `unix://${sockPath}` });
    try {
      const tarPath = join(baseDir, "alpine-oci-patch.tar");
      execFileSync("tar", ["--format=ustar", "-cf", tarPath, "-C", layout, "oci-layout", "index.json", "blobs"]);
      const image = await client.importOci({
        owner,
        archive: readFileSync(tarPath),
        timelineName: "patch-images",
      });
      const block = await client.materializeBlock({
        owner,
        frameId: image.frame.frameId,
        diskSizeMib: 128,
        idempotencyKey: idempotencyKey(owner, "mb-1"),
      });
      const { world } = await client.createWorld({
        owner,
        baseFrameId: block.frame.frameId,
        driver: DriverKind.FIRECRACKER,
        idempotencyKey: idempotencyKey(owner, "cw-1"),
      });
      const res = await client.execCollect({
        worldId: world.worldId,
        owner,
        fencingToken: world.fencingToken,
        argv: ["/bin/sh", "-c", "echo patched > /root/new.txt && rm /etc/motd && sync"],
      });
      assert.equal(res.exitCode, 0, Buffer.from(res.stderr.head).toString("utf8"));
      // ExportPatch needs a frame captured disk_clean (ARCHITECTURE_V2 §3.4 A6b).
      const { frame } = await client.checkpoint({
        worldId: world.worldId,
        owner,
        fencingToken: world.fencingToken,
        performSyncfs: true,
        idempotencyKey: idempotencyKey(owner, "cp-1"),
      });
      assert.equal(frame.diskClean, true);

      // The base defaults to the lineage parent, the materialized image.
      const patch = await client.exportPatch({ targetFrameId: frame.frameId, owner });
      assert.equal(patch.baseFrameId, block.frame.frameId);
      const paths = patch.entries.map((e) => e.path);
      assert.ok(paths.includes("root/new.txt") && paths.includes("etc/motd"), String(paths));
      assert.ok(Buffer.from(patch.unifiedDiff).toString("utf8").includes("+patched"));
      assert.equal(patch.blake3Hex.length, 64);

      await assert.rejects(
        client.exportPatch({ targetFrameId: frame.frameId, owner, baseFrameId: image.frame.frameId }),
        InvalidArgumentError,
      );

      const dw = await client.destroyWorld({
        worldId: world.worldId,
        owner,
        fencingToken: world.fencingToken,
        idempotencyKey: idempotencyKey(owner, "dw-1"),
      });
      assert.equal(dw.world.state, "WORLD_STATE_DESTROYED");
      assert.deepEqual(
        readdirSync(join(poolDir, "worlds")).filter((n) => n.startsWith("i-")),
        [],
      );
    } finally {
      client.close();
    }
  });
});

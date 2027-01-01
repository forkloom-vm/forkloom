import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import * as grpc from "@grpc/grpc-js";
import {
  CLIENT_VERSION,
  ChangeKind,
  DEFAULT_SOCKET_PATH,
  DEFAULT_TARGET,
  DiskNotCleanError,
  DriverKind,
  EgressState,
  ERROR_CODE_ASCII_KEY,
  ERROR_DETAIL_BIN_KEY,
  ErrorCode,
  FencedOutError,
  ForkloomClient,
  FrameDurability,
  FrameNotFoundError,
  FrameStateKind,
  IdempotencyConflictError,
  NotNegotiatedError,
  OutcomeUnknownError,
  SnapshotIncompatibleError,
  OutputStreamKind,
  SUPPORTED_API_MAJOR,
  TimelineCasMismatchError,
  UnsafePatchError,
  VersionSkewError,
  WorldLostError,
  WorldNotFoundError,
  WorldStateKind,
  FileKind,
  FileRefusedError,
  decodeErrorDetail,
  encodeErrorDetail,
  errorCodeName,
  fencingToken,
  idempotencyKey,
  loadForkloomPackage,
  normalizeTarget,
  pinSpec,
  type ErrorDetail,
} from "../src/index.js";

interface PendingError {
  grpcCode: grpc.status;
  detail: Partial<ErrorDetail>;
  includeBin: boolean;
  includeAscii: boolean;
}

interface MockState {
  apiMajor: number;
  apiMinor: number;
  lastExec?: any;
  lastCreateWorld?: any;
  daemonVersion: string;
  daemonEpoch: bigint;
  negotiateCalls: number;
  importedHeader: Record<string, unknown> | undefined;
  importedBytes: Buffer;
  materializeRequest?: any;
  nextError: PendingError | undefined;
  execMidStreamError: PendingError | undefined;
  recordedCalls: string[];
  readFile?: (req: any) => any;
  listDirectory?: (req: any) => any;
  changes?: any[];
  lastChanges?: any;
  /** The messages of the last upload, if it came to its end. */
  upload?: any[];
}

function makeGrpcError(pending: PendingError): grpc.ServiceError {
  const md = new grpc.Metadata();
  if (pending.includeBin) {
    md.add(ERROR_DETAIL_BIN_KEY, encodeErrorDetail(pending.detail));
  }
  if (pending.includeAscii && pending.detail.code !== undefined) {
    md.add(ERROR_CODE_ASCII_KEY, errorCodeName(pending.detail.code));
  }
  const err = new Error(pending.detail.message ?? "mock error") as grpc.ServiceError;
  err.code = pending.grpcCode;
  err.details = pending.detail.message ?? "mock error";
  err.metadata = md;
  return err;
}

function createMockServer(): Promise<{
  target: string;
  state: MockState;
  close: () => Promise<void>;
}> {
  const pkg = loadForkloomPackage();
  const server = new grpc.Server();
  const state: MockState = {
    apiMajor: 1,
    apiMinor: 0,
    daemonVersion: "0.1.0-alpha.0",
    daemonEpoch: 7n,
    negotiateCalls: 0,
    importedHeader: undefined,
    importedBytes: Buffer.alloc(0),
    nextError: undefined,
    execMidStreamError: undefined,
    recordedCalls: [],
  };

  const popError = (): grpc.ServiceError | undefined => {
    if (!state.nextError) return undefined;
    const p = state.nextError;
    state.nextError = undefined;
    return makeGrpcError(p);
  };

  const sampleFrame = (frameId = "frm_01", owner = "alice") => ({
    frameId,
    owner,
    durability: FrameDurability.DURABLE,
    state: FrameStateKind.COMMITTED,
    parentFrameId: "frm_00",
    labels: { env: "test" },
    diskClean: true,
    createdEpoch: state.daemonEpoch.toString(),
    committedAtMs: "1700000000000",
    objects: ["rootfs.subvol"],
    holds: [{ kind: "pin", detail: "p1", expiresAtMs: "1700000060000" }],
    markedForReclaim: false,
  });

  const sampleWorld = (worldId = "wld_01", owner = "alice") => ({
    worldId,
    owner,
    baseFrameId: "frm_01",
    driver: DriverKind.NAMESPACE,
    state: WorldStateKind.RUNNING,
    labels: { task: "swe" },
    fencingToken: { value: "1" },
    originEpoch: state.daemonEpoch.toString(),
    lostInEpoch: "0",
    endedAtMs: "0",
    endReason: "",
  });

  /* eslint-disable @typescript-eslint/no-explicit-any */
  server.addService(pkg.forkloom.v1.SystemService.service, {
    GetPoolStatus(_call: any, cb: any) {
      cb(null, { totalBytes: "100", freeBytes: "30", reserveBytes: "10", acceptsWorlds: true });
    },
    NegotiateVersion(_call: any, cb: any) {
      state.negotiateCalls += 1;
      state.recordedCalls.push("NegotiateVersion");
      const err = popError();
      if (err) return cb(err);
      cb(null, {
        daemonVersion: state.daemonVersion,
        apiMajor: state.apiMajor,
        apiMinor: state.apiMinor,
        daemonEpoch: state.daemonEpoch.toString(),
        enabledDrivers: ["namespace", "firecracker"],
      });
    },
  });

  server.addService(pkg.forkloom.v1.FrameService.service, {
    MaterializeBlock(call: any, cb: any) {
      state.recordedCalls.push("MaterializeBlock");
      const err = popError();
      if (err) return cb(err);
      state.materializeRequest = call.request;
      const mib = BigInt(call.request.diskSizeMib || "0") || 8192n;
      cb(null, {
        frame: sampleFrame("frm_disk", call.request.owner),
        diskSizeBytes: (mib * 1024n * 1024n).toString(),
      });
    },
    ImportOci(call: any, cb: any) {
      state.recordedCalls.push("ImportOci");
      let header: Record<string, any> | undefined;
      const chunks: Buffer[] = [];
      call.on("data", (msg: any) => {
        if (msg.chunk === "header" || msg.header) {
          header = msg.header;
          if (header!.owner === "refused") {
            call.pause();
            cb({ code: grpc.status.RESOURCE_EXHAUSTED, details: "no room" });
          }
        } else if (msg.chunk === "data" || msg.data) {
          chunks.push(Buffer.from(msg.data));
        }
      });
      call.on("end", () => {
        const payload = Buffer.concat(chunks);
        state.importedHeader = header;
        state.importedBytes = payload;
        cb(null, {
          frame: sampleFrame("frm_oci", header?.owner ?? "alice"),
          bytesReceived: payload.byteLength.toString(),
          manifestDigest: "sha256:" + "a".repeat(64),
          configDigest: "sha256:" + "b".repeat(64),
          imageConfig: { cmd: ["/bin/sh"], user: "nobody" },
          skippedSpecialEntries: "2",
        });
      });
    },
    ImportTar(call: any, cb: any) {
      state.recordedCalls.push("ImportTar");
      const err = popError();
      if (err) return cb(err);
      let header: Record<string, any> | undefined;
      const chunks: Buffer[] = [];
      call.on("data", (msg: any) => {
        if (msg.chunk === "header" || msg.header) {
          header = msg.header;
          if (header!.owner === "refused") {
            call.pause();
            cb({ code: grpc.status.RESOURCE_EXHAUSTED, details: "no room" });
          }
        } else if (msg.chunk === "data" || msg.data) {
          chunks.push(Buffer.from(msg.data));
        }
      });
      call.on("end", () => {
        const payload = Buffer.concat(chunks);
        state.importedHeader = header;
        state.importedBytes = payload;
        const owner = header?.owner ?? "alice";
        cb(null, {
          frame: sampleFrame("frm_imported", owner),
          timeline: header?.timelineName
            ? { name: header.timelineName, owner, headFrameId: "frm_imported" }
            : undefined,
          bytesReceived: payload.byteLength.toString(),
        });
      });
    },
    GetFrame(call: any, cb: any) {
      state.recordedCalls.push("GetFrame");
      const err = popError();
      if (err) return cb(err);
      cb(null, { frame: sampleFrame(call.request.frameId) });
    },
    ListFrames(call: any, cb: any) {
      state.recordedCalls.push("ListFrames");
      const err = popError();
      if (err) return cb(err);
      cb(null, { frames: [sampleFrame("frm_01", call.request.owner || "alice")] });
    },
    PinFrame(call: any, cb: any) {
      state.recordedCalls.push("PinFrame");
      const err = popError();
      if (err) return cb(err);
      cb(null, {
        hold: {
          kind: "pin",
          detail: `${call.request.pin.pinId} (owner=${call.request.pin.owner})`,
          expiresAtMs: "1700000060000",
        },
      });
    },
    RenewPin(_call: any, cb: any) {
      state.recordedCalls.push("RenewPin");
      const err = popError();
      if (err) return cb(err);
      cb(null, { expiresAtMs: "1700000120000", persistedToDisk: true });
    },
    DeleteFrame(_call: any, cb: any) {
      state.recordedCalls.push("DeleteFrame");
      const err = popError();
      if (err) return cb(err);
      cb(null, { deleted: true, deferred: false, remainingHolds: 0 });
    },
    AdvanceTimeline(call: any, cb: any) {
      state.recordedCalls.push("AdvanceTimeline");
      const err = popError();
      if (err) return cb(err);
      cb(null, {
        timeline: {
          name: call.request.timeline,
          owner: call.request.owner,
          headFrameId: call.request.newHeadFrameId,
        },
        previousHeadFrameId: call.request.expectedOldFrameId,
      });
    },
    DeleteTimeline(_call: any, cb: any) {
      state.recordedCalls.push("DeleteTimeline");
      const err = popError();
      if (err) return cb(err);
      cb(null, { releasedHeadFrameId: "frm_01" });
    },
    ExportChanges(call: any) {
      state.lastChanges = call.request;
      for (const m of state.changes!) call.write(m);
      const err = popError();
      if (err) call.emit("error", err);
      else call.end();
    },
    ExportPatch(call: any, cb: any) {
      state.recordedCalls.push("ExportPatch");
      const err = popError();
      if (err) return cb(err);
      cb(null, {
        baseFrameId: call.request.baseFrameId || "frm_00",
        targetFrameId: call.request.targetFrameId,
        unifiedDiff: Buffer.from("--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-old\n+new\n"),
        entries: [{ path: "hello.txt", kind: "modify", sizeBytes: "4" }],
        blake3Hex: "b".repeat(64),
      });
    },
  });

  const upload = (reply: object) => (call: any, cb: any) => {
    const msgs: any[] = [];
    call.on("data", (m: any) => {
      msgs.push(m);
      if (m.header?.path !== "/refused") return;
      call.pause();
      cb(
        makeGrpcError({
          grpcCode: grpc.status.FAILED_PRECONDITION,
          detail: { code: ErrorCode.FILE_REFUSED, message: "no" },
          includeBin: true,
          includeAscii: true,
        }),
      );
    });
    call.on("end", () => {
      // A call that was cancelled ends, too.
      if (!msgs.at(-1)?.end) return;
      state.upload = msgs;
      const bytes = msgs.reduce((n, m) => n + (m.data?.length ?? 0), 0);
      cb(null, { bytesWritten: String(bytes), ...reply });
    });
  };
  server.addService(pkg.forkloom.v1.WorldService.service, {
    ReadFile: (call: any, cb: any) => cb(null, state.readFile!(call.request)),
    ListDirectory: (call: any, cb: any) => cb(null, state.listDirectory!(call.request)),
    WriteFile: upload({}),
    UnpackTar: upload({ entries: "1" }),
    CreateWorld(call: any, cb: any) {
      state.recordedCalls.push("CreateWorld");
      state.lastCreateWorld = call.request;
      const err = popError();
      if (err) return cb(err);
      cb(null, { world: sampleWorld("wld_created", call.request.owner) });
    },
    GetWorld(call: any, cb: any) {
      state.recordedCalls.push("GetWorld");
      const err = popError();
      if (err) return cb(err);
      cb(null, { world: sampleWorld(call.request.worldId) });
    },
    DestroyWorld(call: any, cb: any) {
      state.recordedCalls.push("DestroyWorld");
      const err = popError();
      if (err) return cb(err);
      cb(null, {
        world: {
          ...sampleWorld(call.request.worldId, call.request.owner),
          state: WorldStateKind.DESTROYED,
          endReason: "ClientRequested",
        },
      });
    },
    AcquireFence(_call: any, cb: any) {
      state.recordedCalls.push("AcquireFence");
      const err = popError();
      if (err) return cb(err);
      cb(null, { fencingToken: { value: "2" } });
    },
    RenewWorldLease(_call: any, cb: any) {
      state.recordedCalls.push("RenewWorldLease");
      const err = popError();
      if (err) return cb(err);
      cb(null, { renewedTtlMs: "600000" });
    },
    Exec(call: any) {
      state.recordedCalls.push("Exec");
      state.lastExec = call.request;
      const err = popError();
      if (err) {
        call.emit("error", err);
        return;
      }
      call.write({
        chunk: {
          stream: OutputStreamKind.STDOUT,
          seq: "1",
          data: Buffer.from("hello "),
        },
      });
      if (state.execMidStreamError) {
        const streamErr = makeGrpcError(state.execMidStreamError);
        state.execMidStreamError = undefined;
        call.emit("error", streamErr);
        return;
      }
      call.write({
        chunk: {
          stream: OutputStreamKind.STDERR,
          seq: "2",
          data: Buffer.from("warn\n"),
        },
      });
      call.write({
        chunk: {
          stream: OutputStreamKind.STDOUT,
          seq: "3",
          data: Buffer.from("world\n"),
        },
      });
      call.write({
        result: {
          execId: "exec_01",
          hasExitCode: true,
          exitCode: 0,
          hasSignal: false,
          signal: 0,
          timedOut: false,
          cgroupKilled: false,
          durationMs: "12",
          stdout: { head: Buffer.from("hello world\n"), tail: Buffer.alloc(0), totalBytes: "12", omittedBytes: "0", truncated: false },
          stderr: { head: Buffer.from("warn\n"), tail: Buffer.alloc(0), totalBytes: "5", omittedBytes: "0", truncated: false },
          replayedFromCache: false,
        },
      });
      call.end();
    },
    Checkpoint(call: any, cb: any) {
      state.recordedCalls.push("Checkpoint");
      const err = popError();
      if (err) return cb(err);
      cb(null, {
        frame: sampleFrame("frm_ckpt", call.request.owner),
        timeline: call.request.timelineName
          ? {
              name: call.request.timelineName,
              owner: call.request.owner,
              headFrameId: "frm_ckpt",
            }
          : undefined,
      });
    },
  });
  /* eslint-enable @typescript-eslint/no-explicit-any */

  let tempSockDir: string | undefined;
  let bindTarget: string;
  if (process.platform !== "win32") {
    tempSockDir = mkdtempSync(join(tmpdir(), "forkloom-ts-uds-"));
    bindTarget = `unix://${join(tempSockDir, "agentd.sock")}`;
  } else {
    bindTarget = "127.0.0.1:0";
  }

  return new Promise((resolve, reject) => {
    server.bindAsync(bindTarget, grpc.ServerCredentials.createInsecure(), (err, port) => {
      if (err) {
        if (tempSockDir) rmSync(tempSockDir, { recursive: true, force: true });
        return reject(err);
      }
      const target = process.platform !== "win32" ? bindTarget : `127.0.0.1:${port}`;
      resolve({
        target,
        state,
        close: () =>
          new Promise<void>((res) => {
            server.forceShutdown();
            if (tempSockDir) rmSync(tempSockDir, { recursive: true, force: true });
            res();
          }),
      });
    });
  });
}

describe("@forkloom-vm/sdk", () => {
  let target = "";
  let state!: MockState;
  let closeServer!: () => Promise<void>;

  before(async () => {
    const srv = await createMockServer();
    target = srv.target;
    state = srv.state;
    closeServer = srv.close;
  });

  after(async () => {
    await closeServer();
  });

  it("normalizes UDS targets and validates helpers", () => {
    const prevEnv = process.env.FORKLOOM_SOCKET;
    delete process.env.FORKLOOM_SOCKET;
    try {
      assert.equal(normalizeTarget(), DEFAULT_TARGET);
      assert.equal(normalizeTarget("/run/forkloom/agentd.sock"), DEFAULT_TARGET);
      assert.equal(normalizeTarget("unix:///tmp/custom.sock"), "unix:///tmp/custom.sock");
      assert.equal(normalizeTarget("./local.sock"), "unix:./local.sock");
      assert.equal(normalizeTarget("127.0.0.1:50051"), "127.0.0.1:50051");

      process.env.FORKLOOM_SOCKET = "/tmp/env-agentd.sock";
      assert.equal(normalizeTarget(), "unix:///tmp/env-agentd.sock");
    } finally {
      if (prevEnv === undefined) delete process.env.FORKLOOM_SOCKET;
      else process.env.FORKLOOM_SOCKET = prevEnv;
    }

    const k1 = idempotencyKey("alice");
    assert.equal(k1.owner, "alice");
    assert.equal(k1.requestId.length, 32);
    assert.throws(() => idempotencyKey("", "req-1"), RangeError);

    assert.equal(fencingToken(42).value, 42n);
    assert.equal(fencingToken(99n).value, 99n);
    assert.throws(() => fencingToken(0), RangeError);

    const p = pinSpec("pin-1", "alice", 30_000);
    assert.equal(p.pinId, "pin-1");
    assert.equal(DEFAULT_SOCKET_PATH, "/run/forkloom/agentd.sock");
    assert.equal(CLIENT_VERSION, "0.2.0-alpha.0");
  });

  it("round-trips ErrorDetail binary proto3 codec losslessly", () => {
    const encoded = encodeErrorDetail({
      code: ErrorCode.FENCED_OUT,
      message: "stale token",
      resourceId: "wld_123",
      currentFencingToken: 9_007_199_254_740_995n,
      presentedFencingToken: 42n,
      originEpoch: 11n,
      lostInEpoch: 12n,
    });
    const decoded = decodeErrorDetail(encoded);
    assert.equal(decoded.code, ErrorCode.FENCED_OUT);
    assert.equal(decoded.codeName, "ERROR_CODE_FENCED_OUT");
    assert.equal(decoded.message, "stale token");
    assert.equal(decoded.resourceId, "wld_123");
    assert.equal(decoded.currentFencingToken, 9_007_199_254_740_995n);
    assert.equal(decoded.presentedFencingToken, 42n);
    assert.equal(decoded.originEpoch, 11n);
    assert.equal(decoded.lostInEpoch, 12n);
  });

  it("covers all 17 RPCs including streaming importTar and exec", async () => {
    state.apiMajor = 1;
    state.recordedCalls = [];
    const client = await ForkloomClient.connect({ target });
    try {
      assert.equal(client.serverInfo?.apiMajor, SUPPORTED_API_MAJOR);
      assert.equal(client.serverInfo?.daemonEpoch, 7n);

      // 2. ImportTar (client-streaming)
      const payload = Buffer.concat([
        Buffer.from("tar-header"),
        Buffer.alloc(100, 0x78),
        Buffer.from("tar-footer"),
      ]);
      const imp = await client.importTar({
        owner: "alice",
        tarData: payload,
        durability: FrameDurability.DURABLE,
        labels: { repo: "forkloom" },
        pin: pinSpec("p-init", "alice", 60_000),
        timelineName: "main",
        idempotencyKey: idempotencyKey("alice", "imp-1"),
        chunkSize: 32,
      });
      assert.equal(imp.frame.frameId, "frm_imported");
      assert.equal(imp.timeline?.name, "main");
      assert.equal(imp.bytesReceived, BigInt(payload.byteLength));
      assert.deepEqual(state.importedBytes, payload);

      // 3. GetFrame
      const gf = await client.getFrame("frm_01");
      assert.equal(gf.frame.frameId, "frm_01");

      // 4. ListFrames
      const lf = await client.listFrames({ owner: "alice", labelSelector: { env: "test" } });
      assert.equal(lf.frames.length, 1);

      // 5. PinFrame
      const pf = await client.pinFrame("frm_01", pinSpec("p2", "alice", 15_000));
      assert.equal(pf.hold.kind, "pin");

      // 6. RenewPin
      const rp = await client.renewPin("frm_01", "p2", "alice");
      assert.equal(rp.persistedToDisk, true);

      // 7. AdvanceTimeline
      const at = await client.advanceTimeline({
        timeline: "main",
        owner: "alice",
        newHeadFrameId: "frm_02",
        expectedOldFrameId: "frm_01",
        idempotencyKey: idempotencyKey("alice", "adv-1"),
      });
      assert.equal(at.timeline.headFrameId, "frm_02");
      assert.equal(at.previousHeadFrameId, "frm_01");

      // 8. DeleteTimeline
      const dt = await client.deleteTimeline({
        timeline: "main",
        owner: "alice",
        idempotencyKey: idempotencyKey("alice", "dt-1"),
      });
      assert.equal(dt.releasedHeadFrameId, "frm_01");

      // 9. ExportPatch
      const ep = await client.exportPatch({
        targetFrameId: "frm_02",
        owner: "alice",
        baseFrameId: "frm_01",
      });
      assert.match(Buffer.from(ep.unifiedDiff).toString("utf8"), /\+new/);
      assert.equal(ep.entries[0]?.path, "hello.txt");

      // 10. DeleteFrame
      const df = await client.deleteFrame("frm_01", "alice", idempotencyKey("alice", "df-1"));
      assert.equal(df.deleted, true);

      // 11. CreateWorld
      const cw = await client.createWorld({
        owner: "alice",
        baseFrameId: "frm_01",
        driver: DriverKind.NAMESPACE,
        leaseTtlMs: 60_000,
        idempotencyKey: idempotencyKey("alice", "cw-1"),
      });
      const wid = cw.world.worldId;
      assert.equal(wid, "wld_created");
      assert.equal(cw.world.fencingToken.value, 1n);

      // 12. GetWorld
      const gw = await client.getWorld(wid);
      assert.equal(gw.world.worldId, wid);

      // 13. AcquireFence
      const af = await client.acquireFence(wid, "alice");
      const tok = af.fencingToken;
      assert.equal(tok.value, 2n);

      // 14. RenewWorldLease
      const rl = await client.renewWorldLease({ worldId: wid, owner: "alice", fencingToken: tok });
      assert.equal(rl.renewedTtlMs, 600_000n);

      // 15. Exec (AsyncIterable streaming)
      const stdoutParts: Buffer[] = [];
      let terminalExitCode = -1;
      for await (const ev of client.exec({
        worldId: wid,
        owner: "alice",
        fencingToken: tok,
        argv: ["/bin/echo", "hello world"],
        env: { FOO: "bar" },
        cwd: "/workspace",
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
        stream: true,
        idempotencyKey: idempotencyKey("alice", "exec-1"),
      })) {
        if (ev.kind === "chunk" && ev.chunk.stream === OutputStreamKind.STDOUT) {
          stdoutParts.push(Buffer.from(ev.chunk.data));
        } else if (ev.kind === "result") {
          terminalExitCode = ev.result.exitCode;
        }
      }
      assert.equal(Buffer.concat(stdoutParts).toString("utf8"), "hello world\n");
      assert.equal(terminalExitCode, 0);

      // Also test execCollect helper
      const collectedChunks: string[] = [];
      const execRes = await client.execCollect(
        { worldId: wid, owner: "alice", fencingToken: tok.value, argv: ["/bin/true"] },
        (chunk) => collectedChunks.push(Buffer.from(chunk.data).toString("utf8")),
      );
      assert.equal(execRes.execId, "exec_01");
      assert.deepEqual(collectedChunks, ["hello ", "warn\n", "world\n"]);

      // 16. Checkpoint
      const ck = await client.checkpoint({
        worldId: wid,
        owner: "alice",
        fencingToken: tok,
        durability: FrameDurability.DURABLE,
        timelineName: "main",
        performSyncfs: true,
        idempotencyKey: idempotencyKey("alice", "ckpt-1"),
      });
      assert.equal(ck.frame.frameId, "frm_ckpt");
      assert.equal(ck.timeline?.name, "main");

      // 17. DestroyWorld
      const dw = await client.destroyWorld({
        worldId: wid,
        owner: "alice",
        fencingToken: tok,
        idempotencyKey: idempotencyKey("alice", "dw-1"),
      });
      assert.equal(dw.world.state, WorldStateKind.DESTROYED);

      const expected = [
        "NegotiateVersion",
        "ImportTar",
        "GetFrame",
        "ListFrames",
        "PinFrame",
        "RenewPin",
        "DeleteFrame",
        "AdvanceTimeline",
        "DeleteTimeline",
        "ExportPatch",
        "CreateWorld",
        "GetWorld",
        "DestroyWorld",
        "AcquireFence",
        "RenewWorldLease",
        "Exec",
        "Checkpoint",
      ];
      assert.equal(expected.length, 17);
      for (const rpc of expected) {
        assert.ok(state.recordedCalls.includes(rpc), `missing recorded RPC ${rpc}`);
      }
    } finally {
      client.close();
    }
  });

  it("takes the changes of a Frame only if they arrived whole", async () => {
    const { target, state, close } = await createMockServer();
    const client = new ForkloomClient({ target });
    const at = { targetFrameId: "frm_2", owner: "alice" };
    state.apiMinor = 11;
    try {
      await assert.rejects(client.exportChanges(at), /apiMinor >= 12/);
      state.apiMinor = 12;
      await client.negotiateVersion();

      const begin = { begin: { baseFrameId: "frm_1", targetFrameId: "frm_2" } };
      const gone = { change: { path: "old", kind: "CHANGE_KIND_DELETE" } };
      const link = {
        change: {
          path: "link",
          kind: "CHANGE_KIND_MODIFY",
          fileKind: "FILE_KIND_SYMLINK",
          symlinkTarget: "a",
        },
      };
      const file = {
        change: {
          path: "run",
          kind: "CHANGE_KIND_ADD",
          fileKind: "FILE_KIND_FILE",
          executable: true,
          size: "5",
        },
      };
      const data = [{ data: Buffer.from("\0\xff\r", "latin1") }, { data: Buffer.from("\na") }];
      const left = [[".git", "x/.git"], ["z"]].map((paths) => ({ leftOut: { paths } }));
      const excluded = [{ rule: ".git", leftOut: "2" }, { rule: "/z", leftOut: "1" }, { rule: "typo" }];
      const end = { end: { changes: "3", bytes: "5", excluded } };
      const whole = [begin, gone, file, ...data, link, ...left, end];
      const exclude = [".git", "/z", "typo"];
      const run = (messages: object[]) => {
        state.changes = messages;
        return client.exportChanges({ ...at, baseFrameId: "frm_1", directory: "/w", exclude });
      };

      const got = await run(whole);
      assert.deepEqual(
        { ...state.lastChanges },
        { ...at, baseFrameId: "frm_1", directory: "/w", exclude },
      );
      assert.deepEqual(got, {
        baseFrameId: "frm_1",
        targetFrameId: "frm_2",
        changes: [
          {
            path: "old",
            kind: ChangeKind.DELETE,
            fileKind: FileKind.UNSPECIFIED,
            executable: false,
            contents: Buffer.alloc(0),
            symlinkTarget: "",
          },
          {
            path: "run",
            kind: ChangeKind.ADD,
            fileKind: FileKind.FILE,
            executable: true,
            contents: Buffer.from("\0\xff\r\na", "latin1"),
            symlinkTarget: "",
          },
          {
            path: "link",
            kind: ChangeKind.MODIFY,
            fileKind: FileKind.SYMLINK,
            executable: false,
            contents: Buffer.alloc(0),
            symlinkTarget: "a",
          },
        ],
        leftOut: [".git", "x/.git", "z"],
        leftOutByRule: [
          { rule: ".git", leftOut: 2n },
          { rule: "/z", leftOut: 1n },
          { rule: "typo", leftOut: 0n },
        ],
      });

      const otherFile = { change: { path: "b" } };
      for (const broken of [
        [],
        whole.slice(0, -1),
        whole.filter((m) => m !== data[1]),
        whole.filter((m) => m !== link),
        whole.filter((m) => m !== left[1]),
        [begin, ...data, gone, file, link, end],
        // The right number of bytes, in the wrong file.
        [begin, file, data[0]!, otherFile, data[1]!, link, end],
        [...whole.slice(0, -1), { end: { changes: "3", bytes: "6" } }],
      ]) {
        await assert.rejects(run(broken), /did not arrive whole/);
      }
      state.nextError = {
        grpcCode: grpc.status.FAILED_PRECONDITION,
        detail: { code: ErrorCode.UNSAFE_PATCH, message: "no" },
        includeBin: true,
        includeAscii: true,
      };
      await assert.rejects(run(whole), UnsafePatchError);
    } finally {
      client.close();
      await close();
    }
  });

  it("streams an OCI archive through importOci and maps the image config", async () => {
    const client = new ForkloomClient({ target });
    try {
      const archive = new Uint8Array(3000).fill(7);
      const resp = await client.importOci({
        owner: "alice",
        archive,
        platform: "linux/arm64",
        labels: { app: "demo" },
        chunkSize: 512,
      });
      assert.deepEqual(state.importedBytes, Buffer.from(archive));
      assert.equal(state.importedHeader?.platform, "linux/arm64");
      assert.equal(state.importedHeader?.durability, "FRAME_DURABILITY_DURABLE");
      assert.equal(resp.frame.frameId, "frm_oci");
      assert.equal(resp.bytesReceived, 3000n);
      assert.deepEqual(resp.imageConfig.cmd, ["/bin/sh"]);
      assert.equal(resp.imageConfig.user, "nobody");
      assert.equal(resp.skippedSpecialEntries, 2n);
    } finally {
      client.close();
    }
  });

  it("leaves the data of an import that is refused or broken", async () => {
    const client = new ForkloomClient({ target });
    try {
      for (const call of [
        (owner: string, data: AsyncIterable<Uint8Array>) => client.importTar({ owner, tarData: data }),
        (owner: string, data: AsyncIterable<Uint8Array>) => client.importOci({ owner, archive: data }),
      ]) {
        let closed = false;
        async function* endless() {
          try {
            for (;;) yield Buffer.alloc(64 * 1024);
          } finally {
            closed = true;
          }
        }
        await assert.rejects(() => call("refused", endless()), /no room/);
        await new Promise((res) => setTimeout(res, 50));
        assert.ok(closed);
        async function* broken() {
          yield Buffer.from("some");
          throw new Error("the disk is gone");
        }
        await assert.rejects(() => call("alice", broken()), /the disk is gone/);
      }
    } finally {
      client.close();
    }
  });

  it("sends every MaterializeBlock field and maps the response", async () => {
    const client = new ForkloomClient({ target });
    try {
      const resp = await client.materializeBlock({
        owner: "alice",
        frameId: "frm_01",
        diskSizeMib: 64,
        labels: { role: "rootfs" },
        pin: pinSpec("p1", "alice", 60_000),
        timelineName: "disks",
        expectedOldTimelineHead: "frm_00",
        idempotencyKey: idempotencyKey("alice", "m1"),
      });
      const req = state.materializeRequest;
      assert.equal(req.owner, "alice");
      assert.equal(req.frameId, "frm_01");
      assert.equal(String(req.diskSizeMib), "64");
      assert.deepEqual({ ...req.labels }, { role: "rootfs" });
      assert.equal(req.pin.pinId, "p1");
      assert.equal(req.timelineName, "disks");
      assert.equal(req.expectedOldTimelineHead, "frm_00");
      assert.equal(req.idempotencyKey.requestId, "m1");
      assert.equal(resp.frame.frameId, "frm_disk");
      assert.equal(resp.diskSizeBytes, 64n * 1024n * 1024n);
    } finally {
      client.close();
    }
  });

  it("enforces mandatory NegotiateVersion and rejects api_major skew", async () => {
    state.apiMajor = 1;
    const manual = new ForkloomClient({ target, autoNegotiate: false });
    try {
      await assert.rejects(() => manual.getFrame("frm_01"), NotNegotiatedError);
      const info = await manual.negotiateVersion();
      assert.equal(info.apiMajor, 1);
      const gf = await manual.getFrame("frm_01");
      assert.equal(gf.frame.frameId, "frm_01");
    } finally {
      manual.close();
    }

    state.apiMajor = 2;
    const skewed = new ForkloomClient({ target });
    try {
      await assert.rejects(
        () => skewed.negotiateVersion(),
        (err: unknown) => {
          assert.ok(err instanceof VersionSkewError);
          assert.equal(err.daemonApiMajor, 2);
          assert.equal(err.supportedApiMajor, 1);
          return true;
        },
      );
      await assert.rejects(() => skewed.listFrames({ owner: "alice" }), VersionSkewError);
    } finally {
      skewed.close();
      state.apiMajor = 1;
    }
  });

  it("sends detached Exec only to daemons that know it", async () => {
    const client = new ForkloomClient({ target });
    const req = { worldId: "wld_01", owner: "alice", fencingToken: 1, argv: ["/bin/server"], detached: true };
    try {
      await assert.rejects(() => client.execCollect(req), /apiMinor/);
      state.apiMinor = 1;
      await client.negotiateVersion();
      await client.execCollect(req);
      assert.equal(state.lastExec.detached, true);
    } finally {
      state.apiMinor = 0;
      client.close();
    }
  });

  it("sends egress only to daemons that know it", async () => {
    const client = new ForkloomClient({ target });
    const req = {
      owner: "alice",
      baseFrameId: "frm_01",
      egress: [{ host: "api.test", pathPrefix: "/v1", methods: ["GET"], credential: "key" }],
    };
    try {
      await assert.rejects(() => client.createWorld(req), /apiMinor/);
      state.apiMinor = 6;
      await client.negotiateVersion();
      const { world } = await client.createWorld(req);
      assert.equal(world.egressState, EgressState.NONE);
      assert.deepEqual({ ...state.lastCreateWorld.egress[0] }, { ...req.egress[0], port: 0 });
      const tls = { ...req, egress: [], tlsRoutes: [{ host: "pypi.org", port: 8443 }] };
      await assert.rejects(() => client.createWorld(tls), /apiMinor/);
      state.apiMinor = 7;
      await client.negotiateVersion();
      await client.createWorld(tls);
      assert.deepEqual({ ...state.lastCreateWorld.tlsRoutes[0] }, tls.tlsRoutes[0]);
      const tcp = { ...req, egress: [], tcpRoutes: [{ host: "db.test", port: 5432 }] };
      await assert.rejects(() => client.createWorld(tcp), /apiMinor/);
      state.apiMinor = 9;
      await client.negotiateVersion();
      await client.createWorld(tcp);
      assert.deepEqual({ ...state.lastCreateWorld.tcpRoutes[0] }, tcp.tcpRoutes[0]);
      const limited = { ...req, egress: [], diskLimitBytes: 1n << 30n };
      await assert.rejects(() => client.createWorld(limited), /apiMinor/);
      state.apiMinor = 10;
      await client.negotiateVersion();
      const { world: w } = await client.createWorld(limited);
      assert.equal(state.lastCreateWorld.diskLimitBytes, "1073741824");
      assert.equal(w.diskLimitBytes, 0n);
      assert.deepEqual(await client.getPoolStatus(), {
        totalBytes: 100n,
        freeBytes: 30n,
        reserveBytes: 10n,
        acceptsWorlds: true,
      });
    } finally {
      state.apiMinor = 0;
      client.close();
    }
  });

  it("reads files, writes them and lists directories", async () => {
    const client = await ForkloomClient.connect({ target });
    const at = { worldId: "w", owner: "alice", path: "/f" };
    const put = { ...at, fencingToken: 7 };
    async function* broken() {
      yield Buffer.from("some");
      throw new Error("the disk is gone");
    }
    try {
      for (const call of [
        () => client.readFile(at),
        () => client.listDirectory(at),
        () => client.writeFile({ ...put, data: Buffer.alloc(0) }),
        () => client.unpackTar({ ...put, directory: "/", tarData: Buffer.alloc(0) }),
      ]) {
        await assert.rejects(call, /apiMinor >= 11/);
      }
      state.apiMinor = 11;
      await client.negotiateVersion();

      const reply = (data: string, size: string, more: object = {}) => ({
        data: Buffer.from(data),
        size,
        ctimeNs: "1",
        ...more,
      });
      const eof = { eof: true };
      let offsets: string[] = [];
      const read = async (replies: object[], maxBytes = 100) => {
        offsets = [];
        state.readFile = (req) => {
          offsets.push(req.offset);
          // The last one again and again.
          return replies.length > 1 ? replies.shift() : replies[0];
        };
        return (await client.readFile({ ...at, maxBytes })).toString();
      };
      assert.equal(await read([reply("ab", "3"), reply("c", "3", eof)]), "abc");
      assert.deepEqual(offsets, ["0", "2"]);
      assert.equal(await read([reply("", "0", eof)]), "");
      // The size of a file of /sys is not that of its contents.
      assert.equal(await read([reply("on\n", "4096", eof)]), "on\n");
      // Changed once: read again.
      for (const changed of [
        reply("c", "3", { ctimeNs: "2", ...eof }),
        reply("c", "4", eof),
        reply("", "3", eof),
        reply("cd", "3", eof),
        reply("", "3"),
      ]) {
        const second = [
          reply("xy", "3", { ctimeNs: "2" }),
          reply("z", "3", { ctimeNs: "2", ...eof }),
        ];
        assert.equal(await read([reply("ab", "3"), changed, ...second]), "xyz");
        assert.deepEqual(offsets, ["0", "2", "0", "2"]);
      }
      // What never ends does not go on for ever.
      await assert.rejects(() => read([reply("ab", "3")]), /changed while it was read/);
      assert.equal(offsets.length, 6);
      await assert.rejects(() => read([reply("ab", "4611686018427387904")]), /maxBytes/);
      assert.deepEqual(offsets, ["0"]);
      await assert.rejects(() => read([reply("abc", "3", eof)], 2), /maxBytes/);
      assert.equal(await read([reply("abc", "3", eof)], 3), "abc");

      let [last, size, calls] = [3, 2, [] as string[]];
      state.listDirectory = (req) => {
        const n = calls.push(req.after.toString());
        const entry = { name: String(n), kind: "FILE_KIND_FILE", size: "5", mode: 0o644 };
        return {
          entries: Array(size).fill(entry),
          next: n === last ? Buffer.alloc(0) : Buffer.from(String(n)),
        };
      };
      const list = () => client.listDirectory({ ...at, maxEntries: 6 });
      const entries = await list();
      assert.deepEqual(entries.map((e) => e.name), ["1", "1", "2", "2", "3", "3"]);
      assert.deepEqual(entries[0], {
        name: "1",
        notUtf8: false,
        kind: FileKind.FILE,
        size: 5n,
        mode: 0o644,
      });
      assert.deepEqual(calls, ["", "1", "2"]);
      [last, calls] = [0, []];
      await assert.rejects(list, /maxEntries/);
      assert.equal(calls.length, 3);
      size = 0;
      await assert.rejects(list, /does not go on/);

      const data = [Buffer.from("abc"), Buffer.alloc(0)];
      const r = await client.writeFile({ ...put, data, mode: 0o600, createParents: true, chunkSize: 2 });
      assert.equal(r.bytesWritten, 3n);
      const [first, ...rest] = state.upload!;
      assert.deepEqual(
        { ...first.header, fencingToken: { ...first.header.fencingToken } },
        {
          worldId: "w",
          owner: "alice",
          fencingToken: { value: "7" },
          path: "/f",
          mode: 0o600,
          createParents: true,
          idempotencyKey: null,
        },
      );
      assert.deepEqual(rest.map((m) => m.end ?? m.data.toString()), ["ab", "c", true]);
      const tar = { ...put, directory: "/d", tarData: Buffer.from("tar") };
      assert.deepEqual(await client.unpackTar(tar), { entries: 1n, bytes: 0n });
      assert.equal(state.upload!.length, 3);

      // Data that cannot be read does not end the upload.
      for (const call of [
        () => client.writeFile({ ...put, data: broken() }),
        () => client.unpackTar({ ...tar, tarData: broken() }),
      ]) {
        state.upload = undefined;
        await assert.rejects(call, /the disk is gone/);
        await new Promise((res) => setTimeout(res, 50));
        assert.equal(state.upload, undefined);
      }
      // Nor do data that come too late.
      async function* late() {
        yield Buffer.from("some");
        await new Promise((res) => setTimeout(res, 300));
      }
      await assert.rejects(() => client.writeFile({ ...put, data: late(), timeoutMs: 100 }));
      await new Promise((res) => setTimeout(res, 50));
      assert.equal(state.upload, undefined);
      // One that is refused does not wait for its data.
      let closed = false;
      async function* endless() {
        try {
          for (;;) yield Buffer.alloc(64 * 1024);
        } finally {
          closed = true;
        }
      }
      await assert.rejects(
        () => client.writeFile({ ...put, path: "/refused", data: endless() }),
        FileRefusedError,
      );
      assert.ok(closed);
    } finally {
      state.apiMinor = 0;
      client.close();
    }
  });

  it("decodes x-forkloom-error-bin and x-forkloom-error-code into typed errors", async () => {
    const client = await ForkloomClient.connect({ target });
    try {
      const cases: Array<{
        grpcCode: grpc.status;
        detail: Partial<ErrorDetail>;
        Ctor: new (...args: never[]) => Error;
      }> = [
        {
          grpcCode: grpc.status.FAILED_PRECONDITION,
          detail: {
            code: ErrorCode.WORLD_LOST,
            message: "world lost across restart",
            resourceId: "wld_99",
            originEpoch: 3n,
            lostInEpoch: 4n,
          },
          Ctor: WorldLostError,
        },
        {
          grpcCode: grpc.status.FAILED_PRECONDITION,
          detail: {
            code: ErrorCode.OUTCOME_UNKNOWN,
            message: "exec outcome unknown",
            resourceId: "wld_99",
            originEpoch: 3n,
            lostInEpoch: 4n,
          },
          Ctor: OutcomeUnknownError,
        },
        {
          grpcCode: grpc.status.FAILED_PRECONDITION,
          detail: {
            code: ErrorCode.FENCED_OUT,
            message: "stale fencing token",
            resourceId: "wld_99",
            currentFencingToken: 9n,
            presentedFencingToken: 4n,
          },
          Ctor: FencedOutError,
        },
        {
          grpcCode: grpc.status.ALREADY_EXISTS,
          detail: {
            code: ErrorCode.IDEMPOTENCY_CONFLICT,
            message: "idempotency conflict",
            resourceId: "req-123",
          },
          Ctor: IdempotencyConflictError,
        },
        {
          grpcCode: grpc.status.FAILED_PRECONDITION,
          detail: {
            code: ErrorCode.DISK_NOT_CLEAN,
            message: "disk not clean",
            resourceId: "frm_dirty",
          },
          Ctor: DiskNotCleanError,
        },
        {
          grpcCode: grpc.status.INVALID_ARGUMENT,
          detail: {
            code: ErrorCode.UNSAFE_PATCH,
            message: "path traversal rejected",
          },
          Ctor: UnsafePatchError,
        },
        {
          grpcCode: grpc.status.ABORTED,
          detail: {
            code: ErrorCode.TIMELINE_CAS_MISMATCH,
            message: "cas mismatch",
            resourceId: "main",
          },
          Ctor: TimelineCasMismatchError,
        },
        {
          grpcCode: grpc.status.NOT_FOUND,
          detail: {
            code: ErrorCode.FRAME_NOT_FOUND,
            message: "frame missing",
            resourceId: "frm_404",
          },
          Ctor: FrameNotFoundError,
        },
        {
          grpcCode: grpc.status.FAILED_PRECONDITION,
          detail: {
            code: ErrorCode.SNAPSHOT_INCOMPATIBLE,
            message: "frame cannot be restored: mem_mib differs",
          },
          Ctor: SnapshotIncompatibleError,
        },
      ];

      for (const tc of cases) {
        state.nextError = {
          grpcCode: tc.grpcCode,
          detail: tc.detail,
          includeBin: true,
          includeAscii: true,
        };
        await assert.rejects(
          () => client.getFrame("frm_01"),
          (err: unknown) => {
            assert.ok(err instanceof tc.Ctor, `expected ${tc.Ctor.name}, got ${String(err)}`);
            const fe = err as InstanceType<typeof WorldLostError>;
            assert.equal(fe.grpcCode, tc.grpcCode);
            assert.equal(fe.errorCode, tc.detail.code);
            assert.equal(fe.message, tc.detail.message);
            assert.equal(fe.resourceId, tc.detail.resourceId ?? "");
            assert.equal(fe.currentFencingToken, tc.detail.currentFencingToken ?? 0n);
            assert.equal(fe.presentedFencingToken, tc.detail.presentedFencingToken ?? 0n);
            assert.equal(fe.originEpoch, tc.detail.originEpoch ?? 0n);
            assert.equal(fe.lostInEpoch, tc.detail.lostInEpoch ?? 0n);
            return true;
          },
        );
      }

      // ASCII-only x-forkloom-error-code fallback
      state.nextError = {
        grpcCode: grpc.status.NOT_FOUND,
        detail: {
          code: ErrorCode.WORLD_NOT_FOUND,
          message: "world not found ascii-only",
        },
        includeBin: false,
        includeAscii: true,
      };
      await assert.rejects(() => client.getWorld("wld_missing"), WorldNotFoundError);

      // Mid-stream Exec error decoding
      state.execMidStreamError = {
        grpcCode: grpc.status.FAILED_PRECONDITION,
        detail: {
          code: ErrorCode.OUTCOME_UNKNOWN,
          message: "daemon restarted mid-exec",
          resourceId: "wld_01",
          originEpoch: 7n,
          lostInEpoch: 8n,
        },
        includeBin: true,
        includeAscii: true,
      };
      const received: string[] = [];
      await assert.rejects(
        async () => {
          for await (const ev of client.exec({
            worldId: "wld_01",
            owner: "alice",
            fencingToken: 1,
            argv: ["/bin/sleep", "10"],
          })) {
            if (ev.kind === "chunk") {
              received.push(Buffer.from(ev.chunk.data).toString("utf8"));
            }
          }
        },
        (err: unknown) => {
          assert.ok(err instanceof OutcomeUnknownError);
          assert.equal(err.originEpoch, 7n);
          assert.equal(err.lostInEpoch, 8n);
          return true;
        },
      );
      assert.deepEqual(received, ["hello "]);
    } finally {
      client.close();
    }
  });
});

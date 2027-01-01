# `@forkloom-vm/sdk` (TypeScript SDK)

Thin gRPC client for the Forkloom stateful sandbox runtime, for Node.js.

Design rules shared by both SDKs: [`sdk/README.md`](https://github.com/forkloom-vm/forkloom/blob/main/sdk/README.md).

## Quickstart

```bash
cd sdk/typescript
npm ci
npm run check-proto
npm run typecheck
npm test
```

```ts
import { readFileSync } from "node:fs";
import {
  DriverKind,
  FencedOutError,
  ForkloomClient,
  FrameDurability,
  WorldLostError,
  idempotencyKey,
} from "@forkloom-vm/sdk";

// Connects to $FORKLOOM_SOCKET or unix:///run/forkloom/agentd.sock
// and runs the mandatory SystemService.NegotiateVersion (api_major == 1) handshake.
const client = await ForkloomClient.connect({
  target: "unix:///run/forkloom/agentd.sock",
});

try {
  // 1. Stream a tar archive into an immutable Base Frame
  const base = await client.importTar({
    owner: "alice",
    tarData: readFileSync("repo.tar"),
    durability: FrameDurability.DURABLE,
    timelineName: "main",
    idempotencyKey: idempotencyKey("alice"),
  });

  // 2. Spawn a World and stream Exec output chunks + terminal ExecResult
  const { world } = await client.createWorld({
    owner: "alice",
    baseFrameId: base.frame.frameId,
    driver: DriverKind.NAMESPACE,
    idempotencyKey: idempotencyKey("alice"),
  });
  const token = world.fencingToken;

  try {
    for await (const ev of client.exec({
      worldId: world.worldId,
      owner: "alice",
      fencingToken: token,
      argv: ["npm", "test"],
      cwd: "/workspace",
      idempotencyKey: idempotencyKey("alice"),
    })) {
      if (ev.kind === "chunk") {
        process.stdout.write(ev.chunk.data);
      } else {
        console.log("exitCode:", ev.result.exitCode);
      }
    }
  } catch (err) {
    if (err instanceof WorldLostError || err instanceof FencedOutError) {
      console.error(`structured error: ${err.errorCode} resource=${err.resourceId}`);
    } else {
      throw err;
    }
  }

  // 3. Checkpoint and export a validated unified diff patch
  const ckpt = await client.checkpoint({
    worldId: world.worldId,
    owner: "alice",
    fencingToken: token,
    timelineName: "main",
    expectedOldTimelineHead: base.frame.frameId,
    performSyncfs: true,
    idempotencyKey: idempotencyKey("alice"),
  });
  const patch = await client.exportPatch({
    targetFrameId: ckpt.frame.frameId,
    baseFrameId: base.frame.frameId,
    owner: "alice",
  });
  console.log(Buffer.from(patch.unifiedDiff).toString("utf8"));
  await client.destroyWorld({ worldId: world.worldId, owner: "alice", fencingToken: token });
} finally {
  client.close();
}
```

## Starting from a container image

`importOci` takes a tar of an OCI image layout, such as
`skopeo copy docker://python:3.12-slim oci-archive:python.tar`. The response carries the image
config. Forkloom does not apply it: build your Exec argv and env from it. Exec runs as root,
whatever `user` says.

```ts
const image = await client.importOci({
  owner: "alice",
  archive: readFileSync("python.tar"),
  timelineName: "images",
});
const argv = [...image.imageConfig.entrypoint, ...image.imageConfig.cmd];
```

agentd needs `--backend production` and, for images without the agent inside,
`--guest-agent-host-bin /path/to/aos-guest`.
On the production backend, agentd must also run as root on x86_64 with cgroup v2
and needs `aos-unpack` next to it (or `--unpack-worker-bin`); otherwise
`ImportTar` and `ImportOci` fail with `FAILED_PRECONDITION`.

## Files of a world

```typescript
const at = { worldId: world.worldId, owner: "alice", path: "/workspace/data.bin" };
await client.writeFile({ ...at, fencingToken: world.fencingToken, data, createParents: true });
const back = await client.readFile(at);
const entries = await client.listDirectory({ ...at, path: "/workspace" });
await client.unpackTar({
  worldId: world.worldId,
  owner: "alice",
  fencingToken: world.fencingToken,
  directory: "/workspace",
  tarData: createReadStream("repo.tar"),
});
```

These need `apiMinor` 11 and nothing in the image: neither a shell nor `tar`. Data can be a
`Uint8Array` or an iterable of them, such as a read stream, up to 256 MiB unless agentd is told
otherwise. A written file takes the place of the old one at once, or not at all; a tar that fails
halfway leaves what was unpacked before. A tar must not be compressed, and owners, devices and setuid
bits in it are ignored.

Anything in the world may change a file while it is read. `readFile` starts again if it notices, up
to three times, but cannot notice everything: stop what writes the file first, or take a checkpoint.
`maxBytes` (64 MiB) and `maxEntries` (100,000) are there because the world decides how much it sends.
A path in `/proc` is refused; use Exec.

## What changed in a directory

`exportChanges` returns what differs between two frames, with exact contents, so that it can be
applied elsewhere. `exportPatch` is for people to read.

```ts
const { changes, leftOut } = await client.exportChanges({
  targetFrameId: ckpt.frame.frameId,
  baseFrameId: base.frame.frameId,
  owner: "alice",
  directory: "/workspace/repo",
  exclude: [".git", "node_modules", "/build/out"],
});
for (const c of changes) console.log(c.kind, c.path, c.contents.length);
console.log("not looked at:", leftOut);
```

It needs `apiMinor` 12 and frames with `diskClean`. A name in `exclude` is left out at any depth, a
path that begins with `/` only there, relative to `directory`. A name like `build` may well be
source code somewhere: use a path for that. Nobody has looked at what was left out, and what is in
`leftOut` or matched no rule (`leftOutByRule`) is for you to check.

It is everything or nothing. The call fails with `UnsafePatchError` if a change could do harm
elsewhere: a changed file in `.git`, a new symlink that is absolute, leads out of the directory or to
something that was left out, a name that Windows does not have. So it does if there is a socket, a
FIFO or a device, changed or not. The error names the path; exclude it, or fix it in the world. Contents may be 64 MiB in all.

To apply the changes to a copy of the directory as it is in the base frame, go through them in order
and never follow a symlink:

1. `DELETE`: remove the file or symlink, and then every directory above it that is empty now, up to
   the copy itself, which stays.
2. `ADD`, `MODIFY`: make the directories above it. Remove the file or symlink that is there. Remove
   a directory that is there if it holds nothing but directories; if it holds anything else, that is
   something that was left out: stop. Then write the contents into a new file, executable or not as
   the change says, or make the symlink.

## Disk space

`getPoolStatus()` says how much space there is; while `acceptsWorlds` is false, new worlds and
imports fail with `RESOURCE_EXHAUSTED`. If the pool of agentd is on XFS or ext4,
`createWorld({ ..., diskLimitBytes: 2n << 30n })` limits what one world can write: from 16 MiB up to
the limit that agentd has for every world. A world that has reached its limit sees `ENOSPC` (`EDQUOT`
on ext4). Both need `apiMinor` 10.

On such a pool every checkpoint of a checkpoint adds a layer to the frame. The first world created
from a frame with 64 layers waits until they are merged into one, which can take minutes.

## Firecracker worlds

A Firecracker world is a microVM that boots from a block Frame: a sealed ext4 disk image.
`materializeBlock` builds one from a tree Frame, such as one from `importTar` or `importOci`;
the new Frame's parent is that tree Frame. The world gets its own copy of the image, and Exec
runs in the guest through the same calls as in a namespace world.

```ts
const block = await client.materializeBlock({
  owner: "alice",
  frameId: image.frame.frameId,
  diskSizeMib: 2048,
});
const { world } = await client.createWorld({
  owner: "alice",
  baseFrameId: block.frame.frameId,
  driver: DriverKind.FIRECRACKER,
});
const res = await client.execCollect({
  worldId: world.worldId,
  owner: "alice",
  fencingToken: world.fencingToken,
  argv: ["uname", "-r"],
});
await client.destroyWorld({ worldId: world.worldId, owner: "alice", fencingToken: world.fencingToken });
```

`diskSizeMib` is the size of the sparse image; 0 lets agentd choose (8192).

`createWorld` with a tree Frame and the Firecracker driver, or a block Frame and the namespace
driver, fails with `FAILED_PRECONDITION`.

`exportPatch` compares two block Frames (a Firecracker Checkpoint against the image it was
created from, for example) in a short-lived Inspector VM, and returns the same kind of
validated patch as for tree Frames. Both Frames need one owner and `diskClean`
(`checkpoint({ ..., performSyncfs: true })`); a tree Frame against a block Frame fails with
`FAILED_PRECONDITION` and error code `INVALID_ARGUMENT`. agentd offers it only when started
with `--fc-inspector-initrd` (and its `--fc-inspector-initrd-sha256`); otherwise it fails with
`UNIMPLEMENTED` and `DRIVER_UNAVAILABLE`. At most `--max-concurrent-inspections` (2) run at
once; more fail with `RESOURCE_EXHAUSTED`.

A world has no network unless its request asks for it. `egress` lists
HTTPS upstreams the world may use, each with an optional credential that agentd's operator
configured (`--gateway-config`). The world never sees the credential. Inside the world the upstream is the first part of the path:

```ts
const { world } = await client.createWorld({
  owner: "alice",
  baseFrameId: block.frame.frameId,
  driver: DriverKind.FIRECRACKER,
  egress: [{ host: "api.openai.com", pathPrefix: "/v1", methods: ["POST"], credential: "openai" }],
});
// In the world: OPENAI_BASE_URL=http://127.0.0.1:19080/api.openai.com/v1
```

Routes are not part of a Checkpoint: a world created from one has only what its own request
lists. A Checkpoint of a Firecracker world cuts requests in progress. `world.egressState` turns to
`EgressState.FAILED` when the gateway is lost; the world runs on without egress. This needs a
daemon with `apiMinor` 6 or later, and for namespace worlds one of v0.3 or later.

Tools that open their own TLS connections (`pip`, `npm`, `git` over HTTPS) need `tlsRoutes`: the
names, each with a port (443 by default), that the world may connect to. **The world can send
anything it has to a host allowed this way**; the gateway sees only the name.

```ts
await client.createWorld({
  owner: "alice",
  baseFrameId: image.frame.frameId,
  tlsRoutes: [{ host: "pypi.org" }, { host: "files.pythonhosted.org" }],
});
```

Each name that a download is redirected to needs a route. With `apiMinor` 9 or later one route can
be for all names below another: `{ host: "*.hf.co" }`, which leads to public addresses only.
Domains that shared platforms hand out to anybody (`*.github.io`, `*.cloudfront.net`, ...) are
refused.

For SSH, databases and HTTP without TLS a namespace world can have up to 16 `tcpRoutes`, which need
`apiMinor` 9: `{ host: "db.corp.example", port: 5432 }`. What the world logs in with is in the world,
so use accounts that may do no more than the job needs. A name is either in `tlsRoutes` or in
`tcpRoutes`.

There is no QUIC or other UDP, no connection to a bare IP address, and no Encrypted Client Hello.
Firecracker worlds need an agentd that was started with `--fc-net` (otherwise `UNIMPLEMENTED` and
`DRIVER_UNAVAILABLE`), namespace worlds one of v0.3 or later. Through an owner's own socket only
names that agentd's operator listed for the owner are accepted.

Every Firecracker world gets the vCPUs and memory set by agentd's `--fc-vcpus` and
`--fc-mem-mib`. agentd enables the driver only when it runs as root on x86_64 with cgroup v2
and `/dev/kvm`, finds Firecracker and jailer v1.18.0 next to it (or `--firecracker-bin`,
`--jailer-bin`), and is given the guest kernel and initramfs with their SHA-256 digests
(`--guest-kernel`, `--guest-kernel-sha256`, `--guest-initrd`, `--guest-initrd-sha256`).
`MaterializeBlock` needs a static `mke2fs` and its digest (`--mkfs-ext4-bin`,
`--mkfs-ext4-sha256`). Without the driver, `createWorld` with it fails with
`DRIVER_UNAVAILABLE`; when it is on, `"firecracker"` is in `client.serverInfo.enabledDrivers`.

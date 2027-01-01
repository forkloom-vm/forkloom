# `forkloom-vm` (Python SDK)

Thin gRPC client for the Forkloom stateful sandbox runtime.

Design rules shared by both SDKs: [`sdk/README.md`](https://github.com/forkloom-vm/forkloom/blob/main/sdk/README.md).

## Quickstart

```bash
cd sdk/python
pip install -e ".[dev]"
python scripts/gen_proto.py --check
pytest
```

```python
from forkloom_vm import (
    DriverKind,
    FencedOutError,
    ForkloomClient,
    FrameDurability,
    WorldLostError,
    idempotency_key,
)

# Connects to $FORKLOOM_SOCKET or unix:///run/forkloom/agentd.sock
# and runs the mandatory SystemService.NegotiateVersion (api_major == 1) handshake.
with ForkloomClient.connect("unix:///run/forkloom/agentd.sock") as client:
    # 1. Stream a tar archive into an immutable Base Frame
    with open("repo.tar", "rb") as fh:
        base = client.import_tar(
            "alice",
            fh,
            durability=FrameDurability.FRAME_DURABILITY_DURABLE,
            timeline_name="main",
            idempotency_key=idempotency_key("alice"),
        )

    # 2. Spawn a stateful sandbox World and run a streaming command
    world = client.create_world(
        "alice",
        base.frame.frame_id,
        driver=DriverKind.DRIVER_KIND_NAMESPACE,
        idempotency_key=idempotency_key("alice"),
    ).world
    token = world.fencing_token

    try:
        result = client.exec_collect(
            world.world_id,
            "alice",
            token,
            ["pytest", "-q"],
            cwd="/workspace",
            idempotency_key=idempotency_key("alice"),
            on_chunk=lambda c: print(c.data.decode("utf-8", errors="replace"), end=""),
        )
        print("exit_code:", result.exit_code)
    except (WorldLostError, FencedOutError) as err:
        print(f"structured error: {err.error_code} resource={err.resource_id}")

    # 3. Checkpoint and export a validated unified diff patch
    ckpt = client.checkpoint(
        world.world_id,
        "alice",
        token,
        timeline_name="main",
        expected_old_timeline_head=base.frame.frame_id,
        perform_syncfs=True,
        idempotency_key=idempotency_key("alice"),
    )
    patch = client.export_patch(ckpt.frame.frame_id, "alice", base_frame_id=base.frame.frame_id)
    print(patch.unified_diff.decode("utf-8"))
    client.destroy_world(world.world_id, "alice", token)
```

## Starting from a container image

`import_oci` takes a tar of an OCI image layout, such as
`skopeo copy docker://python:3.12-slim oci-archive:python.tar`. The response carries the image
config. Forkloom does not apply it: build your Exec argv and env from it. Exec runs as root,
whatever `user` says.

```python
with open("python.tar", "rb") as fh:
    image = client.import_oci("alice", fh, timeline_name="images")
argv = [*image.image_config.entrypoint, *image.image_config.cmd]
```

agentd needs `--backend production` and, for images without the agent inside,
`--guest-agent-host-bin /path/to/aos-guest`.
On the production backend, agentd must also run as root on x86_64 with cgroup v2
and needs `aos-unpack` next to it (or `--unpack-worker-bin`); otherwise
`ImportTar` and `ImportOci` fail with `FAILED_PRECONDITION`.

## Files of a world

```python
client.write_file(world.world_id, "alice", token, "/workspace/data.bin", data, create_parents=True)
data = client.read_file(world.world_id, "alice", "/workspace/data.bin")
for entry in client.list_directory(world.world_id, "alice", "/workspace"):
    print(entry.name, entry.size)
with open("repo.tar", "rb") as fh:
    client.unpack_tar(world.world_id, "alice", token, "/workspace", fh)
```

These need `api_minor` 11 and nothing in the image: neither a shell nor `tar`. Data can be bytes, a
file or an iterable, up to 256 MiB unless agentd is told otherwise. A written file takes the place of
the old one at once, or not at all; a tar that fails halfway leaves what was unpacked before. A tar
must not be compressed, and owners, devices and setuid bits in it are ignored.

Anything in the world may change a file while it is read. `read_file` starts again if it notices, up
to three times, but cannot notice everything: stop what writes the file first, or take a checkpoint.
`max_bytes` (64 MiB) and `max_entries` (100,000) are there because the world decides how much it
sends. A path in `/proc` is refused; use Exec.

## What changed in a directory

`export_changes` returns what differs between two frames, with exact contents, so that it can be
applied elsewhere. `export_patch` is for people to read.

```python
from forkloom_vm import ChangeKind

changes = client.export_changes(
    ckpt.frame.frame_id,
    "alice",
    base_frame_id=base.frame.frame_id,
    directory="/workspace/repo",
    exclude=[".git", "node_modules", "/build/out"],
)
for change in changes.changes:
    print(ChangeKind.Name(change.kind), change.path, len(change.contents))
print("not looked at:", changes.left_out)
```

It needs `api_minor` 12 and frames with `disk_clean`. A name in `exclude` is left out at any depth, a
path that begins with `/` only there, relative to `directory`. A name like `build` may well be
source code somewhere: use a path for that. Nobody has looked at what was left out, and what is in
`left_out` or matched no rule (`left_out_by_rule`) is for you to check.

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

`get_pool_status()` says how much space there is; while `accepts_worlds` is false, new worlds and
imports fail with `RESOURCE_EXHAUSTED`. If the pool of agentd is on XFS or ext4,
`create_world(..., disk_limit_bytes=2 << 30)` limits what one world can write: from 16 MiB up to the
limit that agentd has for every world. A world that has reached its limit sees `ENOSPC` (`EDQUOT` on
ext4). Both need `api_minor` 10.

On such a pool every checkpoint of a checkpoint adds a layer to the frame. The first world created
from a frame with 64 layers waits until they are merged into one, which can take minutes.

## Firecracker worlds

A Firecracker world is a microVM that boots from a block Frame: a sealed ext4 disk image.
`materialize_block` builds one from a tree Frame, such as one from `import_tar` or
`import_oci`; the new Frame's parent is that tree Frame. The world gets its own copy of the
image, and Exec runs in the guest through the same calls as in a namespace world.

```python
from forkloom_vm import DriverKind

block = client.materialize_block("alice", image.frame.frame_id, disk_size_mib=2048)
created = client.create_world(
    "alice", block.frame.frame_id, driver=DriverKind.DRIVER_KIND_FIRECRACKER
)
world = created.world
print(client.exec_collect(world.world_id, "alice", world.fencing_token, ["uname", "-r"]).stdout.head)
client.destroy_world(world.world_id, "alice", world.fencing_token)
```

`disk_size_mib` is the size of the sparse image; 0 lets agentd choose (8192).

`create_world` with a tree Frame and the Firecracker driver, or a block Frame and the namespace
driver, fails with `FAILED_PRECONDITION`.

`export_patch` compares two block Frames (a Firecracker Checkpoint against the image it was
created from, for example) in a short-lived Inspector VM, and returns the same kind of
validated patch as for tree Frames. Both Frames need one owner and `disk_clean`
(`checkpoint(..., perform_syncfs=True)`); a tree Frame against a block Frame fails with
`FAILED_PRECONDITION` and error code `INVALID_ARGUMENT`. agentd offers it only when started
with `--fc-inspector-initrd` (and its `--fc-inspector-initrd-sha256`); otherwise it fails with
`UNIMPLEMENTED` and `DRIVER_UNAVAILABLE`. At most `--max-concurrent-inspections` (2) run at
once; more fail with `RESOURCE_EXHAUSTED`.

A world has no network unless its request asks for it. `egress` lists
HTTPS upstreams the world may use, each with an optional credential that agentd's operator
configured (`--gateway-config`). The world never sees the credential. Inside the world the upstream is the first part of the path:

```python
from forkloom_vm import EgressRoute

created = client.create_world(
    "alice",
    block.frame.frame_id,
    driver=DriverKind.DRIVER_KIND_FIRECRACKER,
    egress=[EgressRoute(host="api.openai.com", path_prefix="/v1", methods=["POST"], credential="openai")],
)
# In the world: OPENAI_BASE_URL=http://127.0.0.1:19080/api.openai.com/v1
```

Routes are not part of a Checkpoint: a world created from one has only what its own request
lists. A Checkpoint of a Firecracker world cuts requests in progress. `world.egress_state` turns to
`EGRESS_STATE_FAILED` when the gateway is lost; the world runs on without egress. This needs a
daemon with `api_minor` 6 or later, and for namespace worlds one of v0.3 or later.

Tools that open their own TLS connections (`pip`, `npm`, `git` over HTTPS) need `tls_routes`: the
names, each with a port (443 by default), that the world may connect to. **The world can send
anything it has to a host allowed this way**; the gateway sees only the name.

```python
from forkloom_vm import TlsRoute

client.create_world(
    "alice",
    image.frame.frame_id,
    tls_routes=[TlsRoute(host="pypi.org"), TlsRoute(host="files.pythonhosted.org")],
)
```

Each name that a download is redirected to needs a route. With `api_minor` 9 or later one route can
be for all names below another: `TlsRoute(host="*.hf.co")`, which leads to public addresses only.
Domains that shared platforms hand out to anybody (`*.github.io`, `*.cloudfront.net`, ...) are
refused.

For SSH, databases and HTTP without TLS a namespace world can have up to 16 `tcp_routes`, which
need `api_minor` 9: `TcpRoute(host="db.corp.example", port=5432)`. What the world logs in with is in
the world, so use accounts that may do no more than the job needs. A name is either in `tls_routes`
or in `tcp_routes`.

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
`--mkfs-ext4-sha256`). Without the driver, `create_world` with it fails with
`DRIVER_UNAVAILABLE`; when it is on, `"firecracker"` is in `client.server_info.enabled_drivers`.

# Forkloom on Kubernetes

`agentd` runs as a DaemonSet on the nodes you choose. Each business namespace is an *owner*: its Pods get a socket of their own, through which they see and use only their own frames and worlds.

On Kubernetes there are `NAMESPACE` worlds only: they share the node's kernel, can connect to nothing but [the servers you allow](#let-worlds-use-the-network), and a checkpoint holds files, not running processes. `FIRECRACKER` worlds, `Volatile` checkpoints and `MaterializeBlock` are not available.

| File | What it is |
| :--- | :--- |
| `namespace.yaml` | The namespace of `agentd`, `forkloom-system` |
| `owners.yaml` | The list of owners |
| `egress.yaml` | The servers each owner's worlds may connect to, and the keys they may use there: none, until you list some |
| `daemonset.yaml` | `agentd` itself |
| `policy.yaml` | What Pods in an owner's namespace may ask for |
| `example-client.yaml` | An owner's namespace and a Pod in it |
| `50-forkloom.conf` | A systemd setting for every node |
| `build-image.sh`, `Dockerfile` | Build the image; none is published |

## What you need

- Kubernetes 1.30 or later, x86_64 nodes, containerd with the systemd cgroup driver. Tested with Kubernetes 1.30 (runc 1.2) and 1.37, as K3s. CRI-O should do with another path for `50-forkloom.conf`, which `daemonset.yaml` names too; it is not tested.
- On each node: cgroup v2 (`stat -fc %T /sys/fs/cgroup` says `cgroup2fs`), and a disk or partition for the pool, with Btrfs. A node without Btrfs in its kernel, or without a disk to spare, can have [a pool on XFS or ext4](#a-pool-without-btrfs).
- SELinux may be in enforcing mode, [with one more step on the node](#selinux) if the container runtime labels containers. Tested on Rocky Linux 9.
- Best nodes that do nothing else: `agentd` gives the memory it has been given to sandboxes, and the systemd setting changes a detail for other containers (see below).

### Systems it was tested on

All with `agentd` started directly; on Kubernetes those marked. The managed Kubernetes services of clouds, which use some of these systems, have not been tested.

| System | Linux | Pool on | Kubernetes |
| :--- | :--- | :--- | :--- |
| Ubuntu 24.04 | 6.8 | Btrfs, XFS | 1.30, 1.37 |
| Rocky Linux 9.9, SELinux enforcing | 5.14 | XFS (has no Btrfs) | 1.37 |
| TencentOS Server 4.6, SELinux enforcing | 6.6 | Btrfs, XFS | |
| Alibaba Cloud Linux 4 | 6.6 | Btrfs, XFS | |
| openEuler 24.03, switched to cgroup v2 | 6.6 | Btrfs, XFS | |
| Amazon Linux 2023 | 6.1 | Btrfs, XFS | |
| Ubuntu 22.04 | 5.15 | Btrfs only | |

- openEuler starts with cgroup v1. The kernel parameter `systemd.unified_cgroup_hierarchy=1` switches it.
- Alibaba Cloud Linux 3 does not work: its kernel has neither Btrfs nor what a pool on XFS needs.
- With the Linux 6.1 of Amazon Linux, `getfacl` in a world shows users and groups that an ACL names as 4294967295; on the disk they are right. An image whose root directory has such an ACL does not start from a pool on XFS or ext4 (`copy_root_attributes`).

## Prepare a node

As root on the node, with your disk instead of `/dev/DISK`. **`mkfs.btrfs` erases it.**

```bash
mkfs.btrfs /dev/DISK
mkdir -p /var/lib/forkloom/pool
echo "UUID=$(blkid -s UUID -o value /dev/DISK) /var/lib/forkloom/pool btrfs noatime,nofail 0 0" >> /etc/fstab
mount /var/lib/forkloom/pool
install -D -m 644 50-forkloom.conf /etc/systemd/system/cri-containerd-.scope.d/50-forkloom.conf
```

`/var/lib/forkloom/meta`, which `agentd` makes, must stay outside the pool, on ext4 or XFS: `df -T /var/lib/forkloom` on the node says what it will be on. If that is Btrfs, `agentd` does not start; mount an ext4 or XFS file system at `/var/lib/forkloom/meta`. Then, from anywhere:

```bash
kubectl label node NODE forkloom.dev/node=true
```

### SELinux

Only if `getenforce` on the node says `Enforcing` and its container runtime labels containers, as K3s does with `--selinux`. Without this the Pods of owners are not allowed to connect to `agentd` (`Permission denied`):

```bash
dnf install -y policycoreutils-python-utils      # has semanage
semanage fcontext -a -t container_file_t '/var/run/forkloom(/.*)?'      # means /run/forkloom
echo 'd /run/forkloom 0700 root root' > /etc/tmpfiles.d/forkloom.conf   # at each start of the node, with that label
systemd-tmpfiles --create /etc/tmpfiles.d/forkloom.conf
restorecon -R /run/forkloom
```

`agentd` runs as `spc_t`, which SELinux does not confine, and so do its worlds: what separates these from the node and from each other is the same as without SELinux.

### A pool without Btrfs

Red Hat Enterprise Linux and its relatives have no Btrfs, and many nodes have one disk only. There the pool can be on XFS, in a file on the system disk:

```bash
fallocate -l 50G /var/lib/forkloom/pool.img      # not a sparse file: the system disk could fill up below it
mkfs.xfs /var/lib/forkloom/pool.img
mkdir -p /var/lib/forkloom/pool
echo "/var/lib/forkloom/pool.img /var/lib/forkloom/pool xfs loop,prjquota,nofail 0 0" >> /etc/fstab
mount /var/lib/forkloom/pool
```

`prjquota` lets `agentd` limit how much each world writes; without it `agentd` does not start. The rest is as above: `50-forkloom.conf`, `/var/lib/forkloom/meta` outside the pool, the label. A disk or partition with XFS does as well. The kernel has to be able to use what images are made of in a world's user namespace (idmapped layers for overlayfs: in Linux since 5.19 and in the 5.14 of Rocky Linux 9, but not in the 5.15 of Ubuntu 22.04): `agentd` tries it out when it starts, and says so if not.

What is different there:

- **A checkpoint freezes the world until what it changed since its frame has been copied**, at most 60 seconds (`--checkpoint-freeze-max-seconds`). If that is not enough the checkpoint fails, and the world runs on. On XFS the contents of files are shared, not copied, so that the number of files counts; on ext4 their size does too. Write less into the world: `pip --no-cache-dir`, for example.
- Commands that arrive meanwhile wait, and run afterwards even if their client has gone. Connections of the world stay open, but whoever is at the other end may lose patience.
- Two worlds are copied at a time (`--max-concurrent-copies`), one of each owner; other checkpoints wait.
- `agentd` keeps 448 MiB more of the container's memory: 128 MiB for each of these copies, 128 MiB to merge layers, and 64 MiB to delete files.
- Frames are made of layers: one more for each checkpoint of a checkpoint, up to 64. The first world made of a frame with 64 has to wait until they are merged into one, which takes as long as copying everything in the frame, at most ten minutes, and needs the space for that. A client that gives up earlier can ask again: the merge goes on without it. Nobody else waits, except for another merge.
- Deleting a frame gives back only the space of layers that no other frame or world has, and a little later: a parent whose children are still there gives back nothing.
- ext4 has room for a fixed number of files, by default one for every 16 KiB, and needs `mkfs.ext4 -O quota,project -E quotatype=prjquota`. Ubuntu's cloud images cannot mount that (`No such process`) without the package `linux-modules-extra-$(uname -r)`. Prefer XFS.
- A pool stays what it is. To change to or from Btrfs, begin with an empty one, and an empty `/var/lib/forkloom/meta`.

### How much disk space

Every pool keeps a tenth free (`--pool-reserve-percent`): with less, there are no new worlds and imports, while checkpoints may use three quarters of that. `aos pool` shows how much is left. Frames stay until someone deletes them.

On XFS and ext4 a world can write 10 GiB (`--world-disk-max-mib`), or less if whoever makes it asks for less: `aos world create --disk-limit-mib 2048`, `disk_limit_bytes` in the SDKs. The files of its frame do not count, unless the world changes them. It can have one file for every 16 KiB of its limit. A world that has reached its limit gets `No space left on device`, on ext4 `Disk quota exceeded`; it can delete something and go on.

**The limits of all worlds together may be more than the pool has.** Then it can still get full, and no world can write until something is deleted. If that must not happen, make the pool larger than

    (2 x worlds x --world-disk-max-mib + everything in frames, and the largest one once more) / 0.9

Twice, because the files of worlds that have ended may still be there. When `agentd` starts again it does not know whose they were, so until they are deleted there can be more; the tenth that stays free is for that as well.

On Btrfs nothing limits a single world.

### Files that are uploaded to worlds

`aos world write` and `aos world unpack` (`write_file` and `unpack_tar` in the SDKs) take what `--max-import-mib` allows, 256 MiB by default. More than 512 KiB waits in the pool until the world has it, so an upload needs its size once more for a while, and is refused when the pool is down to its reserve. Each owner can have two such uploads at a time, all owners together 32.

### Taking changes out of a frame

`agentd` has few capabilities, so it cannot read files of an image that belong to another user and are private, or files that not even their owner may read. A Debian image has some below `/var`. `aos frame patch` always compares everything and fails there. `aos frame changes` (`export_changes` in the SDKs) fails, too, unless it is told which directory to compare or to leave them out:

```bash
aos frame changes FRAME --directory /workspace/repo --exclude .git --exclude node_modules
```

What worlds write into such a directory can be read, as long as its permissions let its owner read it. All owners together can have one comparison at a time; another is refused with `RESOURCE_EXHAUSTED` and can be tried again.

### Why the systemd setting

The kernel ends a process of a sandbox that uses more memory than it may, and nothing else. But recent versions of runc (seen with 1.6.0; the change is also in 1.4.4 and 1.5.2) with systemd 253 to 258 (Ubuntu 24.04 has 255) then have systemd stop the whole container: one sandbox would end `agentd` and every other sandbox on the node. This is [a known bug](https://github.com/opencontainers/cgroups/issues/112).

`OOMPolicy=continue` puts back what earlier versions of runc do. It holds for all containers of the node that start after the file was put there, and for those that already run from the next `systemctl daemon-reload` on. With earlier versions the file changes nothing, but an update of runc can bring the bug at any time, so no Pod of `agentd` starts on a node without the file. Whether it works shows here, on the node:

```bash
systemctl show 'cri-containerd-*.scope' -p Id -p OOMPolicy   # "continue" for agentd's container
```

What it means for the node's other containers: they are still killed as a whole when they use too much memory, until something runs `systemctl daemon-reload`, as package upgrades do. Containers that ran at that time lose only the process the kernel picks. That is so with earlier versions of runc, too; a recent one closes that gap, and the file opens it again.

## Install

```bash
./build-image.sh REGISTRY/forkloom-agentd:TAG && docker push REGISTRY/forkloom-agentd:TAG
# put that name into daemonset.yaml (twice) and example-client.yaml, and look at the memory in the former
kubectl apply -f namespace.yaml -f policy.yaml -f owners.yaml -f egress.yaml -f daemonset.yaml
kubectl -n forkloom-system exec ds/agentd -- aos version
```

### Memory

`agentd` keeps `--agentd-memory-reserve-mib` of the container's memory limit. The rest is given out: a world or an import starts only if its own limit still fits, and is refused with `RESOURCE_EXHAUSTED` otherwise. So no owner can use up what another one was promised.

    limit = reserve + worlds x --world-memory-max-mib + imports at the same time x --unpack-memory-max-mib
                    + worlds with egress (HTTP) routes x 384 MiB + other worlds with a network x 256 MiB
                    + 448 MiB if the pool is on XFS or ext4

Set `--max-worlds-per-owner` so that one owner cannot have everything, and leave room for imports. What a world has is free again when the world is gone, not when its processes are. On XFS and ext4 its files are deleted a little later. An owner can have as many such worlds as running ones; more of them keep their place until their files are gone.

The kernel has one limit for the memory of all TCP connections of the node, `net.ipv4.tcp_mem`: by default a little less than a tenth of the node's memory, counted in pages of 4 KiB. What a world's connections hold counts as the world's memory, but as part of this too, so a few worlds can bring a small node to that limit, also with connections inside themselves. Then every connection on the node may stall, not only theirs, and no setting of a container prevents it. On nodes for code that you do not trust, raise it with `sysctl` to more than all worlds together may have. `TCP: ... mem` in `/proc/net/sockstat` on the node says how much is in use.

If the kubelet has a `podPidsLimit`, it must be at least 512 (`--world-pids-max`) for each world and import, and 1024 for `agentd`.

## Add an owner

1. Create the namespace with the label `forkloom.dev/owner=true` before anyone may create Pods in it.
2. Add its name to `owners.yaml` and apply that. `agentd` makes the socket within about two minutes.
3. Mount the directory as `example-client.yaml` does. Set `FORKLOOM_OWNER` for `aos`; with an SDK, give the namespace's name as the owner, or none.

Frames and worlds are on one node and do not move. If more than one node has the label, keep each client on the node that has its frames.

A world ends when its lease does: ten minutes after it was made, or `lease_ttl_ms`, unless its client renews it with `RenewWorldLease`; running a command does not renew it, but a command that runs may finish first (`timeout_ms`, at most an hour). So the place of a world whose client is gone becomes free again, the sooner the shorter the lease.

## Let worlds use the network

A world has a network only if the request that makes it names servers. There are three kinds of routes, and a world can have all of them:

| | TLS routes | HTTP routes | TCP routes |
| :--- | :--- | :--- | :--- |
| For | Programs that make their own TLS connections: `pip`, `npm`, `git` | APIs that want a key which the world must not see, such as those of language models | All else that uses TCP: `ssh`, `git` over SSH, databases, HTTP without TLS |
| `aos world create` | `--allow-tls pypi.org` | `--egress-file routes.json` | `--allow-tcp db.corp.example:5432` |
| SDKs | `tls_routes` | `egress` | `tcp_routes` |
| What you can limit | The name | The name, methods and path | The name |
| The gateway, a process of `agentd`'s for each world, looks at | The name | The whole request and answer | Nothing |

An owner can only name what `egress.yaml` lists for it. For example, for `pip`, downloads from a model hub, a Git server and a database of your own, and a model:

```json
{
  "owners": {
    "team-a": {
      "upstreams": ["pypi.org:443", "files.pythonhosted.org:443", "huggingface.co:443", "*.hf.co:443",
                    "git.corp.example:443", "api.openai.com:443"],
      "tcp_upstreams": ["db.corp.example:5432"],
      "credentials": ["openai"]
    }
  },
  "private_upstreams": ["git.corp.example:443", "db.corp.example:5432"],
  "credentials": {
    "openai": {"kind": "bearer", "value": "sk-...", "host": "api.openai.com", "path_prefix": "/v1", "methods": ["GET", "POST"]}
  }
}
```

- `owners`: `upstreams` are names with their ports, for TLS and HTTP routes, and may have [wildcards](#wildcards). A name that a server redirects to needs its own entry, unless a wildcard covers it. `tcp_upstreams` are those for TCP routes, without wildcards and without names of platforms that many customers share: a server in one list is not allowed for the other's kinds. `credentials` are labels of keys below.
- `private_upstreams`: those of them that have private addresses (RFC 1918 or ULA). Without this, a name that leads to one is refused. **List only names that no owner can point elsewhere.** A Service in an owner's own namespace is not such a name: the owner can turn it into an `ExternalName` or give it endpoints of its own, and its worlds then reach, through `agentd`, any server in the cluster or in your network that uses this port. Listing the address of such a Service in `upstream_addresses` does not help: the owner still decides which endpoints are behind it.
- `upstream_addresses`: single addresses for a name whose addresses are refused even then, such as a cloud's own package mirror at a link-local address: `{"mirrors.cloud.example:443": ["169.254.0.3"]}`. Never list the address of a cloud's metadata service, which gives credentials to whoever asks: the best known ones are refused, but not every cloud's.
- `credentials`: a key and where it may go: `host`, and if you like `port` (443), `path_prefix` (`/`) and `methods` (all). `"kind": "bearer"` sends it as `Authorization: Bearer`, `"kind": "header"` in the `header` you name, such as `x-api-key`. 16 to 4096 characters.
- `extra_ca_file`: CA certificates that the gateway accepts in addition to the public ones, for the HTTP routes of all owners: whoever has such a CA can pose as any server there and gets the keys that are sent to it. Put them into the Secret as `ca.pem`, and here `/etc/forkloom-egress/..data/ca.pem`.

`kubectl apply -f egress.yaml` is all it takes; `agentd` need not restart. (With keys in it, keep the file out of Git, or have your secret manager make the Secret.) **A change is for new worlds only: to take a server or a key away from a world that runs, destroy the world.**

Before you allow something:

- **A server that is allowed can be sent anything.** Over a TLS route the connection is encrypted between the world and the server, and `agentd` sees only the name: whoever may use `github.com` may also upload to it. Any owner that may use a server through an HTTP route can choose a TLS route instead, without the key.
- **The connections come from `agentd`'s Pod.** The NetworkPolicies of an owner's namespace do not apply to its worlds. For one more limit put a NetworkPolicy on `forkloom-system`; it has to let `agentd` ask the cluster's DNS.
- All connections use TCP and go to names: no QUIC or other UDP, no bare addresses. In a world with TLS or TCP routes a program finds those servers by their names as usual; any other name does not exist.
- Over a TLS route the world checks the server's certificate itself. If it comes from a private CA, the image must trust that CA.
- `agentd` looks names up exactly as they are listed: search domains and names from `/etc/hosts` do not apply. A Service of the cluster is `NAME.NAMESPACE.svc.cluster.local`, and must be in `private_upstreams` too, with the caution given there.
- The worlds of one owner can have 64 connections being opened at the same time; more fail.
- `agentd` keeps an encrypted record of the connections in `/var/lib/forkloom/meta/audit`, at most 64 MiB for each world and only as long as the world exists. While less than 1 GiB is free there, there are no new connections.

### Keys that the world does not see

In the world, an HTTP route is a path at `http://127.0.0.1:19080`, which begins with the server's name. The gateway sends the request on with TLS, checks the certificate and adds the key:

```bash
echo '[{"host": "api.openai.com", "path_prefix": "/v1", "methods": ["GET", "POST"], "credential": "openai"}]' > routes.json
aos world create --base FRAME --egress-file routes.json
# and in the world:
export OPENAI_BASE_URL=http://127.0.0.1:19080/api.openai.com/v1 OPENAI_API_KEY=unused
```

- The key is in none of the world's files, processes and checkpoints. But **the world can use it** for whatever `methods` and `path_prefix` allow: keep them narrow, and set a spending limit where the key comes from.
- Worlds here share the node's kernel. Whoever breaks out through a bug in it has the node, and with it the keys of all owners. A `FIRECRACKER` world, outside Kubernetes, puts a virtual machine in between.
- It is not an `HTTP_PROXY`: clients need the address above. The gateway does not follow redirects. Requests may have 4 MiB and answers 16 MiB, so downloads are for TLS routes.

### TCP routes

In the world, the name of such a server leads to an address that only this name has, so programs need no settings: `ssh git@git.corp.example`, `psql -h db.corp.example`. A world can have 16 of these routes, each for one name and one port. A name cannot have both TLS and TCP routes: if it needs both, make them all TCP routes.

- **What the world logs in with is in the world.** Forkloom cannot keep a database password or an SSH key from it as it does with keys for HTTP routes. Use accounts that may do no more than the job needs.
- The world itself has to check that it talks to the right server: by the SSH host key, or the certificate of the database. Without TLS nobody does, and whoever is on the way can read and change everything.
- A server can be the way to others: whoever may log in to a jump host reaches all that it reaches. List such a server only for an owner that may use all of that.

### Wildcards

`*.hf.co:443` in `upstreams` stands for all names below `hf.co`, at any depth, but not for `hf.co` itself. A world can then use exact names, or a TLS route with the same wildcard or a narrower one: `--allow-tls '*.hf.co'`.

- **A wildcard trusts everyone who can get a name there.** Never use one for the domain of an object store or a hosting platform, where that is every customer: the best known are refused, but not those of every cloud.
- It is for public addresses only. What `private_upstreams` or `upstream_addresses` lists must be named exactly, in `upstreams` and in the world's route.
- **Behind a proxy `agentd` does not see addresses**, so there a wildcard also leads to servers inside your network, if they have names it covers and the proxy goes there. Use none for domains that have names inside.
- There are none below `local`, `internal`, `localhost` and `arpa`, and none in HTTP routes, credentials, TCP routes and `tcp_upstreams`.

### Behind a company proxy

If nodes reach the outside only through an HTTP proxy, name it in the same file:

```json
{
  "proxy": {"address": "proxy.corp.example:3128", "username": "forkloom", "password": "..."}
}
```

- `agentd` asks it for every connection, of all kinds of routes, with `CONNECT`. Many proxies allow that only to port 443, which rules out most TCP routes. `address` is a full name or an address, `[fd00::1]:3128` for IPv6; leave out `username` and `password` if it wants none: they go to the proxy unencrypted, as is usual. Environment variables such as `HTTPS_PROXY` have no effect.
- **What `private_upstreams` or `upstream_addresses` lists is always connected to directly.** Everything else goes through the proxy, and there `agentd` neither looks up names nor checks addresses: **the proxy itself must refuse to connect to addresses inside your network**, and to cloud metadata services.
- If the proxy is a Service of the cluster, it must be in a namespace that only cluster administrators control. Whoever can change the Service or what is behind it gets the proxy's password, and sees and redirects every connection.
- A proxy that decrypts connections works if its CA is trusted: in the image for TLS routes, in `extra_ca_file` for HTTP routes. It then sees the keys, too.

## Update

```bash
kubectl apply -f daemonset.yaml     # changes nothing yet
kubectl -n forkloom-system delete pod -l app.kubernetes.io/name=forkloom-agentd --field-selector spec.nodeName=NODE
```

**All worlds on that node end.** Frames stay. Clients keep their mount, find the new socket in it, and start new worlds from their frames. The same goes for a reboot of the node. Once a version has upgraded the metadata, do not go back to an earlier one.

## Who can do what

- Whoever can create Pods in an owner's namespace, or exec into them, is that owner.
- `agentd` is as powerful as root on its node. Only cluster administrators may create or exec into Pods in `forkloom-system`, change its ConfigMap, or read or change its Secrets, which hold the keys of all owners.
- `policy.yaml` holds for namespaces with the label `forkloom.dev/owner=true`. Whoever can change the labels of namespaces can switch it off: give no one but cluster administrators `update` or `patch` on `namespaces`.
- **All other namespaces must enforce the Baseline Pod Security Standard or a stricter one.** A Pod that may mount any `hostPath` can mount any owner's directory.
- The policy looks at Pods, not at volumes behind a claim. A PersistentVolume of type `hostPath` or `local` reaches the node as well; only cluster administrators may create PersistentVolumes.
- An owner's namespace cannot enforce Baseline because of its `hostPath`. The policy stands in for it: apart from that one `hostPath`, it refuses what Baseline refuses in volumes, privileges, capabilities (it allows none to be added), host namespaces, host ports, `procMount`, sysctls (only those that Baseline allows in every version since 1.30, so fewer than a newer one does) and SELinux options (`level` is free, as in Baseline). Windows Pods with `hostProcess` are refused because they need `hostNetwork`; that is not tested. It does not cover seccomp and AppArmor options, or the `host` of probes and lifecycle hooks, which Baseline refuses since Kubernetes 1.34.

## When something is wrong

| What you see | Why |
| :--- | :--- |
| `agentd` Pod waits, `FailedMount ... oom-policy` | The node lacks `50-forkloom.conf` |
| `agentd` Pod waits, `FailedMount ... pool` | The node lacks `/var/lib/forkloom/pool` |
| `agentd` ends with `has to be on Btrfs, XFS or ext4`, `autodefrag` or `qgroups` in the message | The pool is on another file system, or a Btrfs pool has one of these |
| `agentd` ends with `--allow-unlimited-disk accepts it for a trial` | The pool on XFS or ext4 is mounted without `prjquota`, or Linux is older than 5.14: [see above](#a-pool-without-btrfs) |
| `the pool is full` | Less is free than [the pool keeps](#how-much-disk-space): delete frames or worlds, or make it larger |
| In a world, `No space left on device` or `Disk quota exceeded` | The world has reached its limit, or the pool is full: `aos pool` |
| `merging them into one took longer than` | A frame with 64 layers on XFS or ext4: [see above](#a-pool-without-btrfs) |
| `agentd` ends with `worlds cannot run on the file system of ...` | The kernel is too old for a pool without Btrfs |
| `agentd` ends with `... use an empty directory` | The pool was made on another kind of file system |
| `copying what this world changed took longer than` | A checkpoint on XFS or ext4: [see above](#a-pool-without-btrfs) |
| `agentd` ends with `... are on the same filesystem` | `/var/lib/forkloom/meta` is on Btrfs, or the pool is not mounted |
| A client gets `Permission denied` from the socket | The node labels containers for SELinux: [one more step](#selinux) |
| Client Pod waits, `FailedMount ... /run/forkloom/owners/...` | The namespace is not in `owners.yaml`, or `agentd` does not run on this node |
| `OWNER_MISMATCH` | The request names another owner; for `aos` set `FORKLOOM_OWNER` |
| `no memory for another world or import` | All memory is given out |
| `... cannot be read here` | [`agentd` may not read this file of the frame](#taking-changes-out-of-a-frame) |
| `... is not allowed for this owner` | `egress.yaml` does not list this name with this port in the owner's `upstreams`; a wildcard there is not for names in `private_upstreams` or `upstream_addresses`, nor for those of shared platforms |
| `... is not allowed for this owner over plain TCP` | The same for `tcp_upstreams` |
| `the administrator's egress configuration is not valid` | There is no Secret `forkloom-egress`, or a mistake in it; `agentd`'s log says which |
| In a world, a name that is allowed does not connect, or the connection ends at once | Its address is private and not in `private_upstreams`, or only a wildcard allows it, or `agentd`'s Pod cannot reach it, or the proxy refuses |
| In a world, `502` with `the proxy did not connect to the upstream` | The proxy refuses the server, its port, or the `username` and `password` |
| `no credential "..." for this target` | There is no such label, it is not in the owner's `credentials`, or the route allows more than the credential |
| In a world, `certificate verify failed` | The image does not trust the CA of the server |
| `owner "..." has N worlds, running or still being deleted` | `--max-worlds-per-owner` |
| `agentd` ran before and its last state says `OOMKilled` with exit code 0 | containerd says so once any sandbox has met its limit. If that also ended `agentd`, `50-forkloom.conf` has no effect: see the check above |

# Forkloom on Kubernetes

`agentd` runs as a DaemonSet on the nodes you choose. Each business namespace is an *owner*: its Pods get a socket of their own, through which they see and use only their own frames and worlds.

On Kubernetes there are `NAMESPACE` worlds only: they share the node's kernel, have no network, and a checkpoint holds files, not running processes. `FIRECRACKER` worlds, `Volatile` checkpoints and `MaterializeBlock` are not available.

| File | What it is |
| :--- | :--- |
| `namespace.yaml` | The namespace of `agentd`, `forkloom-system` |
| `owners.yaml` | The list of owners |
| `daemonset.yaml` | `agentd` itself |
| `policy.yaml` | What Pods in an owner's namespace may ask for |
| `example-client.yaml` | An owner's namespace and a Pod in it |
| `50-forkloom.conf` | A systemd setting for every node |
| `build-image.sh`, `Dockerfile` | Build the image; none is published |

## What you need

- Kubernetes 1.30 or later, x86_64 nodes, containerd with the systemd cgroup driver. Tested with Kubernetes 1.30 (runc 1.2) and 1.37 on Ubuntu 24.04 (Linux 6.8), as K3s. CRI-O should do with another path for `50-forkloom.conf`, which `daemonset.yaml` names too; it is not tested.
- On each node: cgroup v2 (`stat -fc %T /sys/fs/cgroup` says `cgroup2fs`), Btrfs in the kernel, and a disk or partition for the pool.
- SELinux in enforcing mode is not tested.
- Best nodes that do nothing else: `agentd` gives the memory it has been given to sandboxes, and the systemd setting changes a detail for other containers (see below).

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
kubectl apply -f namespace.yaml -f policy.yaml -f owners.yaml -f daemonset.yaml
kubectl -n forkloom-system exec ds/agentd -- aos version
```

### Memory

`agentd` keeps `--agentd-memory-reserve-mib` of the container's memory limit. The rest is given out in whole places: a world or an import starts only if its own limit still fits, and is refused with `RESOURCE_EXHAUSTED` otherwise. So no owner can use up what another one was promised.

    places = (limit - reserve) / --world-memory-max-mib

Set `--max-worlds-per-owner` so that one owner cannot have all places, and leave places for imports. A world's place is free again when the world is gone, not when its processes are.

If the kubelet has a `podPidsLimit`, it must be at least 512 (`--world-pids-max`) for each place, and 1024 for `agentd`.

## Add an owner

1. Create the namespace with the label `forkloom.dev/owner=true` before anyone may create Pods in it.
2. Add its name to `owners.yaml` and apply that. `agentd` makes the socket within about two minutes.
3. Mount the directory as `example-client.yaml` does. Set `FORKLOOM_OWNER` for `aos`; with an SDK, give the namespace's name as the owner, or none.

Frames and worlds are on one node and do not move. If more than one node has the label, keep each client on the node that has its frames.

A world ends when its lease does: ten minutes after it was made, or `lease_ttl_ms`, unless its client renews it with `RenewWorldLease`; running a command does not renew it, but a command that runs may finish first (`timeout_ms`, at most an hour). So the place of a world whose client is gone becomes free again, the sooner the shorter the lease.

## Update

```bash
kubectl apply -f daemonset.yaml     # changes nothing yet
kubectl -n forkloom-system delete pod -l app.kubernetes.io/name=forkloom-agentd --field-selector spec.nodeName=NODE
```

**All worlds on that node end.** Frames stay. Clients keep their mount, find the new socket in it, and start new worlds from their frames. The same goes for a reboot of the node. Once a version has upgraded the metadata, do not go back to an earlier one.

## Who can do what

- Whoever can create Pods in an owner's namespace, or exec into them, is that owner.
- `agentd` is as powerful as root on its node. Only cluster administrators may create or exec into Pods in `forkloom-system`, or change its ConfigMap.
- `policy.yaml` holds for namespaces with the label `forkloom.dev/owner=true`. Whoever can change the labels of namespaces can switch it off: give no one but cluster administrators `update` or `patch` on `namespaces`.
- **All other namespaces must enforce the Baseline Pod Security Standard or a stricter one.** A Pod that may mount any `hostPath` can mount any owner's directory.
- The policy looks at Pods, not at volumes behind a claim. A PersistentVolume of type `hostPath` or `local` reaches the node as well; only cluster administrators may create PersistentVolumes.
- An owner's namespace cannot enforce Baseline because of its `hostPath`. The policy stands in for it: apart from that one `hostPath`, it refuses what Baseline refuses in volumes, privileges, capabilities (it allows none to be added), host namespaces, host ports, `procMount`, sysctls and SELinux options. It does not cover seccomp and AppArmor options, or the `host` of probes and lifecycle hooks, which Baseline refuses since Kubernetes 1.34.

## When something is wrong

| What you see | Why |
| :--- | :--- |
| `agentd` Pod waits, `FailedMount ... oom-policy` | The node lacks `50-forkloom.conf` |
| `agentd` Pod waits, `FailedMount ... pool` | The node lacks `/var/lib/forkloom/pool` |
| `agentd` ends with a message about Btrfs | The pool is not mounted, or has quotas or `autodefrag` |
| `agentd` ends with `... are on the same filesystem` | `/var/lib/forkloom/meta` is on Btrfs |
| Client Pod waits, `FailedMount ... /run/forkloom/owners/...` | The namespace is not in `owners.yaml`, or `agentd` does not run on this node |
| `OWNER_MISMATCH` | The request names another owner; for `aos` set `FORKLOOM_OWNER` |
| `no memory for another world or import` | All places are taken |
| `owner "..." has N running worlds` | `--max-worlds-per-owner` |
| `agentd` ran before and its last state says `OOMKilled` with exit code 0 | containerd says so once any sandbox has met its limit. If that also ended `agentd`, `50-forkloom.conf` has no effect: see the check above |

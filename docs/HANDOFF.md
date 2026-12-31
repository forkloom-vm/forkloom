# 跨设备研发交接与进度基线（Handoff & Progress State）

> **最新同步状态**：当前版本 **`v0.2.0`**（Rust crate `0.2.0-alpha.0`，Python `forkloom-vm` `0.2.0a0`，TypeScript `@forkloom-vm/sdk` `0.2.0-alpha.0`；接口版本 `api_minor = 6`）。`v0.2.0` 首次发布 Firecracker World，包含 Phase 2 的 S1–S5：块镜像物化与冷启动（第二节第 9 项）、Durable 快照与恢复（第 10 项）、Volatile 快照与恢复（第 11 项）、Inspector VM 与盘帧的 `ExportPatch`（第 12 项）、经 `vsock` 的 L1 出网网关（第 13 项）。**它不是 `v0.5` 里程碑**：tap 网卡、`nftables` 与白名单 DNS（L3）、预取器与裸金属校准尚未完成。**从 `v0.1.2` 升级的注意事项**：生产后端每台主机只能运行一个 `agentd`（`--host-lock`）；上次运行留下的 cgroup 在 `--stale-kill-timeout-secs` 内清不空时，`agentd` 拒绝启动；生产后端不再创建 `--tmpfs-dir`，由运维挂载，未通过校验时只禁用 Volatile 快照；树帧的 `ExportPatch` 要求两帧属于同一属主，并对条目数、路径字节与符号链接展开设了上限（第 12 项末尾）；Firecracker World 另需固定摘要的客体内核、initramfs、`mke2fs` 与 Firecracker/jailer v1.18.0（第 9 项）。**请勿再使用 `v0.1.0`**，它有已知的隔离与控制面问题，包括 P0，`v0.1.1` 起已修复（第二节第 7 项）。各批代码经外部评审通过后合入，并在 WSL2（`wsl -d Forkloom-Dev`，Ubuntu 24.04，Linux `6.18.58.1-WSL2`）完成实机验证。`main` 上在 `v0.2.0` 之后增加了九项，均未发布：L3 网络（`--fc-net` 与按域名放行 TLS，第二节第 14 项）、每个属主一个套接字（第 15 项，`api_minor = 8`，**元数据升为版本 2，不能降级**）、在 Kubernetes 上部署（第 16 项，只支持 Namespace World）、Namespace World 的 TLS 路由（第 17 项）、它的 HTTP 路由与出网代理（第 18 项）、裸 TCP 与通配域名（第 19 项，`api_minor = 9`）、没有 Btrfs 的存储池与磁盘限额（第 20 项，`api_minor = 10`）、文件进出运行中的 World（第 21 项，`api_minor = 11`）、可以应用的改动导出（第 22 项，`api_minor = 12`）；里程碑仍是 **Phase 2 — Firecracker Live Hot-Fork Engine（`v0.5`）**，设计取舍见 `ARCHITECTURE_V2.md` 第九节。

---

## 一、在新电脑上一键恢复研发环境（Linux 裸金属或 Windows + WSL2）

### 1. 克隆组织仓库（切记克隆在原生 Linux 文件系统，严禁放在 `/mnt/c`）
```bash
mkdir -p ~/work/forkloom-vm && cd ~/work/forkloom-vm
git clone git@github.com:forkloom-vm/.github.git dot-github
git clone git@github.com:forkloom-vm/forkloom.git forkloom
```

### 2. 安装系统与虚拟化依赖（Ubuntu 22.04 / 24.04）
```bash
sudo apt-get update && sudo apt-get install -y \
  btrfs-progs xfsprogs e2fsprogs protobuf-compiler clang pkg-config \
  libssl-dev iproute2 nftables conntrack jq unzip musl-tools curl build-essential \
  busybox-static python3-venv skopeo
sudo modprobe btrfs
sudo usermod -aG kvm,disk $USER
# 安装 Rust 稳定版与 musl 静态目标
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
~/.cargo/bin/rustup target add x86_64-unknown-linux-musl
# Firecracker 与 jailer v1.18.0：官方 release 包（核对 SHA-256），放到 /opt/firecracker-v1.18.0/ 或与 agentd 同目录。
# 只用上游仍在支持期内的版本，v1.10 已停止支持（见第二节第 9 项"运维要求"）
```

### 3. 构建 `aos-guest` 并准备实机测试 rootfs（root 执行）
实机测试读取仓库外的 `/var/lib/forkloom/guest-image/`，**缺失时会打印 `skipping` 并计为通过**；切换到改动了 `aos-guest` 的提交后，须重新执行末尾的构建与复制。
```bash
cd ~/work/forkloom-vm/forkloom
G=/var/lib/forkloom/guest-image; R=$G/rootfs-stage
mkdir -p $G/out $R/{bin,dev,etc,lib,lib64,proc,root,run,sbin,sys,tmp,usr/bin,usr/sbin,var/tmp}
chmod 1777 $R/tmp
cp "$(command -v busybox)" $R/bin/busybox
for app in $($R/bin/busybox --list); do [ "$app" = busybox ] || ln -sf busybox "$R/bin/$app"; done
cp -L "$(command -v ip)" "$(command -v ss)" $R/usr/bin/
for lib in $(ldd "$(command -v ip)" "$(command -v ss)" | grep -oE '/[^ ]+\.so[^ ]*' | sort -u); do
  case "$lib" in */ld-linux*) d=$R/lib64 ;; *) d=$R/lib/x86_64-linux-gnu ;; esac
  mkdir -p $d && cp -L "$lib" $d/
done
ln -sfn /sbin/init $R/usr/bin/aos-guest
echo 'root:x:0:0:root:/root:/bin/sh' > $R/etc/passwd
echo 'root:x:0:' > $R/etc/group
echo forkloom-guest > $R/etc/hostname
printf '127.0.0.1 localhost\n::1 localhost\n' > $R/etc/hosts
cargo build -p aos-guest --locked --release --target x86_64-unknown-linux-musl
cp target/x86_64-unknown-linux-musl/release/aos-guest $G/out/aos-guest
cp target/x86_64-unknown-linux-musl/release/aos-guest $R/sbin/init
# 隔离解包 worker（生产后端的 ImportTar / ImportOci 必需）。fake-worker 只为测试多构建一个
# 故意出错的 aos-unpack-fake，部署时不要带上它。agentd 默认在自身可执行文件同目录找 aos-unpack，
# 否则用 --unpack-worker-bin 指定；cargo 构建产物在 target/x86_64-unknown-linux-musl/release/，
# 不在 agentd 旁边，测试经 FORKLOOM_UNPACK_WORKER 或该默认路径找到它。
cargo build -p aos-unpack --locked --release --target x86_64-unknown-linux-musl --features fake-worker
# 出网网关 worker（S5；带 egress、tls_routes 或 tcp_routes 的 World 必需）。agentd 默认在自身可执行文件同目录找
# aos-gw-worker，否则用 --gateway-worker-bin 指定；测试经 FORKLOOM_GATEWAY_WORKER 或上面的构建目录找到它
cargo build -p aos-gw-worker --locked --release --target x86_64-unknown-linux-musl
# OCI 导入的实机测试用两个真实镜像（仓库之外；未设置下面的环境变量时打印 skipping）
O=~/work/forkloom-vm/oci-fixtures; mkdir -p $O && cd $O
skopeo copy --override-os linux --override-arch amd64 docker://docker.io/library/alpine:3.20 oci:alpine:3.20
skopeo copy --override-os linux --override-arch amd64 docker://docker.io/library/python:3.12-slim oci:python:3.12-slim
# Firecracker World（S1）的客体资产：静态 mke2fs、6.18 客体内核、以 aos-guest 为 /init 的 initramfs。
# 前两个脚本下载 e2fsprogs 与 Linux 源码包并核对脚本内固定的 SHA-256；构建依赖见 guest-image/README.md。
# 每个脚本在 OUT_DIR 写出 SHA256SUMS，agentd 用 --mkfs-ext4-sha256 / --guest-kernel-sha256 /
# --guest-initrd-sha256 固定这些摘要。改动 aos-guest 后须重建 initramfs
cd ~/work/forkloom-vm/forkloom
OUT_DIR=$G/out/mke2fs bash guest-image/build-mke2fs.sh
OUT_DIR=$G/out/kernel-6.18 bash guest-image/build-kernel.sh
OUT_DIR=$G/out/initramfs AOS_GUEST_BIN=$G/out/aos-guest bash guest-image/build-guest-initramfs.sh
# aos-sandbox 的 Firecracker 实机测试用一块 Alpine 单层 ext4 盘
F=/var/lib/forkloom/fc-test; mkdir -p $F/root
M=$(jq -r '.manifests[0].digest | sub("sha256:"; "")' $O/alpine/index.json)
L=$(jq -r '.layers[0].digest | sub("sha256:"; "")' $O/alpine/blobs/sha256/$M)
tar -xzf $O/alpine/blobs/sha256/$L -C $F/root
$G/out/mke2fs/mke2fs -q -t ext4 -d $F/root $F/alpine.img 256M
```

### 4. 验证全仓编译与测试全绿（root 执行）
```bash
cd ~/work/forkloom-vm/forkloom
export FORKLOOM_OCI_ALPINE_DIR=~/work/forkloom-vm/oci-fixtures/alpine
export FORKLOOM_OCI_PYTHON_DIR=~/work/forkloom-vm/oci-fixtures/python
# Firecracker 与 MaterializeBlock 的实机测试（Rust 与两个 SDK 共用；未设置时打印 skipping）
export FORKLOOM_FC_LIVE=1 FORKLOOM_FC_BIN_DIR=/opt/firecracker-v1.18.0
export FORKLOOM_MKE2FS=/var/lib/forkloom/guest-image/out/mke2fs/mke2fs
export FORKLOOM_GUEST_KERNEL=/var/lib/forkloom/guest-image/out/kernel-6.18/vmlinux
export FORKLOOM_GUEST_INITRD=/var/lib/forkloom/guest-image/out/initramfs/aos-guest-initramfs.cpio.zst
export FORKLOOM_FC_TEST_DISK=/var/lib/forkloom/fc-test/alpine.img
cargo test --workspace --locked --no-fail-fast 2>&1 | tee /tmp/forkloom-test.log
grep -c skipping /tmp/forkloom-test.log   # 必须为 0
cargo test -p aos-store --test linux_btrfs_live --locked -- --ignored
# 同样的端到端测试，池在 XFS 与 ext4 上（不设时为 Btrfs）
for fs in xfs ext4; do FORKLOOM_E2E_POOL=$fs cargo test -p agentd --test linux_cold_fork_e2e --locked; done
# Python SDK：安装 SDK 本身及 dev 依赖（其中固定 grpcio-tools 1.85.3，其他版本生成的桩代码会使 --check 失败）
python3 -m venv ~/work/forkloom-vm/venv
~/work/forkloom-vm/venv/bin/pip install -e "./sdk/python[dev]"
(cd sdk/python && ~/work/forkloom-vm/venv/bin/python scripts/gen_proto.py --check)
(cd sdk/python && FORKLOOM_LIVE_E2E=1 ~/work/forkloom-vm/venv/bin/python -m pytest -q)
# TypeScript SDK：需要 Linux 版 Node >= 20。Ubuntu 24.04 源里的 nodejs 是 18，需另装（如 nvm 或 NodeSource）；
# WSL 下注意不要误用 Windows 的 npm。npm test 会先构建再测试
(cd sdk/typescript && npm ci && FORKLOOM_LIVE_E2E=1 npm test)
```

### 5. 在新电脑上无缝唤醒分级特战队（IDE 无关）
在原生 Linux / WSL2 环境直接打开 `~/work/forkloom-vm/forkloom`（支持 Antigravity Swarm / Antigravity IDE / Cursor / VS Code 等任意客户端）。根目录的 `AGENTS.md` 会自动注入五条工程红线与 5 个角色（`fsck` 外部评审 / `Arch-Zero` / `Forge` / `Mach` / `Scout`；原 `SDK` 并入 `Mach`，`monitor` 已取消）。直接对主控会话说：
> **“请阅读 `AGENTS.md`、`docs/HANDOFF.md` 和 `docs/ARCHITECTURE_V2.md` 第九节，按 `Arch-Zero` 总控身份接手项目，从第三节的进度继续 Phase 2（Firecracker 热分叉引擎 `v0.5`）。”**

---

## 二、已完成里程碑与关键架构实测结论（重要！）

1. **组织、品牌重构与主仓基建已就位**：
   - **项目更名完成**：已全面从早期代号完成向 **`Forkloom`**（`forkloom-vm/forkloom`、`forkloom.redb`、`/var/lib/forkloom/`、`proto/forkloom/v1/`）的品牌重构与代码对齐。
   - [`forkloom-vm/.github`](https://github.com/forkloom-vm/.github)：组织门面、`SECURITY.md` 与 `ORGANIZATION_PLAN.md`。
   - [`forkloom-vm/forkloom`](https://github.com/forkloom-vm/forkloom)：Cargo Workspace、gRPC `proto/forkloom/v1/runtime.proto`（含版本协商）、Python/TS 瘦 SDK 包声明，以及经红队 `fsck` Gate 1 准入的权威规范文档（含 `ARCHITECTURE_V2.md` v2.1/v2.2 补强与 `INFRA_REQUIREMENTS.md`）。
2. **`crates/aos-types` 已完成并通过 `fsck` Gate 2 代码审计（零 `unsafe`，45 项单测通过）**：
   - 128-bit 规范编码 `WorldId` / `FrameId`、`BootId`、`EpochId`；
   - 真实 `fsync` 屏障构造的 `Persisted<T>`（含 `fsync_subvolume`）、绑定 `BootId` 的 `Ephemeral<T>`、脱敏强校验的 `Untrusted<T>`；
   - 跨平台补丁路径校验器 `PatchPathValidator`（拦截路径穿越、多跳符号链接链逃逸与环路、全变体 `.git` / `.gitmodules`、Windows 保留名及大小写/Unicode 折叠冲突）。
3. **`crates/aos-meta` 已完成并通过 `fsck` Gate 2 代码审计（零 `unsafe`，54 项测试全绿）**：
   - 完整实现 `redb` 单写者唯一提交点（`Preparing -> Committed` 原子状态机、T1/T2 耐久证明与 `verify_unchanged` 校验、幂等键摘要、`TimelineRecord` 归属权 CAS、单调时钟 Pin/World 租约与围栏令牌）；
   - 完整实现 **R0 ~ R6 唯回滚崩溃恢复流水线**（R0 池锁/`POOL_UUID`/`SYS_SCHEMA`/空库保护/分盘守卫，只读 R0/R6 前置熔断与缺失已提交对象反查，R1 纪元递增/跨重启作废 `Volatile` 帧/Pin 租约续期，R2 网关围栏与旧纪元强杀/标记 `WorldState::Lost`，R3 回滚 `Preparing`，R4/R5 完成 `Deleting` 与延迟回收，R6 大小池孤儿熔断阈值与 `quarantine/epoch-<n>/` 隔离宽限期）；
   - 54 项测试（含 50 轮随机故障恢复模型测试 `crash_loop.rs` 及 14 项 Gate 2 回归测试）在 Windows 与 `x86_64-unknown-linux-musl` 交叉编译下全绿，已获 `fsck` 代码审计 `PASS`（Linux 原生 `statfs`/实时崩溃路径待 Linux 主机实测复核）。
4. **`crates/aos-guest` 与 `guest-image/` 已完成并通过 `fsck` Gate 2 代码审计（14 项测试全绿）**：
   - `crates/aos-guest`：4 字节大端长度前缀 JSON 帧协议 v1（`Ping`/`Exec`/`FreezeAndSync`/`PostForkReseed`）、有界流式头尾截断、Reconnect-safe 状态机、受限 `aos.workload/exec-<id>` 子 cgroup 与无竞态 PID-1 孤儿回收、`RNDADDENTROPY`/`RNDRESEEDCRNG` 熵重种与纯 Rust `NETLINK_SOCK_DIAG`/`SOCK_DESTROY`（保留 `127.0.0.0/8`、`::1`、`::ffff:127.0.0.0/104` 回环与 `TCP_LISTEN`/`TCP_TIME_WAIT`）；
   - `guest-image/`：Linux 6.6 LTS 无模块 Firecracker 配置片段（41 项必选 Kconfig 含 `CONFIG_PCI=y` + `CONFIG_ACPI=y` + `CONFIG_VMGENID=y`、`CONFIG_VIRTIO_PCI=n`、`CONFIG_INET_TCP_DIAG=y` + `CONFIG_INET_DIAG_DESTROY=y`）、确定性构建脚本与 fail-closed 只读无网 `inspector.cpio.zst` 构建脚本（含 GPL-2.0 合规声明与 `SHA256SUMS`）。
5. **`benchmarks/phase0-harness` 全量 F0-1 ~ F0-8 实测归档（Track A Gate 2 `PASS`）**：
   - **F0-1 ~ F0-4 存储与池满死锁（`benchmarks/reports/wsl2-baseline/`）**：
     - **[已触发转向并采纳] `redb` 元数据库必须与 Btrfs 数据池分盘/分文件系统存放**：F0-1 同池快照令 `redb` P99 升至 `55.2 ms`（宿主 `ext4` P50 `1.85 ms` / P99 `10.6 ms`）；F0-4 写满 `ENOSPC` 时同池 64B 墓碑删除 100% 失败，释放 `ballast` 后回收率 `99.91%`。确立 `forkloom.redb` 存于宿主独立 `ext4/XFS`（`/var/lib/forkloom/meta/`）。
     - **块镜像保持标准 `Btrfs CoW`**（F0-2），导入封存前预刷 Git index（F0-3）。
   - **F0-5 ~ F0-8 实机 KVM 热分叉与随机强杀恢复（`benchmarks/reports/wsl2-ryzen5800h/`，`Authority: AdvisoryWsl2`，仅作功能与崩溃语义证伪，延迟数字不可外发）**：
     - **F0-8（100 轮实机 `SIGKILL` + cgroup v2 `cgroup.kill`）— `PASS`**：真 `ext4` `meta/` + `Btrfs` `pool/` + `tmpfs` `volatile/`（`allow_same_fs=false`），`live_orphans_killed_by_r2=100`、`preparing_rolled_back=193`、`deleting_completed=37`、`worlds_marked_lost=106`、`orphans_quarantined=10`、`simulated_reboots=5`（含 `tmpfs` 清空）、`final_committed=26`，R6 熔断探针 `tripped=true, objects_untouched=true`，**7 项零泄漏/零丢失指标全部为 `0`**。
     - **F0-6（512 MiB × 4 克隆 `MAP_PRIVATE` + `tmpfs` 配额）— `PASS`**：Sum RSS `62.7 MiB` vs Sum PSS `19.3 MiB`（**3.25x 去重 / 69.2% 物理内存共享**，单克隆 `Private_Dirty` ~`1.31 MiB`）；`tmpfs` 256 MiB 配额超限优雅返回 `ENOSPC` 且 **`oom_kill_delta=0`**。
     - **F0-5（512 MiB 恢复至 `aos-guest` 首条 `Exec /bin/uname -r` 返回）— `PASS`**：冷恢复 `mincore` 捕获 **14.2%** 工作集（`72.64 MiB`，4 extents）；Advisory 端到端 p50：`cold_cache` `90.8 ms`、`hot_cache` `42.9 ms`（对比纯 VMM API `2.32 ms`，印证铁律 2）、`mincore+WILLNEED` `83.4 ms`（含预热）/ `71.6 ms`（预热后）。
     - **F0-7（2 路并发隔离 `netns` 克隆唯一性与回环存活）— `PASS`**：`aos-guest` PID-1 自动拉起 `lo`（零手工 `ip link set lo up`），`FCVMGID:00` + `RNDADDENTROPY`/`RNDRESEEDCRNG` 产出 **2/2 唯一 64B `/dev/urandom`（251/512-bit 汉明距离）**，`NETLINK_SOCK_DIAG` `SOCK_DESTROY` 在 **`0.04 ms`** 内切断外部 TCP（`ECONNABORTED`）同时原 `127.0.0.1:18080` 回环连接池持续正常收发。
   - **[重要实机硬件发现 — AMD Zen 3 + Linux 6.18 KVM + Firecracker v1.10.1]**：在 AMD Ryzen 7 5800H（Zen 3）+ Linux 6.18 宿主内核上恢复 Firecracker `v1.10.1` 快照时，因 `KVM_GET_XSAVE` / `KVM_SET_XSAVE` 未覆盖完整 `XSAVES` 状态，Guest 执行 `XRSTORS` 会触发 `#GP`（`Bad FPU state detected at restore_fpregs_from_fpstate`）。**对策**：Guest `boot_args` 必须携带 **`noxsaves`**，或在 Phase 1/2 将 Firecracker 基线升级至 **`v1.11+ / v1.12+`（启用 `KVM_GET_XSAVE2`）**。
6. **Phase 1 Cold Fork MVP（`v0.1.0`）全栈完成并通过当时的 `fsck` Gate 终审（`0 P0 / 0 P1`）**；发布后的加固评审又查出问题，修复见第 7 项：
   - **`crates/aos-store`（Btrfs `TreeStore` + `openat2` + 零信任补丁导出，`#58 PASS`）**：
     - 编译期密封 `StorageKind`（`Tree` vs `Block`，`BlockImageHandle` 零宿主 `mount` API 并带 `compile_fail` doctest）；
     - Linux Btrfs 池护栏（拒绝 `/mnt/*`、`9p`、非 `BTRFS_SUPER_MAGIC`、`autodefrag` 及已启用 `qgroups`）与 `ballast` 预分配/池满 `ENOSPC` 自动释放重试；
     - `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)` 逐级受限解包 `import_tar` + `BTRFS_SUBVOL_RDONLY` + `PersistProof::fsync_subvolume`、`create_writable_clone`、`snapshot_readonly`、`destroy_subvolume`、`TreeStoreRecoveryHooks` 及经 `Untrusted<RawPatchBundle>` -> `PatchPathValidator` 强校验的 `export_patch`（含 3 项 Linux 实机 loop-Btrfs 集成测试）。
   - **`crates/aos-sandbox`（加固 `NamespaceDriver` 冷分叉与冻结/解冻，`#61 / #72 PASS`）**：
     - `clone3(CLONE_INTO_CGROUP | CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWNET)` 原子落入 `/sys/fs/cgroup/forkloom.slice/epoch-<e>/w-<id>`；
     - `pivot_root(".", ".")` + `MNT_DETACH`、`/tmp`（64m）与 `/dev/shm`（64m）配额挂载、`SYS_close_range(4, ~0U, CLOSE_RANGE_CLOEXEC)`、全能力集清零、`PR_SET_NO_NEW_PRIVS` 及纯 Rust `x86_64` `seccomp-bpf`（`BTRFS_IOCTL_MAGIC 0x94` 返回 `EOPNOTSUPP`，`clone3` 返回 `ENOSYS` 回退 `clone(2)`，阻断 19 项高危系统调用）；
     - 宿主侧 `WorldHandle::freeze_and_sync`（冻结 `w-<id>` cgroup + `syncfs`）与 `WorldHandle::unfreeze`（支持 `Checkpoint` 后沙箱无缝继续执行）及 `destroy()`（`cgroup.kill` 零残留进程）。
   - **`crates/aos-gw`（零信任出网网关与哈希链加密审计，`#79 PASS`）**：
     - `EpochFenceRegistry` 绑定 `(slot_id, world_id, daemon_epoch)`，`advance_epoch` 立即作废旧纪元绑定并触发 `CancellationToken` 中断在途流；
     - `L1ProxyServer` 显式 HTTP/1.1 反向代理（`host + path_prefix + methods` 细粒度路由、宿主侧凭证注入、反路径走私及直连已校验 `SocketAddr` 的反 DNS 重绑定 SSRF 防护）；
     - L3 不得直通的共享平台域名后缀表（最初的 `DomainAllowlist` 没有接触过流量，已由第 14 项取代并删除）；
     - `ReflectionScanner` 跨任意分块边界滑动窗口防凭证反射扫描（Raw / Base64 多相移 / Hex / URL 编码）；
     - `AuditStore` 独立 `0600` 密钥槽（存于 `redb` 之外）+ `XChaCha20-Poly1305` 与 `blake3` 哈希链加密审计段（`.aseg`）+ 双遍覆写 `crypto_shred`。
   - **`proto/forkloom/v1` + `crates/agentd` + `crates/aos-cli`（控制面与生产全链路闭环，`#63 / #74 / #87 PASS`）**：
     - 完整 17 项 gRPC 接口（之后新增的 `ImportOci` 见第 8 项。`SystemService::NegotiateVersion`、`FrameService` 9 项含流式 `ImportTar`、`WorldService` 7 项含流式 `Exec` 与 `Checkpoint`），携带 `x-forkloom-error-bin` 结构化 `ErrorDetail`（`WorldLost` / `OutcomeUnknown` / `FencedOut`）及全参数长度前缀 BLAKE3 幂等摘要与 per-key 并发锁；
     - 严格仅监听 `0600` Unix Domain Socket（属主套接字见第 15 项；`0700` 父目录 + 符号链接拒绝，**零 TCP 监听端口**）；
     - `--backend production` 全量接入 `TreeStoreBackend`、`NamespaceSandboxBackend`、`ProductionRecoveryHooks`（R2 推进 `aos-gw` 纪元围栏 + 强杀旧纪元 cgroup + 回收残留世界子卷，R3–R6 Btrfs 子卷清理）及 `DestroyWorld` 自动解绑网关槽位与 `AuditStore::crypto_shred`（含 `linux_cold_fork_e2e.rs` 与 `gateway_integration_tests.rs` 实机测试全绿）。
   - **`sdk/python` & `sdk/typescript`（双语薄 gRPC-over-UDS SDK 与并发冷分叉 E2E，`#78 / #91 PASS`）**：
     - Python `forkloom-vm`（`0.1.0a0`）与 TypeScript `@forkloom-vm/sdk`（`0.1.0-alpha.0`）完整覆盖 17 项 RPC、强制 `NegotiateVersion` 握手、自动规范化 `unix://` `:authority` 头及 20 类结构化异常解码；
     - WSL2 Linux 实机接入 `agentd --backend production` 端到端测试全绿：Python 4 路 SWE-bench 并发冷分叉采样 + 隔离变更 + `Checkpoint` + 解冻继续执行 + `ExportPatch` 耗时 **`0.31s` [`AdvisoryWsl2`]**，TypeScript 实机全链路 E2E 耗时 **`0.30s` [`AdvisoryWsl2`]**，测试后验证 **`0` 残留进程、`0` Btrfs 挂载、`0` loop 设备、`0` 残留子 cgroup**。
7. **`v0.1.1` 加固（R-001 ~ R-005，均经 `fsck` 主审与第二意见评审通过）**：
   - **沙箱**：每个 World 默认映射到独立的宿主 UID/GID 段，沙箱 root 不再是宿主 root；pool 目录收紧为 `0700`；World 级内存、进程数与 CPU 限额；Exec 的进程放入独立的 `exec` cgroup，Exec 结束时连同后代一并清理；seccomp 禁止工作负载修改 PID 1 的调度与资源限制，并禁用 keyring 系统调用；`aos-guest` 不可 dump，OOM 时优先杀工作负载。
   - **控制面**：租约到期的 World 自动回收；`CreateWorld` 幂等键持久化；销毁 World 时直接结束执行中的 Exec，不再等它自行结束；支持后台常驻进程（detached Exec，`api_minor = 1`）；Exec 超时上限 1 小时；同一 World 的拆除串行执行。
   - **存储与恢复**：周期 GC（按批限额，删除失败计入预算）；R6 能隔离只读子卷（`v0.1.0` 做不到），隔离全程保持只读，池满时也能完成；隔离宽限期同时按墙钟与单调时钟计算；池满且压舱文件已用掉时仍可重启。
   - **SDK**：两个包均可安装，TS 依赖由 `package-lock.json` 锁定；实机测试不留残留。
8. **`v0.1.2`：OCI 镜像导入（R-007、R-008）与隔离解包（R-009、R-010）**：
   - **接口与用法**：`FrameService.ImportOci`、`aos frame import-oci <布局目录或 tar>`、SDK `import_oci` / `importOci`。
     - 输入是 OCI 镜像布局，例如 `skopeo copy docker://alpine:3.20 oci:alpine:3.20` 的输出；
     - 多平台镜像默认选 linux/本机架构；
     - 支持未压缩层和 gzip 层，OCI 与 Docker 两套媒体类型都接受。
   - **流程**：设计见 `ARCHITECTURE_V2.md` 第 3.2 节。
     - 先校验全部摘要，并在内存中合并各层；
     - 再把合并结果一次写入空子卷，封存为只读 Frame。
     - 拒收的镜像不会写入 `meta`，也不会在池里留下对象。
   - **保留**：文件、目录、符号链接的 uid/gid（须小于 65536）；目录的粘滞位；绝对路径与带 `..` 的符号链接；跨层硬链接。
   - **丢弃或跳过**：setuid/setgid 位与扩展属性丢弃；设备节点与 FIFO 跳过并计数。
   - **镜像配置**：Env、Entrypoint、Cmd、WorkingDir、User 随响应返回，由客户端使用；Exec 仍以 root 运行，`User` 不生效。
   - **Frame 标签**：带 `oci.manifest-digest` 与 `oci.config-digest`。客户端不能使用 `oci.` 前缀，`ImportTar` 同样如此。
   - **隔离解包**：生产后端的 `ImportTar` 与 `ImportOci` 都在独立 worker `aos-unpack` 中解析与写入（`ARCHITECTURE_V2.md` 第 3.2 节）；需要 root、x86_64、cgroup v2 与 worker 二进制，否则返回 `FailedPrecondition`。参数：`--unpack-worker-bin`、`--unpack-memory-max-mib`（1024）、`--unpack-timeout-secs`（3600）、`--max-concurrent-tar-imports`（4）。`ImportTar` 的流收进 `memfd`（`--container-cgroup` 下收进池里的临时文件），并发数超限返回 `ResourceExhausted`；客户端断开或超时即杀掉 worker。
   - **限制**：
     - 同一时刻只运行一个 `ImportOci`（经属主套接字的另计，见第 15 项）；
     - 暂存与解压字节、条目数、层数、扩展头都有上限；
     - 路径最长 3072 字节、最深 256 级。
   - **沙箱**：给了 `--guest-agent-host-bin` 时，`aos-guest` 默认挂到沙箱自己的 `/dev` tmpfs（`/dev/.forkloom-guest`），镜像里无需 `/sbin/init`。
   - **实机验证**：`alpine:3.20` 与多层的 `python:3.12-slim` 均能导入，并在 World 中运行。
9. **Phase 2 S1：Firecracker 冷启动 World（R-012 设计，R-013 实现）**：
   - **接口**：
     - `FrameService.MaterializeBlock`（`api_minor = 2`）、`aos frame materialize-block`、SDK `materialize_block` / `materializeBlock`：把已提交的树 Frame 做成封存的 ext4 块镜像，作为它的子 Frame；
     - `CreateWorld` 的 `FIRECRACKER` 以块 Frame 启动微虚拟机；树 Frame 只能起命名空间 World，块 Frame 只能起 Firecracker World；
     - `GetWorld` 返回 World 持久化的驱动，重启后也一样。
   - **物化**：在隔离 worker 中运行静态 `mke2fs`。
     - 二进制由 `--mkfs-ext4-bin` 指定，SHA-256 由 `--mkfs-ext4-sha256` 固定；
     - worker 有专用 seccomp 白名单、`RLIMIT_FSIZE`、内存上限（`--materialize-memory-max-mib`）与超时（`--materialize-timeout-secs`）；
     - 稀疏镜像默认 8192 MiB，上限为 `--max-disk-size-mib`。
   - **World**：
     - 每个 World 拿到块镜像的 `FICLONE` 副本，属主是该 World 独占的宿主 uid；
     - `jailer` 经 `clone3(CLONE_INTO_CGROUP)` 直接生在预建的 `epoch-<e>/w-<id>` cgroup 中，chroot 在专用 jail tmpfs 里（`--fc-jail-root`、`--fc-jail-size-mib`）；
     - 每个 World 有独立的 netns 与 pid ns，Firecracker 以该 World 的宿主 uid 运行；
     - 客体内核与 initramfs 按 SHA-256 固定（`--guest-kernel`、`--guest-kernel-sha256`、`--guest-initrd`、`--guest-initrd-sha256`），校验后复制进 jail，再只读绑定给各 World；
     - `aos-guest` 是 initramfs 的 `/init`，切换到 World 根盘，经 vsock 握手（`--fc-handshake-timeout-secs`）后，与命名空间 World 走同一套 Exec 协议；
     - 所有 World 的 vCPU 与内存相同（`--fc-vcpus`、`--fc-mem-mib`、`--fc-vmm-overhead-mib`）。
   - **崩溃恢复**：
     - 生产后端每台主机只跑一个 `agentd`（`--host-lock`）；
     - R2 先等旧纪元 cgroup 清空，超过 `--stale-kill-timeout-secs` 则拒绝启动；
     - 之后非惰性地卸载并删除 jail 根，再清理 World 盘。
   - **启用条件**：
     - root、x86_64、cgroup v2，且能读写 `/dev/kvm`；
     - Firecracker 与 jailer v1.18.0（`--firecracker-bin`、`--jailer-bin`，默认在 `agentd` 同目录）；
     - 客体内核与 initramfs 及其摘要；
     - 任一项不满足时，`agentd` 打印警告并照常启动，只是不启用该驱动，`enabled_drivers` 里没有 `firecracker`。
   - **S1 未支持**：
     - Firecracker World 的 `Checkpoint`（S2）与块 Frame 的 `ExportPatch`（S4）返回 `UNIMPLEMENTED`；
     - World 没有网络（S5）；
     - Exec 一律以客体 root 运行，S1 不承诺客体内部的 uid 边界，安全边界在 KVM/Firecracker。
   - **运维要求**：
     - VM 逃逸依赖 KVM 与 Firecracker 的漏洞，必须停留在上游仍在支持期内的 Firecracker 版本并及时升级（上游 `docs/RELEASE_POLICY.md`：v1.18 至少支持到 2027-05-09，v1.10 已于 2025-05-07 停止支持）；
     - 宿主内核同样要及时打补丁；
     - 发版说明须重复这一要求。
   - **实机验证**（真实启动 VM）：
     - Exec、输出截断与超时、后台进程随 Exec 结束、租约到期回收；
     - jail 满时返回 `RESOURCE_EXHAUSTED`；
     - `kill -9` 后重启，不留进程、cgroup、挂载或 World 盘；
     - 两个 SDK 各有一条从 OCI 镜像启动 Firecracker World 的实机用例。
10. **Phase 2 S2：Firecracker World 的 Durable 快照与恢复（R-014 设计，R-015 实现）**：
   - **接口**（`api_minor = 3`）：
     - Firecracker World 的 `Checkpoint`（`DURABLE`）生成一个快照 Frame，含 `DiskImage`、`MemImage`、`VmState` 三个对象，源 World 继续运行；`VOLATILE` 见第 11 项（S3）；
     - 以快照 Frame 为 base 的 `CreateWorld`（`FIRECRACKER`）从快照恢复，返回时克隆已重播种并解冻；只有 `DiskImage` 的块 Frame 仍是冷启动；
     - 新错误码 `ERROR_CODE_SNAPSHOT_INCOMPATIBLE`（21，`FAILED_PRECONDITION`）：快照 Frame 记录的指纹（Firecracker 版本、内核与 initramfs 摘要、`vcpus`、`mem_mib`、CPU 标识）与本机当前配置不一致，或 Frame 不是完整快照；在认领任何资源之前返回，消息列出不一致的项。SDK 对应 `SnapshotIncompatibleError`。升级 `agentd` 的客体资产或修改 `--fc-mem-mib` 后，旧快照 Frame 不能再恢复。
   - **快照**：
     - 顺序：客体 `FreezeAndSync` → 关闭 vsock → `Paused` → `snapshot/create` 写入 World 的暂存文件 → 仍在暂停中，把盘与两个暂存文件 `FICLONE` 成 root 所有的帧对象，克隆之后再校验大小 → 截断暂存文件 → `Resumed` → 重连 vsock → `PostForkReseed` 解冻源 World；
     - 任一步失败都尽力恢复源 World 并删除未提交的帧；源 World 也恢复不了时句柄中毒，不自动销毁；
     - 客体 `FreezeAndSync`（含 `syncfs` 刷盘）、`snapshot/create` 与 `snapshot/load` 的时限都由 `--fc-snapshot-timeout-secs`（默认 120 s）设定；
     - `Checkpoint` 整体在阻塞线程上运行（两种驱动都是）。
   - **恢复**：新 jail、新宿主 id；`mem` 与 `vmstate` 以只读方式绑定进 chroot，盘是帧盘的 `FICLONE` 副本；`PostForkReseed` 注入宿主熵并校准时钟后才解冻。
   - **World 文件**：每个 Firecracker World 在 `pool/worlds/` 有盘与两个暂存文件（`w-<id>.mem.snap`、`w-<id>.vmstate.snap`），销毁时一并删除；所有 Firecracker 进程带 `RLIMIT_FSIZE = max(盘大小, 内存字节数)`。
   - **池空间**：每个 Durable 快照帧约占客体内存大小的池空间（内存全部分配），加上盘的差异部分。
   - **实机验证**（真实启动 VM）：
     - Checkpoint 后源 World 继续运行，暂存文件清空；同一 World 可连续 Checkpoint；
     - 两个恢复出的 World 看到快照时的磁盘与后台进程，互不影响，随机数不同；对恢复出的 World 再快照、再恢复；
     - 各 World 使用不同的宿主 id 段，销毁后归还；
     - 改 `--fc-mem-mib` 后重启，恢复在认领任何资源之前被拒；
     - 4096 MiB 客体（内存跨过 4 GiB 以下的 MMIO 空洞，盘 256 MiB 小于内存）：`mem` 对象恰为 4096 MiB，`fsize` 不被触发，恢复出的 World 读到的客体内存内容与快照前一致（`FORKLOOM_FC_BIG_MEM=1`）；
     - 快照中途杀掉 Firecracker、快照中销毁 World、快照中 `kill -9 agentd` 重启，均不留 `Preparing` 帧、残缺帧或 World 残留；
     - 200 轮"恢复 → Exec → 销毁"（每 10 轮穿插 Checkpoint 并换帧）的烤机，每轮检查无残留：`FORKLOOM_FC_SOAK=1`，轮数由 `FORKLOOM_FC_SOAK_ROUNDS` 设定，v0.5 发版前以 10000 轮手动跑一次（R-014 D8）；
     - 两个 SDK 各有一条 Checkpoint → 恢复的实机用例。
   - **S2 未支持**：`Volatile` 快照（S3，见第 11 项）；预取器（已移出 S3）；块 Frame 的 `ExportPatch` 与 Inspector（S4）；网络（S5）。
11. **Phase 2 S3：Firecracker World 的 Volatile 快照与恢复（R-016 设计，R-017 实现）**：
   - **接口**（`api_minor = 4`）：
     - Firecracker World 的 `Checkpoint`（`VOLATILE`）生成快照 Frame：`DiskImage`、`VmState` 在池内，`MemImage` 在 tmpfs；帧只在本次开机内有效，源 World 继续运行；
     - 以当前开机的 Volatile 帧为 base 的 `CreateWorld`（`FIRECRACKER`）从 tmpfs 中的内存对象恢复；其他开机的 Volatile 帧由 R1 删除，恢复时仍再查一次 `boot_id`（`SNAPSHOT_INCOMPATIBLE`）；
     - Volatile 不可用（tmpfs 未通过启动校验）、World 创建时 Volatile 不可用因而没有 tmpfs 暂存文件、或 World 句柄已中毒时，`Checkpoint` 在建帧之前返回 `FAILED_PRECONDITION` + `ERROR_CODE_DRIVER_UNAVAILABLE`，不留帧、不记幂等键；Volatile 不可用时，从当前开机的 Volatile 帧 `CreateWorld` 也在读取指纹、认领任何资源之前返回该错误（未启用 Firecracker 驱动时仍是 S2 的 `UNIMPLEMENTED` + `ERROR_CODE_DRIVER_UNAVAILABLE`）；帧仍保持已提交，tmpfs 恢复可用后即可恢复；
     - tmpfs 放不下两份客体内存时返回 `RESOURCE_EXHAUSTED`，此时还没有碰客体。
   - **tmpfs（`--tmpfs-dir`）**：
     - 由运维挂载，`agentd` 不挂载、不重挂：它的生命周期必须等于一次开机，同一次开机内重启 `agentd` 后已提交的 Volatile 帧仍要能恢复。例如 fstab：`tmpfs /var/lib/forkloom/volatile tmpfs size=<N>m,mode=0700,nosuid,nodev,noexec 0 0`；
     - 启动时校验：是 tmpfs、有 `size` 上限且小于 `MemTotal`、以 `nosuid,nodev,noexec` 挂载、不是只读、是挂载点、属主 `0:0`、模式 `0700`；`objects/` 与 `worlds/` 是真实的 `0:0` `0700` 目录（不存在时创建）；`<cgroup_root>/volatile` 能建起并有 `memory` 控制器（`--no-cgroup` 时不可用）；
     - 任一项不满足只禁用 Volatile 并打印原因，`agentd` 照常启动。
   - **内存预算**：
     - 每个 Volatile Checkpoint 在 tmpfs 中峰值占两份客体内存（World 的暂存文件与帧对象），完成后剩一份（帧对象），直到帧被删除；
     - 运维须保证 tmpfs `size` + 所有 World 的 `memory.max` + `agentd` + 余量不超过宿主内存；若给 `forkloom.slice` 设 `MemoryMax`，它须不小于 tmpfs `size` + 所有 World 的 `memory.max`。
   - **快照**：
     - 顺序：前置检查 → 预留：辅助子进程生在 `<cgroup_root>/volatile` 中，`fallocate` 帧对象与 World 的暂存文件 `VOL/worlds/w-<id>.mem.vsnap`，这两份内存记在 volatile cgroup 而不是 World 上 → 与 S2 相同的暂停与 `snapshot/create`（内存写进暂存文件），盘与 `vmstate` 进池 → `Resumed` → 客体恢复运行后，辅助子进程把暂存文件复制进帧对象，再截断暂存文件 → 封存帧对象（`0444`）并提交；
     - 同一 World 的 `Checkpoint` 逐个执行（不论档位）；复制期间 `Exec` 不受阻；
     - 辅助子进程只保留两个 fd，随 `agentd` 退出；
     - 任一步失败都删除未提交的帧与其 tmpfs 对象，暂存文件截断为 0（`Resumed` 失败时保留到 `DestroyWorld`）。
   - **恢复与晋升**：
     - 从 Volatile 帧恢复出的 World 有自己的暂存文件，可以继续做 Volatile 或 Durable `Checkpoint`；
     - 晋升就是对这样的 World 做 Durable `Checkpoint`，内存进池；之后 Volatile 父帧被删除时，子帧的父帧 id 悬空，查询、pin 与恢复都不受影响；
     - 没有后台异步晋升，也没有 tmpfs 水位监控：空间不足时 `Checkpoint` 返回 `RESOURCE_EXHAUSTED`。
   - **崩溃恢复**：
     - R1 删除内存对象已不在 tmpfs 中的本次开机 Volatile 帧，连同其 pin 与 holds；
     - R2 杀掉 volatile cgroup 中残留的辅助子进程，并清空 `VOL/worlds/`；
     - R6 删除 `VOL/objects/` 中未被引用的条目，不计入池的孤儿熔断；
     - tmpfs 不可用时这些步骤都不碰它。
   - **实机验证**（真实启动 VM；需要 tmpfs 的测试自己挂载）：
     - 两个克隆恢复出快照时的客体内存（客体 devtmpfs 中的文件）、磁盘与后台进程；volatile cgroup 的 `memory.peak` 为两份内存、完成后 `memory.current` 为一份，World 的记账不增加；
     - 客体先占满内存，使 World 记账再加一份内存会超过其 `memory.max`，Checkpoint 后 World 的 `oom` 与 `oom_kill` 仍为 0；
     - tmpfs 空间不足时返回 `RESOURCE_EXHAUSTED`，源 World 照常运行，腾出空间后再 Checkpoint 成功；
     - 晋升链"Volatile 帧 → 恢复 → Durable Checkpoint → 恢复"；同一次开机内重启 `agentd` 后 Volatile 帧仍可恢复；`boot_id` 改变后（在 `agentd` 自己的挂载命名空间里绑定一个假 `boot_id`）Volatile 帧与其内存被删除，晋升出的帧保留；
     - 复制被挡住时 `Exec` 照常完成，排队的第二个 Checkpoint 随后完成，两帧各自保存自己那一刻的内存；复制中 `kill -9 agentd`，辅助子进程随之退出，新的 `agentd` 拿到主机锁，tmpfs 不留残余；
     - 快照中途杀掉 Firecracker、快照中销毁 World、快照中 `kill -9 agentd` 重启，均不留残缺帧，tmpfs 不留残余；
     - `--fc-vcpus 2` 下 Volatile 与 Durable 快照各恢复一次；
     - 第 10 项的 200 轮烤机每 10 轮穿插一次 Volatile Checkpoint（恢复一次后删除），每轮另查 `VOL/objects/`、`VOL/worlds/` 为空与 volatile cgroup 的记账；
     - 两个 SDK 各有一条 Volatile Checkpoint → 恢复的实机用例。
   - **S3 之后的修正（R-018）**：
     - 同一 World 的 `Checkpoint` 只在持有该 World 的 Checkpoint 锁时执行：`CreateWorld` 尚在启动 World 时到达的 `Checkpoint`，在 T1 之前返回 `WORLD_NOT_RUNNING`；
     - World 句柄中毒后，用原幂等键重试一个已提交的 Volatile `Checkpoint`，返回原来的帧（与 Durable 一致）；新的 Volatile `Checkpoint` 仍被拒绝；
     - `agentd` 准备 volatile cgroup 时先解冻它，被外部冻结的 cgroup 不再卡住辅助子进程；
     - R6 在 `VOL/objects/` 中保留的目录逐个记入警告日志，启动日志带 `volatile_orphans_removed`。
   - **补测（R-019，只改测试）**：
     - 封存之后、T2 之前的故障注入：`DestroyWorld` 使 T2 被拒，帧与其池内和 tmpfs 对象一并删除；此时崩溃，R3 回滚帧，tmpfs 对象留到 tmpfs 可用时由 R6 删除；
     - 实机测试框架先等测试 cgroup 清空，再由深到浅删除。
   - **S3 未支持**：预取器（已移出 S3）；块 Frame 的 `ExportPatch` 与 Inspector（S4）；网络（S5）。
12. **Phase 2 S4：Inspector VM 与 Firecracker 帧的 `ExportPatch`（R-020 设计，R-021 实现）**：
   - **接口**（`api_minor = 5`，proto 无字段变化）：
     - `ExportPatch` 的 base 与 target 都是 `DiskImage` 帧（`MaterializeBlock` 的产物、Firecracker World 的 Durable 或 Volatile Checkpoint）时，由一次性 Inspector VM 比较两块盘，返回与树帧格式相同、经同一校验器与渲染代码产生的补丁；SDK `export_patch` / `exportPatch` 不变；
     - 树帧与盘帧混合比较返回 `FAILED_PRECONDITION` + `INVALID_ARGUMENT`；
     - 两帧必须同一属主，请求不带 `owner` 也检查（`PERMISSION_DENIED` + `OWNER_MISMATCH`，`resource_id` 为 base）；两帧都须 `disk_clean`（`DISK_NOT_CLEAN`），即 Checkpoint 时做了 `syncfs`（SDK 的 `perform_syncfs` / `performSyncfs`，CLI 默认做）；
     - 未配置 Inspector 时返回 `UNIMPLEMENTED` + `DRIVER_UNAVAILABLE`；同时运行的 Inspector 达到上限时返回 `RESOURCE_EXHAUSTED`；超过时限返回 `DEADLINE_EXCEEDED`；客户端断开即取消；
     - 客体挂载某块盘失败、errno 不是 `ENOENT` / `ENODEV` / `ENOMEM` 时，返回 `FAILED_PRECONDITION` + `INVALID_ARGUMENT`，`resource_id` 为该帧；其余客体失败、协议违规与超限为 `INTERNAL`（与 tree 路径一致）；校验失败为 `UNSAFE_PATCH`；
     - 客体发来的文字只写入日志（截断到 512 字节、去掉控制字符），不进入返回状态。
   - **新参数**：

     | 参数 | 默认 | 说明 |
     |---|---|---|
     | `--fc-inspector-initrd` / `--fc-inspector-initrd-sha256` | 无 | Inspector 的 initramfs 与摘要；不给则不提供盘帧的 `ExportPatch`。可以与 `--guest-initrd` 是同一个文件 |
     | `--fc-inspector-mem-mib` | 256 | Inspector 的客体内存 |
     | `--fc-inspector-vcpus` | 1 | Inspector 的 vCPU 数 |
     | `--fc-inspect-timeout-secs` | 600 | 一次 `ExportPatch` 的总时限，含启动 |
     | `--max-concurrent-inspections` | 2 | 同时运行的 Inspector 上限，至少为 1 |

   - **流程**：
     - `meta` 锁内：检查帧种类、属主与 `disk_clean`，经池根分别打开两帧的盘对象，并核对 root 所有、`0444`、单链接、512 字节整数倍；之后删帧只会 unlink，不影响已打开的对象；
     - 锁外取许可，在阻塞线程中：把两份对象 `FICLONE` 成 `pool/worlds/i-<id>.{base,target}.img`（root `0600`；等长时 target 加长 1 MiB）→ 启动 Inspector（不配网卡，空 netns；先配 base 盘、后配 target 盘）→ 客体先报告两块设备的大小，宿主与副本长度逐一核对，防止盘序颠倒 → 客体先挂 base 并发完 base 的叶子，再挂 target，发改动与文件内容 → 宿主逐帧检查顺序与各项限额 → 拆除 VM、删除副本 → 最后校验并渲染；
     - 所有等待按不超过 250 ms 切片，每片检查取消标志与总时限；结果先按取消标志与时钟判断，再看出错的步骤。
   - **Inspector 的 initramfs**：`aos-guest --inspect` 是现有 `guest-image/build-guest-initramfs.sh` 产物的一种运行模式，可与 World 共用同一文件。单独配置的意义在于更换 Inspector 时不改变 World 的快照指纹（R-020 D11）。**本批之前构建的 initramfs 不含 inspect 模式，须用本批的 `aos-guest` 重新构建。** 更早的原型脚本 `build-inspector-initramfs.sh`（`inspector.cpio.zst`）与 R-020 设计（D4、D11）不符，已删除。
   - **信任边界**：
     - 宿主从不挂载、也不解析帧中的 ext4，解析发生在 Inspector 的客体内核里；
     - base 的叶子表来自客体，宿主无法独立核实：被恶意镜像攻破的 Inspector 可以操纵补丁内容，但仍受校验器与全部限额约束。"从 `TreeSubvol` 父帧取可信 base 树"的加固本批不做（R-020 评审裁定）；
     - 宿主为 base 树与改动花费的内存和 CPU 都有预算：条目数、路径字节、折叠键、分量数、前缀工作量与符号链接展开工作量。
   - **符号链接目标展开（R-020-N7）**：校验器对每次展开设单次工作量上限；Inspector 路径另把所有展开计入整包的前缀工作量预算（256 Mi）。tree 路径用同一校验器，自 R-027 起整个补丁同样以 256 Mi 为上限。
   - **内存默认值的适用范围**：客体内存要同时容纳 base 与 target 两张叶子表。256 MiB 面向一万到十万个文件的镜像；更大的镜像需要调高 `--fc-inspector-mem-mib`。内存不够时客体被 OOM，宿主看到连接断开，返回 `INTERNAL`。
   - **宿主内存估算**（按各上限常量推算，未实测）：单个请求在 `agentd` 中的峰值，常见补丁约 0.8 GiB；最坏情形（改动全是符号链接）约 1.0–1.1 GiB。同时运行多个 Inspector 时按 `--max-concurrent-inspections` 相乘（默认 2）。这些数由宿主的限额常量封顶，与客体报告的内容无关；不含渲染出的 `unified_diff`（文件内容的又一份拷贝，与 tree 路径相同）和 Inspector VM 自身的客体内存。
   - **更换客体内核时须核对**：Inspector 依赖客体内核以只读方式挂载可写副本时回放 ext4 日志、忽略 target 副本尾部多出的 1 MiB，并支持帧镜像用到的全部 ext4 特性。更换客体内核（或物化所用的 `mke2fs`）后须重跑下面的 aos-sandbox 实机测试（G18）。
   - **崩溃恢复**：不新增步骤。Inspector 的 cgroup 在 epoch 目录下，由 R2 删除；jail 随 jail 根由 R2 删除；副本在 `pool/worlds/` 下，由 R2 回收（实机测试验证）。
   - **实机验证**（真实启动 VM）：
     - aos-sandbox（G18，生产 initramfs 的 inspect 模式，客体内没有根盘与 busybox）：启动、双盘挂载与日志回放、加长 1 MiB 的 target、设备大小核对、改动与内容逐项比对；Inspector 的 initramfs 单独暂存与复用 World 的两种配置；target 不是 ext4 时在 `mount_target` 阶段报告 `EINVAL`；启动中取消与到时都远早于时限返回；每项之后不留 cgroup、chroot、挂载、netns 与副本；
     - agentd：Firecracker World 与 namespace World 做同样的改动，两条路径的补丁（条目、diff、BLAKE3）相同，Durable 与 Volatile 帧都如此；同一块盘的两帧补丁为空；混合比较被拒；superblock 被清零的 target 返回 `FAILED_PRECONDITION` 并指名该帧；两个 Inspector 运行时第三个被拒；导出过程中删除 target 帧，导出照常完成；客体不应答时客户端断开，VM 与副本随即清除、许可归还；导出中 `kill -9 agentd`，重启后无残留；客体不应答时到时返回 `DEADLINE_EXCEEDED`；每项之后 `worlds/`、jail、netns 与 cgroup 中都没有 `i-*`；
     - aos-store（实机 Btrfs）：源对象已 `unlinkat`（`nlink` 为 0）后 `FICLONE` 出的副本内容正确；
     - 盘序颠倒（客体报告的设备大小与宿主不符）由假客体的单元测试覆盖；
     - 两个 SDK 各有一条"Firecracker Checkpoint → `ExportPatch`"的实机用例。
   - **S4 未做**：各上限默认值、256 MiB 客体内存与 600 s 时限在真实大镜像上的余量（待裸金属实测）；网络（S5）。tree 路径 `ExportPatch` 的遗留项已在 R-027 完成，见下一条。
   - **tree 路径 `ExportPatch`（R-027）**：
     - 比较在阻塞线程上进行，同时最多 4 个，其余排队等待（不报错）；调用方断开后尽快停止。
     - base 与 target 必须属于同一属主，请求不带 `owner` 时也一样，否则返回 `PERMISSION_DENIED` + `OWNER_MISMATCH`。
     - 扫描目录树不再递归：以前很深的目录会让 `agentd` 栈溢出而中止。树中任何相对路径超过 4095 字节时拒绝导出，与 Inspector 一致。
     - 两棵树各自最多 100 万个条目（文件、符号链接和目录，含空目录），相对路径与符号链接目标合计最多 128 MiB，超出时拒绝导出（R-028）。
     - 整个补丁的符号链接展开工作量上限为 256 Mi，与 Inspector 一致，超出时返回 `PathThroughSymlink`。
     - `validate_entries` 对每个目录前缀只检查一次，也不再为每条改动重复查找 base 中仅大小写不同的同名项；Inspector 路径共用这段代码，同样受益。

---

13. **Phase 2 S5：Firecracker World 的 L1 出网网关（R-023 设计，R-024、R-025 实现；Namespace World 见第 18 项）**：
   - **沙箱内的用法**：客体 `aos-guest` 监听 `127.0.0.1:19080`，目标写在路径第一段：`http://127.0.0.1:19080/<host>[:<port>]/<path>`，例如 `OPENAI_BASE_URL=http://127.0.0.1:19080/api.openai.com/v1`。省略端口即 443。网关以 HTTPS 连接上游，并按路由注入凭证；World 里没有真密钥。它是反向网关，不能当 `HTTP_PROXY` 用。
   - **接口**（`api_minor = 6`）：
     - `CreateWorldRequest.egress`：至多 64 条路由，每条含 `host`（只接受 DNS 名）、`port`、`path_prefix`、`methods`、`credential`（运维文件里的标签）；为空即没有任何出网。CLI 为 `aos world create --egress-file <json>`，SDK 为 `create_world(egress=[EgressRoute(...)])` / `createWorld({ egress: [...] })`。`agentd` 低于 `api_minor 6` 时三者都拒绝发送，因为旧 `agentd` 会忽略该字段；
     - `WorldInfo.egress_state`：`NONE` / `ACTIVE` / `FAILED`。`FAILED` 表示网关已经结束且不会重启，World 继续运行但没有出网；需要出网时从帧重建 World；
     - 错误码：路由有误，或凭证不存在、不允许用于该路由，返回 `INVALID_ARGUMENT`（后两种消息相同）；网关不可用返回 `UNIMPLEMENTED` + `DRIVER_UNAVAILABLE`；运维文件有误返回 `FAILED_PRECONDITION`；审计空间不足返回 `RESOURCE_EXHAUSTED`。
   - **新参数**：

     | 参数 | 默认 | 说明 |
     |---|---|---|
     | `--gateway-worker-bin` | 与 `agentd` 同目录的 `aos-gw-worker` | 静态网关程序；不可用时 `agentd` 告警后照常启动，只是拒绝带 `egress` 的请求 |
     | `--gateway-config` | 无 | 凭证、`private_upstreams`、`upstream_addresses`、`owners`（后两项见第 17、19 项）、`proxy`（第 18 项）与 `extra_ca_file`；须为 root 所有且组和其他用户无任何权限。每次 `CreateWorld` 重新读取，已运行的 World 继续用旧值 |
     | `--audit-dir` | `<meta-dir>/audit` | 加密的出网审计，宜放在单独的盘上 |

     ```json
     {
       "credentials": {
         "openai": {"kind": "bearer", "value": "…", "host": "api.openai.com", "path_prefix": "/v1"},
         "anthropic": {"kind": "header", "header": "x-api-key", "value": "…", "host": "api.anthropic.com"}
       },
       "private_upstreams": ["llm.corp.internal:8443"],
       "extra_ca_file": "/etc/forkloom/corp-ca.pem"
     }
     ```

     `private_upstreams` 只为列出的 `host:port` 放行回环、RFC 1918 与 ULA 地址；链路本地地址要用 `upstream_addresses` 逐个列出，已知的云元数据地址始终拒绝。
   - **使用时要知道的行为**：
     - Firecracker World 的 Checkpoint 会中断正在进行的请求，客户端须自己重试；Checkpoint 之后可以立即发新请求；
     - 路由不记录在帧里：从快照创建的 World 只有它自己的请求里写明的 `egress`；
     - 客户端半关闭连接后，网关不保证返回剩余的响应；响应里的 `Location` 不改写，跟随到 `https://…` 的重定向会失败；
     - 每个 World 至多 64 个并发连接，新请求约每秒 100 个（突发 200）；
     - 同时有 8 个以上 World 查询没有应答的域名时，其他 World 的新请求会因为等不到解析线程而失败，World 的创建、Checkpoint 与销毁不受影响。
   - **审计**：
     - 记录按批写入（256 条或 5 秒），`agentd` 崩溃会丢失尚未写入的记录；
     - 每个 World 至多 64 MiB：到 63 MiB 时网关做完在途请求后退出，状态变为 `FAILED`。文件系统剩余空间低于 1 GiB 时不建立新连接。写入失败则杀掉该 World 的网关；
     - World 结束时先销毁密钥，再删除记录。目前没有读取接口，留存与导出待定。
   - **升级注意**：
     - **`agentd` 启动时会删除 `--audit-dir` 中以前运行留下的所有 World 的审计密钥与记录**，不认识的条目保留；需要旧数据的，升级前先移走；
     - 转发器在客体的 `aos-guest` 里，须用本批的 `aos-guest` 重建 initramfs。initramfs 摘要是快照指纹的一部分，**旧快照帧不能再恢复**；
     - `agentd` 的打开文件数上限低于 1024 时不提供出网。
   - **验证**：`linux_cold_fork_e2e` 的 `live_egress_*`（真实客体、真实网关、本地 HTTPS 上游），`control_plane` 的 `egress` 模块（真实网关，不启动 VM），`agentd` 单元测试中 `egress::gateway` 的违规网关用例。

14. **Firecracker World 的 L3 网络：按域名放行 TLS（R-030 设计，R-031、R-032 实现；Namespace World 见第 17 项）**：
   - **放行一个域名，等于允许沙箱里的代码向它发送任何数据。** 例如放行 `github.com`，不可信代码就能把数据推到别人的仓库。网关不解密，不能限制路径或方法；需要这类控制，或需要注入凭证时，用第 13 项的 `egress`。
   - **用途**：`pip`、`npm`、经 HTTPS 的 `git` 等自己建立 TLS 连接的程序，无需改配置或安装 CA。
   - **接口**（`api_minor = 7`）：
     - `CreateWorldRequest.tls_routes`：至多 64 条，每条含 `host`（DNS 名，不接受 IP；通配见第 19 项）与 `port`（省略即 443，不能是 53，不同端口至多 8 个）。CLI 为 `aos world create --allow-tls pypi.org --allow-tls files.pythonhosted.org`（可写 `host:port`），SDK 为 `tls_routes=[TlsRoute(host="pypi.org")]` / `tlsRoutes: [{ host: "pypi.org" }]`。可与 `egress` 同时使用；`agentd` 低于 7 时拒绝发送；
     - 共享平台分配给任何人的域名（`*.github.io`、`*.cloudfront.net` 等）、重复或格式有误的条目返回 `INVALID_ARGUMENT`；Firecracker World 而本机未启用网卡时返回 `UNIMPLEMENTED` + `DRIVER_UNAVAILABLE`；其余错误与 `egress_state` 同第 13 项。
   - **新参数 `--fc-net`**（默认关闭）：
     - 开启后每个 Firecracker World 都有网卡，没有路由的 World 什么也连不上；
     - 需要 `/dev/net/tun`、nf_tables（`inet` 与 `arp` 族）与 `nft` 命令。启动时完整试建一次，失败则告警并按未启用处理；
     - **必须使用本版本的 `aos-guest` 重建的 initramfs**：开启 `--fc-net` 而 initramfs 是旧的，所有 Firecracker World 都不能启动；
     - 有没有网卡是快照指纹的一部分：改变该参数后，之前的快照帧返回 `SNAPSHOT_INCOMPATIBLE`。
   - **沙箱内的行为与限制**：
     - 放行的名字解析为 `198.18.0.1`，其余 `NXDOMAIN`；`/etc/resolv.conf` 只在内存里被遮盖，不进入磁盘与补丁；镜像里的程序不能再监听 `127.0.0.1:53`；
     - 不支持明文 HTTP（`apt` 的默认源须改为 HTTPS）、直接连接 IP、SSH 形式的 `git`、QUIC 与其他 UDP；带 ECH 扩展的连接被拒绝；
     - 重定向到的域名也要放行，逐一写出或用通配（第 19 项）；
     - **宿主的 DNS 必须返回真实地址**：代理软件的 fake-IP 模式把所有域名都解析到 `198.18.0.0/15`，`agentd` 把它们当作禁止地址拒绝（审计里是 `SsrfBlocked`），放行的公网域名都连不上，第 13 项的 `egress` 也一样。须关闭该模式，或让 `agentd` 所在的主机使用不经它的 DNS；
     - `--gateway-config` 的 `private_upstreams` 对 `tls_routes` 同样有效：为 L1 列出的内网 `host:port`，写进 `tls_routes` 后沙箱可以在 TLS 里对它做任何事。`extra_ca_file` 只用于 L1；证书由客体自己验证，私有 CA 要装进镜像；
     - 没有放行的名字、ECH 等收到 TLS `unrecognized_name` 警报，连不上上游收到 `internal_error`，具体原因记在审计里；
     - 每个 World 至多 64 条同时存在的 TLS 连接（与 L1 的 64 条分开），新连接与 L1 合计每秒 100 个（突发 200），审计的限速也是合计的：沙箱内大量发起被拒绝的查询或连接时，它自己的 L1 请求会收到 429；
     - 双向空闲 600 s 的连接被关闭；双方都结束后，读得很慢的客体有 10 s 读完剩余数据，超过则连接被复位（同时收尾的连接超过 64 条时，最早的先被复位）；
     - Checkpoint 不中断源 World 的 TLS 连接（L1 会中断）；克隆里的旧连接被结束，克隆只有自己的请求里写明的路由。
   - **验证**：`linux_cold_fork_e2e` 的 `live_tls_*` 与 `live_fc_net_*`，`aos-sandbox` 的 `linux_firecracker_tests/net.rs`，`aos-gw-worker` 的 `live.rs`，`aos-gw` 的 `tunnel.rs`。另在真实沙箱里手工试过公网（2026-12-23，不在自动测试里；开发机的 DNS 是 fake-IP，所以上游地址取自公共 DNS，写进测试用 `agentd` 的 hosts 文件）：`pip install dulwich`，用 `dulwich` 经 HTTPS 克隆 GitHub 的公开仓库，用 Python 从 npm registry 下载一个包并核对摘要；没有放行的域名与明文 HTTP 被拒绝。`npm` 与 `git` 程序本身没有试过；低于约 6.12 的宿主内核没有测试过。

15. **每个属主一个套接字（R-036 设计，R-037 实现）**：
   - **用法**：`agentd --owners-file owners.json`，内容为 `{"owners": ["team-a", "team-b"]}`，每 5 秒重读一次；格式错误时保留原名单并记日志。每个属主得到 `<运行目录>/owners/<属主>/agentd.sock`。把**这个目录**（不是套接字文件）只读挂载进该属主的容器，客户端设 `FORKLOOM_SOCKET` 即可。`owner` 写自己的名字；协议也接受留空，但两个 SDK 的幂等键辅助函数要求非空。从名单里删除属主会断开它的连接、删除套接字，但不删除它的帧与 World。
   - **属主能做什么**：只能看到和操作自己的帧、World、`Pin` 与时间线；两个属主可以各有一条同名时间线。管理套接字（`0600`）仍可操作所有属主的东西，不受下面的上限约束。
   - **升级**：首次启动把元数据升到版本 2，**不能降级**：`v0.2.0` 会拒绝打开并原样保留。升级前请备份 `--meta-dir`。
   - **每个属主的上限**（除另行注明外，超过返回 `RESOURCE_EXHAUSTED`）：
     - 16 个连接、64 个进行中的请求；全部属主合计 256 个连接、192 个请求；一条请求消息 1 MiB（超过由 gRPC 层拒绝）；多出的连接直接被关闭；
     - `Exec` 的 stdout、stderr 各至多保留 256 KiB，要求更多返回 `INVALID_ARGUMENT`；可重放的输出 16 MiB（合计 64 MiB），超出后较早的结果被丢弃，重试得到 `OUTCOME_UNKNOWN`，不会再执行一次；
     - 4096 个帧、1024 个 `Pin`、1024 条时间线；一次 `ListFrames` 的答复 1 MiB；
     - 16 个运行中的 World（`--max-worlds-per-owner`，`0` 为不限），从创建到确实清理完都算；
     - `ImportTar` 与 `MaterializeBlock` 合计：全部属主同时 `--max-concurrent-tar-imports`（4）个，一个属主至多占一半；`ImportOci`：全部属主 2 个，每个属主 1 个。数据须在 600 秒内发完，超过返回 `DEADLINE_EXCEEDED`。管理套接字另有自己的名额；
     - `ListFrames` 全部属主轮流执行，每个属主至多一个在排队；
     - 全部属主合计同时一个 `ExportPatch` 或 `ExportChanges`：变更文件内容与 diff 各 64 MiB，两棵树各 30 万个条目，答复须在 60 秒内读完。
   - **经管理套接字也能看到的变化**：不同属主的同名时间线不再冲突（以前是 `OWNER_MISMATCH`），用错属主删除时间线得到"不存在"；补丁超过大小限制，对所有调用者都返回 `RESOURCE_EXHAUSTED`（以前是 `INTERNAL`）；`api_minor` 为 8。
   - **内存**：所有上限同时打满时，`agentd` 自身的内存低于为它保留的 1024 MiB；（`live_owners_at_every_limit_fit_into_the_memory_kept_for_agentd`）。被攻破的沙箱发回超大回复也已计入：超过该请求应有大小的回复会被拒收。管理套接字的请求不在其内。
   - **属主之间仍会互相影响**：连接、请求、导入与导出的总名额由全部属主共用，几个属主合起来可以占满，其他属主会收到 `RESOURCE_EXHAUSTED`，稍后重试即可；导入的名额最多被占 600 秒加上处理时间。

16. **在 Kubernetes 上部署（R-036 设计，R-038 实现）**：
   - **用法**：清单、镜像的构建方法与说明都在 `deploy/k8s/`，以其中的 `README.md` 为准（面向集群管理员）。没有发布镜像，须自行构建。每个业务命名空间是一个属主（第 15 项），其 Pod 不需要特权。
   - **只有 Namespace World**：与节点共用内核，只能连接管理员放行的 TLS 服务器（第 17 项），Checkpoint 只保存文件。`FIRECRACKER`、`Volatile` 与 `MaterializeBlock` 不可用。
   - **新参数 `--container-cgroup`**：`agentd` 作为容器的第一个进程运行时使用。它把自己移进容器 cgroup 的 `init` 子组，World 与 worker 放进 `forkloom` 子组，并挂载一份完整的 `/proc`（内核要求，World 看不到它）；需要 cgroup v2 命名空间、内存上限与 `CAP_SYS_ADMIN`。不在这样的容器里时拒绝启动，且不改动任何东西。
   - **内存按承诺分配**：容器上限减去 `--agentd-memory-reserve-mib`（1024），其余按每个 World 与 worker 的 `memory.max` 整份分配，不够就返回 `RESOURCE_EXHAUSTED`；cgroup 确实删除后才归还。因此一个属主用满自己的内存，不会让别的属主或 `agentd` 被杀。`--allow-memory-overcommit` 关闭这项检查。
   - **每个节点要装一个 systemd 设置**（`50-forkloom.conf`）：较新的 runc（实测 1.6.0；1.4.4 与 1.5.2 也含同一改动）与 systemd 253–258 搭配时有一个上游缺陷（`opencontainers/cgroups#112`，2026-12-24 时未修复）：任何一个沙箱超出内存，整个 `agentd` 容器都会被停止。缺少该文件的节点上 `agentd` 的 Pod 不会启动；对节点上其他容器的影响见 `deploy/k8s/README.md`。
   - **停止**：`agentd` 收到 SIGTERM 或 SIGINT 后，立即关闭各属主的套接字，管理套接字的请求最多再执行 `--shutdown-grace-secs`（10）秒，之后至多 5 秒退出。不用 `--container-cgroup` 时同样如此。
   - **更新或重启节点会结束该节点上的全部 World**，帧保留。客户端不用重新挂载，等新套接字出现后从帧继续。
   - **验证**：`linux_cold_fork_e2e` 的 `container` 模块（用 `unshare` 模拟容器）。另在两套单节点 K3s 上手工实测（2026-12-24，Ubuntu 24.04，Linux 6.8，systemd 255；Kubernetes 1.30.8 与 1.37.4）：安装、隔离、冒充、内存用尽、准入策略、更新与重启节点。未测：多节点、CRI-O、SELinux enforcing。

17. **Namespace World 的网络：按域名放行 TLS（R-040 设计，R-041 实现）**：
   - **用法与 Firecracker World 相同**（第 14 项）：`tls_routes`、`aos world create --allow-tls`。不需要 `--fc-net`、KVM、tap 或 nftables；需要 `aos-gw-worker` 与本版本的 `aos-guest`（旧的不认识 `--dns-fds`，带路由的 World 起不来，不带路由的不受影响）。带凭证的 HTTP 路由（`egress`）见第 18 项。
   - **属主能连什么由 `--gateway-config` 决定，默认什么都不能连**。经属主套接字的请求，域名与凭证都必须列在 `owners` 里；管理套接字不受限制。名单对两种 World 都有效，**升级后，已经在用属主套接字的 Firecracker World 也要先列名单**：

     ```json
     {
       "owners": {
         "team-a": {"upstreams": ["pypi.org:443", "git.corp.example:443"], "credentials": ["openai"]}
       },
       "private_upstreams": ["git.corp.example:443"],
       "upstream_addresses": {"mirrors.cloud.example:443": ["169.254.0.3"]}
     }
     ```

     - 不在名单里返回 `INVALID_ARGUMENT`（"is not allowed for this owner"）。文件有误时，属主只看到"管理员的配置无效"，细节在 `agentd` 的日志里，因为其中可能有别的属主的名字；
     - `upstream_addresses` 为一个 `host:port` 放行确切的地址，用于云厂商放在链路本地地址上的镜像站；已知的云元数据地址不能列，但这份名单不完整，管理员不要列任何元数据地址。一个名字解析出的**所有**地址都要被允许，否则拒绝连接；
     - `private_upstreams` 只能列属主改不了指向的名字。属主自己命名空间里的 Service 不行：它可以被改成 `ExternalName` 或换上任意的后端，沙箱就能经 `agentd` 连到集群和内网里的任何 TLS 服务器。把这种 Service 的地址写进 `upstream_addresses` 也一样，后端仍由属主决定；
     - 修改只影响之后创建的 World。要立即收回，须销毁正在运行的 World。
   - **`agentd` 按原样查找域名**：不套用 `/etc/resolv.conf` 的搜索域，`/etc/hosts` 里的普通条目也不再起作用。这同样适用于 Firecracker World；以前靠 hosts 条目指路的部署，要改用真正的 DNS。
   - **份额**：一个属主的全部 World 合计至多 64 个正在建立的连接、2 个解析线程（全部属主合计 256 与 8）。
   - **内存**：只有 TLS 路由的 World 另计 256 MiB：网关进程至多 128 MiB，其余 128 MiB 是它的上游套接字（由 `agentd` 创建，内核记在 `agentd` 名下）；有 HTTP 路由的见第 18 项。连接中断时，上游还没有收下的数据立即丢弃，不再占用内存；两端都正常结束的连接先等上游确认收齐，至多 10 秒，仍未收齐则丢弃，审计记为 `UpstreamError`。使用 `--container-cgroup` 时计入容器的总额。
   - **限制**：与第 14 项相同（`tls_routes` 只有到域名的 TLS，其他 TCP 见第 19 项；放行一个域名等于允许向它发送任何数据；私有 CA 要装进镜像）。连接从 `agentd` 所在的网络发出，在 Kubernetes 里业务命名空间的 NetworkPolicy 管不到它。镜像里的 `/etc/resolv.conf` 若不是普通文件或不存在的文件（例如目录，或指向别的挂载点的链接），带路由的 World 不能启动。
   - **验证**：`linux_cold_fork_e2e` 的 `live_namespace_*`（真实网关与本地 HTTPS 上游，glibc 与 musl 镜像各一），`linux_hardening_tests` 的 `net` 模块，`control_plane` 的 `egress` 模块，`agentd` 单元测试的 `egress::config` 与 `egress::gateway`。另在两套单节点 K3s 上手工实测（2026-12-25，环境同第 16 项）：没有 Secret、空名单、更新名单后生效、别的属主不受影响、集群里同名的 Service 不能冒充公网域名、内存计数。真实的公网只在 1.30.8 的云主机上试过：`pip install`、`npm install`、`git clone`（glibc 镜像），`apk add` 与 `git clone`（musl 镜像），以及经 `upstream_addresses` 访问云厂商链路本地地址上的镜像站；没有放行的域名、明文 HTTP、直接连接 IP、元数据地址、SSH，以及在放行的连接上改用别的 SNI，都被拒绝。未测：多节点、IPv6 单栈的上游。

18. **Namespace World 的 HTTP 路由，以及经公司代理出网（R-042 设计，R-044 实现）**：
   - **HTTP 路由（`egress`）的用法与 Firecracker World 相同**（第 13 项）：沙箱内访问 `http://127.0.0.1:19080/<host>[:<port>]/<path>`，网关以 HTTPS 连接上游并注入凭证。`agentd` 直接在 World 自己的回环上建监听，交给网关进程，不经过 `aos-guest`。可与 `tls_routes` 同时使用；属主只能用名单里的目标与凭证（第 17 项）。
   - **与 Firecracker World 的区别**：Checkpoint 不中断正在进行的请求；只有 HTTP 路由的 World 没有域名服务，镜像的 `/etc/resolv.conf` 保持原样。
   - **凭证的保护强度**：沙箱的环境、文件、进程与存档里都没有真密钥，但沙箱可以在路由允许的范围内使用它，所以 `methods` 与 `path_prefix` 要收窄。Namespace World 与节点共用内核，利用内核漏洞逃逸的人能拿到节点上的全部密钥；Firecracker World 中间多一层虚拟机。
   - **代理**：节点只能经 HTTP 代理出网时，在 `--gateway-config` 里写：

     ```json
     {"proxy": {"address": "proxy.corp.example:3128", "username": "forkloom", "password": "…"}}
     ```

     - `agentd` 为每条上游连接向代理发 `CONNECT`，两种路由、两种 World 都如此；网关进程与 World 都不需要为它做任何配置，代理的密码也只在 `agentd` 里。到代理的这一段不加密，密码与目标域名在其中是明文。不读 `HTTP_PROXY` 等环境变量；
     - `address` 是完整域名或 IP（IPv6 写作 `[fd00::1]:3128`），可以在内网，但不能是链路本地或云元数据地址。`username` 与 `password` 要么都写，要么都不写；
     - **列在 `private_upstreams` 或 `upstream_addresses` 里的目标始终直连**。其余目标经代理，`agentd` 既不解析名字也不检查地址，**所以代理自己必须拒绝连接内网地址与云元数据地址**；
     - 不少代理只允许 `CONNECT` 到 443 端口。会解密的代理要把它的 CA 装进镜像（TLS 路由）或写进 `extra_ca_file`（HTTP 路由），此时它能看到注入的凭证；
     - 代理拒绝、应答不合格或超过 8 KiB 时，HTTP 路由返回 `502`，审计记为 `ProxyRefused`。解析、连接与 `CONNECT` 合计至多 10 秒。
   - **内存**：有 HTTP 路由的 World 另计 384 MiB：网关进程至多 256 MiB，上游套接字 128 MiB。为此上游套接字的收发缓冲是固定的，HTTP 路由的比 TLS 路由的小，离上游较远时单条连接较慢；应答本来就限 16 MiB，大的下载应走 TLS 路由。
   - **`agentd` 自己数连接**：每个 World 每种路由至多 64 条上游连接。以前只由网关自己限制，被攻破的网关可以不归还；现在 `agentd` 把已交出的连接登记在 epoll 里，网关真正关闭后才归还名额。
   - **修正**：连接正常结束后，网关至多再等 10 秒，让读得慢的客户端收完。此前 HTTP 路由不等；TLS 路由虽然等，但同时有很多短连接结束时，慢的客户端会被挤掉而收不全。
   - **验证**：`linux_cold_fork_e2e` 的 `live_namespace_*`，其中有一个真实的 `CONNECT` 代理；`aos-gw-worker` 的 `live` 测试；`agentd` 单元测试的 `egress::proxy`、`egress::held` 与 `egress::gateway`。另在两套单节点 K3s 上手工实测（2026-12-25，环境同第 16 项）：经属主套接字使用凭证，别的属主用不到；`extra_ca_file`；内网目标直连，其余经带认证的代理；两种路由；内存计数；密钥与密码不在日志、帧与元数据里。在 1.30.8 的云主机上用假密钥访问过两家公网的模型 API，直连与经代理都得到对方的 `401`。未测：真密钥与流式应答，商用的代理与会解密的代理。

19. **其他 TCP 与通配域名（R-042 设计，R-045 实现，`api_minor = 9`）**：
   - **裸 TCP，只有 Namespace World 可用**：`CreateWorldRequest.tcp_routes`，至多 16 条，每条含精确的 `host` 与必填的 `port`（不能是 53）。CLI 为 `aos world create --allow-tcp db.corp.example:5432`，SDK 为 `tcp_routes=[TcpRoute(host=…, port=…)]` / `tcpRoutes`。用于 SSH、数据库与不加密的 HTTP。Firecracker World 返回 `UNIMPLEMENTED` + `DRIVER_UNAVAILABLE`。
     - 沙箱内每个这样的名字解析到它独有的地址（`198.18.1.1` 起），程序照常按名字连接。同一个名字的全部端口必须都在 `tls_routes` 或都在 `tcp_routes` 里，两种都需要时全部写成 `tcp_routes`；
     - 属主名单另有一项 `owners.<属主>.tcp_upstreams`：列在 `upstreams` 里的目标不能用作裸 TCP，反之亦然。内网目标同样要列进 `private_upstreams`；
     - 网关不看内容，也不能代为保管密码：**数据库密码与 SSH 私钥在沙箱里**，应使用权限最小的账号；服务器的身份由沙箱里的程序验证；
     - 与 TLS 路由共用 64 条连接的名额与 256 MiB 内存，空闲时限与收尾规则也相同。连不上上游时连接直接断开，原因记在审计里（`method` 为 `TCP`）。经代理时同样用 `CONNECT`，不少代理只允许 443 端口。
   - **通配，两种 World 都可用**：`tls_routes` 与 `owners.<属主>.upstreams` 接受 `*.hf.co`，代表它下面任意层的名字，不含 `hf.co` 本身；`*` 后面至少两段，`local`、`internal`、`localhost`、`arpa` 之下无效。多条路由都符合时，先用精确的，再用范围最窄的。
     - **只通向公网地址**：列在 `private_upstreams` 或 `upstream_addresses` 里的名字不能靠通配到达，属主名单里的通配也不覆盖它们，以及共享平台的名字；这些都要逐个写出；
     - **等于信任所有能在该域名下取得名字的人**，不要用于对象存储与托管平台的域名。内置的名单不完整，没有列出国内各家云的域名；
     - **经代理时 `agentd` 看不到地址**：代理能到哪里，通配就能到哪里，因此不要放行覆盖内网名字的通配。
   - **`agentd` 不再留下内存转储**：它启动时把 `RLIMIT_CORE` 的软限制设为 1，崩溃时内核不写核心文件，也不把内存交给转储程序，凭证因此不会落盘。只有一种情况做不到：硬限制被外面设成 0，而 `agentd` 又没有 `CAP_SYS_RESOURCE`（例如在 Kubernetes 上），这时启动日志里有告警；限制为 0 时内核仍会把内存交给转储程序。
   - **修正**：代理应答的行必须以 CRLF 结尾；只用 LF 的应答视为不合格。
   - **验证**：`aos-gw` 的 `names`、`control` 与 `tunnel` 测试；`aos-gw-worker` 的 `live` 测试；`aos-sandbox` 的 `linux_hardening_tests` 的 `net` 模块；`agentd` 单元测试的 `egress::config` 与 `egress::gateway`；`control_plane` 的 `egress` 模块；`linux_cold_fork_e2e` 的 `live_namespace_*`。另在两套单节点 K3s 上手工实测（2026-12-26，环境同第 16 项）：服务器先说话的协议、两个名字用同一端口、内网的明文 HTTP；只列在 `upstreams` 里的目标不能用作裸 TCP；通配范围内的名字若解析到内网或元数据地址，连接被拒绝，网关继续工作；经带认证的代理使用通配与裸 TCP，列为内网的名字不会经通配到达代理。`agentd` 真的崩溃时没有留下内存转储，只在 1.37.4 上试过。真实的客户端与公网只在 1.30.8 的云主机上试过：`ssh`、经 SSH 的 `git clone` 与 `git push`、`psql`（TLS，以及一次 5 MB 的查询）、`redis-cli`、`mariadb`，以及用 `*.pythonhosted.org` 与 `*.npmjs.org` 放行的 `pip install` 与 `npm install`。未测：数据库连接池与长时间空闲的连接、经真实的公司代理使用裸 TCP。

20. **没有 Btrfs 的存储池与磁盘限额（R-046 设计，R-047 与 R-048 实现，`api_minor = 10`）**：
   - **池可以在 XFS（推荐）或 ext4 上**，由 `agentd` 按文件系统自动选择，设计见 `ARCHITECTURE_V2.md` 第 3.1 节，节点的准备见 `deploy/k8s/README.md`。只有 Namespace World；块镜像与 Firecracker 仍需要 Btrfs。需要 Linux 5.19 或带有同等功能的发行版内核（Rocky Linux 9 与 Alibaba Cloud Linux 4 可以，Ubuntu 22.04 的 5.15 不行），启动时会实际试一次。
   - **存档会冻结 World**，直到它写过的内容复制完，至多 60 秒（`--checkpoint-freeze-max-seconds`），超时则存档失败、World 继续运行。同时复制的数目由 `--max-concurrent-copies`（2）限制。
   - **单个 World 的磁盘上限**：默认 10 GiB（`--world-disk-max-mib`），每 16 KiB 可有一个文件；建 World 时可以要得更少：`CreateWorldRequest.disk_limit_bytes`、`aos world create --disk-limit-mib`、SDK `disk_limit_bytes` / `diskLimitBytes`。只算 World 自己写的，不算帧里的。写满时 XFS 返回 `ENOSPC`，ext4 返回 `EDQUOT`，删掉一些可以继续。Btrfs 池没有这项限制，要求限额的请求会被拒绝。
   - **池的余量，三种文件系统都有**：默认 10%（`--pool-reserve-percent`）。`SystemService.GetPoolStatus`、`aos pool`、SDK `get_pool_status` / `getPoolStatus` 返回总量、剩余、余量与是否接受新的 World。各 World 的上限之和可以超过池的大小，这时池仍可能写满，算法见 `deploy/k8s/README.md`。
   - **待删除的 World 也有名额**：每个属主可以有与 `--max-worlds-per-owner` 相同数目的、文件还没删完的 World，再多的就继续占着 World 的名额，直到删完。反复"写满、销毁、重建"因此至多占用两倍的空间。例外：`agentd` 重启后不知道 `trash/` 里的 World 原来属于谁，不再计入名额，删完之前可能更多。
   - **合并层**：连续存档到 64 层后，从最后一帧建 World 会先把它合并成一层，至多 10 分钟；World 的租约从合并之后算起，客户端断开也不中断合并。
   - **内存**：带 `--container-cgroup` 时，分层池另扣 448 MiB：两个复制 worker 与一个合并 worker 各 128 MiB，删除 worker 64 MiB。
   - **修正**：磁盘较慢时，导入大于内存上限的镜像可能因内存不足失败，现在会等待写回；池没有挂上时，`agentd` 在建任何目录之前就拒绝启动。
   - **验证**：`aos-store` 的 `layered` 单元测试（含在每一步被杀）与 `disk_limits` 测试；`aos-unpack` 的 `layer_jobs` 测试；`linux_cold_fork_e2e` 的 `layers`、`disk` 与 `merge` 模块，并用 `FORKLOOM_E2E_POOL` 在 XFS 与 ext4 上重跑全部端到端测试。

21. **文件进出运行中的 World（R-049 设计，R-050 实现，`api_minor = 11`）**：
   - **四个接口**：`WorldService.ReadFile`、`WriteFile`、`ListDirectory`、`UnpackTar`；命令行 `aos world read | write | ls | unpack`；Python SDK `read_file`、`write_file`、`list_directory`、`unpack_tar`，TypeScript SDK 是同名的驼峰写法。由 `aos-guest` 执行，镜像里不需要 shell 或 `tar`，两种 World 都可用。
   - **写文件**：先写在旁边，再一次换上去，失败时原来的文件不变。`mode` 为 0 时沿用原文件的权限，新文件为 0644；末尾的符号链接会保留，写到它指向的地方。单次至多 `--max-import-mib`（256 MiB）。
   - **解包**：只接受未压缩的 tar，所有路径不能离开目标目录；忽略属主、设备与 setuid 位；目录的权限最后恢复，中途出错也会恢复，但已解包的内容会留下。
   - **读文件**：每次至多 512 KiB，SDK 与命令行自动接续，发现文件变了就重读（命令行直接报错）。这是尽力而为：要一致的内容，先停下写它的程序，或者先存档。
   - **先收齐，再等 World**：上传慢的客户端不占用 World。512 KiB 以内放在内存里，更大的暂存在池中，每个属主同时 2 个，合计 32 个。轮到它时重新核对租约与令牌：等待期间 World 若已被接管，就不再执行。`Exec` 现在也这样核对。
   - **`/proc` 下的路径一律拒绝**，包括经链接到达的，请用 `Exec`。
   - **需要新的 `aos-guest`**：镜像或 initramfs 里的较旧时返回 `DRIVER_UNAVAILABLE`，World 不受影响。Firecracker 须重建 initramfs。
   - **半途而废的上传**：客户端取消请求时，服务端看到的可能是"数据已经发完"：tonic 如此转述，Node 的 HTTP/2 更是先正常结束数据流，再取消。所以完整与否由内容说明：`WriteFile` 与 `UnpackTar` 发完数据后必须再发 `end`，否则什么也不做；`ImportTar` 的 tar 必须有结尾的零块，否则拒绝（v0.2.0 及以前没有这项检查，取消的导入可能得到缺文件的帧）；`ImportOci` 逐层核对摘要，一直如此。
   - **验证**：`aos-guest` 与 `aos-sandbox` 的单元测试；`agentd` 的 `files`、`caller` 与 `disk` 测试；`linux_cold_fork_e2e` 的 `files` 模块（三种池、Firecracker、命令行）与 `owners` 里的内存测试；两个 SDK 的测试。

22. **两帧之间可以应用的改动（R-049 设计，R-051 实现，`api_minor = 12`）**：
   - **接口**：`FrameService.ExportChanges`，服务端流；Python `export_changes`，TypeScript `exportChanges`，都一次收齐再返回，没收完整就报错；命令行 `aos frame changes` 只列出路径。`ExportPatch` 不变，它给人看，不能拿来应用：文本 diff 里没有二进制内容。
   - **结果**：每处改动的路径、种类、可执行位、链接目标与原样的内容，先删除后写入，各按路径排序。应用的步骤写在 proto 与两个 SDK 的 README 里。空目录、属主、时间与可执行位以外的权限不在结果里。
   - **`directory`**：只比较这个目录，外面的内容不打开，也不计入上限。须是规范的绝对路径（末尾没有 `/`），不能在 `.git` 里面。只在一帧里有，就都是新增或删除；两帧都没有返回 `FILE_NOT_FOUND`；它或上级是链接或文件返回 `FILE_REFUSED`。
   - **`exclude`**：至多 256 条，区分大小写，没有通配符。`.git` 这样的名字在任何深度略去；`/build/out` 是相对 `directory` 的确切位置。略去的路径全部列出，并给出每条规则略去的数目，包括 0。**略去的内容有没有改动，没有人看过。**
   - **要么全部，要么没有**：沿用 `PatchPathValidator`。没有排除的 `.git` 有改动、新链接是绝对路径、指向目录之外或指向略去的位置，或者名字在 Windows 上不能用，都返回 `UNSAFE_PATCH` 并指出路径。目录里有套接字、FIFO、设备或不是 UTF-8 的名字时也一样，不管有没有改动（`ExportPatch` 也是，以前是 `INTERNAL`）。有排除规则时，Windows 会当成同一个文件的其他写法（大小写、末尾的点或空格、`NODE_M~1` 这样的短名）也拒绝。
   - **仍然存在的限制**：在 K8s 上 `agentd` 读不了镜像里属于其他用户的私有文件，所以导出 Debian 镜像的整个根目录会失败（`FILE_REFUSED`，`ExportPatch` 也是，以前是 `INTERNAL`）；指定目录或排除它们即可。Firecracker 的盘帧返回 `DRIVER_UNAVAILABLE`，请用 `ExportPatch`。
   - **验证**：`aos-types` 与 `aos-store` 的测试，其中用随机的树反复导出、应用再比较；`agentd` 的 `changes` 与 `owners` 测试；`linux_cold_fork_e2e` 的 `changes` 模块（三种池，World 里真实的 `git commit`，K8s 上的那几项权限）与 `owners` 里的内存测试；两个 SDK 的测试。

## 三、下一阶段任务清单（Next：Phase 2 — Firecracker Live Hot-Fork Engine `v0.5`）

1. **`crates/aos-store` `BlockStore` 与 `Inspector VM` 块级补丁提取（`Forge` 负责）**：
   - 实现 `BlockStore`（`StoreObject<Block>` Btrfs `FICLONE` 块镜像克隆、零宿主挂载铁律）与只读无网 `Inspector VM` 块级 Diff 提取并接入 `Untrusted<RawPatchBundle>` -> `PatchPathValidator`。
   - 进度：`BlockStore` 已在 S1 完成（第二节第 9 项）；`Inspector VM` 块级 Diff 已在 S4 完成（R-020 设计，R-021 实现，第二节第 12 项）。
2. **`crates/aos-sandbox` `FirecrackerDriver` 热分叉与 `Volatile`/`Durable` 双档记忆帧（`Forge` 负责）**：
   - 严格按 `Guest FreezeAndSync -> VMM Paused -> Snapshot Create -> Disk FICLONE -> fsync -> VMM Resume -> PostForkReseed (VMGenID + 熵重种 + SOCK_DESTROY)` 顺序实现微虚拟机热快照与 O(1) `MAP_PRIVATE` 内存共享恢复；
   - 进度：S1 冷启动 World、S2 Durable 与 S3 Volatile 热快照及恢复已完成（第二节第 9、10、11 项）；预取器已移出 S3。
   - XSAVE：Firecracker v1.18.0 + 6.18 客体在 AMD Zen 3 + Linux 6.18 宿主上不带 `noxsaves` 也能正常启动（R-012 门禁）；S2 的快照恢复在同一主机上未见 `#GP`（R-014 门禁与 R-015 实机测试），其他 CPU 型号靠指纹拒绝。
3. **`agentd` / `aos-cli` / SDK 热分叉编排与池水位保护（`Mach` 负责）**：
   - 在 `agentd` 接入 `FirecrackerDriver`（`--driver firecracker`）、`Volatile` `tmpfs` 配额水位监控与 `Durable` 异步晋升（Promotion）。
   - 进度：`agentd` 已接入 `FirecrackerDriver`（`CreateWorld` 的 `FIRECRACKER`）；S3 的 Volatile 快照在 tmpfs 中预留空间，满时返回 `RESOURCE_EXHAUSTED`，不做水位监控；晋升是对恢复出的 World 做 Durable Checkpoint，没有异步晋升（第二节第 11 项）；经 `vsock` 的出网网关已在 S5 完成（第二节第 13 项），网卡与按域名的 TLS 直通已完成（第二节第 14 项）。
4. **已登记的非阻塞 P2 演进项（Phase 2/3 收敛）**：
   - `aos-store`：`safe_tar` 在 `reject_dotgit=false` 时将常规文件/硬链接 `.git` 代理路径一并纳入整包大小写/Unicode-NFD 折叠冲突检查；`import_local_dir` 改为流式管道以限制超大本地工作区峰值 RSS。
   - `agentd` + `aos-gw`：审计的留存期、导出与只读查询接口待定；L2（局部临时 CA）未做。
   - `sdk/typescript`：`live_e2e.test.ts` 在外部传入 `FORKLOOM_LIVE_SOCKET` 模式下使用独立临时目录初始化 `baseDir` 并显式关闭临时文件描述符；`sync-proto` 在仓库之外跳过同步，使 `sdk/typescript` 可单独打包。
   - `aos-sandbox`：启用 `CLONE_NEWCGROUP`；`aos-guest` 与工作负载分属不同 cgroup（`w-<id>/agent` 与 `workload`）。
   - `agentd`：`CreateWorld` 的克隆与启动、`DestroyWorld` 的拆除（R-013-N3）以及 `Checkpoint`（R-014 D6）已移到阻塞线程；`ExportPatch` 的扫描与比较也已移出（R-027）；`CreateWorld` 中其余的同步 I/O 仍在 tokio 工作线程上，待移出。
   - `agentd`：`API_MINOR` 随各刀提升，当前为 10，`control_plane.rs` 断言握手返回 `(1, 10)`（R-011-C1 已关闭）。
   - Inspector：各上限默认值、256 MiB 客体内存与 600 s 时限在真实大镜像上的余量待裸金属实测。
   - `aos-meta` / `aos-store`：隔离宽限期跨重启保持单调计时；清理文件名非 UTF-8 或含 `\` 的隔离对象。
   - `aos-store` 测试：R6 满池实机测试的前半段没有真正走到"池满时释放压舱文件再重试"的分支，需要另行构造元数据空间耗尽的场景（R-006-N1）。
   - OCI 导入：
     - 层缓存，即不同镜像之间共享层；
     - Exec 按镜像 `User` 运行；
     - 从镜像仓库拉取、zstd 层、旧版 `docker save` 格式；
     - 设备节点条目目前不会删除下层同路径的条目；
     - 大镜像导入时，`fsync_subvolume` 逐文件 `fsync` 的耗时待在裸金属上测量；
     - 第二遍完成后、T2 之前客户端断开，Frame 仍会提交（R-008-N6）；
     - 合并树每个名字在内存里存两份，名字字节上限只按一份计（R-008-N6）；
     - 断连测试补一个确定性用例：后台任务退出前，第二个导入必定被拒绝（R-008-C4）。
   - 隔离解包（R-009 设计定稿的已接受缺口）：
     - setuid/setgid 位的剥离只靠 worker 自身代码。`MaterializeBlock` 的 `mke2fs -d` 原样复制 setuid/setgid 位，Firecracker World 的根盘也不以 `nosuid` 挂载：正常镜像里的 `su`、`ping` 等需要这些位（R-012 设计第 4.7 节）。在支持非 root Exec（例如按镜像 `User` 运行）之前，决定是否扫描"源帧里本不该有的 setuid"；
     - 池空间：worker 可写满池，与 World 相同，靠压舱文件与超时缓解；
     - 起 worker 与建目标挂载的失败一律返回 `FailedPrecondition`，宿主 id 段用尽这类暂时的容量问题应改为 `ResourceExhausted`，其余意外错误为 `Internal`（R-010-C4 / N1）；
     - 测试还没有直接断言宿主 id 段已归还：`aos-sandbox` 可提供只读的占用计数，在串行测试前后比较（R-010-C3 / N3）；
     - `memory.max` 默认值（门禁 6）是在 ext4 目标上测的，在裸金属 Btrfs 池压测时重跑 `gate6_memory_peak_*` 留档（R-010-C5）。
   - Firecracker S1（R-013 的已知缺口）：
     - 客体在握手前退出时，`CreateWorld` 返回 `INTERNAL`，消息为 "the guest exited before the handshake"；是否换成更贴切的错误码待定；
     - Firecracker 的 socket 被换成符号链接时拒绝连接，这一点只在真实 Unix socket 上做了单元测试，没有在 VM 启动途中实测替换；
     - Firecracker World 里没有 `/dev/shm` 与 `/dev/pts`，依赖 POSIX 共享内存（如 Python `multiprocessing`）或伪终端的负载会失败；补上要改 `aos-guest --root-device` 并重建 initramfs、重跑 G8（R-013-C9）；
     - `FirecrackerDriver::spawn` 若以一个正在运行的 `WorldId` 调用，失败回滚会清理那个同名 World；`agentd` 用 128 位随机 id 不会触发，库调用方须自行保证（R-013-C2）；
     - `--mkfs-ext4-bin` 在预检与每次物化时按路径各打开一次，宿主 root 配置的路径若被替换，存在校验与使用之间的窗口；应打开一次、校验同一个 fd 后挂载它（R-013-C3）；
     - `--host-lock` 打开锁文件时未加 `O_NOFOLLOW`，也不校验目录属主；默认路径 `/run/forkloom/host.lock` 不受影响，不要把它指到共享目录（R-013-C4）；
     - `agentd` 重启后用同一幂等键重放 `MaterializeBlock`，不会发现 `pin` / `timeline` 被改了，时间线回填也不核对归属；与 `ImportTar` / `ImportOci` / `Checkpoint` 是同一类问题，应一起改为持久化完整请求摘要（R-013-C5）；
     - 命名空间 World 的 Exec 仍只限制每次读的等待时间，客体滴字节可以拖过 Exec 超时（直到 `DestroyWorld` 或租约到期）；Firecracker 已改为整次调用一个截止时间（R-013-N2），命名空间驱动应照做。
5. **Track B 裸金属基准补采（待租用 Stage 1 裸金属主机）**：在非嵌套裸金属 NVMe 主机补采 `F0-1/F0-2/F0-5/F0-6` 与 Phase 1/2 可外发权威延迟及 16 路克隆 `PSS` 基线。

> **备忘**：按 `AGENTS.md` 现行编制，主会话（`Arch-Zero`）负责研发，`fsck` 由创始人在外部调用 Gemini 系模型评审（`gemini-4-neon-high`，唯一评审），写代码与评审的模型来自不同厂商。`ARCHITECTURE_V2.md` 第七节（v2.2 补强）与 `meta/forkloom.redb` 独立 `ext4/XFS` 分盘定论已在 Phase 1 `v0.1.0` 生产代码中 100% 落地验证。

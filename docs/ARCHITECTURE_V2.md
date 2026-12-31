# Forkloom (`agentd`) 核心运行时架构与研发规划书（v2.1 · Gate 1 修订定稿）

> **文档状态**：Architecture & Roadmap Specification **v2.1**（已闭环首轮三大结构性硬伤，并合入红队 `fsck` Gate 1 复审全部强制修订项 A1~A7）  
> **v2.3 补充（2026-12-17）**：新增第九节，记录 Phase 2 已实现部分（S1–S3）的设计取舍；正文中与实现不一致之处已就地加注并指向第九节。2026-12-21 补入 S4（第 9.6 节）。  
> **所属仓库**：`forkloom-vm/forkloom`（核心主仓）  
> **系统定位**：运行在 Linux 内核之上的单机高密度有状态沙箱与整机运行态分叉运行时（Stateful Sandbox & VM Forking Runtime）

---

## 0. v1.0 -> v2.1 核心架构修正记录（显式撤回与加固）

| 原设计表述 | v2.1 最终架构决策 | 工程与内核事实依据 |
| :--- | :--- | :--- |
| 统一 `MountedView` 传给 Namespace 与 Firecracker | **彻底撤回**。在 Rust 类型层拆分为 `TreeStore`（目录树，服务 Namespace 冷分叉）与 `BlockStore`（块镜像，服务 Firecracker `virtio-blk` 热分叉） | Firecracker 无 `virtio-fs`，仅支持块设备；两者文件系统元数据所有权分属宿主内核与访客内核。 |
| 活宿主目录挂 `OverlayFS` / Phase 2 自研 `FUSE` | **彻底撤回**。全面弃用 `OverlayFS`，冻结自研 `FUSE`；采用**独立 Btrfs 存储池（子卷快照 + 稀疏 `ext4` 块镜像 `FICLONE` reflink）**，备选 `XFS reflink` 块后端。**后续调整**：没有 Btrfs 的节点可用 XFS 或 ext4 上的分层池，它的下层是池内不可变的层，不是活目录（第 3.1 节） | 活目录做 `lowerdir` 属内核未定义行为；本地工作区导入统一改为 tar 流安全解包成不可变 Base 子卷；`Turso AgentFS` GitHub Issue `#228` 已证实 FUSE+SQLite 在多核编译下存在约 10x 性能瓶颈。 |
| `FrameId` = 全盘 `blake3` Merkle Root | **撤回**。`FrameId` 改为随机 128-bit ID（不依赖时钟排序，血统完全由显式 `parent` 指针表达） | 全盘求哈希是 $O(\text{数据量})$，且 WSL2 休眠唤醒存在时钟跳变，不依赖单调时间戳排血统。 |
| 基于请求指纹命中的“LLM 确定性重放” | **撤回确定性承诺**。改为**快照闪回 + 分段加密 I/O 审计日志 + 回归测试按序录制回放（发散即报错 `Divergence`）** | 工具输出任意时间戳/PID 差异都会导致后续 LLM 请求指纹失效；状态回退直接靠恢复 `Frame`。 |
| `Staged` 状态崩溃前滚（Roll-forward） | **撤回前滚（A4）**。恢复规则极简化：**凡非 `Committed` 状态的帧在恢复时一律回滚清理**，客户端凭幂等 `RequestId` 重试 | 稀疏内存文件长度无法检测撕裂写，前滚会静默恢复损坏的 VM，且破坏 `T3` 唯一提交点不变式。 |
| 18 个月含三路合并、CRIU、Web UI、分布式集群 | **全部移出 18 个月主线**。源码合并交由 `git`；SDK 用 gRPC 瘦客户端替代 `napi-rs`；专注打穿单机高可靠运行时 | 将 6~10 人年范围收敛至 1~2 名精锐架构师可高质量交付的核心壁垒。 |

---

## 一、全球竞品真实边界与破局定位

基于公开文档、源码仓库与社区 Issue 核查（基准：2026 年）：

| 竞品 | 底层隔离与存储架构 | 已核实的架构边界与局限 | `Forkloom` 的差异化切入点 |
| :--- | :--- | :--- | :--- |
| **Morph Cloud** (`Infinibranch`) | 闭源 `MorphVM` + 闭源存算分离 `MorphFS` | 核心运行时完全闭源，不支持私有化单机自托管；公开文档未披露出网凭证防反射机制与冷热边界条件。 | **Apache-2.0 开源单机自托管运行时**，面向科研实验室与企业内网自有裸金属大内存服务器零外部重依赖部署。 |
| **Fly.io Sprites** | Firecracker + 自研 `SBD`（S3 over NBD + `ext4`，见 `fly.io/blog/sprites-block-device`） | 官方 Checkpoints 文档写明**仅保存磁盘层、不含运行态内存与进程**（恢复需重启 VM）；公开 API/CLI 缺失从快照 `fork` 的原生接口（见 Fly Community `#27838`）。 | 原生提供 **`fork(N)` 整机运行态热分叉**（同步捕获内存与块设备），保留已预热进程与 Guest 内本地回环连接。 |
| **E2B** (`e2b-dev/runtime`) | Firecracker + `userfaultfd` 内存懒加载 + CoW rootfs | 单机自托管（`embed/`）仍需编排 PostgreSQL、Redis、ClickHouse、Orchestrator 等多个外部组件；`e2b-dev/infra#1421` 等讨论反映守护进程异常退出时存在残留 VM/`veth` 清理难题。 | **零外部数据库依赖**（内嵌 `redb` ACID 状态机）；通过 `daemon_epoch` 纪元围栏在守护进程重启时确定性清剿残留资源。 |
| **Turso AgentFS** (`tursodatabase/agentfs`) | `fuser` (FUSE) + 单文件 `SQLite/libSQL` + `unshare` | 共享宿主机内核、无网络隔离与内存快照；受 FUSE 跨态同步与 SQLite 单写锁制约，多核构建（如 `make -j10`）存在显著写吞吐退化（见 `agentfs#228`）。 | 直接使用内核原生文件系统（Btrfs 子卷 / `virtio-blk` 原生 `ext4`），零 FUSE 转发开销，配齐 KVM 硬件隔离。 |
| **Dagger `container-use`** | Docker/BuildKit 容器 + 本地 `git worktree` MCP | 共享内核容器隔离，密钥在容器内直接解析，无防注入出网网关，无内存态快照分叉。 | 将 MCP 定位为上层轻量生态适配器，底层专注构建微虚拟机热分叉与宿主机侧凭证网关。 |

---

## 二、核心概念模型与系统进程边界

### 2.1 四个核心原语与持久性契约
1. **`World`（运行实例）**：绑定特定驱动（`Namespace` 半可信冷实例 或 `Firecracker` 不可信微虚拟机实例）的活动沙箱，独占可写根卷与独立网络命名空间。**明确契约：运行态 `World` 不跨 `agentd` 重启存活；需要跨重启保留的状态必须显式提交为 `Durable Frame`。**
2. **`Frame`（不可变状态帧）**：由 128-bit ID 与显式 `parent: Option<FrameId>` 构成血统 DAG。严格区分两类持久性等级（**A1~A3 修订**）：
   - **`Durable Frame`（落盘持久帧）**：全部产物（只读子卷，或块镜像 + 内存镜像 + `vmstate`）均落入持久化存储池并完成 `fsync`，跨宿主机断电重启可恢复（受相同 Firecracker 版本、Guest 内核摘要与兼容 CPU 特性约束，元数据记录版本指纹并在恢复时强校验）。
   - **`Volatile Frame`（易失高速帧，仅用于单次开机内的 RL/MCTS 高频树搜索）**：内存镜像存放于受严格配额限制的独立 `tmpfs` 挂载点（如 `mount -t tmpfs -o size=<budget>`，耗尽时显式返回 `ResourceExhausted` 错误，绝不触发宿主机内核 OOM），磁盘仍用存储池 `FICLONE`。
   - **跨级铁律**：任何帧的持久性等级不得高于其物理依赖的任何产物；**严禁持久 `Timeline` 的头指针指向 `Volatile Frame`**；从 `Volatile` 父帧派生 `Durable` 子帧时，必须将完整内存镜像拷贝落盘至存储池并完成 `fsync`（耗时与 Guest 内存大小及磁盘写带宽成正比）。每个已封存的内存镜像文件均为自包含只读文件，**严禁对任何已封存 `mem` 文件做原地修改**（防止破坏正通过 `MAP_PRIVATE` 映射该文件的运行中克隆实例）。
3. **`Timeline`（持久时间线指针）**：仅允许指向已提交的 `Durable Frame`，通过 `redb` 事务原子 CAS 推进。
4. **`Capability`（网络与凭证契约）**：绑定 `(net_slot, world_id, daemon_epoch)` 三元组的出网路由策略、流量配额与外部凭证代填规则。

### 2.2 宿主机最小权限双进程架构

```mermaid
flowchart TB
    subgraph Clients["客户端层 (锁步版本号 + 协议版本协商 RPC)"]
        PY["Python SDK (grpcio)"]
        TS["TypeScript SDK (@grpc/grpc-js)"]
        CLI["aos CLI (Rust)"]
    end

    subgraph Host["Linux 宿主机"]
        subgraph Agentd["agentd 守护进程 (管理控制、存储池、沙箱编排)"]
            API["gRPC Server (默认仅监听受限 UDS)"]
            META["aos-meta: redb 单写者组提交器 & 纪元恢复器"]
            STORE["aos-store: Btrfs Pool (TreeStore + BlockStore)"]
            SBX["aos-sandbox: NamespaceDriver & FirecrackerDriver"]
            INSP["Inspector VM 调度器 (一次性无网只读补丁提取)"]
        end

        subgraph Gateway["aos-gw 独立凭证网关进程 (独立 UID / 无权访问存储池)"]
            GW_FENCE["daemon_epoch 纪元围栏校验器"]
            L1["L1: vsock 显式网关 (BASE_URL 转发 / SigV4 重签)"]
            L2["L2: 局部临时 CA MITM + 流式 Aho-Corasick 防反射"]
            L3["L3: 白名单 DNS + 按 SNI 直通 (禁共享平台后缀)"]
            AUDIT["分段 AEAD 加密哈希链审计器"]
        end
    end

    Clients -->|"gRPC over UDS"| API
    Agentd <-->|"受控管理通道: 注册/撤销 (slot, world, epoch)"| GW_FENCE
    API --> META & STORE & SBX & INSP
```

---

## 三、`aos-store`：双模类型安全存储引擎

### 3.1 存储池布局与默认属性（合入 `fsck` 审查修正）
在 `/var/lib/forkloom/pool` 挂载独立 **Btrfs 存储池**（备选 `XFS reflink` 作为纯块模式后端）：
- **块镜像默认保留 Btrfs CoW 与数据校验和**：不使用全局镜像 `NOCOW`（因为 `NOCOW` 文件一旦执行 `FICLONE` 共享，首次覆盖写依然触发 CoW，却永久丧失数据块校验和）；具体 extent 碎片对 `FICLONE` 耗时的影响由 Phase 0 实测数据裁决是否切换 `XFS` 块后端。
- **`meta/` 分盘存放（以 `HANDOFF.md` Phase 0 实测转向定论为准）**：`forkloom.redb` **存放于 Btrfs 数据池之外**的独立宿主机 `ext4/XFS` 目录（如 `/var/lib/forkloom/meta/forkloom.redb`），**不再放入 `/var/lib/forkloom/pool/` Btrfs 池内**（F0-1 实测同池快照全局事务使 `redb` 提交 P99 显著升高；F0-4 实测池写满 `ENOSPC` 时同池删除事务 100% 失败）。`meta/` 目录**严禁**对其创建子卷快照或 reflink；其所在宿主文件系统若为 `ext4/XFS` 则无需 `NOCOW` 处理，池内 `pool/` 仅存放受管对象与 `quarantine/`。
- **防死锁压舱石与池护栏**：启动时强制检查禁用 `qgroups` 与 `autodefrag`；预分配 `ballast` 压舱文件（生产 `2GiB`，WSL2 小池按比例配置），并在 Phase 0 验证池满释放压舱文件后 `redb` 删除事务可正常提交。

**没有 Btrfs 的节点：XFS 或 ext4 上的分层池。** `agentd` 按池所在的文件系统自动选择，两种布局不能混用。只有 Namespace World；`MaterializeBlock` 与 Firecracker 仍然需要 Btrfs。
- **帧由层组成**：`layers/l-*/t` 是一层的目录树，写好并落盘之后才改名到位，此后不再改动；帧目录里只有一个文件 `layers`，自上而下列出它的层，至多 64 层。用满 64 层的帧，在从它建 World 之前先合并成一层。层的引用计数只在内存里，启动时从各帧重建；任何一帧的名单读不出来，这次运行就不删除任何层。
- **World 的根**：World 的第一个进程在自己的用户命名空间里，用 `OverlayFS`（`userxattr`）把帧的各层与自己的上层叠在一起，随后卸掉层的目录。`agentd` 与宿主的挂载表里没有这些挂载。
- **存档**：冻结 World，由隔离的 worker 把它的上层复制成新的一层（XFS 上 reflink，ext4 上复制内容），解冻，再落盘、提交。冻结有时限（默认 60 秒），超时则存档失败，World 继续运行。同时复制的数目有限，每个属主至多一个，其余排队。复制期间租约到期不影响这次提交；World 被接管或销毁则提交被拒绝。
- **删除**：只改名到 `trash/`，由后台的 worker 逐个删除。`agentd` 自己在 K8s 上没有权限进入 World 建的目录。
- **读取**：`ExportPatch` 与 `ExportChanges` 在一个有自己挂载命名空间的线程里挂载两帧，线程结束挂载即消失。
- **启动**：先在池里实际试一次叠加；`aos-meta` 的恢复成功之前，除改名外不动池里原有的东西。
- **合并**：由隔离的 worker 从一个只读的 `OverlayFS` 里读出整帧，写成新的一层；新层落盘之后才改写帧的名单，旧层在新名单落盘之后才放掉。任何一步崩溃，帧要么是旧的 64 层，要么是新的一层。同一帧只合并一次，所有等它的请求得到同一个结果；同时只有一个合并，各属主轮流。
- **限额**：每个 World 的上层是一个项目配额（project quota），限制字节数与文件数，因此池要带 `prjquota` 挂载，否则 `agentd` 拒绝启动（`--allow-unlimited-disk` 放行，只供试用）。
- **余量（Btrfs 池也有）**：池始终留出一部分（默认 10%）：低于它就拒绝新的 World 与导入，存档可以用到只剩四分之一。存档按 World 已写的量预订空间，复制途中越线则中止。

### 3.2 OCI 镜像与本地目录的不可变导入
1. **OCI 镜像导入（`FrameService.ImportOci`）**：
   - **传输与校验**：客户端把 OCI 镜像布局的 tar 流式送入 `agentd`，暂存于池内匿名 `O_TMPFILE` 文件（崩溃后不留有名对象）。每个 blob 在解析或解压之前先校验 sha256 与大小，每层解压后再校验 `diff_id`。
   - **两遍解包**：
     - 第一遍只读各层头部，在内存中按 OCI 层语义算出合并结果。删除标记只作用于更低的层；硬链接绑定到它出现时目标所指的文件。
     - 第二遍只把留下的条目经 `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)` 写入一个空子卷，再封存为只读 Frame。整个过程无需在不可信目录树里覆盖或删除。
     - 全部校验与第一遍都在 T1 `Preparing` 之前完成。
   - **暂不做层缓存**：不同镜像之间不共享层，需要时再改为逐层只读子卷链。
   - **隔离解包进程**：生产后端的 `ImportTar` 与 `ImportOci` 中，凡是解析不可信字节的步骤都在独立的静态 worker `aos-unpack` 里完成，每次导入一个，没有进程内回退：
     - **隔离**：独立的 `user / mount / pid / net / ipc / uts` 命名空间；uid 映射 `0 → H`（65536 个，与 World 共用宿主 id 池）；根是只读 tmpfs，只有 worker 自身，没有 `/proc`、`/dev`；能力只留 `CAP_CHOWN | CAP_FOWNER`；`no_new_privs`；baseline seccomp 之外，worker 读任何输入前再装一层白名单（无 `ioctl`、`*xattr`、`mknod*`、`execve`、`socket`、`sendmsg`、可执行内存）；独立 cgroup（`memory.max` 默认 1 GiB、`pids.max = 1`、不用 swap）。
     - **输入与目标**：输入（`ImportTar` 的 `memfd`，`ImportOci` 的暂存文件）以只读方式重新打开后交给 worker；目标在 T1 之后才建，是空子卷的 idmapped 分离挂载（`nosuid,nodev,noexec`），经 `SCM_RIGHTS` 递给 worker。worker 看不到任何池路径。
     - **`agentd` 一侧**：把 worker 的每条回复都当作不可信输入，限长、校验摘要与镜像配置上限；读帧带墙钟超时（默认 1 小时）和取消检查，客户端断开即 `SIGKILL` worker。先收尸、关闭所有通往目标的 fd，再封存或销毁子卷，最后 T2 或删除 Frame。
     - **前提**：`agentd` 以 root 运行于 x86_64、cgroup v2 可用、worker 二进制存在，否则两种导入都返回 `FailedPrecondition`。Dev 后端不变，不得接收不可信输入。
     - **剩余风险**：剥离 setuid/setgid 位只靠 worker 自身代码（World 内 `no_new_privs` 使其不生效）；池空间耗尽与 World 相同，由压舱文件与超时缓解。
2. **本地工作区导入（替代原活目录挂载）**：CLI / MCP 将宿主本地 Git 工作区打包为可信 tar 流传入 `agentd`，走同一安全解包管线生成不可变 `Base Frame`，彻底杜绝直接挂载宿主活目录。
3. **块镜像物化（`Tree -> Block`）**：在与解包**完全一致的 `userns` UID/GID 映射上下文**内执行 `mkfs.ext4 -d <subvol>` 生成稀疏块镜像（避免容器内文件属主偏移），明确声明物化过程为整盘写入，耗时与实际文件总字节数成正比（仅在首次导入模板时发生一次，后续分叉均走 `FICLONE`）。**实现（S1）**：`MaterializeBlock` 在独立的隔离 worker 中运行固定摘要的静态 `mke2fs`，隔离方式与 `aos-unpack` 同类，见第 9.2 节。

### 3.3 存储持久性类型区分（修正 A1）
在类型系统中显式区分落盘持久证明 `Persisted<T>` 与本机当次开机有效证明 `Ephemeral<T>`（携带 `boot_id`）：

```rust
pub mod kind {
    pub enum Tree {}   // 宿主内核拥有元数据（Namespace 冷分叉）
    pub enum Block {}  // 访客内核拥有原始块元数据（Firecracker 热分叉，宿主严禁 mount）
}

/// 落盘屏障证明：已完成 fsync(file) + fsync(parent_dir) 或 Btrfs 同步快照提交
pub struct Persisted<T>(T);
/// 易失内存证明：存放于受配额管控的 tmpfs，绑定当前宿主 /proc/sys/kernel/random/boot_id
pub struct Ephemeral<T> { inner: T, boot_id: u128 }
```

### 3.4 零信任补丁导出与双路径强校验
无论是 `TreeStore`、工作 VM 内快速自报路径（`GuestReported`），还是基于一次性无网微虚拟机的 `InspectorVm` 路径，**凡来自沙箱的补丁流一律封装为 `Untrusted<PatchBundle>` 并强制通过同一宿主侧校验器**：
- 拒绝任何包含 `..`、绝对路径、NUL 字节、符号链接逃逸或触碰 `.git/` 内部目录的变更条目；
- 检测并拒绝**大小写折叠冲突路径**（如同时新增 `Foo.ts` 与 `foo.ts`），确保补丁在 Windows / macOS 宿主机应用时安全无损；
- **帧落盘清洁度强校验（修正 A6b）**：仅标记为 `DiskClean`（捕获前已在冻结态完成 Guest `syncfs`）的块镜像允许送入 `InspectorVm` 提取磁盘 Diff；对未刷盘帧调用 `InspectorVm` 直接返回明确错误，杜绝因数据滞留 Guest 页缓存导致补丁静默漏文件。

给程序用的是 `ExportChanges`（R-049 设计，R-051 实现，`api_minor = 12`）：原样的内容，限定目录，可以排除。它经过同一个校验器，另有两点：
- **先删除，再写入**，所以一个目录可以变成链接。删除对照基线里的全部链接，写入对照基线与本次的链接。
- **排除了什么，校验器就不知道那里是什么**，应用的一方那里也可能不同。所以新的链接不能指向或穿过它，换一种写法的同一位置也不能写。略去的路径全部告诉调用方。

---

## 四、`aos-meta`：唯一提交点、无前滚恢复与隔离区安全 GC

### 4.1 写入顺序与状态转换不变式（修正 A1 ~ A4）
1. **I1 意图先行**：创建任何池对象或 `tmpfs` 文件前，先在 `redb`（组提交 Actor，`Durability::Immediate` + 两阶段提交）写入 `T1: FrameState::Preparing { intent, durability, boot_id }`。
2. **I2 存储等级对齐**：`Durable` 帧的所有产物必须持有 `Persisted<T>`；`Volatile` 帧允许 `mem` 持有当前 `boot_id` 的 `Ephemeral<MemImage>`，但其父帧与关联磁盘对象不得反向被任何 `Durable` 帧依赖。
3. **I3 单点原子提交（废除 Staged 前滚）**：产物就绪后，在单一事务 `T2` 中原子完成 `Preparing -> Committed`、更新 `Hold` 集合（`Pin` 类型强制附带 `lease_until` 租约防客户端死锁泄漏）、可选推进 `Timeline` CAS（仅限 `Durable` 帧）及记录幂等 `RequestId`。
4. **I4 崩溃恢复铁律（唯回滚原则）**：启动恢复时，**任何状态不是 `Committed`（即处于 `Preparing`）的帧无条件回滚销毁**，绝不尝试猜测稀疏内存文件完整性做前滚。

### 4.2 安全启动恢复与防误删孤儿隔离（R0 ~ R9，修正 A1 / A5 / A7）
1. **R0 池防呆与空库保护（A5）**：获取 `pool/.lock`（校验池与外置 `meta/` 的 `POOL_UUID` 配对）；**若池 `objects/` 目录非空而独立宿主机 `meta/forkloom.redb`（位于 Btrfs 池之外，如 `/var/lib/forkloom/meta/forkloom.redb`）缺失或损坏无法打开，立即拒绝启动并报警**（严禁自动初始化新空库后触发孤儿清扫误删全池数据！）；校验 `POOL_UUID` 一致。
2. **R1 纪元递增与跨重启 `Volatile` 失效（A1）**：读取宿主 `/proc/sys/kernel/random/boot_id`；`daemon_epoch += 1` 写入 `redb`。若检测到 `boot_id` 与上一纪元不同，立即将所有 `Volatile` 状态的 `Committed` 帧批量置为 `Expired`，移除其全部 `Hold` 并排队回收其磁盘克隆文件。**实现（S3）**：这些帧移入 `Deleting`（原因 `StaleBoot`），并清除其 `Hold`；紧接 R1 另有一步：tmpfs 可用时，内存对象已不在 tmpfs 中的本次开机 Volatile 帧同样移入 `Deleting`，见第 9.5 节。
3. **R2 旧纪元进程与网关围栏清剿（A7）**：
   - **网关纪元围栏**：首先连接 `aos-gw` 下发新 `daemon_epoch`，强制 `aos-gw` 立即作废所有 `< current_epoch` 的 `(slot, world, epoch)` 凭证绑定并清空对应连接状态，收到确认后方继续；
   - **进程树全歼**：所有沙箱与 `jailer` 子进程在创建时均通过 `clone3(CLONE_INTO_CGROUP)` 直接放入 `/sys/fs/cgroup/forkloom.slice/epoch-<e>/w-<id>`，恢复时对旧纪元 cgroup 写入 `cgroup.kill` 确保零漏网进程；回收网络槽位（每个 World 用自己的 netns，不做 NAT 也不用连接跟踪，因此无需 `conntrack -D`，见第 9.8 节）；将旧纪元活动 `World` 置为 `Lost`。
4. **R3~R5 确定性清理**：回滚全部 `Preparing` 帧，续完所有 `Deleting` 帧的物理删除。
5. **R6 带隔离区与熔断阈值的孤儿回收（A5）**：扫描 `objects/` 中不在活跃集合内的受管命名对象——**若孤儿对象数量超过安全阈值（如 > 50 个或占池总对象 > 10%），立即中止自动清理并拒绝启动，提示人工核查是否误恢复了旧版 `redb` 备份**；阈值内的少量崩溃孤儿先 `rename` 移入 `pool/quarantine/<epoch>/` 保留宽限期（如 24 小时）后，由 `agentd` 周期 GC 物理销毁；宽限期同时按墙钟与单调时钟计算，墙钟跳变不会提前清除；上次运行（或未启用 GC 的旧版本）留下的隔离对象，至少在本次启动运行满 1 小时后才会清除；只读子卷以只读快照迁入隔离区后再删除原子卷，全程不会变为可写；池满时释放压舱文件重试一次。

---

## 五、`aos-sandbox`：确定性捕获顺序与热分叉协议

### 5.1 严格线性的热快照捕获顺序（修正 A6）
彻底消除异步块 I/O 与客体页缓存竞态，热 Checkpoint 严格按以下串行步骤执行：
1. **Step 1（客体冻结与刷盘）**：`agentd` 经 `vsock` 通知母 VM 内 `aos-guest` 执行可选 `pre_freeze` 钩子 -> 置 `aos.workload/cgroup.freeze = 1` 并轮询 `cgroup.events` 确认 `frozen == 1` -> 默认执行 `syncfs()` 将客体脏页刷入块设备 -> 返回 `FrozenAck { disk_clean: true }`。
2. **Step 2（暂停 VMM）**：调用 Firecracker `PATCH /vm { state: "Paused" }`（此时虚拟 CPU 停止，无新块请求产生）。
3. **Step 3（排空并生成 VM 快照）**：调用 `PUT /snapshot/create` 写出 `vmstate` 与 `mem` 文件（确保 VMM 在途块 I/O 完全排空落盘）。
4. **Step 4（克隆块镜像并持久化）**：对已静止且排空的根块镜像执行 `ioctl(FICLONE)` 生成封存盘 `f-<id>-disk.img`，随后对 `mem`、`vmstate`、`disk.img` 及其父目录执行 `fsync` 拿到 `Persisted<T>`（或 `Volatile` 模式下的 `Ephemeral<MemImage>`），最后提交 `redb` 事务 `T2`。

> **注（v2.3，S2/S3 实现）**：实际顺序在上述四步基础上有调整：快照写入 World 启动时就挂入的暂存文件，暂停期间把它们与盘 `FICLONE` 成 root 新建的帧对象，克隆之后再校验大小，然后截断暂存文件、恢复 VMM 并解冻源 World；`Volatile` 的内存在 VMM 恢复运行之后才复制进 tmpfs 中的帧对象。见第 9.4、9.5 节。

> **注（Namespace 冷分叉 seccomp 细节）**：`NamespaceDriver` 拦截 `BTRFS_IOCTL_MAGIC` 防止容器内建子卷时，规则必须设为返回 `EOPNOTSUPP` 错误码而非 `SECCOMP_RET_KILL`，确保容器内 `cp` 等标准工具在尝试 `FICLONE` 受阻时能平滑回退到常规拷贝。

### 5.2 热分叉恢复与重播种握手
- **宿主安全不依赖客体配合**：网络隔离、槽位 `nftables` 防火墙、`memory.max` 限制及网关 `(slot, world, epoch)` 凭证围栏全部在宿主机侧强制生效；即便不可信 Guest 篡改或杀死了 `aos-guest`，最多导致分叉握手超时（默认 2s）被宿主机判定失败销毁，绝不危及宿主机或其他沙箱安全。
- **正常握手流**：VMM 以 `MAP_PRIVATE` 共享映射只读 `mem` 文件（配合 `fadvise(WILLNEED)` 预热工作集）恢复运行 -> `VMGenID` 触发内核重播种 -> `aos-guest` 重连 `vsock` 注入宿主机 64 字节真随机熵并执行 `RNDRESEEDCRNG`、校准 `CLOCK_REALTIME`、调用 `ss -K` 断开失效外网 TCP 连接（保留 Guest 内 `127.0.0.1` 数据库等回环连接，前提为 Guest 内核开启 `CONFIG_INET_DIAG_DESTROY`）-> 解冻 `aos.workload` 正式就绪。
- **注（v2.3，S2 实现）**：恢复握手沿用 `--fc-handshake-timeout-secs`（默认 10 s），不另设 2 s 的短时限，以免慢主机误判失败；`fadvise(WILLNEED)` 预热属于 Working-set 预取器，已移出 S2/S3 单独成批；S2/S3 的 World 没有网络，断开外网 TCP 连接要到 S5 接入网络后才有实际作用。见第 9.4 节。

---

## 六、`aos-gw`：凭证网关与加密审计边界

1. **三层出网管控**：
   - **L1 显式网关（主路径）**：沙箱内通过本地代理端口经 `vsock` 转发至宿主 `aos-gw`（宿主凭物理绑定的 UDS 路径确认 `(world, epoch)` 身份），完成 Bearer Key 注入或 AWS SigV4 重签名，零证书兼容负担。
   - **L2 局部临时 CA MITM（兜底）**：仅对显式声明域名启用带 `NameConstraints` 的每 `World` 内存态临时 CA；仅在 `SNI == Host` 且指定请求头精确匹配占位符时注入；上游响应强制解压后经跨块滑动窗口 `Aho-Corasick` 扫描拦截任何真密钥及其编码变体反射。
   - **L3 白名单 DNS 与受控直通**：非白名单域名一律返回 `NXDOMAIN`；`nftables` 封禁全部 UDP（含 QUIC 443）；共享平台分配给任何人的域名后缀（`*.github.io`、`*.cloudfront.net` 等）不得直通。由共享 CDN 承载的自有域名（如 `pypi.org`）允许直通，域名前置的剩余风险见第 9.8 节。
2. **分段加密审计与诚实粉碎模型**：
   - 脱敏后的 I/O 记录经 `zstd` 压缩与 `XChaCha20-Poly1305` 哈希链写入池外独立目录 `audit/<world>/<seq>.aseg`。
   - **密钥存储边界**：为避免每段 DEK 存入 `redb` 后残留在 B-Tree 历史空闲页中导致“加密粉碎”不彻底，每 World 的主包裹密钥存放于独立权限管控的 `0600` 密钥槽文件中，销毁时执行显式覆写与 `fsync`（同时声明 SSD 物理闪存层磨损均衡残留依赖全盘 LUKS 加密兜底）。

---

## 七、控制面编排契约、统一客体代理与扩展隔离边界（v2.2 架构补强）

本节沉淀控制面与沙箱交互的通用规范，不改变前文任何既有红线。

1. **双驱动同构客体代理（`aos-guest` over `socketpair` / `vsock`）**
   - `Exec` 与沙箱内文件读写**严禁由宿主侧直接操作 `TreeStore` 子卷**（防符号链接竞态穿越与 `userns` UID 错位；亦与 `FirecrackerDriver` 宿主零挂载不可信块镜像红线同构）。两种驱动统一由沙箱内常驻静态 `aos-guest` 执行：`NamespaceDriver` 经 `socketpair`，`FirecrackerDriver` 经 `vsock`。
   - 每次前台 `Exec` 置入**独立子 cgroup**，超时或结束时执行 `cgroup.kill`，杜绝双 fork 逃逸残留进程。
   - 文件读写、列目录与解包已由 `aos-guest` 自己实现（R-049 设计，R-050 实现，`api_minor = 11`），镜像里不需要 shell 或 `tar`。它对路径的理解与 World 里的命令相同，但不经过 `/proc`：那里的链接通向 `aos-guest` 自己。读文件是分段的请求而不是流：读得慢的客户端不能占着 World 的锁。宿主按"World 已被攻破"对待每个回答，与所问不符就断开连接。
   - 需要跨 `Exec` 存活的后台服务须显式以 `detached` 启动：立即返回、丢弃输出、不设超时，与 World 共用资源限额，随 World 一同冻结与销毁。
   - 输出采用**流式 `bytes`** 并对 stdout/stderr 分流，超限做**头尾截断**并标注；宿主/`aos-guest` 持续排空管道，防止子进程因写阻塞挂死。

2. **分层幂等与崩溃显式未知契约**
   - **元数据操作**（导入、创建、提交帧、销毁）在 `redb` 单写者事务内原子记录 `RequestId`，为**真幂等**。
   - `CreateWorld` 的重放返回原 World 的**当前**记录（`agentd` 重启后为 `Lost`）；沙箱启动失败时在同一事务内终结 World 并忘记该 `RequestId`，允许重试。`RequestId` 记录保留 24 小时；指向 World 的记录在 World 运行期间及其结束后 24 小时内都不清除，墓碑也保留到最后一条指向它的记录清除之后。
   - **可写沙箱 `Exec`** 仅提供 **World 存活期内**的 `RequestId` 结果缓存与去重。
   - 跨 `agentd` 崩溃重启，对未决或历史 `Exec` **一律返回显式 `WorldLost` / `OutcomeUnknown`，严禁猜测性自动重放**；是否对账或从 `Durable Frame` 重建由客户端决定。

3. **租约分层存储、停机顺延与围栏令牌（Fencing Token）**
   - **`World` 租约纯驻内存**，使用单调时钟，与磁盘 `fsync` 尾延迟解耦。到期的 World 由 `agentd` 周期回收；有进行中的 `CreateWorld` / `Exec` / `Checkpoint` 时推迟到其结束，`detached` 进程不构成推迟理由。前台 `Exec` 超时上限 1 小时，因此推迟至多 1 小时。
   - **`Durable Frame` 的 `Pin` 租约**内存续约、低频落盘；`agentd` 启动恢复时，将存活 `Pin` 租约统一重置为 `now + lease_ttl`，防止停机维护期间墙钟流逝导致重启后误删保留帧。
   - `agentd` 周期 GC 只物理删除**已请求删除且无 `Hold`** 的帧；`Pin` 到期本身不删除帧。单个对象删除失败不影响其余对象，本轮不再重试、下一轮重试；每批最多尝试 4 次删除（失败也计入），每轮最多 64 批；空闲时不写 `redb`。
   - 标签创建后**不可变**；销毁的 `World` 留**短时墓碑**可查；批量选择器禁止空选择并记录调用主体。
   - 客户端接管所有权时获得单调递增的 **`fencing_token`**，后续变更类调用须携带，低于当前令牌的请求返回 `FencedOut`，防止分区后“诈尸”实例双写。

4. **`NamespaceDriver` 加固基线与无 `vsock` 网关身份绑定**
   - 加固基线：`userns`（清空工作负载 capabilities + `no_new_privs`）+ 严格 `seccomp`（禁止嵌套命名空间、`clone3`、`mount` 族、`io_uring`、`bpf` 等）；**绝不为沙箱内应用开放嵌套 `userns`**（Linux 本地提权高发面）。无头浏览器类负载在 Phase 1 仅支持 `chromium --no-sandbox`（由 World 自身作为隔离边界）并配额 `/dev/shm`；浏览器完整沙箱隔离随 Phase 2 `FirecrackerDriver`。
   - **无 `vsock` 的身份绑定**：宿主在 World 独立、无外网路由的 `netns` 回环上预建监听套接字，并将 fd 移交 `aos-gw`，与 `(world_id, daemon_epoch)` **物理绑定**，不依赖可伪造的源 IP。
   - **澄清**：`aos-gw` L1 是**反向网关**（`BASE_URL` 转发 / 重签），**不是** `HTTP CONNECT` 端到端 TLS 隧道内的头注入；隧道内注入需终结 TLS，只属 L2 兜底。L1 不承诺对压缩流响应体做防反射扫描。网关规则应细化到**主机 + 路径前缀 + 方法**。

5. **可选远程控制面前置隔离**
   - `agentd` 本体**仅监听本地受限 UDS**，不开放 TCP。
   - 同一台主机上的多个使用方各用一个**属主套接字**（第 9.9 节）：身份由从哪个套接字进来决定，不看请求里写的 `owner`。
   - 跨机控制面需求一律经**独立低权前置代理进程**终结**强制 mTLS**（拒绝静态 Token），校验调用主体对目标资源的归属，并以 `nftables` 阻断沙箱回连该代理与 `agentd`。
   - 须明确：任一持有有效客户端证书的调用方失陷，等价于其可控范围内沙箱资源暴露；证书应按调用方实例签发、短有效期、可单独吊销。

6. **`TreeStore` 单沙箱磁盘限额演进（Btrfs `squota` 候选）**
   - 因已禁用传统 `qgroups`，单个 `World` 可能写满整个池。池级护栏（压舱文件、配额监控、`ResourceExhausted`）为现行兜底。
   - **Linux 6.7+ `Btrfs simple quotas (squota)`** 列为候选方案，需先经**快照/分叉延迟证伪**后方可采用，不先于实测承诺。

---

## 八、18 个月四阶段实事求是路线图与止损门禁

- **Phase 0（第 1 ~ 4 周）：内核原语证伪与基线实测**  
  执行独立手册 `./PHASE0_FALSIFICATION.md` 定义的全部证伪实验（WSL2 测功能正确性，云端裸金属 KVM 测真实延迟基线）。若 Btrfs 块镜像碎片导致 `FICLONE` 暂停超标，立即按预案将 `BlockStore` 切至独立 `XFS reflink` 后端。
- **Phase 1（第 2 ~ 6 个月）：冷分叉闭环与 MVP v0.1 开源发布**  
  交付 `aos-meta`、`TreeStore`（OCI 与本地 tar 导入 + Btrfs 子卷冷分叉 + 安全补丁导出）、`NamespaceDriver`、基础白名单网关、`agentd`、`aos` CLI 及 Python/TS 瘦 SDK；跑通真实 **SWE-bench** 并发评测基准并激活 `forkloom-mcp` / `forkloom-recipes` 卫星仓。
- **Phase 2（第 7 ~ 13 个月）：Firecracker 整机热分叉引擎 v0.5**  
  交付 `BlockStore`、网络槽位池、`FirecrackerDriver`、`aos-guest` 重播种握手、Working-set 预取器、`Volatile/Durable` 分级帧与 `Inspector VM` 安全补丁提取器；通过万次分叉销毁无泄漏与随机 `kill -9` 故障注入烤机。**进度（2026-12-17）**：按 S1–S5 分刀推进，S1–S4 已实现（S4 于 2026-12-21）；预取器移出 S2/S3 单独成批；万次烤机作为手动脚本在 v0.5 发版前运行一次。见第 9.1 节。
- **Phase 3（第 14 ~ 18 个月）：完整三层凭证网关 `aos-gw`、加密审计与 v1.0 生产定型**  
  交付完整 L1/L2/L3 `aos-gw`（含 SigV4 重签与流式防反射）、分段加密审计与回归按序回放，冻结 gRPC `v1` 协议，发布生产级单机商业可交付版本。

---

## 九、Phase 2 落地记录（v2.3 补充：S1–S5、L3、属主身份与 K8s 部署已实现部分）

本节记录 Phase 2 已实现部分相对前文规划的具体取舍与理由。用户可见的接口、参数与实机验证见 `HANDOFF.md` 第二节第 9–16 项，本节不重复。

### 9.1 分刀与进度

| 刀 | 内容 | 状态 |
| :--- | :--- | :--- |
| S1 | 树帧物化为块镜像（`MaterializeBlock`）、`BlockStore`、经 `jailer` 隔离的 `FirecrackerDriver` 冷启动、经 `vsock` 的 Exec | 已实现 |
| S2 | Firecracker World 的 `Durable` Checkpoint 与从快照帧恢复，快照指纹强校验 | 已实现 |
| S3 | `Volatile` Checkpoint（内存镜像在配额 tmpfs 中）、晋升、跨开机作废 | 已实现 |
| S4 | Inspector VM 与 Firecracker 帧的 `ExportPatch`（第 3.4 节） | 已实现 |
| S5 | `aos-gw` 的 `vsock` L1 身份绑定、凭证注入与加密审计 | 已实现 |
| L3 | 每个 World 的网卡（tap + `nftables`）、白名单 DNS 与按 SNI 的 TLS 直通 | 已实现 |
| — | Working-set 预取器 | 移出 S2/S3，单独成批（需要裸金属实测数据） |

### 9.2 物化与 `BlockStore`（S1）
- **把 `mke2fs` 当作已被攻破来设计**：`mke2fs -d` 是遍历不可信目录树的大型 C 程序。它运行在独立 worker 中：独立的 `user / mount / pid / net / ipc / uts` 命名空间，映射 `0 → H`；根是空的只读 tmpfs；源子卷以只读 idmapped 分离挂载交给 worker，输出是单个文件的分离挂载，宿主挂载命名空间里不留任何挂载；能力边界集只留 `CAP_DAC_READ_SEARCH`（读取镜像中属主为其他 uid 的 `0700` 目录所需），`no_new_privs`；物化专用的 seccomp 白名单；`RLIMIT_FSIZE` 等于镜像大小；独立 cgroup、内存上限与墙钟超时。`mke2fs` 必须是静态二进制，按 SHA-256 固定。
- **封存**：worker 退出且其 cgroup 已清空后，才检查镜像是常规文件、`st_nlink == 1`、大小等于设定值，然后改为 root 所有、`0444`、`fsync`，再提交 T2。
- **宿主从不挂载块镜像**（第 3.3 节 `Block` 的红线不变）：被攻破的 worker 至多写坏这一个镜像，而镜像本来就按不可信对待，只交给 Firecracker 的 `virtio-blk`。

### 9.3 `FirecrackerDriver`（S1）
- 每个 World 独占一个宿主 uid 段，Firecracker 以该 uid 运行；`jailer` 经 `clone3(CLONE_INTO_CGROUP)` 直接生在 `epoch-<e>/w-<id>` 中，chroot 在专用 jail tmpfs 里，每个 World 有独立的 netns 与 pid ns。
- 客体内核与 initramfs 按 SHA-256 固定，校验后复制进 jail，再只读绑定给各 World；`aos-guest` 是 initramfs 的 `/init`，与命名空间 World 使用同一套 Exec 协议（第七节第 1 条）。
- **安全边界在 KVM/Firecracker**：Exec 一律以客体 root 运行，不承诺客体内部的 uid 边界；物化原样保留 setuid/setgid 位（正常镜像需要），是否扫描"源帧里本不该有的 setuid"留到支持非 root Exec 之前决定。VM 逃逸的缓解是停留在上游支持期内的 Firecracker 版本并及时升级。
- 每台主机只运行一个 `agentd`（主机锁）；R2 先等旧纪元 cgroup 清空，超时则拒绝启动，然后才清理 jail 根与 World 盘。

### 9.4 `Durable` 快照与恢复（S2）
- **暂存文件在 World 启动时挂入**：每个 World 启动时就把快照暂存文件与盘一起挂进 chroot，不在每次 Checkpoint 时往运行中的 chroot 里挂。后者要在 World uid 所有的目录下建挂载点，需额外处理符号链接与竞争。代价是被攻破的 Firecracker 随时可以写这两个文件，由所有 Firecracker 进程的 `RLIMIT_FSIZE = max(盘大小, 内存字节数)` 限住。
- **帧对象是 root 新建的 inode**：暂停期间把盘与暂存文件 `FICLONE` 成 root 所有的帧对象，克隆之后再校验大小，然后截断暂存文件。克隆之后 World 对暂存文件的任何写入都不影响已封存的对象。`agentd` 不解析 `mem` 与 `vmstate`；帧内容由客体决定，恢复出的 World 与源 World 同一信任级别，在新 jail、新宿主 id 下运行。
- **指纹严格相等**：快照帧记录 Firecracker 版本、内核与 initramfs 摘要、`vcpus`、`mem_mib` 与 CPU 标识，恢复时逐项比较，不一致时在认领任何资源之前返回 `SNAPSHOT_INCOMPATIBLE`。initramfs 摘要锁定了客体 `aos-guest` 的协议版本。代价是升级客体资产或修改内存配置后，旧快照帧不能再恢复；快照帧里的盘也不能直接冷启动，只能从最初的树帧祖先重新物化（Volatile 帧同样受此限制）。
- **失败处理**：任一步失败都尽力恢复源 World 并删除未提交的帧；源 World 也恢复不了时句柄中毒，不自动销毁 World，避免 World 状态在客户端不知情时改变。
- **恢复**：`mem` 与 `vmstate` 只读绑定进新的 chroot，盘是帧盘的 `FICLONE` 副本；克隆在 `PostForkReseed` 之前保持冻结，`VMGenID` 使内核立即重播种，`aos-guest` 再注入宿主熵并校准时钟，然后才解冻。源 World 也经 `PostForkReseed` 解冻，不另加协议请求。
- **时限**：握手沿用 `--fc-handshake-timeout-secs`（默认 10 s）；客体 `FreezeAndSync`、`snapshot/create` 与 `snapshot/load` 另有 `--fc-snapshot-timeout-secs`（默认 120 s）。

### 9.5 `Volatile` 快照与恢复（S3）
- **tmpfs 由运维挂载，`agentd` 只校验**：它的生命周期必须等于一次开机，同一次开机内重启 `agentd` 后已提交的 Volatile 帧仍要能恢复，所以 `agentd` 不挂载也不重挂。校验不通过时只禁用 Volatile，`agentd` 照常启动，`Durable` 用户不受影响。
- **先预留再冻结**：冻结客体之前同时 `fallocate` World 的 tmpfs 暂存文件与帧对象，空间不足时返回 `RESOURCE_EXHAUSTED`，此时还没有碰客体。不预分配时，World 会在写快照时因 tmpfs 记账被 OOM 杀死。
- **内存对象靠复制产生**：辅助子进程把暂存文件复制进 root 新建的 inode，不改名、不硬链接。World 的 uid 仍持有暂存文件的可写 fd，改名或硬链接会让它能原地修改已封存的 `mem`，正在 `MAP_PRIVATE` 映射它的克隆会看到变化，违反第 2.1 节。另外 tmpfs 不支持 `FICLONE`。代价是 Checkpoint 期间临时多占一份客体内存。
- **记账**：复制由生在 `<cgroup_root>/volatile` 中的短命辅助子进程完成，两份内存记在 volatile cgroup 上，不记在 World 或 `agentd` 上，因此不会让 World 或 `agentd` 被 OOM 杀死。
- **复制时机与互斥**：复制在 VMM 恢复运行之后进行，缩短源 World 的停顿；同一 World 的 Checkpoint 由该 World 的 Checkpoint 锁串行执行（不论档位），复制期间 `Exec` 不受阻。
- **盘与 `vmstate` 仍进池**：Volatile 帧的盘与 `vmstate` 照常 `FICLONE` + `fsync`，只有内存对象是绑定 `boot_id` 的 `Ephemeral`，`aos-meta` 的不变式 I2 无需改动；`Timeline` 头仍不能指向 Volatile 帧。
- **晋升**：只经由对恢复出的 World 做 `Durable` Checkpoint，内存随之进池；没有独立的晋升接口、后台异步晋升或 tmpfs 水位监控。晋升出的 Durable 帧的盘、内存与 `vmstate` 都是池内的新对象，不依赖 Volatile 父帧的任何产物，父帧 id 只记录血统，因此满足第 2.1 节与 I2；父帧删除后这个 id 悬空，不影响查询、pin 与恢复。
- **崩溃恢复**：R1 把其他开机的 Volatile 帧移入 `Deleting`；紧接 R1，tmpfs 可用时，内存对象已缺失的本次开机 Volatile 帧也移入 `Deleting`；R2 杀掉残留的辅助子进程并清空 tmpfs 中的暂存文件；R6 删除 tmpfs 中未被引用的对象，不计入池的孤儿熔断阈值（否则 Volatile 被禁用期间删除帧会误触发熔断）。
- **宿主内存预算**：每个 Volatile Checkpoint 峰值占两份客体内存，完成后占一份直到帧被删除；运维须保证 tmpfs `size`、所有 World 的 `memory.max`、`agentd` 自身与余量之和不超过宿主内存。

### 9.6 Inspector VM 与盘帧的 `ExportPatch`（S4）
- **一次性 VM，不池化**：每个请求冷启动一台 Inspector，用完即拆。代价是每次都要启动；换来请求之间、属主之间零共享，状态清理简单。Inspector 与 World 共用 jail、cgroup、jailer 与 API 的启动代码，不配网卡，netns 为空。
- **只比较同种帧**：树帧对树帧、盘帧对盘帧；混合比较（例如 OCI 树帧与它物化后 Checkpoint 的盘帧）明确拒绝，等有需求再做。
- **两帧都要求 `DiskClean`，并且始终回放日志**：两帧都以可写的临时副本交给客体，客体以只读方式挂载，由内核回放 ext4 日志，不用 `noload`。回放只能补回已经落盘的事务；没做 `syncfs` 的帧，客体页缓存里的数据根本不在镜像中，所以 base 也必须 `DiskClean`（修正 A6b 扩展到 base）。
- **副本有名字**：`O_TMPFILE` 的无名副本无法 bind 进 chroot，副本放在 `pool/worlds/i-<id>.*`，崩溃后由现有 R2 回收，不新增恢复步骤。
- **锁内打开、之后不再检查**：两帧的盘对象在 `meta` 锁内打开并核对，之后删帧只会 unlink，已打开的 fd 仍指向提交时的内容。这与 tree 路径"事后检查两帧仍在"不同。
- **盘序可核对**：没有找到 Firecracker 对盘序的书面保证，而盘序一旦颠倒补丁就整个反过来。所以宿主让两份副本长度必然不同（等长时 target 加长 1 MiB，ext4 以超级块的块数为准），客体先报告两块设备的大小，宿主逐一核对。
- **客体自带遍历器，宿主共用校验与渲染**：客体不依赖 `aos-store`，遍历语义与 tree 路径的扫描一致，靠等价性测试保证；客体输出一律按 `Untrusted` 处理，经与 tree 路径同一个校验器和渲染代码。
- **信任边界**：宿主从不挂载、也不解析帧中的 ext4。base 的叶子表来自客体，宿主无法独立核实，被恶意镜像攻破的 Inspector 可以操纵补丁内容；对宿主的影响由预算封顶：base 树与改动的条目数、路径字节、折叠键、分量数、前缀工作量，以及符号链接展开工作量。"从 `TreeSubvol` 父帧取可信 base 树"的加固未做。
- **同一属主无条件检查**：无论请求是否带 `owner`，两帧都必须属于同一属主；tree 路径自 R-027 起也是如此。
- **Inspector 的 initramfs 单独配置**：World 的 initramfs 一换，快照指纹就变，现有快照帧都不能再恢复；单独配置后可以只给 Inspector 换，两者也可以是同一个文件。
- **所有等待都可取消**：时间片不超过 250 ms，每片检查取消标志与总时限；结果按调用方自己的取消标志与时钟判断，不按出错步骤返回的错误类型。
- **错误码与 tree 路径一致**：特殊文件、超限等为 `INTERNAL`；Inspector 路径多出的几项限额也归 `INTERNAL`。客体挂载失败归咎于帧，但 `ENOENT`、`ENODEV`、`ENOMEM` 是 Inspector 自身的问题，归 `INTERNAL`。

### 9.7 经 `vsock` 的 L1 出网网关（S5）
- **每个 World 一个网关进程**，取代第二节图中的单一网关进程。各 World 的凭证不在同一个地址空间里，恶意响应至多攻破一个 World 的网关。World 的身份就是它 chroot 里的那个监听套接字，不看请求内容。
- **网关进程没有网络**：它在空的 netns 与自己的 user、mount、pid 命名空间里，只留一个线程，seccomp 白名单不含 `socket` 与 `connect`。它向 `agentd` 报出路由的序号，`agentd` 解析域名、逐个检查地址、连接该路由自己的目标，再用 `SCM_RIGHTS` 交出已连接的套接字。这样被攻破的网关到不了宿主回环、内网与云元数据地址，代价是 `agentd` 要做 DNS 与连接，但它不解析 HTTP 或 TLS。
- **`agentd` 不信任网关说的话**：序号越界、消息超长、请求过快、格式有误的审计记录或不读消息都会结束该网关。未送达的答复仍占用名额，因此慢读的网关也不能积累 `agentd` 的文件描述符。
- **DNS 在自己的线程上**：`getaddrinfo` 不能取消。全部 World 共用 8 个线程，每个 World 至多占一个，与 `CreateWorld` 等操作用的阻塞线程池分开。
- **纪元围栏由进程生命周期承担**（取代第 4.2 节 R2 中"连接 `aos-gw` 下发新纪元"一步）：网关进程就是绑定本身，它在纪元 cgroup 里，R2 等该 cgroup 清空后才继续。网关不使用 `PR_SET_PDEATHSIG`，因为启动它的线程可能先于它退出；`agentd` 意外结束时，网关因控制通道关闭而自行退出。
- **顺序**：先建审计密钥，再在启动 VM 之前让网关就绪；销毁时先停网关、写完它最后的记录，再拆 VM，最后销毁密钥、删除记录。任一步创建失败都全部回滚。
- **没有审计就没有出网**：写入失败、配额用尽或空间不足都停止出网，而不是停止记录。配额将满时让网关做完在途请求再退出，避免有人故意写满日志来隐藏最后几个请求。
- **失败不自动重启**：否则恶意输入可以反复触发。World 继续运行，状态为 `FAILED`。
- **策略不进帧**：克隆的用途可能不同，出网权限每次显式授予。凭证来自运维文件并绑定目标主机、端口、路径与方法，调用方只能引用标签，不能把密钥发往别处。

### 9.8 网卡、白名单 DNS 与 TLS 直通（L3）
- **宿主不转发任何客体报文**：tap 与规则在 World 自己的 netns 里，该 netns 没有通往外面的接口。客体唯一能到的地址是网关的监听（`198.18.0.1`），连接在那里终止，由 `agentd` 另建上游连接。因此没有 NAT、转发与连接跟踪，规则写错也不会让客体直接连到外部。
- **网关进程不增加权限**：仍不能建套接字或发起连接；DNS 与 TLS 监听由 `agentd` 在 World 的 netns 里建好后交给它。DNS 只用 TCP，由 `aos-guest` 把客体内的 UDP 查询转成 TCP，网关因此不必放开 `sendto`。
- **DNS 不转发**：放行的名字一律答网关自己的地址，其余 `NXDOMAIN`，不能用作外传隧道。真正的解析与地址检查（SSRF）仍由 `agentd` 完成，与 L1 相同。
- **只看 SNI，不解密**：证书由客体自己验证，不需要给客体装 CA。带 ECH 的连接拒绝，否则看到的名字不可信。
- **网关先自己限制，再去问 `agentd`**：`agentd` 把超速当作网关被攻破而停掉它，所以 L1 与 L3 共用的速率和在途名额必须在网关里先扣，不能让客体借频繁建连停掉自己的网关。两者的存活连接各有 64 个名额，长下载不会挡住 API 调用；速率与审计限速是共用的，客体能使自己的 L1 暂时被拒，不影响其他 World。
- **网卡对所有 Firecracker World 一致**：有没有网卡属于快照指纹，若按路由决定，"联网装依赖、再分出不联网的克隆"就无法恢复。没有路由的 World 只有拒绝一切的规则，也没有网关进程。
- **剩余风险**：放行域名等于允许向它发送任何数据；域名前置（外层 SNI 放行、内层 `Host` 指向同一 CDN 的另一网站）能否成功取决于该 CDN；HelloRetryRequest 之后的第二个 ClientHello 不再检查；客体的报文会进入宿主内核的网络协议栈，因此 `--fc-net` 默认关闭。

### 9.9 属主身份（R-036 设计，R-037 实现）

- **身份就是套接字**：`--owners-file` 里的每个属主有自己的 `owners/<属主>/agentd.sock`。经它进来的请求一律以该属主的身份执行；请求里写了别的 `owner`（含幂等键与 `Pin` 的属主）时，在取锁、查表之前就拒绝。查询别人的 World 与帧，得到的是"不存在"；其他操作被拒绝时可能透露某个随机 id 存在，但不给出内容。
- **谁能连接由目录决定**：运行目录是 `0700`，容器只挂载自己属主的那个目录。套接字本身是 `0666`，业务程序因此不必以 root 运行。能进入别人 Pod 的 `/proc/<pid>/root` 的人已有节点级权限，不在防护范围内。
- **不用 Token，也不查对端 PID**：Token 需要分发与轮换，泄露后即可冒充；对端 PID 会被复用，且要反查容器运行时。
- **时间线按属主区分**：元数据结构升为版本 2，时间线的键带上属主。首次启动时，在只读检查全部通过后，用一个 `redb` 事务完成迁移：中途被杀，留下的是完整的旧结构或完整的新结构。**迁移后不能降级**，旧版会拒绝打开。
- **一个属主不能拖垮 `agentd`**：`agentd` 是同节点所有属主共用的进程，所以它替属主保存或缓冲的每一样东西都有上限（请求、消息、输出、补丁、帧、`Pin`、时间线），名额在读取请求内容之前就先占住。管理套接字不受这些上限约束，也不占用它们。
- **剩余风险**：总名额由全部属主共享，三个属主合谋可以占满，其他属主会收到 `RESOURCE_EXHAUSTED`（管理套接字仍可用）。

### 9.10 在 Kubernetes 上部署（R-036 设计，R-038 实现）

- **一个节点一个 `agentd`，业务 Pod 不需要特权**：沙箱由 DaemonSet 里的 `agentd` 创建，业务 Pod 只挂载自己属主的套接字目录。代价是 `agentd` 的 Pod 有 `CAP_SYS_ADMIN`，等同节点上的 root；它不是 `privileged`，也没有其他多余能力。
- **World 的 cgroup 留在容器自己的 cgroup 里**：这样 kubelet 看得到、管得住全部内存，容器结束时也不会留下 World。cgroup v2 不允许有进程的组再向下分配控制器，所以 `agentd` 先把自己移进 `init` 子组。
- **先承诺再启动**：容器的内存上限由全部 World 共用。只靠上限，一个属主用多了，内核可能去杀另一个属主的进程。因此只有当全部 `memory.max` 之和放得下时才启动新的 World 或 worker；每次都从现存的 cgroup 重新计算，不另外记账，`agentd` 内部状态出错也不会漏算或重复计算。
- **为 `agentd` 保留的内存要真的够用**：第 9.9 节的各项上限合起来必须低于保留量，有测试在全部打满时测量。`ImportTar` 的内容在容器里改放磁盘，否则一次导入就可能超过保留量。
- **不能依赖节点的 OOM 行为**：较新的 runc 有一个上游缺陷（`opencontainers/cgroups#112`），会让 systemd 253–258 在任何子 cgroup 发生 OOM 时停止整个容器。这在容器内无法防止，所以要求节点安装 systemd 设置，并让缺少它的节点启动不了 Pod。
- **`hostPath` 要靠准入策略**：业务 Pod 必须用 `hostPath` 挂载套接字目录，而 Baseline 标准禁止 `hostPath`，所以属主命名空间不能启用 Baseline。`ValidatingAdmissionPolicy` 只放行自己的那一个目录，并补回特权、能力与宿主命名空间的限制；其他命名空间必须启用 Baseline 或更严格的标准。

### 9.11 Namespace World 的网络（R-040 设计，R-041 实现）

- **netns 里仍然只有 `lo`**：没有 veth、网桥、地址转换，也不需要节点放行转发。`agentd` 在 World 自己的 `lo` 上加一个地址 `198.18.0.1`，把监听建在那里，再交给第 9.7、9.8 节的同一个网关进程。沙箱连其他任何地址，内核都立即答"不可达"，所以没有要写对的防火墙规则，也不依赖节点的 CNI。
- **World 的第一条指令之前，网络已经齐全**：子进程建好命名空间后等待；`agentd` 这时建监听、启动网关，网关就绪后才放行。等待中的子进程先关掉不属于自己的文件描述符，否则它会拿着其他 World 的套接字。之后任一步失败，都是先停网关、再拆 World。
- **域名服务器是 `aos-guest`**：它继承子进程换根之前绑定好的 `127.0.0.1:53`，不需要特权。`/etc/resolv.conf` 用只读挂载盖住，不写镜像的磁盘。路径来自不可信的镜像，因此只解析一次，不跟随魔术链接，不跨挂载点；检查与挂载用的是同一个文件描述符。
- **能连什么由管理员按属主列出，默认没有**：多个团队共用一个 `agentd`，而流量都从它的网络发出，外面的防火墙分不清是谁。名单与凭证都写在运维文件里，请求只能引用。
- **名字按绝对域名解析**：集群的 DNS 搜索域会先把 `pypi.org` 当作集群里的名字去查，能建 Service 的人就能冒充它。末尾加点后只查这个名字本身。
- **例外地址逐个列出**：云厂商的镜像站常在链路本地地址上，与元数据服务相邻。放行整段会把元数据服务也放进来，所以只接受确切的地址，并且拒绝已知的元数据地址。
- **剩余风险**：放行域名等于允许向它发送任何数据；沙箱的进程直接使用宿主内核的 TCP 协议栈，这与没有网络的 Namespace World 相同，因为它们也有自己的 `lo`。

### 9.12 Namespace World 的 HTTP 路由与出网代理（R-042 设计，R-044 实现）

- **与第 9.7 节是同一个代理**：区别只在监听。这里没有 `vsock`，`agentd` 在 World 自己的 `lo` 上监听 `127.0.0.1:19080`，再把监听交给网关进程。能连到它的只有这个 World，身份仍由监听本身决定。
- **凭证只在网关进程里**：沙箱看不到，存档里也没有。但两种 World 的强度不同：Namespace World 与宿主共用内核，内核漏洞可以绕过这一切；要防这种攻击者，应使用 Firecracker World。
- **先承诺内存，再定缓冲**：上游套接字由 `agentd` 创建，内核把它们的缓冲记在 `agentd` 名下，恶意的客体可以让 64 条连接都占满。因此缓冲用固定值，不随内核自动增长，使最坏情况低于承诺的 128 MiB。代价是远距离的单条连接较慢。
- **连接数由 `agentd` 自己核对**：第 9.7 节已经不信任网关说的话，但"连接是否已经关闭"此前只有网关知道。`agentd` 把交出的连接留在一个 epoll 里而不留描述符，最后一个描述符关闭时内核自动移除登记，这样不用网关配合就能数清。
- **代理在 `agentd` 里，不在网关里**：代理的密码属于管理员，不该交给可能被攻破的网关。`agentd` 以 root 运行，所以只解析应答的首行与结尾，长度限 8 KiB，并用 `MSG_PEEK` 保证不取走上游随后发来的数据。
- **经代理时不做地址检查**：公司网络里往往解析不了外部名字，解析结果也与代理看到的不同，检查只会误拒或给人错误的安全感。因此由代理负责拒绝内网地址，明确列为内网的目标则始终直连，仍受第 9.7 节的检查。

### 9.13 裸 TCP 与通配域名（R-042 设计，R-045 实现）

- **裸 TCP 靠地址认名字**：TLS 连接自己带着域名，其他协议没有，所以每个名字在 World 的 `lo` 上有一个独占的地址，监听建在那里，连到哪个监听就是哪条路由。没有采用"网关按连接内容猜协议"，因为 SSH 与 MySQL 是服务器先说话。
- **与 TLS 共用同一条转发路径**：名额、内存、空闲时限、收尾与审计都一样，所以第 9.12 节的内存承诺不变。区别只在开头不读 ClientHello，失败时没有警报可发，直接断开。
- **放行的名单分开**：TLS 路由至少能看到对方的名字并保证加密，裸 TCP 什么都保证不了。管理员为 TLS 放行 `host:443`，不等于同意在上面跑任意协议。
- **只给 Namespace World**：Firecracker World 的 tap 规则只认一个地址，增加地址要改动客体的路由与快照指纹，等有需要时再做。
- **通配的检查做两遍**：网关把客户端要的名字告诉 `agentd`，两边用同一个函数判断。沙箱能随意选名字，所以不合格的名字由网关自己拒绝，不去询问；`agentd` 仍收到这样的名字，就说明网关被攻破，结束它。只有"列为内网的名字"网关不知道，`agentd` 对此只答复失败，否则沙箱能借这样的名字停掉自己的网关。
- **通配不通向内网**：一个内网区域里只要有一个名字可以由属主改变指向，整个区域就都开放了，所以内网的名字必须逐个列出。属主名单里的通配也不覆盖这些名字，否则为一个属主写的通配会顺带放行为别的属主列出的服务器。
- **剩余风险**：放行的范围更大，能把数据送出去的地方也更多；裸 TCP 的目标若能执行命令或转发连接（例如跳板机），就等于放行了它能到的一切；经代理时，通配能到达代理能到的任何内网名字。

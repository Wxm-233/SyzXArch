# SyzXArch 实机验证报告：跨架构种子兼容性（Portability）与静态分析性质反馈（FP / FN）

> **实验日期**：2026-12-10  
> **测试分支**：`feat/xarch-sync-engine`（单 `syz-manager` 管理三架构异步并发池）  
> **测试环境**：远程 Linux 服务器（128 vCPU / 503 GB RAM），目标内核 Linux 7.3 (`91ec20351349`)，`LLVM=-19` 编译  
> **测试架构**：`linux/amd64` (KVM, 4K 页) + `linux/arm64` (QEMU TCG, 4K 页 & 64K 页双构建) + `linux/riscv64` (QEMU TCG, 4K 页)

---

## 一、端到端系统完整性与 Phase-2 实机验证

### 1. 单元测试与竞态检测
在远程服务器对 `pkg/xarch` 执行全量竞态检测（`go test -v -race -count=1 ./pkg/xarch/...`），**6/6 测试套件全部通过（101.8s，0 data race）**：
- `TestThreeArchSyncAndTieredOracle`：三架构同步广播与 3 层差分预言机。
- `TestTier1AsymmetricCrashAndTier3SoftBoostAndFlakyFilter`：非对称崩溃、Tier 3 软输出分歧提升与稳定性复验去噪。
- `TestPhase2MinimizeProbePairwiseDDMinAndWidthSignHeuristic`：Phase-2 `Minimize -> Single-Param Probe -> Kuhn Pairwise -> ddmin -> Directional Binary Search -> Typed Heuristic` 全流水线。
- `TestMissingStateAndAttributionEdgeCases`：`missing_state` 变异与 6 类错误归因（含 `candidate_state_unobserved_needs_llm`）。
- `TestStaticAnalyzer4StateCheckersAndResourceObsBridge`：与 `static_analyzer` v2 对齐的 4 态 checker（`satisfied` / `violated` / `missing_input` / `not_applicable`）及 `CustomEval` 回调。
- `TestPortabilityMonitorAndPropertyFeedback`：跨架构执行兼容性监测器与静态性质 FP/FN/TP/MissingInput 反馈追踪器。

### 2. 三架构实机运行验证（Experiment 1A & 1B）
通过单个 `syz-manager` 进程同时拉起 3 套异构架构 VM 池（`amd64` + `arm64` + `riscv64`，最多 14 台并行 VM），验证结果如下：

| 实验编号 | 目标失配点与配置 | 实机执行情况 | 核心验证结论 |
| :--- | :--- | :--- | :--- |
| **Exp 1A** | `static_analyzer` T1 `row=150` (`XV`)<br>`mm/mprotect.c:134 prot_commit_flush_ptes`<br>4K 对齐三架构，`sandbox=none` | `total_execs=5`, `all_arch_hits=3`, `target_corpus=2`, **`minimized_seeds=1`**, `heuristic_execs=2`, `nonport=0.0%` | 单 `syz-manager` 同步命中 T1 目标点，实机触发 Phase-2 `MinimizeTargetSeed` 与 4 态 checker 采集（`obs_id=5`, `satisfied_and_benign=3`）。 |
| **Exp 1B** | `ORD` `mm/shmem.c` (`B-2026-11-16-3`)<br>`amd64(4K)` + `arm64(64K)` + `riscv64(4K)` | `total_execs=4`, `tier2_obs_mismatch=2`, `tier3_soft_boosts=1`, `nonport=75.0%` | 实机捕获 4K-vs-64K 页对齐 `EINVAL(22)`（`mmap`）以及 `fallocate(64KB)` 在三架构均返回 `errno=0` 却只在 `amd64`/`riscv64` 触发大页分配的 `partial_target_hit` 与 `TIER2_OBS_MISMATCH`。 |

**关键工程性能发现**：默认开启 `SandboxNamespace` 时，QEMU TCG 每次执行都会重建/销毁 netns 与虚拟网卡，导致单次 3-call 程序耗时达 ~15–28s；切换为 `"sandbox": "none"` 并将并发提升至 `workers=12`（6 台 `arm64` + 6 台 `riscv64` TCG VM）后，**100 条 6-call 跨架构种子（300 次实机执行）可在 ~2 分钟内完成**。

---

## 二、研究挑战分析：跨架构种子执行兼容性（Portability）

为了量化并剖析“种子无法在多个架构上同时正常执行”的现象，我们在 `pkg/xarch/portability.go` 中实现了在线监测器 `PortabilityMonitor`，并在 Linux 7.3 上完成了 **3 组共 299 条种子（897 次实机 QEMU 执行）** 的对比基准测试（Experiment 2）：

- 选取 `linux/amd64` 254 个通用非阻塞系统调用（不含 `$` 特化变体），与 `arm64`/`riscv64` 取名称交集后得到 224 个公共系统调用（**仅静态表层面即有 30/254 = 11.8% 架构独占调用**）。
- 每条种子包含 6 个由 Syzkaller 原生生成器生成的系统调用，通过同一 `syz-manager` 同步广播执行。

### 1. 量化对比总表（299 条种子 × 3 架构 = 897 次实机执行）

| 实验组 | 种子来源与架构页大小 | 评估总数 | 完全可移植 | **不可跨架构执行率** | `deser_failed`（静态反序列化失败） | `ENOSYS` / `EOPNOTSUPP`（特性/配置缺失） | `addrspace` / `mem`（地址空间/阈值/ABI碰撞） | `alignment` / `flag`（标志位/页对齐 `EINVAL`） | 其他 `errno` 差异 | `TIER2_OBS_MISMATCH` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Suite A** | 原始 `amd64` 种子（未做名称交集）<br>4K / 4K / 4K | 100 | 42 | **58.0%** (58) | **43** (43.0%) | **12** (12.0%) | 0 | 2 (2.0%) | 1 (1.0%) | 1 |
| **Suite B** | SyzXArch 名称对齐种子<br>4K / 4K / 4K | 100 | 83 | **17.0%** (17) | **0** (0.0%) | **7** (7.0%) | **7** (7.0%) | **3** (3.0%) | 0 | 1 |
| **Suite C** | SyzXArch 名称对齐种子<br>4K / **64K (`arm64`)** / 4K | 99 | 82 | **17.2%** (17) | **0** (0.0%) | **6** (6.0%) | **6** (6.0%) | **5** (5.1%) | 0 | **17** |

> **核心结论**：
> 1. 若直接复用单架构（`amd64`）生成的种子在多架构上回放，**不可执行比例高达 58.0%**（其中 43.0% 直接死在静态反序列化阶段，15.0% 在运行时出现系统调用语义分歧）。
> 2. 即使采用 SyzXArch 的系统调用名称交集（`IntersectSyscallsByName`）将反序列化失败降至 **0.0%**，在同为 4K 页的三架构上仍有 **17.0%** 的种子在运行时无法等价执行（印证并精化了此前观察到的“约 10%+”不可移植比例）。
> 3. 当引入异构页大小（`arm64` 64K 页）后，页对齐 `EINVAL` 显著上升（3 -> 5），且内核内部状态观测差异（`TIER2_OBS_MISMATCH`）从 1 例激增至 **17 例（17×）**。

---

### 2. 六大根本原因与实机失败种子案例

通过剖析 Suite A/B/C 的 `portability_summary.json`，我们将跨架构不可移植现象归结为 **6 类本质根因**（从静态 ABI 到动态内核态逐层深入）：

#### 根因 1：传统 x86 ABI 与 `asm-generic/unistd.h` 系统调用集不对称（Suite A 占 43.0%）
- **机理**：`x86_64` 保留了大量历史系统调用（如 `inotify_init`、`stat`、`lstat`、`access`、`chmod`、`dup2`、`pipe`、`mkdir`、`unlink`、`rename`、`alarm` 等），而 `arm64`/`riscv64` 基于较新的 `asm-generic` ABI，仅提供 `*at`/`*1`/`*2`/`*3` 变体（如 `inotify_init1`、`openat`、`dup3`、`pipe2`）。虽然独占调用仅占 11.8%，但在 6-call 序列中命中至少 1 个的概率为 $1-(1-0.118)^6 \approx 53\%$（实测 43.0%）。
- **实机案例（Suite A）**：
  ```text
  r0 = inotify_init()
  flistxattr(r0, &(0x7f0000000000)=""/231, 0xe7)
  lstat(&(0x7f0000000100)='./file0\x00', &(0x7f0000000140))
  ```
  - `amd64`：正常执行（`errno=[0, 0, 0, ...]`）；`arm64` / `riscv64`：`deserialize failed: unknown syscall inotify_init`。

#### 根因 2：上游 Syzkaller 静态表中的“幽灵系统调用号碰撞”（Suite B 占 7/17 = 41% 的运行时失败！）
- **机理（重要实机新发现）**：扫描上游 Syzkaller 的 `executor/syscalls.h` 发现，`arm64`、`riscv64`、`loong64` 并无 `__NR_open` 系统调用，但 `sys-sysgen` 回退使用了硬编码常量 `#define __NR_open 5`，**与 `asm-generic/unistd.h` 中的 `__NR_setxattr = 5` 发生号碰撞**（同样碰撞的还有 `102: ['getitimer', 'socketcall']`）：
  ```c
  // executor/syscalls.h (arm64 & riscv64)
  {"open", 5, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
  {"setxattr", 5},
  ```
  由于 `sys_setxattr` 存在且不返回 `ENOSYS`，`open` 竟绕过了 `machine check` 与名称交集；回放 `open("./file0", flags, mode)` 时，`amd64` 调用真正的 `sys_open` 返回 `ENOENT(2)`，而 `arm64`/`riscv64` 实际调用了 `sys_setxattr("./file0", (char*)flags, (void*)mode, ...)`，将整数标志位当成用户态指针解引用，返回 **`EFAULT(14)`** 或 **`ERANGE(34)`**！
- **实机案例（Suite B）**：
  ```text
  r0 = open(&(0x7f0000000000)='./file0\x00', 0x8000, 0x8)
  ```
  - `amd64`：`ENOENT(2)`；`arm64`：**`EFAULT(14)`**；`riscv64`：**`EFAULT(14)`**。

#### 根因 3：UAPI 数值标志位跨架构编码不一致（序列化丢失符号语义）
- **机理**：Syzkaller 序列化种子时输出的是按主架构（`amd64`）头文件求值后的**裸十六进制数**，而非符号名。Linux 中部分历史标志位在不同架构上数值不同，典型如 `O_DIRECT` / `O_DIRECTORY` / `O_NOFOLLOW` / `O_LARGEFILE`：
  - `amd64` / `riscv64`：`O_DIRECT = 0x4000`，`O_DIRECTORY = 0x10000`
  - `arm64`：**`O_DIRECT = 0x10000`，`O_DIRECTORY = 0x4000`**！
- **实机案例（Suite B & C）**：
  ```text
  pipe2(&(0x7f0000000000)={<r0=>..., <r1=>...}, 0x4000)
  flistxattr(r1, ...) ; read(r0, ...) ; accept(r1, ...)
  ```
  - `amd64` / `riscv64`：`0x4000` 被解析为合法的 `O_DIRECT`（数据包模式管道），`pipe2` 成功返回 `0`；
  - `arm64`：`0x4000` 被解析为非法的 `O_DIRECTORY`，`pipe2` 返回 **`EINVAL(22)`**，进而导致后续所有依赖 `r0`/`r1` 的调用级联失败为 `EBADF(9)`（`amd64=[0,0,38,88,9,9]` vs `arm64=[22,9,9,9,9,9]`）！

#### 根因 4：架构相关的内核常量下限（如 `MINSIGSTKSZ`、`TASK_SIZE`）
- **机理**：即使系统调用和标志位完全合法，内核对结构体/缓冲区大小的最低门槛随架构硬件上下文大小变化。例如 `sigaltstack()` 检查 `ss_size >= MINSIGSTKSZ`：`amd64` 与 `riscv64` 上 `MINSIGSTKSZ = 2048`，而 `arm64` 因需保存 FP/SVE 寄存器上下文，**`MINSIGSTKSZ = 5120`**。
- **实机案例（Suite B & C）**：
  ```text
  sigaltstack(&(0x7f0000001200)={&(0x7f0000000200)=""/4096, 0x80000000, 0x1000}, ...)
  ```
  - `ss_size = 0x1000`（4096 字节）：`amd64` 与 `riscv64` 成功返回 `0`，`arm64` 拒绝并返回 **`ENOMEM(12)`**！

#### 根因 5：硬件特性支持与各架构 `defconfig` 配置差异（Suite B 占 7.0%）
- **机理**：即使内核系统调用号存在且经过 `machine check`，部分系统调用依赖特定 CPU 硬件扩展或架构默认 `Kconfig`：
  - **三架构三种不同返回值——`pkey_alloc(0x0, 0x2)`**：
    - `amd64`（KVM 宿主支持 MPK/PKU）：**`0`（成功）**
    - `arm64`（编入 `CONFIG_ARCH_HAS_PKEYS` 但 Cortex-A57 TCG 无 POE 硬件键）：**`ENOSPC(28)`**
    - `riscv64`（未接入该系统调用）：**`ENOSYS(38)`**
  - **NUMA 系列（`mbind` / `move_pages` / `migrate_pages` / `get_mempolicy`）**：`amd64`/`arm64` 默认开启 `CONFIG_NUMA=y`（进入参数检查返回 `0`/`EINVAL`/`EPERM`/`ESRCH`），而 `riscv64` 默认关闭 `CONFIG_NUMA` 直接返回 **`ENOSYS(38)`**。
  - **影子栈 `map_shadow_stack`**：`amd64`/`riscv64` 返回 `ENOSYS(38)`，`arm64`（开启 `CONFIG_ARM64_GCS` 但无硬件 GCS）返回 `EOPNOTSUPP(95)`。
  - **安全模块 `lsm_get_self_attr`**：`amd64` 返回 `0`/`E2BIG(7)`，而 `arm64`/`riscv64` 返回 `EOPNOTSUPP(95)`。

#### 根因 6：异构页大小引发的显式对齐失败与隐式路径分化（Suite C & Exp 1B）
- **显式对齐失败（`EINVAL`）**：当 `arm64` 使用 64K 页而种子按 4K 生成地址/长度时，`mmap`、`msync`、`madvise`、`mincore` 均在 `arm64` 上直接失败：
  - `msync(&(0x7f0000ffe000/0x1000), 0x1000, 0x2)`：`amd64=0, riscv64=0` vs `arm64(64K)=EINVAL(22)`
  - `madvise(&(0x7f0000ffc000/0x4000), 0x4000, 0xb)`：`amd64=0, riscv64=0` vs `arm64(64K)=EINVAL(22)`
- **隐式路径分化（`partial_target_hit`）**：在 Exp 1B 中，`fallocate(r0, 0, 0, 0x10000)`（64KB）在三架构上**全部返回 `errno=0`**，但在 4K 页的 `amd64`/`riscv64` 上 64KB 是 16 页大 folio（成功命中 `shmem` 大页分配路径，观测 `post_aux=order 9`），而在 64K 页的 `arm64` 上仅是 1 个基页（`order=0`），完全绕过目标点位（`arch_hits={amd64:1, arm64:0, riscv64:1}`）！

---

### 3. 面向论文 Challenge 章节的系统化解决方案设计

针对上述 6 类根因，我们提出 **4 层跨架构种子规范化（Cross-Arch Seed Canonicalization）框架**（已部分实现于 SyzXArch，其余可作为下一步核心贡献）：

1. **ABI 安全交集与号碰撞过滤（已实现名称交集 + 待补 NR 碰撞过滤）**：在 `IntersectSyscallsByName` 基础上，自动剔除任一目标架构 `syscalls.h` 中存在基础调用号碰撞的“幽灵调用”（如 `arm64`/`riscv64` 上的 `open=5` 与 `socketcall=102`），并屏蔽各架构 `Kconfig` 不一致的可选子系统调用（或统一三架构 `common.config` 中的 `CONFIG_NUMA` / LSM 选项）。
2. **符号化 IR 序列化与按架构延迟重映射（Symbolic Flag IR Re-encoding）**：针对 `pipe2(0x4000)` 类 UAPI 常量分歧，跨架构广播不应传输裸整数掩码，而应在 `prog` 序列化层保留标志位符号名（或维护架构常量映射表，在反序列化至 `arm64` 时将 `amd64` 的 `O_DIRECT=0x4000` 自动重映射为 `arm64` 的 `0x10000`）。
3. **最大公约页粒度与常数下限抬升（LCM Page-Size & Arch-Max Threshold Lifting）**：对于页对齐参数（`mmap`/`mprotect`/`msync`/`madvise` 地址与长度）统一按参与架构的 $\max(\text{PAGE\_SIZE})$（如 64K）对齐；对带架构下限的参数（如 `sigaltstack` 的 `ss_size`）按 $\max_a(\text{MINSIGSTKSZ}_a)$（≥ 8192）生成。
4. **运行时自适应屏蔽（Runtime Portability Feedback Loop）**：利用 `PortabilityMonitor` 实时统计高频率触发 `ENOSYS`/`EOPNOTSUPP`/`ENOSPC` 的 `(syscall, arch)` 对（如 `pkey_alloc`），动态将其降权或从公共 `ChoiceTable` 中摘除，避免持续浪费 TCG 算力。

---

## 三、静态分析性质的动态反馈（假阳性 FP / 假阴性 FN 分析）

我们结合 `pkg/xarch/feedback.go`（`PropertyFeedbackTracker`）、实机三架构运行结果（Exp 1A / 1B）以及 `static_analyzer` 的真实输出（`sacore4_20261204/out/df_enhanced` 与 `plan23_r2_20261208/out/c7a467fbcbbc/armD_callerctx_witness`），系统整理了静态分析性质在动态验证中的 **4 类假阳性（FP）** 与 **3 类假阴性（FN）** 典型案例，可直接反馈用于静态分析器规则迭代与 LLM 候选性质修正。

### 1. 静态分析假阳性（Static FP：静态报警/性质不满足，但实际运行完全正常）

| 编号 | 假阳性类型 | 具体点位与性质 | 静态分析判断 | 实机/源码动态反馈与根因 | 改进建议 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FP-1** | **跨过程调用者守卫盲区**<br>*(实机三架构验证)* | `df_enhanced` `row=150` (`XV`, **T1 Rank #6**)<br>`mm/mprotect.c:134 prot_commit_flush_ptes`<br>性质：`pte_present(ptent) == true` | 仅看到函数内局部守卫 `if (set_write)`，认为 `ptent` 可能非 present 导致 `pte_mkwrite` 写坏页表项 | **Exp 1A 实机验证**：即使主动构造 `PROT_NONE -> PROT_READ\|PROT_WRITE`（`02_protnone_mprotect.prog`），三架构 `obs_id=5` 均恒为 `1`（`satisfied_and_benign=3`）。查源码确认调用链上游 `change_pte_range` (`mm/mprotect.c:349`) 存在严格支配守卫 **`if (pte_present(oldpte))`**，且 `PROT_NONE` 项按 Linux MM 契约恒满足 `pte_present==true` | 静态分析器在 `XV`/`P1` 提升时需沿调用图向上追踪 1–2 层支配条件（`__always_inline` 静态辅助函数几乎都依赖调用者前置检查），并内置 `PROT_NONE => pte_present` 领域契约。 |
| **FP-2** | **未放大的潜伏性违背**<br>*(性质违背但执行无错)* | `ORD` `mm/shmem.c:1851` (`B-2026-11-16-3`)<br>`shmem_allowable_huge_orders`<br>性质：`order <= MAX_PAGECACHE_ORDER (11)` | 当 `arm64` 64K 页开启 `shmem_huge=force` 时，`huge_shmem_orders_inherit` 含 `order=13 > 11`，checker 判定 **VIOLATED** | 当用户仅执行小尺寸 `fallocate` 或未触发 folio 拆分时，尽管生产者返回的允许阶数掩码已违反性质，三架构系统调用全部返回 `errno=0`、无 WARN/Crash（`PropertyFeedbackTracker` 记为 `STATIC_FP_VIOLATED_BUT_BENIGN`）。只有当 Phase-2 变异将分配尺寸放大至 512MB 并触发 `ftruncate`/拆分时，才转化为真实内核 `WARN`（`STATIC_TP`） | 区分**纯假阳性**与**未放大潜伏违背（Latent Violation）**：动态端对 `STATIC_FP_VIOLATED_BUT_BENIGN` 不应立刻丢弃，而应优先送入 Phase-2 阈值放大器（放大 size / 补充资源回收操作），若多轮放大后仍完全良性，再降级反馈为静态 FP。 |
| **FP-3** | **常量语义/物理域过近似噪声**<br>*(占 `plan23_r2` 原始报警的 24.7%)* | `plan23_r2` 65/263 条 `suppressed_noise`，典型例：<br>• `row=19` (`ORD`) `mm/page_io.c:405 swap_zeromap_batch` (`SWAPFILE_CLUSTER`)<br>• `row=199` (`EC`) `arch/riscv/.../pgtable.h:776 pmd_mkinvalid`<br>• `row=184` (`EC`) `arch/powerpc/.../pgtable.h:363 __swp_entry` | 规则按变量类型/字面模式机械套用（如把 swap 簇槽位常量当作 pagecache folio 阶数；对大页 PFN 喂入未对齐合成探针；对 36-bit 硬件物理地址喂入 64-bit 超域探针） | 对应内核中完全合法的正常路径，不会在任何真实运行中触发错误（已在 `plan23_r2` 中通过 `ORD_NON_ORDER_SWAP_CLUSTER` 35 条、`EC_UNMAPPED_PFN_ALIGNMENT_TRANSFORM` 17 条、`EC_CLEARING_POSTCOND_SATISFIED` 6 条、`EC_PROTNONE_PRESENT_CONTRACT` 5 条、`EC_PHYS_DOMAIN_NO_TRUNC` 2 条验证） | `import_static_analyzer.py` 已默认过滤 `suppressed_noise`；动态阶段发现同类“恒违背且恒无错”点位时，应将 `(engine, expr, domain)` 反馈回 `noise_filter` 规则库。 |
| **FP-4** | **跨内核版本行号漂移导致插桩错位** | `df_enhanced` `row=78` (`P1`, T1)<br>`mm/huge_memory.c:3523 __discard_anon_folio_pmd_locked` | 静态分析基于 `df2908090cda` (`7.3-rc2`) 生成行号 `3523` | 在 Linux 7.3 (`91ec20351349`) 上，`mm/huge_memory.c:3523` 已漂移至完全无关的 `remap_page()` 中的 `if (!folio_test_anon(folio)) return;`！若插桩器仅按行号定位，会产生毫无意义的命中与 `STATIC_MISSING_INPUT` | 插桩器必须采用 **函数名 + AST/调用表达式锚点**（而非裸行号），若目标函数在目标版本中不存在目标表达式则直接报错跳过。 |

---

### 2. 静态分析假阴性（Static FN：静态性质全部满足或被漏排，但实际存在真实差异/缺陷）

| 编号 | 假阴性类型 | 具体点位/场景 | 静态性质/排序状态 | 实机/真实缺陷表现 | 改进建议 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FN-1** | **未建模的架构隐式语义（页粒度/硬件特性）引发差异**<br>*(实机三架构验证)* | **Exp 1B** `mm/shmem.c` (`01_small_shmem_latent.prog`, `02_4k_unaligned_mmap.prog`) 与 **Suite C**（17 例 `TIER2_OBS_MISMATCH`） | `ORD` 静态 checker 仅监控 `folio_order <= MAX_PAGECACHE_ORDER`：`amd64` 与 `riscv64` 均报 **`satisfied`**，`arm64` 报 `not_applicable`，**零静态性质违背** | 同一程序 `fallocate(64KB)` 在 `amd64`/`riscv64` 上进入大 folio 分配（`order=9`, `hit=1`），在 `arm64(64K)` 上降级为基页（`hit=0`）；4K `mmap` 在 `arm64(64K)` 直接报 `EINVAL(22)`。静态性质全满足但运行时行为显著分化 | 静态性质集需从单一值约束扩展为**跨架构路径/结构等价性约束**（如大页触发阈值对 `PAGE_SHIFT` 的敏感性）；动态端在 `PropertyFeedbackTracker` 中将此类“checker 全 satisfied 却触发 crash/输出分歧”的样本自动标为 `STATIC_FN_SATISFIED_BUT_FAULT` 并置 `NeedsLLMReview=true`。 |
| **FN-2** | **静态分级/排序压制真实缺陷（T3 漏排）**<br>*(基于 `df_enhanced` 17 个已知真缺陷统计)* | `df_enhanced/ranked_queue.json` 中的 `known_bugs_eval`（17 个真实跨架构缺陷） | 仅 **3/17 (17.65%)** 进入 `T1`，12/17 (70.59%) 进入 `T1+T2`，**5/17 (29.41%) 被降级到低优先级 `T3`**，包括已提交社区的真实缺陷：<br>• `row=23` `ORD_shmem_K5` (**T3 Rank #243**)<br>• `row=94` `P1_insert_page_pte_pfn` (`B-2026-11-16-1`, **T3 Rank #182**)<br>• `row=300` `WS_kexec_crash_B-2026-11-28-2` (**T3 Rank #135**)<br>• `row=271` `WS_AMD_MMCFG_B-2026-11-20-2` (**T3 Rank #123**)<br>• `row=59` `P1_smaps_pmd_dirty` (**T3 Rank #173**) | 5 个被压到 `T3` 的真实缺陷的共同特征是 **`recv_premise_count = 0`**（静态分析未能自动提取到接收侧显式前置假设，因此将其优先级大幅压低，若只测 `T1` 将漏掉 **82.4%** 的真实缺陷！） | 动态调度不应只消费 `T1`，而应对 `T2a/T2b` 及 `recv_premise_count == 0` 但涉及核心跨架构接口（`ORD`/`WS`/`P1`）的 `T3` 候选点分配保底预算（如探索率 20%），并用动态可达性反馈重排静态队列。 |
| **FN-3** | **候选性质遗漏关键不变量（Satisfied-but-Crash）** | 例：仅监控 `pte_present(ptent)` 却遭遇 `PROT_NONE` 1GB 大页上 `riscv` `pud_leaf()` 返回 `false` (`B-2026-11-24-1`)，或监控截断宽度却未监控 TLB 刷新/锁序 | 已有静态 checker 仅检查单一局部谓词，执行时所有已插桩 checker 全部返回 `satisfied` | 单架构仍发生 `BUG: bad pud` / KASAN / 挂死或稳定 `errno`/`retval` 分歧 | SyzXArch 已在 `oracle.go` 与 `feedback.go` 中闭合该回路：一旦检测到“单架构崩溃/分歧但所有静态 checker 均 `satisfied`”，自动生成 `STATIC_FN_SATISFIED_BUT_FAULT` 报告与 `Attribution.Category = "candidate_state_unobserved_needs_llm"`，将崩溃堆栈、精简种子和三架构执行轨迹一并反馈给 LLM 补全遗漏的候选性质。 |

---

## 四、实机产物与复现索引

所有监测器均已集成至 `syz-manager` 的单进程多架构同步引擎，运行时自动落盘至 `<workdir>/xarch_reports/`：
- `portability_summary.json`（[portability.go](file:///c:/Code/SyzDirect/source/syzdirect/syzkaller_port/pkg/xarch/portability.go)）：实时统计总执行数、不可跨架构执行率、7 类根因分布、按架构失败次数、高频 `call|arch|category` 排行及具体失败种子样本。
- `property_feedback.json`（[feedback.go](file:///c:/Code/SyzDirect/source/syzdirect/syzkaller_port/pkg/xarch/feedback.go)）：按 `STATIC_TP_VIOLATED_AND_DIVERGENT`、`STATIC_FN_SATISFIED_BUT_FAULT`、`STATIC_FP_VIOLATED_BUT_BENIGN`、`STATIC_MISSING_INPUT` 四类汇总静态性质的动态反馈案例。
- 新增 CLI 选项（[apply_syzkaller_hooks.py](file:///c:/Code/SyzDirect/source/syzdirect/syzkaller_port/scripts/apply_syzkaller_hooks.py)）：`-xarch-seeds <dir>` 支持初始种子集批量同步回放与 Phase-2 自动触发，`-xarch-seed-only` 支持确定性可复现的跨架构兼容性基准评估。

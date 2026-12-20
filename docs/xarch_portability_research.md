# 跨架构种子兼容性深度调研：页大小、全量系统调用替代规则与虚拟硬件补齐

这份文档围绕三个具体问题展开调研，并附带在 Linux 7.3（`amd64` + `arm64` + `riscv64`）上的实测结果与落地代码说明：
1. **4KB vs 64KB 页面大小差异**到底还会引发哪些隐蔽问题？
2. **如何系统、准确地遍历出所有等价/近似等价的系统调用替代规则**？
3. **运行时监控发现硬件缺失时，哪些能通过 QEMU 启动参数补齐、哪些补不了**？

---

## 一、4KB 与 64KB 页面问题的深度剖析

页面大小（`PAGE_SIZE`）不只是影响几个内存映射接口的对齐检查，它实际上穿透了整个 Linux 内存管理、管道、文件系统和执行器本身。除了最表层的对齐报错，主要有以下 **5 个层面的影响**：

### 1. 表层问题：显式地址与偏移对齐报错（`EINVAL`）
凡是内核要求按 `PAGE_SIZE` 对齐的参数，只要按 4KB 生成，在 64KB ARM64 上都会直接报错：
- 内存映射与属性修改：`mmap`（地址和文件偏移 `offset`）、`mprotect`、`munmap`、`mremap`、`msync`、`madvise`、`mincore`、`mlock` / `mlock2` / `munlock`、`remap_file_pages`。
- 共享内存与用户态缺页：`shmat`（`SHMLBA` 对齐）、`userfaultfd`（注册、拷贝、填零操作全部要求按 `PAGE_SIZE` 对齐）。

### 2. 深层问题：大页尺寸暴涨 256 倍，引发内核上限冲突或内存分配失败
页面大小从 4KB 变成 64KB，不只是基页大了 16 倍，**二级页表（PMD）大页的尺寸会按平方级放大**：
- **4KB 页**：1 个 PMD 大页 = `512 × 4KB = 2MB`（阶数 `order = 9`）。
- **64KB 页**：1 个 PMD 大页 = `8192 × 64KB = 512MB`（阶数 `order = 13`）——比 4KB 页足足大了 **256 倍**！

这会直接引发两件事：
- **触发真实的跨架构内核 Bug**：比如共享内存大页拆分缺陷（`mm/shmem.c`），64KB 页允许了 `order = 13`（512MB）的大页，但页缓存拆分上限写死了 `order = 11`（128MB），一拆分就触发内核警告甚至失败。
- **虚拟机内存预算不对等导致路径分化**：在 2GB 内存的虚拟机里，4KB 架构凑出 2MB 连续物理内存易如反掌；但 64KB 架构要凑出一整块 512MB 连续物理内存，非常容易分配失败退回普通页（甚至触发 OOM），导致同样一条测透明大页（THP）的种子在两个架构上根本走不到同一段代码。

### 3. 最隐蔽的问题：同样字节数对应的“页数”差 16 倍，悄悄改写内核路径
即使所有系统调用都返回 `0`（完全不报错），内核里大量按**页数**而不是按**字节数**做判断的逻辑也会悄悄走岔：
- **大页/批处理路径**：申请 64KB 内存，在 4KB 架构上是 **16 页**（触发多页 folio 分配、页表批处理 `folio_pte_batch`、大页拆分）；在 64KB 架构上只是 **1 个普通基页**，所有多页逻辑完全跳过（我们在实机 `fallocate(64KB)` 上已经亲眼验证了这一现象）。
- **管道缓冲区容量**：Linux 管道默认容量按“16 个页”算——4KB 页默认 **64KB**，64KB 页默认 **1MB**！`F_SETPIPE_SZ` 的最小值也是 1 个 `PAGE_SIZE`。往管道写同样大小的数据，4KB 架构可能已经写满阻塞或返回 `EAGAIN`，64KB 架构还空着十几倍空间。
- **环形缓冲区与 `O_DIRECT`**：`io_uring` 队列、`perf_event_open` 共享环、`PACKET_MMAP` 套接字环的最小尺寸都绑定 `PAGE_SIZE` 倍数。
- **查询结果长度不同**：`mincore(addr, 64KB, vec)` 会按“每页 1 字节”往数组 `vec` 里写状态——4KB 架构写 16 字节，64KB 架构只写 1 字节。

### 4. 执行器自身也有页大小硬编码坑
连 Syzkaller 自己都踩过这个坑：上游 `syz-executor` 把 `SYZ_PAGE_SIZE = 4096` 写死在数据段左右保护页和 KCOV 缓冲区的 `mmap` 里，在 64KB ARM64 内核上连执行器都起不来（我们之前已经把它改成了运行时调用 `sysconf(_SC_PAGESIZE)` 动态获取）。

### 5. 论文与工程上的应对策略（双轨制）
4KB 与 64KB 是一把双刃剑，不能简单地说“都用 4KB”或“都用 64KB”：
- **做常规跨架构 fuzz 时**：三架构统一使用 **4KB 页**，剥离掉单纯由页大小差异造成的噪声，专注抓架构底层实现差异。
- **专门测“页大小/大页阶数相关”失配点时**：主动把 ARM64 切到 **64KB 页**，并且规范化种子时采用**两项规则**：
  1. 地址与长度按参与架构里的**最大页大小（64KB）对齐**；
  2. 对涉及“多页操作”的尺寸参数，考虑按**页数倍数**（`N × PAGE_SIZE`）而非固定字节数构造，或者给 64KB 虚拟机配足内存（≥ 4GB）确保 512MB 大页能分出来。

---

## 二、全量系统调用遍历与等价替代规则

### 1. 怎么系统、准确地获取这些替代规则？
不是靠拍脑袋列举，而是直接用脚本**全量对比两份权威来源**：
1. **Linux 7.3 内核源码系统调用表**：
   - `arch/x86/entry/syscalls/syscall_64.tbl`（`x86_64` 全部 **386** 个调用）
   - `include/uapi/asm-generic/unistd.h`（`arm64` 和 `riscv64` 共同遵循的现代通用表，共 **351** 个调用）
2. **Syzkaller 三个架构的实际系统调用定义（`executor/syscalls.h`）**：
   - `amd64` 364 个基础调用，`arm64` 323 个，`riscv64` 323 个。
   - 精确差集：**有 42 个基础系统调用存在于 Syzkaller 的 `amd64`，但不存在于 `arm64`/`riscv64`**；此外 `arm64`/`riscv64` 表里还有 **2 个串号脏条目**（`open=5` 撞了 `setxattr=5`，`socketcall=102` 撞了 `getitimer=102`），以及 `riscv64` 独有 **1 个**调用（`riscv_flush_icache`）。

### 2. 全量 42 个 `amd64` 独有调用（+ 串号调用）的完整替代规则表

对这 42 + 2 个系统调用逐一核对 Linux 7.3 内核实现后，结果非常清晰：**超过七成（32/42）都能改写成现代通用接口**，剩下 10 个是硬件独占或彻底废弃的接口，直接剔除即可。

#### （A）严格等价：可直接自动 1:1 改写（22 个，已写入 `canonicalize.go`）

| 老接口（仅 x86_64 或串号） | 现代等价替代（三架构通用） | 参数改写规则 |
| :--- | :--- | :--- |
| `open(path, flags, mode)` *(串号)* | `openat(AT_FDCWD, path, flags, mode)` | 第 1 参数补 `AT_FDCWD` (`-100`) |
| `creat(path, mode)` | `openat(AT_FDCWD, path, O_CREAT\|O_WRONLY\|O_TRUNC, mode)` | 补 `AT_FDCWD` 与标志位 `0x241` |
| `access(path, mode)` | `faccessat(AT_FDCWD, path, mode)` | 第 1 参数补 `AT_FDCWD` |
| `chmod(path, mode)` | `fchmodat(AT_FDCWD, path, mode)` | 第 1 参数补 `AT_FDCWD` |
| `chown(path, uid, gid)` | `fchownat(AT_FDCWD, path, uid, gid, 0)` | 前补 `AT_FDCWD`，后补 `flags=0` |
| `lchown(path, uid, gid)` | `fchownat(AT_FDCWD, path, uid, gid, AT_SYMLINK_NOFOLLOW)` | 前补 `AT_FDCWD`，后补 `0x100` |
| `mkdir(path, mode)` | `mkdirat(AT_FDCWD, path, mode)` | 第 1 参数补 `AT_FDCWD` |
| `rmdir(path)` | `unlinkat(AT_FDCWD, path, AT_REMOVEDIR)` | 前补 `AT_FDCWD`，后补 `0x200` |
| `unlink(path)` | `unlinkat(AT_FDCWD, path, 0)` | 前补 `AT_FDCWD`，后补 `0` |
| `mknod(path, mode, dev)` | `mknodat(AT_FDCWD, path, mode, dev)` | 第 1 参数补 `AT_FDCWD` |
| `link(old, new)` | `linkat(AT_FDCWD, old, AT_FDCWD, new, 0)` | 两个路径前都补 `AT_FDCWD`，末补 `0` |
| `symlink(target, linkpath)` | `symlinkat(target, AT_FDCWD, linkpath)` | 中间插 `AT_FDCWD` |
| `readlink(path, buf, sz)` | `readlinkat(AT_FDCWD, path, buf, sz)` | 第 1 参数补 `AT_FDCWD` |
| `rename(old, new)` | `renameat2(AT_FDCWD, old, AT_FDCWD, new, 0)` | 补两个 `AT_FDCWD` 和 `flags=0` |
| `renameat(d1, old, d2, new)` | `renameat2(d1, old, d2, new, 0)` | 末补 `0`（注：RISC-V 连 `renameat` 也砍了） |
| `stat(path, buf)` | `newfstatat(AT_FDCWD, path, buf, 0)` | 前补 `AT_FDCWD`，后补 `0` |
| `lstat(path, buf)` | `newfstatat(AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW)` | 前补 `AT_FDCWD`，后补 `0x100` |
| `pipe(fds)` | `pipe2(fds, 0)` | 末补 `flags=0` |
| `inotify_init()` | `inotify_init1(0)` | 补 `flags=0` |
| `eventfd(initval)` | `eventfd2(initval, 0)` | 末补 `flags=0` |
| `signalfd(fd, mask, sz)` | `signalfd4(fd, mask, sz, 0)` | 末补 `flags=0` |
| `getpgrp()` | `getpgid(0)` | 补 `pid=0` |

#### （B）近似等价：语义高度一致，但有细微边界差异（10 个）

| 老接口 | 近似替代 | 细微差异说明 |
| :--- | :--- | :--- |
| `dup2(old, new)` | `dup3(old, new, 0)` | 当 `old == new` 时，`dup2` 直接返回 `old`，`dup3` 返回 `EINVAL` |
| `epoll_create(size)` | `epoll_create1(0)` | `epoll_create` 会检查 `size <= 0` 报 `EINVAL`，`epoll_create1` 忽略 size |
| `epoll_wait(ep, ev, max, to)` | `epoll_pwait(ep, ev, max, to, NULL, 0)` | 多了信号掩码参数（传 NULL 即等价） |
| `poll(fds, nfds, ms)` | `ppoll(fds, nfds, ts, NULL, 0)` | 超时参数从毫秒整数变成 `timespec` 结构体指针 |
| `select(n, r, w, e, tv)` | `pselect6(n, r, w, e, ts, NULL)` | `select` 会修改传进去的剩余时间，`pselect6` 不会 |
| `utime` / `utimes` / `futimesat` | `utimensat(dfd, path, ts[2], 0)` | 时间结构体从秒/微秒变成纳秒级 `timespec[2]` |
| `getdents(fd, dirp, cnt)` | `getdents64(fd, dirp, cnt)` | 输出结构体布局不同（`linux_dirent` vs `linux_dirent64`） |
| `alarm(sec)` | `setitimer(ITIMER_REAL, ...)` | 都会触发 `SIGALRM`，但接口精度与返回值形式不同 |
| `time(tloc)` | `clock_gettime(CLOCK_REALTIME, ts)` | 通过结构体返回秒+纳秒，而不是直接返回秒数 |
| `pause()` | `ppoll(NULL, 0, NULL, NULL, 0)` | 阻塞等信号（fuzz 中通常直接禁用阻塞调用） |

*(注：内核级还有 `fork`/`vfork` 可统一替换为 `clone`/`clone3`，Syzkaller 常规 fuzz 一般不直接生成。)*

#### （C）无等价替代：必须直接剔除（10 个 x86 独有 + 1 个 RISC-V 独有 + 1 个串号）
- **x86 硬件独占（6 个）**：`arch_prctl`、`ioperm`、`iopl`、`modify_ldt`、`set_thread_area`、`get_thread_area`。
- **历史废弃接口（4 个 + `socketcall`）**：`sysfs`、`uselib`、`ustat`、`socketcall`（在 ARM64/RISC-V 上与 `getitimer` 撞号）。
- **RISC-V 独占（1 个）**：`riscv_flush_icache`。

### 3. 顺手核查全量 UAPI 常量（243 个 `.const` 文件）
我们也遍历了 Syzkaller 全部 243 个 `sys/linux/*.const` 文件，发现了一个让人惊喜的事实：在 **`amd64`、`arm64`、`riscv64` 这三个 64 位架构**之间，同时存在但数值不同的标志位常量全库居然**只有 5 个**（外加 2 个 KVM 结构体 ioctl 号）：
- `O_DIRECT`（x86/RISC-V = `0x4000`，ARM64 = `0x10000`）
- `O_DIRECTORY`（x86/RISC-V = `0x10000`，ARM64 = `0x4000`）
- `O_LARGEFILE`（x86/RISC-V = `0x8000`，ARM64 = `0x20000`）
- `O_NOFOLLOW`（x86/RISC-V = `0x20000`，ARM64 = `0x8000`）
- `MAP_32BIT`（仅 x86_64 = `0x40`，ARM64/RISC-V = `0`）

---

## 三、通过 QEMU 参数补齐虚拟硬件与运行时监控策略

你的思路很对：**遇到硬件/特性缺失，能补齐的应该优先在虚拟机启动参数和内核配置里补齐，补不齐的再交给运行时监控处理。** 我们在当前服务器（**QEMU 6.2.0**，宿主 Intel Xeon Gold 5218）上逐一实测了可行边界：

### 1. 哪些能直接补齐？（往上对齐）
1. **统一内核配置（最立竿见影）**：
   - 核查发现 `amd64` 和 `arm64` 都开启了 `CONFIG_NUMA=y`，唯独 `riscv64` 是关闭的——这直接造成了 Suite B 里近一半的 `ENOSYS`（`mbind`、`move_pages`、`migrate_pages`、`get_mempolicy`）。
   - 给 `riscv64` 内核打开 `CONFIG_NUMA=y`（需要多节点时三架构 QEMU 统一加 `-numa node`），这一整批 NUMA 调用立刻全兼容。
2. **升级 ARM64 虚拟 CPU 参数（实测踩出一个关键性能坑！）**：
   - 之前 ARM64 用的是很老的 `-cpu cortex-a57`（2012 年的 ARMv8.0，缺少 PAC/BTI/MTE/SVE）。
   - 升级到 QEMU 6.2.0 的 `-cpu max` 可以补齐 PAC、BTI、SVE、MTE（配合 `-machine virt,gic-version=3,mte=on`）。
   - **实机踩坑发现**：在 QEMU 6.2.0 上直接写 `-cpu max`，会默认开启**纯软件加密级指针认证（QARMA PAC）**，内核每次函数调用都要算加密哈希，**直接慢了 15 倍**（光启动到 `systemd` 就花了 51 秒，直接超时）！必须改成 **`-cpu max,pauth-impdef=on`**（用轻量化非加密 PAC 模拟），启动时间立刻从 **51 秒降回 3.4 秒**！

### 2. 哪些在当前模拟器/架构下补不齐？（往下对齐 + 运行时兜底）
1. **QEMU 版本限制**：ARM64 的内存保护键（`POE`，支撑 `pkey_alloc`）和影子栈（`GCS`，支撑 `map_shadow_stack`）分别是 ARMv8.9 和 ARMv9.4 的新扩展，**QEMU 6.2.0 压根还没有实现模拟**（需升级到 QEMU 9.x+）。
2. **内核架构尚未实现**：Linux 7.3 的 RISC-V 代码目前根本没实现 `pkey_alloc`，加任何 QEMU 参数也没用。
3. **完整的三层对齐策略**：
   - **第一层（往上补齐）**：统一 `CONFIG_NUMA` 等内核选项，ARM64 用 `-cpu max,pauth-impdef=on` 补齐虚拟 CPU 特性；
   - **第二层（往下屏蔽单架构独有硬件）**：比如宿主 Xeon Gold 5218 独有硬件 PKU（`pku/ospke`），而 ARM64（QEMU 6.2）和 RISC-V 都没有，如果不想它反复制造无效差异，可以在 x86 启动参数加 `-cpu host,-pku,-ospke`；
   - **第三层（运行时监控兜底）**：对依然反复报 `ENOSYS`/`EOPNOTSUPP`/`ENOSPC` 的调用，由运行时监控自动降权或屏蔽，避免浪费 TCG 算力。

---

## 四、规范化代码落地与改造前后实测对比

我们已在 [canonicalize.go](file:///c:/Code/SyzDirect/source/syzdirect/syzkaller_port/pkg/xarch/canonicalize.go) 中实现了：
- `FilterCollidingSyscalls`：启动时自动剔除号碰撞脏条目（实机日志自动拦截 `[open open$dir]`）；
- `CanonicalizeProgForArch`：发往目标架构前，按参数字段类型将 `O_DIRECT`/`O_DIRECTORY`/`O_LARGEFILE`/`O_NOFOLLOW` 和 `MAP_32BIT` 延迟重展开为目标架构数值，同时保留变异器故意塞入的非法残余比特位；
- `RewriteLegacySyscallsText`（CLI 参数 `-xarch-rewrite-legacy`）：自动将 25 个常见 `x86_64` 老调用改写为三架构通用接口。

在同一批 Suite A / Suite B（各 100 条种子 × 3 架构）上做改造前后公平对比，结果如下：

| 测试集 | 改造前不可兼容率 | **改造后不可兼容率** | 关键改进明细 |
| :--- | :---: | :---: | :--- |
| **Suite A**（100 条原始 `amd64` 种子） | **58.0%** (58/100) | **24.0%** (24/100) | • 反序列化失败从 **43 → 10**（自动救活 **76.7%** 原本废掉的老种子）<br>• 标志位 `EINVAL` 差异从 **2 → 0**（清零） |
| **Suite B**（100 条名称对齐种子） | **17.0%** (17/100) | **9.0%** (9/100) | • `open` 串号 6 例全部清零（地址/阈值类从 **7 → 1**，仅剩 1 例 `sigaltstack`）<br>• `pipe2` `O_DIRECT` 标志位差异清零（对齐/标志类从 **3 → 1**）<br>• `TIER2` 误报噪声从 **1 → 0**（清零）<br>• 剩余 9 例中有 7 例为 NUMA / `pkey` / `shadow_stack` 等 `ENOSYS/EOPNOTSUPP` |

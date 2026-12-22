# 跨架构系统调用替代规则明细（严格等价 vs 近似等价边界差异）

本文基于 **Linux 7.3 内核源码**（`fs/`、`kernel/` 下的实际 `SYSCALL_DEFINE` 实现）与 **Syzkaller 三架构系统调用表**（`amd64` / `arm64` / `riscv64`）逐一核对整理。

在 Syzkaller 中，`amd64` 相比 `arm64`/`riscv64` 多出 **42 个**旧/独有基础系统调用，再加上 `arm64`/`riscv64` 表中发生编号碰撞的 **2 个**旧调用（`open` 撞了 `setxattr`、`socketcall` 撞了 `getitimer`），一共 **44 个**需要处理的调用：
- **严格等价可自动改写：23 个**（对照源码确认，改写后进的是内核里完全同一个底层函数，行为零差异；**但没有一个是只改名字就能完事的，每一个都需要按规则补 1～3 个固定参数**）。
- **近似等价（存在边界差异）：11 个**（主体功能等价，但在特定边界输入、结构体布局或副作用上存在细微差别）。
- **无等价替代（必须直接剔除）：10 个**（另有 RISC-V 独有的 `riscv_flush_icache` 1 个）。

---

## 一、严格等价替代（23 个）

*(注：`AT_FDCWD` 为固定常量 `-100`，64 位种子里写作 `0xffffffffffffff9c`，表示“相对于当前工作目录”。)*

| 老调用 | 替代调用 |
| :--- | :--- |
| `open(path, flags, mode)` | `openat(AT_FDCWD, path, flags, mode)` |
| `creat(path, mode)` | `openat(AT_FDCWD, path, O_CREAT\|O_WRONLY\|O_TRUNC, mode)` |
| `access(path, mode)` | `faccessat(AT_FDCWD, path, mode)` |
| `chmod(path, mode)` | `fchmodat(AT_FDCWD, path, mode)` |
| `chown(path, uid, gid)` | `fchownat(AT_FDCWD, path, uid, gid, 0)` |
| `lchown(path, uid, gid)` | `fchownat(AT_FDCWD, path, uid, gid, AT_SYMLINK_NOFOLLOW)` |
| `mkdir(path, mode)` | `mkdirat(AT_FDCWD, path, mode)` |
| `rmdir(path)` | `unlinkat(AT_FDCWD, path, AT_REMOVEDIR)` |
| `unlink(path)` | `unlinkat(AT_FDCWD, path, 0)` |
| `mknod(path, mode, dev)` | `mknodat(AT_FDCWD, path, mode, dev)` |
| `link(old, new)` | `linkat(AT_FDCWD, old, AT_FDCWD, new, 0)` |
| `symlink(target, linkpath)` | `symlinkat(target, AT_FDCWD, linkpath)` |
| `readlink(path, buf, sz)` | `readlinkat(AT_FDCWD, path, buf, sz)` |
| `rename(old, new)` | `renameat2(AT_FDCWD, old, AT_FDCWD, new, 0)` |
| `renameat(d1, old, d2, new)` | `renameat2(d1, old, d2, new, 0)` |
| `stat(path, buf)` | `newfstatat(AT_FDCWD, path, buf, 0)` |
| `lstat(path, buf)` | `newfstatat(AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW)` |
| `pipe(fds)` | `pipe2(fds, 0)` |
| `inotify_init()` | `inotify_init1(0)` |
| `eventfd(count)` | `eventfd2(count, 0)` |
| `signalfd(fd, mask, sz)` | `signalfd4(fd, mask, sz, 0)` |
| `getpgrp()` | `getpgid(0)` |
| `epoll_wait(ep, ev, max, to)` | `epoll_pwait(ep, ev, max, to, NULL, 0)` |

---

## 二、近似等价替代（11 个）：具体边界差异明细

这 11 个调用在大多数正常情况下和现代版本做的事情一样，但在**边界输入、返回值、数据结构或副作用**上存在明确差异。如果用于历史种子改写，需要清楚这些差异以免误判为跨架构 Bug。

### 1. `dup2(oldfd, newfd)` → `dup3(oldfd, newfd, 0)`
- **边界差异（`oldfd == newfd` 时）**：
  - `dup2(fd, fd)`：内核（`fs/file.c:1464`）专门写了一个特判——如果 `fd` 合法且已打开，**什么都不做，直接返回 `fd`**（成功）；如果 `fd` 未打开，返回 `EBADF`。
  - `dup3(fd, fd, 0)`：不管 `fd` 打没打开，只要 `oldfd == newfd`，**一律返回 `EINVAL`（报错）**。
- **影响**：其他所有 `oldfd != newfd` 的情况二者完全等价。

### 2. `epoll_create(size)` → `epoll_create1(0)`
- **边界差异（`size <= 0` 时）**：
  - `epoll_create(size)`：虽然内核早就不再用 `size` 决定容量了，但为了兼容老标准，代码里（`fs/eventpoll.c:2532`）仍保留了一句 `if (size <= 0) return -EINVAL;`。
  - `epoll_create1(0)`：根本没有 `size` 参数，永远不会因为 `size <= 0` 报 `EINVAL`。
- **影响**：只要原种子里 `size > 0`，改写后完全等价；若原种子是故意传 `0` 或负数测参数校验，改写后结果会变。

### 3. `poll(fds, nfds, timeout_ms)` → `ppoll(fds, nfds, &ts, NULL, 0)`
- **边界差异**：
  1. **超时参数形式不同**：`poll` 传一个整数毫秒（负数表示无限等）；`ppoll` 传一个指向 `struct timespec`（秒 + 纳秒）的用户态指针（传 `NULL` 表示无限等）。改写时必须额外在用户态内存里构造一个 `timespec` 结构体。
  2. **非法负超时的处理不同**：`poll` 传任意负数（如 `-1`、`-999`）都当成“无限等待”；`ppoll` 如果 `timespec` 里填了负数，会直接报 **`EINVAL`**。
  3. **信号中断后重启行为略有差异**：`poll` 在被信号打断后内核会用 `restart_block` 自动续等，而 `ppoll` 不会自动重启（直接返回 `EINTR`）。
- **影响**：在 fuzz 场景中，原本就常禁用长阻塞调用；如改写，仅当 `timeout_ms >= 0` 且有可用内存构造 `timespec` 时才近似等价。

### 4. `select(nfds, r, w, e, tvp)` → `pselect6(nfds, r, w, e, tsp, NULL)`
- **边界差异**：
  1. **时间精度与结构体不同**：`select` 用微秒级 `struct timeval`，`pselect6` 用纳秒级 `struct timespec`，改写需要替换整个结构体并把微秒乘以 1000。
  2. **是否写回剩余时间（副作用不同）**：Linux 的 `select` 在返回前会**把剩余等待时间写回用户的 `tvp` 结构体**；而 `pselect6` 遵循 POSIX 标准，**不会修改用户的 `tsp`**。如果后续调用读了这块内存，结果会不一致。
  3. **第 6 个参数包装**：`pselect6` 因为超过 6 个参数限制，第 6 个参数实际上是指向 `{sigset_t *ss, size_t ss_len}` 结构体的指针（传 `NULL` 即可跳过信号掩码）。

### 5. `utime(path, utimbuf)` → `utimensat(AT_FDCWD, path, ts[2], 0)`
- **边界差异**：
  1. **时间结构体与精度不同**：`utime` 接收 2 个秒级整数 `{actime, modtime}`（`struct utimbuf`）；`utimensat` 接收 2 个纳秒级 `struct timespec`。
  2. **非法时间值校验不同**：`utime` 没有纳秒字段，所以不会因为纳秒字段越界（`tv_nsec >= 1e9` 或负值）报错；`utimensat` 只要纳秒字段非法就会直接报 `EINVAL`。
  3. **特殊语义**：当指针为 `NULL` 时，两者都表示“设为当前时间”，这一点完全一致。

### 6. `utimes(path, timeval[2])` → `utimensat(AT_FDCWD, path, ts[2], 0)`
- **边界差异**：
  - `utimes` 接收 2 个微秒级 `struct timeval`（`tv_usec` 合法范围 `0..999999`）；`utimensat` 接收纳秒级 `struct timespec`（`tv_nsec` 合法范围 `0..999999999`，且额外支持两个魔法值 `UTIME_NOW` / `UTIME_OMIT`）。
  - 改写需要把结构体里的 `tv_usec` 乘以 1000 转成 `tv_nsec`；如果原种子里的 `tv_usec` 是故意变异出来的非法值（比如负数或大于 100 万），直接映射可能撞上 `UTIME_NOW`/`UTIME_OMIT` 或触发不同的边界检查。

### 7. `futimesat(dfd, path, timeval[2])` → `utimensat(dfd, path, ts[2], 0)`
- **边界差异**：
  - 与 `utimes` 完全相同（只是原本就带 `dfd` 参数，不需要补 `AT_FDCWD`）：微秒 `timeval[2]` 转纳秒 `timespec[2]`，存在上述精度转换与非法值边界差异。

### 8. `getdents(fd, dirp, count)` → `getdents64(fd, dirp, count)`
- **边界差异（输出结构体布局不同，返回值大小也不同）**：
  - `getdents` 往缓冲区写 `struct linux_dirent`（`d_ino` 和 `d_off` 在老 ABI 里字长不同，且文件类型 `d_type` 藏在记录最末尾的填充字节里）；
  - `getdents64` 往缓冲区写固定 64 位的 `struct linux_dirent64`（`d_type` 在固定偏移位置，单条记录字节大小不同）。
- **影响**：
  1. 同样大小的一个缓冲区 `count`，`getdents` 和 `getdents64` **单次读出的字节数（返回值）和目录项个数可能不同**；
  2. 如果缓冲区刚好卡在一条记录大小附近，可能一个成功、另一个报 `EINVAL`（缓冲区太小放不下一条记录）。

### 9. `alarm(seconds)` → `setitimer(ITIMER_REAL, &new_val, &old_val)`
- **边界差异**：
  1. **参数类型与范围不同**：`alarm` 只传一个无符号整数秒（`0` 表示取消定时器）；`setitimer` 必须传一个用户态结构体 `struct itimerval`（包含首次触发时间 + 周期重复间隔，改写时周期填 0）。
  2. **返回值含义不同**：`alarm` 直接通过**返回值**告诉你“上一个闹钟还剩多少秒”（而且会四舍五入取整，哪怕只剩 0.1 秒也至少返回 1）；`setitimer` 成功时**返回值固定为 `0`**，剩余时间是写进输出参数 `old_val` 结构体里的（精确到微秒）。

### 10. `time(tloc)` → `clock_gettime(CLOCK_REALTIME, &ts)`
- **边界差异**：
  1. **返回方式不同**：`time(NULL)` 允许传空指针，直接通过**系统调用返回值**返回当前 Unix 时间戳（秒）；`clock_gettime` 的指针参数**不能为 `NULL`**（传空直接报 `EFAULT`），且成功时返回值永远是 `0`，时间写在 `struct timespec` 里。
  2. **2038 年/截断差异**：`time` 用的是 `__kernel_old_time_t`，而 `clock_gettime` 填完整秒 + 纳秒结构体。

### 11. `pause()` → `ppoll(NULL, 0, NULL, NULL, 0)`（或 `rt_sigsuspend`）
- **边界差异**：
  - `pause()` 的唯一动作就是把当前线程挂起直到收到信号，醒来固定返回 `EINTR`；
  - `ppoll(NULL, 0, NULL, NULL, 0)` 同样会无限挂起直到收到信号并返回 `EINTR`，但它在内核里走的是 `do_sys_poll` 路径而不是 `kernel/signal.c` 的 `sys_pause` 睡眠循环（此外在 fuzz 中这类无限阻塞调用通常直接禁用，不会拿来生成种子）。

---

## 三、无等价替代（必须直接剔除：10 个 x86 + 1 个 RISC-V）

- **x86 硬件专属（6 个）**：`arch_prctl`、`ioperm`、`iopl`、`modify_ldt`、`set_thread_area`、`get_thread_area`（操作 x86 独有的端口 I/O、段描述符 LDT/GDT、FS/GS 寄存器基址，ARM64/RISC-V 硬件上不存在对应概念）。
- **历史废弃接口（4 个）**：`sysfs`、`uselib`、`ustat`、`socketcall`（其中 `socketcall` 在 ARM64/RISC-V 表里与 `getitimer=102` 撞号，必须剔除）。
- **RISC-V 专属（1 个）**：`riscv_flush_icache`（x86 硬件保证 I-cache 一致性不需要该调用，ARM64 用用户态指令清缓存也不用该调用）。

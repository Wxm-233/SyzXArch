# SyzXArch / SyzDirect Upgrade Notes (`feat/upgrade-mainline`)

This upgrade modernizes SyzDirect from **LLVM 13 + Linux 5.x + 2021 Syzkaller (Go 1.16, x86-only)** to **LLVM 18/19 + Linux 6.x/7.x mainline + Modern Upstream Syzkaller (Route B)** while laying the exact groundwork for **SyzXArch** (`x86_64` / `arm64` / `riscv64` multi-arch fuzzing & boundary resource observation).

---

## Summary of Changes

### 1. Out-of-Tree LLVM 18/19 Pass Plugin (Replaces `llvm-project-new` Fork)
- **New directory**: `source/syzdirect/syzdirect_llvm_pass/` (`SyzDirectPass.cpp`, `CMakeLists.txt`, `Makefile`)
- Compiles in seconds against stock system `clang-18` / `clang-19` (`llvm-18-dev` / `llvm-19-dev`) without building the forked LLVM 13 tree.
- Loaded during kernel build via `KCFLAGS="-fpass-plugin=.../libSyzDirectPass.so"` and configured via `SYZDIRECT_*` environment variables.
- **Safety upgrade**: Keeps stock `__sanitizer_cov_trace_pc(void)` untouched and rewrites instrumented sites to `__sanitizer_cov_trace_pc_dist(u32 dt)`, avoiding ABI mismatches in uninstrumented translation units across all architectures.
- **Multi-target mode**: Supports `SYZDIRECT_MODE=blockid` (emits `block_map.tsv` and calls `__sanitizer_cov_trace_pc_id(u32)`) so one kernel image per architecture can target multiple boundary points without 3N full rebuilds.

### 2. C++ Static Analyzers Migrated to LLVM 18/19 (Opaque Pointers + New Debug Info)
- **Modified**: `source/syzdirect/syzdirect_kernel_analysis/` & `source/syzdirect/syzdirect_function_model/`
- Added shared `OpaquePtrCompat.h` providing opaque-pointer pointee type recovery via `GlobalValue::getValueType()`, `AllocaInst::getAllocatedType()`, `GEP::getSourceElementType()`, GEP user inspection, and DWARF `DISubprogram`/`DIType` traversal.
- Upgraded `DbgInfoHelper.cc` to use `llvm::DebugInfoFinder` so LLVM 19+ `DbgVariableRecord` debug info is captured alongside legacy `llvm.dbg.*` intrinsics.
- Replaced all removed LLVM 13 APIs (`getPointerElementType`, `PointerType::getElementType`, `getNumArgOperands`, `startswith`/`endswith`, `StringRef::equals`, `Type::getInt8PtrTy`, `Function::getBasicBlockList`, `sys::fs::CD_CreateAlways`).
- Added `__arm64_sys_` and `__riscv_sys_` syscall wrapper recognition in `syzdirect_kernel_analysis/src/lib/Analyzer.cc`.
- Updated both `Makefile` and `CMakeLists.txt` to auto-detect system `llvm-config-19` / `llvm-config-18` and link `LLVM` dylib cleanly.

### 3. Linux 6.x / 7.x Mainline KCOV Patcher (With Resource Observation Slot)
- **New**: `source/syzdirect/patches/apply_kcov_patch.py`
- Idempotent anchor-based patcher for `include/linux/kcov.h` and `kernel/kcov.c` across Linux 6.12–7.x mainline.
- Reserves an 8-byte-aligned 2752-byte header at the front of `KCOV_MODE_TRACE_PC` buffers:
  - `dist_area[300]` (`min_dist` + `kcov_mark_block` hit counters)
  - `obs_count`, `obs_dropped`, `obs_events[64]` (`kcov_obs_scalar` & `kcov_obs_mem` ready for Phase 2 cross-arch boundary resource observation).

### 4. Modern Upstream Syzkaller Port Package (Route B)
- **New directory**: `source/syzdirect/syzkaller_port/`
  - `pkg/direct/direct.go`: Isolated, thread-safe directed fuzzing `Controller` (`CallPairSelector`, distance priority decay, hit logging, cross-arch syscall name intersection, `ObsEvent` schema).
  - `executor/kcov_direct.h`: Byte-exact C++ shared-memory header matching `apply_kcov_patch.py`.
  - `tools/syz-features/main.go` & `tools/syz-direct-trmap/main.go`: Modern Go 1.22+ static-analysis bridge tools.
  - `scripts/setup_upstream_syzkaller.sh` & `INTEGRATION_GUIDE.md`: One-step upstream bootstrap + 4 minimal hook points for modern `pkg/fuzzer` + `flatrpc` Syzkaller.

### 5. Multi-Arch Runner Upgrade (`x86_64` / `arm64` / `riscv64`)
- **Modified**: `source/syzdirect/Runner/Config.py` & `source/syzdirect/Runner/Compilation.py`
- Removed `ARCH=x86_64` and `bzImage` hardcoding; added `-arch {x86_64,arm64,riscv64}`, `-llvm-config`, `-syzkaller-dir`, and `-pass-mode {distance,blockid}`.
- Switched kernel builds to `LLVM=1` + `KCFLAGS="-fpass-plugin=..."` and automated KCOV patching via `apply_kcov_patch.py`.

---

## Running Verification on the Remote Linux Server (Xeon Gold 5218)

1. Push from Windows to your new GitHub repo:
   ```bash
   git push -u origin main
   git push -u origin v0-upstream
   git push -u origin feat/upgrade-mainline
   ```
2. On the Linux server, install prerequisites (Ubuntu/Debian example):
   ```bash
   sudo apt update && sudo apt install -y \
       clang-19 llvm-19-dev lld-19 cmake make ninja-build python3-pandas python3-openpyxl \
       qemu-system-x86 qemu-system-arm qemu-system-misc \
       gcc-aarch64-linux-gnu gcc-riscv64-linux-gnu
   ```
3. Clone your branch and run the automated build & smoke-test script:
   ```bash
   git clone -b feat/upgrade-mainline https://github.com/Wxm-233/SyzXArch.git
   cd SyzXArch
   bash scripts/verify_linux_server.sh
   ```

# SyzDirect -> Modern Upstream Syzkaller (Route B) Integration Guide

Modern upstream Syzkaller (2024–2026+) moved all fuzzing orchestration out of VM-side `syz-fuzzer` into host-side **`pkg/fuzzer/`**, communicating directly with the C++ **`executor/syz-executor`** inside each VM over **`flatrpc`**.

All SyzDirect / SyzXArch directed logic is isolated inside our drop-in files (zero sprawling edits):
- `pkg/direct/direct.go`: Directed `Controller`, `CallPairSelector`, distance-weighted priorities, hit logging, cross-arch syscall name intersection, and `ObsEvent` schema.
- `pkg/xarch/`: Single-`syz-manager`, multi-architecture synchronous execution engine (`Coordinator`, `RealArchPool`, 3-tier differential oracle). See [XARCH_ENGINE.md](XARCH_ENGINE.md) for architecture and CLI usage.
- `executor/kcov_direct.h`: Exact shared-memory KCOV header layout matching `patches/kcov-mainline.patch` (`dist_area[300]` + `obs_events[64]` + 8-byte aligned PC area).
- `tools/syz-features/main.go` & `tools/syz-direct-trmap/main.go`: Static-analysis bridge tools (`syz-features`, `syz-direct-trmap`).

## Minimal Hook Points in Upstream Syzkaller (4 Files)

After running `scripts/setup_upstream_syzkaller.sh`, wire the 4 lightweight hooks below:

### 1. `executor/executor_linux.h` & `executor/executor.cc`
- Include `"kcov_direct.h"`.
- In `cover_open()` / `cover_mmap()`: keep `cov->data` pointing to the `mmap` base and compute PC area via `syzdirect_kcov_pc_area(cov->data)`.
- In `cover_reset()`: call `syzdirect_kcov_reset(cov->data)` before resetting `*(uint64*)syzdirect_kcov_pc_area(cov->data) = 0`.
- In `write_call_output()` / `flatrpc` `CallInfo`: populate `min_dist = hdr->dist_area[0]`, non-zero `(i-1, hdr->dist_area[i])` hit pairs, and `obs_events[0..obs_count-1]` into the FlatBuffers `CallInfoT` response.

### 2. `pkg/flatrpc/flatrpc.fbs` (regenerate with `make generate`)
Add 3 optional fields to `table CallInfo`:
```fbs
min_dist: uint32 = 4294967295;
hit_pairs: [uint32];      // alternating (xidx, count)
obs_events: [uint64];     // packed 3x uint64 per kcov_obs_event_t
```

### 3. `pkg/fuzzer/fuzzer.go` & `pkg/fuzzer/job.go`
- Add `Direct *direct.Controller` field to `fuzzer.Fuzzer` (initialized when `-callfile` is passed to `syz-manager`).
- In `genFuzz()` (program generation): when `f.Direct != nil`, call `tcall, rcall := f.Direct.SelectCallPair(rnd)` and generate with `tcall`/`rcall` prioritized.
- In `processResult()` / triage completion: extract `direct.CallFeedback` from `flatrpc.CallInfo` and call `f.Direct.RecordFeedback(p, fb)`.
- In corpus weighting (`pkg/corpus`): multiply item priority by `direct.ProgWeight(minDist)`.

### 4. `syz-manager/manager.go`
- Add CLI flags `-callfile` and `-hitindex` (uint32) and pass `direct.NewController(...)` into `fuzzer.NewFuzzer(...)`.
- Periodically flush `ctrl.DumpHitLogJSON()` into `<workdir>/hitLog.json` and expose `min_dist` / `target_hits` in manager stats.

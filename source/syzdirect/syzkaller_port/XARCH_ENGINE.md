# SyzXArch Multi-Architecture Synchronous Execution Engine (`pkg/xarch`)

SyzXArch runs **one single `syz-manager` process** that simultaneously manages heterogeneous VM pools and architecture-specific `syz-executor` binaries (`linux/amd64`, `linux/arm64`, `linux/riscv64`), broadcasting the exact same syscall program to every architecture in parallel and evaluating the results with a 3-tier differential oracle.

## Architecture Overview

```text
                       +---------------------------------------------------+
                       |            Single syz-manager Process             |
                       |                                                   |
                       |   pkg/xarch.Coordinator (2-Phase Directed Loop)   |
                       |   - Syscall Name Intersection (amd64∩arm64∩rv64)  |
                       |   - SyzDirect Distance + HitIndex Guidance        |
                       |   - 3-Tier Differential Oracle + Stability Reruns |
                       +------+------------------+------------------+------+
                              |                  |                  |
               +--------------+-----+    +-------+------------+    ++-------------------+
               | RealArchPool(amd64)|    |RealArchPool(arm64) |    |RealArchPool(rv64)  |
               | - vm.Pool (KVM)    |    |- vm.Pool (TCG)     |    |- vm.Pool (TCG)     |
               | - execbackend RPC  |    |- execbackend RPC   |    |- execbackend RPC   |
               | - NamedStats       |    |- NamedStats        |    |- NamedStats        |
               +---------+----------+    +---------+----------+    +---------+----------+
                         |                         |                         |
                 linux_amd64/              linux_arm64/              linux_riscv64/
                 syz-executor              syz-executor              syz-executor
```

### Key Design Properties
- **Single-Manager, Multi-Executor**: Each `RealArchPool` instantiates its own `vm.Pool`, `vm.Dispatcher`, `report.Reporter`, and `execbackend.Server` (listening on an ephemeral `127.0.0.1:0` loopback RPC port with `rpcserver.NewNamedStats(arch)`) inside the same `syz-manager` process.
- **Cross-Architecture Program Alignment**: Enabled syscalls are intersected **by syscall name** (`direct.IntersectSyscallsByName`), avoiding mismatches in architecture-specific syscall numbers. Each serialized text program (`progBytes`) is deserialized independently by each architecture's own `*prog.Target` (`linux/amd64`, `linux/arm64`, `linux/riscv64`) before dispatching to its `syz-executor`.
- **Two-Phase Directed Fuzzing**:
  - **Phase A (Distance-oriented Reaching)**: Uses `max(min_dist)` across architectures so lagging architectures are pulled toward the target boundary together.
  - **Phase B (Difference-oriented Heuristic Mutation)**:
    1. **3-Arch Target-Preserving Call Minimization** (`MinimizeTargetSeed`): Strips redundant syscalls before parameter probing.
    2. **Dynamic Parameter $\leftrightarrow$ Resource Probing** (`ProbeSeedParams`): Classifies scalar/flag args into `control_critical` (pinned via `RestorePinnedParams`), `resource_sensitive`, or `inert`, then runs **Pairwise (`t=2`) Covering Array + 1-Minimal Delta Debugging (`ddmin`)** to isolate coupled parameter groups (e.g., flag gating a size parameter).
    3. **Mismatch-Typed Heuristic Mutation + Directional Pruning** (`RunHeuristicCampaign`): Applies `width_sign` (bitwidth/signedness boundaries like `0x80000000` + directional step/binary-search pruning of $\Delta r = 0$ intervals) or `missing_state` (flag bit clearing, `0/1` loop skip, out-of-range error-path forcing) strategies from `-sitespec`.
    4. **Target-Loss Discard Rule**: Mutants derived from `targetCorpus` that lose target reachability on any architecture are discarded (`target_loss_drops`).
- **3-Layer Differential Oracle + Automatic Attribution (`pkg/xarch/oracle.go`)**:
  - **Tier 1 (`TIER1_HARD_CRASH`)**: Asymmetric crash / panic / KASAN / hang, multi-arch divergent faults, or all-arch crashes -> saved to `<workdir>/xarch_reports/tier1_crashes/` with `AttributionInfo` (`arch_specific_producer_mismatch`, `candidate_state_unobserved_needs_llm`, `multi_arch_divergent_fault`, or `all_arch_global_or_branch_backtrack`).
  - **Tier 2 (`TIER2_OBS_MISMATCH`)**: Explicit `SiteSpec.Checkers` predicate violation or `PropertySignature` mismatch across `kcov_obs_*` events, confirmed via stability reruns -> saved to `<workdir>/xarch_reports/tier2_obs_mismatch/` with producer-side (`arch_layer` vs `common_layer`) attribution and boosted.
  - **Tier 3 (`TIER3_SOFT_BOOST`)**: Stable `errno` or non-pointer `retval` divergence without crash -> boosts mutation priority (`boostQueue` 4x weight) and tags consumer-side assumption divergence (`arch_specific_consumer_mismatch`) when candidate resource states passed.

## Module Layout

| File | Responsibility |
| --- | --- |
| `pkg/xarch/types.go` | `ArchExecutor` interface, `ArchResult`, `CallOutcome` (with `RetVal`), `AttributionInfo`, `DiffReport`, `Stats` |
| `pkg/xarch/sitespec.go` | `SiteSpec` & `ObsCheckerSpec` JSON schema, `ApplicabilitySpec`, `CanonicalArch`, and 4-state predicate evaluator (`satisfied`/`violated`/`missing_input`/`not_applicable`) |
| `pkg/xarch/resourceobs.go` | `ResourceObsSnapshot` & `BuildResourceObs` bridge for plugging `static_analyzer/go_checker.py` (`EvalRowXXXXX`) directly into SyzXArch |
| `pkg/xarch/oracle.go` | `EvaluateWithSpec` (3-layer check + 4-state checker verdicts + automatic producer/consumer/LLM attribution), `SaveDiffReport` |
| `pkg/xarch/prober.go` | `MinimizeTargetSeed`, `ProbeSeedParams`, `GeneratePairwiseArray` (`t=2`), `deltaDebugMinimalCombo` (`ddmin`) |
| `pkg/xarch/mutator.go` | `RunHeuristicCampaign` (engine-aware `ORD`/`P1`/`XV`/`EC`/`WS`/`WT`/`B1` heuristics + directional binary/step pruning) |
| `xarch_bridge/import_static_analyzer.py` | Converts `static_analyzer` `table.json` / `ranked_queue.json` / `manifest.json` / `b1_high_risk_queue.json` into `site_spec_*.json`, `inp_*.json`, and optional Linux KCOV probes |
| `pkg/xarch/coordinator.go` | `Coordinator`, syscall intersection, `ExecuteAll`, 2-phase scheduler, periodic `xarch_stats.json` / `hitLog.json` dump |
| `pkg/xarch/pool.go` | `RealArchPool` (binds `vm.Pool` + `execbackend.Server` + `queue.PlainQueue`) & `RunMultiArchManager` entry point |
| `pkg/xarch/xarch_test.go` | Unit tests for 3-arch deserialization, sync broadcast, Tier 1/2/3 oracle, flaky filter, and Phase B drop |
| `pkg/xarch/heuristic_test.go` | Unit tests for call minimization, single-param + pairwise/`ddmin` probing, `width_sign`/`missing_state` heuristics, explicit checkers, and error attribution |

## CLI Usage

1. Build `syz-manager` and target executors:
```bash
# Inside source/syzdirect/syzkaller_upstream (after setup_upstream_syzkaller.sh)
make manager
make executor execprog TARGETOS=linux TARGETARCH=amd64
make executor execprog TARGETOS=linux TARGETARCH=arm64
make executor execprog TARGETOS=linux TARGETARCH=riscv64
```

2. Generate isomorphic QEMU configs (each gets an ephemeral `127.0.0.1:0` RPC address and separate workdir):
```bash
python3 source/syzdirect/xarch_configs/gen_qemu_config.py \
  --arch amd64 --syzkaller ./syzkaller_upstream --workdir ./work/amd64 \
  --kernel /path/to/amd64/bzImage --image /path/to/amd64.img --sshkey /path/to/id_rsa \
  --vm-count 2 --out ./work/cfg_amd64.json

python3 source/syzdirect/xarch_configs/gen_qemu_config.py \
  --arch arm64 --syzkaller ./syzkaller_upstream --workdir ./work/arm64 \
  --kernel /path/to/arm64/Image --image /path/to/arm64.img --sshkey /path/to/id_rsa \
  --vm-count 4 --out ./work/cfg_arm64.json

python3 source/syzdirect/xarch_configs/gen_qemu_config.py \
  --arch riscv64 --syzkaller ./syzkaller_upstream --workdir ./work/riscv64 \
  --kernel /path/to/riscv64/Image --image /path/to/riscv64.img --sshkey /path/to/id_rsa \
  --vm-count 4 --out ./work/cfg_riscv64.json
```

3. Launch the single `syz-manager` managing all 3 architecture pools:
```bash
./bin/syz-manager \
  -config ./work/cfg_amd64.json \
  -xarch-configs ./work/cfg_arm64.json,./work/cfg_riscv64.json \
  -callfile /path/to/inp_0.json \
  -sitespec /path/to/site_spec.json \
  -hitindex 0 \
  -xarch-workers 4 \
  -xarch-reruns 2
```

Example `site_spec.json`:
```json
{
  "name": "shmem_max_pagecache_order",
  "hit_index": 0,
  "mismatch_type": "width_sign",
  "target_bitwidth": 32,
  "thresholds": [11],
  "checkers": [
    {
      "obs_id": 1,
      "phase": "post",
      "field": "aux",
      "op": "<=",
      "rhs": 11
    }
  ]
}
```

> Tip: Because TCG-emulated `arm64` and `riscv64` VMs are ~10x slower than KVM `amd64`, set larger `--vm-count` on `arm64`/`riscv64` and match `-xarch-workers` to the TCG VM pool capacity so worker goroutines pipeline cleanly without starving slower architectures.

## Output Directory Structure (under primary `-config`'s `workdir`)

- `xarch_reports/tier1_crashes/<hash>.json`: Confirmed asymmetric/all-arch crashes or hangs.
- `xarch_reports/tier2_obs_mismatch/<hash>.json`: Stability-confirmed boundary `ObsEvent` property violations.
- `xarch_stats.json`: Live JSON snapshot (exec counts, per-arch min distance, corpus/target sizes, Tier 1/2/3 & flaky counts).
- `hitLog.json`: SyzDirect hit log (when `-callfile` is enabled).
- `<arch-workdir>/crashes/<arch>/vm<id>_<ts>.txt`: Symbolized kernel crash reports per VM.

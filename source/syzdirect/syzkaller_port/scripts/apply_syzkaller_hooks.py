#!/usr/bin/env python3
"""
Idempotent hook applier that wires the isolated SyzDirect / SyzXArch drop-in
modules (pkg/direct, prog/direct_gen.go, executor/kcov_direct.h) into a modern
upstream google/syzkaller checkout with minimal surface area:

  1. pkg/flatrpc/flatrpc.fbs  (adds min_dist, hit_pairs, obs_events to CallInfoRaw)
  2. executor/executor_linux.h & executor/executor.cc
  3. pkg/fuzzer/fuzzer.go & pkg/fuzzer/job.go
  4. syz-manager/manager.go

Usage:
  python3 apply_syzkaller_hooks.py /path/to/syzkaller_upstream
"""

import os
import sys

MARKER = "SYZDIRECT_UPSTREAM_HOOK_V2"


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def write_text(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


def replace_once(src: str, old: str, new: str, label: str) -> str:
    if old not in src:
        raise RuntimeError(f"Anchor not found for {label}:\n{old}")
    return src.replace(old, new, 1)


def patch_flatrpc_fbs(root: str) -> None:
    path = os.path.join(root, "pkg", "flatrpc", "flatrpc.fbs")
    src = read_text(path)
    changed = False
    if MARKER not in src:
        old = "\t// Comparison operands.\n\tcomps\t\t\t:[ComparisonRaw];\n}"
        new = (
            "\t// Comparison operands.\n"
            "\tcomps\t\t\t:[ComparisonRaw];\n"
            f"\t// {MARKER}: SyzDirect / SyzXArch KCOV extended feedback.\n"
            "\tmin_dist\t\t:uint32 = 4294967295;\n"
            "\thit_pairs\t\t:[uint32];\n"
            "\tobs_events\t\t:[uint64];\n"
            "}"
        )
        src = replace_once(src, old, new, "flatrpc.fbs CallInfoRaw")
        changed = True

    retval_marker = "SYZXARCH_RETVAL_V1"
    if retval_marker not in src:
        src = replace_once(
            src,
            "\tobs_events\t\t:[uint64];\n}",
            f"\tobs_events\t\t:[uint64];\n\tret_val\t\t\t:uint64 = 0; // {retval_marker}\n}}",
            "flatrpc.fbs CallInfoRaw ret_val",
        )
        changed = True

    if changed:
        write_text(path, src)
        print(f"[+] Hooked {path}")
    else:
        print(f"[=] {path} already hooked.")


def patch_executor_linux_h(root: str) -> None:
    path = os.path.join(root, "executor", "executor_linux.h")
    src = read_text(path)
    if MARKER in src:
        print(f"[=] {path} already hooked.")
        return

    # 1. Include kcov_direct.h right after KCOV_TRACE_CMP
    src = replace_once(
        src,
        "const unsigned long KCOV_TRACE_CMP = 1;",
        f"const unsigned long KCOV_TRACE_CMP = 1;\n#include \"kcov_direct.h\" // {MARKER}",
        "executor_linux.h include kcov_direct.h",
    )

    # 2. Record collect_comps on cover_t in cover_enable()
    src = replace_once(
        src,
        "static void cover_enable(cover_t* cov, bool collect_comps, bool extra)\n{\n\tunsigned int kcov_mode = collect_comps ? KCOV_TRACE_CMP : KCOV_TRACE_PC;",
        "static void cover_enable(cover_t* cov, bool collect_comps, bool extra)\n{\n\tcov->collect_comps = collect_comps;\n\tunsigned int kcov_mode = collect_comps ? KCOV_TRACE_CMP : KCOV_TRACE_PC;",
        "executor_linux.h cover_enable",
    )

    # 3. Reset SyzDirect header + PC counter in cover_reset()
    src = replace_once(
        src,
        "\t\tcover_unprotect();\n\t\t*(uint64*)cov->data = 0;\n\t\tcover_protect();",
        (
            "\t\tcover_unprotect();\n"
            "\t\tif (!cov->collect_comps) {\n"
            "\t\t\tsyzdirect_kcov_reset(cov->data);\n"
            "\t\t\t*(uint64*)syzdirect_kcov_pc_area(cov->data) = 0;\n"
            "\t\t} else {\n"
            "\t\t\t*(uint64*)cov->data = 0;\n"
            "\t\t}\n"
            "\t\tcover_protect();"
        ),
        "executor_linux.h cover_reset",
    )

    # 4. Offset PC count & data_offset in cover_collect_impl() for PC mode (leave CMP mode untouched)
    src = replace_once(
        src,
        "static void cover_collect_impl(cover_t* cov)\n{\n\tcov->size = *(cover_data_t*)cov->data;\n\tcov->overflow = cov->size >= (cov->data_end - (cov->data + cov->data_offset)) / sizeof(cover_data_t);\n}",
        (
            "static void cover_collect_impl(cover_t* cov)\n{\n"
            "\tif (!cov->collect_comps) {\n"
            "\t\tcov->data_offset = kSyzDirectHeaderBytes + sizeof(cover_data_t);\n"
            "\t\tcov->size = *(cover_data_t*)syzdirect_kcov_pc_area(cov->data);\n"
            "\t} else {\n"
            "\t\tcov->data_offset = sizeof(cover_data_t);\n"
            "\t\tcov->size = *(cover_data_t*)cov->data;\n"
            "\t}\n"
            "\tcov->overflow = cov->size >= (cov->data_end - (cov->data + cov->data_offset)) / sizeof(cover_data_t);\n"
            "}"
        ),
        "executor_linux.h cover_collect_impl",
    )

    write_text(path, src)
    print(f"[+] Hooked {path}")


def patch_executor_runtime_pagesize(root: str) -> None:
    """Allow syz-executor to run cleanly on 16KB / 64KB page kernels (e.g. ARM64 64K pages)."""
    ps_marker = "SYZXARCH_RUNTIME_PAGESIZE_V1"

    linux_h = os.path.join(root, "executor", "executor_linux.h")
    src = read_text(linux_h)
    if ps_marker not in src:
        helper = (
            f"// {ps_marker}: use runtime kernel page size for mmap guard pages on 16K/64K kernels.\n"
            "static size_t syz_host_page_size()\n"
            "{\n"
            "\tstatic size_t ps = 0;\n"
            "\tif (!ps) {\n"
            "\t\tlong v = sysconf(_SC_PAGESIZE);\n"
            "\t\tps = (v > (long)SYZ_PAGE_SIZE) ? (size_t)v : (size_t)SYZ_PAGE_SIZE;\n"
            "\t}\n"
            "\treturn ps;\n"
            "}\n\n"
            "static void os_init("
        )
        src = replace_once(src, "static void os_init(", helper, "executor_linux.h syz_host_page_size")
        src = replace_once(
            src,
            "\tvoid* got = mmap(data - SYZ_PAGE_SIZE, SYZ_PAGE_SIZE, PROT_NONE, MAP_ANON | MAP_PRIVATE | MAP_FIXED_EXCLUSIVE, -1, 0);\n"
            "\tif (data - SYZ_PAGE_SIZE != got)\n"
            "\t\tfailmsg(\"mmap of left data PROT_NONE page failed\", \"want %p, got %p\", data - SYZ_PAGE_SIZE, got);",
            "\tsize_t guard = syz_host_page_size();\n"
            "\tvoid* got = mmap(data - guard, guard, PROT_NONE, MAP_ANON | MAP_PRIVATE | MAP_FIXED_EXCLUSIVE, -1, 0);\n"
            "\tif (data - guard != got)\n"
            "\t\tfailmsg(\"mmap of left data PROT_NONE page failed\", \"want %p, got %p\", data - guard, got);",
            "executor_linux.h left guard page",
        )
        src = replace_once(
            src,
            "\tgot = mmap(data + data_size, SYZ_PAGE_SIZE, PROT_NONE, MAP_ANON | MAP_PRIVATE | MAP_FIXED_EXCLUSIVE, -1, 0);",
            "\tgot = mmap(data + data_size, guard, PROT_NONE, MAP_ANON | MAP_PRIVATE | MAP_FIXED_EXCLUSIVE, -1, 0);",
            "executor_linux.h right guard page",
        )
        src = replace_once(
            src,
            "\t// Allocate kcov buffer plus two guard pages surrounding it.\n"
            "\tcov->mmap_alloc_size = cov->data_size + 2 * SYZ_PAGE_SIZE;\n"
            "\tcov->mmap_alloc_ptr = (char*)mmap(NULL, cov->mmap_alloc_size,\n"
            "\t\t\t\t\t  PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);\n"
            "\tif (cov->mmap_alloc_ptr == MAP_FAILED)\n"
            "\t\texitf(\"failed to preallocate kcov buffer\");\n"
            "\t// Now map the kcov buffer to the file, overwriting the existing mapping above.\n"
            "\tvoid* data_buf = mmap(cov->mmap_alloc_ptr + SYZ_PAGE_SIZE, cov->data_size,\n"
            "\t\t\t      PROT_READ, MAP_SHARED | MAP_FIXED, cov->fd, 0);\n"
            "\tif (data_buf == MAP_FAILED)\n"
            "\t\texitf(\"cover mmap failed\");\n"
            "\tif (!flag_read_only_coverage) {\n"
            "\t\t// Only the first page needs to be writable to reset the coverage count in cover_reset().\n"
            "\t\tif (pkeys_enabled && pkey_mprotect(data_buf, SYZ_PAGE_SIZE, PROT_READ | PROT_WRITE, RESERVED_PKEY))\n"
            "\t\t\texitf(\"failed to pkey_mprotect kcov buffer\");\n"
            "\t\tif (!pkeys_enabled && mprotect(data_buf, SYZ_PAGE_SIZE, PROT_READ | PROT_WRITE))\n"
            "\t\t\texitf(\"failed to mprotect kcov buffer\");\n"
            "\t}",
            "\t// Allocate kcov buffer plus two guard pages surrounding it.\n"
            "\tsize_t guard = syz_host_page_size();\n"
            "\tcov->mmap_alloc_size = cov->data_size + 2 * guard;\n"
            "\tcov->mmap_alloc_ptr = (char*)mmap(NULL, cov->mmap_alloc_size,\n"
            "\t\t\t\t\t  PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);\n"
            "\tif (cov->mmap_alloc_ptr == MAP_FAILED)\n"
            "\t\texitf(\"failed to preallocate kcov buffer\");\n"
            "\t// Now map the kcov buffer to the file, overwriting the existing mapping above.\n"
            "\tvoid* data_buf = mmap(cov->mmap_alloc_ptr + guard, cov->data_size,\n"
            "\t\t\t      PROT_READ, MAP_SHARED | MAP_FIXED, cov->fd, 0);\n"
            "\tif (data_buf == MAP_FAILED)\n"
            "\t\texitf(\"cover mmap failed\");\n"
            "\tif (!flag_read_only_coverage) {\n"
            "\t\t// Only the first page needs to be writable to reset the coverage count in cover_reset().\n"
            "\t\tif (pkeys_enabled && pkey_mprotect(data_buf, guard, PROT_READ | PROT_WRITE, RESERVED_PKEY))\n"
            "\t\t\texitf(\"failed to pkey_mprotect kcov buffer\");\n"
            "\t\tif (!pkeys_enabled && mprotect(data_buf, guard, PROT_READ | PROT_WRITE))\n"
            "\t\t\texitf(\"failed to mprotect kcov buffer\");\n"
            "\t}",
            "executor_linux.h cover_mmap runtime page size",
        )
        write_text(linux_h, src)
        print(f"[+] Patched {linux_h} for runtime 16K/64K page sizes")

    exec_cc = os.path.join(root, "executor", "executor.cc")
    esrc = read_text(exec_cc)
    if ps_marker not in esrc:
        esrc = replace_once(
            esrc,
            "\treturn input_base_address() + kMaxInput + SYZ_PAGE_SIZE;",
            f"\t// {ps_marker}\n"
            "#if GOOS_linux\n"
            "\treturn input_base_address() + kMaxInput + syz_host_page_size();\n"
            "#else\n"
            "\treturn input_base_address() + kMaxInput + SYZ_PAGE_SIZE;\n"
            "#endif",
            "executor.cc output_base_address runtime page size",
        )
        write_text(exec_cc, esrc)
        print(f"[+] Patched {exec_cc} for runtime 16K/64K page sizes")


def patch_executor_cc(root: str) -> None:
    path = os.path.join(root, "executor", "executor.cc")
    src = read_text(path)
    if MARKER in src:
        print(f"[=] {path} already hooked.")
        return

    old = (
        "\trpc::CallInfoRawBuilder builder(*output_builder);\n"
        "\tif (cov->overflow)\n"
        "\t\tflags |= rpc::CallFlag::CoverageOverflow;\n"
        "\tbuilder.add_flags(flags);\n"
        "\tbuilder.add_error(error);\n"
        "\tif (signal_off)\n"
        "\t\tbuilder.add_signal(signal_off);\n"
        "\tif (cover_off)\n"
        "\t\tbuilder.add_cover(cover_off);\n"
        "\tif (comps_off)\n"
        "\t\tbuilder.add_comps(comps_off);"
    )
    new = (
        f"\t// {MARKER}: collect SyzDirect min_dist, target hit counts, and obs events.\n"
        "\tuint32_t syzdirect_min_dist = 0xFFFFFFFFu;\n"
        "\tflatbuffers::Offset<flatbuffers::Vector<uint32_t>> hit_pairs_off = 0;\n"
        "\tflatbuffers::Offset<flatbuffers::Vector<uint64_t>> obs_events_off = 0;\n"
        "#if GOOS_linux\n"
        "\tif (!flag_comparisons && cov && cov->data && !cov->collect_comps) {\n"
        "\t\tconst syzdirect_kcov_header_t* hdr = syzdirect_kcov_header(cov->data);\n"
        "\t\tsyzdirect_min_dist = hdr->dist_area[0];\n"
        "\t\tstd::vector<uint32_t> hit_pairs;\n"
        "\t\tfor (uint32_t i = 1; i < kSyzDirectDistSlots; i++) {\n"
        "\t\t\tif (hdr->dist_area[i] != 0) {\n"
        "\t\t\t\thit_pairs.push_back(i - 1);\n"
        "\t\t\t\thit_pairs.push_back(hdr->dist_area[i]);\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t\tif (!hit_pairs.empty())\n"
        "\t\t\thit_pairs_off = fbb.CreateVector(hit_pairs);\n"
        "\t\tuint32_t obs_n = hdr->obs_count;\n"
        "\t\tif (obs_n > kSyzDirectMaxObsEvents)\n"
        "\t\t\tobs_n = kSyzDirectMaxObsEvents;\n"
        "\t\tif (obs_n > 0) {\n"
        "\t\t\tstd::vector<uint64_t> obs_flat;\n"
        "\t\t\tobs_flat.reserve(obs_n * 3);\n"
        "\t\t\tfor (uint32_t i = 0; i < obs_n; i++) {\n"
        "\t\t\t\tconst auto& ev = hdr->obs_events[i];\n"
        "\t\t\t\tuint64_t meta = (uint64_t)ev.obs_id | ((uint64_t)ev.phase << 32) | ((uint64_t)ev.flags << 48);\n"
        "\t\t\t\tobs_flat.push_back(meta);\n"
        "\t\t\t\tobs_flat.push_back(ev.val);\n"
        "\t\t\t\tobs_flat.push_back(ev.aux);\n"
        "\t\t\t}\n"
        "\t\t\tobs_events_off = fbb.CreateVector(obs_flat);\n"
        "\t\t}\n"
        "\t}\n"
        "#endif\n"
        "\trpc::CallInfoRawBuilder builder(*output_builder);\n"
        "\tif (cov->overflow)\n"
        "\t\tflags |= rpc::CallFlag::CoverageOverflow;\n"
        "\tbuilder.add_flags(flags);\n"
        "\tbuilder.add_error(error);\n"
        "\tif (signal_off)\n"
        "\t\tbuilder.add_signal(signal_off);\n"
        "\tif (cover_off)\n"
        "\t\tbuilder.add_cover(cover_off);\n"
        "\tif (comps_off)\n"
        "\t\tbuilder.add_comps(comps_off);\n"
        "\tif (syzdirect_min_dist != 0xFFFFFFFFu)\n"
        "\t\tbuilder.add_min_dist(syzdirect_min_dist);\n"
        "\tif (!hit_pairs_off.IsNull())\n"
        "\t\tbuilder.add_hit_pairs(hit_pairs_off);\n"
        "\tif (!obs_events_off.IsNull())\n"
        "\t\tbuilder.add_obs_events(obs_events_off);"
    )
    src = replace_once(src, old, new, "executor.cc write_output")
    write_text(path, src)
    print(f"[+] Hooked {path}")


def patch_executor_retval(root: str) -> None:
    path = os.path.join(root, "executor", "executor.cc")
    src = read_text(path)
    retval_marker = "SYZXARCH_RETVAL_V1"
    if retval_marker in src:
        print(f"[=] {path} retval already hooked.")
        return

    src = replace_once(
        src,
        "void write_output(int index, cover_t* cov, rpc::CallFlag flags, uint32 error, bool all_signal)",
        f"void write_output(int index, cover_t* cov, rpc::CallFlag flags, uint32 error, bool all_signal, uint64 ret_val = 0) // {retval_marker}",
        "executor.cc write_output signature ret_val",
    )
    src = replace_once(
        src,
        "\tif (!obs_events_off.IsNull())\n\t\tbuilder.add_obs_events(obs_events_off);",
        "\tif (!obs_events_off.IsNull())\n\t\tbuilder.add_obs_events(obs_events_off);\n\tif (ret_val != 0)\n\t\tbuilder.add_ret_val(ret_val);",
        "executor.cc builder.add_ret_val",
    )
    src = replace_once(
        src,
        "\twrite_output(th->call_index, &th->cov, flags, reserrno, all_signal);",
        "\twrite_output(th->call_index, &th->cov, flags, reserrno, all_signal, finished ? (uint64)th->res : 0);",
        "executor.cc write_call_output ret_val",
    )
    write_text(path, src)
    print(f"[+] Hooked {path} for syscall ret_val")


def patch_fuzzer_pkg(root: str) -> None:
    fuzzer_go = os.path.join(root, "pkg", "fuzzer", "fuzzer.go")
    src = read_text(fuzzer_go)
    if MARKER not in src:
        src = replace_once(
            src,
            '"github.com/google/syzkaller/pkg/corpus"',
            f'"github.com/google/syzkaller/pkg/corpus"\n\t"github.com/google/syzkaller/pkg/direct" // {MARKER}',
            "fuzzer.go import direct",
        )
        src = replace_once(
            src,
            "\tModeKFuzzTest  bool\n}",
            "\tModeKFuzzTest  bool\n\tDirect         *direct.Controller\n}",
            "fuzzer.go Config.Direct",
        )
        src = replace_once(
            src,
            "\tif res.Info != nil {\n\t\tfuzzer.statExecTime.Add(int(res.Info.Elapsed / 1e6))",
            (
                "\tif res.Info != nil {\n"
                "\t\tif fuzzer.Config.Direct != nil && req.Prog != nil {\n"
                "\t\t\tfuzzer.recordDirectFeedback(req.Prog, res.Info)\n"
                "\t\t}\n"
                "\t\tfuzzer.statExecTime.Add(int(res.Info.Elapsed / 1e6))"
            ),
            "fuzzer.go processResult direct feedback",
        )
        helper_fn = """
func (fuzzer *Fuzzer) recordDirectFeedback(p *prog.Prog, info *flatrpc.ProgInfo) {
	fb := direct.CallFeedback{
		MinDist:   direct.InvalidDist,
		HitCounts: make(direct.ProgHitCounts),
	}
	collectCall := func(ci *flatrpc.CallInfo, callID int) {
		if ci == nil {
			return
		}
		if ci.MinDist < fb.MinDist {
			fb.MinDist = ci.MinDist
		}
		for i := 0; i+1 < len(ci.HitPairs); i += 2 {
			xidx := ci.HitPairs[i]
			cnt := ci.HitPairs[i+1]
			item := fb.HitCounts[xidx]
			item.Count += cnt
			item.CallIds = append(item.CallIds, callID)
			fb.HitCounts[xidx] = item
		}
		for i := 0; i+2 < len(ci.ObsEvents); i += 3 {
			meta := ci.ObsEvents[i]
			fb.ObsEvents = append(fb.ObsEvents, direct.ObsEvent{
				ObsID: uint32(meta & 0xFFFFFFFF),
				Phase: uint16((meta >> 32) & 0xFFFF),
				Flags: uint16((meta >> 48) & 0xFFFF),
				Val:   ci.ObsEvents[i+1],
				Aux:   ci.ObsEvents[i+2],
			})
		}
	}
	for idx, ci := range info.Calls {
		callID := -1
		if idx < len(p.Calls) {
			callID = p.Calls[idx].Meta.ID
		}
		collectCall(ci, callID)
	}
	collectCall(info.Extra, -1)
	fuzzer.Config.Direct.RecordFeedback(p, fb)
}
"""
        src = src + helper_fn
        write_text(fuzzer_go, src)
        print(f"[+] Hooked {fuzzer_go}")
    else:
        print(f"[=] {fuzzer_go} already hooked.")

    job_go = os.path.join(root, "pkg", "fuzzer", "job.go")
    jsrc = read_text(job_go)
    if MARKER not in jsrc:
        old = (
            "func genProgRequest(fuzzer *Fuzzer, rnd *rand.Rand) *queue.Request {\n"
            "\tp := fuzzer.target.Generate(rnd,\n"
            "\t\tfuzzer.RecommendedCalls(),\n"
            "\t\tfuzzer.ChoiceTable())"
        )
        new = (
            f"func genProgRequest(fuzzer *Fuzzer, rnd *rand.Rand) *queue.Request {{ // {MARKER}\n"
            "\tvar p *prog.Prog\n"
            "\tif fuzzer.Config.Direct != nil {\n"
            "\t\ttcall, rcall := fuzzer.Config.Direct.SelectCallPair(rnd)\n"
            "\t\tp = fuzzer.target.GenerateDirected(rnd, fuzzer.RecommendedCalls(), fuzzer.ChoiceTable(), tcall, rcall)\n"
            "\t} else {\n"
            "\t\tp = fuzzer.target.Generate(rnd,\n"
            "\t\t\tfuzzer.RecommendedCalls(),\n"
            "\t\t\tfuzzer.ChoiceTable())\n"
            "\t}"
        )
        jsrc = replace_once(jsrc, old, new, "job.go genProgRequest")
        write_text(job_go, jsrc)
        print(f"[+] Hooked {job_go}")
    else:
        print(f"[=] {job_go} already hooked.")


def patch_syz_manager(root: str) -> None:
    mgr_go = os.path.join(root, "syz-manager", "manager.go")
    src = read_text(mgr_go)
    changed = False

    if MARKER not in src:
        src = replace_once(
            src,
            '"github.com/google/syzkaller/pkg/corpus"',
            f'"github.com/google/syzkaller/pkg/corpus"\n\t"github.com/google/syzkaller/pkg/direct" // {MARKER}',
            "manager.go import direct",
        )
        src = replace_once(
            src,
            '\tflagTests  = flag.String("tests", "", "prefix to match test file names (for -mode run-tests)")',
            (
                '\tflagTests    = flag.String("tests", "", "prefix to match test file names (for -mode run-tests)")\n'
                '\tflagCallFile = flag.String("callfile", "", "SyzDirect target/related syscall JSON file")\n'
                '\tflagHitIndex = flag.Uint("hitindex", 0, "SyzDirect target kcov_mark_block index")'
            ),
            "manager.go CLI flags",
        )
        src = replace_once(
            src,
            "\t\t\tModeKFuzzTest: mgr.cfg.Experimental.EnableKFuzzTest,\n\t\t}, rnd, mgr.target)",
            (
                "\t\t\tModeKFuzzTest: mgr.cfg.Experimental.EnableKFuzzTest,\n"
                "\t\t\tDirect:        mgr.initDirectController(enabledSyscalls),\n"
                "\t\t}, rnd, mgr.target)"
            ),
            "manager.go pass Direct controller to NewFuzzer",
        )
        helper = """
func (mgr *Manager) initDirectController(enabled map[*prog.Syscall]bool) *direct.Controller {
	if *flagCallFile == "" {
		return nil
	}
	ctrl, err := direct.NewController(mgr.target, *flagCallFile, enabled, uint32(*flagHitIndex))
	if err != nil {
		log.Fatalf("failed to initialize SyzDirect controller: %v", err)
	}
	log.Logf(0, "SyzDirect enabled: callfile=%s hitindex=%d", *flagCallFile, *flagHitIndex)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			minD, maxD, hits := ctrl.Stats()
			log.Logf(0, "SyzDirect stats: min_dist=%d max_dist=%d target_hits=%d", minD, maxD, hits)
			if data, err := ctrl.DumpHitLogJSON(); err == nil {
				_ = osutil.WriteFile(filepath.Join(mgr.cfg.Workdir, "hitLog.json"), data)
			}
		}
	}()
	return ctrl
}
"""
        src = src + helper
        changed = True

    xarch_marker = "SYZXARCH_MULTIARCH_HOOK_V1"
    if xarch_marker not in src:
        src = replace_once(
            src,
            '"github.com/google/syzkaller/pkg/direct"',
            f'"github.com/google/syzkaller/pkg/direct"\n\t"github.com/google/syzkaller/pkg/xarch" // {xarch_marker}',
            "manager.go import xarch",
        )
        src = replace_once(
            src,
            '\tflagHitIndex = flag.Uint("hitindex", 0, "SyzDirect target kcov_mark_block index")',
            (
                '\tflagHitIndex     = flag.Uint("hitindex", 0, "SyzDirect target kcov_mark_block index")\n'
                '\tflagXArchConfigs = flag.String("xarch-configs", "", "comma-separated extra arch manager configs for single-manager multi-arch sync mode")\n'
                '\tflagXArchWorkers = flag.Int("xarch-workers", 4, "number of concurrent synchronous multi-arch fuzz workers")\n'
                '\tflagXArchReruns  = flag.Int("xarch-reruns", 2, "stability confirmation reruns for Tier 2/3 cross-arch diffs")'
            ),
            "manager.go xarch CLI flags",
        )
        src = replace_once(
            src,
            "\tRunManager(mode, cfg)\n}",
            (
                "\tif *flagXArchConfigs != \"\" {\n"
                "\t\tvar extras []string\n"
                "\t\tfor _, p := range strings.Split(*flagXArchConfigs, \",\") {\n"
                "\t\t\tif p = strings.TrimSpace(p); p != \"\" {\n"
                "\t\t\t\textras = append(extras, p)\n"
                "\t\t\t}\n"
                "\t\t}\n"
                "\t\tosutil.HandleInterrupts(vm.Shutdown)\n"
                "\t\terr := xarch.RunMultiArchManager(vm.ShutdownCtx(), cfg, extras, xarch.CoordinatorConfig{\n"
                "\t\t\tWorkdir:         cfg.Workdir,\n"
                "\t\t\tCallFile:        *flagCallFile,\n"
                "\t\t\tHitIndex:        uint32(*flagHitIndex),\n"
                "\t\t\tWorkers:         *flagXArchWorkers,\n"
                "\t\t\tStabilityReruns: *flagXArchReruns,\n"
                "\t\t}, *flagDebug)\n"
                "\t\tif err != nil {\n"
                "\t\t\tlog.Fatalf(\"xarch multi-arch manager failed: %v\", err)\n"
                "\t\t}\n"
                "\t\treturn\n"
                "\t}\n"
                "\tRunManager(mode, cfg)\n}"
            ),
            "manager.go xarch dispatch",
        )
        changed = True

    sitespec_marker = "SYZXARCH_SITESPEC_HOOK_V1"
    if sitespec_marker not in src:
        src = replace_once(
            src,
            '\tflagXArchReruns  = flag.Int("xarch-reruns", 2, "stability confirmation reruns for Tier 2/3 cross-arch diffs")',
            (
                '\tflagXArchReruns  = flag.Int("xarch-reruns", 2, "stability confirmation reruns for Tier 2/3 cross-arch diffs")\n'
                f'\tflagSiteSpec     = flag.String("sitespec", "", "SyzXArch mismatch site specification JSON file") // {sitespec_marker}'
            ),
            "manager.go sitespec CLI flag",
        )
        src = replace_once(
            src,
            "\t\t\tCallFile:        *flagCallFile,\n",
            "\t\t\tCallFile:        *flagCallFile,\n\t\t\tSiteSpecPath:    *flagSiteSpec,\n",
            "manager.go pass SiteSpecPath",
        )
        changed = True

    seeds_marker = "SYZXARCH_SEEDS_HOOK_V1"
    if seeds_marker not in src:
        src = replace_once(
            src,
            f'\tflagSiteSpec     = flag.String("sitespec", "", "SyzXArch mismatch site specification JSON file") // {sitespec_marker}',
            (
                f'\tflagSiteSpec     = flag.String("sitespec", "", "SyzXArch mismatch site specification JSON file") // {sitespec_marker}\n'
                f'\tflagXArchSeeds   = flag.String("xarch-seeds", "", "optional directory of initial .prog seeds for multi-arch replay/fuzzing") // {seeds_marker}\n'
                '\tflagXArchSeedOnly = flag.Bool("xarch-seed-only", false, "exit cleanly after replaying -xarch-seeds and Phase-2 on hits")\n'
                '\tflagXArchRewriteLegacy = flag.Bool("xarch-rewrite-legacy", false, "auto-rewrite legacy x86_64 syscalls to asm-generic equivalents")'
            ),
            "manager.go xarch seeds CLI flags",
        )
        src = replace_once(
            src,
            "\t\t\tStabilityReruns: *flagXArchReruns,\n",
            "\t\t\tStabilityReruns:    *flagXArchReruns,\n\t\t\tSeedDir:            *flagXArchSeeds,\n\t\t\tSeedOnly:           *flagXArchSeedOnly,\n\t\t\tRewriteLegacySeeds: *flagXArchRewriteLegacy,\n",
            "manager.go pass SeedDir/SeedOnly",
        )
        changed = True

    rewrite_marker = "SYZXARCH_REWRITE_LEGACY_HOOK_V1"
    if rewrite_marker not in src and "flagXArchRewriteLegacy" not in src:
        src = replace_once(
            src,
            '\tflagXArchSeedOnly = flag.Bool("xarch-seed-only", false, "exit cleanly after replaying -xarch-seeds and Phase-2 on hits")',
            (
                '\tflagXArchSeedOnly = flag.Bool("xarch-seed-only", false, "exit cleanly after replaying -xarch-seeds and Phase-2 on hits")\n'
                f'\tflagXArchRewriteLegacy = flag.Bool("xarch-rewrite-legacy", false, "auto-rewrite legacy x86_64 syscalls to asm-generic equivalents") // {rewrite_marker}'
            ),
            "manager.go rewrite-legacy CLI flag",
        )
        src = replace_once(
            src,
            "\t\t\tSeedOnly:        *flagXArchSeedOnly,\n",
            "\t\t\tSeedOnly:           *flagXArchSeedOnly,\n\t\t\tRewriteLegacySeeds: *flagXArchRewriteLegacy,\n",
            "manager.go pass RewriteLegacySeeds",
        )
        changed = True

    if changed:
        write_text(mgr_go, src)
        print(f"[+] Hooked {mgr_go}")
    else:
        print(f"[=] {mgr_go} already hooked.")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} /path/to/syzkaller_upstream", file=sys.stderr)
        return 1
    root = os.path.abspath(sys.argv[1])
    patch_flatrpc_fbs(root)
    patch_executor_linux_h(root)
    patch_executor_runtime_pagesize(root)
    patch_executor_cc(root)
    patch_executor_retval(root)
    patch_fuzzer_pkg(root)
    patch_syz_manager(root)
    print("[+] All 4 upstream Syzkaller hook points applied cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

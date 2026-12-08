#!/usr/bin/env python3
"""
Bridge between `static_analyzer` (table.json / ranked_queue.json / go_checkers/manifest.json /
b1_high_risk_queue.json) and SyzXArch (`pkg/xarch` SiteSpec + SyzDirect callfile + Linux KCOV
boundary auto-instrumentation).

Examples:
  # 1. Import top 20 candidates from static_analyzer into SiteSpec + callfile bundles:
  python3 import_static_analyzer.py \
      --table /path/to/table.json \
      --ranked /path/to/ranked_queue.json \
      --b1 /path/to/b1_high_risk_queue.json \
      --arch-scope 64bit \
      --top 20 \
      --out ./imported_sites

  # 2. Also auto-instrument matching common-layer sites inside a Linux worktree:
  python3 import_static_analyzer.py \
      --table /path/to/table.json \
      --ranked /path/to/ranked_queue.json \
      --rows 118,140,150,78 \
      --out ./imported_sites \
      --apply-kernel /tmp/xarch_exp/linux_src
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SIGNED_TYPE_RE = re.compile(
    r"\b(?:signed|s8|s16|s32|s64|int|short|long|ssize_t|ptrdiff_t|loff_t|off_t)\b"
)
UNSIGNED_TYPE_RE = re.compile(
    r"\b(?:unsigned|u8|u16|u32|u64|__u8|__u16|__u32|__u64|size_t|phys_addr_t|"
    r"resource_size_t|dma_addr_t|sector_t|acpi_physical_address|ulong|uintptr_t)\b"
)

ARCH_CANON = {
    "i386": ("i386", 32),
    "i386am": ("i386", 32),
    "x86_32": ("i386", 32),
    "x86_64": ("x86_64", 64),
    "amd64": ("x86_64", 64),
    "x86": ("x86", 0),
    "arm": ("arm", 32),
    "arm32": ("arm", 32),
    "arm_lpae": ("arm", 32),
    "arm64": ("arm64", 64),
    "aarch64": ("arm64", 64),
    "mips32": ("mips", 32),
    "mips64": ("mips", 64),
    "ppc32": ("powerpc", 32),
    "ppc64": ("powerpc", 64),
    "ppc64le": ("powerpc", 64),
    "powerpc": ("powerpc", 0),
    "rv32": ("riscv", 32),
    "riscv32": ("riscv", 32),
    "riscv64": ("riscv", 64),
    "riscv": ("riscv", 0),
}

TIER_ORDER = {"T1": 0, "B1": 1, "T2a": 2, "T2b": 3, "T3": 4, "": 5}


def parse_archs(raw: str) -> list[str]:
    fams: list[str] = []
    for tok in (raw or "").split(","):
        tok = tok.strip().lower()
        if not tok:
            continue
        fam, _ = ARCH_CANON.get(tok, (tok, 0))
        if fam and fam not in fams:
            fams.append(fam)
    return sorted(fams)


def parse_dst_width(row: dict[str, Any]) -> tuple[int, bool]:
    ev0 = (row.get("evidence") or [{}])[0] if isinstance(row.get("evidence"), list) else {}
    dst_type = (ev0.get("dst_type") or "").strip()
    sig = row.get("sig") or ""
    if not dst_type and "->" in sig:
        dst_type = sig.rsplit("->", 1)[-1].strip()
    is_signed = bool(SIGNED_TYPE_RE.search(dst_type)) and not bool(UNSIGNED_TYPE_RE.search(dst_type))
    low = dst_type.lower()
    if any(t in low for t in ("u8", "s8", "char", "__u8")):
        return 8, is_signed
    if any(t in low for t in ("u16", "s16", "short", "__u16")):
        return 16, is_signed
    return 32, is_signed


def infer_syscalls(file_path: str, func_name: str, sig: str) -> list[dict[str, Any]]:
    """Map kernel file/function to SyzDirect callfile target+related syscall pairs."""
    fp = (file_path or "").replace("\\", "/").lower()
    fn = (func_name or "").lower()
    sg = (sig or "").lower()

    if "shmem" in fp or "shmem" in fn:
        return [
            {"Target": "mmap", "Relate": ["madvise", "munmap", "mprotect", "shmget", "shmat", "shmdt", "memfd_create", "fallocate", "ftruncate", "write"]},
            {"Target": "madvise", "Relate": ["mmap", "shmget", "shmat", "memfd_create", "fallocate", "ftruncate", "munmap"]},
            {"Target": "fallocate", "Relate": ["memfd_create", "mmap", "ftruncate", "madvise", "write", "munmap"]},
        ]
    if "mprotect" in fp or "mprotect" in fn or "pud_leaf" in sg or "prot_commit" in fn:
        return [
            {"Target": "mprotect", "Relate": ["mmap", "munmap", "madvise", "mremap", "memfd_create", "mlock", "write"]},
            {"Target": "munmap", "Relate": ["mmap", "mprotect", "madvise", "mremap", "memfd_create"]},
        ]
    if "userfaultfd" in fp or "uffd" in fn or "uffd" in sg:
        return [
            {"Target": "userfaultfd", "Relate": ["ioctl$UFFDIO_REGISTER", "ioctl$UFFDIO_WRITEPROTECT", "ioctl$UFFDIO_COPY", "mmap", "mprotect", "madvise", "munmap"]},
            {"Target": "mprotect", "Relate": ["userfaultfd", "mmap", "madvise", "munmap"]},
        ]
    if "task_mmu" in fp or "smaps" in fn or "pagemap" in fn:
        return [
            {"Target": "read", "Relate": ["openat", "mmap", "madvise", "mprotect", "munmap", "mincore", "memfd_create"]},
            {"Target": "madvise", "Relate": ["mmap", "mprotect", "munmap", "openat", "read"]},
        ]
    if "page-writeback" in fp or "writeback" in fn:
        return [
            {"Target": "write", "Relate": ["openat", "pwrite64", "fsync", "fdatasync", "sync_file_range", "mmap", "msync", "ftruncate"]},
            {"Target": "sync_file_range", "Relate": ["openat", "write", "pwrite64", "fsync", "ftruncate"]},
        ]
    if "gup" in fp or "follow_p" in fn:
        return [
            {"Target": "mlock", "Relate": ["mmap", "mprotect", "madvise", "munmap", "vmsplice", "process_vm_readv", "write"]},
            {"Target": "mprotect", "Relate": ["mmap", "mlock", "madvise", "munmap"]},
        ]
    if "huge_memory" in fp or "rmap" in fp or "memory.c" in fp or "mm/internal.h" in fp or "vmscan" in fp or "migrate" in fp or "mremap" in fp:
        return [
            {"Target": "madvise", "Relate": ["mmap", "mprotect", "mremap", "munmap", "mlock", "memfd_create", "fallocate", "ftruncate", "write"]},
            {"Target": "mprotect", "Relate": ["mmap", "madvise", "mremap", "munmap", "memfd_create", "write"]},
            {"Target": "mremap", "Relate": ["mmap", "madvise", "mprotect", "munmap", "memfd_create"]},
        ]
    if "dax" in fp:
        return [
            {"Target": "mmap", "Relate": ["openat", "mprotect", "madvise", "munmap", "fallocate", "pwrite64", "pread64"]},
        ]
    if "crash_core" in fp or "kexec" in fp:
        return [
            {"Target": "kexec_load", "Relate": ["openat", "write", "mmap"]},
        ]
    return [
        {"Target": "mmap", "Relate": ["madvise", "mprotect", "munmap", "mremap", "memfd_create", "fallocate", "ftruncate", "write", "read", "close"]},
    ]


def pick_common_site(row: dict[str, Any]) -> tuple[str, int, str]:
    """Return a common-layer (file, line, func) suitable for cross-arch instrumentation."""
    f = row.get("file") or ""
    line = int(row.get("line") or 0)
    fn = row.get("func") or ""
    if f and not f.startswith("arch/"):
        return f, line, fn

    # For arch-header rows (e.g. EC on arch/riscv/include/asm/pgtable-64.h), pick the first
    # common-layer caller in evidence[] (preferring mm/ over kernel/ or drivers/).
    evlist = row.get("evidence") or []
    best = None
    for ev in evlist:
        unit = (ev.get("unit") or "").strip()
        if not unit or unit.startswith("arch/"):
            continue
        ev_line = int(ev.get("line") or 0)
        ev_fn_raw = (ev.get("F") or "").strip()
        ev_fn = ev_fn_raw.split()[-1] if ev_fn_raw else fn
        if unit.startswith("mm/"):
            return unit, ev_line, ev_fn
        if best is None:
            best = (unit, ev_line, ev_fn)
    if best is not None:
        return best
    return f, line, fn


def extract_kconfigs_and_guards(row: dict[str, Any]) -> tuple[list[str], list[str]]:
    kconfigs: list[str] = []
    guards: list[str] = []
    for ev in (row.get("evidence") or []):
        for cfg in (ev.get("config") or []):
            if cfg.startswith("CONFIG_") and cfg not in kconfigs:
                kconfigs.append(cfg)
        for g in (ev.get("guards") or []):
            if g and g not in guards:
                guards.append(g)
    return kconfigs, guards


def build_site_spec_from_table_row(
    row: dict[str, Any],
    hit_index: int,
    rank_info: dict[str, Any] | None = None,
    manifest_entry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    engine = (row.get("engine") or "").upper()
    row_no = int(row.get("no") or 0)
    sig = row.get("sig") or ""
    check_cat = row.get("check") or ""
    file_s, line_i, func_s = pick_common_site(row)
    kconfigs, guards = extract_kconfigs_and_guards(row)

    obs_id = hit_index * 4 + 1
    mismatch_type = "width_sign" if ("位宽" in check_cat or engine in ("WS", "WT", "B1")) else "missing_state"

    direction = ""
    rule_id = row.get("rule_id") or ""
    if "down" in rule_id.lower() or "T-down" in sig:
        direction = "down"
    elif "up" in rule_id.lower() or "T-up" in sig:
        direction = "up"
    elif "wb" in rule_id.lower() or "writeback" in rule_id.lower():
        direction = "writeback"

    archs = parse_archs(row.get("arch") or "")
    ptr_bits = 32 if engine in ("WS", "WT", "B1") else 0
    if manifest_entry and isinstance(manifest_entry.get("applicability"), dict):
        app_m = manifest_entry["applicability"]
        archs = app_m.get("archs") or archs
        ptr_bits = int(app_m.get("pointer_bits") or ptr_bits)

    need_archs: list[str] = []
    n_need = int((rank_info or {}).get("n_need") or 0)
    props = row.get("properties") or []
    if props and isinstance(props[0], dict):
        need_archs = list(props[0].get("need_archs") or [])
        if not n_need:
            n_need = len(need_archs)

    target_bitwidth = 0
    signedness = False
    missing_hint = ""
    thresholds: list[int] = []
    checkers: list[dict[str, Any]] = []
    obs_bindings: list[dict[str, Any]] = []

    if engine in ("WS", "WT"):
        dst_bits, is_signed = parse_dst_width(row)
        target_bitwidth = dst_bits
        signedness = is_signed
        thresholds = [1 << dst_bits]
        if is_signed:
            thresholds.insert(0, 1 << (dst_bits - 1))
        checkers.append({
            "id": f"primary:fits_{'signed' if is_signed else 'unsigned'}_{dst_bits}",
            "obs_id": obs_id,
            "phase": "pre",
            "field": "val",
            "op": "fits_signed_bits" if is_signed else "fits_unsigned_bits",
            "rhs": dst_bits,
            "require_present": True,
            "desc": row.get("prop") or f"must fit in {dst_bits}-bit target",
        })
        obs_bindings.append({
            "obs_id": obs_id,
            "phase": "pre",
            "field": "Signed" if is_signed else "Val",
            "desc": row.get("resource") or sig,
        })

    elif engine == "ORD":
        thresholds = [11, 13]
        checkers.append({
            "id": "primary:ord_le_max_pagecache_order",
            "obs_id": obs_id,
            "phase": "post",
            "field": "val",
            "op": "le_aux",
            "rhs": 11,
            "require_present": True,
            "desc": "folio/hugepage order must not exceed MAX_PAGECACHE_ORDER",
        })
        obs_bindings.append({
            "obs_id": obs_id,
            "phase": "post",
            "field": "Val",
            "key": "max_pagecache_order",
            "desc": row.get("resource") or sig,
        })

    elif engine == "EC":
        parts = sig.split("|")
        # EC|PT|<op>|<true→false>|<observer>|...
        expect_true = "true→false" in sig or "多数为 true" in (row.get("prop") or "")
        observer = parts[4] if len(parts) > 4 else (row.get("func") or "ec_pred")
        missing_hint = "branch"
        checkers.append({
            "id": f"primary:ec_expect_{'true' if expect_true else 'false'}:{observer}",
            "obs_id": obs_id,
            "phase": "post",
            "field": "val",
            "op": "expect_true" if expect_true else "expect_false",
            "require_present": True,
            "desc": row.get("prop") or sig,
        })
        obs_bindings.append({
            "obs_id": obs_id,
            "phase": "post",
            "field": "Flags",
            "key": observer,
            "desc": row.get("resource") or sig,
        })

    elif engine in ("P1", "XV", "XA"):
        missing_hint = "branch"
        pred_key = "pte_present"
        if "pmd_" in sig:
            pred_key = "pmd_present"
        elif "pud_" in sig:
            pred_key = "pud_present"
        checkers.append({
            "id": f"primary:{engine.lower()}_{pred_key}",
            "obs_id": obs_id,
            "phase": "pre",
            "field": "val",
            "op": "expect_true",
            "require_present": True,
            "desc": row.get("prop") or f"entry must satisfy {pred_key}",
        })
        obs_bindings.append({
            "obs_id": obs_id,
            "phase": "pre",
            "field": "Flags",
            "key": pred_key,
            "desc": row.get("resource") or sig,
        })

    else:
        missing_hint = "branch"
        checkers.append({
            "id": f"primary:{engine.lower() or 'generic'}_state_ok",
            "obs_id": obs_id,
            "phase": "post",
            "field": "val",
            "op": "expect_true",
            "require_present": False,
            "desc": row.get("prop") or sig,
        })
        obs_bindings.append({
            "obs_id": obs_id,
            "phase": "post",
            "field": "Val",
            "desc": row.get("resource") or sig,
        })

    soft_advisories = list((manifest_entry or {}).get("soft_advisories") or [])
    row_key = row.get("row_key") or f"{row.get('rev','')}|{engine}|{file_s}:{line_i}|{func_s}|{sig}"
    rev_s = row.get("rev") or (row_key.split("|", 1)[0] if "|" in row_key else "")

    return {
        "name": f"row{row_no}_{engine}_{func_s}",
        "row_no": row_no,
        "row_key": row_key,
        "rev": rev_s,
        "tier": (rank_info or {}).get("tier") or "",
        "rank": int((rank_info or {}).get("rank") or 0),
        "engine": engine,
        "hit_index": hit_index,
        "mismatch_type": mismatch_type,
        "direction": direction,
        "file": file_s,
        "line": line_i,
        "func": func_s,
        "sig": sig,
        "resource": row.get("resource") or "",
        "prop": row.get("prop") or "",
        "target_bitwidth": target_bitwidth,
        "signedness": signedness,
        "missing_hint": missing_hint,
        "thresholds": thresholds,
        "n_need": n_need,
        "need_archs": need_archs,
        "required_kconfigs": kconfigs,
        "guards": guards,
        "applicability": {
            "rev": rev_s,
            "row_key": row_key,
            "archs": archs,
            "pointer_bits": ptr_bits,
            "build_note": (manifest_entry or {}).get("applicability", {}).get("build_note", ""),
        },
        "obs_bindings": obs_bindings,
        "checkers": checkers,
        "soft_advisories": soft_advisories,
    }


def build_site_spec_from_b1_row(row: dict[str, Any], idx: int, hit_index: int, rev: str) -> dict[str, Any]:
    arm_dst = row.get("arm_dst") or {}
    dst_bits = int(arm_dst.get("bits") or 32)
    is_signed = bool(arm_dst.get("signed"))
    file_s = row.get("file") or ""
    line_i = int(row.get("line") or 0)
    func_s = row.get("func") or ""
    callee = row.get("callee") or row.get("sink_name") or ""
    site_kind = row.get("site_kind") or ""
    obs_id = hit_index * 4 + 1
    row_no = 10000 + idx
    return {
        "name": f"b1_{idx}_{func_s}",
        "row_no": row_no,
        "row_key": f"{rev}|B1|{file_s}:{line_i}|{func_s}|{callee}:{site_kind}",
        "rev": rev,
        "tier": "B1",
        "rank": idx,
        "engine": "B1",
        "hit_index": hit_index,
        "mismatch_type": "width_sign",
        "direction": "down",
        "file": file_s,
        "line": line_i,
        "func": func_s,
        "sig": f"B1|{callee}|{site_kind}|{(row.get('arm_src') or {}).get('spelling','u64')}->{arm_dst.get('spelling','u32')}",
        "resource": f"narrowed operand at {callee} ({site_kind})",
        "prop": f"32-bit target must not truncate {dst_bits}-bit {'signed' if is_signed else 'unsigned'} value",
        "target_bitwidth": dst_bits,
        "signedness": is_signed,
        "thresholds": [1 << (dst_bits - 1), 1 << dst_bits] if is_signed else [1 << dst_bits],
        "applicability": {
            "rev": rev,
            "archs": ["arm", "i386", "riscv"],
            "pointer_bits": 32,
            "build_note": "b1_width 64-vs-32 high-risk queue",
        },
        "obs_bindings": [{"obs_id": obs_id, "phase": "pre", "field": "Signed" if is_signed else "Val", "desc": site_kind}],
        "checkers": [{
            "id": f"primary:b1_fits_{'signed' if is_signed else 'unsigned'}_{dst_bits}",
            "obs_id": obs_id,
            "phase": "pre",
            "field": "val",
            "op": "fits_signed_bits" if is_signed else "fits_unsigned_bits",
            "rhs": dst_bits,
            "require_present": True,
            "desc": f"value must fit in {dst_bits}-bit target without truncation",
        }],
    }


def _extract_pt_probe_expr(site: dict[str, Any]) -> tuple[str, str, str] | None:
    """For P1/XV/EC rows, infer (iface_to_search, raw_operand, present_probe_expr) if safe."""
    eng = site.get("engine") or ""
    sig = site.get("sig") or ""
    if eng == "P1" and "|" in sig:
        iface, expr = sig.split("|", 1)
        expr = expr.strip()
        if not expr or any(ch in expr for ch in ";\n"):
            return None
        pred = "pte_present"
        if iface.startswith("pmd_"):
            pred = "pmd_present"
        elif iface.startswith("pud_"):
            pred = "pud_present"
        return iface.strip(), expr, f"!!{pred}({expr})"
    if eng == "XV":
        parts = sig.split("|")
        if len(parts) >= 3:
            iface = parts[1].split("@")[0].strip()
            expr = parts[-1].strip()
            pred = "pte_present"
            if "pmd_" in sig:
                pred = "pmd_present"
            elif "pud_" in sig:
                pred = "pud_present"
            return iface, expr, f"!!{pred}({expr})"
    if eng == "EC":
        parts = sig.split("|")
        if len(parts) >= 5:
            observer = parts[4].strip()
            return observer, "", ""
    return None


def instrument_kernel_sites(linux_root: Path, sites: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Safely inject KCOV kcov_mark_block(hit_index) (+ optional kcov_obs_scalar) probes into
    common-layer .c files inside linux_root with fuzzy ±20-line anchor matching.
    Header files (.h) and arch/ files are skipped by default to avoid breaking early boot / inline
    noinstr contexts.
    """
    report: list[dict[str, Any]] = []
    # Group by file so multiple sites in the same file are patched bottom-up without shifting lines.
    by_file: dict[str, list[dict[str, Any]]] = {}
    for s in sites:
        rel = (s.get("file") or "").replace("\\", "/")
        if not rel.endswith(".c") or rel.startswith("arch/"):
            report.append({"row_no": s["row_no"], "file": rel, "status": "skipped_non_common_c"})
            continue
        by_file.setdefault(rel, []).append(s)

    for rel, fsites in by_file.items():
        fpath = linux_root / rel
        if not fpath.is_file():
            for s in fsites:
                report.append({"row_no": s["row_no"], "file": rel, "status": "file_not_found"})
            continue

        lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        modified = False

        # Sort bottom-up by line number so insertions do not shift earlier targets.
        for s in sorted(fsites, key=lambda x: int(x.get("line") or 0), reverse=True):
            hit_idx = int(s["hit_index"])
            marker_tag = f"/* SYZXARCH_SITE_ROW_{s['row_no']} */"
            if any(marker_tag in ln for ln in lines):
                report.append({"row_no": s["row_no"], "file": rel, "status": "already_instrumented"})
                continue

            target_line = max(1, int(s.get("line") or 1))
            probe = _extract_pt_probe_expr(s)
            search_tok = probe[0] if probe else ""

            # Search within ±25 lines of reported line for the interface call INSIDE a function body
            # (must be indented and match whole identifier token so `pmd_mkwrite` never matches `maybe_pmd_mkwrite`).
            best_idx = -1
            lo = max(0, target_line - 26)
            hi = min(len(lines), target_line + 25)
            tok_re = re.compile(rf"\b{re.escape(search_tok)}\b") if search_tok else None
            if tok_re is not None:
                best_dist = 999
                for idx in range(lo, hi):
                    ln = lines[idx]
                    stripped = ln.lstrip(" \t")
                    if len(ln) == len(stripped) or stripped.startswith(("*", "//", "#")):
                        continue
                    if tok_re.search(ln):
                        d = abs((idx + 1) - target_line)
                        if d < best_dist:
                            best_dist = d
                            best_idx = idx
            if best_idx < 0 and target_line - 1 < len(lines):
                ln = lines[target_line - 1]
                if ln.startswith(("\t", " ")) and not ln.lstrip().startswith(("*", "//", "#")):
                    best_idx = target_line - 1

            if best_idx < 0:
                report.append({"row_no": s["row_no"], "file": rel, "status": "anchor_not_found"})
                continue

            anchor_line = lines[best_idx]
            prev_nonempty = ""
            for p_i in range(best_idx - 1, max(-1, best_idx - 5), -1):
                st = lines[p_i].strip()
                if st:
                    prev_nonempty = st
                    break

            indent = anchor_line[: len(anchor_line) - len(anchor_line.lstrip(" \t"))]
            obs_id = hit_idx * 4 + 1
            probe_stmts = f"{indent}kcov_mark_block({hit_idx}); {marker_tag}\n"
            # Emit kcov_obs_scalar only when the target operand identifier actually exists on anchor_line
            # (protects against variable renames across kernel versions, e.g. 7.3-rc2 vs 7.3).
            if probe and probe[2]:
                raw_op = probe[1].lstrip("*&").split("->")[0].strip()
                if raw_op and re.search(rf"\b{re.escape(raw_op)}\b", anchor_line):
                    probe_stmts += (
                        f"{indent}kcov_obs_scalar({obs_id}, KCOV_OBS_PHASE_PRE_ARCH, "
                        f"({probe[2]}) ? 0 : KCOV_OBS_FLAG_IS_ZERO, (u64)({probe[2]}), 0);\n"
                    )

            # Handle braceless single-statement `if (...)` / `else` cleanly by wrapping in `{ ... }`.
            braceless_ctrl = prev_nonempty.endswith(")") and prev_nonempty.startswith(("if", "else if", "while", "for"))
            if braceless_ctrl or prev_nonempty == "else":
                if anchor_line.strip().endswith(";"):
                    lines[best_idx] = f"{indent}{{\n{probe_stmts}{anchor_line}{indent}}}\n"
                    modified = True
                    report.append({
                        "row_no": s["row_no"],
                        "file": rel,
                        "line": best_idx + 1,
                        "hit_index": hit_idx,
                        "status": "instrumented_wrapped",
                    })
                else:
                    report.append({
                        "row_no": s["row_no"],
                        "file": rel,
                        "line": best_idx + 1,
                        "status": "skipped_multiline_ctrl_body",
                    })
                continue

            if prev_nonempty and not prev_nonempty.endswith((";", "{", "}", ":", "*/")):
                report.append({
                    "row_no": s["row_no"],
                    "file": rel,
                    "line": best_idx + 1,
                    "status": "skipped_multiline_expr",
                })
                continue

            lines.insert(best_idx, probe_stmts)
            modified = True
            report.append({
                "row_no": s["row_no"],
                "file": rel,
                "line": best_idx + 1,
                "hit_index": hit_idx,
                "status": "instrumented",
            })

        if modified:
            full = "".join(lines)
            if "#include <linux/kcov.h>" not in full:
                inc_pos = full.find("#include <linux/")
                if inc_pos >= 0:
                    full = full[:inc_pos] + "#include <linux/kcov.h>\n" + full[inc_pos:]
            fpath.write_text(full, encoding="utf-8", newline="\n")

    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Import static_analyzer outputs into SyzXArch SiteSpecs, callfiles, and KCOV probes.")
    ap.add_argument("--table", required=True, help="Path to static_analyzer table.json")
    ap.add_argument("--ranked", default="", help="Optional path to ranked_queue.json")
    ap.add_argument("--manifest", default="", help="Optional path to go_checkers/manifest.json")
    ap.add_argument("--b1", default="", help="Optional path to b1_high_risk_queue.json")
    ap.add_argument("--out", required=True, help="Output directory for site_spec_*.json, inp_*.json, and summary.json")
    ap.add_argument("--top", type=int, default=20, help="Maximum number of ranked sites to export (default: 20)")
    ap.add_argument("--rows", default="", help="Optional comma-separated explicit table.json row numbers to export")
    ap.add_argument("--engines", default="", help="Optional comma-separated engine filter (e.g. P1,XV,EC,ORD,WS,WT,B1)")
    ap.add_argument("--tiers", default="", help="Optional comma-separated tier filter (e.g. T1,T2a,T2b,B1)")
    ap.add_argument("--arch-scope", choices=["all", "64bit", "32bit"], default="all",
                    help="Filter candidates by pointer width scope (64bit excludes 32-bit-only WS/WT/B1)")
    ap.add_argument("--c-only", action="store_true", help="Only export candidates mapped to common-layer .c files")
    ap.add_argument("--apply-kernel", default="", help="Optional Linux kernel source tree to auto-instrument common-layer .c sites")
    args = ap.parse_args()

    table_data = json.loads(Path(args.table).read_text(encoding="utf-8"))
    rows = table_data["rows"] if isinstance(table_data, dict) and "rows" in table_data else table_data
    rev = table_data.get("rev", "") if isinstance(table_data, dict) else ""
    by_no = {int(r["no"]): r for r in rows if "no" in r}

    rank_by_no: dict[int, dict[str, Any]] = {}
    suppressed_nos: set[int] = set()
    if args.ranked:
        rq = json.loads(Path(args.ranked).read_text(encoding="utf-8"))
        for item in rq.get("ranked") or []:
            rank_by_no[int(item["no"])] = item
        for sup in rq.get("suppressed_noise") or []:
            if isinstance(sup, dict) and "no" in sup:
                suppressed_nos.add(int(sup["no"]))

    manifest_by_no: dict[int, dict[str, Any]] = {}
    if args.manifest:
        mf = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        for ch in mf.get("checkers") or []:
            manifest_by_no[int(ch["row_no"])] = ch

    engine_filter = {e.strip().upper() for e in args.engines.split(",") if e.strip()}
    tier_filter = {t.strip() for t in args.tiers.split(",") if t.strip()}
    explicit_rows = [int(x.strip()) for x in args.rows.split(",") if x.strip()]

    ordered_rows: list[tuple[str, dict[str, Any]]] = []
    if explicit_rows:
        for rn in explicit_rows:
            if rn in by_no:
                ordered_rows.append(("table", by_no[rn]))
    else:
        if rank_by_no:
            ranked_items = sorted(rank_by_no.values(), key=lambda x: (TIER_ORDER.get(x.get("tier", ""), 9), int(x.get("rank", 99999))))
            for item in ranked_items:
                rn = int(item["no"])
                if rn in suppressed_nos or rn not in by_no:
                    continue
                ordered_rows.append(("table", by_no[rn]))
        else:
            for r in rows:
                ordered_rows.append(("table", r))

    if args.b1:
        b1_data = json.loads(Path(args.b1).read_text(encoding="utf-8"))
        b1_rev = b1_data.get("rev") or rev
        for idx, brow in enumerate(b1_data.get("rows") or [], 1):
            ordered_rows.append(("b1", {"_idx": idx, "_rev": b1_rev, **brow}))

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    exported: list[dict[str, Any]] = []
    hit_idx = 0
    for kind, item in ordered_rows:
        if len(exported) >= args.top and not explicit_rows:
            break
        if kind == "table":
            rn = int(item["no"])
            rinfo = rank_by_no.get(rn)
            spec = build_site_spec_from_table_row(item, hit_idx, rinfo, manifest_by_no.get(rn))
        else:
            spec = build_site_spec_from_b1_row(item, item["_idx"], hit_idx, item["_rev"])

        if engine_filter and spec["engine"] not in engine_filter:
            continue
        if tier_filter and spec["tier"] not in tier_filter:
            continue
        ptr_bits = int((spec.get("applicability") or {}).get("pointer_bits") or 0)
        if args.arch_scope == "64bit" and ptr_bits == 32:
            continue
        if args.arch_scope == "32bit" and ptr_bits == 64:
            continue
        if args.c_only and (not spec["file"].endswith(".c") or spec["file"].startswith("arch/")):
            continue

        spec_path = out_dir / f"site_spec_{spec['row_no']}.json"
        call_path = out_dir / f"inp_{spec['row_no']}.json"
        spec_path.write_text(json.dumps(spec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        callfile = infer_syscalls(spec["file"], spec["func"], spec["sig"])
        call_path.write_text(json.dumps(callfile, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        exported.append({
            "hit_index": hit_idx,
            "row_no": spec["row_no"],
            "tier": spec["tier"],
            "rank": spec["rank"],
            "engine": spec["engine"],
            "mismatch_type": spec["mismatch_type"],
            "file": spec["file"],
            "line": spec["line"],
            "func": spec["func"],
            "sig": spec["sig"],
            "site_spec": str(spec_path),
            "callfile": str(call_path),
        })
        hit_idx += 1

    summary = {
        "source_table": str(args.table),
        "source_ranked": str(args.ranked),
        "source_b1": str(args.b1),
        "arch_scope": args.arch_scope,
        "exported_count": len(exported),
        "sites": exported,
    }

    if args.apply_kernel:
        # Reload full SiteSpecs for instrumentation.
        full_specs = [json.loads(Path(e["site_spec"]).read_text(encoding="utf-8")) for e in exported]
        inst_rep = instrument_kernel_sites(Path(args.apply_kernel), full_specs)
        summary["instrumentation"] = inst_rep
        (out_dir / "instrument_report.json").write_text(
            json.dumps(inst_rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        ok_n = sum(1 for x in inst_rep if x["status"].startswith("instrumented"))
        print(f"[+] Auto-instrumented {ok_n}/{len(inst_rep)} sites in {args.apply_kernel}")

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[+] Exported {len(exported)} SyzXArch candidate site bundles to {out_dir}")
    for e in exported[:10]:
        print(f"    hit={e['hit_index']:2d} [{e['tier'] or '-':3s}] row={e['row_no']:5d} {e['engine']:3s} ({e['mismatch_type']:13s}) {e['file']}:{e['line']} {e['func']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

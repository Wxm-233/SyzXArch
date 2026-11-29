#!/usr/bin/env python3
"""
Generate aligned Kconfig files for x86_64, arm64, and riscv64 from a Linux
mainline tree, and emit a diff report of non-ARCH_* common-layer options.

Usage:
  python3 gen_aligned_kconfig.py --linux-src ~/data/linux --out-dir ./out_kconfig
"""

import argparse
import os
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

ARCH_META = {
    "x86_64": {"karch": "x86_64", "frag": "arch_x86_64.config"},
    "arm64": {"karch": "arm64", "frag": "arch_arm64.config"},
    "riscv64": {"karch": "riscv", "frag": "arch_riscv64.config"},
}

ARCH_PREFIXES = (
    "CONFIG_X86", "CONFIG_ARM", "CONFIG_RISCV", "CONFIG_ARCH_",
    "CONFIG_HAVE_ARCH_", "CONFIG_CPU_", "CONFIG_ACPI", "CONFIG_EFI",
    "CONFIG_OF", "CONFIG_DMI", "CONFIG_ISA", "CONFIG_S390", "CONFIG_PPC",
    "CONFIG_MIPS", "CONFIG_SPARC", "CONFIG_LOONGARCH",
)


def parse_config(path: str) -> dict:
    res = {}
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line.startswith("CONFIG_") and "=" in line:
                k, v = line.split("=", 1)
                res[k] = v
            elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
                k = line[2:].split(" ", 1)[0]
                res[k] = "n"
    return res


def is_arch_specific(sym: str) -> bool:
    return any(sym.startswith(p) for p in ARCH_PREFIXES)


def llvm_make_flag(cc: str) -> str:
    base = os.path.basename(cc)
    if base.startswith("clang-"):
        return f"LLVM={base[len('clang'):]}"  # e.g. clang-19 -> LLVM=-19
    return "LLVM=1"


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate aligned multi-arch Linux Kconfigs.")
    ap.add_argument("--linux-src", required=True, help="Path to Linux kernel source tree")
    ap.add_argument("--out-dir", required=True, help="Output directory for generated .config files")
    ap.add_argument("--archs", nargs="+", default=["x86_64", "arm64", "riscv64"], choices=list(ARCH_META.keys()))
    ap.add_argument("--cc", default="clang-19", help="Clang binary (default clang-19)")
    ap.add_argument("--no-kasan", action="store_true", help="Disable KASAN (useful for bitcode build)")
    args = ap.parse_args()

    linux_src = os.path.abspath(args.linux_src)
    out_dir = os.path.abspath(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)
    llvm_flag = llvm_make_flag(args.cc)

    common_cfg = os.path.join(SCRIPT_DIR, "common.config")
    merge_script = os.path.join(linux_src, "scripts", "kconfig", "merge_config.sh")
    if not os.path.isfile(merge_script):
        print(f"Error: {merge_script} not found.", file=sys.stderr)
        return 1

    configs = {}
    for arch in args.archs:
        meta = ARCH_META[arch]
        build_dir = os.path.join(out_dir, f"build_{arch}")
        os.makedirs(build_dir, exist_ok=True)
        arch_frag = os.path.join(SCRIPT_DIR, meta["frag"])

        # Step 1: defconfig
        subprocess.check_call(
            ["make", f"ARCH={meta['karch']}", llvm_flag, f"O={build_dir}", "defconfig"],
            cwd=linux_src,
        )
        # Step 2: merge common.config + arch_<arch>.config
        frags = [os.path.join(build_dir, ".config"), common_cfg, arch_frag]
        if args.no_kasan:
            nokasan = os.path.join(build_dir, "no_kasan.config")
            with open(nokasan, "w") as f:
                f.write("CONFIG_KASAN=n\n")
            frags.append(nokasan)

        env = os.environ.copy()
        env["ARCH"] = meta["karch"]
        env["LLVM"] = llvm_flag.split("=", 1)[1]
        subprocess.check_call(
            ["bash", merge_script, "-m", "-O", build_dir] + frags,
            cwd=linux_src,
            env=env,
        )
        subprocess.check_call(
            ["make", f"ARCH={meta['karch']}", llvm_flag, f"O={build_dir}", "olddefconfig"],
            cwd=linux_src,
        )

        final_cfg = os.path.join(out_dir, f"{arch}.config")
        with open(os.path.join(build_dir, ".config"), "r") as src_f, open(final_cfg, "w") as dst_f:
            dst_f.write(src_f.read())
        configs[arch] = parse_config(final_cfg)
        print(f"[+] Generated {final_cfg} ({len(configs[arch])} options)")

    # Cross-arch alignment report (focusing on common.config keys & non-arch keys)
    common_keys = list(parse_config(common_cfg).keys())
    report_path = os.path.join(out_dir, "kconfig_alignment_report.md")
    mismatched_common = []
    for k in common_keys:
        vals = {a: configs[a].get(k, "unset") for a in args.archs}
        if len(set(vals.values())) > 1:
            mismatched_common.append((k, vals))

    all_non_arch = sorted(
        k for k in set().union(*(c.keys() for c in configs.values())) if not is_arch_specific(k)
    )
    mismatched_other = []
    for k in all_non_arch:
        if k in common_keys:
            continue
        vals = {a: configs[a].get(k, "n") for a in args.archs}
        if len(set(vals.values())) > 1:
            mismatched_other.append((k, vals))

    with open(report_path, "w", encoding="utf-8") as rf:
        rf.write("# Multi-Arch Kconfig Alignment Report\n\n")
        rf.write(f"Architectures: {', '.join(args.archs)}\n\n")
        rf.write(f"## 1. Requested `common.config` Mismatches ({len(mismatched_common)} / {len(common_keys)})\n\n")
        if mismatched_common:
            rf.write("| Option | " + " | ".join(args.archs) + " |\n")
            rf.write("|---|" + "|".join(["---"] * len(args.archs)) + "|\n")
            for k, vals in mismatched_common:
                rf.write(f"| `{k}` | " + " | ".join(vals[a] for a in args.archs) + " |\n")
        else:
            rf.write("All requested `common.config` options match across all architectures!\n")
        rf.write(f"\n## 2. Other Non-Arch Option Differences: {len(mismatched_other)} total (showing first 80)\n\n")
        rf.write("| Option | " + " | ".join(args.archs) + " |\n")
        rf.write("|---|" + "|".join(["---"] * len(args.archs)) + "|\n")
        for k, vals in mismatched_other[:80]:
            rf.write(f"| `{k}` | " + " | ".join(vals[a] for a in args.archs) + " |\n")

    print(f"[+] Wrote alignment report: {report_path} (common mismatches: {len(mismatched_common)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

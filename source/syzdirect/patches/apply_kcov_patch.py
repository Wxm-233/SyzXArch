#!/usr/bin/env python3
"""
Idempotent KCOV patcher for Linux 6.x / 7.x mainline kernels (SyzDirect / SyzXArch).

Patches:
  1. include/linux/kcov.h
       - Declares kcov_mark_block(), kcov_obs_scalar(), kcov_obs_mem(),
         __sanitizer_cov_trace_pc_dist(), __sanitizer_cov_trace_pc_id()
       - Provides inline stubs when CONFIG_KCOV is disabled.
  2. kernel/kcov.c
       - Reserves a 2752-byte (344 x u64) 8-byte-aligned SyzDirect/SyzXArch
         header at the front of each KCOV_MODE_TRACE_PC shared memory buffer:
           * dist_area[300] (min distance + target block hit counters)
           * obs_count, obs_dropped, obs_events[64] (boundary resource obs ring)
       - Preserves stock `__sanitizer_cov_trace_pc(void)` so any translation unit
         compiled without libSyzDirectPass.so stays 100% ABI-safe across
         x86_64, arm64, and riscv64.
       - Adds `__sanitizer_cov_trace_pc_dist(u32 dt)` and
         `__sanitizer_cov_trace_pc_id(u32 block_id)` for the LLVM 18/19 plugin.
       - Updates kcov_ioctl_locked(), kcov_remote_start(), and kcov_move_area().

Usage:
  python3 apply_kcov_patch.py /path/to/linux-mainline
"""

import os
import re
import sys

MARKER = "/* SYZDIRECT_XARCH_KCOV_V2 */"

KCOV_H_ENABLED_DECLS = f"""{MARKER}
#define SYZDIRECT_DIST_SLOTS 300
#define SYZDIRECT_MAX_OBS_EVENTS 64

#define KCOV_OBS_PHASE_PRE_ARCH  0
#define KCOV_OBS_PHASE_ARCH_IN   1
#define KCOV_OBS_PHASE_ARCH_OUT  2
#define KCOV_OBS_PHASE_POST_ARCH 3

#define KCOV_OBS_FLAG_IS_NULL    (1U << 0)
#define KCOV_OBS_FLAG_IS_ZERO    (1U << 1)
#define KCOV_OBS_FLAG_IS_ALIGNED (1U << 2)
#define KCOV_OBS_FLAG_TRUNCATED  (1U << 3)

void notrace __sanitizer_cov_trace_pc_dist(u32 dt);
void notrace __sanitizer_cov_trace_pc_id(u32 block_id);
void notrace kcov_mark_block(u32 i);
void notrace kcov_obs_scalar(u32 obs_id, u16 phase, u16 flags, u64 val, u64 aux);
void notrace kcov_obs_mem(u32 obs_id, u16 phase, const void *ptr, size_t len);
"""

KCOV_H_DISABLED_STUBS = f"""{MARKER}
static inline void kcov_mark_block(u32 i) {{}}
static inline void kcov_obs_scalar(u32 obs_id, u16 phase, u16 flags, u64 val, u64 aux) {{}}
static inline void kcov_obs_mem(u32 obs_id, u16 phase, const void *ptr, size_t len) {{}}
"""

KCOV_C_HEADER_DEFS = f"""{MARKER}
#define SYZDIRECT_DIST_SLOTS 300
#define SYZDIRECT_MAX_OBS_EVENTS 64

struct syzdirect_obs_event {{
\tu32 obs_id;
\tu16 phase;
\tu16 flags;
\tu64 val;
\tu64 aux;
}};

struct syzdirect_kcov_header {{
\tu32 dist_area[SYZDIRECT_DIST_SLOTS];
\tu32 obs_count;
\tu32 obs_dropped;
\tstruct syzdirect_obs_event obs_events[SYZDIRECT_MAX_OBS_EVENTS];
\tu64 _pad_align8;
}};

#define SYZDIRECT_HDR_BYTES (sizeof(struct syzdirect_kcov_header))
#define SYZDIRECT_HDR_WORDS (SYZDIRECT_HDR_BYTES / sizeof(unsigned long))

static inline struct syzdirect_kcov_header *syzdirect_hdr(void *kcov_area)
{{
\treturn (struct syzdirect_kcov_header *)kcov_area;
}}

static inline unsigned long *syzdirect_pc_area(void *kcov_area)
{{
\treturn (unsigned long *)((char *)kcov_area + SYZDIRECT_HDR_BYTES);
}}

static inline void syzdirect_reset_hdr(void *kcov_area)
{{
\tstruct syzdirect_kcov_header *hdr = syzdirect_hdr(kcov_area);
\tint i;

\thdr->dist_area[0] = 0xffffffffU;
\tfor (i = 1; i < SYZDIRECT_DIST_SLOTS; i++)
\t\thdr->dist_area[i] = 0;
\thdr->obs_count = 0;
\thdr->obs_dropped = 0;
}}
"""

KCOV_C_TRACE_FUNCS = """
static notrace void syzdirect_record_pc_and_dist(unsigned long ip, u32 dt, bool has_dist)
{
\tstruct task_struct *t;
\tunsigned long *area;
\tunsigned long pos;
\tstruct syzdirect_kcov_header *hdr;

\tt = current;
\tif (!check_kcov_mode(KCOV_MODE_TRACE_PC, t))
\t\treturn;

\thdr = syzdirect_hdr(t->kcov_area);
\tarea = syzdirect_pc_area(t->kcov_area);
\t/* The first 64-bit word is the number of subsequent PCs. */
\tpos = READ_ONCE(area[0]) + 1;
\tif (likely(pos < t->kcov_size - SYZDIRECT_HDR_WORDS)) {
\t\t/* Previously we write pc before updating pos. However, some
\t\t * early interrupt code could bypass check_kcov_mode() check
\t\t * and invoke __sanitizer_cov_trace_pc(). If such interrupt is
\t\t * raised between writing pc and updating pos, the pc could be
\t\t * overitten by the recursive __sanitizer_cov_trace_pc().
\t\t * Update pos before writing pc to avoid such interleaving.
\t\t */
\t\tWRITE_ONCE(area[0], pos);
\t\tbarrier();
\t\tarea[pos] = ip;
\t}
\tif (has_dist && dt < READ_ONCE(hdr->dist_area[0]))
\t\tWRITE_ONCE(hdr->dist_area[0], dt);
}

void notrace __sanitizer_cov_trace_pc(void)
{
\tsyzdirect_record_pc_and_dist(canonicalize_ip(_RET_IP_), 0xffffffffU, false);
}
EXPORT_SYMBOL(__sanitizer_cov_trace_pc);

void notrace __sanitizer_cov_trace_pc_dist(u32 dt)
{
\tsyzdirect_record_pc_and_dist(canonicalize_ip(_RET_IP_), dt, true);
}
EXPORT_SYMBOL(__sanitizer_cov_trace_pc_dist);

void notrace __sanitizer_cov_trace_pc_id(u32 block_id)
{
\t/* Multi-target single-image mode: PC is recorded; block_id hook reserved
\t * for runtime distance-table lookup in Phase 2. */
\t(void)block_id;
\tsyzdirect_record_pc_and_dist(canonicalize_ip(_RET_IP_), 0xffffffffU, false);
}
EXPORT_SYMBOL(__sanitizer_cov_trace_pc_id);

void notrace kcov_mark_block(u32 i)
{
\tstruct task_struct *t;
\tstruct syzdirect_kcov_header *hdr;

\tt = current;
\tif (!check_kcov_mode(KCOV_MODE_TRACE_PC, t))
\t\treturn;
\tif (i + 1 >= SYZDIRECT_DIST_SLOTS)
\t\treturn;

\thdr = syzdirect_hdr(t->kcov_area);
\tWRITE_ONCE(hdr->dist_area[i + 1], READ_ONCE(hdr->dist_area[i + 1]) + 1);
}
EXPORT_SYMBOL(kcov_mark_block);

void notrace kcov_obs_scalar(u32 obs_id, u16 phase, u16 flags, u64 val, u64 aux)
{
\tstruct task_struct *t;
\tstruct syzdirect_kcov_header *hdr;
\tu32 idx;

\tt = current;
\tif (!check_kcov_mode(KCOV_MODE_TRACE_PC, t))
\t\treturn;

\thdr = syzdirect_hdr(t->kcov_area);
\tidx = READ_ONCE(hdr->obs_count);
\tif (idx >= SYZDIRECT_MAX_OBS_EVENTS) {
\t\tWRITE_ONCE(hdr->obs_dropped, READ_ONCE(hdr->obs_dropped) + 1);
\t\treturn;
\t}
\thdr->obs_events[idx].obs_id = obs_id;
\thdr->obs_events[idx].phase = phase;
\thdr->obs_events[idx].flags = flags;
\thdr->obs_events[idx].val = val;
\thdr->obs_events[idx].aux = aux;
\tbarrier();
\tWRITE_ONCE(hdr->obs_count, idx + 1);
}
EXPORT_SYMBOL(kcov_obs_scalar);

void notrace kcov_obs_mem(u32 obs_id, u16 phase, const void *ptr, size_t len)
{
\tu16 flags = 0;
\tu64 hash = 14695981039346656037ULL;
\tconst u8 *bytes = (const u8 *)ptr;
\tsize_t i, sample_len;
\tbool all_zero = true;

\tif (!ptr) {
\t\tkcov_obs_scalar(obs_id, phase, KCOV_OBS_FLAG_IS_NULL, 0, (u64)len);
\t\treturn;
\t}
\tif (((unsigned long)ptr & (PAGE_SIZE - 1)) == 0)
\t\tflags |= KCOV_OBS_FLAG_IS_ALIGNED;

\t/* Cap in-kernel scan at 64KB to keep hugepage checks bounded in time. */
\tsample_len = len > 65536 ? 65536 : len;
\tfor (i = 0; i < sample_len; i++) {
\t\tu8 b = bytes[i];
\t\tif (b != 0)
\t\t\tall_zero = false;
\t\thash ^= b;
\t\thash *= 1099511628211ULL;
\t}
\tif (all_zero)
\t\tflags |= KCOV_OBS_FLAG_IS_ZERO;
\tkcov_obs_scalar(obs_id, phase, flags, hash, (u64)len);
}
EXPORT_SYMBOL(kcov_obs_mem);
"""


def patch_kcov_h(path: str) -> None:
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()
    if MARKER in src:
        print(f"[=] {path} already patched, skipping.")
        return

    # 1. Insert CONFIG_KCOV=y declarations after kcov_remote_stop()
    anchor_enabled = "void kcov_remote_stop(void);"
    if anchor_enabled not in src:
        raise RuntimeError(f"Could not find '{anchor_enabled}' in {path}")
    src = src.replace(anchor_enabled, anchor_enabled + "\n" + KCOV_H_ENABLED_DECLS, 1)

    # 2. Insert CONFIG_KCOV=n inline stubs before #endif /* CONFIG_KCOV */
    anchor_disabled = "#endif /* CONFIG_KCOV */"
    if anchor_disabled not in src:
        # Fallback: locate final #else ... #endif pair
        idx = src.rfind("#endif")
        if idx == -1:
            raise RuntimeError(f"Could not find CONFIG_KCOV #endif in {path}")
        # Find second-to-last #endif (the CONFIG_KCOV one before _LINUX_KCOV_H)
        prev_idx = src.rfind("#endif", 0, idx)
        if prev_idx == -1:
            raise RuntimeError(f"Could not locate CONFIG_KCOV guard in {path}")
        src = src[:prev_idx] + KCOV_H_DISABLED_STUBS + "\n" + src[prev_idx:]
    else:
        src = src.replace(anchor_disabled, KCOV_H_DISABLED_STUBS + "\n" + anchor_disabled, 1)

    with open(path, "w", encoding="utf-8") as f:
        f.write(src)
    print(f"[+] Patched {path}")


def patch_kcov_c(path: str) -> None:
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()
    if MARKER in src:
        print(f"[=] {path} already patched, skipping.")
        return

    # 1. Insert header structs right after KCOV_WORDS_PER_CMP
    anchor_cmp = "#define KCOV_WORDS_PER_CMP 4"
    if anchor_cmp not in src:
        raise RuntimeError(f"Could not find '{anchor_cmp}' in {path}")
    src = src.replace(anchor_cmp, anchor_cmp + "\n\n" + KCOV_C_HEADER_DEFS, 1)

    # 2. Replace __sanitizer_cov_trace_pc(void) + EXPORT_SYMBOL(__sanitizer_cov_trace_pc);
    trace_pc_re = re.compile(
        r"void\s+notrace\s+__sanitizer_cov_trace_pc\s*\(\s*void\s*\)\s*\{.*?\}\s*EXPORT_SYMBOL\(__sanitizer_cov_trace_pc\);",
        re.DOTALL,
    )
    if not trace_pc_re.search(src):
        raise RuntimeError(f"Could not match __sanitizer_cov_trace_pc(void) in {path}")
    src = trace_pc_re.sub(KCOV_C_TRACE_FUNCS.strip(), src, count=1)

    # 3. Update size checks in kcov_ioctl_locked()
    old_init_check = "if (size < 2 || size > INT_MAX / sizeof(unsigned long))"
    new_init_check = "if (size < SYZDIRECT_HDR_WORDS + 2 || size > INT_MAX / sizeof(unsigned long))"
    if old_init_check not in src:
        raise RuntimeError(f"Could not find KCOV_INIT_TRACE size check in {path}")
    src = src.replace(old_init_check, new_init_check, 1)

    remote_check_re = re.compile(
        r"if\s*\(\s*(?:\(unsigned long\)\s*)?remote_arg->area_size\s*>\s*\n?\s*LONG_MAX\s*/\s*sizeof\(unsigned long\)\s*\)"
    )
    new_remote_check = (
        "if ((unsigned long)remote_arg->area_size > LONG_MAX / sizeof(unsigned long) ||\n"
        "\t\t    remote_arg->area_size < SYZDIRECT_HDR_WORDS + 2)"
    )
    if not remote_check_re.search(src):
        raise RuntimeError(f"Could not find KCOV_REMOTE_ENABLE area_size check in {path}")
    src = remote_check_re.sub(new_remote_check, src, count=1)

    # 4. Update kcov_remote_start() area reset
    old_reset = "\t/* Reset coverage size. */\n\t*(u64 *)area = 0;"
    new_reset = (
        "\t/* Reset coverage size and SyzDirect/SyzXArch header. */\n"
        "\tif (mode == KCOV_MODE_TRACE_PC) {\n"
        "\t\tsyzdirect_reset_hdr(area);\n"
        "\t\t*(u64 *)syzdirect_pc_area(area) = 0;\n"
        "\t} else {\n"
        "\t\t*(u64 *)area = 0;\n"
        "\t}"
    )
    if old_reset not in src:
        raise RuntimeError(f"Could not find kcov_remote_start reset anchor in {path}")
    src = src.replace(old_reset, new_reset, 1)

    # 5. Update kcov_move_area() to shift PC buffers past header and merge dist/hit
    old_move_case = (
        "\tcase KCOV_MODE_TRACE_PC:\n"
        "\t\tdst_len = READ_ONCE(*(unsigned long *)dst_area);\n"
        "\t\tsrc_len = *(unsigned long *)src_area;\n"
        "\t\tcount_size = sizeof(unsigned long);"
    )
    new_move_case = (
        "\tcase KCOV_MODE_TRACE_PC:\n"
        "\t\t{\n"
        "\t\t\tstruct syzdirect_kcov_header *dst_hdr = syzdirect_hdr(dst_area);\n"
        "\t\t\tstruct syzdirect_kcov_header *src_hdr = syzdirect_hdr(src_area);\n"
        "\t\t\tint si;\n"
        "\t\t\tif (src_hdr->dist_area[0] < READ_ONCE(dst_hdr->dist_area[0]))\n"
        "\t\t\t\tWRITE_ONCE(dst_hdr->dist_area[0], src_hdr->dist_area[0]);\n"
        "\t\t\tfor (si = 1; si < SYZDIRECT_DIST_SLOTS; si++) {\n"
        "\t\t\t\tif (src_hdr->dist_area[si])\n"
        "\t\t\t\t\tWRITE_ONCE(dst_hdr->dist_area[si],\n"
        "\t\t\t\t\t\tREAD_ONCE(dst_hdr->dist_area[si]) + src_hdr->dist_area[si]);\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t\tdst_area_size -= SYZDIRECT_HDR_WORDS;\n"
        "\t\tdst_area = syzdirect_pc_area(dst_area);\n"
        "\t\tsrc_area = syzdirect_pc_area(src_area);\n"
        "\t\tdst_len = READ_ONCE(*(unsigned long *)dst_area);\n"
        "\t\tsrc_len = *(unsigned long *)src_area;\n"
        "\t\tcount_size = sizeof(unsigned long);"
    )
    if old_move_case not in src:
        raise RuntimeError(f"Could not find KCOV_MODE_TRACE_PC case in kcov_move_area in {path}")
    src = src.replace(old_move_case, new_move_case, 1)

    with open(path, "w", encoding="utf-8") as f:
        f.write(src)
    print(f"[+] Patched {path}")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} /path/to/linux-kernel-src", file=sys.stderr)
        return 1
    kernel_dir = sys.argv[1]
    kcov_h = os.path.join(kernel_dir, "include", "linux", "kcov.h")
    kcov_c = os.path.join(kernel_dir, "kernel", "kcov.c")
    if not os.path.isfile(kcov_h) or not os.path.isfile(kcov_c):
        print(f"Error: {kernel_dir} does not look like a Linux kernel tree.", file=sys.stderr)
        return 1
    patch_kcov_h(kcov_h)
    patch_kcov_c(kcov_c)
    return 0


if __name__ == "__main__":
    sys.exit(main())

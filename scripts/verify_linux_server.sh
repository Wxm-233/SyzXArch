#!/usr/bin/env bash
# End-to-end verification & build script for the remote Linux server
# (e.g., Intel Xeon Gold 5218 + 512GB RAM, Ubuntu/Debian with LLVM 18/19).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SYZDIRECT_ROOT="${REPO_ROOT}/source/syzdirect"

echo "================================================================"
echo "  SyzXArch / SyzDirect Upgrade Verification (LLVM 18/19 + Go)"
echo "================================================================"

# 1. Environment audit
echo "[1/5] Checking toolchain & virtualization environment ..."
LLVM_CONFIG="${LLVM_CONFIG:-$(which llvm-config-19 llvm-config-18 llvm-config 2>/dev/null | head -n 1 || true)}"
CLANG="${CC:-$(which clang-19 clang-18 clang 2>/dev/null | head -n 1 || true)}"
CLANGXX="${CXX:-$(which clang++-19 clang++-18 clang++ 2>/dev/null | head -n 1 || true)}"

if [ -z "${LLVM_CONFIG}" ] || [ -z "${CLANG}" ]; then
    echo "[ERROR] LLVM 18/19 not found. Install via: sudo apt install -y clang-19 llvm-19-dev lld-19 cmake ninja-build"
    exit 1
fi

echo "  LLVM_CONFIG : ${LLVM_CONFIG} ($("${LLVM_CONFIG}" --version))"
echo "  CLANG       : ${CLANG}"
echo "  GO          : $(go version 2>/dev/null || echo 'MISSING - install Go 1.22+')"
echo "  KVM         : $([ -r /dev/kvm ] && [ -w /dev/kvm ] && echo 'OK (rw)' || echo 'NO ACCESS (check kvm group)')"
for q in qemu-system-x86_64 qemu-system-aarch64 qemu-system-riscv64; do
    echo "  ${q}: $(which "${q}" 2>/dev/null || echo 'MISSING')"
done

# 2. Build out-of-tree LLVM Pass plugin
echo "[2/5] Building out-of-tree LLVM Pass plugin (syzdirect_llvm_pass) ..."
LLVM_CONFIG="${LLVM_CONFIG}" CC="${CLANG}" CXX="${CLANGXX}" \
    make -C "${SYZDIRECT_ROOT}/syzdirect_llvm_pass"

# 3. Smoke-test the LLVM Pass plugin on a tiny synthetic C file
echo "[3/5] Running LLVM Pass plugin smoke test ..."
TMP_TEST_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_TEST_DIR}"' EXIT

cat > "${TMP_TEST_DIR}/sample.c" << 'EOF'
int target_fn(int x) {
    if (x > 10)
        return x * 2;
    return x + 1;
}
EOF
printf "target_fn 0 42\ntarget_fn 1 0\n" > "${TMP_TEST_DIR}/sample.dist"

SYZDIRECT_MODE=distance \
SYZDIRECT_KERNEL_SRC_DIR="${TMP_TEST_DIR}" \
SYZDIRECT_DISTANCE_DIR="${TMP_TEST_DIR}" \
SYZDIRECT_TARGET_FUNCTION="target_fn" \
"${CLANG}" -O2 -fsanitize-coverage=trace-pc \
    -fpass-plugin="${SYZDIRECT_ROOT}/syzdirect_llvm_pass/build/libSyzDirectPass.so" \
    -S -emit-llvm "${TMP_TEST_DIR}/sample.c" -o "${TMP_TEST_DIR}/sample.ll"

if grep -q "__sanitizer_cov_trace_pc_dist(i32 42)" "${TMP_TEST_DIR}/sample.ll"; then
    echo "  [PASS] LLVM Pass plugin rewrote __sanitizer_cov_trace_pc() -> __sanitizer_cov_trace_pc_dist(42)!"
else
    echo "  [FAIL] Expected __sanitizer_cov_trace_pc_dist(i32 42) in generated IR:"
    grep "__sanitizer_cov_trace" "${TMP_TEST_DIR}/sample.ll" || true
    exit 1
fi

# 4. Build both migrated C++ static analyzers
echo "[4/5] Building syzdirect_function_model & syzdirect_kernel_analysis ..."
LLVM_CONFIG="${LLVM_CONFIG}" CC="${CLANG}" CXX="${CLANGXX}" \
    make -C "${SYZDIRECT_ROOT}/syzdirect_function_model"
LLVM_CONFIG="${LLVM_CONFIG}" CC="${CLANG}" CXX="${CLANGXX}" \
    make -C "${SYZDIRECT_ROOT}/syzdirect_kernel_analysis"

# 5. Bootstrap & build modern upstream Syzkaller (Route B)
echo "[5/5] Bootstrapping modern upstream Syzkaller (if Go is installed) ..."
if command -v go >/dev/null 2>&1; then
    bash "${SYZDIRECT_ROOT}/syzkaller_port/scripts/setup_upstream_syzkaller.sh"
else
    echo "  [SKIP] Go not found; install Go 1.22+ and rerun setup_upstream_syzkaller.sh"
fi

echo "================================================================"
echo "  All upgrade builds & smoke tests passed!"
echo "================================================================"

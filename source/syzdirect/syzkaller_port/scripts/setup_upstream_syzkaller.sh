#!/usr/bin/env bash
# Bootstrap latest upstream google/syzkaller on the Linux build server and
# overlay the isolated SyzDirect / SyzXArch port files (Route B).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${1:-${PORT_DIR}/../syzkaller_upstream}"
ARCHS="${SYZXARCH_ARCHS:-amd64 arm64 riscv64}"

if [ ! -d "${TARGET_DIR}/.git" ]; then
    echo "[*] Cloning latest upstream google/syzkaller into ${TARGET_DIR} ..."
    git clone --depth 1 https://github.com/google/syzkaller.git "${TARGET_DIR}"
else
    echo "[*] Using existing Syzkaller checkout at ${TARGET_DIR}"
fi

echo "[*] Overlaying SyzDirect / SyzXArch drop-in modules ..."
mkdir -p "${TARGET_DIR}/pkg/direct"
mkdir -p "${TARGET_DIR}/tools/syz-features"
mkdir -p "${TARGET_DIR}/tools/syz-direct-trmap"

cp -v "${PORT_DIR}/pkg/direct/direct.go" "${TARGET_DIR}/pkg/direct/direct.go"
cp -v "${PORT_DIR}/executor/kcov_direct.h" "${TARGET_DIR}/executor/kcov_direct.h"
cp -v "${PORT_DIR}/tools/syz-features/main.go" "${TARGET_DIR}/tools/syz-features/main.go"
cp -v "${PORT_DIR}/tools/syz-direct-trmap/main.go" "${TARGET_DIR}/tools/syz-direct-trmap/main.go"

echo "[*] Building host binaries and SyzDirect helper tools ..."
cd "${TARGET_DIR}"
make manager execprog mutate prog2c db
go build -o bin/syz-features ./tools/syz-features
go build -o bin/syz-direct-trmap ./tools/syz-direct-trmap

for arch in ${ARCHS}; do
    echo "[*] Cross-compiling syz-executor for linux/${arch} ..."
    make TARGETOS=linux TARGETARCH="${arch}" executor || \
        echo "[!] Warning: cross-compiler for ${arch} may be missing; install gcc-aarch64-linux-gnu / gcc-riscv64-linux-gnu"
done

echo "[+] Done! Next step: apply the minimal hook points listed in ${PORT_DIR}/INTEGRATION_GUIDE.md"

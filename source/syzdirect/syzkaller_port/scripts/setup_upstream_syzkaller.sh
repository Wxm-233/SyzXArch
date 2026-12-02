#!/usr/bin/env bash
# Bootstrap latest upstream google/syzkaller on the Linux build server,
# overlay the isolated SyzDirect / SyzXArch drop-in modules, apply the 4
# minimal upstream hooks, regenerate flatrpc, and build multi-arch binaries.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${1:-${PORT_DIR}/../syzkaller_upstream}"
ARCHS="${SYZXARCH_ARCHS:-amd64 arm64 riscv64}"

export PATH="$HOME/.local/bin:$HOME/.local/go/bin:$PATH"

if [ ! -d "${TARGET_DIR}/.git" ]; then
    echo "[*] Cloning latest upstream google/syzkaller into ${TARGET_DIR} ..."
    git clone --depth 1 https://github.com/google/syzkaller.git "${TARGET_DIR}"
else
    echo "[*] Using existing Syzkaller checkout at ${TARGET_DIR}"
fi

echo "[*] Overlaying SyzDirect / SyzXArch drop-in modules ..."
mkdir -p "${TARGET_DIR}/pkg/direct"
mkdir -p "${TARGET_DIR}/pkg/xarch"
mkdir -p "${TARGET_DIR}/tools/syz-features"
mkdir -p "${TARGET_DIR}/tools/syz-direct-trmap"

cp -v "${PORT_DIR}/pkg/direct/direct.go" "${TARGET_DIR}/pkg/direct/direct.go"
cp -v "${PORT_DIR}/pkg/direct/direct_test.go" "${TARGET_DIR}/pkg/direct/direct_test.go"
cp -v "${PORT_DIR}/pkg/xarch/"*.go "${TARGET_DIR}/pkg/xarch/"
cp -v "${PORT_DIR}/prog/direct_gen.go" "${TARGET_DIR}/prog/direct_gen.go"
cp -v "${PORT_DIR}/executor/kcov_direct.h" "${TARGET_DIR}/executor/kcov_direct.h"
cp -v "${PORT_DIR}/tools/syz-features/main.go" "${TARGET_DIR}/tools/syz-features/main.go"
cp -v "${PORT_DIR}/tools/syz-direct-trmap/main.go" "${TARGET_DIR}/tools/syz-direct-trmap/main.go"

echo "[*] Applying minimal SyzDirect hooks to upstream Syzkaller ..."
python3 "${SCRIPT_DIR}/apply_syzkaller_hooks.py" "${TARGET_DIR}"

cd "${TARGET_DIR}"
echo "[*] Regenerating pkg/flatrpc/flatrpc.{go,h} via flatc v23.5.26 ..."
FLATC_BIN="${HOME}/.local/bin/flatc-23.5.26"
if [ ! -x "${FLATC_BIN}" ]; then
    mkdir -p "${HOME}/.local/bin"
    curl -fsSL https://github.com/google/flatbuffers/releases/download/v23.5.26/Linux.flatc.binary.g++-10.zip -o /tmp/flatc23.zip
    python3 -c "import os, zipfile; z=zipfile.ZipFile('/tmp/flatc23.zip'); open(os.path.expanduser('~/.local/bin/flatc-23.5.26'),'wb').write(z.read('flatc'))"
    chmod +x "${FLATC_BIN}"
    rm -f /tmp/flatc23.zip
fi
"${FLATC_BIN}" -o pkg/flatrpc --warnings-as-errors --gen-object-api --filename-suffix "" --go --gen-onefile --go-namespace flatrpc pkg/flatrpc/flatrpc.fbs
"${FLATC_BIN}" -o pkg/flatrpc --warnings-as-errors --gen-object-api --filename-suffix "" --cpp --scoped-enums pkg/flatrpc/flatrpc.fbs
gofmt -w ./pkg/flatrpc/flatrpc.go

echo "[*] Building host binaries and SyzDirect helper tools ..."
make manager execprog mutate prog2c db
go build -o bin/syz-features ./tools/syz-features
go build -o bin/syz-direct-trmap ./tools/syz-direct-trmap

for arch in ${ARCHS}; do
    echo "[*] Cross-compiling syz-executor for linux/${arch} ..."
    make TARGETOS=linux TARGETARCH="${arch}" executor || \
        echo "[!] Warning: cross-compiler for ${arch} may be missing; install g++-${arch}-linux-gnu or use clang"
done

echo "[+] Done! Built binaries in ${TARGET_DIR}/bin/"

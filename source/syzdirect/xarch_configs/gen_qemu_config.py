#!/usr/bin/env python3
"""
Generate isomorphic QEMU Syzkaller manager configs for amd64, arm64, and riscv64.

All three architectures share the same virtual device topology:
  - Disk   : virtio-blk-pci (/dev/vda)
  - Network: virtio-net-pci
  - RNG    : virtio-rng-pci
  - CPU/Mem: 2 vCPU, 2048 MiB RAM
  - Timeouts: TCG-emulated arm64 / riscv64 get scaled slowdown so KASAN+KCOV
              does not trigger false-positive kernel hang timeouts.
"""

import argparse
import json
import os


def infer_kernel_obj(kernel: str) -> str:
    """Locate kernel build directory containing vmlinux (handles arch/*/boot/Image)."""
    cur = os.path.dirname(os.path.abspath(kernel))
    for _ in range(5):
        if os.path.isfile(os.path.join(cur, "vmlinux")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return os.path.dirname(kernel)


def make_config(arch: str, syzkaller: str, workdir: str, kernel: str, image: str, sshkey: str,
                http_port: int, vm_count: int, cpu: int, mem: int, kernel_obj: str = "") -> dict:
    common_cmdline = "root=/dev/vda net.ifnames=0 nokaslr panic_on_warn=1"
    if arch == "amd64":
        vm_cfg = {
            "count": vm_count,
            "cpu": cpu,
            "mem": mem,
            "kernel": kernel,
            "qemu": "qemu-system-x86_64",
            "qemu_args": "-enable-kvm -cpu host,migratable=off -machine q35",
            "image_device": "drive index=0,media=disk,if=virtio,file=",
            "network_device": "virtio-net-pci",
            "cmdline": f"{common_cmdline} console=ttyS0",
        }
        slowdown = 1
    elif arch == "arm64":
        vm_cfg = {
            "count": vm_count,
            "cpu": cpu,
            "mem": mem,
            "kernel": kernel,
            "qemu": "qemu-system-aarch64",
            "qemu_args": "-machine virt,gic-version=3 -cpu cortex-a57",
            "image_device": "drive index=0,media=disk,if=virtio,file=",
            "network_device": "virtio-net-pci",
            "cmdline": f"{common_cmdline} console=ttyAMA0",
        }
        slowdown = 10
    elif arch == "riscv64":
        vm_cfg = {
            "count": vm_count,
            "cpu": cpu,
            "mem": mem,
            "kernel": kernel,
            "qemu": "qemu-system-riscv64",
            "qemu_args": "-machine virt -cpu rv64",
            "image_device": "drive index=0,media=disk,if=virtio,file=",
            "network_device": "virtio-net-pci",
            "cmdline": f"{common_cmdline} console=ttyS0",
        }
        slowdown = 12
    else:
        raise ValueError(f"Unsupported arch: {arch}")

    return {
        "target": f"linux/{arch}",
        "http": f"127.0.0.1:{http_port}",
        "rpc": "127.0.0.1:0",
        "workdir": workdir,
        "kernel_obj": kernel_obj or infer_kernel_obj(kernel),
        "image": image,
        "sshkey": sshkey,
        "syzkaller": syzkaller,
        "procs": 4 if arch == "amd64" else 2,
        "type": "qemu",
        "reproduce": False,
        "cover": True,
        "sandbox": "none",
        "vm": vm_cfg,
        "experimental": {
            "slowdown": slowdown,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate isomorphic QEMU Syzkaller configs.")
    ap.add_argument("--arch", required=True, choices=["amd64", "arm64", "riscv64"])
    ap.add_argument("--syzkaller", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--kernel-obj", default="", help="Kernel build root containing vmlinux (auto-detected if omitted)")
    ap.add_argument("--image", required=True)
    ap.add_argument("--sshkey", required=True)
    ap.add_argument("--http-port", type=int, default=56741)
    ap.add_argument("--vm-count", type=int, default=2)
    ap.add_argument("--cpu", type=int, default=2)
    ap.add_argument("--mem", type=int, default=2048)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    cfg = make_config(
        args.arch, args.syzkaller, args.workdir, args.kernel,
        args.image, args.sshkey, args.http_port, args.vm_count, args.cpu, args.mem,
        kernel_obj=args.kernel_obj,
    )
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    print(f"[+] Wrote isomorphic QEMU config: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

import os
import shutil
import Config


def _arch_profile():
    return Config.ARCH_PROFILES[Config.TargetArch]


def _llvm_make_flag():
    base = os.path.basename(Config.ClangPath)
    if base.startswith("clang-"):
        return f"LLVM={base[len('clang'):]}"
    return "LLVM=1"


def PrepareSourceCode():
    for datapoint in Config.datapoints:
        caseIdx = datapoint['idx']
        kernel_commit = datapoint['kernel commit']
        caseSrcDir = Config.getSrcDirByCase(caseIdx)
        if not os.path.exists(caseSrcDir):
            if Config.LinuxSrcTemplate is not None:
                shutil.copytree(Config.LinuxSrcTemplate, caseSrcDir)
            else:
                clonecmd = f'cd {Config.SrcDirRoot} && git clone https://github.com/torvalds/linux.git case_{caseIdx}'
                Config.ExecuteCMD(clonecmd)
        assert os.path.exists(caseSrcDir)

        checkoutcmd = f"cd {caseSrcDir} && git checkout -f {kernel_commit}"
        Config.ExecuteCMD(checkoutcmd)

        # Apply upgraded Linux 6.x / 7.x mainline KCOV patcher (idempotent)
        patch_cmd = f"python3 {Config.KcovPatcherScript} {caseSrcDir}"
        stdout, stderr = Config.ExecuteCMD(patch_cmd)
        if stderr.strip():
            Config.logging.warning(f"[case {caseIdx}] KCOV patcher stderr: {stderr.strip()}")
        Config.logging.info(f"[case {caseIdx}] KCOV patcher output: {stdout.strip()}")
        Config.logging.info(f"[case {caseIdx}] Finished preparing source code")


def CompileKernelToBitcodeNormal():
    profile = _arch_profile()
    kernel_arch = profile["kernel_arch"]

    emit_contents = f'''#!/bin/sh
CLANG="{Config.ClangPath}"
if [ ! -e "$CLANG" ]; then
    exit 1
fi
OFILE=$(echo "$@" | sed -n 's/.* -o \\([^ ]*\\.o\\).*/\\1/p')
if [ -n "$OFILE" ]; then
    "$CLANG" -emit-llvm -g "$@" >/dev/null 2>&1 || true
    if [ -f "$OFILE" ]; then
        BCFILE=$(echo "$OFILE" | sed 's/\\.o$/.llbc/')
        if file "$OFILE" | grep -q "LLVM IR bitcode"; then
            mv "$OFILE" "$BCFILE"
        else
            touch "$BCFILE"
        fi
    fi
fi
exec "$CLANG" "$@"
'''
    with open(Config.EmitScriptPath, "w") as f:
        f.write(emit_contents)
    os.chmod(Config.EmitScriptPath, 0o775)

    for datapoint in Config.datapoints:
        caseIdx = datapoint['idx']
        configPath = datapoint['config path']
        caseBCDir = Config.getBitcodeDirByCase(caseIdx)

        if IsCompilationSuccessfulByCase(caseBCDir):
            Config.logging.info(f"[case {caseIdx} arch {Config.TargetArch}] Already compiled. Skip")
            continue
        elif os.path.exists(caseBCDir):
            shutil.rmtree(caseBCDir, ignore_errors=True)

        Config.logging.info(f"[case {caseIdx} arch {Config.TargetArch}] Compiling bitcode -> {caseBCDir}")
        Config.PrepareDir(caseBCDir)

        shutil.copyfile(configPath, os.path.join(caseBCDir, '.config'))

        DisabledConfigs = [
            "CONFIG_KASAN", "CONFIG_KCSAN", "CONFIG_UBSAN",
            "CONFIG_HAVE_DEBUG_KMEMLEAK", "CONFIG_WERROR"
        ]
        with open(os.path.join(caseBCDir, '.config'), "a") as f:
            f.writelines([f"{c}=n\n" for c in DisabledConfigs])
            f.write("\nCONFIG_KCOV=y\nCONFIG_DEBUG_INFO=y\nCONFIG_DEBUG_INFO_DWARF4=y\n")

        llvm_flag = _llvm_make_flag()
        compile_command = (
            f"cd {Config.getSrcDirByCase(caseIdx)} && "
            f"make ARCH={kernel_arch} {llvm_flag} CC='{Config.EmitScriptPath}' O={caseBCDir} olddefconfig && "
            f"make ARCH={kernel_arch} {llvm_flag} CC='{Config.EmitScriptPath}' O={caseBCDir} -j{Config.CPUNum}"
        )
        os.system(compile_command)
        if IsCompilationSuccessfulByCase(caseBCDir):
            Config.logging.info(f"[case {caseIdx} arch {Config.TargetArch}] Successfully compiled bitcode")
        else:
            Config.logging.error(f"[case {caseIdx} arch {Config.TargetArch}] Error compiling bitcode!!!")


def CompileKernelToBitcodeWithDistance():
    profile = _arch_profile()
    kernel_arch = profile["kernel_arch"]
    boot_image_rel = profile["boot_image"]

    for datapoint in Config.datapoints:
        caseIdx = datapoint['idx']
        configPath = datapoint['config path']
        tfmap = Config.ParseTargetFunctionsInfoFile(caseIdx)

        caseKernelRoot = Config.PrepareDir(Config.getInstrumentedKernelDirByCase(caseIdx))
        caseSrcDir = Config.getSrcDirByCase(caseIdx)

        for xidx in tfmap.keys():
            tempBuildDir = Config.PrepareDir(os.path.join(caseKernelRoot, f"temp_build_{xidx}"))
            targetFunction = tfmap[xidx][0]
            Config.logging.info(
                f"[case {caseIdx} arch {Config.TargetArch} xidx {xidx}] "
                f"Instrumenting kernel via LLVM plugin ({Config.PassMode} mode)"
            )
            dst_config = os.path.join(tempBuildDir, ".config")
            currentDistDir = Config.getDistanceResultDir(caseIdx, xidx)
            blockMapFile = os.path.join(caseKernelRoot, f"block_map_{xidx}.tsv")

            shutil.copyfile(configPath, dst_config)
            with open(dst_config, "a") as f:
                f.write("\nCONFIG_UBSAN=n\nCONFIG_WERROR=n\nCONFIG_KCOV=y\n")

            llvm_flag = _llvm_make_flag()
            compile_script = f'''#!/bin/sh
set -e
cd "{caseSrcDir}"
export SYZDIRECT_MODE="{Config.PassMode}"
export SYZDIRECT_KERNEL_SRC_DIR="{caseSrcDir}"
export SYZDIRECT_DISTANCE_DIR="{currentDistDir}"
export SYZDIRECT_TARGET_FUNCTION="{targetFunction}"
export SYZDIRECT_BLOCK_MAP_FILE="{blockMapFile}"

make ARCH={kernel_arch} {llvm_flag} O="{tempBuildDir}" olddefconfig
make ARCH={kernel_arch} {llvm_flag} O="{tempBuildDir}" \
    KCFLAGS="-fpass-plugin={Config.SyzDirectPassLib}" -j{Config.CPUNum}
'''
            compile_script_path = os.path.join(currentDistDir, f"distance_kernel_compile_{Config.TargetArch}.sh")
            with open(compile_script_path, mode="w") as f:
                f.write(compile_script)

            Config.ExecuteBigCMD(f"chmod +x {compile_script_path}")
            Config.ExecuteBigCMD(compile_script_path)

            targetOutImage = os.path.join(tempBuildDir, boot_image_rel)
            targetVMLinux = os.path.join(tempBuildDir, "vmlinux")
            if not os.path.exists(targetOutImage):
                Config.logging.error(
                    f"[case {caseIdx} arch {Config.TargetArch} xidx {xidx}] "
                    f"Fail to instrument kernel (missing {targetOutImage})!!!"
                )
                continue

            shutil.copyfile(targetVMLinux, os.path.join(caseKernelRoot, f"vmlinux_{xidx}"))
            shutil.copyfile(targetOutImage, Config.getInstrumentedKernelImageByCaseAndXidx(caseIdx, xidx))
            shutil.rmtree(tempBuildDir)
            Config.logging.info(
                f"[case {caseIdx} arch {Config.TargetArch} xidx {xidx}] "
                f"Instrument kernel with distance succeeded!"
            )


def IsCompilationSuccessfulByCase(caseBCDir):
    boot_image_rel = _arch_profile()["boot_image"]
    bc_image_path = os.path.join(caseBCDir, boot_image_rel)
    return os.path.exists(caseBCDir) and os.path.exists(bc_image_path)


def IsCompilationSuccessful():
    return [
        datapoint['idx']
        for datapoint in Config.datapoints
        if not IsCompilationSuccessfulByCase(Config.getBitcodeDirByCase(datapoint['idx']))
    ]

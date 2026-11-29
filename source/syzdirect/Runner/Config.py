import argparse
from enum import Enum
import logging
import os
import shutil
import subprocess
import json
import pandas as pd

### Architecture profiles (supports x86_64, arm64, riscv64)
ARCH_PROFILES = {
    "x86_64": {
        "kernel_arch": "x86_64",
        "boot_image": "arch/x86/boot/bzImage",
        "syz_arch": "amd64",
        "image_prefix": "bzImage",
    },
    "arm64": {
        "kernel_arch": "arm64",
        "boot_image": "arch/arm64/boot/Image",
        "syz_arch": "arm64",
        "image_prefix": "Image_arm64",
    },
    "riscv64": {
        "kernel_arch": "riscv",
        "boot_image": "arch/riscv/boot/Image",
        "syz_arch": "riscv64",
        "image_prefix": "Image_riscv64",
    },
}

### global definition
class Actions(Enum):
    PREPARE_SRC = "prepare_for_manual_instrument"
    COMPILE_BITCODE = "prepare_kernel_bitcode"
    ANALYZE_KERNEL = "analyze_kernel_syscall"
    ANALYZE_TARGET_POINT = "extract_syscall_entry"
    INSTRUMENT_DISTANCE = "instrument_kernel_with_distance"
    FUZZ = "fuzz"


### Logging
logging.basicConfig(
    level=logging.INFO,
    filemode="a",
    format="%(asctime)s - %(levelname)s: %(message)s"
)


def _detect_tool(candidates, env_var=None):
    if env_var and os.environ.get(env_var):
        return os.environ[env_var]
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    return candidates[0]


#### helper functions
def Check(func, fail_str):
    fail_cases = func()
    assert len(fail_cases) == 0, f"{fail_str}\n Fail cases: {','.join(str(x) for x in fail_cases)}"


def LoadDatapoints():
    res = pd.read_excel(DatasetFile)
    header = res.columns
    global datapoints
    datapoints = [dict(zip(header, i)) for i in res.values]
    logging.info(f"{len(datapoints)} data points loaded from {DatasetFile}.")
    for datapoint in datapoints:
        if pd.isna(datapoint['config path']):
            logging.debug(f"{datapoint['idx']} Using default bigconfig path")
            datapoint['config path'] = BigConfigPath
        if pd.isna(datapoint['recommend syscall']):
            datapoint['recommend syscall'] = []
        else:
            datapoint['recommend syscall'] = datapoint['recommend syscall'].split(',')
        assert os.path.exists(datapoint['config path']), f"Config not found: {datapoint['config path']}"
    logging.debug(res)


def ExecuteCMD(cmd):
    logging.debug(f"Executing: {cmd}")
    p = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = p.communicate()
    return out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")


def ExecuteBigCMD(cmd):
    logging.debug(f"Executing big: {cmd}")
    return os.system(cmd)


def PrepareDir(*dirname):
    if len(dirname) > 1:
        dirname = os.path.join(*dirname)
    else:
        dirname = dirname[0]
    os.makedirs(dirname, exist_ok=True)
    return dirname


def PrepareTempFile(*filename):
    if len(filename) > 1:
        filename = os.path.join(*filename)
    else:
        filename = filename[0]
    if os.path.exists(filename):
        os.remove(filename)
    return filename


def LoadJson(fn):
    with open(fn, "r") as fp:
        return json.load(fp)


### Path variables
def PreparePathVariables(selected_actions=None):
    global KcovPatchPath, KcovPatcherScript, LLVMConfigPath, ClangPath, ClangXXPath
    global SyzDirectPassDir, SyzDirectPassLib, BigConfigPath, TemplateConfigPath
    global FuzzerDir, FuzzerBinDir, SyzManagerPath, SyzTRMapPath, SyzFeaturePath

    ResourceRoot = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    KcovPatchPath = os.path.join(ResourceRoot, "kcov.diff")
    KcovPatcherScript = os.path.join(ResourceRoot, "patches", "apply_kcov_patch.py")

    # Prefer system LLVM 19 / 18 over legacy custom llvm-project-new
    LLVMConfigPath = LLVMConfigArg or _detect_tool(
        ["llvm-config-19", "llvm-config-18", "llvm-config"], env_var="LLVM_CONFIG"
    )
    ClangPath = _detect_tool(["clang-19", "clang-18", "clang"], env_var="CC")
    ClangXXPath = _detect_tool(["clang++-19", "clang++-18", "clang++"], env_var="CXX")

    SyzDirectPassDir = os.path.join(ResourceRoot, "syzdirect_llvm_pass")
    SyzDirectPassLib = os.path.join(SyzDirectPassDir, "build", "libSyzDirectPass.so")

    BigConfigPath = os.path.join(ResourceRoot, "bigconfig")
    TemplateConfigPath = os.path.join(ResourceRoot, "template_config")

    # Prefer modern upstream Syzkaller checkout if bootstrapped, else fallback
    upstream_syz = os.path.join(ResourceRoot, "syzkaller_upstream")
    if SyzkallerDirArg:
        FuzzerDir = os.path.abspath(SyzkallerDirArg)
    elif os.path.exists(upstream_syz):
        FuzzerDir = upstream_syz
    else:
        FuzzerDir = os.path.join(ResourceRoot, "syzdirect_fuzzer")

    FuzzerBinDir = os.path.join(FuzzerDir, "bin")
    SyzManagerPath = os.path.join(FuzzerBinDir, "syz-manager")
    if os.path.exists(os.path.join(FuzzerBinDir, "syz-direct-trmap")):
        SyzTRMapPath = os.path.join(FuzzerBinDir, "syz-direct-trmap")
    else:
        SyzTRMapPath = os.path.join(FuzzerBinDir, "direct")
    SyzFeaturePath = os.path.join(FuzzerBinDir, "syz-features")

    ###################### working directory ######################
    global WorkdirPrefix
    WorkdirPrefix = os.path.abspath(PrepareDir(WorkdirPrefix))

    ### source code
    global SrcDirRoot, getSrcDirByCase
    SrcDirRoot = PrepareDir(WorkdirPrefix, "srcs")
    getSrcDirByCase = lambda caseIdx: os.path.join(SrcDirRoot, f"case_{caseIdx}")

    ### bitcode (namespaced by arch when non-x86_64 or multi-arch)
    global BitcodeDirRoot, getBitcodeDirByCase
    BitcodeDirRoot = PrepareDir(WorkdirPrefix, "bcs")
    getBitcodeDirByCase = lambda caseIdx: os.path.join(BitcodeDirRoot, f"case_{caseIdx}_{TargetArch}")

    ### function model result
    global FunctionModelDirRoot, FunctionModelBinary, InterfaceDirRoot
    global getInterfaceDirByCase, getKernelSignatureByCase, getFinalInterfaceParingResultByCase
    FunctionModelDirRoot = os.path.join(ResourceRoot, "syzdirect_function_model")
    FunctionModelBinary = os.path.join(FunctionModelDirRoot, "build/lib/interface_generator")
    InterfaceDirRoot = PrepareDir(WorkdirPrefix, "interfaces")
    getInterfaceDirByCase = lambda caseIdx: os.path.join(InterfaceDirRoot, f"case_{caseIdx}_{TargetArch}")
    getKernelSignatureByCase = lambda caseIdx: os.path.join(getInterfaceDirByCase(caseIdx), "kernel_signature_full")
    getFinalInterfaceParingResultByCase = lambda caseIdx: os.path.join(getInterfaceDirByCase(caseIdx), "kernelCode2syscall.json")

    ### analyzing target point and calculate distance
    global TargetPointAnalysisDirRoot, TargetPointAnalysisBinary
    global getTargetPointAnalysisResultDirByCase, getTargetPointAnalysisMidResult
    global getTargetPointAnalysisDuplicateReport, getMultiPointsSpecificFile
    global getDistanceResultDir, getTargetFunctionInfoFile

    TargetPointAnalysisDirRoot = os.path.join(ResourceRoot, "syzdirect_kernel_analysis")
    TargetPointAnalysisBinary = os.path.join(TargetPointAnalysisDirRoot, "build/lib/target_analyzer")
    TargetPointAnalysisResultDirRoot = PrepareDir(WorkdirPrefix, "tpa")
    getTargetPointAnalysisResultDirByCase = lambda caseIdx: os.path.join(TargetPointAnalysisResultDirRoot, f"case_{caseIdx}_{TargetArch}")
    getTargetPointAnalysisMidResult = lambda caseIdx: os.path.join(getTargetPointAnalysisResultDirByCase(caseIdx), "CompactOutput.json")
    getTargetPointAnalysisDuplicateReport = lambda caseIdx: os.path.join(getTargetPointAnalysisResultDirByCase(caseIdx), "duplicate_points.txt")
    getTargetFunctionInfoFile = lambda caseIdx: os.path.join(getTargetPointAnalysisResultDirByCase(caseIdx), "target_functions_info.txt")
    getDistanceResultDir = lambda caseIdx, xIdx: os.path.join(getTargetPointAnalysisResultDirByCase(caseIdx), f"distance_xidx{xIdx}")
    getMultiPointsSpecificFile = lambda caseIdx: os.path.join(WorkdirPrefix, "multi-pts", f"case_{caseIdx}.txt")

    ### post-processing
    global getConstOutDirPathByCase, getConstOutFilePathByCaseAndXidx
    global getFuzzInpDirPathByCase, getFuzzInpDirPathByCaseAndXidx
    ConstOutWorkingDirRoot = PrepareDir(WorkdirPrefix, "consts")
    getConstOutDirPathByCase = lambda caseIdx: os.path.join(ConstOutWorkingDirRoot, f"case_{caseIdx}_{TargetArch}")
    getConstOutFilePathByCaseAndXidx = lambda caseIdx, xIdx: os.path.join(getConstOutDirPathByCase(caseIdx), f"xidx_{xIdx}.json")

    FuzzInpWorkingDirRoot = PrepareDir(WorkdirPrefix, "fuzzinps")
    getFuzzInpDirPathByCase = lambda caseIdx: os.path.join(FuzzInpWorkingDirRoot, f"case_{caseIdx}_{TargetArch}")
    getFuzzInpDirPathByCaseAndXidx = lambda caseIdx, xIdx: os.path.join(getFuzzInpDirPathByCase(caseIdx), f"inp_{xIdx}.json")

    ### temp file
    global TRMapPath, SyzkallerSignaturePath, EmitScriptPath
    EmitScriptPath = PrepareTempFile(WorkdirPrefix, f"emit-llvm-{TargetArch}.sh")
    SyzkallerSignaturePath = PrepareTempFile(WorkdirPrefix, f"syzkaller_signature_{TargetArch}.txt")
    TRMapPath = PrepareTempFile(WorkdirPrefix, "target2relate2.json")

    ### fuzz
    global getFuzzResultDirByCase, getFuzzResultDirByCaseAndXidx, getCustomizedSyzByCaseAndXidx
    FuzzingResultDirRoot = PrepareDir(WorkdirPrefix, "fuzzres")
    getFuzzResultDirByCase = lambda caseIdx: os.path.join(FuzzingResultDirRoot, f"case_{caseIdx}_{TargetArch}")
    getFuzzResultDirByCaseAndXidx = lambda caseIdx, xIdx: os.path.join(getFuzzResultDirByCase(caseIdx), f"xidx_{xIdx}")
    getCustomizedSyzByCaseAndXidx = lambda caseIdx, xIdx: os.path.join(getFuzzResultDirByCaseAndXidx(caseIdx, xIdx), "syzkaller")

    ### instrument with distance
    global getInstrumentedKernelImageByCaseAndXidx, getInstrumentedKernelDirByCase
    InstrumentedKernelDirRoot = PrepareDir(WorkdirPrefix, "kwithdist")
    getInstrumentedKernelDirByCase = lambda caseIdx: os.path.join(InstrumentedKernelDirRoot, f"case_{caseIdx}_{TargetArch}")
    img_prefix = ARCH_PROFILES[TargetArch]["image_prefix"]
    getInstrumentedKernelImageByCaseAndXidx = lambda caseIdx, xidx: os.path.join(
        getInstrumentedKernelDirByCase(caseIdx), f"{img_prefix}_{xidx}"
    )

    ############### SET BY USER (via env vars or here; checked only when running fuzz)
    global CleanImageTemplatePath, KeyPath
    CleanImageTemplatePath = os.environ.get("SYZDIRECT_IMAGE", "")
    KeyPath = os.environ.get("SYZDIRECT_SSH_KEY", "")
    if selected_actions and Actions.FUZZ in selected_actions:
        assert os.path.exists(CleanImageTemplatePath), "Please set SYZDIRECT_IMAGE env var to clean rootfs image path"
        assert os.path.exists(KeyPath), "Please set SYZDIRECT_SSH_KEY env var to SSH key path"


def ParseTargetFunctionsInfoFile(caseIdx):
    tfmap = {}
    with open(getTargetFunctionInfoFile(caseIdx)) as f:
        for row in f.readlines():
            row = row.strip().split(" ")
            if len(row) >= 3:
                xidx = row[0]
                target_function = row[1]
                target_function_path = row[2]
                tfmap[xidx] = (target_function, target_function_path)
    return tfmap


#### arg parser
def PrepareArgParser():
    global WorkdirPrefix, DatasetFile, LinuxSrcTemplate, CPUNum, FuzzRounds, FuzzUptime
    global TargetArch, LLVMConfigArg, SyzkallerDirArg, PassMode
    logging.debug("Start preparing arg parser")
    parser = argparse.ArgumentParser(description='Runner script for SyzDirect / SyzXArch (LLVM 18/19 + Linux mainline).')
    parser.add_argument('actions', type=Actions, nargs='+', metavar="/".join([a.value for a in Actions]), help='actions to execute')
    parser.add_argument('-WorkdirPrefix', default='./workdir', help='working directory root, default ./workdir', required=False)
    parser.add_argument('-dataset', type=str, default="dataset.xlsx", help='input dataset excel path', dest="dataset_file")
    parser.add_argument('-j', type=int, default=os.cpu_count() or 4, help="core num to use during compilation")
    parser.add_argument('-fuzz-rounds', type=int, default=1, help="run rounds for every case", dest="run_rounds")
    parser.add_argument('-uptime', type=int, default=24, help="fuzzing timeout(hours) for every case, default 24")
    parser.add_argument('-linux-repo-template', dest="linux_template", default="linux", type=str, help="local linux git repo template", required=False)
    parser.add_argument('-arch', type=str, default="x86_64", choices=list(ARCH_PROFILES.keys()), help="target architecture (x86_64/arm64/riscv64)")
    parser.add_argument('-llvm-config', dest="llvm_config", default="", type=str, help="explicit llvm-config path (e.g. llvm-config-19)")
    parser.add_argument('-syzkaller-dir', dest="syzkaller_dir", default="", type=str, help="path to upstream/customized syzkaller checkout")
    parser.add_argument('-pass-mode', dest="pass_mode", default="distance", choices=["distance", "blockid"], help="LLVM pass instrumentation mode")

    arg = parser.parse_args()
    DatasetFile = arg.dataset_file
    assert os.path.exists(DatasetFile) and os.path.splitext(DatasetFile)[1] == ".xlsx", \
        "dataset file not exists or does not end with .xlsx"
    WorkdirPrefix = arg.WorkdirPrefix
    TargetArch = arg.arch
    LLVMConfigArg = arg.llvm_config
    SyzkallerDirArg = arg.syzkaller_dir
    PassMode = arg.pass_mode
    CPUNum = arg.j
    FuzzRounds = arg.run_rounds
    FuzzUptime = arg.uptime

    PreparePathVariables(selected_actions=arg.actions)

    LinuxSrcTemplate = arg.linux_template
    if os.path.exists(LinuxSrcTemplate):
        remotecmd = f"cd {LinuxSrcTemplate} && git remote -v"
        res = ExecuteCMD(remotecmd)[0]
        if "linux" not in res:
            logging.warning(f"Template repo {LinuxSrcTemplate} remote does not mention 'linux': {res}")
    else:
        LinuxSrcTemplate = None

    return arg.actions


def PrepareBinary():
    env_prefix = f"LLVM_CONFIG={LLVMConfigPath} CC={ClangPath} CXX={ClangXXPath}"

    ### 1. Out-of-tree LLVM Pass Plugin (replaces full llvm-project-new build!)
    logging.info("Building out-of-tree SyzDirect LLVM Pass plugin")
    if ExecuteBigCMD(f"cd {SyzDirectPassDir} && {env_prefix} make") != 0:
        raise RuntimeError("Failed to build SyzDirectPass LLVM plugin")
    assert os.path.exists(SyzDirectPassLib), f"Missing {SyzDirectPassLib}"

    ### 2. function_model
    logging.info("Building tool for function modeling (LLVM 18/19)")
    if ExecuteBigCMD(f"cd {FunctionModelDirRoot} && {env_prefix} make") != 0:
        raise RuntimeError("Failed to build function modeling tool")
    assert os.path.exists(FunctionModelBinary), f"Missing {FunctionModelBinary}"

    ### 3. kernel_analysis
    logging.info("Building tool for entry extract and distance calculation (LLVM 18/19)")
    if ExecuteBigCMD(f"cd {TargetPointAnalysisDirRoot} && {env_prefix} make") != 0:
        raise RuntimeError("Failed to build target_analyzer")
    assert os.path.exists(TargetPointAnalysisBinary), f"Missing {TargetPointAnalysisBinary}"

    ### 4. Fuzzer check
    if not os.path.exists(FuzzerBinDir):
        logging.warning(
            f"Fuzzer bin dir {FuzzerBinDir} not found. "
            "Run source/syzdirect/syzkaller_port/scripts/setup_upstream_syzkaller.sh first."
        )


def Prepare():
    actions = PrepareArgParser()
    LoadDatapoints()
    PrepareBinary()
    return actions

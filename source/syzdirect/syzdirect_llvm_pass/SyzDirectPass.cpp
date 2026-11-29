// SyzDirect / SyzXArch Out-of-Tree LLVM Pass Plugin (LLVM 17 / 18 / 19 / 20+)
//
// Replaces the forked llvm-project-new SanitizerCoverage modification with a
// lightweight PassPlugin loaded into stock Clang via:
//   -fsanitize-coverage=trace-pc -fpass-plugin=/path/to/libSyzDirectPass.so
//
// Configuration via environment variables (compatible with Linux Kbuild KCFLAGS):
//   SYZDIRECT_KERNEL_SRC_DIR  : Root path of the Linux kernel source tree
//   SYZDIRECT_DISTANCE_DIR    : Directory containing *.dist files from target_analyzer
//   SYZDIRECT_TARGET_FUNCTION : Optional target function name (forces full BB instrumentation)
//   SYZDIRECT_MODE            : "distance" (default) | "blockid" (multi-target single image)
//   SYZDIRECT_BLOCK_MAP_FILE  : Optional output TSV path for blockid mode
//
// Why we rewrite `__sanitizer_cov_trace_pc()` -> `__sanitizer_cov_trace_pc_dist(u32)`
// (or `__sanitizer_cov_trace_pc_id(u32)`) instead of changing the signature of
// `__sanitizer_cov_trace_pc`:
//   Any translation unit built without this plugin still calls the standard
//   0-arg `__sanitizer_cov_trace_pc(void)` safely with zero ABI mismatch across
//   x86_64, arm64, and riscv64.

#include "llvm/Config/llvm-config.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

using namespace llvm;

namespace {

constexpr uint32_t kInvalidDist = 0xFFFFFFFFu;
constexpr const char *kSanCovTracePCName = "__sanitizer_cov_trace_pc";
constexpr const char *kSanCovTracePCDistName = "__sanitizer_cov_trace_pc_dist";
constexpr const char *kSanCovTracePCIdName = "__sanitizer_cov_trace_pc_id";

std::string trimWhitespace(const std::string &S) {
  size_t Start = S.find_first_not_of(" \t\r\n");
  if (Start == std::string::npos)
    return "";
  size_t End = S.find_last_not_of(" \t\r\n");
  return S.substr(Start, End - Start + 1);
}

std::string getEnvOrEmpty(const char *Name) {
  const char *Val = std::getenv(Name);
  return Val ? std::string(Val) : std::string();
}

// Deterministic 32-bit non-zero FNV-1a hash for multi-target block IDs.
uint32_t computeBlockId(const std::string &RelPathSig,
                        const std::string &FuncName, unsigned BBIdx) {
  uint32_t Hash = 2166136261u;
  auto Mix = [&](const char *Data, size_t Len) {
    for (size_t I = 0; I < Len; ++I) {
      Hash ^= static_cast<uint8_t>(Data[I]);
      Hash *= 16777619u;
    }
  };
  Mix(RelPathSig.data(), RelPathSig.size());
  char Sep = ':';
  Mix(&Sep, 1);
  Mix(FuncName.data(), FuncName.size());
  Mix(&Sep, 1);
  std::string IdxStr = std::to_string(BBIdx);
  Mix(IdxStr.data(), IdxStr.size());
  return Hash == 0 ? 1u : Hash;
}

std::string normalizeModuleRelPathSig(StringRef ModuleSrcPath,
                                      StringRef KernelSrcDir) {
  std::string NormModule = ModuleSrcPath.str();
  std::string NormKernel = KernelSrcDir.str();
  for (char &C : NormModule)
    if (C == '\\')
      C = '/';
  for (char &C : NormKernel)
    if (C == '\\')
      C = '/';

  StringRef Rel = NormModule;
  if (!NormKernel.empty() && Rel.starts_with(NormKernel)) {
    Rel = Rel.substr(NormKernel.size());
    while (Rel.starts_with("/"))
      Rel = Rel.substr(1);
  }
  while (Rel.starts_with("./"))
    Rel = Rel.substr(2);

  auto SplitDot = Rel.rsplit('.');
  std::string Base =
      (SplitDot.first == Rel && SplitDot.second.empty()) ? Rel.str()
                                                         : SplitDot.first.str();
  for (char &C : Base) {
    if (C == '/')
      C = '-';
  }
  return Base;
}

using FuncDistMap = std::map<unsigned, uint32_t>;
using ModuleDistMap = std::map<std::string, FuncDistMap>;

bool loadModuleDistanceFile(const std::string &DistanceDir,
                            const std::string &RelPathSig,
                            ModuleDistMap &OutMap) {
  if (DistanceDir.empty() || RelPathSig.empty())
    return false;

  std::string FilePath = DistanceDir;
  if (!FilePath.empty() && FilePath.back() != '/' && FilePath.back() != '\\')
    FilePath.push_back('/');
  FilePath += RelPathSig + ".dist";

  std::ifstream In(FilePath);
  if (!In.is_open())
    return false;

  std::string Line;
  while (std::getline(In, Line)) {
    Line = trimWhitespace(Line);
    if (Line.empty())
      continue;
    std::istringstream ISS(Line);
    std::string FuncName;
    unsigned BBIdx = 0;
    uint32_t Dist = kInvalidDist;
    if (!(ISS >> FuncName >> BBIdx >> Dist))
      continue;
    OutMap[FuncName][BBIdx] = Dist;
  }
  return true;
}

void appendBlockMapEntries(const std::string &MapFilePath,
                           const std::vector<std::string> &Lines) {
  if (MapFilePath.empty() || Lines.empty())
    return;

#if defined(__unix__) || defined(__APPLE__)
  int FD = ::open(MapFilePath.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (FD < 0)
    return;
  if (::flock(FD, LOCK_EX) == 0) {
    std::string Buf;
    for (const auto &L : Lines) {
      Buf += L;
      Buf.push_back('\n');
    }
    size_t Off = 0;
    while (Off < Buf.size()) {
      ssize_t Written = ::write(FD, Buf.data() + Off, Buf.size() - Off);
      if (Written <= 0)
        break;
      Off += static_cast<size_t>(Written);
    }
    ::flock(FD, LOCK_UN);
  }
  ::close(FD);
#else
  std::ofstream Out(MapFilePath, std::ios::app);
  for (const auto &L : Lines)
    Out << L << "\n";
#endif
}

bool shouldSkipFunction(const Function &F) {
  if (F.empty())
    return true;
  if (F.getLinkage() == GlobalValue::AvailableExternallyLinkage)
    return true;
  if (F.hasFnAttribute(Attribute::NoSanitizeCoverage))
    return true;
  StringRef Name = F.getName();
  if (Name.starts_with("__sanitizer_") || Name.starts_with("kcov_"))
    return true;
  if (Name.contains(".module_ctor"))
    return true;
  if (isa<UnreachableInst>(F.getEntryBlock().getTerminator()))
    return true;
  return false;
}

class SyzDirectDistancePass : public PassInfoMixin<SyzDirectDistancePass> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MAM) {
    std::string Mode = getEnvOrEmpty("SYZDIRECT_MODE");
    if (Mode.empty())
      Mode = "distance";

    std::string KernelSrcDir = getEnvOrEmpty("SYZDIRECT_KERNEL_SRC_DIR");
    std::string DistanceDir = getEnvOrEmpty("SYZDIRECT_DISTANCE_DIR");
    std::string TargetFunction = getEnvOrEmpty("SYZDIRECT_TARGET_FUNCTION");
    std::string BlockMapFile = getEnvOrEmpty("SYZDIRECT_BLOCK_MAP_FILE");

    // If neither distance dir nor blockid mode is configured, act as a no-op so
    // the plugin can remain safely loaded during auxiliary/host compilations.
    if (Mode == "distance" && DistanceDir.empty() && TargetFunction.empty())
      return PreservedAnalyses::all();

    bool IsBlockIdMode = (Mode == "blockid");
    std::string RelPathSig =
        normalizeModuleRelPathSig(M.getSourceFileName(), KernelSrcDir);

    ModuleDistMap DistMap;
    if (!IsBlockIdMode)
      loadModuleDistanceFile(DistanceDir, RelPathSig, DistMap);

    LLVMContext &Ctx = M.getContext();
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);

    FunctionCallee TraceHook = M.getOrInsertFunction(
        IsBlockIdMode ? kSanCovTracePCIdName : kSanCovTracePCDistName, VoidTy,
        Int32Ty);

    bool Modified = false;
    std::vector<std::string> BlockMapLines;

    for (Function &F : M) {
      if (shouldSkipFunction(F))
        continue;

      std::string FuncName = F.getName().str();
      bool IsTargetFunc =
          (!TargetFunction.empty() && FuncName == TargetFunction);

      const FuncDistMap *FuncDists = nullptr;
      if (!IsBlockIdMode) {
        auto It = DistMap.find(FuncName);
        if (It != DistMap.end())
          FuncDists = &It->second;
      }

      unsigned BBIdx = 0;
      for (BasicBlock &BB : F) {
        uint32_t HookArg = kInvalidDist;
        if (IsBlockIdMode) {
          HookArg = computeBlockId(RelPathSig, FuncName, BBIdx);
        } else if (FuncDists) {
          auto DIt = FuncDists->find(BBIdx);
          if (DIt != FuncDists->end())
            HookArg = DIt->second;
        }

        // Collect existing __sanitizer_cov_trace_pc() calls in this basic block.
        SmallVector<CallInst *, 2> TracePCCalls;
        for (Instruction &Inst : BB) {
          if (auto *CI = dyn_cast<CallInst>(&Inst)) {
            if (Function *Callee = CI->getCalledFunction()) {
              if (Callee->getName() == kSanCovTracePCName &&
                  CI->arg_size() == 0) {
                TracePCCalls.push_back(CI);
              }
            }
          }
        }

        bool RewroteBlock = false;
        for (CallInst *CI : TracePCCalls) {
          IRBuilder<> IRB(CI);
          IRB.SetCurrentDebugLocation(CI->getDebugLoc());
          CallInst *NewCI =
              IRB.CreateCall(TraceHook, {ConstantInt::get(Int32Ty, HookArg)});
          NewCI->setCannotMerge();
          CI->eraseFromParent();
          Modified = true;
          RewroteBlock = true;
        }

        // Match original SyzDirect: in the target function, ensure every
        // reachable block reports distance even if SanitizerCoverage pruned it.
        if (!RewroteBlock && IsTargetFunc && !IsBlockIdMode &&
            HookArg != kInvalidDist) {
          auto IP = BB.getFirstInsertionPt();
          if (IP != BB.end() && !isa<UnreachableInst>(&*IP)) {
            IRBuilder<> IRB(&*IP);
            DebugLoc DL = IP->getDebugLoc();
            if (!DL) {
              if (DISubprogram *SP = F.getSubprogram())
                DL = DILocation::get(SP->getContext(), 0, 0, SP);
            }
            IRB.SetCurrentDebugLocation(DL);
            CallInst *NewCI =
                IRB.CreateCall(TraceHook, {ConstantInt::get(Int32Ty, HookArg)});
            NewCI->setCannotMerge();
            Modified = true;
            RewroteBlock = true;
          }
        }

        if (IsBlockIdMode && RewroteBlock && !BlockMapFile.empty()) {
          BlockMapLines.push_back(std::to_string(HookArg) + "\t" + RelPathSig +
                                  "\t" + FuncName + "\t" +
                                  std::to_string(BBIdx));
        }

        ++BBIdx;
      }
    }

    if (!BlockMapLines.empty())
      appendBlockMapEntries(BlockMapFile, BlockMapLines);

    return Modified ? PreservedAnalyses::none() : PreservedAnalyses::all();
  }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo() {
  return {
      LLVM_PLUGIN_API_VERSION, "SyzDirectPass", "v2.0",
      [](PassBuilder &PB) {
#if LLVM_VERSION_MAJOR >= 19
        PB.registerOptimizerLastEPCallback(
            [](ModulePassManager &MPM, OptimizationLevel Level,
               ThinOrFullLTOPhase Phase) {
              (void)Level;
              (void)Phase;
              MPM.addPass(SyzDirectDistancePass());
            });
#else
        PB.registerOptimizerLastEPCallback(
            [](ModulePassManager &MPM, OptimizationLevel Level) {
              (void)Level;
              MPM.addPass(SyzDirectDistancePass());
            });
#endif
        PB.registerPipelineParsingCallback(
            [](StringRef Name, ModulePassManager &MPM,
               ArrayRef<PassBuilder::PipelineElement>) {
              if (Name == "syzdirect-distance") {
                MPM.addPass(SyzDirectDistancePass());
                return true;
              }
              return false;
            });
      }};
}

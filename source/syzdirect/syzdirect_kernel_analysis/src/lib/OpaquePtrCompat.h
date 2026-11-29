#ifndef SYZDIRECT_OPAQUE_PTR_COMPAT_H
#define SYZDIRECT_OPAQUE_PTR_COMPAT_H

#include "llvm/BinaryFormat/Dwarf.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Operator.h"
#include "llvm/IR/Type.h"
#include "llvm/IR/Value.h"

#include <string>

namespace syzdirect {

// Unwrap pointer casts (works for both typed-pointer BitCastOperator and opaque ptr).
inline const llvm::GlobalVariable *stripToGlobalVar(const llvm::Value *V) {
  if (!V)
    return nullptr;
  return llvm::dyn_cast<llvm::GlobalVariable>(V->stripPointerCasts());
}

inline llvm::GlobalVariable *stripToGlobalVar(llvm::Value *V) {
  if (!V)
    return nullptr;
  return llvm::dyn_cast<llvm::GlobalVariable>(V->stripPointerCasts());
}

// Best-effort pointee LLVM Type inference under LLVM 17+ opaque pointers.
inline llvm::Type *inferPointeeType(const llvm::Value *V) {
  if (!V || !V->getType()->isPointerTy())
    return nullptr;

  const llvm::Value *Stripped = V->stripPointerCasts();

  if (const auto *GV = llvm::dyn_cast<llvm::GlobalValue>(Stripped))
    return GV->getValueType();

  if (const auto *AI = llvm::dyn_cast<llvm::AllocaInst>(Stripped))
    return AI->getAllocatedType();

  if (const auto *GEP = llvm::dyn_cast<llvm::GetElementPtrInst>(Stripped))
    return GEP->getResultElementType();

  if (const auto *GEPOp = llvm::dyn_cast<llvm::GEPOperator>(Stripped))
    return GEPOp->getResultElementType();

  // Inspect users: if V is used as the base pointer of a struct/array GEP,
  // GEP->getSourceElementType() reveals V's pointee type directly.
  for (const llvm::User *U : Stripped->users()) {
    if (const auto *GEP = llvm::dyn_cast<llvm::GetElementPtrInst>(U)) {
      if (GEP->getPointerOperand() == Stripped) {
        llvm::Type *SrcTy = GEP->getSourceElementType();
        if (SrcTy && (SrcTy->isStructTy() || SrcTy->isArrayTy()))
          return SrcTy;
      }
    }
  }

  return nullptr;
}

// Recover C struct name ("struct.<name>") and pointer indirection depth from DWARF DIType.
inline std::string inferStructNameFromDIType(const llvm::DIType *DT,
                                             unsigned &PtrDepth) {
  PtrDepth = 0;
  unsigned Guard = 0;
  while (DT && Guard++ < 16) {
    if (const auto *Derived = llvm::dyn_cast<llvm::DIDerivedType>(DT)) {
      unsigned Tag = Derived->getTag();
      if (Tag == llvm::dwarf::DW_TAG_pointer_type)
        ++PtrDepth;
      DT = Derived->getBaseType();
      continue;
    }
    if (const auto *Comp = llvm::dyn_cast<llvm::DICompositeType>(DT)) {
      if (Comp->getTag() == llvm::dwarf::DW_TAG_structure_type &&
          !Comp->getName().empty()) {
        return "struct." + Comp->getName().str();
      }
      return "";
    }
    break;
  }
  return "";
}

// Infer ("struct.<name>", PtrDepth) for an LLVM Value using IR + DWARF debug info.
inline std::string inferValueStructName(const llvm::Value *V,
                                        unsigned &PtrDepth) {
  PtrDepth = 0;
  if (!V || !V->getType()->isPointerTy())
    return "";

  // 1. Check function argument DWARF signature first (exact pointer depth, e.g. nlattr**).
  if (const auto *Arg = llvm::dyn_cast<llvm::Argument>(V)) {
    if (const llvm::Function *F = Arg->getParent()) {
      if (const llvm::DISubprogram *SP = F->getSubprogram()) {
        if (const llvm::DISubroutineType *SubTy = SP->getType()) {
          auto Types = SubTy->getTypeArray();
          unsigned Idx = Arg->getArgNo() + 1; // index 0 is return type
          if (Idx < Types.size()) {
            std::string Name =
                inferStructNameFromDIType(Types[Idx], PtrDepth);
            if (!Name.empty())
              return Name;
          }
        }
      }
    }
  }

  // 2. If V is a LoadInst loading a pointer from a struct field or array, check
  // whether users index V as a pointer array and dereference elements as a struct.
  if (const auto *LI = llvm::dyn_cast<llvm::LoadInst>(V)) {
    for (const llvm::User *U : LI->users()) {
      if (const auto *GEP = llvm::dyn_cast<llvm::GetElementPtrInst>(U)) {
        if (GEP->getPointerOperand() == LI &&
            GEP->getSourceElementType()->isPointerTy()) {
          for (const llvm::User *GU : GEP->users()) {
            if (const auto *InnerLoad = llvm::dyn_cast<llvm::LoadInst>(GU)) {
              llvm::Type *ElemTy = inferPointeeType(InnerLoad);
              if (ElemTy && ElemTy->isStructTy() &&
                  ElemTy->getStructName().starts_with("struct.")) {
                PtrDepth = 2;
                return ElemTy->getStructName().str();
              }
            }
          }
        }
      }
    }
  }

  // 3. Fall back to single-level IR pointee type inference.
  llvm::Type *PTy = inferPointeeType(V);
  if (PTy && PTy->isStructTy() && !PTy->getStructName().empty()) {
    PtrDepth = 1;
    return PTy->getStructName().str();
  }
  return "";
}

// Check if a GEP into a struct accesses a pointer field whose target type is TargetStructName
// (e.g., struct.inode -> struct.file_operations* or struct.socket -> struct.proto_ops*).
inline bool gepFieldMatchesStructPtr(const llvm::GetElementPtrInst *GEP,
                                     llvm::StringRef TargetStructName) {
  if (!GEP || !GEP->getResultElementType()->isPointerTy())
    return false;

  for (const llvm::User *U : GEP->users()) {
    if (const auto *SI = llvm::dyn_cast<llvm::StoreInst>(U)) {
      if (SI->getPointerOperand() == GEP) {
        const llvm::Value *Val = SI->getValueOperand();
        if (const llvm::GlobalVariable *GV = stripToGlobalVar(Val)) {
          llvm::Type *VTy = GV->getValueType();
          if (VTy && VTy->isStructTy() &&
              VTy->getStructName() == TargetStructName) {
            return true;
          }
        }
        llvm::Type *PTy = inferPointeeType(Val);
        if (PTy && PTy->isStructTy() &&
            PTy->getStructName() == TargetStructName) {
          return true;
        }
      }
    } else if (const auto *LI = llvm::dyn_cast<llvm::LoadInst>(U)) {
      llvm::Type *PTy = inferPointeeType(LI);
      if (PTy && PTy->isStructTy() &&
          PTy->getStructName() == TargetStructName) {
        return true;
      }
    }
  }
  return false;
}

// Check if a GEP indexes a global array of function pointers (e.g., autofs ioctl table).
inline bool gepAccessesFunctionPtrArray(const llvm::GetElementPtrInst *GEP) {
  if (!GEP || !GEP->getResultElementType()->isPointerTy())
    return false;
  const llvm::GlobalVariable *GV = stripToGlobalVar(GEP->getPointerOperand());
  if (!GV || !GV->hasInitializer())
    return false;
  if (const auto *CA = llvm::dyn_cast<llvm::ConstantArray>(GV->getInitializer())) {
    for (unsigned I = 0; I < CA->getNumOperands(); ++I) {
      if (llvm::isa<llvm::Function>(CA->getOperand(I)->stripPointerCasts()))
        return true;
    }
  }
  return false;
}

} // namespace syzdirect

#endif // SYZDIRECT_OPAQUE_PTR_COMPAT_H

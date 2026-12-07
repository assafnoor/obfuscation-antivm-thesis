// spinline.cpp — Split removal (PREREG_3.3 §6.1 SP): inline into the target every function defined in the
// module that the target calls, repeatedly (calls that appear after inlining are inlined too), except the
// target itself, main, and self-recursive functions.  Nothing reads a name except the target's.
// Afterwards the pointer-typed local slots of the target (clang -O0 keeps each pointer parameter in an
// alloca) are promoted to registers, so that a state variable passed by pointer to a split-off function
// is again accessed directly (needed by deflat for Flatten-then-Split).
//   spinline <in.ll> <function> <out.ll>      -> JSON {"inlined": n, "skipped": m}
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Transforms/Utils/Cloning.h"
#include "llvm/Transforms/Utils/PromoteMemToReg.h"
#include "llvm/IR/Dominators.h"
using namespace llvm;

static bool selfRecursive(Function *F) {
  for (BasicBlock &B : *F) for (Instruction &I : B)
    if (auto *CB = dyn_cast<CallBase>(&I)) if (CB->getCalledFunction() == F) return true;
  return false;
}

int main(int argc, char **argv) {
  if (argc != 4) { errs() << "usage: spinline <in.ll> <function> <out.ll>\n"; return 2; }
  LLVMContext Ctx; SMDiagnostic Err;
  auto M = parseIRFile(argv[1], Err, Ctx);
  if (!M) { Err.print("spinline", errs()); return 1; }
  Function *T = M->getFunction(argv[2]);
  if (!T || T->isDeclaration()) { errs() << "function not found\n"; return 1; }
  Function *Main = M->getFunction("main");
  int inlined = 0, skipped = 0;
  for (int round = 0; round < 16; ++round) {
    std::vector<CallBase *> calls;
    for (BasicBlock &B : *T) for (Instruction &I : B)
      if (auto *CB = dyn_cast<CallBase>(&I))
        if (Function *C = CB->getCalledFunction())
          if (!C->isDeclaration() && !C->isIntrinsic() && C != T && C != Main) calls.push_back(CB);
    if (calls.empty()) break;
    bool any = false;
    for (CallBase *CB : calls) {
      Function *C = CB->getCalledFunction();
      if (selfRecursive(C)) { ++skipped; continue; }
      InlineFunctionInfo IFI;
      InlineResult R = InlineFunction(*CB, IFI);
      if (R.isSuccess()) { ++inlined; any = true; } else ++skipped;
    }
    if (!any) break;
  }
  int promoted = 0;
  if (inlined) {
    std::vector<AllocaInst *> As;
    for (Instruction &I : T->getEntryBlock())
      if (auto *A = dyn_cast<AllocaInst>(&I))
        if (A->getAllocatedType()->isPointerTy() && isAllocaPromotable(A)) As.push_back(A);
    if (!As.empty()) { DominatorTree DT(*T); PromoteMemToReg(As, DT); promoted = (int)As.size(); }
  }
  if (verifyFunction(*T, &errs())) { errs() << "spinline: verifier failed\n"; return 1; }
  std::error_code EC; raw_fd_ostream o(argv[3], EC, sys::fs::OF_Text); M->print(o, nullptr);
  outs() << "{\"inlined\":" << inlined << ",\"skipped\":" << skipped << ",\"pointer_slots_promoted\":" << promoted << "}\n";
  return 0;
}

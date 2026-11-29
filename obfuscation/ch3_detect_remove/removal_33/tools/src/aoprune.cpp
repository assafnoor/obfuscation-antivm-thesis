// aoprune.cpp — opaque-predicate removal, method (b) of PREREG_3.3 Т1.4 (static dependence + concrete
// observation). LLVM 18.  Input: SSA IR of the target (after mem2reg).
//
//   aoprune instrument   <in.ll> <function> <out.ll>     -> JSON [{"id": k, "block": b}, ...] on stdout
//   aoprune prune        <in.ll> <function> <decisions.json> <out.ll>     decisions by candidate id
//   aoprune prune-blocks <in.ll> <function> <decisions.json> <out.ll>     decisions by block index:
//        {"<b>": 0|1} — block b (function order) must end in a conditional branch; used to apply decisions
//        found on the SSA copy to the -O0 memory form (mem2reg keeps blocks and their order).
//
// Candidate = conditional branch of the target whose condition does not depend on the function's
// arguments, on memory reached through them, on calls, or on phi nodes: its backward slice ends only in
// constants and in loads from global variables (directly or through GEPs whose indices are themselves in
// the slice).  Such a condition has the same value on every execution of the program for any input of
// the function, given the global state that main establishes before the call.
// instrument: inserts `call void @__ao_log(i32 id, i1 cond)` before each candidate (ids in block order).
// prune: decisions.json = {"<id>": 0|1, ...}; the branch becomes unconditional to the observed successor.
// Nothing reads a name except the target's.
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Operator.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include <map>
#include <set>
#include <vector>
using namespace llvm;

static bool inputIndependent(Value *V, std::set<Value *> &seen, int depth = 0) {
  if (depth > 4000) return false;
  if (!seen.insert(V).second) return true;
  if (isa<Constant>(V) && !isa<GlobalValue>(V)) return true;      // plain constants (incl. constant exprs)
  if (isa<GlobalVariable>(V)) return true;                        // an address, not a value read
  if (isa<Argument>(V) || isa<PHINode>(V) || isa<CallBase>(V) || isa<AllocaInst>(V)) return false;
  auto *I = dyn_cast<Instruction>(V);
  if (!I) return false;
  if (auto *L = dyn_cast<LoadInst>(I)) {
    if (L->isVolatile()) return false;
    Value *P = L->getPointerOperand();
    // the address must be built from a global variable only
    std::set<Value *> s2;
    Value *base = P;
    while (auto *G = dyn_cast<GEPOperator>(base)) {
      for (auto it = G->idx_begin(); it != G->idx_end(); ++it) if (!inputIndependent(it->get(), seen, depth + 1)) return false;
      base = G->getPointerOperand();
    }
    if (isa<GlobalVariable>(base)) return true;
    if (isa<LoadInst>(base)) return inputIndependent(base, seen, depth + 1);   // pointer stored in a global
    return false;
  }
  if (I->mayReadOrWriteMemory()) return false;
  for (Use &U : I->operands()) if (!inputIndependent(U.get(), seen, depth + 1)) return false;
  return true;
}

static std::vector<BranchInst *> candidates(Function &F) {
  std::vector<BranchInst *> out;
  for (BasicBlock &B : F)
    if (auto *Br = dyn_cast<BranchInst>(B.getTerminator()))
      if (Br->isConditional() && !isa<Constant>(Br->getCondition())) {
        std::set<Value *> seen;
        if (inputIndependent(Br->getCondition(), seen)) out.push_back(Br);
      }
  return out;
}

int main(int argc, char **argv) {
  if (argc < 5) { errs() << "usage: aoprune instrument <in.ll> <fn> <out.ll> | prune <in.ll> <fn> <dec.json> <out.ll>\n"; return 2; }
  std::string cmd = argv[1];
  LLVMContext Ctx; SMDiagnostic Err;
  auto M = parseIRFile(argv[2], Err, Ctx);
  if (!M) { Err.print("aoprune", errs()); return 1; }
  Function *F = M->getFunction(argv[3]);
  if (!F || F->isDeclaration()) { errs() << "function not found\n"; return 1; }
  auto C = candidates(*F);
  const char *outPath = nullptr;
  if (cmd == "instrument") {
    outPath = argv[4];
    FunctionCallee Log = M->getOrInsertFunction("__ao_log", Type::getVoidTy(Ctx), Type::getInt32Ty(Ctx), Type::getInt1Ty(Ctx));
    std::map<const BasicBlock *, int64_t> bi; int64_t q = 0;
    for (BasicBlock &BB : *F) bi[&BB] = q++;
    json::Array ids;
    for (size_t k = 0; k < C.size(); ++k) {
      IRBuilder<> B(C[k]);
      B.CreateCall(Log, {B.getInt32((uint32_t)k), C[k]->getCondition()});
      json::Object o; o["id"] = (int64_t)k; o["block"] = bi[C[k]->getParent()];
      ids.push_back(std::move(o));
    }
    outs() << json::Value(std::move(ids)) << "\n";
  } else if (cmd == "prune" && argc == 6) {
    outPath = argv[5];
    auto buf = MemoryBuffer::getFile(argv[4]);
    auto J = json::parse((*buf)->getBuffer());
    if (!J) { errs() << "bad json\n"; return 1; }
    int n = 0;
    for (auto &kv : *J->getAsObject()) {
      size_t k = std::stoul(kv.first.str());
      if (k >= C.size()) { errs() << "bad id\n"; return 1; }
      int64_t v = *kv.second.getAsInteger();
      BranchInst *Br = C[k];
      BasicBlock *keep = Br->getSuccessor(v ? 0 : 1), *drop = Br->getSuccessor(v ? 1 : 0);
      if (keep != drop) drop->removePredecessor(Br->getParent());
      BranchInst::Create(keep, Br);
      Br->eraseFromParent();
      ++n;
    }
    errs() << "aoprune: pruned " << n << " of " << C.size() << " candidates\n";
  } else if (cmd == "prune-blocks" && argc == 6) {
    outPath = argv[5];
    auto buf = MemoryBuffer::getFile(argv[4]);
    auto J = json::parse((*buf)->getBuffer());
    if (!J) { errs() << "bad json\n"; return 1; }
    std::vector<BasicBlock *> blocks; for (BasicBlock &BB : *F) blocks.push_back(&BB);
    int n = 0;
    for (auto &kv : *J->getAsObject()) {
      size_t b = std::stoul(kv.first.str());
      auto *Br = b < blocks.size() ? dyn_cast<BranchInst>(blocks[b]->getTerminator()) : nullptr;
      if (!Br || !Br->isConditional()) { errs() << "block " << b << " does not end in a conditional branch\n"; return 1; }
      int64_t v = *kv.second.getAsInteger();
      BasicBlock *keep = Br->getSuccessor(v ? 0 : 1), *drop = Br->getSuccessor(v ? 1 : 0);
      if (keep != drop) drop->removePredecessor(Br->getParent());
      BranchInst::Create(keep, Br);
      Br->eraseFromParent();
      ++n;
    }
    errs() << "aoprune: pruned " << n << " blocks\n";
  } else { errs() << "bad command\n"; return 2; }
  if (verifyFunction(*F, &errs())) { errs() << "aoprune: verifier failed\n"; return 1; }
  std::error_code EC; raw_fd_ostream o(outPath, EC, sys::fs::OF_Text); M->print(o, nullptr);
  return 0;
}

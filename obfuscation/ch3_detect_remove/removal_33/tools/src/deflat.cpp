// deflat.cpp — control-flow unflattening for Tigress Flatten (PREREG_3.3 §6.1, step 3(c)). LLVM 18.
//
//   deflat <in.ll> <function> <out.ll>        (input: clang -O0 IR, before mem2reg)
//
// Idea (cf. Udupa et al. 2005; the dispatcher-variable propagation in PREREG §6.1, done on memory form):
// a block B that ends with an unconditional branch and writes the dispatcher state is followed, by
// constant evaluation, through side-effect-free blocks until a switch / indirectbr decision; B is then
// redirected straight to the block that decision selects.  If the stored state is a function of one i1
// condition c computed in B (FlattenConditionalKinds=compute), B gets `br c, T(c=1), T(c=0)`.
// The skipped blocks have no stores/calls and no values used outside the path, and B keeps its stores,
// so the program's behaviour is unchanged.  Afterwards: opt -passes=simplifycfg removes the dispatcher.
// Nothing here reads a name except the function name given on the command line.
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/Analysis/ConstantFolding.h"
#include "llvm/Transforms/Utils/Local.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/FileSystem.h"
#include <map>
#include <set>
#include <vector>
using namespace llvm;

namespace {
struct JumpTable { std::map<uint64_t, Constant *> slot; };

// allocas that are only used directly by loads/stores (address never escapes) -> safe to track
static bool simpleAlloca(const AllocaInst *A) {
  for (const User *U : A->users()) {
    if (auto *L = dyn_cast<LoadInst>(U)) { if (L->isVolatile()) return false; continue; }
    if (auto *S = dyn_cast<StoreInst>(U)) { if (S->getPointerOperand() != A || S->isVolatile()) return false; continue; }
    return false;
  }
  return true;
}

// local arrays of pointers written only by memset(0) and constant stores at constant indices
static std::map<const AllocaInst *, JumpTable> findJumpTables(Function &F) {
  std::map<const AllocaInst *, JumpTable> out;
  for (Instruction &I : F.getEntryBlock()) {
    auto *A = dyn_cast<AllocaInst>(&I);
    if (!A || !A->getAllocatedType()->isArrayTy()) continue;
    if (!A->getAllocatedType()->getArrayElementType()->isPointerTy()) continue;
    JumpTable jt; bool ok = true;
    for (User *U : A->users()) {
      if (auto *MS = dyn_cast<MemSetInst>(U)) { if (MS->getDest() != A) ok = false; continue; }
      if (auto *MC = dyn_cast<MemCpyInst>(U)) {        // clang: large initialisers are copied from a constant global
        auto *G = dyn_cast<GlobalVariable>(MC->getSource());
        if (MC->getDest() != A || !G || !G->isConstant() || !G->hasDefinitiveInitializer() ||
            MC->getParent() != &F.getEntryBlock()) { ok = false; break; }
        Constant *Init = G->getInitializer();
        uint64_t n = cast<ArrayType>(A->getAllocatedType())->getNumElements();
        for (uint64_t i = 0; i < n; ++i) if (Constant *e = Init->getAggregateElement((unsigned)i)) jt.slot[i] = e;
        continue;
      }
      auto *G = dyn_cast<GetElementPtrInst>(U);
      if (!G || G->getNumIndices() != 2) { ok = false; break; }
      auto *I0 = dyn_cast<ConstantInt>(G->getOperand(1));
      if (!I0 || !I0->isZero()) { ok = false; break; }
      for (User *GU : G->users()) {
        if (isa<LoadInst>(GU)) continue;
        auto *S = dyn_cast<StoreInst>(GU);
        auto *Idx = dyn_cast<ConstantInt>(G->getOperand(2));
        auto *Val = S ? dyn_cast<Constant>(S->getValueOperand()) : nullptr;
        if (!S || S->getPointerOperand() != G || !Idx || !Val || S->getParent() != &F.getEntryBlock()) { ok = false; break; }
        jt.slot[Idx->getZExtValue()] = Val;
      }
      if (!ok) break;
    }
    if (ok && !jt.slot.empty()) out[A] = jt;
  }
  return out;
}

struct Eval {
  const DataLayout &DL;
  std::map<const AllocaInst *, JumpTable> &JT;
  std::map<const Value *, Constant *> val;          // folded SSA values
  std::map<const AllocaInst *, Constant *> mem;     // known contents of simple allocas
  std::map<const Value *, Constant *> override_;

  Constant *get(Value *V) {
    if (auto *C = dyn_cast<Constant>(V)) return C;
    auto o = override_.find(V); if (o != override_.end()) return o->second;
    auto it = val.find(V); return it == val.end() ? nullptr : it->second;
  }
  // evaluate one non-terminator instruction; returns false if it has side effects we cannot skip
  bool step(Instruction &I, const BasicBlock *pred, bool allowStores) {
    if (auto *o = override_.count(&I) ? override_[&I] : nullptr) { val[&I] = o; return true; }
    if (auto *P = dyn_cast<PHINode>(&I)) {
      if (Constant *c = pred ? get(P->getIncomingValueForBlock(pred)) : nullptr) val[&I] = c; else val.erase(&I);
      return true;
    }
    if (isa<AllocaInst>(&I) || isa<DbgInfoIntrinsic>(&I)) return true;
    if (auto *S = dyn_cast<StoreInst>(&I)) {
      if (!allowStores) return false;
      if (auto *A = dyn_cast<AllocaInst>(S->getPointerOperand()); A && simpleAlloca(A)) {
        if (Constant *c = get(S->getValueOperand())) mem[A] = c; else mem.erase(A);
      }
      return true;  // stores elsewhere cannot touch simple allocas
    }
    if (auto *L = dyn_cast<LoadInst>(&I)) {
      Value *P = L->getPointerOperand(); Constant *r = nullptr;
      if (auto *A = dyn_cast<AllocaInst>(P); A && simpleAlloca(A)) {
        auto it = mem.find(A); if (it != mem.end()) r = it->second;
        if (r && r->getType() != L->getType()) r = ConstantFoldLoadFromConst(r, L->getType(), DL);
      } else if (auto *G = dyn_cast<GetElementPtrInst>(P)) {
        auto *A = dyn_cast<AllocaInst>(G->getPointerOperand());
        if (A && JT.count(A) && G->getNumIndices() == 2) {
          auto *i0 = dyn_cast_or_null<ConstantInt>(get(G->getOperand(1)));
          auto *i1 = dyn_cast_or_null<ConstantInt>(get(G->getOperand(2)));
          if (i0 && i0->isZero() && i1) {
            auto it = JT[A].slot.find(i1->getZExtValue());
            if (it != JT[A].slot.end() && it->second->getType() == L->getType()) r = it->second;
          }
        }
      }
      if (r) val[&I] = r; else val.erase(&I);
      return true;
    }
    if (auto *CB = dyn_cast<CallBase>(&I)) {
      if (!allowStores) return false;
      if (isa<MemSetInst>(CB) || isa<DbgInfoIntrinsic>(CB)) return true;   // memset only on jump tables / arrays
      // any other call: forget everything we know about memory that may escape (simple allocas cannot)
      val.erase(&I); return true;
    }
    if (I.mayHaveSideEffects()) return allowStores;
    SmallVector<Constant *, 4> ops;
    for (Use &U : I.operands()) { Constant *c = get(U.get()); if (!c) { val.erase(&I); return true; } ops.push_back(c); }
    Constant *r = nullptr;
    if (auto *CI = dyn_cast<CmpInst>(&I)) r = ConstantFoldCompareInstOperands(CI->getPredicate(), ops[0], ops[1], DL);
    else if (isa<GetElementPtrInst>(&I)) r = nullptr;   // only used for jump tables (handled at the load)
    else r = ConstantFoldInstOperands(&I, ops, DL);
    if (r) val[&I] = r; else val.erase(&I);
    return true;
  }
};

struct Result { BasicBlock *target = nullptr; bool ok = false; };

// Evaluate B (all instructions) and then the path from B's single successor until one switch /
// indirectbr decision has been made. Returns the block selected by that decision.
static Result followFrom(BasicBlock *B, Eval &E, std::vector<BasicBlock *> &path) {
  Result R;
  for (Instruction &I : *B) { if (I.isTerminator()) break; if (!E.step(I, nullptr, true)) return R; }
  auto *Br = dyn_cast<BranchInst>(B->getTerminator());
  if (!Br || Br->isConditional()) return R;
  BasicBlock *prev = B, *cur = Br->getSuccessor(0);
  for (int n = 0; n < 32; ++n) {
    if (cur == B) return R;
    path.push_back(cur);
    for (Instruction &I : *cur) { if (I.isTerminator()) break; if (!E.step(I, prev, false)) return R; }
    Instruction *T = cur->getTerminator();
    BasicBlock *next = nullptr; bool decision = false;
    if (auto *BR = dyn_cast<BranchInst>(T)) {
      if (!BR->isConditional()) next = BR->getSuccessor(0);
      else if (auto *c = dyn_cast_or_null<ConstantInt>(E.get(BR->getCondition()))) next = BR->getSuccessor(c->isZero() ? 1 : 0);
    } else if (auto *SW = dyn_cast<SwitchInst>(T)) {
      if (auto *c = dyn_cast_or_null<ConstantInt>(E.get(SW->getCondition()))) { next = SW->findCaseValue(c)->getCaseSuccessor(); decision = true; }
    } else if (auto *IB = dyn_cast<IndirectBrInst>(T)) {
      if (auto *ba = dyn_cast_or_null<BlockAddress>(E.get(IB->getAddress()))) { next = ba->getBasicBlock(); decision = true; }
    }
    if (!next) return R;
    if (decision) { R.target = next; R.ok = true; return R; }
    prev = cur; cur = next;
  }
  return R;
}

static bool pathIsClosed(const std::vector<BasicBlock *> &path) {   // no value of the path used outside it
  std::set<const BasicBlock *> P(path.begin(), path.end());
  for (BasicBlock *b : path)
    for (Instruction &I : *b)
      for (User *U : I.users())
        if (auto *UI = dyn_cast<Instruction>(U); !UI || !P.count(UI->getParent())) return false;
  return true;
}
}  // namespace

int main(int argc, char **argv) {
  if (argc != 4) { errs() << "usage: deflat <in.ll> <function> <out.ll>\n"; return 2; }
  LLVMContext Ctx; SMDiagnostic Err;
  auto M = parseIRFile(argv[1], Err, Ctx);
  if (!M) { Err.print("deflat", errs()); return 1; }
  Function *F = M->getFunction(argv[2]);
  if (!F || F->isDeclaration()) { errs() << "function not found\n"; return 1; }
  const DataLayout &DL = M->getDataLayout();
  auto JT = findJumpTables(*F);

  int candidates = 0, threaded = 0, condThreaded = 0, failed = 0;
  bool changed = true; int rounds = 0;
  std::set<BasicBlock *> done;
  while (changed && rounds++ < 8) {
    changed = false;
    std::vector<BasicBlock *> blocks;
    for (BasicBlock &B : *F) blocks.push_back(&B);
    for (BasicBlock *B : blocks) {
      if (done.count(B)) continue;
      auto *Br = dyn_cast<BranchInst>(B->getTerminator());
      if (!Br || Br->isConditional()) continue;
      // candidate: the path from B reaches a switch/indirectbr within pure blocks
      Eval E{DL, JT, {}, {}, {}};
      std::vector<BasicBlock *> path;
      Result R = followFrom(B, E, path);
      BasicBlock *S = Br->getSuccessor(0);
      if (R.ok) {
        if (!pathIsClosed(path) || R.target == S || isa<PHINode>(R.target->begin())) { ++failed; done.insert(B); continue; }
        ++candidates;
        S->removePredecessor(B);
        Br->setSuccessor(0, R.target);
        ++threaded; changed = true; done.insert(B);
        continue;
      }
      // conditional state: try each unknown i1 compare in B as the single condition
      bool reached = false;
      for (Instruction &I : *B) {
        auto *C = dyn_cast<CmpInst>(&I);
        if (!C || !C->getType()->isIntegerTy(1)) continue;
        BasicBlock *T[2] = {nullptr, nullptr}; std::vector<BasicBlock *> paths[2]; bool ok = true;
        for (int v = 0; v < 2 && ok; ++v) {
          Eval E2{DL, JT, {}, {}, {}};
          E2.override_[C] = ConstantInt::get(Type::getInt1Ty(Ctx), v);
          Result R2 = followFrom(B, E2, paths[v]);
          ok = R2.ok && pathIsClosed(paths[v]) && !isa<PHINode>(R2.target->begin());
          T[v] = R2.target;
        }
        if (!ok) continue;
        reached = true;
        ++candidates;
        S->removePredecessor(B);
        IRBuilder<> Bld(Br);
        if (T[0] == T[1]) Bld.CreateBr(T[1]); else Bld.CreateCondBr(C, T[1], T[0]);
        Br->eraseFromParent();
        ++condThreaded; changed = true; done.insert(B);
        break;
      }
      (void)reached;
    }
  }
  // cleanup of the dead dispatcher: unreachable blocks, dead instructions, then jump tables that are no
  // longer read (their blockaddress constants would otherwise keep blocks from being merged)
  int jtRemoved = 0;
  if (threaded + condThreaded > 0) {
    removeUnreachableBlocks(*F);
    bool again = true;
    while (again) {
      again = false;
      std::vector<Instruction *> dead;
      for (BasicBlock &B : *F) for (Instruction &I : B) if (isInstructionTriviallyDead(&I)) dead.push_back(&I);
      for (Instruction *I : dead) { I->eraseFromParent(); again = true; }
    }
    for (auto &kv : JT) {
      auto *A = const_cast<AllocaInst *>(kv.first);
      bool read = false;
      for (User *U : A->users())
        if (auto *G = dyn_cast<GetElementPtrInst>(U)) { for (User *GU : G->users()) if (isa<LoadInst>(GU)) read = true; }
        else if (!isa<MemSetInst>(U) && !isa<MemCpyInst>(U)) read = true;
      if (read) continue;
      std::vector<Instruction *> kill;
      for (User *U : A->users()) {
        if (auto *G = dyn_cast<GetElementPtrInst>(U)) for (User *GU : G->users()) kill.push_back(cast<Instruction>(GU));
        kill.push_back(cast<Instruction>(U));
      }
      std::vector<GlobalVariable *> srcs;
      for (Instruction *I : kill) if (auto *MC = dyn_cast<MemCpyInst>(I)) if (auto *G = dyn_cast<GlobalVariable>(MC->getSource())) srcs.push_back(G);
      for (Instruction *I : kill) I->eraseFromParent();
      A->eraseFromParent(); ++jtRemoved;
      for (GlobalVariable *G : srcs) if (G->use_empty() && G->hasLocalLinkage()) G->eraseFromParent();  // its blockaddresses would pin blocks
    }
    removeUnreachableBlocks(*F);
  }
  if (verifyFunction(*F, &errs())) { errs() << "deflat: verifier failed\n"; return 1; }
  std::error_code EC; raw_fd_ostream o(argv[3], EC, sys::fs::OF_Text); M->print(o, nullptr);
  outs() << "{\"jump_tables\":" << JT.size() << ",\"threaded\":" << threaded << ",\"cond_threaded\":" << condThreaded
         << ",\"rejected\":" << failed << ",\"jump_tables_removed\":" << jtRemoved << ",\"rounds\":" << rounds << "}\n";
  return 0;
}

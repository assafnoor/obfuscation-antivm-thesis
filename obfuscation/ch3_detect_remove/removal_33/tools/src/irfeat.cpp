// irfeat.cpp — feature extraction for detection (PREREG_3.3 §3, §5.2). LLVM 18.
//
//   irfeat <in.ll> <target-function-name> [--strip-out <out.ll>] [--cfg-out <edges.txt>]
//
// 1. Parses the module and locates the target function BY NAME (the only use of a name).
// 2. Removes Tigress annotation asm calls ("##_ANNOTATION...") from the whole module.
// 3. Strips all value / block / argument names and the names of local-linkage globals and functions
//    (the target gets the neutral name "__target__").  --strip-out writes this module for inspection.
// 4. Prints one JSON object with the features of the target function.  No feature reads a name.
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Operator.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/FileSystem.h"
#include <map>
#include <set>
#include <vector>
#include <string>
#include <cmath>
using namespace llvm;

static int removeAnnotationAsm(Module &M) {
  std::vector<CallInst *> dead;
  for (Function &F : M)
    for (BasicBlock &B : F)
      for (Instruction &I : B)
        if (auto *CI = dyn_cast<CallInst>(&I))
          if (auto *IA = dyn_cast<InlineAsm>(CI->getCalledOperand()))
            if (IA->getAsmString().rfind("##_ANNOTATION", 0) == 0 && CI->use_empty()) dead.push_back(CI);
  for (CallInst *CI : dead) CI->eraseFromParent();
  return (int)dead.size();
}

static void stripNames(Module &M, Function *T) {
  for (Function &F : M) {
    for (Argument &A : F.args()) A.setName("");
    for (BasicBlock &B : F) {
      B.setName("");
      for (Instruction &I : B) if (!I.getType()->isVoidTy()) I.setName("");
    }
    if (&F != T && F.hasLocalLinkage()) F.setName("");
  }
  for (GlobalVariable &G : M.globals()) if (G.hasLocalLinkage()) G.setName("");
  T->setName("__target__");
}

static const Value *stripPtr(const Value *V) {
  for (int i = 0; i < 16; ++i) {
    if (auto *G = dyn_cast<GEPOperator>(V)) { V = G->getPointerOperand(); continue; }
    if (auto *C = dyn_cast<BitCastOperator>(V)) { V = C->getOperand(0); continue; }
    break;
  }
  return V;
}

static bool isExprNode(const Value *V) {
  return isa<BinaryOperator>(V) || isa<ICmpInst>(V) || isa<CastInst>(V) || isa<SelectInst>(V) ||
         (isa<UnaryOperator>(V));
}
static int exprDepth(const Value *V, std::map<const Value *, int> &memo) {
  if (!isExprNode(V)) return 0;
  auto it = memo.find(V);
  if (it != memo.end()) return it->second;
  memo[V] = 1;  // guard (no cycles among non-phi expression nodes, but be safe)
  int d = 0;
  for (const Use &U : cast<User>(V)->operands()) d = std::max(d, exprDepth(U.get(), memo));
  memo[V] = d + 1;
  return d + 1;
}

int main(int argc, char **argv) {
  if (argc < 3) { errs() << "usage: irfeat <in.ll> <target> [--strip-out out.ll]\n"; return 2; }
  std::string stripOut, cfgOut;
  for (int i = 3; i + 1 < argc; ++i) {
    if (std::string(argv[i]) == "--strip-out") stripOut = argv[i + 1];
    if (std::string(argv[i]) == "--cfg-out") cfgOut = argv[i + 1];
  }
  LLVMContext Ctx; SMDiagnostic Err;
  std::unique_ptr<Module> M = parseIRFile(argv[1], Err, Ctx);
  if (!M) { Err.print("irfeat", errs()); return 1; }
  Function *T = M->getFunction(argv[2]);
  if (!T || T->isDeclaration()) { errs() << "target not found or not defined: " << argv[2] << "\n"; return 1; }
  int nAnn = removeAnnotationAsm(*M);
  stripNames(*M, T);
  if (!stripOut.empty()) { std::error_code EC; raw_fd_ostream o(stripOut, EC, sys::fs::OF_Text); M->print(o, nullptr); }

  Function &F = *T;
  if (!cfgOut.empty()) {   // m4: "n <blocks>" then one "src dst" line per unique edge; block 0 = entry
    std::map<const BasicBlock *, int> bi; int k = 0;
    for (BasicBlock &B : F) bi[&B] = k++;
    std::error_code EC; raw_fd_ostream o(cfgOut, EC, sys::fs::OF_Text);
    o << "n " << k << "\n";
    for (BasicBlock &B : F) {
      std::set<int> s; for (const BasicBlock *S : successors(&B)) s.insert(bi[S]);
      for (int d : s) o << bi[&B] << " " << d << "\n";
    }
  }
  // ---- (a) CFG
  int N = 0, E = 0, maxIn = 0, maxOut = 0, nSwitch = 0, swCases = 0, nIbr = 0, ibrTargets = 0;
  std::map<const BasicBlock *, int> soleSuccCount;
  for (BasicBlock &B : F) {
    ++N;
    std::set<const BasicBlock *> su(succ_begin(&B), succ_end(&B));
    std::set<const BasicBlock *> pr(pred_begin(&B), pred_end(&B));
    E += (int)su.size();
    maxOut = std::max(maxOut, (int)su.size());
    maxIn = std::max(maxIn, (int)pr.size());
    if (su.size() == 1) soleSuccCount[*su.begin()]++;
    if (auto *S = dyn_cast<SwitchInst>(B.getTerminator())) { ++nSwitch; swCases += S->getNumCases(); }
    if (auto *IB = dyn_cast<IndirectBrInst>(B.getTerminator())) { ++nIbr; ibrTargets += IB->getNumDestinations(); }
  }
  int dispatchMax = 0;
  for (auto &kv : soleSuccCount) dispatchMax = std::max(dispatchMax, kv.second);
  // back edges by iterative DFS from entry (edge to a block currently on the stack)
  int backEdges = 0;
  {
    std::map<const BasicBlock *, int> state;  // 0 new, 1 on stack, 2 done
    std::vector<std::pair<const BasicBlock *, std::vector<const BasicBlock *>>> st;
    auto succsOf = [](const BasicBlock *B) {   // unique successors in terminator order, reversed for the stack
      std::vector<const BasicBlock *> v; std::set<const BasicBlock *> seen;
      for (const BasicBlock *S : successors(B)) if (seen.insert(S).second) v.push_back(S);
      return std::vector<const BasicBlock *>(v.rbegin(), v.rend());
    };
    // Deterministic: visiting order follows the terminator's successor order (not pointer values).
    const BasicBlock *entry = &F.getEntryBlock();
    st.push_back({entry, succsOf(entry)}); state[entry] = 1;
    while (!st.empty()) {
      auto &top = st.back();
      if (top.second.empty()) { state[top.first] = 2; st.pop_back(); continue; }
      const BasicBlock *nx = top.second.back(); top.second.pop_back();
      int s = state[nx];
      if (s == 1) ++backEdges;
      else if (s == 0) { state[nx] = 1; st.push_back({nx, succsOf(nx)}); }
    }
  }
  // ---- (b) op mix, (c) memory/calls, (d) constants
  std::map<std::string, int> op;
  int nInstr = 0, maxDepth = 0, loadGlobal = 0, loadGlobalArr = 0, callsInternal = 0, callsInternalPtrArgs = 0,
      callsExternal = 0, constN = 0, big16 = 0, big32 = 0;
  double logSum = 0, logMax = 0;
  std::set<const GlobalVariable *> globalsRef;
  std::map<const Value *, int> memo;
  for (BasicBlock &B : F)
    for (Instruction &I : B) {
      ++nInstr;
      op[I.getOpcodeName()]++;
      maxDepth = std::max(maxDepth, exprDepth(&I, memo));
      for (const Use &U : I.operands())
        if (auto *G = dyn_cast<GlobalVariable>(stripPtr(U.get()))) globalsRef.insert(G);
      if (auto *L = dyn_cast<LoadInst>(&I)) {
        const Value *P = L->getPointerOperand();
        if (auto *G = dyn_cast<GlobalVariable>(stripPtr(P))) {
          ++loadGlobal;
          if (G->getValueType()->isArrayTy() || isa<GEPOperator>(P)) ++loadGlobalArr;
        }
      }
      if (auto *CB = dyn_cast<CallBase>(&I)) {
        if (Function *C = CB->getCalledFunction()) {
          if (C->isIntrinsic()) {}
          else if (!C->isDeclaration()) {
            ++callsInternal;
            for (const Use &A : CB->args()) if (A->getType()->isPointerTy()) ++callsInternalPtrArgs;
          } else ++callsExternal;
        } else if (!CB->isInlineAsm()) ++callsExternal;
      }
      if (isa<GetElementPtrInst>(&I) || isa<AllocaInst>(&I)) continue;
      for (const Use &U : I.operands())
        if (auto *CI = dyn_cast<ConstantInt>(U.get())) {
          if (CI->getBitWidth() == 1) continue;
          ++constN;
          const APInt &v = CI->getValue();
          APInt a = v.isNegative() ? -v : v;   // signed magnitude at its own width
          double lg = a.getActiveBits() == 0 ? 0.0 : std::log2(a.roundToDouble() + 1.0);
          logSum += lg; logMax = std::max(logMax, lg);
          if (a.getActiveBits() > 16) ++big16;
          if (a.getActiveBits() > 32) ++big32;
        }
    }
  auto r = [&](const char *k) { return nInstr ? (double)op[k] / nInstr : 0.0; };
  int bitops = op["and"] + op["or"] + op["xor"] + op["shl"] + op["lshr"] + op["ashr"];
  int arith = op["add"] + op["sub"] + op["mul"] + op["udiv"] + op["sdiv"] + op["urem"] + op["srem"];
  outs() << "{";
  bool first = true;
  auto kv = [&](const char *k, double v) { outs() << (first ? "" : ",") << "\"" << k << "\":" << v; first = false; };
  kv("annot_asm_removed_module", nAnn);
  kv("n_blocks", N); kv("n_edges", E); kv("v_ir", E - N + 2); kv("max_in", maxIn); kv("max_out", maxOut);
  kv("n_switch", nSwitch); kv("switch_cases", swCases); kv("n_indirectbr", nIbr); kv("indirectbr_targets", ibrTargets);
  kv("back_edges", backEdges); kv("dispatch_frac", N ? (double)dispatchMax / N : 0.0);
  kv("n_instr", nInstr);
  for (const char *k : {"add", "sub", "mul", "and", "or", "xor", "shl", "lshr", "icmp", "select", "load", "store", "call"}) {
    std::string key = std::string("r_") + k; kv(key.c_str(), r(k));
  }
  kv("bit_arith_ratio", (double)bitops / std::max(1, arith));
  kv("max_expr_depth", maxDepth);
  kv("load_global", loadGlobal); kv("load_global_arr", loadGlobalArr); kv("n_globals_ref", (int)globalsRef.size());
  kv("calls_internal", callsInternal); kv("calls_internal_ptrargs", callsInternalPtrArgs); kv("calls_external", callsExternal);
  kv("const_n", constN); kv("const_mean_log2", constN ? logSum / constN : 0.0); kv("const_max_log2", logMax);
  kv("const_big16", big16); kv("const_big32", big32);
  outs() << "}\n";
  return 0;
}

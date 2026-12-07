// eatool.cpp — expression trees for MBA simplification (PREREG_3.3 §6.1 EA; dev log: on -O0 IR). LLVM 18.
//
//   eatool dump  <in.ll> <function>                    -> JSON lines, one per mixed bitwise/arithmetic tree
//   eatool apply <in.ll> <function> <repl.json> <out.ll>
//
// A tree is a maximal set of integer instructions {add, sub, mul, and, or, xor, shl by a constant} of one
// bit width, connected by single uses.  An instruction with more than one use, or used by anything else,
// is a tree root; its operands that are not tree nodes are leaves.
// Leaves are canonicalised (dev log §6): two leaves are the same variable iff they are structurally the
// same value — same argument / alloca / constant, or loads through structurally equal addresses — AND the
// whole tree lies in one basic block with no store or call between its first instruction and the root
// (so equal loads read the same memory).  Otherwise every leaf is its own variable.
// The printed expression is fully parenthesised GAMBA/Python syntax; constants are unsigned decimals.
// apply: repl.json = [{"root": id, "width": w, "expr": <prefix tree>, "vars": {"x0": leaf_id, ...}}]
//   prefix tree: ["const","<decimal>"] | ["var","x3"] | [op, a, b] (op in add sub mul and or xor)
//                | ["neg", a] | ["not", a]
// The new expression is built just before the root, replaces it, and dead tree nodes are deleted.
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/JSON.h"
#include "llvm/ADT/StringExtras.h"
#include <algorithm>
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Transforms/Utils/Local.h"
#include <map>
#include <set>
#include <vector>
#include <string>
using namespace llvm;

static bool isNodeOp(const Instruction *I) {
  if (!I->getType()->isIntegerTy() || I->getType()->isIntegerTy(1)) return false;
  switch (I->getOpcode()) {
    case Instruction::Add: case Instruction::Sub: case Instruction::Mul:
    case Instruction::And: case Instruction::Or: case Instruction::Xor: return true;
    case Instruction::Shl: return isa<ConstantInt>(I->getOperand(1)) &&
                                  cast<ConstantInt>(I->getOperand(1))->getZExtValue() < I->getType()->getIntegerBitWidth();
    default: return false;
  }
}
// node that belongs to its parent's tree: a node op, single use, used by a node op of the same type
static bool isInner(const Instruction *I) {
  if (!isNodeOp(I) || !I->hasOneUse()) return false;
  auto *U = dyn_cast<Instruction>(*I->user_begin());
  return U && isNodeOp(U) && U->getType() == I->getType() && U->getParent() == I->getParent();
}

struct Ids {
  std::map<const Value *, std::string> id;
  explicit Ids(Function &F) {
    unsigned a = 0; for (Argument &A : F.args()) id[&A] = "a" + std::to_string(a++);
    unsigned k = 0; for (BasicBlock &B : F) for (Instruction &I : B) id[&I] = "i" + std::to_string(k++);
  }
};

struct Tree {
  Instruction *root;
  std::vector<Instruction *> nodes;        // all nodes incl. root
  std::vector<Value *> leaves;             // leaf operands (non-constant)
  bool bitwise = false, arith = false;
};

static void collect(Instruction *I, Tree &T, bool isRoot) {
  T.nodes.push_back(I);
  unsigned op = I->getOpcode();
  if (op == Instruction::And || op == Instruction::Or || op == Instruction::Xor) T.bitwise = true;
  if (op == Instruction::Add || op == Instruction::Sub || op == Instruction::Mul || op == Instruction::Shl) T.arith = true;
  for (Use &U : I->operands()) {
    Value *V = U.get();
    if (op == Instruction::Shl && U.getOperandNo() == 1) continue;
    auto *J = dyn_cast<Instruction>(V);
    if (J && isInner(J) && J->getType() == I->getType()) collect(J, T, false);
    else if (!isa<ConstantInt>(V)) T.leaves.push_back(V);
  }
  (void)isRoot;
}

// structural key of a leaf (only used when the tree is "clean", see header)
static std::string key(const Value *V, Ids &ids, int depth = 0) {
  if (depth > 12) return "?" + ids.id[V];
  if (auto *C = dyn_cast<ConstantInt>(V)) return "c" + std::to_string(C->getBitWidth()) + ":" + toString(C->getValue(), 10, false);
  if (isa<GlobalValue>(V)) { char b[32]; snprintf(b, sizeof b, "g%p", (const void *)V); return b; }   // identity, not name
  if (isa<Argument>(V) || isa<AllocaInst>(V)) return ids.id[V];
  if (auto *L = dyn_cast<LoadInst>(V)) {
    std::string t; raw_string_ostream os(t); L->getType()->print(os);
    return "load<" + os.str() + ">(" + key(L->getPointerOperand(), ids, depth + 1) + ")";
  }
  if (auto *G = dyn_cast<GetElementPtrInst>(V)) {
    std::string t; raw_string_ostream os(t); G->getSourceElementType()->print(os);
    std::string s = "gep<" + os.str() + ">(";
    for (const Use &U : G->operands()) s += key(U.get(), ids, depth + 1) + ",";
    return s + ")";
  }
  if (auto *C = dyn_cast<CastInst>(V)) {
    std::string t; raw_string_ostream os(t); C->getType()->print(os);
    return std::string(C->getOpcodeName()) + "<" + os.str() + ">(" + key(C->getOperand(0), ids, depth + 1) + ")";
  }
  // pure integer computations (e.g. the index (int)s[1] % 4 of an array element): structural as well
  if (isa<BinaryOperator>(V) || isa<CmpInst>(V) || isa<SelectInst>(V)) {
    auto *I = cast<Instruction>(V);
    std::string s = std::string(I->getOpcodeName());
    if (auto *Cm = dyn_cast<CmpInst>(I)) s += std::to_string((int)Cm->getPredicate());
    std::string t; raw_string_ostream os(t); I->getType()->print(os);
    s += "<" + os.str() + ">(";
    for (const Use &U : I->operands()) s += key(U.get(), ids, depth + 1) + ",";
    return s + ")";
  }
  return ids.id[V];   // anything else: itself
}

static bool cleanTree(const Tree &T) {
  BasicBlock *B = T.root->getParent();
  for (Instruction *N : T.nodes) if (N->getParent() != B) return false;
  // first instruction of the tree (nodes and instruction leaves in this block), then nothing that writes
  Instruction *first = T.root;
  auto earlier = [&](Instruction *I) { if (I->getParent() == B && I->comesBefore(first)) first = I; };
  for (Instruction *N : T.nodes) earlier(N);
  std::vector<const Value *> work(T.leaves.begin(), T.leaves.end());
  std::set<const Value *> seen;
  while (!work.empty()) {   // address computations of leaves too
    const Value *V = work.back(); work.pop_back();
    if (!seen.insert(V).second) continue;
    if (auto *I = dyn_cast<Instruction>(V)) {
      if (I->getParent() == B && (isa<LoadInst>(I) || isa<GetElementPtrInst>(I) || isa<CastInst>(I) ||
                                  isa<BinaryOperator>(I) || isa<CmpInst>(I) || isa<SelectInst>(I)))
        earlier(const_cast<Instruction *>(I));   // reads and address arithmetic; allocas are not reads
      if (isa<LoadInst>(I) || isa<GetElementPtrInst>(I) || isa<CastInst>(I) || isa<BinaryOperator>(I) || isa<CmpInst>(I) || isa<SelectInst>(I))
        for (const Use &U : I->operands()) work.push_back(U.get());
    }
  }
  for (Instruction *I = first; I && I != T.root; I = I->getNextNode())
    if (isa<StoreInst>(I) || (isa<CallBase>(I) && !isa<DbgInfoIntrinsic>(I)) || I->mayWriteToMemory()) return false;
  return true;
}

static std::string expr(Value *V, Tree &T, std::map<const Value *, std::string> &var, unsigned w) {
  if (auto *C = dyn_cast<ConstantInt>(V)) return toString(C->getValue(), 10, false);
  auto *I = dyn_cast<Instruction>(V);
  bool node = I && std::find(T.nodes.begin(), T.nodes.end(), I) != T.nodes.end();
  if (!node) return var.at(V);
  std::string a = expr(I->getOperand(0), T, var, w);
  switch (I->getOpcode()) {
    case Instruction::Add: return "(" + a + "+" + expr(I->getOperand(1), T, var, w) + ")";
    case Instruction::Sub: return "(" + a + "-" + expr(I->getOperand(1), T, var, w) + ")";
    case Instruction::Mul: return "(" + a + "*" + expr(I->getOperand(1), T, var, w) + ")";
    case Instruction::And: return "(" + a + "&" + expr(I->getOperand(1), T, var, w) + ")";
    case Instruction::Or:  return "(" + a + "|" + expr(I->getOperand(1), T, var, w) + ")";
    case Instruction::Xor: return "(" + a + "^" + expr(I->getOperand(1), T, var, w) + ")";
    case Instruction::Shl: {
      APInt m = APInt(w, 1).shl(cast<ConstantInt>(I->getOperand(1))->getZExtValue());
      return "(" + a + "*" + toString(m, 10, false) + ")";
    }
  }
  return "?";
}

static std::vector<Tree> trees(Function &F) {
  std::vector<Tree> out;
  for (BasicBlock &B : F)
    for (Instruction &I : B)
      if (isNodeOp(&I) && !isInner(&I)) { Tree T{&I}; collect(&I, T, true); out.push_back(T); }
  return out;
}

static int dump(Function &F) {
  Ids ids(F);
  for (Tree &T : trees(F)) {
    if (!(T.bitwise && T.arith) || T.nodes.size() < 2) continue;
    unsigned w = T.root->getType()->getIntegerBitWidth();
    bool clean = cleanTree(T);
    std::map<const Value *, std::string> var; std::map<std::string, std::string> byKey;
    json::Object vars;
    for (Value *L : T.leaves) {
      if (var.count(L)) continue;
      std::string k = clean ? key(L, ids) : ids.id[L];
      auto it = byKey.find(k);
      if (it == byKey.end()) {
        std::string name = "x" + std::to_string(byKey.size());
        byKey[k] = name; var[L] = name; vars[name] = ids.id[L];
      } else var[L] = it->second;
    }
    json::Object o;
    o["root"] = ids.id[T.root]; o["width"] = (int64_t)w; o["n_ops"] = (int64_t)T.nodes.size();
    o["clean"] = clean; o["expr"] = expr(T.root, T, var, w); o["vars"] = std::move(vars);
    outs() << json::Value(std::move(o)) << "\n";
  }
  return 0;
}

static Value *build(const json::Value &E, IRBuilder<> &B, Type *Ty, std::map<std::string, Value *> &vars) {
  const json::Array *A = E.getAsArray();
  std::string op = (*A)[0].getAsString()->str();
  if (op == "const") { APInt v(Ty->getIntegerBitWidth(), (*A)[1].getAsString()->str(), 10); return ConstantInt::get(Ty, v); }
  if (op == "var") return vars.at((*A)[1].getAsString()->str());
  Value *a = build((*A)[1], B, Ty, vars);
  if (op == "neg") return B.CreateNeg(a);
  if (op == "not") return B.CreateNot(a);
  Value *b = build((*A)[2], B, Ty, vars);
  if (op == "add") return B.CreateAdd(a, b);
  if (op == "sub") return B.CreateSub(a, b);
  if (op == "mul") return B.CreateMul(a, b);
  if (op == "and") return B.CreateAnd(a, b);
  if (op == "or") return B.CreateOr(a, b);
  if (op == "xor") return B.CreateXor(a, b);
  report_fatal_error(("eatool: unknown op " + op).c_str());
}

static int apply(Function &F, const char *replPath) {
  Ids ids(F);
  std::map<std::string, Value *> byId;
  for (auto &kv : ids.id) byId[kv.second] = const_cast<Value *>(kv.first);
  auto buf = MemoryBuffer::getFile(replPath);
  if (!buf) { errs() << "cannot read " << replPath << "\n"; return 1; }
  auto J = json::parse((*buf)->getBuffer());
  if (!J) { errs() << "bad json\n"; return 1; }
  std::map<Value *, Value *> replaced;
  std::vector<Instruction *> roots;
  int n = 0;
  for (const json::Value &R : *J->getAsArray()) {
    const json::Object *O = R.getAsObject();
    auto *root = cast<Instruction>(byId.at(O->getString("root")->str()));
    std::map<std::string, Value *> vars;
    for (auto &kv : *O->getObject("vars")) {
      Value *v = byId.at(kv.second.getAsString()->str());
      auto it = replaced.find(v); if (it != replaced.end()) v = it->second;
      vars[kv.first.str()] = v;
    }
    IRBuilder<> B(root);
    Value *nv = build(*O->get("expr"), B, root->getType(), vars);
    root->replaceAllUsesWith(nv);
    replaced[root] = nv; roots.push_back(root); ++n;
  }
  for (Instruction *r : roots) RecursivelyDeleteTriviallyDeadInstructions(r);
  if (verifyFunction(F, &errs())) { errs() << "eatool: verifier failed\n"; return 1; }
  errs() << "eatool: replaced " << n << " trees\n";
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 4) { errs() << "usage: eatool dump <in.ll> <fn> | eatool apply <in.ll> <fn> <repl.json> <out.ll>\n"; return 2; }
  LLVMContext Ctx; SMDiagnostic Err;
  auto M = parseIRFile(argv[2], Err, Ctx);
  if (!M) { Err.print("eatool", errs()); return 1; }
  Function *F = M->getFunction(argv[3]);
  if (!F || F->isDeclaration()) { errs() << "function not found\n"; return 1; }
  std::string cmd = argv[1];
  if (cmd == "dump") return dump(*F);
  if (cmd == "apply" && argc == 6) {
    int rc = apply(*F, argv[4]);
    if (rc) return rc;
    std::error_code EC; raw_fd_ostream o(argv[5], EC, sys::fs::OF_Text); M->print(o, nullptr);
    return 0;
  }
  errs() << "bad command\n"; return 2;
}

"""Make traced.cpp = AutoPatchSecondPass.cpp + print statements that report which
trampoline the pass chose (the paper's "Trigger" column). No logic changes:
it only records the trampoline at the two `done = true` sites and prints it
before each of the 4 code paths that use a trampoline.

usage: python -I make_traced.py <AutoPatchSecondPass.cpp> <traced.cpp>
"""
import sys

HELPER = r'''
  // ---- B1 trace (added by day-zero project; prints only, no logic change) ----
  Instruction *apTracedTramp = nullptr;
  static Instruction *apTrampIn(BasicBlock *BB) {
    for (auto &I : *BB)
      if (auto *CI = dyn_cast<CallInst>(&I))
        if (CI->getCalledFunction() && CI->getCalledFunction()->getName() == "TRAMPOLINE_FUNCTION")
          return CI;
    return nullptr;
  }
  // Classify a trampoline by the FirstPass rule that inserted it:
  // F = right after a call, E = entry block, C = in/at exit of a loop, I = if-block.
  static void apTrace(const char *path, Instruction *T, LoopInfo &LI, Function &F) {
    if (!T) { errs() << "AP_TRIGGER path=" << path << " kind=none\n"; return; }
    BasicBlock *BB = T->getParent();
    Instruction *prev = T->getPrevNonDebugInstruction();
    std::string kind = "?";
    if (prev && isa<CallInst>(prev)) kind = "F";
    else if (BB == &F.getEntryBlock()) kind = "E";
    else if (LI.getLoopFor(BB)) kind = "C";
    else {
      bool loopExit = false;
      for (BasicBlock *P : predecessors(BB)) if (LI.getLoopFor(P)) loopExit = true;
      if (loopExit) kind = "C";
      else if (BB->getName().contains("if")) kind = "I";
    }
    errs() << "AP_TRIGGER path=" << path << " kind=" << kind << " line=" << getSourceCodeLine(T)
           << " block=" << BB->getName() << "\n";
  }
  // ---- end B1 trace ----

  bool runOnFunction(Function &F) override
'''

BW = 'backwardAnalyze(b, lineNumPatch, linenum_CP, BB_CP, BB_P, F, DT, PDT, LI, BB_End);\n'


def edit(src, old, new, count=1):
    assert src.count(old) == count, (old, src.count(old))
    return src.replace(old, new, 1)


def main(inp, out):
    s = open(inp).read()
    s = edit(s, '\n  bool runOnFunction(Function &F) override\n', HELPER)
    s = edit(s, '                  done = true;\n',
             '                  done = true; apTracedTramp = ins2;\n', count=2)
    s = edit(s, '                  done = true;\n',
             '                  done = true; apTracedTramp = ins3;\n')
    s = edit(s, '    if(done){\n',
             '    if(done){\n      apTrace("adjacent", apTracedTramp, LI, F);\n')
    loop = ' ' * 14 + BW
    s = edit(s, loop, ' ' * 14 + 'apTrace("loop-nested", apTrampIn(BB_CP), LI, F);\n'
             + ' ' * 14 + '/*1*/' + BW, count=2)
    s = edit(s, loop, ' ' * 14 + 'apTrace("loop-header", apTrampIn(BB_CP), LI, F);\n' + loop)
    s = s.replace('/*1*/', '')
    anchor = '        //Start from the patch instruction and go backward and analyze all the instructions\n'
    s = edit(s, anchor, anchor + '        apTrace("postdom", apTrampIn(BB_CP), LI, F);\n')
    open(out, 'w').write(s)


if __name__ == '__main__':
    main(*sys.argv[1:3])

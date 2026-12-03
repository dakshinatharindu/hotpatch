#!/usr/bin/env bash
# Run AutoPatch's original artifact flows non-interactively (inside the dev container).
#  1. PCEvaluation/Script.sh: link the shipped Hotpatch_CVE_10021.bc with test.c and run it,
#     using LLVM 13 as `clang`/`llvm-link`/`llc` (as the authors did).
#  2. PCEvaluation/Script_withoutlink.sh: expected to FAIL (hotpatch symbol missing).
#  3. AutoPatchFirstPass (-instrumentcode) on CVE-2020-10021 patchedFunc.c, is-patched=false
#     (no patch line numbers needed), same opt flags as Scripts/instrument.sh.
# Work happens in a temp copy; /opt/AutoPatch is never modified.
set -euo pipefail

W=$(mktemp -d /tmp/autopatch-smoke.XXXX)
echo "workdir: $W"
export PATH=$LLVM_BUILD_DIR/bin:$PATH   # unversioned clang/opt/llc = LLVM 13 for this script

echo "== 1. PCEvaluation/Script.sh (with hotpatch)"
cp -r /opt/AutoPatch/PCEvaluation "$W/pc" && rm -f "$W/pc/my_program" "$W/pc/linked."* "$W/pc/test.bc"
(cd "$W/pc" && bash Script.sh)

echo "== 2. PCEvaluation/Script_withoutlink.sh (expected to fail)"
cp -r /opt/AutoPatch/PCEvaluation "$W/pc2" && rm -f "$W/pc2/my_program" "$W/pc2/linked."* "$W/pc2/test.bc"
if (cd "$W/pc2" && bash Script_withoutlink.sh); then
  echo "UNEXPECTED: ran without the hotpatch"; exit 1
else
  echo "failed as expected"
fi

echo "== 3. AutoPatchFirstPass on CVE-2020-10021"
cp "/opt/AutoPatch/Testcases/CVE Dataset/CVE-2020-10021(auto)/patchedFunc.c" "$W/patchedFunc.c"
clang-13 -O0 -g -S -emit-llvm -o "$W/patchedFunc.ll" -c "$W/patchedFunc.c"
opt-13 -S -enable-new-pm=0 -load "$LLVM_BUILD_DIR/lib/LLVMAutoPatchFirst.so" -instrumentcode \
  -is-patched=false -func-patch-name= "$W/patchedFunc.ll" -o "$W/patchedFunc-inst.ll"
llvm-as-13 "$W/patchedFunc-inst.ll" -o "$W/patchedFunc-inst.bc"
echo "instrumented IR: $W/patchedFunc-inst.ll ($(wc -l < "$W/patchedFunc-inst.ll") lines," \
     "$(grep -c 'call' "$W/patchedFunc-inst.ll") call sites vs $(grep -c 'call' "$W/patchedFunc.ll") before)"
echo "== AutoPatch smoke test passed"

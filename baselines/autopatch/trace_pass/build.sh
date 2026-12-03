#!/usr/bin/env bash
# Build LLVMAutoPatchSecondTrace.so: the original AutoPatchSecondPass (from /opt/AutoPatch,
# untouched) plus print statements that report the chosen trampoline (see make_traced.py).
# Same compiler and flags as the LLVM 13 build tree. Output stays in this directory.
set -euo pipefail
cd "$(dirname "$0")"
SRC=/opt/AutoPatch/Passes/AutoPatchSecondPass/AutoPatchSecondPass.cpp
python3 -I make_traced.py "$SRC" traced.cpp
diff -u "$SRC" traced.cpp > trace.patch || true
CXX=$(grep '^CMAKE_CXX_COMPILER:' "$LLVM_BUILD_DIR/CMakeCache.txt" | cut -d= -f2)
# shellcheck disable=SC2046
"$CXX" -shared -fPIC -O2 $("$LLVM_BUILD_DIR/bin/llvm-config" --cxxflags) \
  traced.cpp -o LLVMAutoPatchSecondTrace.so
echo "built $(pwd)/LLVMAutoPatchSecondTrace.so with $CXX ($(grep -c '^+[^+]' trace.patch) added lines, $(grep -c '^-[^-]' trace.patch) removed)"

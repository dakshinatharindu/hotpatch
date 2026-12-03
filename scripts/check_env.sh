#!/usr/bin/env bash
# E0: environment check. Run inside the dev container. Prints tool versions and runs tiny
# functional checks. Exit code = number of failed checks.
#   scripts/check_env.sh | tee results/e0/env.txt
set -uo pipefail

fails=0
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

ok()   { printf '  [ok]   %s\n' "$*"; }
bad()  { printf '  [FAIL] %s\n' "$*"; fails=$((fails+1)); }
ver()  { # ver <label> <cmd...>: print first line of version output
  local label=$1; shift
  if out=$("$@" 2>&1 | grep -m1 -v '^$'); then ok "$label: $out"; else bad "$label: not found ($*)"; fi
}

echo "== host"
echo "  date: $(date -Iseconds)   kernel: $(uname -r)   os: $(. /etc/os-release; echo "$PRETTY_NAME")"

echo "== LLVM 22 (PATH: our passes, sanitizers)"
ver clang        clang --version
ver opt          bash -c 'opt --version | grep -m1 -i version'
ver llvm-config  llvm-config --version

echo "== LLVM 13 (AutoPatch fork, \$LLVM_BUILD_DIR=${LLVM_BUILD_DIR:-unset})"
ver clang-13     clang-13 --version
ver opt-13       bash -c 'opt-13 --version | grep -m1 -i version'
ver llvm-link-13 bash -c 'llvm-link-13 --version | grep -m1 -i version'
for p in LLVMAutoPatchFirst LLVMAutoPatchSecond; do
  so=$LLVM_BUILD_DIR/lib/$p.so
  [ -f "$so" ] && ok "$p.so present" || bad "$p.so missing"
done
if opt-13 -enable-new-pm=0 -load "$LLVM_BUILD_DIR/lib/LLVMAutoPatchFirst.so" -help 2>/dev/null | grep -q -- '-instrumentcode'; then
  ok "opt-13 loads AutoPatchFirst (-instrumentcode)"; else bad "opt-13 cannot load AutoPatchFirst"; fi
if opt-13 -enable-new-pm=0 -load "$LLVM_BUILD_DIR/lib/LLVMAutoPatchSecond.so" -help 2>/dev/null | grep -q -- '-patching'; then
  ok "opt-13 loads AutoPatchSecond (-patching)"; else bad "opt-13 cannot load AutoPatchSecond"; fi
[ -d /opt/AutoPatch ] && ok "/opt/AutoPatch @ $(git -c safe.directory=/opt/AutoPatch -C /opt/AutoPatch rev-parse --short HEAD 2>/dev/null)" || bad "/opt/AutoPatch missing"
[ -d ~/AutoPatchWorkspace/Passes ] && ok "~/AutoPatchWorkspace present" || bad "~/AutoPatchWorkspace missing"

echo "== KLEE / solvers"
ver klee         klee --version
ver z3-cli       z3 --version
echo "  klee links: $(ldd "$(command -v klee)" | grep -o 'libz3[^ ]*' | head -1) (apt), CLI on PATH is the venv's z3-solver"
cat > "$TMP/k.c" <<'EOF'
#include <klee/klee.h>
int main(void){ int x; klee_make_symbolic(&x,sizeof x,"x"); if (x > 10) return 1; return 0; }
EOF
if clang-13 -I"${KLEE_INCLUDE_DIR:-/usr/local/include}" -emit-llvm -c -g -O0 -Xclang -disable-O0-optnone \
     "$TMP/k.c" -o "$TMP/k.bc" 2>/dev/null \
   && klee --output-dir="$TMP/klee-out" --libc=uclibc --posix-runtime "$TMP/k.bc" >"$TMP/klee.log" 2>&1 \
   && grep -q 'generated tests = 2' "$TMP/klee.log"; then
  ok "KLEE (uclibc+POSIX) explores 2 paths"; else bad "KLEE smoke test (see log below)"; sed 's/^/    /' "$TMP/klee.log" | tail -5; fi

echo "== sanitizers (LLVM 22)"
printf '#include <stdlib.h>\nint main(int c,char**v){int*a=malloc(4*sizeof(int));a[c+3]=1;free(a);return 0;}\n' > "$TMP/asan.c"
if clang -g -fsanitize=address,undefined "$TMP/asan.c" -o "$TMP/asan" 2>/dev/null \
   && ! "$TMP/asan" >/dev/null 2>"$TMP/asan.log" && grep -q 'heap-buffer-overflow' "$TMP/asan.log"; then
  ok "ASan detects heap-buffer-overflow"; else bad "ASan smoke test"; fi

echo "== Python ($(command -v python))"
ver python python --version
export PYTHONWARNINGS=ignore
python - <<'EOF' || fails=$((fails+1))
import importlib, logging
logging.getLogger("angr").setLevel(logging.CRITICAL)
for m in ["angr", "z3", "yaml", "pandas", "matplotlib", "angr.claripy"]:
    try:
        mod = importlib.import_module(m)
        v = getattr(mod, "__version__", None) or (mod.get_version_string() if m == "z3" else "?")
        print(f"  [ok]   {m} {v}")
        if m == "angr":
            import importlib.util as u
            print(f"  [info] unicorn engine: {'yes' if u.find_spec('unicorn') else 'not installed (optional, angr runs without it)'}")
    except Exception as e:
        print(f"  [FAIL] {m}: {e}")
        raise SystemExit(1)
EOF

echo "== firmware tools"
ver arm-none-eabi-gcc arm-none-eabi-gcc --version
ver qemu-system-arm   qemu-system-arm --version
ver gdb-multiarch     gdb-multiarch --version

echo "== misc"
ver cmake  cmake --version
ver ninja  ninja --version
ver claude claude --version
echo "  CLAUDE_CONFIG_DIR=${CLAUDE_CONFIG_DIR:-unset} ($(stat -c '%U' "${CLAUDE_CONFIG_DIR:-/nonexistent}" 2>/dev/null || echo missing))"

echo "== $fails failed check(s)"
exit "$fails"

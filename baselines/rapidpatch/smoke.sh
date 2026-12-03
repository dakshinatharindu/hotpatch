#!/usr/bin/env bash
# RapidPatch original artifact, run INSIDE the rapidpatch container:
#   scripts/dev.sh rapidpatch bash /workspace/baselines/rapidpatch/smoke.sh
#  1. QEMU demo (Docker/docker-qemu.md): build the STM32-P103 firmware with test_rapidpatch.sh
#     and drive the CLI: run 5 (vulnerable), run 6 (load CVE-2020-10062 patch), run 5 (fixed),
#     run 7 (CVE-2020-17445 unbounded-loop patch). Commands are typed one char at a time:
#     the emulated UART drops characters sent in a burst.
#  2. eBPF Toolchain (/opt/RapidPatch/Toolchain, AE head): gen + verify the README examples and
#     compare with the shipped .bin files. Works on a temp copy; nothing is modified in place.
set -uo pipefail

echo "== 1. QEMU demo (/work/RapidPatch @ $(git -C /work/RapidPatch rev-parse --short HEAD))"
type_cmd() { local s=$1 i; for ((i=0; i<${#s}; i++)); do printf '%s' "${s:i:1}"; sleep 0.05; done; printf '\r'; sleep 4; }
LOG=$(mktemp)
( sleep 30; type_cmd "run 5"; type_cmd "run 6"; type_cmd "run 5"; type_cmd "run 7"; printf '\001x' ) \
  | (cd /work && timeout 120 bash test_rapidpatch.sh) > "$LOG" 2>&1
sed -n '/^Start Qemu Test/,$p' "$LOG"
q_ok=1
grep -q 'The buggy function is still vulnerable!' "$LOG" || q_ok=0
grep -q 'The buggy function is fixed!' "$LOG"          || q_ok=0
[ "$(grep -c FILTER_DROP "$LOG")" -ge 2 ]                || q_ok=0
[ $q_ok = 1 ] && echo "-- QEMU demo: OK" || echo "-- QEMU demo: FAILED (full log: $LOG)"

echo "== 2. eBPF Toolchain (/opt/RapidPatch @ $(git -C /opt/RapidPatch rev-parse --short HEAD), $(clang --version | head -1))"
W=$(mktemp -d); cp -r /opt/RapidPatch "$W/RP"; cd "$W/RP/Toolchain"
t_ok=1
for t in test1 test2 test3; do
  python3 main.py gen "test-files/patches/$t.c" "$W/$t.bin" > "$W/$t.gen.log" 2>&1
  v=$(python3 main.py verify "$W/$t.bin" 2>&1 | grep -- '---->' | tail -1)
  if cmp -s "$W/$t.bin" "test-files/bin/$t.bin"; then same=identical; else same=DIFFERS; t_ok=0; fi
  printf '  %-6s %4s bytes, %-9s to shipped | verifier: %s\n' "$t" "$(stat -c%s "$W/$t.bin")" "$same" "${v:-<none>}"
done
[ $t_ok = 1 ] && echo "-- Toolchain: OK" || echo "-- Toolchain: FAILED"

[ $q_ok = 1 ] && [ $t_ok = 1 ] && echo "== RapidPatch smoke test passed" || { echo "== RapidPatch smoke test FAILED"; exit 1; }

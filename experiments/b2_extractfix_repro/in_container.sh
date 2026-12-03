#!/usr/bin/env bash
# B2: runs INSIDE the ExtractFix demo container (the authors' image, unchanged). From the HOST:
#   scripts/dev.sh extractfix bash /workspace/experiments/b2_extractfix_repro/in_container.sh [RUNS]
# 1. inventory of the image (subjects present, tools, setup.sh)    -> raw/inventory.txt
# 2. copy of the demo subject's small files (sources, driver, test)  -> third_party/extractfix-demo/
# 3. RUNS runs (default 3) of the demo command from demo.pdf, each from a pristine copy of
#    demo/libtiff-5321, with wall time, exit code, full log, and the result/log files it wrote
#    -> raw/run<i>/, raw/run<i>.log, raw/runs.txt
# Only /ExtractFix/demo/libtiff-5321 is touched (restored before each run); the container is --rm.
set -o pipefail
RUNS=${1:-3}
HERE=/workspace/experiments/b2_extractfix_repro
RAW=$HERE/raw
SRC=/workspace/third_party/extractfix-demo
OWNER=$(stat -c %u:%g /workspace)
EF=/ExtractFix
SUBJ=$EF/demo/libtiff-5321
rm -rf "$RAW" "$SRC"; mkdir -p "$RAW" "$SRC"
trap 'chown -R "$OWNER" "$RAW" "$SRC"' EXIT
log() { echo "[b2 $(date -u +%H:%M:%S)] $*" | tee -a "$RAW/progress.txt"; }

log "1. inventory"
{
  echo "== date (UTC)"; date -u
  echo "== host"; nproc; grep -m1 'model name' /proc/cpuinfo; free -g | head -2
  echo "== os"; head -3 /etc/os-release; uname -r
  echo "== / "; ls -la /
  echo "== /ExtractFix (depth 2)"; find $EF -maxdepth 2 | sort
  echo "== /ExtractFix/demo"; ls -la $EF/demo
  echo "== sizes"; du -sh $EF/* $EF/demo/* 2>/dev/null
  echo "== subject top level"; ls -la $SUBJ
  echo "== files named driver / test_case anywhere (other subjects?)"
  find / -xdev \( -name driver -o -name test_case \) -not -path '/proc/*' 2>/dev/null | head -200
  echo "== setup.sh"; cat $EF/setup.sh
  echo "== driver"; cat $SUBJ/driver
  echo "== git"; (cd $EF && git log --oneline -3 2>&1 | head -5)
  echo "== tools after setup.sh"
  ( cd $EF && source setup.sh >/dev/null 2>&1
    for t in klee clang clang++ llvm-config python python3 z3 gcc; do printf '%-12s %s\n' $t "$(command -v $t)"; done
    klee --version 2>&1 | head -4; clang --version 2>&1 | head -1; llvm-config --version 2>&1
    python --version 2>&1; python3 --version 2>&1; gcc --version 2>&1 | head -1
    echo "== env set by setup.sh (selected)"
    env | sort | grep -E '^(PATH|LD_LIBRARY_PATH|KLEE|LLVM|LOWFAT|EF|EXTRACTFIX|PYTHON|C_INCLUDE|CPATH|CC|CXX)='
    echo "== ExtractFix.py -h"; cd build && ./ExtractFix.py -h 2>&1 )
  echo "== build/ listing"; ls -la $EF/build
} > "$RAW/inventory.txt" 2>&1

log "2. copy subject's small files (data for inspection; never executed outside the image)"
( cd "$SUBJ" && find . -type f -size -2M \( -name '*.c' -o -name '*.h' -o -name driver \
    -o -name test_case -o -name '*.sh' -o -name '*.json' -o -name '*.txt' -o -name 'config*' \) \
    -exec cp --parents {} "$SRC/" \; )
du -sh "$SRC" | tee -a "$RAW/progress.txt"

log "3. demo runs"
cp -a "$SUBJ" /tmp/pristine-5321
for i in $(seq 1 "$RUNS"); do
  log "run $i/$RUNS"
  rm -rf "$SUBJ" "$EF"/demo/result* "$EF"/demo/logs
  cp -a /tmp/pristine-5321 "$SUBJ"
  touch /tmp/b2-marker; sleep 1
  t0=$(date +%s.%N)
  ( cd $EF && source setup.sh >/dev/null 2>&1 && cd build && \
    timeout 7200 ./ExtractFix.py -s ../demo/libtiff-5321 -t test_case -c driver \
      -b buffer_overflow -n tiffcrop -v ) > "$RAW/run$i.log" 2>&1
  rc=$?
  t1=$(date +%s.%N)
  wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}')
  echo "run=$i rc=$rc wall_s=$wall" | tee -a "$RAW/runs.txt"
  # every file this run created or modified
  find / -xdev -newer /tmp/b2-marker -type f -not -path '/proc/*' -not -path '/sys/*' \
    -not -path '/tmp/pristine-5321/*' -not -path '/workspace/*' 2>/dev/null | sort \
    > "$RAW/run$i.newfiles.txt"
  # keep results, logs, constraints and patched sources (small files only), preserving paths
  mkdir -p "$RAW/run$i"
  grep -E '/(result[0-9]*|logs)/|/(cfc|patch|fix_stm\.txt|constraints\.txt)$|\.json$|\.log$|tiffcrop\.c$' \
    "$RAW/run$i.newfiles.txt" | while read -r f; do
      [ "$(stat -c %s "$f")" -le 2097152 ] && cp --parents "$f" "$RAW/run$i/" 2>/dev/null
    done
  echo "  $(wc -l < "$RAW/run$i.newfiles.txt") files written, kept $(find "$RAW/run$i" -type f | wc -l)" \
    | tee -a "$RAW/progress.txt"
done
log "done; outputs in $RAW"

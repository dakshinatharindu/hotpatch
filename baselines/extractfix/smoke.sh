#!/usr/bin/env bash
# Run the ExtractFix demo exactly as in https://extractfix.github.io/demo.pdf.
# Runs INSIDE the extractfix container:
#   scripts/dev.sh extractfix bash /workspace/baselines/extractfix/smoke.sh
# Expected patch (from the PDF), demo/libtiff-5321:
#   992c994
#   <    for (s = 0; s < spp; s++)
#   ---
#   >    for (s;(((s)<(spp))&&((s)<=(7))); s++)
set -eo pipefail
cd /ExtractFix
source setup.sh
cd build
./ExtractFix.py -s ../demo/libtiff-5321 -t test_case -c driver -b buffer_overflow -n tiffcrop -v
# The PDF says demo/result0 and demo/logs; this image writes per-project dirs instead.
R=/ExtractFix/demo/libtiff-5321
for d in "$R"/result*; do
  echo "== $d"; ls "$d"
  for f in patch fix_stm.txt constraints.txt; do echo "-- $f"; cat "$d/$f" 2>/dev/null || true; done
done

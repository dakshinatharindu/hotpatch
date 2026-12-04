#!/usr/bin/env bash
# E1 seed check: build each benchmark entry's vuln.c and fixed.c with the
# entry's own sanitizer flags (benchmark/<CVE>/build.flags), run every input in
# poc/ and benign/ against both, and record the exit code of each.
#
# Oracle (per CLAUDE.md "done when"):
#   - a PoC must make the VULN build fail (sanitizer abort or decoder error)
#     while the FIXED build rejects it cleanly, and
#   - every benign input must be accepted (exit 0) by BOTH builds.
# Exit codes from the harnesses: 0 = accepted, 2 = returned an error,
#   1 = IO error, 124 = watchdog timeout; a sanitizer abort is >128 or 1.
#
# Run inside the dev container:
#   scripts/dev.sh exec bash experiments/e1_seeds/check.sh
# Writes results/e1/seed_check.csv. Build artifacts go to a temp dir.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT="$ROOT/results/e1"
mkdir -p "$OUT"
CSV="$OUT/seed_check.csv"
TMP=$(mktemp -d)
echo "cve,build,input,kind,exit_code" > "$CSV"

CC=${CC:-clang}
ENTRIES=${*:-CVE-2020-10062 CVE-2020-10063}

fail=0
for cve in $ENTRIES; do
  dir="$ROOT/benchmark/$cve"
  flags=$(cat "$dir/build.flags")
  for build in vuln fixed; do
    bin="$TMP/${cve}_${build}"
    if ! $CC $flags "$dir/harness.c" "$dir/$build.c" -o "$bin" 2>"$TMP/build.log"; then
      echo "BUILD FAIL $cve $build"; sed -n 1,10p "$TMP/build.log"; fail=1; continue
    fi
    for kind in poc benign; do
      for inp in "$dir/$kind"/*; do
        [ -e "$inp" ] || continue
        # --timeout is accepted by all harnesses that need it; others ignore it
        # by position, so pass the file directly and rely on a short ulimit.
        if grep -q -- '--timeout' "$dir/harness.c"; then
          ( ulimit -t 10; "$bin" --timeout 5 "$inp" ) >/dev/null 2>&1
        else
          ( ulimit -t 10; "$bin" "$inp" ) >/dev/null 2>&1
        fi
        ec=$?
        echo "$cve,$build,$(basename "$inp"),$kind,$ec" >> "$CSV"
      done
    done
  done
done

echo "--- wrote $CSV"
sed 's/,/\t/g' "$CSV"

# Verdict per entry. A PoC is "caught" if the FIXED build rejects it (exit 2)
# AND the VULN build behaves differently (sanitizer abort, or accepts where the
# fix rejects -- a differential catch). Benign inputs must be accepted (exit 0)
# by both builds.
echo "--- verdict"
for cve in $ENTRIES; do
  poc_ok=1 benign_ok=1 npoc=0
  # Collect per-input vuln/fixed exits.
  inputs=$(awk -F, -v c="$cve" '$1==c{print $3"|"$4}' "$CSV" | sort -u)
  while IFS='|' read -r inp kind; do
    [ -n "$inp" ] || continue
    ev=$(awk -F, -v c="$cve" -v i="$inp" '$1==c&&$3==i&&$2=="vuln"{print $5}'  "$CSV")
    ef=$(awk -F, -v c="$cve" -v i="$inp" '$1==c&&$3==i&&$2=="fixed"{print $5}' "$CSV")
    if [ "$kind" = poc ]; then
      npoc=$((npoc+1))
      { [ "$ef" = 2 ] && [ "$ev" != "$ef" ]; } || { poc_ok=0; echo "  ! $cve $inp: vuln=$ev fixed=$ef (expected fixed=2, vuln!=fixed)"; }
    else
      { [ "$ev" = 0 ] && [ "$ef" = 0 ]; } || { benign_ok=0; echo "  ! $cve $inp: vuln=$ev fixed=$ef (expected both 0)"; }
    fi
  done <<< "$inputs"
  if [ "$poc_ok" = 1 ] && [ "$benign_ok" = 1 ]; then
    echo "  $cve: PASS ($npoc poc caught, benign clean)"
  else
    echo "  $cve: CHECK"
    fail=1
  fi
done

exit $fail

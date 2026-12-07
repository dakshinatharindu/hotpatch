#!/usr/bin/env bash
# T1.2 filter check: build each by-hand filter harness against the UNMODIFIED
# vulnerable function (benchmark/<cve>/vuln.c, compiled with the entry's own
# sanitizer flags), run every poc/ and benign/ input through every candidate
# filter, and record what the filter decided and what happened.
#
# A patch-point filter is good when it DROPs every PoC (so the vulnerable code
# never runs on a crashing input) and PASSes every benign input (which the
# original then accepts, exit 0).
#
# Exit codes from the harnesses: 0 = accepted, 2 = blocked/rejected,
#   1 = IO/usage, 124 = watchdog; a sanitizer abort is nonzero (filter FAILED).
#
# Run inside the dev container:
#   scripts/dev.sh exec bash experiments/e3_seeds/check_filters.sh
# Writes results/e3/filter_check.csv.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/experiments/e3_seeds"
OUT="$ROOT/results/e3"
mkdir -p "$OUT"
CSV="$OUT/filter_check.csv"
TMP=$(mktemp -d)
CC=${CC:-clang}
echo "cve,filter,input,kind,op,exit_code" > "$CSV"

# cve : harness-source : space-separated filter names : needs --timeout?
run_cve() {
	local cve=$1 src=$2 filters=$3 timed=$4
	local dir="$ROOT/benchmark/$cve"
	local flags; flags=$(cat "$dir/build.flags")
	local bin="$TMP/${cve}_filt"

	if ! $CC $flags "$HERE/$src" "$dir/vuln.c" -o "$bin" 2>"$TMP/build.log"; then
		echo "BUILD FAIL $cve"; sed -n 1,20p "$TMP/build.log"; return 1
	fi

	local filt kind inp op ec out
	for filt in $filters; do
		for kind in poc benign; do
			for inp in "$dir/$kind"/*; do
				[ -e "$inp" ] || continue
				if [ "$timed" = yes ]; then
					out=$( ( ulimit -t 10; "$bin" --timeout 5 --filter "$filt" "$inp" ) 2>/dev/null )
				else
					out=$( ( ulimit -t 10; "$bin" --filter "$filt" "$inp" ) 2>/dev/null )
				fi
				ec=$?
				case "$out" in
					*op=DROP*) op=DROP ;;
					*op=PASS*) op=PASS ;;
					*)         op=ABORT ;;   # no line printed -> sanitizer abort
				esac
				echo "$cve,$filt,$(basename "$inp"),$kind,$op,$ec" >> "$CSV"
			done
		done
	done
}

run_cve CVE-2020-10062 mqtt_filters.c "full bytecount" no
run_cve CVE-2020-10063 coap_filters.c "full"           yes

echo "--- wrote $CSV"
sed 's/,/\t/g' "$CSV"

echo "--- verdict (good = every poc DROP, every benign accepted exit 0)"
fail=0
combos=$(awk -F, 'NR>1{print $1"|"$2}' "$CSV" | sort -u)
while IFS='|' read -r cve filt; do
	[ -n "$cve" ] || continue
	poc_bad=$(awk -F, -v c="$cve" -v f="$filt" \
		'$1==c&&$2==f&&$4=="poc"&&!($5=="DROP"&&$6==2){n++} END{print n+0}' "$CSV")
	ben_bad=$(awk -F, -v c="$cve" -v f="$filt" \
		'$1==c&&$2==f&&$4=="benign"&&!($5=="PASS"&&$6==0){n++} END{print n+0}' "$CSV")
	npoc=$(awk -F, -v c="$cve" -v f="$filt" '$1==c&&$2==f&&$4=="poc"{n++} END{print n+0}' "$CSV")
	nben=$(awk -F, -v c="$cve" -v f="$filt" '$1==c&&$2==f&&$4=="benign"{n++} END{print n+0}' "$CSV")
	if [ "$poc_bad" = 0 ] && [ "$ben_bad" = 0 ]; then
		echo "  $cve/$filt: PASS ($npoc poc dropped, $nben benign accepted)"
	else
		echo "  $cve/$filt: CHECK ($poc_bad/$npoc poc not-dropped, $ben_bad/$nben benign not-accepted)"
		fail=1
	fi
done <<< "$combos"

exit $fail

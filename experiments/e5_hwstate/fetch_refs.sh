#!/usr/bin/env bash
# T1.4 step 1: fetch the reference material behind labels.csv (untrusted data, read only).
# Output under third_party/ (git-ignored); existing files are skipped.
#   - NVD records (fetch_nvd.py, ~7 min) and their summary nvd_refs.tsv
#   - Hoedur / Fuzzware bug-detail files, pinned to the commits read on 2026-12-07
#   - Zephyr GHSA advisories, GitHub global advisories, Zephyr docs pages
#   - upstream source files used to decide where a check runs (ISR / thread)
# GitHub API calls: 2 tree listings + 13 repo advisories + 3 global advisories
# (unauthenticated limit is 60/h). Everything else is github.com / raw web.
#
#   bash experiments/e5_hwstate/fetch_refs.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
R=third_party/e5-refs
get() { [ -s "$2" ] && return 0; mkdir -p "$(dirname "$2")"; curl -sSfL -A research-client -o "$2" "$1" || { echo "FAIL $1"; rm -f "$2"; }; }

# 1. NVD
python3 -I experiments/e5_hwstate/fetch_nvd.py
python3 -I experiments/e5_hwstate/nvd_refs.py

# 2. Fuzzing-artifact bug details (pinned commits)
artifact() {  # repo sha dir-prefix-regex outdir
  local tree="$4/tree.json"
  get "https://api.github.com/repos/$1/git/trees/$2?recursive=1" "$tree"
  python3 -I -c '
import json, re, sys
for e in json.load(open(sys.argv[1]))["tree"]:
    if e["type"] == "blob" and re.match(sys.argv[2], e["path"]) and not e["path"].endswith(".gitkeep"):
        print(e["path"])' "$tree" "$3" |
  while read -r p; do get "https://raw.githubusercontent.com/$1/$2/$p" "$4/files/$p"; done
}
artifact fuzzware-fuzzer/hoedur-experiments 2babc78b72b1331b3122c11f170e9367132b8aa2 \
  '04-prev-unknown-vulns/(bug-details/|building/riot/patches/fix_CVE)' $R/hoedur
artifact fuzzware-fuzzer/fuzzware-experiments 1b03b728ea660b777571bf2a6c1ecfa9072f0bf5 \
  '03-fuzzing-new-targets/bug-details/' $R/fuzzware

# 3. Advisories: Zephyr repo GHSAs (from NVD refs), global GHSAs for CVEs without one
for g in GHSA-3gvq-h42f-v3c7 GHSA-hg2w-62p6-g67c GHSA-gc66-xfrc-24qr GHSA-94jg-2p6q-5364 \
         GHSA-27r3-rxch-2hm7 GHSA-w44j-66g7-xw99 GHSA-p86r-gc4r-4mq3 GHSA-fj4r-373f-9456 \
         GHSA-w525-fm68-ppq3 GHSA-c7fq-vqm6-v5pf GHSA-xvvm-8mcm-9cq3 GHSA-fx9g-8fr2-q899 \
         GHSA-wc2h-h868-q7hj; do
  get "https://api.github.com/repos/zephyrproject-rtos/zephyr/security-advisories/$g" $R/ghsa/$g.json
done
for c in CVE-2021-3329 CVE-2023-1422 CVE-2023-1423; do
  get "https://api.github.com/advisories?cve_id=$c" $R/ghsa/global_$c.json
done
for y in 2022 2023; do
  get "https://docs.zephyrproject.org/latest/security/vulnerabilities/$y.html" $R/zephyr-docs/$y.html
done

# 4. Context: where does the check run? (ref path) -> third_party/e5-fixes/<repo>/files/<ref>/<path>
while read -r repo ref path; do
  get "https://raw.githubusercontent.com/$repo/$ref/$path" "third_party/e5-fixes/${repo/\//__}/files/$ref/$path"
done <<'EOF'
zephyrproject-rtos/zephyr v2.1.0 subsys/usb/class/mass_storage.c
zephyrproject-rtos/zephyr v2.1.0 subsys/usb/usb_device.c
zephyrproject-rtos/zephyr v2.1.0 drivers/usb/device/usb_dc_stm32.c
zephyrproject-rtos/zephyr v3.3.0 drivers/bluetooth/hci/h4.c
zephyrproject-rtos/zephyr v3.3.0 subsys/bluetooth/host/buf.c
EOF
echo "fetch_refs: done"

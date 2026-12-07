#!/usr/bin/env bash
# T1.3 provenance: list the candidate CVEs that come from the LOCAL artifacts,
# so the inventory's set-membership is reproducible. This does NOT write the
# inventory CSV -- that is curated by hand in results/e1/inventory.csv with
# upstream-verified fields (fix commits, components) and honest `unknown`s.
#
# It only reads third-party clones (as untrusted data) and prints.
#   scripts/dev.sh exec bash experiments/e1_inventory/collect_candidates.sh
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
AP="$ROOT/third_party/AutoPatch/Testcases/CVE Dataset"
RP="$ROOT/third_party/RapidPatch"

echo "=== AutoPatch public set (dirs in the CVE Dataset) ==="
ls "$AP" 2>/dev/null | sed 's/(auto)//' | sort -u

echo
echo "=== CVE IDs referenced anywhere in the RapidPatch artifact ==="
grep -rhoE 'CVE-[0-9]{4}-[0-9]{3,5}' "$RP" 2>/dev/null | grep -v '/\.git/' | sort -u

echo
echo "NOTE: RapidPatch's full ~62-CVE evaluation set is in the paper, NOT the"
echo "artifact (only MQTT/CoAP/USB-MSC demos + a few eBPF examples ship here)."
echo "Fuzzware/Hoedur reproducer CVEs need those artifact repos (not cloned)."
echo "See experiments/e1_inventory/sources.md for the batch-2 plan."

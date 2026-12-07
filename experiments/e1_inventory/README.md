# E1 inventory (task T1.3)

The master candidate-CVE list for the study. One row per candidate in
`results/e1/inventory.csv`; provenance, searches and the batch-2 plan in
`sources.md`.

```sh
# reproduce the set-membership that comes from the local artifacts:
scripts/dev.sh exec bash experiments/e1_inventory/collect_candidates.sh
```

`collect_candidates.sh` only lists what the AutoPatch/RapidPatch clones contain
(reads them as untrusted data, prints). The CSV itself is **curated by hand**
with upstream-verified fields (fix commits via `gh`, components from code,
advisory IDs), and honest `unknown`s where nothing could be confirmed — never an
invented hash or PoC (CLAUDE.md).

**Columns:** `cve, project, component, bug_class, vuln_commit, fix_commit,
fix_release, poc_source, poc_format, crash_signal, in_sets, status, notes`.
Dates are deferred to T3.2.

**Batch 1 (done 2026-12-04):** 15 rows — the 2 seeds (complete) + AutoPatch's 13
+ the two RapidPatch MQTT extras (10070/10071). 8/15 have a verified fix commit,
6/15 have a usable PoC source.

**Batch 2 (done 2026-12-04):** grew to **64 rows**. Added Fuzzware 12 + Hoedur 38
(reproducer-backed, via the GitHub API — no clone) and 11 curated Zephyr
network/parser candidates. The full ~85-CVE Zephyr pool is enumerated in
`zephyr_advisories_2017-2025.md`; the fuzzing sets in `fuzzing_artifacts.md`.
24 CVEs ship a `.bin` reproducer — the only ready crash inputs in the inventory.
**Open:** RapidPatch's full ~62 is paper-only (deferred). See `sources.md`.

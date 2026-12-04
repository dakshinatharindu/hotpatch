# E1 seeds (task T1.1)

Builds the two seed benchmark entries from their extracted `vuln.c`/`fixed.c`
and confirms, on the x86-64 host in the dev container, that each PoC breaks the
vulnerable build while the fixed build rejects it and benign inputs pass both.

```sh
scripts/dev.sh exec bash experiments/e1_seeds/check.sh
# or a single entry:
scripts/dev.sh exec bash experiments/e1_seeds/check.sh CVE-2020-10062
```

Writes `results/e1/seed_check.csv` (one row per input × build) and prints a
per-entry PASS/CHECK verdict. Sanitizer flags live in each entry's
`benchmark/<CVE>/build.flags`; they differ per CVE (see each entry's
`notes.md`), which is itself a finding — some embedded integer-overflow bugs
have no signal under plain ASan/UBSan.

The extracted sources under `benchmark/` are the data; this script is the only
code. The upstream Zephyr files they were extracted from were fetched to
`third_party/zephyr-files/` (git-ignored) at the vuln/fix commits recorded in
each `meta.yaml`.

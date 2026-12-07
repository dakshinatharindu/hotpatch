# E3 seeds, by hand (task T1.2)

The whole day-zero idea on the two seed CVEs, before any tooling: for each seed
derive the crash-free condition, enumerate the AutoPatch-style patch points on
the PoC's path, write the filter at each by hand, and run each filter **in front
of the unmodified vulnerable function** (`benchmark/<cve>/vuln.c`, built with the
entry's own sanitizer flags). A good patch-point filter DROPs every PoC — so the
vulnerable code never runs on a crashing input — and PASSes every benign input,
which the original then accepts.

```sh
scripts/dev.sh exec bash experiments/e3_seeds/check_filters.sh
```

Writes `results/e3/filter_check.csv` (one row per input x filter) and prints a
per-filter verdict. The structured manual results, patch-point tables, DROP side
effects and comparisons are in `results/e3/CVE-2020-10062.json` and
`results/e3/CVE-2020-10063.json`; the walk-throughs are in each entry's `notes.md`.

- `filter_abi.h` — PASS/DROP/REDIRECT contract, mirroring RapidPatch's eBPF
  `ebpf_helper.h` (`set_return(op, rc)`).
- `mqtt_filters.c` — CVE-2020-10062 filters (`full`, `bytecount`) at the
  `packet_length_decode` entry patch point. `full` is the same predicate as
  RapidPatch's expert filter, but bounds every read against `buf->end`.
- `coap_filters.c` — CVE-2020-10063 filter (`full`) at the `coap_packet_parse`
  entry: a replay of the option walk with overflow-checked adds.

The filters read a copy of the live values and never mutate the state the
original uses; on PASS the real function runs, on DROP it does not. `vuln.c` is
unchanged — these filters are the only new code.

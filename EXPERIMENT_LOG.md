# Experiment log

Append-only. One entry per session: date, what ran, result, surprises, next step.

## 2026-12-02 — Dev container (pre-E0) + E0 environment check

**What ran**
- Read AutoPatch's README, Passes/README, Scripts/*.sh, "LLVM Modifications" (commit `9ab6ba0`)
  and the ExtractFix demo PDF (https://extractfix.github.io/demo.pdf).
- Built `docker/Dockerfile` target `dev` (`hotpatch-dev`, 9.9 GB). The LLVM 13 build (clang +
  compiler-rt, X86+ARM, assertions) took 383 s of ninja on 20 cores.
- Pulled `gaoxiang9430/extractfix:demo` (image created 2020-04-04, 6.6 GB) as target
  `extractfix`.
- `scripts/check_env.sh` → `results/e0/env.txt`: 0 failed checks.
- `scripts/smoke_autopatch.sh`: PCEvaluation `Script.sh` links the shipped
  `Hotpatch_CVE_10021.bc` and runs ("Process is successful"). `Script_withoutlink.sh` fails
  with an undefined `filter_10021`, as the authors intended. AutoPatchFirstPass on
  CVE-2020-10021 `patchedFunc.c` (is-patched=false) inserted 6 trampolines.
- AutoPatch's own `Scripts/instrument.sh`, run unmodified (answer `false`), works:
  ninja rebuilds only the pass (2 steps), then opt runs.
- `scripts/smoke_extractfix.sh`: ExtractFix fixes libtiff-5321 with the patch the PDF gives,
  `for (s;(((s)<(spp))&&((s)<=(7))); s++)` (constraint `s >= spp || s < 8`). It also emits a
  second candidate in `result1`.

**Versions**: LLVM 22.1.8 (PATH), LLVM 13.0.1 + AutoPatch mods (`*-13`), KLEE 3.1 (Z3 4.8.12
lib), Python 3.12.16, angr 10.0.7, z3-solver 5.3.3, arm-none-eabi-gcc 10.3.1, QEMU 6.2.0,
Claude Code 2.1.334.

**Surprises**
- AutoPatch's README puts the passes in `Transforms/`, but its scripts copy them to
  `Transforms/AutoPatch/<Pass>/`. A symlink fixes this (DECISIONS.md).
- AutoPatch's `LLVM_ENABLE_PROJECTS` includes `tools`, and its apt list includes clang-9. Neither
  works on 22.04, and neither is needed.
- The ExtractFix PDF says its output goes to `demo/result0` and `demo/logs`. The image actually
  writes to `demo/libtiff-5321/result{0,1}`. ExtractFix also prints "execution time (in
  minutes) is: 42.04" for a run that took about 1 min wall-clock, so the unit label looks wrong
  (probably seconds).
- The ExtractFix patch carries `LOWFAT_*` instrumentation noise, as the PDF warns.
- The AutoPatch CVE dataset does not record the official-patch line numbers that
  `instrument.sh`/`analysis.sh` ask for. We will have to recover them from the upstream fixes
  (E1).
- The first build died on an archive.ubuntu.com timeout. We added apt retries.

**Next step**: CLAUDE.md checklist item 3, asking before cloning RapidPatch into
`third_party/`. Then E1 for CVE-2020-10062 and CVE-2020-10063.

## 2026-12-02 (session 2) — B1: reproduce AutoPatch's board-independent results

**What ran** (`experiments/b1_autopatch_repro/`, all with the original pass `.so` files, `/opt/AutoPatch`
untouched; whole pipeline reruns in ~25 s):
- `recover_inputs.py`: the artifact does not record the analysis.sh inputs (patch lines,
  filter/replace). Searched every contiguous line range × {filter, replace} per shipped hotpatch,
  replaying AutoPatchSecondPass on the *shipped* `patchedFunc-inst.bc`; kept exact output matches.
  → `results/b1/recovered_inputs.json`. Chosen inputs in `inputs.csv` (method: manual pick from
  the automated match set).
- `trace_pass/`: copy of AutoPatchSecondPass + print statements (`make_traced.py`, 35 added lines,
  no logic change) to report which trampoline was chosen (paper's "Trigger"). Its hotpatches are
  byte-identical to the original `.so` in 26/26 runs.
- `run.py 30`: per case, (a) replay on the shipped instrumented IR, (b) from today's
  `patchedFunc.c` through both passes; compare with shipped hotpatch; time passes (30 runs);
  compile as analysis.sh does → `results/b1/autopatch_repro.{csv,json}`,
  `autopatch_extras.json`, `autopatch_summary.json`. Paper values: `paper_table4.csv`
  (Table 4, arXiv 2408.15372v1).

**Result vs paper Table 4 (13 hotpatches = 12 CVEs, 16528 has two)**

| Paper claim | Reproduced? |
|---|---|
| Hotpatch generated for all 13 | yes, 13/13 |
| Hotpatch content (shipped `Results/`) | replay exact 11/13 (+10021 exact vs shipped `.bc`); 13/13 equal after `opt -O2`; from source 13/13 equal after `-O2` |
| Trigger column (E/C/I) | **13/13** (E 9, C 3, I 1), replay and from source |
| Memory (B) | 11/13 directly; 13/13 once two cases are explained (below) |
| Analysis time, mean 0.59 ms/CVE (0.55 per hotpatch), max 0.9 | ours 0.23 ms mean, max median 0.3 ms (Core Ultra 7 265F); same order |
| Instrumentation time, mean 0.15 ms/function | ours 0.06 ms |
| IR lines | 4/13 equal, 7/13 within ±1 (our metric: instruction lines in all function bodies) |
| PCEvaluation (10021 on PC) | runs with shipped and with regenerated hotpatch, same output |

**Not reproduced (skipped or impossible)**
- Board-only: hotpatch exec time, dispatch overhead, trampoline cycles, app latency increase,
  Table 5 cross-board. Skipped as agreed.
- Instrumentation memory overhead (Zephyr 11 %, FreeRTOS 8 %): needs the authors' instrumented
  RTOS builds, which are not in the artifact.
- Effectiveness 56/62 and Appendix Table 7 (50 CVEs): the artifact has inputs only for the 13
  Table 4 hotpatches.
- "Patch lines" column: taken from RapidPatch per the paper, not produced by AutoPatch.

**Surprises**
- Memory (B) = size of the analysis.sh `.o` after LLVM 13 `llvm-strip --strip-all`, a step not
  in analysis.sh (the paper says "executable file"). Compile+strip of the shipped `.bc`
  reproduces 10/13 shipped `.o` byte for byte; the other shipped `.o` are unstripped (16524, 10062)
  or older (10021). Stripping drops the symbol table and all relocations; 16528_1 and 16528_2 each
  have 4 `.text` relocations that the stripped object no longer carries.
- 10021: shipped `Hotpatch_CVE_10021.ll` does not parse. A dead `load n` was deleted by hand,
  leaving a numbering gap. The shipped `.bc` still has it (equals our replay). The hand-edited
  version compiles to the shipped `.o` (960 B) and to the paper's 528 B stripped; ours is 532 B.
- 10062: paper's 780 B = 392 (line-25 check) + 388 (line-38 check, shipped as `10062_2`): two
  hotpatches counted as one.
- 10063 and 10062_2 were made by an older pass version (no r3/r6/r7 prologue loads, unnamed
  allocas): same filter after `-O2`, not textually equal.
- 6/13 dataset sources drifted from the IR shipped beside them (5 line shifts; 10028 gained a
  `printf`). FirstPass with recovered inputs reproduces all 13 shipped `-inst.ll` exactly.
- The pass output is often insensitive to the patch lines: e.g. 22/30 ranges for 2784 and 61/306
  for 16524 give the identical hotpatch (single-trampoline functions: everything from entry to the
  check is copied).
- Live values are bound positionally: the k-th local used by the patch = `r[k % 4]` of the
  exception frame, whatever register or stack slot holds it. Bug: `r3` is loaded from slot 2 (r2).
  It reaches a read in 1/13 (10023); in 16524, 10028, 17445 the r3 local is overwritten first.
- Redirect target is hard-coded `pc + 4`; analysis.sh asks for an offset but never passes it.
- 10023 (replace) hotpatch, identical to shipped: loop index `i` from the wrong slot, `j`
  uninitialized (feeds memmove src and length), and op = DROP stored in the block every path
  reaches. Host probe (`pc_probe.c`): DROP for a benign frame (shift = 0). 10062 behaves as
  expected (PASS bytes=2, DROP bytes=4). Probe 2/3 as expected. The paper's functional
  equivalence claim rests on manual review only.
- Dataset functions are reductions of RapidPatch's eBPF filters (raw offsets such as
  `pxNetwork + 24`, uninitialized locals), not upstream code. They can't serve as our benchmark
  (consistent with CLAUDE.md).

**For the day-zero project**
- The analysis pass is deterministic and replayable, a usable baseline for E2/E4.
- 9/13 triggers are the function entry: in these reductions the patch point is trivially close.
  E2 on real upstream functions will tell whether that holds.
- AutoPatch does not solve value binding (positional r0–r3). That is our -Os open question.

**Next step**: B2, reproduce ExtractFix's demo results (image `extractfix`). Then E1.

## 2026-12-03 — RapidPatch baseline in the container

**What ran**
- Cloned RapidPatch into `third_party/RapidPatch` (ArtifactEvaluation branch `2c4fdde`,
  submodules Runtime `bcde147`, Toolchain `32e35d5`, VulDevices `ca89a97`). `master` holds only
  a README.
- Added the `rapidpatch` target (authors' image `cbackyx/rapidpatch-ae:v2`, Ubuntu 20.04,
  created 2021-11-15, plus clang-10 and the Toolchain's Python deps).
- `scripts/smoke_rapidpatch.sh`, both parts pass:
  - QEMU demo (STM32-P103, fixed patch point): `run 5` prints "length is -1 … still
    vulnerable". `run 6` loads the CVE-2020-10062 patch. `run 5` then gives `FILTER_DROP` and
    "fixed". `run 7` (CVE-2020-17445, unbounded-loop patch) gives `FILTER_DROP`.
  - eBPF Toolchain: `gen` reproduces the shipped `test1/2/3.bin` byte-for-byte. `verify` calls
    test1/test3 filter patches and test2 "not a filter-patch" (it writes memory, as the README
    says).

**Surprises**
- With LLVM 22, the Toolchain emits BPF v3 opcodes that its own disassembler reports as
  "unknown instruction 0x56". Pinning clang 10 fixed it (DECISIONS.md).
- `test_cve1.bin` and `test_cve2.bin` cannot be reproduced with either Toolchain version
  (448/256 bytes vs 720/280 shipped). Their `.json` install address for test_cve1 matches
  (`0x080079d0`); test_cve2's does not (`symbol.map` changed after the shipped file was made).
  The shipped JSON uses Windows paths, so the authors built on Windows.
- At the AE-branch head, `VulDevices/qemu-stm32-p103/CMakeLists.txt` sets
  `TOOLCHAIN_PREFIX /Applications/ARM/` (macOS), so a fresh build from that commit would need an
  override. The image's older commit sets `/work/gcc-arm-…` and builds.
- RapidPatch's code mentions only 8 CVE IDs (CVE-2018-9989; CVE-2020-10021/10023/10062/10063/
  10070/10071/17445). Only 10062 and 17445 have runnable ports (QEMU + Toolchain examples);
  10021/10062/10063 also have nRF52840 prebuilt Zephyr images. The paper's larger CVE table is
  not in the repo as code, which matters for F1.
- The QEMU UART drops characters typed in a burst. The smoke test types one char per 50 ms.

**Next step**: E1 for the seed CVEs CVE-2020-10062 and CVE-2020-10063. RapidPatch's
`dummy_cve` port of 10062 and its eBPF filter are a ready reference for the PoC and the
"official-patch-equivalent" filter.

## 2026-12-03 — Paper direction and task list

**What ran**
- No experiments. Literature and artifact research for the paper direction, written up in
  `PAPER_PLAN.md`.
- The user's answers to its §9 questions are folded in (DECISIONS.md). `TASKS.md` splits the work
  into tasks run one prompt at a time.

**Result**
- Thesis: a crash input is enough to protect deployed MCU firmware if generation finds a safe
  decision point: a pure, time-bounded check exists there, and rejecting from there leaves the
  device consistent.
- Phase 1 = T1.1–T1.12, ending with the go/no-go gates G1–G4.

**Surprises**
- None of the 2017–2025 Zephyr advisories includes a PoC.
- RapidPatch's 62-CVE table exists only in the paper (Table 7), not in its repo.
- RapidPatch and AutoPatch both excluded the six AMNESIA:33 CVEs that have no official fix. These
  are exactly the day-zero cases.

**Next step**: T1.1, the seed CVEs as benchmark entries.

## 2026-12-03 — Repo tidy

- Tagged `3ecac8e` as `baseline-repro-2026-12`. Moved the AutoPatch, ExtractFix and RapidPatch
  reproductions into `baselines/` (paths inside the scripts and docker/README.md updated). Older
  log entries keep their original paths, which are valid at that tag.
- Nothing was re-run after the move; `py_compile` and `bash -n` pass, and the scripts' relative
  paths resolve.

## 2026-12-03 — T1.1: seed CVEs as benchmark entries (E1)

**What ran**
- Resolved both seeds upstream: CVE-2020-10062 fix `1ad165a62d20` (PR 23821, v2.3.0),
  CVE-2020-10063 fix `e6204a982ec7` (PR 24435, v2.3.0). Fetched the needed files at the fix
  commit and its parent into `third_party/zephyr-files/` (git-ignored).
- Extracted `vuln.c`/`fixed.c` (functions verbatim, logging stubbed) + host `harness.c` for
  `benchmark/CVE-2020-10062/` and `benchmark/CVE-2020-10063/`. PoCs hand-built from the fix,
  benign inputs from Zephyr's own MQTT/CoAP tests. `experiments/e1_seeds/check.sh` builds and
  runs everything; results in `results/e1/seed_check.csv`, inventory rows in
  `results/e1/inventory.csv`.

**Result** — both PASS (vuln breaks, fixed rejects, benign accepted by both):
- 10062: `poc/intoverflow_pkt_len.bin` (30 ff ff ff ff 7f) traps UBSan ("left shift of 127 by
  28 places") at the decoder; upstream vector `corrupted_pkt_len.bin` is caught differentially
  (vuln accepts len=0x1FFFFFFF, fixed -EINVAL). Crash-free condition: ≤4 length bytes AND
  length ≤ MQTT_MAX_PAYLOAD_SIZE.
- 10063: `poc/opt_delta_overflow.bin` traps at `*opt_delta += delta` (65535+65535→u16 wrap),
  fixed -EINVAL. Crash-free condition: no u16 overflow of opt_len/opt_delta/pos.

**Surprises**
- The two seeds need *different* sanitizer configs (recorded per entry in `build.flags`):
  10062 needs `unsigned-shift-base`; 10063's `u16 += u16` wrap is invisible to plain
  ASan/UBSan and only caught by `-fsanitize=integer`'s implicit-conversion check (and that
  check skips some compound assignments). An honest negative for F1/F4 and input to T2.1 triage.
- 10062's actual memory corruption does NOT reproduce on 64-bit (pointer-wrap in
  `mqtt_read_message_chunk` needs 32-bit; Muench et al.). We trap the root-cause integer
  overflow at the decoder instead. Downstream write is Phase 2 / board work.
- zsh quirk: a shell var named `path` aliases `$PATH`; the safety check also blocks `rm` inside
  `bash -c`. Fetch helper rewritten to a scratch script with download-to-temp-then-move.

**Next step**: T1.2 (work the seeds by hand: condition, patch points, filters, DROP side
effects), or T1.3 (inventory) — user picks.

## 2026-12-04 — T1.2: the seeds by hand (E3 manual, first look at E4)

**Ran.** `experiments/e3_seeds/check_filters.sh` — by-hand filter hotpatches at
AutoPatch-style patch points, each run in front of the unmodified `vuln.c` under
its sanitizers. Results in `results/e3/{filter_check.csv, CVE-2020-10062.json,
CVE-2020-10063.json}`; walk-throughs appended to both `notes.md`.

**Result.** All three filters good — every PoC DROPped, every benign PASSed and
then accepted:
- 10062 `full` and `bytecount`: 2/2 PoC dropped, 3/3 benign accepted (identical).
- 10063 `full`: 1/1 PoC dropped, 2/2 benign accepted.

**Findings.**
- 10062: crash-free condition reduces to "<= 4 length bytes"; the official fix's
  payload cap is redundant here (4-byte max == MQTT_MAX_PAYLOAD_SIZE). Clean lift
  to the function-entry patch point; matches RapidPatch's expert eBPF filter
  (ours additionally bounds reads against buf->end). A patch point at the loop
  *exit* (PP4) cannot block the trapping PoC — the overflow precedes it.
- 10063: a safe window exists, but the condition is over mid-loop sums. Lifted to
  function entry it becomes a whole-parser replay (loops + calls — F3 blockers);
  the small clean filter lives *inside the loop*, where the official fix put its
  checks. Motivates interior trampolines, not entry filters.
- RapidPatch ships an expert filter for 10062 but only a *trigger* for 10063.
  AutoPatch's 10063 patchedFunc.c is an incomplete excerpt (confirms the
  excerpt-only caveat in CLAUDE.md). DROP is side-effect-safe for both (pure
  decoders/parsers, caller drops the packet on error).

**Surprise.** The two seeds split cleanly into the two halves of the thesis: 10062
= clean entry-level lift; 10063 = safe window but interior patch point needed.

**Next.** T1.3 (CVE inventory) or T1.7 (patch-point pass; would let PP3 loop-header
filters run directly instead of via their lifted closure).

## 2026-12-04 — T1.3: CVE inventory, batch 1 (E1, F1)

**Ran.** Assembled the candidate-CVE inventory from the local artifacts +
upstream verification. `experiments/e1_inventory/{collect_candidates.sh,
sources.md,README.md}`; 13 new rows appended to `results/e1/inventory.csv`
(15 total). Fix PRs resolved to commits with `gh api`.

**Result.** 15 rows: 2 seeds (complete) + AutoPatch's 13 + RapidPatch's two MQTT
extras (10070, 10071). Projects: zephyr 8, FreeRTOS+TCP/Secure-Sockets 4,
picoTCP 2, mbed TLS 1. 8/15 have a verified fix commit; 6/15 have a usable PoC
source; 13 in the AutoPatch set, 7 in the RapidPatch set (artifact-confirmed).

**Findings.**
- CVE-2020-10070 (`mqtt_read_message_chunk`) is the **downstream OOB-write sink
  of seed 10062** — same PR #23821. Pairing 10062+10070 should reproduce the full
  memory corruption on a 32-bit/board build (the Muench gap noted in T1.1). 10071
  (`publish_decode`) is the same MQTT firmware. Both are strong near-term entries.
- CVE-2020-10024 is **ARM aarch32, not ARC** (corrected from the AutoPatch
  `do_syscall` excerpt) — commit c64bd9f179ab.
- Early F1 read: inputs are buildable from the fix for the parser CVEs
  (MQTT/CoAP), but the syscall/driver CVEs (10024/10028) have no isolated-parser
  crash signal and likely need the full stack (consistent with the T1.2 10063
  finding). No CVE here ships a packaged PoC file.
- AutoPatch's excerpts are confirmed stubs/partial (e.g. 2017-2784 is a bare
  stub; 10063 is an incomplete fragment per T1.2).

**Pending (batch 2, needs OK on downloads).** RapidPatch's full ~62 (paper table),
Zephyr advisories 2017-2025 (HTML scrape, cheap), Fuzzware/Hoedur reproducers
(artifact clones — size-check + ask). Recommended order in sources.md.

**Caveat.** The new fix-commit SHAs are PR-branch commits; Zephyr rebase-merges,
so the main SHA can differ (as for the seeds). Exact vuln/fix main SHAs are
resolved when a CVE becomes a benchmark entry (T1.10).

**Next.** Your call on batch 2 scope, or T1.4 (hardware-dependence) / T1.7
(patch-point pass) which don't depend on a finished inventory.

## 2026-12-04 — T1.3: CVE inventory, batch 2 (E1, F1)

**Ran.** Gathered the remaining candidate sources. Fuzzware/Hoedur CVE lists via
the GitHub API (no clone). Zephyr advisories 2017-2025 scraped (web). RapidPatch-62
attempted (paper-only, not resolved). New files
`experiments/e1_inventory/{zephyr_advisories_2017-2025.md, fuzzing_artifacts.md,
append_batch2_rows.py}`; sources.md updated.

**Result.** inventory.csv 15 -> **64 rows** (all 13 fields, no dup CVEs). Adds
Fuzzware 12 + Hoedur 38 (reproducer-backed) + 11 curated Zephyr network/parser
candidates. The full ~85-CVE Zephyr pool is enumerated in
zephyr_advisories_2017-2025.md (inventory.csv keeps only candidates with a PoC
path). Projects: zephyr 38, (verify) 16, FreeRTOS 4, picoTCP 2, contiki-ng 2,
mbedtls 1, loramac-node 1.

**Findings (F1).**
- The only ready crash inputs in the whole inventory are the **24 `.bin`
  reproducers** from Fuzzware/Hoedur (Zephyr 802.15.4 / BT / 6LoWPAN). Everything
  else is hand-built-from-fix (2 done, 12 planned) or described-only.
- Closest-to-seed candidates with reproducers: 10064 / 3321 / 3323 (802.15.4 &
  6LoWPAN integer underflow), 41873 (L2CAP integer truncation) — pull via T1.9/T1.10.
- Zephyr shows a recent **DNS-parser cluster** (2025-1673/74/75/2962) and an
  **L2CAP integer-overflow** (2025-12035) that mirror the MQTT/CoAP seeds exactly.

**Open.** RapidPatch's full 62 is paper-only (not in artifact/search); deferred —
fetch the PDF table on request. All new fix refs are PRs/releases (no SHAs on the
pages); main SHAs resolved per-entry via gh (as the seeds).

**Next.** T1.3 complete. Options: pick benchmark batches from here (T1.10), run
T1.9 to pull reproducer bytes, or T1.4 / T1.7.

## 2026-12-07 — T1.4: hardware-dependence classification (E5, G3)

**Ran.** In the dev container (no `gh`). Fix references from NVD (63 records), Zephyr GHSAs and docs
pages, GitHub global advisories, and the Fuzzware/Hoedur bug-detail files (pinned commits). Downloaded
59 fix diffs (Zephyr, Contiki-NG, RIOT, LoRaMac-node, mbed TLS) plus 5 upstream source files to settle
execution context. Hand-labelled all 64 inventory rows; `classify.py` derives the class.
Scripts and notes in `experiments/e5_hwstate/`; outputs `results/e5/hw_state.csv`, `summary.json`.

**Result (per CVE, n = 63, all classified).** `hw-reg` 7 (11.1%), `hw-data` 48, `sw` 8.
- G3 strict (`hw-reg` >= 25%): **fails**, 11.1%. High-confidence labels only: 1/40 (2.5%).
  Official fixes only: 4/54 (7.4%).
- `hw-reg` plus driver-reported values: 13 (20.6%). Loose (`hw-reg` + `hw-data`, PAPER_PLAN's
  wording): 55 (87.3%).
- **No fix's check reads a peripheral register or DMA descriptor directly (0/63).** All 7 `hw-reg`
  come from where the check runs: 5 in an ISR (10021 USB MSC on STM32; 1422/1423/1901/1902 BT host
  code called from the H:4 UART ISR), 2 in a driver (10065 HCI-over-SPI rx, 3806 SPI send).
- Side-effecting reads on the path: hw 7 (exactly the `hw-reg` set), sw-stream 2 (MQTT 10062/10070:
  the fixed header is read from the socket one byte at a time while it is decoded), none 54.
- Fix sources (per CVE): official 54, proposed 4 (3806, 0359, 1422, 1423), AutoPatch excerpt 5
  (16524, 16528, 16603, 17443, 17445; no upstream fix commit located for these).

**Surprises.**
- Inventory errors found: CVE-2022-41873, 41972 and 2023-23609 are **Contiki-NG**, not Zephyr; the
  `verify` rows resolve to Contiki-NG (28116, 29001, 31129), RIOT (248xx, 33973/74/75) and Zephyr
  (0359). inventory.csv not edited (T1.4 scope); labels.csv carries the corrected project.
- CVE-2023-1422 and 1423 have **no NVD record** and no GHSA; only Hoedur's write-ups.
- Zephyr's 2022 docs page shows 0397's title for CVE-2022-3806.
- PR 56709 (atomic take of `sent_cmd`) is credited to 1901/1902 by Zephyr's docs page, while the
  GHSAs list only a proposed fix in `hci_cmd_done`.
- 10066 is `sw` under the strict rule although its condition is a transport send failure reported by
  the driver (`driver-reported`); 10028 lives under `drivers/` but is a syscall verifier (`sw`).

**Selection-bias check.** inventory.csv was built for PoC availability and is parser-heavy. A
component-name scan of the 85-CVE Zephyr pool (`zephyr_advisories_2017-2025.md`) finds 14 USB / CAN /
IPM / peripheral-driver CVEs (3625, 3835, 3861, 3966, 2022-2741, 3725, 4259, 4263, 4265, 5139, 5184,
5563, 5779, 6249), none in the inventory. Upper bound if all 14 were `hw-reg` and added:
(7 + 14) / (63 + 14) = 27.3%. So G3's verdict depends on the population, not just the labels.

**Next.** Your call: accept G3-strict as failed on the PoC-backed set, or classify the 14 pool driver
CVEs (a T1.4 batch 2) before T1.12. Then T1.7 / T1.9 / T1.10.

## 2026-12-08 — T1.4 batch 2: Zephyr-pool driver CVEs (E5, G3)

**Ran.** In the dev container. Selected the 14 pool CVEs by component name (regex now in
`classify.py`, which checks that `labels_pool.csv` holds exactly that set). Fix references from the
14 Zephyr GHSAs, the 2021 docs page and NVD (now 77 records). Downloaded 15 fix PRs (16 rows in
`fix_refs.csv`, as PR 42093 fixes both 3835 and 3966) plus 6 upstream source files to settle context
(usb_dc_stm32 v2.6.0/v3.3.0, usb_dc_nrfx v2.7.0, usb_transfer.c v2.7.0, can_mcan v3.1.0,
can_sja1000 v3.4.0). Hand-labelled the 14 rows (`method: manual`). Added a
`context_platform_dependent` column to both label files. `labels.csv` was rewritten through the csv
module, so quoting changed on every row; its only value changes are that column and two notes
(1422/1423). `fetch_refs.sh` and `fetch_nvd.py` now cover batch 2.

**Result (per CVE; `results/e5/summary.json`).**

| reading | inventory (63) | pool batch 2 (14) | union (77, biased up) |
|---|---|---|---|
| strict `hw-reg` (G3) | 7 (11.1%) | 11 (78.6%) | 18 (23.4%) |
| `hw-reg` without platform-dependent context | 4 (6.3%) | 7 (50.0%) | 11 (14.3%) |
| check reads `mmio` | 0 | 2 (14.3%) | 2 (2.6%) |
| `hw-reg` or driver-reported value | 13 (20.6%) | 12 (85.7%) | 25 (32.5%) |
| loose `hw-reg` + `hw-data` | 55 (87.3%) | 12 (85.7%) | 67 (87.0%) |
| `sw` | 8 | 2 | 10 |
| strict, high-confidence labels only | 1/40 | 5/8 | 6/48 (12.5%) |
| strict, official fixes only | 4/54 | 11/14 | 15/68 (22.1%) |

- G3 strict **passes on the pool alone and fails on the union**, 2 CVEs short (20 of 77 needed).
  Batch 1's upper bound (27.3%, if all 14 were `hw-reg`) did not materialize: 11 of 14 are.
- Pool `hw-reg` reasons: isr 4 (3625, 3835, 3861, 4265; all USB EP0 handlers, all
  platform-dependent), driver 5 (4259, 4263, 5139, 5184, 5779), mmio+isr 2 (2741, 5563).
  `hw-data` 1 (3966), `sw` 2 (3725 ISO-TP send, 6249 syscall verifier).
- Zephyr only (from `by_class_and_project`): inventory 7/36 (19.4%), union 18/50 (36.0%). Every
  non-Zephyr inventory CVE (27) is `hw-data` or `sw`.
- Side-effecting reads in the pool: hw 3 (3625: EP0 data stage pulled packet by packet into the
  overflowing buffer; 2741: acknowledging a message-RAM element pops the RX FIFO; 5563: the ISR reads
  the SJA1000 interrupt register, clear-on-read, before the checked handler), none 11.

**Surprises.**
- **First checks that read a register: 2741 and 5563.** 2741 (M_CAN) checks the RTR bit and filter
  index copied out of message RAM inside `can_mcan_line_1_isr`, looping on RXF0S. 5563 (SJA1000) reads
  SR.BS in the error-warning IRQ handler. Both are CAN; no USB check reads a register.
- **Most driver `hw-reg` is placement, not hardware state.** 4 of the 5 `driver` rows (4263, 5139,
  5184, 5779) check caller arguments only (lengths, a signed size, a filter id).
- **The class follows where the fix puts the check.** 6249 and 5184 are the same signed-size IPM bug
  class; 6249 was fixed in the generic syscall memory verifier (`sw`), 5184 inside each driver (`hw-reg`).
- **One PR, two classes.** PR 42093 fixes 3835 (EP0 class handler: ISR on STM32, so `hw-reg`) and
  3966 (bulk-OUT completion callback: `usb_transfer.c` moves it to the USB work queue whenever it is
  called in an ISR, so thread on every board, `hw-data`).
- USB EP0 context is board-dependent: `usb_dc_stm32` (v2.1.0, v2.6.0, v3.3.0) calls endpoint
  callbacks from its ISR; `usb_dc_nrfx` (v2.7.0) from a work-queue thread. 4 of the pool's 11
  `hw-reg` rest on that.

**Rest of the pool (bound, not measured).** 52 pool CVEs are in neither set. For strict G3 to pass on
inventory + the whole pool (129), 15 of those 52 would have to be `hw-reg`. Six of them name BT Link
Layer code (3430, 3431, 3432, 3433, 2024-4785, 2025-12890), which may run in the LLL ISR; the name
regex did not select them and their context was not checked.

**Next.** Your call for T1.12: which population decides G3 (inventory: fail; pool: pass; union: fail
by 2). Optionally a small batch 3 on the six BT LL CVEs: if at least 3 of them are `hw-reg`, the union
plus those six passes (21/83 = 25.3%), again on a name-selected set. Then T1.7 / T1.9 / T1.10.

## 2026-12-08 — T1.4 batch 3: Zephyr-pool BT Link Layer CVEs (E5, G3)

**Ran.** In the dev container. Selected the 6 remaining pool CVEs whose component names BT Link Layer
/ controller code (`BT_LL_RE`, written after reading the names): 2021-3430, 3431, 3432, 3433,
2024-4785, 2025-12890. Sources: their 6 Zephyr GHSAs (each names its main-branch fix PR) and NVD (now
83 records). Downloaded 5 fix PRs (33272, 33340, 33278 for both 3432 and 3433, 72608, 89955) plus 17
controller source files at v2.5.0, v3.6.0 and v4.1.0 to trace the execution context.
Hand-labelled the 6 rows in `labels_pool_btll.csv` (`method: manual`). `classify.py` reports batch 3
as its own population, plus inventory + batches 2–3.

**Context traced.** At every version read, the fix's check runs on the controller's rx path:
`ull_rx_sched` → `rx_demux` (a ULL_HIGH mayfly) → `ull_conn_setup` → `ull_slave_setup` /
`ull_periph_setup` (3432, 3433, 12890), or → `ull_conn_rx` → `ctrl_rx` (3430, 3431) or → `ull_cp_rx`
→ `llcp_rr_rx` / `llcp_lr_rx` → the conn-update FSM (4785). The nRF port runs ULL_HIGH mayflies
from `rtc0_nrf5_isr` (v2.5.0, v3.6.0, v4.1.0); the OpenISA port runs them from its RTC0 ISR (v2.5.0).
So every check is in interrupt context on every port, and every check reads RAM.

**Result (per CVE; `results/e5/summary.json`).** Batch 3: `hw-reg` 6/6, all via `isr`, `mmio` 0/6,
high confidence, official fixes. By what the checks read: 4 read PDU fields (3432, 3433, 4785, 12890);
2 read procedure state (3430 conn-param state, 3431 the new `txn_lock`). Side-effecting reads: none
(the radio has already written the whole PDU to RAM).

| reading | inventory (63) | batch 2 (14) | batch 3 (6) | inv + 2 + 3 (83, biased up) |
|---|---|---|---|---|
| strict `hw-reg` (G3) | 7 (11.1%) | 11 (78.6%) | 6 (100%) | 24 (28.9%) |
| without platform-dependent context | 4 (6.3%) | 7 (50.0%) | 6 | 17 (20.5%) |
| check reads `mmio` | 0 | 2 | 0 | 2 (2.4%) |
| `hw-reg` or driver-reported value | 13 (20.6%) | 12 | 6 | 31 (37.3%) |
| loose `hw-reg` + `hw-data` | 55 (87.3%) | 12 | 6 | 73 (88.0%) |
| strict, high-confidence only | 1/40 | 5/8 | 6/6 | 12/54 (22.2%) |
| strict, official fixes only | 4/54 | 11/14 | 6/6 | 21/74 (28.4%) |

- G3 strict **passes on inventory + batches 2–3 (28.9%)** and still fails on the inventory alone
  (11.1%). The pass rests on the 6 BT LL rows: without them it is 18/77 (23.4%, the batch-2 union).
  If the mayfly ISR were not counted as `isr`, batch 3 would be 4 `hw-data` + 2 `sw`, and the union
  would be 18/83 (21.7%).
- Under the two stricter readings the union fails: high-confidence labels only 22.2%; without
  platform-dependent context 20.5%.
- Zephyr only (from `by_class_and_project`): 24/56 (42.9%) over inventory + batches 2–3.
- `hw-reg` reasons over the 83: isr 15, driver 7, mmio+isr 2.

**Surprises.**
- **12890 is an incomplete fix of 3432.** PR 33278 (2021) rejected `interval == 0` in the peripheral's
  CONNECT_IND setup; PR 89955 (2025) widens the same check to `[BT_HCI_LE_INTERVAL_MIN, MAX]`, because
  interval 1 (with channel map 0x7CFFFFFFFF) still crashed (an assert in `lll_peripheral.c`
  `prepare_cb`, "Fault during interrupt handling"). The 12890 GHSA publishes the CONNECT_IND LLData
  bytes (addresses omitted), a near-complete public PoC for F1.
- **4785's check is earlier than its crash.** The division by zero happens at the update instant
  (`cu_update_conn_parameters` → `ull_conn_update_parameters`), but the fix validates the
  LL_CONNECTION_UPDATE_IND fields at receipt and terminates the link.
- **3430 and 3431 are protocol-state bugs**, fixed by dropping a duplicate request instead of
  asserting. Their checks read no input bytes. 3431 adds a per-connection lock that is cleared when
  the peer acknowledges the response.
- The ISR here is deferred work: the controller's upper link layer runs in the RTC0 interrupt by
  design. So `isr` here says when the filter would run, not that it reads hardware state.

**Rest of the pool (bound).** 46 pool CVEs remain unlabelled. For strict G3 over inventory + the whole
pool (129) to pass, 9 of them would have to be `hw-reg`.

**Next.** Your call for T1.12: which population decides G3, and whether ISR placement without a
register read (batch 3, the USB EP0 rows) should count. Then T1.7 / T1.9 / T1.10.

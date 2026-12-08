# Tasks

The paper plan is in [PAPER_PLAN.md](PAPER_PLAN.md). This file splits it into tasks that you start one
prompt at a time ("do T1.3"). It is a living list: after each task we mark it done, then add, split, reorder
or drop tasks based on what we found.

## How a task runs

- I do that one task and stop. I don't start the next one.
- Outputs go where CLAUDE.md says (`benchmark/`, `experiments/eN_*/`, `results/eN/`). I append to
  `EXPERIMENT_LOG.md` and record design choices in `DECISIONS.md`.
- I end with a short report: what ran, the numbers, surprises, what to check, and a suggested commit
  message. You review the diff and commit.
- ⚠ = I ask for your OK before starting: a large download, or running a third-party build system or tool.
- Size: S = short, M = about one session, L = more than one session (we may split it when we get there).

## Phase 1: feasibility

Ends with the go/no-go gates G1–G4 (PAPER_PLAN §5). T1.3–T1.4 and T1.5–T1.6 don't depend on each other;
swap them if you like.

| ID | Task | Feeds | Size | Status |
|---|---|---|---|---|
| T1.1 | Seed CVEs as benchmark entries | E1 | M | done (2026-12-03) |
| T1.2 | The seeds by hand: condition, patch points, filters, DROP side effects | E3 manual, E4 | M | done (2026-12-04) |
| T1.3 | CVE inventory | E1, F1 | L | done (2026-12-04); RapidPatch-62 table deferred |
| T1.4 | Hardware-dependence classification | E5, G3 | L | batches 1–3 done (2026-12-08); G3 population for T1.12 |
| T1.5 ⚠ | Zephyr on `native_sim` in the container | E6 | M | todo |
| T1.6 | Drop-injection pilot | E6, G2 | L | todo |
| T1.7 | Patch-point pass and PoC path trace | E2 | M | todo |
| T1.8 | Automatic lifting pilot with KLEE | E3 auto, G4 | M | todo |
| T1.9 ⚠ | Replay two published fuzzer reproducers | E1 | M | todo |
| T1.10 | Benchmark batches, repeated until ~10 entries | E1 | L | todo |
| T1.11 | Window check on every entry | E8, E4, G1, G4 | M | todo |
| T1.12 | Gate review | G1–G4 | S | todo |

### T1.1 Seed CVEs as benchmark entries (E1)

CVE-2020-10062 (Zephyr MQTT packet-length decode) and CVE-2020-10063 (Zephyr CoAP option parsing).

- **Do:** fetch only the files we need from upstream Zephyr at the vulnerable and fix commits. Extract the
  functions with minimal stubs into the CLAUDE.md entry format, and write the host harness.
  - Benign inputs come from Zephyr's own MQTT and CoAP tests.
  - The PoC is built from the fix, then cross-checked against RapidPatch's `dummy_cve` port of 10062 and
    symDiff's 10063 harness.
  - If the bug only corrupts a value, the harness includes the code that uses it, so the sanitizer has
    something to catch.
- **Output:** `benchmark/CVE-2020-10062/` and `benchmark/CVE-2020-10063/`, with `meta.yaml` dates and
  sources (`unknown` where not found); the first two rows of `results/e1/inventory.csv`.
- **Done when:** the PoC crashes `vuln.c` under ASan/UBSan, `fixed.c` handles it, and every benign input
  passes both.
- **You check:** the extracted code against upstream (I include the diff), and where the crash site is.

### T1.2 The seeds by hand (E3 manual, a first look at E4)

The whole idea on two small examples, before any tooling.

- **Do:** for each seed:
  - write the crash-free condition at the crash site;
  - list the patch points on the PoC's path, from where the input enters to the crash;
  - at each point, write the filter by hand (or say why no pure check exists there), and list what a DROP
    from there leaves undone: buffers, connection state, locks;
  - test each filter in the harness;
  - compare with RapidPatch's expert filter and with AutoPatch's hotpatch built from the official fix.
- **Output:** `results/e3/<CVE>.json` (`method: manual`); a walk-through in each entry's `notes.md`.
- **Done when:** every filter blocks the PoC and accepts the benign inputs, or the notes say why not.
- **You check:** does the "safe decision window" show up on real code? Are the DROP side effects real?

### T1.3 CVE inventory (E1, F1)

- **Do:** one row per candidate CVE from RapidPatch's 62, AutoPatch's 13, the Zephyr security pages
  (2017–2025) and the Fuzzware and Hoedur artifacts, with duplicates merged.
  - Columns: project, component, bug class, fix commit (verified upstream, else `unknown`), PoC source and
    format, which sets it is in, status (complete / partial / blocked + reason).
  - Dates come later (T3.2).
- **Output:** `results/e1/inventory.csv`; scripts and search notes in `experiments/e1_inventory/`.
- **⚠ maybe:** checking the reproducer files may need clones of the Fuzzware/Hoedur experiment repos. I
  check their size first and ask.
- **You check:** how many CVEs have a usable PoC, and from which source.

### T1.4 Hardware-dependence classification (E5, G3)

The plan's E7 is merged into this task.

- **Do:** for each inventory CVE with a known fix, read the fix and the code around it, and classify what
  the check reads:
  - `sw`: software state only;
  - `hw-data`: input bytes a peripheral delivered in this transaction (DMA or FIFO buffer contents);
  - `hw-reg`: peripheral registers or DMA descriptor fields, or a check that sits in a driver or ISR.

  Also flag side-effecting reads (FIFO pop, clear-on-read) on the path to the crash.
- **Output:** `results/e5/hw_state.csv`. G3 uses the strict share (`hw-reg`). `hw-data` is reported
  separately, because nearly every network bug would count.
- **You check:** are the classes sound? Does G3 (≥25%) pass under the strict reading?

### T1.5 ⚠ Zephyr on `native_sim` in the container (E6 setup)

- **Do:**
  - install west and Zephyr's Python dependencies (into `requirements.txt` and the Dockerfile);
  - fetch one Zephyr release with only the modules `native_sim` needs;
  - build and run the networking, MQTT and CoAP tests on `native_sim` with ASan.
- **Needs your OK:** the download size (I report it first), and running Zephyr's build system and test
  runner.
- **Output:** `results/e6/baseline_tests.csv` (test, result, time); the Zephyr version in DECISIONS.md.
- **You decide:** the Zephyr version. I'd propose the current LTS for drop injection; benchmark entries keep
  their own 2020-era code.
- **You check:** do the tests pass cleanly as a baseline?

### T1.6 Drop-injection pilot (E6, G2)

How often does a naive DROP leave the device unhealthy?

- **Do:** on the receive path (`subsys/net/ip`, MQTT, CoAP; the Bluetooth host later), force one early
  return with the function's own error value (`-EINVAL`, `NULL`, `NET_DROP`, ...) during a test run.
  - Mechanism: e.g. gdb on the `native_sim` process, so Zephyr's code stays unchanged.
  - Oracle: health invariants, not the test's verdict (a test is expected to notice a dropped packet). That
    means pools back to baseline, locks released, no stuck threads, the next packet still processed, and no
    assert or crash.
- **Output:** `results/e6/drop_injection.csv` (function, value returned, outcome: ok / leak / stall / lock /
  crash) and a summary.
- **You check:**
  - the share of unsafe drops (G2 passes at ≥15%);
  - whether failures are real or artifacts of the setup;
  - bugs worth reporting upstream (T3.10).

### T1.7 Patch-point pass and PoC path trace (E2)

- **Do:**
  - an LLVM 22 plugin that marks AutoPatch-style patch points (function entry, after calls, loop headers and
    exits, after complex branches), checked against AutoPatch's own first pass on the same code;
  - static distance from each point to the crash site: instructions, branches, loops, calls, stores;
  - a logging build that records which points the PoC passes, in order.
- **Output:** `passes/patchpoints/`, `experiments/e2_distance/`, `results/e2/distance.csv` for the seeds.
- **You check:** do our points match AutoPatch's? Does the nearest point agree with T1.2?

### T1.8 Automatic lifting pilot with KLEE (E3 auto, G4)

- **Do:** for each candidate point on the seeds:
  - make the live values symbolic and run KLEE (LLVM 13 bitcode) to the crash site;
  - turn the crashing paths into a predicate over the live values;
  - check with z3 whether it equals the manual predicate from T1.2.
- **Output:** `experiments/e3_lifting/`; `method: auto` entries in `results/e3/<CVE>.json`, kept apart from
  the manual ones; time per point.
- **You check:** do the manual and automatic predicates agree? What blocks KLEE (loops, calls, aliasing)?

### T1.9 ⚠ Replay two published fuzzer reproducers (E1)

- **Do:** pick 2 CVEs whose Fuzzware or Hoedur artifact publishes a reproducer. Replay it in that artifact's
  own emulator and capture the bytes that reach the vulnerable function, so the input works in our host
  harness.
- **Needs your OK:** pulling and running the artifacts' Docker images.
- **Output:** two PoCs with their provenance; notes on the effort per CVE.
- **You decide:** are artifact reproducers worth the effort, or are PoCs hand-built from the fix enough?

### T1.10 Benchmark batches (E1, repeatable)

- **Do:** add about 4 entries per batch from the inventory until about 10 exist. Cover at least 3 projects
  and the classes from T1.4 (network, Bluetooth, USB or driver).
- **Output:** `benchmark/<CVE>/` per entry; inventory statuses updated.
- **You check:** per batch, the same as T1.1.

### T1.11 Window check on every entry (E8, E4; G1, G4)

- **Do:**
  - run T1.7 and T1.8 on every entry;
  - for each entry, decide whether a safe decision point exists: a pure check exists there, and a DROP from
    there is safe (from T1.6 and the code);
  - check each filter: PoC blocked, benign inputs accepted, and whether it rejects inputs the official fix
    accepts (a z3/KLEE query).
- **Output:** `results/e8/window.csv`, `results/e4/quality.csv`.
- **You check:** the per-CVE verdicts, especially the "no" cases and why.

### T1.12 Gate review

- **Do:** compute G1–G4, with plots, and write a one-page summary with my recommendation on:
  - which contributions stay headlines;
  - the Phase 2 order;
  - the LLM role;
  - at most one optional extension.
- **Output:** `results/gates.json`; a "Phase 1 results" section in PAPER_PLAN.md; Phase 2 reordered here.
- **You decide:** go, adjust or stop, per contribution.

## Phase 2: build the system

Order and scope are set in T1.12.

| ID | Task |
|---|---|
| T2.1 | Triage: sanitizer report → crash site and crash-free condition (templates for bounds, integer overflow, null, divide by zero, loop bound) |
| T2.2 | Slice-based filters: a pure backward slice from each candidate point (no stores, no side-effecting MMIO reads, loops bounded) |
| T2.3 | Summary-based filters: KLEE/angr from the point, counterexample-guided refinement, bounded proof |
| T2.4 | Obligation analysis: must-effects per point; reuse an existing error path or synthesize compensation |
| T2.5 | Hardware-aware lifting: our own SVD layer (read side effects), captured values, driver-level points |
| T2.6 | WCET-bounded selection: a static bound per filter; choose slice, summary or another point by budget |
| T2.7 | Binding and emission for `-Os`/LTO builds (AAPCS at entry; DWARF or stack maps inside); emit eBPF (RapidPatch VM) and native code |
| T2.8 | Verification: PoC replay, bounded proof, benign suite, MMIO-trace non-interference (our own checker), attack-stress run |
| T2.9 | Boards: pick 2–3 (needs the exact models and debug probes from you); bring up the patch runtime; measure dispatch and filter cycles |
| T2.10 | Optional, at most one: hardware-offloaded filters, coredump-only input, or binary-only firmware |

## Phase 3: evaluation

| ID | Task |
|---|---|
| T3.1 | Scale the benchmark: ~80 CVEs in the study, ~40 end to end (repeatable batches) |
| T3.2 | Timelines: dates and exposure windows per CVE (RQ7) |
| T3.3 | Baselines BL0–BL5 (PAPER_PLAN §4.4) |
| T3.4 | Security and precision (RQ2, RQ3) |
| T3.5 | Safe rejection under sustained attack (RQ4) |
| T3.6 | Real time on boards (RQ5) |
| T3.7 | Deployability and patch-point placement (RQ6) |
| T3.8 | Comparison and ablations (RQ8, RQ9) |
| T3.9 | Case studies |
| T3.10 | Upstream reports for error-path bugs found in T1.6. I draft, you send; security-relevant ones go through the project's security process. Can move earlier. |

## Phase 4: paper

| ID | Task |
|---|---|
| T4.1 | Venue and outline freeze |
| T4.2 | Figures and tables generated from `results/` by scripts |
| T4.3 | Section drafts |
| T4.4 | Internal review; artifact packaging |

## Changes

- 2026-12-03: first version.
- 2026-12-03: T1.1 done. Both seeds build and pass check.sh. Finding: seeds need different
  sanitizer flags (per-entry build.flags); 10063's u16 wrap needs -fsanitize=integer. 10062
  memory corruption needs 32-bit (noted for Phase 2). third_party/zephyr-files is git-ignored.
- 2026-12-04: T1.2 done. By-hand filters at AutoPatch-style patch points block both seeds'
  PoCs and accept benign (results/e3/). Finding: 10062 lifts cleanly to the function-entry
  patch point (payload cap redundant; matches RapidPatch's expert filter); 10063 has a safe
  window but the clean filter must sit inside the loop (entry lift = whole-parser replay).
  RapidPatch has no 10063 filter; AutoPatch's 10063 patchedFunc is an incomplete excerpt.
- 2026-12-04: T1.3 batch 1 done. inventory.csv now 15 rows (seeds + AutoPatch 13 + RapidPatch
  MQTT extras 10070/10071); 8/15 verified fix commits, 6/15 a usable PoC source. Finding:
  10070 is the OOB-write sink of seed 10062 (pairs for a 32-bit crash); 10024 is ARM not ARC.
- 2026-12-04: T1.3 batch 2 done. inventory.csv -> 64 rows: + Fuzzware 12 & Hoedur 38
  (reproducer-backed, via GitHub API, no clone) + 11 curated Zephyr net/parser candidates.
  Full ~85-CVE Zephyr pool enumerated in zephyr_advisories_2017-2025.md; fuzzing sets in
  fuzzing_artifacts.md. F1: only ready crash inputs are the 24 Fuzzware/Hoedur .bin
  reproducers. RapidPatch-62 is paper-only -> deferred (fetch PDF table on request).
- 2026-12-07: T1.4 batch 1 done. All 63 inventory CVEs classified (results/e5/). Strict hw-reg
  7/63 = 11.1% -> G3 fails on the inventory; 0/63 checks read a register directly (all hw-reg come
  from ISR/driver placement); hw-reg + driver-reported 20.6%; loose 87.3%. Inventory is parser-heavy:
  14 driver/USB/CAN CVEs in the Zephyr pool are unclassified (upper bound 27.3% if all hw-reg).
  Found inventory project errors (41873/41972/23609 are Contiki-NG; verify rows resolved).
- 2026-12-08: T1.4 batch 2 done. The 14 name-selected Zephyr-pool driver/USB/CAN/IPM CVEs
  classified (labels_pool.csv). Strict hw-reg: pool 11/14 = 78.6% (passes), inventory 7/63 = 11.1%,
  union 18/77 = 23.4% (fails by 2; biased up). First mmio checks: 2741, 5563 (CAN ISRs). Most
  driver hw-reg is placement only. New column context_platform_dependent; without those rows the
  union is 14.3%. 52 pool CVEs unlabelled: 15 would need to be hw-reg for G3 over all 129.
- 2026-12-08: T1.4 batch 3 done. The 6 BT Link Layer pool CVEs (labels_pool_btll.csv) are all
  hw-reg via ISR: the controller's rx path runs as a mayfly in the RTC0 ISR; checks read RAM, 0 mmio.
  Strict hw-reg over inventory + batches 2-3: 24/83 = 28.9% (passes; biased up). Inventory alone
  11.1%. 12890 is an incomplete fix of 3432. 46 pool CVEs unlabelled (9 hw-reg needed over 129).

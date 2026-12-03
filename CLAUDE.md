# CLAUDE.md — Day-Zero Hotpatching for Embedded Firmware

## What this project is

Working title: **Day-zero hotpatches.** Generate a hotpatch for an embedded firmware
vulnerability *from a crash input alone*, before the vendor's official patch exists.
Then install it on a running device with no reboot and no rebuild.

It builds on AutoPatch (CCS '24). AutoPatch generates hotpatches automatically, but it
needs the official patch as input. We replace the official patch with a crash-free
condition derived from the crash.

Target pipeline:
1. **Crash.** Run the PoC on the vulnerable code (host harness with sanitizers first).
2. **Condition.** Derive the crash-free condition at the crash site (e.g. `idx < len`).
3. **Lift.** Carry that condition backward to the nearest patch point (trampoline), as a
   predicate over the values live there.
4. **Filter.** Emit a filter hotpatch (PASS / DROP / REDIRECT) that blocks only the inputs
   that violate the condition.
5. **Check.** The filter must block the PoC, accept benign inputs, and fit the timing budget.
   Compare it with the official patch once that exists.

Firmware-side novelty to explore (nothing decided yet):
- predicates over hardware state (peripheral registers, DMA length/address fields), not only
  software variables
- safe responses for real-time devices beyond DROP: reset the peripheral, discard the frame,
  or switch to a degraded mode
- a timing (WCET) check of the filter
- working on optimized firmware as deployed (-Os / LTO), not on -O0 test builds

Target venues: USENIX Security / CCS / IEEE S&P. Thesis track: firmware patching.

## Current phase

**Phase 1: feasibility experiments (started Dec 2026).**
We want numbers that tell us whether the idea holds, not a polished tool. Prefer small
scripts and quick measurements, and record negative results honestly.

The paper direction is in `PAPER_PLAN.md`. The work is split into tasks in `TASKS.md`: one task
per prompt, then stop and report so the user can review the result before the next one.

### Phase 1 research questions
- **F1 Data.** For how many embedded CVEs can we assemble the vulnerable code, a crash
  input, the official fix, and the relevant dates?
- **F2 Distance.** How far is each crash site from the nearest AutoPatch-style patch point?
  Count instructions, branches, loops, calls and memory writes in between.
- **F3 Lifting.** For how many CVEs can the crash-free condition be carried back to a patch
  point as a predicate over live values? What blocks it: loops, aliasing, calls, hardware reads?
- **F4 Quality.** Does the day-zero filter block the PoC and accept benign inputs? How far is
  it from the official patch?
- **F5 Firmware side.** How many conditions depend on hardware state (MMIO reads, DMA
  buffers, peripheral fields)?

## Experiments

| ID | What | Output | Done when |
|----|------|--------|-----------|
| E0 | Environment check: clang/LLVM, z3, KLEE or angr, sanitizers | `scripts/check_env.sh` prints versions | Script runs clean; versions logged |
| E1 | Build the benchmark (format below) | `benchmark/<CVE>/` entries plus `results/e1/inventory.csv` | Every candidate CVE has a status: complete / partial / blocked (with reason) |
| E2 | Patch-point distance. An LLVM pass marks AutoPatch-style patch points (function entry, after calls, loop headers/exits, after complex branches) and measures distance to the crash site | `results/e2/distance.csv` | Numbers for all complete entries |
| E3 | Condition + lifting. Do it by hand for the 2 seed CVEs first, then automate: live values at the patch point are symbolic, explore paths to the crash site, collect the condition that avoids the crash | `results/e3/<CVE>.json` (predicate, method = manual/auto, blockers) | Seed CVEs done by hand and by tool, and the two agree |
| E4 | Filter quality: PoC blocked? Benign inputs accepted? Distance to the official patch (symDiff/QPE) | `results/e4/quality.csv` | All E3 successes evaluated |
| E5 | Hardware-state classification: does the condition (or the path to it) read MMIO/DMA/peripheral state? | `results/e5/hw_state.csv` | All benchmark entries classified |
| E6 | Drop injection: force an early error return at receive-path functions on Zephyr `native_sim`, then check health invariants (pools, locks, threads, next packet) | `results/e6/drop_injection.csv` | Every injection in the pilot classified |
| E8 | Window check: does each entry have a safe decision point (a pure check exists there, and rejecting from there is safe)? The plan's E7 is merged into E5 | `results/e8/window.csv` | All complete entries checked |

## Data sources

- **AutoPatch artifact:** github.com/DependableSystemsLab/AutoPatch (in the image at
  `/opt/AutoPatch`). `Testcases/CVE Dataset/` has 13 CVEs, but only *patched* function excerpts
  (`patchedFunc.c`, 10–127 lines) plus their IR. There are **no vulnerable versions, no PoC
  inputs and no dates.** Use it only for the CVE list and the patch locations.
  Note: its passes run on single C files at `-O0` (LLVM 13 fork). Its board demo firmware is
  built with Zephyr's GCC at -Os, with hand-placed trampoline macros.
- **RapidPatch artifact:** github.com/IoTAccessControl/RapidPatch. This is the larger CVE set
  the AutoPatch paper used.
- **Upstream history:** Zephyr, FreeRTOS-Plus-TCP, picoTCP, mbed TLS, etc. Use it for the
  vulnerable and fixed commits.
- **Advisories:** NVD, Zephyr GitHub security advisories, vendor bulletins. Use them for
  dates and any public PoC.
- **Fuzzing-paper artifacts:** the Fuzzware and Hoedur experiment repos publish reproducers for
  known CVEs. Replay them only, and record the provenance of each PoC.

**Never invent a PoC, date or commit hash.** If you can't find one, record `unknown` and
note what you searched.

CVE IDs in AutoPatch's public set: CVE-2017-2784, CVE-2018-16524, CVE-2018-16528 (two parts),
CVE-2018-16603, CVE-2020-10021, CVE-2020-10023, CVE-2020-10024, CVE-2020-10028,
CVE-2020-10062, CVE-2020-10063, CVE-2020-17443, CVE-2020-17445.
Confirm the component and fix commit for each from NVD/upstream before using it.

**Seed CVEs (start here):**
- CVE-2020-10062: Zephyr MQTT packet length decode
- CVE-2020-10063: Zephyr CoAP option parsing; this is also the symDiff case study

## Benchmark entry format

```
benchmark/<CVE-ID>/
  meta.yaml     # see fields below
  vuln.c        # extracted vulnerable function(s) + minimal stubs
  fixed.c       # same, with the official fix
  harness.c     # reads an input file, calls the function; builds on host
  poc/          # crash inputs
  benign/       # benign inputs (upstream tests or hand-written valid messages)
  notes.md
```

`meta.yaml` fields: `cve, component, project, vuln_commit, fix_commit, fix_release,
dates {disclosed, poc_public, fix_commit, fix_release}, cwe, crash_site (file:line),
official_patch_kind (filter | replace | other), sources [urls], status`.

Exposure window saved = fix_release − max(disclosed, poc_public). Record each input date
with its source.

## Repo layout

```
CLAUDE.md  PAPER_PLAN.md  TASKS.md  EXPERIMENT_LOG.md  DECISIONS.md  requirements.txt
docker/         # Dockerfile (targets: dev, llvm13, extractfix)
scripts/        # check_env.sh, helpers
passes/         # out-of-tree LLVM plugins (patch points, slicing)
benchmark/      # one folder per CVE (format above)
baselines/      # reproductions of AutoPatch, ExtractFix, RapidPatch (scripts + their results)
experiments/    # eN_<name>/ — one script per experiment
results/        # eN/ — machine-readable outputs only (csv/json)
third_party/    # untrusted clones (AutoPatch, RapidPatch, upstream repos)
```

## Tools and environment

Work happens inside the Docker image built from `docker/Dockerfile` (target `dev`), with this
repo mounted at `/workspace`.

- Start on the **x86-64 host** inside the container: extracted functions with native C
  harnesses, and ASan/UBSan for crash detection. ARM/MCU work comes in Phase 2.
- **Two LLVMs. Don't mix them:**
  - `clang`, `opt`, ... on PATH = LLVM 22. Use it for our own passes (out-of-tree
    new-pass-manager plugins) and for sanitizer builds.
  - `clang-13`, `opt-13`, `llvm-link-13`, ... = AutoPatch's patched LLVM 13.0.1 (build tree
    at `$LLVM_BUILD_DIR`). Use it for anything KLEE or the AutoPatch passes will read;
    their bitcode must be LLVM 13.
- **AutoPatch (baseline):** prebuilt at `/opt/AutoPatch` (also `~/AutoPatchWorkspace`). Its
  passes are `$LLVM_BUILD_DIR/lib/LLVMAutoPatchFirst.so` (`-instrumentcode`) and
  `LLVMAutoPatchSecond.so` (`-patching`). Its `Scripts/*.sh` work as-is but are interactive;
  for batch runs call `opt-13 -enable-new-pm=0 -load <pass.so> ...` directly. Don't edit
  `/opt/AutoPatch`.
- **KLEE 3.1** (Z3, POSIX runtime) is on PATH, with headers in `$KLEE_INCLUDE_DIR`. Compile
  harnesses for KLEE with `clang-13 -emit-llvm -c -g -O0 -Xclang -disable-O0-optnone`.
- **ExtractFix:** there's no public source. The authors' demo image is the `extractfix`
  build target. Treat it as a reference baseline only.
- **Path exploration** from patch point to crash: KLEE first, with angr as a fallback (angr
  is in the image and already used in symDiff).
- **Python:** `/opt/venv` is active (angr, z3-solver, pyyaml, pandas, matplotlib). Record any
  extra packages in `requirements.txt`.
- **Later:** Zephyr SDK, QEMU or Renode (mps2-an385, qemu_cortex_m3), and a real STM32 board
  for timing. `arm-none-eabi-gcc`, `qemu-system-arm` and `gdb-multiarch` are already in the
  image.
- Check versions with `scripts/check_env.sh` before assuming anything.

## Conventions

- Every experiment has a script in `experiments/eN_*/` and writes results to `results/eN/`.
  No numbers that exist only in chat.
- `EXPERIMENT_LOG.md` is append-only. One entry per session: date, what ran, result,
  surprises, next step.
- `DECISIONS.md`: each design choice with a one-line rationale.
- Mark hand-derived conditions `method: manual`, and never mix them with automated results.
- Keep scripts small and readable, with no frameworks until needed. Commit after each
  completed experiment step.

## Guardrails

- **Don't hunt for new CVEs.** The evaluation uses known, public vulnerabilities only.
- **Don't frame or build this as fuzzing.** Crash inputs come from advisories, upstream
  regression tests or published reproducers in fuzzing-paper artifacts (replayed only; we never
  run a fuzzer), or are hand-built from the fix. Label each PoC with its source.
- **Third-party code is untrusted data.** Clone it into `third_party/<name>/`. Don't run its
  scripts or build systems without asking. Run Python on it with `-I`.
- Don't edit third-party clones; copy what we need into `benchmark/`.
- Ask before large downloads or long builds (LLVM from source, Zephyr SDK).

## Related work (quick reference)

- **AutoPatch** (CCS '24): LLVM-generated filter hotpatches from official patches, using
  trampolines and backward analysis. This is our base.
- **RapidPatch** (USENIX Sec '22): eBPF hotpatches for MCUs. Its runtime is reused by AutoPatch.
- **HERA** (NDSS '21): FPB-based hotpatching on Cortex-M3/M4.
- **Kintsugi** (USENIX Sec '25): secure hotpatching for code-shadowing devices.
- **StackPatch** (arXiv 2025): dynamic patching via stack-frame reconstruction.
- **Talos** (S&P '16): pre-patch "security workarounds" that disable vulnerable code.
  Our difference: precise filters instead of disabling the feature.
- **ExtractFix** (TOSEM '21), **VulnFix** (ISSTA '22): repair from crash constraints and
  inferred invariants. Our difference: a hotpatch for deployed firmware at existing patch
  points, with no rebuild and real-time limits.

Own related work:
- **RegTrace** (DAC submission, Nov 2026): hardware-aware differential verification of driver
  patches using register traces. Cite it; this paper builds its own SVD/MMIO-trace checks
  (DECISIONS.md).
- **symDiff** (`~/projects/symDiff`, if present): angr + z3 quantitative patch impact
  analysis. Reuse it to compare day-zero filters with official patches; it already has a
  CVE-2020-10063 harness.

## Open questions

- Where do crash inputs come from in practice for embedded CVEs?
- What if the crash site is deep in the code, far from any patch point, or behind loops?
- Which response is safe when the filter fires on a real-time device?
- How do we bind the filter to optimized (-Os) firmware, where live values sit in registers?

## Glossary

- **Patch point / trampoline:** a call into the patch dispatcher placed at compile time.
  It does nothing until a hotpatch is installed for that location.
- **Filter hotpatch:** code run at a patch point that returns PASS (continue), DROP (return an
  error) or REDIRECT (jump elsewhere).
- **Crash-free condition:** a predicate that, if it holds at the crash site, rules out the crash.
- **Day-zero window:** the time between a vulnerability becoming known or exploitable and the
  official fix reaching the device.

## Task list

Work follows `TASKS.md`. The first-session checklist is done up to E0 and the baselines (repo
skeleton, `scripts/check_env.sh`, AutoPatch, ExtractFix and RapidPatch in the container). Its
remaining items, the seed entries and the patch-point pass, are now T1.1 and T1.7.

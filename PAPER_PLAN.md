# Paper plan: day-zero hotpatches for MCU firmware

Draft 2, 2026-12-03. Your answers to the §9 questions are folded in, and [TASKS.md](TASKS.md) splits the work
into tasks. Nothing in it has been built yet. Claims about prior work
were checked against the papers or their artifacts (sources at the end). Numbers marked **target** are
hypotheses that Phase 1 has to confirm or kill.

---

## 0. Summary

**Thesis.** A crash input is enough to protect deployed MCU firmware before the official fix exists. The
condition is that hotpatch generation must find a **safe decision point**: a pre-placed patch point where

1. a pure, time-bounded check over the live software and peripheral state decides whether the input will
   crash; and
2. the device can reject the input from there without leaking buffers or locks, and without leaving a
   peripheral half-serviced.

**Why this is new.**

1. **Every firmware hotpatching system starts from the official patch.** This holds for HERA, RapidPatch,
   AutoPatch, Kintsugi, StackPatch and Patchlings. AutoPatch excluded 6 of its 62 CVEs because they had no
   official patch: picoTCP, uIP and Contiki bugs from AMNESIA:33. Those are exactly our target cases.
2. **Older systems that build filters or workarounds from an exploit never ran on an MCU.** These are
   Vigilante, Bouncer, the weakest-precondition (WP) signatures of Brumley et al., ShieldGen, ASSURE,
   ClearView, Talos and Bowknots. They target desktop programs and the Linux kernel, so they assume processes,
   syscalls, plenty of memory and no deadlines.
3. **No firmware hotpatching paper checks whether its DROP or REDIRECT leaves the device consistent.**
   - RapidPatch defines a "safe" patch as one whose code does not write memory.
   - Patchlings does not discuss what happens to state when a patch rejects input.
   - AutoPatch assumes the official patch is correct and copies its error handling.
   - With an official patch, you can borrow the developer's choice of error path. Without one, that choice
     becomes the core problem.

**The firmware-side techniques** are where we differ from all of the above:

| Technique | What it covers |
|---|---|
| Hardware-aware lifting | Conditions over DMA/FIFO data and peripheral registers. It respects read side effects such as clear-on-read status registers and FIFO pops. |
| Obligation-preserving rejection | Every rejection must still unref the `net_buf`, ack the IRQ, return the DMA descriptor and release the lock. |
| WCET-bounded filters | A static per-filter bound on run time, checked on hardware. |
| Binding to `-Os`/LTO firmware | Reading live values in the optimized code that actually ships. |

**Evaluation scale (targets).**
- A measurement study of about 80 CVEs.
- About 40 CVEs taken end to end across 5 RTOSes and network stacks.
- QEMU runs plus 2–3 real boards.
- Six baselines, including LLM-based repair and the expert-written RapidPatch filters.
- About 14 figures and tables.

---

## 1. What the closest work does and does not do

Abbreviations in the table:
- **Needs official fix?** Whether the system takes the vendor patch as input.
- **Reject safety?** Whether it analyzes the device's state after a DROP or REDIRECT.
- **HW state?** Whether checks can use peripheral or DMA state.

| Work | Needs official fix? | Target | Reject safety? | Timing | HW state? |
|---|---|---|---|---|---|
| HERA (NDSS'21) | yes: patch from a binary diff against a backported fix | Cortex-M3/M4 via the FPB unit | no | mechanism-level | no |
| RapidPatch (USENIX Sec'22) | yes: eBPF hand-written from the fix | Zephyr, FreeRTOS, NuttX, LiteOS; 62 CVEs studied | "safe" means the patch code writes no memory | runtime loop caps via SFI | no |
| AutoPatch (CCS'24) | yes: the official patch and its location | 62 CVEs, 4 boards | no; assumes the fix is correct | ≤12.7 µs | no |
| Kintsugi (USENIX Sec'25) | yes | code-shadowing devices, nRF52840 | no | 38–216 cycles | no |
| StackPatch (arXiv 2509.10213) | yes; vulnerable code located by hand | ARM, RISC-V, Xtensa; 102 CVEs fixed | no | <260 cycles per fix | no |
| Patchlings (arXiv 2605.27804; VehicleSec'26) | yes; written by hand | automotive ECU, S32K148 | not discussed | per-task timing buffers | no |
| ICSPatch (USENIX Sec'23) | **no**: locates the flaw with data-dependence graphs, uses templates per weakness class | PLC control applications (Codesys) | not discussed | negligible | no |
| VULMET (USENIX Sec'20) | yes: weakest precondition turns the patch into hotpatch constraints | Android kernels | — | — | — |
| Bouncer (SOSP'07), WP signatures (CSF'07) | no: filter built from one exploit | x86 user space | — | — | — |
| ASSURE (ASPLOS'09), ClearView (SOSP'09) | no: rescue points, learned invariants | x86 user space | via checkpoints | — | — |
| Talos (S&P'16) | no: redirects the whole function to existing error handling | Linux programs | measures functionality loss | — | — |
| Bowknots / Hecaton (USENIX Sec'21) | no: undoes the side effects of the in-flight syscall | Linux kernel | yes, at syscall granularity | — | — |
| Senx (S&P'19), ExtractFix (TOSEM'21), VulnFix (ISSTA'22) | no: source patch from a crash | C programs; needs a rebuild | — | — | — |
| San2Patch (USENIX Sec'25), PatchIsland (arXiv'26), APIOT (arXiv'26) | no: LLM-written source patches | C programs; APIOT runs Zephyr in QEMU | — | — | — |

**What this means for the paper.**
- **The day-zero angle for MCUs is open.** Two extended searches found no system that turns a crash into a
  hotpatch for MCU firmware.
- **"Lifting a condition backward" is not new, so we should not claim it.** It is WP-based signatures
  (Brumley et al. 2007), VULMET, and the fix localization in Senx and ExtractFix.
- **The contribution is what firmware adds.** Four things break the older desktop and kernel techniques on an
  MCU:
  - inputs that arrive through hardware;
  - rejection when there is no process to kill;
  - deadlines;
  - optimized builds with patch points fixed at build time.

**Closest threats for reviewers, and our answer to each.**
- *ICSPatch* — automatic and needs no official fix. But it targets PLC programs, locates flaws by static
  dependence analysis rather than from a crash, and does not analyze peripheral state, rejection safety or
  WCET.
- *Bowknots* — closest on rejection safety. But it works in the Linux kernel, undoes effects per syscall, and
  needs no hardware semantics.
- *"ExtractFix/VulnFix, or an LLM, followed by AutoPatch"* — the obvious pipeline. It becomes an explicit
  baseline (BL3/BL4 in §4.4).

---

## 2. The idea in detail

### 2.1 Problem statement

**Inputs**
- Hotpatch-ready firmware: built with patch points and a hotpatch runtime, as RapidPatch, AutoPatch and
  Patchlings already assume.
- The firmware's source, or its binary with debug info.
- One crash input (PoC).
- Benign workloads, i.e. tests and traffic replays.

**Output**
- A hotpatch made of a patch point `p`, a filter `ψ_p` and a response `r`.
- Evidence that:
  - the PoC is blocked;
  - a bounded proof shows that no input passing `ψ_p` reaches the crash;
  - benign tests still pass;
  - rejecting from `p` with `r` discharges every pending obligation;
  - `WCET(ψ_p + r)` fits within `p`'s budget.

**Threat model.** A remote or adjacent attacker sends frames over IPv6/6LoWPAN, BLE, USB or CAN. They know a
hotpatch is installed and try variants of the exploit.

**Out of scope**
- physical attacks;
- attacks on the hotpatch channel (Kintsugi's problem);
- logic bugs that have no crash or sanitizer signal.

### 2.2 Core concept: the safe decision window

Follow the PoC's path from where the input enters (driver RX, ISR or parser entry) to the crash site. Two
things vary along that path:

- **Decidability.** At each point, can a pure, bounded check over the live state decide the crash? Earlier
  points see less of the computation, so the check must summarize more of it. Very early points cannot decide
  at all, for example when the data has not been read from the peripheral yet.
- **Pending obligations.** At each point, what must a rejection path still do? Examples: release buffers and
  locks, ack an IRQ, give a DMA descriptor back to the DMA engine, keep the protocol state consistent.

A patch point is a **safe decision point** if:

1. the check exists there; and
2. some rejection path from there discharges all pending obligations. That path is either an existing error
   path or one we synthesize.

The paper's motivating statistic is the share of CVEs that have a safe decision point among AutoPatch-style
points, and the share where the nearest point is not safe.

### 2.3 Why firmware makes each step hard, and what we do about it

| # | Challenge on MCUs | Technique | What we measure |
|---|---|---|---|
| C1 | **Inputs arrive through hardware.** Data comes in through DMA and FIFOs, and lengths come from registers or DMA descriptors. Reads can have side effects (clear-on-read status, FIFO pop), so a filter cannot simply re-read them. | **Hardware-aware lifting.** It uses the SVD `readAction` and `modifiedWriteValues` fields, through our own SVD layer (RegTrace-style, built for this paper). Predicates use the captured value, not a re-read, and decision points can sit in the driver. | Share of conditions that depend on peripheral-delivered values (F5); how often the driver level is the best point. |
| C2 | **Rejecting input without processes.** DROP is an early return from a function that may hold a `net_buf`, a mutex or a half-serviced peripheral. In an ISR, returning without acking the interrupt causes an interrupt storm. Not returning a DMA descriptor stalls RX once the ring is used up. The return value can also encode buffer ownership: the RapidPatch filter for CVE-2018-16603 returns `pdFAIL` on purpose (*verify*: in FreeRTOS+TCP, `pdFAIL` probably means "caller frees the buffer"). | **Obligation analysis.** Mine the must-effects of normal exits from the shipped firmware (RegTrace's premise: the shipped binary is the spec). Require every rejection path to perform them. Prefer existing error paths that already do (rescue points, as in ASSURE and Talos); otherwise synthesize compensation. Validate by injecting drops, checking invariants and comparing MMIO traces. | Share of naive DROPs that are unsafe; buffer leaks, stalls and livelocks under sustained attack. |
| C3 | **Deadlines.** Filters run in ISR or network-thread context. A check lifted through a loop becomes a loop, such as re-walking all CoAP options. RapidPatch caps iterations at runtime, so a filter that hits the cap fails either open or closed. | **WCET-bounded synthesis.** Compute a static bound from input-size bounds, then choose by budget among a precise slice, a summarized predicate and an earlier or later point. | Static bound vs. cycles measured with DWT on boards; added latency and jitter on benign workloads. |
| C4 | **Shipped builds are optimized.** At `-Os`/LTO, live values sit in registers. Patch points are fixed at build time, and the hardware FPB/DWT comparators are few. | **Binding.** Prefer function-entry points, where the AAPCS calling convention fixes where values live. For points inside a function, use DWARF location lists or stack-map records emitted by our pass. Study placement policies. | Binding success at `-O0`/`-Os`/`-O2`/LTO; day-zero coverage vs. instrumentation overhead. |

### 2.4 Pipeline

```
 OFFLINE (once per firmware build, before any CVE is known)
 ┌───────────────────────────────────────────────────────────────────────────────┐
 │ A. Patch points + live-value maps   (AutoPatch-style or input-boundary-first)  │
 │ B. Obligation profile per point     (static must-effects; drop-injection runs  │
 │                                      under benign workloads; MMIO-trace check) │
 │ C. Timing budget per point          (measured slack or configured deadline)    │
 └───────────────────────────────────────────────────────────────────────────────┘
 DAY ZERO (crash input arrives)
  1. Triage: replay the PoC (native_sim + ASan/UBSan; emulator hooks for ARM
     binaries) -> crash site, violation type -> crash-free condition φ
     (templates for bounds, integer overflow, null, divide by zero, loop bound)
  2. Candidates: patch points that dominate the crash site within the input's
     transaction (driver RX -> stack -> parser)
  3. Per candidate p, build a pure filter:
       a. slice: backward slice of φ from p, minus stores and side-effecting MMIO
          reads, with loops bounded by input-size bounds
       b. summary: symbolic execution from p (KLEE on LLVM-13 bitcode, angr on
          binaries); candidate predicates from φ's terms; counterexample-guided
          refinement until ψ ⇒ no crash (within bounds)
  4. Select (p, ψ, response): obligations dischargeable, WCET <= budget, benign
     precision, values bindable
  5. Emit: C -> eBPF (RapidPatch runtime) or native code (AutoPatch runtime)
     Verify: PoC replay, bounded proof, benign suite, MMIO non-interference
     (our own trace checker), attack-stress run. Install on QEMU or a board.
 FALLBACKS (stretch)
  - MPU/DWT guard on the overflowed object, recovering at the nearest safe point
  - Talos-style feature disable, reported as degraded service
```

### 2.5 Optional extensions (pick at most one)

- **Hardware-offloaded filters.** Some predicates map onto peripheral filters: CAN acceptance filters, MAC
  address filters, maximum-length registers. Those cost zero CPU. This is likely a small but striking subset.
- **Crash telemetry instead of a PoC.** The only input is a Zephyr coredump (registers and stack). This fits
  fleets that use crash reporting.
- **Binary-only firmware.** Use the Fuzzware and Hoedur images, without source.
- **LLM-proposed predicates, checked by the solver.** Ablation only; this keeps the core free of LLMs.

---

## 3. Contributions, as they would read in the paper

1. **Measurement study of N embedded CVEs from the day-zero point of view.** It covers crash-site depth,
   whether a safe decision window exists, obligations, hardware dependence, and exposure windows
   (report → fix → release → downstream SDK).
2. **System *X* (working name "Tourniquet"; no collision found in one search).** It turns a crash input into
   a verified, obligation-preserving, WCET-bounded filter hotpatch for MCU firmware, with no official patch
   and no reboot.
3. **Two analyses with firmware semantics.** First, hardware-aware lifting and slicing that respects SVD read
   side effects. Second, obligation analysis for rejection, covering resources and MMIO.
4. **A released benchmark.** Each entry has vulnerable and fixed builds, PoCs, benign workloads and dated
   timelines.
5. **Evaluation on QEMU and boards against six baselines.** It also includes a side finding: whether DROP is
   unsafe in today's hotpatch frameworks even when an official patch exists.

---

## 4. Evaluation plan

### 4.1 Benchmark (F1)

| Source | What it gives | Count |
|---|---|---|
| RapidPatch paper, Table 7 (appendix) | One-line fix description and patch type per CVE | 62 CVEs: Zephyr 29, FreeRTOS+TCP 13, picoTCP 8, wolfSSL 5, uIP 2, Contiki-NG 2, Contiki 2, Nut/Net 1 |
| AutoPatch public set | Excerpts of the patched functions | 13 entries, a subset of the 62 |
| Zephyr security pages, 2017–2025 | GHSA advisories and fix PRs; **no PoCs** | 113 CVEs (+1 false positive). Rough split by subsystem: Bluetooth 50, net 24, drivers 10, USB 7, kernel 7, FS 4, other 11 |
| Fuzzware artifact | Firmware images plus reproducer inputs (MMIO streams); input files still to be checked in the repo | 12 CVEs: Zephyr 10, Contiki-NG 2 |
| Hoedur artifact | Reproducers and per-bug write-ups; input files still to be checked in the repo | 23 bugs with CVEs: RIOT 9, Zephyr 7, Contiki-NG 6, LoRaMac-node 1 |

**Targets**
- Study set: ≥80 CVEs classified for F1–F5.
- End-to-end set: about 40 CVEs, each with a PoC, a benign suite and builds.
- Board set: about 10.

Every PoC carries a provenance label: advisory, regression test, artifact reproducer, or hand-built from the
fix. Dates are recorded per CLAUDE.md, and we add the release of the downstream SDK that picked up the fix
(e.g. the nRF Connect SDK).

**Key fact for F1.** Advisories almost never contain PoCs: none of the 2017–2025 Zephyr entries mentions one.
In practice, the reproducers come from fuzzing-paper artifacts and from upstream regression tests.

### 4.2 Platforms

- **Scale:** Zephyr `native_sim` with ASan and UBSan (the board documents both), plus the host ports of RIOT,
  Contiki-NG and FreeRTOS.
- **ARM `-Os` builds:** QEMU (mps2-an385 for Cortex-M3, mps2-an521 for M33) and Renode (nRF52840).
- **Boards.** You have STM32, other Cortex-M, Intel, TI, RISC-V and Raspberry Pi boards; we pick the exact
  models in T2.9. Proposed mix:
  - an STM32 board (Cortex-M4 or M7);
  - one ARMv8-M board (Cortex-M33; no FPB remap);
  - one RISC-V board;
  - optionally a TI board, for a second vendor's peripherals;
  - an nRF52840-DK if one is available: RapidPatch, AutoPatch, Kintsugi and StackPatch all used it, so
    numbers would be directly comparable;
  - a Raspberry Pi as the traffic generator and test controller.

### 4.3 Research questions

| RQ | Question | Metrics | Main output |
|---|---|---|---|
| RQ1 Study | How far are crash sites from patch points, and how often does a safe decision point exist? | instructions/branches/loops/calls/stores to the nearest point; window outcome; hardware-dependence class | 3–4 figures, benchmark table |
| RQ2 Security | Does the filter block the PoC and its variants? | PoC blocked; bounded proof; share of symbolically generated exploit variants blocked | per-CVE table |
| RQ3 Precision | Is benign behavior preserved? How far is the filter from the official fix? | regression and conformance tests, traffic replays; model-counted over-blocking vs. the official fix (symDiff/QPE); MMIO non-interference (our own trace checker) | scatter of over-blocking vs. WCET |
| RQ4 Safe rejection | Does the device stay healthy under sustained attack? | drop-injection map over all patch points (failure classes); pool exhaustion, livelock, watchdog resets for naive DROP vs. ours | buffer-pool time series; failure-class table |
| RQ5 Real time | Do filters fit the budget? | static WCET vs. measured DWT cycles; latency and jitter (CoAP, MQTT, BLE, control loop); ISR-context filters | box plots per board |
| RQ6 Deployability | Does it work on shipped builds, and which patch-point placement is best? | binding success at `-O0`/`-Os`/`-O2`/LTO with GCC and Clang; coverage vs. code size and latency per placement policy; **time-split readiness**: policy fixed on pre-2021 CVEs, evaluated on 2021–2025 CVEs | Pareto plot |
| RQ7 Timeliness | How much exposure does it remove? | crash-to-hotpatch time; days saved per CVE | timeline figure |
| RQ8 Comparison | vs. baselines (§4.4) | all of the above | main comparison table |
| RQ9 Ablations | Which parts matter? | remove hardware-aware lifting / obligation analysis / WCET-aware selection; slice-only vs. summary-only; KLEE vs. angr | ablation table |
| Case studies | Concrete end-to-end runs | (i) a Zephyr BLE CVE on nRF52840; (ii) a USB or driver CVE whose predicate is over a register; (iii) an AMNESIA:33 CVE with no official fix (a real day zero); (iv) a timing-critical control-loop app | 4 short boxes |

### 4.4 Baselines

IDs are `BL<n>` because B1/B2 in the experiment log already name our reproductions of AutoPatch and ExtractFix
(now in `baselines/`).

| ID | Baseline | Available at day zero? |
|---|---|---|
| BL0 | Official fix + AutoPatch | No (oracle) |
| BL1 | The obvious approach: the crash-site check at the nearest AutoPatch trampoline, then DROP | Yes |
| BL2 | Talos-style: reject at function entry unconditionally | Yes |
| BL3 | Source repair from the crash (VulnFix; a re-implemented ExtractFix-style constraint) converted to a hotpatch with AutoPatch | Yes |
| BL4 | An LLM repairs from the sanitizer log (San2Patch-style), converted with AutoPatch | Yes |
| BL4′ | An LLM writes the filter hotpatch directly | Yes |
| BL5 | Expert filters: RapidPatch's hand-written eBPF filters (code for about 10 CVEs in its repo). For the six AMNESIA:33 CVEs with no official fix, RapidPatch gives only a one-line filter description (Table 7) and did not evaluate them, so we implement those descriptions. | Partly (expert time) |

### 4.5 Target claims (hypotheses, not results)

- A verified hotpatch for ≥75% of the end-to-end CVEs, with median crash-to-hotpatch time under 10 minutes.
- 100% of PoCs blocked; ≥99% of symbolic variants blocked; ≥99% of benign tests accepted.
- Naive DROP at AutoPatch-style points breaks an obligation for ≥15% of CVEs (leak, stall or livelock); ours
  breaks none.
- Filter WCET of a few µs at 64 MHz, with the static bound within 2× of the measured value.
- On the six CVEs with no official fix, at least as precise as filters implemented from RapidPatch's expert
  descriptions.

---

## 5. Phase 1 as a go/no-go test

E0–E5 in CLAUDE.md already measure F1–F5, which is RQ1. I'd add three cheap experiments before building the
system:

| New ID | What | Why it's cheap |
|---|---|---|
| E6 | **Drop-injection on Zephyr `native_sim`.** Force an error return at the entry of each function in `subsys/net` and the BT host. Run Zephyr's own tests and check pools, locks, thread states and timeouts. | It needs no CVE at all, takes about a week, and answers G2. |
| E7 | *Merged into E5 (2026-12-03); see T1.4.* **Classify every candidate CVE's condition** as peripheral-delivered data, peripheral register value, or software-only, from the fix diffs. | Reads diffs only; answers G3. |
| E8 | **Window check on the 2 seeds plus about 8 CVEs that have reproducers.** | Answers G1 early. |

**Decision gates (evaluated in T1.12)**

| Gate | Pass | If it fails |
|---|---|---|
| G1 Window | A safe decision point exists for ≥60% of studied CVEs | Below 40%: move the weight to fallbacks (MPU/DWT guards, compensation). |
| G2 Rejection risk | Naive DROP is unsafe for ≥15% of points or CVEs | Below 5%: safe rejection becomes a check, not a headline. |
| G3 HW dependence | ≥25% of conditions use peripheral-delivered values | Hardware-aware lifting becomes a section, not a contribution. |
| G4 Automation | KLEE or angr lifts ≥50% of conditions within 10 minutes each | Lean on the slice-based filters (always available) and report the extra cost. |

---

## 6. Paper outline (13 pages)

| § | Section | Pages |
|---|---|---|
| 1 | Introduction: the day-zero gap with numbers; why hotpatching and the older exploit-filter work both fall short on MCUs; contributions; headline results | 1.5 |
| 2 | Background and motivating example (a naive filter that leaks a network buffer per attack packet, or that livelocks in an ISR) | 1.0 |
| 3 | Day-zero patchability study (RQ1) | 1.5 |
| 4 | Design: condition → decision window → obligations → timing → binding | 3.5 |
| 5 | Implementation | 0.5 |
| 6 | Evaluation (RQ2–RQ9, case studies) | 3.75 |
| 7 | Discussion and limitations | 0.5 |
| 8 | Related work (the §1 table, compressed) | 0.75 |

---

## 7. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Too few CVEs have usable PoCs. | Use artifact reproducers (Fuzzware, Hoedur, MultiFuzz), upstream regression tests, and PoCs hand-built from the fix, each labeled with its provenance. |
| The filter only blocks the PoC (overfitting). | Generate exploit variants symbolically. The bounded proof covers all paths from `p` to the crash site, not only the PoC's path. |
| A variant crashes at a different site with the same root cause. | "Sibling-sink" generalization: add the crash-free conditions of other sinks that use the same tainted value. Report misses honestly. |
| MCU memory corruption often does not crash (Muench et al., NDSS'18). | Use sanitizers on `native_sim` and emulator-level detectors. A board only replays an input already confirmed elsewhere. |
| "This is just ExtractFix + AutoPatch." | Make that pipeline baseline BL3 and show where it fails on obligations, timing and binding. |
| Using the debug units is itself a risk (FPB/DWT misuse; "When Memory Mappings Attack"). | Keep software patch points as the default; FPB/DWT only as a fallback, with that threat discussed. |
| Scope creep. | The gates in §5; optional extensions are capped at one. |

---

## 8. Timeline and venue

**No fixed deadline for now (your decision, 2026-12-03).** We choose the venue once there are results, after
the Phase 1 gate review (T1.12). The work order is in [TASKS.md](TASKS.md): Phase 1 feasibility (gates
G1–G4), Phase 2 build, Phase 3 evaluation, Phase 4 writing.

For reference when we choose (confirm the dates when the calls appear):
- USENIX Security '27, cycle 2 (Jan 26, 2027): too soon. The limit is 13 pages, and an Open Science
  appendix is required.
- IEEE S&P '28, cycle 1: usually early June.
- USENIX Security '28, cycle 1: usually late August.
- CCS '27, cycle 2: about Apr 29, 2027, according to an aggregator site; not confirmed.

---

## 9. Your answers (2026-12-03)

Recorded in DECISIONS.md.

1. **Venue and deadline.** None fixed; we decide once there are results (after T1.12).
2. **Boards.** You have STM32, other Cortex-M, Intel, TI, RISC-V and Raspberry Pi boards. I still need the
   exact models and debug probes (J-Link, ST-Link, power profiler) before T2.9.
3. **Data sources.** Left to me. Decision: published reproducers from fuzzing-paper artifacts (Fuzzware,
   Hoedur) are a PoC source, replay only, and every PoC is labeled with its source. CLAUDE.md is updated.
4. **LLMs.** Decided after the Phase 1 experiments (T1.12). Phase 1 uses no LLMs.
5. **Group tools.** We build our own versions for this paper: lifting, the SVD layer and the MMIO-trace
   checker. FirmWall and RegTrace are cited, not reused. RegTrace is under DAC review, so it is cited in
   the third person.
6. **Error-path bugs.** Yes, we report them upstream (T3.10). Security-relevant ones go through the
   project's security process; I draft, you send.

---

## 10. Corrections to our own notes found during the research

- **Your FirmTwin proposal's bibliography cites AutoPatch as IEEE IoT-J 2025.** The paper itself says ACM
  CCS 2024 (DOI 10.1145/3658644.3690255). CLAUDE.md has it right.
- **CLAUDE.md says AutoPatch reuses RapidPatch's runtime.** That is true only for the trampoline and
  dispatcher. AutoPatch runs hotpatches as native code, not on the eBPF VM.
- **The "larger CVE set" (62 CVEs) is Table 7 in the appendix of the RapidPatch paper.** It is not in the
  RapidPatch repo. The AutoPatch paper reuses the same 62.

---

## Sources (checked during this research)

Hotpatching:
- AutoPatch, CCS'24: https://arxiv.org/abs/2408.15372
- RapidPatch, USENIX Sec'22: https://www.usenix.org/conference/usenixsecurity22/presentation/he-yi
- Kintsugi, USENIX Sec'25: https://www.usenix.org/conference/usenixsecurity25/presentation/mackensen
- StackPatch: https://arxiv.org/abs/2509.10213
- Patchlings: https://arxiv.org/abs/2605.27804 and https://www.usenix.org/conference/vehiclesec26/presentation/kulandaivel
- HERA, NDSS'21: https://www.ndss-symposium.org/wp-content/uploads/ndss2021_6B-2_24159_paper.pdf
- ICSPatch, USENIX Sec'23: https://www.usenix.org/conference/usenixsecurity23/presentation/rajput
- VULMET, USENIX Sec'20: https://www.usenix.org/conference/usenixsecurity20/presentation/xu
- Match & Mend: https://arxiv.org/abs/2510.14384
- InstaGuard, NDSS'18: https://par.nsf.gov/servlets/purl/10053521

Filters from exploits, self-healing, workarounds:
- Bouncer, SOSP'07: https://www.microsoft.com/en-us/research/publication/bouncer-securing-software-by-blocking-bad-input-2/
- WP signatures, CSF'07: https://pages.cs.wisc.edu/~hbwang/Papers/csf-07.pdf
- ASSURE, ASPLOS'09: https://www.cs.columbia.edu/~angelos/Papers/2009/assure.pdf
- ClearView, SOSP'09: https://homes.cs.washington.edu/~mernst/pubs/automatic-patching-sosp2009-abstract.html
- Talos, S&P'16: https://arxiv.org/abs/1711.00795
- Bowknots / Hecaton, USENIX Sec'21: https://www.usenix.org/conference/usenixsecurity21/presentation/talebi

Repair from crashes:
- Senx, S&P'19: https://arxiv.org/abs/1711.11136
- VulnFix, ISSTA'22: https://www.comp.nus.edu.sg/~gregory/papers/issta22.pdf
- San2Patch, USENIX Sec'25: https://www.usenix.org/conference/usenixsecurity25/presentation/kim-youngjoon
- PatchIsland: https://arxiv.org/abs/2601.17471
- APIOT: https://arxiv.org/abs/2605.02346

Data:
- Zephyr vulnerabilities: https://docs.zephyrproject.org/latest/security/vulnerabilities.html
- Zephyr native_sim: https://docs.zephyrproject.org/latest/boards/native/native_sim/doc/index.html
- Fuzzware experiments: https://github.com/fuzzware-fuzzer/fuzzware-experiments
- Hoedur experiments: https://github.com/fuzzware-fuzzer/hoedur-experiments

MCU hardware and runtime:
- WATSON: https://arxiv.org/abs/2605.08604
- PicoXOM: https://arxiv.org/abs/2006.00076
- When Memory Mappings Attack: https://arxiv.org/abs/2312.13189
- Femto-Containers: https://arxiv.org/abs/2210.03432

Other:
- FIFUZZ, USENIX Sec'20: https://www.usenix.org/conference/usenixsecurity20/presentation/jiang
- Muench et al., NDSS'18: https://www.s3.eurecom.fr/docs/ndss18_muench.pdf
- USENIX Security '27 call for papers: https://www.usenix.org/conference/usenixsecurity27/call-for-papers

Cited from memory; verify before writing: Vigilante (SOSP'05), VSEF (NDSS'06), ShieldGen (S&P'07),
ExtractFix (TOSEM'21), KARMA (USENIX Sec'17).

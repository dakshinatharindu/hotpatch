# Decisions

One line of rationale per choice. Newest at the bottom.

## Environment (2026-12-02)

- **Single `dev` image on Ubuntu 22.04.** AutoPatch was evaluated on 22.04, and LLVM 13 (incl.
  compiler-rt) is known to build there with GCC 11. Newer GCC/glibc break LLVM 13 headers.
- **LLVM 13 pinned to tag `llvmorg-13.0.1`** instead of the moving `release/13.x` branch, for
  reproducibility. 13.0.1 was the last 13.x release.
- **AutoPatch pinned to commit `9ab6ba0`** (main HEAD on 2026-12-02).
- **LLVM 13 build follows AutoPatch's Passes/README.md**, with three changes that leave the
  passes as they are: `tools` removed from `LLVM_ENABLE_PROJECTS` (not a project; cmake rejects
  it), `LLVM_INCLUDE_BENCHMARKS=OFF` (does not compile with GCC 11), and link jobs capped at 2
  (RAM).
- **The LLVM 13 build tree stays in the image, owned by `dev`.** AutoPatch's scripts copy the
  pass source into the tree and re-run `ninja` each time.
- **`Transforms/AutoPatch -> .` symlink.** The README puts the passes in `Transforms/`, but the
  scripts copy to `Transforms/AutoPatch/<Pass>/`. The symlink satisfies both, so the scripts
  run unmodified.
- **AutoPatch's apt list trimmed.** `clang-9`/`llvm-9` are not in jammy and the scripts never
  use them. `python2-minimal` is unused. CMake is jammy's 3.22, not 3.26 (both LLVM 13 and
  KLEE 3.1 accept it).
- **LLVM 13 tools are exposed only as `<tool>-13`.** Unversioned names stay LLVM 22, as
  CLAUDE.md requires.
- **KLEE 3.1 is built against the AutoPatch LLVM 13 tree,** not a separate LLVM 13. One bitcode
  producer for KLEE, the AutoPatch passes and `clang-13`.
- **Python 3.12 via uv in `/opt/venv`.** Jammy's 3.10 is below what current angr supports.
  Resolved versions are frozen into `/opt/venv/requirements.lock`.
- **ExtractFix = the authors' `gaoxiang9430/extractfix:demo` image, unchanged.** There is no
  public source. It is a baseline only.
- **Claude Code state lives in a host bind mount (`~/.claude-hotpatch` →
  `CLAUDE_CONFIG_DIR`).** It survives rebuilds, `compose down` and volume prunes. The binary is
  installed in the image.
- **Container UID/GID = host UID/GID (build args).** Files written to `/workspace` stay owned by
  the host user. The devcontainer has `updateRemoteUserUID=false` so it won't re-chown the
  LLVM tree.
- **apt retries (`Acquire::Retries 5`) in the dev stage.** The first build failed on a mirror
  timeout. They are placed after the LLVM 13 layers so they don't invalidate them.
- **angr 10.x accepted as-is.** claripy now ships inside angr (`angr.claripy`). The unicorn
  engine is not installed; it is optional and only speeds up concrete execution.
- **Two Z3s.** KLEE links jammy's `libz3.so.4` (4.8.12). `z3` on PATH and the Python bindings
  come from the venv's z3-solver (5.3.3). Don't compare solver timings across the two.

## Baseline reproduction (2026-12-02)

- **Baselines are `B<n>`, ours are `E<n>`.** B1 = AutoPatch, B2 = ExtractFix; same layout
  (`experiments/bN_*/`, `results/bN/`). Keeps reproduction numbers apart from our own.
- **Unrecorded AutoPatch inputs recovered by search, not guessed.** All contiguous line ranges ×
  {filter, replace}; only inputs whose output equals the shipped hotpatch count. Among matches we
  list the official check's lines (`if` to closing brace) in `inputs.csv`.
- **Three comparison levels:** exact (normalized IR incl. source lines), exact vs the shipped `.bc`
  (the `.ll` can be hand-edited), and equal after `opt-13 -O2` + value renaming (pass-version noise).
- **Trigger from a traced copy of the pass,** generated from the untouched source by
  `make_traced.py` (prints only). Accepted only because its output is byte-identical to the
  original `.so`.
- **Hotpatch memory = LLVM 13 `llvm-strip --strip-all` size of analysis.sh's `.o`.** This
  reproduces the shipped objects byte for byte and the paper's column. Unstripped size and relocations
  are recorded too.
- **Pass time = `-time-passes` wall time of the pass,** median/mean over 30 runs. Resolution is
  0.1 ms, like the paper's numbers. Process time (what analysis.sh prints) is not comparable.
- **IR lines = instruction lines in all function bodies of the hotpatch.** Our reading of the
  paper's column; it matches 5/13 shipped files exactly, so treat comparisons as approximate.

## Environment, RapidPatch (2026-12-03)

- **Baseline images pinned by digest.** `extractfix:demo@sha256:818afbd…` and
  `rapidpatch-ae:v2@sha256:7525d25…`, because tags on personal Docker Hub accounts can move.
- **RapidPatch = the authors' AE image plus one layer on top.** Their Dockerfile no longer
  reproduces it (it clones `master --recursive`, and master now has no submodules), and the
  image's `/work` content is exactly what reviewers ran.
- **The RapidPatch eBPF Toolchain uses clang/llc 10, not LLVM 22.** With clang 10, test1/2/3
  are byte-identical to the shipped `.bin`. LLVM 22 defaults to BPF `-mcpu=v3`, which emits
  JMP32 ops (e.g. 0x56) that RapidPatch's disassembler/VM reject. Forcing `-mcpu=v1` on
  LLVM 22 fixes the opcodes, but the bytes still differ.
- **Toolchain taken from the AE-branch head (`2c4fdde`, Toolchain `32e35d5`), not the image's
  `3e1d7d1`.** The newer one has the SFI post-process pass and reproduces all three shipped
  test binaries. The old one does not reproduce test1 or test3.
- **RapidPatch Python deps live only in the `rapidpatch` image,** not in `/opt/venv`. Its code is
  untrusted and only needed there.

## Paper direction (2026-12-03)

- **No fixed venue or deadline yet.** Chosen after the Phase 1 gate review (T1.12), once there are
  results (user's decision).
- **Published reproducers from fuzzing-paper artifacts are a PoC source, replay only.** Zephyr's
  advisories contain no PoCs, and the Fuzzware and Hoedur artifacts are the main public source of real
  crash inputs for known embedded CVEs. We never run a fuzzer, and each PoC records its source so
  results can be split by it.
- **The LLM role is decided after Phase 1 (T1.12).** Phase 1 uses no LLMs.
- **Own implementations instead of FirmWall's symbolic execution and RegTrace** (user's decision).
  Both are cited as related work, not reused as code.
- **Error-path bugs found by drop injection are reported upstream (T3.10).** Security-relevant ones go
  through the project's security process; Claude drafts, the user sends.
- **Paper baselines are named BL0–BL5.** `b1`/`b2` in the repo already name the reproductions of
  AutoPatch and ExtractFix.
- **The plan's E7 is merged into E5.** Both classify how each crash-free condition depends on
  hardware state.
- **Work runs as tasks in TASKS.md, one per prompt.** The user reviews each result before the next
  task starts.

## Repo layout (2026-12-03)

- **Tool reproductions moved to `baselines/<tool>/`** (scripts, `smoke.sh`, `results/`). This supersedes
  the `experiments/bN_*/` + `results/bN/` layout above: `experiments/` and `results/` now hold only
  our own E-numbered work. The tag `baseline-repro-2026-12` (commit `3ecac8e`) keeps the old layout
  that earlier log entries refer to.

## By-hand filter ABI for E3 (2026-12-04, T1.2)

- The manual E3 filters use the PASS/DROP/REDIRECT contract from RapidPatch's eBPF
  `ebpf_helper.h` (`set_return(op, rc)`), so by-hand and future generated filters
  share one ABI and are directly comparable. Rationale: RapidPatch's VM is the one
  AutoPatch reuses; matching it now avoids a translation step later.
- Filters are tested in front of the **unmodified** `vuln.c` (benchmark code stays
  verbatim). The filter reads a copy of the live values; on PASS the real function
  runs, on DROP it does not. Rationale: keeps the benchmark as data and makes the
  test a faithful model of a deployed trampoline.
- Interior patch points (loop header / after-call) are described and reasoned in
  the json, but run only via their lifted whole-input closure until the T1.7
  patch-point pass can instrument them directly. Rationale: avoid hand-editing
  vuln.c just to place a trampoline.

## Hardware-dependence classification for E5 (2026-12-07, T1.4)

- **Label the axes, derive the class.** `labels.csv` records what the fix's check reads
  (`reads_input`, `hw_value`) and where it runs (`check_context`); `classify.py` applies the
  TASKS.md rule. Rationale: the rule can be re-run under another reading of G3 without relabelling.
- **"In a driver" means code that drives a device, not a path under `drivers/`.** The 10028 syscall
  verifiers live in `drivers/gpio/` but touch no device. Rationale: a path rule would count them as
  `hw-reg`.
- **SVC/exception handlers are `exception`, not `isr`.** They read CPU registers only (10024).
  Rationale: `hw-reg` is about peripheral state.
- **Platform-dependent context is labelled for the configuration in the evidence** (STM32 USB driver
  for 10021, H:4 UART HCI for the Hoedur BT CVEs) and the confidence is lowered to medium/low.
  Rationale: that is the build the CVE was found and reproduced on.
- **`driver-reported` is a third value of `hw_value`, not a class.** It marks a length or status the
  driver got from the peripheral for this transfer (frame length, transfer count, send status), read
  as reported. Reported as a separate G3 reading. Rationale: PAPER_PLAN C1 claims "lengths come from
  registers or DMA descriptors"; this measures that claim without stretching `hw-reg`.
- **Rows without an official fix use the reporter's proposed fix or AutoPatch's excerpt**
  (`fix_kind` proposed / excerpt), counted, and split out in `summary.json`. Rationale: T1.4 needs the
  check, not the commit; dropping them would hide 10 CVEs.
- **Shares are per CVE** (63), not per inventory row (64).
- **Fix references come from NVD, GHSA, Zephyr docs pages and the Fuzzware/Hoedur READMEs**, recorded
  per CVE in `fix_refs.csv`. The Fuzzware README gives per-CVE commits inside PR 31908. Rationale: no
  `gh` in the container; every reference has a named source.

## Hardware-dependence classification, batch 2 (2026-12-08, T1.4)

- **Batch 2 is the Zephyr-pool CVEs whose component names a driver.** Selection regex
  `driver|usb|\bcan\b|canbus|ipm|irq|isr` over `zephyr_advisories_2017-2025.md`, inventory excluded:
  14 CVEs, in `labels_pool.csv`. `classify.py` rejects a label file that differs from the regex's set.
  Rationale: tests batch 1's selection-bias question with a rule anyone can re-run.
- **Simulation-only drivers are not `driver`.** The native_posix USB/IP code in 4265 drives no
  device; its input is a TCP socket. Rationale: a hotpatch on deployed firmware never meets that code.
- **A CVE with several checks is labelled by its most hardware-dependent check**; the notes name the
  others. Only 4265 would change class under the opposite choice (RNDIS EP0 handler `isr` vs.
  USB/IP `hw-data`); batch 1's multi-check rows (e.g. 10021, 10028, 29001) run all their checks in
  one context.
  Rationale: one row per CVE, and the filter has to cover every check the fix adds.
- **New column `context_platform_dependent` (y/n)**, also filled for batch 1 (y: 10021, 1901, 1902).
  `y` when the ISR-vs-thread context depends on which board driver calls the code. 1422/1423 stay `n`:
  the bug is in the H:4 driver itself. A new G3 reading drops those `hw-reg` rows whose only reason is a
  platform-dependent context. Rationale: shows how much of `hw-reg` rests on choosing the STM32 USB
  driver or the H:4 UART driver.
- **Populations are reported separately**: inventory, pool batch 2, and their union, which is
  flagged as biased upward (batch 2 was picked by name). Which population decides G3 is left to T1.12.
  Rationale: the union is not a sample of anything.
- **The unlabelled rest of the pool is bounded in `summary.json`** (`rest_of_pool_unlabelled`), not
  labelled. Rationale: answers "could the rest flip G3?" without a third batch.

## Hardware-dependence classification, batch 3 (2026-12-08, T1.4)

- **Batch 3 is the remaining pool CVEs whose component names BT Link Layer / controller code**
  (`BT_LL_RE` in `classify.py`; 6 CVEs, `labels_pool_btll.csv`). The regex was written after reading
  the names, to pick code that may run in an ISR. Rationale: batch 2 flagged these as a possible
  miss. The selection is post hoc and favours `hw-reg`, so it is reported as its own population.
- **New `input_channel` value `ble-ll`**: an over-the-air link-layer PDU handled by the controller.
  `bt-controller` keeps its meaning (HCI traffic from the local controller to the host).
- **The controller's ULL mayflies count as `isr`.** The fix checks run in `rx_demux`, which the nRF
  port runs from the RTC0 interrupt handler. Unlike SVC (`exception`), RTC0 is a peripheral interrupt,
  and a filter there has the same constraints as in any ISR (no blocking; it delays the radio
  protocol's work). Rationale: the class rule stays as it is. The `mmio` reading already separates
  checks that read hardware, and it is 0/6 here.
- **BT LL rows are not platform-dependent.** Both ports of Zephyr's controller (nRF, OpenISA) run
  ULL_HIGH in an RTC0 ISR. A vendor or external controller is different code, not the same code in
  another context.
- **summary.json keeps inventory + batch 2 next to the new union**, so the batch-2 log numbers stay
  reproducible.

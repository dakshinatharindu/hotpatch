# Baselines

Our reproductions of the original tools, done before the paper work started (Dec 2026). They are kept
because AutoPatch and RapidPatch return as comparison baselines (PAPER_PLAN §4.4, task T3.3).

| Folder | What | Log entry |
|---|---|---|
| `autopatch/` | AutoPatch reproduction (called B1 in the log): `run.py`, `recover_inputs.py`, traced pass; `smoke.sh` | EXPERIMENT_LOG 2026-12-02 |
| `extractfix/` | ExtractFix demo and consistency check (called B2 in the log); `smoke.sh`, `in_container.sh` | EXPERIMENT_LOG 2026-12-02 |
| `rapidpatch/` | RapidPatch QEMU demo + eBPF toolchain check: `smoke.sh` | EXPERIMENT_LOG 2026-12-03 |

Each tool's outputs are in its own `results/` folder. How to run the smoke tests: `docker/README.md`.

These files lived in `experiments/b1_autopatch_repro/`, `experiments/b2_extractfix_repro/`,
`results/b1/`, `results/b2/` and `scripts/smoke_*.sh` until 2026-12-03. The git tag
`baseline-repro-2026-12` marks the last commit with that layout, which is the one the log entries
refer to.

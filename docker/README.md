# Dev container

One image (`hotpatch-dev`, target `dev`) holds everything for Phase 1. ExtractFix is run from
the authors' own image (target `extractfix`).

## Daily use

```sh
scripts/dev.sh build          # first time: compiles LLVM 13 (~30-60 min), KLEE 3.1
scripts/dev.sh shell          # shell in /workspace (= this repo)
scripts/dev.sh claude         # Claude Code inside the container
scripts/dev.sh claude --continue   # resume the last conversation (also works after a rebuild)
scripts/dev.sh down           # stop; nothing in ~/.claude-hotpatch is lost
```

VS Code: "Dev Containers: Reopen in Container" uses `.devcontainer/devcontainer.json`, which
runs the same compose service.

## Persistent Claude Code state

`~/.claude-hotpatch` on the host is bind-mounted to `/home/dev/.claude` and
`CLAUDE_CONFIG_DIR` points there. This holds the login, settings, conversation history
(`projects/-workspace/*.jsonl`), and memory. Rebuilding the image or recreating the container
does not touch it. Log in once with `claude` → `/login`. To use another directory, set
`CLAUDE_STATE_DIR` before calling `scripts/dev.sh`.

The Claude Code binary itself sits in the image (`~/.local/bin`). A rebuild installs the
current release.

## What is where

| Thing | Location | Notes |
|---|---|---|
| LLVM 22 | `/usr/lib/llvm-22/bin` (on PATH as `clang`, `opt`, ...) | our passes, sanitizers |
| AutoPatch LLVM 13.0.1 | `$LLVM_BUILD_DIR` = `/opt/llvm-project/build`; `clang-13`, `opt-13`, `llvm-link-13`, ... in `/usr/local/bin` | patched per AutoPatch's README, passes built in-tree |
| AutoPatch passes | `$LLVM_BUILD_DIR/lib/LLVMAutoPatch{First,Second}.so` | `opt-13 -enable-new-pm=0 -load ... -instrumentcode` / `-patching` |
| AutoPatch artifact | `/opt/AutoPatch` (read-only, commit `9ab6ba0`) | |
| AutoPatch workspace | `~/AutoPatchWorkspace`, `~/llvm-project` | the layout its `Scripts/*.sh` hardcode, so they work unmodified |
| KLEE 3.1 | `/usr/local/bin/klee`, headers in `$KLEE_INCLUDE_DIR` | built on the LLVM 13 tree, Z3, uclibc + POSIX runtime |
| Python | `/opt/venv` (CPython 3.12, active) | exact versions in `/opt/venv/requirements.lock` |
| ARM | `arm-none-eabi-gcc`, `qemu-system-arm`, `gdb-multiarch` | Phase 2 |

Note: anything written under `~/AutoPatchWorkspace` (e.g. `Testcases/Results/`) is inside the
container and is lost on rebuild. Copy outputs to `/workspace`.

## Running the original tools

AutoPatch (interactive, as in their README):

```sh
cp "/opt/AutoPatch/Testcases/CVE Dataset/CVE-2020-10021(auto)/patchedFunc.c" /tmp/
bash /opt/AutoPatch/Scripts/instrument.sh /tmp/patchedFunc.c        # answers: true, <lines>, <func>
bash /opt/AutoPatch/Scripts/analysis.sh  /tmp/patchedFunc-inst.bc
```

Non-interactive smoke test (PC evaluation + first pass): `baselines/autopatch/smoke.sh`.

ExtractFix (demo PDF):

```sh
scripts/dev.sh extractfix                                   # interactive shell, then follow the PDF
scripts/dev.sh extractfix bash /workspace/baselines/extractfix/smoke.sh   # libtiff-5321 demo
```

The ExtractFix container runs as root, so files it writes into `/workspace` are root-owned.

RapidPatch (target `rapidpatch`: the authors' AE image `cbackyx/rapidpatch-ae:v2`, plus
clang-10 and the Toolchain's Python packages):

```sh
scripts/dev.sh rapidpatch bash /workspace/baselines/rapidpatch/smoke.sh   # QEMU demo + eBPF toolchain
scripts/dev.sh rapidpatch            # interactive; then: source test_rapidpatch.sh
                                     # at the "$" prompt: run 5, run 6, run 5, run 7; Ctrl-A x quits
```

| Thing | Location in the `rapidpatch` container |
|---|---|
| QEMU demo source (as reviewed in 2021) | `/work/RapidPatch` @ `1f1ef62`, built by `/work/test_rapidpatch.sh` |
| GNU Arm 9-2020-q2, qemu_stm32 v0.1.3 | `/work/...` (on PATH) |
| eBPF Toolchain, AE-branch head | `/opt/RapidPatch/Toolchain` @ `32e35d5`; run `python3 main.py gen/verify ...` from that directory |
| BPF compiler | `clang`/`llc` 10 (Ubuntu 20.04). Don't use the dev image's LLVM 22: it defaults to BPF v3, which RapidPatch's VM can't run |

Run the Toolchain from a copy of the full tree: its configs reference `../VulDevices/...`.
Interactively, the UART drops characters that arrive in a burst, so pasting fails. Type the
commands.

## Environment check (E0)

```sh
scripts/dev.sh exec bash -c 'mkdir -p results/e0 && scripts/check_env.sh | tee results/e0/env.txt'
```

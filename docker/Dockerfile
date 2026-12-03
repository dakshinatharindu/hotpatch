# syntax=docker/dockerfile:1.7
#
# Day-zero hotpatching dev environment.
#
# Targets:
#   base        Ubuntu 22.04 + build deps + user `dev` (UID/GID match the host user)
#   llvm13      AutoPatch's patched LLVM 13 (release/13.x + "LLVM Modifications" + both passes
#               in-tree), built exactly as in AutoPatch's Passes/README.md. The build tree is
#               kept: AutoPatch's Scripts/*.sh re-run `ninja` in it on every call.
#   dev         llvm13 + LLVM 22 (our passes, sanitizers) + KLEE 3.1 (built on LLVM 13) + Z3
#               + Python venv (angr, z3, ...) + ARM tools + Claude Code
#   extractfix  ExtractFix authors' demo image, unchanged (https://extractfix.github.io/demo.pdf)
#   rapidpatch  RapidPatch authors' AE image (QEMU demo) + clang-10 for their eBPF Toolchain
#
# Build through scripts/dev.sh (it passes the host UID/GID). See docker/README.md.

ARG UBUNTU_VERSION=22.04

############################################################################################
FROM ubuntu:${UBUNTU_VERSION} AS base

ARG USER_UID=1000
ARG USER_GID=1000
ENV DEBIAN_FRONTEND=noninteractive TZ=Etc/UTC LANG=C.UTF-8 LC_ALL=C.UTF-8

# Mostly AutoPatch's README apt list. Left out: clang-9/llvm-9 (not in jammy, never used by the
# scripts) and python2-minimal (unused). `bc` is needed by AutoPatch's scripts for timing.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl wget git gnupg lsb-release sudo \
        cmake ninja-build python3 python3-pip unzip bc file less vim nano \
        libncurses5-dev libtcmalloc-minimal4 libgoogle-perftools-dev libsqlite3-dev \
        zlib1g-dev doxygen autoconf \
    && rm -rf /var/lib/apt/lists/*

RUN (getent group ${USER_GID} || groupadd -g ${USER_GID} dev) \
    && useradd -m -u ${USER_UID} -g ${USER_GID} -s /bin/bash dev \
    && echo "dev ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/dev && chmod 0440 /etc/sudoers.d/dev

############################################################################################
FROM base AS llvm13

# AutoPatch says "release/13.x"; we pin the final 13.x tag for reproducibility.
ARG LLVM13_REF=llvmorg-13.0.1
# AutoPatch main HEAD as of 2026-12-02.
ARG AUTOPATCH_COMMIT=9ab6ba0a619447832e88c9f2517a7c4725df37d3
# Empty = ninja default (all cores). Link jobs capped to keep RAM in check.
ARG LLVM_BUILD_JOBS=
ARG LLVM_LINK_JOBS=2

# AutoPatch artifact, read-only reference copy (root-owned).
RUN git init -q /opt/AutoPatch && cd /opt/AutoPatch \
    && git remote add origin https://github.com/DependableSystemsLab/AutoPatch.git \
    && git fetch -q --depth 1 origin ${AUTOPATCH_COMMIT} && git checkout -q FETCH_HEAD

RUN mkdir -p /opt/llvm-project && chown dev: /opt/llvm-project
USER dev
RUN git clone -q --depth 1 --branch ${LLVM13_REF} https://github.com/llvm/llvm-project.git /opt/llvm-project

# Passes/README.md + "LLVM Modifications/README.md":
#  - replace BasicBlock.h, IRBuilder.h, BasicBlock.cpp with AutoPatch's versions
#  - copy both passes into llvm/lib/Transforms and register them (their CMakeLists.txt is
#    LLVM 13's Transforms/CMakeLists.txt plus the two add_subdirectory lines)
#  - Scripts/*.sh copy pass sources to ~/llvm-project/llvm/lib/Transforms/AutoPatch/<Pass>/,
#    so `AutoPatch -> .` makes that path resolve to the in-tree pass folders.
RUN set -eux; L=/opt/llvm-project/llvm; A=/opt/AutoPatch; \
    cp "$A/LLVM Modifications/BasicBlock.h"   $L/include/llvm/IR/BasicBlock.h; \
    cp "$A/LLVM Modifications/IRBuilder.h"    $L/include/llvm/IR/IRBuilder.h; \
    cp "$A/LLVM Modifications/BasicBlock.cpp" $L/lib/IR/BasicBlock.cpp; \
    cp -r "$A/Passes/AutoPatchFirstPass" "$A/Passes/AutoPatchSecondPass" $L/lib/Transforms/; \
    cp "$A/Passes/CMakeLists.txt" $L/lib/Transforms/CMakeLists.txt; \
    ln -s . $L/lib/Transforms/AutoPatch

# Flags from Passes/README.md. Differences: "tools" removed from LLVM_ENABLE_PROJECTS (not a
# valid project; LLVM 13 cmake rejects it); benchmarks off (google-benchmark in 13.x does not
# build with GCC 11); link-job cap. None of these change the passes or opt/clang behaviour.
RUN cmake -S /opt/llvm-project/llvm -B /opt/llvm-project/build -G Ninja \
        -DLLVM_ENABLE_PROJECTS="clang;compiler-rt" \
        -DLLVM_TARGETS_TO_BUILD="X86;ARM" \
        -DLLVM_ENABLE_ASSERTIONS=ON \
        -DLLVM_ENABLE_RTTI=ON \
        -DLLVM_OPTIMIZED_TABLEGEN=ON \
        -DCMAKE_BUILD_TYPE=Release \
        -DLLVM_INCLUDE_BENCHMARKS=OFF \
        -DLLVM_PARALLEL_LINK_JOBS=${LLVM_LINK_JOBS}
RUN ninja -C /opt/llvm-project/build ${LLVM_BUILD_JOBS:+-j${LLVM_BUILD_JOBS}} \
    && test -f /opt/llvm-project/build/lib/LLVMAutoPatchFirst.so \
    && test -f /opt/llvm-project/build/lib/LLVMAutoPatchSecond.so

# Layout the scripts expect: ~/llvm-project, ~/AutoPatchWorkspace/{Passes,Testcases/Results}.
# The workspace is a writable copy; /opt/AutoPatch stays pristine.
RUN ln -s /opt/llvm-project /home/dev/llvm-project \
    && cp -r /opt/AutoPatch /home/dev/AutoPatchWorkspace && rm -rf /home/dev/AutoPatchWorkspace/.git

USER root
# LLVM 13 tools as <tool>-13 (never shadow the LLVM 22 names).
RUN set -eux; B=/opt/llvm-project/build/bin; \
    for t in clang clang++ opt llc lli llvm-link llvm-as llvm-dis llvm-config llvm-ar llvm-nm \
             llvm-objdump llvm-readelf llvm-symbolizer llvm-extract llvm-diff FileCheck; do \
        [ -e $B/$t ] && ln -sf $B/$t /usr/local/bin/$t-13; \
    done
ENV LLVM_BUILD_DIR=/opt/llvm-project/build

############################################################################################
FROM llvm13 AS dev

ARG LLVM_MAIN=22
ARG KLEE_VERSION=v3.1
ARG KLEE_UCLIBC_VERSION=klee_uclibc_v1.4
ARG PYTHON_VERSION=3.12

# Ride out flaky mirrors (a newlib download timed out on the first build).
RUN printf 'Acquire::Retries "5";\nAcquire::http::Timeout "60";\n' > /etc/apt/apt.conf.d/80retries

# LLVM 22 from apt.llvm.org: our own passes (new PM plugins) and sanitizer builds.
RUN mkdir -p /etc/apt/keyrings \
    && wget -qO- https://apt.llvm.org/llvm-snapshot.gpg.key | gpg --dearmor -o /etc/apt/keyrings/llvm.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/llvm.gpg] http://apt.llvm.org/jammy/ llvm-toolchain-jammy-${LLVM_MAIN} main" \
        > /etc/apt/sources.list.d/llvm.list \
    && apt-get update && apt-get install -y --no-install-recommends \
        clang-${LLVM_MAIN} llvm-${LLVM_MAIN} llvm-${LLVM_MAIN}-dev llvm-${LLVM_MAIN}-tools \
        lld-${LLVM_MAIN} libclang-rt-${LLVM_MAIN}-dev clang-tools-${LLVM_MAIN} \
        clang-format-${LLVM_MAIN} clangd-${LLVM_MAIN} \
    && rm -rf /var/lib/apt/lists/*
ENV PATH=/usr/lib/llvm-${LLVM_MAIN}/bin:${PATH}

# Z3, firmware tools (Phase 2), misc utilities.
RUN apt-get update && apt-get install -y --no-install-recommends \
        z3 libz3-dev \
        gcc-arm-none-eabi libnewlib-arm-none-eabi binutils-arm-none-eabi \
        qemu-system-arm gdb gdb-multiarch \
        ripgrep jq tmux htop tree poppler-utils openssh-client \
    && rm -rf /var/lib/apt/lists/*

# KLEE 3.1 + klee-uclibc, built against the AutoPatch LLVM 13 build tree so KLEE, AutoPatch
# passes and clang-13 all agree on bitcode version.
RUN git clone -q --depth 1 -b ${KLEE_UCLIBC_VERSION} https://github.com/klee/klee-uclibc.git /opt/klee-uclibc \
    && cd /opt/klee-uclibc \
    && ./configure --make-llvm-lib \
        --with-cc=${LLVM_BUILD_DIR}/bin/clang --with-llvm-config=${LLVM_BUILD_DIR}/bin/llvm-config \
    && make -j"$(nproc)"
RUN git clone -q --depth 1 -b ${KLEE_VERSION} https://github.com/klee/klee.git /tmp/klee \
    && cmake -S /tmp/klee -B /tmp/klee/build -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DLLVM_DIR=${LLVM_BUILD_DIR}/lib/cmake/llvm \
        -DENABLE_SOLVER_Z3=ON -DENABLE_SOLVER_STP=OFF -DENABLE_SOLVER_METASMT=OFF \
        -DENABLE_POSIX_RUNTIME=ON -DKLEE_UCLIBC_PATH=/opt/klee-uclibc \
        -DENABLE_TCMALLOC=ON -DENABLE_UNIT_TESTS=OFF -DENABLE_SYSTEM_TESTS=OFF \
    && ninja -C /tmp/klee/build install \
    && rm -rf /tmp/klee
ENV KLEE_INCLUDE_DIR=/usr/local/include

# Python venv (uv-managed CPython; jammy's 3.10 is too old for current angr).
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
RUN mkdir -p /opt/venv /opt/python && chown dev: /opt/venv /opt/python
USER dev
ENV UV_PYTHON_INSTALL_DIR=/opt/python UV_LINK_MODE=copy
COPY --chown=dev requirements.txt /tmp/requirements.txt
RUN uv venv --seed --python ${PYTHON_VERSION} /opt/venv \
    && uv pip install --python /opt/venv/bin/python -r /tmp/requirements.txt \
    && uv pip freeze --python /opt/venv/bin/python > /opt/venv/requirements.lock
ENV VIRTUAL_ENV=/opt/venv PATH=/opt/venv/bin:${PATH}

# Claude Code (native installer -> ~/.local/bin). All state lives in CLAUDE_CONFIG_DIR, which
# compose bind-mounts from the host, so logins and sessions survive image rebuilds.
RUN curl -fsSL https://claude.ai/install.sh | bash
ENV PATH=/home/dev/.local/bin:${PATH} CLAUDE_CONFIG_DIR=/home/dev/.claude
RUN mkdir -p /home/dev/.claude

WORKDIR /workspace
CMD ["bash"]

############################################################################################
# ExtractFix: the authors' demo image as-is (reference baseline only, no public source).
# Pinned by digest (tag `demo`, image created 2020-04-04).
FROM gaoxiang9430/extractfix:demo@sha256:818afbd2cff3bbc1432e8eb9fe6ab4ab5e2db4961f515e98e02d23c8f0c2abbc AS extractfix

############################################################################################
# RapidPatch: the authors' artifact-evaluation image (Docker/docker-qemu.md), pinned by digest
# (tag `v2`, created 2021-11-15). Untouched inside: /work/RapidPatch @ 1f1ef62 (QEMU demo),
# GNU Arm 9-2020-q2, qemu_stm32 v0.1.3. Their Dockerfile can no longer rebuild it (it clones
# `master --recursive`, which now has no submodules), so we layer on top instead:
#  - clang/llc 10 (focal default) for the eBPF patch generator. With it, Toolchain output is
#    byte-identical to the shipped test1/2/3 .bin files. LLVM >= 20 defaults BPF to
#    -mcpu=v3, which emits JMP32 ops that RapidPatch's disassembler/VM reject.
#  - the Toolchain's requirements.txt
#  - /opt/RapidPatch: ArtifactEvaluation branch HEAD (2c4fdde) + submodules, whose Toolchain
#    (32e35d5) is newer than the image's (3e1d7d1) and has the SFI post-process pass.
FROM cbackyx/rapidpatch-ae:v2@sha256:7525d250b1a193b1be06b66f00bd635f15751fc8b788932dd30dbad960569380 AS rapidpatch
ARG RAPIDPATCH_COMMIT=2c4fddeb5b8ccc20226a61422448243ac065775f
ENV DEBIAN_FRONTEND=noninteractive
RUN printf 'Acquire::Retries "5";\nAcquire::http::Timeout "60";\n' > /etc/apt/apt.conf.d/80retries \
    && apt-get update && apt-get install -y --no-install-recommends clang llvm python3-pip git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN pip3 install --no-cache-dir "pyserial~=3.5" "PyYAML~=6.0" "parcon~=0.1.25" "pyelftools~=0.26"
RUN git init -q /opt/RapidPatch && cd /opt/RapidPatch \
    && git remote add origin https://github.com/IoTAccessControl/RapidPatch.git \
    && git fetch -q --depth 1 origin ${RAPIDPATCH_COMMIT} && git checkout -q FETCH_HEAD \
    && git submodule update -q --init --recursive --depth 1
WORKDIR /work

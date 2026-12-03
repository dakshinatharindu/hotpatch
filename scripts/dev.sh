#!/usr/bin/env bash
# Host-side helper for the dev container.
#   scripts/dev.sh build            build the dev image (LLVM 13 + KLEE: first build is long)
#   scripts/dev.sh shell            start (if needed) and open a shell in the dev container
#   scripts/dev.sh claude [args]    run Claude Code in the container (e.g. `claude --continue`)
#   scripts/dev.sh exec <cmd...>    run a command in the dev container
#   scripts/dev.sh extractfix [cmd] run the ExtractFix demo image (pulls ~6.5 GB the first time)
#   scripts/dev.sh rapidpatch [cmd] run the RapidPatch AE image (QEMU demo + eBPF toolchain)
#   scripts/dev.sh down             stop the dev container (Claude state is kept)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
COMPOSE=(docker compose -f "$ROOT/docker/compose.yaml")
STATE_DIR=${CLAUDE_STATE_DIR:-$HOME/.claude-hotpatch}

init() {
  mkdir -p "$STATE_DIR"
  printf 'HOST_UID=%s\nHOST_GID=%s\nCLAUDE_STATE_DIR=%s\n' \
    "$(id -u)" "$(id -g)" "$STATE_DIR" > "$ROOT/docker/.env"
}
up() { init; "${COMPOSE[@]}" up -d dev; }

cmd=${1:-shell}; shift || true
case "$cmd" in
  init)       init ;;
  build)      init; "${COMPOSE[@]}" build "$@" dev ;;
  up)         up ;;
  shell)      up; "${COMPOSE[@]}" exec dev bash ;;
  claude)     up; "${COMPOSE[@]}" exec dev claude "$@" ;;
  exec)       up; "${COMPOSE[@]}" exec dev "$@" ;;
  extractfix) init; "${COMPOSE[@]}" --profile extractfix run --rm extractfix "${@:-/bin/bash}" ;;
  rapidpatch) init; "${COMPOSE[@]}" --profile rapidpatch run --rm rapidpatch "${@:-/bin/bash}" ;;
  down)       "${COMPOSE[@]}" down ;;
  *) sed -n '2,10p' "$0"; exit 1 ;;
esac

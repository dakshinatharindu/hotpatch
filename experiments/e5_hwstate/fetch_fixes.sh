#!/usr/bin/env bash
# T1.4 step 2: download the fix diff named in fix_refs.csv (untrusted data, read only).
# github.com web diffs, not the REST API (no 60/h limit). Skips files already present.
# Output: third_party/e5-fixes/<owner>__<repo>/{pr<N>,<sha>}.diff
#
#   bash experiments/e5_hwstate/fetch_fixes.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
out=third_party/e5-fixes
tail -n +2 experiments/e5_hwstate/fix_refs.csv | cut -d, -f2-4 | sort -u |
while IFS=, read -r repo kind id; do
  dir="$out/${repo/\//__}"; mkdir -p "$dir"
  case "$kind" in
    pr)     url="https://github.com/$repo/pull/$id.diff";   dst="$dir/pr$id.diff" ;;
    commit) url="https://github.com/$repo/commit/$id.diff"; dst="$dir/$id.diff" ;;
    *) echo "skip $repo $kind $id"; continue ;;
  esac
  [ -s "$dst" ] && continue
  if curl -sSfL -A research-client -o "$dst" "$url"; then
    echo "ok   $dst ($(wc -l < "$dst") lines)"
  else
    echo "FAIL $url"; rm -f "$dst"
  fi
  sleep 1
done

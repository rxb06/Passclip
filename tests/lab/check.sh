#!/usr/bin/env bash
# Run lint, format check and unit tests side by side, and acceptance checks if you name any.
#   check.sh [A01 A02 ...]     the checks of accept.sh to run, or 'all'
# Unit tests run in the sandbox too: they can never see the real home, keys or clipboard.
set -uo pipefail
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; O=$(mktemp -d); trap 'rm -rf "$O"' EXIT
j(){ n=$1; shift; ( "$@" >"$O/$n" 2>&1; echo $? >"$O/$n.rc" ) & }
j lint "$LAB/lab.sh" --no-store -- ruff check --no-cache .
j format "$LAB/lab.sh" --no-store -- ruff format --no-cache --check .
# two halves of the unit suite, split by file so neither depends on the other
mapfile -t F < <(cd "$(git -C "$LAB" rev-parse --show-toplevel)" && ls tests/test_*.py)
h=$(( (${#F[@]}+1)/2 ))
j unit-a "$LAB/lab.sh" --no-store -- python -m pytest -q -p no:cacheprovider "${F[@]:0:h}"
[ ${#F[@]} -gt $h ] && j unit-b "$LAB/lab.sh" --no-store -- python -m pytest -q -p no:cacheprovider "${F[@]:h}"
if [ "${1:-}" = all ]; then j accept "$LAB/accept.sh"; elif [ $# -gt 0 ]; then j accept "$LAB/accept.sh" "$@"; fi
wait; bad=0; for r in "$O"/*.rc; do n=$(basename "$r" .rc); if [ "$(cat "$r")" = 0 ]; then echo "PASS $n: $(tail -1 "$O/$n")"; else bad=1; echo "FAIL $n"; tail -30 "$O/$n"; fi; done; exit $bad

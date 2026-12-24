#!/usr/bin/env bash
# Run once: installs the packages of requirements-ci.txt for the lab, and checks their hashes.
# This needs the network. The lab itself does not.
set -euo pipefail
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; REPO="$(git -C "$LAB" rev-parse --show-toplevel)"
uv venv -q --clear --python /usr/bin/python3 "$LAB/venv"
uv pip install -q --python "$LAB/venv/bin/python" --require-hashes -r "$REPO/requirements-ci.txt"
chmod +x "$LAB"/bin/* "$LAB"/*.sh

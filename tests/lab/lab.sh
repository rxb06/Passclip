#!/usr/bin/env bash
# Run a command with the real pass and gpg in a sandbox, away from your own store and keys.
#   lab.sh [--no-store] -- <command...>     (default command: bash)
# Inside: a throwaway home folder and GPG key, a fake clipboard ($HOME/clipboard), no network,
# no display and no D-Bus. Your files in /home, /root, /tmp, /run, /mnt and /media are hidden.
# The repository and the rest of the system are read-only. What it writes is gone on exit.
set -euo pipefail
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(git -C "$LAB" rev-parse --show-toplevel)"
store=1
while [ $# -gt 0 ]; do case "$1" in
  --no-store) store=0; shift;;
  --) shift; break;;
  *) echo "lab.sh: unknown option $1" >&2; exit 64;;
esac; done
[ $# -gt 0 ] || set -- bash
[ -x "$LAB/venv/bin/python" ] || { echo "lab.sh: no venv, run $LAB/bootstrap.sh" >&2; exit 69; }
exec bwrap --unshare-all --die-with-parent --new-session --clearenv \
  --ro-bind / / --dev /dev --proc /proc \
  --tmpfs /home --tmpfs /root --tmpfs /tmp --tmpfs /run --tmpfs /mnt --tmpfs /media \
  --dir /home/lab --ro-bind "$REPO" "$REPO" --chdir "$REPO" \
  --setenv HOME /home/lab --setenv USER lab --setenv LANG C.UTF-8 --setenv TERM xterm-256color \
  --setenv WAYLAND_DISPLAY lab \
  --setenv PATH "/home/lab/bin:$LAB/bin:$LAB/venv/bin:/usr/bin:/bin" \
  --setenv PYTHONDONTWRITEBYTECODE 1 --setenv PASSCLIP_LAB 1 \
  --setenv REPO "$REPO" --setenv LAB "$LAB" --setenv LAB_STORE "$store" \
  bash "$LAB/init.sh" "$@"

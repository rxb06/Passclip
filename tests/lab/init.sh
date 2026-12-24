#!/usr/bin/env bash
# Runs inside the sandbox only.
set -euo pipefail
[ "${PASSCLIP_LAB:-}" = 1 ] && [ "$HOME" = /home/lab ] || { echo "refusing to run outside the lab" >&2; exit 70; }
umask 077
ulimit -v 2097152  # a test that loops forever fails instead of filling the memory of the machine
mkdir -p ~/bin   # the launcher is made here because it needs the path of the repository
printf '#!/bin/sh\nexec python "%s/passclip.py" "$@"\n' "$REPO" > ~/bin/passclip; chmod +x ~/bin/passclip
git config --global user.name lab; git config --global user.email lab@example.invalid
git config --global init.defaultBranch main
if [ "$LAB_STORE" = 1 ]; then
  mkdir -p ~/.gnupg
  gpg --batch --quiet --passphrase '' --quick-gen-key 'Lab <lab@example.invalid>' future-default default never 2>/dev/null
  pass init lab@example.invalid >/dev/null; pass git init >/dev/null 2>&1
  put() { pass insert -m -f "$1" >/dev/null; }
  printf 'Xk9#mQ2$vL7!pR4@wN8z\nusername: alice\nurl: https://github.com\notp: JBSWY3DPEHPK3PXP\n' | put web/github
  printf 'Password1!\nusername: alice@example.invalid\nBackup codes: ask ops\n' | put web/gmail
  printf 'Password1!\nusername: bob\n' | put web/helpdesk
  printf 'hunter2\n' | put old/forum
fi
exec "$@"

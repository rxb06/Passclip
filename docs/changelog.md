# Changelog

All notable changes to Passclip are documented here.

This project follows [Keep a Changelog](https://keepachangelog.com/) conventions.

---

## [1.6.0] - unreleased

This version removes the interactive shell and all Python dependencies. It adds `undo`, a backup that can include your GPG key, and CSV export. Many commands have new names.

### If you upgrade

1. Run `passclip setup`. If your store also encrypts to keys that are not yours, it names them and asks before it accepts them. If you do not know one, answer no, take it out with `pass init <your key>`, and change the passwords in the store. A folder with a `.gpg-id` of its own needs `pass init -p <folder> <your key>`. Then run `passclip setup` again.

   If you set another folder with `passclip config pass_dir`, run `export PASSWORD_STORE_DIR=<that folder>` first. Otherwise `pass` works on `~/.password-store`.
2. `setup` also names anything else that needs fixing. Version 1.5 left readable copies of entries you deleted in `~/.config/passclip/backups`. If there are any, `setup` prints the command that removes them.
3. Run `passclip backup`, and keep the file on another disk or machine. Vault files from `export-vault` never held your GPG key.
4. If you use tab completion, get the script for your shell again. `pip` and `pipx` do not update it. The old bash script has a security hole, described below.
5. If scripts call Passclip, read "Changed".

An old vault file (`.passvault`) can only be opened with version 1.5:

```bash
uvx passclip==1.5.2 import-vault <file>
```

It asks for the vault passphrase and writes the entries into your store. You still need the GPG key they were encrypted to. Entries of the same name are replaced by the older ones from the file, and `passclip undo` does not cover that, so run `passclip backup` first.

The file also puts back the `.gpg-id` files of that time, and with them any key you have removed since. Look at them afterwards, and if a key is not yours, repeat `pass init` as in step 1. Then run `passclip setup` to add the entries to the git history.

### Removed

| Old command | Use instead |
|---|---|
| `passclip shell`, `browse` | `passclip` |
| `clip X` | `passclip X` |
| `get X`, `show X` | `passclip cat X` |
| `insert X` | `passclip add X` |
| `delete X` | `passclip rm X` |
| `generate X` | `passclip passwd -g X` |
| `archive X` | `passclip mv X archive/X` |
| `restore X` (from the archive) | `passclip mv archive/X X` |
| `gitlog` | `pass git log` |
| `gpg_list` | `gpg -K` |
| `gpg_gen` | `gpg --full-generate-key` |
| `init`, `wizard` | `passclip setup` |
| `export-vault <file>` | `passclip backup` |
| `import-vault <file>` | `passclip restore`, or 1.5 for old files |
| `generate X 32` | `passclip passwd X --length 32` |
| `generate X --clip` | `passclip passwd -g X`, which always copies |
| `import x.csv --format NAME` | `passclip import x.csv`, which goes by the names of the columns |

Except for the last one and `restore`, typing an old command prints its replacement and exits with 2.

The packages `rich`, `cryptography`, `pyperclip` and `pyotp` are no longer used. `passclip[all]` still installs, but the extras are empty. `fzf` is not used either.

### Security

- Someone who could push to your store could run commands on your computer. Git treats any folder that holds certain files as a repository, and obeys the settings in it. `pass` runs git in the folder of the entry you save or delete, so such files next to an entry were enough. This affects `pass` itself and every earlier version of Passclip. `sync` now refuses them before they reach your store, every command that changes something stops if they are there, and git is told to ignore them. If you use `pass` directly on a shared store, protect it too:

  ```bash
  git config --global safe.bareRepository explicit
  ```

  This shows whether your store has such a folder. It should print nothing:

  ```bash
  find ~/.password-store -name .git -prune -o -iname HEAD ! -type d -print
  ```

- Pressing Tab could run a command hidden in an entry name. The bash completion let the shell expand the names. With an entry called `x$(command)`, pressing Tab after `passclip get` ran that command. You are affected if you load the bash completion and someone else can push to your store, or if you took a store from someone else. The hole has been there since 1.0.0. Replace the file you source in `~/.bashrc` with the new `completions/passclip.bash` and open a new terminal. Upgrading the package does not do this. This lists the names in your store that could be such an attempt:

  ```bash
  find ~/.password-store -name '*[$`<>]*'
  ```

- Someone who could push to your store could add a reader to it. A changed `.gpg-id` made everything you saved afterwards readable with another key, and nothing said so. Passclip now saves nothing until you accept the new keys in `passclip setup`.
- Deleting and replacing an entry leaves no readable copy. `delete` used to write the entry to a readable `.bak` file. The copies for `undo` are encrypted.
- Control characters in entries, file names and the output of other programs are replaced before they are shown. `cat --field` prints the value unchanged.
- On Wayland, copied values are marked as sensitive if `wl-clipboard` can do that, so clipboard managers can leave them out.

### Added

- `undo` reverses the last change made with Passclip. The newest 50 are kept.
- `backup` and `restore` write and read one encrypted file, with your GPG key if you want it. `restore --check` only looks at the file. If the file brings a key you do not have yet, and you have another one, it is named before you confirm.
- `setup` replaces the wizard, and `setup --check` finds problems without changing anything.
- After a copy you can press a key for the username, the one-time code or the details, so one run covers a login.
- `edit` changes a single field. `edit --field NAME` skips the menu.
- `otp --print` writes only the code, for scripts.
- `health --old` lists passwords unchanged for two years or more.
- One-time codes for Steam, in the form that password managers export.
- `cat`, `rm` and `passwd` replace `get`/`show`, `delete` and `generate`. `passwd` lets you type a new password or press Enter to generate one (`-g` generates at once).
- `export` writes all entries as a readable CSV after confirming, sets mode 0600, refuses terminals and files inside the store, and includes a `passclip` column so `import` restores exact names.
- `passclip < file.csv` imports and `passclip > file.csv` exports. `import` also reads from stdin (`gpg -d export.csv.gpg | passclip import`).
- `help <command>` explains one command.

### Changed

- `passclip` without a command asks what you are looking for. It used to start a shell.
- `cat` (replacing `get` and `show`) needs an exact name. Without one `get` used to open a list.
- `passwd` (replacing `generate`) works on existing entries only, keeps the other fields, and never prints the password.
- `mv` and `cp` ask before replacing an existing entry (`-f` skips), refuse different `.gpg-id` folders and links, require `-r` to copy a folder, and can be undone with `passclip undo`.
- `rm` (replacing `delete`) needs `-r` to delete a folder, asks with the name alone, and does not need your GPG passphrase to confirm.
- `add --raw` does not replace an entry without `--force`.
- `add` refuses names that start with `.`, because `ls` does not list them.
- `ls` and `find` print one full name per line and filter by words; a word ending in `/` matches from the start of the name.
- Questions and messages go to stderr, so stdout holds only what you asked for.
- Without a terminal, a command that has a question exits with 2 and names the option to use, if there is one.
- Shortened options such as `--forc` are refused.
- Entries larger than 10 MB are not opened or saved.
- A git repository around the store, such as one for dotfiles, no longer counts as its history. `pass` never saved to one, so `sync` could not work there. `setup` offers the store a history of its own.
- `health` prints one list, worst first, and rates passwords by how hard they are to guess. Some that passed before are weak now.
- `sync` says "Done" only if both sides have the same history. A conflict leaves your store as it was, and names the entries and the commands that settle it.
- `run` exits with 126 if the command cannot be started, and with 128 plus the number if a signal ended it.
- A wrong answer at a question, or a search with no match in a terminal, asks again with earlier answers kept. Without a terminal, commands still end at once.
- `docs/manual.md` replaces the setup guide, the user guide and the examples. Its examples are run against the program.

### Fixed

- `delete` (now `rm`) read a name with `*`, `?` or `[` in it as a pattern. Deleting an entry called `web/*` removed everything in `web/` and named only one entry. If you have such a name, delete it with 1.6.
- On Wayland, notes copied with `cat --field notes --clip` (formerly `get`) were never cleared from the clipboard.
- If saving fails halfway, for example on a full disk, the old version of an entry can be gone. The error now says so, and `passclip undo` brings it back. Settings are no longer lost that way.
- `config` saves only the setting you change. It used to save the store path as well, so `$PASSWORD_STORE_DIR` was ignored from then on. If that happened to you, remove `pass_dir` from `~/.config/passclip/config.json`.
- `add` and `import` replaced hidden entries, and entries behind a link to a folder, without a question. If the entry was a link, they wrote to the file it points to. Now they ask first, and refuse an entry that is a link.
- `add` with a slash at the end of the name replaced the entry without a question or an undo copy.
- `import` dropped data without a word: one-time codes from 1Password, and the email address, note and folder from Proton Pass. It now reads these, and names every column and every entry it leaves out.
- `import` could put text from a note in the place of the username or the one-time code, and a line break in a value could add a field. Such a note line now starts with `- `, and such a row is refused.
- Importing the same file again made more copies of entries that share a name, and left the old password in one of them. The copies with a number are now recognised by username, email and URL, and a numbered name no longer replaces an entry of another account.
- A very long title in another script stopped `import` halfway.
- `import` from a pipe imported nothing and reported success.
- `import` lost a password if two rows ended in the same file through a link to a folder. The second one gets a new name now.
- On a disk that ignores case, as on most Macs, `mv web/github web/GitHub` renamed the entry but reported an error. Saving, moving or undoing an entry under other letters than those on the disk left the change out of the git history. The fix was tested with a simulated disk on Linux.
- `mv` and `cp` stop before they change anything if `pass` would then refuse the signature of the `.gpg-id`.
- An entry with an API key or an app password in a field called `secret` and an `otpauth://` address beside it gave an error or a wrong one-time code. `otp --add` no longer removes such a key.
- `setup --check` reports a `.gpg-id` whose signature cannot be confirmed, if `PASSWORD_STORE_SIGNING_KEY` is set. `pass` saves nothing in that case.
- One-time codes with a period other than 30 seconds are counted down and cleared at the right time.
- A line `password: x` below the first line of an entry was copied in place of the password. It is a note now.
- A failed or cancelled `edit` was reported as a success.
- `import --dry-run` works before `passclip setup` without creating a store, and `restore` rejects files that are not Passclip backups before asking for a passphrase.
- Ctrl-D, a closed pipe, a missing terminal and a file name that is not UTF-8 ended in a traceback.

---

## [1.5.2] - 2026-12-22

Security fix. Please upgrade.

### Security

- A file named `hmac.py` in the current directory could read a password as you copied it. The background process that clears the clipboard was started with `python -c`, and Python then looks for modules in the current directory first. Running `passclip` inside a cloned repo with a malicious `hmac.py` was enough. It affects 1.1.1 to 1.5.1. The process now starts with `python -P`, which skips the current directory. If you copied secrets while inside a directory you don't trust, change them.
- `SECURITY.md` still said 1.3.x was the supported version. It now says 1.5.2.

### Docs

- The CI example in `docs/integration.md` pins Credactor 2.7.5, same as the pre-commit example.

---

## [1.5.1] - 2026-12-10

A patch release. It clears the open `filelock` advisories in the CI lockfile and fixes one user-visible regression from a dependency: with pyotp 2.12.4 or later, which a fresh `pip install "passclip[otp]"` now resolves to, `otp` printed an `InsecureSecretWarning` on every code. The `otp` and `all` extras now require `pyotp>=2.12.4`; nothing else about how Passclip behaves has changed.

### Security

- **`filelock` 4.2.4 → 4.4.2** in the CI lockfile. 4.2.4 is inside GHSA-386w-3w6q-9c53 (fixed in 4.2.12) and the batch fixed in 4.3.0, among them GHSA-22wc-j8c9-7gxg, GHSA-fmp2-7mgr-gp5h, GHSA-c7vg-7rqj-fjhq and GHSA-cx2x-xp53-fq3w. 4.4.2 also carries the later security fixes from 4.3.3 (Unix `FileLock` symlink probe) and 4.4.2 (`SoftReadWriteLock`), which have no advisory IDs yet. `filelock` only reaches CI through `pip-audit`'s `cachecontrol[filecache]` cache; Passclip itself never imports it.
- `requirements-ci.in` now carries explicit floors for the transitive packages that have had advisories (`filelock>=4.3.0`, `certifi>=2026.10.18` for GHSA-6q48-6c7w-9gw2, `msgpack>=1.2.3` for GHSA-j586-36cw-2gc2) and raises `setuptools` to `>=84.1.0` for GHSA-xmj3-9gf7-h52w, so a future re-resolve cannot walk any of them back into a vulnerable range. The pins were already past those fixes, as they were for the older `filelock` advisories fixed in 4.2.1 and earlier.

`pip-audit` reports no known vulnerabilities against the regenerated lockfile.

### Fixed

- **`otp` printed `InsecureSecretWarning: Loaded a 80-bit OTP secret` on every code** with pyotp 2.12.4 and later. Many services (GitHub among them) issue 80-bit, 16-character seeds and the user has no way to change that, so the warning is filtered inside `_make_totp`. Nothing else about pyotp's validation is relaxed.

### Dependencies and tooling

- `pyotp` 2.10.0 → 2.12.5, and the `otp`/`all` extras floor goes from `pyotp>=2.9` to `pyotp>=2.12.4`. pyotp 2.12.0 to 2.12.2 reject 80-bit seeds outright, which breaks `otp` for many real accounts, and 2.12.3 reports weak secrets through the `pyotp.otp` logger, which the warnings filter does not catch. pyotp now validates the secret in the constructor; Passclip already builds and uses the TOTP object inside the same `try`, so bad secrets still produce an error message, not a traceback.
- `cryptography` 50.0.2 → 51.0.1. No advisory and no change to the `AESGCM`, `PBKDF2HMAC` or `hashes.SHA256` APIs Passclip uses; wheels are now built against OpenSSL 4.1.1. Vault files written under 50.x and 51.x open on either. The runtime floor stays at `cryptography>=50.0.0`. 51.0.0 was skipped for its two Fernet regressions, fixed in 51.0.1.
- `pytest` 9.1.1 → 9.2.0, `pip` 26.2.2 → 26.3.1 (skipping 26.3, which fails with an import error on no-op installs over legacy `.egg-info` metadata, pypa/pip#14483), and transitive pins (`cachecontrol`, `certifi`, `charset-normalizer`, `cyclonedx-python-lib`, `idna`, `markdown-it-py`, `msgpack`, `packaging`, `platformdirs`, `py-serializable`) regenerated in the same resolution.
- `github/codeql-action/upload-sarif` 4.39.1 → 4.39.6, pinned to its commit SHA. The other pinned actions, Gitleaks 8.30.1 and Credactor 2.7.5 are already the latest releases.
- `SECURITY.md` version guidance updated to the real floors: `cryptography` 50.0+ and `pyotp` 2.12.4+.
- `credactor` 2.7.4 → 2.7.5, a hardening release (report masking, CI gate exit codes, safer ingestion of external scanner reports). The pre-commit hook rev and the README and `docs/integration.md` snippets move with it.
- The CI credential scan now runs Gitleaks 8.30.1 alongside Credactor. Gitleaks writes a JSON report to the runner temp directory and Credactor gates on its own findings plus the ingested ones (`--from-gitleaks`), still uploading one SARIF to Code Scanning. Gitleaks is installed from the release tarball and checked against a pinned SHA-256. `.gitleaks.toml` allowlists the fake `sk_live_abc123` Stripe key used in the docs, scoped to `docs/*.md`.
- `ruff` 0.17.0 → 0.17.7 with the pre-commit hook rev moved to the matching commit; the `dev` extra floor and `requirements-ci.in` go to `ruff>=0.17` to match CI. `setuptools` 84.0.0 → 84.2.1, `pip` 26.2.1 → 26.2.2, and transitive pins (`certifi`, `charset-normalizer`, `filelock`, `iniconfig`, `msgpack`, `platformdirs`, `pluggy`, `pycparser`, `pyparsing`, `tomli`) regenerated in one resolution.
- `actions/setup-python` 7.0.0 → 7.1.0, `github/codeql-action/upload-sarif` 4.38.3 → 4.39.1, `pypa/gh-action-pypi-publish` 1.14.2 → 1.14.3, all pinned to commit SHAs.

---

## [1.5.0] — 2026-09-17

Every finding from the September 2026 code review. The bulk of it is stopping routine operations from destroying secrets, and making failures visible to scripts instead of reporting success. **Read "Changed" before upgrading if you drive Passclip from a script** — error output, exit status and two behaviours have moved.

### Added

- **`init`, `gpg_list` and `gpg_gen` are now CLI subcommands**, not shell-only. `init` takes an optional key ID (`passclip init ABC123`), so first-time setup and re-keying can be scripted rather than requiring the interactive wizard.
- **`import --force`** overwrites entries already in the store without prompting, for unattended migrations.
- **`delete --force`** in the interactive shell, matching the CLI flag it already had.

### Changed

- **Errors now go to stderr, and a failed command exits non-zero.** Previously every subcommand except `run` exited 0 whatever happened, and `_error()` wrote to stdout. Scripts that inspect `$?` or capture stdout will see different — correct — behaviour; a pipeline that silently treated failures as success will now fail where it should have all along.
- **Passclip and `pass` now always agree on which store they are using.** Previously the configured `pass_dir` was used for Passclip's own listings while `get`, `insert` and `rm` operated on whatever `pass` resolved by itself — so writes could land in a different store than the one `ls` and `health` showed. The store is now resolved in one place, in order of precedence: an explicit `config pass_dir`, then `$PASSWORD_STORE_DIR` (which `pass` honours and `docs/setup.md` offers as an alternative), then `~/.password-store`. Entries created through Passclip before this release may sit in a different store than the one it now uses, so check both before assuming anything is missing.
- **Entry field keys must now look like a single identifier.** A line whose key contains whitespace (`recovery code: 1234`) is kept as a note rather than parsed as a field, so notes containing `": "` stop being silently promoted and reordered above the notes block. The trade is that multi-word keys no longer appear as `PASS_*` environment variables under `run`; single-token keys (`recovery-code:`, `api-key:`) are unaffected.
- **`delete` on a name that is both an entry and a folder removes only the entry.** `pass rm -r` previously took the folder's contents with it. The remaining entries are named in the output so nothing disappears quietly.
- **`generate` on an existing entry replaces the password in place** rather than rewriting the file. See "Fixed — data loss".

### Fixed — data loss

- **`generate <existing-entry>` destroyed everything but the password.** `pass generate -f` rewrites the file to the new password alone, so rotating a password also deleted the username, URL, notes and any stored TOTP seed — while printing a success message. This is the action `health` recommends, so the loss was invited. Rotation now uses `-i`, which replaces only the first line; `-f` is kept for genuinely new entries.
- **`delete <folder>` erased every entry beneath it and "backed up" nothing.** The name was never checked against the store and `pass rm` was always called with `-r`, so a mistyped `delete web` removed `web/gmail`, `web/github` and `web/aws`. The `.bak` file it promised held the output of `pass show web` — a tree listing, not secrets. A folder now lists every entry at stake in the prompt and backs each one up individually; a single entry no longer passes `-r`, restoring `pass`'s own refusal to delete a directory. Backup filenames are also written with `O_EXCL` and disambiguated, because flattening `/` to `_` is not injective — `x/a/b_c` and `x/a_b/c` both produce `x_a_b_c`, and one backup would have silently overwritten the other before both secrets were deleted.
- **A failed pre-delete backup was ignored and the delete went ahead anyway** — precisely when the GPG agent is locked and the backup matters most. It now aborts without removing anything.
- **CSV import silently collapsed rows onto each other.** Names are lowercased and folded during sanitization, so three Bitwarden logins called "Gmail", "gmail" and "GMAIL" all became `web/gmail`; each overwrote the last and all three were counted as imported. Colliding rows are now suffixed instead.
- **CSV import overwrote live store entries without asking.** It detected the collision, printed `⚠ (overwriting)`, and overwrote regardless — with no `--force` to opt into it, while single-entry `insert` has always asked. Collisions are now collected and confirmed up front, or waved through with the new `--force`.
- **`otp --add` deleted an unrelated `secret:` field.** `secret` was stripped as an OTP alias, so adding a TOTP seed to an entry holding `secret: sk_live_…` discarded the API key. It is now only removed when its value really parses as an OTP secret, and replaced fields are named before being replaced.

### Fixed — scripting

- **`get --field` wrote its errors to stdout and exited 0**, so `DB_PASS=$(passclip get db/prod --field password)` captured `Error: Cannot decrypt 'db/prod'…` as the password and no `||` check fired.
- **The configured `pass_dir` never reached `pass`.** It was used for passclip's own filesystem reads but no child process ever received `PASSWORD_STORE_DIR`, so with a non-default store `ls` and `health` read one store while `get`, `insert` and `rm` used another: `insert` wrote to `~/.password-store` while `export-vault` archived the configured one.

### Fixed — correctness

- **Valid TOTP seeds were rejected outright.** Validation used `base64.b32decode` without padding, so any seed whose length is not a multiple of 8 — a 26-character seed, for instance — was refused as "not valid base32" through every code path, despite working fine.
- **The clipboard promised an auto-clear that sometimes never happened.** "Auto-clearing in 45s…" was printed before the clearer was spawned and regardless of whether it started. The message is now printed only on success, with a warning otherwise. Three separate causes are closed: a failed `Popen`, a locale/UTF-8 mismatch between the copy and the comparison, and a negative `clip_timeout`.
- **`xclip`/`wl-copy` could hang the CLI indefinitely.** Both fork a background process that owns the selection and inherits the pipes, so `capture_output=True` waited for an EOF that never came — with the password on the clipboard and no clearer armed. Output now goes to `DEVNULL` with a timeout.
- **`otp` raised a traceback instead of an error message.** pyotp is lazy, so `.now()` — the call that actually touches the secret — sat outside the `try` that was meant to guard it. HOTP URIs, which validation accepted, failed with `'HOTP' object has no attribute 'now'`; they are now rejected by name.
- **`config set` skipped the bounds `load_config` enforces**, persisting values it then silently discarded. A negative `clip_timeout` also killed the clipboard clearer outright while the UI announced "Auto-clearing in -5s…". Both share one validation table now.
- **The wizard's GPG key prompt was unbounded** — an out-of-range number crashed setup, and `0`, which cancels everywhere else in the UI, silently selected the first key and initialized the store against it. It now shares `init`'s guarded prompt.
- **`insert` crashed on roughly 1 in 6,000 generated passwords** by printing them unescaped; any `[/…]` run in the password is parsed as a rich closing tag. The crash landed before the entry was saved, losing it.
- **LastPass imports dropped every TOTP seed** — the branch hardcoded an empty OTP field although the export carries a `totp` column.
- **An `otpauth://` URI pasted into an entry by hand yielded the whole notes block**, URI and following lines together, which no TOTP parser accepts. Extraction now matches per line.
- **One undecodable entry aborted whole-store scans.** `UnicodeDecodeError` is a `ValueError`, so it escaped `run_command`'s handlers and killed the entire `health` report — bypassing its own per-entry error handling — on a single latin-1 password.
- **`export-vault` failed only after encrypting everything** if the output directory did not exist: the passphrase was taken twice and the whole store tarred and encrypted before `mkstemp` raised. The destination is now checked first.
- **Notes containing `": "` were reclassified as fields** and re-emitted above the notes block. A field key must now look like a single identifier, so `Backup codes: ask ops` stays a note.
- **The shell's `generate` silently discarded `-c` and `-n`**, printing the password to the terminal instead of copying it. Both spellings are accepted and unknown flags are refused. The shell also gained `delete --force`, matching the CLI — and rejects unknown flags and stray arguments there too, so a mistyped `delete web/prod --force --forc` is refused rather than deleting the entry.
- **`gpg_gen` reported success when key generation was cancelled.** Harmless while it was shell-only; as a subcommand its exit status matters, so a non-zero `gpg` status is now surfaced.
- **Ctrl-D at a nested prompt killed the shell with a traceback** rather than cancelling the command.
- **Bracketed placeholders vanished from `help` and usage text** — `[entry]`, `[--clip]` and the like were parsed as rich style tags and rendered as nothing.
- Smaller items: the vault entry counts now reflect what was actually archived and restored rather than counting skipped symlinks and pre-existing entries; `gitlog -5` no longer builds the flag `--5`; CSV names containing shell metacharacters are folded rather than dropping the row; the duplicate list in `health` says how many groups it truncated; `import` handles an unreadable path instead of raising; the shell's vault commands no longer treat a leading flag as the filename.

### Security

- **`pip` 26.1.2 → 26.2.1** — GHSA-qwm4-qh6w-59xr (moderate), affecting everything below 26.2.0. `pip` is not a Passclip dependency; it reaches the lockfile only as a `pip-api` requirement, itself pulled in by `pip-audit`, so nothing in the shipped package or at runtime was exposed. It is now listed directly in `requirements-ci.in` with a `>=26.2` floor so the resolver cannot drop back into the affected range on a future regeneration.

### Dependencies and tooling

- `credactor` 2.5.0 → 2.7.2, with the pre-commit hook rev moved to the matching commit SHA. The scanner reports no findings against the tree at the default entropy floor.
- The `dev` extra's `ruff>=0.15` allowed a contributor to pass `make lint` locally on 0.15.x and then fail CI on rules added in 0.16; it now matches the CI floor.
- `ruff` 0.16.4 → 0.16.8, `cryptography` 50.0.0 → 50.0.1, `build` 1.5.0 → 1.6.1, with the ruff pre-commit hook rev moved to the matching commit SHA. `build` 1.6.1 is the first release past the yanked 1.5.1 that 1.4.0 had to skip. Neither `ruff` release adds a rule or a formatting change that affects this tree — `ruff check` and `ruff format --check` are clean under the newly pinned version.
- `github/codeql-action/upload-sarif` 4.37.7 → 4.38.0, pinned to the dereferenced commit rather than the annotated tag object, as the other action pins are.
- The hashed lockfile was regenerated in one resolution rather than merging the four Dependabot bumps one at a time, which breaks the `--require-hashes` install by rewriting one package's hashes against a stale transitive set. Twenty pins moved, direct and transitive; the three headline packages' hashes were verified against PyPI, the lockfile installs under `--require-hashes`, and `pip-audit` reports no known vulnerabilities.
- The Credactor pin in the README and `docs/integration.md` pre-commit snippets was three and five versions stale respectively; both now match the repo's own config.

### Tests

- `tests/test_review_findings.py` adds a regression test per finding. The CLI/shell parity test accepted a parameter it never asserted on, so it only checked that *something* was called — which is how the `generate` flag drift got in; it now compares the arguments, and caught a missing shell `delete --force` immediately.
- Closes the coverage gaps the review named: `_main`'s exit codes, `cmd_health`, `cmd_git_log`, `_move_or_copy`'s leading-dash guard, the wizard's key selection, and the export side of the symlink containment check.
- 264 tests total, up from 185.

---

## [1.4.0] — 2026-08-20

A dependency release. No functional changes to Passclip itself — `passclip.py` is byte-identical to 1.3.0 apart from the version string — but two advisories affecting pinned dependencies are closed, so upgrading is worthwhile for anyone installing from PyPI.

### Security

- **`cryptography` 49.0.0 → 50.0.0** — GHSA-g6cj-pr64-35w5 / CVE-2026-69247 (high). PKCS#7 `EnvelopedData` decryption exposed a Bleichenbacher oracle through distinguishable errors and timing. Passclip never reaches the affected code path — it uses only `AESGCM`, `PBKDF2HMAC` and `hashes.SHA256` — but the vulnerable range is `>=44.0.0,<50.0.0`, which the previous pin sat inside. The runtime floor in `pyproject.toml` moves to `cryptography>=50.0.0` as well, so a fresh install from PyPI cannot resolve a version carrying the advisory.
- **`setuptools` 82.0.1 → 84.0.0** — GHSA-h35f-9h28-mq5c / CVE-2026-59890 (moderate). `MANIFEST.in` exclusion rules were matched without Unicode normalization, so on macOS APFS/HFS+ an NFD filename could bypass an NFC exclusion rule and leak into a published sdist. Passclip has no `MANIFEST.in`, so nothing was ever leaked from this repo; 83.0.0 is the fix and 84.0.0 is current.

`pip-audit` reports no known vulnerabilities against the regenerated lockfile.

### Dependencies and tooling

- `ruff` 0.15.20 → 0.16.4, with the pre-commit hook rev kept in sync. Note that ruff 0.16 formats Python code blocks inside Markdown by default, which widens `ruff format --check .` from 12 files to 21; one documentation code block was reflowed to match.
- `build` stays at 1.5.0. The proposed 1.5.1 is yanked on PyPI ("Considers breaking changes, will discuss re-releasing as a new major version").
- Pinned GitHub Actions: `actions/checkout` → v7.0.1, `actions/setup-python` → v7.0.0 (a major bump that only drops the `pip-install` input, which this repo never used), `github/codeql-action/upload-sarif` → v4.37.7, `pypa/gh-action-pypi-publish` → v1.14.2.
- The hashed CI lockfile was regenerated in a single resolution rather than merging the dependency bumps one at a time, which would break the `--require-hashes` install by rewriting one package's hashes against a stale transitive set.

---

## [1.3.0] — 2026-06-11

The remediation release: every finding from the June 2026 security review and code-quality review, fixed across nine phases. **Support for all versions before 1.3 ends with this release** — upgrade unconditionally.

### Dependencies and Python support

- **Minimum Python is now 3.11** (was 3.10). Python 3.10 reaches end of life in October 2026; dropping it removes the `tomli`/`exceptiongroup` backport shims (both are standard library on 3.11+) and lets the project use the current Credactor (2.4, which requires 3.11+). The test matrix is now 3.11/3.12/3.13.
- **All dependencies updated to current latest**: `rich` 15.0.0, `cryptography` 48.0.1, `pyperclip` 1.11.0, `pyotp` 2.9.0; CI/build pins `build` 1.5.0, `ruff` 0.15.17, `pytest` 9.0.3, `pip-audit` 2.10.1, `setuptools` 82.0.1, `credactor` 2.4.0. The hashed CI lockfile was regenerated with `pip-compile`; `pip-audit` reports no known vulnerabilities.
- The pre-commit Credactor and Ruff hooks are pinned to the matching commit SHAs, and Dependabot now opens its bumps against `develop` (the integration branch) instead of `main`.

### Fixed — correctness

- **Vault restore with a custom `pass_dir`** extracted into a parallel `~/.password-store`, left the real store untouched, and reported success with "0 passwords restored". The archive's top folder is now remapped to the configured store name before extraction.
- **CSV import crashed mid-file** (`AttributeError`) on rows with fewer cells than the header — common after a file is re-saved by Excel.
- **`import --dry-run` never flagged conflicts** — the existing-entries set was only computed when *not* in dry-run, so the `(exists)` overwrite preview was dead code.
- **Wrong-magic vault error said `PCV1` is expected** (the format is `PCV2`) — actively misleading in the exact migration scenario it appears in; also fixed in `docs/user-guide.md`.
- **`otp` hint printed a literal `{entry}`** (missing f-string prefix).
- **Passwords with leading/trailing whitespace were corrupted on read** — `pass show` output was blanket-stripped; now only the trailing newline is removed.

### Fixed — security (High severity)

A follow-up Critical/High audit (the deeper import/containment pass the original review left open) found two High-severity issues in the vault import and lock-file paths; both are fixed here, with zero Critical found:

- **Malicious vault import confined to the store** — tar extraction was bounded to the store's *parent* directory, so a crafted vault member named e.g. `.bashrc` could be written anywhere under the home directory (arbitrary file write leading to code execution at next shell, or GPG/`.gpg-id` subversion). Containment is now checked against the password store itself; out-of-store members are refused.
- **Shell lock no longer follows a planted symlink** — the lock file lived inside the git-synced store and was opened without `O_NOFOLLOW`, so a compromised remote could plant a `.passclip.lock` symlink and have the next shell launch truncate an arbitrary user-writable file (`~/.bashrc`, `~/.ssh/authorized_keys`). The lock now lives in the `0700` config directory (unreachable by a remote) and is opened with `O_NOFOLLOW`.

### Fixed — security (defense in depth)

- **TOTP seeds and entry metadata no longer persist to readline history** — OTP prompts are hidden (getpass bypasses readline) and the insert flow's metadata prompts are excluded from history.
- **Non-ASCII secrets are actually auto-cleared** — the clipboard comparison ran on `str` and raised a swallowed `TypeError`, leaving e.g. `pässwörd` on the clipboard forever; comparisons are now on UTF-8 bytes.
- **The clipboard clear child no longer holds the secret in its environment** — it arrives over a stdin pipe, invisible to `ps` and `/proc/<pid>/environ`.
- **The clearer now matches how the copy actually happened** — a pyperclip that imports but has no backend no longer results in a clear that silently never fires; the native fallback verifies clipboard content before wiping (and fails safe when it cannot read).
- **`generate --clip` no longer prints the new password** to the terminal.
- **Vault tar extraction** rejects FIFOs/devices, clamps member modes to `0o755` (no setuid/world-write), and applies `filter='data'` whenever the runtime supports it (including the 3.10.12+/3.11.4+ backports).
- **Vault passphrases require ≥12 characters**, with confirmation on weak ones; the pointless backoff sleeps were removed (PBKDF2-600k is the real rate limit).
- **Rich markup injection closed**: untrusted strings (CSV names, tar member names, git/`pass` output) and stored values render literally — a password like `p[/]w` used to crash `get` with `MarkupError`. `get --field` writes raw bytes for scripting.
- **Planted flag-like entry names** (`-x.gpg`) are excluded from enumeration and typed flag-like names are rejected before reaching `pass` argv.
- **Config/backup/history directories are `0700`**; the lock file can no longer be deleted by a session that doesn't hold the lock; the documented chmod-000 history-disable recipe no longer crashes the shell.

### Changed — behavior

- **Ctrl-C behaves**: cancels the current shell command and returns to the prompt; exits gracefully at the prompt; exit code 130 on the CLI. (The old module-level handler made every `except KeyboardInterrupt` unreachable.)
- **`insert` asks before overwriting** an existing entry instead of silently forcing.
- **Entry names with spaces work in the shell** — all shell commands parse with shlex, so `get "web/my site"` and `run e -- echo "a b"` behave; unbalanced quotes fall back instead of crashing.
- **`run` returns the child's exit code** (127 when not found) instead of exiting the whole shell; injected env-var names are sanitized to `[A-Z0-9_]`.
- **`otp add` does a targeted line edit** — it no longer rewrites the entire entry file (which lowercased keys and reordered lines).
- **`restore` accepts names as `ls` shows them** (`archive/...`); `archive` refuses to double-archive; the shell accepts `otp --add`; flag-first quick copy (`passclip -u gmail`) works; unknown flags error instead of silently copying the password.
- **Removed** the `default_mode` config key — it was validated and documented but never read by any code path.

### Changed — internals & supply chain

- Nine commands that existed twice (shell + CLI; delete three times) now share one implementation each; the CLI command list is derived from the parser, so new subcommands can't silently fall through to fuzzy search.
- Version is single-sourced from `passclip.__version__`; `requirements.txt` (an unreferenced, drifted copy of the dependency list) is gone.
- Build backend pinned and hashed; all builds run `--no-isolation`; the artifact audit content-hashes `passclip.py` in both wheel and sdist against the repo and fails on empty `dist/`.
- CI: least-privilege permissions, `persist-credentials: false`, all actions SHA-pinned (including the publish action), Node-24-ready action versions, pip-audit installed from the hashed lockfile, Dependabot enabled, `cryptography` floor raised to ≥46.0.7, runs on `develop` too.
- The PyPI `pypi` environment now requires reviewer approval before publishing.
- Tooling: ruff rules expanded (`UP`, `B`, `SIM`), modern typing syntax throughout, one-time `ruff format` with format checking in CI, ruff pre-commit hooks, lint scope unified between Makefile and CI.
- Importing the module is side-effect-free: user config loads in `main()`, not at import.

### Tests

- Suite grew from 79 to 179 tests: real vault export→import roundtrips (including crafted malicious vaults), CSV import end-to-end, smart-copy routing, `main()` dispatch, clipboard clear-script execution against fakes, shell parsing, behavior pins for every deduplicated command, and markup-injection regressions.

---

## [1.2.1] — 2026-04-09

### Fixed

- **Symlink containment in vault export** — `cmd_export_vault()` now skips symlinks and any path whose resolved location escapes the password store root. Previously `rglob()` followed directory symlinks, which could include arbitrary files in an encrypted vault if a symlink was planted in the store (e.g. via a compromised git remote).
- **Symlink containment in entry listing** — `get_all_entries()` applies the same symlink + containment check. Symlinked entries or entries under symlinked directories no longer appear in listings, tab completion, health scans, or fuzzy search.
- **tar extraction filter** — `import-vault` now passes `filter='data'` to `tar.extractall()` on Python 3.12+ (version-guarded), stripping setuid bits and device nodes from extracted members. Manual member validation (symlink rejection, path traversal check) was already in place; this adds a defense-in-depth layer.
- **Atomic backup file write** — `_backup_entry()` now uses `os.open(O_CREAT|O_TRUNC, 0o600)` + `os.fdopen()` instead of `touch(mode=0o600)` + `write_text()`. Eliminates the TOCTOU window between file creation and write, consistent with `save_config()`.
- **SECURITY.md backoff values** — documented delays corrected from `(1s, 2s, 4s)` to `(1s, 3s)` to match the `3 ** (attempt - 1)` formula in code.
- **CVE-2026-39892 (cryptography)** — bumped `cryptography` from 46.0.6 to 46.0.7 in CI lockfile (`requirements-ci.txt`). Runtime dependency in `pyproject.toml` already specifies `>=41.0`; users will receive the fix on their next install.

### Changed

- **CODEOWNERS expanded** — `passclip.py`, `tests/`, `SECURITY.md`, and `.pre-commit-config.yaml` now require review, closing gaps that left the main module and test suite unprotected.
- **credactor hash-locked in CI** — `pip install credactor` replaced with `--require-hashes -r requirements-ci.txt`; credactor added to `requirements-ci.in` with SHA-256 hash. `pip-audit` version-pinned to `2.10.0`.
- **SECURITY.md** — documents symlink containment for vault export and entry listing.

### Tests

- 3 new tests for symlink exclusion in `get_all_entries()`: symlinked file excluded, symlinked directory excluded, real entries unaffected (79 total, up from 76).

---

## [1.2.0] — 2026-03-27

### Fixed

- **Vault import path traversal** — replaced `str.startswith()` containment check with `Path.is_relative_to()`, which is not fooled by sibling directories sharing a string prefix (e.g. `.password-store2/`).
- **Vault import symlink/hardlink traversal** — tar members with symlinks or hardlinks are now rejected outright. Previously they could redirect file writes outside the extraction root.
- **Vault import silent skip** — absolute paths and null bytes in tar members now abort the entire import with an error instead of being silently skipped.
- **Clipboard timing side-channel** — replaced `pyperclip.paste() == t` with `hmac.compare_digest()` for constant-time comparison in the clipboard clear helper.
- **Vault passphrase confirm timing** — replaced `!=` with `hmac.compare_digest()` for constant-time comparison.
- **OTP save failure silent** — first code generation failure after `cmd_otp_add()` now logs the error instead of silently catching it.
- **OTP display for 8-digit codes** — split at midpoint instead of hardcoded `[:3]`/`[3:]`.
- **Shell lock file race condition** — replaced non-atomic `write_text(pid)` with `fcntl.flock()`.
- **Bare exception swallowing** — narrowed 6 `except Exception: pass` blocks to specific types (`FileNotFoundError`, `OSError`, `ValueError`, etc.).

### Changed

- **Vault format bumped PCV1 → PCV2** — vault encryption now authenticates `VAULT_MAGIC + salt + nonce` as AAD. Tampering with the vault header triggers `InvalidTag` instead of a misleading "wrong passphrase" error. **Breaking:** vaults exported before this version must be re-exported.
- **Native clipboard clear no longer uses bash** — the fallback clear path (`pbcopy`/`xclip`/`wl-copy`) now uses a Python one-liner subprocess instead of `bash -c` with format strings.
- **Magic numbers replaced with named constants** — `PBKDF2_ITERATIONS` (600,000), `MAX_ENTRY_NAME_LEN` (200), `MAX_PATH_DEPTH` (10), `MAX_FIELD_LENGTH` (65,536).
- **`_insert_entry()` helper** — consolidated 3 identical `Popen(["pass", "insert", "-m", "-f", ...])` blocks into a single function.
- All GitHub Actions pinned to commit SHAs (checkout, setup-python, codeql-action).
- CI dependencies installed via `--require-hashes` from a locked `requirements-ci.txt`.
- Credactor credential scan now uploads SARIF to GitHub Security tab.
- Credactor pre-commit hook bumped to v2.2.2.
- README restructured: leads with secret injection differentiator, cross-tool comparison table (vs pass, .env), inline security properties, "Passclip is not" positioning block, Windows not supported documented.
- SECURITY.md expanded: documents constant-time clipboard comparison, vault AAD, tar extraction hardening, and Python memory zeroing limitation in detail.
- AI development disclosure moved from README to CONTRIBUTING.md.

### Added

- **Vault unlock rate limiting** — 3 attempts with exponential backoff (1s, 3s, 9s), then abort.
- **Entry field length limits** — fields capped at 64KB to prevent OOM from pasted data.
- **Stricter OTP validation** — base32 decode check, minimum 16 characters, `otpauth://` URI must contain `secret=` parameter.
- **Unknown config key warnings** — typos in `config.json` now produce a visible warning instead of being silently ignored.
- **Salt length assertion** — `_derive_vault_key()` asserts salt is exactly 32 bytes.
- **`pip-audit` CVE scanning** in CI pipeline.
- `scripts/audit_wheel.py` — verifies wheel contents match git-tracked source before publish.
- `build-audit` CI job — builds wheel and runs audit on every PR.
- `requirements-ci.in` / `requirements-ci.txt` — hash-locked CI dependency lockfile.
- `.github/CODEOWNERS` — protects workflows, scripts, `pyproject.toml`, and requirements.
- Sigstore attestations enabled in publish workflow.
- 20+ new tests: vault round-trip with AAD, salt length rejection, unknown config keys, CSV edge cases (missing fields, special characters, empty folder, duplicates), `_sanitize_entry_path` (leading dot/dash, double-dot, shell metacharacters, null byte, long names).

---

## [1.1.3] — 2026-03-22

### Fixed

- `clip_timeout` is now cast to `int` before shell string interpolation in the native clipboard fallback path, preventing potential issues if the config value is not an integer.
- `load_config()` now logs a warning on corrupt or unparseable config files instead of silently falling back to defaults.

### Changed

- CI test matrix updated to 3.10, 3.11, 3.12, 3.13.
- Optional dependencies pinned to minimum versions: `pyperclip>=1.8`, `pyotp>=2.8`.

### Added

- **Config validation** — `clip_timeout` (must be >= 1), `default_password_length` (must be >= 8), and `default_mode` (must be `shell` or `ls`) are validated on load. Invalid values are silently reset to defaults.
- **Expanded test suite** — `tests/test_core.py` with 46 new tests covering config loading, entry parsing, password strength, password generation, CSV row parsing, entry path sanitization, and vault encryption roundtrip.
- **Docstrings** — added to 15 public functions (`load_config`, `save_config`, `check_dependencies`, `parse_entry`, `format_entry`, `strength_bar`, `cmd_config_show`, `cmd_config_set`, `build_parser`, `main`, and shell methods).
- **"Making it a global command" section** in `docs/setup.md` — covers PATH configuration for pip installs, platform-specific fixes, and `pipx` as an alternative.
- **Environment inheritance note** in `docs/user-guide.md` — documents that `run` passes the full parent environment to the child process.
- Fish completions for `gpg_gen`, `gpg_list`, and `shell` commands.
- "Running tests" section in `CONTRIBUTING.md`.

---

## [1.1.2] — 2026-03-21

### Fixed

- False positive in credential scan on `generate_password()` call (suppressed with inline ignore).
- Entry validation on CLI-mode `mv`, `cp`, and `restore` commands now correctly unpacks the validation result — previously the tuple return was always truthy, so invalid names could slip through.

### Changed

- Dropped Python 3.8 and 3.9 support. Minimum is now Python 3.10.
- CI test matrix updated to 3.10, 3.12, 3.13.
- Ruff target version set to `py310`.
- All lint warnings resolved (line length, unused imports, import sorting).
- Documentation updated to reflect Python 3.10+ requirement throughout.
- Narrative updated across all docs — honest about being built on `pass`, clearer about what Passclip adds on top.

### Added

- PyPI, CI, license, and Python version badges in README.
- `uv.lock` added to `.gitignore`.

---

## [1.1.1] — 2026-03-21

Version bump released the same day as 1.1.2; its changes (the credactor false-positive fix, the Python 3.8/3.9 drop, README badges) are documented under [1.1.2], which superseded it within hours.

---

## [1.1.0] — 2026-03-20

UX overhaul — fewer keystrokes for the things you do every day.

### Added

- **Smart fuzzy copy** — `passclip gmail` copies the password. No subcommand, no full path, no flags. Fuzzy matches against all entries. Add `-u` for username, `-o` for OTP, `-s` to show.
- **Shell shortcuts** — `c gmail`, `u gmail`, `o gmail` in the interactive shell. Single-letter commands that fuzzy-search and copy.
- **Browse defaults to copy** — pressing Enter on a selected entry copies the password instead of showing the details panel.

### Changed

- Action menu now defaults to **copy** (`c`) instead of show (`s`), with the default highlighted.
- Help text, wizard, and documentation updated to lead with quick-copy examples.
- Rebranded from PassCLI to **Passclip**.
- File renamed from `pass_cli.py` to `passclip.py`.

---

## [1.0.0] — 2026-03-20

The production-ready release. Everything has been hardened, documented, and tested for real-world use.

### Added

- **`otp --add` command** — guided flow to add or update OTP secrets on existing entries. Auto-detects `otpauth://` URIs and base32 secrets from the clipboard. Validates before saving and shows the first code as confirmation.
- **OTP prompt in `insert`** — optional OTP secret field during entry creation (when `pyotp` is installed).
- **Clipboard reading** — `_read_clipboard()` helper for reading clipboard content (used by `otp --add`).
- **`--version` flag** — `passclip --version` now prints the version.
- **Entry name validation** — blocks path traversal (`..`), shell metacharacters, leading `-` or `/`, and excessively deep paths. Applied to `insert`, `generate`, `import`, and all shell commands.
- **`--dry-run` for import** — preview what a CSV import would create without actually writing anything.
- **Pre-delete backups** — entries are saved to `~/.config/passclip/backups/` (with `0600` permissions) before deletion. Safety net for accidental deletes.
- **Concurrent access warning** — the interactive shell creates a PID-based lock file (`.passclip.lock`) and warns if another instance is already running.
- **Atomic vault exports** — vault files are written to a temp file first, then renamed into place. No partial files if the disk fills up or the process is killed.
- **Vault import error clarity** — wrong passphrase and corrupted file are now reported as distinct errors instead of a generic "decryption failed".
- **`pass_dir` config validation** — warns if the directory doesn't exist before saving it.
- **Signal handling** — Ctrl-C exits cleanly with a message instead of a Python traceback.
- **Health scan progress** — shows which entry is currently being scanned.
- **Shell completions** — bash, zsh, and fish completion scripts in `completions/`.
- **`_error()` helper** — consistent error formatting across the codebase.
- **Documentation** — `docs/setup.md`, `docs/user-guide.md`, `docs/examples.md`, `docs/integration.md`, `SECURITY.md`, `DISCLAIMER.md`, `CONTRIBUTING.md`.

### Changed

- **`cmd_import()` rewritten** — extracted `_parse_csv_row()` and `_sanitize_entry_path()` for clarity. Better error handling for malformed CSV files. Warns on duplicate entry names before importing.
- **`cmd_sync()` aborts on pull failure** — no longer attempts to push if the pull failed.
- **`get_all_entries()` warns on missing store** — instead of silently returning an empty list, tells you what to do.

### Fixed

- Clipboard auto-clear now works properly (checks content before clearing to avoid wiping unrelated data).
- Vault import no longer gives a generic error for wrong passphrases.

---

## [0.9.0] — Pre-release

### Added

- Encrypted vault export and import (`export-vault`, `import-vault`) using AES-256-GCM with PBKDF2-SHA256 (600,000 iterations).
- Better error messages in `get_entry_raw()` — distinguishes "not found", "can't decrypt", and "GPG key error".
- File permission hardening — history file and config created with `0600`.
- Input sanitization — strips `..`, leading dots and dashes from entry names.

### Changed

- Major CLI overhaul — structured argument parser, subcommands, interactive shell with tab completion.

---

## [0.1.0] — Initial release

### Added

- CLI interface for `pass` with `get`, `insert`, `generate`, `edit`, `delete`, `ls`, `find`.
- Interactive shell with command history.
- CSV import (Bitwarden, LastPass, 1Password).
- TOTP code generation.
- Password health report.
- Git sync (`sync`, `gitlog`).
- `run` command for injecting secrets as environment variables.
- `archive` / `restore` for soft-deleting entries.
- `browse` with fzf integration.
- Setup wizard.
- Configuration system (`~/.config/passclip/config.json`).

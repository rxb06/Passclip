# Contributing

Bug reports, fixes and corrections to the documentation are welcome. One person maintains this in their spare time, so an answer can take a while.

For a bug, open an issue with the steps to reproduce it, your operating system, your Python version and the output of `passclip --version`. Leave out real passwords and entry names. Report security problems privately, as described in [SECURITY.md](SECURITY.md).

For a new feature, open an issue before you write code. Version 1.6 removed commands on purpose, so the answer may be no.

## Setting up

You need Python 3.11 or later, `pass`, GPG and git. On Debian and Ubuntu, `python3 -m venv` also needs the package `python3-venv`.

```bash
git clone https://github.com/rxb06/Passclip.git
cd Passclip
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

The whole program is `passclip.py`. It uses the standard library only.

## Tests

```bash
python -m pytest tests/
ruff check .
ruff format --check .
```

The tests use a temporary home folder and never read your own store or keys.

`tests/lab` runs Passclip with the real `pass` and `gpg`, in a sandbox with a throwaway key and no network. It needs Linux, `bwrap` and `uv`.

```bash
tests/lab/bootstrap.sh              # once
tests/lab/lab.sh -- passclip ls     # try a command
tests/lab/check.sh all              # lint, unit tests and acceptance checks
python3 tests/lab/manual.py         # does the manual still describe the program?
```

## Code

- Never use `shell=True`. Pass arguments as a list, and put `--` before entry names.
- Check entry names with `validate_entry_name()` before they become part of a path.
- Values from the store, a file or another program go through `clean()` before they are shown.
- Results go to stdout with `out()`, everything else to stderr with `say()` or `_error()`.
- An error says what went wrong and what to do about it.
- No new dependencies, and nothing that breaks plain `pass`.

## Documentation

[docs/manual.md](docs/manual.md) describes what the program does today. Run the command first, then write down what you saw. Examples are pasted from a terminal and never written by hand.

`tests/lab/manual.py` types every example into a terminal and compares the output. Every sentence of the manual needs a check in `tests/lab/manual-checks.txt`, or a line there that says it cannot be checked. If your change breaks a check, find out which of the two is wrong before you edit either.

Write short, plain sentences. Say what something does and where it stops working. Leave out praise, comparisons with other tools, and anything you have not tried. Headings are in sentence case. Do not change the changelog entries of released versions.

## Commits and pull requests

- Branch from `develop` and open the pull request against it, with one change in each.
- Add a test that fails without your change, and update the manual if the behaviour changes.
- A commit message looks like `fix: keep the clipboard timer after a second copy`. The type is `fix`, `feat`, `refactor`, `test`, `docs`, `chore`, `build` or `ci`. The subject is in lower case, has no full stop and fits in 72 characters. A release is one commit called `release: 1.6.0`, and its pull request has the same title.
- If the subject does not say it all, add a body that says what went wrong and what the commit does about it. Wrap it at 72 columns.
- Leave out footers that tools add by themselves.

## License

Your contribution is licensed under the [GPL 3.0](LICENSE), like the rest of the project.

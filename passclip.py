#!/usr/bin/env python3
"""Passclip: a command line for the password manager `pass`."""

__version__ = "1.6.0"

import argparse
import contextlib
import errno
import functools
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import NoReturn

# Set by _error(), _cancel() and _fault(). main() then exits with 1, so that scripts
# notice the failure.
_ERROR_SEEN = False

# Also lone surrogates: bytes of a file name that are not UTF-8, which cannot be printed.
_CONTROL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)
_STYLES: dict[str, str] = {
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
}
_RESET = "\033[0m"


def clean(text: str) -> str:
    """Replace characters that must not reach the terminal with U+FFFD."""
    return _CONTROL_RE.sub("\ufffd", text)


def _clean_lines(text: str) -> str:
    """Clean each line of multi-line text while preserving real newlines."""
    return "\n".join(clean(line) for line in text.split("\n"))


def _is_tty(stream) -> bool:
    try:
        return stream.isatty()
    except (AttributeError, ValueError, OSError):
        return False


def _use_color(stream) -> bool:
    if "NO_COLOR" in os.environ:
        return False
    return _is_tty(stream)


def out(text: str = "") -> None:
    """Write a line to stdout."""
    sys.stdout.write(text + "\n")


def say(text: str = "", style: str = "") -> None:
    """Write a line to stderr, coloured when stderr is a terminal."""
    if style and _use_color(sys.stderr):
        text = f"{_STYLES[style]}{text}{_RESET}"
    sys.stderr.write(text + "\n")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

MAX_ENTRY_NAME_LEN = 200
MAX_ENTRY_BYTES = 10_000_000
CONFIG_PATH = Path.home() / ".config" / "passclip" / "config.json"


def _default_store_dir() -> str:
    """The store to use when `config pass_dir` has not been set.

    `pass` reads $PASSWORD_STORE_DIR, so it is the default here too. Otherwise the two
    programs could use different stores. A pass_dir in config.json wins over it.
    """
    return os.environ.get("PASSWORD_STORE_DIR") or str(Path.home() / ".password-store")


DEFAULT_CONFIG: dict = {
    "clip_timeout": 45,
    "default_password_length": 20,
    "pass_dir": _default_store_dir(),
}

# Minimum accepted value per numeric key. One table, so `config set` and
# load_config can never drift apart on what counts as a legal value.
CONFIG_MINIMUMS: dict[str, int] = {
    "clip_timeout": 1,
    "default_password_length": 8,
}


def _config_value_error(key: str, value) -> str | None:
    """Return an error message if `value` is out of bounds for `key`, else None."""
    if key == "pass_dir":
        return None if value and isinstance(value, str) else "'pass_dir' must be a folder."
    minimum = CONFIG_MINIMUMS.get(key)
    if minimum is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool):
        return f"'{key}' must be an integer."
    if value < minimum:
        return f"'{key}' must be at least {minimum}."
    return None


def load_config() -> dict:
    """Load config from disk, merged with defaults. Validates value bounds."""
    cfg = DEFAULT_CONFIG.copy()
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH) as f:
                cfg = {**DEFAULT_CONFIG, **json.load(f)}
        except Exception as exc:
            say(
                f"Warning: Could not parse config ({clean(str(CONFIG_PATH))}): {clean(str(exc))}",
                "yellow",
            )
            say("Using defaults.", "dim")
            return DEFAULT_CONFIG.copy()
    # Warn about unknown keys, which are often typos, and leave them out.
    unknown = set(cfg.keys()) - set(DEFAULT_CONFIG.keys())
    for key in sorted(unknown):
        say(f"Warning: unrecognized config key '{clean(key)}' -- ignored.", "dim")
        cfg.pop(key)
    for key, default in DEFAULT_CONFIG.items():
        if problem := _config_value_error(key, cfg[key]):
            say(f"Warning: {problem} Using {clean(str(default))}.", "yellow")
            cfg[key] = default
    return cfg


def _save_json(path: Path, value: dict) -> None:
    """Write a file only the user can read. If that fails, the old one stays."""
    try:
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(CONFIG_PATH.parent, 0o700)
        path = path.resolve()  # a link stays one
        new = path.with_name(f"{path.name}.new")
        new.unlink(missing_ok=True)
        _write_private(new, json.dumps(value, indent=2).encode())
        os.replace(new, path)
    except OSError as e:
        _fail(f"Could not write {path}: {e}")


def save_config(config: dict) -> None:
    """Persist config to disk with 0o600 permissions."""
    _save_json(CONFIG_PATH, config)


# Import-safe default; main() merges the user's config file on startup via
# CONFIG.update(load_config()). Importing this module must not read files or
# print warnings (pytest collection, library use).
CONFIG: dict = DEFAULT_CONFIG.copy()

# ---------------------------------------------------------------------------
# Core helpers
# ---------------------------------------------------------------------------


# How to install the programs that every command needs.
_INSTALL_HINTS = {
    "pass": "brew install pass  |  sudo apt install pass",
    "gpg": "brew install gnupg  |  sudo apt install gnupg",
}


# Set inside git hooks and aliases. They would send git to another folder; `pass` drops them too.
_GIT_PLACES = (
    *("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"),
    *("GIT_NAMESPACE", "GIT_OBJECT_DIRECTORY", "GIT_INDEX_VERSION"),
)


def _child_env() -> dict[str, str]:
    """Environment for child processes, pinned to the configured password store.

    Without this, `pass` would use $PASSWORD_STORE_DIR or ~/.password-store, while
    passclip lists the entries of pass_dir from its config. These can be two stores.
    """
    env = {name: value for name, value in os.environ.items() if name not in _GIT_PLACES}
    # Git ignores the limit below if it is a relative path.
    env["PASSWORD_STORE_DIR"] = os.path.abspath(CONFIG["pass_dir"])
    if _has_terminal() and not env.get("GPG_TTY"):
        with contextlib.suppress(OSError):
            env["GPG_TTY"] = os.ttyname(0)
    # Like `pass`: a repository around the store, such as one for dotfiles, is not its history.
    env["GIT_CEILING_DIRECTORIES"] = f"{env['PASSWORD_STORE_DIR']}/.."
    # `pass` runs git in the folder of the entry. See _refuse_repositories.
    count = env.get("GIT_CONFIG_COUNT", "")
    n = int(count) if count.isdecimal() else 0
    env[f"GIT_CONFIG_KEY_{n}"], env[f"GIT_CONFIG_VALUE_{n}"] = "safe.bareRepository", "explicit"
    env["GIT_CONFIG_COUNT"] = str(n + 1)
    return env


def _run(
    argv: list[str],
    data: bytes | None = None,
    interactive: bool = False,
    pass_fds: tuple[int, ...] = (),
    env: dict[str, str] | None = None,
) -> tuple[bytes, str, int]:
    """Run a command without a shell. Returns (stdout, stderr, returncode)."""
    options: dict = {"pass_fds": pass_fds} if pass_fds else {}
    if not interactive:
        options["capture_output"] = True
        # With no input, a hidden question must fail instead of waiting forever.
        options |= {"stdin": subprocess.DEVNULL} if data is None else {"input": data}
    if argv[0] == "pass":
        # It gives names to git, where * ? [ would also match other entries.
        env = {"GIT_LITERAL_PATHSPECS": "1"} | (env or {})
    try:
        result = subprocess.run(argv, check=False, env=_child_env() | (env or {}), **options)
    except FileNotFoundError:
        msg = f"Command not found: '{argv[0]}'. Is it installed and in PATH?"
        if hint := _INSTALL_HINTS.get(argv[0]):
            msg += f" Install it with: {hint}"
        return b"", msg, 127
    except PermissionError as e:
        return b"", f"Permission denied running '{argv[0]}': {e}", 126
    except OSError as e:
        return b"", f"OS error running '{argv[0]}': {e}", 1
    err = (result.stderr or b"").decode("utf-8", "replace").strip()
    return result.stdout or b"", err, result.returncode


def run_command(
    command_parts: list[str],
    interactive: bool = False,
    env: dict[str, str] | None = None,
) -> tuple[str, str, int]:
    """Like _run, for text. It stays exact, because a password may end in a space."""
    raw, err, rc = _run(command_parts, interactive=interactive, env=env)
    try:
        # Not text=True: that also turns every \r into \n.
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "", f"Output of '{command_parts[0]}' is not valid UTF-8.", 1
    return text, err, rc


def _ignores_case(store: Path) -> bool:
    """True if the file system takes 'A' and 'a' for the same file, as macOS does."""
    return (store / ".gpg-id").exists() and (store / ".GPG-ID").exists()


def _fold(name: str) -> str:
    """The same text for all spellings that such a file system takes for one name."""
    import unicodedata

    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", name).casefold())


def _as_on_disk(store: Path, path: str) -> str:
    """`path` as the disk spells the parts that exist. Git only finds a file under that name."""
    if not _ignores_case(store):
        return path
    done: list[str] = []
    for part in path.split("/"):
        folder = store.joinpath(*done)
        names: list[str] = []
        with contextlib.suppress(OSError):
            names = os.listdir(folder)
        if part not in names:
            for name in names:
                # Only the disk knows: some take 'ss' and 'ß' for the same, others do not.
                with contextlib.suppress(OSError):
                    if _fold(name) == _fold(part) and os.path.samefile(
                        folder / name, folder / part
                    ):
                        part = name
                        break
        done.append(part)
    return "/".join(done)


def _entry_on_disk(entry: str) -> str:
    return _as_on_disk(Path(CONFIG["pass_dir"]), f"{entry}.gpg").removesuffix(".gpg")


def _remove_entry(entry: str) -> tuple[bool, str]:
    """Delete one pass entry. Returns (success, error_message)."""
    entry = _entry_on_disk(entry)
    _, err, rc = _run(["pass", "rm", "-f", "--", entry])
    # `pass rm -f` also exits 0 when it could not remove the file.
    return rc == 0 and not os.path.lexists(Path(CONFIG["pass_dir"], f"{entry}.gpg")), err


def _insert_entry(entry: str, content: str | bytes, any_size: bool = False) -> tuple[bool, str]:
    """Write content to a pass entry. Returns (success, error_message)."""
    data = content if isinstance(content, bytes) else content.encode("utf-8", "surrogateescape")
    if len(data) > MAX_ENTRY_BYTES and not any_size:
        return False, f"An entry cannot be larger than {MAX_ENTRY_BYTES // 10**6} MB."
    _, err, rc = _run(["pass", "insert", "-m", "-f", "--", _entry_on_disk(entry)], data)
    return rc == 0, err


def _error(msg: str, hint: str = "") -> None:
    """Print a consistently formatted error message to stderr and flag failure."""
    global _ERROR_SEEN
    _ERROR_SEEN = True
    say(f"Error: {_clean_lines(msg)}", "red")
    if hint:
        say(_clean_lines(hint), "dim")


def _fail(msg: str, hint: str = "") -> NoReturn:
    """Report an error and exit 1."""
    _error(msg, hint)
    sys.exit(1)


def _cancel() -> None:
    """Print a consistent cancel message on stderr and flag non-zero exit."""
    global _ERROR_SEEN
    _ERROR_SEEN = True
    say("Cancelled.", "dim")


def _has_terminal() -> bool:
    """Return True when stdin is attached to a terminal."""
    return _is_tty(sys.stdin)


def _require_terminal(hint: str) -> None:
    """Exit 2 without a terminal; `hint` names the argument that avoids the prompt."""
    if not _has_terminal():
        say(f"No terminal available. {hint}")
        sys.exit(2)


def read_key(valid: str, hint: str = "Run in a terminal.") -> str:
    """Read one of the keys in `valid`. Enter and Ctrl-D both return "\\r"."""
    _require_terminal(hint)
    import select
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        # The default would drop keys typed before the question appeared.
        tty.setcbreak(fd, termios.TCSADRAIN)
        while True:
            key = os.read(fd, 1)
            if key in (b"", b"\x04", b"\r", b"\n"):
                return "\r"
            if key == b"\x1b":
                # Arrow and function keys send several bytes; skip them all.
                while select.select([fd], [], [], 0.02)[0]:
                    os.read(fd, 1)
            elif key.isalpha() and key.decode() in valid:
                return key.decode()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _read_line(label: str, secret: bool) -> str:
    if secret:
        import getpass

        return getpass.getpass(label, stream=sys.stderr)
    with _no_history():
        # readline redraws the line while you edit and erases any prompt it
        # did not print itself. input() prints to stdout, so let it only
        # when stdout is the terminal.
        if sys.stdout.isatty():
            return input(label)
        sys.stderr.write(label)
        sys.stderr.flush()
        return input()


def ask(
    prompt: str,
    hint: str = "Run in a terminal.",
    secret: bool = False,
    default: str | None = None,
    check: Callable[[str], str | None] | None = None,
) -> str:
    """Read a line from the terminal. Never writes the prompt into redirected output."""
    _require_terminal(hint)
    suffix = f" [{default}]" if default else ""
    label = f"{prompt}{suffix}: "
    while True:
        try:
            val = _read_line(label, secret)
        except UnicodeDecodeError:
            say("That was not valid UTF-8. Please type it again.", "yellow")
            continue
        if val == "" and default is not None:
            return default
        if check and (problem := check(val)):
            say(_clean_lines(problem), "yellow")
            continue
        return val


def confirm(
    prompt: str,
    hint: str = "Run in a terminal.",
    default: bool = False,
) -> bool:
    """Ask a yes/no question on stderr. Exits 2 without a terminal."""
    choices = "[Y/n]" if default else "[y/N]"
    while True:
        answer = ask(f"{prompt} {choices}", hint).strip().lower()
        if not answer:
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        say("Please enter y or n.")


@contextlib.contextmanager
def _no_history():
    """Keep typed values (usernames, notes) out of readline history."""
    import readline

    readline.set_auto_history(False)
    try:
        yield
    finally:
        readline.set_auto_history(True)


def validate_entry_name(name: str) -> tuple[bool, str]:
    """Validate a pass entry name. Returns (ok, error_message)."""
    if not name or not name.strip():
        return False, "Entry name cannot be empty."
    if len(name) > MAX_ENTRY_NAME_LEN:
        return False, f"Entry name too long (max {MAX_ENTRY_NAME_LEN} characters)."
    if ".." in name:
        return False, "Entry name cannot contain '..'."
    if name.startswith("/") or name.startswith("-"):
        return False, "Entry name cannot start with '/' or '-'."
    # Characters with a meaning in the shell
    if any(c in name for c in "`$(){}|;&<>!\\\x00"):
        return False, "Entry name contains invalid characters."
    if any(ord(c) < 32 for c in name):
        return False, "Entry name contains control characters."
    return True, ""


def get_all_entries() -> list[str]:
    """Return all pass entry paths, sorted."""
    pass_dir = Path(CONFIG.get("pass_dir", Path.home() / ".password-store"))
    if not pass_dir.exists():
        say(f"Password store not found: {clean(str(pass_dir))}", "yellow")
        say(
            "Run 'passclip setup' to set up, or 'passclip config pass_dir /path/to/store'",
            "dim",
        )
        return []
    entries = []
    resolved_root = pass_dir.resolve()
    for f in pass_dir.rglob("*.gpg"):
        # Skip symlinks and paths that escape the store (via directory symlinks)
        if f.is_symlink() or not f.resolve().is_relative_to(resolved_root) or f.name == ".gpg":
            continue
        rel = f.relative_to(pass_dir)
        entry = str(rel)
        if entry.endswith(".gpg"):
            entry = entry[:-4]
        # Skip hidden entries, and names starting with '-' (a planted
        # '-x.gpg' would be parsed as a flag when passed to `pass` argv)
        if not entry.startswith((".", "-")):
            entries.append(entry)
    return sorted(entries)


# ---------------------------------------------------------------------------
# Matching and choosing
# ---------------------------------------------------------------------------


def find_matches(words: list[str], entries: list[str]) -> list[str]:
    """Match words against entry names by exact full name, exact last part, then words."""
    terms = [w for w in words if w]
    if not terms:
        return sorted(entries, key=lambda e: (len(e), e.lower(), e))

    query = " ".join(terms)
    qlow = query.lower()

    exact_case = [e for e in entries if e == query]
    if len(exact_case) == 1:
        return exact_case

    exact_ci = [e for e in entries if e.lower() == qlow]
    if len(exact_ci) == 1:
        return exact_ci

    last_part = [e for e in entries if e.rsplit("/", 1)[-1].lower() == qlow]
    if len(last_part) == 1:
        return last_part

    tlow = [w.lower() for w in terms]
    found = [e for e in entries if all(t in e.lower() for t in tlow)]
    return sorted(found, key=lambda e: (len(e), e.lower(), e))


def _show_close_matches(entry: str, entries: list[str]) -> bool:
    """List up to five close matches on stderr. Returns whether any were shown."""
    import difflib

    close = find_matches(entry.split(), entries)
    if not close:
        by_name = {e.rsplit("/", 1)[-1].lower(): e for e in entries}
        by_name |= {e.lower(): e for e in entries}
        keys = difflib.get_close_matches(entry.lower(), by_name, n=5, cutoff=0.5)
        close = list(dict.fromkeys(by_name[k] for k in keys))
    if close:
        say("Close matches:", "dim")
        for m in close[:5]:
            say(f"  {clean(m)}")
    return bool(close)


def _report_missing_entry(entry: str, entries: list[str], hint: str = "") -> None:
    """Report a missing entry and list up to five close matches on stderr."""
    _error(f"Entry '{clean(entry)}' not found.", hint)
    if not _show_close_matches(entry, entries) and not hint:
        say("Run 'passclip ls' to list entries.", "dim")


def _choose_entry(
    matches: list[str], words: list[str], entries: list[str], hint: str
) -> str | None:
    """Show up to 15 numbered matches and let the user pick or narrow."""
    _require_terminal(hint)
    while True:
        shown = matches[:15]
        for i, entry in enumerate(shown, 1):
            say(f"  {i:>{len(str(len(shown)))}}  {clean(entry)}")
        if len(matches) > 15:
            say(f"  ... and {len(matches) - 15} more", "dim")
        answer = ask("Number, or more letters", hint).strip()
        if not answer:
            _cancel()
            return None
        if answer.isdecimal() and 1 <= int(answer) <= len(shown):
            return shown[int(answer) - 1]
        narrowed = find_matches([*words, *answer.split()], entries)
        if len(narrowed) == 1:
            return narrowed[0]
        if narrowed:
            words, matches = [*words, *answer.split()], narrowed
        else:
            say(f"No entries matching '{clean(' '.join([*words, answer]))}'.", "yellow")


def _resolve_entry(
    words: list[str], hint: str, write: bool = False, not_found_hint: str = ""
) -> tuple[str | None, bool]:
    """Find the entry meant by `words`. Returns (entry, whether they were its exact name).

    With `write`, only the exact name counts when there is nobody to ask.
    """
    if not words:
        _require_terminal(hint)
    entries = get_all_entries()
    if not entries:
        _error("No entries found.", not_found_hint)
        return None, False
    words = words or ask("Search", hint).split()
    query = " ".join(words)
    if write and not _has_terminal():
        if query in entries:
            return query, True
        _report_missing_entry(query, entries, not_found_hint)
        return None, False

    retried = False
    while not (matches := find_matches(words, entries)):
        if not (_has_terminal() and _is_tty(sys.stderr)):
            _error(f"No entries matching '{clean(query)}'.", not_found_hint)
            return None, False
        say(f"No entries matching '{clean(query)}'.", "yellow")
        _show_close_matches(query, entries)
        if not_found_hint:
            say(_clean_lines(not_found_hint), "dim")
        reply = ask("Search again (Enter to cancel)", hint, default="").strip()
        if not reply:
            _cancel()
            return None, False
        words = reply.split()
        query = " ".join(words)
        retried = True
    if words and len(matches) == 1:
        return matches[0], not retried and matches[0] == query
    if not _has_terminal():
        _error(f"Multiple entries match '{clean(query)}':")
        for m in matches:
            say(f"  {clean(m)}")
        return None, False
    return _choose_entry(matches, words, entries, hint), False


# ---------------------------------------------------------------------------
# Clipboard
# ---------------------------------------------------------------------------


# Platform clipboard tools and their paired paste commands.
_CLIPBOARD_TOOLS: dict[str, dict] = {
    "wl-copy": {
        "copy": ["wl-copy", "--sensitive"],
        "clear": ["wl-copy"],
        "paste": ["wl-paste", "--no-newline"],
        "package": "wl-clipboard",
    },
    "xclip": {
        "copy": ["xclip", "-selection", "clipboard"],
        "clear": ["xclip", "-selection", "clipboard"],
        "paste": ["xclip", "-selection", "clipboard", "-o"],
        "package": "xclip",
    },
    "pbcopy": {
        "copy": ["pbcopy"],
        "clear": ["pbcopy"],
        "paste": ["pbpaste"],
        "package": "pbcopy",
    },
}

# Clear script runs in a detached child. The secret arrives over stdin so it
# never shows up in argv or /proc/<pid>/environ. If the clipboard cannot be
# read at all, clear anyway to fail safe.
_CLEAR_SCRIPT = (
    "import hmac, os, subprocess, sys, time\n"
    "data = sys.stdin.buffer.read()\n"
    "s = int(os.environ.get('_PASSCLIP_CLIP_TIMEOUT', '45'))\n"
    "time.sleep(s)\n"
    "def clear():\n"
    "    subprocess.run({copy_cmd!r}, input=b'', stdout=subprocess.DEVNULL,\n"
    "                   stderr=subprocess.DEVNULL, timeout=5)\n"
    "try:\n"
    "    r = subprocess.run({paste_cmd!r}, stdin=subprocess.DEVNULL,\n"
    "                       capture_output=True, timeout=5)\n"
    "    match = (hmac.compare_digest(r.stdout, data)\n"
    "             or hmac.compare_digest(r.stdout.rstrip(b'\\n'), data))\n"
    "    if r.returncode != 0 or match:\n"
    "        clear()\n"
    "except Exception:\n"
    "    clear()\n"
)


def _select_clipboard_tool() -> str:
    """Select the clipboard tool from $WAYLAND_DISPLAY and platform."""
    if os.environ.get("WAYLAND_DISPLAY"):
        return "wl-copy"
    if sys.platform == "darwin":
        return "pbcopy"
    return "xclip"


def _run_copy(cmd: list[str], data: bytes) -> bool:
    """Send UTF-8 bytes to a clipboard copy tool without capturing pipes."""
    try:
        # DEVNULL avoids hanging on xclip/wl-copy daemons that inherit pipes.
        subprocess.run(
            cmd,
            input=data,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def _put_on_clipboard(data: bytes) -> bool:
    spec = _CLIPBOARD_TOOLS[_select_clipboard_tool()]
    # Older wl-copy versions do not know --sensitive. "clear" is the same without it.
    return _run_copy(spec["copy"], data) or _run_copy(spec["clear"], data)


_ACTIVE_CLEAR_PROC: subprocess.Popen | None = None


def _stop_clipboard_clear(proc: subprocess.Popen | None) -> None:
    """End a clipboard-clearing child before it does anything."""
    if proc is not None and proc.poll() is None:
        with contextlib.suppress(OSError):
            proc.terminate()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=1)


def _spawn_clipboard_clear(text: str, timeout: int, tool: str) -> subprocess.Popen | None:
    """Spawn a detached process that clears the clipboard.

    Its time starts when its stdin is closed. That also happens if this program is
    stopped, so there is no moment when a copied value has nobody to clear it.
    """
    spec = _CLIPBOARD_TOOLS[tool]
    script = _CLEAR_SCRIPT.format(copy_cmd=spec["clear"], paste_cmd=spec["paste"])

    env = os.environ.copy()
    env["_PASSCLIP_CLIP_TIMEOUT"] = str(max(1, int(timeout)))
    try:
        # -I isolates the child from cwd, PYTHONPATH and user site-packages so a
        # planted module cannot intercept the secret on stdin.
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", script],
            stdin=subprocess.PIPE,
            env=env,
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except OSError:
        return None
    try:
        proc.stdin.write(text.encode("utf-8", "surrogatepass"))
        proc.stdin.flush()
    except OSError:
        _stop_clipboard_clear(proc)
        return None
    return proc


def copy(text: str, timeout: int | None = None, label: str = "Value") -> bool:
    """Copy text to clipboard and schedule auto-clear after `timeout` seconds."""
    global _ACTIVE_CLEAR_PROC
    if not text:
        _error(f"{label} is empty, nothing copied.")
        return False
    timeout = timeout if timeout is not None else CONFIG.get("clip_timeout", 45)
    tool = _select_clipboard_tool()
    spec = _CLIPBOARD_TOOLS[tool]

    if not shutil.which(tool):
        _error(
            f"Clipboard tool '{tool}' not found.",
            f"Install '{spec['package']}' to copy to the clipboard.",
        )
        return False

    proc = _spawn_clipboard_clear(text, timeout, tool)
    if not _put_on_clipboard(text.encode("utf-8", "surrogatepass")):
        _stop_clipboard_clear(proc)
        _error(f"Failed to copy with '{tool}'.")
        return False

    # An earlier timer of this run would clear the new value too soon.
    _stop_clipboard_clear(_ACTIVE_CLEAR_PROC)
    _ACTIVE_CLEAR_PROC = proc
    if proc:
        with contextlib.suppress(OSError):
            proc.stdin.close()
        say(f"{label} copied, clears in {timeout}s", "green")
    else:
        say(f"{label} copied.", "green")
        say(
            "Warning: could not schedule the auto-clear -- "
            "clear your clipboard manually when you are done.",
            "yellow",
        )
    return True


def _read_clipboard() -> str | None:
    """Read current clipboard content using the selected platform tool."""
    tool = _select_clipboard_tool()
    paste_cmd = _CLIPBOARD_TOOLS[tool]["paste"]
    if not shutil.which(paste_cmd[0]):
        return None
    try:
        r = subprocess.run(
            paste_cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=3,
        )
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):  # an image, for example
        return None
    return None


# ---------------------------------------------------------------------------
# Structured entry format
#
# `pass` stores free text. Passclip takes the first line for the password, lines
# such as "username: alice" for fields, and all other lines for notes.
# ---------------------------------------------------------------------------


# The name of a field is one word. A sentence with ': ' in it, such as
# "Backup codes: ask Bob", stays a note, and format_entry does not move it.
_FIELD_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}\Z")


def _entry_lines(content: str) -> list[str]:
    """Split where `pass` does. str.splitlines() also breaks on form feeds and others."""
    return [line.removesuffix("\r") for line in content.split("\n")]


def _field(line: str) -> tuple[str, str] | None:
    """The name and value if a line below the password is a field, or None for a note."""
    key, sep, value = line.partition(": ")
    key = key.strip().lower()
    # The password is the first line. Another one here must not take its place.
    if not sep or not _FIELD_KEY_RE.match(key) or key == "password":
        return None
    return key, value.strip()


def parse_entry(content: str) -> dict[str, str]:
    """Parse a pass entry into a dict. First line is 'password', rest are 'key: value' pairs."""
    password, *lines = _entry_lines(content)
    data: dict[str, str] = {"password": password}
    notes = []
    for line in lines:
        if field := _field(line):
            data[field[0]] = field[1]
        elif line.strip():
            notes.append(line + "\n")
    if notes:
        first = f"{data['notes']}\n" if data.get("notes") else ""
        data["notes"] = first + "".join(notes)
    return data


def format_entry(data: dict[str, str]) -> str:
    """Serialize a dict back into the pass entry format (password on first line)."""
    lines = [data.get("password", "")]
    for key in ("username", "email", "url", "otp"):
        if data.get(key):
            lines.append(f"{key}: {data[key]}")
    # Any extra keys
    skip = {"password", "username", "email", "url", "otp", "notes"}
    for key, value in data.items():
        if key not in skip and value:
            lines.append(f"{key}: {value}")
    if data.get("notes"):
        lines.append(data["notes"].strip())
    return "\n".join(lines) + "\n"


def _show(entry: str, options: str = "") -> tuple[str, str, int]:
    """`pass show` with more options for gpg.

    A file of a few kilobytes can unpack to many gigabytes, so there is a limit.
    """
    options = f"{os.environ.get('PASSWORD_STORE_GPG_OPTS', '')} {options}"
    env = {"PASSWORD_STORE_GPG_OPTS": f"{options} --max-output {MAX_ENTRY_BYTES}"}
    return run_command(["pass", "show", "--", entry], env=env)


def get_entry_raw(entry: str) -> tuple[str | None, str | None]:
    """Return (content, error). content is the exact text, or None on failure."""
    text, err, rc = _show(entry)
    if rc == 0:
        return text, None
    if "is not in the password store" in err:
        return None, f"Entry '{clean(entry)}' not found. Run 'passclip ls' to list entries."
    if "--max-output" in err:
        return None, f"'{clean(entry)}' is larger than {MAX_ENTRY_BYTES // 10**6} MB."
    reason = clean(err.rpartition("\n")[2])
    return None, f"Cannot open '{clean(entry)}': {reason}\nTo find out why: passclip setup --check"


# ---------------------------------------------------------------------------
# Password generation
# ---------------------------------------------------------------------------


def generate_password(length: int = 20, symbols: bool = True) -> str:
    """Generate a cryptographically secure random password."""
    import secrets
    import string

    length = max(length, 8)  # enforce minimum
    alphabet = string.ascii_letters + string.digits
    if symbols:
        alphabet += string.punctuation
    # At least one of each kind of character
    pw = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
    ]
    if symbols:
        pw.append(secrets.choice(string.punctuation))
    pw += [secrets.choice(alphabet) for _ in range(length - len(pw))]
    secrets.SystemRandom().shuffle(pw)
    return "".join(pw)


# ---------------------------------------------------------------------------
# Password strength
# ---------------------------------------------------------------------------


_COMMON_WORDS = """
password passwort passwd pass login logon admin administrator root user guest test testing demo
default changeme change secret access letmein welcome hello master server system computer
internet network security temp sample example qwerty qwertz azerty asdf asdfgh zxcvbn abc abcd
abcdef qazwsx 1q2w3e 1q2w3e4r 1q2w3e4r5t q1w2e3 q1w2e3r4 zaq12wsx trustno trustno1 iloveyou love
baby babygirl angel princess prince queen king sunshine flower butterfly rainbow summer winter
spring autumn january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday football baseball basketball soccer
hockey tennis dragon monkey tiger lion eagle shark horse kitty kitten puppy chicken batman
superman spiderman ironman pokemon pikachu starwars matrix ninja samurai wizard warrior hunter
ranger killer shadow phantom ghost knight mustang porsche michael jordan jennifer jessica ashley
daniel thomas robert charlie andrew matthew joshua george nicole michelle maggie buster ginger
pepper cookie chocolate cheese banana orange purple silver golden diamond freedom liberty london
america whatever money forever
"""
_COMMON_PASSWORDS = frozenset(_COMMON_WORDS.split())
# Neighbours on a keyboard or in the alphabet, in both directions.
_RUNS = "abcdefghijklmnopqrstuvwxyz 01234567890 qwertyuiop asdfghjkl zxcvbnm qwertz azerty"
_RUNS += " 1qaz 2wsx 3edc 4rfv 5tgb 6yhn 7ujm !@#$%^&*() 1q2w3e4r5t6y7u8i9o0p q1w2e3r4t5y6u7i8o9p0"
_RUNS = f"{_RUNS} {_RUNS[::-1]}".replace(" ", "\n")


def _undo_swaps(text: str, one: str = "i") -> str:
    """Lower case, with `p@$$w0rd` spelled `password`. `one` is the letter that 1 stands for."""
    return text.lower().translate(str.maketrans("@430$57!1", f"aaeossti{one}"))


def _why_guessable(password: str, entry: str, username: str) -> str:
    """Why a guesser would try this password early, or an empty string."""
    password = re.sub(r"(.{4,}?)\1+", r"\1", password)
    # Swaps are undone afterwards, or the 1 of "hunter1" would become a letter.
    tail = re.sub(r"[\W\d_]+$", "", password)
    for text in (password, tail, re.sub(r"^[\W\d_]+", "", tail)):
        if {text.lower(), _undo_swaps(text), _undo_swaps(text, "l")} & _COMMON_PASSWORDS:
            return "common password"
    names = {
        "contains the name of the entry": [entry.rpartition("/")[2]],
        "contains the username": [username, username.partition("@")[0]],
    }
    for reason, parts in names.items():
        # A 1 can stand for either letter, so they count as the same one here.
        parts = [_undo_swaps(part).replace("l", "i") for part in parts if len(part) >= 4]
        if any(part in _undo_swaps(password).replace("l", "i") for part in parts):
            return reason
    return ""


def _strength_bits(password: str) -> float:
    """Length times log2 of the character set. Repeats count once, runs as two characters."""
    import math

    kinds = (("[a-z]", 26), ("[A-Z]", 26), ("[0-9]", 10), ("[^a-zA-Z0-9]", 33))
    charset = sum(size for kind, size in kinds if re.search(kind, password))
    # Two equal letters in a row are common in random passwords, so they are left alone.
    text = re.sub(r"(.)\1{2,}|(..+?)\2+", r"\1\2", password.lower())
    length = start = 0
    while start < len(text):
        end = start + 1
        while end < len(text) and text[start : end + 1] in _RUNS:
            end += 1
        length += min(end - start, 2)
        start = end
    return length * math.log2(charset) if charset else 0


def password_strength(password: str, entry: str = "", username: str = "") -> tuple[int, str, str]:
    """Return (score 0-4, label, reason). Below 2 is weak, and only then there is a reason."""
    if not password:
        return 0, "Empty", "no password"
    # More would not change the rating, and the patterns are slow on very long text.
    password = password[:256]  # credactor:ignore
    if reason := _why_guessable(password, entry, username):
        return 1, "Weak", reason
    bits = _strength_bits(password)
    if bits < 45:
        return 1, "Weak", "too short or too regular"
    return (2, "Fair", "") if bits < 70 else (4, "Strong", "")


def strength_bar(score: int) -> str:
    """Return a plain bar visualization of password strength (0-4)."""
    return f"{'█' * (score + 1)}{'░' * (4 - score)}"


# ---------------------------------------------------------------------------
# OTP helpers
# ---------------------------------------------------------------------------


def _extract_otp_secret(data: dict[str, str]) -> str | None:
    """Find an OTP secret under any of its common field names (or any
    otpauth:// value)."""
    if secret := data.get("otp") or data.get("totp") or data.get("otpauth"):
        return secret
    # Or an otpauth address in any other field. The notes are one value with many
    # lines, so look at each line. The rest of the notes is not part of the address.
    for val in data.values():
        for line in (val or "").split("\n"):
            if line.startswith("otpauth://"):
                return line.strip()
    # Last, because 'secret' may also be an API key or an app password.
    secret = data.get("secret")
    try:
        totp(secret or "", now=0)
    except ValueError:
        return None
    return secret


def totp(seed_or_uri: str, now: float | None = None) -> tuple[str, int]:
    """Compute an RFC 6238 TOTP code and seconds left in its period."""
    import base64
    import hmac
    import struct
    from urllib.parse import parse_qs, urlsplit

    def number(text: str, what: str, low: int, high: int) -> int:
        if not text.isdecimal() or not low <= int(text) <= high:
            raise ValueError(f"Invalid OTP {what} (must be a number from {low} to {high}).")
        return int(text)

    raw = seed_or_uri.strip()
    steam = raw.lower().startswith("steam://")
    period = 30
    digits = 6
    algorithm = "SHA1"

    if raw.lower().startswith("otpauth://"):
        parsed = urlsplit(raw)
        kind = parsed.netloc.lower()
        if kind == "hotp":
            raise ValueError("Only TOTP secrets are supported (this URI is HOTP).")
        if kind not in ("totp", "steam"):
            raise ValueError("Unsupported OTP type (expected totp).")
        qs = {
            k.lower(): v[-1] for k, v in parse_qs(parsed.query, keep_blank_values=True).items() if v
        }
        secret = qs.get("secret", "").strip()
        if not secret:
            raise ValueError("OTP URI is missing the 'secret' parameter.")
        period = number(qs.get("period") or "30", "period", 1, 300)
        steam = "steam" in (kind, qs.get("issuer", "").lower(), qs.get("encoder", "").lower())
        digits = 5 if steam else number(qs.get("digits") or "6", "digits", 6, 8)
        if qs.get("algorithm"):
            algorithm = qs["algorithm"].upper()
            if algorithm not in ("SHA1", "SHA256", "SHA512"):
                raise ValueError("Unsupported OTP algorithm (must be SHA1, SHA256, or SHA512).")
    else:
        secret = raw[len("steam://") :] if steam else raw

    cleaned = "".join(secret.split()).upper().rstrip("=")
    padded = cleaned + "=" * (-len(cleaned) % 8)
    try:
        key = base64.b32decode(padded, casefold=True)
    except ValueError:
        raise ValueError("OTP secret is not valid base32.") from None
    if not key:
        raise ValueError("OTP secret is empty.")

    t = int(time.time() if now is None else now)
    counter = t // period
    digest = hmac.new(key, struct.pack(">Q", counter), algorithm.lower()).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    if steam:
        # Five characters, from an alphabet without those that look alike.
        letters = "23456789BCDFGHJKMNPQRTVWXY"
        code = "".join(letters[binary // 26**i % 26] for i in range(5))
    else:
        code = str(binary % (10**digits)).zfill(digits)
    return code, period - (t % period)


# ---------------------------------------------------------------------------
# Feature commands
# ---------------------------------------------------------------------------


_MASK = "\u2022" * 8


def _mask_field_value(key: str, val: str) -> str:
    """Mask OTP secrets in any displayed field; leave ordinary fields cleaned."""
    k = key.lower()
    if k in ("otp", "totp", "otpauth"):
        return _MASK
    if "otpauth://" in val.lower():
        return _MASK
    if k == "secret":
        # Whatever `otp` makes codes from, also if it is short.
        with contextlib.suppress(ValueError):
            totp(val)
            return _MASK
    return clean(val)


def _print_entry(
    entry: str,
    data: dict[str, str],
    *,
    mask_password: bool = False,
    write=out,
) -> None:
    """Print an entry's details, masking OTP secrets everywhere and password when requested."""
    username = data.get("username", "")
    score, label, reason = password_strength(data["password"], entry, username)
    write(clean(entry))
    pw_display = _MASK if mask_password else clean(data["password"])
    write(f"  Password:  {pw_display}")  # credactor:ignore
    for key in ("username", "email", "url"):
        if data.get(key):
            write(f"  {key.capitalize() + ':':<10} {_mask_field_value(key, data[key])}")
    skip = {"password", "username", "email", "url", "notes"}
    for key, val in data.items():
        if key not in skip:
            write(f"  {clean(key) + ':':<10} {_mask_field_value(key, val)}")
    if data.get("notes"):
        note_lines = data["notes"].strip().expandtabs(4).split("\n")
        cleaned = [
            _MASK if _is_otp_field_line(line.removeprefix("- ")) else _mask_field_value("", line)
            for line in note_lines
        ]
        if len(cleaned) == 1:
            write(f"  Notes:     {cleaned[0]}")
        else:
            write("  Notes:")
            for line in cleaned:
                write(f"    {line}")
    write(f"  Strength:  {strength_bar(score)} {label}{', ' if reason else ''}{reason}")


def _copy_changed_password(entry: str, password: str) -> None:
    """Copy a password that was just replaced, and say so if that fails."""
    if not copy(password, label=f"{clean(entry)}: password"):
        _error(
            f"The password of '{clean(entry)}' was changed but not copied.",
            f"To see it: passclip cat {clean(shlex.quote(entry))} --field password",
        )


def _read_exact_entry(entry: str) -> str | None:
    """Read an entry by its exact full name, or report why not."""
    # `pass show` on a folder succeeds and prints a tree, so check the name first.
    entries = get_all_entries()
    if entry not in entries:
        _report_missing_entry(entry, entries)
        return None
    content, error = get_entry_raw(entry)
    if error:
        _error(error)
    return content


def cmd_cat(
    entry: str,
    clip: bool = False,
    field: str | None = None,
) -> None:
    """Retrieve a password entry, display it or copy to clipboard."""
    content = _read_exact_entry(entry)
    if content is None:
        return

    data = parse_entry(content)

    if field:
        value = data.get(field.lower())
        if value is None:
            _error(f"Field '{clean(field)}' not found in entry '{clean(entry)}'.")
            return
        if clip:
            copy(value)
        else:
            # For scripts, so the value is not cleaned as it is for the terminal.
            out(value)
        return

    if clip:
        copy(data["password"])
        return

    _print_entry(entry, data, mask_password=False, write=out)


def cmd_add(
    entry: str | None = None,
    structured: bool = True,
    force: bool = False,
) -> None:
    """Add a new password entry with guided prompts or --raw stdin."""
    _check_recipients()
    from_cli = entry is not None
    while True:
        if not from_cli:
            entry = ask("Name", "Pass an entry name: passclip add <name>.", default="").strip()
            if not entry:
                _cancel()
                return
        entry = entry.rstrip("/")  # `pass` drops it too, and would replace the entry unseen
        ok, err = validate_entry_name(entry)
        err_hint = ""
        if ok:
            # The list leaves out hidden entries and those behind a link to a folder.
            try:
                exists = entry in get_all_entries() or _entry_gpg_path(entry).is_file()
            except ValueError as e:
                ok, err, err_hint = False, f"{e}.", "Nothing was changed."
            else:
                # `ls` would not show a new entry with such a name.
                if not exists and (bad := _valid_target_name(entry)):
                    ok, err = False, bad
        if not ok:
            if from_cli:
                _error(err, err_hint)
                return
            say(_clean_lines(err), "yellow")
            continue
        if exists and not force:
            hint = f"Entry '{clean(entry)}' already exists. Pass --force to replace it."
            if not structured:
                say(hint)
                sys.exit(2)
            if not confirm(f"'{clean(entry)}' already exists. Replace?", hint):
                if from_cli:
                    _cancel()
                    return
                continue
        break

    generated = False
    if structured:
        hint = "Use 'passclip add --raw <entry>' to read from stdin, or run in a terminal."
        _require_terminal(hint)
        username = ask("Username", hint, default="")
        password = ask("Password (Enter to generate)", hint, secret=True, default="")
        if not password:
            generated = True
            length = CONFIG.get("default_password_length", 20)
            password = generate_password(length, symbols=True)  # credactor:ignore
            say("Password generated.", "dim")

        url = ""
        notes = ""
        otp_secret = ""
        while True:
            say("More? u url   n notes   o otp   Enter save", "dim")
            key = read_key("uno", hint)
            if key == "\r":
                break
            if key == "u":
                url = ask("URL", hint, default=url)
            elif key == "n":
                line = ask("Notes", hint, default="")
                if line:
                    notes = f"{notes}\n{line}" if notes else line
            elif key == "o":
                raw_otp = ask("OTP secret", hint, secret=True, default="")
                if raw_otp:
                    otp_err = _validate_otp_secret(raw_otp)
                    if otp_err:
                        say(f"Invalid OTP secret: {clean(otp_err)}", "yellow")  # credactor:ignore
                    else:
                        otp_secret = raw_otp.strip()
                        say("OTP secret validated.", "green")

        fields = {"username": username, "url": url, "otp": otp_secret}
        # A note such as 'username: x' must not take the place of what was typed above.
        lines = [
            f"- {line}" if (field := _field(line)) and fields.get(field[0]) else line
            for line in notes.split("\n")
        ]
        fields["notes"] = "\n".join(lines)
        content = format_entry({"password": password} | fields)
    else:
        if _has_terminal():
            say("Paste/type entry content (Ctrl-D to finish):")
        # Bytes, so that text in another encoding is stored as it came.
        content = sys.stdin.buffer.read() if sys.stdin else b""
        if not content.strip():
            _error("Nothing to save: no content on stdin.")
            return

    with _undoable("add", [entry]) if exists else contextlib.nullcontext() as record:
        ok, err = _insert_entry(entry, content)
    if not ok:
        _error_unsaved(err, record)
        return
    say(f"Saved '{clean(entry)}'.", "green")
    if generated and copy(password, label=f"{clean(entry)}: password"):
        _post_copy_menu(entry, parse_entry(content), initial="password")


def cmd_passwd(
    words: list[str],
    generate: bool = False,
    length: int | None = None,
    no_symbols: bool = False,
) -> None:
    """Change an entry's password, or generate a new one with -g."""
    auto = generate or length is not None or no_symbols
    if not auto:
        _require_terminal("Pass -g to generate a password without a terminal.")
    _check_recipients()
    if not auto:
        entry, _ = _resolve_entry(
            words,
            "Pass an entry name: passclip passwd <words>.",
            write=True,
            not_found_hint="Run 'passclip add' to create a new entry.",
        )
        if entry:
            _edit_field(entry, "password", action="passwd")
        return

    if length is None:
        length = CONFIG.get("default_password_length", 20)
    if bounds_err := _config_value_error("default_password_length", length):
        _error(bounds_err)
        return

    entry, was_exact = _resolve_entry(
        words,
        "Pass an entry name: passclip passwd -g <entry>.",
        write=True,
        not_found_hint="Run 'passclip add' to create a new entry.",
    )
    if not entry:
        return
    if not was_exact and not confirm(f"Replace the password of '{clean(entry)}'?"):
        _cancel()
        return

    flags = ["-i", "-n"] if no_symbols else ["-i"]
    with _undoable("passwd", [entry]) as record:
        _, err, rc = run_command(["pass", "generate", *flags, "--", entry, str(length)])
    if rc != 0:
        _error_unsaved(err, record)
        return
    content, error = get_entry_raw(entry)
    if content is None:
        _error(f"The password of '{clean(entry)}' was changed but could not be read back: {error}")
        return
    _copy_changed_password(entry, parse_entry(content)["password"])


def _otp_code(entry: str, data: dict[str, str]) -> tuple[str, int] | None:
    """Return (code, seconds left) for an entry, or report why there is none."""
    secret = _extract_otp_secret(data)
    if not secret:
        _error(
            f"No OTP secret in '{clean(entry)}'.",
            f"To set one up: passclip otp --add {clean(shlex.quote(entry))}",
        )
        return None
    try:
        return totp(secret)
    except ValueError as e:
        _error(f"Invalid OTP secret: {e}")
        return None


def _copy_otp(entry: str, data: dict[str, str]) -> bool:
    """Show the current code of an entry and copy it."""
    found = _otp_code(entry, data)
    if not found:
        return False
    code, left = found
    half = len(code) // 2
    label = f"{clean(entry)}: OTP {code[:half]} {code[half:]} (valid for {left}s)"
    return copy(code, timeout=left + 2, label=label)


def cmd_otp(words: list[str], print_only: bool = False) -> None:
    """Generate a TOTP code from a stored OTP secret."""
    entry, _ = _resolve_entry(words, "Pass an entry name: passclip otp <words>.")
    if not entry:
        return
    content, error = get_entry_raw(entry)
    if error:
        _error(error)
        return
    data = parse_entry(content)
    if not print_only:
        _copy_otp(entry, data)
    elif found := _otp_code(entry, data):
        out(found[0])


def _validate_otp_secret(secret: str) -> str | None:
    """Validate an OTP secret string. Returns error message or None if valid."""
    try:
        totp(secret, now=0)
    except ValueError as e:
        return str(e)
    # Some websites give shorter secrets, but inside an otpauth:// address, which is longer
    # than this. A short one on its own is more likely incomplete.
    if len("".join(secret.split()).rstrip("=")) < 16:
        return "OTP secret is too short (minimum 16 base32 characters)."
    return None


def _check_otp_input(value: str) -> str | None:
    if (text := value.strip()) and (err := _validate_otp_secret(text)):
        return f"Invalid OTP secret: {err} Try again, or press Enter to cancel."
    return None


def _is_otp_field_line(line: str) -> bool:
    """True if `line` is an OTP field that `otp --add` should replace.

    'secret:' is an OTP alias but also an ordinary field name (an API key, say),
    so it only counts when the value really is an OTP secret.
    """
    key, sep, value = line.partition(":")
    if not sep:
        return False
    key = key.strip().lower()
    if key in ("otp", "totp", "otpauth"):
        return True
    return key == "secret" and _validate_otp_secret(value.strip()) is None


def cmd_otp_add(words: list[str]) -> None:
    """Add or update an OTP secret on an existing entry."""
    _check_recipients()
    entry, _ = _resolve_entry(words, "Pass an entry name: passclip otp --add <words>.", write=True)
    if not entry:
        return

    content, error = get_entry_raw(entry)
    if error:
        _error(error)
        return

    data = parse_entry(content)
    if _extract_otp_secret(data):
        _require_terminal("Run in a terminal to overwrite an existing OTP secret.")
        say(f"'{clean(entry)}' already has an OTP secret configured.", "yellow")
        if not confirm(f"Replace OTP secret for '{clean(entry)}'?"):
            _cancel()
            return

    # Try clipboard first
    secret = None
    clip = _read_clipboard()
    if clip:
        is_otpauth = clip.startswith("otpauth://")
        looks_like_base32 = len(clip) >= 16 and all(
            c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567= " for c in clip.upper()
        )
        if is_otpauth or looks_like_base32:
            # Whoever has the secret can make the codes, so do not show all of it.
            preview = f"{clean(clip[:4])}... ({len(clip)} chars)"
            _require_terminal("Run in a terminal to confirm the OTP secret.")
            say(f"Found in clipboard: {preview}", "dim")
            if confirm(f"Use this as the OTP secret for '{clean(entry)}'?", default=True):
                err = _validate_otp_secret(clip)
                if err:
                    say(f"Clipboard value is not a valid OTP secret: {clean(err)}", "yellow")
                else:
                    secret = clip

    # Manual input if clipboard didn't work
    if not secret:
        _require_terminal("Run in a terminal to enter an OTP secret.")
        say("Paste your OTP secret (base32 key) or otpauth:// URI.", "dim")
        secret = ask(
            f"OTP secret for {clean(entry)}", secret=True, default="", check=_check_otp_input
        ).strip()
        if not secret:
            _cancel()
            return

    # Change only this line, so that the rest of the entry stays as it is.
    lines = content.split("\n")
    old = [i for i, line in enumerate(lines) if i and _is_otp_field_line(line)]
    # A 'secret' that no codes come from is the key of something else.
    current = _extract_otp_secret(data)
    old = [
        i
        for i in old
        for key, _, value in [lines[i].partition(":")]
        if key.strip().lower() != "secret" or value.strip() == current
    ]
    if old:
        keys = ", ".join(sorted({clean(lines[i].partition(":")[0].strip().lower()) for i in old}))
        say(f"Replacing existing OTP field(s): {keys}", "yellow")
        lines[old[0]] = f"otp: {secret}" + ("\r" if lines[old[0]].endswith("\r") else "")
        new_content = "\n".join(ln for i, ln in enumerate(lines) if i not in old[1:])
    else:
        new_content = _edit_entry_field(content, "otp", secret)
    with _undoable("otp --add", [entry]) as record:
        ok, err = _insert_entry(entry, new_content)
    if not ok:
        _error_unsaved(f"Failed to save: {err}", record)
        return

    say(f"OTP secret saved to '{clean(entry)}'.", "green")
    _copy_otp(entry, {"otp": secret})


def cmd_run(entry: str, command: list[str]) -> int:
    """Inject a pass entry's fields as environment variables, then run `command`."""
    if not command:
        _error("No command supplied after entry.", "Usage: run <entry> -- <command>")
        return 2

    content = _read_exact_entry(entry)
    if content is None:
        return 1

    data = parse_entry(content)
    env = os.environ.copy()
    injected = []
    for key, value in data.items():
        # A shell can only use names made of letters, digits and '_', and the name of
        # a field may also have '.' or '-'.
        env_key = "PASS_" + "".join(
            c if (c.isascii() and c.isalnum()) else "_" for c in key.upper()
        )
        try:
            if b"\0" in os.fsencode(value):
                raise ValueError
        except ValueError:
            _error(
                f"The field '{clean(key)}' has characters that do not fit in the environment.",
                f"Change it with: passclip edit {clean(shlex.quote(entry))}",
            )
            return 1
        env[env_key] = value
        injected.append(env_key)

    say(f"Injecting: {', '.join(injected)}", "dim")
    say(f"Running: {clean(' '.join(command))}", "dim")
    try:
        code = subprocess.run(command, env=env).returncode
        return code if code >= 0 else 128 - code
    except OSError as e:
        name = command[0]
        if not (os.path.lexists(name) if "/" in name else shutil.which(name)):
            _error(f"Command not found: {command[0]}")
            return 127
        if e.errno == errno.E2BIG:
            longest = max(data, key=lambda key: len(data[key]))
            _error(f"Too much for the environment. The longest field is '{longest}'.")
            return 1
        why = e.strerror
        if os.path.isdir(command[0]):
            why = "it is a folder"
        elif isinstance(e, PermissionError):
            why = "it is not executable"
        elif isinstance(e, FileNotFoundError):
            why = "the program named in its first line is missing"
        _error(f"{command[0]} cannot be started: {why}.")
        return 126
    except KeyboardInterrupt:
        return 130


# The names of columns in exports, without capitals, spaces and signs. The first match counts.
_CSV_COLUMNS = {
    "name": ("name", "title"),
    "folder": ("folder", "grouping", "group", "vault", "collections"),
    "username": ("username", "loginusername", "login"),
    "email": ("email",),
    "password": ("password", "loginpassword"),
    "url": ("url", "loginuri", "uri", "website"),
    "otp": ("otpauth", "totp", "logintotp", "otp", "totpsecretkey"),
    "notes": ("notes", "note", "extra", "notesplain", "notesplaintext"),
    "passclip": ("passclip",),
}


def _read_csv(filepath: str | None) -> tuple[list[dict[str, str]], list[str]]:
    """Return the rows by our own field names, and the columns that hold more than that."""
    import csv
    import io

    from_stdin = filepath in (None, "-")
    label = "the input" if from_stdin else filepath
    start = "The input" if from_stdin else filepath
    try:
        csv.field_size_limit(MAX_ENTRY_BYTES)
        # Once, because it may be a pipe.
        raw = (
            (sys.stdin.buffer.read() if sys.stdin else b"")
            if from_stdin
            else Path(filepath).read_bytes()
        )
        text = raw.decode("utf-8-sig")
        # Strict, or a missing quote would swallow the rows after it.
        header, *rows = [r for r in csv.reader(io.StringIO(text, newline=""), strict=True) if r]
    except OSError as e:
        _fail(f"Cannot read {'the input' if from_stdin else 'the file'}: {e}")
    except UnicodeDecodeError:
        _fail(f"{start} is not UTF-8 text.", "Export it again as CSV.")
    except csv.Error as e:
        _fail(f"{start} is not a valid CSV file: {e}", "Nothing was imported.")
    except ValueError:
        _fail(f"{start} is empty.")
    plain = ["".join(c for c in name.lower() if c.isalnum()) for name in header]
    columns = {}
    for field, names in _CSV_COLUMNS.items():
        if found := [name for name in names if name in plain]:
            columns[field] = plain.index(found[0])
    if "password" not in columns:
        _fail(
            f"No column of {label} is called 'password'.",
            "Its first line must name the columns, separated by commas.",
        )
    if too_long := [n for n, row in enumerate(rows, 1) if len(row) > len(header)]:
        _fail(
            f"Entry {too_long[0]} of {label} has more columns than the first line.",
            "Nothing was imported, because its values may be in the wrong place.",
        )
    if rows and len(rows[-1]) < len(header) and not text.endswith(("\n", "\r")):
        _fail(f"The last line of {label} is incomplete.", "Nothing was imported.")
    left_out = [
        name or f"column {i + 1}"
        for i, name in enumerate(header)
        if i not in columns.values() and any(i < len(row) and row[i].strip() for row in rows)
    ]
    fields = [{f: row[i] if i < len(row) else "" for f, i in columns.items()} for row in rows]
    return fields, left_out


def _note_secret(row: dict[str, str]) -> str:
    return parse_entry("\n" + row.get("notes", "").strip()).get("secret", "")


def _import_content(row: dict[str, str], keep_code: bool = False) -> str:
    """The entry for a row, or ValueError if a value would not stay in its field."""
    data = {field: row.get(field, "").strip() for field in ("username", "email", "url", "otp")}
    own = bool(row.get("passclip", "").strip())  # from our export, so nothing needs a repair
    if "://" not in data["otp"] and not own:
        data["otp"] = data["otp"].replace("-", "")
    data["password"] = row["password"]  # spaces at the ends may belong to it
    for field, value in data.items():
        if "\n" in value or "\r" in value:
            raise ValueError(f"its {field} has a line break")
    copied = ""
    if own and data["otp"] == _note_secret(row) and _validate_otp_secret(data["otp"]) is None:
        copied = data["otp"]  # by `export`, from the note
        data["otp"] = copied if keep_code else ""
    # A line of the notes such as "otp: 123" must not take the place of a real field.
    taken = {*data, "totp", "otpauth", "secret", "notes"}
    if own:
        taken = {field for field, value in data.items() if value and field != "password"}
    notes = []
    for line in _entry_lines(row.get("notes", "").strip()):
        key, sep, value = line.partition(":")
        key = key.strip().lower()
        notes.append(f"- {line}" if sep and key in taken else line)
        if not own and value.startswith(" ") and _FIELD_KEY_RE.match(key):  # as in parse_entry
            taken.add(key)
    content = format_entry(data | {"notes": "\n".join(notes)})
    if copied and _extract_otp_secret(parse_entry(content)) != copied:
        return _import_content(row, keep_code=True)  # another field would take its place
    return content


def _fold_name_part(part: str) -> str:
    """Fold one path component into characters validate_entry_name accepts."""
    part = part.replace("/", "-").replace(" ", "_").replace("..", "-")
    # validate_entry_name refuses these characters. Replace them, so that a row with
    # an '&' in its name is imported under another name and not left out.
    return "".join(
        "-" if (c in "`$(){}|;&<>!\\" or not c.isprintable()) else c for c in part
    ).lower()


def _sanitize_entry_path(name: str, folder: str) -> str | None:
    """Sanitize and build entry path from name + folder. Returns None if invalid."""
    safe_name = _fold_name_part(name)
    safe_folder = _fold_name_part(folder) if folder else ""
    safe_name = safe_name.lstrip(".-") or "unnamed"
    safe_folder = safe_folder.lstrip(".-")
    entry_path = f"{safe_folder}/{safe_name}" if safe_folder else safe_name
    ok, _ = validate_entry_name(entry_path)
    # File systems count bytes, and `pass` needs some for the ends of its own files.
    fits = len(os.fsencode(entry_path)) <= MAX_ENTRY_NAME_LEN
    return entry_path if ok and fits else None


def _is_same_account(raw: str, content: str) -> bool:
    """True if `raw`, from the store, looks like an earlier import of `content`."""
    old, new = parse_entry(raw), parse_entry(content)
    who = [[data.get(f, "") for f in ("username", "email", "url")] for data in (old, new)]
    # Without any of these, only the same content is sure to come from the same place.
    return who[0] == who[1] if any(who[1]) else old == new


def _numbered(name: str, n: int) -> str:
    """`name` with a number at the end, short enough to be a name."""
    folder, slash, last = name.rpartition("/")
    while len(os.fsencode(f"{folder}{slash}{last}-{n}")) > MAX_ENTRY_NAME_LEN:
        last = last[:-1]
        if not last:
            raise ValueError("its name is too long for a number")
    return f"{folder}{slash}{last}-{n}"


def _exact_name(row: dict[str, str]) -> str:
    """The name that our own export gave, if it can be used as it is."""
    name = row.get("passclip", "")
    fits = all(len(os.fsencode(f"{part}.gpg")) <= 255 for part in name.split("/"))
    return name if name.strip() and fits and not _valid_target_name(name) else ""


def cmd_import(filepath: str | None = None, dry_run: bool = False, force: bool = False) -> None:
    """Import passwords from a CSV file or stdin."""
    from urllib.parse import urlsplit

    from_stdin = filepath in (None, "-")
    if from_stdin and _has_terminal():
        say("Pass a file or redirect one: passclip import <file.csv>  or  passclip < <file.csv>")
        sys.exit(2)
    store = _store_dir()
    if not dry_run:
        if not store.is_dir():
            _fail(f"There is no password store at {store}.", "Run 'passclip setup' to create one.")
        _check_recipients()
    label = "the input" if from_stdin else filepath
    rows, left_out = _read_csv(filepath)
    say(f"{'Dry run' if dry_run else 'Importing'}: {clean(label)}", "bold")

    imported = 0
    damaged = False
    failed: list[str] = []
    no_password: list[str] = []
    existing = set(get_all_entries()) if store.is_dir() else set()

    # Plan every write before making any. Two rows can end in the same file ('My Site',
    # 'my site', or through a link to a folder), and then one of them would be lost.
    # Entries that exist already are only replaced after a question.
    planned: list[tuple[str, str]] = []
    used: dict[str, str] = {}  # file -> content
    fold = _fold if _ignores_case(store) else str
    # Rows that keep their name come first, so no row with a new name can take it.
    kept: dict[str, str] = {}
    for row in rows:
        if exact := _exact_name(row):
            with contextlib.suppress(ValueError):
                file = _entry_gpg_path(exact).resolve()
                kept.setdefault(fold(str(file)), _import_content(row))
    overwrites: list[str] = []
    # Many rows can share a name, and each of them looks at the same files.
    opened = functools.cache(get_entry_raw)

    @functools.cache
    def locate(entry: str, numbered: bool) -> Path | None:
        if numbered and Path(CONFIG["pass_dir"], f"{entry}.gpg").is_symlink():
            return None
        return _entry_gpg_path(entry).resolve()

    for number, row in enumerate(rows, 1):
        exact = row.get("passclip", "")
        exact = exact if exact.strip() else ""
        name = row.get("name", "").strip()
        if not name:
            # Browsers export no names.
            with contextlib.suppress(ValueError):
                name = urlsplit(row.get("url", "").strip()).hostname or ""
        name = name or exact or f"entry {number}"
        if not row["password"].strip() and not row.get("otp", "").strip() and not exact:
            no_password.append(name)
            continue
        try:
            content = _import_content(row)
            entry_path = _exact_name(row) or _sanitize_entry_path(
                name, row.get("folder", "").strip()
            )
            if not entry_path:
                raise ValueError("its name cannot be used")
            first, n = entry_path, 1
            made_up = bool(exact) and entry_path != exact
            while True:
                file = locate(entry_path, n > 1)
                key = fold(str(file))
                own_name = n == 1 and entry_path == exact
                there = file and (used.get(key) or (None if own_name else kept.get(key)))
                if there and exact and there == content:
                    break
                if file and not there:
                    # A name that is not from the CSV must not hit another entry by accident.
                    if not (made_up and file.is_file()):
                        break
                    raw, err = opened(entry_path)
                    if raw is None:
                        why = (err or "").partition("\n")[0]
                        raise ValueError(f"'{entry_path}' may be an earlier copy. {why}")
                    if _is_same_account(raw, content):
                        break
                made_up, n = True, n + 1
                entry_path = _numbered(first, n)
            if entry_path != (exact or first):
                what = "is the same as" if there else "renamed to"
                say(f"  ! {clean(exact or name)} {what} {clean(entry_path)}", "yellow")
            if there:
                continue
        except ValueError as e:
            failed.append(name)
            say(f"  fail {clean(name)}: {clean(str(e))}", "red")
            continue
        used[key] = content
        if entry_path in existing or file.is_file():
            overwrites.append(entry_path)
        if otp := parse_entry(content).get("otp"):
            try:
                totp(otp)
            except ValueError as e:
                say(f"  ! {clean(name)}: no one-time codes. {clean(str(e))}", "yellow")
        planned.append((entry_path, content))

    if overwrites and not dry_run and not force:
        if from_stdin:
            say(
                f"{_entries(len(overwrites))} already in the store would be replaced."
                " Run 'passclip import <file>' to confirm, or pass --force."
            )
            sys.exit(2)
        _require_terminal("Pass --force to overwrite existing entries without confirming.")
        say(
            f"\n{_entries(len(overwrites))} already in the store would be replaced by the CSV:",
            "yellow",
        )
        for p in overwrites[:10]:
            say(f"  {clean(p)}", "cyan")
        if len(overwrites) > 10:
            say(f"  ... and {len(overwrites) - 10} more", "dim")
        if not confirm("Overwrite them?"):
            _cancel()
            return

    record = None
    if dry_run:
        for entry_path, _ in planned:
            out(f"  -> {clean(entry_path)}{' (exists)' if entry_path in overwrites else ''}")
        imported = len(planned)
    else:
        with _undoable("import", overwrites) if overwrites else contextlib.nullcontext() as record:
            for entry_path, content in planned:
                if entry_path in overwrites:
                    say(f"  ! {clean(entry_path)} (overwriting)", "yellow")
                before = _read_if_exists(_entry_gpg_path(entry_path))
                ok, err = _insert_entry(entry_path, content)
                if ok:
                    imported += 1
                    say(f"  ok {clean(entry_path)}", "green")
                else:
                    failed.append(entry_path)
                    after = _read_if_exists(_entry_gpg_path(entry_path))
                    damaged = damaged or before not in (None, after)
                    say(f"  fail {clean(entry_path)}: {clean(err)}", "red")

    if no_password:
        say(f"\nLeft out, because they have no password: {clean(', '.join(no_password))}", "yellow")
    if left_out:
        say(f"\nColumns that were not imported: {clean(', '.join(left_out))}", "yellow")
    label_done = "Would import" if dry_run else "Imported"
    say(f"\n{label_done} {_entries(imported)}.", "green" if imported else "yellow")
    if failed:
        problem = f"{_entries(len(failed))} could not be imported: {', '.join(failed)}"
        _error_unsaved(problem, record if damaged else None)
    elif not imported:
        _error(f"There is nothing to import in {label}.")
    if imported and not dry_run:
        if from_stdin:
            say("Compare your entries with the export, and save what is missing.")
            say("Delete the export file if you have one: it is not encrypted.")
        else:
            say("Compare your entries with the export, and save what is missing. Then delete it:")
            say(f"{clean(filepath)} is not encrypted.")


_EXPORT_COLS = ("name", "url", "email", "username", "password", "note", "totp", "vault", "passclip")


def _fstat(stream) -> os.stat_result | None:
    try:
        return os.fstat(stream.fileno())
    except (AttributeError, OSError, ValueError):
        return None


def _is_regular_file(stream) -> bool:
    st = _fstat(stream)
    return st is not None and stat.S_ISREG(st.st_mode)


def _is_in_store(target: os.stat_result, store: Path) -> bool:
    """True if the open file `target` lies inside `store` (by device and inode)."""
    for folder, _, names in os.walk(store):
        for name in names:
            with contextlib.suppress(OSError):
                if os.path.samestat(target, os.stat(os.path.join(folder, name))):
                    return True
    return False


def _export_row(entry: str, content: str) -> list[str]:
    """Turn one decrypted entry into a CSV row without dropping lines."""
    lines = _entry_lines(content.removesuffix("\n"))
    password, rest = (lines[0], lines[1:]) if lines else ("", [])
    data = parse_entry(content)
    parsed = [_field(line) for line in rest]
    used: set[int] = set()

    def take(key: str) -> str:
        val = data.get(key, "")
        if not val or "\r" in val:  # `import` refuses a line break, but keeps it in the note
            return ""
        for i in range(len(rest) - 1, -1, -1):
            if parsed[i] and parsed[i][0] == key:
                used.add(i)
                return val
        return ""

    username, email, url = take("username"), take("email"), take("url")
    # 'secret' may also be the key of some service, which has to keep its name. If it can
    # be a one-time code secret, it goes to both places, and `import` drops the copy.
    secret = data.get("secret", "")
    totp_val = ""
    if "\r" not in secret and _validate_otp_secret(secret) is None:
        totp_val = secret if secret == _extract_otp_secret(data) else ""
    if not totp_val:
        totp_val = next((v for k in ("otp", "totp", "otpauth") if (v := take(k))), "")
    if not totp_val and (found := _extract_otp_secret(data | {"secret": ""})):
        # Only from a line of its own. In another field it stays there, and is found there again.
        for i, line in enumerate(rest):
            if parsed[i] is None and line.strip() == found:
                used.add(i)
                totp_val = found
                break

    note = "\n".join(line for i, line in enumerate(rest) if i not in used)
    vault, _, name = entry.rpartition("/")
    return [name, url, email, username, password, note, totp_val, vault, entry]


def cmd_export(yes: bool = False) -> None:
    """Write every entry to stdout as a readable UTF-8 CSV."""
    import csv
    import io

    if _is_tty(sys.stdout):
        say("Refusing to write passwords to the terminal. Redirect to a file: passclip > out.csv")
        sys.exit(2)
    out_st, err_st = _fstat(sys.stdout), _fstat(sys.stderr)
    if out_st and err_st and os.path.samestat(out_st, err_st):
        say("Refusing to mix messages into the export (stdout and stderr are the same file).")
        sys.exit(2)
    is_reg = out_st is not None and stat.S_ISREG(out_st.st_mode)
    if is_reg and out_st.st_size > 0:
        _fail("Refusing to write to a file that is not empty.", "Use a new file: passclip > f.csv")
    if is_reg and _is_in_store(out_st, _store_dir()):
        _fail("Refusing to export into the password store.", "Choose a file outside it.")
    entries = get_all_entries()
    if not entries:
        _fail("No entries to export.")
    if not yes:
        if not (_has_terminal() and _is_tty(sys.stderr)):
            say("No terminal available. Pass --yes to export without confirming.")
            sys.exit(2)
        say(
            f"This will write {_entries(len(entries))} in readable form."
            " Anyone who opens the file can read your passwords.",
            "yellow",
        )
        say("For an encrypted copy, use 'passclip backup' instead.", "dim")
        if not confirm("Export readable passwords?", default=False):
            _cancel()
            if is_reg:
                say("The empty output file was left behind by the shell. You can delete it.", "dim")
            return
    if is_reg:
        fd = sys.stdout.fileno()
        try:
            os.fchmod(fd, 0o600)
            mode = os.fstat(fd).st_mode
        except OSError as e:
            _fail(f"Could not make the output file private: {e}", "Nothing was written.")
        if mode & 0o077:
            _fail("The output file is still readable by others.", "Nothing was written.")

    shown = _show_all(entries)
    rows, failed = [], []
    for entry in entries:
        text, err, rc = shown[entry]
        if rc == 127:
            _fail(err)
        if rc != 0:
            failed.append(entry)
            lines = [ln for ln in err.split("\n") if not ln.startswith("[GNUPG:]")]
            reason = lines[-1].removeprefix("gpg: ") if lines else "cannot open"
            say(f"  fail {clean(entry)}: {clean(reason)}", "red")
            continue
        name = os.fsencode(entry).decode("utf-8", "replace")
        if name != entry:
            say(f"  ! {clean(entry)}: the name is not UTF-8, so a part of it is lost.", "yellow")
        rows.append(_export_row(name, text))
    if not rows:
        _fail("No entries could be decrypted. Nothing was written.")

    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(_EXPORT_COLS)
    writer.writerows(rows)
    try:
        sys.stdout.flush()
        sys.stdout.buffer.write(buf.getvalue().encode("utf-8"))
        sys.stdout.buffer.flush()
    except OSError as e:
        _drop_stdout()
        _fail(f"Could not finish writing the export: {e}", "The export is incomplete.")

    say(f"Exported {_entries(len(rows))}.", "green" if not failed else "yellow")
    if is_reg:
        say("Delete the file when you no longer need it: it is not encrypted.")
    if failed:
        _error(f"{_entries(len(failed))} could not be exported: {', '.join(failed)}")


# ---------------------------------------------------------------------------
# Undo store (encrypted copies only)
# ---------------------------------------------------------------------------

MAX_UNDO_RECORDS = 50


def _undo_dir() -> Path:
    return CONFIG_PATH.parent / "undo"


def _entry_gpg_path(entry: str) -> Path:
    """Path of an entry's encrypted file. Raises ValueError if it cannot be one."""
    root = Path(CONFIG["pass_dir"])
    path = root / f"{entry}.gpg"
    try:
        inside = not path.is_symlink() and path.resolve().is_relative_to(root.resolve())
    except (OSError, RuntimeError) as e:  # up to Python 3.12: a long name, a link to itself
        raise ValueError(f"'{entry}' cannot be used: {getattr(e, 'strerror', None) or e}") from e
    if not inside:
        raise ValueError(f"'{entry}' is a link or outside the password store")
    return path


def _read_if_exists(path: Path) -> bytes | None:
    # Not is_file(): it also says False when the file cannot be read.
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _digest(data: bytes | None) -> str | None:
    import hashlib

    return None if data is None else hashlib.sha256(data).hexdigest()


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _create_undo_record(action: str, names: list[str], new: Iterable[str] = ()) -> Path:
    """Copy the encrypted files of `names` into a new record."""
    import secrets
    from datetime import UTC, datetime

    now = datetime.now(UTC)
    base = _undo_dir()
    base.mkdir(parents=True, exist_ok=True)
    os.chmod(base.parent, 0o700)
    os.chmod(base, 0o700)
    record = base / f"{now:%Y%m%dT%H%M%S.%fZ}-{secrets.token_hex(2)}"
    record.mkdir(mode=0o700)
    allow_missing = set(new)
    try:
        items = []
        for i, name in enumerate(names):
            data = _read_if_exists(_entry_gpg_path(name))
            if data is None and action != "undo" and name not in allow_missing:
                raise ValueError(f"'{name}' has no file in the store")
            if data is not None:
                _write_private(record / f"{i}.gpg", data)
            items.append(
                {"name": name, "file": None if data is None else f"{i}.gpg", "after_sha256": None}
            )
        meta = {"action": action, "time": f"{now:%Y-%m-%d %H:%M:%S} UTC", "entries": items}
        meta["store"] = str(_store_dir())
        _write_private(record / "meta.json", json.dumps(meta, indent=2).encode())
    except BaseException:
        shutil.rmtree(record, ignore_errors=True)
        raise
    return record


def _finish_undo_record(record: Path) -> None:
    """Note what the files look like now. Drop the record if none of them changed."""
    meta = json.loads((record / "meta.json").read_text())
    changed = False
    for item in meta["entries"]:
        before = _read_if_exists(record / item["file"]) if item["file"] else None
        item["after_sha256"] = _digest(_read_if_exists(_entry_gpg_path(item["name"])))
        changed |= _digest(before) != item["after_sha256"]
    if not changed:
        shutil.rmtree(record, ignore_errors=True)
        return
    _write_private(record / "meta.new", json.dumps(meta, indent=2).encode())
    os.replace(record / "meta.new", record / "meta.json")
    for old, _ in _list_undo_records()[MAX_UNDO_RECORDS:]:
        shutil.rmtree(old, ignore_errors=True)


@contextlib.contextmanager
def _undoable(action: str, names: list[str], new: Iterable[str] = ()):
    """Keep encrypted copies of `names` while the body changes them. Yields the record.

    Whether the record stays depends on the files, not on what the body
    reports: `pass` can fail after it has already written.
    """
    try:
        record = _create_undo_record(action, names, new)
    except (OSError, ValueError) as e:
        _error(f"Could not save an undo copy: {e}", "Nothing was changed.")
        sys.exit(1)
    try:
        yield record
    finally:
        try:
            _finish_undo_record(record)
        except (OSError, ValueError) as e:
            say(f"Warning: the undo copy is incomplete: {clean(str(e))}", "yellow")


def _error_unsaved(err: str, record: Path | None) -> None:
    """Report a change that failed. On a full disk, gpg removes the entry it was writing."""
    damaged = record is not None and record.exists()
    hint = "What was there before is damaged or gone. To bring it back: passclip undo"
    _error(err, hint if damaged else "")


def _list_undo_records() -> list[tuple[Path, dict]]:
    """Return (folder, metadata) of every record of this store, newest first."""
    records = []
    for meta in _undo_dir().glob("*/meta.json"):
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
            data = json.loads(meta.read_text())
            data |= {key: clean(data[key]) for key in ("action", "time")}
            entries = [
                (item["name"], item["file"] or "", item["after_sha256"] or "")
                for item in data["entries"]
            ]
            if data["store"] != str(_store_dir()):
                continue
            if entries and all(isinstance(value, str) for entry in entries for value in entry):
                records.append((meta.parent, data))
    return sorted(records, key=lambda r: r[0].name, reverse=True)


def cmd_undo(number: int | None = None, yes: bool = False, list_records: bool = False) -> None:
    """Restore entries from an undo record, the newest unless `number` is given."""
    records = _list_undo_records()
    if list_records:
        for i, (_, meta) in enumerate(records, 1):
            names = [clean(item["name"]) for item in meta["entries"]]
            more = f" (+{len(names) - 3} more)" if len(names) > 3 else ""
            out(f"  {i:>2}  {meta['time']}  {meta['action']:<9}  {', '.join(names[:3])}{more}")
        if not records:
            say("Nothing to undo.", "dim")
        return
    _check_recipients()
    if not records:
        _error("Nothing to undo.")
        return
    number = 1 if number is None else number
    if not 1 <= number <= len(records):
        _error(f"There is no undo record {number}.", "Run 'passclip undo --list' to see them.")
        return

    record, meta = records[number - 1]
    items = meta["entries"]
    say(f"Undo {meta['action']} from {meta['time']}:", "bold")
    for item in items:
        note = "" if item["file"] else "  (will be removed)"
        try:
            now = _digest(_read_if_exists(_entry_gpg_path(item["name"])))
        except (OSError, ValueError) as e:
            _error(str(e))
            return
        if now != item["after_sha256"]:
            note += "  (changed since; that version is saved first)"
        say(f"  {clean(item['name'])}{note}")
    if not yes and not confirm("Restore?", "Pass --yes to undo without confirming."):
        _cancel()
        return

    # Decrypt everything before changing anything.
    contents = {}
    for item in items:
        if item["file"]:
            data, err, rc = _run(["gpg", "--quiet", "--decrypt", "--", str(record / item["file"])])
            if rc != 0:
                _error(f"Could not decrypt the copy of '{clean(item['name'])}': {err}")
                return
            contents[item["name"]] = data
    with _undoable("undo", [item["name"] for item in items]):
        for item in items:
            name = item["name"]
            if name in contents:
                ok, err = _insert_entry(name, contents[name], any_size=True)
            elif _entry_gpg_path(name).exists():
                ok, err = _remove_entry(name)
            else:
                continue
            if not ok:
                _error(f"Could not restore '{clean(name)}': {err}")
                return
    shutil.rmtree(record, ignore_errors=True)
    what = f"'{clean(items[0]['name'])}'" if len(items) == 1 else f"{len(items)} entries"
    say(f"Restored {what}.", "green")


# ---------------------------------------------------------------------------
# Entry-management commands
# ---------------------------------------------------------------------------


def _edit_entry_field(raw: str, field: str, value: str) -> str:
    """Return `raw` with one field changed or added, and every other byte kept."""
    lines = raw.split("\n")
    target = field.lower()
    last = 0
    exact = alias = None
    for i, line in enumerate(lines[1:], 1):
        if not (found_field := _field(line)):
            continue
        last = i
        if found_field[0] == target:
            exact = i
        elif target == "otp" and _is_otp_field_line(line):
            alias = i
    if target == "password":
        found, new = 0, value
    else:
        found = exact if exact is not None else alias
        key = field if found is None else lines[found].partition(": ")[0]
        new = f"{key}: {value}"
    if lines[last if found is None else found].endswith("\r"):
        new += "\r"
    if found is None:
        lines.insert(last + 1, new)
    else:
        lines[found] = new
    return "\n".join(lines)


def _note_lines(raw: str) -> list[int]:
    """The numbers of the lines that hold notes. An otpauth address is not one of them."""
    found = []
    for i, line in enumerate(raw.split("\n")):
        field = _field(line)
        is_note = field[0] == "notes" if field else line.strip()
        if i and is_note and not line.startswith("otpauth://"):
            found.append(i)
    return found


def _replace_notes(raw: str, value: str) -> str:
    """Return `raw` with `value` in place of all notes, or added if there are none."""
    old = _note_lines(raw)
    if not old:
        return _edit_entry_field(raw, "notes", value)
    lines = raw.split("\n")
    # As a field, or a note such as 'PIN: 1' would turn into a field called PIN.
    new = f"notes: {value}" + ("\r" if lines[old[0]].endswith("\r") else "")
    blank = [i for i in range(old[0], old[-1]) if not lines[i].strip()]
    gone = {*old, *blank} - {old[0]}
    return "\n".join(new if i == old[0] else x for i, x in enumerate(lines) if i not in gone)


def _edit_with_editor(entry: str) -> None:
    before = _digest(_read_if_exists(_entry_gpg_path(entry)))
    with _undoable("edit", [entry]) as record:
        _, err, rc = run_command(["pass", "edit", entry], interactive=True)
    if rc != 0:
        _error_unsaved(err or f"The edit of '{clean(entry)}' failed.", record)
    elif _digest(_read_if_exists(_entry_gpg_path(entry))) == before:
        _error(f"'{clean(entry)}' was not changed.")
    else:
        say(f"Saved '{clean(entry)}'.", "green")


def _edit_field(entry: str, field: str, action: str = "edit") -> None:
    """Prompt for a new field value (or generate a password on Enter) and save it."""
    raw, error = get_entry_raw(entry)
    if raw is None:
        _error(error or "")
        return
    kind = field.lower()
    is_otp = kind in ("otp", "totp", "otpauth")
    notes = len(_note_lines(raw)) if kind == "notes" else 0
    if notes > 1 and not confirm(
        f"Replace the {notes} lines of notes in '{clean(entry)}' with one?"
    ):
        _cancel()
        return
    prompt = f"New {clean(field)} for {clean(entry)}"
    if kind == "password":
        prompt += " (Enter to generate)"
    value = ask(
        prompt,
        secret=is_otp or kind == "password",
        default="",
        check=_check_otp_input if is_otp else None,
    )
    generated = kind == "password" and not value
    if generated:
        value = generate_password(CONFIG["default_password_length"])  # credactor:ignore
    elif kind != "password":
        value = value.strip()
    if not value:
        _cancel()
        return

    if kind == "notes":
        content = _replace_notes(raw, value)
        before, after = (_extract_otp_secret(parse_entry(text)) for text in (raw, content))
        if before != after:
            _error(
                f"This would change the one-time code of '{clean(entry)}'. Nothing was changed.",
                f"To edit the whole entry: passclip edit --editor {clean(shlex.quote(entry))}",
            )
            return
    else:
        content = _edit_entry_field(raw, field, value)
    with _undoable(action, [entry]) as record:
        ok, err = _insert_entry(entry, content)
    if not ok:
        _error_unsaved(err, record)
    elif generated:
        _copy_changed_password(entry, value)
    else:
        say(f"Updated {clean(field)} for '{clean(entry)}'.", "green")


def cmd_edit(words: list[str], field: str | None = None, editor: bool = False) -> None:
    """Edit one field of an entry or open it in $EDITOR via `pass edit`."""
    _require_terminal("Editing an entry requires a terminal.")
    _check_recipients()
    if field is not None and not _FIELD_KEY_RE.match(field):
        _error(
            f"Invalid field name '{clean(field)}'.",
            "Use letters, digits, '.', '_' or '-', starting with a letter or digit.",
        )
        return
    entry, _ = _resolve_entry(words, "Pass an entry name: passclip edit <words>.", write=True)
    if not entry:
        return

    if not editor and field is None:
        say(f"Edit {clean(entry)}:", "bold")
        say("  p password   u username   l url   o otp   e editor   Enter cancel", "dim")
        key = read_key("puloe")
        if key == "\r":
            _cancel()
            return
        editor = key == "e"
        field = {"p": "password", "u": "username", "l": "url", "o": "otp"}.get(key)
    if editor or field is None:
        _edit_with_editor(entry)
        return
    _edit_field(entry, field)


def _has_symlink(store: Path, rel: str) -> bool:
    """True if `rel`, any parent inside `store`, or `rel.gpg` is a symlink."""
    cur = store
    for part in rel.split("/"):
        cur = cur / part
        if os.path.islink(cur):
            return True
    return os.path.islink(f"{cur}.gpg")


def _nearest_gpg_id(store: Path, name: str) -> Path | None:
    """Return the resolved `.gpg-id` governing `name`, walking up to `store`."""
    folder = (store / name).parent
    while True:
        if os.path.isfile(candidate := folder / ".gpg-id"):
            return candidate.resolve()
        if folder == store or folder == folder.parent:
            return None
        folder = folder.parent


def _valid_target_name(name: str) -> str | None:
    ok, err = validate_entry_name(name)
    if not ok:
        return err
    if name.startswith(".") or any(
        p in ("", ".", "..") or p.lower() in _NOT_ENTRIES for p in name.split("/")
    ):
        return f"'{name}' cannot be used as a target name."
    return None


def _is_other_spelling(store: Path, old: str, new: str) -> bool:
    """True if the names differ only in case, and the file system takes them for one file."""
    if old == new or _fold(old) != _fold(new) or not _ignores_case(store):
        return False
    with contextlib.suppress(OSError):
        return os.path.samefile(store / old, store / new)
    return False


def cmd_move_or_copy(
    old: str, new: str, copy_mode: bool = False, force: bool = False, recursive: bool = False
) -> None:
    """Rename/move (`mv`) or copy (`cp`) an entry or folder with undo."""
    _check_recipients()
    store = _store_dir()
    recipients = _recipients(store)
    verb, action = ("cp", "copy") if copy_mode else ("mv", "move")
    pass_hint = f"Use: pass {verb} {shlex.quote(old)} {shlex.quote(new)}"
    old_slash, old_clean = old.endswith("/"), old.rstrip("/")
    new_slash, new_clean = new.endswith("/"), new.rstrip("/")

    # The old name only has to exist: `pass` allows more in a name, such as 'bank (old)'.
    if err := _valid_target_name(new_clean):
        _fail(err)

    entries = get_all_entries()
    if not old_slash and old_clean in entries:
        src_is_folder, folder_entries = False, []
    elif os.path.isdir(store / old_clean):
        src_is_folder = True
        if copy_mode and not recursive:
            _fail(
                f"'{old_clean}' is a folder.",
                f"Pass -r to copy it: passclip cp -r {shlex.quote(old)} {shlex.quote(new)}",
            )
        prefix = f"{old_clean}/"
        own_ids = [
            p
            for p in recipients
            if p == f"{old_clean}/.gpg-id" or (p.startswith(prefix) and p.endswith("/.gpg-id"))
        ]
        if own_ids:
            _fail(f"'{old_clean}' has its own .gpg-id ({', '.join(own_ids)}).", pass_hint)
        folder_entries = [e for e in entries if e.startswith(prefix)]
        if not folder_entries:
            _fail(f"No entries under '{prefix}'.")
    else:
        _report_missing_entry(old_clean, entries)
        return

    if src_is_folder and _is_other_spelling(store, old_clean, new_clean):
        _fail(
            f"'{old_clean}' and '{new_clean}' are the same folder on this disk.",
            "Rename the folder in two steps, with another name in between.",
        )
    into = new_slash or os.path.isdir(store / new_clean)
    same = _is_other_spelling(store, f"{old_clean}.gpg", f"{new_clean}.gpg")
    if same and into and not (src_is_folder or new_slash):
        _fail(f"'{old_clean}' is also a folder, so the entry cannot become '{new_clean}'.")
    dest_base = f"{new_clean}/{old_clean.rsplit('/', 1)[-1]}" if into else new_clean
    folder, slash, last = dest_base.rpartition("/")
    dest_base = f"{_as_on_disk(store, folder)}{slash}{last}"
    if dest_base == old_clean:
        _fail(f"Cannot {action} '{old_clean}' onto itself.")
    if src_is_folder and dest_base.startswith(f"{old_clean}/"):
        _fail(f"Cannot {action} folder '{old_clean}' into itself.")
    if src_is_folder and os.path.isdir(store / dest_base):
        _fail(f"Folder '{dest_base}' already exists.")

    pairs = (
        [(e, f"{dest_base}/{e[len(old_clean) + 1 :]}") for e in folder_entries]
        if src_is_folder
        else [(old_clean, dest_base)]
    )
    respelled = dest_base not in entries and _is_other_spelling(
        store, f"{old_clean}.gpg", f"{dest_base}.gpg"
    )
    if respelled:
        if copy_mode:
            _fail(f"Cannot copy '{old_clean}' onto itself.")
        # In one step, git would not notice the new name.
        between = f"{folder}{slash}renaming-{os.getpid()}"
        pairs = [(old_clean, between), (between, dest_base)]
    elif not src_is_folder:
        dest_base = _entry_on_disk(dest_base)
        pairs = [(old_clean, dest_base)]
    existing: list[str] = []
    for src, dst in pairs:
        if _has_symlink(store, dst):
            _fail(f"'{dst}' is a link.")
        try:
            _entry_gpg_path(dst)
        except ValueError as e:
            _fail(f"{e}.")
        if os.path.isdir(store / dst):
            _fail(f"'{dst}' is a folder.")
        if _nearest_gpg_id(store, src) != _nearest_gpg_id(store, dst):
            _fail(f"'{src}' and '{dst}' use different keys.", pass_hint)
        if not respelled and (dst in entries or os.path.isfile(store / f"{dst}.gpg")):
            existing.append(dst)

    # `pass` moves the file first, and only then finds that it cannot go on.
    for gpg_id in {_nearest_gpg_id(store, name) for pair in pairs for name in pair} - {None}:
        if why := _signature_fault(gpg_id):
            _fail(
                f"The signature of {gpg_id} cannot be confirmed: {why}",
                "Nothing was changed. 'passclip setup --check' says what to do.",
            )

    if existing and not force:
        _require_terminal("Pass -f to replace existing entries without confirming.")
        if len(existing) > 1:
            for name in existing:
                say(f"  {clean(name)}", "cyan")
            question = f"Replace {len(existing)} existing entries?"
        else:
            question = f"'{clean(existing[0])}' already exists. Replace?"
        if not confirm(question):
            _cancel()
            return

    undo_names = (
        [d for _, d in pairs]
        if copy_mode
        else list(dict.fromkeys([s for s, _ in pairs] + [d for _, d in pairs]))
    )
    new_names = [d for _, d in pairs if d not in existing]
    unmoved = ""
    with _undoable(verb, undo_names, new=new_names) as record:
        for i, (src, dst) in enumerate(pairs):
            _, err, rc = _run(["pass", verb, "-f", "--", src, dst])
            dst_ok = os.path.isfile(store / f"{dst}.gpg")
            src_gone = copy_mode or not os.path.lexists(store / f"{src}.gpg")
            if rc != 0 or not dst_ok or not src_gone:
                msg = f"Could not {action} '{src}' to '{dst}'" + (f": {err}" if err else "")
                if i > 0:
                    _fail(msg, "Earlier entries already changed. Run 'passclip undo' to take back.")
                unmoved = msg
                break
    if unmoved:
        _error_unsaved(unmoved, record)  # after the record is gone, if nothing has changed
        return

    if not copy_mode and src_is_folder and os.path.isdir(store / old_clean):
        left = sorted(
            str(Path(folder, name).relative_to(store))
            for folder, dirs, files in os.walk(store / old_clean)
            for name in [*files, *(d for d in dirs if os.path.islink(Path(folder, d)))]
        )
        if left:
            say(f"'{clean(old_clean)}' stayed; left behind: {clean(', '.join(left))}", "yellow")

    done = "Copied" if copy_mode else "Moved"
    if src_is_folder:
        say(
            f"{done} {_entries(len(pairs))} from '{clean(old_clean)}/' to '{clean(dest_base)}/'.",
            "green",
        )
    else:
        say(f"{done} '{clean(old_clean)}' to '{clean(dest_base)}'.", "green")
    if respelled:
        back = shlex.join(["passclip", "mv", dest_base, old_clean])
        say(f"'passclip undo' does not cover this. To go back: {clean(back)}", "dim")


def cmd_rm(words: list[str], force: bool = False, recursive: bool = False) -> None:
    """Delete an entry, or every entry in a folder with -r."""
    query = " ".join(words)
    if query.endswith("/") and not recursive:
        say(
            f"'{clean(query)}' is a folder. "
            f"Pass -r to delete it: passclip rm -r {clean(shlex.quote(query))}"
        )
        sys.exit(2)
    if (force or recursive) and not query.rstrip("/"):
        say("Pass the exact name of an entry or folder.")
        sys.exit(2)
    if not force:
        _require_terminal("Pass -f to delete without confirming.")
    # Deleting needs no key, but `pass` runs git in the store. This stops if a file there
    # could make git run commands.
    _recipients(_store_dir())

    is_folder = False
    if recursive:
        entries = get_all_entries()
        base = query.rstrip("/")
        if not query.endswith("/") and base in entries:
            targets, what = [base], f"'{clean(base)}'"
        else:
            prefix = f"{base}/"
            targets = [e for e in entries if e.startswith(prefix)]
            if not targets:
                _error(f"No entries under '{clean(prefix)}'.", "Run 'passclip ls' to list entries.")
                return
            is_folder = True
            what = f"{_entries(len(targets))} under '{clean(prefix)}'"
    elif force:
        entries = get_all_entries()
        if query not in entries:
            _report_missing_entry(query, entries)
            return
        targets, what = [query], f"'{clean(query)}'"
    else:
        entry, _ = _resolve_entry(words, "Pass an entry name: passclip rm <words>.", write=True)
        if not entry:
            return
        targets, what = [entry], f"'{clean(entry)}'"

    if not force:
        if is_folder:
            for t in targets:
                say(f"  {clean(t)}", "cyan")
        if not confirm(f"Delete {what}?"):
            _cancel()
            return

    with _undoable("rm", targets):
        # One by one, not `pass rm -r`: that also takes what is not listed, such
        # as a folder's own .gpg-id, and picks an entry of the same name first.
        for t in targets:
            ok, err = _remove_entry(t)
            if not ok:
                _error(f"Could not delete '{clean(t)}': {err}")
                return
    say(f"Deleted {what}. Run 'passclip undo' to restore.", "green")


def cmd_ls(words: list[str] | None = None) -> None:
    """List matching entries from the store, one per line."""
    terms = [w.lower() for w in (words or []) if w]
    entries = get_all_entries()
    matches = [
        e
        for e in entries
        if all(e.lower().startswith(t) if t.endswith("/") else t in e.lower() for t in terms)
    ]
    if not matches:
        if terms:
            _error(f"No entries matching '{' '.join(words or [])}'.")
        else:
            _error("No entries found.")
        return
    for entry in matches:
        out(clean(entry))


def cmd_config(key: str | None, value: str | None) -> None:
    """View all config, view one key, or set a key."""
    if not key:
        cmd_config_show()
    elif not value:
        # Not `is None`: an empty value must not be saved, so `config <key> ""` only reads.
        val = CONFIG.get(key)
        if val is None:
            _error(f"Unknown key: {clean(key)}")
        else:
            out(f"{clean(key)} = {clean(str(val))}")
    else:
        cmd_config_set(key, value)


# ---------------------------------------------------------------------------
# Copying by part of a name
# ---------------------------------------------------------------------------


def _post_copy_menu(entry: str, data: dict[str, str], initial: str) -> None:
    """Offer follow-up keys for the same entry until Enter, without re-decrypting."""
    if not (_has_terminal() and _is_tty(sys.stderr)):
        return
    last = initial
    shown = initial == "show"
    revealed = False
    has_user = bool(data.get("username") or data.get("email"))
    has_otp = bool(_extract_otp_secret(data))

    while True:
        parts: list[str] = []
        if data.get("password") and last != "password":
            parts.append("p password")
        if has_user and last != "username":
            parts.append("u username")
        if has_otp:
            parts.append("o OTP")
        if not shown:
            parts.append("s details")
        elif not revealed:
            parts.append("r reveal")
        say("  " + "   ".join([*parts, "Enter done"]), "dim")

        key = read_key("".join(part[0] for part in parts))
        if key == "\r":
            return
        if key == "p":
            if copy(data["password"], label=f"{clean(entry)}: password"):
                last = "password"
        elif key == "u":
            val = data.get("username") or data.get("email", "")
            if copy(val, label=f"{clean(entry)}: username"):
                last = "username"
        elif key == "o":
            if _copy_otp(entry, data):
                last = "otp"
        elif key == "s":
            _print_entry(entry, data, mask_password=True, write=say)
            shown = True
        elif key == "r":
            say(f"  Password:  {clean(data['password'])}")  # credactor:ignore
            revealed = True


def _quick_copy_entry(entry: str, mode: str = "password") -> None:
    """Read an entry once, perform the initial action, then offer follow-up keys."""
    content, error = get_entry_raw(entry)
    if error or content is None:
        _error(error or f"Entry '{clean(entry)}' not found.")
        return

    data = parse_entry(content)
    if mode == "password":
        if copy(data["password"], label=f"{clean(entry)}: password"):
            _post_copy_menu(entry, data, initial="password")
    elif mode == "username":
        val = data.get("username") or data.get("email", "")
        if not val:
            _error(f"No username or email found in '{clean(entry)}'.")
            return
        if copy(val, label=f"{clean(entry)}: username"):
            _post_copy_menu(entry, data, initial="username")
    elif mode == "otp":
        if _copy_otp(entry, data):
            _post_copy_menu(entry, data, initial="otp")
    elif mode == "show":
        _print_entry(entry, data, mask_password=True, write=out)
        _post_copy_menu(entry, data, initial="show")


def smart_copy(
    args: list[str], hint: str = "Usage: passclip <words> [-u|-o|-s], or passclip help."
) -> None:
    """`passclip <words> [-u|-o|-s]`: find an entry, then copy from it or show it."""
    words: list[str] = []
    mode = "password"

    for a in args:
        if a in ("-u", "--user"):
            mode = "username"
        elif a in ("-o", "--otp"):
            mode = "otp"
        elif a in ("-s", "--show"):
            mode = "show"
        elif a.startswith("-"):
            say(f"Unknown flag: {clean(a)}\nUsage: passclip <words> [-u|-o|-s]")
            sys.exit(2)
        else:
            words.append(a)

    entry, _ = _resolve_entry(words, hint)
    if not entry:
        return

    _quick_copy_entry(entry, mode)


# ---------------------------------------------------------------------------
# Config commands
# ---------------------------------------------------------------------------


def cmd_config_show() -> None:
    """Display all current config values."""
    descriptions = {
        "clip_timeout": "Seconds before clipboard is cleared",
        "default_password_length": "Default length for generated passwords",
        "pass_dir": "Path to your password store",
    }
    key_w = max(len(k) for k in CONFIG)
    val_w = max(len(clean(str(v))) for v in CONFIG.values())
    out("Passclip Config")
    for key, val in CONFIG.items():
        val_s = clean(str(val))
        desc = descriptions.get(key, "")
        out(f"  {clean(key):<{key_w}}  {val_s:<{val_w}}  {desc}".rstrip())
    out(f"Config file: {clean(str(CONFIG_PATH))}")


def cmd_config_set(key: str, value: str) -> None:
    """Set a config key to a new value, with type coercion and validation."""
    if key not in DEFAULT_CONFIG:
        _error(f"Unknown key: {clean(key)}", f"Valid keys: {', '.join(DEFAULT_CONFIG)}")
        return
    original_type = type(DEFAULT_CONFIG[key])
    try:
        typed_value = int(value) if original_type is int else value
    except ValueError:
        _error(f"Expected {original_type.__name__} for '{clean(key)}'.")
        return
    bounds_err = _config_value_error(key, typed_value)
    if bounds_err:
        _error(bounds_err)
        return
    if key == "pass_dir":
        p = Path(typed_value).expanduser().resolve()
        if not p.exists():
            _require_terminal("Create the directory first, or run in a terminal to confirm.")
            say(f"Warning: '{clean(str(p))}' does not exist.", "yellow")
            if not confirm("Set anyway?"):
                _cancel()
                return
        typed_value = str(p)
    CONFIG[key] = typed_value
    # Only what was set: a saved default would hide $PASSWORD_STORE_DIR from then on.
    try:
        stored = json.loads(CONFIG_PATH.read_text())
        stored = {name: stored[name] for name in DEFAULT_CONFIG if name in stored}
    except (OSError, ValueError, TypeError):
        stored = {}
    save_config(stored | {key: typed_value})
    say(f"Set {clean(key)} = {clean(str(typed_value))}", "green")


# ---------------------------------------------------------------------------
# Accepted keys
#
# A .gpg-id that arrives through git sync decides who can read what is saved
# next. The keys the user accepted are kept outside the synced folder.
# ---------------------------------------------------------------------------


def _store_dir() -> Path:
    return Path(CONFIG["pass_dir"]).resolve()


def _state_path() -> Path:
    return CONFIG_PATH.parent / "state.json"


def _load_state() -> dict[str, dict]:
    """What is remembered about each store, by its resolved path."""

    path = _state_path()
    try:
        raw = _read_if_exists(path)
        if raw is None:
            return {}
        stores = json.loads(raw)["stores"]
        for known in stores.values():
            for names in known.get("recipients", {}).values():
                sorted(set(names))
            if "backup" in known:
                Path(known["backup"]["folder"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        _fail(
            f"{path} is damaged or cannot be read ({type(e).__name__}).",
            "It holds the keys you accepted. Check every .gpg-id in your store, then remove it"
            f" to accept them as they are: rm {shlex.quote(str(path))}",
        )
    return stores


def _remember(store: Path, what: str, value: dict) -> None:
    """Save one fact about `store` in the state file."""
    stores = _load_state()
    stores.setdefault(str(store), {})[what] = value
    _save_json(_state_path(), {"stores": stores})


def _raise(error: OSError) -> None:
    raise error


def _refuse_repositories(files: Iterable[str], hint: str) -> None:
    """Stop if a file could make git take a folder of the store for a repository.

    Git does that for any folder with HEAD, objects and refs, and then runs commands
    that the config file in it names. Whoever can push to the store can add these files.
    """
    if found := [file for file in files if file.rpartition("/")[2].lower() == "head"]:
        _fail(f"This file can make git run commands from the store: {', '.join(found)}", hint)


def _recipients(store: Path) -> dict[str, list[str]]:
    """The key names in every `.gpg-id` of the store, by the path of the file.

    `pass` also uses the .gpg-id behind a link to a folder, so links are listed too.
    """
    found = {}
    files: list[str] = []
    try:
        for folder, subfolders, names in os.walk(store, onerror=_raise) if store.is_dir() else ():
            if ".git" in subfolders:
                subfolders.remove(".git")
            links = [path for name in subfolders if (path := Path(folder, name)).is_symlink()]
            files += [os.path.join(folder, name) for name in names] + [str(x) for x in links]
            for link in links:
                found[str(link.relative_to(store))] = [f"link to {link.resolve()}"]
            for place in (Path(folder), *links):
                if (file := place / ".gpg-id").is_file():
                    found[str(file.relative_to(store))] = sorted(set(_store_key_names(place)))
    except OSError as e:
        too_long = e.errno == errno.ENAMETOOLONG
        hint = "Give it a shorter path." if too_long else "Check the permissions of the store."
        _fail(f"Cannot read which keys the store uses: {e}", hint)
    _refuse_repositories(files, "If you did not put it there, someone else can change your store.")
    return found


def _accepted_recipients(store: Path) -> dict[str, list[str]] | None:
    return _load_state().get(str(store), {}).get("recipients")


def _recipient_changes(known: dict[str, list[str]], now: dict[str, list[str]]) -> list[str]:
    """One line for each `.gpg-id` or link that is not as it was accepted."""
    changes = []
    for file in sorted(known.keys() | now.keys()):
        if known.get(file) == now.get(file):
            continue
        # ascii() shows a space that is not one, which can make two names look the same.
        before, after = (
            {name if name.isprintable() else ascii(name) for name in side.get(file, [])}
            for side in (known, now)
        )
        what = [f"added {name}" for name in sorted(after - before)]
        what += [f"removed {name}" for name in sorted(before - after)]
        note = " (new)" if file not in known else " (deleted)" if file not in now else ""
        changes.append(clean(f"{file}{note}: {', '.join(what) or 'names no key'}"))
    return changes


def _foreign_keys(recipients: dict[str, list[str]]) -> list[str]:
    """One line for each `.gpg-id` with names that also or only mean keys of others."""
    # The rest are links to folders. The files behind them are listed too.
    files = {file: names for file, names in recipients.items() if Path(file).name == ".gpg-id"}
    if not files:
        return []
    _, err, rc = _run(["gpg", "-K", "--with-colons", "--"])
    if rc != 0:
        _fail(f"gpg cannot list your keys: {err}")
    own = {key["fpr"] for key in _gpg_keys("-K") if key["secret"] - {"#"}}

    def is_foreign(name: str) -> bool:
        # An address or a group can stand for several keys.
        others = [k for k in _gpg_keys("-k", name) if k["usable"] and k["fpr"] not in own]
        return bool(others) or not _own_keys([name])

    foreign = {name for name in {n for names in files.values() for n in names} if is_foreign(name)}
    return [
        clean(f"{file}: {', '.join(name for name in names if name in foreign)}")
        for file, names in sorted(files.items())
        if foreign & set(names)
    ]


def _warn_of_foreign_keys(recipients: dict[str, list[str]]) -> None:
    if foreign := _foreign_keys(recipients):
        say("What you save can also be read with keys that are not yours:", "yellow")
        for line in foreign:
            say(f"  {line}")
        say("Passclip remembers these keys and stops if they change.", "dim")


def _check_recipients() -> None:
    """Stop before anything is encrypted to keys the user has not accepted."""
    store = _store_dir()
    known, now = _accepted_recipients(store), _recipients(store)
    if known is None:
        _warn_of_foreign_keys(now)
        if now:
            _remember(store, "recipients", now)
    elif changes := _recipient_changes(known, now):
        _fail(
            "The keys this store encrypts to have changed:\n  " + "\n  ".join(changes),
            "If you made this change, accept it with 'passclip setup'. Reading still works.",
        )


# ---------------------------------------------------------------------------
# Setup and diagnostics
# ---------------------------------------------------------------------------


def _ok(msg: str) -> None:
    say(f"ok  {clean(msg)}", "green")


def _note(msg: str) -> None:
    say(f"--  {clean(msg)}", "dim")


def _fault(msg: str, hint: str) -> None:
    """Report something that needs fixing. Makes main() exit 1."""
    global _ERROR_SEEN
    _ERROR_SEEN = True
    for mark, text, style in (("!!", msg, "red"), ("  ", hint, "dim")):
        text = text.replace("\n", "; ")
        say(f"{mark}  {clean(text)}", style)


def _gpg_keys(kind: str, *names: str) -> list[dict]:
    """List secret (-K) or public (-k) keys: all, or those gpg would take for `names`."""
    return _parse_keys(_run(["gpg", kind, "--with-colons", "--", *names])[0])


def _parse_keys(listing: bytes) -> list[dict]:
    keys: list[dict] = []
    for line in listing.decode("utf-8", "replace").split("\n"):
        f = line.split(":")
        if f[0] in ("sec", "pub"):
            usable = f[1] not in tuple("erdin") and "E" in f[11] and "D" not in f[11]
            keys.append({"usable": usable, "trusted": f[1] in ("f", "u"), "expired": f[1] == "e"})
            keys[-1] |= {"fpr": "", "name": "", "expired_subkeys": [], "secret": set()}
        elif f[0] in ("ssb", "sub"):
            subkey_expired = f[1] == "e" and "e" in f[11]
        elif f[0] == "fpr" and not keys[-1]["fpr"]:
            keys[-1]["fpr"] = keys[-1]["name"] = f[9]
        elif f[0] == "fpr" and subkey_expired:
            keys[-1]["expired"] = True
            keys[-1]["expired_subkeys"].append(f[9])
        elif f[0] == "uid" and f[1] != "r" and keys[-1]["name"] == keys[-1]["fpr"]:
            keys[-1]["name"] = re.sub(r"\\x([0-9a-f]{2})", lambda m: chr(int(m[1], 16)), f[9])
        if f[0] in ("sec", "ssb") and "e" in f[11]:
            # Where the half that decrypts is: "+" here, "#" nowhere, else a card's number.
            keys[-1]["secret"].add(f[14])
    return keys


def _trust(fpr: str) -> str:
    """Mark a key as the user's own. Returns why it failed."""
    # Not --quick-set-ownertrust: gpg has that since 2.4.6 only.
    _, err, rc = _run(["gpg", "--import-ownertrust"], f"{fpr}:6:\n".encode())
    return err if rc != 0 else ""


def _key_names(gpg_id: bytes) -> list[str]:
    """Key names in the content of a `.gpg-id`, read the way `pass` reads them."""
    lines = gpg_id.decode("utf-8", "replace").split("\n")
    # Not strip(): what else Python takes for a space is part of the name for gpg.
    return [name for line in lines if (name := line.strip(" \t").partition("#")[0])]


def _store_key_names(store: Path) -> list[str]:
    return _key_names((store / ".gpg-id").read_bytes())


def _choose_key() -> dict | None:
    """Pick one of the user's usable keys, or create the first one."""
    keys = [k for k in _gpg_keys("-K") if k["usable"]]
    if len(keys) == 1:
        if confirm(f"Use key {clean(keys[0]['name'])}?", default=True):
            return keys[0]
        _cancel()
        return None
    if keys:
        for i, key in enumerate(keys, 1):
            say(f"  {i}  {clean(key['name'])}  {key['fpr'][-16:]}")
        while answer := ask("Number").strip():
            if answer.isdecimal() and 1 <= int(answer) <= len(keys):
                return keys[int(answer) - 1]
            say(f"Enter a number from 1 to {len(keys)}.")
        _cancel()
        return None

    say("You have no GPG key yet. Name and email label the new one; nothing is sent.")

    def check_name(v: str) -> str | None:
        if not v.strip() or any(c in v for c in "<>"):
            return "That name cannot be used. Enter a name without '<' or '>'."
        return None

    def check_email(v: str) -> str | None:
        if not re.fullmatch(r"[^\s<>@]+@[^\s<>@]+", v.strip()):
            return "That is not an email address. Enter one like you@example.com."
        return None

    name = ask("Name", check=check_name).strip()
    email = ask("Email", check=check_email).strip()
    uid = f"{name} <{email}>"
    gen = ["gpg", "--quick-gen-key", "--", uid, "future-default", "default", "never"]
    while True:
        _run(gen, None, True)
        keys = [k for k in _gpg_keys("-K") if k["usable"]]
        if keys:
            return keys[0]
        say("No key was created.", "yellow")
        if not confirm("Try again?", default=True):
            _fault(
                "No key was created.",
                "See what gpg said above, then run 'passclip setup' again.",
            )
            return None


def _setup_store(store: Path, fix: bool) -> bool:
    """Make sure a store exists. Returns whether there is one to work with."""
    if (store / ".gpg-id").is_file():
        _ok(f"Store: {store}")
        return True
    if any(store.rglob("*.gpg")):
        # `pass init` would encrypt all of them again.
        _fault(
            f"{store} has entries but no .gpg-id, the file that names their key.",
            "Bring that file back from git or a backup. Do not run 'pass init'.",
        )
        return False
    if not fix:
        _fault(f"There is no password store at {store}.", "Run 'passclip setup' to create one.")
        return False
    key = _choose_key()
    if key is None:
        return False
    err = _run(["pass", "init", key["fpr"]])[1]
    if not (store / ".gpg-id").is_file():
        _fault("The store could not be created.", err)
        return False
    _ok(f"Store created: {store}")
    return True


def _setup_recipients(store: Path, fix: bool, created: bool) -> bool:
    """Record the keys of the store, or show what changed. Returns whether they are accepted."""
    known, now = _accepted_recipients(store), _recipients(store)
    if created:
        # Only this file is ours. Others may have been waiting in the folder.
        known = {".gpg-id": now[".gpg-id"]}
    changes = _recipient_changes(known, now) if known is not None else []
    if changes and not fix:
        fault = f"The keys in .gpg-id changed. {'; '.join(changes)}"
        _fault(fault, "If you made this change, accept it with 'passclip setup'.")
        return False
    foreign = _foreign_keys(now) if known is None else []
    if fix and (changes or foreign):
        what = "to have changed" if changes else "to are not all yours"
        say(f"The keys this store encrypts {what}:", "yellow")
        for line in changes or foreign:
            say(f"  {line}")
        if not confirm("Accept these keys?"):
            _fault("Nothing is saved until the keys are accepted.", "Correct .gpg-id first.")
            return False
    if fix and (changes or created or known is None):
        _remember(store, "recipients", now)
        _ok("Keys: recorded. Passclip stops if they change.")
    elif known is None:
        others = f" Not yours: {'; '.join(foreign)}" if foreign else ""
        _note(f"Keys: not recorded yet. The next change to the store does that.{others}")
    else:
        _ok("Keys: the ones you accepted.")
    return True


def _git(store: Path, *args: str, env: dict[str, str] | None = None) -> tuple[bytes, str, int]:
    # The flag stops `git status` from rewriting the index as a side effect.
    return _run(["git", "--no-optional-locks", "-C", str(store), *args], env=env)


def _setup_git(store: Path, fix: bool) -> None:
    """Make sure that changes to the store really end up in its history."""
    git = functools.partial(_git, store)

    new = git("rev-parse", "--is-inside-work-tree")[0].strip() != b"true"
    if new and not (fix and confirm("Keep a history of changes with git?", default=True)):
        _note("History: off. 'passclip setup' can turn it on.")
        return
    if new:
        git("init")

    # Without a name and email git refuses every commit, and `pass` still exits 0.
    if git("var", "GIT_COMMITTER_IDENT")[2] != 0:
        if not fix:
            _fault("Git has no name and email, so no change is recorded.", "Run 'passclip setup'.")
            return
        owners = _gpg_keys("-K", *_store_key_names(store)) or _gpg_keys("-K")
        name, _, email = (owners[0]["name"] if owners else "").partition(" <")
        git("config", "user.name", name or "passclip")
        git("config", "user.email", email.rstrip(">") or "passclip@localhost")
        say(f"    Changes will be recorded as {clean(name or 'passclip')}, in this store only.")

    entries = "*.gpg*"
    if new:
        _run(["pass", "git", "init"])
    elif git("status", "--porcelain", "--", entries)[0]:
        if not fix:
            _fault("Some changes are not in the history.", "Run 'passclip setup' to add them.")
            return
        git("add", "-A", "--", entries)
        git("commit", "-m", "Add changes that were not recorded.", "--", entries)
    left, err, rc = git("status", "--porcelain", "--", entries)
    if left or rc != 0:
        _fault("Git did not record the changes.", err or f"Try: git -C {store} commit")
        return
    _ok("History: on.")

    if remotes := git("remote")[0].decode("utf-8", "replace").split():
        _ok(f"Remote: {', '.join(remotes)}")
        return
    address = (
        ask(
            "Remote address (Enter to skip)",
            default="",
            check=lambda a: (
                "A remote address cannot start with '-'. Enter another, or press Enter to skip."
                if a.strip().startswith("-")
                else None
            ),
        ).strip()
        if fix
        else ""
    )
    if not address:
        _note("Remote: none, so the history exists only on this machine.")
        return
    err = git("remote", "add", "origin", address)[1]
    if git("remote")[0].strip() == b"origin":
        _ok("Remote added. 'passclip sync' sends the store there.")
    else:
        _fault("The remote could not be added.", err)


def _signature_fault(gpg_id: Path) -> str:
    """Why `pass` would refuse to save with this `.gpg-id`, or nothing."""
    signers = os.environ.get("PASSWORD_STORE_SIGNING_KEY", "").split()
    if not signers or os.environ.get("PASSWORD_STORE_KEY"):  # as `pass` does it
        return ""
    verify = ["gpg", "--batch", "--verify", "--status-fd=1", "--"]
    status, err, _ = _run([*verify, f"{gpg_id}.sig", str(gpg_id)])
    # The key that signed, and the primary key that it belongs to.
    found = re.findall(rb"^\[GNUPG:\] VALIDSIG (\w+) .* (\w+)$", status, re.M)
    if {key.decode() for keys in found for key in keys} & set(signers):
        return ""
    return err.rpartition("\n")[2] or "no signature"


def _signature_hint(folder: str, names: list[str]) -> str:
    where = ["-p", folder] if folder else []
    again = shlex.join(["pass", "init", *where, *names])
    return f"Import the public key that signed it. If you changed the file yourself: {again}"


def _check_signatures(store: Path) -> None:
    for file, names in _recipients(store).items():
        folder = file.rpartition("/")[0]
        if Path(file).name == ".gpg-id" and (why := _signature_fault(store / file)):
            _fault(
                f"The signature of {file} cannot be confirmed, so nothing can be saved"
                f"{f' in {folder}/' if folder else ''}: {why}",
                _signature_hint(folder, names),
            )


def _check_encryption(store: Path, fix: bool, trust: bool = True) -> None:
    """Encrypt to the store's keys and decrypt again, in memory only."""
    names = _store_key_names(store)
    if not names:
        _fault(f"{store / '.gpg-id'} names no key.", "Put your key's fingerprint in it.")
        return
    value = os.urandom(32)
    recipients = [arg for name in names for arg in ("-r", name)]
    secret, err, rc = _run(["gpg", "--batch", "--encrypt", *recipients], value)
    if rc == 0:
        while True:
            plain, err, _ = _run(["gpg", "--quiet", "--decrypt"], secret)
            if plain == value:
                _ok("Encryption and decryption work.")
                return
            if not _gpg_keys("-K", *names):
                _fault(
                    "The secret key of this store is not on this machine.",
                    f"Import it from where the store was created: {', '.join(names)}",
                )
                return
            if not fix:
                break
            say(f"Decryption failed: {clean(err.replace(chr(10), '; '))}", "yellow")
            if not confirm("Try again?", default=True):
                break
        _fault(f"Decryption failed: {err}", "Try again and enter the passphrase of your key.")
        return

    explained = trusted = False
    for name in names:
        keys = _gpg_keys("-k", name)
        key = next((k for k in keys if k["usable"]), keys[0] if keys else None)
        if key and key["usable"] and key["trusted"]:
            continue
        if key is None:
            fault = f"Key '{name}' is not on this machine."
            hint = "Import it from where the store was created."
        elif key["expired"]:
            fault = f"Key {key['name']} has expired."
            hint = f"Extend it: gpg --quick-set-expire {key['fpr']} 2y"
            if key["expired_subkeys"]:
                # Without their names gpg leaves expired subkeys as they are.
                subkeys = " ".join(key["expired_subkeys"])
                hint += f" && gpg --quick-set-expire {key['fpr']} 2y {subkeys}"
        elif not key["usable"]:
            fault = f"Key {key['name']} cannot encrypt: it is revoked, disabled or for signing."
            hint = "Choose another key: pass init <fingerprint>"
        elif not _gpg_keys("-K", key["fpr"]):
            fault = f"Key {key['name']} belongs to someone else and is not trusted."
            hint = f"Compare the fingerprint with them, then: gpg --lsign-key {key['fpr']}"
        elif fix and trust and confirm(f"Trust your own key {clean(key['name'])}?", default=True):
            _trust(key["fpr"])
            trusted = True
            continue
        else:
            fault = f"Your own key {key['name']} is not marked as trusted."
            hint = f"Run 'passclip setup', or: echo {key['fpr']}:6: | gpg --import-ownertrust"
        explained = True
        _fault(fault, hint)
    if trusted and not explained:
        _check_encryption(store, fix=fix, trust=False)
    elif not explained:
        _fault(f"Encryption failed: {err}", "Check your keys with: gpg -K")


def _check_clipboard() -> None:
    """Copy a test value, read it back and clear it."""
    value = f"passclip-{os.urandom(8).hex()}"
    works = _put_on_clipboard(value.encode()) and _read_clipboard() == value
    tool = _select_clipboard_tool()
    _run_copy(_CLIPBOARD_TOOLS[tool]["clear"], b"")
    if works:
        _ok("Copying works.")
    else:
        _fault(f"Copying with '{tool}' does not work.", f"Try: echo test | {tool}")


def _plain_backups() -> tuple[str, str]:
    """How many files with readable passwords version 1.5 left, and the command to remove them."""

    old = CONFIG_PATH.parent / "backups"
    n = len(list(old.rglob("*.bak")))
    text = f"{n} old backup file{'' if n == 1 else 's'} with readable passwords" if n else ""
    return text, f"rm -r {shlex.quote(str(old))}"


def cmd_setup(check: bool = False) -> None:
    """Set up the password store, or with `check` only report what needs fixing."""
    fix = not check
    if fix:
        _require_terminal("Use 'passclip setup --check' to only look for problems.")

    clipboard = _select_clipboard_tool()
    hints = _INSTALL_HINTS | {clipboard: f"package '{_CLIPBOARD_TOOLS[clipboard]['package']}'"}
    missing = [tool for tool in ("pass", "gpg", clipboard) if not shutil.which(tool)]
    for tool in missing:
        _fault(f"'{tool}' is not installed.", f"Install it: {hints[tool]}")
    if not missing:
        _ok("Programs: all there.")

    store = Path(CONFIG["pass_dir"])
    created = not (store / ".gpg-id").is_file()
    ready = not {"pass", "gpg"} & set(missing) and _setup_store(store, fix)
    accepted = ready and _setup_recipients(store.resolve(), fix, created)
    if fix and not accepted:
        return
    if ready:
        if shutil.which("git"):
            _setup_git(store, fix)
        else:
            _note("History: off, because git is not installed.")
        _check_encryption(store, fix)
        _check_signatures(store.resolve())
    if fix and clipboard not in missing:
        _check_clipboard()

    plain, remove = _plain_backups()
    if plain:
        _fault(f"Found {plain}.", f"If you no longer need them: {remove}")
    if ready and not _ERROR_SEEN:
        if not get_all_entries():
            say("Next: 'passclip add' for a first entry, or 'passclip import <file.csv>'.")
        elif "backup" not in _load_state().get(str(store.resolve()), {}):
            say("Next: 'passclip backup', so that losing this machine does not lose the store.")


# ---------------------------------------------------------------------------
# Sync
# ---------------------------------------------------------------------------

# Git must not mix the text of two encrypted files, or guess that one was renamed.
_WHOLE_FILES = ("-c", "merge.default=binary")
# The usual strategy, ort, ignores "no-renames" before git 2.50. From then on, recursive is ort.
_NO_RENAMES = ("-s", "recursive", "-X", "no-renames")
_IN_PROGRESS = (
    "rebase-merge",
    "rebase-apply",
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "sequencer",
)


def _entries(n: int) -> str:
    return f"{n} entr{'y' if n == 1 else 'ies'}"


def _entry_names(paths: Iterable[str]) -> str:
    return ", ".join(sorted({path.removesuffix(".gpg") for path in paths}))


def _git_text(store: Path, *args: str) -> str:
    return os.fsdecode(_git(store, *args)[0]).removesuffix("\n")


def _git_command(store: Path) -> str:
    """The start of a git command for the user to run."""

    return f"git -C {shlex.quote(str(store))}"


def _no_questions(store: Path) -> dict[str, str]:
    """Environment that makes git and ssh fail when they would ask and there is no terminal."""

    if _has_terminal():
        return {}
    ssh = os.environ.get("GIT_SSH_COMMAND") or _git_text(store, "config", "core.sshCommand")
    ssh = ssh or shlex.quote(os.environ.get("GIT_SSH") or "ssh")
    questions = {"GIT_TERMINAL_PROMPT": "0"}
    if not os.environ.get("GIT_ASKPASS") and not _git_text(store, "config", "core.askPass"):
        questions["GIT_ASKPASS"] = ""  # Otherwise git opens the window for ssh.
    return questions | {"GIT_SSH_COMMAND": f"{ssh} -o BatchMode=yes"}


def _ask_remote(store: Path, remote: str, *args: str) -> str:
    """Run a git command that only reads from the remote."""
    out_bytes, err, rc = _git(store, *args, env=_no_questions(store))
    if rc != 0:
        _fail(
            f"Git could not read from '{remote}': {err}", f"Check: {_git_command(store)} remote -v"
        )
    return os.fsdecode(out_bytes)


def _remote_heads(store: Path, remote: str) -> dict[str, str]:
    """Branch -> commit, as the remote has them now."""
    lines = _ask_remote(store, remote, "ls-remote", "--heads", "--", remote).split("\n")
    return {
        ref.removeprefix("refs/heads/"): sha for sha, ref in (x.split("\t") for x in lines if x)
    }


def _sync_plan(store: Path) -> tuple[str, str, str, bool]:
    """Return (branch, remote, its branch, whether that is the upstream), or say what is missing."""
    at = _git_command(store)
    _, err, rc = _git(store, "rev-parse", "--git-dir")
    if rc != 0:
        _fail(f"Git finds no history here: {err}", "If there is none yet, run 'passclip setup'.")
    places = [arg for name in _IN_PROGRESS for arg in ("--git-path", name)]
    if any((store / path).exists() for path in _git_text(store, "rev-parse", *places).split("\n")):
        _fail("Git is in the middle of a merge or rebase here.", f"Finish it first: {at} status")
    branch = _git_text(store, "symbolic-ref", "--quiet", "HEAD").removeprefix("refs/heads/")
    if not branch:
        _fail("The store is not on a branch.", f"Go back to yours: {at} switch <branch>")
    if not _git_text(store, "rev-parse", "--verify", "--quiet", "HEAD"):
        _fail("The history has no commit yet.", "Run 'passclip setup' to add the entries.")

    remotes = _git_text(store, "remote").split()
    remote = _git_text(store, "config", f"branch.{branch}.remote")
    target = _git_text(store, "config", f"branch.{branch}.merge").removeprefix("refs/heads/")
    if remote and remote not in remotes:
        _fail(
            f"The branch '{branch}' follows '{remote}', which is not a remote.",
            f"To choose another: {at} config --unset branch.{branch}.remote",
        )
    if not remotes:
        _fail("The store has no remote.", f"Add one: {at} remote add origin <address>")
    if not remote and "origin" not in remotes and len(remotes) > 1:
        _fail(
            f"There are several remotes: {', '.join(remotes)}.",
            f"Choose one: {at} config branch.{branch}.remote <remote>",
        )
    upstream = bool(remote and target)
    remote = remote or ("origin" if "origin" in remotes else remotes[0])
    return branch, remote, target or branch, upstream


def _changed(store: Path, old: str, new: str) -> dict[str, str]:
    """Path -> A, D or M for each file that differs between two commits."""
    options = ["-z", "--name-status", "--no-renames"]
    fields = _git_text(store, "diff", *options, old, new).split("\0")
    return dict(zip(fields[1::2], fields[::2], strict=False))


def _uncommitted(store: Path) -> list[str]:
    """Changed files that are not committed. New files only count if they are entries."""
    status = ["status", "--porcelain", "-z", "--no-renames", "--untracked-files=all"]
    text, err, rc = _git(store, *status)
    if rc != 0:
        _fail(f"Git cannot tell what has changed: {err}")
    lines = [line for line in os.fsdecode(text).split("\0") if line]
    return [line[3:] for line in lines if line[:2] != "??" or ".gpg" in line]


def _rebased(store: Path, head: str, theirs: str, onto: str) -> str:
    """Put the commits since `theirs` on top of it, in a copy. Returns the new commit."""
    import tempfile

    clashes: set[str] = set()
    try:
        place = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    except OSError as e:
        _fail(f"There is no place for temporary files: {e.strerror}", "Nothing was changed.")
    with place as folder:
        copy = Path(folder, "store")
        try:
            _, err, rc = _git(store, "worktree", "add", "--quiet", "--detach", str(copy), head)
            if rc == 0:
                options = ["-c", "rebase.updateRefs=false", *_WHOLE_FILES]
                _, err, rc = _git(copy, *options, "rebase", "--quiet", *_NO_RENAMES, theirs)
            if rc == 0:
                return _git_text(copy, "rev-parse", "HEAD")
            if copy.is_dir():
                unmerged = _git_text(copy, "ls-files", "--unmerged", "-z").split("\0")[:-1]
                clashes = {line.partition("\t")[2] for line in unmerged}
        finally:
            _git(store, "worktree", "remove", "--force", str(copy))
    if not clashes:
        _fail(f"Git could not combine the two histories: {err}", "Nothing was changed.")
    _explain_clashes(store, head, theirs, onto, clashes)
    sys.exit(1)


def _with_parents(paths: Iterable[str]) -> set[str]:
    return {str(p) for path in paths for p in (Path(path), *Path(path).parents[:-1])}


def _explain_clashes(store: Path, head: str, theirs: str, onto: str, clashes: set[str]) -> None:
    """Name the entries that both sides changed, and the commands that settle it."""
    at = _git_command(store)
    # Git stopped at the first commit that clashes, so look at all that differs.
    differ = _changed(store, head, theirs)
    base = _git_text(store, "merge-base", head, theirs)
    if base:
        mine, other = (set(_changed(store, base, side)) for side in (head, theirs))
    else:
        mine = {path for path, how in differ.items() if how != "A"}
        other = {path for path, how in differ.items() if how != "D"}
    both = mine & other & differ.keys()
    # A file on one side that is a folder or a link on the other.
    above = {str(parent) for path in differ for parent in Path(path).parents}
    odd = {path for path in both if path in above or differ[path] == "T"}
    odd |= (mine & _with_parents(other) | other & _with_parents(mine)) & differ.keys() - both
    _error(f"Both sides changed: {_entry_names(both | odd or clashes)}.")

    options = [*_WHOLE_FILES, "merge", "--no-ff", "--no-edit", *_NO_RENAMES]
    options += [] if base else ["--allow-unrelated-histories"]
    merge = f"{at} {shlex.join(options)}"
    if odd:
        say(clean(f"Nothing was changed. Git needs you to settle {_entry_names(odd)} by hand:"))
        say(clean(f"  {merge} {onto}"))
        say(clean(f"To give up: {at} merge --abort"))
    elif not both:
        say("Nothing was changed. Only earlier versions clash, so a merge settles it:")
        say(clean(f"  {merge} {onto}"))
    else:
        say("Nothing was changed. Keep the version of this machine, or the other one:")
        for side in ("ours", "theirs"):
            say(clean(f"  {merge} -X {side} {onto}"))
    deleted = sorted(path for path in both if differ[path] in "AD") if not odd else []
    if deleted:
        say(clean(f"One side deleted {_entry_names(deleted)}. After that, add to keep or rm:"))
        for path in deleted:
            for verb in ("add", "rm"):
                say(clean(f"  {at} --literal-pathspecs {verb} -- {shlex.quote(path)}"))
        say(clean(f"  {at} commit --no-edit"))
    say("Then run 'passclip sync' again.")


def _move(store: Path, old: str, new: str) -> str:
    """Take the branch and its files from commit `old` to `new`. Returns why it could not.

    Something else may save an entry at the same time. Its work is never overwritten.
    """
    import signal

    changed = _changed(store, old, new)
    # Git overwrites files that it ignores.
    listing = ["ls-files", "-z", "--others", "--ignored", "--exclude-standard"]
    ignored = {path.rstrip("/") for path in _git_text(store, *listing).split("\0")} - {""}
    added = {path for path, how in changed.items() if how == "A"}
    taken = ignored & _with_parents(added) | {p for p in ignored if _with_parents([p]) & added}
    if taken:
        return f"These files are in the way: {', '.join(sorted(taken))}"

    index = store / _git_text(store, "rev-parse", "--git-path", "index")
    lock = index.with_name("index.lock")
    git = functools.partial(_git, store, env={"GIT_INDEX_FILE": str(lock)})
    # Ctrl-C has to wait: half of the files would be worse than either side.
    before = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
    try:
        # `pass` commits all that is staged. Between the files and the branch, that would
        # undo one side for every machine, so keep git's own lock until both are done.
        try:
            _write_private(lock, index.read_bytes())
        except FileExistsError:
            return f"Another git is at work in the store, or left {lock} behind."
        except OSError as e:
            return f"The store cannot be changed: {e}"
        git("update-index", "-q", "--refresh")
        _, why, rc = git("read-tree", "-m", "-u", old, new)
        if rc == 0:
            _, why, rc = git("update-ref", "-m", "passclip sync", "HEAD", new, old)
            if rc == 0:
                os.replace(lock, index)
                return ""
            if _git_text(store, "rev-parse", "HEAD") != old:
                why = "The store was changed meanwhile. Run 'passclip sync' again."
            rc = git("read-tree", "-m", "-u", new, old)[2]
        if rc != 0:
            _put_back(store, changed, new)
        lock.unlink()
        if left := [path for path in _uncommitted(store) if path in changed]:
            why += f"\nThese files are not as they were: {', '.join(left)}"
        return why
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, before)


def _put_back(store: Path, changed: dict[str, str], new: str) -> None:
    """Undo what git wrote before it had to stop. Files with any other content stay."""
    for path, how in changed.items():
        exists = os.path.lexists(store / path)
        if exists:
            now = _git_text(store, "hash-object", "--", path)
            if not now or now != _git_text(
                store, "rev-parse", "--verify", "--quiet", f"{new}:{path}"
            ):
                continue
        if how != "A":
            _git(store, "checkout-index", "--force", "--", path)
        elif exists:
            with contextlib.suppress(OSError):
                (store / path).unlink()


def cmd_sync() -> None:
    """Give the store and its remote the same history, or leave both as they were."""
    store = _store_dir()
    if not store.is_dir():
        _fail(f"There is no password store at {store}.", "Run 'passclip setup' to create one.")
    at = _git_command(store)
    branch, remote, target, upstream = _sync_plan(store)
    if changed := _uncommitted(store):
        _fail(
            f"Some changes are not committed: {_entry_names(changed)}",
            f"Run 'passclip setup' to add entries. For other files: {at} status",
        )
    if _accepted_recipients(store) is None:
        # Otherwise the keys that arrive now would be the first ones accepted. The
        # check names the keys of others, but it records nothing for a store without any.
        _check_recipients()
        _remember(store, "recipients", _recipients(store))

    def count(changes: dict[str, str]) -> str:
        kinds = [how for path, how in changes.items() if path.endswith(".gpg")]
        gone = kinds.count("D")
        return _entries(len(kinds) - gone) + (f", {gone} deleted" if gone else "")

    head = now = _git_text(store, "rev-parse", "HEAD")
    heads = _remote_heads(store, remote)
    theirs = heads.get(target, "")
    if heads and not theirs and not upstream:
        _fail(
            f"'{remote}' has no branch '{target}', only: {', '.join(heads)}.",
            f"If one of them is this store: {at} branch -m <its name>",
        )
    received = theirs and _git(store, "merge-base", "--is-ancestor", theirs, head)[2] != 0
    if received:
        refs = f"+refs/heads/{target}:refs/remotes/{remote}/{target}"
        _ask_remote(store, remote, "fetch", "--quiet", "--no-tags", "--", remote, refs)
        theirs = _git_text(store, "rev-parse", f"refs/remotes/{remote}/{target}")
        files = _git_text(store, "ls-tree", "-r", "-z", "--name-only", theirs).split("\0")
        hint = f"Nothing was changed. Someone put it into '{remote}'. Delete it there first."
        _refuse_repositories(files, hint)
        now = _rebased(store, head, theirs, f"{remote}/{target}")
        if why := _move(store, head, now):
            _fail(f"The changes from '{remote}' could not be put in place. {why}")
        say(f"Received: {count(_changed(store, head, now))}.")
    _check_recipients()

    sent = why = ""
    if now != theirs or not upstream:
        follow = [] if upstream else ["--set-upstream"]
        refs = f"refs/heads/{branch}:refs/heads/{target}"
        rc = 1
        try:
            push = ["push", "--quiet", *follow, "--", remote, refs]
            _, err, rc = _git(store, *push, env=_no_questions(store))
        finally:
            if rc != 0 and now != head:
                why = _move(store, now, head)
        if rc != 0:
            state = f"What was received stays. {why}" if why else "The store is as it was before."
            _fail(
                f"'{remote}' did not take the changes: {err}",
                f"{state} If another machine was faster, try again.",
            )
        if _remote_heads(store, remote).get(target) != now:
            _fail(
                f"After the push, '{remote}' does not have the same history.",
                "Run 'passclip sync' again. If that does not help, it may be sent to one address"
                f" and read from another: {at} remote -v",
            )
    if now != theirs:
        everything = _git_text(store, "ls-tree", "-r", "-z", "--name-only", now).split("\0")
        changes = _changed(store, theirs, now) if theirs else dict.fromkeys(everything, "A")
        sent = f"Sent: {count(changes)}. "
    if received or sent:
        say(clean(f"{sent}Done, '{remote}' has the same history."), "green")
    else:
        say(clean(f"Already up to date with '{remote}'."), "green")
    tracked = set(_git_text(store, "ls-files", "-z").split("\0"))
    if left := [entry for entry in get_all_entries() if f"{entry}.gpg" not in tracked]:
        names = clean(", ".join(left))
        say(f"These are only on this machine, because git does not track them: {names}", "yellow")


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

MAX_BACKUP_DAYS = 30
OLD_PASSWORD_DAYS = 2 * 365

# What gpg's status lines say about an entry it could not decrypt.
_UNREADABLE = {
    "NODATA": "not a file made by GPG",
    "NEED_PASSPHRASE_SYM": "sealed with a passphrase, not with a key",
    "BADMDC": "the file is damaged",
    "--max-output": f"larger than {MAX_ENTRY_BYTES // 10**6} MB",
    "Error: ": "pass cannot open it",
}


def _show_with_status(entry: str, may_ask: bool = False) -> tuple[str, str, int]:
    """`pass show`, with gpg's status lines in the error text."""
    return _show(entry, f"--status-fd 2{'' if may_ask else ' --pinentry-mode cancel'}")


def _key_errors(error: str) -> set[int]:
    """Why gpg could not use a key: the low 16 bits of the codes it reports."""
    codes = re.findall(r"^\[GNUPG:\] ERROR pkdecrypt_failed (\d+)", error, re.M)
    return {int(code) & 0xFFFF for code in codes}


def _is_locked(error: str) -> bool:
    """Whether gpg needed a passphrase and did not get it."""
    # Wrong, timed out, no program to ask with, cancelled, cancelled for good.
    # From 0x8000 on it is an error of the system, such as no terminal to ask in.
    return any(code in (11, 62, 85, 99, 198) or code >= 0x8000 for code in _key_errors(error))


def _show_all(entries: list[str]) -> dict[str, tuple[str, str, int]]:
    """Decrypt all entries, eight at a time.

    Asks for the passphrase of each key once, and for no more after one was refused.
    """
    from concurrent.futures import ThreadPoolExecutor

    shown: dict[str, tuple[str, str, int]] = {}
    asked: set[tuple] = set()  # groups of keys, as an entry may open with any of several
    while entries:
        with ThreadPoolExecutor(8) as pool:
            shown |= zip(entries, pool.map(_show_with_status, entries), strict=True)
        keys = {
            entry: tuple(re.findall(r"^\[GNUPG:\] ENC_TO (\w+)", shown[entry][1], re.M))
            for entry in entries
            if _is_locked(shown[entry][1])
        }
        entries = [entry for entry in keys if keys[entry] not in asked]
        if entries:
            if not asked:
                say("GPG may ask for the passphrase of your key.", "dim")
            first, *entries = entries
            asked.add(keys[first])
            shown[first] = _show_with_status(first, may_ask=True)
            if _is_locked(shown[first][1]):
                break
    return shown


def _find_problems(entries: list[str]) -> tuple[list[tuple[str, ...]], int]:
    """Decrypt and rate all entries. Returns rows to print and how many entries are in them."""
    import hashlib

    weak, unreadable, locked = [], [], []
    same: dict[bytes, list[str]] = {}
    say(f"Checking {len(entries)} entries. GPG can be slow if your key has a passphrase.", "dim")
    shown = _show_all(entries)
    for entry in entries:
        text, error, rc = shown.pop(entry)
        if rc == 127:
            _fail(error)
        if rc != 0:
            lines = [line for line in error.split("\n") if not line.startswith("[GNUPG:]")]
            words = lines[-1].removeprefix("gpg: ") if lines else "no reason given"
            if _is_locked(error):
                locked.append(words)
                reason = "its key is still locked"
            elif 17 in _key_errors(error):
                reason = "not encrypted to a key you have here"
            else:
                found = (why for sign, why in _UNREADABLE.items() if sign in error)
                reason = next(found, words)
            command = f"pass show {shlex.quote(entry)}"
            unreadable.append(("unreadable", entry, reason, command))
            continue
        data = parse_entry(text)
        password = data["password"]
        score, _, reason = password_strength(password, entry, data.get("username", ""))
        if "[GNUPG:] ENC_TO" not in error:
            score, reason = 0, "not encrypted to any key"
        if score < 2:
            weak.append(("weak", entry, reason, f"passclip passwd -g {shlex.quote(entry)}"))
        if password:
            same.setdefault(hashlib.sha256(password.encode()).digest(), []).append(entry)

    if locked and len(locked) == len(entries):
        _fail(
            f"Nothing was checked, because your key stayed locked: {locked[0]}",
            "Run 'passclip health' again and enter the passphrase of the key.",
        )
    groups = [group for group in same.values() if len(group) > 1]
    reused = [("reused", ", ".join(group), "", "passclip passwd -g <each>") for group in groups]
    named = {row[1] for row in weak + unreadable}.union(*groups)
    return weak + reused + unreadable, len(named)


def _find_unchecked(store: Path, entries: set[str]) -> list[tuple[str, ...]]:
    """Rows for what get_all_entries() leaves out."""
    rows = []
    for folder, subfolders, names in os.walk(store, onerror=_raise):
        subfolders[:] = [name for name in subfolders if name != ".git"]
        for name in subfolders + [name for name in names if name.endswith(".gpg")]:
            path = Path(folder, name)
            entry = str(path.relative_to(store)).removesuffix(".gpg")
            if path.is_symlink():
                rows.append(("not checked", entry, "a link", ""))
            elif name not in subfolders and entry not in entries:
                rows.append(("not checked", entry, "passclip skips names like this", ""))
    return sorted(rows)


def _last_changes(store: Path) -> tuple[dict[str, int], str]:
    """Entry -> time of its last commit. Without a history, the reason comes second."""
    # The user's settings may hide the first commit. -c shows what a merge changed.
    log = ["-c", "log.showRoot=true", "log", "-c", "-z", "--name-only"]
    log, err, rc = _git(store, *log, "--no-show-signature", "--format=/%ct")
    if "not a git repository" in err:
        return {}, "the store has no git history"
    if rc != 0:
        return {}, f"git says: {err.partition(chr(10))[0]}"
    times: dict[str, int] = {}
    when = 0
    for part in os.fsdecode(log).split("\0"):
        part = part.removeprefix("\n")
        if re.fullmatch(r"/\d*", part):
            when = int(part[1:] or 0)  # a damaged commit has no date
        elif when and part.endswith(".gpg"):
            entry = part.removesuffix(".gpg")
            times[entry] = max(when, times.get(entry, 0))
    # What is not committed was changed later, and git cannot say when. Not `git diff`,
    # which rewrites the index.
    status = ["status", "--porcelain", "-z", "--no-renames", "--untracked-files=all", "--", "."]
    for line in os.fsdecode(_git(store, *status)[0]).split("\0"):
        times.pop(line[3:].removesuffix(".gpg"), None)
    return times, ""


def _last_backup(store: Path) -> tuple[str, ...]:
    """The row about the last backup."""
    from datetime import UTC, datetime

    record = _load_state().get(str(store), {}).get("backup")
    if record is None:
        return "Last backup", "never", "", "passclip backup"
    try:
        made = datetime.strptime(str(record.get("time")), "%Y-%m-%d %H:%M:%S UTC")
        days = (datetime.now(UTC) - made.replace(tzinfo=UTC)).days
    except ValueError:
        days = -1
    if days < 0:
        return "Last backup", "date not known", "", "passclip backup"
    age = f"{days} day{'' if days == 1 else 's'} ago" if days else "today"
    held = {"True": "with the key", "False": "without the key"}
    key = held.get(str(record.get("with_key")), "not known whether with the key")
    return "Last backup", f"{age}, {key}", "", "passclip backup" if days > MAX_BACKUP_DAYS else ""


def _print_rows(rows: list[tuple[str, ...]]) -> None:
    """Print (kind, name, reason, command) in columns. Without a reason the name gets its room."""
    rows = [tuple(clean(cell) for cell in row) for row in rows]
    kinds = max((len(kind) for kind, *_ in rows), default=0)
    names = max((len(name) for _, name, reason, _ in rows if reason), default=0)
    lines = [f"{name:<{names}}  {reason}" if reason else name for _, name, reason, _ in rows]
    # One long group must not push the commands of all others off the screen.
    width = min(max(map(len, lines), default=0), 70)
    for (kind, *_, command), line in zip(rows, lines, strict=True):
        out(f"  {kind:<{kinds}}  {line:<{width}}  {command}".rstrip())


def cmd_health(old: bool = False) -> None:
    """Say what needs attention, worst first. With `old`, only list passwords by their age."""
    store = _store_dir()
    if not store.is_dir():
        _fail(f"There is no password store at {store}.", "Run 'passclip setup' to create one.")
    # Also stops here if a folder cannot be opened, before its entries go missing unnoticed.
    known, now = _accepted_recipients(store), _recipients(store)
    entries = get_all_entries()
    times, no_history = _last_changes(store)
    undated = [] if no_history else [e for e in entries if e not in times]
    ages = {e: int(time.time() - t) // 86400 for e, t in times.items()}
    aged = [e for e in entries if ages.get(e, 0) >= OLD_PASSWORD_DAYS]

    if old:
        if no_history:
            _fail(f"The age is not known, {no_history}.", "Run 'passclip setup' to keep a history.")
        out(f"{len(aged)} of {len(entries)} entries unchanged for 2+ years\n")
        rows = [
            (f"{ages[e] // 365} years", e, "", f"passclip passwd -g {shlex.quote(e)}")
            for e in sorted(aged, key=lambda e: times[e])
        ]
        _print_rows(rows + [("not in git", e, "", "passclip setup") for e in undated])
        return

    rows, count = _find_problems(entries)
    skipped = _find_unchecked(store, set(entries))
    headline = (
        f"{count or 'None'} of {len(entries)} entries need{'' if count > 1 else 's'} attention"
    )
    out(headline if entries else "There are no entries to check")
    if skipped:
        out(f"{len(skipped)} not checked")
    out()
    _print_rows(rows + skipped)
    if rows or skipped:
        out()

    rows = [_last_backup(store)]
    if known is None:
        rows.append(("Recipients", "not recorded yet", "", "passclip setup"))
    else:
        changes = _recipient_changes(known, now)
        rows += [("Recipients", change, "", "passclip setup") for change in changes]
        rows += [] if changes else [("Recipients", "unchanged", "", "")]
    if no_history:
        rows.append(("Old passwords", f"not known, {no_history}", "", "passclip setup"))
    elif aged:
        text = f"{len(aged)} unchanged for 2+ years"
        rows.append(("Old passwords", text, "", "passclip health --old"))
    else:
        rows.append(("Old passwords", "none unchanged for 2+ years", "", ""))
    if undated:
        text = f"{_entries(len(undated))}, age not known"
        rows.append(("Not in git", text, "", "passclip setup"))
    if store.stat().st_mode & 0o077:
        text = "other users of this machine can open the store"
        rows.append(("Permissions", text, "", f"chmod 700 {shlex.quote(str(store))}"))
    plain, remove = _plain_backups()
    if plain:
        rows.append(("Old backups", plain, "", remove))
    _print_rows(rows)


# ---------------------------------------------------------------------------
# Backup
# ---------------------------------------------------------------------------

MAX_BACKUP_FILES = 100_000
MAX_BACKUP_BYTES = 200_000_000
MIN_BACKUP_PASSPHRASE = 12

_KEY_QUESTION = """\
This backup can include your GPG secret key.

  With the key     This file and your two passphrases recover all entries on a new machine.
                   Anyone who gets all three has your passwords, and that key wherever you use it.
  Without the key  The file is useless unless you keep the key somewhere else.
                   Lose the key and these passwords are gone.
"""


_NOT_ENTRIES = (".git", ".extensions")  # folders that can hold programs


def _store_files(store: Path, links: list[str] | None = None) -> dict[str, bytes]:
    """Every entry, `.gpg-id` and signature of one, by the name it has in a backup.

    Links are left out. Their names are added to `links`.
    """
    files = {}
    for folder, subfolders, names in os.walk(store, onerror=_raise):
        subfolders[:] = sorted(d for d in subfolders if d not in _NOT_ENTRIES)
        # With PASSWORD_STORE_SIGNING_KEY, `pass` saves nothing without the signature.
        ids = (".gpg-id", ".gpg-id.sig")
        wanted = [name for name in names if name in ids or name.endswith(".gpg")]
        for name in sorted(subfolders + wanted):
            path = Path(folder, name)
            # Not is_file(): it says False when the file cannot be looked at.
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode) and links is not None:
                links.append(str(path.relative_to(store)))
            elif stat.S_ISREG(mode):
                files[f"store/{path.relative_to(store)}"] = path.read_bytes()
    return files


def _key_names_in(files: dict[str, bytes]) -> list[str]:
    ids = (data for name, data in files.items() if name.endswith("/.gpg-id"))
    return sorted({name for data in ids for name in _key_names(data)})


def _entries_in(files: dict[str, bytes]) -> dict[str, bytes]:
    return {n: d for n, d in files.items() if n.startswith("store/") and n.endswith(".gpg")}


def _count_entries(files: dict[str, bytes]) -> str:
    return _entries(len(_entries_in(files)))


def _generate_passphrase() -> str:
    """Six groups of four characters, 107 bits, without any that look alike on paper."""
    import secrets

    letters = "acdefghjkmnpqrtvwxy347"
    return "-".join("".join(secrets.choice(letters) for _ in range(4)) for _ in range(6))


def _read_passphrase(fd: int) -> str:
    """The first line from a file descriptor."""
    try:
        with open(fd, "rb", closefd=False) as f:
            line = f.readline(4096).removesuffix(b"\n").removesuffix(b"\r")
    except (OSError, ValueError, TypeError, OverflowError):
        line = b""
    if not 0 < len(line) < 4096:
        say(f"No passphrase on file descriptor {fd}. Use: --passphrase-fd 3 3<file")
        sys.exit(2)
    return line.decode("utf-8", "surrogateescape")


def _new_passphrase(fd: int | None) -> str:
    """Read, ask for or generate the passphrase of a new backup."""
    if fd is not None:
        passphrase = _read_passphrase(fd)
        if len(passphrase) < MIN_BACKUP_PASSPHRASE:
            _fail(f"The backup passphrase needs at least {MIN_BACKUP_PASSPHRASE} characters.")
        return passphrase
    hint = "Pass --passphrase-fd N."
    while passphrase := ask("Backup passphrase (Enter to generate one)", hint, secret=True):
        if len(passphrase) < MIN_BACKUP_PASSPHRASE or password_strength(passphrase)[0] < 2:
            say(f"Too weak. Use {MIN_BACKUP_PASSPHRASE} characters or more, without a common")
            say("password, repeats or rows of the keyboard.")
        elif ask("The same passphrase again", hint, secret=True) != passphrase:
            say("The two are not the same. Try again.")
        else:
            return passphrase
    passphrase = _generate_passphrase()
    say("Write this down now. It is not shown again.")
    say(f"\n  {passphrase}\n")
    while ask("Type the last group", hint).strip().lower() != passphrase.rpartition("-")[2]:
        say("That is not the last group.")
    return passphrase


def _gpg_with_passphrase(args: list[str], data: bytes, passphrase: str) -> tuple[bytes, str, int]:
    """Run gpg on `data`. The passphrase goes through a pipe, not through the command line."""
    r, w = os.pipe()
    try:
        with open(w, "wb") as f:
            f.write(passphrase.encode("utf-8", "surrogateescape") + b"\n")
        options = ["--batch", "--pinentry-mode", "loopback", "--no-symkey-cache"]
        # gpg.conf may turn these on, and either one spoils the file.
        options += ["--no-armor", "--no-textmode", "--passphrase-fd", str(r)]
        return _run(["gpg", *options, *args], data, pass_fds=(r,))
    finally:
        os.close(r)


def _is_backup_file(sealed: bytes) -> bool:
    """Whether `sealed` starts with a passphrase packet followed directly by sealed data."""
    # gpg also opens files that are not sealed, or sealed to your public key, and
    # exits 0. Anyone can make those. Accept only a passphrase packet (0x8c) that is
    # followed directly by the sealed data (0xd2 or 0xd4).
    end = 2 + int.from_bytes(sealed[1:2])
    return sealed[:1] == b"\x8c" and sealed[end : end + 1] in (b"\xd2", b"\xd4")


def _open_backup(sealed: bytes, passphrase: str) -> bytes:
    """Return what is inside a backup, or raise ValueError."""
    if not _is_backup_file(sealed):
        raise ValueError("this is not a file that 'passclip backup' made")
    # Room for the tar headers on top of the content.
    limit = str(2 * MAX_BACKUP_BYTES)
    plain, _, rc = _gpg_with_passphrase(["--max-output", limit, "--decrypt"], sealed, passphrase)
    # A damaged file is printed in full before gpg exits 2.
    if rc != 0:
        raise ValueError("the passphrase is wrong, or the file is damaged")
    return plain


def _check_backup(plain: bytes) -> tuple[dict, dict[str, bytes]]:
    """Return (manifest, files) of an opened backup, or raise ValueError."""
    import io
    import tarfile

    files: dict[str, bytes] = {}
    size = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:", encoding="utf-8") as tar:
            for member in tar:
                name = member.name
                folders = name.split("/")[:-1]
                if name not in ("manifest.json", "key.gpg") and (
                    folders[:1] != ["store"]
                    or any(f.lower() in ("", ".", "..", *_NOT_ENTRIES) for f in folders)
                    or not name.endswith((".gpg", "/.gpg-id", "/.gpg-id.sig"))
                ):
                    raise ValueError(f"'{name}' does not belong in a backup")
                if name in files:
                    raise ValueError(f"'{name}' is in it twice")
                if not member.isreg() or member.issparse():
                    raise ValueError(f"'{name}' is not a regular file")
                size += member.size
                if len(files) >= MAX_BACKUP_FILES or size > MAX_BACKUP_BYTES:
                    raise ValueError("it is too large")
                files[name] = tar.extractfile(member).read()
        manifest = json.loads(files.pop("manifest.json"))
        if manifest["format"] != 1:
            raise ValueError(f"its format is {manifest['format']}, this version reads 1")
        if manifest["files"] != {name: _digest(data) for name, data in files.items()}:
            raise ValueError("its files are not the ones it lists")
        if not all(re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", key) for key in manifest["keys"]):
            raise ValueError("it names a key that cannot exist")
        manifest["created"] = str(manifest["created"])
    except (tarfile.TarError, KeyError, TypeError, OverflowError, RecursionError) as e:
        raise ValueError(f"its contents cannot be read ({type(e).__name__})") from None
    if "store/.gpg-id" not in files:
        raise ValueError("it does not say which key the store uses")
    if "key.gpg" in files:
        show = ["gpg", "--batch", "--with-colons", "--import-options", "show-only", "--import"]
        listing, _, rc = _run(show, files["key.gpg"])
        found = re.findall(rb"^(sec|pub):.*\n(?:(?!fpr:).*\n)*fpr:+(\w+):", listing, re.M)
        if rc != 0 or sorted(found) != sorted((b"sec", k.encode()) for k in manifest["keys"]):
            raise ValueError("the key in it is not the one it names")
        manifest["owners"] = {key["fpr"]: key["name"] for key in _parse_keys(listing)}
    return manifest, files


def _pack_backup(files: dict[str, bytes], keys: list[str], created: str) -> bytes:
    """Return a tar of the manifest and `files`."""
    import io
    import tarfile

    hashes = {name: _digest(data) for name, data in files.items()}
    manifest = {"format": 1, "created": created, "keys": keys, "files": hashes}
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w", encoding="utf-8") as tar:
        for name, data in [("manifest.json", json.dumps(manifest).encode()), *files.items()]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(data))
    return packed.getvalue()


def _write_backup(target: Path, plain: bytes, passphrase: str) -> None:
    """Seal `plain` into a new file, and prove that it can be read back."""
    seal = "--symmetric --cipher-algo AES256 --s2k-mode 3 --s2k-digest-algo SHA512"
    sealed, err, rc = _gpg_with_passphrase(
        [*seal.split(), "--s2k-count", "65011712"], plain, passphrase
    )
    if rc != 0:
        raise ValueError(f"gpg could not seal it: {err}")
    new = target.with_name(f".{target.name}.{os.getpid()}.new")
    try:
        _write_private(new, sealed)
        with open(new, "rb") as f:
            os.fsync(f.fileno())
            kept = f.read()
        if _open_backup(kept, passphrase) != plain:
            raise ValueError("the file does not hold what was written to it")
        _check_backup(plain)
        # Claim the name first, because replace() overwrites. A hard link would do
        # both in one step, but USB sticks have none.
        _write_private(target, b"")
        try:
            os.replace(new, target)
        except BaseException:
            target.unlink()
            raise
    finally:
        new.unlink(missing_ok=True)


def _resolve_backup_path(path: str, store: Path, name: str) -> tuple[Path | None, str, str]:
    """Validate a backup destination. Returns (target, error, hint)."""
    target = Path(os.path.expanduser(path))
    # Path.is_dir() raises for a folder you cannot enter, before Python 3.14.
    if os.path.isdir(target) or path.endswith("/"):
        target /= name
    try:
        folder = target.parent.resolve()
    except (OSError, RuntimeError) as e:
        return None, f"Cannot use {path}: {e}", "Choose another folder."
    if not os.path.isdir(folder) or not os.access(folder, os.W_OK | os.X_OK):
        return None, f"Cannot write to the folder {folder}.", "Pass another: passclip backup <path>"
    if folder.is_relative_to(store):
        return None, "A backup cannot be kept inside the store.", "Choose a folder outside it."
    if os.path.lexists(target):
        return None, f"{target} already exists.", "Choose another name. Backups replace nothing."
    return folder / target.name, "", ""


def _backup_target(path: str | None, store: Path, name: str) -> Path:
    """Where the backup goes. Exits if that place cannot be used."""
    last = _load_state().get(str(store), {}).get("backup")
    if not path and last:
        target, err, hint = _resolve_backup_path(last["folder"] + "/", store, name)
        if target is not None:
            return target
        if not _has_terminal():
            _fail(err, hint)
        say(f"Last backup folder '{clean(last['folder'])}' cannot be used: {clean(err)}", "yellow")
    if not path:
        hint = "Pass a path: passclip backup <path>."

        def check_folder(value: str) -> str | None:
            if not (folder := value.strip()):
                return None
            # Without the slash, a folder that is not there would be taken for a file name.
            err = _resolve_backup_path(folder + "/", store, name)[1]
            return f"{err} Enter another folder, or press Enter to cancel." if err else None

        path = ask("Folder for the backup", hint, default="", check=check_folder).strip()
        if not path:
            _cancel()
            sys.exit(1)
        path += "/"
    target, err, hint = _resolve_backup_path(path, store, name)
    if err:
        _fail(err, hint)
    return target


def cmd_backup(
    path: str | None = None, with_key: bool | None = None, passphrase_fd: int | None = None
) -> None:
    """Write the store, and the key if the user wants it, to one sealed file."""
    from datetime import UTC, datetime

    store = _store_dir()
    if not (store / ".gpg-id").is_file():
        _fail(f"There is no password store at {store}.", "Run 'passclip setup' to create one.")
    if (store / ".gpg-id").is_symlink():
        _fail(
            f"{store / '.gpg-id'} is a link, and a backup leaves links out.",
            "Replace it with the file it points to.",
        )
    now = datetime.now(UTC)
    target = _backup_target(path, store, f"passclip-{now:%Y%m%d-%H%M%S}.pcb")
    if with_key is None:
        _require_terminal("Pass --with-key or --no-key.")
        say(_KEY_QUESTION)
        question = "Include the key? [Y/n]     (q to cancel)"
        while (reply := ask(question).strip().lower()) not in ("", "y", "yes", "n", "no", "q"):
            say("Please enter y, n or q.")
        if reply == "q":
            _cancel()
            return
        with_key = reply not in ("n", "no")

    links: list[str] = []
    try:
        files = _store_files(store, links)
    except OSError as e:
        _fail(f"Cannot read the store: {e}")
    names = _key_names_in(files)
    # Without a name gpg would list every key. One that only signs has no secret to back up.
    keys = [key for key in _gpg_keys("-K", *names) if key["secret"]] if names else []
    if with_key and not keys:
        _fail(
            "The secret key of this store is not on this machine.",
            "Pass --no-key for a backup without it.",
        )
    for key in keys if with_key else []:
        if key["secret"] != {"+"}:
            _fail(
                f"The secret part of {clean(key['name'])} is on a smartcard or another machine.",
                "It cannot be in the file. Pass --no-key for a backup without it.",
            )
    if not keys and names:
        keys = _gpg_keys("-k", *names)
    fingerprints = [key["fpr"] for key in keys]

    passphrase = _new_passphrase(passphrase_fd)
    if with_key:
        say("GPG may ask for the passphrase of your key.", "dim")
        secret, err, rc = _run(["gpg", "--export-secret-keys", "--", *fingerprints])
        if rc != 0 or not secret:
            _fail(f"GPG did not hand over the key: {err}", "No backup was written.")
        files["key.gpg"] = secret
    created = f"{now:%Y-%m-%d %H:%M:%S} UTC"
    try:
        _write_backup(target, _pack_backup(files, fingerprints, created), passphrase)
    except (OSError, ValueError) as e:
        _fail(f"No backup was written: {e}")

    owner = ", ".join(clean(key["name"]) for key in keys) or "of this store"
    say(f"Backup written: {clean(str(target))}", "green")
    say(f"  {_count_entries(files)}, {'with' if with_key else 'without'} the key {owner}")
    if links:
        say(f"  Left out, because they are links: {clean(', '.join(sorted(links)))}", "yellow")
    say("To recover you need this file, the backup passphrase, and the")
    say(f"{'' if with_key else 'key, which is not in the file, and the '}passphrase of the key.")
    say("Nobody can help if one of them is lost.")
    record = {"folder": str(target.parent), "time": created, "with_key": with_key}
    _remember(store, "backup", record)


def _own_keys(names: list[str]) -> list[str]:
    """Fingerprints of the keys meant by `names` that can decrypt here, a card included."""
    keys = _gpg_keys("-K", *names) if names else []
    return [key["fpr"] for key in keys if key["secret"] - {"#"}]


def _proof_entry(files: dict[str, bytes]) -> str | None:
    """An entry to try after a restore: one for a key of the user's, if there is any."""
    own = {
        name.removesuffix("/.gpg-id")
        for name, data in files.items()
        if name.endswith("/.gpg-id") and _own_keys(_key_names(data))
    }

    def is_own(entry: str) -> bool:
        folder = entry.rpartition("/")[0]
        while f"{folder}/.gpg-id" not in files:
            folder = folder.rpartition("/")[0]
        return folder in own

    entries = sorted(_entries_in(files))
    return next(filter(is_own, entries), entries[0] if entries else None)


def _swap_in(files: dict, keys: list[str], new: Path, store: Path, aside: Path) -> None:
    """Build a store from `files` at `new`, and move it to `store` and the old one to `aside`.

    Any failure leaves the old store in place.
    """
    store.parent.mkdir(parents=True, exist_ok=True)
    new.mkdir(mode=0o700)
    try:
        for name, data in files.items():
            if name.startswith("store/"):
                path = new / name.removeprefix("store/")
                for folder in reversed(path.relative_to(new).parents):
                    (new / folder).mkdir(mode=0o700, exist_ok=True)
                _write_private(path, data)
        if set(keys) - set(_own_keys(keys)):
            err = _run(["gpg", "--batch", "--import"], files["key.gpg"])[1]
            if set(keys) - set(_own_keys(keys)):
                raise ValueError(f"the key was not imported: {err}")
        for key in keys:
            # gpg refuses to encrypt to a key without this.
            if err := _trust(key):
                raise ValueError(f"the key could not be marked as trusted: {err}")
        try:
            if store.exists():
                os.rename(store, aside)
            os.rename(new, store)
        except BaseException:
            if aside.exists() and not store.exists():
                os.rename(aside, store)
            raise
    finally:
        shutil.rmtree(new, ignore_errors=True)


def cmd_restore(
    file: str,
    check: bool = False,
    replace: bool = False,
    yes: bool = False,
    passphrase_fd: int | None = None,
) -> None:
    """Bring a store back from a backup, or with `check` only look at the file."""
    from datetime import UTC, datetime

    try:
        sealed = Path(os.path.expanduser(file)).read_bytes()
    except OSError as e:
        _fail(f"Cannot read the backup: {e}")
    if sealed.startswith(b"PCV2"):
        _fail(
            f"{file} is a vault from Passclip 1.5.",
            f"Open it with that version: uvx passclip==1.5.2 import-vault {shlex.quote(file)}",
        )
    if not _is_backup_file(sealed):
        _fail(
            f"{file} cannot be restored: this is not a file that 'passclip backup' made",
            "Nothing was changed.",
        )
    store = _store_dir()
    if not check:
        if not yes:
            _require_terminal("Pass --yes to restore without confirming.")
        _load_state()
    plain: bytes | None = None
    if passphrase_fd is None:

        def unlock(passphrase: str) -> str | None:
            nonlocal plain
            try:
                plain = _open_backup(sealed, passphrase)
            except ValueError as e:
                return f"{str(e).capitalize()}. Try again, or press Enter to cancel."
            return None

        hint = "Pass --passphrase-fd N."
        if not ask("Backup passphrase", hint, secret=True, default="", check=unlock):
            _cancel()
            return
    else:
        passphrase = _read_passphrase(passphrase_fd)
    try:
        if plain is None:
            plain = _open_backup(sealed, passphrase)
        manifest, files = _check_backup(plain)
        old = _store_files(store) if store.exists() else None
    except (OSError, ValueError) as e:
        _fail(f"{file} cannot be restored: {e}", "Nothing was changed.")

    keys = manifest["keys"]
    names = ", ".join(clean(key) for key in keys or _key_names_in(files))
    say(f"Backup from {clean(manifest['created'])}", "bold")
    say(f"  {_count_entries(files)}, {'with' if 'key.gpg' in files else 'without'} the key {names}")
    say(f"  New entries are encrypted to: {clean(', '.join(_key_names_in(files)))}")
    if old is not None:
        now, old = _entries_in(files), _entries_in(old)
        different = sum(now[n] != old[n] for n in now.keys() & old.keys())
        say(
            f"  Against {clean(str(store))}: {len(now.keys() - old.keys())} new, "
            f"{different} different, {len(old.keys() - now.keys())} missing from the backup"
        )
    own = {key["fpr"] for key in _gpg_keys("-K") if key["secret"] - {"#"}}
    brought = [key for key in keys if key not in own] if "key.gpg" in files else []
    if own and brought:
        say("It brings a key that is not on this machine, and restoring trusts it fully:", "yellow")
        for key in brought:
            say(f"  {clean(manifest['owners'][key])}  {key}")
        say("Its owner may be able to read what you save. Go on only if that is you.")
    if check:
        say("The file is good.", "green")
        return

    if old is not None and not replace:
        _fail(
            f"There is already a store at {store}.",
            "With --replace it is set aside under another name, not deleted.",
        )
    if "key.gpg" not in files:
        # The file may come from a machine that did not know the user's key.
        keys = _own_keys(keys) or _own_keys(_key_names_in(files))
        if not keys:
            _fail(
                f"The key is not in the file and not on this machine: {names}",
                "Import it first: gpg --import <file with the key>",
            )
    if not yes and not confirm("Restore it?"):
        _cancel()
        return

    stamp = f"{datetime.now(UTC):%Y%m%d-%H%M%S}"
    new = store.with_name(f"{store.name}.restored-{stamp}")
    aside = store.with_name(f"{store.name}.before-restore-{stamp}")
    remove_key = "gpg --delete-secret-and-public-key"
    try:
        _swap_in(files, keys, new, store, aside)
    except (OSError, ValueError) as e:
        hint = f"Your store is at {aside}" if aside.exists() else "Your store is as it was."
        if imported := _own_keys(brought):
            hint += f"\nThe key is still here. To remove it: {remove_key} {' '.join(imported)}"
        _fail(f"Nothing was restored: {e}", hint)
    if aside.exists():
        say(f"The old store is now {clean(str(aside))}")
    if entry := _proof_entry(files):
        name = entry.removeprefix("store/")
        _, err, rc = _run(["gpg", "--quiet", "--decrypt", "--", str(store / name)])
        if rc != 0:
            back = shlex.join(["mv", str(store), str(new)])
            if aside.exists():
                back += " && " + shlex.join(["mv", str(aside), str(store)])
            if brought:
                back += f" && {remove_key} {' '.join(brought)}"
            _fail(f"The restored entries do not open: {err}", f"To go back:\n  {back}")
    recipients = _recipients(store)
    _warn_of_foreign_keys(recipients)
    _remember(store, "recipients", recipients)
    say(f"Restored {_count_entries(files)} to {clean(str(store))}.", "green")
    say("A backup has no git history. 'passclip setup' starts a new one.")


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

_SMART_FLAGS = {"-u", "--user", "-o", "--otp", "-s", "--show"}

_REMOVED_COMMANDS: dict[str, str] = {
    "get": "use 'passclip cat'.",
    "show": "use 'passclip cat'.",
    "insert": "use 'passclip add'.",
    "delete": "use 'passclip rm'.",
    "generate": "use 'passclip passwd -g'.",
    "gen": "use 'passclip passwd -g'.",
    "shell": "run 'passclip' on its own.",
    "browse": "run 'passclip' on its own.",
    "clip": "use 'passclip X'.",
    "archive": "use 'passclip mv X archive/X'.",
    "gitlog": "use 'pass git log'.",
    "gpg_list": "use 'gpg -K'.",
    "gpg_gen": "use 'gpg --full-generate-key'.",
    "init": "use 'passclip setup'.",
    "wizard": "use 'passclip setup'.",
    "export-vault": "use 'passclip backup'.",
    "import-vault": "use 'passclip restore'.",
    "quit": "there is no shell to leave any more.",
    "exit": "there is no shell to leave any more.",
}


_HELP_GROUPS = (
    ("Look", ("ls", "find", "cat")),
    ("Change", ("add", "edit", "passwd", "mv", "cp", "rm", "undo")),
    ("Codes", ("otp",)),
    ("Keep", ("backup", "restore", "sync", "health")),
    ("Set up", ("setup", "import", "export", "config")),
    ("Scripts", ("run",)),
)


def _format_help() -> str:
    lines = [
        "usage: passclip <words>        copy a password (-u username, -o code, -s details)",
        "       passclip <command> ...",
        "",
        *(f"{label:<10}{'  '.join(cmds)}" for label, cmds in _HELP_GROUPS),
        "",
        "passclip help <command> explains one.",
    ]
    return "\n".join(lines) + "\n"


def build_parser() -> tuple[argparse.ArgumentParser, set]:
    """Build the CLI argument parser. Returns (parser, set of subcommand names).

    _main() uses the names to tell a command from words to search for.
    """
    # Without allow_abbrev=False, a mistyped --forc counts as --force.
    strict_parser = functools.partial(argparse.ArgumentParser, allow_abbrev=False)
    p = strict_parser(prog="passclip")
    p.format_help = _format_help
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", parser_class=strict_parser)

    def add(name: str, summary: str, example: str = "") -> argparse.ArgumentParser:
        return sub.add_parser(
            name,
            help=summary,
            description=summary,
            epilog=f"example:\n  {example}" if example else None,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )

    sp = add("cat", "Print an entry, by its exact name")
    sp.add_argument("entry")
    sp.add_argument("--clip", "-c", action="store_true", help="Copy to clipboard")
    sp.add_argument("--field", "-f", help="Show a specific field only")

    sp = add("add", "Add a new password entry")
    sp.add_argument("entry", nargs="?")
    sp.add_argument("--raw", action="store_true", help="Read raw content from stdin")
    sp.add_argument("--force", action="store_true", help="Replace an existing entry")

    sp = add(
        "passwd",
        "Change or generate an entry's password",
        "passclip passwd github\n  passclip passwd -g github",
    )
    sp.add_argument("words", nargs="*")
    sp.add_argument("--generate", "-g", action="store_true", help="Generate at once")
    sp.add_argument("--length", type=int, default=None, help="Password length")
    sp.add_argument("--no-symbols", "-n", action="store_true")

    sp = add("edit", "Edit an entry")
    sp.add_argument("words", nargs="*")
    edit_mode = sp.add_mutually_exclusive_group()
    edit_mode.add_argument("--field", help="Edit a specific field")
    edit_mode.add_argument("--editor", action="store_true", help="Open in $EDITOR")

    sp = add("mv", "Rename or move an entry or folder", "passclip mv web/github archive/")
    sp.add_argument("old", help="Entry or folder to move")
    sp.add_argument("new", help="New name or target folder")
    sp.add_argument("--force", "-f", action="store_true", help="Replace existing target entries")

    sp = add(
        "cp",
        "Copy an entry, or a folder with -r",
        "passclip cp web/github web/github-work\n  passclip cp -r web/ backup/",
    )
    sp.add_argument("old", help="Entry or folder to copy")
    sp.add_argument("new", help="New name or target folder")
    sp.add_argument("--recursive", "-r", action="store_true", help="Copy a folder and its entries")
    sp.add_argument("--force", "-f", action="store_true", help="Replace existing target entries")

    sp = add(
        "rm",
        "Delete an entry, or a folder with -r",
        "passclip rm github\n  passclip rm -r old/",
    )
    sp.add_argument("words", nargs="*")
    sp.add_argument("--recursive", "-r", action="store_true", help="Delete a folder")
    sp.add_argument("--force", "-f", action="store_true", help="Delete without confirming")

    sp = add("undo", "Reverse the last change")
    sp.add_argument("number", nargs="?", type=int, help="Record number from --list")
    sp.add_argument("--yes", action="store_true", help="Restore without confirming")
    sp.add_argument("--list", dest="list_records", action="store_true", help="List undo history")

    sp = add("backup", "Write all entries to one sealed file")
    sp.add_argument("path", nargs="?", help="File or folder; default: the folder used last")
    key_choice = sp.add_mutually_exclusive_group()
    key_choice.add_argument("--with-key", action="store_true", default=None)
    key_choice.add_argument("--no-key", dest="with_key", action="store_false")
    fd_help = "Read the passphrase from file descriptor N"
    sp.add_argument("--passphrase-fd", type=int, metavar="N", help=fd_help)

    sp = add("restore", "Bring a store back from a backup")
    sp.add_argument("file")
    sp.add_argument("--check", action="store_true", help="Only look whether the file is good")
    sp.add_argument("--replace", action="store_true", help="Set an existing store aside")
    sp.add_argument("--yes", action="store_true", help="Restore without confirming")
    sp.add_argument("--passphrase-fd", type=int, metavar="N", help=fd_help)

    sp = add("health", "What to fix first")
    sp.add_argument("--old", action="store_true", help="List passwords unchanged for 2+ years")

    sp = add("otp", "Generate TOTP code or add OTP to an entry")
    sp.add_argument("words", nargs="*")
    mode = sp.add_mutually_exclusive_group()
    mode.add_argument("--add", "-a", action="store_true", help="Add/update OTP secret on an entry")
    mode.add_argument(
        "--print",
        dest="print_code",
        action="store_true",
        help="Print code to stdout without copying",
    )

    sp = add("run", "Inject entry as env vars and run a command")
    sp.add_argument("entry")
    sp.add_argument("cmd", nargs=argparse.REMAINDER)

    add("sync", "Exchange changes with the git remote")

    sp = add(
        "import",
        "Import from CSV",
        "passclip < export.csv\n  gpg -d export.csv.gpg | passclip import",
    )
    sp.add_argument("file", nargs="?")
    sp.add_argument(
        "--dry-run", action="store_true", help="Preview what would be imported without writing"
    )
    sp.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing store entries without confirming",
    )

    sp = add(
        "export",
        "Write all entries as a readable CSV",
        "passclip > export.csv\n  passclip export --yes | gpg -c > export.csv.gpg",
    )
    sp.add_argument("--yes", action="store_true", help="Export without confirming")

    for name in ("ls", "find"):
        sp = add(name, "List entries")
        sp.add_argument("words", nargs="*")

    sp = add("setup", "Set up the password store, or check an existing one")
    sp.add_argument(
        "--check", action="store_true", help="Report problems without changing anything"
    )

    sp = add("config", "View or set config")
    sp.add_argument("key", nargs="?")
    sp.add_argument("value", nargs="?")

    sp = add("help", "Show all commands, or explain one")
    sp.add_argument("topic", nargs="?", help="Command to explain")

    return p, set(sub.choices)


def _drop_stdout() -> None:
    """Send stdout nowhere, so that Python does not try again to write what is left."""
    if sys.stdout is sys.__stdout__:
        with contextlib.suppress(OSError, ValueError):
            devnull = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(devnull, sys.stdout.fileno())
            finally:
                os.close(devnull)


def main() -> None:
    """Load the config, run the command, and turn errors into an exit status."""
    global _ERROR_SEEN
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:  # closed by the caller, as with >&-
            setattr(sys, name, open(os.devnull, "w"))  # noqa: SIM115
    _ERROR_SEEN = False  # the flag is per-invocation, not per-process
    try:
        # update() mutates the module-level dict in place, so every reference
        # (including test patches) stays valid
        CONFIG.update(load_config())
        _main()
        sys.stdout.flush()
    except KeyboardInterrupt:
        say("\nInterrupted.", "yellow")
        sys.exit(130)
    except EOFError:
        say("\nCancelled.", "yellow")
        sys.exit(1)
    except BrokenPipeError:
        _drop_stdout()
    except OSError as e:
        _drop_stdout()
        _error(str(e))
    # Many commands report a failure and return. Without this, a missing entry would
    # exit 0, and a script would go on.
    if _ERROR_SEEN:
        sys.exit(1)


def _main() -> None:
    """Dispatch to smart copy or a subcommand."""
    if len(sys.argv) == 1:
        in_file, out_file = _is_regular_file(sys.stdin), _is_regular_file(sys.stdout)
        if in_file and out_file:
            say("Cannot both import and export. Use 'passclip < file' or 'passclip > file'.")
            sys.exit(2)
        if in_file:
            cmd_import(None)
            return
        if out_file:
            cmd_export(yes=False)
            return
        in_st = _fstat(sys.stdin)
        hint = "Usage: passclip <words> [-u|-o|-s], or passclip help."
        if in_st is not None and stat.S_ISFIFO(in_st.st_mode):
            hint += " To import from a pipe: passclip import"
        smart_copy([], hint=hint)
        return

    first = sys.argv[1]
    if first == "--":
        smart_copy(sys.argv[2:])
        return

    # Quick-copy flags may come first, so look at the first word after them.
    word = next((a for a in sys.argv[1:] if a not in _SMART_FLAGS), "")
    if word in _REMOVED_COMMANDS:
        say(f"{word}: removed; {_REMOVED_COMMANDS[word]}")
        sys.exit(2)

    parser, known_commands = build_parser()
    if (first not in known_commands and not first.startswith("-")) or first in _SMART_FLAGS:
        if word in known_commands:
            say(f"{word} is a command. To search for it: passclip -- {word}")
            sys.exit(2)
        smart_copy(sys.argv[1:])
        return

    args = parser.parse_args()

    if not args.command:
        out(_format_help().removesuffix("\n"))

    elif args.command == "help":
        if not args.topic:
            out(_format_help().removesuffix("\n"))
            return
        [sub] = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
        if args.topic in sub.choices:
            out(sub.choices[args.topic].format_help().removesuffix("\n"))
        elif args.topic in _REMOVED_COMMANDS:
            say(f"{args.topic}: removed; {_REMOVED_COMMANDS[args.topic]}")
            sys.exit(2)
        else:
            say(f"Unknown command: '{clean(args.topic)}'. Run 'passclip help' to see all commands.")
            sys.exit(2)

    elif args.command == "cat":
        cmd_cat(args.entry, args.clip, args.field)

    elif args.command == "add":
        cmd_add(
            args.entry,
            structured=not args.raw,
            force=args.force,
        )

    elif args.command == "passwd":
        cmd_passwd(
            args.words,
            generate=args.generate,
            length=args.length,
            no_symbols=args.no_symbols,
        )

    elif args.command == "edit":
        cmd_edit(args.words, field=args.field, editor=args.editor)

    elif args.command == "mv":
        cmd_move_or_copy(args.old, args.new, copy_mode=False, force=args.force)

    elif args.command == "cp":
        cmd_move_or_copy(
            args.old, args.new, copy_mode=True, force=args.force, recursive=args.recursive
        )

    elif args.command == "rm":
        cmd_rm(args.words, force=args.force, recursive=args.recursive)

    elif args.command == "undo":
        cmd_undo(number=args.number, yes=args.yes, list_records=args.list_records)

    elif args.command == "backup":
        cmd_backup(args.path, args.with_key, args.passphrase_fd)

    elif args.command == "restore":
        cmd_restore(args.file, args.check, args.replace, args.yes, args.passphrase_fd)

    elif args.command == "health":
        cmd_health(old=args.old)

    elif args.command == "otp":
        if args.add:
            cmd_otp_add(args.words)
        else:
            cmd_otp(args.words, print_only=args.print_code)

    elif args.command == "run":
        remainder = args.cmd
        if remainder and remainder[0] == "--":
            remainder = remainder[1:]
        sys.exit(cmd_run(args.entry, remainder))

    elif args.command == "sync":
        cmd_sync()

    elif args.command == "import":
        cmd_import(args.file, dry_run=args.dry_run, force=args.force)

    elif args.command == "export":
        cmd_export(yes=args.yes)

    elif args.command in ("ls", "find"):
        cmd_ls(args.words)

    elif args.command == "setup":
        cmd_setup(check=args.check)

    elif args.command == "config":
        cmd_config(args.key, args.value)


if __name__ == "__main__":
    main()

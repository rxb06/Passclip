#!/usr/bin/env python3
"""
Passclip — A CLI built on top of `pass` that adds what it's missing.

Structured entries, clipboard auto-clear, TOTP, password health checks,
CSV import, encrypted backups, and an interactive shell.

Quick copy (the fast path):
  passclip gmail                    # Fuzzy match → copy password
  passclip gmail -u                 # Fuzzy match → copy username
  passclip gmail -o                 # Fuzzy match → copy OTP code
  passclip gmail -s                 # Fuzzy match → show entry

Full commands:
  passclip                          # Start interactive shell
  passclip get email/gmail --clip   # Copy to clipboard
  passclip insert web/github        # Add new entry (guided)
  passclip health                   # Password health report
  passclip otp --add web/github     # Add OTP to an entry
  passclip run aws/prod -- aws s3 ls  # Inject secrets as env vars
  passclip import passwords.csv     # Import from Bitwarden/LastPass
  passclip sync                     # Git pull + push
  passclip wizard                   # First-time setup

Shell shortcuts (inside the interactive shell):
  c gmail                           # Copy password (fuzzy)
  u gmail                           # Copy username (fuzzy)
  o gmail                           # Copy OTP code (fuzzy)
"""

__version__ = "1.5.2"

import argparse
import cmd
import contextlib
import csv
import fcntl
import hashlib
import hmac
import io
import json
import os
import re
import readline
import secrets
import shlex
import shutil
import string
import subprocess
import sys
import tarfile
import time
from datetime import datetime
from pathlib import Path

import cryptography.exceptions
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

console = Console()
# Errors go to stderr, never stdout: `get --field` writes the raw secret to
# stdout, and a script capturing it must not capture an error message instead.
err_console = Console(stderr=True)

# Set by _error(). main() turns it into a non-zero exit status so failures are
# visible to `set -e` scripts; the interactive shell resets it on exit.
_ERROR_SEEN = False


# Ctrl-C handling lives in main(): a module-level SIGINT handler that calls
# sys.exit() raises SystemExit instead of KeyboardInterrupt, which made every
# `except KeyboardInterrupt` in this file unreachable and killed the whole
# program at any prompt.

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

MAX_FIELD_LENGTH = 65_536  # 64 KB per entry field — prevents OOM from pasted data
MAX_ENTRY_NAME_LEN = 200
MAX_PATH_DEPTH = 10
PBKDF2_ITERATIONS = 600_000
CONFIG_PATH = Path.home() / ".config" / "passclip" / "config.json"


def _default_store_dir() -> str:
    """The store to use when `config pass_dir` has not been set.

    `pass` itself reads $PASSWORD_STORE_DIR, and docs/setup.md offers it as an
    alternative to `config pass_dir`, so it has to be the default here too —
    otherwise passclip would read and write its own default while `pass` used
    the environment, which is the split-brain store this default exists to
    avoid. An explicit pass_dir in config.json still wins, being the more
    specific setting of the two.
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
            console.print(
                f"[yellow]Warning: Could not parse config ({CONFIG_PATH}): {exc}[/yellow]\n"
                "[dim]Using defaults.[/dim]"
            )
            return DEFAULT_CONFIG.copy()
    # Warn on unrecognized keys (catches typos in config.json) — and actually
    # drop them, so the warning is true and typos don't persist forever
    unknown = set(cfg.keys()) - set(DEFAULT_CONFIG.keys())
    for key in sorted(unknown):
        console.print(f"[dim]Warning: unrecognized config key '{key}' — ignored.[/dim]")
        cfg.pop(key)
    # Validate bounds — an out-of-range value on disk falls back to the default
    for key in CONFIG_MINIMUMS:
        if _config_value_error(key, cfg.get(key)):
            cfg[key] = DEFAULT_CONFIG[key]
    return cfg


def save_config(config: dict) -> None:
    """Persist config to disk with 0o600 permissions."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(CONFIG_PATH.parent, 0o700)  # not umask-masked; repairs pre-existing dirs
    fd = os.open(str(CONFIG_PATH), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(config, f, indent=2)
    os.chmod(str(CONFIG_PATH), 0o600)  # ensure perms even if file pre-existed


# Import-safe default; main() merges the user's config file on startup via
# CONFIG.update(load_config()). Importing this module must not read files or
# print warnings (pytest collection, library use).
CONFIG: dict = DEFAULT_CONFIG.copy()

# ---------------------------------------------------------------------------
# Dependency detection
# ---------------------------------------------------------------------------


def check_dependencies() -> dict[str, bool]:
    """Detect which optional tools and packages are available."""
    # Only tools whose availability actually changes behaviour: fzf selects the
    # picker below. pass/gpg/git are reported by run_command when they are
    # missing, at the point of use, so a mid-session install is picked up.
    deps: dict[str, bool] = {"fzf": shutil.which("fzf") is not None}
    try:
        import pyperclip  # noqa: F401

        deps["pyperclip"] = True
    except ImportError:
        deps["pyperclip"] = False
    try:
        import pyotp  # noqa: F401

        deps["pyotp"] = True
    except ImportError:
        deps["pyotp"] = False
    return deps


DEPS = check_dependencies()

# ---------------------------------------------------------------------------
# Core helpers
# ---------------------------------------------------------------------------


# Only `pass` and `gpg` are ever argv[0] of a run_command call
_INSTALL_HINTS = {
    "pass": "brew install pass  |  sudo apt install pass",
    "gpg": "brew install gnupg  |  sudo apt install gnupg2",
}


def _child_env() -> dict[str, str]:
    """Environment for child processes, pinned to the configured password store.

    Without this, `pass` falls back to $PASSWORD_STORE_DIR or ~/.password-store
    while passclip's own filesystem reads use config's pass_dir — so a user with
    a non-default store would list one store and read/write another.
    """
    env = os.environ.copy()
    env["PASSWORD_STORE_DIR"] = str(CONFIG.get("pass_dir", Path.home() / ".password-store"))
    return env


def run_command(
    command_parts: list[str],
    interactive: bool = False,
    input_data: str | None = None,
    strip: bool = True,
) -> tuple[str, str, int]:
    """Run a subprocess safely (no shell=True). Returns (stdout, stderr, returncode).

    strip=False preserves stdout exactly — needed when the output is
    whitespace-significant (e.g. a password with leading/trailing spaces).
    """
    try:
        if interactive:
            result = subprocess.run(command_parts, env=_child_env())
            return "", "", result.returncode
        result = subprocess.run(
            command_parts,
            text=True,
            capture_output=True,
            input=input_data,
            check=False,
            env=_child_env(),
        )
        stdout = result.stdout.strip() if strip else result.stdout
        return stdout, result.stderr.strip(), result.returncode
    except UnicodeDecodeError:
        # text=True decodes as UTF-8; UnicodeDecodeError is a ValueError, so it
        # would otherwise escape every handler below and abort whole-store scans
        # (health, export-vault) on a single latin-1 entry.
        return "", f"Output of '{command_parts[0]}' is not valid UTF-8.", 1
    except FileNotFoundError:
        name = command_parts[0] if command_parts else "unknown"
        msg = f"Command not found: '{name}'. Is it installed and in PATH?"
        hint = _INSTALL_HINTS.get(name)
        if hint:
            msg += f" Install it with: {hint}"
        return "", msg, 127
    except PermissionError as e:
        return "", f"Permission denied running '{command_parts[0]}': {e}", 126
    except OSError as e:
        return "", f"OS error running '{command_parts[0]}': {e}", 1


def _insert_entry(entry: str, content: str) -> tuple[bool, str]:
    """Write content to a pass entry. Returns (success, error_message)."""
    _, err, rc = run_command(["pass", "insert", "-m", "-f", entry], input_data=content)
    return rc == 0, err


def _error(msg: str, hint: str = "") -> None:
    """Print a consistently formatted error message to stderr and flag failure."""
    global _ERROR_SEEN
    _ERROR_SEEN = True
    err_console.print(f"[red]Error:[/red] {msg}")
    if hint:
        err_console.print(f"[dim]{hint}[/dim]")


def _split_args(arg: str) -> list[str]:
    """Split shell-command arguments, honoring quotes.

    Entry names may legally contain spaces, so the shell accepts quoting
    ('get "web/my site"'). Unbalanced quotes (an apostrophe is also legal in
    names) fall back to plain whitespace splitting instead of crashing.
    """
    try:
        return shlex.split(arg)
    except ValueError:
        return arg.split()


@contextlib.contextmanager
def _no_history():
    """Keep typed values (usernames, notes) out of readline history.

    Prompt.ask without password=True goes through input(), which appends to
    readline history; in shell mode that history is persisted to disk.
    """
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
    if name.count("/") > MAX_PATH_DEPTH:
        return False, f"Entry name has too many path components (max {MAX_PATH_DEPTH})."
    # Reject shell metacharacters and dangerous characters
    if any(c in name for c in "`$(){}|;&<>!\\\x00"):
        return False, "Entry name contains invalid characters."
    # Reject control characters
    if any(ord(c) < 32 for c in name):
        return False, "Entry name contains control characters."
    return True, ""


def get_all_entries() -> list[str]:
    """Return all pass entry paths, sorted."""
    pass_dir = Path(CONFIG.get("pass_dir", Path.home() / ".password-store"))
    if not pass_dir.exists():
        console.print(f"[yellow]Password store not found: {pass_dir}[/yellow]")
        console.print("[dim]Run 'wizard' to set up, or 'config pass_dir /path/to/store'[/dim]")
        return []
    entries = []
    resolved_root = pass_dir.resolve()
    for f in pass_dir.rglob("*.gpg"):
        # Skip symlinks and paths that escape the store (via directory symlinks)
        if f.is_symlink() or not f.resolve().is_relative_to(resolved_root):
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


def get_gpg_keys() -> list[tuple[str, str]]:
    """Return list of (key_id, user_info) for all GPG public keys."""
    out, _, _ = run_command(["gpg", "--list-keys", "--keyid-format", "LONG"])
    keys: list[tuple[str, str]] = []
    for line in out.splitlines():
        if line.startswith("pub"):
            try:
                parts = line.split()
                key_info = parts[1]
                key_id = key_info.split("/")[1] if "/" in key_info else key_info
                user_info = " ".join(parts[2:])
                keys.append((key_id, user_info))
            except IndexError:
                continue
    return keys


# ---------------------------------------------------------------------------
# Fuzzy selection
# ---------------------------------------------------------------------------


def fuzzy_select(entries: list[str], prompt_text: str = "Select entry") -> str | None:
    """Pick an entry using fzf if available, otherwise a numbered list."""
    if not entries:
        console.print("[yellow]No entries found.[/yellow]")
        return None

    if DEPS.get("fzf"):
        try:
            result = subprocess.run(
                ["fzf", "--prompt", f"{prompt_text}: ", "--height", "40%", "--reverse", "--border"],
                input="\n".join(entries),
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                return result.stdout.strip()
            return None
        except (FileNotFoundError, subprocess.SubprocessError):
            pass

    # Fallback: numbered list with optional text filter
    filtered = entries
    if len(entries) > 15:
        term = Prompt.ask("[dim]Filter[/dim] (Enter for all)", default="")
        if term:
            filtered = [e for e in entries if term.lower() in e.lower()]
            if not filtered:
                console.print(f"[yellow]No entries matching '{term}'.[/yellow]")
                return None
    table = Table(show_header=False, box=box.SIMPLE)
    table.add_column("#", style="dim", width=4)
    table.add_column("Entry", style="green")
    for i, entry in enumerate(filtered, 1):
        table.add_row(str(i), escape(entry))
    console.print(table)
    try:
        choice = IntPrompt.ask(f"{prompt_text} (number, 0 to cancel)", default=0)
        if 1 <= choice <= len(filtered):
            return filtered[choice - 1]
    except (KeyboardInterrupt, ValueError):
        pass
    return None


# ---------------------------------------------------------------------------
# Clipboard
# ---------------------------------------------------------------------------


# Native clipboard tools and their paired paste commands. The pairs let the
# clearer verify clipboard content before wiping it, mirroring the pyperclip
# path.
_CLIPBOARD_TOOLS = {
    "pbcopy": {"copy": ["pbcopy"], "paste": ["pbpaste"]},
    "xclip": {
        "copy": ["xclip", "-selection", "clipboard"],
        "paste": ["xclip", "-selection", "clipboard", "-o"],
    },
    "wl-copy": {"copy": ["wl-copy"], "paste": ["wl-paste"]},
}

# Clear scripts run in a detached child. The secret arrives over stdin (never
# argv or env — pipes do not show up in `ps` or /proc/<pid>/environ). The
# comparison is done on UTF-8 bytes: hmac.compare_digest raises TypeError on
# non-ASCII str operands, which would silently skip the clear.
_PYPERCLIP_CLEAR_SCRIPT = (
    "import hmac, os, sys, time\n"
    "try:\n"
    "    data = sys.stdin.buffer.read()\n"
    "    import pyperclip\n"
    "    s = int(os.environ.get('_PASSCLIP_CLIP_TIMEOUT', '45'))\n"
    "    time.sleep(s)\n"
    "    cur = (pyperclip.paste() or '').encode('utf-8', 'surrogatepass')\n"
    "    if hmac.compare_digest(cur, data):\n"
    "        pyperclip.copy('')\n"
    "except Exception:\n"
    "    pass\n"
)

# Native variant: verify via the paired paste tool. If the clipboard cannot
# be read at all, clear anyway — failing safe for the secret.
_NATIVE_CLEAR_SCRIPT = (
    "import hmac, os, subprocess, sys, time\n"
    "data = sys.stdin.buffer.read()\n"
    "s = int(os.environ.get('_PASSCLIP_CLIP_TIMEOUT', '45'))\n"
    "time.sleep(s)\n"
    "def clear():\n"
    "    subprocess.run({copy_cmd!r}, input=b'', capture_output=True)\n"
    "try:\n"
    "    r = subprocess.run({paste_cmd!r}, capture_output=True, timeout=5)\n"
    "    match = (hmac.compare_digest(r.stdout, data)\n"
    "             or hmac.compare_digest(r.stdout.rstrip(b'\\n'), data))\n"
    "    if r.returncode != 0 or match:\n"
    "        clear()\n"
    "except Exception:\n"
    "    clear()\n"
)


def _spawn_clipboard_clear(text: str, timeout: int, mechanism: str) -> bool:
    """Spawn a detached process that clears the clipboard after `timeout` seconds.

    Returns True only if the clearer was actually started — the caller must not
    promise an auto-clear that will never happen.

    A daemon thread would be killed the instant the CLI process exits after
    copying.  This subprocess uses start_new_session=True so it survives the
    parent process.  The sensitive text is handed to the child over a stdin
    pipe — unlike argv or environment variables, pipes are not visible in
    `ps` output or /proc/<pid>/environ.

    `mechanism` is how the copy actually happened ("pyperclip" or a native
    tool name), so the clearer verifies through the same channel instead of
    guessing from what is importable.
    """
    if mechanism == "pyperclip":
        script = _PYPERCLIP_CLEAR_SCRIPT
    else:
        tools = _CLIPBOARD_TOOLS.get(mechanism)
        if not tools:
            return False
        script = _NATIVE_CLEAR_SCRIPT.format(copy_cmd=tools["copy"], paste_cmd=tools["paste"])

    env = os.environ.copy()
    env["_PASSCLIP_CLIP_TIMEOUT"] = str(max(1, int(timeout)))
    try:
        # -P keeps the current directory off sys.path. Without it, an hmac.py
        # sitting in the cwd gets imported and can read the secret from stdin.
        proc = subprocess.Popen(
            [sys.executable, "-P", "-c", script],
            stdin=subprocess.PIPE,
            env=env,
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except (FileNotFoundError, OSError):
        return False
    try:
        proc.stdin.write(text.encode("utf-8", "surrogatepass"))
        proc.stdin.close()
    except (BrokenPipeError, OSError):
        return False
    return True


def copy_to_clipboard(text: str, timeout: int | None = None) -> bool:
    """Copy text to clipboard and schedule auto-clear after `timeout` seconds."""
    timeout = timeout if timeout is not None else CONFIG.get("clip_timeout", 45)
    mechanism: str | None = None

    if DEPS.get("pyperclip"):
        import pyperclip

        try:
            pyperclip.copy(text)
            mechanism = "pyperclip"
        except (OSError, RuntimeError):
            pass

    if mechanism is None:
        for tool, cmds in _CLIPBOARD_TOOLS.items():
            if shutil.which(tool):
                try:
                    # Explicit UTF-8 bytes, not text=True: the clearer compares
                    # against utf-8 bytes, and under a non-UTF-8 locale a
                    # non-ASCII password would never match and never be cleared.
                    # DEVNULL, not capture_output: xclip/wl-copy fork a child
                    # that holds the selection and inherits the pipes, so
                    # reading them to EOF hangs until the selection is lost.
                    subprocess.run(
                        cmds["copy"],
                        input=text.encode("utf-8", "surrogatepass"),
                        check=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                    )
                    mechanism = tool
                    break
                except (FileNotFoundError, subprocess.SubprocessError):
                    continue

    if mechanism is None:
        _error(
            "No clipboard tool found.",
            "Install pyperclip: [cyan]pip install pyperclip[/cyan]",
        )
        return False

    if _spawn_clipboard_clear(text, timeout, mechanism):
        console.print(
            f"[green]Copied to clipboard.[/green] Auto-clearing in [bold]{timeout}s[/bold]..."
        )
    else:
        console.print("[green]Copied to clipboard.[/green]")
        console.print(
            "[yellow]Warning: could not schedule the auto-clear — "
            "clear your clipboard manually when you are done.[/yellow]"
        )
    return True


def _read_clipboard() -> str | None:
    """Read current clipboard content. Returns None on failure."""
    if DEPS.get("pyperclip"):
        import pyperclip

        try:
            val = pyperclip.paste()
            if val:
                return val.strip()
        except (OSError, RuntimeError):
            pass
    for cmd_args in [["pbpaste"], ["xclip", "-selection", "clipboard", "-o"], ["wl-paste"]]:
        if shutil.which(cmd_args[0]):
            try:
                r = subprocess.run(cmd_args, capture_output=True, text=True, timeout=3)
                if r.returncode == 0 and r.stdout.strip():
                    return r.stdout.strip()
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue
    return None


# ---------------------------------------------------------------------------
# Structured entry format
#
# Passcli stores free-form text. Passclip treats the first line as the password
# and subsequent lines as "key: value" metadata (username, url, email, notes).
# This is compatible with pass-import and most pass extensions.
# ---------------------------------------------------------------------------


# A field key is a single identifier-shaped token. Prose that happens to
# contain ': ' ("Backup codes: ask ops") stays a note instead of silently
# becoming a field that format_entry then hoists above the notes block.
_FIELD_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}\Z")


def parse_entry(content: str) -> dict[str, str]:
    """Parse a pass entry into a dict. First line is 'password', rest are 'key: value' pairs."""
    lines = content.splitlines()
    data: dict[str, str] = {"password": lines[0] if lines else ""}
    for line in lines[1:]:
        key, sep, value = line.partition(": ")
        if sep and _FIELD_KEY_RE.match(key.strip()):
            data[key.strip().lower()] = value.strip()
        elif line.strip():
            data.setdefault("notes", "")
            data["notes"] += line + "\n"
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


def get_entry_raw(entry: str) -> tuple[str | None, str | None]:
    """Return (content, error). content is None on failure."""
    # strip=False: a password may legitimately start or end with whitespace —
    # only the newline `pass show` appends gets removed
    out, err, rc = run_command(["pass", "show", entry], strip=False)
    out = out.rstrip("\n")
    if rc != 0 or not out:
        # escape at construction: these messages flow into markup-rendered
        # _error() calls, and entry names may legally contain '[' and ']';
        # the [bold]…[/bold] hints stay literal markup on purpose
        msg = err or ""
        lower = msg.lower()
        if "is not in the password store" in lower or (not msg and not out):
            return None, (
                f"Entry '{escape(entry)}' not found. Run [bold]ls[/bold] to see available entries."
            )
        if "decryption failed" in lower or "no secret key" in lower:
            return (
                None,
                f"Cannot decrypt '{escape(entry)}'. "
                "Is your GPG key unlocked? Try: gpg --card-status",
            )
        if "public key" in lower or "unusable public key" in lower:
            return (
                None,
                f"GPG key error for '{escape(entry)}'. "
                "Run [bold]gpg_list[/bold] to check your keys.",
            )
        return None, escape(msg) or f"Entry '{escape(entry)}' not found."
    return out, None


# ---------------------------------------------------------------------------
# Password generation
# ---------------------------------------------------------------------------


def generate_password(length: int = 20, symbols: bool = True) -> str:
    """Generate a cryptographically secure random password."""
    length = max(length, 8)  # enforce minimum
    alphabet = string.ascii_letters + string.digits
    if symbols:
        alphabet += string.punctuation
    # Ensure at least one of each required character type
    pw = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
    ]
    if symbols:
        pw.append(secrets.choice(string.punctuation))
    pw += [secrets.choice(alphabet) for _ in range(length - len(pw))]
    # Shuffle to avoid predictable positions
    result = list(pw)
    secrets.SystemRandom().shuffle(result)
    return "".join(result)


# ---------------------------------------------------------------------------
# Password strength
# ---------------------------------------------------------------------------


def password_strength(password: str) -> tuple[int, str, str]:
    """Return (score 0-4, label, rich_color)."""
    if not password:
        return 0, "Empty", "red"
    score = 0
    n = len(password)
    if n >= 8:
        score += 1
    if n >= 14:
        score += 1
    if n >= 20:
        score += 1
    variety = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if variety >= 3:
        score += 1
    if variety == 4:
        score += 1
    score = min(score, 4)
    labels = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]
    colors = ["red", "red", "yellow", "green", "bright_green"]
    return score, labels[score], colors[score]


def strength_bar(score: int, color: str) -> str:
    """Return a rich-formatted bar visualization of password strength (0-4)."""
    return f"[{color}]{'█' * (score + 1)}{'░' * (4 - score)}[/{color}]"


def _strength_table(rows: list[dict], dup_set: set) -> Table:
    """Entry/Strength/Len/Dup table shared by the health report's sections."""
    t = Table(box=box.SIMPLE)
    t.add_column("Entry", style="cyan")
    t.add_column("Strength", justify="center")
    t.add_column("Len", justify="right", style="dim")
    t.add_column("Dup", justify="center")
    for r in rows:
        dup = "[red]YES[/red]" if r["entry"] in dup_set else ""
        t.add_row(
            escape(r["entry"]),
            strength_bar(r["score"], r["color"]) + f" {r['label']}",
            str(r["len"]),
            dup,
        )
    return t


# ---------------------------------------------------------------------------
# OTP helpers
# ---------------------------------------------------------------------------


def _extract_otp_secret(data: dict[str, str]) -> str | None:
    """Find an OTP secret under any of its common field names (or any
    otpauth:// value)."""
    secret = data.get("otp") or data.get("totp") or data.get("secret") or data.get("otpauth")
    if not secret:
        # Fall back to a URI pasted into a free-form field. parse_entry folds
        # every note line into one 'notes' blob, so match per line — returning
        # the whole blob would hand _make_totp the URI plus every note after it.
        for val in data.values():
            for line in (val or "").splitlines():
                if line.startswith("otpauth://"):
                    return line.strip()
    return secret


def _make_totp(secret: str):
    """Build a pyotp TOTP from either a raw base32 secret or an otpauth:// URI."""
    import warnings

    import pyotp

    # pyotp >= 2.12.4 warns on any secret under 128 bits, but many services
    # (GitHub among them) issue 80-bit, 16-character seeds and the user cannot
    # change that, so the warning would only add noise to stderr on every code. Older pyotp
    # has no such class; the getattr keeps the filter a no-op there.
    insecure = getattr(pyotp, "InsecureSecretWarning", None)
    with warnings.catch_warnings():
        if insecure is not None:
            warnings.simplefilter("ignore", insecure)
        otp = (
            pyotp.parse_uri(secret)
            if secret.startswith("otpauth://")
            else pyotp.TOTP(secret.upper().replace(" ", ""))
        )
    # parse_uri also returns HOTP objects, which have no .now() — reject them
    # here rather than as an AttributeError traceback at code-generation time.
    if not isinstance(otp, pyotp.TOTP):
        raise ValueError("Only TOTP secrets are supported (this URI is HOTP).")
    return otp


# ---------------------------------------------------------------------------
# Feature commands
# ---------------------------------------------------------------------------


def _copy_username(entry: str) -> None:
    """Copy an entry's username (falling back to email) to the clipboard.

    The single implementation behind `u`, smart copy -u, and the action menu.
    """
    content, error = get_entry_raw(entry)
    if error:
        _error(error)
        return
    data = parse_entry(content)
    val = data.get("username") or data.get("email", "")
    if val:
        copy_to_clipboard(val)
    else:
        console.print(f"[yellow]No username or email found in '{escape(entry)}'.[/yellow]")


def cmd_get(
    entry: str | None = None,
    clip: bool = False,
    field: str | None = None,
    interactive_followup: bool = False,
) -> None:
    """Retrieve a password entry, display it or copy to clipboard."""
    if not entry:
        entries = get_all_entries()
        entry = fuzzy_select(entries, "Select entry")
        if not entry:
            return

    content, error = get_entry_raw(entry)
    if error:
        _error(error)
        return

    data = parse_entry(content)

    if field:
        value = data.get(field.lower())
        if value is None:
            _error(f"Field '{escape(field)}' not found in entry '{escape(entry)}'.")
            return
        if clip:
            copy_to_clipboard(value)
        else:
            # Raw output: --field is the scripting path — no markup parsing,
            # no line wrapping, byte-exact value
            sys.stdout.write(value + "\n")
        return

    if clip:
        copy_to_clipboard(data["password"])
        return

    # Rich display — every stored value is escaped: a password containing
    # markup-like text (e.g. 'p[/]w') must render literally, not crash or
    # display corrupted
    score, label, color = password_strength(data["password"])
    lines = [f"[bold]Password:[/bold] {escape(data['password'])}"]
    for key in ("username", "email", "url"):
        if data.get(key):
            lines.append(f"[cyan]{key.capitalize()}:[/cyan] {escape(data[key])}")
    skip = {"password", "username", "email", "url", "notes"}
    for key, val in data.items():
        if key not in skip:
            lines.append(f"[magenta]{escape(key)}:[/magenta] {escape(val)}")
    if data.get("notes"):
        lines.append(f"[dim]Notes:[/dim] {escape(data['notes'].strip())}")
    lines.append(f"\n{strength_bar(score, color)} [dim]{label}[/dim]")
    console.print(
        Panel(
            "\n".join(lines), title=f"[bold cyan]{escape(entry)}[/bold cyan]", border_style="cyan"
        )
    )

    if interactive_followup:
        hint_parts = ["[dim][cyan]c[/cyan]=copy password"]
        if data.get("username") or data.get("email"):
            hint_parts.append("[cyan]u[/cyan]=username")
        if data.get("url"):
            hint_parts.append("[cyan]l[/cyan]=URL")
        hint_parts.append("Enter=done[/dim]")
        console.print("  " + "  ".join(hint_parts))
        try:
            choice = Prompt.ask("", default="").strip().lower()
        except KeyboardInterrupt:
            return
        if choice == "c":
            copy_to_clipboard(data["password"])
        elif choice == "u":
            val = data.get("username") or data.get("email", "")
            if val:
                copy_to_clipboard(val)
        elif choice == "l" and data.get("url"):
            copy_to_clipboard(data["url"])


def cmd_insert(entry: str | None = None, structured: bool = True) -> None:
    """Add a new password entry with guided prompts."""
    if not entry:
        entry = Prompt.ask("[cyan]Entry name[/cyan] (e.g. web/github, email/work)")
    ok, err = validate_entry_name(entry)
    if not ok:
        _error(escape(err))
        return

    # `pass insert -f` overwrites silently; ask first, like plain `pass` does
    if entry in get_all_entries() and not Confirm.ask(
        f"[yellow]'{escape(entry)}' already exists. Overwrite?[/yellow]",
        default=False,
    ):
        console.print("[dim]Cancelled.[/dim]")
        return

    if structured:
        console.print(
            Panel(
                "Fill in the fields below. Press Enter to skip optional fields.\n"
                "Leave password blank to auto-generate one.",
                title="[bold cyan]New Entry[/bold cyan]",
                border_style="cyan",
            )
        )
        password = Prompt.ask(
            "[bold]Password[/bold] (Enter to generate)", password=True, default=""
        )
        if not password:
            length = IntPrompt.ask(
                "[dim]Length[/dim]",
                default=CONFIG.get("default_password_length", 20),
            )
            use_symbols = Confirm.ask("[dim]Include symbols?[/dim]", default=True)
            password = generate_password(length, use_symbols)  # credactor:ignore
            # escape: generated passwords contain '[' and ']' freely, and an
            # unescaped '[/xyz]' run is parsed as a rich closing tag and crashes
            console.print(f"[green]Generated:[/green] {escape(password)}")  # credactor:ignore
        score, label, color = password_strength(password)
        console.print(f"  Strength: {strength_bar(score, color)} [dim]{label}[/dim]")
        with _no_history():
            username = Prompt.ask("[dim]Username[/dim]", default="")
            email = Prompt.ask("[dim]Email[/dim]", default="")
            url = Prompt.ask("[dim]URL[/dim]", default="")
            notes = Prompt.ask("[dim]Notes[/dim]", default="")
        otp_secret = ""
        if DEPS.get("pyotp"):
            otp_secret = Prompt.ask(
                "[dim]OTP secret[/dim] (Enter to skip)", password=True, default=""
            )
            if otp_secret:
                # Same strict validation as `otp add` — the old inline check
                # accepted secrets that crashed at code-generation time
                otp_err = _validate_otp_secret(otp_secret)
                if otp_err:
                    console.print(f"[yellow]Invalid OTP secret, skipping: {otp_err}[/yellow]")
                    otp_secret = ""
                else:
                    console.print("[green]OTP secret validated.[/green]")
        # Enforce field length limits to prevent OOM from pasted data
        for fname, fval in [
            ("password", password),
            ("username", username),
            ("email", email),
            ("url", url),
            ("notes", notes),
            ("otp", otp_secret),
        ]:
            if len(fval) > MAX_FIELD_LENGTH:
                _error(f"Field '{fname}' exceeds {MAX_FIELD_LENGTH} bytes. Aborting.")
                return
        data: dict[str, str] = {"password": password}
        if username:
            data["username"] = username
        if email:
            data["email"] = email
        if url:
            data["url"] = url
        if otp_secret:
            data["otp"] = otp_secret
        if notes:
            data["notes"] = notes
        content = format_entry(data)
    else:
        console.print("Paste/type entry content (Ctrl-D to finish):")
        try:
            content = sys.stdin.read()
        except KeyboardInterrupt:
            console.print("[yellow]Cancelled.[/yellow]")
            return

    ok, err = _insert_entry(entry, content)
    if ok:
        console.print(f"[green]Saved '[bold]{escape(entry)}[/bold]' successfully.[/green]")
    else:
        _error(escape(err))


def cmd_generate(
    entry: str | None = None,
    length: int | None = None,
    no_symbols: bool = False,
    clip: bool = False,
) -> None:
    """Generate a random password for an entry."""
    if not entry:
        entry = Prompt.ask("[cyan]Entry name[/cyan]")
    ok, err = validate_entry_name(entry)
    if not ok:
        _error(escape(err))
        return
    if not length:
        length = IntPrompt.ask("Length", default=CONFIG.get("default_password_length", 20))

    # -f on an existing entry rewrites the file to contain only the new
    # password, destroying username/url/notes and any stored OTP seed. -i
    # replaces the first line in place and is the only safe flag for a
    # rotation; -f stays for genuinely new entries (it also skips a prompt
    # that cannot be answered when stdin is not a terminal).
    rotating = entry in get_all_entries()
    args = ["pass", "generate", "-i" if rotating else "-f"]
    if no_symbols:
        args.append("-n")
    args += [entry, str(length)]

    out, err, rc = run_command(args)
    if rc != 0:
        if "No public key" in err or "encryption failed" in err:
            _error(
                "GPG encryption failed.",
                "Run [bold]init[/bold] to set up your password store.",
            )
        else:
            _error(escape(err))
        return

    console.print(f"[green]Generated password for '[bold]{escape(entry)}[/bold]'.[/green]")
    content, error = get_entry_raw(entry)
    if content:
        pw = parse_entry(content)["password"]
        score, label, color = password_strength(pw)
        if clip:
            copy_to_clipboard(pw)
        else:
            # escape: generated passwords can contain '[' and ']'. Shows the
            # just-generated password to the user (not a stored credential).
            console.print(f"  Password: {escape(pw)}")  # credactor:ignore
        console.print(f"  Strength: {strength_bar(score, color)} [dim]{label}[/dim]")


def cmd_health() -> None:
    """Scan all entries for password strength and duplicates."""
    entries = get_all_entries()
    if not entries:
        console.print("[yellow]No entries found in the password store.[/yellow]")
        return

    console.print(f"\n[bold]Scanning [cyan]{len(entries)}[/cyan] entries...[/bold]\n")

    results = []
    hash_map: dict[str, list[str]] = {}
    errors = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        console=console,
    ) as progress:
        task = progress.add_task("Analysing...", total=len(entries))
        for entry in entries:
            progress.update(task, description=f"Scanning {escape(entry)}...")
            content, error = get_entry_raw(entry)
            if error or not content:
                errors.append(entry)
                progress.advance(task)
                continue
            data = parse_entry(content)
            pw = data.get("password", "")
            score, label, color = password_strength(pw)
            phash = hashlib.sha256(pw.encode()).hexdigest()  # noqa: S324 - duplicate detection only, not password storage
            hash_map.setdefault(phash, []).append(entry)
            results.append(
                {
                    "entry": entry,
                    "score": score,
                    "label": label,
                    "color": color,
                    "len": len(pw),
                    "hash": phash,
                }
            )
            progress.advance(task)

    dup_groups = {h: g for h, g in hash_map.items() if len(g) > 1}
    dup_set = {e for g in dup_groups.values() for e in g}
    results.sort(key=lambda r: r["score"])

    weak = [r for r in results if r["score"] <= 1]
    fair = [r for r in results if r["score"] == 2]
    strong = [r for r in results if r["score"] >= 3]

    console.print(
        Panel(
            f"[green]Strong:[/green] {len(strong)}   "
            f"[yellow]Fair:[/yellow] {len(fair)}   "
            f"[red]Weak:[/red] {len(weak)}   "
            f"[magenta]Duplicates:[/magenta] {len(dup_set)}   "
            f"[dim]Errors:[/dim] {len(errors)}",
            title="[bold]Password Health Report[/bold]",
        )
    )

    if weak:
        console.print("\n[bold red]Weak Passwords[/bold red] (update these):")
        console.print(_strength_table(weak, dup_set))
        console.print(
            "[dim]  Tip: run [bold]generate <entry>[/bold] to replace with a strong password[/dim]"
        )

    if fair:
        console.print("\n[bold yellow]Fair Passwords[/bold yellow] (consider upgrading):")
        console.print(_strength_table(fair, dup_set))

    if dup_groups:
        console.print("\n[bold magenta]Duplicate Passwords[/bold magenta]:")
        for i, (_, group) in enumerate(list(dup_groups.items())[:10], 1):
            console.print(
                f"  Group {i}: " + "  |  ".join(f"[cyan]{escape(e)}[/cyan]" for e in group)
            )
        if len(dup_groups) > 10:
            console.print(f"  [dim]… and {len(dup_groups) - 10} more duplicate groups[/dim]")
        console.print("[dim]  Tip: use unique passwords for each account[/dim]")

    if errors:
        console.print(
            f"\n[dim]Could not decrypt {len(errors)} entries (wrong key or locked agent).[/dim]"
        )


def cmd_otp(entry: str | None = None) -> None:
    """Generate a TOTP code from a stored OTP secret."""
    if not DEPS.get("pyotp"):
        _error("pyotp not installed.", "Run: [cyan]pip install pyotp[/cyan]")
        return

    if not entry:
        entries = get_all_entries()
        entry = fuzzy_select(entries, "Select OTP entry")
        if not entry:
            return

    content, error = get_entry_raw(entry)
    if error:
        _error(error)
        return

    data = parse_entry(content)
    secret = _extract_otp_secret(data)

    if not secret:
        _error(
            f"No OTP secret in '{escape(entry)}'.",
            f"Run [bold]passclip otp --add {escape(entry)}[/bold] to set one up.",
        )
        return

    # Construction and .now() both stay inside the try: depending on the pyotp
    # version, a bad secret raises in the constructor or only at .now().
    try:
        code = _make_totp(secret).now()
    except Exception as e:
        _error(f"Invalid OTP secret: {escape(str(e))}")
        return

    remaining = 30 - (int(time.time()) % 30)
    console.print(
        Panel(
            f"[bold green]{code[: len(code) // 2]} {code[len(code) // 2 :]}[/bold green]\n"
            f"[dim]Valid for {remaining}s  |  {escape(entry)}[/dim]",
            title="[bold]OTP Code[/bold]",
            border_style="green",
        )
    )
    copy_to_clipboard(code, timeout=remaining + 2)


def _validate_otp_secret(secret: str) -> str | None:
    """Validate an OTP secret string. Returns error message or None if valid."""
    import base64

    if not secret.startswith("otpauth://"):
        cleaned = secret.upper().replace(" ", "")
        if len(cleaned) < 16:
            return "OTP secret is too short (minimum 16 characters)."
        # Pad before decoding: pyotp pads internally but base64.b32decode does
        # not, so an ordinary 26-character seed would be rejected as invalid.
        try:
            base64.b32decode(cleaned + "=" * (-len(cleaned) % 8), casefold=True)
        except ValueError:  # binascii.Error is a ValueError subclass
            return "OTP secret is not valid base32."
    # The real test is whether it can produce a code: older pyotp is lazy, so a
    # constructor that succeeds proves nothing there.
    try:
        _make_totp(secret).now()
    except Exception as e:
        return str(e)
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


def cmd_otp_add(entry: str | None = None) -> None:
    """Add or update an OTP secret on an existing entry."""
    if not DEPS.get("pyotp"):
        _error("pyotp not installed.", "Run: [cyan]pip install pyotp[/cyan]")
        return

    if not entry:
        entries = get_all_entries()
        entry = fuzzy_select(entries, "Select entry to add OTP")
        if not entry:
            return

    # Check if entry exists
    content, error = get_entry_raw(entry)
    if error:
        _error(error)
        return

    data = parse_entry(content)
    if _extract_otp_secret(data):
        console.print(f"[yellow]'{escape(entry)}' already has an OTP secret configured.[/yellow]")
        if not Confirm.ask("Overwrite?", default=False):
            return

    # Try clipboard first
    secret = None
    clip = _read_clipboard()
    if clip:
        is_otpauth = clip.startswith("otpauth://")
        # Check if it looks like a base32 secret (letters A-Z, 2-7, spaces)
        looks_like_base32 = len(clip) >= 16 and all(
            c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567= " for c in clip.upper()
        )
        if is_otpauth or looks_like_base32:
            # Redact: a base32 TOTP seed is bearer 2FA material — never echo
            # it in full into terminal scrollback.
            preview = f"{clip[:4]}… ({len(clip)} chars)"
            console.print(f"[dim]Found in clipboard:[/dim] {preview}")
            if Confirm.ask("Use this as the OTP secret?", default=True):
                err = _validate_otp_secret(clip)
                if err:
                    console.print(
                        f"[yellow]Clipboard value is not a valid OTP secret: {escape(err)}[/yellow]"
                    )
                else:
                    secret = clip

    # Manual input if clipboard didn't work
    if not secret:
        console.print("[dim]Paste your OTP secret (base32 key) or otpauth:// URI.[/dim]")
        raw = Prompt.ask("[cyan]OTP secret[/cyan]", password=True)
        if not raw or not raw.strip():
            console.print("[yellow]Cancelled.[/yellow]")
            return
        raw = raw.strip()
        err = _validate_otp_secret(raw)
        if err:
            _error(f"Invalid OTP secret: {escape(err)}")
            return
        secret = raw

    # Targeted line edit — never re-serialize the whole entry. pass files are
    # free-form by design; a parse/format roundtrip would lowercase keys,
    # reorder lines, and relocate notes, breaking other tools' expectations.
    lines = content.splitlines()
    replaced = [ln for ln in lines[1:] if _is_otp_field_line(ln)]
    kept = lines[:1] + [ln for ln in lines[1:] if not _is_otp_field_line(ln)]
    if replaced:
        # Name the keys only — never echo the values, they are 2FA material
        keys = ", ".join(sorted({ln.partition(":")[0].strip().lower() for ln in replaced}))
        console.print(f"[yellow]Replacing existing OTP field(s): {escape(keys)}[/yellow]")
    new_content = "\n".join(kept + [f"otp: {secret}"]) + "\n"
    ok, err = _insert_entry(entry, new_content)
    if not ok:
        _error(f"Failed to save: {escape(err)}")
        return

    # Show the first code as confirmation
    try:
        totp = _make_totp(secret)
        code = totp.now()
        remaining = 30 - (int(time.time()) % 30)
        console.print(
            Panel(
                f"[green]OTP configured for[/green] [bold]{escape(entry)}[/bold]\n\n"
                f"[bold green]{code[: len(code) // 2]} {code[len(code) // 2 :]}[/bold green]\n"
                f"[dim]Valid for {remaining}s[/dim]",
                title="[bold]OTP Added[/bold]",
                border_style="green",
            )
        )
        copy_to_clipboard(code, timeout=remaining + 2)
    except Exception as e:
        console.print(f"[green]OTP secret saved to '{escape(entry)}'.[/green]")
        console.print(f"[yellow]Warning: could not generate first code: {escape(str(e))}[/yellow]")


def cmd_run(entry: str, command: list[str]) -> int:
    """
    Inject a pass entry's fields as environment variables, then run `command`.

    Field mapping:  password -> PASS_PASSWORD
                    username -> PASS_USERNAME
                    url      -> PASS_URL  (etc.)

    Returns the child's exit code (127 if the command was not found) so the
    CLI can propagate it via sys.exit while the interactive shell keeps
    running.
    """
    if not command:
        _error("No command supplied after entry.", "Usage: run <entry> -- <command>")
        return 2

    content, error = get_entry_raw(entry)
    if error:
        _error(error)
        return 1

    data = parse_entry(content)
    env = os.environ.copy()
    injected = []
    for key, value in data.items():
        # Env var names must be [A-Z0-9_] — a 'recovery code' field would
        # otherwise produce a variable no shell can reference
        env_key = "PASS_" + "".join(
            c if (c.isascii() and c.isalnum()) else "_" for c in key.upper()
        )
        env[env_key] = value
        injected.append(env_key)

    console.print(f"[dim]Injecting:[/dim] {', '.join(injected)}")
    console.print(f"[dim]Running:[/dim] {escape(' '.join(command))}\n")
    try:
        result = subprocess.run(command, env=env)
        return result.returncode
    except FileNotFoundError:
        _error(f"Command not found: {escape(command[0])}")
        return 127
    except KeyboardInterrupt:
        return 130


def cmd_sync() -> None:
    """Pull then push the password store git repository."""
    console.print("[bold]Syncing password store...[/bold]")
    for action in ("pull", "push"):
        console.print(f"[dim]{action.capitalize()}ing...[/dim]")
        out, err, rc = run_command(["pass", "git", action])
        if rc != 0:
            _error(f"{action.capitalize()} failed: {escape(err or out)}")
            return
        if out:
            console.print(escape(out))
    console.print("[bold green]Sync complete.[/bold green]")


def cmd_git_log(n: int = 10) -> None:
    """Show recent git history of the password store."""
    # n is interpolated straight into a git flag: a negative value would
    # produce '--5', which git reads as an unknown long option
    n = max(1, min(int(n), 1000))
    out, err, rc = run_command(
        [
            "pass",
            "git",
            "log",
            "--oneline",
            f"-{n}",
            "--format=%C(yellow)%h%Creset %C(green)%ar%Creset %s",
        ]
    )
    if rc != 0:
        _error(escape(err))
        return
    if not out:
        console.print("[yellow]No git history found. Run 'sync' to set up remote.[/yellow]")
        return
    console.print(
        Panel(escape(out), title="[bold]Password Store History[/bold]", border_style="dim")
    )


def _parse_csv_row(row: dict[str, str], fmt: str) -> dict[str, str]:
    """Extract fields from a CSV row based on format. Returns dict with name, folder, etc."""
    row = {k.lower().strip(): (v or "").strip() for k, v in row.items() if k}
    if fmt == "bitwarden":
        return {
            "name": row.get("name", ""),
            "folder": row.get("folder", ""),
            "username": row.get("login_username", ""),
            "password": row.get("login_password", ""),
            "url": row.get("login_uri", ""),
            "notes": row.get("notes", ""),
            "otp": row.get("login_totp", ""),
        }
    elif fmt == "lastpass":
        return {
            "name": row.get("name", ""),
            "folder": row.get("grouping", ""),
            "username": row.get("username", ""),
            "password": row.get("password", ""),
            "url": row.get("url", ""),
            "notes": row.get("extra", ""),
            "otp": row.get("totp", ""),
        }
    elif fmt == "1password":
        return {
            "name": row.get("title", ""),
            "folder": row.get("type", ""),
            "username": row.get("username", ""),
            "password": row.get("password", ""),
            "url": row.get("url", ""),
            "notes": row.get("notesplaintext", ""),
            "otp": row.get("totp secret key", ""),
        }
    else:  # generic
        return {
            "name": row.get("name", row.get("title", "")),
            "folder": row.get("folder", row.get("group", "")),
            "username": row.get("username", row.get("login", "")),
            "password": row.get("password", ""),
            "url": row.get("url", row.get("uri", "")),
            "notes": row.get("notes", row.get("extra", "")),
            "otp": row.get("totp", row.get("otp", "")),
        }


def _fold_name_part(part: str) -> str:
    """Fold one path component into characters validate_entry_name accepts."""
    part = part.replace("/", "-").replace(" ", "_").replace("..", "-")
    # Shell metacharacters and control characters are rejected by
    # validate_entry_name; fold them here so an '&' in a source name costs the
    # row a rename rather than the whole import
    return "".join("-" if (c in "`$(){}|;&<>!\\" or ord(c) < 32) else c for c in part).lower()


def _sanitize_entry_path(name: str, folder: str) -> str | None:
    """Sanitize and build entry path from name + folder. Returns None if invalid."""
    safe_name = _fold_name_part(name)
    safe_folder = _fold_name_part(folder) if folder else ""
    safe_name = safe_name.lstrip(".-") or "unnamed"
    safe_folder = safe_folder.lstrip(".-")
    entry_path = f"{safe_folder}/{safe_name}" if safe_folder else safe_name
    ok, _ = validate_entry_name(entry_path)
    return entry_path if ok else None


def cmd_import(
    filepath: str, fmt: str = "auto", dry_run: bool = False, force: bool = False
) -> None:
    """
    Import passwords from a CSV export.
    Supports Bitwarden, LastPass, 1Password, and generic CSV formats.
    """
    path = Path(filepath)
    if not path.exists():
        _error(f"File not found: {filepath}")
        return

    # Auto-detect format
    if fmt == "auto":
        try:
            with open(path, newline="", encoding="utf-8-sig") as f:
                header = f.readline().lower()
        except (OSError, UnicodeDecodeError) as e:
            _error(f"Cannot read file: {e}")
            return
        if "login_uri" in header or "bitwarden" in filepath.lower():
            fmt = "bitwarden"
        elif "grouping" in header or "lastpass" in filepath.lower():
            fmt = "lastpass"
        elif "notesplaintext" in header or "1password" in filepath.lower():
            fmt = "1password"
        else:
            fmt = "generic"

    if dry_run:
        console.print(f"[bold]Dry run:[/bold] {filepath} [dim](format: {fmt})[/dim]")
    else:
        console.print(f"[bold]Importing[/bold] {filepath} [dim](format: {fmt})[/dim]")

    imported = skipped = invalid = failed = 0
    existing = set(get_all_entries())

    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))
    except (csv.Error, UnicodeDecodeError) as e:
        _error(f"Failed to parse CSV: {e}")
        return
    except OSError as e:
        _error(f"Cannot read file: {e}")
        return

    # Plan every write before making any: two source rows can sanitize to the
    # same path ('My Site', 'my site'), and a collision with the existing store
    # destroys a live secret. Neither is recoverable once `pass insert -f` runs.
    planned: list[tuple[str, dict[str, str]]] = []
    used: set[str] = set()
    for row in rows:
        fields = _parse_csv_row(row, fmt)
        name = fields["name"]
        password = fields["password"]

        if not name or not password:
            skipped += 1
            continue

        entry_path = _sanitize_entry_path(name, fields["folder"])
        if not entry_path:
            invalid += 1
            console.print(f"  [yellow]⚠[/yellow] Invalid name: {escape(name)}")
            continue

        if entry_path in used:
            base, n = entry_path, 2
            while f"{base}-{n}" in used or f"{base}-{n}" in existing:
                n += 1
            entry_path = f"{base}-{n}"
            console.print(f"  [yellow]⚠[/yellow] {escape(name)} renamed to {escape(entry_path)}")
        used.add(entry_path)

        data: dict[str, str] = {"password": password}
        for key in ("username", "url", "notes", "otp"):
            if fields.get(key):
                data[key] = fields[key]
        planned.append((entry_path, data))

    overwrites = [p for p, _ in planned if p in existing]
    if overwrites and not dry_run and not force:
        console.print(
            f"\n[yellow]{len(overwrites)} entr"
            f"{'y' if len(overwrites) == 1 else 'ies'} already in the store would be "
            "replaced by the CSV:[/yellow]"
        )
        for p in overwrites[:10]:
            console.print(f"  [cyan]{escape(p)}[/cyan]")
        if len(overwrites) > 10:
            console.print(f"  [dim]… and {len(overwrites) - 10} more[/dim]")
        if not Confirm.ask("Overwrite them?", default=False):
            console.print("[dim]Import cancelled.[/dim]")
            return

    for entry_path, data in planned:
        if dry_run:
            dup = " [yellow](exists)[/yellow]" if entry_path in existing else ""
            console.print(f"  [dim]→[/dim] {escape(entry_path)}{dup}")
            imported += 1
            continue

        if entry_path in existing:
            console.print(f"  [yellow]⚠[/yellow] {escape(entry_path)} (overwriting)")

        ok, err = _insert_entry(entry_path, format_entry(data))
        if ok:
            imported += 1
            console.print(f"  [green]✓[/green] {escape(entry_path)}")
        else:
            failed += 1
            console.print(f"  [red]✗[/red] {escape(entry_path)}: {escape(err)}")

    label = "Would import" if dry_run else "Done"
    parts = [f"{imported} imported"]
    if skipped:
        parts.append(f"{skipped} skipped")
    if invalid:
        parts.append(f"{invalid} invalid")
    if failed:
        parts.append(f"{failed} failed")
    console.print(f"\n[bold green]{label}:[/bold green] {', '.join(parts)}.")
    if failed:
        # Entries that did not make it are silent data loss for a migration —
        # the exit status has to say so
        _error(f"{failed} entr{'y' if failed == 1 else 'ies'} could not be written.")


def _backup_entry(entry: str) -> tuple[Path | None, str | None]:
    """Save entry content to ~/.config/passclip/backups/. Returns (path, error)."""
    backup_dir = Path.home() / ".config" / "passclip" / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)  # backup filenames embed entry paths — keep unlistable
    content, error = get_entry_raw(entry)
    if not content:
        return None, error or "entry is empty"
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = entry.replace("/", "_")
    # Flattening '/' to '_' is not injective: 'x/a/b_c' and 'x/a_b/c' both give
    # 'x_a_b_c'. A recursive delete backs both up within the same second, so
    # O_TRUNC on a fixed name would silently overwrite the first backup and
    # then `pass rm -r` would delete both secrets. O_EXCL makes the collision
    # an error instead of data loss, and the suffix resolves it.
    for attempt in range(1, 1000):
        suffix = "" if attempt == 1 else f"-{attempt}"
        backup = backup_dir / f"{safe}_{ts}{suffix}.bak"
        try:
            fd = os.open(str(backup), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        except OSError as e:
            return None, str(e)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(content)
        except OSError as e:
            return None, str(e)
        return backup, None
    return None, "could not find a free backup filename"


def _preview_entry_metadata(entry: str) -> None:
    """Show a brief preview of entry metadata (no password) for confirmation flows."""
    content, error = get_entry_raw(entry)
    if error:
        return
    data = parse_entry(content)
    parts = [f"[bold]{escape(entry)}[/bold]"]
    if data.get("username"):
        parts.append(f"  [dim]Username:[/dim] {escape(data['username'])}")
    if data.get("email"):
        parts.append(f"  [dim]Email:[/dim] {escape(data['email'])}")
    if data.get("url"):
        parts.append(f"  [dim]URL:[/dim] {escape(data['url'])}")
    console.print("\n".join(parts))


def _entry_action_menu(entry: str, default_action: str = "s") -> None:
    """Show an action menu for a selected entry and execute the chosen action."""
    console.print(f"\n[dim]Selected:[/dim] [bold]{escape(entry)}[/bold]")

    # Highlight the default action
    items = [
        ("c", "Copy", "Copy password to clipboard"),
        ("s", "Show", "View full entry details"),
        ("u", "Username", "Copy username to clipboard"),
        ("l", "URL", "Copy URL to clipboard"),
        ("o", "OTP", "Generate TOTP code"),
        ("e", "Edit", "Open in $EDITOR"),
        ("d", "Delete", "Delete this entry"),
        ("q", "Cancel", ""),
    ]
    for key, label, desc in items:
        marker = " ←" if key == default_action else ""
        desc_str = f"  {desc}" if desc else ""
        console.print(f"  [cyan]{key}[/cyan] {label:<14}{desc_str}[dim]{marker}[/dim]")

    try:
        action = Prompt.ask("Action [Enter=default]", default=default_action).strip().lower()
    except KeyboardInterrupt:
        return

    if action == "s":
        cmd_get(entry)
    elif action == "c":
        cmd_get(entry, clip=True)
    elif action == "u":
        _copy_username(entry)
    elif action == "l":
        content, error = get_entry_raw(entry)
        if error:
            _error(error)
        else:
            data = parse_entry(content)
            url = data.get("url", "")
            if url:
                copy_to_clipboard(url)
            else:
                console.print("[yellow]No URL found in this entry.[/yellow]")
    elif action == "o":
        cmd_otp(entry)
    elif action == "e":
        cmd_edit(entry)
    elif action == "d":
        cmd_delete(entry)


def cmd_browse() -> None:
    """Fuzzy-pick an entry then choose what to do with it."""
    entries = get_all_entries()
    if not entries:
        console.print("[yellow]No entries found.[/yellow]")
        return

    entry = fuzzy_select(entries, "Browse passwords")
    if not entry:
        return

    _entry_action_menu(entry, default_action="c")


# ---------------------------------------------------------------------------
# Entry-management commands — one implementation each, shared by the
# interactive shell (do_*) and the CLI dispatch in main()
# ---------------------------------------------------------------------------


def cmd_edit(entry: str | None) -> None:
    """Open an entry in $EDITOR via `pass edit`."""
    entry = entry or fuzzy_select(get_all_entries(), "Select entry to edit")
    if entry:
        run_command(["pass", "edit", entry], interactive=True)


def cmd_delete(entry: str | None, force: bool = False) -> None:
    """Delete an entry: preview, confirm, back up, then `pass rm`."""
    if not entry:
        entry = fuzzy_select(get_all_entries(), "Select entry to delete")
        if not entry:
            return

    # A name that is not an entry may still be a folder, and `pass rm -r` on a
    # folder erases everything under it. Resolve what is actually at stake
    # before prompting — 'delete web' must not read as 'delete web/gmail'.
    entries = get_all_entries()
    children = [e for e in entries if e.startswith(entry.rstrip("/") + "/")]
    if entry in entries:
        targets, recursive = [entry], False
        if children:
            # Deleting the file must not quietly take the folder of the same
            # name with it; say what is being left behind
            console.print(
                f"[dim]Note: {len(children)} entries under '{escape(entry)}/' are kept. "
                f"Delete them with: delete {escape(entry)}/[/dim]"
            )
    else:
        targets, recursive = children, True
        if not targets:
            _error(
                f"Entry '{escape(entry)}' not found.",
                "Run [bold]ls[/bold] to see available entries.",
            )
            return

    if not force:
        if recursive:
            console.print(
                f"[yellow]'{escape(entry)}' is a folder containing {len(targets)} entries:[/yellow]"
            )
            for t in targets:
                console.print(f"  [cyan]{escape(t)}[/cyan]")
            prompt = f"[red]Delete all {len(targets)} entries under '{escape(entry)}'?[/red]"
        else:
            _preview_entry_metadata(entry)
            prompt = f"[red]Delete '{escape(entry)}'?[/red]"
        if not Confirm.ask(prompt, default=False):
            return

    # Back up every entry first. A failed backup (locked GPG agent) is exactly
    # when the backup matters most, so it aborts rather than being ignored.
    for t in targets:
        backup, berr = _backup_entry(t)
        if not backup:
            _error(
                f"Could not back up '{escape(t)}': {berr}",
                "Delete aborted — nothing was removed.",
            )
            return
        console.print(f"[dim]Backup saved: {backup}[/dim]")

    args = ["pass", "rm", "-r", "-f", entry] if recursive else ["pass", "rm", "-f", entry]
    _, err, rc = run_command(args)
    if rc == 0:
        console.print(f"[green]Deleted '{escape(entry)}'.[/green]")
    else:
        _error(escape(err))


def cmd_ls(path: str = "") -> None:
    """List entries via `pass ls`."""
    if path.startswith("-"):
        _error("Path cannot start with '-'.")
        return
    cmd_args = ["pass", "ls"] + ([path] if path else [])
    out, err, rc = run_command(cmd_args)
    if rc == 0:
        console.print(escape(out))
    else:
        _error(escape(err))


def cmd_find(term: str) -> None:
    """Search entries by name, then optionally act on a result."""
    if term.startswith("-"):
        _error("Search term cannot start with '-'.")
        return
    out, err, rc = run_command(["pass", "find", term])
    if rc != 0:
        _error(escape(err))
    else:
        console.print(escape(out))
    if rc == 0:
        matches = [e for e in get_all_entries() if term.lower() in e.lower()]
        if matches:
            entry = fuzzy_select(matches, "Act on entry (0 to skip)")
            if entry:
                _entry_action_menu(entry)


def _move_or_copy(action: str, old: str, new: str) -> None:
    verb = "Moved" if action == "mv" else "Copied"
    if old.startswith("-"):
        _error("Source entry cannot start with '-'.")
        return
    ok, err_msg = validate_entry_name(new)
    if not ok:
        _error(err_msg)
        return
    _, err, rc = run_command(["pass", action, old, new])
    if rc == 0:
        console.print(f"[green]{verb} '{escape(old)}' -> '{escape(new)}'.[/green]")
    else:
        _error(escape(err))


def cmd_mv(old: str, new: str) -> None:
    """Move or rename an entry."""
    _move_or_copy("mv", old, new)


def cmd_cp(old: str, new: str) -> None:
    """Copy an entry."""
    _move_or_copy("cp", old, new)


def cmd_archive(entry: str | None) -> None:
    """Move an entry into the archive/ folder."""
    entry = entry or fuzzy_select(get_all_entries(), "Select entry to archive")
    if not entry:
        return
    if entry.startswith("archive/"):
        console.print(f"[yellow]'{escape(entry)}' is already archived.[/yellow]")
        return
    _, err, rc = run_command(["pass", "mv", entry, f"archive/{entry}"])
    if rc == 0:
        console.print(f"[green]Archived '{escape(entry)}'.[/green]")
    else:
        _error(escape(err))


def cmd_restore(entry: str | None) -> None:
    """Restore an entry from the archive/ folder."""
    archived = [e for e in get_all_entries() if e.startswith("archive/")]
    if not archived:
        console.print("[yellow]No archived entries found.[/yellow]")
        return
    display = [e[len("archive/") :] for e in archived]
    entry = entry or fuzzy_select(display, "Select entry to restore")
    if not entry:
        return
    # Accept the name as `ls` displays it ('archive/web/foo') too
    entry = entry.removeprefix("archive/")
    dest = Prompt.ask("Restore to", default=entry)
    ok, err_msg = validate_entry_name(dest)
    if not ok:
        _error(err_msg)
        return
    _, err, rc = run_command(["pass", "mv", f"archive/{entry}", dest])
    if rc == 0:
        console.print(f"[green]Restored to '{escape(dest)}'.[/green]")
    else:
        _error(escape(err))


def cmd_config(key: str | None, value: str | None) -> None:
    """View all config, view one key, or set a key."""
    if not key:
        cmd_config_show()
    elif not value:
        # falsy, not `is None`: the CLI's historical `config <key> ""`
        # is a read — an empty value must never become a write
        val = CONFIG.get(key)
        if val is None:
            _error(f"Unknown key: {escape(key)}")
        else:
            console.print(f"{escape(key)} = {val}")
    else:
        cmd_config_set(key, value)


# ---------------------------------------------------------------------------
# Smart fuzzy copy — the fast path for daily use
# ---------------------------------------------------------------------------


def _fuzzy_match(term: str) -> str | None:
    """Fuzzy-match a search term against all entries.

    Returns a single entry path, or None if nothing matched / user cancelled.
    Exact match wins, then substring, then fzf for multiple results.
    """
    entries = get_all_entries()
    if not entries:
        console.print("[yellow]No entries found.[/yellow]")
        return None

    low = term.lower()

    # Exact match (with or without folder)
    for e in entries:
        if e.lower() == low:
            return e

    # Substring match
    matches = [e for e in entries if low in e.lower()]
    if not matches:
        _error(f"No entries matching '{term}'.")
        return None

    if len(matches) == 1:
        return matches[0]

    # Multiple matches — let user pick
    return fuzzy_select(matches, f"Matches for '{term}'")


def smart_copy(args: list[str]) -> None:
    """passclip <term> [-u|-o|-s] — the one-liner for daily tasks.

    Default copies password. Flags change what gets copied:
      -u / --user      copy username
      -o / --otp       copy OTP code
      -s / --show      show full entry (no copy)
    """
    term: str | None = None
    mode = "password"

    for a in args:
        if a in ("-u", "--user"):
            mode = "username"
        elif a in ("-o", "--otp"):
            mode = "otp"
        elif a in ("-s", "--show"):
            mode = "show"
        elif a.startswith("-"):
            # A typo'd flag must not fall through to the default action
            # (copying the password to the clipboard)
            _error(f"Unknown flag: {escape(a)}", "Usage: passclip <search-term> [-u|-o|-s]")
            return
        else:
            term = a

    if not term:
        _error(escape("Usage: passclip <search-term> [-u|-o|-s]"))
        return

    entry = _fuzzy_match(term)
    if not entry:
        return

    if mode == "password":
        cmd_get(entry, clip=True)
    elif mode == "username":
        _copy_username(entry)
    elif mode == "otp":
        cmd_otp(entry)
    elif mode == "show":
        cmd_get(entry)


# ---------------------------------------------------------------------------
# Vault export / import — AES-256-GCM encrypted backups independent of GPG
# ---------------------------------------------------------------------------

VAULT_MAGIC = b"PCV2"  # 4-byte header — v2 adds AAD authentication of salt+nonce


def _derive_vault_key(passphrase: bytes, salt: bytes) -> bytes:
    """Derive a 32-byte AES-256 key from a passphrase using PBKDF2-SHA256 (600k iters)."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERATIONS)
    return kdf.derive(passphrase)


def cmd_export_vault(output_path: str) -> None:
    """Export the entire password store to a single AES-256-GCM encrypted vault file."""
    pass_dir = Path(CONFIG.get("pass_dir", Path.home() / ".password-store"))
    if not pass_dir.exists():
        _error(f"Password store not found: {pass_dir}")
        return

    out = Path(output_path).expanduser().resolve()
    # Check the destination before doing any work: mkstemp(dir=out.parent) would
    # otherwise raise only after the passphrase prompt and the whole encryption
    if not out.parent.is_dir():
        _error(
            f"Output directory does not exist: {out.parent}",
            "Create it first, or choose another path.",
        )
        return
    if out.exists() and not Confirm.ask(
        f"[yellow]'{out}' already exists. Overwrite?[/yellow]", default=False
    ):
        return

    # Prompt for passphrase
    passphrase = Prompt.ask("Vault passphrase", password=True)
    if not passphrase:
        _error("Passphrase cannot be empty.")
        return
    # An attacker who has the vault file brute-forces it offline — PBKDF2
    # cannot save a tiny keyspace, so enforce a floor and warn on weak.
    if len(passphrase) < 12:
        _error(
            "Vault passphrase must be at least 12 characters.",
            "Short passphrases can be brute-forced offline regardless of encryption.",
        )
        return
    score, label, _color = password_strength(passphrase)
    if score <= 1:
        console.print(f"[yellow]Warning: this passphrase is rated '{label}'.[/yellow]")
        if not Confirm.ask("Use it anyway?", default=False):
            return
    confirm = Prompt.ask("Confirm passphrase", password=True)
    # Compare bytes: compare_digest raises TypeError on non-ASCII str operands
    if not hmac.compare_digest(passphrase.encode("utf-8"), confirm.encode("utf-8")):
        _error("Passphrases do not match.")
        return

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Creating vault…", total=None)

        # Build in-memory tar.gz, skipping .git/
        buf = io.BytesIO()
        resolved_root = pass_dir.resolve()
        entry_count = 0
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for item in pass_dir.rglob("*"):
                # Skip the .git directory and everything inside it
                rel = item.relative_to(pass_dir)
                if rel.parts and rel.parts[0] == ".git":
                    continue
                # Skip symlinks and paths that escape the store
                if item.is_symlink() or not item.resolve().is_relative_to(resolved_root):
                    console.print(f"[yellow]Skipping symlink: {rel}[/yellow]")
                    continue
                arcname = Path(".password-store") / rel
                tar.add(str(item), arcname=str(arcname), recursive=False)
                # Count what actually went in, not every .gpg on disk — the
                # skipped symlinks above are not in the vault
                if item.is_file() and item.suffix == ".gpg":
                    entry_count += 1
        plaintext = buf.getvalue()

        progress.update(task, description="Encrypting…")

        # Derive key and encrypt
        salt = os.urandom(32)
        nonce = os.urandom(12)
        key = _derive_vault_key(passphrase.encode(), salt)
        aad = VAULT_MAGIC + salt + nonce
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)

        progress.update(task, description="Writing vault file…")

        # Atomic write: temp file + rename to avoid partial files on disk-full
        import tempfile

        tmp_fd, tmp_path = tempfile.mkstemp(
            suffix=".tmp",
            dir=str(out.parent),
        )
        try:
            with os.fdopen(tmp_fd, "wb") as f:
                f.write(VAULT_MAGIC)
                f.write(salt)
                f.write(nonce)
                f.write(ciphertext)
            os.chmod(tmp_path, 0o600)
            os.rename(tmp_path, str(out))
        except Exception:
            # Clean up partial temp file on failure
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
            raise

    size_kb = out.stat().st_size / 1024
    console.print(
        Panel(
            f"[bold green]Vault exported successfully.[/bold green]\n\n"
            f"  [dim]File:[/dim]    {out}\n"
            f"  [dim]Size:[/dim]    {size_kb:.1f} KB\n"
            f"  [dim]Entries:[/dim] {entry_count}\n"
            f"  [dim]Cipher:[/dim]  AES-256-GCM · PBKDF2-SHA256 (600k iters)",
            border_style="green",
            title="Export Vault",
        )
    )


def cmd_import_vault(input_path: str, force: bool = False) -> None:
    """Restore the password store from an AES-256-GCM encrypted vault file."""
    inp = Path(input_path).expanduser().resolve()
    if not inp.exists():
        _error(f"Vault file not found: {inp}")
        return

    # Read and validate magic header
    with open(inp, "rb") as f:
        magic = f.read(4)
        if magic != VAULT_MAGIC:
            _error(
                "Not a valid Passclip vault file.",
                f"Expected magic header '{VAULT_MAGIC.decode()}'. Vaults exported "
                "before v1.2 (PCV1) must be re-exported with the current version.",
            )
            return
        salt = f.read(32)
        nonce = f.read(12)
        ciphertext = f.read()

    if len(salt) != 32 or len(nonce) != 12 or not ciphertext:
        _error("Vault file is corrupted or truncated.")
        return

    # Prompt for passphrase with rate limiting (3 attempts, exponential backoff)
    max_attempts = 3
    plaintext = None
    for attempt in range(1, max_attempts + 1):
        passphrase = Prompt.ask("Vault passphrase", password=True)
        if not passphrase:
            _error("Passphrase cannot be empty.")
            return
        try:
            key = _derive_vault_key(passphrase.encode(), salt)
            aad = VAULT_MAGIC + salt + nonce
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
            break
        except cryptography.exceptions.InvalidTag:
            # No backoff sleeps: an attacker holding the file brute-forces
            # offline — PBKDF2 at 600k iterations is the real rate limit,
            # and delays only ever punished the legitimate owner's typos.
            remaining = max_attempts - attempt
            if remaining > 0:
                err_console.print(
                    f"[red]Wrong passphrase.[/red] "
                    f"{remaining} attempt{'s' if remaining > 1 else ''} remaining."
                )
            else:
                _error(
                    "Wrong passphrase — 3 attempts exhausted.",
                    "Wrong passphrase, or the vault file is corrupted. Try again later.",
                )
                return
        except Exception as e:
            _error(f"Decryption failed: {e}", "The vault file may be corrupted.")
            return

    pass_dir = Path(CONFIG.get("pass_dir", Path.home() / ".password-store"))

    # Warn if existing entries would be overwritten
    if not force:
        existing = list(pass_dir.rglob("*.gpg")) if pass_dir.exists() else []
        if existing:
            console.print(
                Panel(
                    f"[yellow]Your current password store has [bold]{len(existing)}[/bold] "
                    f"entr{'y' if len(existing) == 1 else 'ies'}.[/yellow]\n"
                    "Importing will overwrite files with the same names.",
                    border_style="yellow",
                    title="⚠ Existing Store Detected",
                )
            )
            if not Confirm.ask("Overwrite existing password store?", default=False):
                console.print("[dim]Import cancelled.[/dim]")
                return

    # Extract tar.gz into the parent of pass_dir
    # The tar archive has '.password-store/' as its top-level directory
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        progress.add_task("Restoring vault…", total=None)
        buf = io.BytesIO(plaintext)
        with tarfile.open(fileobj=buf, mode="r:gz") as tar:
            # Validate all members to prevent path traversal and symlink attacks.
            # Archive members are named '<store-dir>/...', so extraction writes
            # into pass_dir.parent — but containment must be checked against the
            # store itself (store_root), not its parent. Otherwise a member like
            # '.bashrc' lands elsewhere under the parent (the home directory for
            # the default store), an arbitrary-write primitive.
            extract_root = pass_dir.parent.resolve()
            store_root = pass_dir.resolve()
            safe_members = []
            for member in tar.getmembers():
                # Reject symlinks and hardlinks — they can redirect writes
                # outside the extraction root even after path validation
                if member.issym() or member.islnk():
                    _error(
                        f"Symlink/hardlink in vault: {escape(member.name)}",
                        "This vault file may be malicious. Import aborted.",
                    )
                    return
                # Only regular files and directories belong in a vault —
                # FIFOs/devices could hang or subvert later store reads
                if not (member.isfile() or member.isdir()):
                    _error(
                        f"Unsupported member type in vault: {escape(member.name)}",
                        "This vault file may be malicious. Import aborted.",
                    )
                    return
                # Reject absolute paths and null bytes
                if member.name.startswith("/") or "\x00" in member.name:
                    _error(
                        f"Unsafe path in vault: {escape(member.name)}",
                        "This vault file may be malicious. Import aborted.",
                    )
                    return
                # Archives name their top folder '.password-store' (the export
                # default); remap it to the configured store's directory name
                # so restores land in the store the user actually uses.
                parts = Path(member.name).parts
                if parts and parts[0] == ".password-store":
                    member.name = str(Path(pass_dir.name, *parts[1:]))
                # Robust containment check on the actual extraction target: it
                # must stay inside the password store, not merely under its
                # parent. is_relative_to is not fooled by string prefix overlaps
                # (e.g. .password-store2/).
                target = (extract_root / member.name).resolve()
                if not target.is_relative_to(store_root):
                    _error(
                        f"Path traversal detected in vault: {escape(member.name)}",
                        "This vault file may be malicious. Import aborted.",
                    )
                    return
                # Strip setuid/setgid/sticky and group/other-write bits —
                # tarfile applies member.mode via chmod, bypassing umask
                member.mode &= 0o755
                safe_members.append(member)
            # filter='data' strips dangerous metadata as defense in depth.
            # Gate on capability, not version — PEP 706 backported filter=
            # to 3.10.12+ and 3.11.4+.
            try:
                tar.extractall(extract_root, members=safe_members, filter="data")
            except TypeError:
                tar.extractall(extract_root, members=safe_members)
            # Count what this import restored, not the whole store — entries
            # that were already there were not "restored" by it
            restored = sum(1 for m in safe_members if m.isfile() and m.name.endswith(".gpg"))

    console.print(
        Panel(
            f"[bold green]Vault imported successfully.[/bold green]\n\n"
            f"  [dim]Source:[/dim]  {inp}\n"
            f"  [dim]Store:[/dim]   {pass_dir}\n"
            f"  [dim]Entries:[/dim] {restored} password{'s' if restored != 1 else ''} restored",
            border_style="green",
            title="Import Vault",
        )
    )


# ---------------------------------------------------------------------------
# Setup wizard
# ---------------------------------------------------------------------------


def _select_gpg_key(keys: list[tuple[str, str]]) -> str | None:
    """Show a numbered GPG key table and return the chosen key id (None = cancel).

    One implementation for the wizard and `init` — the wizard's own copy of
    this prompt was unbounded, so an out-of-range number crashed it and 0
    ("cancel" everywhere else in the UI) silently picked the first key.
    """
    t = Table(box=box.SIMPLE, show_header=False)
    t.add_column("#", width=3)
    t.add_column("Key ID", style="cyan")
    t.add_column("User")
    for i, (kid, uid) in enumerate(keys, 1):
        t.add_row(str(i), kid, uid)
    console.print(t)
    choice = IntPrompt.ask("Select key number (0 to cancel)", default=1)
    if 1 <= choice <= len(keys):
        return keys[choice - 1][0]
    return None


def cmd_gpg_list() -> None:
    """List all GPG public keys."""
    keys = get_gpg_keys()
    if not keys:
        _error("No GPG keys found.", "Run [bold]gpg_gen[/bold] to create one.")
        return
    t = Table(title="GPG Keys", box=box.SIMPLE)
    t.add_column("#", width=3)
    t.add_column("Key ID", style="cyan")
    t.add_column("User", style="magenta")
    for i, (kid, uid) in enumerate(keys, 1):
        t.add_row(str(i), kid, uid)
    console.print(t)


def cmd_gpg_gen() -> None:
    """Generate a new GPG key (interactive)."""
    console.print("[yellow]Tip: RSA 4096, no expiry is recommended.[/yellow]")
    _, _, rc = run_command(["gpg", "--full-generate-key"], interactive=True)
    if rc != 0:
        # Cancelling the gpg prompt is a failure: scripted setup must not read
        # "no key was generated" as success
        _error(f"gpg exited with status {rc} — no key was generated.")


def cmd_init(key_id: str | None = None) -> None:
    """Initialize or re-initialize the password store against a GPG key.

    `key_id` makes this scriptable; without it the key is picked interactively.
    """
    keys = get_gpg_keys()
    if not keys:
        _error("No GPG keys found.", "Run [bold]gpg_gen[/bold] first.")
        return
    if key_id is None:
        key_id = _select_gpg_key(keys)
        if key_id is None:
            console.print("[dim]Cancelled.[/dim]")
            return
    elif key_id.startswith("-"):
        _error("Key ID cannot start with '-'.")
        return
    _, err, rc = run_command(["pass", "init", key_id])
    if rc == 0:
        console.print(f"[green]Initialized with key {escape(key_id)}.[/green]")
    else:
        _error(escape(err))


def cmd_wizard() -> None:
    """Guided first-time setup: GPG key + pass init + optional git."""
    console.print(
        Panel(
            "[bold cyan]Passclip Setup Wizard[/bold cyan]\n\n"
            "This wizard will set up your GPG key and password store step by step.",
            border_style="cyan",
        )
    )

    # Step 1: Dependencies
    console.print("\n[bold]Step 1[/bold] — Checking dependencies")
    missing = [t for t in ("pass", "gpg") if not shutil.which(t)]
    if missing:
        _error(f"Missing: {', '.join(missing)}")
        console.print("  macOS:  [cyan]brew install gnupg pass[/cyan]")
        console.print("  Ubuntu: [cyan]sudo apt install gnupg2 pass[/cyan]")
        console.print("  Arch:   [cyan]sudo pacman -S gnupg pass[/cyan]")
        return
    console.print("[green]✓ pass and gpg are installed[/green]")

    # Step 2: GPG key
    console.print("\n[bold]Step 2[/bold] — GPG key")
    keys = get_gpg_keys()
    use_existing = False
    if keys:
        console.print(f"[green]✓ Found {len(keys)} existing GPG key(s):[/green]")
        for i, (kid, uid) in enumerate(keys, 1):
            console.print(f"  {i}. [cyan]{kid}[/cyan]  {uid}")
        use_existing = Confirm.ask("Use an existing key?", default=True)

    if not use_existing:
        console.print("\n[dim]Launching GPG key generation...[/dim]")
        console.print("[yellow]Tip: RSA 4096, no expiry is recommended.[/yellow]")
        run_command(["gpg", "--full-generate-key"], interactive=True)
        keys = get_gpg_keys()
        if not keys:
            _error("No key found after generation. Aborting.")
            return

    if len(keys) == 1:
        key_id = keys[0][0]
        console.print(f"[green]Using key: {key_id}[/green]")
    else:
        key_id = _select_gpg_key(keys)
        if key_id is None:
            console.print("[dim]Cancelled.[/dim]")
            return

    # Step 3: Init pass
    console.print(f"\n[bold]Step 3[/bold] — Initializing pass with key [cyan]{key_id}[/cyan]")
    out, err, rc = run_command(["pass", "init", key_id])
    if rc != 0 and "already initialized" not in (err + out):
        _error(escape(err))
        return
    console.print("[green]✓ Password store ready.[/green]")

    # Step 4: Git
    console.print("\n[bold]Step 4[/bold] — Git integration (optional)")
    if shutil.which("git") and Confirm.ask("Enable git tracking for your store?", default=True):
        run_command(["pass", "git", "init"])
        console.print("[green]✓ Git initialized.[/green]")
        remote = Prompt.ask("Remote URL (leave blank to skip)", default="")
        if remote:
            run_command(["pass", "git", "remote", "add", "origin", remote])
            console.print("[green]✓ Remote set.[/green]")

    # Step 5: First entry
    console.print("\n[bold]Step 5[/bold] — Add your first password?")
    if Confirm.ask("Add your first entry now?", default=True):
        cmd_insert()

    console.print(
        Panel(
            "[bold green]All done![/bold green]\n\n"
            "Quick reference:\n"
            "  [cyan]passclip gmail[/cyan]            — copy password (fuzzy match)\n"
            "  [cyan]passclip gmail -u[/cyan]         — copy username\n"
            "  [cyan]passclip gmail -o[/cyan]         — copy OTP code\n"
            "  [cyan]passclip insert <entry>[/cyan]   — add a new entry\n"
            "  [cyan]passclip[/cyan]                  — open interactive shell\n"
            "  [cyan]passclip --help[/cyan]           — all commands",
            border_style="green",
        )
    )


# ---------------------------------------------------------------------------
# Config commands
# ---------------------------------------------------------------------------


def cmd_config_show() -> None:
    """Display all current config values in a table."""
    t = Table(title="Passclip Config", box=box.SIMPLE)
    t.add_column("Key", style="cyan")
    t.add_column("Value")
    t.add_column("Description", style="dim")
    descriptions = {
        "clip_timeout": "Seconds before clipboard is cleared",
        "default_password_length": "Default length for generated passwords",
        "pass_dir": "Path to your password store",
    }
    for key, val in CONFIG.items():
        t.add_row(key, str(val), descriptions.get(key, ""))
    console.print(t)
    console.print(f"[dim]Config file: {CONFIG_PATH}[/dim]")


def cmd_config_set(key: str, value: str) -> None:
    """Set a config key to a new value, with type coercion and validation."""
    if key not in DEFAULT_CONFIG:
        _error(f"Unknown key: {escape(key)}", f"Valid keys: {', '.join(DEFAULT_CONFIG)}")
        return
    original_type = type(DEFAULT_CONFIG[key])
    try:
        typed_value = int(value) if original_type is int else value
    except ValueError:
        _error(f"Expected {original_type.__name__} for '{escape(key)}'.")
        return
    # Same bounds load_config enforces — otherwise `config set` could persist a
    # value that load_config silently discards on the next run (and a negative
    # clip_timeout kills the clipboard clearer outright)
    bounds_err = _config_value_error(key, typed_value)
    if bounds_err:
        _error(escape(bounds_err))
        return
    # Validate pass_dir exists
    if key == "pass_dir":
        p = Path(typed_value).expanduser().resolve()
        if not p.exists():
            console.print(f"[yellow]Warning: '{p}' does not exist.[/yellow]")
            if not Confirm.ask("Set anyway?", default=False):
                return
        typed_value = str(p)
    CONFIG[key] = typed_value
    save_config(CONFIG)
    console.print(f"[green]Set[/green] {escape(key)} = {escape(str(typed_value))}")


# ---------------------------------------------------------------------------
# Interactive shell
# ---------------------------------------------------------------------------


class PassShell(cmd.Cmd):
    prompt = "passclip> "

    def __init__(self):
        super().__init__()
        self._setup_history()
        pass_dir = CONFIG.get("pass_dir", Path.home() / ".password-store")
        # The lock lives in the 0700 config dir, NOT inside the git-synced
        # store: a compromised remote could otherwise plant a '.passclip.lock'
        # symlink in the store and redirect the lock's write to an arbitrary
        # file. Name it per-store so sessions on different stores don't collide.
        store_id = hashlib.sha256(str(Path(pass_dir).resolve()).encode()).hexdigest()[:16]
        self._lock_path = Path.home() / ".config" / "passclip" / f".lock-{store_id}"
        self._acquire_lock()

    def _setup_history(self) -> None:
        hist = Path.home() / ".config" / "passclip" / "history"
        try:
            hist.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(hist.parent, 0o700)
            # 0o600 — owner read/write only; history contains entry names
            hist.touch(mode=0o600, exist_ok=True)
            # Repair group/other bits on a pre-existing file, but respect a
            # user-locked file (e.g. chmod 000 to disable history persistence).
            mode = hist.stat().st_mode & 0o777
            if mode & 0o077:
                os.chmod(hist, mode & ~0o077)
            readline.read_history_file(str(hist))
        except FileNotFoundError:
            pass  # no history yet — persistence still enabled below
        except OSError:
            return  # unreadable/locked history — skip persistence entirely
        import atexit

        atexit.register(self._write_history, str(hist))
        readline.set_history_length(500)

    @staticmethod
    def _write_history(path: str) -> None:
        """Persist readline history, tolerating a locked/removed file."""
        with contextlib.suppress(OSError):
            readline.write_history_file(path)

    def _acquire_lock(self) -> None:
        """Acquire an exclusive lock file using fcntl.flock (atomic, no race condition)."""
        self._lock_fd = None
        try:
            self._lock_path.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(self._lock_path.parent, 0o700)
            # O_NOFOLLOW: never follow a symlink at the lock path — defense in
            # depth on top of keeping the lock out of the synced store.
            fd = os.open(
                str(self._lock_path),
                os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW,
                0o600,
            )
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(fd)
                console.print(
                    "[yellow]Warning: Another passclip session is running.[/yellow]\n"
                    f"[dim]Lock file: {self._lock_path}[/dim]"
                )
                return
            # Write PID for informational purposes
            os.ftruncate(fd, 0)
            os.write(fd, str(os.getpid()).encode())
            self._lock_fd = fd
        except OSError as e:
            # Without the lock, two sessions can run silently side by side —
            # say so instead of failing invisibly
            console.print(f"[dim]Warning: could not create lock file: {e}[/dim]")

    def _release_lock(self) -> None:
        """Release the flock and remove the lock file — only if this session holds it.

        A session that failed to acquire the lock must not unlink the holder's
        lock file, or a third session would acquire a fresh lock unnoticed.
        """
        try:
            if self._lock_fd is not None:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
                os.close(self._lock_fd)
                self._lock_fd = None
                if self._lock_path.exists():
                    self._lock_path.unlink()
        except OSError:
            pass

    def _complete_entries(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        return [e for e in get_all_entries() if e.startswith(text)]

    def preloop(self) -> None:
        """Display the welcome panel with entry count and feature status."""
        entries = get_all_entries()
        keys = get_gpg_keys()
        console.print(
            Panel(
                "[bold cyan]Passclip[/bold cyan] — Smart Password Manager\n\n"
                f"  Entries : [green]{len(entries)}[/green]   "
                f"GPG keys : [green]{len(keys)}[/green]   "
                f"fzf : {'[green]yes[/green]' if DEPS.get('fzf') else '[dim]no[/dim]'}   "
                f"OTP : {'[green]yes[/green]' if DEPS.get('pyotp') else '[dim]no[/dim]'}\n\n"
                "Quick: [bold]c[/bold] gmail (copy pw)  |  "
                "[bold]u[/bold] gmail (username)  |  "
                "[bold]o[/bold] gmail (OTP)\n"
                "Type [bold]help[/bold] for all commands  |  "
                "[bold]browse[/bold] to pick an entry  |  "
                "[bold]wizard[/bold] for setup",
                border_style="cyan",
            )
        )

    # -- Quick shortcuts (single-letter daily drivers) ----------------------

    def do_c(self, arg: str) -> None:
        """c [term]  Quick copy password (fuzzy search)."""
        term = arg.strip()
        if not term:
            # No term — browse and copy
            entry = fuzzy_select(get_all_entries(), "Copy password")
            if entry:
                cmd_get(entry, clip=True)
            return
        entry = _fuzzy_match(term)
        if entry:
            cmd_get(entry, clip=True)

    def do_u(self, arg: str) -> None:
        """u [term]  Quick copy username (fuzzy search)."""
        term = arg.strip()
        entry = _fuzzy_match(term) if term else fuzzy_select(get_all_entries(), "Copy username")
        if entry:
            _copy_username(entry)

    def do_o(self, arg: str) -> None:
        """o [term]  Quick copy OTP code (fuzzy search)."""
        term = arg.strip()
        entry = _fuzzy_match(term) if term else fuzzy_select(get_all_entries(), "Copy OTP")
        if entry:
            cmd_otp(entry)

    # -- Core commands -------------------------------------------------------

    def do_get(self, arg: str) -> None:
        """get [entry] [--clip] [--field FIELD]  Show a password entry."""
        parts = _split_args(arg)
        entry, clip, field = None, False, None
        i = 0
        while i < len(parts):
            if parts[i] == "--clip":
                clip = True
            elif parts[i] == "--field" and i + 1 < len(parts):
                field = parts[i + 1]
                i += 1
            elif parts[i].startswith("-"):
                console.print(f"[yellow]Unknown or incomplete flag: {escape(parts[i])}[/yellow]")
                return
            else:
                entry = parts[i]
            i += 1
        cmd_get(entry, clip, field, interactive_followup=not clip and not field)

    complete_get = _complete_entries

    def do_show(self, arg: str) -> None:
        """show [entry]  Alias for get."""
        self.do_get(arg)

    complete_show = _complete_entries

    def do_clip(self, arg: str) -> None:
        """clip [entry]  Copy password to clipboard with auto-clear."""
        cmd_get(arg.strip() or None, clip=True)

    complete_clip = _complete_entries

    def do_insert(self, arg: str) -> None:
        """insert [entry]  Add a new entry with guided prompts."""
        cmd_insert(arg.strip() or None)

    def do_add(self, arg: str) -> None:
        """add [entry]  Alias for insert."""
        self.do_insert(arg)

    def do_generate(self, arg: str) -> None:
        """generate [entry] [length] [--no-symbols] [--clip]  Generate a password."""
        parts = _split_args(arg)
        entry, length, no_symbols, clip = None, None, False, False
        usage = escape("Usage: generate [entry] [length] [--no-symbols|-n] [--clip|-c]")
        for p in parts:
            # Both spellings: the CLI accepts -n/-c, and silently dropping them
            # here printed the generated password to the terminal instead of
            # copying it
            if p in ("--no-symbols", "-n"):
                no_symbols = True
            elif p in ("--clip", "-c"):
                clip = True
            elif p.startswith("-"):
                _error(f"Unknown flag: {escape(p)}", usage)
                return
            elif p.isdigit() and length is None:
                length = int(p)
            elif entry is None:
                entry = p
            else:
                _error(f"Unexpected argument: {escape(p)}", usage)
                return
        cmd_generate(entry, length, no_symbols, clip)

    complete_generate = _complete_entries

    def do_edit(self, arg: str) -> None:
        """edit [entry]  Edit an entry in your $EDITOR."""
        cmd_edit(arg.strip() or None)

    complete_edit = _complete_entries

    def do_delete(self, arg: str) -> None:
        """delete [entry] [--force|-f]  Delete a password entry."""
        parts = _split_args(arg)
        entry, force = None, False
        usage = escape("Usage: delete [entry] [--force|-f]")
        for p in parts:
            # Stricter than the other shell commands on purpose: dropping a
            # mistyped flag here would delete the entry rather than print the
            # wrong thing
            if p in ("--force", "-f"):
                force = True
            elif p.startswith("-"):
                _error(f"Unknown flag: {escape(p)}", usage)
                return
            elif entry is None:
                entry = p
            else:
                _error(f"Unexpected argument: {escape(p)}", usage)
                return
        cmd_delete(entry, force=force)

    complete_delete = _complete_entries

    def do_browse(self, arg: str) -> None:
        """browse  Fuzzy-search entries and pick an action."""
        cmd_browse()

    def do_ls(self, arg: str) -> None:
        """ls [path]  List all entries."""
        cmd_ls(arg.strip())

    def do_find(self, arg: str) -> None:
        """find <term>  Search entries by name, then optionally act on a result."""
        cmd_find(arg.strip() or Prompt.ask("Search term"))

    # -- Power user commands -------------------------------------------------

    def do_otp(self, arg: str) -> None:
        """otp [add] [entry]  Generate TOTP code, or 'otp add' to set up OTP."""
        parts = arg.strip().split(None, 1)
        # Accept both spellings — the CLI uses --add, and help text has
        # advertised it; the shell must not turn it into an entry search
        if parts and parts[0] in ("add", "--add"):
            cmd_otp_add(parts[1].strip() if len(parts) > 1 else None)
        else:
            cmd_otp(arg.strip() or None)

    complete_otp = _complete_entries

    def do_run(self, arg: str) -> None:
        """run <entry> -- <command>  Inject entry fields as env vars and run a command."""
        if " -- " in arg:
            entry_part, cmd_part = arg.split(" -- ", 1)
            # shlex preserves quoted arguments ('run e -- echo "a b"'),
            # matching how the CLI's argv path behaves
            cmd_run(entry_part.strip(), _split_args(cmd_part))
        else:
            _error("Usage: run <entry> -- <command>", "Example: run aws/prod -- aws s3 ls")

    def do_health(self, arg: str) -> None:
        """health  Scan all passwords for strength and duplicates."""
        cmd_health()

    def do_import(self, arg: str) -> None:
        """import <file> [format] [--dry-run] [--force]  Import from Bitwarden/LastPass CSV."""
        parts = _split_args(arg)
        dry_run = "--dry-run" in parts
        force = "--force" in parts
        parts = [p for p in parts if not p.startswith("-")]
        if not parts:
            _error(
                escape(
                    "Usage: import <file> [bitwarden|lastpass|1password|auto] [--dry-run] [--force]"
                )
            )
            return
        cmd_import(
            parts[0],
            parts[1] if len(parts) > 1 else "auto",
            dry_run=dry_run,
            force=force,
        )

    def do_sync(self, arg: str) -> None:
        """sync  Git pull + push the password store."""
        cmd_sync()

    def do_gitlog(self, arg: str) -> None:
        """gitlog [n]  Show recent password store git history."""
        n = int(arg.strip()) if arg.strip().isdigit() else 10
        cmd_git_log(n)

    # -- Entry management ----------------------------------------------------

    def do_mv(self, arg: str) -> None:
        """mv <old> <new>  Move or rename an entry."""
        parts = _split_args(arg)
        if len(parts) >= 2:
            old, new = parts[0], parts[1]
        else:
            old = Prompt.ask("Source entry")
            new = Prompt.ask("Destination")
        cmd_mv(old, new)

    def do_cp(self, arg: str) -> None:
        """cp <old> <new>  Copy an entry."""
        parts = _split_args(arg)
        if len(parts) >= 2:
            old, new = parts[0], parts[1]
        else:
            old = Prompt.ask("Source entry")
            new = Prompt.ask("Destination")
        cmd_cp(old, new)

    def do_archive(self, arg: str) -> None:
        """archive [entry]  Move an entry to the archive/ folder."""
        cmd_archive(arg.strip() or None)

    complete_archive = _complete_entries

    def do_restore(self, arg: str) -> None:
        """restore [entry]  Restore an entry from the archive/ folder."""
        cmd_restore(arg.strip() or None)

    # -- GPG & store setup ---------------------------------------------------

    def do_gpg_list(self, arg: str) -> None:
        """gpg_list  List all GPG keys."""
        cmd_gpg_list()

    def do_gpg_gen(self, arg: str) -> None:
        """gpg_gen  Generate a new GPG key (interactive)."""
        cmd_gpg_gen()

    def do_init(self, arg: str) -> None:
        """init [key-id]  Initialize or re-initialize the password store."""
        cmd_init(arg.strip() or None)

    def do_wizard(self, arg: str) -> None:
        """wizard  Run the first-time setup wizard."""
        cmd_wizard()

    # -- Config --------------------------------------------------------------

    def do_config(self, arg: str) -> None:
        """config [key] [value]  View or change a config value."""
        parts = arg.split()
        key = parts[0] if parts else None
        value = " ".join(parts[1:]) if len(parts) > 1 else None
        cmd_config(key, value)

    # -- Misc ----------------------------------------------------------------

    def do_help(self, arg: str) -> None:
        """help  Show this help."""
        if arg:
            super().do_help(arg)
            return
        sections = {
            "Quick Shortcuts": [
                ("c [term]", "Copy password (fuzzy search)"),
                ("u [term]", "Copy username (fuzzy search)"),
                ("o [term]", "Copy OTP code (fuzzy search)"),
            ],
            "Core": [
                ("get [entry] [--clip] [--field F]", "Show a password (or copy to clipboard)"),
                ("clip [entry]", "Copy password to clipboard + auto-clear"),
                ("insert [entry]", "Add new entry with guided prompts"),
                ("generate [entry] [len]", "Generate a secure random password"),
                ("edit [entry]", "Open entry in $EDITOR"),
                ("delete [entry]", "Delete an entry"),
                ("browse", "Fuzzy-pick an entry → copy (default)"),
                ("ls [path]", "List all entries"),
                ("find <term>", "Search entries by name"),
            ],
            "Power User": [
                ("otp [entry]", "Generate TOTP code from stored secret"),
                ("otp add [entry]", "Add/update OTP secret on an entry"),
                ("run <entry> -- <cmd>", "Inject entry fields as env vars and run"),
                ("health", "Password strength + duplicate report"),
                ("import <file> [format]", "Import from Bitwarden/LastPass/1Password"),
                ("export_vault <file>", "Export store to an encrypted vault file"),
                ("import_vault <file>", "Restore store from a vault file"),
                ("sync", "Git pull + push the password store"),
                ("gitlog [n]", "Show recent password store git history"),
            ],
            "Entry Management": [
                ("mv <old> <new>", "Move or rename an entry"),
                ("cp <old> <new>", "Copy an entry"),
                ("archive [entry]", "Move entry to archive/ folder"),
                ("restore [entry]", "Restore an archived entry"),
            ],
            "Setup": [
                ("wizard", "First-time setup (GPG key + pass init + git)"),
                ("init", "Initialize/re-initialize password store"),
                ("gpg_gen", "Generate a new GPG key"),
                ("gpg_list", "List existing GPG keys"),
                ("config [k] [v]", "View or set a config value"),
            ],
        }
        for section, commands in sections.items():
            t = Table(
                title=f"[bold]{section}[/bold]", box=box.SIMPLE, show_header=False, padding=(0, 2)
            )
            t.add_column("Command", style="cyan", min_width=34)
            t.add_column("Description")
            for name, desc in commands:
                # escape: placeholders like [entry] and [--clip] are rich markup and
                # would otherwise be parsed as style tags and rendered as nothing
                t.add_row(escape(name), desc)
            console.print(t)

    def do_export_vault(self, arg: str) -> None:
        """export_vault <file>  Export password store to an AES-encrypted vault file."""
        # Filter flags out before taking the path, or 'export_vault --force f'
        # would try to write a vault named '--force'
        paths = [p for p in _split_args(arg) if not p.startswith("-")]
        if not paths:
            _error("Usage: export_vault <output_file>")
            return
        cmd_export_vault(paths[0])

    def do_import_vault(self, arg: str) -> None:
        """import_vault <file> [--force]  Restore password store from a vault file."""
        parts = _split_args(arg)
        paths = [p for p in parts if not p.startswith("-")]
        if not paths:
            _error(escape("Usage: import_vault <vault_file> [--force]"))
            return
        force = "--force" in parts or "-f" in parts
        cmd_import_vault(paths[0], force=force)

    def do_quit(self, arg: str) -> bool:
        """quit  Exit Passclip."""
        self._release_lock()
        console.print("[dim]Goodbye.[/dim]")
        return True

    def do_exit(self, arg: str) -> bool:
        """exit  Alias for quit."""
        return self.do_quit(arg)

    def do_EOF(self, arg: str) -> bool:
        """Handle Ctrl-D (EOF) by exiting gracefully."""
        console.print()
        return self.do_quit(arg)

    def emptyline(self) -> None:
        """Do nothing on empty input (override cmd.Cmd default of repeating last command)."""

    def default(self, line: str) -> None:
        """Handle unrecognized commands with an error message."""
        console.print(
            f"[red]Unknown command:[/red] {escape(line)}  "
            "— Type [bold]help[/bold] to see available commands."
        )

    def onecmd(self, line: str) -> bool:
        """Run one command; Ctrl-C or Ctrl-D cancels it and returns to the prompt."""
        try:
            return super().onecmd(line)
        except KeyboardInterrupt:
            console.print("\n[yellow]Cancelled.[/yellow]")
            return False
        except EOFError:
            # Ctrl-D at a nested Prompt.ask — backing out of a prompt must not
            # unwind through cmdloop and end the session with a traceback
            console.print("\n[yellow]Cancelled.[/yellow]")
            return False


# ---------------------------------------------------------------------------
# Direct CLI (argparse)
# ---------------------------------------------------------------------------


def build_parser() -> tuple[argparse.ArgumentParser, set]:
    """Build the CLI argument parser. Returns (parser, set of subcommand names).

    The set is derived from the registered subparsers, so the smart-copy
    fast path in _main() can never drift from the real command list.
    """
    p = argparse.ArgumentParser(
        prog="passclip",
        description="Passclip — A CLI built on top of pass that adds what it's missing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Quick copy (the fast path — no subcommand needed):\n"
            "  passclip gmail                     Fuzzy match → copy password\n"
            "  passclip gmail -u                  Copy username\n"
            "  passclip gmail -o                  Copy OTP code\n"
            "  passclip gmail -s                  Show full entry\n"
            "\n"
            "Full commands:\n"
            "  passclip                           Start interactive shell\n"
            "  passclip get email/gmail --clip    Copy to clipboard\n"
            "  passclip insert web/github         Add new entry\n"
            "  passclip otp --add web/github      Add OTP to entry\n"
            "  passclip health                    Password health report\n"
            "  passclip import export.csv         Import from Bitwarden/LastPass\n"
            "  passclip sync                      Git pull + push\n"
            "  passclip wizard                    First-time setup\n"
        ),
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")

    # get / show
    for name in ("get", "show"):
        sp = sub.add_parser(name, help="Retrieve a password entry")
        sp.add_argument("entry", nargs="?")
        sp.add_argument("--clip", "-c", action="store_true", help="Copy to clipboard")
        sp.add_argument("--field", "-f", help="Show a specific field only")

    # clip
    sp = sub.add_parser("clip", help="Copy password to clipboard")
    sp.add_argument("entry", nargs="?")

    # insert / add
    for name in ("insert", "add"):
        sp = sub.add_parser(name, help="Insert a new password entry")
        sp.add_argument("entry", nargs="?")
        sp.add_argument("--raw", action="store_true", help="Read raw content from stdin")

    # generate
    sp = sub.add_parser("generate", help="Generate a password")
    sp.add_argument("entry", nargs="?")
    sp.add_argument("length", nargs="?", type=int)
    sp.add_argument("--no-symbols", "-n", action="store_true")
    sp.add_argument("--clip", "-c", action="store_true")

    # edit
    sp = sub.add_parser("edit", help="Edit an entry")
    sp.add_argument("entry", nargs="?")

    # delete
    sp = sub.add_parser("delete", help="Delete an entry")
    sp.add_argument("entry", nargs="?")
    sp.add_argument("--force", "-f", action="store_true")

    # browse
    sub.add_parser("browse", help="Fuzzy-search and interact with entries")

    # health
    sub.add_parser("health", help="Password health report")

    # otp
    sp = sub.add_parser("otp", help="Generate TOTP code or add OTP to an entry")
    sp.add_argument("entry", nargs="?")
    sp.add_argument("--add", "-a", action="store_true", help="Add/update OTP secret on an entry")

    # run
    sp = sub.add_parser("run", help="Inject entry as env vars and run a command")
    sp.add_argument("entry")
    sp.add_argument("cmd", nargs=argparse.REMAINDER)

    # sync
    sub.add_parser("sync", help="Git pull + push")

    # gitlog
    sp = sub.add_parser("gitlog", help="Show git history")
    sp.add_argument("n", nargs="?", type=int, default=10)

    # import
    sp = sub.add_parser("import", help="Import from CSV")
    sp.add_argument("file")
    sp.add_argument(
        "--format",
        "-f",
        default="auto",
        choices=["auto", "bitwarden", "lastpass", "1password", "generic"],
    )
    sp.add_argument(
        "--dry-run", action="store_true", help="Preview what would be imported without writing"
    )
    sp.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing store entries without confirming",
    )

    # find
    sp = sub.add_parser("find", help="Find entries by name")
    sp.add_argument("term")

    # ls
    sp = sub.add_parser("ls", help="List entries")
    sp.add_argument("path", nargs="?", default="")

    # mv
    sp = sub.add_parser("mv", help="Move/rename an entry")
    sp.add_argument("old")
    sp.add_argument("new")

    # cp
    sp = sub.add_parser("cp", help="Copy an entry")
    sp.add_argument("old")
    sp.add_argument("new")

    # archive
    sp = sub.add_parser("archive", help="Archive an entry")
    sp.add_argument("entry", nargs="?")

    # restore
    sp = sub.add_parser("restore", help="Restore an archived entry")
    sp.add_argument("entry", nargs="?")

    # wizard
    sub.add_parser("wizard", help="First-time setup wizard")

    # init / gpg_list / gpg_gen — same names as the interactive shell, so the
    # documented recovery procedure ('passclip gpg_list', 'passclip init')
    # works from a script instead of falling into the fuzzy-search fast path
    sp = sub.add_parser("init", help="Initialize/re-initialize the password store")
    sp.add_argument("key_id", nargs="?", help="GPG key ID (prompts if omitted)")

    sub.add_parser("gpg_list", help="List available GPG keys")
    sub.add_parser("gpg_gen", help="Generate a new GPG key (interactive)")

    # config
    sp = sub.add_parser("config", help="View or set config")
    sp.add_argument("key", nargs="?")
    sp.add_argument("value", nargs="?")

    # shell (explicit)
    sub.add_parser("shell", help="Start interactive shell (default when no command given)")

    # export-vault
    sp = sub.add_parser(
        "export-vault",
        help="Export password store to a single AES-256-GCM encrypted vault file",
    )
    sp.add_argument("file", help="Output vault file path (e.g. ~/backup.passvault)")

    # import-vault
    sp = sub.add_parser(
        "import-vault",
        help="Restore password store from an AES-256-GCM encrypted vault file",
    )
    sp.add_argument("file", help="Path to the vault file to import")
    sp.add_argument(
        "--force",
        "-f",
        action="store_true",
        help="Overwrite existing password store without prompting",
    )

    return p, set(sub.choices)


def _start_shell() -> None:
    global _ERROR_SEEN
    shell = PassShell()
    try:
        shell.cmdloop()
    except KeyboardInterrupt:
        # Ctrl-C at the prompt itself exits like Ctrl-D does
        console.print("\n[dim]Goodbye.[/dim]")
    finally:
        shell._release_lock()  # idempotent; covers every exit path
        # A failed command mid-session is not a failed session
        _ERROR_SEEN = False


def main() -> None:
    """Entry point: load user config, then dispatch with graceful Ctrl-C."""
    global _ERROR_SEEN
    _ERROR_SEEN = False  # the flag is per-invocation, not per-process
    # update() mutates the module-level dict in place, so every reference
    # (including test patches) stays valid
    CONFIG.update(load_config())
    try:
        _main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/yellow]")
        sys.exit(130)
    # Every command reports failure through _error(); without this, a missing
    # entry or a failed sync exits 0 and `set -e` scripts sail past it
    if _ERROR_SEEN:
        sys.exit(1)


def _main() -> None:
    """Dispatch to smart copy, a subcommand, or the interactive shell."""
    if len(sys.argv) == 1:
        _start_shell()
        return

    # ── Smart default: passclip <term> [-u|-o|-s] ──────────────────────────
    # If the first argument isn't a known subcommand or flag, treat the whole
    # invocation as a fuzzy search + copy.  This is the fast path for daily
    # use — type "passclip gmail" and the password is in your clipboard.
    parser, known_commands = build_parser()
    _smart_flags = {"-u", "--user", "-o", "--otp", "-s", "--show"}
    first = sys.argv[1]
    if (first not in known_commands and not first.startswith("-")) or first in _smart_flags:
        smart_copy(sys.argv[1:])
        return

    args = parser.parse_args()

    if not args.command or args.command == "shell":
        _start_shell()

    elif args.command in ("get", "show"):
        cmd_get(args.entry, args.clip, args.field)

    elif args.command == "clip":
        cmd_get(args.entry, clip=True)

    elif args.command in ("insert", "add"):
        cmd_insert(args.entry, structured=not getattr(args, "raw", False))

    elif args.command == "generate":
        cmd_generate(args.entry, args.length, args.no_symbols, args.clip)

    elif args.command == "edit":
        cmd_edit(args.entry)

    elif args.command == "delete":
        cmd_delete(args.entry, force=args.force)

    elif args.command == "browse":
        cmd_browse()

    elif args.command == "health":
        cmd_health()

    elif args.command == "otp":
        if getattr(args, "add", False):
            cmd_otp_add(args.entry)
        else:
            cmd_otp(args.entry)

    elif args.command == "run":
        remainder = args.cmd
        if remainder and remainder[0] == "--":
            remainder = remainder[1:]
        sys.exit(cmd_run(args.entry, remainder))

    elif args.command == "sync":
        cmd_sync()

    elif args.command == "gitlog":
        cmd_git_log(args.n)

    elif args.command == "import":
        cmd_import(
            args.file,
            args.format,
            dry_run=getattr(args, "dry_run", False),
            force=getattr(args, "force", False),
        )

    elif args.command == "find":
        cmd_find(args.term)

    elif args.command == "ls":
        cmd_ls(args.path)

    elif args.command == "mv":
        cmd_mv(args.old, args.new)

    elif args.command == "cp":
        cmd_cp(args.old, args.new)

    elif args.command == "archive":
        cmd_archive(args.entry)

    elif args.command == "restore":
        cmd_restore(args.entry)

    elif args.command == "wizard":
        cmd_wizard()

    elif args.command == "init":
        cmd_init(args.key_id)

    elif args.command == "gpg_list":
        cmd_gpg_list()

    elif args.command == "gpg_gen":
        cmd_gpg_gen()

    elif args.command == "config":
        cmd_config(args.key, args.value)

    elif args.command == "export-vault":
        cmd_export_vault(args.file)

    elif args.command == "import-vault":
        cmd_import_vault(args.file, force=args.force)


if __name__ == "__main__":
    main()

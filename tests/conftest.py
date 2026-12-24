"""Keep every test away from the developer's real home, store, keys and clipboard."""

import hashlib
import os
import re
import signal
import subprocess
from pathlib import Path

import pytest

import passclip


@pytest.fixture(autouse=True)
def isolated_environment(tmp_path_factory, monkeypatch):
    """Point every path passclip derives at a throwaway home.

    Stand-ins that fail take the place of `pass`, gpg and the clipboard tools. A test
    that forgets to mock one breaks and leaves the real one alone, and no test needs
    them to be installed.
    """
    root = tmp_path_factory.mktemp("home")
    store, tools = root / ".password-store", root / "bin"
    tools.mkdir()
    for name in ("pass", "gpg", "wl-copy", "wl-paste", "xclip", "xsel", "pbcopy", "pbpaste"):
        (tools / name).write_text(f"#!/bin/sh\necho '{name}: blocked in tests' >&2\nexit 1\n")
        (tools / name).chmod(0o755)
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("GNUPGHOME", str(root / ".gnupg"))
    monkeypatch.setenv("PASSWORD_STORE_DIR", str(store))
    monkeypatch.setenv("PATH", f"{tools}{os.pathsep}{os.environ['PATH']}")
    # The lab runs with 077, which would hide a file created without a mode.
    old_umask = os.umask(0o022)
    for var in (
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "DBUS_SESSION_BUS_ADDRESS",
        "PASSWORD_STORE_SIGNING_KEY",
        "PASSWORD_STORE_KEY",
    ):
        monkeypatch.delenv(var, raising=False)
    # CONFIG_PATH and pass_dir are set when passclip is imported, before this fixture runs.
    monkeypatch.setattr(passclip, "CONFIG_PATH", root / ".config" / "passclip" / "config.json")
    monkeypatch.setattr(passclip, "_ACTIVE_CLEAR_PROC", None)
    monkeypatch.setattr(passclip, "_ERROR_SEEN", False)
    for config in (passclip.DEFAULT_CONFIG, passclip.CONFIG):
        monkeypatch.setitem(config, "pass_dir", str(store))
    yield root
    os.umask(old_umask)


@pytest.fixture(autouse=True)
def time_limit():
    """Fail a test that hangs, before what it collects fills the memory."""

    def stop(*_):
        pytest.fail("still running after 60 seconds")

    before = signal.signal(signal.SIGALRM, stop)
    signal.alarm(60)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, before)


@pytest.fixture
def terminal(monkeypatch):
    """Make _has_terminal() return True for tests that mock prompts."""
    monkeypatch.setattr(passclip, "_has_terminal", lambda: True)


class FakeStore:
    """Stands in for `pass` and `gpg`, and runs the real git.

    Entries are real files, "encrypted" with a prefix.
    """

    def __init__(self, root):
        self.root = root
        self.calls = []
        self.fail = {}  # subcommand -> "before" or "after" it has done its work
        self.secret_keys = b""
        self.public_keys = None
        self.generated_key = b""
        self.encrypt_error = ""
        self.decrypt_error = ""
        self.entry_keys = {}  # entry -> the key it needs, if not the open one
        self.locked = set()  # keys that need a passphrase
        self.refuse = False  # the user closes the passphrase window
        self.refusal = (99, "Operation cancelled")
        self.trusted = []  # keys marked as the user's own
        self.asked = []  # the key of each passphrase question

    def path(self, name):
        return self.root / f"{name}.gpg"

    def put(self, name, content):
        data = content if isinstance(content, bytes) else content.encode()
        self.path(name).parent.mkdir(parents=True, exist_ok=True)
        self.path(name).write_bytes(b"ENC:" + data)

    def get(self, name):
        path = self.path(name)
        return path.read_bytes().removeprefix(b"ENC:") if path.exists() else None

    def names(self):
        return sorted(str(p.relative_to(self.root))[:-4] for p in self.root.rglob("*.gpg"))

    def _keys(self, *names):
        """The secret keys, or those that match one of `names`, each as its colon lines."""
        keys = re.split(r"(?m)^(?=sec:)", self.secret_keys.decode())[1:]
        return [k for k in keys if not names or any(n in k for n in names)]

    def _run_gpg(self, argv, data, pass_fds=()):
        if "--passphrase-fd" in argv:
            fd = int(argv[argv.index("--passphrase-fd") + 1])
            assert fd in pass_fds
            return self._sealed(argv, data, os.read(fd, 65536).removesuffix(b"\n"))
        if "--export-secret-keys" in argv:
            # A refused passphrase exits 2, or 0 if there was no way to ask for it.
            if "export" in self.fail:
                return b"", "gpg: WARNING: nothing exported", self.fail["export"]
            found = self._keys(*argv[argv.index("--") + 1 :])
            return b"KEY:" + "".join(found).replace(":::+:", "::::").encode(), "", 0
        if "--import" in argv:
            if not data.startswith(b"KEY:"):
                return b"", "gpg: no valid OpenPGP data found.", 2
            if "show-only" in argv:
                return data[4:], "", 0
            if self.fail.get("import"):
                return b"", "import failed", 2
            new = re.sub(rb"(?m)^sec:.:", b"sec:-:", data[4:])
            self.secret_keys += re.sub(rb"(?m)^((?:sec|ssb)(?::[^:]*){13}:):", rb"\1+:", new)
            return b"", "", 0
        if "-K" in argv or "-k" in argv:
            public = "-k" in argv and self.public_keys is not None
            text = (self.public_keys if public else self.secret_keys).decode()
            keys = re.split(r"(?m)^(?=sec:|pub:)", text)
            names = argv[argv.index("--") + 1 :]
            found = [k for k in keys if not names or any(n in k for n in names)]
            return "".join(found).encode(), "", 0
        if "--quick-gen-key" in argv:
            if self.fail.get("quick-gen-key"):
                return b"", "key generation failed", 2
            self.secret_keys += self.generated_key
            return b"", "", 0
        if "--import-ownertrust" in argv:
            if self.fail.get("ownertrust"):
                return b"", "ownertrust failed", 2
            fpr = re.fullmatch(rb"(\w+):6:\n", data)[1]
            self.trusted.append(fpr.decode())
            self.secret_keys = re.sub(
                rb"(?m)^sec:-(:.*\n(?:uid.*\n)?fpr:+%s:)" % fpr, rb"sec:u\1", self.secret_keys
            )
            if self.public_keys is not None:
                self.public_keys = self.public_keys.replace(b"pub:-:", b"pub:u:")
            self.encrypt_error = ""
            return b"", "", 0
        if "--encrypt" in argv:
            if self.encrypt_error:
                return b"", self.encrypt_error, 2
            return b"ENC:" + (data or b""), "", 0
        if "--decrypt" in argv:
            if self.fail.get("decrypt") == "before":
                return b"", "decrypt failed", 1
            if self.decrypt_error:
                return b"", self.decrypt_error, 2
            raw = data if data is not None else Path(argv[-1]).read_bytes()
            return raw.removeprefix(b"ENC:"), "", 0
        raise AssertionError(f"unexpected gpg command {argv}")

    @staticmethod
    def _sealed(argv, data, passphrase):
        """`--symmetric` and `--decrypt` with a passphrase, with the first bytes gpg writes."""
        head = b"\x8c\x0d" + hashlib.sha256(passphrase).digest()[:13] + b"\xd2"
        if "--symmetric" in argv:
            return head + hashlib.sha256(data).digest() + data, "", 0
        if data[:1] != b"\x8c":
            # Real gpg opens a file that is not sealed at all, and calls that a success.
            return data, "", 0
        if data[:16] != head:
            return b"", "gpg: decryption failed: Bad session key", 2
        if hashlib.sha256(data[48:]).digest() != data[16:48]:
            return data[48:], "gpg: WARNING: encrypted message has been manipulated!", 2
        return data[48:], "", 0

    def git(self, *args, extra=None):
        """Run git in the store, without this machine's settings or a guessed identity."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env |= {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_COUNT": "2"}
        env |= {"GIT_CONFIG_KEY_0": "user.useConfigOnly", "GIT_CONFIG_VALUE_0": "true"}
        # Git would go on in the background and leave a lock while a test compares files.
        env |= {"GIT_CONFIG_KEY_1": "maintenance.auto", "GIT_CONFIG_VALUE_1": "false"}
        env |= extra or {}
        done = subprocess.run(["git", "-C", self.root, *args], env=env, capture_output=True)
        return done.stdout, done.stderr.decode(), done.returncode

    def history(self):
        """Subjects of all commits, newest first."""
        return self.git("log", "--format=%s")[0].decode().splitlines()

    def _why_not(self, name, options):
        """What gpg reports when it cannot decrypt an entry, or nothing."""
        key = self.entry_keys.get(name, "OPEN")
        if key in self.locked and "--pinentry-mode cancel" not in options:
            self.asked.append(key)
            if not self.refuse:
                self.locked.remove(key)
        asked = self.asked and "--pinentry-mode cancel" not in options
        code, why = self.refusal if asked else (99, "Operation cancelled")
        if key == "FOREIGN":
            code, why = 17, "No secret key"
        if key != "FOREIGN" and key not in self.locked:
            return ""
        lines = [f"gpg: public key decryption failed: {why}"]
        if "--status-fd 2" in options:
            lines[:0] = [f"[GNUPG:] ENC_TO {name} 18 0" for name in key.split()]
            lines.append(f"[GNUPG:] ERROR pkdecrypt_failed {(4 << 24) + code}")
        return "\n".join([*lines, f"gpg: decryption failed: {why}"])

    def run(self, argv, data=None, interactive=False, pass_fds=(), env=None):
        self.calls.append(argv)
        if argv[0] == "gpg":
            return self._run_gpg(argv, data, pass_fds)
        if argv[0] == "git":
            place = "GIT_CEILING_DIRECTORIES"
            return self.git(*argv[1:], extra={place: passclip._child_env()[place]} | (env or {}))
        verb = argv[1]
        if self.fail.get(verb) == "before":
            return b"", f"{verb} failed", 1
        out = b""
        if verb == "init":
            self.root.mkdir(parents=True, exist_ok=True)
            (self.root / ".gpg-id").write_text(argv[-1] + "\n")
        elif verb == "git":
            assert argv[2:] == ["init"]
            self.git("init")
            self.git("add", "-A")
            self.git("commit", "-m", "Add current contents of password store.")
        elif verb == "show":
            if not self.path(argv[-1]).exists():
                return b"", f"Error: {argv[-1]} is not in the password store.", 1
            if why := self._why_not(argv[-1], (env or {}).get("PASSWORD_STORE_GPG_OPTS", "")):
                return b"", why, 2
            out = self.get(argv[-1])
            if "--status-fd 2" in (env or {}).get("PASSWORD_STORE_GPG_OPTS", ""):
                return out, "[GNUPG:] ENC_TO OPEN 18 0", 0
        elif verb == "insert":
            self.put(argv[-1], data)
        elif verb == "rm":
            assert "-r" not in argv
            path = self.path(argv[-1])
            path.unlink()
            self._prune_parents(path.parent)
        elif verb in ("mv", "cp"):
            assert "-f" in argv and "--" in argv
            old_arg, new_arg = argv[argv.index("--") + 1 :]
            old_path = self.path(old_arg.rstrip("/"))
            if not old_path.exists():
                return b"", f"Error: {old_arg} is not in the password store.", 1
            if os.path.isdir(self.root / new_arg) or new_arg.endswith("/"):
                new_path = self.root / new_arg / old_path.name
            else:
                new_path = self.path(new_arg)
            new_path.parent.mkdir(parents=True, exist_ok=True)
            if verb == "mv":
                os.replace(old_path, new_path)
                self._prune_parents(old_path.parent)
            else:
                new_path.write_bytes(old_path.read_bytes())
        elif verb == "generate":
            name, length = argv[-2:]
            rest = self.get(name).partition(b"\n")[2]
            self.put(name, b"G" * int(length) + b"\n" + rest)
        else:
            raise AssertionError(f"unexpected command {argv}")
        return (b"", f"{verb} failed", 1) if self.fail.get(verb) == "after" else (out, "", 0)

    def _prune_parents(self, folder):
        while folder != self.root and folder.is_relative_to(self.root):
            try:
                folder.rmdir()
            except OSError:
                break
            folder = folder.parent


@pytest.fixture
def store(isolated_environment, monkeypatch):
    """A password store that needs neither `pass` nor a key."""
    fake = FakeStore(isolated_environment / ".password-store")
    fake.root.mkdir()
    monkeypatch.setattr(passclip, "_run", fake.run)
    return fake

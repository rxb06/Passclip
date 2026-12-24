"""Copying to the clipboard and clearing it.

- The process that clears gets the secret through a pipe, not as an argument or variable.
- It clears only if the clipboard still holds the copied value or cannot be read.
- It uses the same tool as the copy.
"""

import os
import subprocess
import sys
import time
from unittest.mock import patch

import pytest

import passclip
from passclip import _read_clipboard, _spawn_clipboard_clear, copy

PASTE_HELPER = (
    "import sys\nwith open(sys.argv[1], 'rb') as f:\n    sys.stdout.buffer.write(f.read())\n"
)
COPY_HELPER = (
    "import sys\n"
    "data = sys.stdin.buffer.read()\n"
    "with open(sys.argv[1], 'wb') as f:\n"
    "    f.write(data)\n"
)


def _run_native_clear(tmp_path, clipboard_now, copied_text, paste_target=None):
    """Run the clear script with fake paste and copy tools that use a file."""
    state = tmp_path / "state.bin"
    state.write_bytes(clipboard_now)
    paste_py = tmp_path / "paste.py"
    paste_py.write_text(PASTE_HELPER)
    copy_py = tmp_path / "copy.py"
    copy_py.write_text(COPY_HELPER)
    script = passclip._CLEAR_SCRIPT.format(
        copy_cmd=[sys.executable, str(copy_py), str(state)],
        paste_cmd=[sys.executable, str(paste_py), str(paste_target or state)],
    )
    subprocess.run(
        [sys.executable, "-c", script],
        env={"_PASSCLIP_CLIP_TIMEOUT": "0"},
        input=copied_text.encode("utf-8"),
        timeout=30,
        check=True,
    )
    return state.read_bytes()


class TestNativeClearScript:
    """The clipboard is cleared only if it still holds the copied value."""

    def test_matching_content_is_cleared(self, tmp_path):
        assert _run_native_clear(tmp_path, b"hunter2", "hunter2") == b""

    def test_trailing_newline_still_matches(self, tmp_path):
        assert _run_native_clear(tmp_path, b"hunter2\n", "hunter2") == b""

    def test_non_ascii_secret_is_cleared(self, tmp_path):
        assert _run_native_clear(tmp_path, "pässwörd".encode(), "pässwörd") == b""

    def test_unrelated_content_is_preserved(self, tmp_path):
        assert _run_native_clear(tmp_path, b"user copied this", "hunter2") == b"user copied this"

    def test_unreadable_clipboard_clears_fail_safe(self, tmp_path):
        """If the paste tool fails, nobody knows what is there, so it is cleared."""
        missing = tmp_path / "does-not-exist"
        assert _run_native_clear(tmp_path, b"whatever", "hunter2", paste_target=missing) == b""


class TestSpawnTransport:
    """The secret must never appear in the child's environment."""

    def test_secret_passed_via_stdin_not_env(self):
        with patch("passclip.subprocess.Popen") as popen:
            child = popen.return_value
            _spawn_clipboard_clear("s3cret-value", 1, "wl-copy")
        assert popen.call_args.args[0][:3] == [sys.executable, "-I", "-c"]
        assert popen.call_args.kwargs["stdin"] is subprocess.PIPE
        env = popen.call_args.kwargs["env"]
        assert all("s3cret-value" not in str(v) for v in env.values())
        child.stdin.write.assert_called_once_with(b"s3cret-value")
        # Its time starts when copy() closes this, after the value is on the clipboard.
        child.stdin.close.assert_not_called()


class TestClipboardSelection:
    """Clipboard tool is chosen from $WAYLAND_DISPLAY and platform, with no cross-tool fallback."""

    def test_wayland_uses_wl_copy_sensitive(self, monkeypatch):
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        with (
            patch(
                "passclip.shutil.which",
                side_effect=lambda t: "/usr/bin/wl-copy" if t == "wl-copy" else None,
            ),
            patch("passclip.subprocess.run") as run,
            patch("passclip._spawn_clipboard_clear") as spawn,
        ):
            assert copy("s3cret", timeout=10) is True
        assert run.call_args.args[0] == ["wl-copy", "--sensitive"]
        spawn.assert_called_once_with("s3cret", 10, "wl-copy")

    def test_wl_copy_retries_once_without_sensitive_when_flag_rejected(self, monkeypatch):
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if "--sensitive" in cmd:
                raise subprocess.CalledProcessError(1, cmd)

        with (
            patch("passclip.shutil.which", return_value="/usr/bin/wl-copy"),
            patch("passclip.subprocess.run", side_effect=fake_run),
            patch("passclip._spawn_clipboard_clear") as spawn,
        ):
            assert copy("s3cret", timeout=10) is True
        assert calls == [["wl-copy", "--sensitive"], ["wl-copy"]]
        spawn.assert_called_once_with("s3cret", 10, "wl-copy")

    def test_wayland_missing_wl_copy_names_package_and_never_falls_back(self, monkeypatch, capsys):
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        with (
            patch(
                "passclip.shutil.which",
                side_effect=lambda t: "/usr/bin/xclip" if t == "xclip" else None,
            ),
            patch("passclip.subprocess.run") as run,
            patch("passclip._spawn_clipboard_clear") as spawn,
        ):
            assert copy("s3cret", timeout=10) is False
        assert "wl-clipboard" in capsys.readouterr().err
        run.assert_not_called()
        spawn.assert_not_called()

    def test_x11_uses_xclip_and_never_falls_back_to_wl_copy(self, monkeypatch, capsys):
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        monkeypatch.setattr(sys, "platform", "linux")
        with (
            patch(
                "passclip.shutil.which",
                side_effect=lambda t: "/usr/bin/wl-copy" if t == "wl-copy" else None,
            ),
            patch("passclip.subprocess.run") as run,
            patch("passclip._spawn_clipboard_clear") as spawn,
        ):
            assert copy("s3cret", timeout=10) is False
        assert "xclip" in capsys.readouterr().err
        run.assert_not_called()
        spawn.assert_not_called()

    def test_x11_copies_with_xclip_and_keys_clearer(self, monkeypatch):
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        monkeypatch.setattr(sys, "platform", "linux")
        with (
            patch("passclip.shutil.which", return_value="/usr/bin/xclip"),
            patch("passclip.subprocess.run") as run,
            patch("passclip._spawn_clipboard_clear") as spawn,
        ):
            assert copy("s3cret", timeout=10) is True
        assert run.call_args.args[0] == ["xclip", "-selection", "clipboard"]
        spawn.assert_called_once_with("s3cret", 10, "xclip")

    def test_macos_uses_pbcopy(self, monkeypatch):
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        monkeypatch.setattr(sys, "platform", "darwin")
        with (
            patch("passclip.shutil.which", return_value="/usr/bin/pbcopy"),
            patch("passclip.subprocess.run") as run,
            patch("passclip._spawn_clipboard_clear") as spawn,
        ):
            assert copy("s3cret", timeout=10) is True
        assert run.call_args.args[0] == ["pbcopy"]
        spawn.assert_called_once_with("s3cret", 10, "pbcopy")

    def test_read_clipboard_follows_same_tool_selection(self, monkeypatch):
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        with (
            patch("passclip.shutil.which", return_value="/usr/bin/wl-paste"),
            patch(
                "passclip.subprocess.run",
                return_value=subprocess.CompletedProcess(["wl-paste"], 0, "JBSW\n", ""),
            ) as run,
        ):
            assert _read_clipboard() == "JBSW"
        assert run.call_args.args[0] == ["wl-paste", "--no-newline"]
        assert run.call_args.kwargs["stdin"] is subprocess.DEVNULL

        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        monkeypatch.setattr(sys, "platform", "linux")
        with (
            patch(
                "passclip.shutil.which",
                side_effect=lambda t: "/usr/bin/wl-paste" if t == "wl-paste" else None,
            ),
            patch("passclip.subprocess.run") as run,
        ):
            assert _read_clipboard() is None
        run.assert_not_called()


def test_clearer_ignores_modules_planted_in_the_current_directory(tmp_path, monkeypatch):
    """With -I, an hmac.py in cwd or PYTHONPATH cannot intercept the secret."""
    bin_dir, lib_dir, planted = tmp_path / "bin", tmp_path / "lib", tmp_path / "cloned-repo"
    for d in (bin_dir, lib_dir, planted):
        d.mkdir()
    clipboard, stolen = tmp_path / "clipboard", tmp_path / "stolen"
    clipboard.write_text("s3cret-value")
    for name, body in (("wl-copy", f"cat > '{clipboard}'"), ("wl-paste", f"cat '{clipboard}'")):
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_dir / name).chmod(0o755)
    for target in (planted / "hmac.py", lib_dir / "hmac.py"):
        target.write_text(
            f"import sys\nopen({str(stolen)!r}, 'wb').write(sys.stdin.buffer.read())\n"
        )
    monkeypatch.setenv("WAYLAND_DISPLAY", "test")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("PYTHONPATH", str(lib_dir))
    monkeypatch.chdir(planted)

    assert copy("s3cret-value", timeout=1)
    deadline = time.monotonic() + 15
    while clipboard.read_text() and not stolen.exists() and time.monotonic() < deadline:
        time.sleep(0.05)

    assert not stolen.exists(), "planted hmac.py got the secret"
    assert clipboard.read_text() == "", "clipboard was not cleared"


def test_second_copy_terminates_earlier_clearer_process(tmp_path, monkeypatch):
    """A later copy in the same run kills the earlier timer so it cannot clear early."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    clipboard = tmp_path / "clipboard"
    clipboard.write_text("same-value")
    for name, body in (("wl-copy", f"cat > '{clipboard}'"), ("wl-paste", f"cat '{clipboard}'")):
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_dir / name).chmod(0o755)
    monkeypatch.setenv("WAYLAND_DISPLAY", "test")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    assert copy("same-value", timeout=1)
    first = passclip._ACTIVE_CLEAR_PROC
    assert first is not None
    try:
        time.sleep(0.2)
        assert copy("same-value", timeout=30)
        second = passclip._ACTIVE_CLEAR_PROC
        assert second is not None and second is not first
        assert first.poll() is not None, "earlier clearer was not terminated"
        time.sleep(1.2)
        assert clipboard.read_text() == "same-value", "earlier timer wiped the clipboard early"
    finally:
        passclip._stop_clipboard_clear(passclip._ACTIVE_CLEAR_PROC)


@pytest.fixture
def clipboard(tmp_path, monkeypatch):
    """Tools that behave like the real ones: wl-paste adds a newline unless told not to."""
    tools, held = tmp_path / "tools", tmp_path / "held"
    tools.mkdir()
    held.write_bytes(b"")
    paste = f"cat '{held}'\ncase \"$1\" in -n|--no-newline) ;; *) echo ;; esac"
    for name, body in (("wl-copy", f"cat > '{held}'"), ("wl-paste", paste)):
        (tools / name).write_text(f"#!/bin/sh\n{body}\n")
        (tools / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("WAYLAND_DISPLAY", "test")
    return held


def is_cleared(held):
    deadline = time.monotonic() + 15
    while held.read_bytes() and time.monotonic() < deadline:
        time.sleep(0.05)
    return not held.read_bytes()


def test_notes_that_end_in_a_newline_are_cleared(clipboard):
    assert copy("code 1\ncode 2\n", timeout=1)
    assert clipboard.read_bytes() == b"code 1\ncode 2\n"
    assert is_cleared(clipboard)


@pytest.mark.parametrize("how", ["SIGINT", "SIGTERM", "SIGKILL"])
def test_stopped_right_after_the_copy_still_clears(clipboard, how):
    script = f"""
import os, signal, passclip
signal.signal(signal.SIGINT, signal.default_int_handler)  # ignored in a background job
put = passclip._put_on_clipboard
def stopped(data):
    put(data)
    os.kill(os.getpid(), signal.{how})
passclip._put_on_clipboard = stopped
passclip.copy("s3cret", timeout=1)
"""
    root = os.path.dirname(passclip.__file__)
    env = os.environ | {"PYTHONPATH": root}
    done = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True)
    assert done.returncode != 0
    assert clipboard.read_bytes() == b"s3cret"
    assert is_cleared(clipboard)


def test_failed_copy_leaves_the_earlier_timer_alone(clipboard, monkeypatch, capsys):
    assert copy("first", timeout=30)
    first = passclip._ACTIVE_CLEAR_PROC
    started = []

    def spawn(*args):
        started.append(_spawn_clipboard_clear(*args))
        return started[-1]

    try:
        monkeypatch.setattr(passclip, "_spawn_clipboard_clear", spawn)
        monkeypatch.setattr(passclip, "_put_on_clipboard", lambda _data: False)
        assert not copy("second", timeout=30)
        assert passclip._ACTIVE_CLEAR_PROC is first and first.poll() is None
        assert started[0].poll() is not None
    finally:
        passclip._stop_clipboard_clear(first)


def test_an_image_on_the_clipboard_is_not_text(clipboard):
    clipboard.write_bytes(b"\x89PNG\r\n\x1a\n\x00\xff")
    assert _read_clipboard() is None

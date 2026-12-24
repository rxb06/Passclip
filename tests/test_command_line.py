"""Command line parsing, dispatch, `run` and OTP input."""

import json
import os
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

import passclip
from passclip import (
    _validate_otp_secret,
    cmd_add,
    cmd_otp_add,
    cmd_run,
    get_entry_raw,
    main,
    smart_copy,
)

SEED = "JBSWY3DPEHPK3PXP"


class TestGetCliParsing:
    def test_quoted_name_with_clip(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "cat", "web/my site", "--clip"])
        with patch("passclip.cmd_cat") as cat:
            main()
        cat.assert_called_once_with("web/my site", True, None)

    def test_incomplete_field_flag_rejected(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "cat", "foo", "--field"])
        with patch("passclip.cmd_cat") as cat, pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        cat.assert_not_called()
        assert capsys.readouterr().err


class TestGenerateCliParsing:
    def test_tokens_routed(self, monkeypatch):
        monkeypatch.setattr(
            sys,
            "argv",
            ["passclip", "passwd", "web/foo", "--length", "32", "--no-symbols"],
        )
        with patch("passclip.cmd_passwd") as pw:
            main()
        pw.assert_called_once_with(["web/foo"], generate=False, length=32, no_symbols=True)

    def test_quoted_name(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "web/my site", "--length", "16"])
        with patch("passclip.cmd_passwd") as pw:
            main()
        pw.assert_called_once_with(["web/my site"], generate=False, length=16, no_symbols=False)


# ---------------------------------------------------------------------------
# `passclip <words>`
# ---------------------------------------------------------------------------


class TestSmartCopy:
    def test_exact_match_beats_substring(self):
        with (
            patch("passclip.get_all_entries", return_value=["mail", "email/gmail"]),
            patch("passclip.get_entry_raw", return_value=("mail-pw\n", None)),
            patch("passclip.copy", return_value=True) as cp,
        ):
            smart_copy(["mail"])
        cp.assert_called_once_with("mail-pw", label="mail: password")

    def test_single_substring_auto_selected(self):
        with (
            patch("passclip.get_all_entries", return_value=["email/gmail", "bank"]),
            patch("passclip.get_entry_raw", return_value=("gmail-pw\n", None)),
            patch("passclip.copy", return_value=True) as cp,
        ):
            smart_copy(["gma"])
        cp.assert_called_once_with("gmail-pw", label="email/gmail: password")

    def test_username_mode_prefers_username_and_falls_back_to_email(self):
        with (
            patch("passclip.get_all_entries", return_value=["email/gmail"]),
            patch(
                "passclip.get_entry_raw",
                return_value=("pw\nusername: alice\nemail: a@example.com\n", None),
            ),
            patch("passclip.copy", return_value=True) as cp,
        ):
            smart_copy(["gmail", "-u"])
        cp.assert_called_once_with("alice", label="email/gmail: username")

        with (
            patch("passclip.get_all_entries", return_value=["email/gmail"]),
            patch("passclip.get_entry_raw", return_value=("pw\nemail: a@example.com\n", None)),
            patch("passclip.copy", return_value=True) as cp,
        ):
            smart_copy(["gmail", "-u"])
        cp.assert_called_once_with("a@example.com", label="email/gmail: username")

    def test_username_mode_errors_when_absent(self, capsys):
        with (
            patch("passclip.get_all_entries", return_value=["email/gmail"]),
            patch("passclip.get_entry_raw", return_value=("pw\n", None)),
            patch("passclip.copy") as cp,
        ):
            smart_copy(["gmail", "-u"])
        cp.assert_not_called()
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "No username or email" in captured.err

    def test_show_mode(self, capsys):
        with (
            patch("passclip.get_all_entries", return_value=["email/gmail"]),
            patch("passclip.get_entry_raw", return_value=("secret\nusername: alice\n", None)),
        ):
            smart_copy(["gmail", "-s"])
        out = capsys.readouterr().out
        assert "email/gmail" in out
        assert "alice" in out
        assert "\u2022" * 8 in out
        assert "secret" not in out

    def test_unknown_flag_errors_instead_of_copying(self, capsys):
        with (
            patch("passclip.get_all_entries", return_value=["email/gmail"]),
            patch("passclip.copy") as cp,
            pytest.raises(SystemExit),
        ):
            smart_copy(["-S", "gmail"])  # typo'd flag must not copy the password
        cp.assert_not_called()
        assert "unknown flag" in capsys.readouterr().err.lower()


# ---------------------------------------------------------------------------
# What main() calls, and its exit codes
# ---------------------------------------------------------------------------


class TestMainDispatch:
    def test_flag_first_smart_copy(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "-u", "gmail"])
        with patch("passclip.smart_copy") as sc:
            main()
        sc.assert_called_once_with(["-u", "gmail"])

    def test_run_exit_code_propagates(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "run", "e", "--", "cmd"])
        with patch("passclip.cmd_run", return_value=7) as run, pytest.raises(SystemExit) as exc:
            main()
        run.assert_called_once_with("e", ["cmd"])
        assert exc.value.code == 7

    def test_ctrl_c_exits_130_gracefully(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "ls"])
        with (
            patch("passclip.cmd_ls", side_effect=KeyboardInterrupt),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 130
        assert "Interrupted" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# `passclip run`
# ---------------------------------------------------------------------------


class TestCmdRun:
    def test_returns_child_exit_code(self):
        with (
            patch("passclip.get_all_entries", return_value=["e"]),
            patch("passclip.get_entry_raw", return_value=("pw", None)),
            patch("passclip.subprocess.run", return_value=MagicMock(returncode=7)),
        ):
            assert cmd_run("e", ["somecmd"]) == 7

    def test_command_not_found_returns_127(self):
        with (
            patch("passclip.get_all_entries", return_value=["e"]),
            patch("passclip.get_entry_raw", return_value=("pw", None)),
            patch("passclip.subprocess.run", side_effect=FileNotFoundError),
        ):
            assert cmd_run("e", ["nope"]) == 127

    @pytest.fixture
    def entry(self, store):
        store.put("e", "sEcret\nusername: aLice\n")
        return store

    def test_file_that_is_not_executable_or_a_folder(self, entry, tmp_path, capsys):
        (tmp_path / "script").write_text("#!/bin/sh\n")
        for path, why in ((tmp_path / "script", "not executable"), (tmp_path, "a folder")):
            passclip._ERROR_SEEN = False
            assert cmd_run("e", [str(path)]) == 126
            assert why in capsys.readouterr().err
            assert passclip._ERROR_SEEN

    @pytest.mark.parametrize("content", [b"\0nothing", b"#!/no/such/interpreter\n", b""])
    def test_file_the_system_cannot_start(self, entry, tmp_path, capsys, content):
        script = tmp_path / "script"
        script.write_bytes(content)
        script.chmod(0o755)
        assert cmd_run("e", [str(script)]) == 126
        err = capsys.readouterr().err
        assert "cannot be started" in err
        assert "sEcret" not in err and "aLice" not in err
        assert ("first line" in err) is content.startswith(b"#!")

    @pytest.mark.parametrize("command", ["/no/such/file", "no-such-command", ""])
    def test_command_that_does_not_exist(self, entry, capsys, command):
        assert cmd_run("e", [command]) == 127
        assert "Command not found" in capsys.readouterr().err
        assert passclip._ERROR_SEEN

    def test_folder_in_path_that_cannot_be_read(self, entry, tmp_path, monkeypatch):
        (tmp_path / "closed").mkdir(mode=0o000)
        monkeypatch.setenv("PATH", f"{tmp_path}/closed:{os.environ['PATH']}")
        assert cmd_run("e", ["no-such-command"]) == 127

    @pytest.mark.parametrize(("signal", "code"), [("KILL", 137), ("TERM", 143)])
    def test_command_ended_by_a_signal(self, entry, signal, code):
        assert cmd_run("e", ["sh", "-c", f"kill -{signal} $$"]) == code

    @pytest.mark.parametrize("value", ["bad\0vAlue", "vAlue" * 40_000])
    def test_field_that_does_not_fit_in_the_environment(self, store, tmp_path, capfd, value):
        store.put("e", f"sEcret\nusername: aLice\napi-key: {value}\n")
        assert cmd_run("e", ["touch", str(tmp_path / "ran")]) == 1
        err = capfd.readouterr().err
        assert "'api-key'" in err and "username" not in err
        assert not any(secret in err for secret in ("vAlue", "sEcret", "aLice"))
        assert not (tmp_path / "ran").exists()
        assert passclip._ERROR_SEEN

    def test_no_command_is_an_error(self):
        assert cmd_run("e", []) != 0

    def test_env_names_sanitized(self):
        content = "pw\nrecovery-code: 1234\n"
        with (
            patch("passclip.get_all_entries", return_value=["e"]),
            patch("passclip.get_entry_raw", return_value=(content, None)),
            patch("passclip.subprocess.run", return_value=MagicMock(returncode=0)) as run,
        ):
            cmd_run("e", ["somecmd"])
        env = run.call_args.kwargs["env"]
        assert "PASS_RECOVERY_CODE" in env
        assert "PASS_RECOVERY-CODE" not in env

    def test_run_messages_go_to_stderr_not_stdout(self, capsys):
        with (
            patch("passclip.get_all_entries", return_value=["e"]),
            patch("passclip.get_entry_raw", return_value=("pw\nusername: alice\n", None)),
            patch("passclip.subprocess.run", return_value=MagicMock(returncode=0)),
        ):
            assert cmd_run("e", ["echo", "hi"]) == 0
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Injecting:" in captured.err
        assert "Running:" in captured.err


# ---------------------------------------------------------------------------
# `add` asks before it replaces an entry
# ---------------------------------------------------------------------------


def test_insert_asks_before_overwriting(terminal):
    with (
        patch("passclip.get_all_entries", return_value=["web/test"]),
        patch("passclip.confirm", return_value=False) as confirm,
        patch("passclip._insert_entry", return_value=(True, "")) as ins,
    ):
        cmd_add("web/test")
    confirm.assert_called()
    ins.assert_not_called()


def test_otp_cli_dash_dash_add(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["passclip", "otp", "--add", "gmail"])
    with patch("passclip.cmd_otp_add") as add:
        main()
    add.assert_called_once_with(["gmail"])


# ---------------------------------------------------------------------------
# Spaces around a password belong to it
# ---------------------------------------------------------------------------


def test_get_entry_raw_preserves_whitespace_password():
    fake = MagicMock(stdout=b"  spaced pw  \n", stderr=b"", returncode=0)
    with patch("passclip.subprocess.run", return_value=fake):
        content, error = get_entry_raw("web/test")
    assert error is None
    assert content == "  spaced pw  \n"


# ---------------------------------------------------------------------------
# `otp --add` changes only the line of the code
# ---------------------------------------------------------------------------


def test_otp_add_preserves_entry_layout(isolated_environment, terminal):
    gpg = isolated_environment / ".password-store" / "web" / "test.gpg"
    gpg.parent.mkdir(parents=True, exist_ok=True)
    gpg.write_bytes(b"cipher")
    original = "pw\nUser: Alice\n\nsome note: with colon\notp: OLDSECRET\ntrailing text"
    with (
        patch("passclip.get_all_entries", return_value=["web/test"]),
        patch("passclip.get_entry_raw", return_value=(original, None)),
        patch("passclip.confirm", return_value=True),
        patch("passclip._read_clipboard", return_value=None),
        patch("passclip.ask", return_value=SEED),
        patch("passclip._insert_entry", return_value=(True, "")) as ins,
        patch("passclip.copy"),
    ):
        cmd_otp_add(["web/test"])
    written = ins.call_args[0][1]
    assert written == (f"pw\nUser: Alice\n\nsome note: with colon\notp: {SEED}\ntrailing text"), (
        "all original lines must survive byte-for-byte; only the otp line changes"
    )


# ---------------------------------------------------------------------------
# Which OTP secrets are accepted
# ---------------------------------------------------------------------------


class TestValidateOtpSecret:
    def test_too_short(self):
        assert _validate_otp_secret("ABCDEF") is not None

    def test_not_base32(self):
        assert _validate_otp_secret("1111111111111111") is not None

    def test_otpauth_missing_secret(self):
        assert _validate_otp_secret("otpauth://totp/x?issuer=y") is not None

    def test_valid(self):
        assert _validate_otp_secret(SEED) is None

    def test_insert_rejects_weak_secret_via_helper(self, capsys, terminal):
        # Valid base32, but shorter than the 16 characters that are asked for.
        answers = ["", "Str0ngPass!x", "ABCDEFGH"]
        with (
            patch("passclip.ask", side_effect=answers),
            patch("passclip.read_key", side_effect=["o", "\r"]),
            patch("passclip.get_all_entries", return_value=[]),
            patch("passclip._insert_entry", return_value=(True, "")) as ins,
        ):
            cmd_add("web/test")
        content = ins.call_args[0][1]
        assert "otp:" not in content
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Invalid OTP secret" in captured.err


class TestNothingEndsInATraceback:
    def main(self, monkeypatch, *args):
        monkeypatch.setattr(sys, "argv", ["passclip", *args])
        passclip.main()

    def test_name_that_is_not_utf8(self, store, monkeypatch, capfdbinary):
        store.put("web/ok", "pw\n")
        (store.root / "web" / os.fsdecode(b"caf\xe9.gpg")).write_bytes(b"ENC:pw\n")
        # The usual encoding of a desktop. C.UTF-8 would let the byte through.
        with open(os.dup(1), "w", encoding="utf-8", errors="strict") as strict:
            monkeypatch.setattr(sys, "stdout", strict)
            self.main(monkeypatch, "ls")
        assert capfdbinary.readouterr().out.decode() == "web/caf\ufffd\nweb/ok\n"

    def test_input_that_is_not_utf8_is_asked_again(self, monkeypatch, terminal, capsys):
        broken = UnicodeDecodeError("utf-8", b"\xc3i", 0, 1, "invalid continuation byte")
        for name in ("getpass.getpass", "builtins.input"):
            with patch(name, side_effect=[broken, "good"]):
                assert passclip.ask("Password", secret=name.startswith("getpass")) == "good"
            err = capsys.readouterr().err
            assert "type it again" in err and "xc3" not in err

    @pytest.mark.parametrize("where, code", [("> /dev/full", 1), (">&-", 0), (">&- 2>&-", 0)])
    def test_output_that_cannot_be_written(self, store, where, code):
        store.put("web/x", "pw\n")
        script = os.path.abspath(passclip.__file__)
        line = f"'{sys.executable}' '{script}' ls {where}"
        done = subprocess.run(["sh", "-c", line], capture_output=True, text=True)
        assert done.returncode == code
        assert "Traceback" not in done.stderr
        assert ("No space left" in done.stderr) is (code == 1)

    @pytest.mark.parametrize("args", [["web", "-x"], ["-x"]])
    def test_unknown_option_is_wrong_usage(self, store, monkeypatch, capsys, args):
        with pytest.raises(SystemExit) as exc:
            passclip.smart_copy(args)
        assert exc.value.code == 2
        assert "Unknown flag: -x" in capsys.readouterr().err

    @pytest.mark.parametrize("value", [None, 5, "", []])
    def test_store_folder_that_is_none(self, capsys, value):
        passclip.CONFIG_PATH.parent.mkdir(parents=True)
        passclip.CONFIG_PATH.write_text(json.dumps({"pass_dir": value}))
        assert passclip.load_config() == passclip.DEFAULT_CONFIG
        assert "'pass_dir' must be a folder" in capsys.readouterr().err

    def test_damaged_undo_records_are_left_out(self, store, capsys):
        store.put("web/x", "old\n")
        with passclip._undoable("edit", ["web/x"]):
            store.put("web/x", "new\n")
        [(good, meta)] = passclip._list_undo_records()
        item = meta["entries"][0]
        for i, entries in enumerate(
            ([1], [], 5, [item | {"name": 5}], [item | {"name": None}], [{"name": "a"}])
        ):
            (good.parent / f"9{i}").mkdir()
            (good.parent / f"9{i}" / "meta.json").write_text(
                json.dumps(meta | {"entries": entries})
            )
        assert [folder for folder, _ in passclip._list_undo_records()] == [good]
        (good / "meta.json").write_text(json.dumps(meta | {"time": "\x1b[31m"}))
        passclip.cmd_undo(list_records=True)
        assert "\x1b" not in capsys.readouterr().out


def test_otp_secrets_in_unusual_places_are_masked(store, capsys):
    uri = f"otpauth://totp/x?secret={SEED}"
    store.put("a", f"pw\nurl: {uri}\n")
    store.put("b", f"pw\nplain note\notp:{SEED}\n")
    for name in ("a", "b"):
        passclip._print_entry(name, passclip.parse_entry(store.get(name).decode()))
    shown = capsys.readouterr()
    assert SEED not in shown.out + shown.err
    assert "plain note" in shown.out
    assert passclip._mask_field_value("secret", "JBSWY3DPEHPK") == passclip._MASK
    assert passclip._mask_field_value("secret", "my-api-key") == "my-api-key"


def test_commands_in_hints_quote_the_name(store, capsys):
    passclip._otp_code("web/$(id)'x", {"password": "pw"})
    assert "passclip otp --add 'web/$(id)'\"'\"'x'" in capsys.readouterr().err


def test_entry_that_cannot_be_opened(store, capsys):
    store.put("empty", "")
    assert get_entry_raw("empty") == ("", None)
    assert "not found" in get_entry_raw("other")[1]
    failed = (b"", "gpg: public key decryption failed: x\ngpg: decryption failed: No secret key", 2)
    with patch("passclip._run", return_value=failed):
        content, error = get_entry_raw("web/x")
    assert content is None
    assert error == (
        "Cannot open 'web/x': gpg: decryption failed: No secret key\n"
        "To find out why: passclip setup --check"
    )


def test_notes_stay_in_order_and_together():
    data = passclip.parse_entry("pw\none\nurl: u\ntwo\n\nthree")
    assert data == {"password": "pw", "url": "u", "notes": "one\ntwo\nthree\n"}


def test_menu_takes_the_keys_it_shows(terminal, capsys):
    """Reading any other key would do nothing, and one that is missing could not be pressed."""
    data = {"password": "pw", "username": "ann", "otp": SEED}
    asked = []

    def read_key(valid):
        asked.append(valid)
        return next(keys)

    keys = iter("usr\r")
    with (
        patch("passclip.read_key", read_key),
        patch("passclip._is_tty", return_value=True),
        patch("passclip._use_color", return_value=False),
        patch("passclip.copy", return_value=True),
    ):
        passclip._post_copy_menu("web/x", data, initial="password")
    assert asked == ["uos", "pos", "por", "po"]
    menus = [line for line in capsys.readouterr().err.splitlines() if "Enter done" in line]
    for valid, line in zip(asked, menus, strict=True):
        assert [part.strip()[0] for part in line.split("   ")][:-1] == list(valid)


def test_notes_field_beside_note_lines():
    raw = passclip._edit_entry_field("pw\nline one\nline two\n", "notes", "hello")
    assert passclip.parse_entry(raw)["notes"] == "hello\nline one\nline two\n"


def test_space_typed_after_a_name(store, terminal, capsys):
    store.put("web/x", "old\n")
    with (
        patch("passclip.ask", side_effect=[" web/x ", ""]),
        patch("passclip.confirm", return_value=False) as asked,
    ):
        passclip.cmd_add()
    assert asked.call_args.args[0] == "'web/x' already exists. Replace?"
    assert store.names() == ["web/x"]
    assert passclip._ERROR_SEEN is True

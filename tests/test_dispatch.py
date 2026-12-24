"""Command dispatch, and secrets and entry names that must render literally."""

import sys
from unittest.mock import call, patch

import pytest

import passclip
from passclip import (
    _extract_otp_secret,
    build_parser,
    cmd_cat,
    cmd_rm,
    main,
    totp,
)

SEED = "JBSWY3DPEHPK3PXP"


# ---------------------------------------------------------------------------
# Values that look like markup are shown as they are
# ---------------------------------------------------------------------------


class TestSecretDisplayEscaping:
    def test_markup_like_password_displays_literally(self, capsys, store):
        """'p[/]w' looks like the end of a markup tag, and `cat` once crashed on it."""
        store.put("web/test", "p[/]w")
        cmd_cat("web/test")  # must not raise
        assert "p[/]w" in capsys.readouterr().out

    def test_markup_like_username_displays_literally(self, capsys, store):
        content = "pw\nusername: [link=http://evil]x[/link]\n"
        store.put("web/test", content)
        cmd_cat("web/test")
        assert "[link=http://evil]x[/link]" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# rm, and which function each command calls
# ---------------------------------------------------------------------------


class TestCmdDelete:
    def test_backs_up_before_deleting(self, store, terminal):
        store.put("web/test", "pw\n")
        with patch("passclip.confirm", return_value=True):
            cmd_rm(["web/test"])
        assert store.names() == []
        [(record, _)] = passclip._list_undo_records()
        assert (record / "0.gpg").read_bytes() == b"ENC:pw\n"

    def test_force_skips_confirm(self, store):
        store.put("web/test", "pw\n")
        with patch("passclip.confirm") as confirm:
            cmd_rm(["web/test"], force=True)
        confirm.assert_not_called()
        assert store.calls == [["pass", "rm", "-f", "--", "web/test"]]

    def test_declined_confirm_deletes_nothing(self, isolated_environment, terminal):
        with (
            patch("passclip.get_all_entries", return_value=["web/test"]),
            patch("passclip.confirm", return_value=False),
            patch("passclip._create_undo_record") as backup,
            patch("passclip.run_command") as run,
        ):
            cmd_rm(["web/test"])
        backup.assert_not_called()
        run.assert_not_called()


class TestCliDispatchDelegates:
    """main()'s dispatch must call the right cmd_* implementation."""

    CASES = [
        (["cat", "web/x"], "cmd_cat", call("web/x", False, None)),
        (["rm", "web/x", "--force"], "cmd_rm", call(["web/x"], force=True, recursive=False)),
        (["ls", "web"], "cmd_ls", call(["web"])),
        (["find", "web"], "cmd_ls", call(["web"])),
        (["edit", "web/x"], "cmd_edit", call(["web/x"], field=None, editor=False)),
    ]

    @pytest.mark.parametrize("argv,cmd,expected", CASES, ids=[c[1] + "-cli" for c in CASES])
    def test_cli_dispatch_delegates(self, monkeypatch, argv, cmd, expected):
        monkeypatch.setattr(sys, "argv", ["passclip"] + argv)
        with patch(f"passclip.{cmd}") as target:
            main()
        assert target.call_args == expected


# ---------------------------------------------------------------------------
# Settings and command names
# ---------------------------------------------------------------------------


def test_cli_config_empty_value_is_a_read_not_a_write(monkeypatch):
    """`passclip config pass_dir ""` shows the setting. It must not save an empty value."""
    monkeypatch.setattr(sys, "argv", ["passclip", "config", "pass_dir", ""])
    with patch("passclip.cmd_config_set") as setter:
        main()
    setter.assert_not_called()


class TestKnownCommands:
    def test_parser_returns_command_set(self):
        _parser, known = build_parser()
        for name in (
            "cat",
            "add",
            "mv",
            "cp",
            "rm",
            "passwd",
            "undo",
            "edit",
            "ls",
            "find",
            "run",
            "backup",
            "restore",
            "setup",
            "export",
            "config",
            "help",
        ):
            assert name in known
        for removed in ("get", "show", "insert", "delete", "generate", "shell", "export-vault"):
            assert removed not in known

    def test_unknown_first_arg_goes_to_smart_copy(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "gmail"])
        with patch("passclip.smart_copy") as sc:
            main()
        sc.assert_called_once_with(["gmail"])


# ---------------------------------------------------------------------------
# One-time codes
# ---------------------------------------------------------------------------


class TestOtpHelpers:
    def test_extracts_from_any_alias_key(self):
        for key in ("otp", "totp", "secret", "otpauth"):
            assert _extract_otp_secret({key: SEED}) == SEED

    def test_extracts_otpauth_uri_from_any_value(self):
        uri = f"otpauth://totp/x?secret={SEED}"
        assert _extract_otp_secret({"custom": uri}) == uri

    def test_none_when_absent(self):
        assert _extract_otp_secret({"password": "pw"}) is None

    def test_totp_handles_both_forms(self):
        assert totp(SEED)[0].isdigit()
        assert totp(f"otpauth://totp/x?secret={SEED}")[0].isdigit()

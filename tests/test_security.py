"""Secrets must not end up in readline history, on the screen or in an open folder."""

from unittest.mock import patch

from passclip import (
    cmd_add,
    cmd_otp_add,
    cmd_passwd,
    save_config,
)

SEED = "JBSWY3DPEHPK3PXP"


# ---------------------------------------------------------------------------
# OTP secrets must never reach readline history
# ---------------------------------------------------------------------------


class TestOtpPromptsHidden:
    """OTP-secret prompts must use secret=True (getpass bypasses readline)."""

    def test_insert_otp_prompt_is_hidden(self, terminal):
        answers = ["", "Str0ngPass!x", ""]  # username, password, otp
        with (
            patch("passclip.ask", side_effect=answers) as ask_mock,
            patch("passclip.read_key", side_effect=["o", "\r"]),
            patch("passclip.get_all_entries", return_value=[]),
            patch("passclip._insert_entry", return_value=(True, "")),
        ):
            cmd_add("web/test")
        otp_calls = [c for c in ask_mock.call_args_list if "OTP secret" in str(c.args[0])]
        assert otp_calls, "expected an OTP secret prompt"
        assert otp_calls[0].kwargs.get("secret") is True

    def test_otp_add_manual_prompt_is_hidden(self, isolated_environment, terminal):
        gpg = isolated_environment / ".password-store" / "web" / "test.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"cipher")
        with (
            patch("passclip.get_all_entries", return_value=["web/test"]),
            patch("passclip.ask", side_effect=[SEED]) as ask_mock,
            patch("passclip.get_entry_raw", return_value=("pw", None)),
            patch("passclip._read_clipboard", return_value=None),
            patch("passclip._insert_entry", return_value=(True, "")),
            patch("passclip.copy"),
        ):
            cmd_otp_add("web/test")
        otp_calls = [c for c in ask_mock.call_args_list if "OTP secret" in str(c.args[0])]
        assert otp_calls, "expected the manual OTP secret prompt"
        assert otp_calls[0].kwargs.get("secret") is True

    def test_metadata_prompts_suppress_history(self, terminal):
        """username/url/notes prompts run with readline auto-history off."""
        with (
            patch("getpass.getpass", side_effect=["Str0ngPass!x"]),
            patch("builtins.input", side_effect=["alice", "https://example.invalid", "note"]),
            patch("passclip.read_key", side_effect=["u", "n", "\r"]),
            patch("passclip.get_all_entries", return_value=[]),
            patch("passclip._insert_entry", return_value=(True, "")),
            patch("readline.set_auto_history") as sah,
        ):
            cmd_add("web/test")
        called_with = [c.args[0] for c in sah.call_args_list]
        assert False in called_with and True in called_with


# ---------------------------------------------------------------------------
# A generated password is copied, not printed
# ---------------------------------------------------------------------------


class TestGeneratedPassword:
    def test_generate_copies_and_does_not_print_password(self, isolated_environment, capsys):
        gpg = isolated_environment / ".password-store" / "web" / "test.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"cipher")
        with (
            patch("passclip.get_all_entries", return_value=["web/test"]),
            patch("passclip.run_command", return_value=("", "", 0)),
            patch("passclip.get_entry_raw", return_value=("Sup3rSecretPw!", None)),
            patch("passclip.copy", return_value=True) as cp,
        ):
            cmd_passwd(["web/test"], generate=True, length=20, no_symbols=False)
        captured = capsys.readouterr()
        assert "Sup3rSecretPw!" not in captured.out
        assert "Sup3rSecretPw!" not in captured.err
        cp.assert_called_once_with("Sup3rSecretPw!", label="web/test: password")


# ---------------------------------------------------------------------------
# Only the user can open the config folder
# ---------------------------------------------------------------------------


class TestDirPermissions:
    def test_config_dir_is_0700(self, tmp_path):
        cfg = tmp_path / "confdir" / "config.json"
        with patch("passclip.CONFIG_PATH", cfg):
            save_config({"clip_timeout": 45})
        assert (cfg.parent.stat().st_mode & 0o777) == 0o700


# ---------------------------------------------------------------------------
# Of an OTP secret found on the clipboard, only the beginning is shown
# ---------------------------------------------------------------------------


def test_clipboard_otp_preview_redacted(isolated_environment, capsys, terminal):
    gpg = isolated_environment / ".password-store" / "web" / "test.gpg"
    gpg.parent.mkdir(parents=True, exist_ok=True)
    gpg.write_bytes(b"cipher")
    seed = SEED + SEED  # 32-char base32 secret
    with (
        patch("passclip.get_all_entries", return_value=["web/test"]),
        patch("passclip.get_entry_raw", return_value=("pw", None)),
        patch("passclip._read_clipboard", return_value=seed),
        patch("passclip.confirm", return_value=True),
        patch("passclip._insert_entry", return_value=(True, "")),
        patch("passclip.copy"),
    ):
        cmd_otp_add("web/test")
    captured = capsys.readouterr()
    assert seed not in captured.out
    assert seed not in captured.err
    assert f"{seed[:4]}..." in captured.err

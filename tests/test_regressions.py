"""Bugs that were fixed once and must not come back."""

import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

import passclip
from passclip import (
    _config_value_error,
    _extract_otp_secret,
    _is_otp_field_line,
    _validate_otp_secret,
    cmd_cat,
    cmd_config_set,
    cmd_import,
    cmd_otp,
    cmd_passwd,
    cmd_rm,
    copy,
    main,
    parse_entry,
    run_command,
)

ENTRIES = ["web/aws", "web/github", "web/gmail"]


# ---------------------------------------------------------------------------
# `pass` gets the configured store
# ---------------------------------------------------------------------------


class TestPassDirReachesChild:
    def test_password_store_dir_is_exported(self):
        with (
            patch.dict("passclip.CONFIG", {"pass_dir": "/tmp/storeB"}),
            patch("passclip.subprocess.run") as run,
        ):
            run.return_value = MagicMock(stdout="", stderr="", returncode=0)
            run_command(["pass", "show", "web/gmail"])
        assert run.call_args.kwargs["env"]["PASSWORD_STORE_DIR"] == "/tmp/storeB"

    def test_interactive_child_gets_it_too(self):
        with (
            patch.dict("passclip.CONFIG", {"pass_dir": "/tmp/storeB"}),
            patch("passclip.subprocess.run") as run,
        ):
            run.return_value = MagicMock(returncode=0)
            run_command(["pass", "edit", "web/gmail"], interactive=True)
        assert run.call_args.kwargs["env"]["PASSWORD_STORE_DIR"] == "/tmp/storeB"


# ---------------------------------------------------------------------------
# A new password for an entry must not remove its other fields
# ---------------------------------------------------------------------------


class TestGenerateRotation:
    def test_existing_entry_uses_in_place_flag(self, isolated_environment):
        gpg = isolated_environment / ".password-store" / "web" / "gmail.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"cipher")
        with (
            patch("passclip.get_all_entries", return_value=["web/gmail"]),
            patch("passclip.run_command", return_value=("", "", 0)) as run,
            patch("passclip.get_entry_raw", return_value=("newpw\n", None)),
            patch("passclip.copy", return_value=True),
        ):
            cmd_passwd(["web/gmail"], generate=True, length=20)
        assert run.call_args.args[0][:3] == ["pass", "generate", "-i"]


# ---------------------------------------------------------------------------
# Errors go to stderr, and a failure gives a non-zero exit code
# ---------------------------------------------------------------------------


class TestScriptingContract:
    def test_field_error_never_lands_on_stdout(self, capsys):
        with patch("passclip.get_entry_raw", return_value=(None, "Entry not found.")):
            cmd_cat("nope/nope", field="password")
        captured = capsys.readouterr()
        assert captured.out == "", "scripts read stdout, so it must stay empty"
        assert "not found" in captured.err

    def test_main_exits_non_zero_after_an_error(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "cat", "nope/nope"])
        with (
            patch("passclip.load_config", return_value=dict(passclip.DEFAULT_CONFIG)),
            patch("passclip.get_entry_raw", return_value=(None, "Entry not found.")),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1

    def test_main_exits_zero_on_success(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "cat", "web/gmail"])
        with (
            patch("passclip.load_config", return_value=dict(passclip.DEFAULT_CONFIG)),
            patch("passclip.get_all_entries", return_value=["web/gmail"]),
            patch("passclip.get_entry_raw", return_value=("pw\n", None)),
        ):
            main()  # must not raise SystemExit

    def test_error_flag_does_not_leak_between_invocations(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "cat", "nope/nope"])
        with (
            patch("passclip.load_config", return_value=dict(passclip.DEFAULT_CONFIG)),
            patch("passclip.get_entry_raw", return_value=(None, "Entry not found.")),
            pytest.raises(SystemExit),
        ):
            main()
        monkeypatch.setattr(sys, "argv", ["passclip", "cat", "web/gmail"])
        with (
            patch("passclip.load_config", return_value=dict(passclip.DEFAULT_CONFIG)),
            patch("passclip.get_all_entries", return_value=["web/gmail"]),
            patch("passclip.get_entry_raw", return_value=("pw\n", None)),
        ):
            main()


# ---------------------------------------------------------------------------
# Deleting a folder, and the undo copies made before it
# ---------------------------------------------------------------------------


class TestDeleteScope:
    def test_folder_delete_names_every_entry_at_stake(self, capsys, terminal):
        with (
            patch("passclip.get_all_entries", return_value=ENTRIES),
            patch("passclip.confirm", return_value=False) as ask,
            patch("passclip.run_command") as run,
        ):
            cmd_rm(["web/"], recursive=True)
        captured = capsys.readouterr()
        assert captured.out == ""
        for entry in ENTRIES:
            assert entry in captured.err, "the prompt must list what is about to be destroyed"
        assert "3" in ask.call_args.args[0]
        assert not run.called

    def test_unknown_name_is_refused(self):
        with (
            patch("passclip.get_all_entries", return_value=ENTRIES),
            patch("passclip.confirm", return_value=True),
            patch("passclip.run_command") as run,
        ):
            cmd_rm(["typo"], force=True)
        assert not run.called, "an unmatched name must never reach `pass rm`"

    def test_folder_delete_removes_only_what_it_lists(self, store):
        """`pass rm -r web` deletes the entry 'web' and leaves the folder alone."""
        for name in ("web", "web/a", "web/b/c", "website/d"):
            store.put(name, name)
        (store.root / "web" / ".gpg-id").write_text("KEY\n")
        cmd_rm(["web/"], force=True, recursive=True)
        assert store.names() == ["web", "website/d"]
        assert (store.root / "web" / ".gpg-id").exists()
        [(record, meta)] = passclip._list_undo_records()
        assert [item["name"] for item in meta["entries"]] == ["web/a", "web/b/c"]
        assert (record / "1.gpg").read_bytes() == b"ENC:web/b/c"

    def test_failed_backup_aborts_the_delete(self, store, capsys):
        store.put("web/gmail", "pw\n")
        with (
            patch("passclip._write_private", side_effect=OSError("disk full")),
            pytest.raises(SystemExit) as exc,
        ):
            cmd_rm(["web/gmail"], force=True)
        assert exc.value.code == 1
        assert store.names() == ["web/gmail"]
        assert "Nothing was changed" in capsys.readouterr().err
        assert list(passclip._undo_dir().iterdir()) == []


# ---------------------------------------------------------------------------
# A CSV import must not replace entries without a question
# ---------------------------------------------------------------------------


def _csv(tmp_path, body):
    passclip._store_dir().mkdir(exist_ok=True)
    path = tmp_path / "import.csv"
    path.write_text("name,folder,username,password,url,notes\n" + body)
    return str(path)


class TestCsvImportCollisions:
    COLLIDING = "My Site,web,a,pw1,,\nmy site,web,b,pw2,,\nMY SITE,web,c,pw3,,\n"

    def test_rows_colliding_with_each_other_are_renamed(self, tmp_path):
        written = {}
        with (
            patch(
                "passclip._insert_entry",
                side_effect=lambda e, c: (written.__setitem__(e, c), (True, ""))[1],
            ),
            patch("passclip.get_all_entries", return_value=[]),
        ):
            cmd_import(_csv(tmp_path, self.COLLIDING))
        assert sorted(written) == ["web/my_site", "web/my_site-2", "web/my_site-3"]
        assert [c.splitlines()[0] for c in written.values()] == ["pw1", "pw2", "pw3"]

    def test_second_import_replaces_the_renamed_entries(self, store, tmp_path, terminal):
        path = _csv(tmp_path, self.COLLIDING)
        cmd_import(path)
        with patch("passclip.confirm", return_value=True) as ask:
            cmd_import(_csv(tmp_path, self.COLLIDING.replace("pw2", "new")))
        ask.assert_called_once()
        assert sorted(store.names()) == ["web/my_site", "web/my_site-2", "web/my_site-3"]
        assert store.get("web/my_site-2").startswith(b"new\n")

    @pytest.mark.parametrize("dry_run", [True, False])
    def test_a_new_name_does_not_hit_an_entry_that_is_not_from_the_file(
        self, store, tmp_path, capsys, dry_run
    ):
        store.put("web/my_site-2", "other\nusername: someone\n")
        path = _csv(tmp_path, self.COLLIDING)
        cmd_import(path, dry_run=dry_run, force=True)
        if dry_run:
            names = ["web/my_site", "web/my_site-3", "web/my_site-4"]
            assert capsys.readouterr().out == "".join(f"  -> {name}\n" for name in names)
            return
        cmd_import(_csv(tmp_path, self.COLLIDING.replace("pw2", "new")), force=True)
        assert store.get("web/my_site-2") == b"other\nusername: someone\n"
        got = [store.get(f"web/my_site{end}").split(b"\n")[0] for end in ("", "-3", "-4")]
        assert got == [b"pw1", b"new", b"pw3"]
        assert len(store.names()) == 4

    @pytest.mark.parametrize(
        "inside,row,same",
        [
            ("old\nusername: b\nurl: x\n", "b,pw2,x", True),
            ("pw2\nusername: other\nurl: x\n", "b,pw2,x", False),
            ("old\nusername: b\nurl: other\n", "b,pw2,x", False),
            ("old\nusername: b\nemail: me\n", "b,pw2,", False),
            ("pw2\nmy note\n", ",pw2,", False),
            ("pw2\n", ",pw2,", True),
            ("old\n", ",pw2,", False),
        ],
    )
    def test_what_counts_as_the_same_account(self, store, tmp_path, inside, row, same):
        store.put("web/a-2", inside)
        cmd_import(_csv(tmp_path, f"A,web,x,pw1,,\nA,web,{row},\n"), force=True)
        assert ("web/a-3" in store.names()) is not same
        assert store.get("web/a-2" if same else "web/a-3").startswith(b"pw2\n")

    @pytest.mark.parametrize("dry_run", [True, False])
    def test_an_entry_that_does_not_open_is_not_replaced(self, store, tmp_path, capsys, dry_run):
        store.put("web/a-2", "old\nusername: b\n")
        store.entry_keys["web/a-2"] = "FOREIGN"
        cmd_import(_csv(tmp_path, "A,web,x,pw1,,\nA,web,b,pw2,,\n"), dry_run=dry_run, force=True)
        assert store.get("web/a-2") == b"old\nusername: b\n"
        assert store.names() == (["web/a-2"] if dry_run else ["web/a", "web/a-2"])
        assert "'web/a-2' may be an earlier copy. Cannot open" in capsys.readouterr().err
        assert passclip._ERROR_SEEN

    def test_only_a_code_is_not_the_same_as_another_code(self, store, tmp_path):
        store.put("a-2", "\notp: GEZDGNBVGY3TQOJQ\n")
        text = "name,password,totp\na,,JBSWY3DPEHPK3PXP\na,,KRSXG5CTMVRXEZLU\n"
        (tmp_path / "c.csv").write_text(text)
        for _ in range(2):
            cmd_import(str(tmp_path / "c.csv"), force=True)
        assert store.get("a-2") == b"\notp: GEZDGNBVGY3TQOJQ\n"
        assert store.names() == ["a", "a-2", "a-3"]

    def test_a_new_name_passes_over_links_and_is_not_too_long(self, store, tmp_path):
        store.put("target", "keep\n")
        (store.root / "a-2.gpg").symlink_to("target.gpg")
        long = "x" * 200
        (tmp_path / "c.csv").write_text(f"name,password\na,1\na,2\n{long},3\n{long},4\n")
        cmd_import(str(tmp_path / "c.csv"))
        assert store.get("target") == b"keep\n"
        assert store.get("a-3") == b"2\n"
        assert store.get(f"{'x' * 198}-2") == b"4\n"
        assert not passclip._ERROR_SEEN

    def test_overwriting_the_live_store_requires_confirmation(self, tmp_path, terminal):
        with (
            patch("passclip._insert_entry") as ins,
            patch("passclip.get_all_entries", return_value=["web/gmail"]),
            patch("passclip.confirm", return_value=False) as ask,
        ):
            cmd_import(_csv(tmp_path, "Gmail,web,a,pw1,,\n"))
        assert ask.called
        assert not ins.called, "declining must write nothing at all"

    def test_force_skips_the_confirmation(self, isolated_environment, tmp_path):
        gpg = isolated_environment / ".password-store" / "web" / "gmail.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"old-gmail")
        with (
            patch("passclip._insert_entry", return_value=(True, "")) as ins,
            patch("passclip.get_all_entries", return_value=["web/gmail"]),
            patch("passclip.confirm") as ask,
        ):
            cmd_import(_csv(tmp_path, "Gmail,web,a,pw1,,\n"), force=True)
        assert not ask.called
        assert ins.called

    def test_dry_run_never_prompts_and_never_writes(self, tmp_path):
        with (
            patch("passclip._insert_entry") as ins,
            patch("passclip.get_all_entries", return_value=["web/gmail"]),
            patch("passclip.confirm") as ask,
        ):
            cmd_import(_csv(tmp_path, "Gmail,web,a,pw1,,\n"), dry_run=True)
        assert not ask.called
        assert not ins.called

    def test_directory_path_does_not_raise(self, tmp_path, capsys):
        passclip._store_dir().mkdir()
        with pytest.raises(SystemExit):
            cmd_import(str(tmp_path))
        assert "cannot read the file" in capsys.readouterr().err.lower()


# ---------------------------------------------------------------------------
# One-time codes
# ---------------------------------------------------------------------------


class TestOtpHandling:
    @pytest.mark.parametrize("own,kept", [("JBSWY3DPEHPK3PXP", False), ("abcdefghijklmnop", True)])
    def test_otp_add_keeps_a_secret_that_is_for_something_else(self, store, terminal, own, kept):
        store.put("a", f"pw\nsecret: {own}\notp: JBSWY3DPEHPK3PXP\n")
        with (
            patch("passclip._read_clipboard", return_value=None),
            patch("passclip.confirm", return_value=True),
            patch("passclip.ask", return_value="GEZDGNBVGY3TQOJQ"),
            patch("passclip.copy", return_value=True),
        ):
            passclip.cmd_otp_add(["a"])
        left = f"secret: {own}\n" if kept else ""
        assert store.get("a").decode() == f"pw\n{left}otp: GEZDGNBVGY3TQOJQ\n"

    def test_otp_add_replaces_only_the_secret_in_use(self, store, terminal):
        store.put("a", "pw\nsecret: abcdefghijklmnop\nsecret: JBSWY3DPEHPK3PXP\n")
        with (
            patch("passclip._read_clipboard", return_value=None),
            patch("passclip.confirm", return_value=True),
            patch("passclip.ask", return_value="GEZDGNBVGY3TQOJQ"),
            patch("passclip.copy", return_value=True),
        ):
            passclip.cmd_otp_add(["a"])
        assert store.get("a") == b"pw\nsecret: abcdefghijklmnop\notp: GEZDGNBVGY3TQOJQ\n"

    def test_unrelated_secret_field_is_not_an_otp_line(self):
        assert not _is_otp_field_line("secret: my-api-key-not-an-otp")

    def test_otp_aliases_are_otp_lines(self):
        assert _is_otp_field_line("otp: JBSWY3DPEHPK3PXP")
        assert _is_otp_field_line("totp: JBSWY3DPEHPK3PXP")
        assert _is_otp_field_line("secret: JBSWY3DPEHPK3PXP")

    def test_unpadded_base32_seed_is_accepted(self):
        """26 characters is not a multiple of 8. The missing padding is added."""
        assert _validate_otp_secret("JBSWY3DPEHPK3PXPJBSWY3DPEH") is None

    def test_hotp_uri_is_rejected_with_a_message(self, capsys):
        uri = "otpauth://hotp/A:b?secret=JBSWY3DPEHPK3PXP&counter=1"
        assert _validate_otp_secret(uri) is not None
        with (
            patch("passclip.get_all_entries", return_value=["web/x"]),
            patch("passclip.get_entry_raw", return_value=(f"pw\notp: {uri}\n", None)),
        ):
            cmd_otp("web/x")
        err = capsys.readouterr().err.lower()
        assert "otp secret" in err
        assert "hotp" in err, "the message must name the cause"
        assert "attribute" not in err

    def test_garbage_secret_errors_instead_of_raising(self, capsys):
        with (
            patch("passclip.get_all_entries", return_value=["web/x"]),
            patch("passclip.get_entry_raw", return_value=("pw\notp: NOT-VALID-BASE32!!\n", None)),
        ):
            cmd_otp("web/x")
        assert "otp secret" in capsys.readouterr().err.lower()

    def test_uri_in_a_notes_blob_is_extracted_line_by_line(self):
        data = parse_entry(
            "pw\notpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&issuer=Acme\nbackup code 12345\n"
        )
        secret = _extract_otp_secret(data)
        assert secret == "otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&issuer=Acme"
        assert "backup code" not in secret


# ---------------------------------------------------------------------------
# What is said about the clipboard must be true
# ---------------------------------------------------------------------------


class TestClipboardPromise:
    def test_no_auto_clear_claim_when_the_clearer_cannot_start(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "platform", "linux")
        with (
            patch("passclip.shutil.which", return_value="/usr/bin/xclip"),
            patch("passclip.subprocess.run"),
            patch("passclip.subprocess.Popen", side_effect=OSError("fork failed")),
        ):
            assert copy("s3cret", 45) is True
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Auto-clearing" not in captured.err
        assert "manually" in captured.err

    def test_native_copy_does_not_capture_output(self, monkeypatch):
        """xclip/wl-copy keep the pipes open while they own the selection."""
        monkeypatch.setattr(sys, "platform", "linux")
        with (
            patch("passclip.shutil.which", return_value="/usr/bin/xclip"),
            patch("passclip.subprocess.run") as run,
            patch("passclip._spawn_clipboard_clear"),
        ):
            copy("s3cret", 45)
        kwargs = run.call_args.kwargs
        assert not kwargs.get("capture_output")
        assert kwargs["stdout"] is subprocess.DEVNULL
        assert kwargs["stderr"] is subprocess.DEVNULL
        assert kwargs["timeout"] == 5

    def test_native_copy_sends_utf8_bytes(self, monkeypatch):
        """The clearer compares utf-8 bytes; text=True would use the locale."""
        monkeypatch.setattr(sys, "platform", "linux")
        with (
            patch("passclip.shutil.which", return_value="/usr/bin/xclip"),
            patch("passclip.subprocess.run") as run,
            patch("passclip._spawn_clipboard_clear"),
        ):
            copy("pässwörd", 45)
        assert run.call_args.kwargs["input"] == "pässwörd".encode()


# ---------------------------------------------------------------------------
# `config` refuses the values that are refused in the config file
# ---------------------------------------------------------------------------


class TestValidationSymmetry:
    @pytest.mark.parametrize("value", ["-5", "0"])
    def test_config_set_refuses_out_of_range_clip_timeout(self, value):
        with patch("passclip.save_config") as save:
            cmd_config_set("clip_timeout", value)
        assert not save.called
        assert passclip.CONFIG["clip_timeout"] >= 1

    def test_config_set_refuses_short_password_length(self):
        with patch("passclip.save_config") as save:
            cmd_config_set("default_password_length", "4")
        assert not save.called

    def test_config_bounds_accept_legal_values(self):
        assert _config_value_error("clip_timeout", 45) is None
        assert _config_value_error("default_password_length", 20) is None
        assert _config_value_error("pass_dir", "/anywhere") is None


# ---------------------------------------------------------------------------
# A generated password that looks like markup
# ---------------------------------------------------------------------------


class TestMarkupInGeneratedPassword:
    def test_insert_survives_a_closing_tag_lookalike(self, capsys, terminal):
        password = "53WnH?>$BI#n)[/ZIym]"  # credactor:ignore - fixture
        with (
            patch("passclip.get_all_entries", return_value=[]),
            patch("passclip.generate_password", return_value=password),
            patch("passclip.ask", side_effect=["", ""]),
            patch("passclip.read_key", return_value="\r"),
            patch("passclip._insert_entry", return_value=(True, "")) as ins,
            patch("passclip.copy", return_value=True) as cp,
        ):
            passclip.cmd_add("web/new")
        assert ins.called, "the entry must still be saved"
        cp.assert_called_once_with(password, label="web/new: password")
        captured = capsys.readouterr()
        assert captured.out == ""
        assert password not in captured.err


# ---------------------------------------------------------------------------
# What is a field and what is a note
# ---------------------------------------------------------------------------


class TestFieldMapping:
    def test_prose_with_a_colon_stays_a_note(self):
        data = parse_entry("pw\nusername: bob\nBackup codes: ask ops\nsecond line\n")
        assert data["username"] == "bob"
        assert "backup codes" not in data
        assert data["notes"] == "Backup codes: ask ops\nsecond line\n"

    def test_ordinary_fields_still_parse(self):
        data = parse_entry("pw\nusername: bob\nurl: example.com\napi-key: abc\n")
        assert data["username"] == "bob"
        assert data["url"] == "example.com"
        assert data["api-key"] == "abc"


# ---------------------------------------------------------------------------
# Options of `passwd`
# ---------------------------------------------------------------------------


class TestGenerateCliFlags:
    def test_short_no_symbols_flag_is_honoured(self, monkeypatch):
        monkeypatch.setattr(
            sys, "argv", ["passclip", "passwd", "web/gmail", "--length", "24", "-n"]
        )
        with patch("passclip.cmd_passwd") as pw:
            main()
        pw.assert_called_once_with(["web/gmail"], generate=False, length=24, no_symbols=True)

    def test_unknown_flag_is_rejected_not_dropped(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "web/gmail", "-z"])
        with patch("passclip.cmd_passwd") as pw, pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        assert not pw.called
        assert capsys.readouterr().err


# ---------------------------------------------------------------------------
# Output that is not UTF-8
# ---------------------------------------------------------------------------


class TestOutputThatIsNotUtf8:
    def test_non_utf8_output_is_an_error_not_a_traceback(self):
        done = MagicMock(stdout=b"\xff", stderr=b"", returncode=0)
        with patch("passclip.subprocess.run", return_value=done):
            out, err, rc = run_command(["pass", "show", "web/legacy"])
        assert (out, rc) == ("", 1)
        assert "utf-8" in err.lower()


# ---------------------------------------------------------------------------
# A failed write must not exit with 0
# ---------------------------------------------------------------------------


class TestWritePathExitStatus:
    def test_generate_gpg_failure_is_not_a_success(self, isolated_environment, capsys):
        gpg = isolated_environment / ".password-store" / "web" / "gmail.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"cipher")
        with (
            patch("passclip.get_all_entries", return_value=["web/gmail"]),
            patch(
                "passclip.run_command",
                return_value=("", "gpg: encryption failed: Unusable public key", 1),
            ),
        ):
            cmd_passwd(["web/gmail"], generate=True, length=20)
        assert "encryption failed" in capsys.readouterr().err.lower()
        assert passclip._ERROR_SEEN, "main() must turn this into a non-zero exit"
        assert passclip._list_undo_records() == []

    def test_csv_rows_that_fail_to_write_are_not_a_success(self, tmp_path, capsys):
        with (
            patch("passclip._insert_entry", return_value=(False, "gpg: no secret key")),
            patch("passclip.get_all_entries", return_value=[]),
        ):
            cmd_import(_csv(tmp_path, "X,web,u,pw,,\n"))
        out, err = capsys.readouterr()
        assert out == ""
        assert "1 entry could not be imported" in err
        assert passclip._ERROR_SEEN


class TestUndoAcrossStores:
    def test_only_the_records_of_this_store(self, store, tmp_path, monkeypatch, capsys):
        store.put("bank", "private\n")
        passclip.cmd_rm(["bank"], force=True)
        team = tmp_path / "team"
        team.mkdir()
        monkeypatch.setitem(passclip.CONFIG, "pass_dir", str(team))
        passclip.cmd_undo(yes=True)
        assert "Nothing to undo" in capsys.readouterr().err
        assert not list(team.iterdir())
        monkeypatch.setitem(passclip.CONFIG, "pass_dir", str(store.root))
        passclip.cmd_undo(yes=True)
        assert store.get("bank") == b"private\n"

    def test_entry_larger_than_the_limit_comes_back(self, store, monkeypatch):
        monkeypatch.setattr(passclip, "MAX_ENTRY_BYTES", 5)
        store.put("scan", "more than five\n")
        passclip.cmd_rm(["scan"], force=True)
        assert store.get("scan") is None
        passclip.cmd_undo(yes=True)
        assert store.get("scan") == b"more than five\n"

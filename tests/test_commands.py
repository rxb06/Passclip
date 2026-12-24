"""The commands: what they ask, change and print, and how they are called."""

import argparse
import io
import os
import pty
import select
import shlex
import subprocess
import sys
import termios
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import passclip
from passclip import (
    build_parser,
    cmd_add,
    cmd_cat,
    cmd_config_set,
    cmd_edit,
    cmd_import,
    cmd_otp,
    cmd_otp_add,
    cmd_passwd,
    cmd_rm,
    main,
)


def _write_csv(tmp_path, name, content):
    passclip._store_dir().mkdir(exist_ok=True)
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return str(path)


def piped(data: bytes) -> io.TextIOWrapper:
    return io.TextIOWrapper(io.BytesIO(data))


class TestCmdImport:
    """From the file to the entries in the store."""

    BITWARDEN_CSV = (
        "folder,favorite,type,name,notes,fields,login_uri,login_username,"
        "login_password,login_totp\n"
        "email,,login,Gmail,work account,,https://mail.example.com,alice@example.com,"
        "hunter2,JBSWY3DPEHPK3PXP\n"
    )

    def test_bitwarden_and_insert(self, tmp_path, capsys):
        path = _write_csv(tmp_path, "export.csv", self.BITWARDEN_CSV)
        with (
            patch("passclip._insert_entry", return_value=(True, "")) as ins,
            patch("passclip.get_all_entries", return_value=[]),
        ):
            cmd_import(path)
        assert ins.call_count == 1
        entry_path, content = ins.call_args[0]
        assert entry_path == "email/gmail"
        assert content.startswith("hunter2\n")
        assert "username: alice@example.com" in content
        assert "otp: JBSWY3DPEHPK3PXP" in content
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Imported 1 entry." in captured.err

    def test_short_row_does_not_crash(self, tmp_path, capsys):
        """Rows with fewer cells than the header (Excel re-saves) must not abort the import."""
        csv_content = (
            "name,folder,username,password,url,notes\n"
            "Broken,misc\n"  # missing 4 trailing fields -> DictReader fills None
            "Good,misc,bob,secret123,,\n"
        )
        path = _write_csv(tmp_path, "generic.csv", csv_content)
        with (
            patch("passclip._insert_entry", return_value=(True, "")) as ins,
            patch("passclip.get_all_entries", return_value=[]),
        ):
            cmd_import(path)
        # The broken row is skipped (no password); the good row still imports.
        assert ins.call_count == 1
        assert ins.call_args[0][0] == "misc/good"
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Imported 1 entry." in captured.err

    def test_dry_run_marks_existing_entries(self, tmp_path, capsys):
        """--dry-run must flag entries that already exist in the store."""
        path = _write_csv(tmp_path, "export.csv", self.BITWARDEN_CSV)
        with (
            patch("passclip._insert_entry", return_value=(True, "")) as ins,
            patch("passclip.get_all_entries", return_value=["email/gmail"]),
        ):
            cmd_import(path, dry_run=True)
        ins.assert_not_called()  # dry run never writes
        assert capsys.readouterr().out == "  -> email/gmail (exists)\n"

    def test_dry_run_new_entry_not_marked(self, tmp_path, capsys):
        path = _write_csv(tmp_path, "export.csv", self.BITWARDEN_CSV)
        with (
            patch("passclip._insert_entry", return_value=(True, "")),
            patch("passclip.get_all_entries", return_value=["other/entry"]),
        ):
            cmd_import(path, dry_run=True)
        assert capsys.readouterr().out == "  -> email/gmail\n"


OTP = "JBSWY3DPEHPK3PXP"
OTP_URI = f"otpauth://totp/x?secret={OTP}"
EXPORTS = {
    # The first lines are those the products write.
    "1password": (
        "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n"
        f'Shop,https://shop.test,al,pw,{OTP_URI},false,false,work,"one\ntwo"\n',
        "shop",
        f"pw\nusername: al\nurl: https://shop.test\notp: {OTP_URI}\none\ntwo\n",
        "Favorite, Archived, Tags",
    ),
    "proton": (
        "type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault\n"
        "login,Shop,https://shop.test,"
        f'"[{{""mode"":0}}]",me@x.test,al,pw,hi,{OTP_URI},1,2,Personal\n',
        "personal/shop",
        f"pw\nusername: al\nemail: me@x.test\nurl: https://shop.test\notp: {OTP_URI}\nhi\n",
        "type, autofillUrls, createTime, modifyTime",
    ),
    "bitwarden": (
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,"
        "login_password,login_totp\n"
        f"web,,login,Shop,hi,PIN: 1234,0,https://shop.test,al,pw,{OTP}\n",
        "web/shop",
        f"pw\nusername: al\nurl: https://shop.test\notp: {OTP}\nhi\n",
        "type, fields, reprompt",
    ),
    "bitwarden-organisation": (
        "collections,type,name,notes,fields,reprompt,login_uri,login_username,"
        "login_password,login_totp\n"
        "team,login,Shop,,,0,,al,pw,\n",
        "team/shop",
        "pw\nusername: al\n",
        "type, reprompt",
    ),
    "lastpass": (
        "url,username,password,totp,extra,name,grouping,fav\n"
        f"https://shop.test,al,pw,{OTP},hi,Shop,web,0\n",
        "web/shop",
        f"pw\nusername: al\nurl: https://shop.test\notp: {OTP}\nhi\n",
        "fav",
    ),
    "browser": (
        "name,url,username,password\n,https://shop.test/login,al,pw\n",
        "shop.test",
        "pw\nusername: al\nurl: https://shop.test/login\n",
        None,
    ),
}


class TestImportedFields:
    @pytest.mark.parametrize("product", EXPORTS)
    def test_every_field_arrives_and_the_rest_is_named(self, store, tmp_path, capsys, product):
        text, name, content, left_out = EXPORTS[product]
        cmd_import(_write_csv(tmp_path, "x.csv", "\ufeff" + text.replace("\n", "\r\n")))
        assert store.get(name).decode().replace("\r", "") == content
        err = capsys.readouterr().err
        if left_out:
            assert f"Columns that were not imported: {left_out}\n" in err
        else:
            assert "not imported" not in err
        assert "x.csv is not encrypted" in err

    @pytest.mark.parametrize(
        "line",
        ["otp: 123", f"TOTP: {OTP}", OTP_URI, f"otp: x\u2028{OTP_URI}", "username: eve", "pin: 2"],
    )
    def test_a_note_does_not_become_a_field(self, store, tmp_path, line):
        text = f'name,username,password,notes\na,al,pw,"pin: 1\n{line}"\n'
        cmd_import(_write_csv(tmp_path, "x.csv", text))
        content = store.get("a").decode()
        assert content == f"pw\nusername: al\npin: 1\n- {line}\n"
        assert not passclip._extract_otp_secret(passclip.parse_entry(content))
        assert passclip.parse_entry(content)["username"] == "al"

    @pytest.mark.parametrize("column", ["username", "password", "url", "totp"])
    @pytest.mark.parametrize("end", ["\n", "\r"])
    def test_a_line_break_does_not_add_a_field(self, store, tmp_path, capsys, column, end):
        row = {"name": "a", "username": "u", "password": "pw", "url": "x", "totp": OTP}
        row[column] = f'"x{end}email: eve"'
        text = f"{','.join(row)}\n{','.join(row.values())}\nb,u,pw,x,{OTP}\n"
        cmd_import(_write_csv(tmp_path, "x.csv", text))
        assert store.names() == ["b"]
        err = capsys.readouterr().err
        assert "fail a: its" in err and "has a line break" in err
        assert "1 entry could not be imported" in err
        assert passclip._ERROR_SEEN

    def test_spaces_around_a_password_stay(self, store, tmp_path):
        cmd_import(_write_csv(tmp_path, "x.csv", "name,password\na, pw \n"))
        assert store.get("a") == b" pw \n"

    def test_row_without_a_name_and_with_a_long_note(self, store, tmp_path):
        note = "x" * 200_000
        cmd_import(_write_csv(tmp_path, "x.csv", f"name,password,note\n,pw,{note}\n"))
        assert store.get("entry_1").decode() == f"pw\n{note}\n"

    def test_rows_without_a_password_are_named(self, store, tmp_path, capsys):
        text = "url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,x,Router,,0\n"
        path = _write_csv(tmp_path, "x.csv", text + ",,,,,Wifi,,0\n")
        cmd_import(path)
        err = capsys.readouterr().err
        assert "they have no password: Router, Wifi" in err
        assert "nothing to import" in err
        assert "not encrypted" not in err
        assert passclip._ERROR_SEEN
        assert store.names() == []

    def test_unusable_one_time_code_is_kept_and_named(self, store, tmp_path, capsys):
        cmd_import(_write_csv(tmp_path, "x.csv", "name,password,totp\na,pw,steam://ABC\n"))
        assert "! a: no one-time codes." in capsys.readouterr().err
        assert store.get("a") == b"pw\notp: steam://ABC\n"

    @pytest.mark.parametrize(
        "text,problem",
        [
            ("", "is empty"),
            ("Shop,al,s3cret-pw\n", "No column"),
            ("name;password\nShop;s3cret-pw\n", "No column"),
            ('name,password\na,"s3cret-pw\nb,pw\n', "not a valid CSV file"),
            ("name,password\na,s3cret-pw,more\n", "Entry 1"),
            ("name,password,url\na,s3cret", "incomplete"),
            ("name,password\na,s3cret-pw\xff\n", "not UTF-8"),
        ],
    )
    def test_file_that_cannot_be_trusted(self, store, tmp_path, capsys, text, problem):
        path = tmp_path / "x.csv"
        path.write_bytes(text.encode("latin-1"))
        with pytest.raises(SystemExit) as exc:
            cmd_import(str(path))
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert problem in err
        assert "s3cret" not in err
        assert store.names() == []

    def test_lines_of_a_note_that_are_no_fields_stay(self, store, tmp_path):
        note = "https://a.invalid\nhttps://b.invalid\n09:30 x\n09:45 y"
        cmd_import(_write_csv(tmp_path, "x.csv", f'name,password,note\na,pw,"{note}"\n'))
        assert store.get("a").decode() == f"pw\n{note}\n"

    def test_secret_in_a_note_is_not_shown(self, store, tmp_path, capsys):
        text = f'name,password,note\na,pw,"see\ntotp: {OTP}\nsecret: {OTP}\n{OTP_URI}"\n'
        cmd_import(_write_csv(tmp_path, "x.csv", text))
        assert OTP in store.get("a").decode()
        cmd_cat("a")
        shown = capsys.readouterr()
        assert "see" in shown.out
        assert OTP not in shown.out + shown.err

    @pytest.mark.parametrize("dry_run", [True, False])
    def test_name_that_does_not_fit_stops_nothing_else(self, store, tmp_path, capsys, dry_run):
        text = f"name,password\na,pw\n{'管' * 90},pw\nb,pw\nc,\n"
        cmd_import(_write_csv(tmp_path, "x.csv", text), dry_run=dry_run)
        err = capsys.readouterr().err
        assert "its name cannot be used" in err
        assert f"1 entry could not be imported: {'管' * 90}\n" in err
        assert "no password: c" in err
        assert store.names() == ([] if dry_run else ["a", "b"])

    def test_invisible_characters_leave_the_name(self, store, tmp_path):
        text = "name,password\ngit\u200bhub,pw\na\u202eb\u009bc,pw\nzoë 日本,pw\n"
        cmd_import(_write_csv(tmp_path, "x.csv", text))
        assert sorted(store.names()) == ["a-b-c", "git-hub", "zoë_日本"]

    def test_entry_with_only_a_one_time_code(self, store, tmp_path, capsys):
        cmd_import(_write_csv(tmp_path, "x.csv", f"name,username,password,totp\na,al,,{OTP}\n"))
        assert store.get("a").decode() == f"\nusername: al\notp: {OTP}\n"
        assert "no password" not in capsys.readouterr().err

    @pytest.mark.parametrize(
        "secret", [OTP, "JBSW-Y3DP-EHPK-3PXP", "jbsw y3dp ehpk 3pxp", f"{OTP}====", OTP_URI]
    )
    def test_codes_are_right_after_an_import(self, store, tmp_path, capsys, secret):
        cmd_import(_write_csv(tmp_path, "x.csv", f"name,password,totp\na,pw,{secret}\n"))
        assert "one-time" not in capsys.readouterr().err
        stored = passclip._extract_otp_secret(passclip.parse_entry(store.get("a").decode()))
        assert passclip.totp(stored, now=59)[0] == passclip.totp(OTP, now=59)[0]

    def test_without_a_store(self, tmp_path, capsys):
        path = _write_csv(tmp_path, "x.csv", "name,password\na,pw\n")
        store_dir = passclip._store_dir()
        store_dir.rmdir()
        cmd_import(path, dry_run=True)
        assert passclip._ERROR_SEEN is False
        shown = capsys.readouterr()
        assert "-> a\n" in shown.out
        assert "(exists)" not in shown.out
        assert "pw" not in shown.out + shown.err
        assert not store_dir.exists()
        assert not passclip.CONFIG_PATH.parent.exists()

        with pytest.raises(SystemExit) as exc:
            cmd_import(path, dry_run=False)
        assert exc.value.code == 1
        assert "Run 'passclip setup'" in capsys.readouterr().err
        assert not store_dir.exists()

    def test_from_a_pipe(self, store, tmp_path):
        pipe = tmp_path / "pipe"
        os.mkfifo(pipe)
        writer = threading.Thread(target=pipe.write_text, args=("name,password\na,pw\n",))
        writer.start()
        cmd_import(str(pipe))
        writer.join(5)
        assert store.names() == ["a"]


class TestMarkupEscaping:
    """Untrusted input renders literally rather than as markup."""

    def test_invalid_csv_name_is_escaped(self, tmp_path, capsys):
        csv_file = _write_csv(
            tmp_path,
            "import.csv",
            'name,folder,username,password,url,notes\n"[red]bad$(x)[/red]",misc,u,pw,,\n',
        )
        with (
            patch("passclip._insert_entry", return_value=(True, "")),
            patch("passclip.get_all_entries", return_value=[]),
        ):
            cmd_import(csv_file)
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "[red]bad--x-[-red]" in captured.err, (
            "untrusted CSV name must be shown literally, not parsed as markup"
        )

    def test_field_output_is_raw(self, capsys, store):
        """Scripts read the output of --field, so it must be exactly the stored text."""
        content = "pw\nurl: p[/]w-value\n"
        store.put("web/test", content)
        cmd_cat("web/test", field="url")
        assert "p[/]w-value" in capsys.readouterr().out


class TestBlockedAndDispatch:
    """Removed and reserved command names must exit 2 and never reach search."""

    BLOCKED_CASES = [
        ("get", "passclip cat"),
        ("show", "passclip cat"),
        ("insert", "passclip add"),
        ("delete", "passclip rm"),
        ("generate", "passclip passwd -g"),
        ("gen", "passclip passwd -g"),
        ("shell", "passclip"),
        ("browse", "passclip"),
        ("clip", "passclip"),
        ("archive", "passclip mv X archive/X"),
        ("gitlog", "pass git log"),
        ("gpg_list", "gpg -K"),
        ("gpg_gen", "gpg --full-generate-key"),
        ("init", "passclip setup"),
        ("wizard", "passclip setup"),
        ("export-vault", "passclip backup"),
        ("import-vault", "passclip restore"),
        ("quit", "shell"),
        ("exit", "shell"),
    ]

    @pytest.mark.parametrize("name,expected", BLOCKED_CASES, ids=[c[0] for c in BLOCKED_CASES])
    def test_blocked_name_exits_2_and_copies_nothing(self, monkeypatch, capsys, name, expected):
        monkeypatch.setattr(sys, "argv", ["passclip", name, "web/helpdesk"])
        with (
            patch("passclip.smart_copy") as sc,
            patch("passclip.copy") as cp,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 2
        captured = capsys.readouterr()
        lines = [ln for ln in captured.err.splitlines() if ln.strip()]
        assert len(lines) == 1
        assert expected in lines[0]
        assert captured.out == ""
        sc.assert_not_called()
        cp.assert_not_called()

    def test_help_prints_same_as_dash_dash_help_and_copies_nothing(self, monkeypatch, capsys):
        expected_help = build_parser()[0].format_help()
        monkeypatch.setattr(sys, "argv", ["passclip", "help"])
        with (
            patch("passclip.get_all_entries", return_value=["web/helpdesk"]),
            patch("passclip.smart_copy") as sc,
            patch("passclip.copy") as cp,
        ):
            main()
        captured = capsys.readouterr()
        assert captured.out == expected_help
        assert captured.err == ""
        sc.assert_not_called()
        cp.assert_not_called()

    @pytest.mark.parametrize(
        "argv,expected",
        [
            (["passclip", "--", "shell"], ["shell"]),
            (["passclip", "--", "help", "-u"], ["help", "-u"]),
            (["passclip", "--", "ls", "-s"], ["ls", "-s"]),
        ],
    )
    def test_double_dash_searches_command_words(self, monkeypatch, argv, expected):
        monkeypatch.setattr(sys, "argv", argv)
        with patch("passclip.smart_copy") as sc:
            main()
        sc.assert_called_once_with(expected)

    @pytest.mark.parametrize("flag", ["-u", "-o", "-s"])
    @pytest.mark.parametrize("word,expected", [("shell", "removed"), ("help", "passclip -- help")])
    def test_flag_before_a_command_word_does_not_search(
        self, monkeypatch, capsys, flag, word, expected
    ):
        monkeypatch.setattr(sys, "argv", ["passclip", flag, word])
        with patch("passclip.smart_copy") as sc, pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        assert expected in capsys.readouterr().err
        sc.assert_not_called()

    def test_flag_before_a_search_term_still_searches(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "-u", "github"])
        with patch("passclip.smart_copy") as sc:
            main()
        sc.assert_called_once_with(["-u", "github"])

    @pytest.mark.parametrize(
        "argv,cmd",
        [
            (["import", "x.csv", "--forc"], "cmd_import"),
            (["rm", "web/x", "--forc"], "cmd_rm"),
            (["cat", "web/x", "--cl"], "cmd_cat"),
        ],
        ids=["import", "rm", "cat"],
    )
    def test_shortened_flags_are_rejected(self, monkeypatch, capsys, argv, cmd):
        monkeypatch.setattr(sys, "argv", ["passclip", *argv])
        with patch(f"passclip.{cmd}") as run, pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        assert argv[-1] in capsys.readouterr().err
        run.assert_not_called()

    @pytest.mark.parametrize("args", [[], ["--"], ["-u"], ["-o"]])
    def test_without_words_it_asks_or_shows_the_usage(self, store, monkeypatch, capsys, args):
        monkeypatch.setattr(sys, "argv", ["passclip", *args])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        assert "Usage: passclip <words>" in capsys.readouterr().err

        store.put("web/x", "pw\nusername: ann\notp: JBSWY3DPEHPK3PXP\n")
        monkeypatch.setattr(passclip, "_has_terminal", lambda: True)
        monkeypatch.setattr(passclip, "ask", lambda *_a, **_k: "web")
        with patch("passclip.copy", return_value=False) as copied:
            main()
        copied.assert_called_once()

    def test_no_parser_command_missing_from_help(self):
        parser, known = build_parser()
        help_text = parser.format_help()
        assert "passclip help <command>" in help_text
        listed = {"help"}
        for line in help_text.splitlines():
            for group in ("Look", "Change", "Codes", "Keep", "Set up", "Scripts"):
                if line.startswith(f"{group} "):
                    listed.update(line[len(group) :].split())
        assert listed == known


class TestNoTerminalBehavior:
    """Prompts, confirmations, pickers, and edit must fail cleanly without a terminal."""

    def test_has_terminal_reflects_stdin_isatty(self, monkeypatch):
        class FakeStdin:
            def __init__(self, tty):
                self._tty = tty

            def isatty(self):
                return self._tty

        monkeypatch.setattr(sys, "stdin", FakeStdin(True))
        assert passclip._has_terminal() is True
        monkeypatch.setattr(sys, "stdin", FakeStdin(False))
        assert passclip._has_terminal() is False

    def test_has_terminal_handles_isatty_error(self, monkeypatch):
        class BrokenStdin:
            def isatty(self):
                raise ValueError("closed")

        monkeypatch.setattr(sys, "stdin", BrokenStdin())
        assert passclip._has_terminal() is False

    def test_get_without_entry_exits_2_without_terminal(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "cat"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()

    def test_insert_without_entry_exits_2_without_terminal(self, capsys):
        with pytest.raises(SystemExit) as exc:
            cmd_add(None)
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()

    def test_add_with_questions_exits_2_without_terminal(self, capsys):
        with (
            patch("passclip.get_all_entries", return_value=[]),
            patch("passclip._insert_entry") as ins,
            pytest.raises(SystemExit) as exc,
        ):
            cmd_add("web/new", structured=True)
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.strip()
        ins.assert_not_called()

    def test_insert_raw_reads_from_pipe_for_new_entry(self, monkeypatch):
        monkeypatch.setattr(sys, "stdin", piped(b"mysecret\nusername: alice\n"))
        with (
            patch("passclip.get_all_entries", return_value=[]),
            patch("passclip._insert_entry", return_value=(True, "")) as ins,
        ):
            cmd_add("web/new", structured=False)
        ins.assert_called_once_with("web/new", b"mysecret\nusername: alice\n")

    @pytest.mark.parametrize("stdin", [None, piped(b""), piped(b"\n")])
    def test_insert_raw_without_content_saves_nothing(self, monkeypatch, capsys, stdin):
        """Covers a closed stdin (None) and a pipe from a command that printed nothing."""
        monkeypatch.setattr(sys, "stdin", stdin)
        with (
            patch("passclip.get_all_entries", return_value=[]),
            patch("passclip._insert_entry") as ins,
        ):
            cmd_add("web/new", structured=False)
        assert "Nothing to save" in capsys.readouterr().err
        ins.assert_not_called()

    def test_insert_raw_existing_entry_exits_2_without_terminal(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "stdin", piped(b"newsecret\n"))
        with (
            patch("passclip.get_all_entries", return_value=["web/existing"]),
            patch("passclip._insert_entry") as ins,
            pytest.raises(SystemExit) as exc,
        ):
            cmd_add("web/existing", structured=False)
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()
        ins.assert_not_called()

    def test_generate_missing_arg_exits_2_without_terminal(self, capsys):
        with patch("passclip.run_command") as run, pytest.raises(SystemExit) as exc:
            cmd_passwd([], generate=True)
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()
        run.assert_not_called()

    def test_otp_without_entry_exits_2_without_terminal(self, capsys):
        with pytest.raises(SystemExit) as exc:
            cmd_otp(None)
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()

    def test_otp_add_without_entry_exits_2_without_terminal(self, capsys):
        with pytest.raises(SystemExit) as exc:
            cmd_otp_add(None)
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()

    def test_otp_add_manual_prompt_exits_2_without_terminal(self, capsys):
        with (
            patch("passclip.get_all_entries", return_value=["web/existing"]),
            patch("passclip.get_entry_raw", return_value=("pw", None)),
            patch("passclip._read_clipboard", return_value=None),
            patch("passclip._insert_entry") as ins,
            pytest.raises(SystemExit) as exc,
        ):
            cmd_otp_add(["web/existing"])
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()
        ins.assert_not_called()

    @pytest.mark.parametrize("entry", ["web/github", None])
    def test_edit_exits_2_without_terminal_before_calling_pass(self, capsys, entry):
        with patch("passclip.run_command") as run, pytest.raises(SystemExit) as exc:
            cmd_edit(entry)
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()
        run.assert_not_called()

    def test_edit_calls_pass_with_terminal(self, isolated_environment, terminal):
        gpg = isolated_environment / ".password-store" / "web" / "github.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"old")

        def fake_edit(cmd, **_kwargs):
            gpg.write_bytes(b"new")
            return "", "", 0

        with patch("passclip.run_command", side_effect=fake_edit) as run:
            cmd_edit(["web/github"], editor=True)
        run.assert_called_once_with(["pass", "edit", "web/github"], interactive=True)

    def test_delete_without_force_exits_2_without_terminal(self, capsys):
        with (
            patch("passclip.get_all_entries", return_value=["web/github"]),
            patch("passclip.run_command") as run,
            pytest.raises(SystemExit) as exc,
        ):
            cmd_rm("web/github", force=False)
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()
        run.assert_not_called()

    def test_import_overwrite_without_force_exits_2_without_terminal(self, tmp_path, capsys):
        path = _write_csv(
            tmp_path,
            "import.csv",
            "name,folder,username,password,url,notes\nGmail,web,a,pw1,,\n",
        )
        with (
            patch("passclip.get_all_entries", return_value=["web/gmail"]),
            patch("passclip._insert_entry") as ins,
            pytest.raises(SystemExit) as exc,
        ):
            cmd_import(path, force=False)
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()
        ins.assert_not_called()

    def test_config_set_missing_pass_dir_exits_2_without_terminal(self, tmp_path, capsys):
        with patch("passclip.save_config") as save, pytest.raises(SystemExit) as exc:
            cmd_config_set("pass_dir", str(tmp_path / "does-not-exist"))
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()
        save.assert_not_called()

    def test_multiple_matches_without_terminal_lists_on_stderr_and_exits_1(
        self, monkeypatch, capsys
    ):
        entries = ["web/github", "web/gmail", "web/helpdesk"]
        monkeypatch.setattr(sys, "argv", ["passclip", "web"])
        with (
            patch("passclip.get_all_entries", return_value=entries),
            patch("passclip.copy") as cp,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        err = capsys.readouterr().err
        for entry in entries:
            assert entry in err
        cp.assert_not_called()


class TestBarePassclip:
    """Bare `passclip` asks Search: and picks in a terminal, or exits 2 without one."""

    def test_bare_without_terminal_exits_2_with_usage(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip"])
        with (
            patch("passclip.copy") as cp,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert "usage" in captured.err.lower()
        assert captured.out == ""
        cp.assert_not_called()

    def test_bare_with_terminal_search_enter_lists_all_and_picks(
        self, monkeypatch, capsys, terminal
    ):
        monkeypatch.setattr(sys, "argv", ["passclip"])
        with (
            patch("passclip.get_all_entries", return_value=["web/github", "web/gmail"]),
            patch("passclip.ask", side_effect=["", "1"]) as ask_mock,
            patch("passclip._quick_copy_entry") as qcopy,
        ):
            main()
        assert ask_mock.call_args_list[0].args[0] == "Search"
        assert ask_mock.call_args_list[1].args[0] == "Number, or more letters"
        qcopy.assert_called_once_with("web/gmail", "password")

    def test_bare_with_terminal_search_term_auto_picks_unique(self, monkeypatch, capsys, terminal):
        monkeypatch.setattr(sys, "argv", ["passclip"])
        with (
            patch("passclip.get_all_entries", return_value=["web/github", "web/gmail"]),
            patch("passclip.ask", return_value="gith"),
            patch("passclip._quick_copy_entry") as qcopy,
        ):
            main()
        qcopy.assert_called_once_with("web/github", "password")

    def test_bare_with_terminal_cancel_exits_1_and_copies_nothing(
        self, monkeypatch, capsys, terminal
    ):
        monkeypatch.setattr(sys, "argv", ["passclip"])
        with (
            patch("passclip.get_all_entries", return_value=["web/github"]),
            patch("passclip.ask", side_effect=["", ""]),
            patch("passclip._quick_copy_entry") as qcopy,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        assert "Cancelled." in capsys.readouterr().err
        qcopy.assert_not_called()


class TestMainErrorBoundary:
    """main() handles Ctrl-C, Ctrl-D, and closed output pipes, and lets real bugs surface."""

    def test_ctrl_c_exits_130(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "ls"])
        with (
            patch("passclip.cmd_ls", side_effect=KeyboardInterrupt),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 130
        captured = capsys.readouterr()
        assert "Interrupted." in captured.err
        assert captured.out == ""

    def test_eof_prints_cancelled_and_exits_1(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "ls"])
        with (
            patch("passclip.cmd_ls", side_effect=EOFError),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        captured = capsys.readouterr()
        assert "Cancelled." in captured.err
        assert captured.out == ""

    def test_broken_pipe_is_quiet(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "ls"])
        with patch("passclip.cmd_ls", side_effect=BrokenPipeError):
            main()
        assert capsys.readouterr().err == ""

    def test_broken_pipe_does_not_hide_an_earlier_error(self, monkeypatch):
        def fail_then_break(path):
            passclip._error("boom")
            raise BrokenPipeError

        monkeypatch.setattr(sys, "argv", ["passclip", "ls"])
        with patch("passclip.cmd_ls", fail_then_break), pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1

    def test_output_pipe_closed_before_writing(self):
        """The reader is gone before anything is written, so the write always fails."""
        r, w = os.pipe()
        os.close(r)
        try:
            done = subprocess.run(
                [sys.executable, passclip.__file__, "help"],
                stdout=w,
                stderr=subprocess.PIPE,
                timeout=10,
            )
        finally:
            os.close(w)
        assert (done.returncode, done.stderr) == (0, b"")

    def test_other_exceptions_are_not_swallowed(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "ls"])
        with (
            patch("passclip.cmd_ls", side_effect=RuntimeError("boom")),
            pytest.raises(RuntimeError, match="boom"),
        ):
            main()


class TestOtpCommand:
    """otp --print writes only the code to stdout; otp honours the entry's own period."""

    URI_60 = (
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=60&digits=8&algorithm=SHA1"
    )

    def test_otp_print_writes_code_only_and_copies_nothing(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "otp", "o/u", "--print"])
        with (
            patch("passclip.get_all_entries", return_value=["o/u"]),
            patch("passclip.get_entry_raw", return_value=(f"pw\n{self.URI_60}\n", None)),
            patch("passclip.time.time", return_value=65.0),
            patch("passclip.copy") as cp,
        ):
            main()
        captured = capsys.readouterr()
        expected, _ = passclip.totp(self.URI_60, 65)
        assert captured.out == f"{expected}\n"
        assert captured.err == ""
        cp.assert_not_called()

    def test_otp_add_and_print_cannot_be_combined(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "otp", "o/u", "--add", "--print"])
        with patch("passclip.cmd_otp_add") as add, pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        add.assert_not_called()

    def test_otp_copy_uses_entry_period_for_clear_timeout(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "otp", "o/u"])
        with (
            patch("passclip.get_all_entries", return_value=["o/u"]),
            patch("passclip.get_entry_raw", return_value=(f"pw\n{self.URI_60}\n", None)),
            patch("passclip.time.time", return_value=65.0),
            patch("passclip.copy") as cp,
        ):
            main()
        expected, left = passclip.totp(self.URI_60, 65)
        assert left == 55
        cp.assert_called_once()
        assert cp.call_args.args == (expected,)
        assert cp.call_args.kwargs["timeout"] == 57


class TestRunCommandPassSafety:
    """run_command isolates stdin, sets GPG_TTY when needed, and passes -- before names."""

    def test_stdin_is_devnull_when_no_input_and_not_interactive(self):
        with patch("passclip.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess(["pass"], 0, "", "")
            passclip.run_command(["pass", "show", "--", "web/x"])
        assert run.call_args.kwargs["stdin"] is subprocess.DEVNULL
        assert "input" not in run.call_args.kwargs

    def test_input_data_omits_devnull_stdin(self):
        with patch("passclip.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess(["pass"], 0, b"", b"")
            passclip._run(["pass", "insert", "-m", "-f", "--", "web/x"], b"pw\n")
        assert run.call_args.kwargs["input"] == b"pw\n"
        assert "stdin" not in run.call_args.kwargs

    def test_interactive_omits_devnull_and_input(self):
        with patch("passclip.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess(["pass"], 0)
            passclip.run_command(["pass", "edit", "web/x"], interactive=True)
        assert "stdin" not in run.call_args.kwargs
        assert "input" not in run.call_args.kwargs

    def test_gpg_tty_set_when_terminal_and_unset(self, monkeypatch, terminal):
        monkeypatch.delenv("GPG_TTY", raising=False)
        with patch("passclip.os.ttyname", return_value="/dev/pts/9"):
            env = passclip._child_env()
        assert env["GPG_TTY"] == "/dev/pts/9"

    def test_gpg_tty_preserved_when_already_set(self, monkeypatch, terminal):
        monkeypatch.setenv("GPG_TTY", "/dev/pts/1")
        with patch("passclip.os.ttyname", return_value="/dev/pts/9"):
            env = passclip._child_env()
        assert env["GPG_TTY"] == "/dev/pts/1"

    def test_gpg_tty_not_set_without_terminal(self, monkeypatch):
        monkeypatch.delenv("GPG_TTY", raising=False)
        env = passclip._child_env()
        assert "GPG_TTY" not in env

    def test_double_dash_before_entry_names_except_edit(self, store, terminal):
        store.put("web/x", "pw\n")
        with patch("passclip.copy", return_value=True):
            cmd_passwd(["web/x"], generate=True, length=20)
        passclip._insert_entry("web/x", "pw\n")
        cmd_rm(["web/x"], force=True)
        assert store.calls == [
            ["pass", "generate", "-i", "--", "web/x", "20"],
            ["pass", "show", "--", "web/x"],
            ["pass", "insert", "-m", "-f", "--", "web/x"],
            ["pass", "rm", "-f", "--", "web/x"],
        ]
        store.put("web/x", "pw\n")
        with patch("passclip.run_command", return_value=("", "", 0)) as run:
            cmd_edit(["web/x"], editor=True)
        assert run.call_args.args[0] == ["pass", "edit", "web/x"]


class TestLsCommand:
    """ls prints matching store entries one per line without calling pass ls."""

    ENTRIES = ["old/forum", "web/github", "web/gmail", "web/helpdesk"]

    def test_ls_lists_all_entries_without_running_pass(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "ls"])
        with (
            patch("passclip.get_all_entries", return_value=self.ENTRIES),
            patch("passclip.run_command") as run,
        ):
            main()
        run.assert_not_called()
        captured = capsys.readouterr()
        assert captured.out.splitlines() == self.ENTRIES
        assert captured.err == ""

    @pytest.mark.parametrize(
        "words,expected",
        [
            (["web"], ["web/github", "web/gmail", "web/helpdesk"]),
            (["web", "git"], ["web/github"]),
            (["GIT", "WEB"], ["web/github"]),
        ],
    )
    def test_ls_filters_by_all_words_case_insensitively(self, monkeypatch, capsys, words, expected):
        monkeypatch.setattr(sys, "argv", ["passclip", "ls", *words])
        with patch("passclip.get_all_entries", return_value=self.ENTRIES):
            main()
        assert capsys.readouterr().out.splitlines() == expected

    def test_ls_no_match_exits_1(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "ls", "nonexistent"])
        with (
            patch("passclip.get_all_entries", return_value=self.ENTRIES),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.strip()

    def test_ls_empty_store_exits_1(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "ls"])
        with (
            patch("passclip.get_all_entries", return_value=[]),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        assert capsys.readouterr().out == ""


class TestCleanOnDisplay:
    """Control and bidi characters are replaced on the screen, but not in `cat --field`."""

    POISON = "\x1b]0;PWN\x07\x1b[31mred\x9b2J\u202e"

    def _assert_no_raw_controls(self, text: str) -> None:
        for seq in ("\x1b", "\x07", "\x9b", "\u202e"):
            assert seq not in text

    def test_entry_name_cleaned_in_ls_get_and_health(self, capsys, store):
        bad_name = f"web/e{self.POISON}vil"
        with patch("passclip.get_all_entries", return_value=[bad_name]):
            passclip.cmd_ls([])
        ls_out = capsys.readouterr().out
        assert "red" in ls_out and "\ufffd" in ls_out
        self._assert_no_raw_controls(ls_out)

        with (
            patch("passclip.get_all_entries", return_value=[bad_name]),
            patch("passclip.get_entry_raw", return_value=("pw\nusername: a\n", None)),
        ):
            cmd_cat(bad_name)
        get_out = capsys.readouterr().out
        assert "red" in get_out and "\ufffd" in get_out
        self._assert_no_raw_controls(get_out)

        store.put(bad_name, "weak\n")
        passclip.cmd_health()
        health_out = capsys.readouterr().out
        assert "red" in health_out and "\ufffd" in health_out
        self._assert_no_raw_controls(health_out)

    def test_field_and_multiline_note_cleaned_preserving_newlines(self, capsys, store):
        content = f"pw\nusername: {self.POISON}\nline1 {self.POISON}\nline2 \r overwrite\n"
        store.put("web/test", content)
        cmd_cat("web/test")
        out = capsys.readouterr().out
        self._assert_no_raw_controls(out)
        assert "\r" not in out
        assert "line1" in out and "line2" in out
        # Multi-line note keeps its real newline between line1 and line2
        assert out.index("line1") < out.index("\n", out.index("line1")) < out.index("line2")

    def test_tabs_in_notes_become_spaces(self, capsys, store):
        store.put("web/test", "pw\none\ttwo\n")
        cmd_cat("web/test")
        assert "one two" in capsys.readouterr().out

    def test_field_output_stays_byte_exact(self, capsys, store):
        content = f"pw\nusername: {self.POISON}\n"
        store.put("web/test", content)
        cmd_cat("web/test", field="username")
        assert capsys.readouterr().out == f"{self.POISON}\n"

    def test_csv_name_cleaned_on_import(self, tmp_path, capsys):
        csv_path = _write_csv(
            tmp_path,
            "evil.csv",
            f"name,folder,username,password,url,notes\n{self.POISON},misc,u,pw,,\n",
        )
        with (
            patch("passclip.get_all_entries", return_value=[]),
            patch("passclip._insert_entry", return_value=(True, "")),
        ):
            cmd_import(csv_path)
        captured = capsys.readouterr()
        assert captured.out == ""
        self._assert_no_raw_controls(captured.err)

    def test_everything_shown_from_the_store_is_cleaned(self, monkeypatch, capsys, terminal):
        bad = f"web/a{self.POISON}"
        entries = [bad, f"web/b{self.POISON}"]
        entry = f"same-password\nusername: {self.POISON}\nemail: {self.POISON}\n"
        monkeypatch.setitem(passclip.CONFIG, "pass_dir", self.POISON)
        shown = {
            "picker": lambda: passclip._choose_entry(entries, ["web"], entries, "hint"),
            "delete one": lambda: cmd_rm([bad]),
            "delete folder": lambda: cmd_rm(["web/"], recursive=True),
            "run": lambda: passclip.cmd_run(bad, ["echo", self.POISON]),
            "config": lambda: passclip.cmd_config_show(),
            "error": lambda: passclip._error(self.POISON),
        }
        for name, show in shown.items():
            with (
                patch("passclip.get_all_entries", return_value=entries),
                patch("passclip.get_entry_raw", return_value=(entry, None)),
                patch("passclip.run_command", return_value=(self.POISON, "", 0)),
                patch("passclip.subprocess.run", return_value=MagicMock(returncode=0)),
                patch("passclip.shutil.which", return_value=None),
                patch("builtins.input", return_value=""),
            ):
                show()
            text = "".join(capsys.readouterr())
            assert "red" in text, f"{name}: value not shown"
            for seq in ("\x1b", "\x07", "\x9b", "\u202e"):
                assert seq not in text, f"{name}: raw {seq!r}"

    def test_match_list_without_terminal_is_cleaned(self, capsys):
        with patch("passclip.get_all_entries", return_value=["a" + self.POISON, "ab"]):
            assert passclip._resolve_entry(["a"], "hint") == (None, False)
        err = capsys.readouterr().err
        assert "red" in err
        self._assert_no_raw_controls(err)

    def test_pass_error_message_cleaned(self, capsys):
        with (
            patch("passclip.get_all_entries", return_value=["web/broken"]),
            patch("passclip.run_command", return_value=("", f"gpg: {self.POISON}", 1)),
        ):
            cmd_cat("web/broken")
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "red" in captured.err and "\ufffd" in captured.err
        self._assert_no_raw_controls(captured.err)


class TestPromptsPty:
    """ask() and confirm() prompt on stderr, hide secrets, and restore echo on Ctrl-C."""

    def test_ask_writes_prompt_to_stderr_not_stdout(self, capsys, terminal):
        with patch("builtins.input", return_value="alice"):
            val = passclip.ask("Username", "Pass a username.")
        assert val == "alice"
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Username:" in captured.err

    def test_readline_gets_the_prompt_when_stdout_is_the_terminal(self, monkeypatch, terminal):
        """Otherwise Ctrl-U or Home redraws the line and erases the question."""
        monkeypatch.setattr("passclip.sys.stdout.isatty", lambda: True)
        with patch("builtins.input", return_value="alice") as read:
            assert passclip.ask("Username", "Pass a username.") == "alice"
        read.assert_called_once_with("Username: ")

    @pytest.mark.parametrize("default", [False, True])
    def test_confirm_enter_takes_the_default(self, terminal, default):
        with patch("builtins.input", return_value=""):
            assert passclip.confirm("Sure?", default=default) is default

    def test_confirm_defaults_to_no(self, terminal):
        with patch("builtins.input", return_value=""):
            assert passclip.confirm("Delete?") is False

    def test_confirm_prompts_on_stderr_and_retries_invalid(self, capsys, terminal):
        with patch("builtins.input", side_effect=["maybe", "y"]):
            assert passclip.confirm("Overwrite?", "Pass --force.") is True
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "Overwrite?" in captured.err
        assert "Please enter y or n." in captured.err

    def _read_until(self, fd: int, needle: bytes, timeout: float = 5.0) -> bytes:
        buf = b""
        deadline = time.monotonic() + timeout
        while needle not in buf and time.monotonic() < deadline:
            if select.select([fd], [], [], 0.05)[0]:
                try:
                    chunk = os.read(fd, 1024)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
        return buf

    def test_ask_secret_in_pty_is_not_echoed(self):
        master, slave = pty.openpty()
        script = (
            "import fcntl, os, sys, termios\n"
            f"sys.path.insert(0, {os.path.dirname(passclip.__file__)!r})\n"
            "os.setsid()\n"
            "fcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"
            "import passclip\n"
            "val = passclip.ask('Secret', 'hint', secret=True)\n"
            "passclip.out('GOT:' + val)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=slave,
        )
        try:
            pty_out = self._read_until(master, b"Secret:")
            assert b"Secret:" in pty_out
            assert not (termios.tcgetattr(slave)[3] & termios.ECHO)
            os.write(master, b"s3cret-pty-value\n")
            stdout, _ = proc.communicate(timeout=5)
            pty_out += self._read_until(master, b"\x00", timeout=0.2)
            assert proc.returncode == 0
            assert stdout == b"GOT:s3cret-pty-value\n"
            assert b"s3cret-pty-value" not in pty_out
        finally:
            os.close(slave)
            os.close(master)

    def test_ask_secret_ctrl_c_in_pty_exits_130_and_restores_echo(self):
        master, slave = pty.openpty()
        # Background subshells (such as check.sh) inherit SIG_IGN for SIGINT;
        # restore Python's default handler to match an interactive terminal.
        script = (
            "import fcntl, os, signal, sys, termios\n"
            f"sys.path.insert(0, {os.path.dirname(passclip.__file__)!r})\n"
            "os.setsid()\n"
            "fcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"
            "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
            "import passclip\n"
            "sys.argv = ['passclip', 'ls']\n"
            "passclip.cmd_ls = lambda _w: passclip.ask('Secret', 'hint', secret=True)\n"
            "passclip.main()\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=slave,
        )
        try:
            pty_out = self._read_until(master, b"Secret:")
            assert b"Secret:" in pty_out
            assert not (termios.tcgetattr(slave)[3] & termios.ECHO)
            os.write(master, b"\x03")
            stdout, _ = proc.communicate(timeout=5)
            assert proc.returncode == 130
            assert stdout == b""
            assert bool(termios.tcgetattr(slave)[3] & termios.ECHO) is True
        finally:
            os.close(slave)
            os.close(master)

    def test_ask_plain_in_pty_writes_prompt_to_stderr_and_skips_history(self):
        master, slave = pty.openpty()
        script = (
            "import fcntl, os, readline, sys, termios\n"
            f"sys.path.insert(0, {os.path.dirname(passclip.__file__)!r})\n"
            "os.setsid()\n"
            "fcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"
            "import passclip\n"
            "readline.clear_history()\n"
            "val = passclip.ask('User', 'hint')\n"
            "passclip.out(f'{val}:{readline.get_current_history_length()}')\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=slave,
        )
        try:
            pty_out = self._read_until(master, b"User:")
            assert b"User:" in pty_out
            os.write(master, b"alice\n")
            stdout, _ = proc.communicate(timeout=5)
            assert proc.returncode == 0
            assert stdout == b"alice:0\n"
        finally:
            os.close(slave)
            os.close(master)


class TestChooserAndExactCommands:
    """The numbered list, narrowing it, cancelling, and exact names for `cat` and `run`."""

    def test_chooser_caps_at_15_and_shows_remaining_count(self, capsys, terminal):
        entries = [f"web/s{i:02d}" for i in range(18)]
        with patch("passclip.ask", return_value="2") as ask_mock:
            picked = passclip._choose_entry(entries, ["web"], entries, "hint")
        assert picked == "web/s01"
        ask_mock.assert_called_once_with("Number, or more letters", "hint")
        err = capsys.readouterr().err
        assert "15  web/s14" in err
        assert "web/s15" not in err
        assert "... and 3 more" in err

    def test_chooser_narrows_with_more_words_and_reshows_on_miss(self, capsys, terminal):
        entries = ["web/github", "web/gmail", "web/helpdesk"]
        with patch("passclip.ask", side_effect=["zzz", "gith"]):
            picked = passclip._choose_entry(entries, ["web"], entries, "hint")
        assert picked == "web/github"
        err = capsys.readouterr().err
        assert "No entries matching" in err
        assert err.count("web/helpdesk") == 2

    def test_chooser_enter_alone_cancels_with_exit_1(self, monkeypatch, capsys, terminal):
        entries = ["web/github", "web/gmail"]
        monkeypatch.setattr(sys, "argv", ["passclip", "web"])
        with (
            patch("passclip.get_all_entries", return_value=entries),
            patch("passclip.ask", return_value=""),
            patch("passclip.copy") as cp,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        assert "Cancelled." in capsys.readouterr().err
        cp.assert_not_called()

    def test_chooser_exits_2_without_terminal(self, capsys):
        with pytest.raises(SystemExit) as exc:
            passclip._choose_entry(["web/a", "web/b"], ["web"], ["web/a", "web/b"], "hint")
        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()

    def test_get_rejects_non_exact_and_names_up_to_5_close_matches(self, monkeypatch, capsys):
        entries = [
            "web/git1",
            "web/git2",
            "web/git3",
            "web/git4",
            "web/git5",
            "web/git6",
            "web/git7",
        ]
        monkeypatch.setattr(sys, "argv", ["passclip", "cat", "git"])
        with (
            patch("passclip.get_entry_raw", return_value=(None, "Entry 'git' not found.")),
            patch("passclip.get_all_entries", return_value=entries),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        shown = [e for e in entries if e in captured.err]
        assert len(shown) == 5

    def test_get_rejects_wrong_case_when_store_exists(
        self, isolated_environment, monkeypatch, capsys
    ):
        store = isolated_environment / ".password-store"
        (store / "web").mkdir(parents=True)
        (store / "web" / "github.gpg").write_bytes(b"cipher")
        monkeypatch.setattr(sys, "argv", ["passclip", "cat", "WEB/GITHUB"])
        with (
            patch("passclip.get_entry_raw", return_value=("pw\n", None)),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "web/github" in captured.err

    def test_run_miss_names_close_matches_and_exits_1(self, capsys):
        entries = ["web/github", "web/gitlab", "old/forum"]
        with (
            patch("passclip.get_entry_raw", return_value=(None, "Entry 'git' not found.")),
            patch("passclip.get_all_entries", return_value=entries),
        ):
            rc = passclip.cmd_run("git", ["echo", "hi"])
        assert rc == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "web/github" in captured.err
        assert "web/gitlab" in captured.err

    def test_multi_word_smart_copy_uses_all_words(self):
        entries = ["personal/github", "work/github", "work/gmail"]
        with (
            patch("passclip.get_all_entries", return_value=entries),
            patch("passclip._quick_copy_entry") as qcopy,
        ):
            passclip.smart_copy(["git", "work"])
        qcopy.assert_called_once_with("work/github", "password")


class TestReadKeyPty:
    """read_key() uses termios cbreak mode, ignores invalid keys, and restores the pty."""

    def _read_until(self, fd: int, needle: bytes, timeout: float = 5.0) -> bytes:
        buf = b""
        deadline = time.monotonic() + timeout
        while needle not in buf and time.monotonic() < deadline:
            if select.select([fd], [], [], 0.05)[0]:
                try:
                    chunk = os.read(fd, 1024)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
        return buf

    def test_read_key_exits_2_without_terminal(self, capsys):
        with pytest.raises(SystemExit) as exc:
            passclip.read_key("u", "Pass -u instead.")
        assert exc.value.code == 2
        assert "Pass -u instead." in capsys.readouterr().err

    def test_read_key_ignores_invalid_keys_and_handles_ctrl_d(self):
        master, slave = pty.openpty()
        script = (
            "import fcntl, os, sys, termios\n"
            f"sys.path.insert(0, {os.path.dirname(passclip.__file__)!r})\n"
            "os.setsid()\n"
            "fcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"
            "import passclip\n"
            "passclip.say('READY1')\n"
            "k1 = passclip.read_key('u')\n"
            "passclip.say('READY2')\n"
            "k2 = passclip.read_key('u')\n"
            "passclip.out(repr((k1, k2)))\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=slave,
        )
        try:
            assert b"READY1" in self._read_until(master, b"READY1")
            deadline = time.monotonic() + 3
            while (termios.tcgetattr(slave)[3] & termios.ICANON) and time.monotonic() < deadline:
                time.sleep(0.02)
            os.write(master, b"xzu")
            assert b"READY2" in self._read_until(master, b"READY2")
            deadline = time.monotonic() + 3
            while (termios.tcgetattr(slave)[3] & termios.ICANON) and time.monotonic() < deadline:
                time.sleep(0.02)
            os.write(master, b"\x04")
            stdout, _ = proc.communicate(timeout=5)
            assert proc.returncode == 0
            assert stdout == b"('u', '\\r')\n"
            lflag = termios.tcgetattr(slave)[3]
            assert bool(lflag & termios.ECHO) is True
            assert bool(lflag & termios.ICANON) is True
        finally:
            os.close(slave)
            os.close(master)

    def test_read_key_keeps_early_keys_and_skips_arrow_keys(self):
        """An arrow key sends ESC [ A. None of the three may count as an answer."""
        master, slave = pty.openpty()
        script = (
            f"import sys; sys.path.insert(0, {os.path.dirname(passclip.__file__)!r})\n"
            "import passclip\n"
            "passclip.out(repr([passclip.read_key('uA') for _ in range(3)]))\n"
        )
        os.write(master, b"zu\n")
        proc = subprocess.Popen([sys.executable, "-c", script], stdin=slave, stdout=subprocess.PIPE)
        try:
            time.sleep(0.5)
            os.write(master, b"\x1b[A")
            time.sleep(0.5)
            os.write(master, b"u")
            assert proc.communicate(timeout=5)[0] == b"['u', '\\r', 'u']\n"
        finally:
            proc.kill()
            os.close(slave)
            os.close(master)

    def test_read_key_ctrl_c_exits_130_and_restores_echo_and_line_mode(self):
        master, slave = pty.openpty()
        script = (
            "import fcntl, os, signal, sys, termios\n"
            f"sys.path.insert(0, {os.path.dirname(passclip.__file__)!r})\n"
            "os.setsid()\n"
            "fcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"
            "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
            "import passclip\n"
            "sys.argv = ['passclip', 'ls']\n"
            "def wait(_w):\n"
            "    passclip.say('WAITING')\n"
            "    passclip.read_key('u')\n"
            "passclip.cmd_ls = wait\n"
            "passclip.main()\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=slave,
        )
        try:
            assert b"WAITING" in self._read_until(master, b"WAITING")
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                lflag = termios.tcgetattr(slave)[3]
                if not (lflag & termios.ECHO) and not (lflag & termios.ICANON):
                    break
                time.sleep(0.02)
            assert not (termios.tcgetattr(slave)[3] & termios.ECHO)
            assert not (termios.tcgetattr(slave)[3] & termios.ICANON)
            os.write(master, b"\x03")
            stdout, _ = proc.communicate(timeout=5)
            assert proc.returncode == 130
            assert stdout == b""
            lflag = termios.tcgetattr(slave)[3]
            assert bool(lflag & termios.ECHO) is True
            assert bool(lflag & termios.ICANON) is True
        finally:
            os.close(slave)
            os.close(master)


class TestPostCopyAndMaskedDetails:
    """One-key post-copy menu, single decryption, and masked entry details."""

    FULL_ENTRY = (
        "Sup3rSecret!\n"
        "username: alice\n"
        "url: https://example.invalid\n"
        "otp: JBSWY3DPEHPK3PXP\n"
        "secret: not-an-otp-api-key\n"
    )

    def test_quick_copy_decrypts_once_and_offers_only_applicable_keys(
        self, monkeypatch, capsys, terminal
    ):
        monkeypatch.setattr(passclip, "_is_tty", lambda _s: True)
        with (
            patch("passclip.get_all_entries", return_value=["web/github"]),
            patch("passclip.get_entry_raw", return_value=(self.FULL_ENTRY, None)) as raw,
            patch("passclip.copy", return_value=True) as cp,
            patch("passclip.read_key", side_effect=["u", "o", "s", "r", "\r"]),
        ):
            passclip.smart_copy(["github"])
        assert raw.call_count == 1
        assert cp.call_count == 3
        assert cp.call_args_list[0].args == ("Sup3rSecret!",)
        assert cp.call_args_list[1].args == ("alice",)
        err = capsys.readouterr().err
        assert "u username   o OTP   s details   Enter done" in err
        assert "\u2022" * 8 in err
        assert "Sup3rSecret!" in err
        assert "JBSWY3DPEHPK3PXP" not in err

    def test_quick_copy_after_u_offers_password_and_skips_missing_otp(
        self, monkeypatch, capsys, terminal
    ):
        monkeypatch.setattr(passclip, "_is_tty", lambda _s: True)
        entry = "pw123\nusername: bob\n"
        with (
            patch("passclip.get_all_entries", return_value=["web/helpdesk"]),
            patch("passclip.get_entry_raw", return_value=(entry, None)),
            patch("passclip.copy", return_value=True) as cp,
            patch("passclip.read_key", side_effect=["p", "\r"]),
        ):
            passclip.smart_copy(["helpdesk", "-u"])
        err = capsys.readouterr().err
        assert "p password" in err
        assert "o OTP" not in err
        assert "pw123" not in err
        assert cp.call_args_list[0].args == ("bob",)
        assert cp.call_args_list[1].args == ("pw123",)

    def test_quick_copy_skips_menu_when_stderr_not_tty(self, monkeypatch, terminal):
        monkeypatch.setattr(passclip, "_is_tty", lambda s: s is sys.stdin)
        with (
            patch("passclip.get_all_entries", return_value=["web/github"]),
            patch("passclip.get_entry_raw", return_value=(self.FULL_ENTRY, None)),
            patch("passclip.copy", return_value=True),
            patch("passclip.read_key") as rk,
        ):
            passclip.smart_copy(["github"])
        rk.assert_not_called()

    def test_show_flag_masks_password_and_reveals_with_r(self, monkeypatch, capsys, terminal):
        monkeypatch.setattr(passclip, "_is_tty", lambda _s: True)
        with (
            patch("passclip.get_all_entries", return_value=["web/github"]),
            patch("passclip.get_entry_raw", return_value=(self.FULL_ENTRY, None)),
            patch("passclip.read_key", side_effect=["r", "u", "\r"]) as keys,
            patch("passclip.copy", return_value=True) as copied,
        ):
            passclip.smart_copy(["github", "-s"])
        # The same menu as after a copy, except that the details are there already.
        assert [call.args[0] for call in keys.call_args_list] == ["puor", "puo", "po"]
        copied.assert_called_once()
        captured = capsys.readouterr()
        assert "\u2022" * 8 in captured.out
        assert "Sup3rSecret!" not in captured.out
        assert "Sup3rSecret!" in captured.err

    def test_show_flag_without_terminal_stays_masked(self, capsys):
        with (
            patch("passclip.get_all_entries", return_value=["web/github"]),
            patch("passclip.get_entry_raw", return_value=(self.FULL_ENTRY, None)),
            patch("passclip.read_key") as rk,
        ):
            passclip.smart_copy(["github", "-s"])
        rk.assert_not_called()
        captured = capsys.readouterr()
        assert "\u2022" * 8 in captured.out
        assert "Sup3rSecret!" not in captured.out
        assert "JBSWY3DPEHPK3PXP" not in captured.out

    def test_get_shows_password_but_masks_all_otp_forms(self, capsys, store):
        content = (
            "MyVisiblePw!\n"
            "otp: JBSWY3DPEHPK3PXP\n"
            "totp: GEZDGNBVGY3TQOJQ\n"
            "otpauth: otpauth://totp/a?secret=MFRGGZDFMZTWQ2LK\n"
            "secret: JBSWY3DPEHPK3PXP\n"  # credactor:ignore
            "api: otpauth://totp/b?secret=ONSWG4TFOQ======\n"
            "other_secret: not-an-otp-value\n"
            "otpauth://totp/note?secret=NBSWY3DP\n"
            "ordinary note line\n"
        )
        store.put("web/test", content)
        cmd_cat("web/test")
        out = capsys.readouterr().out
        assert "MyVisiblePw!" in out
        assert "not-an-otp-value" in out
        assert "ordinary note line" in out
        for leaked in (
            "JBSWY3DPEHPK3PXP",
            "GEZDGNBVGY3TQOJQ",
            "MFRGGZDFMZTWQ2LK",
            "ONSWG4TFOQ",
            "NBSWY3DP",
            "otpauth://",
        ):
            assert leaked not in out, f"OTP secret leaked: {leaked}"

    def test_get_non_otp_secret_field_is_not_masked(self, capsys, store):
        content = "pw\nsecret: my-api-key-not-base32\n"
        store.put("web/test", content)
        cmd_cat("web/test")
        assert "my-api-key-not-base32" in capsys.readouterr().out

    def test_get_field_otp_still_prints_raw_value(self, capsys, store):
        content = "pw\notp: JBSWY3DPEHPK3PXP\n"
        store.put("web/test", content)
        cmd_cat("web/test", field="otp")
        assert capsys.readouterr().out == "JBSWY3DPEHPK3PXP\n"


class TestAddCommand:
    """`add`: its questions, a generated password, more fields, and --force."""

    def test_add_asks_name_username_password_and_repeatable_more_loop(
        self, monkeypatch, capsys, terminal
    ):
        monkeypatch.setattr(passclip, "_is_tty", lambda _s: True)
        generated_pw = "Gen!Pw99#Secret2026"
        with (
            patch("passclip.get_all_entries", return_value=[]),
            patch("passclip.generate_password", return_value=generated_pw),
            patch(
                "passclip.ask",
                side_effect=[
                    "web/new",
                    "alice",
                    "",
                    "https://example.invalid",
                    "note one",
                    "JBSWY3DPEHPK3PXP",
                ],
            ) as ask_mock,
            patch("passclip.read_key", side_effect=["u", "n", "o", "\r", "\r"]),
            patch("passclip._insert_entry", return_value=(True, "")) as ins,
            patch("passclip.copy", return_value=True) as cp,
        ):
            cmd_add(None)
        assert [c.args[0] for c in ask_mock.call_args_list[:3]] == [
            "Name",
            "Username",
            "Password (Enter to generate)",
        ]
        saved_name, saved_content = ins.call_args.args
        assert saved_name == "web/new"
        assert saved_content.startswith(f"{generated_pw}\n")
        assert "username: alice\n" in saved_content
        assert "url: https://example.invalid\n" in saved_content
        assert "otp: JBSWY3DPEHPK3PXP\n" in saved_content
        assert "note one" in saved_content
        cp.assert_called_once_with(generated_pw, label="web/new: password")
        captured = capsys.readouterr()
        assert generated_pw not in captured.out
        assert generated_pw not in captured.err
        assert "More? u url   n notes   o otp   Enter save" in captured.err
        assert "u username   o OTP   s details   Enter done" in captured.err
        assert passclip._list_undo_records() == []

    def test_add_raw_existing_always_needs_force_even_with_terminal(
        self, monkeypatch, capsys, terminal
    ):
        monkeypatch.setattr(sys, "stdin", piped(b"replacement\n"))
        with (
            patch("passclip.get_all_entries", return_value=["web/existing"]),
            patch("passclip._insert_entry") as ins,
            pytest.raises(SystemExit) as exc,
        ):
            cmd_add("web/existing", structured=False, force=False)
        assert exc.value.code == 2
        assert "--force" in capsys.readouterr().err
        ins.assert_not_called()

    def test_add_raw_force_overwrites_and_creates_undo_record(self, store, monkeypatch):
        store.put("web/existing", "old\n")
        monkeypatch.setattr(sys, "stdin", piped(b"new-content\xe4\n"))
        monkeypatch.setattr(sys, "argv", ["passclip", "add", "--raw", "--force", "web/existing"])
        main()
        assert store.get("web/existing") == b"new-content\xe4\n"
        [(record, _)] = passclip._list_undo_records()
        assert (record / "0.gpg").read_bytes() == b"ENC:old\n"

    def test_add_existing_declined_cancels_with_exit_1(self, monkeypatch, capsys, terminal):
        monkeypatch.setattr(sys, "argv", ["passclip", "add", "web/existing"])
        with (
            patch("passclip.get_all_entries", return_value=["web/existing"]),
            patch("passclip.confirm", return_value=False),
            patch("passclip._insert_entry") as ins,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        assert "Cancelled." in capsys.readouterr().err
        ins.assert_not_called()


class TestEditCommand:
    """Targeted field edits, one-key edit menu, hidden prompts, and --editor checks."""

    def test_edit_entry_field_preserves_bytes_and_key_case(self):
        raw = "pw1\r\nUserName: alice\r\n\r\nBackup codes: ask ops\r\n"
        updated = passclip._edit_entry_field(raw, "username", "bob")
        assert updated == "pw1\r\nUserName: bob\r\n\r\nBackup codes: ask ops\r\n"

        pw_updated = passclip._edit_entry_field(raw, "password", "newpw")
        assert pw_updated == "newpw\r\nUserName: alice\r\n\r\nBackup codes: ask ops\r\n"

    def test_edit_entry_field_inserts_missing_after_last_field_line(self):
        raw = "Password1!\nusername: alice@example.invalid\nBackup codes: ask ops\n"
        updated = passclip._edit_entry_field(raw, "url", "https://mail.example.invalid")
        assert updated == (
            "Password1!\n"
            "username: alice@example.invalid\n"
            "url: https://mail.example.invalid\n"
            "Backup codes: ask ops\n"
        )
        assert passclip._edit_entry_field("onlypw", "username", "bob") == "onlypw\nusername: bob"

    def test_edit_menu_cancel_exits_1(self, monkeypatch, capsys, terminal):
        monkeypatch.setattr(sys, "argv", ["passclip", "edit", "web/github"])
        with (
            patch("passclip.get_all_entries", return_value=["web/github"]),
            patch("passclip.read_key", return_value="\r"),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert "Edit web/github:" in err
        assert "p password   u username   l url   o otp   e editor   Enter cancel" in err
        assert "Cancelled." in err

    def test_edit_field_password_enter_generates_copies_never_prints(
        self, isolated_environment, capsys, terminal
    ):
        gpg = isolated_environment / ".password-store" / "web" / "github.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"OLD-GPG")
        gen_pw = "NewGen!Pw#987654"
        raw = "oldpw\nusername: alice\n"

        def fake_ins(entry, content):
            gpg.write_bytes(b"NEW-GPG")
            return True, ""

        with (
            patch("passclip.get_all_entries", return_value=["web/github"]),
            patch("passclip.get_entry_raw", return_value=(raw, None)),
            patch("passclip.ask", return_value="") as ask_mock,
            patch("passclip.generate_password", return_value=gen_pw),
            patch("passclip._insert_entry", side_effect=fake_ins) as ins,
            patch("passclip.copy", return_value=True) as cp,
        ):
            cmd_edit(["web/github"], field="password")
        assert ask_mock.call_args.kwargs.get("secret") is True
        assert "web/github" in ask_mock.call_args.args[0]
        assert ins.call_args.args == ("web/github", f"{gen_pw}\nusername: alice\n")
        cp.assert_called_once_with(gen_pw, label="web/github: password")
        captured = capsys.readouterr()
        assert gen_pw not in captured.out
        assert gen_pw not in captured.err
        assert len(passclip._list_undo_records()) == 1

    def test_edit_field_empty_non_password_cancels(self, capsys, terminal):
        with (
            patch("passclip.get_all_entries", return_value=["web/github"]),
            patch("passclip.get_entry_raw", return_value=("pw\nusername: a\n", None)),
            patch("passclip.ask", return_value=""),
            patch("passclip._insert_entry") as ins,
        ):
            cmd_edit(["web/github"], field="username")
        ins.assert_not_called()
        assert "Cancelled." in capsys.readouterr().err
        assert passclip._ERROR_SEEN is True

    def test_edit_rejects_invalid_field_name(self, capsys, terminal):
        with patch("passclip.get_all_entries", return_value=["web/github"]):
            cmd_edit(["web/github"], field="bad key")
        assert passclip._ERROR_SEEN is True
        assert "invalid field" in capsys.readouterr().err.lower()

    def test_edit_editor_failure_and_unchanged_exit_1_with_no_undo_record(
        self, isolated_environment, monkeypatch, capsys, terminal
    ):
        gpg = isolated_environment / ".password-store" / "web" / "github.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"ORIG-GPG")

        # Non-zero exit from pass edit
        monkeypatch.setattr(sys, "argv", ["passclip", "edit", "web/github", "--editor"])
        with (
            patch("passclip.run_command", return_value=("", "editor failed", 1)),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        assert passclip._list_undo_records() == []

        # Exit 0 but file did not change
        with (
            patch("passclip.run_command", return_value=("", "", 0)),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        assert "was not changed" in capsys.readouterr().err.lower()
        assert passclip._list_undo_records() == []

        # Exit 0 and file changed keeps undo record
        def fake_edit(cmd, **_kwargs):
            assert cmd == ["pass", "edit", "web/github"]
            gpg.write_bytes(b"MODIFIED-GPG")
            return "", "", 0

        with patch("passclip.run_command", side_effect=fake_edit):
            main()
        assert len(passclip._list_undo_records()) == 1


class TestGenerateAndRmCommands:
    """`passwd -g` on existing entries, a failed copy, and `rm` with the exact name."""

    def test_generate_rotates_existing_copies_never_prints_and_makes_undo(
        self, isolated_environment, monkeypatch, capsys
    ):
        gpg = isolated_environment / ".password-store" / "web" / "github.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"OLD-GPG")
        new_pw = "Rot@ted#Pw2026!x"

        def fake_run(args, **_kwargs):
            assert args == ["pass", "generate", "-i", "-n", "--", "web/github", "24"]
            gpg.write_bytes(b"NEW-GPG")
            return f"The generated password is:\n{new_pw}\n", "", 0

        monkeypatch.setattr(
            sys, "argv", ["passclip", "passwd", "web/github", "--length", "24", "--no-symbols"]
        )
        with (
            patch("passclip.run_command", side_effect=fake_run),
            patch("passclip.get_entry_raw", return_value=(f"{new_pw}\notp: JBSW\n", None)),
            patch("passclip.copy", return_value=True) as cp,
        ):
            main()
        cp.assert_called_once_with(new_pw, label="web/github: password")
        captured = capsys.readouterr()
        assert new_pw not in captured.out
        assert new_pw not in captured.err
        assert len(passclip._list_undo_records()) == 1

    def test_generate_missing_entry_points_to_add_and_never_creates(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "-g", "web/nope"])
        with (
            patch("passclip.get_all_entries", return_value=["web/github"]),
            patch("passclip.run_command") as run,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        assert "passclip add" in capsys.readouterr().err
        run.assert_not_called()

    def test_generate_copy_failure_reports_change_and_exits_1_keeping_undo(
        self, isolated_environment, monkeypatch, capsys
    ):
        gpg = isolated_environment / ".password-store" / "web" / "github.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"OLD-GPG")

        def fake_run(args, **_kwargs):
            gpg.write_bytes(b"NEW-GPG")
            return "", "", 0

        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "-g", "web/github"])
        with (
            patch("passclip.run_command", side_effect=fake_run),
            patch("passclip.get_entry_raw", return_value=("NewPw12345!\n", None)),
            patch("passclip.copy", return_value=False),
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert "changed" in err.lower()
        assert "web/github" in err
        assert "NewPw12345!" not in err
        assert len(passclip._list_undo_records()) == 1

    def test_generate_non_exact_with_terminal_asks_and_can_cancel(
        self, isolated_environment, monkeypatch, capsys, terminal
    ):
        gpg = isolated_environment / ".password-store" / "web" / "github.gpg"
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_bytes(b"OLD-GPG")
        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "-g", "gith"])
        with (
            patch("passclip.confirm", return_value=False) as ask,
            patch("passclip.run_command") as run,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        assert ask.call_args.args[0] == "Replace the password of 'web/github'?"
        assert "Cancelled." in capsys.readouterr().err
        run.assert_not_called()

    def test_generate_rejects_clip_flag_and_short_length(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "web/github", "--clip"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2

        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "web/github", "--length", "4"])
        with (
            patch("passclip.run_command") as run,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        run.assert_not_called()

    @pytest.mark.parametrize("name", ["web", "github"])
    def test_rm_force_needs_the_exact_name(self, store, monkeypatch, name):
        store.put("web/github", "a\n")
        monkeypatch.setattr(sys, "argv", ["passclip", "rm", name, "--force"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        assert store.names() == ["web/github"]

    def test_rm_multi_word_with_terminal_shows_match_and_cancels_with_exit_1(
        self, isolated_environment, monkeypatch, capsys, terminal
    ):
        p = isolated_environment / ".password-store" / "work" / "github.gpg"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"cipher")
        monkeypatch.setattr(sys, "argv", ["passclip", "rm", "git", "work"])
        with (
            patch("passclip.get_entry_raw") as opened,
            patch("passclip.confirm", return_value=False) as ask,
            patch("passclip.run_command") as run,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        assert "work/github" in ask.call_args.args[0]
        err = capsys.readouterr().err
        assert "Cancelled." in err
        opened.assert_not_called()  # It would ask for the passphrase of the key.
        run.assert_not_called()

    def test_config_set_declined_cancels_with_exit_1(self, tmp_path, capsys, terminal):
        with (
            patch("passclip.confirm", return_value=False),
            patch("passclip.save_config") as save,
        ):
            cmd_config_set("pass_dir", str(tmp_path / "missing-dir"))
        save.assert_not_called()
        assert "Cancelled." in capsys.readouterr().err
        assert passclip._ERROR_SEEN is True


class TestRealWorldEntries:
    """Entries and names that `pass` accepts and other tools write."""

    @pytest.mark.parametrize("name", ["bank (old)", "a & b", "R$D!", "it's"])
    def test_names_pass_allows_can_be_changed_and_removed(self, store, name):
        store.put(name, "old\nusername: a\n")
        with patch("passclip.copy", return_value=True):
            cmd_passwd([name], generate=True, length=12)
        assert store.get(name) == b"G" * 12 + b"\nusername: a\n"
        cmd_rm([name], force=True)
        assert store.names() == []

    def test_get_on_a_folder_is_an_error(self, store, capsys):
        store.put("web/github", "pw\n")
        cmd_cat("web", field="password")
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "web/github" in captured.err
        assert store.calls == []

    @pytest.mark.parametrize("password", ["ab\x0ccd", "ab\rcd", "ab\x85cd", " spaced "])
    def test_first_line_ends_only_at_a_newline(self, store, capsys, password):
        store.put("x", f"{password}\nusername: a\n")
        cmd_cat("x", field="password")
        assert capsys.readouterr().out == f"{password}\n"

    @pytest.mark.parametrize(
        "field, value, expected",
        [
            ("username", "bob", b"pw\r\nUser-Name: x\r\nusername: bob\r\nnote\r\n"),
            ("url", "u", b"pw\r\nUser-Name: x\r\nusername: al\r\nurl: u\r\nnote\r\n"),
            ("password", "new", b"new\r\nUser-Name: x\r\nusername: al\r\nnote\r\n"),
        ],
    )
    def test_edit_keeps_windows_line_ends(self, store, terminal, field, value, expected):
        store.put("x", b"pw\r\nUser-Name: x\r\nusername: al\r\nnote\r\n")
        with patch("passclip.ask", return_value=value):
            cmd_edit(["x"], field=field)
        assert store.get("x") == expected

    def test_windows_line_ends_are_not_part_of_values(self, store, capsys):
        store.put("x", b"pw\r\nusername: al\r\n")
        cmd_cat("x", field="password")
        cmd_cat("x", field="username")
        assert capsys.readouterr().out == "pw\nal\n"

    def test_otp_add_leaves_one_otp_line_in_the_first_place(self, store, terminal):
        store.put("x", "pw\ntotp: OLD\nurl: u\notp: OLDER\nnote\n")
        with (
            patch("passclip._read_clipboard", return_value=None),
            patch("passclip.confirm", return_value=True),
            patch("passclip.ask", return_value="JBSWY3DPEHPK3PXP"),
            patch("passclip.copy"),
        ):
            cmd_otp_add(["x"])
        assert store.get("x") == b"pw\notp: JBSWY3DPEHPK3PXP\nurl: u\nnote\n"

    def test_empty_password_is_reported_not_copied(self, store, capsys):
        store.put("x", "\nusername: a\n")
        with patch("passclip._run_copy") as run_copy:
            passclip.smart_copy(["x"])
        run_copy.assert_not_called()
        assert "empty" in capsys.readouterr().err
        assert passclip._ERROR_SEEN

    def test_empty_search_does_not_pick_the_only_entry(self, store, terminal):
        store.put("only", "pw\n")
        with patch("passclip.ask", side_effect=["", ""]):
            assert passclip._resolve_entry([], "hint") == (None, False)

    @pytest.mark.parametrize("answer", ["0", "3", "99", "²"])
    def test_number_outside_the_list_is_searched_not_picked(self, terminal, answer):
        entries = ["web/a", "web/b"]
        with patch("passclip.ask", side_effect=[answer, ""]):
            assert passclip._choose_entry(entries, ["web"], entries, "hint") is None

    @pytest.mark.parametrize("command", [lambda w: cmd_passwd(w, generate=True), cmd_otp_add])
    def test_without_a_terminal_only_the_exact_name_is_changed(self, store, command):
        store.put("web/github", "pw\n")
        command(["gith"])
        assert passclip._ERROR_SEEN
        assert store.calls == []

    def test_typing_mistake_gets_a_suggestion(self, store, capsys):
        store.put("web/github", "pw\n")
        cmd_cat("web/gihtub")
        assert "web/github" in capsys.readouterr().err

    def test_failed_editor_that_saved_is_an_error_and_can_be_undone(self, store, terminal, capsys):
        store.put("x", "old\n")

        def fail_after_saving(*_args, **_kwargs):
            store.put("x", "new\n")
            return "", "git commit failed", 1

        with patch("passclip.run_command", side_effect=fail_after_saving):
            cmd_edit(["x"], editor=True)
        assert "git commit failed" in capsys.readouterr().err
        assert passclip._ERROR_SEEN
        passclip.cmd_undo(yes=True)
        assert store.get("x") == b"old\n"

    @pytest.mark.parametrize(
        ("content", "expected"),
        [
            ("pw\n", "pw\nnotes: PIN: 1\n"),
            ("pw\nold\nusername: al\n", "pw\nnotes: PIN: 1\nusername: al\n"),
            ("pw\r\nold\r\nusername: al\r\n", "pw\r\nnotes: PIN: 1\r\nusername: al\r\n"),
            ("pw\nNotes: old\nurl: x\n", "pw\nnotes: PIN: 1\nurl: x\n"),
            (
                "pw\nold\notpauth://totp/x?secret=A\n",
                "pw\nnotes: PIN: 1\notpauth://totp/x?secret=A\n",
            ),
        ],
    )
    def test_edit_notes_replaces_a_line_without_asking(self, store, terminal, content, expected):
        store.put("a", content)
        with patch("passclip.ask", return_value="PIN: 1"), patch("passclip.confirm") as confirm:
            passclip.cmd_edit(["a"], field="notes")
        assert store.get("a") == expected.encode()
        assert passclip.parse_entry(expected)["notes"].startswith("PIN: 1")
        confirm.assert_not_called()

    def test_edit_notes_asks_before_it_drops_several_lines(self, store, terminal, capsys):
        content = "pw\nnotes: a\nusername: al\none\n\nweb site: x\n"
        content += "otpauth://totp/x?secret=A\nnotes: b\n\n"
        store.put("a", content)
        with patch("passclip.ask") as ask, patch("passclip.confirm", return_value=False) as confirm:
            passclip.cmd_edit(["a"], field="Notes")
        assert "the 4 lines of notes in 'a'" in confirm.call_args[0][0]
        ask.assert_not_called()
        assert store.get("a") == content.encode()
        with (
            patch("passclip.ask", return_value="new"),
            patch("passclip.confirm", return_value=True),
        ):
            passclip.cmd_edit(["a"], field="Notes")
        expected = "pw\nnotes: new\nusername: al\notpauth://totp/x?secret=A\n\n"
        assert store.get("a") == expected.encode()
        assert "Updated Notes for 'a'" in capsys.readouterr().err
        passclip.cmd_undo(yes=True)
        assert store.get("a") == content.encode()

    @pytest.mark.parametrize(
        ("content", "value"),
        [
            (f"pw\nnotes: {OTP_URI}\n", "new"),
            ("pw\nold\n", OTP_URI),
            (f"pw\n{OTP_URI}\nold\n", f"{OTP_URI}&digits=8"),
        ],
    )
    def test_edit_notes_never_changes_the_code(self, store, terminal, capsys, content, value):
        store.put("a", content)
        with patch("passclip.ask", return_value=value):
            passclip.cmd_edit(["a"], field="notes")
        assert store.get("a") == content.encode()
        err = capsys.readouterr().err
        assert "would change the one-time code" in err
        assert "secret=" not in err

    def test_a_password_line_below_is_a_note(self, store, terminal, capsys):
        store.put("a", "first\npassword: second\nusername: al\n")
        cmd_cat("a", field="password")
        cmd_cat("a", field="notes")
        assert capsys.readouterr().out == "first\npassword: second\n\n"
        with patch("passclip.copy", return_value=True) as copy:
            cmd_passwd(["a"], generate=True)
        password = store.get("a").decode().split("\n")[0]
        assert password != "first"
        assert copy.call_args[0][0] == password
        with patch("passclip.ask", return_value="typed"):
            cmd_edit(["a"], field="password")
        assert store.get("a") == b"typed\npassword: second\nusername: al\n"

    def test_a_typed_note_does_not_replace_a_typed_field(self, store, terminal):
        answers = ["al", "pw", "username: eve", "PIN: 1", "email: a@example.com"]
        with (
            patch("passclip.ask", side_effect=answers),
            patch("passclip.read_key", side_effect=["n", "n", "n", "\r"]),
        ):
            passclip.cmd_add("a")
        data = passclip.parse_entry(store.get("a").decode())
        assert (data["username"], data["pin"]) == ("al", "1")
        assert (data["email"], data["notes"]) == ("a@example.com", "- username: eve\n")

    @pytest.mark.parametrize("name", [".hid", ".git/x", "web/.extensions/x"])
    def test_add_refuses_a_name_that_ls_would_not_show(self, store, monkeypatch, capsys, name):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"pw\n")))
        passclip.cmd_add(name, structured=False)
        assert "cannot be used" in capsys.readouterr().err
        assert store.names() == []

    @pytest.mark.parametrize(
        "field, answers", [("otp", ["not base32!", ""]), ("url", ["x" * 10_000_001])]
    )
    def test_edit_refuses_a_bad_value(self, store, terminal, field, answers):
        store.put("x", "pw\n")
        it = iter(answers)
        with patch("passclip._read_line", side_effect=lambda *_a: next(it)):
            cmd_edit(["x"], field=field)
        assert passclip._ERROR_SEEN
        assert store.get("x") == b"pw\n"

    def test_failed_folder_delete_stops_and_says_so(self, store, capsys):
        for name in ("web/a", "web/b"):
            store.put(name, "pw\n")
        store.fail = {"rm": "before"}
        cmd_rm(["web/"], force=True, recursive=True)
        err = capsys.readouterr().err
        assert "Could not delete 'web/a'" in err and "Deleted" not in err
        assert len(store.calls) == 1
        assert passclip._ERROR_SEEN

    def test_more_letters_narrow_the_list_already_shown(self, terminal, capsys):
        entries = ["old/git-c", "web/git-a", "web/git-b", "web/mail-b"]
        with patch("passclip.ask", side_effect=["git", ""]):
            passclip._choose_entry(entries[1:], ["web"], entries, "hint")
        with patch("passclip.ask", side_effect=["git", "-b"]):
            assert passclip._choose_entry(entries[1:], ["web"], entries, "hint") == "web/git-b"
        assert "old/git-c" not in capsys.readouterr().err

    @pytest.mark.parametrize(
        "fields, copied", [("username: a\nemail: b\n", ["a"]), ("email: b\n", ["b"]), ("", [])]
    )
    def test_user_flag_copies_username_or_email(self, store, fields, copied):
        store.put("x", f"pw\n{fields}")
        with patch("passclip.copy", return_value=True) as cp:
            passclip.smart_copy(["x", "-u"])
        assert [call.args[0] for call in cp.call_args_list] == copied
        assert passclip._ERROR_SEEN is not bool(copied)


class TestSearchRetry:
    """A search with no match asks for another word when stdin and stderr are terminals."""

    @pytest.fixture
    def tty_pair(self, monkeypatch):
        monkeypatch.setattr(passclip, "_has_terminal", lambda: True)
        monkeypatch.setattr(passclip, "_is_tty", lambda _s: True)

    def test_shows_close_matches_and_replaces_first_words(self, store, tty_pair, capsys):
        store.put("web/github", "gh-pw\n")
        store.put("web/helpdesk", "hd-pw\n")
        answers = iter(["helpdesk"])
        with (
            patch("passclip._read_line", side_effect=lambda *_a: next(answers)),
            patch("passclip.copy", return_value=True) as cp,
            patch("passclip._post_copy_menu"),
        ):
            passclip.smart_copy(["gihtub"])
        assert passclip._ERROR_SEEN is False
        cp.assert_called_once_with("hd-pw", label="web/helpdesk: password")
        err = capsys.readouterr().err
        assert "No entries matching 'gihtub'." in err
        assert "web/github" in err

    def test_retry_with_multiple_matches_opens_chooser(self, store, tty_pair):
        store.put("web/github", "gh-pw\n")
        store.put("web/gmail", "gm-pw\n")
        answers = iter(["web", "2"])
        with (
            patch("passclip._read_line", side_effect=lambda *_a: next(answers)),
            patch("passclip.copy", return_value=True) as cp,
            patch("passclip._post_copy_menu"),
        ):
            passclip.smart_copy(["zzz"])
        assert passclip._ERROR_SEEN is False
        cp.assert_called_once_with("gh-pw", label="web/github: password")

    def test_enter_cancels_and_copies_nothing(self, store, tty_pair, capsys):
        store.put("web/github", "gh-pw\n")
        with (
            patch("passclip._read_line", side_effect=[""]),
            patch("passclip.copy") as cp,
        ):
            passclip.smart_copy(["zzz"])
        assert passclip._ERROR_SEEN is True
        cp.assert_not_called()
        assert "Cancelled." in capsys.readouterr().err

    def test_rm_confirms_after_retry(self, store, tty_pair, capsys):
        store.put("web/helpdesk", "hd-pw\n")
        answers = iter(["helpdesk", "n"])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            cmd_rm(["zzz"])
        assert passclip._ERROR_SEEN is True
        assert store.get("web/helpdesk") == b"hd-pw\n"
        assert "Cancelled." in capsys.readouterr().err

        passclip._ERROR_SEEN = False
        answers = iter(["helpdesk", "y"])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            cmd_rm(["zzz"])
        assert passclip._ERROR_SEEN is False
        assert store.names() == []

    def test_generate_confirms_after_retry_even_for_exact_name(self, store, tty_pair, capsys):
        store.put("web/helpdesk", "old-pw\n")
        answers = iter(["web/helpdesk", "n"])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            cmd_passwd(["zzz"], generate=True)
        assert passclip._ERROR_SEEN is True
        assert store.get("web/helpdesk") == b"old-pw\n"

        passclip._ERROR_SEEN = False
        answers = iter(["web/helpdesk", "y"])
        with (
            patch("passclip._read_line", side_effect=lambda *_a: next(answers)),
            patch("passclip.copy", return_value=True),
        ):
            cmd_passwd(["zzz"], generate=True, length=12)
        assert passclip._ERROR_SEEN is False
        assert store.get("web/helpdesk") == b"G" * 12 + b"\n"

    def test_edit_and_otp_recover_on_retry(self, store, tty_pair):
        store.put("web/helpdesk", "pw\nusername: old\notp: JBSWY3DPEHPK3PXP\n")
        answers = iter(["helpdesk", "newuser"])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            cmd_edit(["zzz"], field="username")
        assert passclip._ERROR_SEEN is False
        assert b"username: newuser\n" in store.get("web/helpdesk")

        answers = iter(["helpdesk"])
        with (
            patch("passclip._read_line", side_effect=lambda *_a: next(answers)),
            patch("passclip.copy", return_value=True) as cp,
        ):
            cmd_otp(["zzz"])
        assert passclip._ERROR_SEEN is False
        cp.assert_called_once()

    def test_does_not_ask_when_stderr_not_tty_or_no_terminal(self, store, monkeypatch):
        store.put("web/github", "pw\n")
        # stdin is tty, stderr is redirected
        monkeypatch.setattr(passclip, "_has_terminal", lambda: True)
        monkeypatch.setattr(passclip, "_is_tty", lambda _s: False)
        with patch("passclip._read_line") as read_line:
            passclip.smart_copy(["zzz"])
        assert passclip._ERROR_SEEN is True
        read_line.assert_not_called()

        # neither is tty
        passclip._ERROR_SEEN = False
        monkeypatch.setattr(passclip, "_has_terminal", lambda: False)
        with patch("passclip._read_line") as read_line:
            passclip.smart_copy(["zzz"])
        assert passclip._ERROR_SEEN is True
        read_line.assert_not_called()

    def test_does_not_ask_for_empty_store_or_rm_force(self, store, tty_pair):
        with patch("passclip._read_line") as read_line:
            passclip.smart_copy(["zzz"])
        assert passclip._ERROR_SEEN is True
        read_line.assert_not_called()

        passclip._ERROR_SEEN = False
        store.put("web/github", "pw\n")
        with patch("passclip._read_line") as read_line:
            cmd_rm(["zzz"], force=True)
        assert passclip._ERROR_SEEN is True
        read_line.assert_not_called()


class TestAddAndOtpRetry:
    """Typed names in add and OTP secrets in edit and otp --add ask again on bad input."""

    def test_add_bad_name_and_symlink_retry_then_save(self, store, tmp_path, terminal, capsys):
        outside = tmp_path / "outside"
        outside.write_text("mine")
        (store.root / "link.gpg").symlink_to(outside)
        answers = iter(["../x", "link", "web/new", "al", "pw-1"])
        with (
            patch("passclip._read_line", side_effect=lambda *_a: next(answers)),
            patch("passclip.read_key", return_value="\r"),
        ):
            cmd_add()
        assert passclip._ERROR_SEEN is False
        assert store.get("web/new") == b"pw-1\nusername: al\n"
        assert outside.read_text() == "mine"
        err = capsys.readouterr().err
        assert "cannot contain '..'" in err and "link" in err

    def test_add_bad_name_then_enter_cancels(self, store, terminal, capsys):
        answers = iter(["../x", ""])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            cmd_add()
        assert passclip._ERROR_SEEN is True
        assert store.names() == []
        assert "Cancelled." in capsys.readouterr().err

    @pytest.mark.parametrize("existing", ["web/gmail", ".hid/x", "folder/x"])
    def test_add_taken_name_no_asks_again_and_enter_cancels(self, store, terminal, existing):
        store.put("web/gmail", "old\n")
        store.put(".hid/x", "old\n")
        store.put("web/x", "old\n")
        (store.root / "folder").symlink_to("web")

        answers = iter([existing, "n", "web/other", "al", "pw-2"])
        with (
            patch("passclip._read_line", side_effect=lambda *_a: next(answers)),
            patch("passclip.read_key", return_value="\r"),
        ):
            cmd_add()
        assert passclip._ERROR_SEEN is False
        assert store.get("web/other") == b"pw-2\nusername: al\n"
        assert store.get(existing) == b"old\n"

        # Declining Replace then pressing Enter cancels without changing anything
        answers = iter([existing, "n", ""])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            cmd_add()
        assert passclip._ERROR_SEEN is True
        assert store.get(existing) == b"old\n"

    def test_add_taken_name_yes_replaces_without_asking_twice(self, store, terminal):
        store.put("web/gmail", "old\n")
        answers, prompts = iter(["web/gmail", "y", "al", "pw-new"]), []

        def read_line(label, _secret):
            prompts.append(label)
            return next(answers)

        with (
            patch("passclip._read_line", side_effect=read_line),
            patch("passclip.read_key", return_value="\r"),
        ):
            cmd_add()
        assert passclip._ERROR_SEEN is False
        assert sum("Replace?" in p for p in prompts) == 1
        assert store.get("web/gmail") == b"pw-new\nusername: al\n"
        assert len(passclip._list_undo_records()) == 1

    def test_add_cli_name_and_no_terminal_do_not_retry(self, store, terminal):
        store.put("web/gmail", "old\n")
        with patch("passclip._read_line") as read_line:
            cmd_add("../x")
        assert passclip._ERROR_SEEN is True
        read_line.assert_not_called()

        passclip._ERROR_SEEN = False
        answers = iter(["n"])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            cmd_add("web/gmail")
        assert passclip._ERROR_SEEN is True
        assert store.get("web/gmail") == b"old\n"

    @pytest.mark.parametrize("field", ["otp", "totp", "otpauth"])
    def test_edit_bad_otp_retries_without_echoing_secret_and_enter_cancels(
        self, store, terminal, capsys, field
    ):
        store.put("web/gmail", "pw\n")
        bad = "MY-SECRET-TYPO!"
        answers = iter([bad, "ABCDEF", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", OTP])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            cmd_edit(["web/gmail"], field=field)
        assert passclip._ERROR_SEEN is False
        assert f"{field}: {OTP}\n".encode() in store.get("web/gmail")
        err = capsys.readouterr().err
        assert "Invalid OTP secret" in err
        assert bad not in err and "ABCDEF" not in err

        # Invalid then Enter cancels and leaves entry unchanged
        before = store.get("web/gmail")
        answers = iter([bad, ""])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            cmd_edit(["web/gmail"], field=field)
        assert passclip._ERROR_SEEN is True
        assert store.get("web/gmail") == before
        err = capsys.readouterr().err
        assert bad not in err and "Cancelled." in err

    def test_otp_add_bad_secret_retries_without_echoing_and_enter_cancels(
        self, store, terminal, capsys
    ):
        store.put("web/helpdesk", "pw\n")
        bad = "BAD-OTP-TYPO!"
        answers = iter([bad, OTP])
        with (
            patch("passclip._read_clipboard", return_value=None),
            patch("passclip._read_line", side_effect=lambda *_a: next(answers)),
            patch("passclip.copy", return_value=True),
        ):
            cmd_otp_add(["web/helpdesk"])
        assert passclip._ERROR_SEEN is False
        assert f"otp: {OTP}\n".encode() in store.get("web/helpdesk")
        err = capsys.readouterr().err
        assert "Invalid OTP secret" in err and bad not in err

        # Invalid then Enter cancels and leaves entry unchanged
        store.put("web/clean", "pw\n")
        answers = iter([bad, ""])
        with (
            patch("passclip._read_clipboard", return_value=None),
            patch("passclip._read_line", side_effect=lambda *_a: next(answers)),
        ):
            cmd_otp_add(["web/clean"])
        assert passclip._ERROR_SEEN is True
        assert store.get("web/clean") == b"pw\n"
        err = capsys.readouterr().err
        assert bad not in err and "Cancelled." in err

    def test_edit_and_otp_add_without_terminal_ask_nothing(self, store):
        store.put("web/gmail", "pw\n")
        with patch("passclip._read_line") as read_line, pytest.raises(SystemExit) as exc:
            cmd_edit(["web/gmail"], field="otp")
        assert exc.value.code == 2
        read_line.assert_not_called()

        with (
            patch("passclip._read_clipboard", return_value=None),
            patch("passclip._read_line") as read_line,
            pytest.raises(SystemExit) as exc,
        ):
            cmd_otp_add(["web/gmail"])
        assert exc.value.code == 2
        read_line.assert_not_called()


class TestLinuxNames:
    """cat, passwd, find, trailing-slash ls, and removed old command names."""

    def test_cat_never_guesses_even_in_terminal(self, store, monkeypatch, capsys):
        store.put("web/github", "s3cr3t\nusername: alice\n")
        monkeypatch.setattr(passclip, "_has_terminal", lambda: True)
        monkeypatch.setattr(passclip, "_is_tty", lambda _s: True)
        monkeypatch.setattr(sys, "argv", ["passclip", "cat", "github"])
        with patch("passclip._read_line") as read_line, pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        read_line.assert_not_called()
        out, err = capsys.readouterr()
        assert out == ""
        assert "web/github" in err

    def test_passwd_typed_enter_generate_flags_and_no_terminal(
        self, store, monkeypatch, terminal, capsys
    ):
        store.put("web/github", "oldpw\nusername: alice\n")
        # Typed password (hidden, keeps rest, undo says passwd)
        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "github"])
        with patch("passclip._read_line", side_effect=["typed-pw-1"]):
            main()
        assert store.get("web/github") == b"typed-pw-1\nusername: alice\n"
        out, err = capsys.readouterr()
        assert "typed-pw-1" not in out + err
        assert passclip._list_undo_records()[0][1]["action"] == "passwd"

        # Enter generates and copies, keeps rest
        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "web/github"])
        with (
            patch("passclip._read_line", side_effect=[""]),
            patch("passclip.copy", return_value=True) as cp,
        ):
            main()
        new_pw = store.get("web/github").decode().splitlines()[0]
        assert new_pw != "typed-pw-1" and len(new_pw) == 20
        assert store.get("web/github").endswith(b"\nusername: alice\n")
        cp.assert_called_once_with(new_pw, label="web/github: password")
        assert passclip._list_undo_records()[0][1]["action"] == "passwd"

        # --length and -n imply -g and work without a terminal
        monkeypatch.setattr(passclip, "_has_terminal", lambda: False)
        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "web/github", "--length", "32"])
        with patch("passclip.copy", return_value=True):
            main()
        assert store.get("web/github") == b"G" * 32 + b"\nusername: alice\n"
        assert passclip._list_undo_records()[0][1]["action"] == "passwd"

        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "-n", "web/github"])
        with patch("passclip.copy", return_value=True):
            main()
        assert ["pass", "generate", "-i", "-n", "--", "web/github", "20"] in store.calls

        # Without terminal and without -g: exit 2 naming -g, nothing changed
        before = store.get("web/github")
        monkeypatch.setattr(sys, "argv", ["passclip", "passwd", "web/github"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        assert "-g" in capsys.readouterr().err
        assert store.get("web/github") == before

    def test_ls_and_find_trailing_slash_matches_from_start(self, store, monkeypatch, capsys):
        for name in ("web/github", "web/gmail", "myweb/blog", "old/forum"):
            store.put(name, "pw\n")
        monkeypatch.setattr(sys, "argv", ["passclip", "ls", "web/"])
        main()
        assert capsys.readouterr().out.splitlines() == ["web/github", "web/gmail"]

        monkeypatch.setattr(sys, "argv", ["passclip", "find", "WEB/", "git"])
        main()
        assert capsys.readouterr().out.splitlines() == ["web/github"]

        monkeypatch.setattr(sys, "argv", ["passclip", "ls"])
        main()
        ls_out = capsys.readouterr().out
        monkeypatch.setattr(sys, "argv", ["passclip", "find"])
        main()
        assert capsys.readouterr().out == ls_out

    @pytest.mark.parametrize(
        "old,new",
        [
            ("get", "passclip cat"),
            ("show", "passclip cat"),
            ("insert", "passclip add"),
            ("delete", "passclip rm"),
            ("generate", "passclip passwd -g"),
            ("gen", "passclip passwd -g"),
            ("archive", "passclip mv"),
        ],
    )
    def test_old_names_print_replacement_and_exit_2(self, monkeypatch, capsys, old, new):
        for extra in (["web/github"], ["--help"], []):
            monkeypatch.setattr(sys, "argv", ["passclip", old, *extra])
            with patch("passclip.copy") as cp, pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 2
            out, err = capsys.readouterr()
            assert out == "" and new in err
            cp.assert_not_called()


class TestMvAndCp:
    """mv and cp: entry/folder resolution, refusals, confirmations, leftovers, and undo."""

    @staticmethod
    def snapshot(store):
        return {
            str(p.relative_to(store.root)): p.read_bytes()
            for p in sorted(store.root.rglob("*"))
            if p.is_file() and ".git" not in p.parts
        }

    def test_mv_and_cp_entries_folders_and_undo(self, store, monkeypatch):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        store.put("web/github", "gh-pw\nusername: alice\n")
        store.put("web/gmail", "gm-pw\n")
        store.put("old/forum", "fm-pw\n")
        before = self.snapshot(store)

        # Single entry mv + undo + second undo
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web/github", "dev/gh"])
        main()
        assert store.get("web/github") is None
        assert store.get("dev/gh") == b"gh-pw\nusername: alice\n"
        passclip.cmd_undo(yes=True)
        assert self.snapshot(store) == before
        assert not (store.root / "dev").exists()

        # Move into existing folder with and without trailing slash
        for target in ("old", "old/"):
            monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web/gmail", target])
            main()
            assert store.get("old/gmail") == b"gm-pw\n"
            assert store.get("web/gmail") is None
            passclip.cmd_undo(yes=True)
            assert self.snapshot(store) == before

        # Move folder to new name (removes empty old folder) and undo
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web", "sites"])
        main()
        assert not (store.root / "web").exists()
        assert store.get("sites/github") == b"gh-pw\nusername: alice\n"
        assert store.get("sites/gmail") == b"gm-pw\n"
        passclip.cmd_undo(yes=True)
        assert self.snapshot(store) == before

        # Move folder into existing folder -> old/web/*
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web", "old"])
        main()
        assert store.get("old/web/gmail") == b"gm-pw\n"
        passclip.cmd_undo(yes=True)
        assert self.snapshot(store) == before

        # Copy single entry and undo
        monkeypatch.setattr(sys, "argv", ["passclip", "cp", "web/github", "web/gh2"])
        main()
        assert store.get("web/github") == b"gh-pw\nusername: alice\n"
        assert store.get("web/gh2") == b"gh-pw\nusername: alice\n"
        passclip.cmd_undo(yes=True)
        assert self.snapshot(store) == before

        # Copy folder needs -r; cp -r copies and undo removes the copies
        monkeypatch.setattr(sys, "argv", ["passclip", "cp", "web", "copy"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        assert self.snapshot(store) == before

        monkeypatch.setattr(sys, "argv", ["passclip", "cp", "-r", "web", "copy"])
        main()
        assert store.get("copy/github") == b"gh-pw\nusername: alice\n"
        assert store.get("web/github") == b"gh-pw\nusername: alice\n"
        passclip.cmd_undo(yes=True)
        assert self.snapshot(store) == before

    @pytest.mark.parametrize("verb", ["mv", "cp"])
    def test_names_that_add_would_refuse_can_be_renamed(self, store, monkeypatch, verb):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        store.put("bank (old)", "one\n")
        store.put("box/R$D & co", "two\n")
        monkeypatch.setattr(sys, "argv", ["passclip", verb, "bank (old)", "bank"])
        main()
        assert store.get("bank") == b"one\n"
        options = ["-r"] if verb == "cp" else []
        monkeypatch.setattr(sys, "argv", ["passclip", verb, *options, "box", "crate"])
        main()
        assert store.get("crate/R$D & co") == b"two\n"

    @pytest.mark.parametrize("target", ["x" * 251, "é" * 126, "/".join(["x" * 100] * 2)])
    def test_target_that_is_too_long(self, store, monkeypatch, capsys, target):
        store.put("web/github", "gh-pw\n")
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web/github", target])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        assert "too long" in capsys.readouterr().err
        assert store.names() == ["web/github"]

    def test_entry_beats_folder_and_trailing_slash_picks_folder(self, store, monkeypatch):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        store.put("web", "top-pw\n")
        store.put("web/a", "sub-pw\n")

        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web", "solo"])
        main()
        assert store.get("solo") == b"top-pw\n"
        assert store.get("web/a") == b"sub-pw\n"
        passclip.cmd_undo(yes=True)

        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web/", "dir2"])
        main()
        assert store.get("web") == b"top-pw\n"
        assert store.get("dir2/a") == b"sub-pw\n"
        passclip.cmd_undo(yes=True)
        assert store.get("web") == b"top-pw\n" and store.get("web/a") == b"sub-pw\n"

    def test_existing_target_asks_or_requires_force_and_undo_restores_both(
        self, store, monkeypatch, capsys
    ):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        store.put("web/github", "gh-pw\n")
        store.put("web/gmail", "gm-pw\n")
        before = self.snapshot(store)

        # Without terminal -> exit 2 naming -f, store unchanged
        for verb in ("mv", "cp"):
            monkeypatch.setattr(sys, "argv", ["passclip", verb, "web/github", "web/gmail"])
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 2
            assert "-f" in capsys.readouterr().err
            assert self.snapshot(store) == before

        # With terminal, answering No -> exit 1, store unchanged
        monkeypatch.setattr(passclip, "_has_terminal", lambda: True)
        for verb in ("mv", "cp"):
            monkeypatch.setattr(sys, "argv", ["passclip", verb, "web/github", "web/gmail"])
            with (
                patch("passclip._read_line", return_value="n") as read_line,
                pytest.raises(SystemExit) as exc,
            ):
                main()
            assert exc.value.code == 1
            assert "web/gmail" in read_line.call_args.args[0]
            assert self.snapshot(store) == before

        # Answering Yes replaces and undo restores both entries
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web/github", "web/gmail"])
        with patch("passclip._read_line", side_effect=["y"]):
            main()
        assert store.get("web/github") is None and store.get("web/gmail") == b"gh-pw\n"
        passclip.cmd_undo(yes=True)
        assert self.snapshot(store) == before

        # -f skips confirm (even without terminal) and undo restores original
        monkeypatch.setattr(passclip, "_has_terminal", lambda: False)
        monkeypatch.setattr(sys, "argv", ["passclip", "cp", "-f", "web/github", "web/gmail"])
        main()
        assert store.get("web/github") == b"gh-pw\n" and store.get("web/gmail") == b"gh-pw\n"
        passclip.cmd_undo(yes=True)
        assert self.snapshot(store) == before

    @pytest.mark.parametrize(
        "argv",
        [
            ["mv", "web/github", "web/github"],
            ["cp", "web/github", "web/github"],
            ["mv", "web/github", "web"],
            ["mv", "web/github", "web/"],
            ["mv", "web", "web"],
            ["mv", "web", "web/in"],
            ["cp", "-r", "web", "web/in"],
            ["mv", "github", "other"],
            ["mv", "web/none", "other"],
            ["mv", "web/github", "../x"],
            ["mv", "web/github", "--", "-x"],
            ["mv", "web/github", "."],
            ["mv", "web/github", "a//b"],
            ["mv", "web/github", ".hidden"],
            ["mv", "web/github", ".git/x"],
            ["mv", "web/github", "web/.git/x"],
            ["mv", "web/github", ".extensions/x"],
            ["mv", "web/github", "old"],  # old/github/ is a folder
            ["mv", "web", "dup"],  # dup/web/ already exists as a folder
            ["mv", "link", "dest"],
            ["mv", "web/github", "link"],
            ["mv", "web/github", "dirlink/x"],
            ["mv", "web/github", "plainfile/x"],
        ],
    )
    def test_refusals_leave_store_unchanged(self, store, tmp_path, monkeypatch, capsys, argv):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        store.put("web/github", "gh-pw\n")
        store.put("old/github/sub", "sub-pw\n")
        store.put("dup/web/existing", "ex-pw\n")
        outside = tmp_path / "outside"
        outside.write_text("mine")
        (store.root / "link.gpg").symlink_to(outside)
        (store.root / "dirlink").symlink_to("web")
        (store.root / "plainfile").write_text("not a dir")
        passclip._check_recipients()
        before = self.snapshot(store)

        monkeypatch.setattr(sys, "argv", ["passclip", *argv])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        assert self.snapshot(store) == before
        assert capsys.readouterr().err

    def test_refuses_different_gpg_id_and_folder_with_own_gpg_id(self, store, monkeypatch, capsys):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        (store.root / "team").mkdir()
        (store.root / "team" / ".gpg-id").write_text("other@example.invalid\n")
        store.put("web/github", "gh-pw\n")
        passclip._check_recipients()
        before = self.snapshot(store)

        for argv in (
            ["mv", "web/github", "team/"],
            ["cp", "web/github", "team/"],
            ["mv", "team", "t2"],
        ):
            monkeypatch.setattr(sys, "argv", ["passclip", *argv])
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 1
            assert self.snapshot(store) == before
            assert f"pass {argv[0]}" in capsys.readouterr().err

    def test_leftover_files_keeping_old_folder_alive_are_reported(self, store, monkeypatch, capsys):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        store.put("web/github", "gh-pw\n")
        (store.root / "web" / "notes.txt").write_text("keep")

        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web", "sites"])
        main()
        assert store.get("sites/github") == b"gh-pw\n"
        assert (store.root / "web" / "notes.txt").exists()
        assert "web/notes.txt" in capsys.readouterr().err

    def test_partial_failure_names_entry_and_undo_restores_rest(self, store, monkeypatch, capsys):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        store.put("web/a", "pw-a\n")
        store.put("web/b", "pw-b\n")
        before = self.snapshot(store)
        real_run = store.run

        def fail_second(argv, *args, **kwargs):
            if argv[:2] == ["pass", "mv"] and "web/b" in argv:
                return b"", "disk full", 1
            return real_run(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", fail_second)
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web", "sites"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert "web/b" in err and "Earlier entries already changed" in err

        monkeypatch.setattr(passclip, "_run", real_run)
        passclip.cmd_undo(yes=True)
        assert self.snapshot(store) == before

    def test_slash_makes_a_new_folder(self, store, monkeypatch):
        store.put("web/github", "gh-pw\n")
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web/github", "work/"])
        main()
        assert store.names() == ["work/github"]

    def test_pass_that_fails_after_the_move_is_reported(self, store, monkeypatch, capsys):
        store.put("web/github", "gh-pw\n")
        store.fail["mv"] = "after"
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web/github", "gh"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        assert "passclip undo" in capsys.readouterr().err

    @pytest.mark.parametrize("verb", ["mv", "cp"])
    def test_a_signature_that_fails_stops_it_first(self, store, monkeypatch, capsys, verb):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        store.put("web/github", "gh-pw\n")
        monkeypatch.setenv("PASSWORD_STORE_SIGNING_KEY", "A" * 40)
        real = store.run

        def run(argv, *args, **kwargs):
            return (b"", "bad", 1) if "--verify" in argv else real(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", run)
        monkeypatch.setattr(sys, "argv", ["passclip", verb, "web/github", "gh"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        assert "Nothing was changed" in capsys.readouterr().err
        assert store.names() == ["web/github"]
        monkeypatch.setenv("PASSWORD_STORE_KEY", "me@example.invalid")  # `pass` checks none then
        main()
        assert "gh" in store.names()

    def test_a_link_with_other_letters_is_not_another_spelling(self, store):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        if (store.root / ".GPG-ID").exists():
            pytest.skip("this disk ignores case")
        store.put("web/github", "gh-pw\n")
        (store.root / "Web").symlink_to("web")
        assert not passclip._is_other_spelling(store.root, "web/github.gpg", "Web/github.gpg")

    def test_a_failure_that_changed_nothing_does_not_point_to_undo(
        self, store, monkeypatch, capsys
    ):
        store.put("web/github", "gh-pw\n")
        store.fail["mv"] = "before"
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web/github", "gh"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert "Could not move" in err and "undo" not in err
        assert passclip._list_undo_records() == []

    def test_post_check_catches_silent_pass_failure(self, store, monkeypatch, capsys):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        store.put("web/github", "gh-pw\n")
        real_run = store.run

        def silent_noop(argv, *args, **kwargs):
            if argv[:2] == ["pass", "mv"]:
                return b"", "", 0
            return real_run(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", silent_noop)
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", "web/github", "dev/gh"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        assert capsys.readouterr().err


@pytest.fixture
def ignores_case(store, monkeypatch):
    """A store on a file system that takes 'A' and 'a' for one file, as on a Mac.

    Elsewhere the calls that passclip and FakeStore make are led to the file as it is spelled.
    """
    (store.root / ".gpg-id").write_text("me@example.invalid\n")
    if (store.root / ".GPG-ID").exists():
        return store

    def spelled(path):
        if not isinstance(path, (str, Path)) or not Path(path).is_relative_to(store.root):
            return path
        here = str(store.root)
        for part in Path(path).relative_to(store.root).parts:
            names = os.listdir(here) if os.path.isdir(here) else []
            alike = [name for name in names if passclip._fold(name) == passclip._fold(part)]
            here = os.path.join(here, alike[0] if alike else part)
        return here

    real = {name: getattr(os, name) for name in ("stat", "lstat", "mkdir", "unlink", "replace")}
    real_open = io.open

    def replace(old, new):
        old, there = spelled(old), spelled(new)
        if there != old and os.path.lexists(there):
            real["unlink"](there)
        real["replace"](old, os.path.join(os.path.dirname(there), os.path.basename(new)))

    for name in ("stat", "lstat", "mkdir", "unlink"):
        call = real[name]
        monkeypatch.setattr(os, name, lambda p, *a, _call=call, **k: _call(spelled(p), *a, **k))
    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(io, "open", lambda p, *a, **k: real_open(spelled(p), *a, **k))
    return store


class TestFileSystemThatIgnoresCase:
    def run(self, monkeypatch, *argv):
        monkeypatch.setattr(sys, "argv", ["passclip", *argv])
        main()

    @pytest.mark.parametrize("old,new", [("web/github", "web/GitHub"), ("café", "CAFE\u0301")])
    def test_mv_changes_the_letters_of_a_name(self, ignores_case, monkeypatch, capsys, old, new):
        store = ignores_case
        store.put(old, "pw\n")
        self.run(monkeypatch, "mv", old, new)
        assert store.names() == [new]
        assert store.get(new) == b"pw\n"
        moves = [argv[-2:] for argv in store.calls if argv[:2] == ["pass", "mv"]]
        assert len(moves) == 2 and [old, new] not in moves  # git misses it in one step
        err = capsys.readouterr().err
        assert f"passclip mv {shlex.join([new, old])}" in err
        assert passclip._list_undo_records() == []

    def test_undo_after_only_the_first_step(self, ignores_case, monkeypatch, capsys):
        store = ignores_case
        store.put("web/github", "pw\n")
        real_run = store.run

        def fail_second(argv, *args, **kwargs):
            if argv[:2] == ["pass", "mv"] and argv[-1] == "web/GitHub":
                return b"", "disk full", 1
            return real_run(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", fail_second)
        with pytest.raises(SystemExit) as exc:
            self.run(monkeypatch, "mv", "web/github", "web/GitHub")
        assert exc.value.code == 1
        assert "passclip undo" in capsys.readouterr().err
        passclip.cmd_undo(yes=True)
        assert store.names() == ["web/github"]
        assert store.get("web/github") == b"pw\n"

    @pytest.mark.parametrize(
        "argv,message",
        [
            (["cp", "web/github", "web/GitHub"], "onto itself"),
            (["cp", "-f", "web/github", "web/GitHub"], "onto itself"),
            (["mv", "web/github", "Web/github"], "onto itself"),
            (["mv", "web", "Web"], "same folder"),
            (["mv", "web/", "WEB/"], "same folder"),
            (["cp", "-r", "web", "Web"], "same folder"),
        ],
    )
    def test_refuses_what_would_change_nothing(
        self, ignores_case, monkeypatch, capsys, argv, message
    ):
        store = ignores_case
        store.put("web/github", "pw\n")
        with pytest.raises(SystemExit) as exc:
            self.run(monkeypatch, *argv)
        assert exc.value.code == 1
        assert message in capsys.readouterr().err
        assert store.names() == ["web/github"]
        assert not any(argv[0] == "pass" for argv in store.calls)

    def test_another_entry_is_still_not_replaced_without_a_question(
        self, ignores_case, monkeypatch
    ):
        store = ignores_case
        store.put("web/github", "pw\n")
        store.put("web/new", "new\n")
        with pytest.raises(SystemExit) as exc:
            self.run(monkeypatch, "mv", "web/new", "web/GitHub")
        assert exc.value.code == 2
        assert store.get("web/github") == b"pw\n"

    def test_import_keeps_names_apart(self, ignores_case, tmp_path):
        text = "name,password,passclip\nShop,pw-1,Shop\nshop,pw-2,shop\nSHOP,pw-3,SHOP\n"
        cmd_import(_write_csv(tmp_path, "x.csv", text))
        assert ignores_case.names() == ["SHOP-3", "Shop", "shop-2"]
        got = [ignores_case.get(name) for name in ("Shop", "shop-2", "SHOP-3")]
        assert got == [b"pw-1\n", b"pw-2\n", b"pw-3\n"]

    def test_pass_gets_the_letters_that_are_on_the_disk(self, ignores_case, monkeypatch):
        store = ignores_case
        store.put("web/GitHub", "old\n")
        store.put("a", "1\n")
        store.put("b", "2\n")
        self.run(monkeypatch, "mv", "-f", "a", "WEB/github")
        self.run(monkeypatch, "cp", "b", "Web/new")
        assert passclip._insert_entry("WEB/GITHUB", "3\n") == (True, "")
        names = [argv[-1] for argv in store.calls if argv[:1] == ["pass"]]
        assert names == ["web/GitHub", "web/new", "web/GitHub"]
        assert passclip._remove_entry("web/github") == (True, "")
        assert store.calls[-1][-1] == "web/GitHub"
        assert store.names() == ["b", "web/new"]

    def test_the_disk_decides_what_is_the_same_name(self, ignores_case, monkeypatch, tmp_path):
        """vfat ignores case, but keeps 'ß' and 'ss' apart, and both ways to write 'é'."""
        store = ignores_case
        monkeypatch.setattr(os.path, "samefile", lambda a, b: str(a).lower() == str(b).lower())
        store.put("bank/strasse", "old\n")
        assert passclip._entry_on_disk("BANK/STRASSE") == "bank/strasse"
        assert passclip._entry_on_disk("bank/straße") == "bank/straße"

    def test_undo_goes_on_after_the_letters_changed(self, ignores_case, monkeypatch):
        store = ignores_case
        store.put("web/github", "old\n")
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"new\n")))
        passclip.cmd_add("web/github", structured=False, force=True)
        self.run(monkeypatch, "mv", "web/github", "web/GitHub")
        store.calls.clear()
        passclip.cmd_undo(yes=True)
        assert [argv[-1] for argv in store.calls if argv[0] == "pass"] == ["web/GitHub"]
        assert store.get("web/GitHub") == b"old\n"

    def test_a_folder_of_the_same_name_is_in_the_way(self, ignores_case, monkeypatch, capsys):
        ignores_case.put("web/github", "pw\n")
        ignores_case.put("web/github/key", "k\n")
        with pytest.raises(SystemExit):
            self.run(monkeypatch, "mv", "web/github", "web/GitHub")
        assert "is also a folder" in capsys.readouterr().err
        assert ignores_case.names() == ["web/github", "web/github/key"]


def test_letters_change_in_one_step_where_the_disk_tells_them_apart(store, monkeypatch):
    (store.root / ".gpg-id").write_text("me@example.invalid\n")
    if (store.root / ".GPG-ID").exists():
        pytest.skip("this disk ignores case")
    store.put("web/github", "pw\n")
    for old, new in (("web/github", "web/GitHub"), ("web", "Web")):
        monkeypatch.setattr(sys, "argv", ["passclip", "mv", old, new])
        main()
    assert store.names() == ["Web/GitHub"]
    assert len([argv for argv in store.calls if argv[:2] == ["pass", "mv"]]) == 2
    assert len(passclip._list_undo_records()) == 2


class TestRmRecursive:
    """rm requires -r for folders, supports -rf, and deletes exact entries with -r."""

    def test_folder_slash_without_r_exits_2_and_shows_r_command(self, store, monkeypatch, capsys):
        store.put("web/github", "pw\n")
        for extra in ([], ["-f"]):
            monkeypatch.setattr(sys, "argv", ["passclip", "rm", *extra, "web/"])
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 2
            assert "passclip rm -r web/" in capsys.readouterr().err
            assert store.names() == ["web/github"]

    def test_rm_r_folder_confirm_force_and_undo(self, store, monkeypatch, capsys):
        store.put("web/github", "gh\n")
        store.put("web/gmail", "gm\n")
        store.put("old/forum", "fm\n")

        # Without terminal, rm -r exits 2 naming -f and deletes nothing
        monkeypatch.setattr(sys, "argv", ["passclip", "rm", "-r", "web"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        assert "-f" in capsys.readouterr().err
        assert len(store.names()) == 3

        # With terminal, rm -r lists entries and confirms
        monkeypatch.setattr(passclip, "_has_terminal", lambda: True)
        monkeypatch.setattr(sys, "argv", ["passclip", "rm", "-r", "web"])
        with patch("passclip._read_line", return_value="n"), pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert "web/github" in err and "web/gmail" in err
        assert len(store.names()) == 3

        # rm -rf works with or without trailing slash, and undo restores all entries
        monkeypatch.setattr(passclip, "_has_terminal", lambda: False)
        for target in ("web", "web/"):
            monkeypatch.setattr(sys, "argv", ["passclip", "rm", "-rf", target])
            main()
            assert store.names() == ["old/forum"]
            passclip.cmd_undo(yes=True)
            assert store.names() == ["old/forum", "web/github", "web/gmail"]

    def test_rm_r_exact_entry_and_missing_folder(self, store, monkeypatch):
        store.put("web/github", "gh\n")
        monkeypatch.setattr(sys, "argv", ["passclip", "rm", "-r", "-f", "nothing"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1
        assert store.names() == ["web/github"]

        monkeypatch.setattr(sys, "argv", ["passclip", "rm", "-rf", "web/github"])
        main()
        assert store.names() == []


class TestHelp:
    """Grouped help text, `help <command>`, per-command descriptions and examples."""

    EXPECTED_HELP = (
        "usage: passclip <words>        copy a password (-u username, -o code, -s details)\n"
        "       passclip <command> ...\n"
        "\n"
        "Look      ls  find  cat\n"
        "Change    add  edit  passwd  mv  cp  rm  undo\n"
        "Codes     otp\n"
        "Keep      backup  restore  sync  health\n"
        "Set up    setup  import  export  config\n"
        "Scripts   run\n"
        "\n"
        "passclip help <command> explains one.\n"
    )

    @pytest.mark.parametrize("argv", [["help"], ["--help"], ["-h"]])
    def test_help_variants_print_grouped_text_and_copy_nothing(self, monkeypatch, capsys, argv):
        monkeypatch.setattr(sys, "argv", ["passclip", *argv])
        with patch("passclip.copy") as copied:
            try:
                main()
            except SystemExit as exc:
                assert exc.code == 0
        out_s, err_s = capsys.readouterr()
        assert out_s == self.EXPECTED_HELP
        assert err_s == ""
        copied.assert_not_called()

    def test_help_command_matches_subcommand_help_and_examples(self, monkeypatch, capsys):
        parser, known = build_parser()
        [sub] = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]

        monkeypatch.setattr(sys, "argv", ["passclip", "help", "mv"])
        with patch("passclip.copy") as copied:
            main()
        out_s, err_s = capsys.readouterr()
        assert out_s == sub.choices["mv"].format_help()
        assert err_s == ""
        assert "usage: passclip mv" in out_s
        copied.assert_not_called()

        for name in known:
            sp = sub.choices[name]
            assert sp.description, f"{name} is missing a one-line description"
        for name in ("mv", "cp", "rm", "passwd", "import", "export"):
            text = sub.choices[name].format_help()
            assert "example:" in text.lower(), f"{name} --help is missing an example"
        assert "passclip <" in sub.choices["import"].format_help()
        assert "passclip >" in sub.choices["export"].format_help()

    @pytest.mark.parametrize("topic", ["get", "show", "insert", "delete", "generate", "gen"])
    def test_help_removed_command_names_replacement_and_exits_2(self, monkeypatch, capsys, topic):
        monkeypatch.setattr(sys, "argv", ["passclip", "help", topic])
        with patch("passclip.copy") as copied, pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        out_s, err_s = capsys.readouterr()
        assert out_s == ""
        assert "removed" in err_s and "passclip " in err_s
        copied.assert_not_called()

    def test_help_unknown_command_exits_2(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "help", "nonsense"])
        with patch("passclip.copy") as copied, pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        out_s, err_s = capsys.readouterr()
        assert out_s == ""
        assert "Unknown command" in err_s and "nonsense" in err_s
        copied.assert_not_called()


class TestImportStdinAndPassclipColumn:
    """`import` reads stdin when no file or '-' is given, and honors the `passclip` column."""

    @pytest.mark.parametrize("argv", [["import"], ["import", "-"]])
    def test_import_stdin_in_terminal_exits_2_showing_both_ways(
        self, store, monkeypatch, terminal, capsys, argv
    ):
        monkeypatch.setattr(sys, "argv", ["passclip", *argv])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "passclip import" in err and "passclip <" in err

    @pytest.mark.parametrize("arg", [None, "-"])
    def test_import_from_stdin_and_flags(self, store, monkeypatch, capsys, arg):
        csv_data = b"name,username,password\nShop,al,pw-1\n"
        monkeypatch.setattr(sys, "stdin", piped(csv_data))
        cmd_import(arg, dry_run=True)
        out_s, err_s = capsys.readouterr()
        assert "-> shop" in out_s
        assert "the input" in err_s
        assert store.names() == []

        monkeypatch.setattr(sys, "stdin", piped(csv_data))
        cmd_import(arg)
        err_s = capsys.readouterr().err
        assert "the input" in err_s
        assert "pw-1" not in err_s
        assert store.get("shop") == b"pw-1\nusername: al\n"

        # Existing entries without --force: exit 2 naming passclip import and --force
        monkeypatch.setattr(sys, "stdin", piped(b"name,username,password\nShop,al,pw-2\n"))
        with pytest.raises(SystemExit) as exc:
            cmd_import(arg)
        assert exc.value.code == 2
        err_s = capsys.readouterr().err
        assert "passclip import" in err_s and "--force" in err_s
        assert store.get("shop") == b"pw-1\nusername: al\n"

        # --force replaces and records undo
        monkeypatch.setattr(sys, "stdin", piped(b"name,username,password\nShop,al,pw-2\n"))
        cmd_import(arg, force=True)
        assert store.get("shop") == b"pw-2\nusername: al\n"
        passclip.cmd_undo(yes=True)
        assert store.get("shop") == b"pw-1\nusername: al\n"

    def test_import_stdin_errors_say_the_input_and_hide_content(self, store, monkeypatch, capsys):
        for raw, expected in [
            (b"", "empty"),
            (b"just some s3cret-pw text\n", "No column of the input"),
            (b"name,password\na,s3cret-pw\xff\n", "not UTF-8"),
        ]:
            monkeypatch.setattr(sys, "stdin", piped(raw))
            with pytest.raises(SystemExit) as exc:
                cmd_import(None)
            assert exc.value.code == 1
            err_s = capsys.readouterr().err
            assert expected in err_s
            assert "s3cret-pw" not in err_s
            assert store.names() == []

    def test_passclip_column_preserves_valid_names_and_guards_bad_ones(
        self, store, tmp_path, capsys
    ):
        outside = tmp_path / "outside"
        outside.write_text("keep")
        (store.root / "link.gpg").symlink_to(outside)

        csv_text = (
            "name,url,email,username,password,note,totp,vault,passclip\n"
            "Big,,a@b.test,u,pw-1,, ,Work/Dev,Work/Dev/Big\n"
            "Item,,,,pw-2,,,a/b/c,a/b/c/Item\n"
            "Dup1,,,,pw-3,,,x,Same/Entry\n"
            "Dup2,,,,pw-4,,,x,Same/Entry\n"
            "bank (old),,,,pw-5,,,,bank (old)\n"
            "Bad1,,,,pw-6,,,,../evil\n"
            "Bad2,,,,pw-7,,,,.git/config\n"
            "Bad3,,,,pw-8,,,,.hidden\n"
            "Link,,,,pw-9,,,,link\n"
            "NoteOnly,,,,,just a note,,misc,misc/NoteOnly\n"
        )
        cmd_import(_write_csv(tmp_path, "p.csv", csv_text))
        err_s = capsys.readouterr().err
        assert "not imported" not in err_s
        assert "bank (old) renamed to bank_-old-" in err_s
        assert "Work/Dev/Big renamed" not in err_s
        assert store.get("Work/Dev/Big").startswith(b"pw-1\n")
        assert store.get("a/b/c/Item").startswith(b"pw-2\n")
        assert store.get("Same/Entry").startswith(b"pw-3\n")
        assert store.get("Same/Entry-2").startswith(b"pw-4\n")
        assert store.get("bank_-old-").startswith(b"pw-5\n")
        assert store.get("bad1").startswith(b"pw-6\n")
        assert store.get("bad2").startswith(b"pw-7\n")
        assert store.get("bad3").startswith(b"pw-8\n")
        assert store.get("misc/NoteOnly") == b"\njust a note\n"
        assert "fail Link" in err_s
        assert outside.read_text() == "keep"


def test_the_length_of_a_name_counts_in_bytes(store, tmp_path, capsys):
    text = f"name,password,passclip\nLong,pw-1,{'é' * 200}\nShop,pw-2,Shop\n"
    cmd_import(_write_csv(tmp_path, "long.csv", text))
    assert store.names() == ["Shop", "long"]
    assert "renamed to long" in capsys.readouterr().err


def _install_fake_pass(home):
    script = home / "bin" / "pass"
    script.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib, sys\n"
        "root = pathlib.Path(os.environ['PASSWORD_STORE_DIR'])\n"
        "verb, name = sys.argv[1], sys.argv[-1]\n"
        "path = root / f'{name}.gpg'\n"
        "if verb == 'show':\n"
        "    if not path.exists():\n"
        "        sys.stderr.write(f'Error: {name} is not in the password store.\\n')\n"
        "        sys.exit(1)\n"
        "    raw = path.read_bytes()\n"
        "    if not raw.startswith(b'ENC:'):\n"
        "        sys.stderr.write('gpg: decryption failed: No data\\n')\n"
        "        sys.exit(2)\n"
        "    sys.stdout.buffer.write(raw[4:])\n"
        "elif verb == 'insert':\n"
        "    path.parent.mkdir(parents=True, exist_ok=True)\n"
        "    path.write_bytes(b'ENC:' + sys.stdin.buffer.read())\n"
    )
    script.chmod(0o755)
    # It lists no keys, and nothing else is asked of it.
    (home / "bin" / "gpg").write_text("#!/bin/sh\nexit 0\n")


def _run_in_pty(cmd, keys=b"", stdout=None, env=None):
    """Run `cmd` with stdin/stderr on a PTY (and stdout on the PTY unless given)."""
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=slave,
            stdout=slave if stdout is None else stdout,
            stderr=slave,
            env=env,
            close_fds=True,
        )
        os.close(slave)
        slave = -1
        out = bytearray()
        sent = False
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out.extend(chunk)
                if not sent and keys and (b"?" in out or b":" in out):
                    os.write(master, keys)
                    sent = True
            elif proc.poll() is not None:
                break
        rc = proc.wait(timeout=5)
        return rc, out.decode("utf-8", "replace")
    finally:
        if slave >= 0:
            os.close(slave)
        os.close(master)


class TestExport:
    """`export`: `import` reads it back, only the user can read the file, and when it refuses."""

    PASSCLIP_PY = str(passclip.__file__)

    def test_round_trip_preserves_names_fields_notes_and_otp(self, store, tmp_path, monkeypatch):
        import csv

        otp_seed = "JBSWY3DPEHPK3PXP"
        otp_uri = f"otpauth://totp/x?secret={otp_seed}&digits=8"
        entries = {
            "Work/Dev/Big": (
                ' pw, "x" \n'
                "username: alice\n"
                "email: a@example.invalid\n"
                "url: https://a.test\n"
                "url: https://b.test\n"
                "pin: 12\n"
                "first line\n"
                "\n"
                "=SUM(A1:A2)\n"
                "last: line; done\n"
            ),
            "a/b/c/Item": f"=cmd|pw\ntotp: {otp_seed}\n",
            "sec/Code": f"pw-sec\nsecret: {otp_seed}\n",
            "sec/Both": f"pw-both\notp: {otp_seed}\nsecret: api-token-1\n",
            "uri": f"pw-uri\n{otp_uri}\n",
            "bank (old)": "pw-bank\nusername: bob\n",
            "misc/NoteOnly": "\njust a note\n\nline two\n",
        }
        for name, content in entries.items():
            store.put(name, content)

        out_buf = io.BytesIO()
        monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out_buf, encoding="utf-8"))
        passclip.cmd_export(yes=True)
        csv_bytes = out_buf.getvalue()
        rows = list(csv.DictReader(io.StringIO(csv_bytes.decode("utf-8"), newline="")))
        assert len(rows) == len(entries)
        assert list(rows[0].keys()) == [
            "name",
            "url",
            "email",
            "username",
            "password",
            "note",
            "totp",
            "vault",
            "passclip",
        ]
        by_name = {r["passclip"]: r for r in rows}
        assert by_name["Work/Dev/Big"]["password"] == ' pw, "x" '
        assert by_name["Work/Dev/Big"]["url"] == "https://b.test"
        assert "url: https://a.test" in by_name["Work/Dev/Big"]["note"]
        assert "=SUM(A1:A2)" in by_name["Work/Dev/Big"]["note"]
        assert "first line\n\n=SUM(A1:A2)" in by_name["Work/Dev/Big"]["note"]
        assert by_name["a/b/c/Item"]["password"] == "=cmd|pw"
        assert by_name["a/b/c/Item"]["totp"] == otp_seed
        assert by_name["a/b/c/Item"]["note"] == ""
        assert by_name["sec/Code"]["totp"] == otp_seed
        assert by_name["sec/Code"]["note"] == f"secret: {otp_seed}"
        assert by_name["sec/Both"]["totp"] == otp_seed
        assert by_name["sec/Both"]["note"] == "secret: api-token-1"
        assert by_name["uri"]["totp"] == otp_uri
        assert by_name["uri"]["note"] == ""
        assert by_name["bank (old)"]["passclip"] == "bank (old)"
        assert by_name["misc/NoteOnly"]["password"] == ""
        assert by_name["misc/NoteOnly"]["note"] == "just a note\n\nline two"

        # Import back into a fresh empty store
        for p in list(store.root.rglob("*.gpg")):
            p.unlink()
        assert store.names() == []
        csv_file = tmp_path / "exported.csv"
        csv_file.write_bytes(csv_bytes)
        cmd_import(str(csv_file))

        assert set(store.names()) == (set(entries) - {"bank (old)"}) | {"bank_-old-"}
        big = store.get("Work/Dev/Big").decode()
        big_data = passclip.parse_entry(big)
        assert big_data["password"] == ' pw, "x" '
        assert big_data["username"] == "alice"
        assert big_data["email"] == "a@example.invalid"
        assert big_data["url"] == "https://b.test"
        assert big_data["pin"] == "12"
        assert big_data["last"] == "line; done"
        assert "- url: https://a.test" in big
        assert "first line\n\n=SUM(A1:A2)" in big
        item_data = passclip.parse_entry(store.get("a/b/c/Item").decode())
        sec_data = passclip.parse_entry(store.get("sec/Code").decode())
        assert item_data["password"] == "=cmd|pw"
        assert passclip._extract_otp_secret(item_data) == otp_seed
        assert passclip._extract_otp_secret(sec_data) == otp_seed
        assert "secret: api-token-1" in store.get("sec/Both").decode()
        assert store.get("uri").decode() == f"pw-uri\notp: {otp_uri}\n"
        assert store.get("bank_-old-").decode() == "pw-bank\nusername: bob\n"
        assert store.get("misc/NoteOnly").decode() == "\njust a note\n\nline two\n"

    @pytest.mark.parametrize(
        "content",
        [
            "pw\nsecret: sk-live-ab-12\n",
            "pw\notp: JBSWY3DPEHPK3PXP\nsecret: api-1\n",
            "pw\notp: JBSW-Y3DP\n",
            "pw\npin: 1\npin: 2\n",
            "pw\nnotes: hello\nmore\n",
            "old\npassword: new\n",
            "pw\ncode: otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n",
            "pw\nsecret: deadbeef\n",
            "pw\nusername: a\rb\nsecret: JBSW\rY3DPEHPK3PXP\n",
            "pw\nsecret: JBSWY3DPEHPK3PXP\n",
            "pw\nsecret: 1\nsecret: JBSWY3DPEHPK3PXP\nmore\n",
            "pw\nsecret: JBSWY3DPEHPK3PXP\notp: JBSWY3DPEHPK3PXP\n",
            "pw\nsecret: JBSWY3DPEHPK3PXP\ntotp: JBSWY3DPEHPK3PXP\n",
            "pw\nsecret: JBSWY3DPEHPK3PXP\notp: GEZDGNBVGY3TQOJQ\n",
            "pw\nsecret: deadbeef\notp: deadbeef\n",
            "pw\nsecret: otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n",
        ],
    )
    def test_fields_come_back_with_the_same_value(self, store, tmp_path, monkeypatch, content):
        store.put("Some/Api", content)
        out_buf = io.BytesIO()
        monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out_buf, encoding="utf-8"))
        passclip.cmd_export(yes=True)
        store.path("Some/Api").unlink()
        csv_file = tmp_path / "x.csv"
        csv_file.write_bytes(out_buf.getvalue())
        cmd_import(str(csv_file))
        again = passclip.parse_entry(store.get("Some/Api").decode())
        assert again == passclip.parse_entry(content)

    def test_a_code_stays_if_another_program_also_has_it_in_the_note(self, store, tmp_path):
        text = f'name,password,totp,note\na,pw,{OTP},"secret: {OTP}"\n'
        cmd_import(_write_csv(tmp_path, "x.csv", text))
        assert store.get("a").decode() == f"pw\notp: {OTP}\n- secret: {OTP}\n"

    def test_a_row_without_an_exact_name_does_not_take_one(self, store, tmp_path, capsys):
        text = "name,username,password,passclip\nx!,bob,2,x!\nx-,eve,1,\nx-,bob,2,x-\n"
        cmd_import(_write_csv(tmp_path, "x.csv", text))
        assert store.get("x-") == b"2\nusername: bob\n"
        assert store.get("x--2") == b"1\nusername: eve\n"
        assert len(store.names()) == 2
        assert "x! is the same as x-" in capsys.readouterr().err

    def test_spaces_and_long_names_come_back(self, store, tmp_path, capsys):
        names = [" web/x", "web/x", "web/x ", f"{'ж' * 90}/{'ж' * 90}"]
        rows = "".join(f"x,{i},{name}\n" for i, name in enumerate(names))
        cmd_import(_write_csv(tmp_path, "x.csv", f"name,password,passclip\n{rows}"))
        assert [store.get(name) for name in names] == [f"{i}\n".encode() for i in range(4)]
        assert "renamed" not in capsys.readouterr().err

    def test_a_code_stays_the_one_that_is_used(self):
        one, two = OTP_URI, f"{OTP_URI}&digits=8"
        row = passclip._export_row("a", f"pw\nsecret: {one}\nurl: {two}\n")
        fields = ("name", "url", "email", "username", "password", "notes", "otp", "folder")
        content = passclip._import_content(dict(zip((*fields, "passclip"), row, strict=True)))
        data = passclip.parse_entry(content)
        assert passclip._extract_otp_secret(data) == one
        assert (data["secret"], data["url"]) == (one, two)

    def test_each_entry_is_opened_once(self, store, tmp_path):
        rows = [f"a,u{i},{i}\n" for i in range(12)]
        cmd_import(_write_csv(tmp_path, "x.csv", "name,username,password\n" + "".join(rows)))
        store.calls.clear()
        text = "name,username,password\n" + "".join(reversed(rows))
        cmd_import(_write_csv(tmp_path, "x.csv", text), dry_run=True)
        shown = [argv[-1] for argv in store.calls if argv[:2] == ["pass", "show"]]
        assert len(shown) == len(set(shown)) == 11

    def test_the_same_row_twice_in_another_file_gives_two_entries(self, store, tmp_path):
        cmd_import(_write_csv(tmp_path, "x.csv", "name,username,password\na,u,pw\na,u,pw\n"))
        assert store.names() == ["a", "a-2"]

    def test_names_that_differ_only_in_case_stay_where_the_disk_allows(self, store, tmp_path):
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        if (store.root / ".GPG-ID").exists():
            pytest.skip("this disk ignores case")
        text = "name,password,passclip\nShop,pw-1,Shop\nshop,pw-2,shop\n"
        cmd_import(_write_csv(tmp_path, "x.csv", text))
        assert store.names() == ["Shop", "shop"]

    @pytest.mark.parametrize("secret,column", [("deadbeef", ""), (OTP, OTP), (OTP_URI, OTP_URI)])
    def test_other_programs_get_a_code_only_if_it_is_one(self, secret, column):
        row = passclip._export_row("a", f"pw\nsecret: {secret}\n")
        assert (row[5], row[6]) == (f"secret: {secret}", column)
        row = passclip._export_row("a", f"pw\nsecret: {secret}\n{OTP_URI}&digits=8\n")
        assert row[6] == f"{OTP_URI}&digits=8" or secret == OTP_URI
        assert f"secret: {secret}" in row[5]

    def test_a_name_that_is_not_utf8_does_not_stop_the_rest(
        self, store, tmp_path, monkeypatch, capsys
    ):
        for raw, password in ((b"caf\xe9", "pw-1"), (b"caf\xe8", "pw-2"), (b"web/ok", "pw-3")):
            store.put(os.fsdecode(raw), f"{password}\n")
        out_buf = io.BytesIO()
        monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out_buf, encoding="utf-8"))
        passclip.cmd_export(yes=True)
        assert "caf\ufffd: the name is not UTF-8" in capsys.readouterr().err
        assert not passclip._ERROR_SEEN
        for name in store.names():
            store.path(name).unlink()
        (tmp_path / "x.csv").write_bytes(out_buf.getvalue())
        cmd_import(str(tmp_path / "x.csv"))
        assert sorted(store.get(name) for name in store.names()) == [
            b"pw-1\n",
            b"pw-2\n",
            b"pw-3\n",
        ]
        assert "web/ok" in store.names()

    def test_importing_an_export_again_changes_nothing(self, store, tmp_path, monkeypatch, capsys):
        """Names that have to change do not push others away, and add one copy at most."""
        one, two = os.fsdecode(b"caf\xe8"), os.fsdecode(b"caf\xe9")
        entries = {"bank (old)": "A", "bank_-old-": "B", one: "C", two: "D"}
        for name, password in entries.items():
            store.put(name, f"{password}\n")
        for round_ in range(3):
            out_buf = io.BytesIO()
            monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out_buf, encoding="utf-8"))
            passclip.cmd_export(yes=True)
            (tmp_path / "x.csv").write_bytes(out_buf.getvalue())
            cmd_import(str(tmp_path / "x.csv"), force=True)
            new = {"bank_-old--2": "A", "caf\ufffd": "C", "caf\ufffd-2": "D"}
            got = {name: store.get(name).decode().strip() for name in store.names()}
            assert got == entries | new, round_
        assert "bank (old) is the same as bank_-old--2" in capsys.readouterr().err
        assert not passclip._ERROR_SEEN

    @pytest.mark.parametrize("to_file", [True, False])
    def test_only_a_file_is_to_be_deleted(self, store, tmp_path, monkeypatch, capsys, to_file):
        store.put("web/github", "pw-1\n")
        with open(tmp_path / "x.csv", "wb") as f, open(os.devnull, "wb") as null:
            stream = io.TextIOWrapper(f if to_file else null)
            monkeypatch.setattr(sys, "stdout", stream)
            passclip.cmd_export(yes=True)
        assert ("Delete the file" in capsys.readouterr().err) is to_file

    def test_refusals_with_real_descriptors(self, store, isolated_environment, tmp_path):
        _install_fake_pass(isolated_environment)
        store.put("web/github", "S3cret-gh!\nusername: al\n")
        cmd = [sys.executable, self.PASSCLIP_PY, "export"]

        # 1. Output is a terminal -> exit 2 (even with --yes)
        for extra in ([], ["--yes"]):
            rc, tty_out = _run_in_pty([*cmd, *extra], keys=b"y\r")
            assert rc == 2
            assert "S3cret-gh!" not in tty_out

        # The same with the messages elsewhere, and a question that nobody would see
        master, slave = pty.openpty()
        try:
            r = subprocess.run([*cmd, "--yes"], stdin=slave, stdout=slave, stderr=subprocess.PIPE)
            assert r.returncode == 2 and b"terminal" in r.stderr
            assert not select.select([master], [], [], 0)[0]
            r = subprocess.run(cmd, stdin=slave, capture_output=True, timeout=5)
            assert r.returncode == 2 and b"--yes" in r.stderr and r.stdout == b""
        finally:
            os.close(master)
            os.close(slave)

        # 2. 2>&1 (stdout and stderr same file) -> exit 2, no secret written
        same_file = tmp_path / "same.csv"
        with open(same_file, "wb") as f:
            r = subprocess.run([*cmd, "--yes"], stdin=subprocess.DEVNULL, stdout=f, stderr=f)
        assert r.returncode == 2
        assert "S3cret-gh!" not in same_file.read_text()

        # 3. Non-empty output file (>>) -> exit 1, content unchanged
        nonempty = tmp_path / "keep.csv"
        nonempty.write_text("keep\n")
        with open(nonempty, "ab") as f:
            r = subprocess.run(
                [*cmd, "--yes"], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.PIPE
            )
        assert r.returncode == 1
        assert nonempty.read_text() == "keep\n"

        # 4. Output file inside store (top-level and subfolder) -> exit 1, stays empty
        for inside in (store.root / "out.csv", store.root / "web" / "out.csv"):
            with open(inside, "wb") as f:
                r = subprocess.run(
                    [*cmd, "--yes"], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.PIPE
                )
            assert r.returncode == 1
            assert inside.stat().st_size == 0

        # 5. No terminal without --yes -> exit 2 naming --yes, file stays empty
        no_tty = tmp_path / "notty.csv"
        with open(no_tty, "wb") as f:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.PIPE)
        assert r.returncode == 2
        assert "--yes" in r.stderr.decode()
        assert no_tty.stat().st_size == 0

        # 6. Declining prompt (n and Enter) in PTY -> exit 1, file stays empty, says empty
        for key in (b"n\r", b"\r"):
            declined = tmp_path / f"declined_{len(key)}.csv"
            with open(declined, "wb") as f:
                rc, tty_out = _run_in_pty(cmd, keys=key, stdout=f)
            assert rc == 1
            assert declined.stat().st_size == 0
            assert "empty" in tty_out.lower()
            assert "passclip backup" in tty_out

        # 7. Accepting prompt in PTY under umask 022 -> mode 0600, reminder to delete, no secret
        good = tmp_path / "good.csv"
        old_umask = os.umask(0o022)
        try:
            with open(good, "wb") as f:
                rc, tty_out = _run_in_pty(cmd, keys=b"y\r", stdout=f)
        finally:
            os.umask(old_umask)
        assert rc == 0
        assert (good.stat().st_mode & 0o777) == 0o600
        assert "S3cret-gh!" not in tty_out
        assert "delete" in tty_out.lower()
        assert "S3cret-gh!" in good.read_text()

        # 8. --yes into a pipe succeeds without terminal and leaks no secret on stderr
        r = subprocess.run([*cmd, "--yes"], stdin=subprocess.DEVNULL, capture_output=True)
        assert r.returncode == 0
        assert b"S3cret-gh!" in r.stdout
        assert b"S3cret-gh!" not in r.stderr

    def test_empty_store_refused(self, store, tmp_path, capsys):
        with pytest.raises(SystemExit) as exc:
            passclip.cmd_export(yes=True)
        assert exc.value.code == 1
        out_s, err_s = capsys.readouterr()
        assert out_s == "" and "No entries to export" in err_s

    def test_fchmod_ignored_by_filesystem_writes_nothing(self, store, tmp_path, capsys):
        store.put("web/github", "pw-1\n")
        out_path = tmp_path / "fat.csv"
        out_path.write_bytes(b"")
        out_path.chmod(0o644)
        with (
            open(out_path, "wb") as f,
            patch.object(sys, "stdout", f),
            patch("os.fchmod"),  # simulate filesystem ignoring chmod without error
            pytest.raises(SystemExit) as exc,
        ):
            passclip.cmd_export(yes=True)
        assert exc.value.code == 1
        assert out_path.stat().st_size == 0
        assert "readable by others" in capsys.readouterr().err

    def test_damaged_and_non_utf8_entries(self, store, isolated_environment, tmp_path):
        _install_fake_pass(isolated_environment)
        store.put("web/good", "good-pw\n")
        (store.root / "web" / "bad.gpg").write_bytes(b"junk")
        store.put("web/bin", b"\xff\xfe\n")
        out_path = tmp_path / "partial.csv"
        with open(out_path, "wb") as f:
            r = subprocess.run(
                [sys.executable, self.PASSCLIP_PY, "export", "--yes"],
                stdin=subprocess.DEVNULL,
                stdout=f,
                stderr=subprocess.PIPE,
            )
        assert r.returncode == 1
        err = r.stderr.decode()
        assert "web/bad" in err and "web/bin" in err
        assert "good-pw" in out_path.read_text()

        # When none opens, write nothing
        store.path("web/good").unlink()
        none_path = tmp_path / "none.csv"
        with open(none_path, "wb") as f:
            r = subprocess.run(
                [sys.executable, self.PASSCLIP_PY, "export", "--yes"],
                stdin=subprocess.DEVNULL,
                stdout=f,
                stderr=subprocess.PIPE,
            )
        assert r.returncode == 1
        assert none_path.stat().st_size == 0

    def test_write_failure_reports_incomplete(self, store, monkeypatch, capsys):
        store.put("web/github", "pw-1\n")

        class FullDisk:
            def write(self, _data):
                raise OSError(28, "No space left on device")

            def flush(self):
                pass

        fake_out = MagicMock()
        fake_out.isatty.return_value = False
        fake_out.fileno.side_effect = io.UnsupportedOperation
        fake_out.buffer = FullDisk()
        monkeypatch.setattr(sys, "stdout", fake_out)
        with pytest.raises(SystemExit) as exc:
            passclip.cmd_export(yes=True)
        assert exc.value.code == 1
        assert "incomplete" in capsys.readouterr().err.lower()


class TestBareRedirects:
    """Bare `passclip` imports on `< file`, exports on `> file`, and stays a search otherwise."""

    PASSCLIP_PY = str(passclip.__file__)

    def test_bare_import_and_both_redirects(self, store, isolated_environment, tmp_path):
        _install_fake_pass(isolated_environment)
        (store.root / ".gpg-id").write_text("me@example.invalid\n")
        csv_in = tmp_path / "in.csv"
        csv_in.write_text("name,username,password\nShop,al,pw-1\n")
        cmd = [sys.executable, self.PASSCLIP_PY]

        # passclip < in.csv (with stdout piped) imports
        with open(csv_in, "rb") as f:
            r = subprocess.run(cmd, stdin=f, capture_output=True)
        assert r.returncode == 0
        assert store.get("shop") == b"pw-1\nusername: al\n"

        # Running again with existing entry exits 2 naming passclip import and --force
        with open(csv_in, "rb") as f:
            r = subprocess.run(cmd, stdin=f, capture_output=True)
        assert r.returncode == 2
        err = r.stderr.decode()
        assert "passclip import" in err and "--force" in err

        # Both < and > -> exit 2, writes nothing, changes nothing
        csv_in2 = tmp_path / "in2.csv"
        csv_in2.write_text("name,password\nOther,pw-2\n")
        csv_out = tmp_path / "out.csv"
        with open(csv_in2, "rb") as fin, open(csv_out, "wb") as fout:
            r = subprocess.run(cmd, stdin=fin, stdout=fout, stderr=subprocess.PIPE)
        assert r.returncode == 2
        assert csv_out.stat().st_size == 0
        assert store.names() == ["shop"]

    def test_bare_export_and_non_regular_streams(self, store, isolated_environment, tmp_path):
        _install_fake_pass(isolated_environment)
        store.put("web/github", "S3cret-gh!\nusername: al\n")
        cmd = [sys.executable, self.PASSCLIP_PY]

        # passclip > out.csv in PTY: n and Enter leave empty, y writes 0600
        for key in (b"n\r", b"\r"):
            f_no = tmp_path / f"no_{len(key)}.csv"
            with open(f_no, "wb") as f:
                rc, _ = _run_in_pty(cmd, keys=key, stdout=f)
            assert rc == 1
            assert f_no.stat().st_size == 0

        f_yes = tmp_path / "yes.csv"
        old_umask = os.umask(0o022)
        try:
            with open(f_yes, "wb") as f:
                rc, tty_out = _run_in_pty(cmd, keys=b"y\r", stdout=f)
        finally:
            os.umask(old_umask)
        assert rc == 0
        assert (f_yes.stat().st_mode & 0o777) == 0o600
        assert "S3cret-gh!" in f_yes.read_text()
        assert "S3cret-gh!" not in tty_out

        # passclip > out.csv without terminal -> exit 2 naming --yes, empty
        f_notty = tmp_path / "notty.csv"
        with open(f_notty, "wb") as f:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.PIPE)
        assert r.returncode == 2
        assert "--yes" in r.stderr.decode()
        assert f_notty.stat().st_size == 0

        # Open pipe on stdin never waits, exits 2, names passclip import
        r_fd, w_fd = os.pipe()
        try:
            t0 = time.monotonic()
            r = subprocess.run(
                cmd, stdin=r_fd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=3
            )
            assert time.monotonic() - t0 < 2.5
            assert r.returncode == 2
            assert "passclip import" in r.stderr.decode()
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # Pipe on stdout ($(passclip) / passclip | cat) and >/dev/null give out no secrets
        r_fd, w_fd = os.pipe()
        try:
            rc, _ = _run_in_pty(cmd, keys=b"\x04", stdout=w_fd)
            os.close(w_fd)
            w_fd = -1
            assert b"S3cret-gh!" not in os.read(r_fd, 4096)
        finally:
            os.close(r_fd)
            if w_fd >= 0:
                os.close(w_fd)

        with open(os.devnull, "wb") as devnull:
            rc, tty_out = _run_in_pty(cmd, keys=b"\x04", stdout=devnull)
        assert "S3cret-gh!" not in tty_out

        # Arguments (-- or -u) never trigger bare redirect import/export
        csv_in = tmp_path / "arg.csv"
        csv_in.write_text("name,password\nNoImport,pw-9\n")
        for extra in (["--"], ["-u"]):
            f_arg = tmp_path / f"arg_{extra[0]}.csv"
            with open(csv_in, "rb") as fin, open(f_arg, "wb") as fout:
                r = subprocess.run([*cmd, *extra], stdin=fin, stdout=fout, stderr=subprocess.PIPE)
            assert r.returncode == 2
            assert f_arg.stat().st_size == 0
            assert store.names() == ["web/github"]

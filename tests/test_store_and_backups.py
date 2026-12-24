"""Which store is used, undo, setup, the config file, and what is left when saving fails."""

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import passclip
from passclip import _default_store_dir, load_config, main, run_command

# ---------------------------------------------------------------------------
# $PASSWORD_STORE_DIR is used if pass_dir is not set
# ---------------------------------------------------------------------------


class TestStoreResolution:
    def test_env_var_is_the_default_store(self, monkeypatch):
        monkeypatch.setenv("PASSWORD_STORE_DIR", "/env/store")
        assert _default_store_dir() == "/env/store"

    def test_home_default_when_env_is_unset(self, monkeypatch):
        monkeypatch.delenv("PASSWORD_STORE_DIR", raising=False)
        assert _default_store_dir().endswith("/.password-store")

    def test_env_var_is_not_overwritten_for_the_child(self, monkeypatch):
        """With the default folder in its place, `pass` would write to another store."""
        monkeypatch.setenv("PASSWORD_STORE_DIR", "/env/store")
        with (
            patch.dict("passclip.CONFIG", {"pass_dir": _default_store_dir()}),
            patch("passclip.subprocess.run") as run,
        ):
            run.return_value = MagicMock(stdout="", stderr="", returncode=0)
            run_command(["pass", "insert", "-m", "-f", "web/new"])
        assert run.call_args.kwargs["env"]["PASSWORD_STORE_DIR"] == "/env/store"

    def test_explicit_config_wins_over_the_env_var(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PASSWORD_STORE_DIR", "/env/store")
        cfg = tmp_path / "config.json"
        cfg.write_text(json.dumps({"pass_dir": "/configured/store"}))
        with patch.object(passclip, "CONFIG_PATH", cfg):
            assert load_config()["pass_dir"] == "/configured/store"

    def test_passclip_and_pass_agree_on_the_store(self, tmp_path, monkeypatch):
        """What is listed and what is written must be in the same store."""
        store = tmp_path / "envstore"
        (store / "web").mkdir(parents=True)
        (store / "web" / "gmail.gpg").write_bytes(b"cipher")
        monkeypatch.setenv("PASSWORD_STORE_DIR", str(store))
        with patch.dict("passclip.CONFIG", {"pass_dir": _default_store_dir()}):
            assert passclip.get_all_entries() == ["web/gmail"]
            with patch("passclip.subprocess.run") as run:
                run.return_value = MagicMock(stdout="", stderr="", returncode=0)
                run_command(["pass", "show", "web/gmail"])
            assert run.call_args.kwargs["env"]["PASSWORD_STORE_DIR"] == str(store)


# ---------------------------------------------------------------------------
# Delete CLI flag handling
# ---------------------------------------------------------------------------


class TestDeleteCliFlags:
    def test_misspelled_force_is_rejected(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "rm", "web/prod", "--force", "--forc"])
        with patch("passclip.cmd_rm") as delete, pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 2
        assert not delete.called, "a typo must not delete the entry"
        assert capsys.readouterr().err

    def test_multi_word_force_does_not_delete_multiple_entries(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["passclip", "rm", "web/prod", "web/staging", "--force"])
        with (
            patch("passclip.get_all_entries", return_value=["web/prod", "web/staging"]),
            patch("passclip.run_command") as run,
            pytest.raises(SystemExit) as exc,
        ):
            main()
        assert exc.value.code == 1
        assert not run.called

    @pytest.mark.parametrize("flag", ["--force", "-f"])
    def test_both_force_spellings_still_work(self, monkeypatch, flag):
        monkeypatch.setattr(sys, "argv", ["passclip", "rm", "web/prod", flag])
        with patch("passclip.cmd_rm") as delete:
            main()
        delete.assert_called_once_with(["web/prod"], force=True, recursive=False)

    def test_bare_entry_still_prompts(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["passclip", "rm", "web/prod"])
        with patch("passclip.cmd_rm") as delete:
            main()
        delete.assert_called_once_with(["web/prod"], force=False, recursive=False)


class TestUndoStore:
    """Encrypted undo records, permissions, pruning, raw-byte restore, and double undo."""

    def change(self, store, name, content, action="edit"):
        """Do what a command does: change an entry with an undo copy."""
        with passclip._undoable(action, [name]):
            store.path(name).unlink() if content is None else store.put(name, content)

    def test_records_are_private_and_hold_only_encrypted_copies(self, store):
        store.put("web/github", "old\n")
        old_umask = os.umask(0)
        try:
            self.change(store, "web/github", "new\n")
        finally:
            os.umask(old_umask)
        [(record, meta)] = passclip._list_undo_records()
        for folder in (record, record.parent, record.parent.parent):
            assert folder.stat().st_mode & 0o777 == 0o700
        assert sorted(f.name for f in record.iterdir()) == ["0.gpg", "meta.json"]
        assert {f.stat().st_mode & 0o777 for f in record.iterdir()} == {0o600}
        assert (record / "0.gpg").read_bytes() == b"ENC:old\n"
        assert meta["action"] == "edit"

    def test_keeps_the_newest_50(self, store):
        for i in range(53):
            store.put("web/a", f"before-{i}")
            self.change(store, "web/a", f"after-{i}")
        copies = [(r / "0.gpg").read_bytes() for r, _ in passclip._list_undo_records()]
        assert copies == [f"ENC:before-{i}".encode() for i in range(52, 2, -1)]
        assert len(list(passclip._undo_dir().iterdir())) == 50

    def test_similar_and_unusual_names_are_kept_apart(self, store):
        names = ["web/my site", "web/café", "x/a/b_c", "x/a_b/c", "bank (old) & R$D!"]
        for name in names:
            store.put(name, name)
        with passclip._undoable("rm", names):
            for name in names:
                store.path(name).unlink()
        passclip.cmd_undo(yes=True)
        assert {name: store.get(name).decode() for name in names} == {n: n for n in names}

    def test_missing_entry_stops_the_command_and_leaves_no_record(self, store, capsys):
        with pytest.raises(SystemExit) as exc, passclip._undoable("edit", ["web/missing"]):
            raise AssertionError("the change must not run")
        assert exc.value.code == 1
        assert "Nothing was changed" in capsys.readouterr().err
        assert list(passclip._undo_dir().iterdir()) == []

    def test_unchanged_entry_leaves_no_record(self, store):
        store.put("web/a", "same")
        self.change(store, "web/a", "same")
        assert list(passclip._undo_dir().iterdir()) == []

    def test_link_out_of_the_store_is_refused(self, store, tmp_path):
        (tmp_path / "private.gpg").write_bytes(b"x")
        store.path("out").symlink_to(tmp_path / "private.gpg")
        with pytest.raises(SystemExit), passclip._undoable("rm", ["out"]):
            raise AssertionError("the change must not run")

    @pytest.mark.parametrize("command", ["add", "passwd", "edit", "otp", "rm", "import"])
    def test_copy_survives_when_pass_fails_after_writing(
        self, store, monkeypatch, tmp_path, terminal, command
    ):
        store.put("web/a", "old\n")
        csv = tmp_path / "in.csv"
        csv.write_text("name,folder,username,password\na,web,u,new\n")
        store.fail = {"insert": "after", "generate": "after", "rm": "after"}
        monkeypatch.setattr(passclip, "ask", lambda *a, **k: "JBSWY3DPEHPK3PXP")
        monkeypatch.setattr(passclip, "_read_clipboard", lambda: None)
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"new\n")))
        before = store.get("web/a")
        {
            "add": lambda: passclip.cmd_add("web/a", structured=False, force=True),
            "passwd": lambda: passclip.cmd_passwd(["web/a"], generate=True),
            "edit": lambda: passclip.cmd_edit(["web/a"], field="password"),
            "otp": lambda: passclip.cmd_otp_add(["web/a"]),
            "rm": lambda: passclip.cmd_rm(["web/a"], force=True),
            "import": lambda: passclip.cmd_import(str(csv), force=True),
        }[command]()
        assert passclip._ERROR_SEEN
        assert store.get("web/a") != before
        [(record, _)] = passclip._list_undo_records()
        assert (record / "0.gpg").read_bytes() == b"ENC:old\n"

    def test_restores_bytes_exactly_and_twice_brings_the_change_back(self, store):
        store.put("web/x", b"pw\xff\xfe\r\nline2\x80")
        self.change(store, "web/x", "new\n")
        passclip.cmd_undo(yes=True)
        assert store.get("web/x") == b"pw\xff\xfe\r\nline2\x80"
        passclip.cmd_undo(yes=True)
        assert store.get("web/x") == b"new\n"
        assert len(passclip._list_undo_records()) == 1

    def test_undo_of_a_delete_can_itself_be_undone(self, store):
        store.put("web/x", "pw\n")
        self.change(store, "web/x", None, action="rm")
        passclip.cmd_undo(yes=True)
        assert store.get("web/x") == b"pw\n"
        passclip.cmd_undo(yes=True)
        assert store.names() == []
        assert store.calls[-1] == ["pass", "rm", "-f", "--", "web/x"]

    def test_warns_about_a_later_change_and_saves_it_first(self, store, capsys):
        store.put("web/x", "one\n")
        self.change(store, "web/x", "two\n")
        store.put("web/x", "three\n")
        passclip.cmd_undo(yes=True)
        assert "changed since" in capsys.readouterr().err
        assert store.get("web/x") == b"one\n"
        passclip.cmd_undo(yes=True)
        assert "changed since" not in capsys.readouterr().err
        assert store.get("web/x") == b"three\n"

    def test_nothing_changes_when_a_copy_cannot_be_decrypted(self, store):
        store.put("web/x", "old\n")
        self.change(store, "web/x", "new\n")
        store.fail = {"decrypt": "before"}
        passclip.cmd_undo(yes=True)
        assert passclip._ERROR_SEEN
        assert store.get("web/x") == b"new\n"
        assert len(passclip._list_undo_records()) == 1

    def test_record_is_kept_when_the_restore_fails(self, store):
        store.put("web/x", "old\n")
        self.change(store, "web/x", "new\n")
        store.fail = {"insert": "before"}
        passclip.cmd_undo(yes=True)
        assert passclip._ERROR_SEEN
        assert [m["action"] for _, m in passclip._list_undo_records()] == ["edit"]

    def test_damaged_record_is_skipped(self, store):
        store.put("web/x", "old\n")
        self.change(store, "web/x", "new\n")
        for text in ("", "{", "[]", '{"action": "rm"}'):
            bad = passclip._undo_dir() / f"99990101-{len(text)}"
            bad.mkdir()
            (bad / "meta.json").write_text(text)
        passclip.cmd_undo(list_records=True)
        passclip.cmd_undo(yes=True)
        assert store.get("web/x") == b"old\n"

    def test_list_pick_by_number_and_cancel(self, store, capsys, terminal):
        for name in ("web/one", "web/two"):
            store.put(name, "old\n")
            self.change(store, name, "new\n")
        passclip.cmd_undo(list_records=True)
        first, second = capsys.readouterr().out.splitlines()
        assert first.split()[0] == "1" and "web/two" in first
        assert second.split()[0] == "2" and "web/one" in second

        with patch("passclip.confirm", return_value=False):
            passclip.cmd_undo(number=2)
        assert "Cancelled." in capsys.readouterr().err
        assert store.get("web/one") == b"new\n"

        passclip.cmd_undo(number=2, yes=True)
        assert (store.get("web/one"), store.get("web/two")) == (b"old\n", b"new\n")

    @pytest.mark.parametrize("number", [0, -1, 2])
    def test_number_outside_the_list_restores_nothing(self, store, number):
        store.put("web/x", "old\n")
        self.change(store, "web/x", "new\n")
        passclip.cmd_undo(number=number, yes=True)
        assert passclip._ERROR_SEEN
        assert store.get("web/x") == b"new\n"

    def test_import_over_existing_entries_makes_one_record(self, store, tmp_path):
        store.put("web/a", "old-a\n")
        store.put("web/b", "old-b\n")
        csv_path = tmp_path / "in.csv"
        csv_path.write_text(
            "name,folder,username,password\na,web,u1,pw1\nb,web,u2,pw2\nc,web,u3,pw3\n"
        )
        passclip.cmd_import(str(csv_path), force=True)
        assert store.get("web/a").startswith(b"pw1\n")
        [(_, meta)] = passclip._list_undo_records()
        assert [item["name"] for item in meta["entries"]] == ["web/a", "web/b"]
        passclip.cmd_undo(yes=True)
        assert (store.get("web/a"), store.get("web/b")) == (b"old-a\n", b"old-b\n")


def _colon_key(
    fpr: str,
    uid: str,
    validity: str = "u",
    caps: str = "scESC",
    rec: str = "sec",
    sub_fpr: str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
    sub_validity: str = "u",
) -> bytes:
    """Build a realistic gpg --with-colons block with a primary key and an encryption subkey."""
    keyid = fpr[-16:]
    sub_rec = "ssb" if rec == "sec" else "sub"
    return (
        f"{rec}:{validity}:255:22:{keyid}:1700000000:::u:::{caps}:::+::ed25519:::0:\n"
        f"fpr:::::::::{fpr}:\n"
        f"uid:{validity}::::1700000000::HASH::{uid}::::::::::0:\n"
        f"{sub_rec}:{sub_validity}:255:18:{sub_fpr[-16:]}:1700000000::::::e:::+::cv25519::\n"
        f"fpr:::::::::{sub_fpr}:\n"
    ).encode()


def _mutating_calls(calls: list[list[str]]) -> list[list[str]]:
    """Return any subprocess command that would modify disk, git, or GPG state."""
    return [
        argv
        for argv in calls
        if argv[:2] in (["pass", "init"], ["pass", "insert"], ["pass", "rm"], ["pass", "generate"])
        or argv[:2] == ["pass", "git"]
        or (argv[0] == "gpg" and any(f in argv for f in ("--quick-gen-key", "--import-ownertrust")))
        or (argv[0] == "git" and {"init", "config", "add", "commit"} & set(argv))
    ]


FPR_USABLE = "1111111111111111111111111111111111111111"
FPR_EXPIRED = "2222222222222222222222222222222222222222"
FPR_REVOKED = "3333333333333333333333333333333333333333"
FPR_DISABLED = "4444444444444444444444444444444444444444"
FPR_DISABLED_CAP = "5555555555555555555555555555555555555555"
FPR_SIGN_ONLY = "6666666666666666666666666666666666666666"
FPR_UNKNOWN = "7777777777777777777777777777777777777777"


def _make_healthy_store(store, fpr=FPR_USABLE, uid="Ann Lee <ann@example.invalid>"):
    store.secret_keys = _colon_key(fpr, uid)
    (store.root / ".gpg-id").write_text(fpr + "\n")
    _git_settings().write_text("[user]\nname = Global\nemail = global@example.invalid\n")
    store.run(["pass", "git", "init"])
    store.calls.clear()


def _git_settings():
    return Path.home() / ".gitconfig"


def _files(root):
    """Every file below `root` with its content and time of change, git's own included."""
    return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in root.rglob("*") if p.is_file()}


class TestSetupCheck:
    """GPG colon parsing and read-only setup --check diagnostics."""

    def test_key_list_keeps_only_keys_that_can_encrypt(self, store):
        store.secret_keys = b"".join(
            [
                _colon_key(FPR_USABLE, r"Zoe\x3a Lee <u@example.invalid>"),
                _colon_key(FPR_EXPIRED, "Expired <e@example.invalid>", validity="e", caps="sc"),
                _colon_key(FPR_REVOKED, "Revoked <r@example.invalid>", validity="r"),
                _colon_key(FPR_DISABLED, "Disabled <d@example.invalid>", validity="d"),
                _colon_key(FPR_DISABLED_CAP, "DisabledCap <dc@example.invalid>", caps="scESCD"),
                _colon_key(FPR_SIGN_ONLY, "SignOnly <s@example.invalid>", caps="scSC"),
                _colon_key(FPR_UNKNOWN, "Unknown <q@example.invalid>", validity="-"),
            ]
        )
        keys = passclip._gpg_keys("-K")
        assert len(keys) == 7
        assert [(k["fpr"], k["name"], k["trusted"]) for k in keys if k["usable"]] == [
            (FPR_USABLE, "Zoe: Lee <u@example.invalid>", True),
            (FPR_UNKNOWN, "Unknown <q@example.invalid>", False),
        ]

    def test_key_name_skips_a_revoked_name(self, store):
        block = _colon_key(FPR_USABLE, "Now <now@example.invalid>").decode()
        old = "uid:r::::1700000000::HASH::Old <old@example.invalid>::::::::::0:\nuid:u"
        store.secret_keys = block.replace("uid:u", old, 1).encode()
        assert [k["name"] for k in passclip._gpg_keys("-K")] == ["Now <now@example.invalid>"]

    def test_setup_without_terminal_exits_2_and_names_check(self, capsys):
        with pytest.raises(SystemExit) as exc:
            passclip.cmd_setup(check=False)
        assert exc.value.code == 2
        assert "setup --check" in capsys.readouterr().err

    def test_check_healthy_store_changes_nothing_and_leaves_clipboard_alone(
        self, store, capsys, isolated_environment
    ):
        _make_healthy_store(store)
        # An outdated time makes `git status` want to rewrite its index.
        os.utime(store.root / ".gpg-id", (1, 1))
        before = _files(isolated_environment)
        with patch("passclip._run_copy") as run_copy:
            passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is False
        assert _files(isolated_environment) == before
        run_copy.assert_not_called()
        assert "passclip add" in capsys.readouterr().err

    def test_next_step_is_only_for_an_empty_store(self, store, capsys):
        _make_healthy_store(store)
        store.put("web/github", "pw\n")
        store.run(["pass", "git", "init"])
        passclip.cmd_setup(check=True)
        assert "passclip add" not in capsys.readouterr().err

    def test_check_ignores_gpg_id_comments_and_blank_lines(self, store):
        _make_healthy_store(store)
        (store.root / ".gpg-id").write_text(f"# primary key\n\n  {FPR_USABLE}  \n# trailing\n")
        store.git("commit", "-am", "comments")
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is False
        enc_calls = [c for c in store.calls if c[0] == "gpg" and "--encrypt" in c]
        assert enc_calls == [["gpg", "--batch", "--encrypt", "-r", FPR_USABLE]]

    @pytest.mark.parametrize(
        "missing,expected_hint",
        [
            ("pass", "apt install pass"),
            ("gpg", "apt install gnupg"),
            ("xclip", "xclip"),
        ],
    )
    def test_check_reports_missing_required_tool(
        self, store, capsys, monkeypatch, missing, expected_hint
    ):
        _make_healthy_store(store)
        real_which = passclip.shutil.which
        monkeypatch.setattr(
            passclip.shutil, "which", lambda name: None if name == missing else real_which(name)
        )
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        assert _mutating_calls(store.calls) == []
        assert expected_hint in capsys.readouterr().err

    def test_check_missing_git_is_a_note_not_a_fault(self, store, capsys, monkeypatch):
        _make_healthy_store(store)
        real_which = passclip.shutil.which
        monkeypatch.setattr(
            passclip.shutil, "which", lambda name: None if name == "git" else real_which(name)
        )
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is False
        assert "--  History: off" in capsys.readouterr().err

    def test_check_missing_store_reports_fault_without_creating_it(self, store, capsys):
        store.root.rmdir()
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        assert not store.root.exists()
        assert _mutating_calls(store.calls) == []
        assert "passclip setup" in capsys.readouterr().err

    def test_check_entries_without_gpg_id_reports_lost_gpg_id(self, store, capsys):
        store.put("web/github", "pw\n")
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        assert _mutating_calls(store.calls) == []
        assert ".gpg-id" in capsys.readouterr().err

    def test_check_git_repo_without_identity_is_a_fault(self, store, capsys):
        _make_healthy_store(store)
        _git_settings().unlink()
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        assert _mutating_calls(store.calls) == []
        assert "Git has no name and email" in capsys.readouterr().err

    def test_check_without_history_is_only_a_note(self, store, capsys):
        _make_healthy_store(store)
        shutil.rmtree(store.root / ".git")
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is False
        assert _mutating_calls(store.calls) == []
        assert "--  History: off" in capsys.readouterr().err

    def test_check_finds_changes_that_were_not_recorded(self, store, capsys):
        _make_healthy_store(store)
        store.put("late", "pw\n")
        before = _files(store.root)
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        assert "not in the history" in capsys.readouterr().err
        assert _files(store.root) == before

    @pytest.mark.parametrize(
        "signer,fine", [("A" * 40, True), ("B" * 40, True), ("C" * 40, False), (None, False)]
    )
    def test_check_confirms_the_signatures(self, store, monkeypatch, capsys, signer, fine):
        _make_healthy_store(store)
        monkeypatch.setenv("PASSWORD_STORE_SIGNING_KEY", f"{'9' * 40} {signer or 'A' * 40}")
        status = f"[GNUPG:] VALIDSIG {'A' * 40} 2026-01-02 0 4 0 22 8 00 {'B' * 40}\n"
        real = store.run

        def run(argv, *args, **kwargs):
            if "--verify" not in argv:
                return real(argv, *args, **kwargs)
            assert argv[-2:] == [str(store.root / ".gpg-id.sig"), str(store.root / ".gpg-id")]
            return (status.encode(), "", 0) if signer else (b"", "x\ngpg: No public key", 2)

        monkeypatch.setattr(passclip, "_run", run)
        passclip.cmd_setup(check=True)
        err = capsys.readouterr().err
        assert ("signature of .gpg-id cannot be confirmed" not in err) is fine
        assert ("No public key" in err) is (signer is None)
        assert (f"pass init {FPR_USABLE}" in err) is not fine
        assert passclip._ERROR_SEEN is not fine

    def test_check_missing_key_on_machine(self, store, capsys):
        _make_healthy_store(store)
        store.secret_keys = b""
        store.public_keys = b""
        store.encrypt_error = f"gpg: {FPR_USABLE}: skipped: No public key"
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        assert _mutating_calls(store.calls) == []
        err = capsys.readouterr().err
        assert FPR_USABLE in err
        assert "import" in err.lower()

    def test_check_public_key_only_missing_secret_key(self, store, capsys):
        _make_healthy_store(store)
        store.public_keys = _colon_key(FPR_USABLE, "Ann <ann@example.invalid>", rec="pub")
        store.secret_keys = b""
        store.decrypt_error = "gpg: decryption failed: No secret key"
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        assert _mutating_calls(store.calls) == []
        err = capsys.readouterr().err
        assert FPR_USABLE in err
        assert "The secret key of this store is not on this machine" in err

    def test_check_untrusted_key_reports_without_changing_trust(self, store, capsys):
        _make_healthy_store(store)
        store.secret_keys = _colon_key(FPR_USABLE, "Ann <ann@example.invalid>", validity="-")
        store.encrypt_error = (
            "gpg: 1111111111111111: There is no assurance this key belongs to the named user"
        )
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        assert _mutating_calls(store.calls) == []
        err = capsys.readouterr().err
        assert "trust" in err.lower()

    def test_check_expired_key_gives_extend_command(self, store, capsys):
        _make_healthy_store(store)
        store.secret_keys = _colon_key(
            FPR_USABLE, "Ann <ann@example.invalid>", validity="e", sub_validity="e"
        )
        store.encrypt_error = f"gpg: {FPR_USABLE}: skipped: Unusable public key"
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        assert _mutating_calls(store.calls) == []
        err = capsys.readouterr().err
        assert "expired" in err.lower()
        # gpg skips expired subkeys unless they are named one by one.
        extend = f"gpg --quick-set-expire {FPR_USABLE} 2y"
        assert f"{extend} && {extend} {'B' * 40}\n" in err

    def test_check_leftover_bak_files_reported_with_quoted_rm_and_not_deleted(
        self, isolated_environment, store, capsys
    ):
        _make_healthy_store(store)
        backups = isolated_environment / ".config" / "passclip" / "backups"
        backups.mkdir(parents=True)
        (backups / "a.bak").write_text("pw1")
        (backups / "b.bak").write_text("pw2")
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        assert _mutating_calls(store.calls) == []
        assert (backups / "a.bak").exists() and (backups / "b.bak").exists()
        err = capsys.readouterr().err
        assert "2" in err
        assert "rm -r" in err
        assert "backups" in err

    def test_check_reports_multiple_faults_in_one_run(self, isolated_environment, store, capsys):
        _make_healthy_store(store)
        _git_settings().unlink()
        backups = isolated_environment / ".config" / "passclip" / "backups"
        backups.mkdir(parents=True)
        (backups / "old.bak").write_text("pw")
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        err = capsys.readouterr().err
        assert "Git has no name" in err
        assert "backups" in err


def _install_fake_clipboard(root, monkeypatch):
    """Install working wl-copy/wl-paste scripts backed by a file inside the test home."""
    clip_file = root / "clipboard"
    tools = root / "bin"
    (tools / "wl-copy").write_text(f"#!/bin/sh\ncat > '{clip_file}'\n")
    (tools / "wl-copy").chmod(0o755)
    (tools / "wl-paste").write_text(f"#!/bin/sh\ncat '{clip_file}' 2>/dev/null\n")
    (tools / "wl-paste").chmod(0o755)
    monkeypatch.setenv("WAYLAND_DISPLAY", "test")
    return clip_file


class TestSetupInteractive:
    """Interactive setup flow: key gen/pick, store init, git, trust fix, clipboard, and cancels."""

    def test_first_run_creates_key_store_local_git_remote_and_clears_clipboard(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        clip_file = _install_fake_clipboard(isolated_environment, monkeypatch)
        store.root.rmdir()
        store.generated_key = _colon_key(FPR_USABLE, "Ann Lee <ann@example.invalid>")
        answers = iter(["Ann Lee", "ann@example.invalid", "y", "git@example.invalid:pass.git"])
        monkeypatch.setattr(passclip, "ask", lambda *_a, **_k: next(answers))

        passclip.cmd_setup(check=False)

        assert passclip._ERROR_SEEN is False
        assert (store.root / ".gpg-id").read_text().strip() == FPR_USABLE
        assert not _git_settings().exists()
        author = store.git("log", "-1", "--format=%an <%ae>")[0]
        assert author == b"Ann Lee <ann@example.invalid>\n"
        assert store.git("remote", "get-url", "origin")[0] == b"git@example.invalid:pass.git\n"
        assert clip_file.read_text() == ""
        assert [
            "gpg",
            "--quick-gen-key",
            "--",
            "Ann Lee <ann@example.invalid>",
            "future-default",
            "default",
            "never",
        ] in store.calls
        assert ["pass", "init", FPR_USABLE] in store.calls
        err = capsys.readouterr().err
        assert "passclip add" in err
        assert "passclip import" in err

    @pytest.mark.parametrize(
        "inputs, name_asks",
        [
            (["", "Ann Lee", "ann@example.invalid", "n"], 2),
            (["Ann <Lee", "Ann Lee", "ann@example.invalid", "n"], 2),
            (["Ann >Lee", "Ann Lee", "ann@example.invalid", "n"], 2),
            (["Ann Lee", "not-an-email", "ann@example.invalid", "n"], 1),
            (["Ann Lee", "ann lee@example.invalid", "ann@example.invalid", "n"], 1),
            (["Ann Lee", "ann<x>@example.invalid", "ann@example.invalid", "n"], 1),
            (["Ann Lee", "ann>x@example.invalid", "ann@example.invalid", "n"], 1),
        ],
    )
    def test_rejects_empty_name_and_bad_email(
        self, isolated_environment, store, monkeypatch, capsys, terminal, inputs, name_asks
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        store.root.rmdir()
        store.generated_key = _colon_key(FPR_USABLE, "Ann Lee <ann@example.invalid>")
        answers, prompts = iter(inputs), []

        def read_line(label, _secret):
            prompts.append(label)
            return next(answers)

        monkeypatch.setattr(passclip, "_read_line", read_line)
        passclip.cmd_setup(check=False)

        assert passclip._ERROR_SEEN is False
        assert prompts.count("Name: ") == name_asks
        assert [
            "gpg",
            "--quick-gen-key",
            "--",
            "Ann Lee <ann@example.invalid>",
            "future-default",
            "default",
            "never",
        ] in store.calls
        assert (store.root / ".gpg-id").read_text().strip() == FPR_USABLE
        err = capsys.readouterr().err
        assert "cannot be used" in err or "not an email address" in err

    def test_one_usable_key_uses_it_or_cancels_on_no(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        store.secret_keys = _colon_key(FPR_USABLE, "Ann Lee <ann@example.invalid>")

        # No cancels without running pass init
        with patch("passclip.ask", return_value="n") as ask_mock:
            passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        assert "Use key Ann Lee <ann@example.invalid>?" in ask_mock.call_args.args[0]
        assert "Cancelled." in capsys.readouterr().err
        assert not (store.root / ".gpg-id").exists()

        # Yes initializes store with full fingerprint
        passclip._ERROR_SEEN = False
        answers = iter(["y", "n"])  # use key -> yes, git -> no
        monkeypatch.setattr(passclip, "ask", lambda *_a, **_k: next(answers))
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is False
        assert (store.root / ".gpg-id").read_text().strip() == FPR_USABLE

    def test_several_usable_keys_lists_and_picks_or_cancels(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        store.secret_keys = _colon_key(FPR_USABLE, "First <a@example.invalid>") + _colon_key(
            FPR_UNKNOWN, "Second <b@example.invalid>", validity="-"
        )
        answers = iter(["bad", "0", "3", "2", "n"])  # retries, then pick #2, git -> no
        monkeypatch.setattr(passclip, "ask", lambda *_a, **_k: next(answers))
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is False
        assert (store.root / ".gpg-id").read_text().strip() == FPR_UNKNOWN

        # Empty Enter cancels
        passclip._ERROR_SEEN = False
        (store.root / ".gpg-id").unlink()
        monkeypatch.setattr(passclip, "ask", lambda *_a, **_k: "")
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        assert "Cancelled." in capsys.readouterr().err
        assert not (store.root / ".gpg-id").exists()

    def test_entries_without_gpg_id_stops_without_asking_or_running_pass_init(
        self, isolated_environment, store, monkeypatch, terminal
    ):
        clip_file = _install_fake_clipboard(isolated_environment, monkeypatch)
        store.put("web/github", "pw\n")
        with patch("passclip.ask") as ask_mock:
            passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        assert not clip_file.exists()
        ask_mock.assert_not_called()
        assert not any(c[:2] == ["pass", "init"] for c in store.calls)

    def test_untrusted_secret_key_offers_to_trust_and_reproves(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        _make_healthy_store(store)
        store.git("remote", "add", "origin", "git@example.invalid:pass.git")
        store.secret_keys = _colon_key(FPR_USABLE, "Ann Lee <ann@example.invalid>", validity="-")
        store.encrypt_error = (
            "gpg: 1111111111111111: There is no assurance this key belongs to the named user"
        )

        # Answering No leaves fault and does not set ownertrust
        with patch("passclip.ask", return_value="n"):
            passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        assert store.trusted == []

        # Answering Yes sets ownertrust ultimate and re-proves cleanly
        passclip._ERROR_SEEN = False
        with patch("passclip.ask", return_value="y"):
            passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is False
        assert "Encryption and decryption work" in capsys.readouterr().err
        assert store.trusted == [FPR_USABLE]

    def test_untrusted_foreign_key_without_secret_half_never_asks_to_trust(
        self, isolated_environment, store, monkeypatch, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        _make_healthy_store(store)
        store.git("remote", "add", "origin", "git@example.invalid:pass.git")
        store.public_keys = _colon_key(
            FPR_USABLE, "Other <other@example.invalid>", validity="-", rec="pub"
        )
        store.secret_keys = b""
        store.encrypt_error = (
            "gpg: 1111111111111111: There is no assurance this key belongs to the named user"
        )
        with patch("passclip.ask", return_value="y") as ask_mock:
            passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        assert [c.args[0] for c in ask_mock.call_args_list] == ["Accept these keys? [y/N]"]
        assert store.trusted == []

    def test_second_run_on_healthy_store_changes_nothing_and_clears_clipboard(
        self, isolated_environment, store, monkeypatch, terminal
    ):
        clip_file = _install_fake_clipboard(isolated_environment, monkeypatch)
        _make_healthy_store(store)
        with patch("passclip.ask", return_value="") as ask_mock:
            passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is False
        assert ask_mock.call_count == 1
        assert "Remote" in ask_mock.call_args.args[0]
        assert _mutating_calls(store.calls) == []
        assert clip_file.read_text() == ""

    def test_history_that_refuses_commits_is_reported(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        _make_healthy_store(store)
        shutil.rmtree(store.root / ".git")
        hook = isolated_environment / "hooks" / "pre-commit"
        hook.parent.mkdir()
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        with _git_settings().open("a") as f:
            f.write(f"[core]\nhooksPath = {hook.parent}\n")
        monkeypatch.setattr(passclip, "ask", lambda *_a, **_k: "y")
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        assert "Git did not record" in capsys.readouterr().err

    def test_changes_missed_earlier_are_recorded(
        self, isolated_environment, store, monkeypatch, terminal
    ):
        """Without a name and email, git had refused every commit until now."""
        _install_fake_clipboard(isolated_environment, monkeypatch)
        _make_healthy_store(store)
        _git_settings().unlink()
        store.put("late", "pw\n")
        (store.root / "notes.txt").write_text("not an entry\n")
        monkeypatch.setattr(passclip, "ask", lambda *_a, **_k: "")
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is False
        assert store.git("show", "--name-only", "--format=%an <%ae>")[0].split(b"\n\n") == [
            b"Ann Lee <ann@example.invalid>",
            b"late.gpg\n",
        ]

    def test_refused_passphrase_does_not_blame_a_team_member(self, store, capsys):
        _make_healthy_store(store)
        store.public_keys = _colon_key(FPR_USABLE, "Ann <a@example.invalid>") + _colon_key(
            FPR_UNKNOWN, "Team <t@example.invalid>"
        )
        (store.root / ".gpg-id").write_text(f"{FPR_USABLE}\n{FPR_UNKNOWN}\n")
        store.decrypt_error = "gpg: public key decryption failed: Operation cancelled"
        passclip.cmd_setup(check=True)
        err = capsys.readouterr().err
        assert "Operation cancelled" in err
        assert "not on this machine" not in err

    def test_clipboard_that_loses_the_value_is_a_fault(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        (isolated_environment / "bin" / "wl-copy").write_text("#!/bin/sh\ncat >/dev/null\n")
        _make_healthy_store(store)
        monkeypatch.setattr(passclip, "ask", lambda *_a, **_k: "")
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        assert "Copying with 'wl-copy' does not work" in capsys.readouterr().err

    def test_remote_starting_with_dash_is_rejected(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        _make_healthy_store(store)
        answers = iter(["-bad-remote", ""])
        monkeypatch.setattr(passclip, "_read_line", lambda *_a: next(answers))
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is False
        assert store.git("remote")[0] == b""
        assert "'-'" in capsys.readouterr().err

        answers = iter(["-bad-remote", "git@example.invalid:pass.git"])
        monkeypatch.setattr(passclip, "_read_line", lambda *_a: next(answers))
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is False
        assert store.git("remote", "get-url", "origin")[0] == b"git@example.invalid:pass.git\n"
        assert "'-'" in capsys.readouterr().err

    @pytest.mark.parametrize(
        "stage",
        ["name", "email", "use-key", "pick-key", "git", "remote", "trust"],
    )
    def test_ctrl_d_at_any_question_cancels_cleanly(
        self, isolated_environment, store, monkeypatch, terminal, stage
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)

        def fail_on(n):
            seq = []

            def fake_ask(*_a, **_k):
                idx = len(seq)
                seq.append(idx)
                if idx == n:
                    raise EOFError
                return ["Ann Lee", "ann@example.invalid", "y"][idx]

            return fake_ask

        if stage == "name":
            store.root.rmdir()
            monkeypatch.setattr(passclip, "ask", fail_on(0))
        elif stage == "email":
            store.root.rmdir()
            monkeypatch.setattr(passclip, "ask", fail_on(1))
        elif stage == "use-key":
            store.secret_keys = _colon_key(FPR_USABLE, "Ann <ann@example.invalid>")
            monkeypatch.setattr(passclip, "ask", fail_on(0))
        elif stage == "pick-key":
            store.secret_keys = _colon_key(FPR_USABLE, "A <a@example.invalid>") + _colon_key(
                FPR_UNKNOWN, "B <b@example.invalid>", validity="-"
            )
            monkeypatch.setattr(passclip, "ask", fail_on(0))
        elif stage == "git":
            _make_healthy_store(store)
            shutil.rmtree(store.root / ".git")
            monkeypatch.setattr(passclip, "ask", fail_on(0))
        elif stage == "remote":
            _make_healthy_store(store)
            monkeypatch.setattr(passclip, "ask", fail_on(0))
        elif stage == "trust":
            _make_healthy_store(store)
            store.git("remote", "add", "origin", "git@example.invalid:pass.git")
            store.secret_keys = _colon_key(FPR_USABLE, "Ann <ann@example.invalid>", validity="-")
            store.encrypt_error = "There is no assurance this key belongs to the named user"
            monkeypatch.setattr(passclip, "ask", fail_on(0))

        with pytest.raises(EOFError):
            passclip.cmd_setup(check=False)

    @pytest.mark.parametrize(
        "broken, shown",
        [
            ("quick-gen-key", "No key was created"),
            ("init", "The store could not be created"),
            ("remote", "The remote could not be added"),
            ("encrypt", "Encryption failed: gpg: no space left"),
            ("no ids", "names no key"),
        ],
    )
    def test_each_step_that_fails_is_reported(
        self, isolated_environment, store, monkeypatch, capsys, terminal, broken, shown
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        answers = {
            "Name": "Ann",
            "Email": "a@example.invalid",
            "Remote": "git@example.invalid:x",
            "Try": "n",
        }
        monkeypatch.setattr(
            passclip,
            "ask",
            lambda prompt, *_a, **_k: answers.get(prompt.split()[0], "y"),
        )
        if broken in ("remote", "encrypt", "no ids"):
            _make_healthy_store(store)
        if broken == "init":
            store.secret_keys = _colon_key(FPR_USABLE, "Ann <a@example.invalid>")
        if broken == "encrypt":
            store.encrypt_error = "gpg: no space left"
        if broken == "no ids":
            (store.root / ".gpg-id").write_text("# nothing\n")
        if broken == "remote":
            real = store.git
            refuse = (b"", "refused", 1)
            monkeypatch.setattr(
                store, "git", lambda *a, **k: refuse if "add" in a else real(*a, **k)
            )
        store.fail = {"quick-gen-key": "before", "init": "before"}
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        assert shown in capsys.readouterr().err

    def test_quick_gen_key_retries_with_same_identity_or_stops_on_no(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        store.root.rmdir()
        store.generated_key = _colon_key(FPR_USABLE, "Ann Lee <ann@example.invalid>")
        real_run = store.run
        attempts = 0

        def fail_once(argv, *args, **kwargs):
            nonlocal attempts
            if "--quick-gen-key" in argv:
                attempts += 1
                if attempts == 1:
                    return b"", "gpg: cancelled", 2
            return real_run(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", fail_once)
        answers, prompts = iter(["Ann Lee", "ann@example.invalid", "", "n"]), []
        monkeypatch.setattr(
            passclip, "_read_line", lambda label, _s: prompts.append(label) or next(answers)
        )
        passclip.cmd_setup(check=False)

        assert passclip._ERROR_SEEN is False
        assert attempts == 2
        assert prompts.count("Name: ") == 1 and prompts.count("Email: ") == 1
        assert "Try again? [Y/n]: " in prompts
        gen_calls = [c for c in store.calls if "--quick-gen-key" in c]
        assert len(gen_calls) == 1
        assert "Ann Lee <ann@example.invalid>" in gen_calls[0]
        assert (store.root / ".gpg-id").read_text().strip() == FPR_USABLE

    def test_decrypt_failure_retries_when_secret_key_is_present(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        _make_healthy_store(store)
        store.git("remote", "add", "origin", "git@example.invalid:pass.git")
        real_run = store.run
        decrypts = 0

        def fail_once(argv, *args, **kwargs):
            nonlocal decrypts
            if "--decrypt" in argv:
                decrypts += 1
                if decrypts == 1:
                    return b"", "gpg: Bad passphrase", 2
            return real_run(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", fail_once)
        answers, prompts = iter([""]), []
        monkeypatch.setattr(
            passclip, "_read_line", lambda label, _s: prompts.append(label) or next(answers)
        )
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is False
        assert decrypts == 2
        assert prompts == ["Try again? [Y/n]: "]
        assert "Encryption and decryption work" in capsys.readouterr().err

        # Declining Try again reports the fault as before
        monkeypatch.setattr(passclip, "_run", store.run)
        store.decrypt_error = "gpg: Bad passphrase"
        answers = iter(["n"])
        monkeypatch.setattr(passclip, "_read_line", lambda *_a: next(answers))
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        assert "Decryption failed" in capsys.readouterr().err

        # setup --check still asks nothing
        passclip._ERROR_SEEN = False
        with patch("passclip._read_line") as read_line:
            passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN is True
        read_line.assert_not_called()

    def test_trust_that_does_not_help_is_offered_once(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        _make_healthy_store(store)
        store.git("remote", "add", "origin", "git@example.invalid:pass.git")
        store.secret_keys = _colon_key(FPR_USABLE, "Ann Lee <ann@example.invalid>", validity="-")
        store.encrypt_error = "There is no assurance this key belongs to the named user"
        monkeypatch.setattr(passclip, "_trust", lambda _fpr: "")
        answers = iter(["y"])
        monkeypatch.setattr(passclip, "_read_line", lambda *_a: next(answers))
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        assert "not marked as trusted" in capsys.readouterr().err

    def test_decrypt_retry_works_after_trusting_own_key_and_skips_missing_key(
        self, isolated_environment, store, monkeypatch, capsys, terminal
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        _make_healthy_store(store)
        store.git("remote", "add", "origin", "git@example.invalid:pass.git")
        store.secret_keys = _colon_key(FPR_USABLE, "Ann Lee <ann@example.invalid>", validity="-")
        store.encrypt_error = "There is no assurance this key belongs to the named user"
        real_run = store.run
        decrypts = 0

        def fail_first_decrypt(argv, *args, **kwargs):
            nonlocal decrypts
            if "--decrypt" in argv:
                decrypts += 1
                if decrypts == 1:
                    return b"", "gpg: Bad passphrase", 2
            return real_run(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", fail_first_decrypt)
        answers = iter(["y", ""])  # trust key -> yes, retry decrypt -> Enter (yes)
        monkeypatch.setattr(passclip, "_read_line", lambda *_a: next(answers))
        passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is False
        assert decrypts == 2

        # Missing secret key never asks "Try again?"
        monkeypatch.setattr(passclip, "_run", store.run)
        store.public_keys = _colon_key(FPR_USABLE, "Ann <ann@example.invalid>", rec="pub")
        store.secret_keys = b""
        store.decrypt_error = "gpg: decryption failed: No secret key"
        with patch("passclip._read_line") as read_line:
            passclip.cmd_setup(check=False)
        assert passclip._ERROR_SEEN is True
        read_line.assert_not_called()
        assert "not on this machine" in capsys.readouterr().err


class TestEntriesThatAreNotListed:
    """Hidden entries and links are left out of the list, but saving can still hit them."""

    @pytest.fixture(autouse=True)
    def unlisted(self, store, monkeypatch, tmp_path):
        monkeypatch.chdir(tmp_path)
        store.put("web/x", "old\n")
        store.put(".hid/x", "old\n")
        (store.root / "folder").symlink_to("web")
        (tmp_path / "outside").write_text("mine")
        (store.root / "link.gpg").symlink_to(tmp_path / "outside")
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"new\n")))

    @pytest.mark.parametrize("name", ["folder/x", ".hid/x"])
    def test_add_does_not_replace_without_force(self, store, name):
        with pytest.raises(SystemExit) as exc:
            passclip.cmd_add(name, structured=False)
        assert exc.value.code == 2
        assert store.get(name) == b"old\n"
        passclip.cmd_add(name, structured=False, force=True)
        assert store.get(name) == b"new\n"
        passclip.cmd_undo(yes=True)
        assert store.get(name) == b"old\n"

    @pytest.mark.parametrize("name", ["web/x/", "web/x//", "folder/x/"])
    def test_add_with_a_slash_at_the_end_is_the_same_entry(self, store, name):
        with pytest.raises(SystemExit) as exc:
            passclip.cmd_add(name, structured=False)
        assert exc.value.code == 2
        assert store.get("web/x") == b"old\n"
        passclip.cmd_add(name, structured=False, force=True)
        assert store.names().count("web/x") == 1
        passclip.cmd_undo(yes=True)
        assert store.get("web/x") == b"old\n"

    def test_add_refuses_a_link(self, store, tmp_path, capsys):
        passclip.cmd_add("link", structured=False, force=True)
        assert passclip._ERROR_SEEN
        assert "'link' is a link" in capsys.readouterr().err
        assert (tmp_path / "outside").read_text() == "mine"
        assert not any(argv[:2] == ["pass", "insert"] for argv in store.calls)

    def test_import(self, store, tmp_path, capsys):
        Path("in.csv").write_text("name,folder,password\nx,folder,new\nlink,,new\nok,,new\n")
        passclip.cmd_import("in.csv", dry_run=True)
        shown, err = capsys.readouterr()
        assert "folder/x (exists)" in shown
        assert "'link' is a link" in err
        with pytest.raises(SystemExit) as exc:
            passclip.cmd_import("in.csv")
        assert exc.value.code == 2
        assert store.get("web/x") == b"old\n"
        passclip.cmd_import("in.csv", force=True)
        assert "Imported 2 entries." in capsys.readouterr().err
        assert (tmp_path / "outside").read_text() == "mine"
        assert store.get("web/x").startswith(b"new\n")
        assert store.get("ok").startswith(b"new\n")
        passclip.cmd_undo(yes=True)
        assert store.get("web/x") == b"old\n"

    def test_import_keeps_rows_apart_that_meet_through_a_link(self, store, capsys):
        store.put("web/n", "old\n")
        store.put("web/n-2", "keep\n")
        Path("in.csv").write_text("name,folder,password\nn,web,one\nn,folder,two\nn,folder,three\n")
        passclip.cmd_import("in.csv", force=True)
        assert "Imported 3 entries." in capsys.readouterr().err
        got = [store.get(f"web/{name}").split(b"\n")[0] for name in ("n", "n-2", "n-3", "n-4")]
        assert got == [b"one", b"keep", b"two", b"three"]
        passclip.cmd_undo(yes=True)
        assert store.get("web/n") == b"old\n"

    @pytest.mark.parametrize("problem", [OSError(36, "File name too long"), RuntimeError("loop")])
    def test_name_the_system_refuses(self, store, monkeypatch, capsys, problem):
        """Older Python versions raise for these."""
        real = Path.resolve

        def resolve(path, *args):
            if path.name == "long.gpg":
                raise problem
            return real(path, *args)

        monkeypatch.setattr(Path, "resolve", resolve)
        Path("in.csv").write_text("name,folder,password\na,,new\nlong,,new\nb,,new\n")
        passclip.cmd_import("in.csv")
        err = capsys.readouterr().err
        assert "'long' cannot be used: " in err
        assert "Imported 2 entries." in err
        assert "1 entry could not be imported" in err
        passclip.cmd_add("long", structured=False)
        assert passclip._ERROR_SEEN


class TestConfigFile:
    def saved(self):
        return json.loads(passclip.CONFIG_PATH.read_text())

    def test_only_what_was_set_is_saved(self):
        passclip.cmd_config_set("clip_timeout", "30")
        assert self.saved() == {"clip_timeout": 30}
        passclip.cmd_config_set("default_password_length", "25")
        assert self.saved() == {"clip_timeout": 30, "default_password_length": 25}

    def test_a_store_that_was_set_stays(self, tmp_path):
        passclip.cmd_config_set("pass_dir", str(tmp_path))
        passclip.cmd_config_set("clip_timeout", "30")
        assert self.saved() == {"pass_dir": str(tmp_path), "clip_timeout": 30}

    @pytest.mark.parametrize("damaged", ["{", "[]", "5", '{"typo": 1}'])
    def test_damaged_file_is_replaced(self, damaged):
        passclip.CONFIG_PATH.parent.mkdir(parents=True)
        passclip.CONFIG_PATH.write_text(damaged)
        passclip.cmd_config_set("clip_timeout", "30")
        assert self.saved() == {"clip_timeout": 30}


class TestWhatIsLostWhenItFails:
    def test_pass_must_not_read_a_name_as_a_pattern(self):
        done = MagicMock(stdout=b"", stderr=b"", returncode=0)
        with patch("passclip.subprocess.run", return_value=done) as run:
            passclip._remove_entry("bank?")
            assert run.call_args.kwargs["env"]["GIT_LITERAL_PATHSPECS"] == "1"
            # setup itself looks for *.gpg with git.
            passclip._git(Path("/x"), "status")
            assert "GIT_LITERAL_PATHSPECS" not in run.call_args.kwargs["env"]

    def test_file_that_stays_is_not_called_deleted(self, store, monkeypatch, capsys):
        store.put("web/x", "old\n")
        monkeypatch.setattr(passclip, "_run", lambda *_a, **_k: (b"", "Permission denied", 0))
        passclip.cmd_rm(["web/x"], force=True)
        assert passclip._ERROR_SEEN
        err = capsys.readouterr().err
        assert "Could not delete 'web/x': Permission denied" in err
        assert "Deleted" not in err

    def test_file_without_a_name_is_not_an_entry(self, store):
        store.put("web/x", "a\n")
        (store.root / "web" / ".gpg").write_bytes(b"")
        (store.root / ".gpg").write_bytes(b"")
        assert passclip.get_all_entries() == ["web/x"]

    @pytest.mark.parametrize("gone", [True, False])
    def test_failed_save_says_how_to_get_the_entry_back(self, store, monkeypatch, capsys, gone):
        store.put("web/x", "old\n")

        def insert(entry, _content):
            if gone:
                store.path(entry).unlink()
            return False, "write error"

        monkeypatch.setattr(passclip, "_insert_entry", insert)
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"new\n")))
        passclip.cmd_add("web/x", structured=False, force=True)
        err = capsys.readouterr().err
        assert "write error" in err
        assert ("passclip undo" in err) is gone

    def test_failed_write_keeps_the_settings(self, monkeypatch, capsys):
        passclip.cmd_config_set("clip_timeout", "30")
        before = passclip.CONFIG_PATH.read_bytes()
        monkeypatch.setattr(passclip, "_write_private", MagicMock(side_effect=OSError(28, "full")))
        with pytest.raises(SystemExit) as exc:
            passclip.cmd_config_set("clip_timeout", "20")
        assert exc.value.code == 1
        assert "Could not write" in capsys.readouterr().err
        assert passclip.CONFIG_PATH.read_bytes() == before

    def test_settings_behind_a_link(self, tmp_path):
        real = tmp_path / "dotfiles.json"
        real.write_text("{}")
        passclip.CONFIG_PATH.parent.mkdir(parents=True)
        passclip.CONFIG_PATH.symlink_to(real)
        passclip.cmd_config_set("clip_timeout", "30")
        assert passclip.CONFIG_PATH.is_symlink()
        assert json.loads(real.read_text()) == {"clip_timeout": 30}


class TestImportThatFailsHalfway:
    @pytest.mark.parametrize("lost", [True, False])
    def test_undo_is_suggested_only_if_something_was_lost(
        self, store, tmp_path, monkeypatch, capsys, lost
    ):
        store.put("a", "old\n")
        store.put("b", "old\n")
        rows = "name,password\na,new\nb,new\nc,new\n"
        (tmp_path / "x.csv").write_text(rows)
        real = passclip._insert_entry

        def insert(entry, content):
            if entry == "a":
                return real(entry, content)
            if lost and entry == "b":
                store.path("b").unlink()
            return False, "write error"

        monkeypatch.setattr(passclip, "_insert_entry", insert)
        passclip.cmd_import(str(tmp_path / "x.csv"), force=True)
        err = capsys.readouterr().err
        assert "2 entries could not be imported" in err
        assert ("passclip undo" in err) is lost


class TestRepositoryAroundTheStore:
    """`pass` does not use one, so neither must setup, sync or health."""

    @pytest.fixture
    def outer(self, store, isolated_environment):
        _make_healthy_store(store)
        store.put("web/x", "pw\n")
        (store.root / ".git").rename(isolated_environment / ".git")

        def git(*args):
            done = subprocess.run(["git", "-C", isolated_environment, *args], capture_output=True)
            return done.stdout.decode()

        self.before = git("log", "--format=%H")
        assert self.before
        return git

    def test_setup_starts_a_history_of_its_own(
        self, isolated_environment, store, outer, monkeypatch, terminal, capsys
    ):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        asked = []
        monkeypatch.setattr(passclip, "ask", lambda q, *_a, **_k: asked.append(q) or "")
        passclip.cmd_setup(check=False)
        assert any("history of changes" in question for question in asked)
        assert (store.root / ".git").is_dir()
        assert outer("log", "--format=%H") == self.before

    def test_check_sync_and_health_do_not_see_it(self, store, outer, capsys):
        passclip.cmd_setup(check=True)
        assert "History: off" in capsys.readouterr().err
        with pytest.raises(SystemExit):
            passclip.cmd_sync()
        assert "no history here" in capsys.readouterr().err
        assert passclip._last_changes(store.root) == ({}, "the store has no git history")

    def test_relative_path_to_the_store(self, store, outer, isolated_environment, monkeypatch):
        monkeypatch.chdir(isolated_environment)
        monkeypatch.setitem(passclip.CONFIG, "pass_dir", store.root.name)
        assert passclip._child_env()["PASSWORD_STORE_DIR"] == str(store.root)
        assert passclip._last_changes(passclip._store_dir()) == (
            {},
            "the store has no git history",
        )

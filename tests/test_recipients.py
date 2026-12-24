"""Nothing is encrypted to a key that was not accepted."""

import io
import json
import shutil
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import passclip
from tests.test_store_and_backups import (
    FPR_UNKNOWN,
    FPR_USABLE,
    _colon_key,
    _install_fake_clipboard,
    _make_healthy_store,
)

CSV = "name,folder,username,password\nb,web,u,new\n"
WRITING = {
    "add": lambda: passclip.cmd_add("web/b", structured=False),
    "add with questions": lambda: passclip.cmd_add(),
    "edit": lambda: passclip.cmd_edit(["web/a"], field="username"),
    "passwd": lambda: passclip.cmd_passwd(["web/a"]),
    "passwd -g": lambda: passclip.cmd_passwd(["web/a"], generate=True),
    "mv": lambda: passclip.cmd_move_or_copy("web/a", "web/b"),
    "cp": lambda: passclip.cmd_move_or_copy("web/a", "web/b", copy_mode=True),
    "otp --add": lambda: passclip.cmd_otp_add(["web/a"]),
    "import": lambda: passclip.cmd_import("in.csv"),
    "undo": lambda: passclip.cmd_undo(yes=True),
}


def state_file():
    return passclip.CONFIG_PATH.parent / "state.json"


def recorded(root):
    return json.loads(state_file().read_text())["stores"][str(root)]["recipients"]


@pytest.fixture
def accepted(store, monkeypatch, tmp_path):
    """A store with one entry, one undo record and accepted keys."""
    monkeypatch.chdir(tmp_path)
    Path("in.csv").write_text(CSV)
    (store.root / ".gpg-id").write_text("me@example.invalid\n")
    store.put("web/a", "old\n")
    with passclip._undoable("edit", ["web/a"]):
        store.put("web/a", "pw\n")
    passclip._check_recipients()
    assert recorded(store.root) == {".gpg-id": ["me@example.invalid"]}
    store.calls.clear()
    return store


def refused(capsys):
    """The message of a command that must stop because of the keys."""
    with pytest.raises(SystemExit) as exc:
        passclip._check_recipients()
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "passclip setup" in err
    return err


@pytest.mark.parametrize("command", WRITING)
def test_writing_stops_before_any_question(accepted, monkeypatch, terminal, capsys, command):
    (accepted.root / ".gpg-id").write_text("me@example.invalid\nevil@example.invalid\n")
    before = accepted.path("web/a").read_bytes()

    def asked(*_a, **_k):
        raise AssertionError("asked a question first")

    for name in ("ask", "confirm", "read_key", "_read_clipboard"):
        monkeypatch.setattr(passclip, name, asked)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"new\n")))
    with pytest.raises(SystemExit) as exc:
        WRITING[command]()
    assert exc.value.code == 1
    assert passclip._ERROR_SEEN
    assert accepted.calls == []
    assert accepted.names() == ["web/a"]
    assert accepted.path("web/a").read_bytes() == before
    assert ".gpg-id: added evil@example.invalid" in capsys.readouterr().err


def test_reading_and_rm_are_not_blocked(accepted, capsys):
    (accepted.root / ".gpg-id").write_text("evil@example.invalid\n")
    passclip.cmd_cat("web/a")
    passclip.cmd_ls()
    passclip.cmd_undo(list_records=True)
    passclip.cmd_import("in.csv", dry_run=True)
    passclip.cmd_rm(["web/a"], force=True)
    assert not passclip._ERROR_SEEN
    assert accepted.names() == []


def test_first_write_records_the_keys(store, monkeypatch):
    (store.root / ".gpg-id").write_text("b@x # work\n\na@x\n# note\n")
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"new\n")))
    passclip.cmd_add("web/a", structured=False)
    assert store.get("web/a") == b"new\n"
    assert recorded(store.root) == {".gpg-id": ["a@x", "b@x "]}
    assert state_file().stat().st_mode & 0o777 == 0o600
    assert [f.name for f in state_file().parent.iterdir()] == ["state.json"]


def test_nothing_is_recorded_before_a_store_exists(store):
    passclip._check_recipients()
    assert not state_file().exists()


@pytest.mark.parametrize("folder", ["web", "deep/er", ".hidden"])
def test_new_gpg_id_in_a_subfolder(accepted, capsys, folder):
    (accepted.root / folder).mkdir(parents=True, exist_ok=True)
    (accepted.root / folder / ".gpg-id").write_text("evil@example.invalid\n")
    assert f"{folder}/.gpg-id (new): added evil@example.invalid" in refused(capsys)


def test_new_gpg_id_with_the_same_key_or_none(accepted, capsys):
    (accepted.root / "web" / ".gpg-id").write_text("me@example.invalid\n")
    assert "web/.gpg-id (new)" in refused(capsys)
    (accepted.root / "web" / ".gpg-id").write_text("")
    assert "web/.gpg-id (new): names no key" in refused(capsys)


def test_removed_gpg_id(accepted, capsys):
    (accepted.root / "web" / ".gpg-id").write_text("web@example.invalid\n")
    passclip._remember(accepted.root, "recipients", passclip._recipients(accepted.root))
    (accepted.root / "web" / ".gpg-id").unlink()
    assert "web/.gpg-id (deleted): removed web@example.invalid" in refused(capsys)


def test_swapped_key_names_both(accepted, capsys):
    (accepted.root / ".gpg-id").write_text("evil@example.invalid\n")
    assert ".gpg-id: added evil@example.invalid, removed me@example.invalid" in refused(capsys)


def test_two_stores_are_kept_apart(accepted, monkeypatch, tmp_path, capsys):
    other = tmp_path / "other"
    other.mkdir()
    (other / ".gpg-id").write_text("other@example.invalid\n")
    monkeypatch.setitem(passclip.CONFIG, "pass_dir", str(other))
    passclip._check_recipients()
    assert recorded(other) == {".gpg-id": ["other@example.invalid"]}
    assert recorded(accepted.root) == {".gpg-id": ["me@example.invalid"]}
    link = tmp_path / "link"
    link.symlink_to(accepted.root)
    monkeypatch.setitem(passclip.CONFIG, "pass_dir", str(link))
    (accepted.root / ".gpg-id").write_text("evil@example.invalid\n")
    refused(capsys)


@pytest.mark.parametrize("own_file", [True, False])
@pytest.mark.parametrize("inside", [True, False])
def test_new_link_to_a_folder(accepted, tmp_path, capsys, inside, own_file):
    """`pass` follows links to folders, and uses the .gpg-id it finds there."""
    team = (accepted.root if inside else tmp_path) / "team"
    (team / "sub").mkdir(parents=True)
    (team / ("" if own_file else "sub") / ".gpg-id").write_text("team@example.invalid\n")
    passclip._remember(accepted.root, "recipients", passclip._recipients(accepted.root))
    passclip._check_recipients()
    (accepted.root / "personal").symlink_to(team)
    err = refused(capsys)
    assert f"personal (new): added link to {team}" in err
    if own_file:
        assert "personal/.gpg-id (new): added team@example.invalid" in err


def test_change_behind_an_accepted_link(accepted, tmp_path, capsys):
    (tmp_path / "ext").mkdir()
    (accepted.root / "ext").symlink_to(tmp_path / "ext")
    passclip._remember(accepted.root, "recipients", passclip._recipients(accepted.root))
    (tmp_path / "ext" / ".gpg-id").write_text("evil@example.invalid\n")
    assert "ext/.gpg-id (new): added evil@example.invalid" in refused(capsys)


def test_links_in_circles_end(accepted):
    for i in range(12):
        (accepted.root / f"d{i}").mkdir()
        for j in range(12):
            (accepted.root / f"d{i}" / f"l{j}").symlink_to(accepted.root / f"d{j}")
    assert len(passclip._recipients(accepted.root)) == 1 + 144


def test_failed_save_keeps_the_old_state(accepted, monkeypatch):
    before = state_file().read_bytes()

    def full_disk(path, _data):
        path.write_bytes(b"{")
        raise OSError("disk full")

    monkeypatch.setattr(passclip, "_write_private", full_disk)
    with pytest.raises(SystemExit):
        passclip._remember(accepted.root, "backup", {"folder": "/x", "time": "now"})
    assert state_file().read_bytes() == before


@pytest.mark.parametrize(
    "text",
    ["", "{", "[]", "{}", '{"stores": []}', '{"stores": {"%s": null}}']
    + ['{"stores": {"%s": {"recipients": ' + bad + "}}}" for bad in ("null", '{".gpg-id": null}')],
)
def test_damaged_state_is_not_an_empty_one(accepted, capsys, text):
    text = text.replace("%s", str(accepted.root))
    state_file().write_text(text)
    with pytest.raises(SystemExit) as exc:
        passclip._check_recipients()
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "damaged" in err
    assert f"rm {state_file()}" in err
    assert state_file().read_text() == text


def test_control_characters_are_not_shown(accepted, capsys):
    (accepted.root / "e\x1b[2Jv\nil").mkdir()
    (accepted.root / "e\x1b[2Jv\nil" / ".gpg-id").write_text("x\x1b[31m\n")
    err = refused(capsys)
    assert "\x1b" not in err
    assert "e\ufffd[2Jv\ufffdil/.gpg-id" in err


class TestSetup:
    @pytest.fixture(autouse=True)
    def ready(self, isolated_environment, store, monkeypatch):
        _install_fake_clipboard(isolated_environment, monkeypatch)
        _make_healthy_store(store)

    def run(self, monkeypatch, *answers):
        """Run setup; every question after `answers` gets Enter."""
        asked, left = [], iter(answers)
        monkeypatch.setattr(
            passclip, "ask", lambda prompt, *_a, **_k: asked.append(prompt) or next(left, "")
        )
        passclip._ERROR_SEEN = False
        passclip.cmd_setup()
        return asked

    def test_records_only_after_a_yes(self, store, monkeypatch, terminal, capsys):
        self.run(monkeypatch)
        accepted = recorded(store.root)
        (store.root / "web").mkdir()
        (store.root / "web" / ".gpg-id").write_text("evil@example.invalid\n")
        store.calls.clear()
        for answer in ("", "n"):
            assert self.run(monkeypatch, answer) == ["Accept these keys? [y/N]"]
            assert passclip._ERROR_SEEN
            assert "web/.gpg-id (new): added evil@example.invalid" in capsys.readouterr().err
            assert recorded(store.root) == accepted
            assert store.calls == []
        assert self.run(monkeypatch, "y")[0] == "Accept these keys? [y/N]"
        assert not passclip._ERROR_SEEN
        assert recorded(store.root) == accepted | {"web/.gpg-id": ["evil@example.invalid"]}

    def test_check_reports_a_difference_and_records_nothing(self, store, capsys):
        passclip.cmd_setup(check=True)
        assert not passclip._ERROR_SEEN
        assert not state_file().exists()
        passclip._check_recipients()
        before = state_file().read_bytes()
        (store.root / ".gpg-id").write_text(f"{'1' * 40}\nevil\n")
        store.git("commit", "-am", "arrived through sync")
        passclip.cmd_setup(check=True)
        assert passclip._ERROR_SEEN
        assert "!!  " in (err := capsys.readouterr().err)
        assert ".gpg-id: added evil" in err
        assert state_file().read_bytes() == before

    def test_new_store_is_recorded_without_a_question(self, store, monkeypatch, terminal):
        passclip._check_recipients()
        shutil.rmtree(store.root)
        (store.root).mkdir()
        store.secret_keys = store.secret_keys.replace(b"1" * 40, b"9" * 40)
        asked = self.run(monkeypatch)
        assert "Accept these keys? [y/N]" not in asked
        assert recorded(store.root) == {".gpg-id": ["9" * 40]}

    def test_suggests_a_backup_until_there_is_one(self, store, monkeypatch, terminal, capsys):
        self.run(monkeypatch)
        assert "passclip backup" not in capsys.readouterr().err
        store.put("web/a", "pw\n")
        self.run(monkeypatch)
        assert "passclip backup" in capsys.readouterr().err
        passclip._remember(store.root, "backup", {"folder": "/x", "time": "now"})
        self.run(monkeypatch)
        assert "passclip backup" not in capsys.readouterr().err

    def test_new_store_with_a_leftover_gpg_id_asks(self, store, monkeypatch, terminal, capsys):
        passclip._check_recipients()
        before = recorded(store.root)
        shutil.rmtree(store.root)
        (store.root / "web").mkdir(parents=True)
        (store.root / "web" / ".gpg-id").write_text("evil@example.invalid\n")
        asked = self.run(monkeypatch, "y", "n")
        assert asked[-1] == "Accept these keys? [y/N]"
        assert "web/.gpg-id (new): added evil@example.invalid" in capsys.readouterr().err
        assert recorded(store.root) == before

    def test_records_the_keys_it_showed(self, store, monkeypatch, terminal, capsys):
        self.run(monkeypatch)
        (store.root / "web").mkdir()
        (store.root / "web" / ".gpg-id").write_text("shown@example.invalid\n")

        def ask(prompt, *_a, **_k):
            if "Accept" not in prompt:
                return ""
            (store.root / "web" / ".gpg-id").write_text("later@example.invalid\n")
            return "y"

        monkeypatch.setattr(passclip, "ask", ask)
        passclip.cmd_setup()
        assert recorded(store.root)["web/.gpg-id"] == ["shown@example.invalid"]

    def test_keys_of_others_are_shown_the_first_time(self, store, monkeypatch, terminal, capsys):
        (store.root / "web").mkdir()
        (store.root / "web" / ".gpg-id").write_text(f"{'1' * 40}\nevil@example.invalid\n")
        passclip.cmd_setup(check=True)
        assert "Not yours: web/.gpg-id: evil@example.invalid" in capsys.readouterr().err
        for answer in ("", "n"):
            assert self.run(monkeypatch, answer) == ["Accept these keys? [y/N]"]
            assert "  web/.gpg-id: evil@example.invalid\n" in capsys.readouterr().err
            assert passclip._ERROR_SEEN
            assert not state_file().exists()
        assert self.run(monkeypatch, "y")[0] == "Accept these keys? [y/N]"
        assert recorded(store.root)["web/.gpg-id"] == sorted(["1" * 40, "evil@example.invalid"])
        assert "Accept these keys? [y/N]" not in self.run(monkeypatch)

    def test_own_keys_are_accepted_without_a_question(self, store, monkeypatch, terminal, capsys):
        assert "Accept these keys? [y/N]" not in self.run(monkeypatch)
        assert "not yours" not in capsys.readouterr().err
        assert recorded(store.root) == {".gpg-id": ["1" * 40]}


def test_first_write_names_the_keys_of_others(store, capsys):
    _make_healthy_store(store)
    (store.root / ".gpg-id").write_text(f"{'1' * 40}\nevil\x1b[31m\n")
    passclip._check_recipients()
    err = capsys.readouterr().err
    assert "not yours" in err
    assert "  .gpg-id: evil\ufffd[31m\n" in err
    passclip._check_recipients()
    assert capsys.readouterr().err == ""


def test_first_write_with_own_keys_says_nothing(store, capsys):
    _make_healthy_store(store)
    passclip._check_recipients()
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("mine", ["r", "u"])
def test_address_that_someone_else_has_too(store, mine):
    _make_healthy_store(store)
    team = "Team <team@example.invalid>"
    store.secret_keys += _colon_key("8" * 40, team, validity=mine)
    store.public_keys = b"".join(
        _colon_key(fpr, team, validity=validity, rec="pub")
        for fpr, validity in (("8" * 40, mine), (FPR_UNKNOWN, "f"))
    )
    found = passclip._foreign_keys({".gpg-id": [FPR_USABLE, "team@example.invalid"]})
    assert found == [".gpg-id: team@example.invalid"]


def test_expired_key_with_the_same_address_does_not_count(store):
    _make_healthy_store(store)
    uid = "Ann Lee <ann@example.invalid>"
    old = _colon_key(FPR_UNKNOWN, uid, validity="e", rec="pub")
    store.public_keys = _colon_key(FPR_USABLE, uid, rec="pub") + old
    assert passclip._foreign_keys({".gpg-id": ["ann@example.invalid"]}) == []


def test_links_to_folders_are_not_keys(store, capsys):
    _make_healthy_store(store)
    (store.root / "web").mkdir()
    (store.root / "folder").symlink_to("web")
    passclip._check_recipients()
    assert capsys.readouterr().err == ""
    assert "folder" in recorded(store.root)
    (store.root / "web" / ".gpg-id").write_text("evil\n")
    assert passclip._foreign_keys(passclip._recipients(store.root)) == [
        "folder/.gpg-id: evil",
        "web/.gpg-id: evil",
    ]


def test_broken_gpg_does_not_make_own_keys_foreign(store, monkeypatch, capsys):
    _make_healthy_store(store)
    monkeypatch.setattr(store, "_run_gpg", lambda *_a: (b"", "gpg.conf:1: invalid option", 2))
    with pytest.raises(SystemExit):
        passclip._check_recipients()
    err = capsys.readouterr().err
    assert "gpg.conf:1: invalid option" in err
    assert "not yours" not in err
    assert not state_file().exists()


@pytest.mark.parametrize(
    "odd", ["\u00a0me@example.invalid", "me@example.invalid\r", "\x0bme@example.invalid"]
)
def test_name_that_only_looks_the_same(accepted, capsys, odd):
    """gpg takes it for another name, so it may mean another key."""
    (accepted.root / ".gpg-id").write_bytes(f"me@example.invalid\n{odd}\n".encode())
    assert f"added {ascii(odd)}" in refused(capsys)


def test_spaces_that_pass_drops_do_not_count(accepted):
    (accepted.root / ".gpg-id").write_text(" \tme@example.invalid \t\n")
    passclip._check_recipients()


def test_path_that_is_too_long(accepted, monkeypatch, capsys):
    monkeypatch.setattr(
        passclip.os, "walk", MagicMock(side_effect=OSError(36, "File name too long"))
    )
    with pytest.raises(SystemExit):
        passclip._check_recipients()
    assert "shorter path" in capsys.readouterr().err

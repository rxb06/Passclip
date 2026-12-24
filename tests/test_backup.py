"""Backups: what goes in, who can read them, and what is left when something fails."""

import hashlib
import io
import json
import os
import re
import sys
import tarfile
from pathlib import Path

import pytest

import passclip
from tests.test_store_and_backups import FPR_USABLE, _colon_key, _files

PASSPHRASE = "correct-horse-battery-9"  # credactor:ignore
ANN = "Ann Lee <ann@example.invalid>"


@pytest.fixture
def full(store):
    """A store with two entries and its key."""
    store.secret_keys = _colon_key(FPR_USABLE, ANN)
    (store.root / ".gpg-id").write_text(FPR_USABLE + "\n")
    store.put("top", "pw0\n")
    store.put("web/a", "pw1\n")
    return store


def passphrase_fd(text=PASSPHRASE):
    """A descriptor that holds `text` and a second line that must not be read as part of it."""
    r, w = os.pipe()
    os.write(w, text.encode() + b"\nsecond line\n")
    os.close(w)
    return r


def backup(path, with_key=True, text=PASSPHRASE):
    passclip.cmd_backup(None if path is None else str(path), with_key, passphrase_fd(text))


def opened(path, text=PASSPHRASE):
    """Name -> content of a backup, manifest first, read without passclip's own checks."""
    sealed = Path(path).read_bytes()
    assert sealed[2:15] == hashlib.sha256(text.encode()).digest()[:13]
    with tarfile.open(fileobj=io.BytesIO(sealed[48:])) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar}


def exits(code, command, *args, **kwargs):
    with pytest.raises(SystemExit) as exc:
        command(*args, **kwargs)
    assert exc.value.code == code


def recorded_backup(store):
    return passclip._load_state().get(str(store.root), {}).get("backup")


def answer(monkeypatch, *answers):
    """Answer the questions in order, and return the list they are collected in."""
    asked, left = [], iter(answers)

    def read_line(label, secret):
        asked.append((label.removesuffix(": "), secret))
        reply = next(left)
        return reply() if callable(reply) else reply

    monkeypatch.setattr(passclip, "_read_line", read_line)
    return asked


class TestContents:
    def test_manifest_first_then_store_and_key(self, full, tmp_path):
        backup(tmp_path / "b.pcb")
        files = opened(tmp_path / "b.pcb")
        assert list(files) == [
            "manifest.json",
            "store/.gpg-id",
            "store/top.gpg",
            "store/web/a.gpg",
            "key.gpg",
        ]
        manifest = json.loads(files.pop("manifest.json"))
        assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC", manifest.pop("created"))
        assert manifest == {
            "format": 1,
            "keys": [FPR_USABLE],
            "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
        }
        assert files["store/web/a.gpg"] == b"ENC:pw1\n"
        assert (tmp_path / "b.pcb").stat().st_mode & 0o777 == 0o600
        assert not passclip._ERROR_SEEN

    def test_without_the_key_it_is_named_but_not_included(self, full, tmp_path, capsys):
        backup(tmp_path / "b.pcb", with_key=False)
        files = opened(tmp_path / "b.pcb")
        assert "key.gpg" not in files
        assert json.loads(files["manifest.json"])["keys"] == [FPR_USABLE]
        assert not any("--export-secret-keys" in c for c in full.calls)
        assert "without the key" in capsys.readouterr().err

    def test_links_other_files_and_programs_stay_out(self, full, tmp_path):
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "x.gpg").write_bytes(b"x")
        full.put(".hidden", "stays\n")
        for name in (".git/hooks/x.gpg", ".extensions/x.gpg", "web/.old/x.gpg"):
            full.put(name.removesuffix(".gpg"), "x\n")
        (full.root / "link.gpg").symlink_to(outside / "x.gpg")
        (full.root / "folder").symlink_to(outside)
        (full.root / "notes.txt").write_text("no")
        os.mkfifo(full.root / "pipe.gpg")
        backup(tmp_path / "b.pcb", with_key=False)
        assert set(opened(tmp_path / "b.pcb")) == {
            "manifest.json",
            "store/.gpg-id",
            "store/.hidden.gpg",
            "store/top.gpg",
            "store/web/.old/x.gpg",
            "store/web/a.gpg",
        }

    def test_signatures_of_the_keys_come_back(self, full, tmp_path):
        (full.root / ".gpg-id.sig").write_bytes(b"sig\x00one")
        (full.root / "web" / ".gpg-id").write_text(FPR_USABLE + "\n")
        (full.root / "web" / ".gpg-id.sig").write_bytes(b"sig\x00two")
        (full.root / "web" / "other.sig").write_bytes(b"no")
        backup(tmp_path / "b.pcb")
        assert "store/web/other.sig" not in opened(tmp_path / "b.pcb")
        restore(tmp_path / "b.pcb", replace=True)
        assert (full.root / ".gpg-id.sig").read_bytes() == b"sig\x00one"
        assert (full.root / "web" / ".gpg-id.sig").read_bytes() == b"sig\x00two"

    def test_everything_ls_shows_is_in_it(self, full, tmp_path):
        full.put("web/.old/deep/.er/x", "pw\n")
        backup(tmp_path / "b.pcb", with_key=False)
        saved = {name[6:-4] for name in opened(tmp_path / "b.pcb") if name.endswith("x.gpg")}
        assert saved == {"web/.old/deep/.er/x"} <= set(passclip.get_all_entries())
        restore(tmp_path / "b.pcb", replace=True)
        assert full.get("web/.old/deep/.er/x") == b"pw\n"

    def test_names_the_links_it_leaves_out(self, full, tmp_path, capsys):
        (full.root / "web" / "also-a.gpg").symlink_to("a.gpg")
        (full.root / "shared").symlink_to(tmp_path)
        (full.root / ".extensions").symlink_to(tmp_path)
        (full.root / "notes").symlink_to(full.root / "top.gpg")
        backup(tmp_path / "b.pcb", with_key=False)
        err = capsys.readouterr().err
        assert "Left out, because they are links: shared, web/also-a.gpg\n" in err
        assert not passclip._ERROR_SEEN

    def test_without_links_nothing_is_said_about_them(self, full, tmp_path, capsys):
        backup(tmp_path / "b.pcb", with_key=False)
        assert "Left out" not in capsys.readouterr().err

    @pytest.mark.parametrize("with_key", [True, False])
    def test_linked_gpg_id_is_refused_before_any_question(
        self, full, tmp_path, monkeypatch, capsys, with_key
    ):
        (full.root / ".gpg-id").rename(tmp_path / "ids")
        (full.root / ".gpg-id").symlink_to(tmp_path / "ids")
        asked = answer(monkeypatch)
        exits(1, passclip.cmd_backup, str(tmp_path / "b.pcb"), with_key)
        assert ".gpg-id is a link" in capsys.readouterr().err
        assert not asked
        assert not (tmp_path / "b.pcb").exists()

    def test_only_keys_the_store_names_are_exported(self, full, tmp_path):
        full.secret_keys += _colon_key("8" * 40, "Other <o@example.invalid>")
        full.secret_keys += _colon_key("9" * 40, "Sub <s@example.invalid>")
        (full.root / "web" / ".gpg-id").write_text("s@example.invalid\n")
        backup(tmp_path / "b.pcb")
        files = opened(tmp_path / "b.pcb")
        assert json.loads(files["manifest.json"])["keys"] == [FPR_USABLE, "9" * 40]
        assert b"8" * 40 not in files["key.gpg"]
        assert b"9" * 40 in files["key.gpg"]

    def test_gpg_seals_it_with_a_slow_passphrase_hash(self, full, tmp_path):
        backup(tmp_path / "b.pcb")
        [argv] = [c for c in full.calls if "--symmetric" in c]
        settings = " ".join(argv)
        assert "--cipher-algo AES256 --s2k-mode 3 --s2k-digest-algo SHA512" in settings
        assert "--s2k-count 65011712" in settings
        for argv in (c for c in full.calls if "--passphrase-fd" in c):
            assert {"--batch", "--no-symkey-cache", "loopback"} <= set(argv)
            # gpg.conf may turn both on, and either spoils the file.
            assert {"--no-armor", "--no-textmode"} <= set(argv)
        [argv] = [c for c in full.calls if "--decrypt" in c]
        assert argv[argv.index("--max-output") + 1] == "400000000"


class TestSecretsStayPrivate:
    def test_passphrase_is_in_no_argument_output_or_file(
        self, full, tmp_path, capsys, isolated_environment
    ):
        target = tmp_path / "b.pcb"
        backup(target)
        restore(target, check=True)
        exits(1, restore, target)
        captured = capsys.readouterr()
        assert PASSPHRASE not in captured.out + captured.err
        assert not any(PASSPHRASE in arg for argv in full.calls for arg in argv)
        assert PASSPHRASE not in "\n".join(os.environ.values())
        for root in (isolated_environment, tmp_path):
            assert not any(PASSPHRASE.encode() in data for data, _ in _files(root).values())

    def test_a_failure_does_not_show_it(self, full, tmp_path, capsys, monkeypatch):
        monkeypatch.setattr(full, "_sealed", lambda *_a: (b"", "gpg: no", 2))
        exits(1, backup, tmp_path / "b.pcb")
        assert PASSPHRASE not in capsys.readouterr().err

    def test_run_hands_the_descriptor_to_the_command(self):
        r = passphrase_fd("through the pipe")
        script = f"import os; print(os.read({r}, 99).split()[0].decode())"
        assert passclip._run([sys.executable, "-c", script], pass_fds=(r,))[0] == b"through\n"
        os.close(r)


class TestKeyChoice:
    @pytest.mark.parametrize("reply, included", [("", True), ("Y", True), ("n", False)])
    def test_question(self, full, tmp_path, monkeypatch, capsys, terminal, reply, included):
        asked = answer(monkeypatch, "what", reply)
        backup(tmp_path / "b.pcb", with_key=None)
        assert ("key.gpg" in opened(tmp_path / "b.pcb")) is included
        assert [p for p, _ in asked] == ["Include the key? [Y/n]     (q to cancel)"] * 2
        assert (
            "This backup can include your GPG secret key.\n\n"
            "  With the key     This file and your two passphrases recover all entries on a new"
            " machine.\n"
            "                   Anyone who gets all three has your passwords, and that key wherever"
            " you use it.\n"
            "  Without the key  The file is useless unless you keep the key somewhere else.\n"
            "                   Lose the key and these passwords are gone.\n"
        ) in capsys.readouterr().err

    def test_typed_passphrase_needs_12_characters_and_must_not_be_weak(
        self, full, tmp_path, monkeypatch, terminal, capsys
    ):
        refused = ["kV7#mwQ2!zX", "Password1234!", "qwertyuiopasdf", "abcabcabcabcabc"]
        accepted = "kzvmwqhtbxnf"
        asked = answer(monkeypatch, *refused, accepted, accepted)
        passclip.cmd_backup(str(tmp_path / "b.pcb"), True)
        assert opened(tmp_path / "b.pcb", accepted)
        assert len(asked) == 6
        assert capsys.readouterr().err.count("Too weak.") == 4

    def test_q_cancels_before_the_passphrase(self, full, tmp_path, monkeypatch, terminal):
        asked = answer(monkeypatch, "q")
        passclip.cmd_backup(str(tmp_path / "b.pcb"))
        assert passclip._ERROR_SEEN
        assert len(asked) == 1
        assert list(tmp_path.iterdir()) == []

    def test_no_terminal_needs_the_choice_as_an_option(self, full, tmp_path, capsys):
        exits(2, backup, tmp_path / "b.pcb", with_key=None)
        err = capsys.readouterr().err
        assert "--with-key" in err and "--no-key" in err
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.parametrize("state", ["none", "stub", "card"])
    def test_a_key_that_is_not_here_stops_it(self, full, tmp_path, capsys, state):
        mark = {"stub": b"#", "card": b"D2760001240100000006123456780000"}.get(state)
        old = b"::::::e:::+:"
        assert old in full.secret_keys
        full.secret_keys = full.secret_keys.replace(old, b"::::::e:::%s:" % mark) if mark else b""
        exits(1, backup, tmp_path / "b.pcb")
        assert "--no-key" in capsys.readouterr().err
        assert list(tmp_path.iterdir()) == []
        backup(tmp_path / "b.pcb", with_key=False)
        assert (tmp_path / "b.pcb").exists()

    def test_partly_missing_key_stops_it(self, full, tmp_path):
        extra = "ssb:u:255:18:CCCC:1700000000::::::e:::#::cv25519::\nfpr:::::::::CCCC:\n"
        full.secret_keys += extra.encode()
        exits(1, backup, tmp_path / "b.pcb")

    def test_signing_key_with_the_same_email_is_ignored(self, full, tmp_path):
        (full.root / ".gpg-id").write_text("ann@example.invalid\n")
        sign = _colon_key("9" * 40, ANN, caps="scSC").replace(b"::::::e:::", b"::::::s:::")
        full.secret_keys = sign + full.secret_keys
        backup(tmp_path / "b.pcb")
        assert json.loads(opened(tmp_path / "b.pcb")["manifest.json"])["keys"] == [FPR_USABLE]

    def test_key_exported_only_in_part_stops_it(self, full, tmp_path, monkeypatch):
        real = full._run_gpg

        def partly(argv, *rest):
            out, err, rc = real(argv, *rest)
            return out, err, 2 if "--export-secret-keys" in argv else rc

        monkeypatch.setattr(full, "_run_gpg", partly)
        exits(1, backup, tmp_path / "b.pcb")
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.parametrize("status", [0, 2])
    def test_refused_export_stops_it(self, full, tmp_path, capsys, status):
        full.fail["export"] = status
        exits(1, backup, tmp_path / "b.pcb")
        assert "nothing exported" in capsys.readouterr().err
        assert list(tmp_path.iterdir()) == []

    def test_primary_key_kept_elsewhere_is_fine(self, full, tmp_path):
        full.secret_keys = full.secret_keys.replace(b":scESC:::+:", b":scESC:::#:")
        backup(tmp_path / "b.pcb")
        assert "key.gpg" in opened(tmp_path / "b.pcb")

    def test_a_store_that_names_no_key_exports_none(self, full, tmp_path):
        (full.root / ".gpg-id").write_text("# nobody\n")
        exits(1, backup, tmp_path / "b.pcb")
        assert list(tmp_path.iterdir()) == []


class TestPassphrase:
    def test_generated_one_is_shown_once_and_the_last_group_typed(
        self, full, tmp_path, monkeypatch, capsys, terminal
    ):
        shown = []

        def last_group():
            shown.extend(re.findall(r"^  (\S+-\S+)$", capsys.readouterr().err, re.M))
            return f" {shown[0].rpartition('-')[2].upper()} "

        asked = answer(monkeypatch, "", "wrong", last_group)
        passclip.cmd_backup(str(tmp_path / "b.pcb"), with_key=True)
        assert asked[0] == ("Backup passphrase (Enter to generate one)", True)
        [passphrase] = shown
        assert opened(tmp_path / "b.pcb", passphrase)
        assert passphrase not in capsys.readouterr().err

    def test_generated_one_has_100_bits_and_no_lookalikes(self):
        import math

        seen = {passclip._generate_passphrase() for _ in range(300)}
        assert len(seen) == 300
        letters = set("".join(seen)) - {"-"}
        assert not letters & set("ABCDEFGHIJKLMNOPQRSTUVWXYZ01ilo")
        for passphrase in seen:
            groups = passphrase.split("-")
            assert {len(g) for g in groups} == {4}
            assert sum(map(len, groups)) * math.log2(len(letters)) >= 100

    def test_own_one_is_checked_and_typed_twice(
        self, full, tmp_path, monkeypatch, capsys, terminal
    ):
        asked = answer(
            monkeypatch, "Short-1!", "abcdefghijkl", PASSPHRASE, "typo", PASSPHRASE, PASSPHRASE
        )
        passclip.cmd_backup(str(tmp_path / "b.pcb"), with_key=True)
        first = "Backup passphrase (Enter to generate one)"
        again = "The same passphrase again"
        assert asked == [(p, True) for p in (first, first, first, again, first, again)]
        assert opened(tmp_path / "b.pcb")

    @pytest.mark.parametrize("text, ok", [("elevenchars", False), ("twelve-chars", True)])
    def test_descriptor_needs_12_characters(self, full, tmp_path, text, ok):
        if ok:
            backup(tmp_path / "b.pcb", text=text)
        else:
            exits(1, backup, tmp_path / "b.pcb", text=text)
        assert (tmp_path / "b.pcb").exists() is ok

    def test_windows_line_end_is_not_part_of_it(self, full, tmp_path):
        backup(tmp_path / "b.pcb", text=PASSPHRASE + "\r")
        assert opened(tmp_path / "b.pcb")

    @pytest.mark.parametrize("fd", [-1, 987, 99999999999, 10**30])
    def test_bad_descriptor_is_wrong_usage(self, full, tmp_path, capsys, fd):
        exits(2, passclip.cmd_backup, str(tmp_path / "b.pcb"), True, fd)
        assert "--passphrase-fd" in capsys.readouterr().err
        assert list(tmp_path.iterdir()) == []

    def test_endless_line_is_wrong_usage(self, full, tmp_path):
        with open("/dev/zero", "rb") as zero:
            exits(2, passclip.cmd_backup, str(tmp_path / "b.pcb"), True, zero.fileno())


class TestTarget:
    @pytest.mark.parametrize("with_key", [True, False])
    def test_records_whether_the_key_is_in_it(self, full, tmp_path, with_key):
        backup(tmp_path / "b.pcb", with_key=with_key)
        assert recorded_backup(full)["with_key"] is with_key

    def test_folder_gets_a_dated_file_and_is_remembered(self, full, tmp_path):
        backup(tmp_path)
        [first] = tmp_path.iterdir()
        assert re.fullmatch(r"passclip-\d{8}-\d{6}\.pcb", first.name)
        assert recorded_backup(full)["folder"] == str(tmp_path)
        created = json.loads(opened(first)["manifest.json"])["created"]
        assert recorded_backup(full)["time"] == created
        first.rename(tmp_path / "old")
        backup(None)
        assert len(list(tmp_path.iterdir())) == 2

    def test_no_path_and_none_remembered(self, full, tmp_path, monkeypatch, capsys):
        exits(2, backup, None)
        assert "passclip backup <path>" in capsys.readouterr().err
        monkeypatch.setattr(passclip, "_has_terminal", lambda: True)
        answer(monkeypatch, str(tmp_path))
        backup(None)
        assert len(list(tmp_path.iterdir())) == 1

    def test_typed_folder_that_does_not_exist(self, full, tmp_path, monkeypatch, capsys, terminal):
        ok = tmp_path / "ok"
        ok.mkdir()
        answer(monkeypatch, str(tmp_path / "typo"), str(ok))
        backup(None)
        assert not passclip._ERROR_SEEN
        assert len(list(ok.iterdir())) == 1
        assert "typo" in capsys.readouterr().err

        # Enter after a bad folder cancels and writes nothing
        (ok_file,) = ok.iterdir()
        ok_file.unlink()
        passclip._state_path().unlink()
        answer(monkeypatch, str(tmp_path / "typo"), "")
        exits(1, backup, None)
        assert passclip._ERROR_SEEN is True
        assert list(ok.iterdir()) == []
        assert "Cancelled." in capsys.readouterr().err

    def test_typed_unwritable_and_in_store_folders_ask_again(
        self, full, tmp_path, monkeypatch, capsys, terminal
    ):
        readonly = tmp_path / "ro"
        readonly.mkdir(mode=0o500)
        link = tmp_path / "link"
        link.symlink_to(full.root / "web")
        ok = tmp_path / "ok"
        ok.mkdir()
        try:
            answer(monkeypatch, str(readonly), str(full.root), str(link), str(ok))
            backup(None)
            assert not passclip._ERROR_SEEN
            assert len(list(ok.iterdir())) == 1
            err = capsys.readouterr().err
            assert str(readonly) in err and "inside the store" in err

            # A path given on the command line ends at once, even in a terminal.
            asked = answer(monkeypatch)
            exits(1, backup, f"{tmp_path}/missing/")
            exits(1, backup, full.root)
            assert asked == []
        finally:
            readonly.chmod(0o700)

    def test_typed_folder_out_of_reach_asks_again(self, full, tmp_path, monkeypatch, terminal):
        shut, ok = tmp_path / "shut", tmp_path / "ok"
        shut.mkdir(mode=0)
        ok.mkdir()
        try:
            answer(monkeypatch, str(shut / "in"), str(tmp_path / ("x" * 300)), str(ok))
            backup(None)
        finally:
            shut.chmod(0o700)
        assert not passclip._ERROR_SEEN
        assert len(list(ok.iterdir())) == 1

    def test_remembered_folder_that_cannot_be_used_asks_in_terminal(
        self, full, tmp_path, monkeypatch, capsys, terminal
    ):
        usb = tmp_path / "usb"
        other = tmp_path / "other"
        usb.mkdir()
        other.mkdir()
        backup(usb / "b.pcb")
        (usb / "b.pcb").rename(tmp_path / "b.pcb")
        usb.rmdir()

        answer(monkeypatch, str(other))
        backup(None)
        assert not passclip._ERROR_SEEN
        assert len(list(other.iterdir())) == 1
        assert recorded_backup(full)["folder"] == str(other)
        assert str(usb) in capsys.readouterr().err

        # Enter after a gone remembered folder cancels and writes nothing
        other.rename(tmp_path / "moved")
        answer(monkeypatch, "")
        exits(1, backup, None)
        assert passclip._ERROR_SEEN is True
        assert "Cancelled." in capsys.readouterr().err

    def test_damaged_state_stops_it_first(self, full, tmp_path):
        passclip._check_recipients()
        passclip._state_path().write_text("{")
        exits(1, backup, tmp_path / "b.pcb")
        assert list(tmp_path.iterdir()) == []

    def test_unknown_user_in_the_path(self, full):
        exits(1, backup, "~no-such-user/b.pcb")
        exits(1, passclip.cmd_restore, "~no-such-user/b.pcb")

    def test_remembered_folder_that_is_gone(self, full, tmp_path, capsys):
        usb = tmp_path / "usb"
        usb.mkdir()
        backup(usb / "b.pcb")
        (usb / "b.pcb").rename(tmp_path / "b.pcb")
        usb.rmdir()
        exits(1, backup, None)
        assert str(usb) in capsys.readouterr().err
        assert not usb.exists()

    @pytest.mark.parametrize("kind", ["file", "dangling link"])
    def test_never_replaces_a_file(self, full, tmp_path, kind):
        target = tmp_path / "b.pcb"
        target.write_text("mine") if kind == "file" else target.symlink_to(tmp_path / "gone")
        exits(1, passclip.cmd_backup, str(target))
        assert full.calls == []
        assert [p.name for p in tmp_path.iterdir()] == ["b.pcb"]
        assert target.is_symlink() or target.read_text() == "mine"

    @pytest.mark.parametrize("place", ["store", "subfolder", "link"])
    def test_refuses_a_place_inside_the_store(self, full, tmp_path, place):
        (tmp_path / "link").symlink_to(full.root / "web")
        folder = {"store": full.root, "subfolder": full.root / "web", "link": tmp_path / "link"}
        before = _files(full.root)
        exits(1, backup, folder[place])
        assert _files(full.root) == before

    def test_refuses_a_missing_folder(self, full, tmp_path):
        exits(1, backup, tmp_path / "gone" / "b.pcb")
        exits(1, backup, f"{tmp_path}/gone/")
        assert list(tmp_path.iterdir()) == []

    def test_no_store(self, store, tmp_path, capsys):
        exits(1, backup, tmp_path / "b.pcb")
        assert "passclip setup" in capsys.readouterr().err


class TestFailures:
    """Whatever goes wrong, no file is left and no backup is recorded."""

    def check(self, full, tmp_path, error=SystemExit):
        with pytest.raises(error):
            backup(tmp_path / "b.pcb")
        assert list(tmp_path.iterdir()) == []
        assert recorded_backup(full) is None

    def test_sealing_fails(self, full, tmp_path, monkeypatch):
        real = full._sealed
        monkeypatch.setattr(
            full, "_sealed", lambda a, *r: (b"", "no", 2) if "--symmetric" in a else real(a, *r)
        )
        self.check(full, tmp_path)

    @pytest.mark.parametrize("damage", [b"\x00", b""])
    def test_what_the_disk_kept_is_different(self, full, tmp_path, monkeypatch, damage):
        real = passclip._write_private

        def bad_disk(path, data):
            real(path, data[:60] + damage + data[61:])

        monkeypatch.setattr(passclip, "_write_private", bad_disk)
        self.check(full, tmp_path)

    def test_opens_but_holds_something_else(self, full, tmp_path, monkeypatch):
        real = full._sealed

        def other(argv, data, passphrase):
            return real(argv, data + b"\0" if "--symmetric" in argv else data, passphrase)

        monkeypatch.setattr(full, "_sealed", other)
        self.check(full, tmp_path)

    @pytest.mark.parametrize("step", ["_write_private", "_open_backup", "os.replace"])
    @pytest.mark.parametrize("error", [KeyboardInterrupt, OSError])
    def test_interrupted(self, full, tmp_path, monkeypatch, step, error):
        def stop(*_a):
            raise error

        def half_written(path, data):
            Path(path).write_bytes(data[:10])
            raise error

        if step == "os.replace":
            monkeypatch.setattr(os, "replace", stop)
        else:
            monkeypatch.setattr(passclip, step, half_written if "write" in step else stop)
        self.check(full, tmp_path, KeyboardInterrupt if error is KeyboardInterrupt else SystemExit)

    def test_file_that_appears_meanwhile_is_kept(self, full, tmp_path, monkeypatch):
        real = passclip._open_backup

        def slow(*args):
            (tmp_path / "b.pcb").write_text("mine")
            return real(*args)

        monkeypatch.setattr(passclip, "_open_backup", slow)
        exits(1, backup, tmp_path / "b.pcb")
        assert [p.name for p in tmp_path.iterdir()] == ["b.pcb"]
        assert (tmp_path / "b.pcb").read_text() == "mine"

    def test_more_than_restore_accepts(self, full, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(passclip, "MAX_BACKUP_FILES", 3)
        self.check(full, tmp_path)
        assert "too large" in capsys.readouterr().err

    @pytest.mark.parametrize("name, mode", [("web/a.gpg", 0), ("web", 0o600), ("web", 0)])
    def test_entry_that_cannot_be_read(self, full, tmp_path, name, mode):
        (full.root / name).chmod(mode)
        try:
            self.check(full, tmp_path)
        finally:
            (full.root / name).chmod(0o700)


def test_end_message_says_what_recovery_needs(full, tmp_path, capsys):
    backup(tmp_path / "b.pcb")
    err = capsys.readouterr().err
    for part in (str(tmp_path / "b.pcb"), "2 entries", "with the key", "backup passphrase", ANN):
        assert part in err
    assert "Nobody can help" in err


def test_unusual_names_survive(full, tmp_path):
    raw = os.fsdecode(b"caf\xe9")
    for name in ("web/my site", "web/café", raw, "x" * 150 + "/" + "y" * 150):
        full.put(name, "pw\n")
    backup(tmp_path / "b.pcb")
    plain = passclip._open_backup((tmp_path / "b.pcb").read_bytes(), PASSPHRASE)
    assert f"store/{raw}.gpg" in passclip._check_backup(plain)[1]


def sealed(plain, text=PASSPHRASE):
    return passclip._gpg_with_passphrase(["--symmetric"], plain, text)[0]


def tar_of(members):
    """A tar of (TarInfo or name, content) pairs, in order and with repeats."""
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as tar:
        for member, data in members:
            info = member if isinstance(member, tarfile.TarInfo) else tarfile.TarInfo(member)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return packed.getvalue()


def craft(path, files, members=(), /, **manifest):
    """Write a sealed backup of `files` that is valid except for what is passed in."""
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    listed = {"format": 1, "created": "2026-01-02 03:04:05 UTC", "keys": [FPR_USABLE]}
    listed |= {"files": hashes} | manifest
    head = [("manifest.json", json.dumps(listed).encode())]
    Path(path).write_bytes(sealed(tar_of([*head, *files.items(), *members])))


def restore(path, text=PASSPHRASE, **options):
    options = {"yes": True} | options
    passclip.cmd_restore(str(path), passphrase_fd=passphrase_fd(text), **options)


def aside(store):
    return sorted(store.root.parent.glob(".password-store.before-restore-*"))


@pytest.fixture
def good(full, tmp_path):
    """The files of a valid backup of `full`. Afterwards the store has one newer entry."""
    backup(tmp_path / "good.pcb")
    files = opened(tmp_path / "good.pcb")
    del files["manifest.json"]
    full.put("web/a", "newer\n")
    passclip._check_recipients()
    full.calls.clear()
    return files


def link(name):
    info = tarfile.TarInfo(name)
    info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
    return info


EVIL = b"ENC:evil"
BAD_NAMES = {
    "parent": "store/../evil.gpg",
    "deep parent": "store/web/../../evil.gpg",
    "absolute": "/tmp/evil.gpg",
    "absolute in store": "store//evil.gpg",
    "dot": "store/./evil.gpg",
    "git": "store/.git/hooks/evil.gpg",
    "extensions": "store/web/.extensions/evil.gpg",
    "git in other letters": "store/web/.Git/evil.gpg",
    "code": "store/evil.bash",
    "gpg-id look-alike": "store/evil.gpg-id",
    "signature look-alike": "store/evil.gpg-id.sig",
    "signature in git": "store/.git/.gpg-id.sig",
    "outside": "evil.gpg",
    "second manifest": "store/manifest.json",
}
BAD_FILES = {name: ({bad: EVIL}, {}) for name, bad in BAD_NAMES.items()} | {
    "format": ({}, {"format": 2}),
    "no format": ({}, {"format": None}),
    "wrong hash": ({}, {"files": "changed"}),
    "extra member": ({}, {"files": "extra"}),
    "missing member": ({}, {"files": "missing"}),
    "keys not a list of keys": ({}, {"keys": ["--output=/tmp/x"]}),
    "keys not text": ({}, {"keys": [1]}),
    "other key": ({}, {"keys": [FPR_USABLE, "9" * 40]}),
    "junk as key": ({"key.gpg": b"junk"}, {}),
    "public key": ({"key.gpg": "public"}, {}),
    "second key": ({"key.gpg": "two"}, {}),
    "no gpg-id": ({"store/.gpg-id": None}, {}),
}


class TestRestoreRefuses:
    """Each file here is valid except for one thing, and changes nothing."""

    def check(self, good, full, path, capsys, isolated_environment, **options):
        before = _files(isolated_environment)
        keys = full.secret_keys
        full.calls.clear()
        exits(1, restore, path, replace=True, **options)
        assert passclip._ERROR_SEEN
        assert _files(isolated_environment) == before
        assert aside(full) == []
        assert full.secret_keys == keys
        assert not any("ownertrust" in arg for argv in full.calls for arg in argv)
        return capsys.readouterr().err

    def test_the_untouched_copy_is_accepted(self, good, full, tmp_path):
        craft(tmp_path / "x", good)
        restore(tmp_path / "x", check=True)
        restore(tmp_path / "x", replace=True)
        assert full.get("web/a") == b"pw1\n"

    @pytest.mark.parametrize("fault", BAD_FILES)
    def test_bad_content(self, good, full, tmp_path, capsys, isolated_environment, fault):
        extra, manifest = BAD_FILES[fault]
        files = {k: v for k, v in (good | extra).items() if v is not None}
        if files["key.gpg"] == "public":
            files["key.gpg"] = good["key.gpg"].replace(b"sec:", b"pub:")
        if files["key.gpg"] == "two":
            files["key.gpg"] = good["key.gpg"] + _colon_key("9" * 40, "Evil")
        hashes = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
        if manifest.get("files") == "changed":
            hashes["store/web/a.gpg"] = "0" * 64
        if manifest.get("files") == "extra":
            del hashes["store/web/a.gpg"]
        if manifest.get("files") == "missing":
            hashes["store/b.gpg"] = "0" * 64
        craft(tmp_path / "x", files, **(manifest | {"files": hashes}))
        self.check(good, full, tmp_path / "x", capsys, isolated_environment)
        exits(1, restore, tmp_path / "x", check=True)

    @pytest.mark.parametrize("kind", ["twice", "link", "folder", "manifest twice"])
    def test_bad_member(self, good, full, tmp_path, capsys, isolated_environment, kind):
        folder = tarfile.TarInfo("store/web/b.gpg")
        folder.type = tarfile.DIRTYPE
        listed = {name: hashlib.sha256(data).hexdigest() for name, data in good.items()}
        listed["store/web/b.gpg"] = hashlib.sha256(b"").hexdigest()
        member, shown = {
            "twice": (("store/web/a.gpg", good["store/web/a.gpg"]), "twice"),
            "link": ((link("store/web/b.gpg"), b""), "regular"),
            "folder": ((folder, b""), "regular"),
            "manifest twice": (("manifest.json", b"{}"), "twice"),
        }[kind]
        if "twice" in kind:
            del listed["store/web/b.gpg"]
        craft(tmp_path / "x", good, [member], files=listed)
        err = self.check(good, full, tmp_path / "x", capsys, isolated_environment)
        assert shown in err

    @pytest.mark.parametrize(
        "pax",
        [
            {"GNU.sparse.map": "0,1", "GNU.sparse.size": "5"},
            {"size": "9" * 20, "GNU.sparse.realsize": "1"},
        ],
    )
    def test_member_with_holes(self, good, full, tmp_path, capsys, isolated_environment, pax):
        info = tarfile.TarInfo("store/web/b.gpg")
        info.pax_headers = pax
        listed = {name: hashlib.sha256(data).hexdigest() for name, data in good.items()}
        listed["store/web/b.gpg"] = hashlib.sha256(b"x\0\0\0\0").hexdigest()
        craft(tmp_path / "x", good, [(info, b"x")], files=listed)
        self.check(good, full, tmp_path / "x", capsys, isolated_environment)

    @pytest.mark.parametrize("limit", ["MAX_BACKUP_FILES", "MAX_BACKUP_BYTES"])
    def test_too_large(
        self, good, full, tmp_path, capsys, isolated_environment, monkeypatch, limit
    ):
        craft(tmp_path / "x", good)
        size = len(good) + 1 if limit == "MAX_BACKUP_FILES" else 5000
        monkeypatch.setattr(passclip, limit, size)
        restore(tmp_path / "x", check=True)
        craft(tmp_path / "x", good | {"store/b.gpg": b"x" * 5000})
        err = self.check(good, full, tmp_path / "x", capsys, isolated_environment)
        assert "too large" in err

    @pytest.mark.parametrize("plain", [b"", b"junk" * 500, tar_of([("store/a.gpg", b"x")])])
    def test_no_manifest(self, good, full, tmp_path, capsys, isolated_environment, plain):
        (tmp_path / "x").write_bytes(sealed(plain))
        self.check(good, full, tmp_path / "x", capsys, isolated_environment)

    @pytest.mark.parametrize("manifest", [b"", b"[]", b"[" * 100_000, b'{"format": 1}'])
    def test_broken_manifest(self, good, full, tmp_path, capsys, isolated_environment, manifest):
        (tmp_path / "x").write_bytes(sealed(tar_of([("manifest.json", manifest)])))
        self.check(good, full, tmp_path / "x", capsys, isolated_environment)

    def test_wrong_passphrase(self, good, full, tmp_path, capsys, isolated_environment):
        craft(tmp_path / "x", good)
        err = self.check(
            good, full, tmp_path / "x", capsys, isolated_environment, text="another-one-here"
        )
        assert "passphrase is wrong" in err

    def test_damaged_file_that_gpg_still_prints(
        self, good, full, tmp_path, capsys, isolated_environment
    ):
        """The content is intact here, so only the exit status can tell."""
        craft(tmp_path / "x", good)
        data = bytearray((tmp_path / "x").read_bytes())
        data[20] ^= 1
        (tmp_path / "x").write_bytes(data)
        self.check(good, full, tmp_path / "x", capsys, isolated_environment)

    @pytest.mark.parametrize("head", [b"", b"\x84\x5e\x03", b"\x8c\x01\x04\x84"])
    def test_file_that_was_not_sealed_with_a_passphrase(
        self, good, full, tmp_path, capsys, isolated_environment, monkeypatch, head
    ):
        """gpg exits 0 for these and prints the content."""
        craft(tmp_path / "x", good)
        plain = (tmp_path / "x").read_bytes()[48:]
        (tmp_path / "x").write_bytes(head + plain)
        monkeypatch.setattr(full, "_sealed", lambda *_a: (plain, "", 0))
        self.check(good, full, tmp_path / "x", capsys, isolated_environment)

    def test_missing_file(self, good, full, tmp_path, capsys, isolated_environment):
        self.check(good, full, tmp_path / "gone", capsys, isolated_environment)

    def test_old_vault_gets_directions_before_any_question(self, full, tmp_path, capsys):
        old = tmp_path / "my vault"
        old.write_bytes(b"PCV2" + b"0" * 100)
        exits(1, passclip.cmd_restore, str(old))
        assert f"uvx passclip==1.5.2 import-vault '{old}'" in capsys.readouterr().err


class TestRestore:
    def new_machine(self, full):
        """Take the store and the key away."""
        full.root.rename(full.root.parent / "gone")
        full.secret_keys = b""
        passclip._state_path().unlink(missing_ok=True)

    def test_brings_everything_back_on_an_empty_machine(self, good, full, tmp_path, capsys):
        self.new_machine(full)
        old_umask = os.umask(0)
        try:
            restore(tmp_path / "good.pcb")
        finally:
            os.umask(old_umask)
        assert not passclip._ERROR_SEEN
        files = passclip._store_files(full.root)
        assert files == {name: data for name, data in good.items() if name != "key.gpg"}
        for path in (full.root, *full.root.rglob("*")):
            assert path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600)
        [key] = passclip._gpg_keys("-K")
        assert (key["fpr"], key["trusted"], key["secret"]) == (FPR_USABLE, True, {"+"})
        known = passclip._load_state()[str(full.root)]["recipients"]
        assert known == {".gpg-id": [FPR_USABLE]}
        err = capsys.readouterr().err
        assert "git history" in err and "passclip setup" in err

    def test_store_folder_whose_parent_is_missing(self, good, full, tmp_path, monkeypatch):
        monkeypatch.setitem(passclip.CONFIG, "pass_dir", str(tmp_path / "a" / "b" / "store"))
        restore(tmp_path / "good.pcb")
        assert (tmp_path / "a" / "b" / "store" / "web" / "a.gpg").exists()

    def test_key_that_is_here_is_not_imported_again(self, good, full, tmp_path):
        restore(tmp_path / "good.pcb", replace=True)
        assert not any("--import" in c and "show-only" not in c for c in full.calls)

    def test_key_with_only_a_stub_here_is_imported(self, good, full, tmp_path):
        full.secret_keys = full.secret_keys.replace(b"::::::e:::+:", b"::::::e:::#:")
        restore(tmp_path / "good.pcb", replace=True)
        assert any("--import" in c and "show-only" not in c for c in full.calls)

    def test_only_the_keys_of_the_backup_are_trusted(self, good, full, tmp_path):
        full.secret_keys += _colon_key("9" * 40, "Other <o@example.invalid>", validity="-")
        restore(tmp_path / "good.pcb", replace=True)
        assert full.trusted == [FPR_USABLE]
        assert b"sec:-:" in full.secret_keys

    def test_no_key_anywhere_stops_and_names_it(self, good, full, tmp_path, capsys):
        backup(tmp_path / "n.pcb", with_key=False)
        self.new_machine(full)
        exits(1, restore, tmp_path / "n.pcb")
        assert FPR_USABLE in capsys.readouterr().err
        assert not full.root.exists()
        restore(tmp_path / "n.pcb", check=True)
        full.secret_keys = _colon_key(FPR_USABLE, ANN)
        restore(tmp_path / "n.pcb")
        assert full.get("top") == b"pw0\n"

    @pytest.mark.parametrize("named", [[], ["9" * 40]])
    def test_key_that_only_the_gpg_id_names(self, good, full, tmp_path, named):
        """Made where gpg did not know the key, or knew only a colleague's."""
        del good["key.gpg"]
        craft(tmp_path / "x", good, keys=named)
        restore(tmp_path / "x", replace=True)
        assert full.trusted == [FPR_USABLE]

    def test_signing_key_alone_does_not_count(self, good, full, tmp_path):
        del good["key.gpg"]
        craft(tmp_path / "x", good | {"store/.gpg-id": b"ann@example.invalid\n"}, keys=[])
        full.secret_keys = full.secret_keys.replace(b"::::::e:::", b"::::::s:::")
        exits(1, restore, tmp_path / "x", replace=True)
        assert aside(full) == []

    def test_shows_every_key_it_will_accept(self, good, full, tmp_path, capsys):
        ids = {"store/web/.gpg-id": b"evil@example.invalid\n"}
        craft(tmp_path / "x", good | ids)
        restore(tmp_path / "x", check=True)
        shown = f"New entries are encrypted to: {FPR_USABLE}, evil@example.invalid"
        assert shown in capsys.readouterr().err

    def test_names_the_keys_of_others_when_it_accepts_them(self, good, full, tmp_path, capsys):
        craft(tmp_path / "x", good | {"store/web/.gpg-id": b"evil@example.invalid\n"})
        restore(tmp_path / "x", replace=True)
        err = capsys.readouterr().err
        assert "can also be read with keys that are not yours" in err
        assert "evil@example.invalid" in err

    @pytest.mark.parametrize("check", [True, False])
    def test_names_a_key_that_is_new_beside_ones_own(self, good, full, tmp_path, capsys, check):
        restore(tmp_path / "good.pcb", check=True)
        assert "brings a key" not in capsys.readouterr().err
        full.secret_keys = _colon_key("9" * 40, "Other <o@example.invalid>")
        restore(tmp_path / "good.pcb", check=check, replace=True)
        err = capsys.readouterr().err
        assert "brings a key that is not on this machine" in err
        assert f"{ANN}  {FPR_USABLE}" in err

    def test_says_nothing_about_the_key_on_an_empty_machine(self, good, full, tmp_path, capsys):
        self.new_machine(full)
        restore(tmp_path / "good.pcb")
        assert "brings a key" not in capsys.readouterr().err

    @pytest.mark.parametrize("why", ["trust", "decrypt"])
    def test_after_a_failure_says_how_to_remove_the_new_key(
        self, good, full, tmp_path, capsys, monkeypatch, why
    ):
        full.secret_keys = _colon_key("9" * 40, "Other <o@example.invalid>")
        real = full.run

        def run(argv, *args, **kwargs):
            if ("--import-ownertrust" if why == "trust" else str(full.root)) in " ".join(argv):
                return b"", "no", 2
            return real(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", run)
        exits(1, restore, tmp_path / "good.pcb", replace=True)
        assert f"gpg --delete-secret-and-public-key {FPR_USABLE}" in capsys.readouterr().err

    def test_proof_uses_an_entry_of_ones_own(self, good, full, tmp_path):
        files = good | {
            "store/.gpg-id": b"bob@example.invalid\n",
            "store/mine/.gpg-id": FPR_USABLE.encode(),
            "store/a.gpg": b"ENC:not mine",
            "store/mine/deep/b.gpg": b"ENC:x",
        }
        craft(tmp_path / "x", files)
        restore(tmp_path / "x", replace=True)
        tried = [call[-1] for call in full.calls if "--decrypt" in call]
        assert tried[-1] == str(full.root / "mine/deep/b.gpg")

    def test_ctrl_c_at_the_passphrase_of_the_key_still_tells_where_the_old_store_is(
        self, good, full, tmp_path, monkeypatch, capsys
    ):
        real = full._run_gpg

        def stop(argv, *rest):
            if argv[:3] == ["gpg", "--quiet", "--decrypt"]:
                raise KeyboardInterrupt
            return real(argv, *rest)

        monkeypatch.setattr(full, "_run_gpg", stop)
        with pytest.raises(KeyboardInterrupt):
            restore(tmp_path / "good.pcb", replace=True)
        [old] = aside(full)
        assert f"The old store is now {old}" in capsys.readouterr().err

    def test_existing_store_needs_replace(self, good, full, tmp_path, capsys):
        before = _files(full.root)
        exits(1, restore, tmp_path / "good.pcb")
        err = capsys.readouterr().err
        assert "--replace" in err and "not deleted" in err
        assert _files(full.root) == before

    def test_replace_sets_the_old_store_aside(self, good, full, tmp_path, capsys):
        full.put("only/here", "x\n")
        full.path("top").unlink()
        before = _files(full.root)
        restore(tmp_path / "good.pcb", replace=True)
        [old] = aside(full)
        assert {p.relative_to(old): d for p, d in _files(old).items()} == {
            p.relative_to(full.root): d for p, d in before.items()
        }
        assert full.names() == ["top", "web/a"]
        assert full.get("web/a") == b"pw1\n"
        err = capsys.readouterr().err
        assert "1 new, 1 different, 1 missing" in err
        assert str(old) in err

    def test_store_behind_a_link_keeps_its_link(self, good, full, tmp_path):
        real = tmp_path / "real"
        full.root.rename(real)
        full.root.symlink_to(real)
        restore(tmp_path / "good.pcb", replace=True)
        assert full.root.is_symlink()
        assert full.get("web/a") == b"pw1\n"
        assert len(list(tmp_path.glob("real.before-restore-*"))) == 1

    def test_check_changes_nothing(self, good, full, tmp_path, capsys, isolated_environment):
        backup(tmp_path / "n.pcb", with_key=False)
        capsys.readouterr()
        before = _files(isolated_environment)
        restore(tmp_path / "good.pcb", check=True, yes=False)
        err = capsys.readouterr().err
        for part in ("UTC", "2 entries", f"with the key {FPR_USABLE}", "0 new, 1 different"):
            assert part in err
        restore(tmp_path / "n.pcb", check=True, yes=False)
        assert f"without the key {FPR_USABLE}" in capsys.readouterr().err
        assert _files(isolated_environment) == before
        assert not passclip._ERROR_SEEN

    def test_no_terminal_needs_yes_before_the_passphrase(self, good, full, tmp_path, capsys):
        exits(2, passclip.cmd_restore, str(tmp_path / "good.pcb"), replace=True)
        assert "--yes" in capsys.readouterr().err

    @pytest.mark.parametrize("reply, done", [("", False), ("n", False), ("y", True)])
    def test_asks(self, good, full, tmp_path, monkeypatch, terminal, reply, done):
        asked = answer(monkeypatch, PASSPHRASE, reply)
        passclip.cmd_restore(str(tmp_path / "good.pcb"), replace=True)
        assert asked[0] == ("Backup passphrase", True)
        assert len(asked) == 2
        assert bool(aside(full)) is done
        assert passclip._ERROR_SEEN is not done

    def test_damaged_state_stops_it_first(self, good, full, tmp_path):
        passclip._state_path().write_text("{")
        exits(1, restore, tmp_path / "good.pcb", replace=True)
        assert aside(full) == []

    @pytest.mark.parametrize("error", [OSError, KeyboardInterrupt])
    @pytest.mark.parametrize("step", ["build", "import", "trust", "first", "second"])
    def test_failure_leaves_the_old_store(
        self, good, full, tmp_path, monkeypatch, capsys, step, error
    ):
        before = _files(full.root)
        stop = error("stopped")
        if step in ("import", "trust"):
            full.secret_keys = full.secret_keys.replace(b"::::::e:::+:", b"::::::e:::#:")
        if error is OSError and step in ("import", "trust"):
            full.fail = {"import": "before"} if step == "import" else {"ownertrust": "before"}
        else:
            where, name, nth = {
                "build": (passclip, "_write_private", 2),
                "import": (full, "_run_gpg", 5),
                "trust": (full, "_run_gpg", 7),
                "first": (os, "rename", 1),
                "second": (os, "rename", 2),
            }[step]
            real, calls = getattr(where, name), []

            def stops(*args, **kwargs):
                calls.append(args)
                if len(calls) == nth:
                    raise stop
                return real(*args, **kwargs)

            monkeypatch.setattr(where, name, stops)
        expected = KeyboardInterrupt if error is KeyboardInterrupt else SystemExit
        with pytest.raises(expected):
            restore(tmp_path / "good.pcb", replace=True)
        ran = [c for c in full.calls if "--import" in c and "show-only" not in c]
        assert bool(ran) is (step in ("import", "trust"))
        trusted = any("--import-ownertrust" in c for c in full.calls)
        assert trusted is (step not in ("build", "import"))
        assert _files(full.root) == before
        assert [p.name for p in full.root.parent.iterdir() if "store" in p.name] == [
            ".password-store"
        ]

    def test_entry_that_does_not_open_gives_the_way_back(self, good, full, tmp_path, capsys):
        import subprocess

        before = _files(full.root)
        full.fail = {"decrypt": "before"}
        exits(1, restore, tmp_path / "good.pcb", replace=True)
        assert full.get("web/a") == b"pw1\n"
        [command] = re.findall(r"^ *(mv .*)$", capsys.readouterr().err, re.M)
        subprocess.run(command, shell=True, check=True)
        assert _files(full.root) == before
        assert aside(full) == []

    def test_text_from_the_file_is_cleaned(self, good, full, tmp_path, capsys):
        craft(tmp_path / "x", good, created="\x1b[2Jnow")
        restore(tmp_path / "x", check=True)
        craft(tmp_path / "x", good | {"store/\x1b[2J.txt": b""})
        exits(1, restore, tmp_path / "x", check=True)
        assert "\x1b" not in capsys.readouterr().err

    def test_non_backup_file_stops_before_asking_passphrase(
        self, full, tmp_path, monkeypatch, capsys, terminal
    ):
        junk = tmp_path / "junk"
        junk.write_bytes(b"not a backup")
        asked = answer(monkeypatch)
        exits(1, passclip.cmd_restore, str(junk), check=True)
        assert asked == []
        assert passclip._ERROR_SEEN is True
        assert "not a file that 'passclip backup' made" in capsys.readouterr().err

    def test_wrong_passphrase_asks_again_and_enter_cancels(
        self, good, full, tmp_path, monkeypatch, capsys, terminal
    ):
        wrong = "wrong-secret-passphrase-1"
        asked = answer(monkeypatch, wrong, PASSPHRASE)
        passclip.cmd_restore(str(tmp_path / "good.pcb"), check=True)
        assert passclip._ERROR_SEEN is False
        assert asked == [("Backup passphrase", True), ("Backup passphrase", True)]
        decrypts = [c for c in full.calls if "--decrypt" in c]
        assert len(decrypts) == 2  # once for wrong, once for right (never decrypted twice)
        err = capsys.readouterr().err
        assert "passphrase is wrong" in err and "damaged" in err
        assert wrong not in err

        # Wrong passphrase then Enter cancels without changing anything
        before = _files(full.root)
        answer(monkeypatch, wrong, "")
        passclip.cmd_restore(str(tmp_path / "good.pcb"), replace=True)
        assert passclip._ERROR_SEEN is True
        assert _files(full.root) == before
        err = capsys.readouterr().err
        assert wrong not in err and "Cancelled." in err

        # Right passphrase on a file with another fault ends at once without asking again
        craft(tmp_path / "bad.pcb", good, format=2)
        passclip._ERROR_SEEN = False
        asked = answer(monkeypatch, PASSPHRASE)
        exits(1, passclip.cmd_restore, str(tmp_path / "bad.pcb"), check=True)
        assert len(asked) == 1

    def test_restore_without_terminal_and_fd_tries_once(self, good, full, tmp_path, capsys):
        exits(2, passclip.cmd_restore, str(tmp_path / "good.pcb"), check=True)
        assert "--passphrase-fd" in capsys.readouterr().err

        full.calls.clear()
        exits(1, restore, tmp_path / "good.pcb", text="another-wrong-one", check=True)
        assert len([c for c in full.calls if "--decrypt" in c]) == 1

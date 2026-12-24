"""Health: what it finds, what it says about it, and what it must never do."""

import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest

import passclip
from tests.test_store_and_backups import _files, _git_settings, _make_healthy_store

GOOD = ["kV7#mwQ2!zz&Xp9@LrTe", "Bq4$xnR8*hJ6^vWc3%Ys", "Zt5+gMf1=dPk0?aNu7~E"]


def health(capsys, *args, code=0):
    """Run `passclip health` as a command. Returns its stdout."""
    argv, sys.argv = sys.argv, ["passclip", "health", *args]
    try:
        if code:
            with pytest.raises(SystemExit) as exc:
                passclip.main()
            assert exc.value.code == code
        else:
            passclip.main()
    finally:
        sys.argv = argv
    assert passclip._ERROR_SEEN is bool(code)
    return capsys.readouterr().out


def rows(text):
    """The lines of the report below its headline, split at runs of spaces."""
    return [re.split(r"\s{2,}", line.strip()) for line in text.splitlines()[1:] if line.strip()]


def row(text, kind):
    found = [r[1:] for r in rows(text) if r[0] == kind]
    assert len(found) == 1, text
    return found[0]


def commit(store, when, *paths, options=()):
    """Commit `paths` (default: everything) as if `when` days ago, and written long before."""
    date = (datetime.now(UTC) - timedelta(days=when)).isoformat()
    env = os.environ | {"GIT_COMMITTER_DATE": date, "GIT_AUTHOR_DATE": "2001-01-01T00:00:00Z"}
    where = ["git", "-C", str(store.root)]
    subprocess.run([*where, "add", "-A", "--", *(paths or ["."])], check=True)
    subprocess.run([*where, "commit", "-qm", "change", *options], check=True, env=env)


@pytest.fixture
def healthy(store):
    """A store with a history, three good passwords and nothing to report but the backup."""
    _make_healthy_store(store)
    store.root.chmod(0o700)
    for name, password in zip(("bank", "my mail/büro", "web/a"), GOOD, strict=True):
        store.put(name, f"{password}\nusername: ann\n")
    commit(store, 10)
    passclip._remember(store.root, "recipients", passclip._recipients(store.root))
    made = f"{datetime.now(UTC) - timedelta(days=3):%Y-%m-%d %H:%M:%S} UTC"
    passclip._remember(store.root, "backup", {"folder": "/x", "time": made, "with_key": True})
    return store


class TestFindings:
    def test_nothing_to_report(self, healthy, capsys):
        text = health(capsys)
        assert text.splitlines()[0] == "None of 3 entries needs attention"
        assert not {"weak", "reused", "unreadable", "not checked"} & {r[0] for r in rows(text)}

    def test_worst_first_each_with_its_command(self, healthy, capsys):
        healthy.put("b weak", "Password1!\n")
        healthy.put("a/first", f"{GOOD[0]}\n")
        healthy.put("a/for me?", "x\n")
        healthy.entry_keys["a/for me?"] = "FOREIGN"
        text = health(capsys)
        assert text.splitlines()[0] == "4 of 6 entries need attention"
        assert rows(text)[:3] == [
            ["weak", "b weak", "common password", "passclip passwd -g 'b weak'"],
            ["reused", "a/first, bank", "passclip passwd -g <each>"],
            ["unreadable", "a/for me?", "not encrypted to a key you have here"]
            + ["pass show 'a/for me?'"],
        ]

    def test_an_entry_with_two_problems_counts_once(self, healthy, capsys):
        for name in ("p", "q"):
            healthy.put(name, "hunter2\n")
        text = health(capsys)
        assert text.splitlines()[0] == "2 of 5 entries need attention"
        assert [r[0] for r in rows(text)][:3] == ["weak", "weak", "reused"]

    def test_fair_ones_are_not_listed(self, healthy, capsys):
        healthy.put("fair", "kzvmwqhtbx\n")
        assert health(capsys).startswith("None of 4 ")

    def test_an_entry_that_is_not_encrypted(self, healthy, capsys, monkeypatch):
        real = healthy.run

        def run(argv, *args, **kwargs):
            done = real(argv, *args, **kwargs)
            return (done[0], "[GNUPG:] PLAINTEXT 62 0", 0) if argv[-1] == "bank" else done

        monkeypatch.setattr(passclip, "_run", run)
        assert row(health(capsys), "weak") == [
            "bank",
            "not encrypted to any key",
            "passclip passwd -g bank",
        ]

    def test_own_name_and_username_count(self, healthy, capsys):
        healthy.put("web/marten", "kV7#martenmwQ2!zz&X1\n")
        healthy.put("web/b", "kV7#zebramwQ2!zz&X2\nusername: zebra@example.invalid\n")
        found = [r for r in rows(health(capsys)) if r[0] == "weak"]
        assert [r[2] for r in found] == ["contains the username", "contains the name of the entry"]

    @pytest.mark.parametrize("content", ["", "\nusername: ann\n"])
    def test_entries_without_a_password_are_named_but_not_called_reused(
        self, healthy, capsys, content
    ):
        healthy.put("n1", content)
        healthy.put("n2", content)
        text = health(capsys)
        assert [r[:3] for r in rows(text) if r[0] == "weak"] == [
            ["weak", "n1", "no password"],
            ["weak", "n2", "no password"],
        ]
        assert "reused" not in text

    def test_all_reused_groups_are_listed(self, healthy, capsys):
        for i in range(24):
            healthy.put(f"g{i:02}", f"{GOOD[0]}{i // 2}\n")
        for i in range(30):
            healthy.put(f"long/{i:02}", f"{GOOD[1]}\n")
        text = health(capsys)
        assert sum(r[0] == "reused" for r in rows(text)) == 13
        assert "long/29" in text
        # The long line does not push the commands of the others off the screen.
        short = next(line for line in text.splitlines() if "g00, g01" in line)
        assert len(short) < 120

    def test_text_that_is_not_utf8_is_unreadable_and_the_scan_goes_on(self, healthy, capsys):
        healthy.put("legacy", b"\xff\xfe\n")
        healthy.put("z", "hunter2\n")
        text = health(capsys)
        assert row(text, "unreadable")[0] == "legacy" and "UTF-8" in row(text, "unreadable")[1]
        assert row(text, "weak")[0] == "z"

    @pytest.mark.parametrize(
        ("status", "reason"),
        [
            ("ERROR pkdecrypt_failed 100663404", "Card error"),
            ("NODATA 2", "not a file made by GPG"),
            ("BADMDC", "the file is damaged"),
            ("NEED_PASSPHRASE_SYM 9 3 10", "sealed with a passphrase, not with a key"),
        ],
    )
    def test_the_reason_is_what_gpg_said(self, healthy, capsys, monkeypatch, status, reason):
        real = healthy.run

        def run(argv, *args, **kwargs):
            if argv[-1] == "bank":
                return b"", f"gpg: WARNING: x\ngpg: Card error\n[GNUPG:] {status}", 2
            return real(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", run)
        assert row(health(capsys), "unreadable") == [
            "bank",
            reason,
            "pass show bank",
        ]

    def test_an_entry_pass_cannot_get_at(self, healthy, capsys, monkeypatch):
        monkeypatch.setattr(healthy, "path", lambda name: healthy.root / "elsewhere")
        assert "pass cannot open it" in health(capsys)

    def test_links_and_hidden_names_are_not_counted_as_fine(self, healthy, capsys, tmp_path):
        (tmp_path / "x.gpg").write_bytes(b"ENC:hunter2\n")
        (healthy.root / "alias.gpg").symlink_to(healthy.path("bank"))
        (healthy.root / "shared").symlink_to(tmp_path)
        (healthy.root / ".git/x.gpg").write_text("not an entry")
        healthy.put(".hidden/x", "hunter2\n")
        healthy.put("-x", "hunter2\n")
        text = health(capsys)
        assert text.splitlines()[:2] == ["None of 3 entries needs attention", "4 not checked"]
        assert sorted(r[1:] for r in rows(text) if r[0] == "not checked") == [
            ["-x", "passclip skips names like this"],
            [".hidden/x", "passclip skips names like this"],
            ["alias", "a link"],
            ["shared", "a link"],
        ]

    def test_empty_store_is_not_an_error(self, store, capsys):
        assert health(capsys).splitlines()[0] == "There are no entries to check"

    def test_no_store(self, store, capsys):
        store.root.rmdir()
        with pytest.raises(SystemExit) as exc:
            passclip.cmd_health()
        assert exc.value.code == 1
        captured = capsys.readouterr()
        assert captured.out == "" and "passclip setup" in captured.err

    def test_damaged_state_is_an_error_not_a_traceback(self, healthy, capsys):
        text = passclip._state_path().read_text()
        fpr = (healthy.root / ".gpg-id").read_text().strip()
        passclip._state_path().write_text(text.replace(f'"{fpr}"', '["x"]'))
        assert health(capsys, code=1) == ""

    def test_pass_not_installed(self, healthy, capsys, monkeypatch):
        real = healthy.run

        def run(argv, *args, **kwargs):
            if argv[0] == "pass":
                return b"", "Command not found: 'pass'.", 127
            return real(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", run)
        assert health(capsys, code=1) == ""

    def test_entry_names_are_cleaned(self, healthy, capsys):
        poison = "\x1b]0;PWN\x07\x1b[31mred\x9b2J\u202e"
        for name in ("weak", "same1", "same2"):
            healthy.put(name + poison, "hunter2\n" if name == "weak" else GOOD[0])
        healthy.put("foreign" + poison, "x\n")
        healthy.entry_keys["foreign" + poison] = "FOREIGN"
        (healthy.root / ("link" + poison)).symlink_to("/nowhere")
        text = health(capsys) + health(capsys, "--old")
        assert text.count("red") >= 10
        for seq in ("\x1b", "\x07", "\x9b", "\u202e"):
            assert seq not in text


class TestPassphrase:
    @pytest.fixture
    def locked(self, healthy):
        for i in range(20):
            healthy.put(f"e{i:02}", f"{GOOD[1]}{i}\n")
        healthy.entry_keys = dict.fromkeys(healthy.names(), "MINE")
        healthy.locked = {"MINE"}
        return healthy

    def test_asked_once(self, locked, capsys):
        assert health(capsys).startswith("None of 23 ")
        assert locked.asked == ["MINE"]

    def test_refused_is_not_asked_again(self, locked, capsys):
        locked.refuse = True
        assert health(capsys, code=1) == ""
        assert locked.asked == ["MINE"]

    @pytest.mark.parametrize(
        "refusal",
        [(11, "Bad passphrase"), (62, "Timeout"), (85, "No pinentry"), (99, "Operation cancelled")]
        + [(198, "Fully cancelled"), (32849, "No such file or directory")],
    )
    def test_refused_message_names_what_gpg_said(self, locked, capsys, refusal):
        locked.refuse, locked.refusal = True, refusal
        with pytest.raises(SystemExit):
            passclip.cmd_health()
        err = capsys.readouterr().err
        assert f"stayed locked: decryption failed: {refusal[1]}" in err
        assert err.count("GPG may ask for the passphrase") == 1
        assert locked.asked == ["MINE"]

    def test_entries_of_others_are_listed_though_all_of_mine_are_locked(self, locked, capsys):
        locked.refuse = True
        locked.entry_keys |= dict.fromkeys(["bank", "web/a"], "FOREIGN")
        text = health(capsys)
        assert text.startswith("23 of 23 ")
        assert text.count("not encrypted to a key you have here") == 2

    def test_second_key_refused(self, locked, capsys):
        locked.entry_keys |= {"e07": "OTHER", "e08": "OTHER", "e09": "OTHER"}
        locked.locked.add("OTHER")
        real = locked._why_not

        def why_not(name, options):
            locked.refuse = locked.entry_keys[name] == "OTHER"
            return real(name, options)

        locked._why_not = why_not
        passclip.cmd_health()
        text, err = capsys.readouterr()
        assert err.count("GPG may ask for the passphrase") == 1
        assert sorted(locked.asked) == ["MINE", "OTHER"]
        assert text.startswith("3 of 23 ")
        found = [r[1:3] for r in rows(text) if r[0] == "unreadable"]
        assert found == [[e, "its key is still locked"] for e in ("e07", "e08", "e09")]

    @pytest.mark.parametrize("refuse", [True, False])
    def test_a_refusal_ends_the_questions(self, locked, capsys, refuse):
        locked.entry_keys |= {"e07": "OTHER", "web/a": "MINE OTHER", "e08": "MINE OTHER"}
        locked.locked |= {"OTHER", "MINE OTHER"}
        locked.refuse = refuse
        health(capsys, code=int(refuse))
        assert locked.asked == ["MINE"] + ([] if refuse else ["OTHER", "MINE OTHER"])

    def test_a_key_that_locks_again_at_once_is_asked_for_once(self, locked, capsys):
        real = locked.run

        def run(argv, *args, **kwargs):
            done = real(argv, *args, **kwargs)
            locked.locked = {"MINE"}
            return done

        passclip._run, before = run, passclip._run
        try:
            assert health(capsys).startswith("22 of 23 ")
        finally:
            passclip._run = before
        assert locked.asked == ["MINE"]

    def test_the_users_own_gpg_options_stay(self, healthy, capsys, monkeypatch):
        monkeypatch.setenv("PASSWORD_STORE_GPG_OPTS", "--homedir /x")
        seen = []
        real = healthy.run

        def run(argv, *args, env=None, **kwargs):
            if argv[:2] == ["pass", "show"]:
                seen.append(env["PASSWORD_STORE_GPG_OPTS"].split()[:2])
            return real(argv, *args, env=env, **kwargs)

        monkeypatch.setattr(passclip, "_run", run)
        health(capsys)
        assert seen == [["--homedir", "/x"]] * 3

    def test_says_what_it_is_doing_because_gpg_can_be_slow(self, healthy, capsys):
        passclip.cmd_health()
        assert "Checking 3 entries" in capsys.readouterr().err

    def test_extra_environment_reaches_the_command(self):
        show = ["sh", "-c", 'echo "$EXTRA $HOME"']
        out, _, _ = passclip._run(show, env={"EXTRA": "yes"})
        assert out.decode() == f"yes {os.environ['HOME']}\n"


class TestScan:
    def test_eight_at_a_time(self, healthy, capsys, monkeypatch):
        for i in range(24):
            healthy.put(f"e{i}", f"{GOOD[1]}{i}\n")
        lock, now, most = threading.Lock(), [0], [0]
        real = healthy.run

        def run(argv, *args, **kwargs):
            if argv[:2] != ["pass", "show"]:
                return real(argv, *args, **kwargs)
            with lock:
                now[0] += 1
                most[0] = max(most[0], now[0])
            time.sleep(0.02)
            with lock:
                now[0] -= 1
            return real(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", run)
        health(capsys)
        assert most == [8]

    def test_ctrl_c_drops_the_entries_that_wait(self, healthy, monkeypatch):
        for i in range(100):
            healthy.put(f"e{i}", "x\n")
        shown = []

        def run(argv, *args, **kwargs):
            if argv[:2] == ["pass", "show"]:
                shown.append(argv[-1])
                if len(shown) == 1:
                    raise KeyboardInterrupt
                time.sleep(0.02)
            return healthy.run(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", run)
        with pytest.raises(KeyboardInterrupt):
            passclip.cmd_health()
        assert len(shown) < 40

    def test_no_password_in_any_output_or_argument(self, healthy, capsys):
        passwords = [*GOOD, "hunter2", "Password1!", "kV7#martenmwQ2!zz&X1", "loose-one-9"]
        healthy.put("web/marten", "kV7#martenmwQ2!zz&X1\n")
        healthy.put("w1", "hunter2\n")
        healthy.put("w2", "Password1!\nusername: zoe\n")
        healthy.put("w3", "Password1!\n")
        healthy.put("u", "loose-one-9\n")
        healthy.entry_keys["u"] = "FOREIGN"
        for args in ([], ["--old"]):
            sys.argv = ["passclip", "health", *args]
            passclip.main()
            captured = capsys.readouterr()
            text = captured.out + captured.err + repr(healthy.calls)
            assert [p for p in passwords if p in text] == []

    @pytest.mark.parametrize("args", [[], ["--old"]])
    def test_writes_nothing(self, healthy, capsys, isolated_environment, args):
        healthy.put("w", "hunter2\n")
        (healthy.root / ".gpg-id").write_text("SOMEONE\n")
        # Git refreshes its index for a file that only looks changed, if the index is not new.
        for path in healthy.root.rglob("*"):
            os.utime(path, (1_600_000_000, 1_600_000_000))
        healthy.git("status")
        os.utime(healthy.root / ".git/index", (1_650_000_000, 1_650_000_000))
        os.utime(healthy.path("bank"), (1_620_000_000, 1_620_000_000))
        before = _files(isolated_environment)
        health(capsys, *args)
        assert _files(isolated_environment) == before


class TestSummary:
    def record(self, store, **changes):
        known = passclip._load_state()[str(store.root)]["backup"] | changes
        passclip._remember(store.root, "backup", {k: v for k, v in known.items() if v is not None})

    def made(self, **ago):
        return f"{datetime.now(UTC) - timedelta(**ago):%Y-%m-%d %H:%M:%S} UTC"

    @pytest.mark.parametrize(
        ("ago", "with_key", "shown"),
        [
            ({"minutes": 1}, True, ["today, with the key"]),
            ({"days": 1, "hours": 1}, False, ["1 day ago, without the key"]),
            ({"days": 30, "hours": 1}, True, ["30 days ago, with the key"]),
            ({"days": 31, "hours": 1}, True, ["31 days ago, with the key", "passclip backup"]),
            ({"days": 2}, None, ["2 days ago, not known whether with the key"]),
        ],
    )
    def test_backup(self, healthy, capsys, ago, with_key, shown):
        self.record(healthy, time=self.made(**ago), with_key=with_key)
        assert row(health(capsys), "Last backup") == shown

    @pytest.mark.parametrize("when", [None, "now", 7, "2999-01-01 00:00:00 UTC"])
    def test_backup_with_an_impossible_date(self, healthy, capsys, when):
        self.record(healthy, time=when)
        assert row(health(capsys), "Last backup") == ["date not known", "passclip backup"]

    def test_never_backed_up(self, store, capsys):
        assert row(health(capsys), "Last backup") == ["never", "passclip backup"]

    def test_recipients(self, healthy, capsys):
        assert row(health(capsys), "Recipients") == ["unchanged"]
        gpg_id = (healthy.root / ".gpg-id").read_text().strip()
        (healthy.root / ".gpg-id").write_text(f"{gpg_id}\nSOMEONE\n")
        (healthy.root / "web/.gpg-id").write_text("OTHER\n")
        found = [r[1:] for r in rows(health(capsys)) if r[0] == "Recipients"]
        assert found == [
            [".gpg-id: added SOMEONE", "passclip setup"],
            ["web/.gpg-id (new): added OTHER", "passclip setup"],
        ]

    def test_recipients_not_recorded_yet(self, store, capsys):
        (store.root / ".gpg-id").write_text("KEY\n")
        assert row(health(capsys), "Recipients") == ["not recorded yet", "passclip setup"]
        assert not passclip._state_path().exists()

    def test_permissions(self, healthy, capsys):
        assert "Permissions" not in health(capsys)
        for mode in (0o750, 0o701):
            healthy.root.chmod(mode)
            assert row(health(capsys), "Permissions") == [
                "other users of this machine can open the store",
                f"chmod 700 {healthy.root}",
            ]

    def test_paths_with_spaces_are_quoted(self, store, capsys, monkeypatch, isolated_environment):
        root = store.root.rename(isolated_environment / "my store")
        root.chmod(0o755)
        monkeypatch.setitem(passclip.CONFIG, "pass_dir", str(root))
        config = isolated_environment / "my config"
        (config / "backups").mkdir(parents=True)
        (config / "backups/a.bak").write_text("pw")
        monkeypatch.setattr(passclip, "CONFIG_PATH", config / "config.json")
        passclip.cmd_health()
        text = capsys.readouterr().out
        assert row(text, "Permissions")[1] == f"chmod 700 '{root}'"
        assert row(text, "Old backups")[1] == f"rm -r '{config}/backups'"

    def test_old_plain_backups(self, healthy, capsys, isolated_environment):
        old = isolated_environment / ".config/passclip/backups"
        (old / "web").mkdir(parents=True)
        assert "Old backups" not in health(capsys)
        (old / "web/a.bak").write_text("pw")
        assert row(health(capsys), "Old backups") == [
            "1 old backup file with readable passwords",
            f"rm -r {old}",
        ]


class TestAge:
    def test_only_old_ones_count(self, healthy, capsys):
        assert row(health(capsys), "Old passwords") == ["none unchanged for 2+ years"]
        healthy.put("my mail/gärten", "x1\n")
        commit(healthy, 1200)
        healthy.put("web/almost", "x2\n")
        commit(healthy, 729)
        assert row(health(capsys), "Old passwords") == [
            "1 unchanged for 2+ years",
            "passclip health --old",
        ]
        text = health(capsys, "--old")
        assert text.splitlines()[0] == "1 of 5 entries unchanged for 2+ years"
        assert rows(text) == [
            ["3 years", "my mail/gärten", "passclip passwd -g 'my mail/gärten'"],
        ]

    def test_oldest_first_by_the_newest_change(self, healthy, capsys):
        for name, days in (("p", 730), ("q", 1500), ("r", 3000), ("s", 2500)):
            healthy.put(name, f"{name}\n")
            commit(healthy, days)
        healthy.put("r", "new\n")
        commit(healthy, 5)
        assert [r[:2] for r in rows(health(capsys, "--old"))] == [
            ["6 years", "s"],
            ["4 years", "q"],
            ["2 years", "p"],
        ]

    @pytest.mark.parametrize("staged", [True, False])
    def test_a_change_that_was_not_committed_has_no_age(self, healthy, capsys, staged):
        healthy.put("p", "p\n")
        commit(healthy, 1500)
        healthy.put("p", "new\n")
        healthy.put("never", "n\n")
        if staged:
            healthy.git("add", "-A")
        text = health(capsys)
        assert row(text, "Old passwords") == ["none unchanged for 2+ years"]
        assert row(text, "Not in git") == ["2 entries, age not known", "passclip setup"]
        text = health(capsys, "--old")
        assert text.splitlines()[0] == "0 of 5 entries unchanged for 2+ years"
        assert rows(text) == [
            ["not in git", "never", "passclip setup"],
            ["not in git", "p", "passclip setup"],
        ]

    @pytest.mark.parametrize("staged", [True, False])
    def test_deleted_and_made_again_has_no_age(self, healthy, capsys, staged):
        shutil.rmtree(healthy.root / "my mail")
        commit(healthy, 1200)
        healthy.put("my mail/büro", "new\n")
        if staged:
            healthy.git("add", "-A")
        assert [r[:2] for r in rows(health(capsys, "--old"))] == [["not in git", "my mail/büro"]]

    def test_password_changed_in_a_merge(self, healthy, capsys):
        healthy.put("p", "p\n")
        commit(healthy, 1500)
        branch = healthy.git("branch", "--show-current")[0].decode().strip()
        healthy.git("checkout", "-qb", "other")
        healthy.put("p", "other\n")
        commit(healthy, 1400)
        healthy.git("checkout", "-q", branch)
        healthy.put("p", "mine\n")
        commit(healthy, 1300)
        assert row(health(capsys, "--old"), "3 years")[0] == "p"
        healthy.git("merge", "other")
        healthy.put("p", "resolved\n")
        commit(healthy, 3)
        assert rows(health(capsys, "--old")) == []

    def test_entry_in_a_folder_called_head(self, healthy, capsys):
        healthy.put("HEAD/x", "x\n")
        commit(healthy, 1200)
        assert row(health(capsys, "--old"), "3 years")[0] == "HEAD/x"

    def test_no_history(self, store, capsys):
        store.put("a", GOOD[0])
        assert row(health(capsys), "Old passwords") == [
            "not known, the store has no git history",
            "passclip setup",
        ]
        with pytest.raises(SystemExit) as exc:
            passclip.cmd_health(old=True)
        assert exc.value.code == 1
        captured = capsys.readouterr()
        assert captured.out == "" and "no git history" in captured.err

    def test_git_that_cannot_be_used_gives_its_own_reason(self, healthy, capsys, monkeypatch):
        real = healthy.run

        def run(argv, *args, **kwargs):
            if argv[0] == "git":
                return b"", "fatal: detected dubious ownership\nmore", 128
            return real(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", run)
        assert row(health(capsys), "Old passwords")[0] == (
            "not known, git says: fatal: detected dubious ownership"
        )

    def test_one_log_for_the_whole_store(self, healthy, capsys):
        healthy.calls.clear()
        health(capsys)
        assert sum("log" in argv for argv in healthy.calls) == 1

    def test_old_does_not_decrypt(self, healthy, capsys):
        healthy.calls.clear()
        health(capsys, "--old")
        assert {argv[0] for argv in healthy.calls} == {"git"}

    def test_never_calls_it_password_age(self, healthy, capsys):
        assert "password age" not in (health(capsys) + health(capsys, "--old")).lower()


def test_git_settings_of_the_user_do_not_break_the_dates(healthy, capsys, isolated_environment):
    signer = isolated_environment / "signer"
    signer.write_text(
        # Git fails if the signer ends before it has taken the commit.
        "#!/bin/sh\ncat >/dev/null\necho '[GNUPG:] SIG_CREATED ' >&2\n"
        "case \"$*\" in *--verify*) echo '/spoiled';; "
        "*) echo '-----BEGIN PGP SIGNATURE-----';; esac\n"
    )
    signer.chmod(0o755)
    with _git_settings().open("a") as f:
        f.write("[log]\nshowSignature = true\nshowRoot = false\ndate = iso\n[color]\nui = always\n")
        f.write(f"[gpg]\nprogram = {signer}\n[user]\nsigningKey = X\n")
        f.write("[diff]\nrenames = copies\n[core]\nquotePath = true\n")
    shutil.rmtree(healthy.root / ".git")
    healthy.git("init")
    healthy.put("ä ö", "x\n")
    commit(healthy, 1200, options=["-S"])
    assert [r[:2] for r in rows(health(capsys, "--old"))] == [
        ["3 years", name] for name in healthy.names()
    ]


class TestOddHistory:
    def test_folder_named_like_a_date(self, healthy, capsys):
        odd = healthy.root / "\n" / "x"
        odd.mkdir(parents=True)
        (odd / "a.gpg").write_bytes(b"ENC:x")
        # Git puts a line break before the first name only, so this one has to come first.
        (healthy.root / "\n!.gpg").write_bytes(b"ENC:x")
        commit(healthy, 5)
        assert " of 5 entries need" in health(capsys)

    def test_commit_without_a_date(self, healthy, monkeypatch):
        names = [f"{name}.gpg" for name in ("bank", "web/a")]
        log = "\0".join(["/", f"\n{names[0]}", "/1700000000", f"\n{names[1]}", ""])
        monkeypatch.setattr(
            passclip, "_git", lambda _s, *a, **_k: (log.encode() if "log" in a else b"", "", 0)
        )
        assert passclip._last_changes(healthy.root) == ({"web/a": 1700000000}, "")


def test_entry_that_is_too_large(healthy, capsys, monkeypatch):
    """gpg itself has to stop, because a file of a few kilobytes can hold gigabytes."""
    seen = []
    real = healthy.run

    def run(argv, *args, env=None, **kwargs):
        if argv[:2] == ["pass", "show"]:
            seen.append(env["PASSWORD_STORE_GPG_OPTS"].split()[-2:])
            if argv[-1] == "bank":
                return b"", "gpg: error writing to '-': exceeded --max-output limit", 2
        return real(argv, *args, env=env, **kwargs)

    monkeypatch.setattr(passclip, "_run", run)
    assert rows(health(capsys))[0][:3] == ["unreadable", "bank", "larger than 10 MB"]
    assert passclip.get_entry_raw("bank") == (None, "'bank' is larger than 10 MB.")
    assert seen == [["--max-output", "10000000"]] * 4
    assert passclip._insert_entry("new", b"x" * 10_000_001)[0] is False
    assert not healthy.path("new").exists()

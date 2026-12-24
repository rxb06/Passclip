"""Sync, with real git, a bare repository and a second clone that plays the other machine."""

import contextlib
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

import passclip
from tests.test_store_and_backups import FPR_USABLE, _git_settings, _make_healthy_store


class Other:
    """Another machine with a clone of the same store."""

    def __init__(self, home):
        self.bare, self.root = home / "remote.git", home / "other"
        self.git("init", "-q", "--bare", "-b", "main", self.bare, at=home)

    def git(self, *args, at=None):
        done = subprocess.run(["git", *args], cwd=at or self.root, capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    def clone(self):
        self.git("clone", "-q", self.bare, self.root, at=self.bare)

    def change(self, files):
        """Commit and push `files`: path -> text, or None to delete it."""
        self.git("pull", "-q", "--rebase")
        for name, text in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.unlink() if text is None else path.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-qm", "other machine")
        self.git("push", "-q", "origin", "HEAD")

    def head(self, branch="main"):
        return self.git("rev-parse", branch, at=self.bare)

    def refuse(self, words="no"):
        hook = self.bare / "hooks/pre-receive"
        hook.write_text(f"#!/bin/sh\nprintf '{words}\\n' >&2\nexit 1\n")
        hook.chmod(0o755)


@pytest.fixture
def new(store, isolated_environment):
    """A store with three entries, and an empty remote it has never been sent to."""
    _make_healthy_store(store)
    with _git_settings().open("a") as f:
        f.write("[init]\ndefaultBranch = main\n")
    store.git("branch", "-M", "main")
    for name in ("bank", "web/a", "my mail/büro"):
        store.put(name, f"{name}\n")
    save(store)
    passclip._remember(store.root, "recipients", passclip._recipients(store.root))
    store.other = Other(isolated_environment)
    store.git("remote", "add", "origin", str(store.other.bare))
    return store


@pytest.fixture
def synced(new):
    """The same store after its first sync, with a second clone."""
    new.git("push", "-q", "-u", "origin", "main")
    new.other.clone()
    return new


def save(store):
    store.git("add", "-A")
    store.git("commit", "-qm", "here")


def text(store, *args):
    out, err, rc = store.git(*args)
    assert rc == 0, err
    return out.decode().strip()


def state(store):
    """HEAD, the branch, what git thinks of the files, and the files."""
    files = {
        p.relative_to(store.root): p.read_bytes()
        for p in store.root.rglob("*")
        if p.is_file() and ".git" not in p.relative_to(store.root).parts
    }
    facts = [
        store.git(*args.split()) for args in ("rev-parse HEAD", "symbolic-ref HEAD", "status -s")
    ]
    config = store.git("config", "--local", "--list")
    return files, facts, config, sorted(p.name for p in (store.root / ".git").glob("*[-_][Hm]*"))


def sync(capsys, code=0):
    """Run `passclip sync` as a command. Returns what it said."""
    capsys.readouterr()
    argv, sys.argv = sys.argv, ["passclip", "sync"]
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
    captured = capsys.readouterr()
    assert captured.out == ""
    return captured.err


def fails(store, capsys):
    """Sync must fail and leave the store and the remote alone. Returns what it said."""
    before, remote = state(store), store.other.git("for-each-ref", at=store.other.bare)
    said = sync(capsys, 1)
    after = state(store)
    assert after[:3] == before[:3]
    assert not {"MERGE_HEAD", "rebase-merge", "rebase-apply"} & set(after[3]) - set(before[3])
    assert store.other.git("for-each-ref", at=store.other.bare) == remote
    assert "Done" not in said and "up to date" not in said
    return said


def same(store):
    return text(store, "rev-parse", "HEAD") == store.other.head()


class TestSuccess:
    def test_remote_that_has_everything_becomes_the_upstream(self, new, capsys):
        new.git("push", "-q", "origin", "main")
        new.git("remote", "add", "nas", "/nowhere")
        new.git("tag", "main")
        assert sync(capsys) == "Already up to date with 'origin'.\n"
        assert text(new, "config", "branch.main.remote") == "origin"

    def test_renamed_entry_counts_as_removed_and_added(self, synced, capsys):
        synced.other.change({"bank.gpg": None, "safe.gpg": "ENC:bank\n"})
        assert "Received: 1 entry, 1 deleted.\n" in sync(capsys)

    def test_deleted_entries_are_not_called_received(self, synced, capsys):
        synced.other.change({"bank.gpg": None, "web/a.gpg": None})
        assert "Received: 0 entries, 2 deleted.\n" in sync(capsys)

    def test_deleted_here(self, synced, capsys):
        synced.path("bank").unlink()
        save(synced)
        assert "Sent: 0 entries, 1 deleted. Done" in sync(capsys)

    def test_branch_name_with_an_unusual_line_break(self, synced, capsys):
        """str.splitlines() would take it for two lines."""
        for name in ("a\u2028b", "c\u0085d"):
            synced.other.git("update-ref", f"refs/heads/{name}", "main", at=synced.other.bare)
        assert "up to date" in sync(capsys)

    def test_branch_deleted_on_the_remote_is_sent_again(self, synced, capsys):
        synced.git("push", "-q", "origin", "main:other")
        synced.other.git("update-ref", "-d", "refs/heads/main", at=synced.other.bare)
        assert "main" not in text(synced, "ls-remote", "--heads", "origin")
        sync(capsys)
        assert same(synced)

    def test_entries_git_ignores_are_named(self, synced, capsys):
        (synced.root / ".git/info").mkdir(exist_ok=True)
        (synced.root / ".git/info/exclude").write_text("local.gpg\n")
        synced.put("local", "x\n")
        assert "only on this machine, because git does not track them: local\n" in sync(capsys)

    def test_first_push_to_an_empty_remote(self, new, capsys):
        said = sync(capsys)
        assert said == "Sent: 3 entries. Done, 'origin' has the same history.\n"
        assert same(new)
        assert text(new, "rev-parse", "--abbrev-ref", "main@{upstream}") == "origin/main"
        assert sync(capsys) == "Already up to date with 'origin'.\n"

    def test_only_receiving(self, synced, capsys):
        synced.other.change({"new/ä b.gpg": "ENC:n\n", "web/a.gpg": "ENC:n\n", "notes": "x"})
        assert sync(capsys) == "Received: 2 entries.\nDone, 'origin' has the same history.\n"
        assert same(synced) and synced.get("new/ä b") == b"n\n"

    def test_only_sending(self, synced, capsys):
        synced.put("web/new", "n\n")
        synced.path("bank").unlink()
        synced.put("web/a", "changed\n")
        save(synced)
        said = sync(capsys)
        assert said == "Sent: 2 entries, 1 deleted. Done, 'origin' has the same history.\n"
        assert same(synced)

    def test_both(self, synced, capsys):
        synced.other.change({"theirs.gpg": "ENC:t\n", "bank.gpg": "ENC:t\n"})
        synced.put("ours", "o\n")
        save(synced)
        assert sync(capsys) == (
            "Received: 2 entries.\nSent: 1 entry. Done, 'origin' has the same history.\n"
        )
        assert same(synced)
        assert (synced.get("theirs"), synced.get("ours")) == (b"t\n", b"o\n")
        assert text(synced, "log", "--merges", "--oneline") == ""

    def test_upstream_with_another_name_on_another_remote(self, new, capsys):
        new.git("remote", "rename", "origin", "usb")
        new.git("remote", "add", "origin", "/nowhere")
        new.git("push", "-q", "-u", "usb", "main:trunk")
        new.put("n", "n\n")
        save(new)
        assert "'usb'" in sync(capsys)
        assert text(new, "rev-parse", "HEAD") == new.other.head("trunk")
        assert new.other.git("branch", "--format=%(refname:short)", at=new.other.bare) == "trunk"

    def test_the_only_remote_is_used_whatever_its_name(self, new, capsys):
        new.git("remote", "rename", "origin", "usb")
        sync(capsys)
        assert same(new)

    def test_files_that_are_no_entries_do_not_stop_it(self, synced, capsys):
        (synced.root / "notes.txt").write_text("x")
        synced.put("n", "n\n")
        synced.git("add", "n.gpg")
        synced.git("commit", "-qm", "x")
        sync(capsys)
        assert same(synced) and (synced.root / "notes.txt").exists()

    def test_settings_of_the_user_do_not_matter(self, synced, capsys):
        with _git_settings().open("a") as f:
            f.write("[rebase]\nupdateRefs = true\nautoStash = true\n[push]\ndefault = nothing\n")
            f.write(
                "[status]\nshowUntrackedFiles = no\n[pull]\nrebase = false\n[color]\nui=always\n"
            )
        synced.git("branch", "keep")
        synced.put("ours", "o\n")
        save(synced)
        synced.git("branch", "-f", "keep")
        kept = text(synced, "rev-parse", "keep")
        synced.other.change({"theirs.gpg": "ENC:t\n"})
        sync(capsys)
        assert same(synced) and text(synced, "rev-parse", "keep") == kept
        synced.put("untracked", "u\n")
        assert "untracked" in fails(synced, capsys)


class TestNotReady:
    def test_no_store(self, store, capsys):
        store.root.rmdir()
        assert "passclip setup" in sync(capsys, 1)

    def test_no_repository(self, store, capsys):
        store.put("a", "a\n")
        assert "passclip setup" in sync(capsys, 1)
        assert not (store.root / ".git").exists()

    def test_no_commit_yet(self, store, capsys):
        store.git("init")
        said = sync(capsys, 1)
        assert "no commit" in said and "passclip setup" in said

    def test_no_remote(self, new, capsys):
        new.git("remote", "remove", "origin")
        said = fails(new, capsys)
        assert f"git -C {new.root} remote add origin <address>" in said

    def test_several_remotes_and_none_chosen(self, new, capsys):
        new.git("remote", "rename", "origin", "usb")
        new.git("remote", "add", "nas", "/nowhere")
        said = fails(new, capsys)
        assert "nas, usb" in said
        assert f"git -C {new.root} config branch.main.remote <remote>" in said
        new.git("remote", "set-url", "nas", str(new.other.bare))
        new.git("config", "branch.main.remote", "nas")
        sync(capsys)
        assert same(new) and text(new, "rev-parse", "--abbrev-ref", "main@{upstream}") == "nas/main"

    def test_upstream_is_no_remote(self, synced, capsys):
        synced.git("config", "branch.main.remote", ".")
        [command] = re.findall(r"(git -C .*)$", fails(synced, capsys), re.M)
        synced.git(*shlex.split(command)[1:])
        sync(capsys)

    def test_detached_head(self, synced, capsys):
        synced.git("checkout", "-q", "--detach")
        assert "not on a branch" in fails(synced, capsys)

    def test_remote_has_only_other_branches(self, new, capsys):
        new.git("push", "-q", "origin", "main:master")
        said = fails(new, capsys)
        assert "master" in said and f"git -C {new.root} branch -m <its name>" in said

    @pytest.mark.parametrize("kind", ["changed", "staged", "new", "deleted", "other file"])
    def test_uncommitted_changes(self, synced, capsys, kind):
        synced.other.change({"theirs.gpg": "ENC:t\n"})
        if kind == "other file":
            (synced.root / ".gitattributes").write_text("x")
            synced.git("add", ".gitattributes")
        elif kind == "deleted":
            synced.path("my mail/büro").unlink()
        else:
            synced.put("fresh/ü" if kind == "new" else "my mail/büro", "x\n")
        if kind == "staged":
            synced.git("add", "-A")
        said = fails(synced, capsys)
        name = {"new": "fresh/ü", "other file": ".gitattributes"}.get(kind, "my mail/büro")
        assert f"not committed: {name}\n" in said

    @pytest.mark.parametrize("how", ["rebase", "rebase --apply", "merge", "cherry-pick", "revert"])
    def test_something_in_progress(self, synced, capsys, how):
        synced.git("checkout", "-qb", "side")
        synced.put("bank", "side\n")
        save(synced)
        synced.git("checkout", "-q", "main")
        synced.put("bank", "main\n")
        save(synced)
        assert synced.git(*how.split(), "HEAD~1" if how == "revert" else "side")[2] != 0
        progress = state(synced)[3]
        said = fails(synced, capsys)
        assert "in the middle of" in said and f"git -C {synced.root} status" in said
        assert state(synced)[3] == progress

    def test_cherry_pick_of_several_commits(self, synced, capsys):
        synced.git("checkout", "-qb", "side")
        for name in ("bank", "n"):
            synced.put(name, "side\n")
            save(synced)
        synced.git("checkout", "-q", "main")
        synced.put("bank", "main\n")
        save(synced)
        assert synced.git("cherry-pick", "side~1", "side")[2] != 0
        save(synced)
        assert not (synced.root / ".git/CHERRY_PICK_HEAD").exists()
        assert "in the middle of" in fails(synced, capsys)

    def test_a_finished_looking_merge_is_still_in_progress(self, synced, capsys):
        synced.git("checkout", "-qb", "side")
        synced.put("n", "side\n")
        save(synced)
        synced.git("checkout", "-q", "main")
        synced.git("merge", "--no-ff", "--no-commit", "-s", "ours", "side")
        assert "in the middle of" in fails(synced, capsys)


class TestRemoteTrouble:
    def test_remote_is_gone(self, synced, capsys):
        synced.put("n", "n\n")
        save(synced)
        away = synced.other.bare.rename(synced.other.bare.with_name("away"))
        before = state(synced)
        said = sync(capsys, 1)
        away.rename(synced.other.bare)
        assert "'origin'" in said and "remote -v" in said
        assert state(synced)[:3] == before[:3]

    @pytest.mark.parametrize("received", [True, False])
    def test_rejected_push(self, synced, capsys, received):
        synced.put("n", "n\n")
        save(synced)
        if received:
            synced.other.change({"theirs.gpg": "ENC:t\n"})
        synced.other.refuse("quota \\033[31m full")
        said = fails(synced, capsys)
        assert "quota" in said and "\x1b" not in said

    def test_rejected_first_push_sets_no_upstream(self, new, capsys):
        new.git("push", "-q", "origin", "main~1:refs/heads/main")
        new.other.refuse()
        fails(new, capsys)

    def test_ctrl_c_during_the_push_takes_the_rebase_back(self, synced, monkeypatch):
        synced.put("n", "n\n")
        save(synced)
        synced.other.change({"theirs.gpg": "ENC:t\n"})
        before = state(synced)

        def run(argv, *args, **kwargs):
            if "push" in argv:
                raise KeyboardInterrupt
            return synced.run(argv, *args, **kwargs)

        monkeypatch.setattr(passclip, "_run", run)
        with pytest.raises(KeyboardInterrupt):
            passclip.cmd_sync()
        assert state(synced)[:3] == before[:3]

    def test_push_that_did_not_arrive(self, synced, capsys):
        synced.put("n", "n\n")
        save(synced)
        hook = synced.other.bare / "hooks/post-receive"
        hook.write_text("#!/bin/sh\ngit update-ref refs/heads/main main~1\n")
        hook.chmod(0o755)
        said = sync(capsys, 1)
        assert "Done" not in said and "passclip sync" in said

    def test_deleted_remote_branch_is_not_taken_for_up_to_date(self, synced, capsys):
        synced.other.git("update-ref", "-d", "refs/heads/main", at=synced.other.bare)
        assert "Sent: 3 entries." in sync(capsys)
        assert same(synced)

    @pytest.mark.parametrize("tty", [True, False])
    def test_questions_fail_without_a_terminal(self, synced, capsys, monkeypatch, tty):
        home = synced.other.bare.parent
        ssh = home / "my ssh"
        ssh.write_text(
            '#!/bin/sh\necho "$GIT_TERMINAL_PROMPT|${GIT_ASKPASS-unset}|$*"'
            f" > {home}/args\nexit 9\n"
        )
        ssh.chmod(0o755)
        synced.git("config", "core.sshCommand", f"{shlex.quote(str(ssh))} -p 7")
        synced.git("remote", "set-url", "origin", "ssh://host.invalid/x")
        monkeypatch.setattr(passclip, "_has_terminal", lambda: tty)
        sync(capsys, 1)
        prompt, askpass, args = (home / "args").read_text().split("|")
        assert args.startswith("-p 7")
        assert ("BatchMode=yes" in args, prompt == "0", askpass == "") == (not tty,) * 3

    @pytest.mark.parametrize("how", ["variable", "setting"])
    def test_program_that_answers_for_the_user_stays(self, synced, monkeypatch, how):
        assert passclip._no_questions(synced.root)["GIT_ASKPASS"] == ""
        if how == "variable":
            monkeypatch.setenv("GIT_ASKPASS", "/bin/token")
        else:
            synced.git("config", "core.askPass", "/bin/token")
        assert "GIT_ASKPASS" not in passclip._no_questions(synced.root)

    def test_the_push_asks_no_questions_either(self, synced, capsys, monkeypatch):
        synced.put("n", "n\n")
        save(synced)
        seen = []

        def run(argv, *args, env=None, **kwargs):
            if {"ls-remote", "fetch", "push"} & set(argv):
                seen.append((env or {}).get("GIT_TERMINAL_PROMPT"))
            return synced.run(argv, *args, env=env, **kwargs)

        monkeypatch.setattr(passclip, "_run", run)
        passclip.cmd_sync()
        assert seen == ["0", "0", "0"]

    @pytest.mark.parametrize("var", ["GIT_SSH_COMMAND", "GIT_SSH"])
    def test_ssh_program_from_the_environment_stays(self, synced, capsys, monkeypatch, var):
        home = synced.other.bare.parent
        ssh = home / "ssh"
        ssh.write_text(f'#!/bin/sh\necho "$*" > {home}/args\nexit 9\n')
        ssh.chmod(0o755)
        synced.git("remote", "set-url", "origin", "ssh://host.invalid/x")
        monkeypatch.setenv(var, str(ssh))
        sync(capsys, 1)
        assert "BatchMode=yes" in (home / "args").read_text()


class TestConflict:
    def clash(self, store, here, there):
        store.other.change(there)
        for name, content in here.items():
            store.path(name).unlink() if content is None else store.put(name, content)
        save(store)

    def test_names_the_entries_and_puts_everything_back(self, synced, capsys):
        self.clash(
            synced,
            {"my mail/büro": "mine\n", "bank": "mine\n", "ours": "o\n"},
            {"my mail/büro.gpg": "ENC:t\n", "bank.gpg": "ENC:t\n", "web/a.gpg": "ENC:t\n"},
        )
        said = fails(synced, capsys)
        assert "Both sides changed: bank, my mail/büro.\n" in said
        assert "web/a" not in said and "ours" not in said.replace("-X ours", "")

    def test_names_what_clashes_in_later_commits_too(self, synced, capsys):
        same_there = {"same.gpg": "ENC:s\n", "bank.gpg": "ENC:t\n", "web/a.gpg": None}
        self.clash(synced, {"bank": "mine\n"}, same_there)
        synced.put("web/a", "mine\n")
        synced.put("same", "s\n")
        save(synced)
        said = fails(synced, capsys)
        assert "Both sides changed: bank, web/a.\n" in said
        assert "One side deleted web/a." in said and "One side deleted bank" not in said

    def test_unrelated_histories(self, new, capsys):
        new.other.clone()
        new.other.git("commit", "-q", "--allow-empty", "-m", "x")
        new.other.git("push", "-q", "origin", "HEAD")
        new.other.change({"bank.gpg": "ENC:t\n", "theirs.gpg": "ENC:t\n"})
        assert "Both sides changed: bank.\n" in fails(new, capsys)

    def test_unrelated_histories_with_a_later_clash(self, new, capsys):
        new.put("late", "mine\n")
        save(new)
        new.other.clone()
        new.other.git("commit", "-q", "--allow-empty", "-m", "x")
        new.other.git("push", "-q", "origin", "HEAD")
        new.other.change({"bank.gpg": "ENC:t\n", "late.gpg": "ENC:t\n"})
        assert "Both sides changed: bank, late.\n" in fails(new, capsys)

    @pytest.mark.parametrize("theirs", ["ENC:t\n", None])
    def test_changed_and_changed_back(self, synced, capsys, theirs):
        self.clash(synced, {"bank": "mine\n"}, {"bank.gpg": theirs})
        synced.put("bank", "bank\n")
        save(synced)
        said = fails(synced, capsys)
        assert "Both sides changed: bank.\n" in said
        # Nothing is left of the change here, so a merge can only take the other one.
        [command] = re.findall(r"^ *(git .*)$", said, re.M)
        assert "-X" not in command.replace("-X no-renames", "")
        assert synced.git(*shlex.split(command)[1:])[2] == 0
        sync(capsys)
        assert same(synced) and synced.get("bank") == (theirs and b"t\n")

    @pytest.mark.parametrize("here", ["link", "edit", "new"])
    def test_file_against_link_or_folder(self, synced, capsys, here):
        if here == "link":
            synced.other.change({"bank.gpg": "ENC:t\n"})
            synced.path("bank").unlink()
            synced.path("bank").symlink_to("web/a.gpg")
        elif here == "new":
            synced.other.change({"new bank.gpg/x.gpg": "ENC:t\n"})
            synced.put("new bank", "mine\n")
        else:
            synced.other.change({"bank.gpg": None})
            synced.other.change({"bank.gpg/x.gpg": "ENC:t\n"})
            synced.put("bank", "mine\n")
        save(synced)
        said = fails(synced, capsys)
        assert "bank" in said and "by hand" in said and "-X ours" not in said
        start, stop = re.findall(r"(git -C .*)$", said, re.M)
        assert synced.git(*shlex.split(start)[1:])[2] != 0
        assert synced.git(*shlex.split(stop)[1:])[2] == 0

    def test_clash_in_a_file_that_is_no_entry(self, synced, capsys):
        store, other = synced, synced.other
        (store.root / "doc").write_text("1")
        save(store)
        sync(capsys)
        other.git("pull", "-q")
        entry = store.path("bank")
        other.change({"doc": None, entry.name: "ENC:t\n"})
        (store.root / "doc").write_text("2")
        entry.write_text("ENC:mine\n")
        save(store)
        said = sync(capsys, 1)
        assert f"Both sides changed: {entry.stem}, doc.\n" in said
        for command in re.findall(r"^ *(git .*)$", said, re.M):
            if " rm " not in command and "-X theirs" not in command:
                store.git(*shlex.split(command)[1:])
        assert "Sent: 1 entry. Done" in sync(capsys)
        assert entry.read_text() == "ENC:mine\n" and (store.root / "doc").read_text() == "2"

    def test_changes_to_different_lines_are_not_mixed(self, synced, capsys):
        lines = [f"line {i}\n" for i in range(30)]
        synced.put("long", "".join(lines))
        save(synced)
        synced.git("push", "-q")
        top, end = ["mine\n", *lines[1:]], [*lines[:-1], "theirs\n"]
        self.clash(synced, {"long": "".join(top)}, {"long.gpg": "ENC:" + "".join(end)})
        assert "Both sides changed: long." in fails(synced, capsys)

    @pytest.mark.parametrize("side", ["ours", "theirs"])
    def test_the_printed_command_settles_it(self, synced, capsys, side, monkeypatch):
        lines = [f"line {i}\n" for i in range(30)]
        synced.put("long", "".join(lines))
        save(synced)
        synced.git("push", "-q")
        mine, theirs = "".join(["mine\n", *lines[1:]]), "".join([*lines[:-1], "theirs\n"])
        there = {"bank.gpg": "ENC:t\n", "new.gpg": "ENC:n\n", "long.gpg": f"ENC:{theirs}"}
        self.clash(synced, {"bank": "mine\n", "long": mine}, there)
        synced.root = synced.root.rename(synced.root.with_name("my store"))
        for config in (passclip.DEFAULT_CONFIG, passclip.CONFIG):
            monkeypatch.setitem(config, "pass_dir", str(synced.root))
        [command] = re.findall(rf"^ *(git .* -X {side} .*)$", sync(capsys, 1), re.M)
        synced.git(*shlex.split(command)[1:])
        sync(capsys)
        assert same(synced)
        assert synced.get("bank") == (b"mine\n" if side == "ours" else b"t\n")
        assert synced.get("long").decode() == (mine if side == "ours" else theirs)
        assert synced.get("new") == b"n\n"

    @pytest.mark.parametrize("keep", [True, False])
    @pytest.mark.parametrize("deleted_here", [True, False])
    def test_deleted_on_one_side(self, synced, capsys, deleted_here, keep):
        name = "my mail/büro"
        if deleted_here:
            self.clash(synced, {name: None}, {f"{name}.gpg": "ENC:x\n"})
        else:
            self.clash(synced, {name: "x\n"}, {f"{name}.gpg": None})
        said = fails(synced, capsys)
        verb = "add" if keep else "rm"
        [merge] = re.findall(r"^ *(git .* -X ours .*)$", said, re.M)
        [settle] = re.findall(rf"(git -C \S+ \S+ {verb} .*)$", said, re.M)
        [commit] = re.findall(r"(git -C \S+ commit .*)$", said, re.M)
        for command in (merge, settle, commit):
            synced.git(*shlex.split(command)[1:])
        sync(capsys)
        assert same(synced)
        assert synced.get(name) == (b"x\n" if keep else None)

    def test_two_deleted_entries(self, synced, capsys):
        gone, changed = ("bank", "web/a"), {"bank.gpg": "ENC:x\n", "web/a.gpg": "ENC:x\n"}
        self.clash(synced, dict.fromkeys(gone), changed)
        commands = re.findall(r"^ *(git .*)$", fails(synced, capsys), re.M)
        for command in commands:
            if " rm " not in command and "-X theirs" not in command:
                assert synced.git(*shlex.split(command)[1:])[2] == (" merge " in command)
        sync(capsys)
        assert same(synced) and synced.get("bank") == synced.get("web/a") == b"x\n"

    def test_rebase_that_fails_without_a_conflict(self, synced, capsys):
        self.clash(synced, {"n": "n\n"}, {"theirs.gpg": "ENC:t\n"})
        hook = synced.root / ".git/hooks/pre-rebase"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\necho 'not today' >&2\nexit 1\n")
        hook.chmod(0o755)
        assert "not today" in fails(synced, capsys)

    def test_ctrl_c_during_the_rebase(self, synced, monkeypatch):
        self.clash(synced, {"bank": "mine\n"}, {"bank.gpg": "ENC:t\n"})
        before = state(synced)

        def run(argv, *args, **kwargs):
            done = synced.run(argv, *args, **kwargs)
            if "rebase" in argv and "--abort" not in argv:
                raise KeyboardInterrupt
            return done

        monkeypatch.setattr(passclip, "_run", run)
        with pytest.raises(KeyboardInterrupt):
            passclip.cmd_sync()
        assert state(synced)[:3] == before[:3]

    @pytest.mark.parametrize("unrelated", [True, False])
    def test_printed_commands_with_awkward_names(self, new, capsys, unrelated):
        with _git_settings().open("a") as f:
            f.write("[merge]\nff = only\n")
        names = ("z*", ":odd", "-x", "it's [a]", "both")
        for name in (*names, "zebra", "it's a"):
            new.put(name, "x\n")
        save(new)
        if unrelated:
            new.other.clone()
            new.other.git("commit", "-q", "--allow-empty", "-m", "x")
            new.other.git("push", "-q", "origin", "HEAD")
            new.other.change({"both.gpg": "ENC:t\n", ".gpg-id": f"{FPR_USABLE}\n"})
        else:
            new.git("push", "-q", "-u", "origin", "main")
            new.other.clone()
            there = {f"{name}.gpg": None for name in names[:-1]} | {"both.gpg": "ENC:t\n"}
            self.clash(new, dict.fromkeys(names, "mine\n"), there)
        for command in re.findall(r"^ *(git .*)$", fails(new, capsys), re.M):
            if " add " not in command and "-X theirs" not in command:
                rc = new.git(*shlex.split(command)[1:])[2]
                assert rc == 0 or " merge " in command
        sync(capsys)
        assert same(new)
        assert new.get("zebra") == new.get("it's a") == b"x\n"
        assert (new.get("z*") is None) is not unrelated

    def test_folder_renamed_here_and_an_entry_added_there(self, synced, capsys):
        synced.other.change({"web/new.gpg": "ENC:n\n"})
        (synced.root / "web").rename(synced.root / "sites")
        save(synced)
        sync(capsys)
        assert same(synced)
        assert synced.get("web/new") == b"n\n" and synced.get("sites/a") == b"web/a\n"

    def test_renamed_differently_on_both_sides(self, synced, capsys):
        synced.other.change({"bank.gpg": None, "there.gpg": "ENC:bank\n"})
        synced.path("bank").rename(synced.path("here"))
        save(synced)
        sync(capsys)
        assert same(synced)
        assert synced.names() == ["here", "my mail/büro", "there", "web/a"]


class TestStoreStaysWhole:
    """What can go wrong between fetching and having the new files in place."""

    @pytest.fixture
    def behind(self, synced):
        synced.put("mine", "m\n")
        save(synced)
        synced.other.change({"a0.gpg": "ENC:t\n", "web/z.gpg": "ENC:t\n", "bank.gpg": "ENC:t\n"})
        return synced

    def test_folder_that_cannot_be_written(self, behind, capsys):
        (behind.root / "web").chmod(0o500)
        try:
            fails(behind, capsys)
        finally:
            (behind.root / "web").chmod(0o700)
        sync(capsys)
        assert same(behind) and behind.get("mine") == b"m\n"

    @pytest.mark.parametrize("lock", ["HEAD.lock", "refs/heads/main.lock", "index.lock"])
    def test_lock_left_by_another_git(self, behind, capsys, lock):
        path = behind.root / ".git" / lock
        path.touch()
        said = fails(behind, capsys)
        assert ("Another git is at work" in said) is (lock == "index.lock")
        path.unlink()
        sync(capsys)
        assert same(behind) and behind.get("mine") == b"m\n"

    @pytest.mark.parametrize("ignored", [True, False])
    def test_file_in_the_way(self, behind, capsys, ignored):
        behind.other.change({"secret.txt": "theirs"})
        (behind.root / "secret.txt").write_text("mine")
        if ignored:
            (behind.root / ".git/info").mkdir(exist_ok=True)
            (behind.root / ".git/info/exclude").write_text("secret.txt\n")
        assert "secret.txt" in fails(behind, capsys)

    @pytest.mark.parametrize("name", ["notes", "notes/x.gpg/y"])  # the file, and one in a folder
    def test_ignored_file_where_a_folder_arrives(self, behind, capsys, name):
        (behind.root / ".git/info").mkdir(exist_ok=True)
        (behind.root / ".git/info/exclude").write_text(f"/{name}\n")
        behind.other.change({"notes/x.gpg": "ENC:t\n"})
        (behind.root / name).parent.mkdir(parents=True, exist_ok=True)
        (behind.root / name).write_text("mine")
        assert f"in the way: {name}\n" in fails(behind, capsys)

    def test_folder_that_became_a_link(self, synced, capsys):
        (synced.other.root / "web").rename(synced.other.root / "x")
        (synced.other.root / "web").symlink_to("x")
        for args in (["add", "-A"], ["commit", "-qm", "x"], ["push", "-q"]):
            synced.other.git(*args)
        # It arrives, and then it is a question of the keys: a link may bring others.
        assert "web (new): added link to" in sync(capsys, 1)
        assert same(synced) and (synced.root / "web").is_symlink()

    def test_first_sync_names_the_keys_of_others(self, synced, capsys):
        (synced.root / ".gpg-id").write_text(f"{'1' * 40}\nevil@example.invalid\n")
        save(synced)
        passclip._state_path().unlink()
        assert "  .gpg-id: evil@example.invalid\n" in sync(capsys)
        assert "evil" not in sync(capsys)

    def test_file_that_is_no_longer_ignored(self, synced, capsys):
        synced.other.change({".gitignore": "*.tmp.gpg\n"})
        sync(capsys)
        synced.put("a.tmp", "mine\n")
        synced.other.change({".gitignore": None, "new.gpg": "ENC:n\n"})
        sync(capsys)
        assert synced.get("new") == b"n\n" and synced.get("a.tmp") == b"mine\n"

    def test_files_with_a_new_date(self, behind, capsys):
        os.utime(behind.path("bank"), (1, 1))
        sync(capsys)
        assert same(behind)

    @pytest.mark.parametrize("how", ["changed", "new", "same name", "committed"])
    def test_entry_saved_at_any_moment(self, synced, capsys, monkeypatch, how):
        """Another program saves an entry before the n-th call of git, for every n."""
        git, calls = passclip._git, []
        n = total = 0

        def interrupted(store, *args, **kwargs):
            calls.append(args)
            if len(calls) == n:
                synced.put(entry, f"mine {n}\n")
                if how in ("new", "committed"):
                    synced.git("add", f"{entry}.gpg")
                if how == "committed":
                    synced.git("commit", "-qm", "x")  # all that is staged, as `pass` does
            return git(store, *args, **kwargs)

        monkeypatch.setattr(passclip, "_git", interrupted)
        while n <= total:
            entry = {"changed": "bank", "same name": f"there{n}"}.get(how, f"late{n}")
            synced.put("web/a", f"{n}\n")
            save(synced)
            synced.other.change({"bank.gpg": f"ENC:{n}\n", f"there{n}.gpg": "ENC:t\n"})
            calls.clear()
            argv, sys.argv = sys.argv, ["passclip", "sync"]
            with contextlib.suppress(SystemExit):
                passclip.main()
            sys.argv = argv
            if n == 0:
                assert same(synced)
                # From here to the push it matters. The entry here is always sent.
                n = next(i for i, args in enumerate(calls) if "rebase" in args)
                total = next(i for i, args in enumerate(calls, 1) if "push" in args)
                continue
            if n <= len(calls):
                assert synced.get(entry) == f"mine {n}\n".encode(), calls[n - 1]
            calls[:] = [()] * 1000
            synced.git("reset", "-q", "--hard")
            synced.git("clean", "-qfd")
            synced.git("pull", "-q", "--rebase", "-X", "theirs")
            synced.git("push", "-q")
            n += 1

    @pytest.mark.parametrize("refused", [False, True])
    def test_a_commit_by_pass_does_not_undo_what_was_received(
        self, behind, capsys, monkeypatch, refused
    ):
        """`pass` commits all that is staged, after the files are updated but not the branch."""
        git, moves = passclip._git, []

        def interrupted(store, *args, **kwargs):
            if args[0] == "update-ref":
                moves.append(args)
                if len(moves) == 1 + refused:
                    behind.put("late", "late\n")
                    behind.git("add", "late.gpg")
                    behind.git("commit", "-qm", "x")
            return git(store, *args, **kwargs)

        monkeypatch.setattr(passclip, "_git", interrupted)
        if refused:
            behind.other.refuse()
        sync(capsys, int(refused))
        assert len(moves) == 1 + refused
        # The commit had to wait, and neither side holds a piece of the other.
        assert text(behind, "status", "--porcelain") == "?? late.gpg"
        (behind.other.bare / "hooks/pre-receive").unlink(missing_ok=True)
        save(behind)  # what 'passclip setup' does
        sync(capsys)
        assert same(behind)
        shown = {
            name: behind.other.git("show", f"main:{name}.gpg", at=behind.other.bare)
            for name in ("bank", "a0", "mine", "late")
        }
        assert shown == {"bank": "ENC:t", "a0": "ENC:t", "mine": "ENC:m", "late": "ENC:late"}

    @pytest.mark.parametrize("name", ["INT", "TERM"])
    def test_interrupted_while_files_are_written(self, behind, capsys, monkeypatch, name):
        import signal

        filters = (
            f'[ "$PWD" = "{behind.root}" ] && kill -{name} {os.getpid()}; cat'  # credactor:ignore
        )
        (behind.root / ".git/info").mkdir(exist_ok=True)
        (behind.root / ".git/info/attributes").write_text("*.gpg filter=slow\n")
        behind.git("config", "filter.slow.smudge", filters)
        behind.git("config", "filter.slow.clean", "cat")

        def stop(*args):
            raise KeyboardInterrupt

        # A shell starts background jobs with SIGINT ignored, so set both.
        number = getattr(signal, f"SIG{name}")
        before = signal.signal(number, stop)
        monkeypatch.setattr(sys, "argv", ["passclip", "sync"])
        try:
            with pytest.raises(SystemExit) as exc:
                passclip.main()
        finally:
            signal.signal(number, before)
        assert exc.value.code == 130
        assert text(behind, "status", "--porcelain") == ""
        assert behind.get("a0") == b"t\n" and behind.get("mine") == b"m\n"
        behind.git("config", "filter.slow.smudge", "cat")
        sync(capsys)
        assert same(behind)

    @pytest.mark.parametrize("name", ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"])
    def test_git_is_not_sent_to_another_folder(self, monkeypatch, name):
        monkeypatch.setenv(name, "/elsewhere")
        assert name not in passclip._child_env()

    def test_no_folder_for_temporary_files(self, behind, capsys, monkeypatch):
        import tempfile

        def none(*args, **kwargs):
            raise FileNotFoundError(2, "No usable temporary directory found")

        monkeypatch.setattr(tempfile, "TemporaryDirectory", none)
        assert "temporary" in fails(behind, capsys)

    def test_leaves_no_worktree_behind(self, behind, capsys):
        sync(capsys)
        behind.put("bank", "mine\n")
        behind.other.change({"bank.gpg": "ENC:t2\n"})
        save(behind)
        fails(behind, capsys)
        assert len(text(behind, "worktree", "list").splitlines()) == 1

    def hook(self, store, name, script):
        path = store.root / ".git/hooks" / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(f"#!/bin/sh\ncd '{store.root}'\nunset GIT_DIR GIT_INDEX_FILE\n{script}\n")
        path.chmod(0o755)

    @pytest.mark.parametrize("receiving", [True, False])
    def test_entry_saved_during_a_push_that_fails(self, synced, capsys, receiving):
        synced.put("mine", "m\n")
        save(synced)
        if receiving:
            synced.other.change({"theirs.gpg": "ENC:t\n"})
        self.hook(
            synced, "pre-push", "echo x > late.gpg; git add late.gpg; git commit -qm x; exit 1"
        )
        said = sync(capsys, 1)
        assert synced.path("late").exists() and synced.get("mine") == b"m\n"
        assert text(synced, "ls-files", "late.gpg") and "Done" not in said
        assert ("as it was" in said) is not receiving

    def test_entry_saved_while_receiving(self, behind, capsys):
        self.hook(behind, "pre-rebase", "echo x > late.gpg; git add late.gpg; git commit -qm x")
        assert "meanwhile" in sync(capsys, 1)
        assert behind.path("late").exists() and behind.get("a0") is None

    def test_branch_that_cannot_be_moved(self, behind, capsys):
        (behind.other.root / "link").symlink_to("web")
        behind.other.change({"new.gpg": "ENC:t\n"})
        script = 'grep -q refs/heads/main && [ "$1" = prepared ] && exit 1'
        self.hook(behind, "reference-transaction", f"{script}\nexit 0")
        fails(behind, capsys)
        assert not (behind.root / "link").is_symlink()
        assert not (behind.root / ".git/index.lock").exists()

    def test_names_files_that_changed_meanwhile(self, behind, capsys):
        self.hook(behind, "pre-rebase", "echo mine > bank.gpg")
        assert "not as they were: bank.gpg" in sync(capsys, 1)
        assert behind.path("bank").read_text() == "mine\n" and behind.get("a0") is None

    def test_says_so_if_the_push_fails_and_the_store_cannot_go_back(self, behind, capsys):
        self.hook(behind, "pre-push", "touch .git/index.lock; exit 1")
        said = sync(capsys, 1)
        (behind.root / ".git/index.lock").unlink()
        assert "as it was before" not in said and "stay" in said


class TestRecipients:
    @pytest.mark.parametrize("file", [".gpg-id", "web/.gpg-id"])
    @pytest.mark.parametrize("sending", [True, False])
    def test_changed_on_the_other_side(self, synced, capsys, file, sending):
        if sending:
            synced.put("mine", "m\n")
            save(synced)
        synced.other.change({file: f"{FPR_USABLE}\nSOMEONE\n", "theirs.gpg": "ENC:t\n"})
        remote = synced.other.head()
        said = sync(capsys, 1)
        assert "Received: 1 entry." in said and "Done" not in said
        assert f"{file}" in said and "SOMEONE" in said and "passclip setup" in said
        assert synced.other.head() == remote
        assert synced.get("theirs") == b"t\n"
        assert text(synced, "status", "--porcelain") == ""
        # Once accepted, the next sync sends what is left.
        passclip._remember(synced.root, "recipients", passclip._recipients(synced.root))
        assert ("Sent: 1 entry." in sync(capsys)) is sending
        assert same(synced)

    def test_a_first_sync_does_not_accept_what_it_receives(self, synced, capsys):
        passclip._state_path().unlink()
        synced.other.change({".gpg-id": "SOMEONE\n"})
        assert "SOMEONE" in sync(capsys, 1)
        assert "SOMEONE" not in passclip._state_path().read_text()

    def test_a_store_without_keys_does_not_accept_what_it_receives(self, synced, capsys):
        synced.other.change({".gpg-id": None})
        synced.git("pull", "-q", "--rebase")
        passclip._state_path().unlink()
        synced.other.change({".gpg-id": "SOMEONE\n"})
        assert "SOMEONE" in sync(capsys, 1)

    def test_changed_here_is_not_sent(self, synced, capsys):
        (synced.root / ".gpg-id").write_text("SOMEONE\n")
        save(synced)
        assert "passclip setup" in fails(synced, capsys)


def test_entry_names_and_git_words_are_cleaned(new, capsys):
    poison = "\x1b]0;PWN\x07\x1b[31mred\x9b2J\u202e"
    new.put(poison, "x\n")
    said = fails(new, capsys)
    save(new)
    new.git("remote", "set-url", "origin", f"/nowhere{poison}")
    said += sync(capsys, 1)
    assert said.count("red") >= 2
    assert not {"\x1b", "\x07", "\x9b", "\u202e"} & set(said)


def test_repository_git_cannot_read_is_not_taken_for_clean(synced, capsys):
    (synced.root / ".git/index").write_bytes(b"damaged")
    said = sync(capsys, 1)
    assert "index" in said and "Done" not in said


def test_no_store(synced, capsys, monkeypatch):
    for config in (passclip.DEFAULT_CONFIG, passclip.CONFIG):
        monkeypatch.setitem(config, "pass_dir", str(synced.root / "missing"))
    assert "There is no password store at" in sync(capsys, 1)


def test_git_not_installed(new, capsys, monkeypatch):
    monkeypatch.setattr(passclip, "_run", lambda *_a, **_k: (b"", "Command not found: 'git'", 127))
    assert "Command not found" in sync(capsys, 1)
    assert Path(new.root, ".git").exists()


class TestHiddenRepository:
    """A folder with HEAD, objects and refs is a repository for git, with a config that runs."""

    @pytest.mark.parametrize("file", ["HEAD", "web/HEAD", "a/b/Head"])
    def test_nothing_of_it_arrives(self, synced, capsys, file):
        synced.other.change({file: "ref: refs/heads/main\n", "new.gpg": "ENC:n\n"})
        said = fails(synced, capsys)
        assert file in said and "'origin'" in said
        assert not synced.path("new").exists()

    def test_entries_and_folders_may_have_that_name(self, synced, capsys):
        synced.other.change({"HEAD.gpg": "ENC:a\n", "head/x.gpg": "ENC:b\n"})
        assert "Received: 2 entries." in sync(capsys)
        passclip._check_recipients()

    @pytest.mark.parametrize("folder", [True, False])
    def test_one_that_is_there_stops_every_change(self, synced, capsys, folder):
        """Git also takes a link that names a branch, even if that is a folder here."""
        if folder:
            (synced.root / "web/refs/heads/main").mkdir(parents=True)
        (synced.root / "web" / "HEAD").symlink_to("refs/heads/main")
        for command in (passclip._check_recipients, lambda: passclip.cmd_rm(["web/a"], True)):
            with pytest.raises(SystemExit):
                command()
            assert "web/HEAD" in capsys.readouterr().err
        assert synced.path("web/a").exists()

    def test_git_does_not_accept_one_either(self, tmp_path, monkeypatch):
        """In case the files get there while the program runs."""
        for name in ("objects", "refs"):
            (tmp_path / name).mkdir()
        (tmp_path / "HEAD").write_text("ref: refs/heads/main\n")
        config = "[core]\nrepositoryformatversion = 0\nbare = false\nworktree = .\n"
        (tmp_path / "config").write_text(config)
        ask_git = ["git", "-C", str(tmp_path), "rev-parse", "--is-inside-work-tree"]
        assert subprocess.run(ask_git, capture_output=True).stdout == b"true\n"
        monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
        monkeypatch.setenv("GIT_CONFIG_KEY_0", "user.name")
        monkeypatch.setenv("GIT_CONFIG_VALUE_0", "Ann")
        done = subprocess.run(ask_git, env=passclip._child_env(), capture_output=True)
        assert done.returncode != 0 and b"true" not in done.stdout
        show = ["git", "config", "--get", "user.name"]
        assert subprocess.check_output(show, env=passclip._child_env()) == b"Ann\n"

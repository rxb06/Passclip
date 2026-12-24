"""The completion scripts. Entry names arrive through git sync, so they are data."""

import argparse
import json
import os
import pty
import re
import select
import signal
import sys
import time
from pathlib import Path

import pytest

import passclip

REPO = Path(__file__).parent.parent
SCRIPTS = {shell: REPO / f"completions/passclip.{shell}" for shell in ("bash", "zsh", "fish")}

HARMFUL = [
    "x$(touch${IFS}PWNED)",
    "x`touch PWNED`",
    "x;touch PWNED",
    "x&touch PWNED",
    "x|touch PWNED",
    "x>PWNED",
    "x<(touch PWNED)",
    "x$HOME",
    "x${PATH}",
    "x{a,b}",
    "x!!",
    "x!x",
    "x\\n",
    "x\\",
    "x'",
    'x"',
    "x!",
    "x'y",
    'x"y',
    "x'$(touch PWNED)'",
    "x y",
    "x  two  spaces ",
    "x*",
    "x?",
    "x[a-z]",
    "x#y",
    "x~",
    "x=y",
    "x:y",
    "x:y z:$(touch PWNED)",
    "x@y",
    "x/ü/ß 日本",
    "~x",
    "#x",
    "*",
]


class Shell:
    """An interactive bash with the script loaded. `passclip` records its arguments."""

    def __init__(self, store, folder):
        self.args = folder.parent / "args"
        self.folder = folder
        self.typed = ""
        tools = folder.parent / "tools"
        tools.mkdir()
        launcher = tools / "passclip"
        launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{REPO}/passclip.py" "$@"\n')
        launcher.chmod(0o755)
        env = os.environ | {"PASSWORD_STORE_DIR": str(store), "INPUTRC": "/dev/null"}
        env |= {"PATH": f"{tools}:{os.environ['PATH']}", "TERM": "dumb", "PS1": "", "LC_ALL": ""}
        env |= {"LANG": "C.UTF-8", "HISTFILE": ""}
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(folder)
            os.execvpe("bash", ["bash", "--norc", "--noprofile", "-i"], env)
        self.run("bind 'set bell-style none'; bind 'set enable-bracketed-paste off'")
        self.run("bind 'set page-completions off'; bind 'set completion-query-items 0'")
        self.run("stty -echo cols 1000; PS1=; PS2=")
        self.run(f"source '{SCRIPTS['bash']}'")
        self.run(f"passclip() {{ printf '%s\\0' \"$@\" > '{self.args}'; }}")

    def read_until(self, mark):
        text, end = b"", time.monotonic() + 5
        while mark not in text:
            if not select.select([self.fd], [], [], max(0, end - time.monotonic()))[0]:
                pytest.fail(f"no prompt after {self.typed!r}: {text!r}")
            text += os.read(self.fd, 65536)
        return text.decode("utf-8", "replace")

    def run(self, line):
        os.write(self.fd, f"{line}\necho '<do'ne'>'\n".encode())
        return self.read_until(b"<done>")

    def press_tab(self, typed):
        """Type a line, press Tab and Enter. Returns the arguments passclip got."""
        self.args.unlink(missing_ok=True)
        # The key after Tab is read once the completion is there.
        self.typed = typed
        os.write(self.fd, f"{typed}\t\n".encode())
        self.run("")
        return self.args.read_text().split("\0")[:-1] if self.args.exists() else None

    def offers(self, typed):
        """What is listed for a line. The script is called as bash calls it."""
        self.run(f"COMP_LINE={quoted(typed)}; COMP_POINT=${{#COMP_LINE}}")
        self.run("COMPREPLY=(); _passclip passclip \"${COMP_LINE##*[ ]}\" ''")
        listed = self.folder.parent / "listed"
        self.run(f"printf '%s\\n' \"${{COMPREPLY[@]}}\" > '{listed}'")
        return set(listed.read_text().split("\n")) - {""}

    def close(self):
        os.close(self.fd)
        os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)


def quoted(text):
    return "'" + text.replace("'", "'\\''") + "'"


@pytest.fixture
def shell(tmp_path, isolated_environment):
    """Makes shells for a store with the given entries, in a folder with files of its own."""
    opened = []

    def start(names):
        store = isolated_environment / ".password-store"
        for name in names:
            path = store / f"{name}.gpg"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"")
        folder = tmp_path / "here"
        folder.mkdir()
        for name in ("x-local-file", "local"):
            (folder / name).write_text("")
        opened.append(Shell(store, folder))
        return opened[-1]

    yield start
    for each in opened:
        each.close()


def typed(text, style=""):
    """How a person would type `text`, with the quote still open if there is one."""
    if style == "'":
        return "'" + text.replace("'", "'\\''")
    if style == '"':
        return '"' + re.sub(r'(["\\$`])', r"\\\1", text).replace("!", '"\\!"')
    return re.sub(r"([^\w/:=@.,%+-])", r"\\\1", text)


class TestNames:
    """What is on the line after Tab must be one word that means exactly the entry."""

    @pytest.fixture(autouse=True)
    def nothing_ran(self, tmp_path):
        yield
        assert sorted(p.name for p in (tmp_path / "here").iterdir()) == ["local", "x-local-file"]

    @pytest.mark.parametrize("style", ["", "'", '"'])
    def test_gives_back_the_exact_name(self, shell, style):
        # A folder for each, so that every name is the only one with its beginning.
        names = [f"n{i}/{name}" for i, name in enumerate(HARMFUL)]
        bash = shell(names)
        got = {}
        for name in names:
            start = name.index("/") + 1
            # its first letter, half of it, and all of it
            for end in {start + 1, (start + len(name)) // 2, len(name)}:
                line = f"passclip cat {typed(name[:end], style)}"
                if (args := bash.press_tab(line)) != ["cat", name]:
                    got[line] = args
        assert got == {}

    @pytest.mark.parametrize("style", ["", "'", '"'])
    def test_first_letter_with_a_meaning(self, shell, style):
        names = ["~root", "#note", "*star", "!bang", "=equal", ":colon", "'quote", '"double']
        bash = shell(names)
        assert [bash.press_tab(f"passclip cat {typed(n[:1], style)}") for n in names] == [
            ["cat", n] for n in names
        ]

    @pytest.mark.parametrize("name", ["'quote", '"double', "!bang"])
    def test_only_a_quote_is_typed(self, shell, name):
        bash = shell([name])
        for style in ("'", '"'):
            assert bash.press_tab(f"passclip cat {style}") == ["cat", name]

    def test_a_quote_in_the_middle(self, shell):
        bash = shell(["web/my bank", "web/a:b c"])
        for line in ('web/"my', "'web'/my", 'we"b/my ', "web/my\\ b"):
            assert bash.press_tab(f"passclip cat {line}") == ["cat", "web/my bank"]
        for line in ("web/a:", "web/a:b\\ ", '"web/a:b'):
            assert bash.press_tab(f"passclip cat {line}") == ["cat", "web/a:b c"]

    def test_all_names_at_once(self, shell):
        bash = shell(HARMFUL)
        # The common beginning stays, and no name is expanded.
        assert bash.press_tab("passclip cat x") == ["cat", "x"]
        assert len(bash.offers("passclip cat x")) == sum(n[0] == "x" for n in HARMFUL)

    def test_several_names_are_completed_as_far_as_they_agree(self, shell):
        bash = shell(["my bank/one", "my bank/two"])
        assert bash.press_tab("passclip cat m") == ["cat", "my bank/"]
        assert bash.press_tab("passclip cat my\\ bank/t") == ["cat", "my bank/two"]

    @pytest.mark.parametrize("setting", ["IFS=/:", "set -u", "shopt -s extglob nullglob"])
    def test_settings_of_the_user(self, shell, setting):
        bash = shell(["web/my bank"])
        bash.run(setting)
        assert bash.press_tab("passclip cat w") == ["cat", "web/my bank"]
        assert bash.offers("passclip restore --") >= {"--check", "--replace"}

    def test_a_wide_space_is_part_of_the_name(self, shell):
        bash = shell(["web/a\u3000b", "web/a\u2003c", "bank"])
        for name in ("web/a\u3000b", "web/a\u2003c"):
            assert bash.press_tab(f"passclip rm {name}") == ["rm", name]

    def test_case_matters(self, shell):
        bash = shell(["A:Bank"])
        bash.run("shopt -s nocasematch")
        assert bash.press_tab("passclip cat a:b") == ["cat", "a:b"]
        assert bash.press_tab("passclip cat A:B") == ["cat", "A:Bank"]

    def test_cursor_in_the_middle_of_the_line(self, shell):
        bash = shell(["web/my bank"])
        left = "\x1b[D" * len(" --clip")
        assert bash.press_tab(f"passclip cat w --clip{left}") == ["cat", "web/my bank", "--clip"]

    def test_no_match_offers_no_file(self, shell):
        bash = shell(["web/github"])
        for command in ("cat", "rm", "otp", "run", "passwd", "edit"):
            assert bash.press_tab(f"passclip {command} loc") == [command, "loc"]
        assert bash.press_tab("passclip cat *") == ["cat", "local", "x-local-file"]

    @pytest.mark.parametrize("name", [">.planted", "web/github>planted", "zed", "<zed"])
    def test_entry_is_never_the_file_of_a_redirection(self, shell, name):
        bash = shell(["web/github", name])
        assert bash.press_tab("passclip cat web/github >") is None
        for line in ("cat zed>", "cat zed > ", "cat zed 2>z", "cat zed &>'z", "cat < "):
            assert bash.offers(f"passclip {line}") == set(), line

    def test_words_around_a_redirection(self, shell):
        bash = shell(["web/github", "zed"])
        for line in ("2>/dev/null cat w", "cat 2> /dev/null w", "cat --clip </dev/null w"):
            assert bash.offers(f"passclip {line}") == {"web/github"}, line
        # The file name is completed, and what is read from it does not matter.
        assert bash.press_tab("passclip cat zed < loc") == ["cat", "zed"]

    def test_names_that_cannot_be_shown_are_left_out(self, shell):
        bash = shell(["web/a\x1b[31mred", "web/a\nb"])
        assert bash.press_tab("passclip cat web/") == ["cat", "web/"]


class TestStore:
    def test_configured_store_is_used(self, shell, tmp_path, isolated_environment):
        other = tmp_path / "other"
        other.mkdir()
        (other / "elsewhere.gpg").write_bytes(b"")
        config = isolated_environment / ".config/passclip/config.json"
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps({"pass_dir": str(other)}))
        assert shell(["web/github"]).offers("passclip cat ") == {"elsewhere"}

    def test_links_and_hidden_names_are_left_out(self, shell, isolated_environment):
        bash = shell(["web/github", ".hidden/x"])
        (isolated_environment / ".password-store/link.gpg").symlink_to("web/github.gpg")
        assert bash.offers("passclip cat ") == {"web/github"}

    def test_no_store(self, shell):
        bash = shell([])
        assert bash.press_tab("passclip cat w") == ["cat", "w"]


class TestWords:
    def test_what_is_offered_where(self, shell):
        bash = shell(["web/github", "bank"])
        entries = {"web/github", "bank"}
        assert bash.offers("passclip cat --field ") >= {"password", "username"}
        assert bash.offers("passclip cat --field url ") == entries
        assert bash.offers("passclip otp --add w") == {"web/github"}
        assert bash.offers("passclip passwd --length ") == set()
        assert bash.offers("passclip run ") == entries
        assert bash.offers("passclip run bank -- ") == set()
        assert bash.offers("passclip import x.csv --") == {"--dry-run", "--force"}
        assert bash.offers("passclip export --") == {"--yes"}
        assert bash.offers("passclip cat -f u") == {"username", "url"}
        assert bash.offers("passclip rm -f w") == {"web/github"}
        assert bash.offers("passclip rm -r w") == {"web/github"}
        assert bash.offers("passclip mv w") == {"web/github"}
        assert bash.offers("passclip mv web/github b") == {"bank"}
        assert bash.offers("passclip cp -r w") == {"web/github"}
        assert bash.offers("passclip cp web/github b") == {"bank"}
        assert bash.offers("passclip config ") == set(passclip.DEFAULT_CONFIG)
        assert bash.offers("passclip config pass_dir ") == set()
        assert bash.offers("passclip help ") == set(parser_commands())
        assert bash.offers("passclip help mv ") == set()

    @pytest.mark.parametrize("command", ["restore", "import", "backup", "run bank --"])
    def test_file_names_where_a_file_is_meant(self, shell, command):
        bash = shell(["bank"])
        (bash.folder / "my file $(touch PWNED)").write_text("")
        got = bash.press_tab(f"passclip {command} my")
        assert got == [*command.split(), "my file $(touch PWNED)"]
        assert not (bash.folder / "PWNED").exists()


def parser_commands():
    """Command -> its long options, from the parser."""
    parser, _ = passclip.build_parser()
    [sub] = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    return {
        name: {o for a in p._actions for o in a.option_strings if o[:2] == "--"} - {"--help"}
        for name, p in sub.choices.items()
    }


def bash_commands(shell):
    bash = shell([])
    commands = bash.offers("passclip ")
    return {name: bash.offers(f"passclip {name} -") for name in commands}


def zsh_commands():
    text = SCRIPTS["zsh"].read_text()
    names = re.findall(r"^ +'([a-z-]+):", text, re.M)
    found = {name: set() for name in names}
    for heads, body in re.findall(r"^ +([a-z][a-z| ]*)\)(.*?);;", text, re.M | re.S):
        for name in heads.replace(" ", "").split("|"):
            found[name] = set(re.findall(r"(--[a-z-]+)", body))
    return found


def fish_commands():
    text = SCRIPTS["fish"].read_text()
    found = {
        name: set() for name in re.findall(r"^complete .*use_subcommand' -a (\S+)", text, re.M)
    }
    for names, option in re.findall(
        r"^complete .*seen_subcommand_from ([^']+)' -l (\S+)", text, re.M
    ):
        for name in names.split():
            found[name].add(f"--{option}")
    return found


class TestSameAsTheParser:
    def test_bash(self, shell):
        assert bash_commands(shell) == parser_commands()

    @pytest.mark.parametrize("read", [zsh_commands, fish_commands])
    def test_zsh_and_fish(self, read):
        assert read() == parser_commands()

    def test_zsh_and_fish_take_names_as_data(self):
        zsh, fish = SCRIPTS["zsh"].read_text(), SCRIPTS["fish"].read_text()
        assert "eval" not in zsh + fish
        assert 'entries=(${(f)"$(command passclip ls 2>/dev/null </dev/null)"})' in zsh
        assert re.findall("compadd .*", zsh) == ['compadd "$@" -a entries']
        assert "-a '(__passclip_entries)'" in fish
        assert "(__passclip_entries)" not in fish.replace("-a '(__passclip_entries)'", "")

    @pytest.mark.parametrize("name", SCRIPTS)
    def test_settings(self, name):
        assert " ".join(passclip.DEFAULT_CONFIG) in SCRIPTS[name].read_text()

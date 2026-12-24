#!/usr/bin/env python3
# ruff: noqa: E501
"""Check docs/manual.md against the real program. Needs the lab (see bootstrap.sh).

manual.py            check everything
manual.py <text>     only examples and statements that contain the text

- Every ```console example is typed into a terminal, and must print what the manual shows.
  A line of dots stands for any lines. Times, codes and key IDs may differ.
- Every ```bash snippet and every sentence must have a check in manual-checks.txt, or be
  listed there as something that cannot be checked.
"""

import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LAB = Path(__file__).resolve().parent
CHECKS = LAB / "manual-checks.txt"
MANUAL = LAB.parent.parent / "docs" / "manual.md"
PRELUDE = r"""
mkdir -p /home/alice; tar -C /home/alice -xf -; exec </dev/null; export HOME=/home/alice; cd ~
clip() { cat ~/clipboard 2>/dev/null; }
why() { echo "why: $*"; sed 's/^/  | /' ~/o ~/e 2>/dev/null | head -30; exit 1; }
r() { want=$1; shift; "$@" >~/o 2>~/e </dev/null; got=$?; [ $got = "$want" ] || why "exit $got: $*"; }
h() { for t; do cat ~/o ~/e | grep -qF -- "$t" || why "not shown: $t"; done; }
n() { for t; do cat ~/o ~/e | grep -qF -- "$t" && why "shown: $t"; done; true; }
K() { want=$1 c=$2; shift 2; : >~/e; python "$LAB/keys.py" bash -c "$c" -- "$@" >~/o; got=$?
      [ $got = "$want" ] || why "exit $got: $c"; }
is() { [ "$1" = "$2" ] || why "[$1] is not [$2]"; }
F() { pass show "$1" 2>/dev/null; }
raw() { printf "$2" | passclip add --raw --force "$1" 2>/dev/null; }
new() { KEYS_QUIET=2 K 0 'passclip setup' 'Alice\r' 'alice@example.com\r' '\r' '\r'; }
pcb() { echo 'correct horse' >pp; passclip backup --with-key --passphrase-fd 3 store.pcb 3<pp 2>/dev/null; }
csv() { printf 'name,folder,username,password,url,notes,totp,favourite\n%s\n%s\n%s\n' \
  'Git Lab,Work,bob,pw2,,,,1' 'Git Lab,Work,carol,pw3,,,,' 'A note,,,,,only text,,' >export.csv; }
remote() { git init -q --bare r.git; pass git remote add origin ~/r.git; passclip sync 2>/dev/null; }
other() { remote; git clone -q r.git other; }   # a second machine, which can do this:
O() { git -C ~/other "$@"; }
push() { O add -A; O commit -qm "${1:-change}"; O push -q; }
theirs() { rm -f other/$1.gpg; printf "$2\n" | gpg -q -e -r alice@example.com -o other/$1.gpg; push; }
evil() { gpg --batch -q --passphrase '' --quick-gen-key 'Eve <eve@example.invalid>' future-default default never
         echo eve@example.invalid >>"other/$1.gpg-id"; push evil; }
both() { other; theirs web/gmail theirs; raw web/gmail 'ours\n'; }
"""
EMPTY = r"""
mkdir -m 700 .gnupg; echo "pinentry-program $LAB/bin/pinentry-lab" > .gnupg/gpg-agent.conf
git config --global user.name Alice; git config --global user.email alice@example.com
git config --global init.defaultBranch main
"""
BASE = (
    EMPTY
    + r"""
gpg --batch -q --passphrase '' --quick-gen-key 'Alice <alice@example.com>' future-default default never
pass init $(gpg -k --with-colons | awk -F: '/^fpr/{print $10; exit}') >/dev/null
pass git init >/dev/null 2>&1
put() { pass insert -m "$1" >/dev/null; }
printf 'Xk9#mQ2$vL7!pR4@wN8z\nusername: alice\nurl: https://github.com\notp: JBSWY3DPEHPK3PXP\n' | put web/github
printf 'Password1!\nusername: alice@example.com\n' | put web/gmail
printf 'Password1!\nusername: bob\n' | put web/helpdesk
printf 'hunter2\n' | put old/forum
K 0 'passclip setup' '\r' '\r'
"""
)
# What to type into the examples, in the order of the manual. Keys go by the number of the
# command, `setup` runs before the first one.
EXAMPLES: list[tuple[str, dict]] = [
    (
        "passclip setup",
        {
            "home": "empty",
            "setup": "export KEYS_QUIET=2",
            "keys": {0: ["Alice\\r", "alice@example.com\\r", "\\r", "\\r"]},
        },
    ),
    ("passclip setup --check", {"home": "empty", "setup": "new"}),
    ("passclip git", {"keys": {0: ["\\r"]}}),
    ("passclip git -s", {"keys": {0: ["r", "\\r"]}}),
    ("passclip web", {"keys": {0: ["help\\r", "\\r"]}}),
    ("passclip ls", {}),
    ("passclip cat web/github", {}),
    ("passclip add shop/books", {"keys": {0: ["alice\\r", "\\r", "\\r", "\\r"]}}),
    ("printf 's3cret-from-ci\\nusername: bot\\n' | passclip add --raw ci/deploy", {}),
    ("passclip edit gmail", {"keys": {0: ["u", "alice@example.org\\r"]}}),
    ("passclip passwd helpdesk", {"keys": {0: ["\\r"]}}),
    ("passclip passwd -g helpdesk", {"keys": {0: ["y\\r"]}}),
    ("passclip mv web/github dev/github", {}),
    ("passclip cp web/github web/github-work", {}),
    ("passclip rm gmail", {"keys": {0: ["y\\r"], 1: ["y\\r"]}}),
    ("passclip rm -f web/helpdesk", {"keys": {1: ["y\\r"]}}),
    ("passclip otp github", {}),
    ("passclip otp --add helpdesk", {"keys": {0: ["JBSWY3DPEHPK3PXP\\r"]}}),
    (
        "passclip backup",
        {"setup": "mkdir backups", "keys": {0: ["~/backups\\r", "y\\r", "\\r", "@group"]}},
    ),
    (
        "passclip restore --check store.pcb",
        {"setup": "export KEYS_QUIET=2; pcb", "keys": {0: ["correct horse\\r"]}},
    ),
    (
        "passclip restore --replace store.pcb",
        {"setup": "export KEYS_QUIET=2; pcb", "keys": {0: ["correct horse\\r", "y\\r"]}},
    ),
    ("passclip sync", {"setup": "remote; raw a/b 'x\\n'"}),
    ("passclip sync", {"setup": "both"}),
    ("passclip sync", {"setup": "other\nevil ''"}),
    ("passclip health", {}),
    ("passclip import export.csv --dry-run", {"setup": "csv"}),
    ("passclip export > all.csv", {"keys": {0: ["y\\r"]}}),
    ("passclip config", {}),
    ("passclip run web/github -- sh -c 'echo \"user is $PASS_USERNAME\"'", {}),
    ("passclip help", {}),
    ("passclip get web/github", {}),
]
VARIES = [
    (r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", "TIME"),
    (r"\d{8}-\d{6}", "STAMP"),
    (r"\b[0-9A-F]{40}\b", "KEY"),
    (r"OTP \d{3} \d{3} \(valid for \d+s\) copied, clears in \d+s", "CODE"),
    (r"(?:[a-z0-9]{4}-){5}[a-z0-9]{4}", "PASSPHRASE"),
    (r"(Type the last group: )[a-z0-9]{4}", r"\1GROUP"),
]


def lab(script: str, home: bytes = b"") -> tuple[int, str]:
    command = [str(LAB / "lab.sh"), "--no-store", "--", "bash", "-c", PRELUDE + script]
    try:
        done = subprocess.run(command, input=home, capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        return 124, "still running after a minute"
    return done.returncode, (done.stdout + done.stderr).decode(errors="replace")


def build(script: str) -> bytes:
    """The home folder that `script` leaves behind, as a tar file."""
    command = [str(LAB / "lab.sh"), "--no-store", "--", "bash", "-c"]
    start = PRELUDE.replace("tar -C /home/alice -xf -;", "")
    end = "\ngpgconf --kill all; rm -f ~/o ~/e ~/clipboard; tar -C ~ -cf - . 2>/dev/null"
    done = subprocess.run([*command, start + script + end], capture_output=True, timeout=60)
    if done.returncode:
        sys.exit(f"The test store could not be made:\n{done.stderr.decode()}")
    return done.stdout


def tidy(text: str) -> list[str]:
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text).replace("\r", "")
    for pattern, name in VARIES:
        text = re.sub(pattern, name, text)
    return [line.rstrip() for line in text.strip("\n").split("\n")]


def same(shown: list[str], printed: list[str]) -> bool:
    if "..." not in shown:
        return shown == printed
    at = shown.index("...")
    rest = shown[at + 1 :]
    return printed[:at] == shown[:at] and printed[len(printed) - len(rest) :] == rest


def example(block: str, spec: dict, homes: dict[str, bytes]) -> str:
    steps = [part.partition("\n") for part in re.split(r"^\$ ", block, flags=re.M)[1:]]
    script = spec.get("setup", "")
    for i, (command, _, _) in enumerate(steps):
        keys = " ".join(f"'{key}'" for key in spec.get("keys", {}).get(i, []))
        quoted = command.replace("'", "'\\''")
        script += f"\n{spec.get('before', {}).get(i, '')}\necho '@@@'"
        script += f"\npython $LAB/keys.py bash -c '{quoted}' -- {keys}"
    _, printed = lab(f"{{ {script}\n}} 2>&1", homes[spec.get("home", "base")])
    parts = re.split(r"^@@@\r?\n", printed, flags=re.M)[1:]
    if len(parts) != len(steps):
        return f"the setup failed:\n{printed}"
    for (command, _, shown), got in zip(steps, parts, strict=True):
        if not same(tidy(shown), tidy(got)):
            return f"$ {command}\n--- manual\n{shown}\n--- program\n" + "\n".join(tidy(got))
    return ""


def statements(text: str) -> list[str]:
    """The sentences, list items and table rows outside of code blocks."""
    text = re.sub(r"^```.*?^```$", "", text, flags=re.M | re.S)
    found = []
    for line in text.split("\n"):
        if not line.strip() or re.match(
            r"#|\|--|- \[|\| (Option|Exit code|Path|Variable) \|", line
        ):
            continue
        line = re.sub(r"^(- |\d+\. )", "", line)
        found += [line] if line.startswith("|") else re.split(r"(?<=[.:?])\s+(?=[A-Z`])", line)
    return found


def read_checks() -> tuple[list[tuple[str, str, str]], list[str]]:
    """(statement, home, script) for each check, and the statements that have none."""
    checks, unchecked = [], []
    for line in CHECKS.read_text(encoding="utf-8").splitlines():
        if line.startswith((">", "- ")):
            mark, _, statement = line.partition(" ")
            if mark == "-":
                unchecked.append(statement)
            else:
                checks.append([statement, mark[1:] or "base", ""])
        elif checks and not unchecked and not line.startswith("#"):
            checks[-1][2] += line + "\n"
    return [tuple(check) for check in checks], unchecked


def main() -> int:
    checks, unchecked = read_checks()
    text = MANUAL.read_text(encoding="utf-8")
    only = " ".join(sys.argv[1:])
    blocks = re.findall(r"^```console\n(.*?)^```$", text, flags=re.M | re.S)
    snippets = re.findall(r"^```bash\n(.*?)^```$", text, flags=re.M | re.S)
    bad = []
    if [b.splitlines()[0][2:] for b in blocks] != [command for command, _ in EXAMPLES]:
        bad.append("the examples of the manual are not the ones in EXAMPLES")
    readme = (MANUAL.parent.parent / "README.md").read_text(encoding="utf-8")
    for block in re.findall(r"^```console\n(.*?)^```$", readme, flags=re.M | re.S):
        if block not in blocks:
            bad.append(f"an example of the README is not in the manual:\n{block}")
    quotes = [statement for statement, _, _ in checks] + unchecked
    bad += [f"not in the manual any more: {q}" for q in quotes if q not in text]
    for part in statements(text) + [line for s in snippets for line in s.splitlines()]:
        if not any(quote in part or part in quote for quote in quotes):
            bad.append(f"no check for: {part}")

    homes = {"base": build(BASE), "empty": build(EMPTY)}
    jobs = [
        (f"example: {block.splitlines()[0]}", example, (block, spec, homes))
        for block, (_, spec) in zip(blocks, EXAMPLES, strict=False)
    ]
    jobs += [(statement, lab, (script, homes[home])) for statement, home, script in checks]
    jobs = [job for job in jobs if only in job[0]]
    with ThreadPoolExecutor(6) as pool:
        for (name, _, _), result in zip(jobs, pool.map(lambda j: j[1](*j[2]), jobs), strict=True):
            why = result if isinstance(result, str) else result[1] if result[0] else ""
            if why:
                bad.append(f"{name}\n{why}")
    print("\n\n".join(f"FAIL {b}" for b in bad), end="\n\n" if bad else "")
    print(
        f"{len(jobs)} checks, {len(unchecked)} statements that cannot be checked, {len(bad)} failed"
    )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

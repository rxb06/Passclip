"""Run a command in a pseudo-terminal and type keys into it, as a person would.

keys.py <command...> -- [key ...]     \\r is Enter, \\x03 is Ctrl-C, @group is
                                      the last group of a generated passphrase
Prints what the terminal showed and exits with the command's status, or 124 if
it is still running ten seconds after the last key. KEYS_QUIET is how long, in
seconds, the terminal must be silent before the next key.
"""

import os
import pty
import re
import select
import signal
import sys
import time

quiet = float(os.environ.get("KEYS_QUIET", "0.4"))
split = len(sys.argv) - 1 - sys.argv[::-1].index("--")
command, keys = sys.argv[1:split], sys.argv[split + 1 :]
seen = b""
pid, fd = pty.fork()
if pid == 0:
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    os.execvp(command[0], command)


def show(quiet: float, limit: float) -> bool:
    """Copy output until nothing arrives for `quiet` seconds. False once it has exited."""
    global seen
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if not select.select([fd], [], [], quiet)[0]:
            return True
        try:
            data = os.read(fd, 65536)
        except OSError:
            return False
        if not data:
            return False
        seen += data
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    return True


alive = show(0.6, 8)
for key in keys:
    if not alive:
        break
    if key == "@group":
        key = re.findall(rb"(?:[a-z0-9]{4}-)+([a-z0-9]{4})", seen)[-1].decode() + "\\r"
    os.write(fd, key.encode().decode("unicode_escape").encode("latin-1"))
    alive = show(quiet, 8)
end = time.monotonic() + 10
while alive and time.monotonic() < end:
    alive = show(0.5, 1)
    if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
        break
else:
    if alive:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        sys.exit(124)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) & 0xFF)

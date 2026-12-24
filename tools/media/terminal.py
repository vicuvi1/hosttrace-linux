#!/usr/bin/env python3
"""Record a real shell session: type commands into bash and save what comes back.

    terminal.py COLUMNS ROWS 'command' ['command' ...]

Prints JSON: a list of [seconds since start, text]. Nothing is edited afterwards.
"""
import fcntl
import json
import os
import pty
import select
import struct
import sys
import termios
import time

cols, rows, commands = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]
pid, fd = pty.fork()
if pid == 0:
    os.environ.update(PS1="$ ", TERM="xterm-256color", PROMPT_COMMAND="", BASH_SILENCE_DEPRECATION_WARNING="1")
    os.execvp("bash", ["bash", "--norc", "--noprofile", "-i"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
start, log, seen = time.time(), [], ""


def read(quiet: float, until_prompt=False):
    """Collect output until it has been quiet, and optionally until the prompt is back."""
    global seen
    last = time.time()
    while time.time() - last < quiet or until_prompt and not seen.endswith("$ "):
        if select.select([fd], [], [], 0.02)[0]:
            text = os.read(fd, 65536).decode(errors="replace")
            log.append([round(time.time() - start, 3), text])
            seen, last = (seen + text)[-200:], time.time()


read(0.4, True)
for c in commands:
    for ch in c:
        os.write(fd, ch.encode())
        read(0.012)
    seen = ""
    os.write(fd, b"\r")
    read(0.4, True)
json.dump(log, sys.stdout)
os.kill(pid, 9)

#!/usr/bin/env python3
"""Rebuild docs/COLLECTOR.md from the collector itself, so the two cannot drift apart."""
import subprocess
from pathlib import Path

HERE = Path(__file__).parent
INTRO = """# What the collector runs, and why

This page is made by `python3 docs/build.py` from `hosttrace-collect.sh --explain`. The tests fail when it is out of date. Each command below is the exact text that runs.

**Does it change the server?** It writes only to a staging folder in memory (`/dev/shm`) and to the output folder you choose. `tests/readonly.sh` compares every file's times, size, owner and mode before and after. Two things do change, as with any tool that runs on a live system: reading a file can update its access time, depending on how the disk is mounted, and the collector's own processes exist while it runs.

**What it leaves out on purpose.** Password hashes, private keys, `.env` and similar files, full process environments, failed-login records (people type passwords into the username field) and keystroke audit records. For accounts it records whether a password is set and the day it changed.

**Masking has limits.** Known patterns such as `--password x` or `TOKEN=x` are masked in history, jobs and logs. A password typed on its own at a prompt looks like any other word and will be collected. Treat every archive as confidential.

"""
(HERE / "COLLECTOR.md").write_text(INTRO + subprocess.run(["bash", HERE.parent / "collector/hosttrace-collect.sh", "--explain"], check=True, capture_output=True, text=True).stdout)

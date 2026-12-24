#!/usr/bin/env python3
"""Rebuild the tool reports next to the incident reports from the stored evidence.

    python3 reports/build.py            rebuild
    python3 reports/build.py --check    fail if a stored report differs (used in CI)
"""
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
bad = 0
subprocess.run([sys.executable, ROOT / "lab/evaluate.py", "--out", ROOT / "evidence"], check=True)
for case in sorted(ROOT / "evidence" / p.parent.name for p in (ROOT / "reports").glob("*/README.md")):
    for name in ("report.html", "timeline.csv"):
        new, stored = case / "report" / name, ROOT / "reports" / case.name / name
        if "--check" not in sys.argv:
            shutil.copy(new, stored)
        elif not stored.exists() or stored.read_bytes() != new.read_bytes():
            bad = 1
            print(f"FAIL  {stored.relative_to(ROOT)} does not match the evidence")
print("reports match the evidence" if not bad else "run: python3 reports/build.py")
sys.exit(bad)

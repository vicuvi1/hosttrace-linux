#!/usr/bin/env python3
"""Analyse every scenario in out/ and compare with what should be found.

    python3 lab/evaluate.py                 all scenarios that have been run
    python3 lab/evaluate.py 02-web-shell    one of them

Writes out/<scenario>/report/ and out/results.json. Exits with 1 when an expected
finding is missed or a control server raises more alerts than its limit.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tarfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from hosttrace import timeline  # noqa: E402
from hosttrace.analyse import analyse  # noqa: E402
from hosttrace.cli import match_expected, to_json  # noqa: E402
from hosttrace.report import render  # noqa: E402

# Lab passwords and the database password on the lab website. None may reach an archive.
BAIT = [b"deploy123", b"Lab-Only-Long-Passphrase", b"Never-Collect-This-Value", b"PRIVATE KEY-----"]
CLOCK_TOLERANCE = 15  # seconds between what the script did and what the report says


def clock_error(truth: list[str], wanted: str, finding: dict) -> float | None:
    """Seconds between the ground truth and the time in the report. Catches time zone mistakes."""
    line = next((t for t in truth if wanted in t), None)
    if not line or not finding["time_utc"]:
        return None
    real = datetime.fromisoformat(line.split("\t")[0].replace("Z", "+00:00"))
    return abs((datetime.fromisoformat(finding["time_utc"] + "+00:00") - real).total_seconds())


def here_first(name: str) -> dict | None:
    f = ROOT / "lab/scenarios" / name / "first_run.json"
    return json.loads(f.read_text()) if f.exists() else None


def evaluate(name: str, out: Path) -> dict:
    sc = json.loads((ROOT / "lab/scenarios" / name / "scenario.json").read_text())
    expected = json.loads((ROOT / "lab/scenarios" / name / "expected.json").read_text())
    here = out / name
    r = analyse(here / "suspect.tar.gz", here / "clean.tar.gz")
    data = to_json(r)
    rep = here / "report"
    rep.mkdir(exist_ok=True)
    (rep / "findings.json").write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
    timeline.write_csv(rep / "timeline.csv", r.ctx, r.events)
    (rep / "report.html").write_text(render(r, f"Lab simulation, not a real incident. {sc['title']}."))
    truth = (here / "ground_truth.log").read_text().splitlines()
    rows, problems = [], []
    for x, f in match_expected(data["findings"], expected, json.loads((here / "vars.json").read_text())):
        row = {"id": x["id"], "what": x["what"], "found": bool(f), "finding": f and f["title"], "severity": f and f["severity"]}
        if not f:
            problems.append(f"missed: {x['what']}")
        elif x.get("truth"):
            row["clock_error_seconds"] = clock_error(truth, x["truth"], f)
            if row["clock_error_seconds"] is None or row["clock_error_seconds"] > CLOCK_TOLERANCE:
                problems.append(f"wrong time for {x['what']}: off by {row['clock_error_seconds']} s")
        rows.append(row)
    if sc.get("control") and data["alerts"] > sc.get("max_alerts", 0):
        problems.append(f"{data['alerts']} alerts on a clean server, limit {sc.get('max_alerts', 0)}")
    if data["verdict"] == "likely" and sc.get("control"):
        problems.append("the clean server was called compromised")
    if any(w.startswith("Integrity") for w in data["warnings"]):
        problems.append("an archive does not match its manifest")
    for archive in ("clean.tar.gz", "suspect.tar.gz"):
        with tarfile.open(here / archive) as tar:
            leaked = {b.decode() for m in tar if m.isfile() for b in BAIT if b in tar.extractfile(m).read()}
        if leaked:
            problems.append(f"secret in {archive}: {', '.join(sorted(leaked))}")
    ip = json.loads((here / "vars.json").read_text())["ATTACKER_IP"].encode()
    with tarfile.open(here / "clean.tar.gz") as tar:
        if any(ip in tar.extractfile(m).read() for m in tar if m.isfile()):
            problems.append("the attacker's address is in the clean snapshot: the lab gave it away")
    if sc.get("held_back"):
        # Its first result is published as it was. Misses and extra alerts are the result, not a broken build.
        # Only what the first run did find (first_run.json) has to stay found.
        first = here_first(name)
        kept = set(first["found"]) if first else set()
        problems = [p for p in problems if not p.startswith(("missed", "wrong time")) and "clean server" not in p]
        problems += [f"found in the first run, now missed: {x['what']}" for x in rows if x["id"] in kept and not x["found"]]
    return {"scenario": name, "title": sc["title"], "platform": sc["platform"], "control": bool(sc.get("control")), "held_back": bool(sc.get("held_back")), "verdict": data["verdict"],
            "expected": len(rows), "found": sum(x["found"] for x in rows), "alerts": data["alerts"], "findings": len(data["findings"]),
            "alert_titles": [f"{f['severity']}: {f['title']}" for f in data["findings"] if f["alert"]], "checks": rows, "problems": problems}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenario", nargs="*")
    ap.add_argument("--out", type=Path, default=ROOT / "out")
    ap.add_argument("--require", nargs="*", default=[], help="fail if one of these has not been run")
    a = ap.parse_args()
    names = a.scenario or sorted(p.parent.name for p in a.out.glob("*/suspect.tar.gz"))
    missing = [n for n in a.require if n not in names]
    results = [evaluate(n, a.out) for n in names]
    (a.out / "results.json").write_text(json.dumps(results, indent=1) + "\n")
    print(f"{'scenario':<24}{'platform':<11}{'found':<9}{'alerts':<8}verdict")
    for r in results:
        print(f"{r['scenario']:<24}{r['platform']:<11}{str(r['found']) + '/' + str(r['expected']) if r['expected'] else '-':<9}{r['alerts']:<8}{r['verdict']}")
        if r["held_back"] or r["control"]:
            for t in r["alert_titles"]:
                print(f"    alert  {t}")
        for x in r["checks"]:
            if r["held_back"] and not x["found"]:
                print(f"    held-back scenario, not found: {x['what']}")
        for x in r["problems"]:
            print(f"    FAIL  {x}")
    for n in missing:
        print(f"    FAIL  {n} was not run")
    return 1 if missing or not results or any(r["problems"] for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())

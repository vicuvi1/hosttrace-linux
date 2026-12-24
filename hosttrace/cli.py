"""Command line: analyse, verify and check."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import textwrap
from pathlib import Path

from . import __version__, timeline
from .analyse import Result, analyse
from .archive import ArchiveError, Snapshot
from .report import render


def say(text: str, indent: int = 0) -> None:
    """Print one line. On a terminal, wrap it between words and indent the rest."""
    if sys.stdout.isatty() or "COLUMNS" in os.environ:
        width = max(40, shutil.get_terminal_size().columns - 1)
        text = textwrap.fill(text, width, subsequent_indent=" " * (indent if width > 70 else 6),
                             break_long_words=False, break_on_hyphens=False, drop_whitespace=True)
    print(text)


def to_json(r: Result) -> dict:
    return {
        "tool": f"hosttrace {__version__}", "host": r.ctx.s.meta.get("hostname"),
        "evidence": {"file": r.ctx.s.path.name, "sha256": r.ctx.s.sha256, "collected_utc": r.ctx.s.meta.get("started_utc")},
        "clean": {"file": r.ctx.c.path.name, "sha256": r.ctx.c.sha256, "collected_utc": r.ctx.c.meta.get("started_utc")} if r.ctx.c else None,
        "verdict": r.verdict, "headline": r.headline, "entry": r.entry, "alerts": len(r.alerts), "warnings": r.warnings,
        "findings": [{"id": f.fid, "rule": f.rule, "title": f.title, "severity": f.severity, "confidence": f.confidence, "alert": f.is_alert,
                      "techniques": f.techniques, "time_utc": timeline.fmt(f.ts) if f.ts else None, "subject": f.subject, "actor": f.actor, "why": f.why,
                      "evidence": [{"source": e.source, "time_utc": timeline.fmt(e.ts) if e.ts else None, "text": e.text} for e in f.evidence],
                      "innocent_explanation": f.innocent, "next_check": f.next_check} for f in r.findings],
        "other_changes": r.changes,
    }


def match_expected(findings: list[dict], expected: list[dict], values: dict) -> list[tuple[dict, dict | None]]:
    """An expectation is met by one alert that has a listed technique and every listed text."""
    out = []
    for x in expected:
        want = [w.format(**values) if "{" in w else w for w in x["contains"]]
        def ok(f):
            body = json.dumps(f, ensure_ascii=False)
            tech = any(t == u or t.startswith(u + ".") for t in f["techniques"] for u in x["techniques"])
            return f["alert"] and tech and all(json.dumps(w, ensure_ascii=False)[1:-1] in body for w in want)
        out.append((x, next((f for f in findings if ok(f)), None)))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="hosttrace", description="Compare evidence from a Linux server with a clean snapshot of it.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyse", aliases=["analyze"], help="write report.html, findings.json and timeline.csv")
    a.add_argument("evidence", type=Path)
    a.add_argument("--clean", type=Path, help="archive of the same server, taken when it was healthy")
    a.add_argument("-o", "--output", type=Path, default=Path("hosttrace-report"))
    a.add_argument("--note", default="", help="line shown at the top of the report, for example that this is a lab simulation")
    v = sub.add_parser("verify", help="check an archive against its own hashes")
    v.add_argument("evidence", type=Path)
    k = sub.add_parser("check", help="compare findings.json with a list of what should be found")
    k.add_argument("findings", type=Path)
    k.add_argument("expected", type=Path)
    k.add_argument("--vars", type=Path)
    k.add_argument("--max-alerts", type=int, help="fail if there are more alerts than this")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "verify":
            s = Snapshot(args.evidence)
            print("\n".join(s.problems) or f"OK: every file matches the manifest. Archive sha256 {s.sha256}")
            return 1 if s.problems else 0
        if args.cmd == "check":
            data = json.loads(args.findings.read_text())
            values = json.loads(args.vars.read_text()) if args.vars else {}
            res = match_expected(data["findings"], json.loads(args.expected.read_text()), values)
            for x, f in res:
                print(f"{'found ' if f else 'MISSED'}  {x['what']}" + (f"  → {f['id']} {f['title']}" if f else ""))
            bad = sum(f is None for _, f in res)
            print(f"{len(res) - bad} of {len(res)} expected findings, {data['alerts']} alerts in total")
            if args.max_alerts is not None and data["alerts"] > args.max_alerts:
                print(f"TOO MANY ALERTS: {data['alerts']}, allowed {args.max_alerts}")
                bad += 1
            return 1 if bad else 0
        r = analyse(args.evidence, args.clean)
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "findings.json").write_text(json.dumps(to_json(r), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        timeline.write_csv(args.output / "timeline.csv", r.ctx, r.events)
        (args.output / "report.html").write_text(render(r, args.note), encoding="utf-8")
    except (ArchiveError, OSError, ValueError) as e:
        print(f"hosttrace: {e}", file=sys.stderr)
        return 2
    print(r.headline)
    for line in r.entry:
        say("  Way in: " + line, 10)
    for w in r.warnings:
        say("  Note: " + w, 8)
    if r.findings:
        print("  ID  Severity Confidence Finding")
    for f in r.findings:
        say(f"  {f.fid} {f.severity:<8} {f.confidence:<10} {f.title}  {' '.join(f.techniques)}", 26)
    print(f"Report: {args.output / 'report.html'}")
    return 0

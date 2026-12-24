#!/usr/bin/env python3
"""Build the project page from the stored evidence.

    python3 site/build.py            writes out/site/

Nothing on the page is typed in by hand except the one-line stories below.
"""
import json
import re
import shutil
import subprocess
import sys
from html import escape as h
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
from hosttrace.analyse import analyse  # noqa: E402
from hosttrace.report import window  # noqa: E402
from hosttrace.timeline import span  # noqa: E402

OUT = ROOT / "out" / "site"
ASSETS = ROOT / "hosttrace" / "assets"
# In the lab the truth is known. (was it broken into, what happened)
TRUTH = {
    "01-ssh-bruteforce": (True, "Guessed SSH password, then a new key for root"),
    "02-web-shell": (True, "Script uploaded through a website form"),
    "03-cron-persistence": (True, "Stolen key, then scheduled jobs that keep root"),
    "04-systemd-service": (True, "Known password, fake service, edited login log"),
    "05-held-back": (True, "Contractor's stolen key. Test after the rules were frozen"),
    "00-clean-busy": (False, "A busy working day, nothing else"),
    "06-clean-unseen": (False, "A new service and a new colleague. Test after the rules were frozen"),
}
SAID = {"likely": "Compromised", "review": "Not clear, a person should look", "none": "No signs found"}


def strip(r) -> str:
    lo, hi = window(r)
    alerts = {f.fid for f in r.alerts}
    cells: dict[int, list] = {}
    for e in r.events:
        if lo <= e.ts <= hi and e.kind not in ("marker", "gap"):
            cells.setdefault(int(200 * (e.ts - lo) / (hi - lo)), []).append(e)
    return "".join(f'<i{" class=hot" if any(alerts & set(e.findings) or e.kind == "login_failed" and e.findings for e in es) else ""} style="left:{min(c, 199) / 2:.1f}%;height:{min(8 + 5 * len(es), 48)}px"></i>' for c, es in sorted(cells.items()))


def server(name: str, res: dict, r) -> str:
    hacked, story = TRUTH[name]
    lo, hi = window(r)
    found = f"{res['found']} of {res['expected']} traces found, " if res["expected"] else ""
    return (f'<a class="server" href="reports/{name}/report.html"><span><span class="host">{h(r.ctx.s.meta["hostname"])}</span> <span class="story">{h(story)}</span></span>'
            f'<span class="strip" role="img" aria-label="{span(hi - lo)} of events">{strip(r)}</span>'
            f'<span class="said"><b>{"Broken into" if hacked else "Healthy"}</b><b class="{res["verdict"]}">hosttrace: {SAID[res["verdict"]]}</b> <span>{found}{res["alerts"]} alerts</span></span></a>')


def case(r) -> str:
    by = {f.rule: f for f in reversed(r.findings)}
    run, guess = by["RUN-01"], by["ACCESS-02"] if "ACCESS-02" in by else r.findings[0]
    contain = dict(r.actions)["Contain"]
    steps = [
        ("The input", "Two archives from the server app01: one from before, one from after.", "python3 -m hosttrace analyse suspect.tar.gz --clean clean.tar.gz"),
        ("What it found", h(r.headline), "\n".join(r.entry)),
        ("The evidence", "The last failed guess and the login that worked, one after the other in the server's own log.", "\n".join(e.text for e in guess.evidence)),
        ("What they left", h(f"{run.title}. Its file was already deleted, but the program was still running as root."), run.evidence[0].text),
        ("What to do next", "The report lists the steps in order. Two of them:", "\n".join(contain[:2])),
    ]
    return "".join(f"<li><h3>{t}</h3><div><p>{p}</p><pre>{h(c)}</pre></div></li>" for t, p, c in steps)


def main():
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    subprocess.run([sys.executable, ROOT / "lab/evaluate.py", "--out", ROOT / "evidence"], check=True, stdout=subprocess.DEVNULL)
    results = {x["scenario"]: x for x in json.loads((ROOT / "evidence/results.json").read_text())}
    runs = {n: analyse(ROOT / "evidence" / n / "suspect.tar.gz", ROOT / "evidence" / n / "clean.tar.gz") for n in TRUTH}
    held, clean = results["05-held-back"], results["06-clean-unseen"]
    missed = [c["what"] for c in held["checks"] if not c["found"]]
    ul = lambda items: '<ul class="plain">' + "".join(f"<li>{h(i)}</li>" for i in items) + "</ul>"  # noqa: E731
    values = {
        "servers": "\n".join(server(n, results[n], runs[n]) for n in TRUTH), "case": case(runs["01-ssh-bruteforce"]),
        "missed_n": len(missed), "expected_n": held["expected"], "missed": ul(missed), "false_n": clean["alerts"],
        "false": ul(t.split(": ", 1)[1] for t in clean["alert_titles"]), "diagram": (HERE / "diagram.html").read_text(),
    }
    page = re.sub(r"\{\{(\w+)\}\}", lambda m: str(values[m[1]]), (HERE / "index.html").read_text())
    (OUT / "index.html").write_text(page)
    fonts = "".join(f"@font-face{{font-family:{n};font-weight:200 800;font-display:swap;src:url({f}) format('woff2')}}\n" for n, f in (("Next", "next.woff2"), ("Mono", "mono.woff2")))
    (OUT / "style.css").write_text(fonts + (ASSETS / "report.css").read_text() + (HERE / "site.css").read_text())
    for f in ("next.woff2", "mono.woff2", "FONT-LICENSE.txt"):
        shutil.copy(ASSETS / f, OUT / f)
    if (ROOT / "docs/img/social-preview.png").exists():
        shutil.copy(ROOT / "docs/img/social-preview.png", OUT)
    for n in TRUTH:
        (OUT / "reports" / n).mkdir(parents=True)
        for f in ("report.html", "timeline.csv"):
            shutil.copy(ROOT / "evidence" / n / "report" / f, OUT / "reports" / n / f)
    print(f"built {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

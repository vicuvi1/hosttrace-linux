"""The report page: one HTML file with everything inside it.

It never loads anything from the network, and its content policy forbids it.
Every value from the evidence is escaped, because an attacker chooses usernames,
file names and web requests, and could try to run a script in the analyst's browser.
"""
from __future__ import annotations

import base64
import hashlib
import re
from html import escape
from pathlib import Path

from . import __version__
from .logs import zone_of
from .model import SEVERITIES, TECHNIQUES
from .timeline import condense, coverage, fmt, span

ASSETS = Path(__file__).parent / "assets"
MAX_ROWS = 3000
LANES = [("Logins", {"login", "login_failed", "login_record"}), ("Commands", {"command", "sudo", "sudo_denied", "exec", "cron"}),
         ("Web requests", {"web"}), ("Accounts", {"account"}), ("Files", {"file", "audit_file", "package"}), ("Programs", {"process", "service"})]
KINDS = {"login": "login", "login_failed": "failed login", "login_record": "login record", "command": "command", "sudo": "sudo", "sudo_denied": "sudo denied", "exec": "program run",
         "cron": "scheduled job", "web": "web request", "account": "account", "file": "file", "audit_file": "file", "package": "package", "process": "program", "service": "service",
         "gap": "silence", "marker": "marker", "boot": "boot", "log": "log"}
BLIND = [
    "A rootkit in the kernel. It can hide files, processes and connections from every command the collector runs.",
    "Attacks that lived only in memory and ended before the collection.",
    "Logs that were wiped before the clean snapshot, or that were never written.",
    "Anything on network shares, and files older than the search window outside the watched folders.",
    "An intruder who uses a known administrator's account from that administrator's usual address.",
]


def h(x) -> str:
    return escape(str(x), quote=True)


def when(ts, zone) -> str:
    return f'<time data-local="{h(fmt(ts, zone))}">{h(fmt(ts))}</time>' if ts else ""


def linked(text) -> str:
    return re.sub(r"\((F\d+)\)", r'(<a href="#\1">\1</a>)', h(text))


def ul(items, cls="plain") -> str:
    return f'<ul class="{cls}">' + "".join(f"<li>{h(i)}</li>" for i in items) + "</ul>"


def window(r) -> tuple[float, float]:
    """The part of the record where the findings are, with a little room around it."""
    ctx = r.ctx
    hot_ids = {f.fid for f in r.alerts}
    linked = [e.ts for e in r.events if hot_ids & set(e.findings)] + [f.ts for f in r.alerts if f.ts]
    lo, hi = (min(linked), max(linked)) if linked else (ctx.clean_at, ctx.s.started)
    if linked and any(f.rule == "ACCESS-01" and f.ts < hi for f in r.findings):
        lo = min([lo] + [f.ts for f in r.findings if f.rule == "ACCESS-01"])
    pad = max(2.0, (hi - lo) * 0.08)
    lo, hi = lo - pad, min(hi + pad, ctx.s.started)
    return lo, hi if hi - lo >= 1 else lo + 1


def chart(r) -> str:
    """The strip chart, zoomed to the part of the record where the findings are."""
    alerts = [f for f in r.findings if f.is_alert and f.ts]
    ctx = r.ctx
    hot_ids = {f.fid for f in r.alerts}
    lo, hi = window(r)
    pos = lambda t: 100 * (t - lo) / (hi - lo)  # noqa: E731
    out, rows = [], []
    for f in sorted(alerts, key=lambda f: f.ts):  # staggered so that tags never overlap
        x = min(max(pos(f.ts), 4), 96)
        row = next((i for i, last in enumerate(rows) if x - last >= 14), len(rows))
        rows[row:row + 1] = [x]
        out.append(f'<a class="tag {f.severity}" style="left:{x:.2f}%;top:{row * 34}px" href="#{f.fid}" title="{h(f.title)}">{f.fid}</a>')
    tags = f'<div class="lane head"><b>Alerts</b><div class="tags" style="height:{max(1, len(rows)) * 34}px">{"".join(out)}</div></div>'
    lanes = []
    for name, kinds in LANES:
        evs = [e for e in r.events if e.kind in kinds and lo <= e.ts <= hi]
        if not evs:
            continue
        cells: dict[int, list] = {}
        for e in evs:
            cells.setdefault(int(pos(e.ts) * 3), []).append(e)
        ticks = []
        for c, es in sorted(cells.items()):
            hot = any(hot_ids & set(e.findings) for e in es) or any(e.kind == "login_failed" and e.findings for e in es)
            ticks.append(f'<i class="tick{" hot" if hot else ""}" style="left:{c / 3:.2f}%;height:{min(8 + 5 * len(es), 32)}px"></i>')
        lanes.append(f'<div class="lane"><b>{name}</b><div class="track" role="img" aria-label="{len(evs)} events">{"".join(ticks)}</div></div>')
    silent = [e for e in r.events if e.kind == "gap" and e.ts < hi and e.data["until"] > lo]
    for src in sorted({e.source for e in silent}):
        bars = "".join(f'<i class="quiet" title="{h(span(e.data["seconds"]))} without entries" style="left:{max(0, pos(e.ts)):.2f}%;width:{min(100, pos(e.data["until"])) - max(0, pos(e.ts)):.2f}%"></i>' for e in silent if e.source == src)
        lanes.append(f'<div class="lane"><b>Silence in {h(src.rsplit("/", 1)[-1])}</b><div class="track">{bars}</div></div>')
    zone = zone_of(ctx.s.meta)
    marks = "".join(f'<span{" class=mid" if 0 < i < 4 else ""} style="left:{i * 25}%"><time data-local="{fmt(lo + (hi - lo) * i / 4, zone)[11:]}">{fmt(lo + (hi - lo) * i / 4)[11:]}</time></span>' for i in range(5))
    hint = "Each line is one kind of evidence. A taller mark means more events at that moment. Red marks belong to a finding, and each tag opens it."
    same_day = fmt(lo)[:10] == fmt(hi)[:10]
    return (f'<div class="chart"><div class="wrap"><h2>{span(hi - lo)} on {fmt(lo)[:10]}{"" if same_day else " to " + fmt(hi)[:10]}</h2><p class="hint">{hint}</p>'
            f'{tags if alerts else ""}{"".join(lanes)}<div class="lane head"><b></b><div class="scale">{marks}</div></div></div></div>')


def finding(f, zone, open_=False) -> str:
    tech = "".join(f'<li>{t} {h(TECHNIQUES.get(t, ""))}</li>' for t in f.techniques)
    ev = "".join(f'<li><span class="src">{h(e.source)}{", " if e.ts else ""}{when(e.ts, zone)}</span><code>{h(e.text)}</code></li>' for e in f.evidence)
    return (f'<details class="finding" id="{f.fid}"{" open" if open_ else ""}><summary><span class="fid">{f.fid}</span><span class="sev {f.severity}">{f.severity.capitalize()}</span>'
            f'<span class="name">{h(f.title)}</span><span class="at">{when(f.ts, zone) or "no exact time"}</span></summary><div class="body"><div><div class="p1"><h4>Evidence</h4><ul class="ev">{ev}</ul></div>'
            f'<div class="p3"><h4>It could be innocent</h4><p>{h(f.innocent)}</p><h4>Check next</h4><p>{h(f.next_check)}</p></div></div>'
            f'<div><div class="p2"><h4>Why it stands out</h4>{ul(f.why)}<h4>Confidence</h4><p>{f.confidence.capitalize()}</p></div><div class="p4"><h4>ATT&amp;CK technique</h4><ul class="plain">{tech}</ul></div></div></div></details>')


def table(r, zone) -> str:
    rows = condense(r.events)
    first = r.ctx.clean_at - 1
    shown, dropped = rows, 0
    if len(rows) > MAX_ROWS:  # keep every key event, cut the rest from the front
        room = MAX_ROWS - sum(x["notable"] for x in rows)
        minor = [x for x in rows if not x["notable"]]
        keep = {id(x) for x in minor[-max(room, 0):]} if room > 0 else set()
        shown = [x for x in rows if x["notable"] or id(x) in keep]
        dropped = len(rows) - len(shown)
    out = []
    for x in shown:
        cls = [] if x["notable"] and x["ts"] >= first else ["minor"]
        cls += ["hot"] if x["findings"] else []
        cls += [x["kind"]] if x["kind"] in ("gap", "marker") else []
        who = f' <span class="mono">{h(x["user"])}</span>' if x["user"] and x["kind"] in ("command", "sudo", "exec") else ""
        note = ' <span class="assumed">(zone assumed)</span>' if x["assumed"] else ""
        refs = " ".join(f'<a href="#{i}">{i}</a>' for i in x["findings"])
        text = f'<span class="mono">{h(x["text"])}</span>' if x["kind"] in ("command", "exec", "log", "web", "sudo") else h(x["text"])
        out.append(f'<tr class="{" ".join(cls)}"><td>{when(x["ts"], zone)}</td><td>{KINDS.get(x["kind"], x["kind"])}{who}</td><td>{text}{note}</td><td>{refs}</td></tr>')
    more = f"<p>{dropped} older routine rows are left out here. timeline.csv has all of them.</p>" if dropped else ""
    return f'<table class="tl"><thead><tr><th>Time</th><th>What</th><th>Details</th><th>Findings</th></tr></thead><tbody>{"".join(out)}</tbody></table>{more}'


def folded(title, items, cap=400) -> str:
    if not items:
        return ""
    body = "".join(f"<li><code>{h(i)}</code></li>" for i in items[:cap]) + (f"<li>and {len(items) - cap} more</li>" if len(items) > cap else "")
    return f'<details class="more"><summary>{h(title)} ({len(items)})</summary><ul class="plain">{body}</ul></details>'


def render(r, note: str = "") -> str:
    s, c = r.ctx.s, r.ctx.c
    zone = zone_of(s.meta)
    host = s.meta.get("hostname", "this server")
    js = (ASSETS / "report.js").read_text()
    fonts = "".join(f"@font-face{{font-family:{n};font-weight:200 800;src:url(data:font/woff2;base64,{base64.b64encode((ASSETS / f).read_bytes()).decode()}) format('woff2')}}" for n, f in (("Next", "next.woff2"), ("Mono", "mono.woff2")))
    policy = f"default-src 'none'; style-src 'unsafe-inline'; font-src data:; script-src 'sha256-{base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()}'"
    n = {sev: sum(f.severity == sev for f in r.findings) for sev in SEVERITIES}
    tally = ", ".join(f"{n[x]} {x}" for x in reversed(SEVERITIES) if n[x]) or "none"
    utc = fmt(s.started, zone) == fmt(s.started)
    offset = s.meta.get("utc_offset", "+0000")
    clock = "All times are UTC, and so is the server's clock." if utc else f"All times are UTC. The server's clock runs on {s.meta.get('timezone')} (UTC{offset[:3]}:{offset[3:]})."
    alerts, quiet = r.alerts, [f for f in r.findings if not f.is_alert]
    persists = [f for f in sorted(alerts, key=lambda f: f.ts or 0) if f.rule.startswith(("ACCOUNT", "PERSIST", "WEB", "FILE", "HIDE", "RUN-01"))]
    changed = "".join(f'<li>{h(f.title)} (<a href="#{f.fid}">{f.fid}</a>)</li>' for f in persists)
    ch = r.changes
    left = sum(len(ch[k]) for k in ("other", "explained", "packages"))
    unread = [(p, w) for w, p in s.unread]
    cov = "".join(f'<tr><td class="mono">{h(x["source"])}</td><td data-l="First entry">{when(x["first"], zone)}</td><td data-l="Last entry">{when(x["last"], zone)}</td><td data-l="Entries">{x["count"]}</td><td data-l="Silences">{x["gaps"] or "none"}</td><td data-l="Clock">{x["zone"]}</td></tr>' for x in coverage(r.ctx, r.events))
    warn = f'<div class="warn"><b>Before you rely on this</b>{ul(r.warnings)}</div>' if r.warnings else ""
    acts = "".join(f"<div><h3>{h(t)}</h3>{ul(i)}</div>" for t, i in r.actions)
    zone_btn = "" if utc else '<button id="zone" type="button" class="js-only" aria-pressed="false">Server time</button>'
    no_alerts = '<p class="text">No finding is serious enough to count as an alert.</p>'
    quiet_html = f'<h3>Noted, not counted as alerts</h3>{"".join(finding(f, zone) for f in quiet)}' if quiet else ""
    compared = f"compared with a clean snapshot from {fmt(c.started)} UTC" if c else "with no clean snapshot to compare"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{policy}"><meta name="referrer" content="no-referrer">
<title>{h(host)}: triage report</title><style>{fonts}{(ASSETS / "report.css").read_text()}</style></head><body>
{f'<div class="note"><div class="wrap">{h(note)}</div></div>' if note else ""}
<header class="top"><div class="wrap"><p class="facts">Evidence from {fmt(s.started)} UTC, {compared}. {h(clock)}</p>
<h1>Was {h(host)} hacked?</h1><p class="answer {r.verdict}">{h(r.headline)}</p>
<p class="tally">{len(alerts)} alert{"" if len(alerts) == 1 else "s"} out of {len(r.findings)} finding{"" if len(r.findings) == 1 else "s"} ({tally}).</p>{warn}</div></header>
{chart(r)}
<main class="wrap">
<section><h2>How did they get in?</h2><div class="text">{"".join(f"<p>{linked(e)}</p>" for e in r.entry) or "<p>Nothing in the evidence suggests that anyone did.</p>"}</div></section>
<section><h2>What did they change?</h2><div class="text">{f'<ul class="plain">{changed}</ul>' if changed else "<p>No change stands out.</p>"}
<p>{left} other difference{"" if left == 1 else "s"} from the clean snapshot {"is" if left == 1 else "are"} listed here, so that nothing is left out.</p></div>
{folded("Unexplained", ch["other"])}{folded("Matched to a known administrator's command", ch["explained"])}{folded("Installed by a package", ch["packages"])}{folded("No longer there", ch["removed"])}</section>
<section><h2>What do I do now?</h2><div class="cols">{acts}</div></section>
<section><h2>The findings</h2>{"".join(finding(f, zone, i == 0) for i, f in enumerate(alerts)) or no_alerts}{quiet_html}</section>
<section><h2>The timeline</h2><p class="text">Every source merged into one order. Silences are marked where a log should have had entries.</p>
<div class="tools"><button id="key" type="button" class="js-only" aria-pressed="true">Key events</button><button id="all" type="button" class="js-only" aria-pressed="false">Everything</button>{zone_btn}
<input id="find" type="search" class="js-only" placeholder="Search, for example an IP address" aria-label="Search the timeline"><span id="count" class="js-only" role="status"></span></div>
{table(r, zone)}</section>
<section><h2>What this report cannot see</h2><div class="text"><p>A compromised server can lie to the tool that examines it. This report shows what the server was willing to tell.</p>{ul(BLIND)}</div>
<h3>What each source covers</h3><div class="scroll"><table class="cov"><thead><tr><th>Source</th><th>First entry</th><th>Last entry</th><th>Entries</th><th>Silences</th><th>Clock</th></tr></thead><tbody>{cov}</tbody></table></div>
{folded("Not read, or withheld on purpose", [f"{p}: {w}" for p, w in unread])}</section></main>
<footer><div class="wrap"><p>Evidence: <code>{h(s.path.name)}</code>, SHA-256 <code>{s.sha256}</code></p>{f"<p>Clean snapshot: <code>{h(c.path.name)}</code>, SHA-256 <code>{c.sha256}</code></p>" if c else ""}
<p>Made by hosttrace {__version__}. This page loads nothing from the internet.</p></div></footer>
<script>{js}</script></body></html>
"""

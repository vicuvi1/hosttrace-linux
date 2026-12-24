"""One timeline from every source, in UTC, with the silences marked."""
from __future__ import annotations

import csv
import re
from collections import defaultdict
from datetime import datetime, timezone

from .context import Context
from .logs import zone_of
from .model import Event, Finding

CONTINUOUS = re.compile(r"/(auth\.log|secure|syslog|messages)$|^journal$")


def build(ctx: Context, findings: list[Finding]) -> list[Event]:
    events = list(ctx.messages) + ctx.web + ctx.packages + ctx.records + ctx.history + ctx.audit
    if ctx.c:
        events.append(Event(ctx.c.started, "hosttrace", "marker", "Clean snapshot taken", notable=True))
        for path, m in ctx.s.watched.items():
            if m.type == "d" or path.startswith("/var/log/"):
                continue
            if ctx.is_new(path) or ctx.changed(path):
                events.append(Event(m.ctime, "file system", "file", f"{'new' if ctx.is_new(path) else 'changed'}: {path}", user=ctx.s.user_of(m.uid), data={"path": path}))
        old = {(p.pid, p.start) for p in ctx.c.processes.values()}
        for p in ctx.s.processes.values():
            if (p.pid, p.start) not in old and p.start >= ctx.clean_at:
                events.append(Event(p.start, "process list", "process", f"started and still running: {p.exe or p.comm} (PID {p.pid})", user=ctx.s.user_of(p.uid)))
    events.append(Event(ctx.s.started, "hosttrace", "marker", "Evidence collected", notable=True))
    link(events, findings)
    for e in events:
        e.notable = e.notable or bool(e.findings) or e.kind in ("login", "account", "sudo", "sudo_denied", "package", "marker", "boot") and e.ts >= ctx.clean_at
    events += gaps(ctx, events)
    events.sort(key=lambda e: e.ts)
    return events


def link(events: list[Event], findings: list[Finding]) -> None:
    by_raw, by_path = defaultdict(list), defaultdict(list)
    for e in events:
        if e.raw:
            by_raw[e.raw].append(e)
        if e.kind == "file":
            by_path[e.data["path"]].append(e)
        if e.kind == "process":
            by_path[e.text.split(": ", 1)[1]].append(e)
    for f in findings:
        for ev in f.evidence:
            hits = [e for e in by_raw.get(ev.text, []) if ev.ts is None or abs(e.ts - ev.ts) < 1]
            hits += by_path.get(ev.source, []) + by_path.get(ev.text.split("  ")[0], [])
            for e in hits:
                if f.fid not in e.findings:
                    e.findings.append(f.fid)
        for e in by_path.get(f.subject, []):
            if f.fid not in e.findings:
                e.findings.append(f.fid)
        if (m := re.search(r"\(PID (\d+)\)$", f.title)):
            for e in events:
                if e.kind == "process" and e.text.endswith(m[0]) and f.fid not in e.findings:
                    e.findings.append(f.fid)
        if f.rule == "ACCESS-01":
            for e in events:
                if e.kind == "login_failed" and e.ip == f.actor and f.fid not in e.findings:
                    e.findings.append(f.fid)


def silence_limit(times: list[float]) -> float:
    """How long this source may stay quiet before it is worth marking. A log with a
    steady rhythm is judged by that rhythm, a sparse one by a flat hour."""
    if len(times) < 30:
        return 3600.0
    steps = sorted(b - a for a, b in zip(times, times[1:]))
    return max(120.0, 8 * steps[int(len(steps) * 0.95)])


def gaps(ctx: Context, events: list[Event]) -> list[Event]:
    per = defaultdict(list)
    for e in events:
        if CONTINUOUS.search(e.source):
            per[e.source].append(e.ts)
    out = []
    for src, times in per.items():
        times.sort()
        limit = silence_limit(times)
        for a, b in zip(times, times[1:] + [ctx.s.started]):
            if b - a > limit:
                out.append(Event(a + 0.001, src, "gap", f"No entries in {src} for {span(b - a)}. Deleted lines, a stopped service or a quiet server look the same here", notable=True, data={"until": b, "seconds": b - a}))
    return out


def span(sec: float) -> str:
    sec = int(sec)
    d, h, m, s = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60, sec % 60
    parts = [f"{n} {u}" for n, u in ((d, "d"), (h, "h"), (m, "min"), (s, "s")) if n]
    return " ".join(parts[:2]) or "0 s"


def coverage(ctx: Context, events: list[Event]) -> list[dict]:
    """First and last entry per source. Nothing is known outside these times."""
    per = defaultdict(list)
    for e in events:
        if e.kind not in ("gap", "marker"):
            per[e.source].append(e)
    return [{"source": s, "first": min(e.ts for e in v), "last": max(e.ts for e in v), "count": len(v),
             "zone": "local time, converted" if any(e.zone_assumed for e in v) else "exact",
             "gaps": sum(1 for g in events if g.kind == "gap" and g.source == s)} for s, v in sorted(per.items())]


def condense(events: list[Event]) -> list[dict]:
    """Fold runs of the same thing (failed logins from one address, a repeating job) into one row."""
    rows: list[dict] = []
    open_runs: dict = {}
    twins: dict = {}
    for e in events:
        if e.kind == "sudo":  # the text log and the journal hold the same line: show it once
            text = " ".join(e.text.split())
            twin = twins.get(text)
            if twin and e.source not in twin["source"].split(", ") and abs(e.ts - twin["ts"]) <= 2:
                twin["source"] += f", {e.source}"
                twin["findings"] = sorted(set(twin["findings"]) | set(e.findings))
                twin["notable"] = twin["notable"] or e.notable
                continue
        key = ("login_failed", e.ip) if e.kind == "login_failed" else ("cron", e.text) if e.kind == "cron" else ("web", e.ip, e.data["path"], e.data["status"]) if e.kind == "web" else None
        run = open_runs.get(key) if key else None
        if run and e.ts - run["until"] <= 600:
            run["count"] += e.data.get("count", 1)
            run["until"] = e.ts
            run["users"].add(e.user)
            run["findings"] = sorted(set(run["findings"]) | set(e.findings))
            run["notable"] = run["notable"] or e.notable
            continue
        row = {"ts": e.ts, "until": e.ts, "count": e.data.get("count", 1) if e.kind == "login_failed" else 1, "kind": e.kind, "text": e.text, "user": e.user, "users": {e.user},
               "ip": e.ip, "source": e.source, "assumed": e.zone_assumed, "findings": sorted(e.findings), "notable": e.notable}
        rows.append(row)
        if e.kind == "sudo":
            twins[text] = row
        if key:
            open_runs[key] = row
    for r in rows:
        if r["kind"] == "login_failed" and r["count"] > 1:
            r["text"] = f"{r['count']} failed logins from {r['ip']} within {span(r['until'] - r['ts'])}, trying {len(r['users'])} account name(s)"
            r["user"] = ""
        elif r["count"] > 1:
            r["text"] += f"  (×{r['count']} within {span(r['until'] - r['ts'])})"
        r.pop("users")
    return rows


def fmt(ts: float, tz=timezone.utc) -> str:
    return datetime.fromtimestamp(ts, tz).strftime("%Y-%m-%d %H:%M:%S")


def write_csv(path, ctx: Context, events: list[Event]) -> None:
    zone = zone_of(ctx.s.meta)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["time_utc", "time_server", "zone_note", "source", "kind", "user", "ip", "findings", "text"])
        for e in events:
            cells = [fmt(e.ts), fmt(e.ts, zone), "converted from local time" if e.zone_assumed else "", e.source, e.kind, e.user, e.ip, " ".join(e.findings), e.text]
            # A cell that starts like a formula would run when opened in a spreadsheet.
            w.writerow(["'" + c if c[:1] in "=+-@\t\r" and c else c for c in cells])

"""Answer the four questions: hacked or not, how, what changed, what now."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import timeline
from .archive import ArchiveError, Snapshot, printable
from .context import Context
from .model import SEVERITIES, Event, Finding
from .rules import run_rules


@dataclass
class Result:
    ctx: Context
    findings: list[Finding]
    events: list[Event]
    verdict: str          # likely | review | none
    headline: str
    entry: list[str]
    changes: dict
    actions: list[tuple[str, list[str]]]
    warnings: list[str] = field(default_factory=list)

    @property
    def alerts(self) -> list[Finding]:
        return [f for f in self.findings if f.is_alert]


def analyse(suspect: Path, clean: Path | None) -> Result:
    s = Snapshot(suspect)
    c = Snapshot(clean) if clean else None
    warnings = [f"Integrity: {p}" for p in s.problems] + ([f"Integrity of the clean snapshot: {p}" for p in c.problems] if c else [])
    if c:
        if c.meta.get("hostname") != s.meta.get("hostname"):
            warnings.append(f"The clean snapshot is from \"{c.meta.get('hostname')}\", the evidence from \"{s.meta.get('hostname')}\"")
        if c.started >= s.started:
            raise ArchiveError("the clean snapshot is newer than the evidence. Were the two archives swapped?")
    else:
        warnings.append("No clean snapshot was given. Only recent, unpackaged changes can be judged, with lower confidence")
    if s.meta.get("uid") != "0":
        warnings.append("The collector did not run as root, so much of the evidence is missing")
    for step in s.text("collection.log").splitlines():
        f = step.split("\t")
        if len(f) > 3 and f[3] in ("exit=124", "exit=137"):
            warnings.append(f"The collection step \"{f[2]}\" ran out of time, so its output is partial")
    if s.meta.get("collector_ld_preload"):
        warnings.append("The collector itself was started with LD_PRELOAD set: " + s.meta["collector_ld_preload"])
    ctx = Context(s, c)
    findings = run_rules(ctx)
    for f in findings:
        f.title, f.subject = printable(f.title), printable(f.subject)
        f.why = [printable(w) for w in f.why]
    events = timeline.build(ctx, findings)
    for f in findings:
        for e in f.evidence:
            e.text = printable(e.text)
    for e in events:
        e.text = printable(e.text)
    verdict, headline = judge(findings)
    return Result(ctx, findings, events, verdict, headline, entry_point(ctx, findings), changes(ctx, findings), actions(findings, ctx.known_ips), warnings)


def judge(findings) -> tuple[str, str]:
    solid = [f for f in findings if f.confidence != "low"]
    crit = [f for f in solid if f.severity == "critical"]
    high = [f for f in solid if f.severity == "high"]
    if (crit and len(crit) + len(high) >= 2) or len(high) >= 3:
        return "likely", "Yes. The evidence points to a compromise."
    if any(f.is_alert for f in findings):
        return "review", "Not clear. Some traces need a person to explain them."
    return "none", "No sign of a compromise in this evidence. That does not prove the server is clean."


def entry_point(ctx, findings) -> list[str]:
    out = []
    first = sorted((f for f in findings if f.ts), key=lambda f: f.ts)
    for f in first:
        if f.rule == "ACCESS-02" and SEVERITIES.index(f.severity) >= 3:
            out.append(f"A guessed password. {f.actor} tried SSH passwords and got in as {f.subject} at {timeline.fmt(f.ts)} UTC ({f.fid}).")
        elif f.rule == "WEB-01" and "T1190" in f.techniques and SEVERITIES.index(f.severity) >= 3:
            out.append(f"The website. A web request from {f.actor} created {f.subject} at {timeline.fmt(f.ts)} UTC ({f.fid}).")
        elif f.rule == "ACCESS-03" and SEVERITIES.index(f.severity) >= 3 and not any(g.rule == "ACCOUNT-01" and g.ts and g.ts < f.ts and any(f.actor in w for w in g.why) for g in findings):
            how = next((e for e in ctx.logins if e.ip == f.actor and e.user == f.subject), None)
            method = {"publickey": "a key that was already allowed. Either someone else has that key, or its owner used a new address", "password": "the correct password, without guessing it here first"}.get(how.data["method"] if how else "", "valid credentials")
            out.append(f"A valid login. {f.actor} logged in as {f.subject} at {timeline.fmt(f.ts)} UTC with {method} ({f.fid}).")
    if not out and judge(findings)[0] == "review":
        out.append("Nothing here shows a break-in so far. Explain the alerts first.")
    elif not out and any(f.is_alert for f in findings):
        out.append("The evidence does not show it. Logs may be missing, or the way in left no trace that this tool reads.")
    return out


def changes(ctx: Context, findings) -> dict:
    """Every difference from the clean snapshot that no finding covers, so nothing is dropped silently."""
    if not ctx.c:
        return {"packages": [], "explained": [], "other": [], "removed": []}
    covered = {f.subject for f in findings} | {e.source for f in findings for e in f.evidence} | {e.text.split("  ")[0] for f in findings for e in f.evidence}
    pk, expl, other = [], [], []
    for path, m in sorted(ctx.s.watched.items()):
        if m.type == "d" or path in covered or not (ctx.is_new(path) or ctx.changed(path)):
            continue
        label = ("new " if ctx.is_new(path) else "changed ") + path
        if ctx.by_package(path, m.ctime):
            pk.append(label)
        elif (a := ctx.by_admin([path, path.rsplit("/", 1)[0]], m.ctime)):
            expl.append(f"{label}  ({printable(a.text)})")
        else:
            other.append(label)
    removed = [p for p, m in sorted(ctx.c.watched.items()) if p not in ctx.s.watched and m.type != "d"]
    return {k: [printable(x) for x in v] for k, v in {"packages": pk, "explained": expl, "other": other, "removed": removed}.items()}


def actions(findings, known_ips=frozenset()) -> list[tuple[str, list[str]]]:
    alerts = [f for f in findings if f.is_alert]
    if not alerts:
        return [("Now", ["Nothing needs to be contained on this evidence.", "Read the low-severity findings and the unexplained changes once.", "Keep this archive as the next clean snapshot if you are satisfied."])]
    t = {x for f in alerts for x in f.techniques}
    rules = {f.rule for f in alerts}
    def subjects(rule): return ", ".join(dict.fromkeys(f.subject for f in alerts if f.rule == rule))
    actors = list(dict.fromkeys(f.actor for f in alerts if f.actor))
    ips = ", ".join(a for a in actors if a not in known_ips)
    familiar = ", ".join(a for a in actors if a in known_ips)  # blocking these could lock out the administrator
    first = ["Copy both archives and their SHA-256 files off the server. Do not clean up yet: deleting files destroys evidence.",
             "Take a disk snapshot, and a memory image if you can. A reboot loses running programs and memory."]
    contain = ["Cut the server off from the network at the firewall or hypervisor, and leave it switched on."]
    if ips:
        contain.append(f"Block these addresses and search the logs of your other servers for them: {ips}.")
    if familiar:
        contain.append(f"Do not block these yet. They were in use before the clean snapshot, so ask their owners first: {familiar}.")
    if "ACCOUNT-01" in rules:
        contain.append(f"Remove the unknown keys from {subjects('ACCOUNT-01')}. Look for the same fingerprints on other servers.")
    if t & {"T1110.001", "T1078"}:
        contain.append("Lock the accounts that were used, and change their passwords everywhere they were reused.")
    if "WEB-01" in rules:
        contain.append(f"Take the site offline. Keep a copy of {subjects('WEB-01')}, then close the upload hole before it returns.")
    if "RUN-01" in rules:
        contain.append("Save the running programs from /proc/<PID>/exe before you stop them.")
    rebuild = ["Rebuild the server from a known-good image instead of cleaning it. With root access, an attacker can hide what this tool cannot see.",
               "Restore data from a backup made before the first event in the timeline, and check that data as well."]
    if {"PERSIST-01", "PERSIST-02", "PERSIST-03", "PERSIST-04"} & rules:
        rebuild.append("Until it is rebuilt, treat these as live: " + "; ".join(x for r in ("PERSIST-01", "PERSIST-02", "PERSIST-03", "PERSIST-04") if (x := subjects(r))) + ".")
    prevent = ["Send logs to another server, so they survive an attacker with root."]
    if t & {"T1110.001"}:
        prevent.append("Turn off SSH password login and limit who can reach port 22.")
    if "WEB-01" in rules:
        prevent.append("Check uploads by content, store them outside the web root and stop the server running scripts there.")
    prevent.append("Replace every secret this server held: keys, tokens, database passwords.")
    return [("First, save the evidence", first), ("Contain", contain), ("Recover", rebuild), ("Then prevent it", prevent)]

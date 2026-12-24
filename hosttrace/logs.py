"""Turn log files into events with one UTC time scale.

Three kinds of timestamp turn up on Linux servers:
  * with an offset (ISO 8601, web logs, journal): used as they are
  * epoch seconds (login records, shell history, audit, file times): already UTC
  * local time without year or offset ("Dec 24 12:00:00"): converted with the
    server's time zone and marked as "zone assumed"
"""
from __future__ import annotations

import json
import re
import struct
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote
from zoneinfo import ZoneInfo

from .archive import Snapshot
from .model import Event

MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def parse_iso(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def zone_of(meta: dict):
    """The server's zone by name, or its fixed offset if the name is unknown here."""
    try:
        return ZoneInfo(meta.get("timezone", ""))
    except Exception:
        m = re.fullmatch(r"([+-])(\d\d)(\d\d)", meta.get("utc_offset", "+0000"))
        delta = timedelta(hours=int(m[2]), minutes=int(m[3])) if m else timedelta(0)
        return timezone(-delta if m and m[1] == "-" else delta)


def local_to_utc(naive: datetime, zone, not_before: float | None = None) -> float:
    """Local wall time to UTC. In the hour that repeats when summer time ends,
    log order decides which of the two it was."""
    first = naive.replace(tzinfo=zone, fold=0).timestamp()
    second = naive.replace(tzinfo=zone, fold=1).timestamp()
    if second > first and not_before is not None and first < not_before - 1:
        return second
    return first


class SyslogClock:
    """Timestamps of one syslog file, in order."""
    ISO = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) (.*)", re.S)
    OLD = re.compile(r"([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) (.*)", re.S)

    def __init__(self, zone, collected: float):
        self.zone, self.collected, self.last = zone, collected, None

    def split(self, line: str):
        """(epoch, rest of line, zone assumed?) or None"""
        m = self.ISO.match(line)
        if m:
            return parse_iso(m[1]), m[2], False
        m = self.OLD.match(line)
        if not m or m[1] not in MONTHS:
            return None
        year = datetime.fromtimestamp(self.collected, self.zone).year
        for y in (year, year - 1):  # no year in the log: take the latest one that is not in the future
            try:
                ts = local_to_utc(datetime(y, MONTHS[m[1]], int(m[2]), int(m[3]), int(m[4]), int(m[5])), self.zone, self.last)
            except ValueError:
                continue
            if ts <= self.collected + 86400:
                self.last = ts
                return ts, m[6], True
        return None


HEAD = re.compile(r"(\S+) ([^\s:\[]+)(?:\[(\d+)\])?: ?(.*)", re.S)
IP = r"([0-9a-fA-F:.]+)"
LOGIN = re.compile(rf"Accepted (\S+) for (\S+) from {IP} port \d+(?: ssh2)?(?:: (.*))?")
# Anchored at the end: a username such as "x from 1.1.1.1 port 1" must not frame another address.
FAIL = re.compile(rf"Failed (\S+) for (invalid user )?(.*) from {IP} port \d+(?: ssh2)?\s*$")
REPEAT = re.compile(r"message repeated (\d+) times: \[ (.*?) ?\]")
SUDO = re.compile(r"\s*(\S+) : (?:(.*?) ; )?TTY=\S+ ; PWD=(.*?) ; USER=(\S+) ; (?:ENV=.*? ; )?COMMAND=(.*)", re.S)
CRON = re.compile(r"\((\S+)\) CMD \((.*)\)\s*$", re.S)


def interpret(ts, ident, pid, msg, source, raw, assumed) -> Event:
    """Give a syslog or journal message a kind, a user and an address."""
    e = Event(ts, source, "log", f"{ident}: {msg}", raw=raw, zone_assumed=assumed, data={"ident": ident, "pid": pid})
    base = ident.rsplit("/", 1)[-1]
    n = 1
    if (m := REPEAT.match(msg)):
        n, msg = int(m[1]), m[2].strip()
    if base in ("sshd", "sshd-session"):
        if (m := LOGIN.search(msg)):
            e.kind, e.user, e.ip = "login", m[2], m[3]
            e.data.update(method=m[1], key=(m[4] or "").split(" ")[-1])
        elif (m := FAIL.search(msg)) and m[1] != "none":
            e.kind, e.user, e.ip = "login_failed", m[3], m[4]
            e.data.update(method=m[1], unknown=bool(m[2]), count=n)
    elif base == "sudo" and (m := SUDO.match(msg)):
        e.kind, e.user = ("sudo_denied" if m[2] else "sudo"), m[1]
        e.data.update(run_as=m[4], command=m[5])
    elif base.upper() in ("CRON", "CROND") and (m := CRON.search(msg)):
        e.kind, e.user = "cron", m[1]
        e.data["command"] = m[2]
    elif base == "useradd" and (m := re.search(r"new user: name=([^,]+)", msg)):
        e.kind, e.user = "account", m[1]
    elif base in ("usermod", "groupadd", "gpasswd", "userdel", "chpasswd", "passwd") and "password changed" not in msg:
        e.kind = "account"
    elif "password changed for" in msg:
        e.kind, e.user = "account", msg.rsplit(" ", 1)[-1]
    elif base == "systemd" and re.match(r"(Started|Stopped|Reloading|Created slice|Reloaded)", msg):
        e.kind = "service"
    return e


def syslog_events(snap: Snapshot) -> list[Event]:
    out, zone = [], zone_of(snap.meta)
    for path, text in snap.rootfs("/var/log/").items():
        name = path.rsplit("/", 1)[-1]
        if not re.match(r"(auth\.log|secure|syslog|messages|cron)", name):
            continue
        clock = SyslogClock(zone, snap.started)
        for line in text.splitlines():
            got = clock.split(line)
            if not got or not (m := HEAD.match(got[1])):
                continue
            out.append(interpret(got[0], m[2], m[3] or "", m[4], path, line, got[2]))
    return out


def journal_events(snap: Snapshot) -> list[Event]:
    out = []
    for line in snap.data("logs/journal.json").splitlines():
        try:
            j = json.loads(line)
            ts = int(j["__REALTIME_TIMESTAMP"]) / 1e6
        except (ValueError, KeyError, TypeError):
            continue
        msg = j.get("MESSAGE") or ""
        if isinstance(msg, list):  # journald prints non-text messages as byte lists
            msg = bytes(b for b in msg if isinstance(b, int) and 0 <= b < 256).decode("utf-8", "replace")
        ident = str(j.get("SYSLOG_IDENTIFIER") or j.get("_COMM") or "?")
        out.append(interpret(ts, ident, str(j.get("_PID", "")), str(msg), "journal", f"{ident}[{j.get('_PID', '')}]: {msg}", False))
    return out


WEB = re.compile(r'(\S+) \S+ (\S+) \[(\d\d)/(\w{3})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-]\d{4})\] "(\S+) (.*?)(?: HTTP/[\d.]+)?" (\d{3}) (\S+)(?: "(.*?)" "(.*?)")?')


def web_events(snap: Snapshot) -> list[Event]:
    out = []
    for path, text in snap.rootfs("/var/log/").items():
        if "access" not in path.rsplit("/", 1)[-1]:
            continue
        for line in text.splitlines():
            m = WEB.match(line)
            if not m or m[4] not in MONTHS:
                continue
            off = int(m[9][:3]) * 3600 + int(m[9][0] + m[9][3:]) * 60
            ts = datetime(int(m[5]), MONTHS[m[4]], int(m[3]), int(m[6]), int(m[7]), int(m[8]), tzinfo=timezone(timedelta(seconds=off))).timestamp()
            target = unquote(m[11])
            out.append(Event(ts, path, "web", f"{m[10]} {target} → {m[12]}", ip=m[1], raw=line,
                             data={"method": m[10], "path": target.split("?")[0], "query": target.partition("?")[2], "status": int(m[12]), "agent": m[15] or ""}))
    return out


def package_events(snap: Snapshot) -> list[Event]:
    out, zone = [], zone_of(snap.meta)
    for path, text in snap.rootfs("/var/log/dpkg.log").items():
        last = None
        for line in text.splitlines():
            m = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade|remove|purge) (\S+) (\S+)(?: (\S+))?", line)
            if m:
                last = ts = local_to_utc(datetime.strptime(m[1], "%Y-%m-%d %H:%M:%S"), zone, last)
                out.append(Event(ts, path, "package", f"{m[2]} {m[3]} {m[5] or m[4]}", raw=line, zone_assumed=True, data={"action": m[2], "package": m[3].split(":")[0]}))
    return out


UTMP = struct.Struct("<h2xi32s4s32s256shhiii4I20x")


def login_records(snap: Snapshot) -> tuple[list[Event], int]:
    """wtmp logins, and how many records are blank. Log cleaners blank records out."""
    import ipaddress
    raw, out, blank = snap.blob.get("data/login/wtmp", b""), [], 0
    for i in range(0, len(raw) - UTMP.size + 1, UTMP.size):
        kind, pid, line, _, user, host, _, _, _, sec, usec, *addr = UTMP.unpack_from(raw, i)
        if raw[i:i + UTMP.size].count(0) == UTMP.size:
            blank += 1
            continue
        s = lambda b: b.split(b"\0")[0].decode("utf-8", "replace")  # noqa: E731
        ip = ""
        if any(addr):
            packed = struct.pack("<4I", *addr)
            ip = str(ipaddress.ip_address(packed if any(addr[1:]) else packed[:4]))
        ts = (sec & 0xFFFFFFFF) + usec / 1e6
        if kind == 7:
            out.append(Event(ts, "/var/log/wtmp", "login_record", f"{s(user)} on {s(line)} from {s(host) or ip or 'local'}", user=s(user), ip=ip or s(host), data={"pid": pid}))
        elif kind == 2:
            out.append(Event(ts, "/var/log/wtmp", "boot", "system boot"))
    return out, blank


def history_events(snap: Snapshot) -> tuple[list[Event], list[tuple[str, str, int]]]:
    """Commands with a time become events. Commands without one are returned apart,
    because placing them on a timeline would be guesswork."""
    dated, undated = [], []
    for path, text in snap.rootfs("/").items():
        if not re.search(r"/\.(bash|zsh|sh|ash)_history$", path):
            continue
        user = next((n for n, u in snap.users.items() if path.rsplit("/", 1)[0] == u["home"].rstrip("/")), "?")
        ts = None
        for no, line in enumerate(text.splitlines(), 1):
            if (m := re.fullmatch(r"#(\d{9,10})", line)):
                ts = int(m[1])
            elif (m := re.match(r": (\d{9,10}):\d+;(.*)", line)):
                dated.append(Event(int(m[1]), path, "command", m[2], user=user, raw=m[2], data={"line": no}))
            elif line.strip() and ts is not None:
                dated.append(Event(ts, path, "command", line, user=user, raw=line, data={"line": no}))
            elif line.strip():
                undated.append((path, line, no))
    return dated, undated


AUDIT = re.compile(r"type=(\S+) msg=audit\((\d+\.\d+):(\d+)\): ?(.*)")


def audit_events(snap: Snapshot) -> list[Event]:
    """Join the records of one audit event: who (SYSCALL), what (EXECVE), which file (PATH)."""
    groups: dict[tuple, dict] = {}
    for line in snap.data("logs/audit.log").splitlines():
        m = AUDIT.match(line.split(" ", 1)[1] if line.startswith("node=") else line)
        if not m:
            continue
        g = groups.setdefault((m[2], m[3]), {"argv": [], "paths": []})
        fields = {k: v.strip('"') for k, v in re.findall(r"(\w+)=(\"[^\"]*\"|\S+)", m[4])}
        if m[1] == "EXECVE":
            for i in range(min(int(fields.get("argc", 0) or 0), 64)):
                raw = re.search(rf"\ba{i}=(\"[^\"]*\"|\S+)", m[4])
                v = raw[1] if raw else "?"
                if not v.startswith('"') and re.fullmatch(r"(?:[0-9A-F]{2})+", v):  # arguments with spaces are hex
                    v = bytes.fromhex(v).decode("utf-8", "replace")
                g["argv"].append(v.strip('"'))
        elif m[1] == "SYSCALL":
            g.update(auid=fields.get("auid"), uid=fields.get("uid"), exe=fields.get("exe"), key=fields.get("key"))
        elif m[1] == "PATH" and fields.get("nametype") in ("CREATE", "DELETE"):
            g["paths"].append((fields["nametype"].lower(), fields.get("name", "?")))
    out = []
    for (ts, _), g in groups.items():
        who = snap.user_of(g.get("auid", "?")) if g.get("auid") not in (None, "4294967295", "unset") else ""
        if g["argv"]:
            out.append(Event(float(ts), "audit.log", "exec", " ".join(g["argv"]), user=who, data={"exe": g.get("exe") or "", "uid": g.get("uid") or "", "key": g.get("key") or ""}))
        for action, p in g["paths"]:
            if g.get("key") not in (None, "(null)"):
                out.append(Event(float(ts), "audit.log", "audit_file", f"{action} {p} by {g.get('exe', '?')}", user=who, data={"path": p, "action": action}))
    return out

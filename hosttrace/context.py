"""Shared questions the rules ask: what is new, who was logged in, is there an ordinary reason?"""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import logs
from .archive import FileMeta, Snapshot
from .model import Event, Evidence

TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "python", "python3", "perl", "ruby", "nc", "ncat", "socat"}

# What makes a command line worth a second look: (pattern, meaning, weight).
SIGNS = [
    (r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?\S*\b(ba|da|z|k)?sh\b|\b(ba|z)?sh\s+(-c\s+)?[\"']?(<\(|\$\()\s*(curl|wget)", "downloads something and runs it straight away", 3),
    (r"/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b.*\s-[a-z]*e|mkfifo\b.*\b(nc|ncat|telnet)\b|\bsocat\b.*exec", "opens a network connection to a shell", 3),
    (r"base64\s+(-d|--decode|-D)\b.*\|\s*(ba|da|z)?sh|\beval\b.*base64|echo\s+[A-Za-z0-9+/=]{40,}\s*\|\s*base64\s+-d", "runs or unpacks encoded text", 3),
    (r"(unset\s+HISTFILE|HISTSIZE=0|HISTFILESIZE=0|HISTFILE=/dev/null|history\s+-c|set\s+\+o\s+history|>\s*\S*_history|(rm|shred|truncate|ln)\b.*_history)", "hides or clears command history", 3),
    (r"(rm|shred|truncate|sed\s+-i|>\s*)\S*[^|;&]*/var/log/(auth|secure|syslog|messages|wtmp|btmp|lastlog|audit|journal|apache2|nginx)|journalctl\b.*--(vacuum|rotate)", "edits or clears logs", 3),
    (r"\bld\.so\.preload\b|LD_PRELOAD=", "changes which library is loaded into every program", 3),
    (r"chmod\s+(\S+\s+)*([ugoa]*\+[rwx]*s|[2467][0-7]{3})\b", "gives a program its owner's rights (SUID)", 2),
    (r"(^|[\s=:'\"(>])/(tmp|var/tmp|dev/shm)/\S+", "uses a temporary folder", 1),
    (r"/\.(?!ssh\b|bash|profile|config\b|local\b|cache/(pip|apt|npm)|git\b|zsh|venv|npm|well-known|\.?/|\s|$)[A-Za-z0-9_-]", "uses a hidden file or folder", 1),
    (r"authorized_keys", "touches the list of keys that may log in", 1),
    (r"\b(nohup|setsid|disown)\b", "keeps a program running after logout", 1),
    (r"https?://\d{1,3}(\.\d{1,3}){3}", "downloads from a bare IP address", 2),
    (r"(systemctl\s+(stop|disable|mask)|service\s+\S+\s+stop|(pkill|killall)(?!.*(-HUP|-1\b|-s\s*HUP|-USR)))\b.*\b(auditd|rsyslog|fail2ban|ufw|apparmor|falco|wazuh|clamav)", "stops a security or logging service", 3),
    (r"(cat|less|cp|strings)\s+\S*/etc/shadow\b", "reads the password hashes", 2),
    (r"\buseradd\b.*(-o\b.*-u\s*0|-u\s*0\b)", "creates a second root account", 3),
]
SIGNS = [(re.compile(p, re.I if "HIST" not in p else 0), why, w) for p, why, w in SIGNS]


def signs(text: str) -> tuple[int, list[str]]:
    hits = [(w, why) for rx, why, w in SIGNS if rx.search(text)]
    return sum(w for w, _ in hits), [why for _, why in hits]


def is_hidden(path: str) -> bool:
    """A dot-folder or dot-file where one is unusual."""
    if path.startswith(("/home/", "/root/")):
        return False
    return any(p.startswith(".") and p not in (".", "..") for p in path.split("/")) and \
        not re.search(r"/\.(X11|ICE|XIM|font|Test)-unix|/\.(placeholder|gitignore|htaccess|htpasswd|git|pwd\.lock|well-known|keep|X\d+-lock)(/|$)|/etc/skel/|/etc/cron\.\w+/\.placeholder", path)


@dataclass
class Session:
    user: str
    ip: str
    start: float
    end: float
    event: Event


class Context:
    def __init__(self, suspect: Snapshot, clean: Snapshot | None):
        self.s, self.c = suspect, clean
        self.syslog = logs.syslog_events(suspect)
        self.journal = logs.journal_events(suspect)
        self.web = logs.web_events(suspect)
        self.packages = logs.package_events(suspect)
        self.records, self.blank_records = logs.login_records(suspect)
        self.history, self.undated = logs.history_events(suspect)
        self.audit = logs.audit_events(suspect)
        seen = {(int(e.ts), e.data["pid"], e.text) for e in self.syslog}
        # rsyslog copies the journal, so most journal lines are duplicates.
        self.messages = sorted(self.syslog + [e for e in self.journal if (int(e.ts), e.data["pid"], e.text) not in seen
                                              and (int(e.ts) + 1, e.data["pid"], e.text) not in seen])
        self.logins = [e for e in self.messages if e.kind == "login"]
        self.failed = [e for e in self.messages if e.kind == "login_failed"]
        self.sudo = [e for e in self.messages if e.kind == "sudo"]
        self.sessions = self._sessions()
        self.clean_at = clean.started if clean else suspect.started - 86400 * int(suspect.meta.get("recent_days", 14) or 14)
        self.known_ips = self._known_ips()

    def _sessions(self) -> list[Session]:
        closed: dict[str, list[float]] = {}
        for e in self.messages:
            if e.data["ident"].rsplit("/", 1)[-1] in ("sshd", "sshd-session") and "session closed for user" in e.text:
                closed.setdefault(e.data["pid"], []).append(e.ts)
        out = []
        for e in self.logins:
            end = next((t for t in closed.get(e.data["pid"], []) if t >= e.ts), self.s.started)
            out.append(Session(e.user, e.ip, e.ts, end, e))
        return out

    def _known_ips(self) -> set[str]:
        """Addresses that logged in before the clean snapshot was taken."""
        if not self.c:
            return set()
        old = logs.syslog_events(self.c) + logs.journal_events(self.c)
        return {e.ip for e in old if e.kind == "login"}

    # ---- what changed ----------------------------------------------------
    def is_new(self, path: str) -> bool:
        if self.c:
            return path not in self.c.files
        f = self.s.files.get(path)  # no clean snapshot: recent and not from a package
        return bool(f and f.ctime >= self.clean_at and path not in self.s.owned)

    def changed(self, path: str) -> bool:
        if not self.c or path not in self.c.files or path not in self.s.files:
            return False
        a, b = self.c.files[path], self.s.files[path]
        if a.sha256 and b.sha256:
            return a.sha256 != b.sha256 or (a.mode, a.uid) != (b.mode, b.uid)
        return (a.size, a.mode, a.uid, int(a.mtime)) != (b.size, b.mode, b.uid, int(b.mtime))

    def text_changes(self, prefix: str, pattern: str = "") -> list[tuple[str, list[str], bool]]:
        """(path, added lines, new file?) for collected text files under a prefix."""
        now, before = self.s.rootfs(prefix), self.c.rootfs(prefix) if self.c else {}
        out = []
        for path, text in now.items():
            if pattern and not re.search(pattern, path):
                continue
            old = before.get(path)
            if old == text or (not self.c and not self.is_new(path)):
                continue
            have = set((old or "").splitlines())
            added = [l for l in text.splitlines() if l.strip() and l not in have]
            if added or old is None:
                out.append((path, added, old is None))
        return out

    def when(self, path: str) -> float | None:
        """The time a file's metadata last changed. Harder to fake than the modified time."""
        f = self.s.files.get(path)
        return f.ctime if f else None

    def file_evidence(self, path: str) -> Evidence:
        f = self.s.files.get(path)
        if not f:
            return Evidence("files", path)
        sha = f", sha256 {f.sha256}" if f.sha256 else ""
        return Evidence("files/watched.meta", f"{path}  mode {f.mode:04o}, owner {self.s.user_of(f.uid)}, {f.size} bytes{sha}", f.ctime)

    # ---- ordinary reasons ------------------------------------------------
    def sessions_at(self, ts: float, user: str | None = None) -> list[Session]:
        return [s for s in self.sessions if s.start - 1 <= ts <= s.end + 1 and (user is None or s.user == user)]

    def by_package(self, path: str, ts: float | None) -> str:
        """Installed or updated by its own package at that time? Returns the package log line."""
        if path not in self.s.owned or ts is None:
            return ""
        near = [e for e in self.packages if e.data["package"] == self.s.owned[path] and e.data["action"] in ("install", "upgrade") and -5 <= ts - e.ts <= 600]
        return near[-1].raw if near else ""

    def from_known_address(self, ts: float | None, user: str) -> bool:
        """Did this user, at this time, only have sessions from addresses seen before?"""
        here = self.sessions_at(ts, user) if ts else []
        return bool(here) and all(s.ip in self.known_ips for s in here)

    def by_admin(self, names: list[str], ts: float | None) -> Evidence | None:
        """A command that names the change, typed by someone logged in from an address
        already used before the clean snapshot. Being logged in at the time is not enough.
        The command that names it most exactly wins."""
        if ts is None or not self.known_ips:
            return None
        names = sorted({n for n in names if n and n.count("/") != 1}, key=len, reverse=True)  # "/etc" would match anything
        best = None
        rules = [(len(n), re.compile(rf"(?<![\w.-]){re.escape(n)}(?![\w-]|/\w)")) for n in names]
        for e in self.sudo + self.history:
            cmd = e.data.get("command", e.text)
            if not -2 <= ts - e.ts <= 120:
                continue
            size = next((n for n, rx in rules if rx.search(cmd)), 0)
            if size and self.from_known_address(e.ts, e.user) and (not best or (size, -abs(ts - e.ts)) > best[0]):
                best = ((size, -abs(ts - e.ts)), Evidence(e.source, f"{e.user} from {self.sessions_at(e.ts, e.user)[0].ip}: {cmd}", e.ts))
        return best[1] if best else None

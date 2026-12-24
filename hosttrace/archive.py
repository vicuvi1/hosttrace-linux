"""Read a collector archive without unpacking it, and check its hashes.

Nothing in the archive is trusted: it came from a machine that may be hostile.
Members are read in memory, so a crafted path cannot write outside a folder.
"""
from __future__ import annotations

import hashlib
import re
import tarfile
from dataclasses import dataclass
from pathlib import Path

MAX_MEMBER = 256 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024


class ArchiveError(Exception):
    pass


@dataclass
class FileMeta:
    path: str
    type: str
    mode: int
    uid: int
    gid: int
    size: int
    mtime: float
    ctime: float
    link: str = ""
    sha256: str = ""

    @property
    def executable(self) -> bool:
        return self.type == "f" and bool(self.mode & 0o111)

    @property
    def setid(self) -> bool:
        return self.type == "f" and bool(self.mode & 0o6000)


@dataclass
class Process:
    pid: int
    ppid: int
    uid: str
    start: float
    comm: str
    exe: str
    cwd: str
    cmd: str
    ld: str
    sha256: str


@dataclass
class SshKey:
    path: str
    line: int
    type: str
    sha256: str
    comment: str
    owner: str
    mode: str
    mtime: float
    ctime: float
    options: str

    @property
    def fingerprint(self) -> str:
        import base64
        try:
            return "SHA256:" + base64.b64encode(bytes.fromhex(self.sha256)).decode().rstrip("=")
        except ValueError:
            return "unreadable key"


@dataclass
class Socket:
    proto: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    uid: str
    inode: str
    pid: int = 0


def printable(text: str) -> str:
    """Terminal escape codes in a log line must not reach the analyst's terminal."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "\ufffd", text)


class Snapshot:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.blob: dict[str, bytes] = {}
        total = 0
        try:
            digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
            with tarfile.open(self.path, "r:gz") as tar:
                for m in tar:
                    if not m.isfile():
                        continue
                    total += m.size
                    if m.size > MAX_MEMBER or total > MAX_TOTAL:
                        raise ArchiveError(f"{self.path}: archive is larger than expected, refusing to read it")
                    name = m.name[2:] if m.name.startswith("./") else m.name
                    self.blob[name] = tar.extractfile(m).read()
        except (tarfile.TarError, OSError, EOFError) as e:
            raise ArchiveError(f"cannot read {self.path}: {e}") from e
        if "meta.txt" not in self.blob or "manifest.sha256" not in self.blob:
            raise ArchiveError(f"{self.path} is not a hosttrace archive")
        self.sha256 = digest
        self.meta = dict(l.split("=", 1) for l in self.text("meta.txt").splitlines() if "=" in l)
        self.problems = self._verify()

    # ---- integrity -------------------------------------------------------
    def _verify(self) -> list[str]:
        out, listed = [], set()
        for line in self.text("manifest.sha256").splitlines():
            escaped = line.startswith("\\")
            want, _, name = line.lstrip("\\").partition("  ")
            if escaped:
                name = name.replace("\\n", "\n").replace("\\\\", "\\")
            name = name[2:] if name.startswith("./") else name
            listed.add(name)
            if name not in self.blob:
                out.append(f"listed in the manifest but missing: {name}")
            elif hashlib.sha256(self.blob[name]).hexdigest() != want:
                out.append(f"changed after collection: {name}")
        out += [f"not listed in the manifest: {n}" for n in self.blob if n not in listed and n != "manifest.sha256"]
        return out

    # ---- raw access ------------------------------------------------------
    def text(self, name: str) -> str:
        return self.blob.get(name, b"").decode("utf-8", "replace")

    def data(self, name: str) -> str:
        return self.text("data/" + name)

    def rows(self, name: str, width: int) -> list[list[str]]:
        rows = []
        for line in self.data(name).split("\n"):
            if line:
                f = line.split("\t")
                rows.append((f + [""] * width)[:width])
        return rows

    def rootfs(self, prefix: str = "/") -> dict[str, str]:
        """Collected copies of text files, keyed by their original path."""
        base = "data/rootfs"
        return {n[len(base):]: self.text(n) for n in sorted(self.blob) if n.startswith(base + prefix)}

    def _metas(self, name: str) -> dict[str, FileMeta]:
        parts = self.data(name).split("\0")
        out = {}
        for i in range(0, len(parts) - 1, 2):
            f = parts[i].split("\t", 7)
            if len(f) < 8:
                continue
            try:
                out[f[7]] = FileMeta(f[7], f[0], int(f[1], 8), int(f[2]), int(f[3]), int(f[4]), float(f[5]), float(f[6]), parts[i + 1])
            except ValueError:
                continue
        return out

    def _hashes(self, name: str) -> dict[str, str]:
        return {r[66:]: r[:64] for r in self.data(name).split("\0") if len(r) > 66}

    # ---- parsed views (each computed once) -------------------------------
    def _once(self, key, make):
        cache = self.__dict__.setdefault("_cache", {})
        if key not in cache:
            cache[key] = make()
        return cache[key]

    @property
    def files(self) -> dict[str, FileMeta]:
        def make():
            files = self._metas("files/recent.meta")
            for n in ("files/watched.meta", "files/suid.meta"):
                files.update(self._metas(n))
            for n in ("files/watched.sha256", "files/suid.sha256"):
                for p, h in self._hashes(n).items():
                    if p in files:
                        files[p].sha256 = h
            return files
        return self._once("files", make)

    @property
    def watched(self) -> dict[str, FileMeta]:
        return self._once("watched", lambda: {p: self.files[p] for p in self._metas("files/watched.meta")})

    @property
    def suid(self) -> dict[str, FileMeta]:
        return self._once("suid", lambda: {p: self.files[p] for p in self._metas("files/suid.meta")})

    @property
    def log_files(self) -> dict[str, FileMeta]:
        return self._once("log_files", lambda: self._metas("logs/log_files.meta"))

    @property
    def processes(self) -> dict[int, Process]:
        def make():
            procs = {}
            for f in self.rows("proc/processes", 10):
                try:
                    p = Process(int(f[0]), int(f[1]), f[2], float(f[3]), *f[4:10])
                except ValueError:
                    continue
                procs[p.pid] = p
            # Leave out the collector itself and everything it started.
            try:
                me = int(self.meta.get("collector_pid", 0))
            except ValueError:
                me = 0
            def own(p):
                seen = set()
                while p and p.pid not in seen:
                    if p.pid == me:
                        return True
                    seen.add(p.pid)
                    p = procs.get(p.ppid)
                return False
            return {i: p for i, p in procs.items() if not own(p)}
        return self._once("processes", make)

    @property
    def users(self) -> dict[str, dict]:
        def make():
            out = {}
            for line in self.data("users/passwd").splitlines():
                f = line.split(":")
                if len(f) >= 7:
                    out[f[0]] = {"uid": f[2], "gid": f[3], "home": f[5], "shell": f[6], "line": line}
            for u, state, day, *_ in self.rows("users/shadow_status", 5):
                if u in out:
                    out[u].update(password=state, password_day=day)
            return out
        return self._once("users", make)

    @property
    def groups(self) -> dict[str, set[str]]:
        return self._once("groups", lambda: {f[0]: set(filter(None, f[3].split(","))) for f in (l.split(":") for l in self.data("users/group").splitlines()) if len(f) >= 4})

    @property
    def keys(self) -> list[SshKey]:
        def make():
            out = []
            for f in self.rows("users/authorized_keys", 10):
                try:
                    out.append(SshKey(f[0], int(f[1]), f[2], f[3], f[4], f[5], f[6], float(f[7]), float(f[8]), f[9].strip()))
                except ValueError:
                    continue
            return out
        return self._once("keys", make)

    @property
    def owned(self) -> dict[str, str]:
        """Packaged files and their package, with the merged /usr paths added."""
        def make():
            out = {}
            for pkg, p in self.rows("packages/owned", 2):
                out[p] = pkg
                if re.match(r"/(bin|sbin|lib|lib64)/", p):
                    out["/usr" + p] = pkg
            return out
        return self._once("owned", make)

    @property
    def sockets(self) -> list[Socket]:
        def make():
            owner = {}
            for path, link in self.rows("net/socket_owners", 2):
                m = re.match(r"/proc/(\d+)/fd/", path)
                if m:
                    owner.setdefault(link[8:-1], int(m.group(1)))
            out = []
            for proto in ("tcp", "tcp6", "udp", "udp6"):
                for line in self.data(f"net/{proto}").splitlines()[1:]:
                    f = line.split()
                    if len(f) < 10:
                        continue
                    (lip, lp), (rip, rp) = _addr(f[1]), _addr(f[2])
                    out.append(Socket(proto, lip, lp, rip, rp, _STATE.get(f[3], f[3]), f[7], f[9], owner.get(f[9], 0)))
            return out
        return self._once("sockets", make)

    def user_of(self, uid) -> str:
        return next((n for n, u in self.users.items() if u["uid"] == str(uid)), str(uid))

    @property
    def started(self) -> float:
        from .logs import parse_iso
        return parse_iso(self.meta.get("started_utc", "1970-01-01T00:00:00Z"))

    @property
    def unread(self) -> list[tuple[str, str]]:
        return [tuple((l.split("\t", 1) + [""])[:2]) for l in self.text("unreadable.tsv").splitlines()]


_STATE = {"01": "ESTABLISHED", "02": "SYN_SENT", "0A": "LISTEN", "07": "UNCONNECTED"}


def _addr(s: str) -> tuple[str, int]:
    import ipaddress
    host, port = s.split(":")
    raw = bytes.fromhex(host)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))  # the kernel prints 32-bit words in host order
    ip = ipaddress.ip_address(raw)
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip), int(port, 16)

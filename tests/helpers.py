"""Builds small made-up archives, so that rules can be tested without a lab."""
import hashlib
import io
import tarfile
import tempfile
from pathlib import Path

BASE = {
    "meta.txt": "format=1\nhostname=test01\nstarted_utc={at}\ntimezone=UTC\nutc_offset=+0000\nuid=0\ncollector_pid=999\nrecent_days=14\nsystemd=no\ncontainer=no\n",
    "collection.log": "", "unreadable.tsv": "",
    "data/users/passwd": "root:x:0:0:root:/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\n",
    "data/users/group": "sudo:x:27:ana\n",
}


def meta(path, *, kind="f", mode="644", uid=0, size=10, mtime=0.0, ctime=0.0, link=""):
    return f"{kind}\t{mode}\t{uid}\t0\t{size}\t{mtime}\t{ctime}\t{path}\0{link}\0"


def archive(files: dict, at="2026-03-01T12:00:00Z", manifest=True) -> Path:
    content = {k: v.format(at=at) if k == "meta.txt" else v for k, v in {**BASE, **files}.items()}
    blobs = {k: v if isinstance(v, bytes) else v.encode() for k, v in content.items()}
    if manifest:
        blobs["manifest.sha256"] = "".join(f"{hashlib.sha256(b).hexdigest()}  ./{n}\n" for n, b in blobs.items()).encode()
    path = Path(tempfile.mkdtemp()) / "a.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, b in blobs.items():
            info = tarfile.TarInfo("./" + name)
            info.size = len(b)
            tar.addfile(info, io.BytesIO(b))
    return path

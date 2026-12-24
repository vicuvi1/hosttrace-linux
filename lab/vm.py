"""The VM half of the lab, for traces that need a real systemd, journal and audit log.

One Ubuntu server boots from a disposable copy of the official cloud image. The
"attacker" and the "administrator" are network namespaces inside the same VM, each
with its own address, so nothing ever attacks the machine that runs the lab. QEMU
gives the VM no route out (restrict=on). Uses KVM when it is available and falls
back to emulation, which is several times slower.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent
CACHE = LAB.parent / ".vm-cache"
IMAGE_URL = "https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img"
IMAGE_SHA256 = "ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2"

USER_DATA = """#cloud-config
hostname: {hostname}
timezone: {timezone}
ssh_pwauth: true
users:
  - name: labctl
    uid: 1999
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys: ["{key}"]
write_files:
  - path: /etc/hosttrace-lab
    content: "throwaway hosttrace lab machine\\n"
"""


DOWNLOAD = threading.Lock()  # scenarios run in parallel, but share one download


def fetch_image() -> Path:
    CACHE.mkdir(exist_ok=True)
    img = CACHE / f"{IMAGE_SHA256[:16]}.img"
    if not img.exists():
        print("[lab] downloading the Ubuntu cloud image", flush=True)
        part = img.with_suffix(".part")
        h = hashlib.sha256()
        with urllib.request.urlopen(IMAGE_URL, timeout=60) as src, open(part, "wb") as dst:
            while chunk := src.read(1 << 20):
                h.update(chunk)
                dst.write(chunk)
        if h.hexdigest() != IMAGE_SHA256:
            part.unlink()
            raise RuntimeError("the downloaded cloud image has the wrong SHA-256")
        part.rename(img)
    return img


def fetch_debs() -> Path:
    debs = CACHE / "debs"
    if not list(debs.glob("auditd*.deb")):
        args = shlex.split(os.environ.get("HOSTTRACE_BUILD_ARGS", ""))
        if os.environ.get("HOSTTRACE_BASE_IMAGE"):
            args += ["--build-arg", f"BASE_IMAGE={os.environ['HOSTTRACE_BASE_IMAGE']}"]
        subprocess.run(["docker", "build", "-q", *args, "-t", "hosttrace-lab-debs", str(LAB / "images/debs")], check=True, stdout=subprocess.DEVNULL)
        cid = subprocess.run(["docker", "create", "hosttrace-lab-debs"], check=True, capture_output=True, text=True).stdout.strip()
        shutil.rmtree(debs, ignore_errors=True)
        subprocess.run(["docker", "cp", "-q", f"{cid}:/debs", str(debs)], check=True)
        subprocess.run(["docker", "rm", cid], check=True, stdout=subprocess.DEVNULL)
    return debs


class VmLab:
    def __init__(self, sc: dict, out: Path):
        from run import WEAK_PASSWORD, addresses
        self.sc, self.out, self.dir, self.truth = sc, out, LAB / "scenarios" / sc["id"], []
        self.net, self.weak = addresses(sc["slot"]), WEAK_PASSWORD
        self.tmp = Path(tempfile.mkdtemp(prefix="hosttrace-vm-"))
        self.qemu = None

    # ---- talking to the VM -------------------------------------------------
    def ssh(self, command: str, *, data=None, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600, check=True):
        r = subprocess.run(["ssh", "-p", str(self.port), "-i", self.tmp / "key", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                            "-o", "ConnectTimeout=10", "-o", "IdentitiesOnly=yes", "labctl@127.0.0.1", command], stdin=data or subprocess.DEVNULL, stdout=stdout, stderr=stderr, timeout=timeout)
        if check and r.returncode:
            raise RuntimeError(f"{self.sc['id']}: in the VM, exit {r.returncode}: {command[:200]}\n{(r.stdout or b'').decode(errors='replace')[-3000:]}")
        return (r.stdout or b"").decode(errors="replace") if stdout == subprocess.PIPE else r.returncode

    def push(self):
        """Put the scripts in place. They are removed again before every collection."""
        with tempfile.TemporaryFile() as t:
            subprocess.run(["tar", "-C", LAB, "-cf", "-", "lib", f"scenarios/{self.sc['id']}"], stdout=t, check=True)
            t.seek(0)
            self.ssh(f"sudo mkdir -p /lab && sudo tar -C /lab -xf - && sudo ln -sfn scenarios/{self.sc['id']} /lab/scenario", data=t)

    def pull_scripts(self):
        self.ssh("sudo rm -rf /lab")

    def env(self, target_ip="", home="/root"):
        n = self.net
        e = {"TARGET_IP": target_ip, "ADMIN_IP": n["ADMIN_IP"], "ADMIN_IP2": n["ADMIN_IP2"], "ATTACKER_IP": n["ATTACKER_IP"], "ATTACKER_IP2": n["ATTACKER_IP2"],
             "LAB_TZ": self.sc["timezone"], "LAB_WEAK_PASSWORD": self.weak, "LAB_HOME": home, "HOME": home}
        return "".join(f"export {k}={shlex.quote(v)}\n" for k, v in e.items())

    def as_root(self, env: str, command: str) -> str:
        """The settings go in through stdin. On the command line sudo would log them, and the
        attacker's address would be in the server's own log before the attack."""
        with tempfile.TemporaryFile() as t:
            t.write(f"{env}exec {command} </dev/null\n".encode())
            t.seek(0)
            return self.ssh("sudo bash -s", data=t)

    def script(self, where: str, script: str, *args, target_ip=""):
        home = f"/run/hosttrace-lab/{where}" if where != "target" else "/root"
        ns = f"ip netns exec {where} " if where != "target" else ""
        out = self.as_root(self.env(target_ip, home), f"{ns}bash {script} {' '.join(args)}")
        self.truth += [l[6:] for l in out.splitlines() if l.startswith("TRUTH\t")]

    # ---- the steps run.py calls ----------------------------------------------
    def up(self):
        with DOWNLOAD:
            image, debs = fetch_image(), fetch_debs()
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", str(image), "-F", "qcow2", str(self.tmp / "disk.qcow2"), "12G"], check=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "labctl", "-f", str(self.tmp / "key")], check=True)
        seed = self.tmp / "seed"
        seed.mkdir()
        (seed / "meta-data").write_text(f"instance-id: {self.sc['id']}\n")
        (seed / "user-data").write_text(USER_DATA.format(hostname=self.sc["hostname"], timezone=self.sc["timezone"], key=(self.tmp / "key.pub").read_text().strip()))
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
        self.accel = "kvm" if kvm else "emulation"
        self.qemu = subprocess.Popen(["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if kvm else "tcg,thread=multi", "-cpu", "host" if kvm else "max", "-smp", "2", "-m", "2048",
            "-display", "none", "-serial", f"file:{self.out / 'vm-console.log'}", "-smbios", "type=1,product=hosttrace-lab",
            "-drive", f"file={self.tmp / 'disk.qcow2'},if=virtio,cache=unsafe",
            "-drive", f"driver=raw,file.driver=vvfat,file.dir={seed},file.label=cidata,if=virtio,readonly=on",
            "-netdev", f"user,id=n,restrict=on,hostfwd=tcp:127.0.0.1:{self.port}-:22", "-device", "virtio-net-pci,netdev=n"], stdout=subprocess.DEVNULL, stderr=open(self.out / "vm-qemu.log", "w"))
        end = time.time() + (180 if kvm else 900)
        while time.time() < end:
            if self.qemu.poll() is not None:
                raise RuntimeError("QEMU stopped: " + (self.out / "vm-qemu.log").read_text()[-500:])
            try:
                if self.ssh("true", check=False, timeout=30) == "" and self.ssh("cloud-init status --wait >/dev/null 2>&1; echo up", timeout=600).strip().endswith("up"):
                    break
            except (subprocess.TimeoutExpired, RuntimeError):
                pass
            time.sleep(3)
        else:
            raise RuntimeError("the VM did not come up in time")
        with tempfile.TemporaryFile() as t:
            subprocess.run(["tar", "-C", debs, "-cf", "-", "."], stdout=t, check=True)
            t.seek(0)
            self.ssh("mkdir -p /tmp/debs && tar -C /tmp/debs -xf - && sudo dpkg -i /tmp/debs/*.deb && rm -rf /tmp/debs", data=t)
        self.push()
        self.as_root(self.env(), "bash /lab/lib/setup_vm.sh")
        self.pull_scripts()

    def normal(self, phase):
        self.push()
        own = (self.dir / "normal.sh").exists()
        self.script("admin", "/lab/scenario/normal.sh" if own else "/lab/lib/normal.sh", phase, target_ip=self.net["TARGET_CORP"])
        self.pull_scripts()

    def attack(self):
        if (self.dir / "attack.sh").exists():
            self.push()
            self.script("attacker", "/lab/scenario/attack.sh", target_ip=self.net["TARGET_WAN"])
            self.pull_scripts()

    def verify(self):
        if (self.dir / "verify.sh").exists():
            with open(self.dir / "verify.sh") as f:
                self.ssh("sudo bash -s", data=f)

    def collect(self, name):
        with open(LAB.parent / "collector/hosttrace-collect.sh") as script, open(self.out / f"{name}.tar.gz", "wb") as dest, open(self.out / f"{name}.collector.log", "w") as log:
            self.ssh("sudo bash -s -- -o - --step-timeout 400", data=script, stdout=dest, stderr=log, timeout=1500)
        (self.out / "vm.json").write_text(json.dumps({"acceleration": self.accel, "image": IMAGE_URL}) + "\n")

    def down(self):
        if self.qemu and self.qemu.poll() is None:
            self.qemu.terminate()
            self.qemu.wait(20)
        shutil.rmtree(self.tmp, ignore_errors=True)

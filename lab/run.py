#!/usr/bin/env python3
"""Build a scenario, run it, collect evidence before and after, and tear it down.

    python3 lab/run.py 01-ssh-bruteforce            one scenario
    python3 lab/run.py --all                        every scenario (containers in parallel)

Results go to out/<scenario>/: clean.tar.gz, suspect.tar.gz, ground_truth.log and
vars.json. This script starts containers or a VM. It never runs an attack script
on this machine, and the attack scripts refuse to run outside the lab as well.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
COLLECTOR = ROOT / "collector" / "hosttrace-collect.sh"
SCENARIOS = LAB / "scenarios"
WEAK_PASSWORD = "deploy123"  # lab-only, guessed on purpose in scenario 01


def sh(cmd, check=True, **kw):
    r = subprocess.run([str(c) for c in cmd], **kw)
    if check and r.returncode:
        raise RuntimeError(f"command failed ({r.returncode}): {shlex.join(map(str, cmd))[:300]}")
    return r


def quiet(cmd):
    return subprocess.run([str(c) for c in cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def load(name: str) -> dict:
    return json.loads((SCENARIOS / name / "scenario.json").read_text())


def build_images(names):
    """HOSTTRACE_BASE_IMAGE and HOSTTRACE_BUILD_ARGS exist for networks with a proxy."""
    extra = shlex.split(os.environ.get("HOSTTRACE_BUILD_ARGS", ""))
    base = os.environ.get("HOSTTRACE_BASE_IMAGE")
    if base:
        extra += ["--build-arg", f"BASE_IMAGE={base}"]
    wanted = ["target", "client"] + (["web"] if "web" in names else [])
    for image in wanted:
        print(f"[lab] building image {image}", flush=True)
        sh(["docker", "build", "-q", *extra, "-t", f"hosttrace-lab-{image}", LAB / "images" / image], stdout=subprocess.DEVNULL)


def addresses(slot: int) -> dict:
    """Each scenario gets its own slice of the address blocks reserved for documentation."""
    n = slot * 16
    return {
        "corp": f"192.0.2.{n}/28", "wan": f"203.0.113.{n}/28",
        "TARGET_CORP": f"192.0.2.{n + 2}", "TARGET_WAN": f"203.0.113.{n + 2}",
        "ADMIN_IP": f"192.0.2.{n + 10}", "ADMIN_IP2": f"192.0.2.{n + 11}", "ATTACKER_IP": f"203.0.113.{n + 10}", "ATTACKER_IP2": f"203.0.113.{n + 11}",
    }


class ContainerLab:
    def __init__(self, sc: dict, out: Path):
        self.sc, self.out = sc, out
        self.dir = SCENARIOS / sc["id"]
        self.p = f"hosttrace-{sc['id']}"
        self.net = addresses(sc["slot"])
        self.image = f"hosttrace-lab-{sc.get('image', 'target')}"
        self.truth = []

    def env(self, target_ip):
        n = self.net
        e = {"TARGET_IP": target_ip, "ADMIN_IP": n["ADMIN_IP"], "ADMIN_IP2": n["ADMIN_IP2"], "ATTACKER_IP": n["ATTACKER_IP"],
             "ATTACKER_IP2": n["ATTACKER_IP2"], "LAB_TZ": self.sc["timezone"], "LAB_WEAK_PASSWORD": WEAK_PASSWORD}
        return [x for k, v in e.items() for x in ("-e", f"{k}={v}")]

    def execute(self, box, script, *args, target_ip="", required=True):
        r = subprocess.run(["docker", "exec", *self.env(target_ip), f"{self.p}-{box}", "bash", script, *args],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=240)
        self.truth += [l[6:] for l in r.stdout.splitlines() if l.startswith("TRUTH\t")]
        if required and r.returncode:
            raise RuntimeError(f"{self.sc['id']}: {box}:{script} exited {r.returncode}\n{r.stdout[-3000:]}")

    def up(self):
        self.down()
        own = self.dir / "Dockerfile"
        if own.exists():
            self.image = f"hosttrace-lab-{self.sc['id']}"
            sh(["docker", "build", "-q", *shlex.split(os.environ.get("HOSTTRACE_BUILD_ARGS", "")), "-t", self.image, self.dir], stdout=subprocess.DEVNULL)
        client = "hosttrace-lab-client"
        if (self.dir / "client.Dockerfile").exists():  # an attacker machine with extra files on it
            client = f"hosttrace-lab-{self.sc['id']}-client"
            sh(["docker", "build", "-q", *shlex.split(os.environ.get("HOSTTRACE_BUILD_ARGS", "")), "-t", client, "-f", self.dir / "client.Dockerfile", self.dir], stdout=subprocess.DEVNULL)
        for kind in ("corp", "wan"):  # --internal: no route out of the lab
            sh(["docker", "network", "create", "--internal", "--subnet", self.net[kind], f"{self.p}-{kind}"], stdout=subprocess.DEVNULL)
        run = ["docker", "run", "-d", "--init"]
        sh([*run, "--name", f"{self.p}-target", "--hostname", self.sc["hostname"], "--shm-size", "128m",
            "--network", f"{self.p}-corp", "--ip", self.net["TARGET_CORP"], self.image], stdout=subprocess.DEVNULL)
        sh(["docker", "network", "connect", "--ip", self.net["TARGET_WAN"], f"{self.p}-wan", f"{self.p}-target"])
        for box, kind, ip in (("admin", "corp", "ADMIN_IP"), ("attacker", "wan", "ATTACKER_IP")):
            sh([*run, "--name", f"{self.p}-{box}", "--hostname", box, "--cap-add", "NET_ADMIN",
                "--network", f"{self.p}-{kind}", "--ip", self.net[ip], client if box == "attacker" else "hosttrace-lab-client"], stdout=subprocess.DEVNULL)
        for box, ip in (("attacker", "ATTACKER_IP2"), ("admin", "ADMIN_IP2")):
            sh(["docker", "exec", f"{self.p}-{box}", "ip", "addr", "add", f"{self.net[ip]}/28", "dev", "eth0"])
        for box in ("target", "admin", "attacker"):
            sh(["docker", "exec", f"{self.p}-{box}", "mkdir", "-p", "/lab"])
            sh(["docker", "cp", "-q", LAB / "lib", f"{self.p}-{box}:/lab/lib"])
            sh(["docker", "cp", "-q", self.dir, f"{self.p}-{box}:/lab/scenario"])
        # One key for the administrator, and one that a scenario may treat as stolen. Both are new in every run.
        for box, key, comment in (("admin", "id_ed25519", "ana@workstation"), ("attacker", "stolen_key", "backup@workstation")):
            sh(["docker", "exec", f"{self.p}-{box}", "sh", "-c", f"mkdir -p -m 700 /root/.ssh && ssh-keygen -q -t ed25519 -N '' -C {comment} -f /root/.ssh/{key}"])
            pub = sh(["docker", "exec", f"{self.p}-{box}", "cat", f"/root/.ssh/{key}.pub"], stdout=subprocess.PIPE).stdout
            sh(["docker", "exec", "-i", f"{self.p}-target", "tee", f"/lab/{'admin' if box == 'admin' else 'stolen'}.pub"], input=pub, stdout=subprocess.DEVNULL)
        self.execute("target", "/lab/lib/setup_common.sh")
        # The attack script must not be lying around on the server it attacks.
        sh(["docker", "exec", f"{self.p}-target", "rm", "-rf", "/lab"])

    def normal(self, phase):
        own = self.dir / "normal.sh"
        self.execute("admin", "/lab/scenario/normal.sh" if own.exists() else "/lab/lib/normal.sh", phase, target_ip=self.net["TARGET_CORP"])

    def attack(self):
        if (self.dir / "attack.sh").exists():
            self.execute("attacker", "/lab/scenario/attack.sh", target_ip=self.net["TARGET_WAN"])

    def verify(self):
        """Check with plain commands that the traces exist, so a failed attack cannot pass as a missed finding."""
        script = self.dir / "verify.sh"
        if script.exists():
            sh(["docker", "exec", "-i", f"{self.p}-target", "bash", "-s"], stdin=open(script))

    def collect(self, name):
        with open(COLLECTOR) as script, open(self.out / f"{name}.tar.gz", "wb") as dest, open(self.out / f"{name}.collector.log", "w") as log:
            sh(["docker", "exec", "-i", f"{self.p}-target", "bash", "-s", "--", "-o", "-"], stdin=script, stdout=dest, stderr=log)

    def down(self):
        quiet(["docker", "rm", "-f", *(f"{self.p}-{b}" for b in ("target", "admin", "attacker"))])
        quiet(["docker", "network", "rm", f"{self.p}-corp", f"{self.p}-wan"])


def run_scenario(name: str, outroot: Path, keep=False) -> Path:
    sc = load(name)
    out = outroot / name
    out.mkdir(parents=True, exist_ok=True)
    if sc["platform"] == "vm":
        from vm import VmLab as Lab  # noqa: PLC0415
    else:
        Lab = ContainerLab
    lab = Lab(sc, out)
    t0 = time.time()
    say = lambda m: print(f"[{name}] {time.time() - t0:5.0f}s  {m}", flush=True)  # noqa: E731
    try:
        say(f"starting {sc['platform']}"); lab.up()
        say("normal activity"); lab.normal("before")
        say("clean snapshot"); lab.collect("clean")
        time.sleep(1.5)
        say("attack and normal activity"); lab.attack(); lab.normal("after"); lab.verify()
        say("evidence collection"); lab.collect("suspect")
    finally:
        if not keep:
            lab.down()
    (out / "ground_truth.log").write_text("\n".join(lab.truth) + "\n" if lab.truth else "")
    (out / "vars.json").write_text(json.dumps({k: v for k, v in lab.net.items() if k.isupper()}, indent=1) + "\n")
    say("done")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenario", nargs="*")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--platform", choices=["container", "vm"], help="with --all, only this kind")
    ap.add_argument("--out", type=Path, default=ROOT / "out")
    ap.add_argument("--jobs", type=int, default=3, help="containers scenarios to run at once")
    ap.add_argument("--keep", action="store_true", help="leave the machines running for a look around")
    ap.add_argument("--no-build", action="store_true")
    a = ap.parse_args()
    names = [Path(s).name for s in a.scenario]
    if a.all:
        names = sorted(p.parent.name for p in SCENARIOS.glob("*/scenario.json"))
    if a.platform:
        names = [n for n in names if load(n)["platform"] == a.platform]
    if not names:
        ap.error("name a scenario or use --all")
    boxes = [n for n in names if load(n)["platform"] == "container"]
    if boxes and not a.no_build:
        build_images({load(n).get("image", "target") for n in boxes})
    failed = []
    with ThreadPoolExecutor(max(1, a.jobs)) as pool:
        jobs = {n: pool.submit(run_scenario, n, a.out, a.keep) for n in names}
        for n, j in jobs.items():
            try:
                j.result()
            except Exception as e:  # report every failure, not only the first
                failed.append(n); print(f"[{n}] FAILED: {e}", file=sys.stderr)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

# hosttrace-linux

[![ci](https://github.com/vicuvi1/hosttrace-linux/actions/workflows/ci.yml/badge.svg)](https://github.com/vicuvi1/hosttrace-linux/actions/workflows/ci.yml)

**Was this Linux server hacked, how did they get in, what did they change, and what do I do now?**

hosttrace collects evidence from a Linux server without changing its files, compares it with a clean snapshot of the same server on another machine, and writes one report that answers those four questions.

![Report for a server whose SSH password was guessed](docs/img/report-desktop.png)

> **All incidents here are lab simulations, not real cases.** The attacks run in throwaway containers and virtual machines, with harmless stand-ins instead of malware. This project was built with AI assistance.

## Results

An alert is a finding of medium severity or higher.

| Lab server | Runs in | Expected findings found | Alerts | Verdict |
|---|---|---|---|---|
| Clean, busy server (control) | container | none expected | 2 | Not clear |
| SSH password guessing, then a new key | container | 6 of 6 | 7 | Compromised |
| Web shell through an upload form | container | 6 of 6 | 4 | Compromised |
| Scheduled jobs that come back | container | 6 of 6 | 6 | Compromised |
| Fake systemd service, edited logs | virtual machine | 5 of 5 | 8 | Compromised |
| **Held back:** contractor's stolen key | container | **5 of 8** | 6 | Compromised |
| **Held back:** second clean server | virtual machine | none expected | **4** | Not clear |

- **Held-back test:** the rules were frozen, then two new servers were written and run once. The tool found **5 of 8** traces on the attacked one and raised **4 false alerts** on the clean one. Its verdict was "compromised" for the first and "not clear, a person should look" for the second. [What it missed and why](docs/RESULTS.md).
- The held-back test was not blind: the same author wrote the rules and the scenarios.
- The first five rows were used to build the rules, so they show that the tool works as designed, not how well it finds unknown attacks.

## Read a case

| Incident report | How they got in |
|---|---|
| [app01](reports/01-ssh-bruteforce/README.md) | Guessed SSH password, then a new key for root |
| [web01](reports/02-web-shell/README.md) | Script uploaded through a careless website form |
| [ops01](reports/04-systemd-service/README.md) | Leaked password, then a fake system service and edited logs |

Each one has a summary, timeline, evidence, root cause, scope, containment, recovery and open questions. The evidence is in [`evidence/`](evidence), so you can check every line.

## Try it

You need Python 3.10 or newer. There is nothing to install.

```bash
git clone https://github.com/vicuvi1/hosttrace-linux.git && cd hosttrace-linux
```

Analyse stored evidence, then open `/tmp/web01/report.html` in a browser:

```bash
python3 -m hosttrace analyse evidence/02-web-shell/suspect.tar.gz --clean evidence/02-web-shell/clean.tar.gz -o /tmp/web01
```

See every command the collector would run, without running any:

```bash
bash collector/hosttrace-collect.sh --explain
```

Collect from a server over SSH, without storing anything on its disk. Do it once while the server is healthy, and again when you suspect something:

```bash
ssh root@server 'bash -s -- -o -' < collector/hosttrace-collect.sh > server.tar.gz
```

Only use it on systems you own or are allowed to examine. Archives hold logs, user names and command history, so treat them as confidential.

## How it works

1. **Collect.** One Bash script gathers accounts, SSH keys, `sudo` rules, scheduled jobs, services, processes, connections, SUID files, changed files, history, logins, logs and package checks. It writes one archive with SHA-256 hashes, a log of every step and a list of what it could not read. [Every command, explained](docs/COLLECTOR.md).
2. **Compare.** The analyser works offline and uses only the Python standard library. It checks the hashes, compares both archives, and tests whether a package or a known administrator explains each change.
3. **Report.** Every finding shows its evidence, ATT&CK technique, confidence, an innocent explanation and the next check. One timeline merges all sources in UTC and marks silent periods in the logs.

The report is a single HTML file that loads nothing from the internet and works on a phone.

<img src="docs/img/report-mobile.png" width="300" alt="The same report on a phone">

**It never collects** password hashes or private keys. It records only that they exist and when they changed. `tests/readonly.sh` plants fake secrets, runs the collector, and checks that none reached the archive and that no file changed.

## What it cannot see

A compromised server can lie to any tool that runs on it. Kernel rootkits, wiped logs and attacks that lived only in memory can all go unnoticed. "No signs found" does not mean clean. LD_PRELOAD hijacking has a rule, but it was only tested with made-up input, never in the lab. [All known limits](docs/LIMITS.md).

## Run the lab

The container scenarios need Docker. The virtual machine scenarios need QEMU and `ssh-keygen`, and are slow without KVM (about 10 minutes instead of 2). Use a Linux machine.

```bash
python3 lab/run.py --all
```

```bash
python3 lab/evaluate.py
```

Attack scripts refuse to start outside the lab: they look for a marker file and for proof that they are in a container or the lab's own virtual machine. The lab networks have no way out, and download addresses end in `.invalid`, which never resolves. The systemd scenario and the second clean server use a virtual machine, because containers have no real systemd, journal or audit log.

[GitHub Actions](.github/workflows/ci.yml) builds everything and fails if an expected finding is missed, a time is wrong by more than 15 seconds, a secret reaches an archive or the first clean server raises more than 3 alerts. For the two held-back servers it fails only if something found in the first run is no longer found.

## What is where

| Folder | Content |
|---|---|
| `collector/` | The evidence collector |
| `hosttrace/` | The analyser: parsing, rules, timeline, report |
| `lab/` | Scenarios, expected findings, runner and evaluation |
| `evidence/`, `reports/` | Stored evidence and the three incident reports |
| `docs/` | Collector commands, results, limits |
| `tests/` | Unit tests and the read-only check |

The report uses the typeface Atkinson Hyperlegible Next under the [Open Font License](hosttrace/assets/FONT-LICENSE.txt).

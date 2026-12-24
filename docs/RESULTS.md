# Results, good and bad

All numbers come from the lab. An alert is a finding of medium severity or higher. To get them yourself:

```bash
python3 lab/run.py --all
```

```bash
python3 lab/evaluate.py
```

The same two steps run in [GitHub Actions](https://github.com/vicuvi1/hosttrace-linux/actions/workflows/ci.yml) on every push, and the log shows the table.

## Scenarios the rules were built on

| Lab server | Runs in | Expected findings found | Alerts | Verdict |
|---|---|---|---|---|
| Clean, busy server (control) | container | none expected | 2 | Not clear |
| SSH password guessing, then a new key | container | 6 of 6 | 7 | Compromised |
| Web shell through an upload form | container | 6 of 6 | 4 | Compromised |
| Scheduled jobs that come back | container | 6 of 6 | 6 | Compromised |
| Fake systemd service, edited logs | virtual machine | 5 of 5 | 8 | Compromised |

These numbers show that the tool does what it was built to do. **They do not show how well it finds unknown attacks**, because the rules were adjusted until these scenarios passed. The clean server was tuned in the same way: at first it raised 4 alerts and was wrongly called compromised.

## Held-back tests

The rules were frozen in commit [`cdd0892`](https://github.com/vicuvi1/hosttrace-linux/commit/cdd0892). After that, two new servers were written, together with what should be found ([`87a6a1a`](https://github.com/vicuvi1/hosttrace-linux/commit/87a6a1a)). Their first run was in public: [run 51592302265](https://github.com/vicuvi1/hosttrace-linux/actions/runs/51592302265). No rule has changed since.

**This was not a blind test.** The same author wrote the rules and the scenarios, and knew the rules while writing them. An independent author would probably find more gaps.

### A contractor's stolen key: 5 of 8 found

The server was correctly called compromised, with 6 alerts. Three traces were missed.

| Expected | Result |
|---|---|
| Contractor's key used from a new address | Found |
| Root login from a second new address | Found |
| SSH told to look for keys in another folder | Found |
| The second key itself, outside any home folder | Found |
| System account given a shell and a password | Found |
| Program started by every package update | **Missed.** No rule reads `/etc/apt/apt.conf.d`. The new file is in the timeline, but nothing points to it |
| Fake `sudo` placed ahead of the real one | **Missed.** The change to `.bashrc` was listed as low severity, below the alert line |
| Website packed into a hidden archive | **Missed.** The archive was listed as low severity. The `tar` command did raise an alert, but as a suspicious command, not as data being collected |

### A clean server the rules had never seen: 4 false alerts

The verdict was "Not clear", not "compromised", but it raised 4 alerts, twice as many as the tuned clean server.

| Alert | What really happened |
|---|---|
| High: First login as joao from a new address | A colleague's first day on this server |
| High: Suspicious commands by joao | The colleague tested the new status page with `curl http://127.0.0.1:8080`. The rule against downloads from bare IP addresses does not know that this is the server itself |
| Medium: New listening port 8080/tcp | The administrator installed a service |
| Medium: New SSH key can log in as ana | The administrator replaced their own key |

Two of these are rated high, which is too strong. They push each other up: the unknown address makes the command look worse, and the command makes the login look worse. In practice, someone would have to ask joao and ana.

### What I would change next

1. Read package manager hooks, and other places that start programs, such as `udev` rules.
2. Raise a `PATH` change when a program in the new folder has the same name as a system command.
3. Ignore requests to the server itself in the rule about bare IP addresses.
4. Rate a first login from the office network lower than one from the internet.

These are not done yet. Once they are, this test can no longer count as held back, and a new one is needed.

## A mistake found along the way

The first version of the virtual machine lab wrote the attacker's address into the server's own `sudo` log before the attack. The attacker's clean-up then deleted those lines too, and the tool reported it as a critical finding. It looked impressive and was wrong: a real server would not have had those lines. The lab was fixed, the evidence was collected again, and `lab/evaluate.py` now fails if the attacker's address appears in a clean snapshot. The held-back run above was made before that fix. The stolen-key server is a container and was not affected. The second clean server is a virtual machine, and [a run after the fix](https://github.com/vicuvi1/hosttrace-linux/actions/runs/51593630181) gave the same 4 alerts. The evidence stored in `evidence/05-held-back` and `evidence/06-clean-unseen` comes from a later run with the same rules, and it gives the same result as the first run.

# hosttrace

**hosttrace shows whether a Linux server was hacked, how the attacker got in, what they changed and what to do next, so you can act on evidence instead of guesses.**

[Project page](https://vicuvi1.github.io/hosttrace-linux/) | [Four examples](docs/EXAMPLES.md) | [Three incident reports](#three-incident-reports) | [Results, good and bad](docs/RESULTS.md)

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/verdict-mobile-dark.png">
  <source media="(max-width: 600px)" srcset="docs/img/verdict-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/verdict-dark.png">
  <img src="docs/img/verdict-light.png" width="900" alt="Report page for the server app01. Headline: Was app01 hacked? Yes. The evidence points to a compromise. Below it, a chart like a paper strip recorder shows logins, commands, files and programs over 25 seconds. Red marks and seven numbered alerts cluster near the end.">
</picture>

<sub>**The report for one attacked server.** Watch the red marks: five bursts of password guesses, one login that works, then the changes. Each numbered tag opens its evidence.</sub>

> **Everything here is a lab simulation, not a real incident.** The attacks use harmless stand-ins and run in throwaway containers and virtual machines. No public data sets or real victims' data are used. The project was built with AI assistance.

## What it proves in 30 seconds

- **It answers the main question.** Five lab servers were broken into, and all five were called compromised. Two were healthy, and for both it said "not clear, a person should look".
- **It found all 23 planted traces** on the four attacked servers it was developed with.
- **It finds deleted evidence.** On one server the attacker wiped their login from the log. Two other records still had it.
- **Its weak spot: new tricks.** On an attacked server built after the rules were frozen, it found only **5 of 8** traces. On a new healthy server it raised **4 false alarms**. [What went wrong](docs/EXAMPLES.md#3-what-the-tool-missed)

## One case, start to finish

**The input.** Two archives from a server called app01. One is from a normal day, the other from after something looked wrong.

```console
$ python3 -m hosttrace analyse evidence/01-ssh-bruteforce/suspect.tar.gz \
    --clean evidence/01-ssh-bruteforce/clean.tar.gz -o out/app01
Yes. The evidence points to a compromise.
  Way in: A guessed password. 203.0.113.26 tried SSH passwords and got in as deploy at
          2026-12-24 13:08:29 UTC (F01).
  ID  Severity Confidence Finding
  F01 critical high       Login as deploy succeeded after 25 failures from 203.0.113.26
                          T1110.001 T1078
  F02 critical high       Unusual running program kworkerd (PID 1238)  T1070.004 T1036
                          T1564.001 T1036.005
  F03 high     high       New SSH key can log in as deploy  T1098.004
  F04 high     high       Suspicious commands by deploy  T1059.004
  F05 high     high       New SSH key can log in as root  T1098.004
  F06 high     high       First login as root from 203.0.113.27  T1078 T1021.004
  F07 high     medium     Suspicious commands by root  T1059.004
  F08 low      high       Password guessing over SSH from 203.0.113.26  T1110.001
Report: out/app01/report.html
```

**What it found.** Someone guessed the password of the account `deploy`, added their own SSH keys, and came back as `root` from a second address.

**The evidence.** F02 is the strangest finding. A program is running, but its file is gone:

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/finding-mobile-dark.png">
  <source media="(max-width: 600px)" srcset="docs/img/finding-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/finding-dark.png">
  <img src="docs/img/finding-light.png" width="900" alt="Finding F02, critical: Unusual running program kworkerd. The evidence shows process 1238 running as root from a deleted file in /var/tmp/.cache. Next to it are the reasons it stands out, the confidence, an innocent explanation, the next check and the ATT&amp;CK techniques.">
</picture>

<sub>**One finding, opened.** Notice "It could be innocent" and "Check next". Every finding has both, so you can prove the tool wrong.</sub>

**What to do next.** Isolate the server but leave it running, because a reboot would lose that program. Save a copy of it, remove the two unknown keys, then rebuild the server. The [incident report](reports/01-ssh-bruteforce/README.md) has the full plan.

## Two-minute walkthrough

For a demo or an interview. Open the [app01 report](reports/01-ssh-bruteforce/report.html) from your copy of the repository and follow along.

1. **The question (15 seconds).** "A server behaves strangely. Was it hacked? My tool compares it with a snapshot from a healthy day."
2. **The answer (20 seconds).** Show the headline and the chart. "Five bursts of guesses, one login that works, then the changes."
3. **One finding (30 seconds).** Click F02. "This program runs, but its file was deleted. Here is the evidence, an innocent explanation, and what I would check next."
4. **The timeline (20 seconds).** Search for `203.0.113.27`. "The attacker came back from a second address, as root, with the key they had planted."
5. **The response (15 seconds).** Scroll to "What do I do now?". "Save evidence first, then isolate, then rebuild."
6. **The honest part (20 seconds).** "The rules were frozen before a test on a new attack. It found 5 of 8 traces, and that is published. I built this with an AI assistant, and I can explain how each part works."

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/demo-mobile-dark.gif">
  <source media="(max-width: 600px)" srcset="docs/img/demo-mobile-light.gif">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/demo-dark.gif">
  <img src="docs/img/demo-light.gif" width="900" alt="Recording: the analyse command runs in a terminal and prints eight findings, the report opens in a browser, finding F02 is opened, and the timeline is searched for the address 203.0.113.27.">
</picture>

<sub>**From command to answer.** A recording of the real tool, with pauses for reading. At the end, one search shows when the second address logged in as root.</sub>

## Run it

You need Python 3.10 or newer. There is nothing to install.

```bash
git clone https://github.com/vicuvi1/hosttrace-linux.git && cd hosttrace-linux
```

```bash
python3 -m hosttrace analyse evidence/01-ssh-bruteforce/suspect.tar.gz \
    --clean evidence/01-ssh-bruteforce/clean.tar.gz -o out/app01
```

Then open `out/app01/report.html` in a browser.

<details>
<summary>Collect from your own server</summary>

Do this once while the server is healthy, and again when you suspect something. It works over SSH and stores nothing on the server's disk:

```bash
ssh root@server 'bash -s -- -o -' < collector/hosttrace-collect.sh > server.tar.gz
```

Only use it on systems you own or are allowed to examine. Archives hold logs, user names and command history, so treat them as confidential.
</details>

<details>
<summary>Rebuild the lab and check every number</summary>

You need a Linux machine with Docker, QEMU and `ssh-keygen`. Without hardware virtualisation (KVM) it takes about 10 minutes instead of 2.

```bash
python3 lab/run.py --all
```

```bash
python3 lab/evaluate.py
```

Attack scripts refuse to start outside the lab. The lab networks have no way out, and download addresses end in `.invalid`, which never resolves.

[GitHub Actions](https://github.com/vicuvi1/hosttrace-linux/actions/workflows/ci.yml) does the same on every push. It fails if an expected finding is missed, a secret reaches an archive, or the first healthy server raises more than 3 alerts. On the two held-back servers it checks only that the result did not get worse.
</details>

## How it works

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/how-it-works-mobile-dark.png">
  <source media="(max-width: 600px)" srcset="docs/img/how-it-works-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/how-it-works-dark.png">
  <img src="docs/img/how-it-works-light.png" width="900" alt="Diagram with three boxes. 1, Collect: one Bash script on the server. 2, Two archives: a clean snapshot and the evidence, each file with a SHA-256 hash. 3, Analyse: on another computer, offline, it checks the hashes, compares, looks for innocent explanations, merges the logs and writes a report.">
</picture>

<sub>**Collect on the server, analyse somewhere else.** The attacker may still control the server, so nothing is decided there.</sub>

- **Compare, then explain.** Every difference from the clean snapshot is checked: does an installed package or a known administrator explain it? If so, it is rated lower, but still listed.
- **Secrets stay behind.** Password hashes and private keys are never collected. A [test](tests/readonly.sh) plants fake ones and checks that none reach the archive. Passwords inside command history are masked, but some can slip through, so treat every archive as confidential.
- **One HTML file.** The report loads nothing from the internet and works on a phone.

| Folder | What is in it |
|---|---|
| `collector/` | The Bash script that gathers evidence. [Every command, explained](docs/COLLECTOR.md) |
| `hosttrace/` | The analyser, rules, timeline and report |
| `lab/` | Seven servers, five attacks, and what should be found |
| `evidence/`, `reports/` | Stored evidence and the incident reports |
| `docs/`, `site/`, `tools/` | Documentation, the project page, and the script that takes the pictures |
| `tests/` | Unit tests, the read-only check and the check of this page |

## More to look at

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/timeline-mobile-dark.png">
  <source media="(max-width: 600px)" srcset="docs/img/timeline-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/timeline-dark.png">
  <img src="docs/img/timeline-light.png" width="900" alt="The timeline of the server ops01, searched for 203.0.113.74. Three rows: the login as deploy, the command that deletes this address from auth.log, and the same command as recorded by sudo.">
</picture>

<sub>**All logs in one timeline.** This attacker deleted their address from the login log. The search still finds the login, and the command that deleted it.</sub>

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/next-steps-mobile-dark.png">
  <source media="(max-width: 600px)" srcset="docs/img/next-steps-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/next-steps-dark.png">
  <img src="docs/img/next-steps-light.png" width="900" alt="The section &quot;What do I do now?&quot; with four lists: first save the evidence, contain, recover, then prevent it. It names the address to block and, separately, one that should not be blocked yet.">
</picture>

<sub>**Clear next steps.** One address should be blocked. Another belongs to an administrator, so the report says to ask first.</sub>

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/collector-mobile-dark.png">
  <source media="(max-width: 600px)" srcset="docs/img/collector-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/collector-dark.png">
  <img src="docs/img/collector-light.png" width="900" alt="Terminal output of the collector's explain mode. For two steps it prints the reason, the output file and the exact command, such as cat /proc/net/tcp.">
</picture>

<sub>**No hidden steps.** The collector can print every command it would run, and why, without running any of them.</sub>

## Three incident reports

Each one covers summary, timeline, evidence, root cause, scope, containment, recovery and open questions.

| Server | How they got in | What they left |
|---|---|---|
| [app01](reports/01-ssh-bruteforce/README.md) | Guessed SSH password | New keys, a hidden program |
| [web01](reports/02-web-shell/README.md) | Script uploaded as a profile picture | Web shell, a scheduled job |
| [ops01](reports/04-systemd-service/README.md) | A password that was already known | Fake system service, new admin account, edited log |

## Limitations

- **A hacked server can lie.** Kernel rootkits, wiped logs and attacks that lived only in memory can go unnoticed. "No signs found" does not mean clean.
- **It needs a clean snapshot.** Without one it still runs, but with less confidence.
- **It was only tested in this lab,** on Ubuntu 24.04. The same author wrote the attacks and the rules, so the held-back test was not blind.
- **LD_PRELOAD hijacking was never tested in the lab.** That rule is only covered by unit tests with made-up input.

[All known limits](docs/LIMITS.md)

## Licences and credits

- **Code:** no licence has been chosen yet, so normal copyright applies. You can read it and run it to try it out.
- **Typeface:** Atkinson Hyperlegible Next and Mono, [SIL Open Font License](hosttrace/assets/FONT-LICENSE.txt).
- **Technique names:** [MITRE ATT&CK](https://attack.mitre.org/).
- **AI assistance:** the code, lab, tests and texts were built with an AI assistant.

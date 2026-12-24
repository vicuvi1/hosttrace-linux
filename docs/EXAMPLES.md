# Four examples to follow

Each example is one server from the lab. You need Python 3.10 or newer and a copy of this repository, nothing else. Run the commands from the repository's main folder.

The attacks are simulations with harmless stand-ins, but the output below is real. A [test](../tests/test_docs.py) runs every command on this page and fails if the output is different.

| Example | What it shows |
|---|---|
| [1. The picture that was a script](#1-the-picture-that-was-a-script) | A clear case, from the way in to the clean-up |
| [2. The login that was deleted](#2-the-login-that-was-deleted) | How two logs expose a third one |
| [3. What the tool missed](#3-what-the-tool-missed) | Three traces it did not report, and why |
| [4. A false alarm](#4-a-false-alarm) | A healthy server that looks suspicious |

## 1. The picture that was a script

**The situation.** web01 runs a website where people upload a profile picture. The site does not check what they upload.

**Compare the server with its clean snapshot:**

```console
$ python3 -m hosttrace analyse evidence/02-web-shell/suspect.tar.gz \
    --clean evidence/02-web-shell/clean.tar.gz -o out/web01
Yes. The evidence points to a compromise.
  Way in: The website. A web request from 203.0.113.42 created
          /var/www/html/uploads/avatar.php at 2026-12-24 13:08:13 UTC (F01).
  ID  Severity Confidence Finding
  F01 critical high       Possible web shell /var/www/html/uploads/avatar.php  T1505.003
                          T1190
  F02 high     high       Unusual running program .sess-gc (PID 1250)  T1036 T1564.001
                          T1505.003
  F03 high     high       New scheduled job in /var/spool/cron/crontabs/www-data  T1053.003
                          T1105
  F04 medium   low        File time of /var/www/html/uploads/avatar.php may be faked
                          T1070.006
Report: out/web01/report.html
```

**What it found.** Someone uploaded a script called `avatar.php` in place of a picture. A script like this is a *web shell*: it lets a visitor run commands on the server.

**The evidence.** Every visit to the script is in the web server's log, with the command after `c=`:

```console
$ grep 'web,,.*avatar.php' out/web01/timeline.csv | cut -d, -f1,7,9 | head -5
2026-12-24 13:08:14,203.0.113.42,GET /uploads/avatar.php?c=id → 200
2026-12-24 13:08:14,203.0.113.42,GET /uploads/avatar.php?c=uname+-a → 200
2026-12-24 13:08:15,203.0.113.42,GET /uploads/avatar.php?c=ls+-la+/var/www/html → 200
2026-12-24 13:08:15,203.0.113.42,GET /uploads/avatar.php?c=touch+-r+/var/www/html/index.php+/var/www/html/uploads/avatar.php → 200
2026-12-24 13:08:16,203.0.113.42,GET /uploads/avatar.php?c=cp+/bin/sleep+/var/tmp/.sess-gc → 200
```

The visitor asks who they are (`id`), looks around, and then copies the file time of `index.html` onto the script to make it look old. That is finding F04.

**What to do next.** The report says: take the site offline, keep a copy of `avatar.php`, close the upload hole, and rebuild the server. The scheduled job (F03) matters most here. Delete only the script, and the job still tries to download and run new code every five minutes.

[Full incident report](../reports/02-web-shell/README.md)

## 2. The login that was deleted

**The situation.** Someone logged in to ops01 with a password that was already known. Before leaving, they removed their address from the login log, `auth.log`.

**Compare:**

```console
$ python3 -m hosttrace analyse evidence/04-systemd-service/suspect.tar.gz \
    --clean evidence/04-systemd-service/clean.tar.gz -o out/ops01
Yes. The evidence points to a compromise.
  Way in: A valid login. 203.0.113.74 logged in as deploy at 2026-12-24 13:28:28 UTC with
          the correct password, without guessing it here first (F01).
  ID  Severity Confidence Finding
  F01 high     high       First login as deploy from 203.0.113.74  T1078 T1021.004
  F02 high     high       Login of deploy from 203.0.113.74 is missing from the login log
                          T1070.002
  F03 high     high       Account sysbackup is new  T1136.001
  F04 high     high       sysbackup was added to the group sudo  T1098
  F05 high     medium     New service systemd-netcheck.service  T1543.002 T1036.005
  F06 high     medium     New timer systemd-netcheck.timer  T1053.006 T1036.005
  F07 high     medium     Suspicious commands by deploy  T1059.004 T1070.002
  F08 high     medium     Login of ana from 192.0.2.74 is missing from the login log
                          T1070.002
Report: out/ops01/report.html
```

**What it found.** F02 is the important one. The login is missing from `auth.log`, but two other records still have it.

**The evidence.** Search the merged timeline for the address, and show the time, the source and the event:

```console
$ grep '203.0.113.74' out/ops01/timeline.csv | cut -d, -f1,4,9 | head -3
2026-12-24 13:28:28,journal,sshd: Accepted password for deploy from 203.0.113.74 port 42849 ssh2
2026-12-24 13:28:35,/var/log/wtmp,deploy on pts/1 from 203.0.113.74
2026-12-24 13:28:57,/home/deploy/.bash_history,sudo sed -i '/203.0.113.74/d' /var/log/auth.log
```

The first line is the journal, the second is the login record `wtmp`, and the third is the command that deleted the lines.

**What about ana?** F08 says that ana's login is missing too. ana is an administrator who did nothing wrong. The attacker's command did not edit the log file. It wrote a new file and deleted the old one, but the logging service kept writing to the old one. From that moment, `auth.log` was missing everyone's logins.

**What to do next.** Block 203.0.113.74, but not ana's address: the report lists it under "Do not block these yet". Then send logs to a second server, where an attacker cannot edit them.

[Full incident report](../reports/04-systemd-service/README.md)

## 3. What the tool missed

**The situation.** The detection rules were finished and frozen. Then this server was built, with tricks the rules had not been tuned for: a stolen key from a contractor, and several ways to come back.

**Compare:**

```console
$ python3 -m hosttrace analyse evidence/05-held-back/suspect.tar.gz \
    --clean evidence/05-held-back/clean.tar.gz -o out/crm01
Yes. The evidence points to a compromise.
  Way in: A valid login. 203.0.113.90 logged in as lena at 2026-12-24 13:38:21 UTC with a
          key that was already allowed. Either someone else has that key, or its owner used
          a new address (F01).
  ID  Severity Confidence Finding
  F01 high     high       First login as lena from 203.0.113.90  T1078 T1021.004
  F02 high     high       Account games changed  T1098
  F03 high     medium     New SSH key can log in as root  T1098.004
  F04 high     medium     SSH server settings changed in
                          /etc/ssh/sshd_config.d/60-keys.conf  T1098.004
  F05 high     medium     Suspicious commands by root  T1059.004
  F06 high     medium     First login as root from 203.0.113.91  T1078 T1021.004
  F07 low      medium     Login script /home/lena/.bashrc changed  T1546.004
  F08 low      medium     New file /var/tmp/.fonts.tgz  T1564.001
  F09 low      low        New file /usr/local/lib/apt-cache-refresh  T1105
Report: out/crm01/report.html
```

The verdict is right. Now compare it with the list of what the attacker really did:

```console
$ python3 -m hosttrace check out/crm01/findings.json lab/scenarios/05-held-back/expected.json \
    --vars evidence/05-held-back/vars.json
found   Contractor's key used from an address never seen before  → F01 First login as lena from 203.0.113.90
found   Root login from a second new address  → F06 First login as root from 203.0.113.91
found   SSH told to look for keys in another folder  → F04 SSH server settings changed in /etc/ssh/sshd_config.d/60-keys.conf
found   The second key itself, outside any home folder  → F03 New SSH key can log in as root
MISSED  Program started by every package update
MISSED  Fake sudo placed ahead of the real one
found   System account given a shell and a password  → F02 Account games changed
MISSED  Website packed into a hidden archive
5 of 8 expected findings, 6 alerts in total
```

**Why it missed three:**

| Missed | Why |
|---|---|
| Program started by every package update | No rule reads the package manager's settings in `/etc/apt/apt.conf.d` |
| Fake `sudo` placed ahead of the real one | The change that makes it work is F07, but rated low, so it is not an alert |
| Website packed into a hidden archive | The archive is F08, also rated low |

**What this means.** "Compromised" was the right answer, but a clean-up based only on the alerts would leave two ways back in. That is why every report says: rebuild the server, do not repair it.

[More about this test](RESULTS.md#held-back-tests)

## 4. A false alarm

**The situation.** Nobody attacked api01. An administrator, ana, set up a small status page and changed to a new SSH key. A colleague, joao, logged in for the first time.

**Compare:**

```console
$ python3 -m hosttrace analyse evidence/06-clean-unseen/suspect.tar.gz \
    --clean evidence/06-clean-unseen/clean.tar.gz -o out/api01
Not clear. Some traces need a person to explain them.
  Way in: A valid login. 192.0.2.123 logged in as joao at 2026-12-24 13:47:34 UTC with the
          correct password, without guessing it here first (F01).
  ID  Severity Confidence Finding
  F01 high     medium     First login as joao from 192.0.2.123  T1078 T1021.004
  F02 high     medium     Suspicious commands by joao  T1059.004 T1105
  F03 medium   medium     New listening port 8080/tcp  T1571
  F04 medium   medium     New SSH key can log in as ana  T1098.004
  F05 low      medium     New service status-page.service  T1543.002
  F06 low      medium     New service status-refresh.service  T1543.002
  F07 low      medium     New timer status-refresh.timer  T1053.006
  F08 low      medium     Suspicious commands by ana  T1059.004 T1105
  F09 low      medium     SSH server settings changed in /etc/ssh/sshd_config  T1098
  F10 info     high       Account status is new  T1136.001
Report: out/api01/report.html
```

**What went wrong.** There are four alerts, and all of them have an innocent reason. F02 is a real mistake in a rule. It warns about downloads from a bare IP address, and joao did this:

```console
$ grep 'joao.*curl -s' out/api01/timeline.csv | cut -d, -f1,9 | tail -1
2026-12-24 13:47:41,curl -s http://127.0.0.1:8080/updated.txt
```

`127.0.0.1` is the server itself. joao was only testing the new status page.

**What it got right.** It did not say "compromised". It said "Not clear", and each alert names the innocent explanation and who to ask.

**What to do next.** Ask joao and ana before you do anything else. The report also suggests blocking joao's address, and here that would lock out a colleague. The tool sorts the evidence, but a person has to decide.

# Incident report 1: guessed SSH password on app01

> **Lab simulation, not a real incident.** The attack was scripted in throwaway containers with harmless stand-ins. The "malware" is a renamed copy of `/bin/sleep`. The addresses are from the ranges reserved for documentation.

| | |
|---|---|
| Server | `app01`, Ubuntu 24.04, container, clock on UTC |
| Verdict | Compromised, with root access |
| Attacker addresses | `203.0.113.26`, `203.0.113.27` |
| First sign / last sign | 13:08:14 / 13:08:36 UTC, 24 December 2026 |
| Evidence collected | 13:08:39 UTC |
| Full tool report | [report.html](report.html) (download it, then open it in a browser), [timeline.csv](timeline.csv) |

Get the same findings from the same evidence:

```bash
python3 -m hosttrace analyse evidence/01-ssh-bruteforce/suspect.tar.gz --clean evidence/01-ssh-bruteforce/clean.tar.gz -o /tmp/app01
```

## Summary

Someone guessed the password of the account `deploy` over SSH. The 26th attempt worked. Because `deploy` may use `sudo`, the attacker had root about two seconds later. They added their own SSH key for `deploy` and `root`, came back from a second address with that key, started a program under a name that looks like part of the kernel, and deleted its file while it kept running.

Changing the `deploy` password would not have removed the attacker. The key in root's account still worked.

## Timeline (UTC)

| Time | What happened | Source |
|---|---|---|
| 13:08:14 to 13:08:28 | 25 failed passwords from `203.0.113.26`, five each for `root`, `admin`, `test`, `oracle` and `deploy` | `/var/log/auth.log` |
| 13:08:29 | Password accepted for `deploy` from the same address | `/var/log/auth.log` |
| 13:08:30 | Key `support@localhost` added for `deploy` | shell history, file time |
| 13:08:31 | The same key added for `root` with `sudo` | `auth.log`, shell history, file time |
| 13:08:31 | Download from `files.attacker.invalid` tried | shell history |
| 13:08:33 | Login as `root` with that key from `203.0.113.27` | `/var/log/auth.log` |
| 13:08:34 | `/var/tmp/.cache/kworkerd` copied into place and started as root | shell history, process list |
| 13:08:36 | Its folder deleted while the program runs, session ends | shell history, `auth.log` |
| 13:08:39 | Evidence collected | collection log |

## Evidence

| Finding | Why it counts | ATT&CK | Confidence |
|---|---|---|---|
| F01 Login succeeded after 25 failures | Same address, same minute, both in `auth.log` | T1110.001, T1078 | High |
| F03, F05 New key for `deploy` and `root` | Not in the clean snapshot. The fingerprint `SHA256:16nQrZpX…` matches the later root login | T1098.004 | High |
| F06 Root login from a new address | Never seen before the clean snapshot | T1078, T1021.004 | High |
| F02 Running program without a file | Process 1238 points at a deleted, hidden path and uses a kernel-like name | T1036.005, T1070.004, T1564.001 | High |

The running program's SHA-256 (`8ac215ec…`) was read from memory through `/proc/1238/exe`, because the file itself was gone. In the lab, it is the same as `/bin/sleep`.

## Root cause

Three weaknesses together:

1. SSH accepted passwords from any address.
2. `deploy` had a weak password that was easy to guess.
3. `deploy` could become root with that same password.

Removing any one of them would have stopped this attack or kept it away from root.

## Scope

- **Confirmed:** `deploy` and `root` on `app01`.
- **Not touched, as far as the evidence shows:** the account `ana`. Its key did not change, and its logins came from the usual address. The one failed password for `ana` at 13:08:38 came from that usual address too.
- **Must be assumed:** with root, the attacker could read everything on this server.

## Containment

1. Take a disk snapshot, and a memory image if possible. Leave the server on.
2. Cut its network access at the firewall or hypervisor.
3. Save the running program: `cp /proc/1238/exe` to external storage.
4. Block both addresses, and search the logs of all other servers for them and for the key fingerprint.
5. Lock `deploy` everywhere if it uses the same password elsewhere.

## Recovery

1. Rebuild the server from a known-good image. Do not clean it: root access means nothing on it can be trusted.
2. Restore data from before 13:08:14 UTC.
3. Replace every password, key and token that was stored on the server.
4. Before it returns: turn off SSH passwords, allow SSH only from the admin network, and give `deploy` only the `sudo` rights it needs.
5. Send logs to another server, and alert on a successful login after many failures.

## Open questions

- **Did the download work?** The command is in the history, but `/dev/shm/.x` was not there at collection time. Firewall or DNS logs would settle it. In the lab, the name cannot resolve.
- **What did the program do?** The process list shows it running, not its actions. A memory image or network capture would be needed. No open connection was seen when evidence was collected.
- **Were other servers attacked?** One server's evidence cannot say.
- **Is the history complete?** An attacker with root can edit it. Here it agrees with `auth.log`, the file times and the process list.

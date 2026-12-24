# Incident report 3: fake system service on ops01

> **Lab simulation, not a real incident.** The attack was scripted in a throwaway virtual machine with harmless stand-ins. The "malicious" service is a renamed copy of `/bin/sleep`. The addresses are from the ranges reserved for documentation.

| | |
|---|---|
| Server | `ops01`, Ubuntu 24.04, virtual machine with systemd, journal and audit log, clock on Europe/Berlin (UTC+1) |
| Verdict | Compromised, with root access. Logs were edited |
| Attacker address | `203.0.113.74` |
| First sign / last sign | 13:28:28 / 13:28:58 UTC, 24 December 2026 |
| Evidence collected | 13:29:49 to 13:31:45 UTC |
| Full tool report | [report.html](report.html) (download it, then open it in a browser), [timeline.csv](timeline.csv) |

Get the same findings from the same evidence:

```bash
python3 -m hosttrace analyse evidence/04-systemd-service/suspect.tar.gz --clean evidence/04-systemd-service/clean.tar.gz -o /tmp/ops01
```

## Summary

Someone logged in as `deploy` with the correct password at the first attempt. They used `sudo` to install a service and a timer that look like part of systemd, created a second administrator called `sysbackup`, and then deleted their own address from the login log.

The clean-up did not work. The same login is still in the systemd journal, in the login records (`wtmp`) and, together with the delete command itself, in the audit log.

## Timeline (UTC)

The server's own text logs show times one hour later.

| Time | What happened | Source |
|---|---|---|
| 13:28:28 | Password accepted for `deploy` from `203.0.113.74`, no failures before it | journal |
| 13:28:39 to 13:28:41 | Program, service and timer named `systemd-netcheck` written | file times, shell history |
| 13:28:52 | Service and timer started | syslog, journal |
| 13:28:57 | Account `sysbackup` created and added to the group `sudo` | `auth.log`, `/etc/passwd`, `/etc/group` |
| 13:28:57 | `sed -i '/203.0.113.74/d' /var/log/auth.log` | shell history, audit log, journal |
| 13:28:58 | Session ends | journal |
| 13:29:32 | Administrator `ana` logs in as usual. `auth.log` has no trace of it | `wtmp`, journal |
| 13:29:49 | Evidence collection starts | collection log |

## Evidence

| Finding | Why it counts | ATT&CK | Confidence |
|---|---|---|---|
| F01 First login of `deploy` from this address | Not seen before the clean snapshot, and everything below happened during this session | T1078, T1021.004 | High |
| F02 That login is missing from `auth.log` | The journal and `wtmp` both have it | T1070.002 | High |
| F03, F04 New account with administrator rights | Not in the clean snapshot | T1136.001, T1098 | High |
| F05, F06 Service and timer | Named like systemd, but no package owns the files, and the program is in `/usr/local` | T1543.002, T1053.006, T1036.005 | Medium |
| F07 Command that edits the log | Recorded by three sources | T1070.002 | Medium |

**F08 looks like a second hidden login, but is a side effect.** It says that `ana`'s login is missing from the login log as well. `sed -i` does not edit a file in place. It writes a new one and deletes the old one. The logging service still had the old one open and kept writing there, so `auth.log` stops at 13:28:57 for everyone. `ana`'s login came from the usual address and is in the journal.

## Root cause

- `deploy` could log in with only a password, from anywhere. The attacker already knew it. **How is not visible on this server.** Reuse of a password leaked elsewhere is likely, but unproven.
- `deploy` had full `sudo` rights with the same password.
- Logs were stored only on the server itself.

## Scope

- **Confirmed:** `deploy` and root on `ops01`.
- **Not used yet:** `sysbackup` had no password and no SSH key when the evidence was collected, so nobody could log in with it directly.
- **Must be assumed:** with root, the attacker could read everything on this server.

## Containment

1. Take a disk snapshot and a memory image. Leave the server on.
2. Cut its network access, and block `203.0.113.74` everywhere.
3. Export the journal and audit log right away. They are the best evidence and old entries are overwritten over time.
4. Save `/usr/local/lib/systemd-netcheck/netcheckd` and both unit files.
5. Lock `deploy` on every server, and search all of them for `systemd-netcheck` and `sysbackup`.

If it must stay online for a while, stop the **timer first**, then the service. Otherwise the timer can start the service again.

## Recovery

1. Rebuild from a known-good image, because the attacker had root.
2. Restore data from before 13:28:28 UTC.
3. Replace the `deploy` password and every secret stored on this server.
4. Before it returns: SSH keys only, from the admin network, and `sudo` limited to the commands `deploy` needs.
5. Send logs to another server. Alert on new files in `/etc/systemd/system` and on new members of the group `sudo`.

## Open questions

- **Where did the password come from?** Check known leaks, other servers, and whoever uses `deploy`.
- **What does the service do?** The evidence shows that it runs, not what it does. In the lab, its SHA-256 is that of `/bin/sleep`.
- **Were other lines deleted?** Only lines containing `203.0.113.74`, according to the recorded command. An attacker with root could also have changed the journal or audit log, but these sources agree with each other.

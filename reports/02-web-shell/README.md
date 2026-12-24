# Incident report 2: web shell on web01

> **Lab simulation, not a real incident.** The attack was scripted in throwaway containers with harmless stand-ins. The "web shell" accepts only a short fixed list of commands, and the "malware" is a renamed copy of `/bin/sleep`. The addresses are from the ranges reserved for documentation.

| | |
|---|---|
| Server | `web01`, Ubuntu 24.04 with Apache and PHP, container, clock on Europe/Bucharest (UTC+2) |
| Verdict | Compromised as `www-data`. No sign of root access |
| Attacker address | `203.0.113.42` |
| First sign / last sign | 13:08:13 / 13:08:17 UTC, 24 December 2026 |
| Evidence collected | 13:08:22 UTC |
| Full tool report | [report.html](report.html) (download it, then open it in a browser), [timeline.csv](timeline.csv) |

Get the same findings from the same evidence:

```bash
python3 -m hosttrace analyse evidence/02-web-shell/suspect.tar.gz --clean evidence/02-web-shell/clean.tar.gz -o /tmp/web01
```

## Summary

The website's upload form kept any file under its original name. An attacker uploaded a PHP script called `avatar.php` instead of a picture, then opened it in the browser to run commands as the web server's account. They gave the file an old date so it would blend in, started a hidden program and added a scheduled job that would fetch and run a script every five minutes.

Deleting `avatar.php` alone would not have been enough. The scheduled job and the running program would have stayed.

## Timeline (UTC)

The server's own logs show times two hours later.

| Time | What happened | Source |
|---|---|---|
| 13:08:13 | `203.0.113.42` asks for 15 common paths, such as `/admin` and `/.env`, that do not exist or are blocked | Apache access log |
| 13:08:13 | `POST /upload.php` from the same address | Apache access log |
| 13:08:14 | First commands through `/uploads/avatar.php`: `id`, `uname -a` | Apache access log |
| 13:08:15 | The website folder is listed. The date of `index.php` is copied to `avatar.php` | access log, file times |
| 13:08:16 | `/var/tmp/.sess-gc` copied into place and started as `www-data` | access log, process list |
| 13:08:17 | Scheduled job for `www-data` installed | access log, syslog, crontab |
| 13:08:22 | Evidence collected | collection log |

## Evidence

| Finding | Why it counts | ATT&CK | Confidence |
|---|---|---|---|
| F01 Script in the upload folder | Owned by the web server, passes a web request to `system()`, and was then opened by the address that uploaded it | T1505.003, T1190 | High |
| F02 Hidden program | Runs as `www-data` from a hidden file in `/var/tmp` | T1036, T1564.001 | High |
| F03 New scheduled job | `curl … \| sh` every five minutes, in an account that had no crontab | T1053.003, T1105 | High |
| F04 False file date | Says it was modified on 14 November, but its metadata changed at 13:08:15 today | T1070.006 | Low by itself |

F04 is low on its own because unpacking an archive also keeps old dates. Here the access log settles it: the `touch -r` command is in the request.

## Root cause

The upload form trusted the file name sent by the visitor, and the web server ran PHP from the upload folder. Either check alone would have stopped the attack: allow only real images and rename them, or never run scripts in `uploads/`.

## Scope

- **Confirmed:** everything the account `www-data` can read or write.
- **Database password:** `www-data` can read `config.php`, so treat its password as stolen. No logged command opened that file.
- **No sign of root:** no new account, key, `sudo` rule, service or SUID file compared with the clean snapshot.
- **Normal traffic at the same time:** the uploads of `cat.png` came from the office address `192.0.2.42`.

## Containment

1. Take a disk snapshot, and a memory image if possible.
2. Take the site offline and cut the server's network access. Leave it on.
3. Save `avatar.php`, `/var/tmp/.sess-gc` and `/var/spool/cron/crontabs/www-data`.
4. Then remove the scheduled job **first**, so nothing starts again, and stop the program after that.
5. Block `203.0.113.42`, and search other web servers' logs for it.

## Recovery

1. Rebuild the server and deploy the website from its repository, not from this disk.
2. Fix the upload form, move uploads out of the web folder and turn off PHP there.
3. Change the database password and check the database logs for use from other places.
4. Stop `www-data` from using `cron` (`/etc/cron.deny`).
5. Alert on new script files in upload folders.

## Open questions

- **Did the scheduled job ever run?** The evidence was collected five seconds after it was installed, before the next five-minute mark. The script itself is unknown. In the lab, its address cannot resolve.
- **Were commands sent another way?** Apache logs the address line of a request, not the contents of a `POST`. The only `POST` from the attacker in the log is the upload.
- **Was the database used?** This tool does not read database logs.
- **Was the program really `/var/tmp/.sess-gc`?** The collector could not read `/proc/1250/exe` inside the container and fell back to the command line, which a program can fake. The report says so. The copied file is there and the access log shows the start command, so it fits.

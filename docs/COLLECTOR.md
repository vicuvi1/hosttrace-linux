# What the collector runs, and why

This page is made by `python3 docs/build.py` from `hosttrace-collect.sh --explain`. The tests fail when it is out of date. Each command below is the exact text that runs.

**Does it change the server?** It writes only to a staging folder in memory (`/dev/shm`) and to the output folder you choose. `tests/readonly.sh` compares every file's times, size, owner and mode before and after. Two things do change, as with any tool that runs on a live system: reading a file can update its access time, depending on how the disk is mounted, and the collector's own processes exist while it runs.

**What it leaves out on purpose.** Password hashes, private keys, `.env` and similar files, full process environments, failed-login records (people type passwords into the username field) and keystroke audit records. For accounts it records whether a password is set and the day it changed.

**Masking has limits.** Known patterns such as `--password x` or `TOKEN=x` are masked in history, jobs and logs. A password typed on its own at a prompt looks like any other word and will be collected. Treat every archive as confidential.

### os

Which distribution and release this is.

Output: `system/os-release`

```bash
cat /etc/os-release
```

### kernel

Kernel version, build and boot options.

Output: `system/kernel`

```bash
cat /proc/version /proc/cmdline
```

### modules

Loaded kernel modules, to spot ones missing from the clean snapshot. A kernel rootkit can hide from this list.

Output: `system/modules`

```bash
cat /proc/modules
```

### taint

Kernel taint flags: non-zero can mean an unsigned or out-of-tree module.

Output: `system/tainted`

```bash
cat /proc/sys/kernel/tainted
```

### hosts

Name overrides that could redirect updates or logging.

Output: `rootfs/`

```bash
grab cat 262144 /etc/hosts /etc/resolv.conf
```

### passwd

Accounts. A hash found in the password field is replaced before it is written.

Output: `users/passwd`

```bash
awk -F: 'BEGIN{OFS=":"} {if($2!="x"&&$2!="*"&&$2!="!"&&$2!="")$2="[REDACTED-HASH]"; print}' /etc/passwd
```

### group

Group membership, for example who is in sudo or docker.

Output: `users/group`

```bash
cat /etc/group
```

### shadow_status

Whether each account has a password and the day it last changed. Hashes stay inside awk and are never written.

Output: `users/shadow_status`

```bash
shadow_status
```

### auth_keys

Public keys allowed to log in: fingerprint, comment, options and file times.

Output: `users/authorized_keys`

```bash
authorized_keys
```

### ssh_dirs

Names, owners and times of files in each .ssh directory.

Output: `users/ssh_dirs.meta`

```bash
ssh_dirs
```

### private_keys

Names of private key files. The keys themselves are not copied or hashed.

Output: `users/private_keys`

```bash
private_keys
```

### sshd_config

SSH server settings, such as root login and password login.

Output: `rootfs/`

```bash
grab cat 262144 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*
```

### sudoers

Who may run what as root.

Output: `rootfs/`

```bash
grab cat 262144 /etc/sudoers /etc/sudoers.d/*
```

### pam

Login rules. A changed PAM file can accept a second password.

Output: `rootfs/`

```bash
grab cat 262144 /etc/pam.d/*
```

### cron

Scheduled jobs for the system and each user, with likely secrets removed.

Output: `rootfs/`

```bash
grab redact 262144 /etc/crontab /etc/anacrontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/* /var/spool/cron/crontabs/*
```

### units

Service and timer files added on this machine, for the system and each user.

Output: `rootfs/`

```bash
grab redact 262144 /etc/systemd/system/* /etc/systemd/system/*.d/* /run/systemd/system/* /usr/local/lib/systemd/system/* /etc/systemd/user/* /etc/rc.local; homes | while IFS= read -r h; do grab redact 262144 "$h"/.config/systemd/user/*; done
```

### unit_state

Services, timers and sockets as systemd sees them. Empty when systemd is not running.

Output: `services/units`

```bash
[ -d /run/systemd/system ] && systemctl list-units --all --type=service,timer,socket --no-pager --plain --no-legend || true
```

### unit_files

Which units start at boot.

Output: `services/unit_files`

```bash
[ -d /run/systemd/system ] && systemctl list-unit-files --no-pager --plain --no-legend || true
```

### timers

When each timer last ran and will next run.

Output: `services/timers`

```bash
[ -d /run/systemd/system ] && systemctl list-timers --all --no-pager --plain --no-legend || true
```

### shell_rc

Scripts that run at every login, with likely secrets removed.

Output: `rootfs/`

```bash
grab redact 262144 /etc/profile /etc/bash.bashrc /etc/environment /etc/profile.d/*; homes | while IFS= read -r h; do grab redact 262144 "$h"/.bashrc "$h"/.profile "$h"/.bash_profile "$h"/.bash_login "$h"/.bash_logout "$h"/.zshrc; done
```

### history

Commands users typed, with likely secrets removed.

Output: `rootfs/`

```bash
homes | while IFS= read -r h; do grab redact 1048576 "$h"/.bash_history "$h"/.zsh_history "$h"/.sh_history "$h"/.ash_history; done
```

### ld_config

Libraries forced into every program (ld.so.preload) and extra library paths.

Output: `rootfs/`

```bash
grab cat 262144 /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d/*
```

### processes

Every process with parent, start time, program path, folder and command line. Only LD_ variables are read from the environment. Deleted programs and programs in temporary folders are hashed.

Output: `proc/processes`

```bash
processes
```

### mapped_libs

Code mapped into processes from unusual places or from deleted files.

Output: `proc/mapped_libraries`

```bash
mapped_libraries
```

### hidden_procs

Processes that exist but are missing from the directory listing.

Output: `proc/hidden`

```bash
hidden_processes
```

### net_tcp

TCP connections straight from the kernel, not from a tool that may be replaced.

Output: `net/tcp`

```bash
cat /proc/net/tcp
```

### net_tcp6

The same for IPv6.

Output: `net/tcp6`

```bash
cat /proc/net/tcp6 || true
```

### net_udp

UDP sockets.

Output: `net/udp`

```bash
cat /proc/net/udp
```

### net_udp6

The same for IPv6.

Output: `net/udp6`

```bash
cat /proc/net/udp6 || true
```

### net_owners

Which process holds each socket.

Output: `net/socket_owners`

```bash
find /proc/[0-9]*/fd -maxdepth 1 -lname "socket:*" -printf "%p\t%l\n" 2>/dev/null || true
```

### watched

Owner, mode, size and times of files in places attackers use: configuration, temporary, home, web and local program folders.

Output: `files/watched.meta`

```bash
watched -printf "$META" | head -z -n 200000
```

### watched_hash

SHA-256 of those files up to 20 MB, leaving out keys and password files.

Output: `files/watched.sha256`

```bash
watched_hashes
```

### suid

Programs that run with their owner's rights (SUID or SGID).

Output: `files/suid.meta`

```bash
walk -type f -perm /6000 -printf "$META"
```

### suid_hash

SHA-256 of those programs.

Output: `files/suid.sha256`

```bash
walk -type f -perm /6000 -print0 | xargs -0 -r sha256sum -z
```

### capabilities

Programs with extra kernel rights, another way to keep root.

Output: `files/capabilities`

```bash
command -v getcap >/dev/null && getcap -r /usr /opt /home /root /tmp /var/tmp /dev/shm 2>/dev/null || true
```

### recent

Files changed in the last $DAYS days on any local filesystem (default 14).

Output: `files/recent.meta`

```bash
walk -type f \( -mtime "-$DAYS" -o -ctime "-$DAYS" \) -printf "$META" | head -z -n 200000
```

### web_scan

Lines in web scripts that run commands or unpack hidden code.

Output: `files/web_scan`

```bash
web_scan
```

### utmp

Who is logged in now (binary record).

Output: `login/utmp`

```bash
cat /run/utmp /var/run/utmp 2>/dev/null | head -c 384000
```

### wtmp

Login and logout history (binary record).

Output: `login/wtmp`

```bash
cat /var/log/wtmp 2>/dev/null | tail -c 38400000
```

### btmp_size

Only the size of the failed-login record, because mistyped passwords end up in it as usernames.

Output: `login/btmp_size`

```bash
stat -c "%s	%Y" /var/log/btmp 2>/dev/null || true
```

### auth_logs

Login, sudo and account-change logs.

Output: `rootfs/`

```bash
grab redact_log 52428800 /var/log/auth.log* /var/log/secure*
```

### system_logs

System and cron logs.

Output: `rootfs/`

```bash
grab redact_log 20971520 /var/log/syslog* /var/log/messages* /var/log/cron*
```

### web_logs

Web server access and error logs.

Output: `rootfs/`

```bash
grab redact_log 52428800 /var/log/apache2/*log* /var/log/nginx/*log* /var/log/httpd/*log*
```

### journal

The systemd journal for the last $DAYS days, when there is one.

Output: `logs/journal.json`

```bash
command -v journalctl >/dev/null && [ -d /run/systemd/system ] && journal || true
```

### audit

Kernel audit records, when auditd is installed. Keystroke records are dropped because they can hold passwords.

Output: `logs/audit.log`

```bash
[ -r /var/log/audit/audit.log ] && cat /var/log/audit/audit.log | grep -avE "type=(TTY|USER_TTY)" | tail -c 52428800 | redact_log || true
```

### log_files

Size and times of every log file, to spot emptied or missing ones.

Output: `logs/log_files.meta`

```bash
find /var/log -printf "$META"
```

### packages

Installed packages and versions.

Output: `packages/installed`

```bash
if command -v dpkg-query >/dev/null; then dpkg-query -W -f "\${Package}\t\${Version}\n"; elif command -v rpm >/dev/null; then rpm_query -qa --qf "%{NAME}\t%{VERSION}-%{RELEASE}\n"; fi
```

### pkg_owned

Which package each file belongs to, so that anything else stands out.

Output: `packages/owned`

```bash
if [ -d /var/lib/dpkg/info ]; then cd /var/lib/dpkg/info && awk "{p=FILENAME; sub(/(:[a-z0-9]+)?[.]list\$/, \"\", p); print p \"\t\" \$0}" *.list; elif command -v rpm >/dev/null; then rpm_query -qa --qf "[%{=NAME}\t%{FILENAMES}\n]"; fi
```

### pkg_verify

Compares installed files with the checksums the package manager recorded. An attacker with root can change those too.

Output: `packages/verify`

```bash
if command -v dpkg >/dev/null; then dpkg --verify; elif command -v rpm >/dev/null; then rpm_query -Va --nomtime; fi || true
```

### pkg_logs

When packages were installed, upgraded or removed.

Output: `rootfs/`

```bash
grab redact_log 20971520 /var/log/dpkg.log* /var/log/apt/history.log* /var/log/dnf.rpm.log*
```

## Helper functions used above

```bash
redact () 
{ 
    sed -E -e 's#(://[^/:@[:space:]]+:)[^@/[:space:]]+@#\1[REDACTED]@#g' -e 's/(echo|printf)[^|;&]*(\|[[:space:]]*((sudo[[:space:]]+)?chpasswd|sudo[[:space:]]+(-[A-Za-z]+[[:space:]]+)*-S))/\1 [REDACTED] \2/g' -e 's/(chpasswd[^<]*<<<[[:space:]]*).*/\1[REDACTED]/' -e 's/(sshpass[[:space:]]+-p[[:space:]]*)("[^"]*"|'"'[^']*'"'|[^[:space:]]+)/\1[REDACTED]/g' -e 's/((mysql|mysqldump|mariadb|mysqladmin)[^|;&]*[[:space:]]-p)("[^"]*"|'"'[^']*'"'|[^[:space:]]+)/\1[REDACTED]/g' -e 's/((curl|wget)[^|;&]*[[:space:]](-u|--user)[[:space:]=]*[^:[:space:]]+:)[^[:space:]]+/\1[REDACTED]/g' -e 's/((useradd|usermod)[^|;&]*[[:space:]](-p|--password)[[:space:]=]*)[^[:space:]]+/\1[REDACTED]/g' -e 's/(openssl[[:space:]]+passwd).*/\1 [REDACTED]/' -e 's/(identified[[:space:]]+by[[:space:]]+)[^[:space:];]+/\1[REDACTED]/Ig' -e 's/((bearer|basic)[[:space:]]+)[A-Za-z0-9._~+/=-]{8,}/\1[REDACTED]/Ig' -e 's/(--?[a-z-]*(password|passwd|passphrase|secret|token|api-?key)[=[:space:]]+)("[^"]*"|'"'[^']*'"'|[^[:space:]]+)/\1[REDACTED]/Ig' -e 's/(([a-z0-9_]*(passwd|password|passphrase|secret|token|api_?key|access_?key|_pwd)[a-z0-9_]*)["'"'"']?[[:space:]]*[=:][[:space:]]*)("[^"]*"|'"'[^']*'"'|[^[:space:];&]+)/\1[REDACTED]/Ig' -e 's/(AKIA|ASIA)[A-Z0-9]{16}/[REDACTED-AWS-KEY-ID]/g' -e 's/\$(1|2[aby]|5|6|y|gy)\$[A-Za-z0-9.\/$=,]{8,}/[REDACTED-HASH]/g'
}
redact_log () 
{ 
    sed -E -e 's#(://[^/:@[:space:]]+:)[^@/[:space:]]+@#\1[REDACTED]@#g' -e 's/([a-z0-9_-]*(password|passwd|passphrase|secret|token|api_?key|access_?key)[a-z0-9_-]*(=|%3D))[^&[:space:]"]+/\1[REDACTED]/Ig' -e 's/(--?[a-z-]*(password|passphrase|secret|token)[[:space:]]+)[^[:space:]"]+/\1[REDACTED]/Ig' -e 's/(sshpass[[:space:]]+-p[[:space:]]*)[^[:space:]"]+/\1[REDACTED]/g' -e 's/((bearer|basic)[[:space:]]+)[A-Za-z0-9._~+/=-]{8,}/\1[REDACTED]/Ig' -e 's/((invalid|illegal) user )[^[:space:]]*([A-Z][^[:space:]]*[0-9]|[0-9][^[:space:]]*[A-Z]|[!@#$%^\&*?])[^[:space:]]*/\1[REDACTED-LOOKS-LIKE-PASSWORD]/g' -e 's/\$(1|2[aby]|5|6|y|gy)\$[A-Za-z0-9.\/$=,]{8,}/[REDACTED-HASH]/g'
}
is_secret () 
{ 
    local real s;
    real=$(readlink -f -- "$1") || return 0;
    case "$real" in 
        /etc/shadow* | /etc/gshadow* | /etc/security/opasswd* | /var/backups/shadow* | /var/backups/gshadow*)
            return 0
        ;;
        /proc/* | /sys/* | /dev/*)
            return 0
        ;;
        */.env | */.env.* | */.netrc | */.pgpass | */.my.cnf | *.pem | *.key | *.p12 | *.pfx | *.kdbx | */ssh_host_*_key)
            return 0
        ;;
    esac;
    for s in /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow-;
    do
        [ "$real" -ef "$s" ] && return 0;
    done;
    head -c 4096 -- "$real" 2> /dev/null | grep -aq 'PRIVATE KEY-----' && return 0;
    return 1
}
note_unread () 
{ 
    printf '%s\t%s\n' "$2" "$1" >> "$STAGE/unreadable.tsv"
}
grab () 
{ 
    local filter=$1 max=$2 f dest size;
    shift 2;
    for f in "$@";
    do
        [ -e "$f" ] || [ -L "$f" ] || continue;
        if [ -L "$f" ]; then
            note_unread "$f" "symlink to $(readlink -- "$f"), not followed";
            continue;
        fi;
        [ -f "$f" ] || continue;
        if [ ! -r "$f" ]; then
            note_unread "$f" "permission denied";
            continue;
        fi;
        if is_secret "$f"; then
            note_unread "$f" "contents withheld: secret material";
            continue;
        fi;
        size=$(stat -c %s -- "$f") || { 
            note_unread "$f" "disappeared";
            continue
        };
        dest="$STAGE/data/rootfs$f";
        mkdir -p -- "$(dirname -- "$dest")";
        case "$f" in 
            *.gz)
                gzip -dc -- "$f" 2> /dev/null | tail -c "$max" | "$filter" > "${dest%.gz}"
            ;;
            *.xz | *.zst | *.bz2)
                note_unread "$f" "compressed format not read";
                continue
            ;;
            *)
                tail -c "$max" -- "$f" | "$filter" > "$dest"
            ;;
        esac;
        [ "$size" -gt "$max" ] && note_unread "$f" "truncated: kept the last $max of $size bytes";
    done;
    return 0
}
homes () 
{ 
    awk -F: '$6 ~ /^\/./ {print $6}' /etc/passwd | sort -u | while IFS= read -r h; do
        [ -d "$h" ] && printf '%s\n' "$h";
    done
}
roots () 
{ 
    awk '$3 ~ /^(ext[234]|xfs|btrfs|zfs|f2fs|overlay|tmpfs|vfat)$/ {print $2}' /proc/mounts | grep -Ev '^/(proc|sys|run|snap|boot/efi|var/lib/(docker|containerd|kubelet))(/|$)' | sed 's/\\040/ /g' | sort -u | while IFS= read -r m; do
        [ -d "$m" ] && printf '%s\n' "$m";
    done
}
walk () 
{ 
    local -a r=();
    mapfile -t r < <(roots);
    [ ${#r[@]} -gt 0 ] || r=(/);
    find "${r[@]}" -xdev \( -path /proc -o -path /sys -o -path /run -o -path /var/lib/docker -o -path /var/lib/containerd -o -path "$STAGE" \) -prune -o "$@"
}
watched () 
{ 
    local -a d=();
    local x;
    for x in $WATCHED;
    do
        [ -d "$x" ] && d+=("$x");
    done;
    find "${d[@]}" -maxdepth 7 -path "$STAGE" -prune -o "$@"
}
watched_hashes () 
{ 
    watched -type f -size -20480k ! -path '/etc/shadow*' ! -path '/etc/gshadow*' ! -path '*/.ssh/*' ! -name '*.pem' ! -name '*.key' ! -name '*_key' ! -name '*.p12' ! -name '*.pfx' ! -name '*.kdbx' ! -name '.env*' ! -name '.netrc' ! -name '.pgpass' ! -name '.my.cnf' ! -name 'opasswd' -print0 | head -z -n 60000 | xargs -0 -r sha256sum -z
}
shadow_status () 
{ 
    awk -F: 'BEGIN{OFS="\t"} {st="password set"; if($2=="")st="EMPTY PASSWORD"; else if($2 ~ /^[!*]/)st="locked or no password"; print $1,st,$3,$5,$8}' /etc/shadow
}
authorized_keys () 
{ 
    local h f pat u n line type blob rest opts hex meta;
    local -a files=();
    while IFS= read -r h; do
        files+=("$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2");
    done < <(homes);
    while read -r pat; do
        case "$pat" in 
            /*)
                while IFS=: read -r u _; do
                    files+=("${pat//%u/$u}");
                done < /etc/passwd
            ;;
        esac;
    done < <(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2> /dev/null | awk 'tolower($1)=="authorizedkeysfile"{for(i=2;i<=NF;i++)print $i}');
    printf '%s\n' "${files[@]}" | sort -u | while IFS= read -r f; do
        [ -e "$f" ] || continue;
        [ -r "$f" ] || { 
            note_unread "$f" "permission denied";
            continue
        };
        is_secret "$f" && { 
            note_unread "$f" "contents withheld: secret material";
            continue
        };
        meta=$(stat -c '%U\t%a\t%Y\t%Z' -- "$f");
        n=0;
        while IFS= read -r line || [ -n "$line" ]; do
            n=$((n+1));
            if [[ $line =~ ^[[:space:]]*(#|$) ]]; then
                continue;
            fi;
            if [[ $line =~ ^(.*[[:space:]])?((ssh|ecdsa|sk)-[a-z0-9@.-]+)[[:space:]]+([A-Za-z0-9+/=]+)[[:space:]]*(.*)$ ]]; then
                opts=${BASH_REMATCH[1]};
                type=${BASH_REMATCH[2]};
                blob=${BASH_REMATCH[4]};
                rest=${BASH_REMATCH[5]};
                hex=$(printf '%s' "$blob" | base64 -d 2> /dev/null | sha256sum | cut -d' ' -f1);
            else
                opts="unparsed";
                type="?";
                hex="?";
                rest="";
            fi;
            printf '%s\t%s\t%s\t%s\t%s\t%b\t%s\n' "$f" "$n" "$type" "$hex" "${rest//'	'/ }" "$meta" "${opts//'	'/ }";
        done < "$f";
    done
}
ssh_dirs () 
{ 
    local h k;
    homes | while IFS= read -r h; do
        [ -d "$h/.ssh" ] || continue;
        find "$h/.ssh" -maxdepth 2 -printf "$META";
    done
}
private_keys () 
{ 
    local h k;
    homes | while IFS= read -r h; do
        for k in "$h"/.ssh/*;
        do
            [ -f "$k" ] && head -c 4096 -- "$k" 2> /dev/null | grep -aq 'PRIVATE KEY-----' && stat -c '%U	%a	%s	%Y	%n' -- "$k";
        done;
    done
}
processes () 
{ 
    local hz bt p pid stat rest comm exe cwd cmd ld sha uid k v;
    local -a s args env;
    local risky='pass|pwd|token|secret|key|://|-p|-u|earer|AKIA|chpasswd|[$][0-9a-z]+[$]';
    hz=$(getconf CLK_TCK);
    bt=$(awk '$1=="btime"{print $2}' /proc/stat);
    shopt -s nocasematch;
    for p in /proc/[0-9]*;
    do
        pid=${p#/proc/};
        stat="";
        uid="";
        exe="";
        cwd="";
        cmd="";
        ld="";
        sha="";
        args=();
        env=();
        IFS= read -r -d '' stat 2> /dev/null < "$p/stat";
        [ -n "$stat" ] || continue;
        comm=${stat#*(};
        comm=${comm%)*};
        rest=${stat##*) };
        read -ra s <<< "$rest";
        while read -r k v _; do
            [ "$k" = Uid: ] && { 
                uid=$v;
                break
            };
        done 2> /dev/null < "$p/status";
        mapfile -d '' -t args 2> /dev/null < "$p/cmdline";
        if [ "$pid" != 2 ] && [ "${s[1]}" != 2 ]; then
            exe=$(readlink "$p/exe");
            cwd=$(readlink "$p/cwd");
            cmd="${args[*]}";
            [[ $cmd =~ $risky ]] && cmd=$(printf '%s' "$cmd" | redact);
            if [ -r "$p/environ" ]; then
                mapfile -d '' -t env < "$p/environ";
                for v in "${env[@]}";
                do
                    case "$v" in 
                        LD_PRELOAD=* | LD_LIBRARY_PATH=* | LD_AUDIT=*)
                            ld+="$v "
                        ;;
                    esac;
                done;
            else
                note_unread "$p/environ" "permission denied";
            fi;
            case "$exe" in 
                *' (deleted)' | /memfd:* | /tmp/* | /var/tmp/* | /dev/shm/*)
                    sha=$(sha256sum 2> /dev/null < "$p/exe" | cut -d' ' -f1)
                ;;
            esac;
        fi;
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "${s[1]}" "$uid" "$((bt + ${s[19]} / hz))" "${comm//['	
']/ }" "${exe//['	
']/ }" "${cwd//['	
']/ }" "${cmd//['	
']/ }" "${ld//['	
']/ }" "$sha";
    done 2> /dev/null
}
mapped_libraries () 
{ 
    local p;
    for p in /proc/[0-9]*;
    do
        [ -r "$p/maps" ] || continue;
        awk -v pid="${p#/proc/}" 'NF>=6 && $2 ~ /x/ {f=$6; for(i=7;i<=NF;i++) f=f" "$i;
      if (f ~ /^\// && (f !~ /^\/(usr\/)?(lib|lib64|lib32|bin|sbin|libexec)\// || f ~ /\(deleted\)$/) && !seen[f]++) print pid"\t"f}' "$p/maps" 2> /dev/null;
    done
}
hidden_processes () 
{ 
    local -A seen=();
    local p i last tgid;
    for p in /proc/[0-9]*;
    do
        seen[${p#/proc/}]=1;
    done;
    last=$(awk '{print $5}' /proc/loadavg);
    last=$((last + 2000));
    [ "$last" -gt 600000 ] && last=600000;
    local -a cand=();
    for ((i=1; i<=last; i++))
    do
        [ -z "${seen[$i]:-}" ] && [ -e "/proc/$i/status" ] && cand+=("$i");
    done;
    for p in /proc/[0-9]*;
    do
        seen[${p#/proc/}]=1;
    done;
    for i in "${cand[@]}";
    do
        [ -n "${seen[$i]:-}" ] && continue;
        tgid=$(awk '$1=="Tgid:"{print $2}' "/proc/$i/status" 2> /dev/null);
        [ "$tgid" = "$i" ] && printf '%s\t%s\n' "$i" "$(readlink "/proc/$i/exe")";
    done;
    echo "# probed process numbers 1-$last"
}
web_scan () 
{ 
    local d;
    for d in /var/www /srv /usr/share/nginx/html /opt /usr/lib/cgi-bin;
    do
        [ -d "$d" ] || continue;
        find "$d" -xdev -type f -size -1024k \( -name '*.php*' -o -name '*.phtml' -o -name '*.phar' -o -name '*.jsp*' -o -name '*.cgi' -o -name '*.pl' -o -name '*.py' -o -name '.htaccess' \) -print0 | xargs -0 -r grep -aHnEi --null '(shell_exec|passthru|proc_open|popen|pcntl_exec|system|exec|eval|assert|create_function|base64_decode|gzinflate|str_rot13|Runtime\.getRuntime|os\.system|subprocess|AddType|AddHandler|SetHandler)[[:space:]]*[( ]';
    done | cut -c1-400 | redact | head -n 5000
}
rpm_query () 
{ 
    local d;
    if [ ! -d "$STAGE/rpmdb" ]; then
        for d in /usr/lib/sysimage/rpm /var/lib/rpm;
        do
            [ -d "$d" ] && [ ! -L "$d" ] && cp -r "$d" "$STAGE/rpmdb" && break;
        done;
    fi;
    rpm --dbpath "$STAGE/rpmdb" "$@"
}
journal () 
{ 
    journalctl --no-pager -q -o json --since "-${DAYS} days" --output-fields=MESSAGE,_PID,_COMM,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,PRIORITY,_UID | tail -c 60000000 | redact_log
}
```

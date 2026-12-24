#!/usr/bin/env bash
# hosttrace-collect: read-only evidence collector for Linux triage.
#
#   sudo ./hosttrace-collect.sh -o /mnt/usb          write an archive to a directory
#   sudo ./hosttrace-collect.sh -o - > host.tar.gz   stream it, writing nothing to disk
#   ./hosttrace-collect.sh --explain                 print every command and why, run nothing
#
# Needs bash 4.2+, GNU coreutils, findutils, grep, sed, awk, tar and gzip.
# It never writes outside its staging directory (RAM-backed /dev/shm when that
# exists) and the output directory you choose. It never stores password hashes,
# private keys or full process environments. See docs/COLLECTOR.md.
set -u
VERSION="1.0.0"

ORIGINAL_LD_PRELOAD="${LD_PRELOAD:-}"
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT BASH_ENV ENV CDPATH GLOBIGNORE
export LC_ALL=C TZ=UTC PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
shopt -s nullglob dotglob

OUT="." ; DAYS=14 ; MODE=collect ; LIMIT=180
usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; }
while [ $# -gt 0 ]; do
  case "$1" in
    -o|--output)     OUT="${2:?missing value for $1}"; shift 2 ;;
    --days)          DAYS="${2:?missing value for $1}"; shift 2 ;;
    --step-timeout)  LIMIT="${2:?missing value for $1}"; shift 2 ;;
    --explain)       MODE=explain; shift ;;
    --redact-stdin)  MODE=redact; shift ;;       # used by the test suite
    --redact-log-stdin) MODE=redactlog; shift ;; # used by the test suite
    -h|--help)       usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
case "$DAYS$LIMIT" in *[!0-9]*) echo "--days and --step-timeout take whole numbers" >&2; exit 2 ;; esac
export DAYS

# --------------------------------------------------------------------------
# Helpers. They are exported because every step runs in its own `bash -c`
# under `timeout`, so that one stuck command cannot stall the collection.
# --------------------------------------------------------------------------

# Remove likely secrets from configuration, command lines and shell history.
# Best effort: a password typed on its own at a prompt looks like any word.
redact() {
  sed -E \
    -e 's#(://[^/:@[:space:]]+:)[^@/[:space:]]+@#\1[REDACTED]@#g' \
    -e 's/(echo|printf)[^|;&]*(\|[[:space:]]*((sudo[[:space:]]+)?chpasswd|sudo[[:space:]]+(-[A-Za-z]+[[:space:]]+)*-S))/\1 [REDACTED] \2/g' \
    -e 's/(chpasswd[^<]*<<<[[:space:]]*).*/\1[REDACTED]/' \
    -e 's/(sshpass[[:space:]]+-p[[:space:]]*)("[^"]*"|'"'[^']*'"'|[^[:space:]]+)/\1[REDACTED]/g' \
    -e 's/((mysql|mysqldump|mariadb|mysqladmin)[^|;&]*[[:space:]]-p)("[^"]*"|'"'[^']*'"'|[^[:space:]]+)/\1[REDACTED]/g' \
    -e 's/((curl|wget)[^|;&]*[[:space:]](-u|--user)[[:space:]=]*[^:[:space:]]+:)[^[:space:]]+/\1[REDACTED]/g' \
    -e 's/((useradd|usermod)[^|;&]*[[:space:]](-p|--password)[[:space:]=]*)[^[:space:]]+/\1[REDACTED]/g' \
    -e 's/(openssl[[:space:]]+passwd).*/\1 [REDACTED]/' \
    -e 's/(identified[[:space:]]+by[[:space:]]+)[^[:space:];]+/\1[REDACTED]/Ig' \
    -e 's/((bearer|basic)[[:space:]]+)[A-Za-z0-9._~+/=-]{8,}/\1[REDACTED]/Ig' \
    -e 's/(--?[a-z-]*(password|passwd|passphrase|secret|token|api-?key)[=[:space:]]+)("[^"]*"|'"'[^']*'"'|[^[:space:]]+)/\1[REDACTED]/Ig' \
    -e 's/(([a-z0-9_]*(passwd|password|passphrase|secret|token|api_?key|access_?key|_pwd)[a-z0-9_]*)["'"'"']?[[:space:]]*[=:][[:space:]]*)("[^"]*"|'"'[^']*'"'|[^[:space:];&]+)/\1[REDACTED]/Ig' \
    -e 's/(AKIA|ASIA)[A-Z0-9]{16}/[REDACTED-AWS-KEY-ID]/g' \
    -e 's/\$(1|2[aby]|5|6|y|gy)\$[A-Za-z0-9.\/$=,]{8,}/[REDACTED-HASH]/g'
}

# Logs need a narrower filter: "pam_unix(passwd:chauthtok)" must survive.
# People also type their password into the username prompt, so an unknown
# username that looks like a password is masked too.
redact_log() {
  sed -E \
    -e 's#(://[^/:@[:space:]]+:)[^@/[:space:]]+@#\1[REDACTED]@#g' \
    -e 's/([a-z0-9_-]*(password|passwd|passphrase|secret|token|api_?key|access_?key)[a-z0-9_-]*(=|%3D))[^&[:space:]"]+/\1[REDACTED]/Ig' \
    -e 's/(--?[a-z-]*(password|passphrase|secret|token)[[:space:]]+)[^[:space:]"]+/\1[REDACTED]/Ig' \
    -e 's/(sshpass[[:space:]]+-p[[:space:]]*)[^[:space:]"]+/\1[REDACTED]/g' \
    -e 's/((bearer|basic)[[:space:]]+)[A-Za-z0-9._~+/=-]{8,}/\1[REDACTED]/Ig' \
    -e 's/((invalid|illegal) user )[^[:space:]]*([A-Z][^[:space:]]*[0-9]|[0-9][^[:space:]]*[A-Z]|[!@#$%^\&*?])[^[:space:]]*/\1[REDACTED-LOOKS-LIKE-PASSWORD]/g' \
    -e 's/\$(1|2[aby]|5|6|y|gy)\$[A-Za-z0-9.\/$=,]{8,}/[REDACTED-HASH]/g'
}

# find(1) record: type mode uid gid size mtime ctime <tab> path NUL linktarget NUL
export META='%y\t%m\t%U\t%G\t%s\t%T@\t%C@\t%p\0%l\0'

# Is this path something whose contents must never be copied or hashed?
# Checks the resolved path and the inode, so a symlink or hard link to
# /etc/shadow planted as "~/.bash_history" is refused as well.
is_secret() {
  local real s
  real=$(readlink -f -- "$1") || return 0
  case "$real" in
    /etc/shadow*|/etc/gshadow*|/etc/security/opasswd*|/var/backups/shadow*|/var/backups/gshadow*) return 0 ;;
    /proc/*|/sys/*|/dev/*) return 0 ;;
    */.env|*/.env.*|*/.netrc|*/.pgpass|*/.my.cnf|*.pem|*.key|*.p12|*.pfx|*.kdbx|*/ssh_host_*_key) return 0 ;;
  esac
  for s in /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow-; do [ "$real" -ef "$s" ] && return 0; done
  head -c 4096 -- "$real" 2>/dev/null | grep -aq 'PRIVATE KEY-----' && return 0
  return 1
}

note_unread() { printf '%s\t%s\n' "$2" "$1" >> "$STAGE/unreadable.tsv"; }

# grab FILTER MAXBYTES FILE...  copy text files into rootfs/ through a filter.
grab() {
  local filter=$1 max=$2 f dest size; shift 2
  for f in "$@"; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    if [ -L "$f" ]; then note_unread "$f" "symlink to $(readlink -- "$f"), not followed"; continue; fi
    [ -f "$f" ] || continue
    if [ ! -r "$f" ]; then note_unread "$f" "permission denied"; continue; fi
    if is_secret "$f"; then note_unread "$f" "contents withheld: secret material"; continue; fi
    size=$(stat -c %s -- "$f") || { note_unread "$f" "disappeared"; continue; }
    dest="$STAGE/data/rootfs$f"
    mkdir -p -- "$(dirname -- "$dest")"
    case "$f" in
      *.gz) gzip -dc -- "$f" 2>/dev/null | tail -c "$max" | "$filter" > "${dest%.gz}" ;;
      *.xz|*.zst|*.bz2) note_unread "$f" "compressed format not read"; continue ;;
      *)    tail -c "$max" -- "$f" | "$filter" > "$dest" ;;
    esac
    [ "$size" -gt "$max" ] && note_unread "$f" "truncated: kept the last $max of $size bytes"
  done
  return 0
}

# Home directories named in /etc/passwd. The file is read directly, because
# getent could reach out to LDAP and leave network traces.
homes() { awk -F: '$6 ~ /^\/./ {print $6}' /etc/passwd | sort -u | while IFS= read -r h; do [ -d "$h" ] && printf '%s\n' "$h"; done; }

# Local filesystems worth searching. Network mounts are skipped on purpose.
roots() {
  awk '$3 ~ /^(ext[234]|xfs|btrfs|zfs|f2fs|overlay|tmpfs|vfat)$/ {print $2}' /proc/mounts \
    | grep -Ev '^/(proc|sys|run|snap|boot/efi|var/lib/(docker|containerd|kubelet))(/|$)' \
    | sed 's/\\040/ /g' | sort -u | while IFS= read -r m; do [ -d "$m" ] && printf '%s\n' "$m"; done
}

walk() { # walk FIND-EXPRESSION...   over every local filesystem, one at a time
  local -a r=(); mapfile -t r < <(roots)
  [ ${#r[@]} -gt 0 ] || r=(/)
  find "${r[@]}" -xdev \( -path /proc -o -path /sys -o -path /run -o -path /var/lib/docker -o -path /var/lib/containerd -o -path "$STAGE" \) -prune -o "$@"
}

authorized_keys() {
  local h f pat u n line type blob rest opts hex meta
  local -a files=()
  while IFS= read -r h; do files+=("$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"); done < <(homes)
  while read -r pat; do
    case "$pat" in /*) while IFS=: read -r u _; do files+=("${pat//%u/$u}"); done < /etc/passwd ;; esac
  done < <(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null \
           | awk 'tolower($1)=="authorizedkeysfile"{for(i=2;i<=NF;i++)print $i}')
  printf '%s\n' "${files[@]}" | sort -u | while IFS= read -r f; do
    [ -e "$f" ] || continue
    [ -r "$f" ] || { note_unread "$f" "permission denied"; continue; }
    is_secret "$f" && { note_unread "$f" "contents withheld: secret material"; continue; }
    meta=$(stat -c '%U\t%a\t%Y\t%Z' -- "$f"); n=0
    while IFS= read -r line || [ -n "$line" ]; do
      n=$((n+1))
      if [[ $line =~ ^[[:space:]]*(#|$) ]]; then continue; fi
      if [[ $line =~ ^(.*[[:space:]])?((ssh|ecdsa|sk)-[a-z0-9@.-]+)[[:space:]]+([A-Za-z0-9+/=]+)[[:space:]]*(.*)$ ]]; then
        opts=${BASH_REMATCH[1]}; type=${BASH_REMATCH[2]}; blob=${BASH_REMATCH[4]}; rest=${BASH_REMATCH[5]}
        hex=$(printf '%s' "$blob" | base64 -d 2>/dev/null | sha256sum | cut -d' ' -f1)
      else opts="unparsed"; type="?"; hex="?"; rest=""; fi
      printf '%s\t%s\t%s\t%s\t%s\t%b\t%s\n' "$f" "$n" "$type" "$hex" "${rest//$'\t'/ }" "$meta" "${opts//$'\t'/ }"
    done < "$f"
  done
}

ssh_dirs() {
  local h k; homes | while IFS= read -r h; do
    [ -d "$h/.ssh" ] || continue
    find "$h/.ssh" -maxdepth 2 -printf "$META"
  done
}

private_keys() { # names only: which files hold a private key, never the key
  local h k; homes | while IFS= read -r h; do
    for k in "$h"/.ssh/*; do
      [ -f "$k" ] && head -c 4096 -- "$k" 2>/dev/null | grep -aq 'PRIVATE KEY-----' && stat -c '%U	%a	%s	%Y	%n' -- "$k"
    done
  done
}

processes() { # shell built-ins where possible: a busy server has thousands of processes
  local hz bt p pid stat rest comm exe cwd cmd ld sha uid k v
  local -a s args env
  local risky='pass|pwd|token|secret|key|://|-p|-u|earer|AKIA|chpasswd|[$][0-9a-z]+[$]'
  hz=$(getconf CLK_TCK); bt=$(awk '$1=="btime"{print $2}' /proc/stat)
  shopt -s nocasematch
  for p in /proc/[0-9]*; do
    pid=${p#/proc/}; stat=""; uid=""; exe=""; cwd=""; cmd=""; ld=""; sha=""; args=(); env=()
    IFS= read -r -d '' stat 2>/dev/null < "$p/stat"
    [ -n "$stat" ] || continue
    comm=${stat#*(}; comm=${comm%)*}; rest=${stat##*) }
    read -ra s <<< "$rest"
    while read -r k v _; do [ "$k" = Uid: ] && { uid=$v; break; }; done 2>/dev/null < "$p/status"
    mapfile -d '' -t args 2>/dev/null < "$p/cmdline"
    if [ "$pid" != 2 ] && [ "${s[1]}" != 2 ]; then # kernel threads have none of this
      exe=$(readlink "$p/exe"); cwd=$(readlink "$p/cwd")
      cmd="${args[*]}"
      [[ $cmd =~ $risky ]] && cmd=$(printf '%s' "$cmd" | redact)
      if [ -r "$p/environ" ]; then # only loader variables are kept, nothing else
        mapfile -d '' -t env < "$p/environ"
        for v in "${env[@]}"; do case "$v" in LD_PRELOAD=*|LD_LIBRARY_PATH=*|LD_AUDIT=*) ld+="$v " ;; esac; done
      else note_unread "$p/environ" "permission denied"; fi
      case "$exe" in *' (deleted)'|/memfd:*|/tmp/*|/var/tmp/*|/dev/shm/*) sha=$(sha256sum 2>/dev/null < "$p/exe" | cut -d' ' -f1) ;; esac
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "${s[1]}" "$uid" "$((bt + ${s[19]} / hz))" \
      "${comm//[$'\t\n']/ }" "${exe//[$'\t\n']/ }" "${cwd//[$'\t\n']/ }" "${cmd//[$'\t\n']/ }" "${ld//[$'\t\n']/ }" "$sha"
  done 2>/dev/null
}

mapped_libraries() { # shared objects mapped from unusual places, per process
  local p; for p in /proc/[0-9]*; do
    [ -r "$p/maps" ] || continue
    awk -v pid="${p#/proc/}" 'NF>=6 && $2 ~ /x/ {f=$6; for(i=7;i<=NF;i++) f=f" "$i;
      if (f ~ /^\// && (f !~ /^\/(usr\/)?(lib|lib64|lib32|bin|sbin|libexec)\// || f ~ /\(deleted\)$/) && !seen[f]++) print pid"\t"f}' "$p/maps" 2>/dev/null
  done
}

# A library that hides processes filters directory listings. Asking for each
# process number directly is a second opinion on the same question.
hidden_processes() {
  local -A seen=(); local p i last tgid
  for p in /proc/[0-9]*; do seen[${p#/proc/}]=1; done
  last=$(awk '{print $5}' /proc/loadavg); last=$((last + 2000)); [ "$last" -gt 600000 ] && last=600000
  local -a cand=()
  for ((i=1; i<=last; i++)); do [ -z "${seen[$i]:-}" ] && [ -e "/proc/$i/status" ] && cand+=("$i"); done
  for p in /proc/[0-9]*; do seen[${p#/proc/}]=1; done
  for i in "${cand[@]}"; do
    [ -n "${seen[$i]:-}" ] && continue
    tgid=$(awk '$1=="Tgid:"{print $2}' "/proc/$i/status" 2>/dev/null)
    [ "$tgid" = "$i" ] && printf '%s\t%s\n' "$i" "$(readlink "/proc/$i/exe")"
  done
  echo "# probed process numbers 1-$last"
}

WATCHED="/etc /usr/local /opt /srv /tmp /var/tmp /dev/shm /root /home /var/www /var/spool/cron /usr/lib/systemd /usr/lib/cgi-bin"; export WATCHED

watched() { local -a d=(); local x; for x in $WATCHED; do [ -d "$x" ] && d+=("$x"); done
  find "${d[@]}" -maxdepth 7 -path "$STAGE" -prune -o "$@"; }

watched_hashes() {
  watched -type f -size -20480k ! -path '/etc/shadow*' ! -path '/etc/gshadow*' ! -path '*/.ssh/*' \
    ! -name '*.pem' ! -name '*.key' ! -name '*_key' ! -name '*.p12' ! -name '*.pfx' ! -name '*.kdbx' \
    ! -name '.env*' ! -name '.netrc' ! -name '.pgpass' ! -name '.my.cnf' ! -name 'opasswd' \
    -print0 | head -z -n 60000 | xargs -0 -r sha256sum -z
}

web_scan() { # lines in web scripts that run commands or decode hidden code
  local d; for d in /var/www /srv /usr/share/nginx/html /opt /usr/lib/cgi-bin; do
    [ -d "$d" ] || continue
    find "$d" -xdev -type f -size -1024k \( -name '*.php*' -o -name '*.phtml' -o -name '*.phar' -o -name '*.jsp*' -o -name '*.cgi' -o -name '*.pl' -o -name '*.py' -o -name '.htaccess' \) -print0 \
      | xargs -0 -r grep -aHnEi --null '(shell_exec|passthru|proc_open|popen|pcntl_exec|system|exec|eval|assert|create_function|base64_decode|gzinflate|str_rot13|Runtime\.getRuntime|os\.system|subprocess|AddType|AddHandler|SetHandler)[[:space:]]*[( ]'
  done | cut -c1-400 | redact | head -n 5000
}

shadow_status() { # account state and last-change day; the hash is never printed
  awk -F: 'BEGIN{OFS="\t"} {st="password set"; if($2=="")st="EMPTY PASSWORD"; else if($2 ~ /^[!*]/)st="locked or no password"; print $1,st,$3,$5,$8}' /etc/shadow
}

# Even a query makes rpm write to its own database folder. It gets a copy in
# the staging area instead, which is deleted before the archive is packed.
rpm_query() {
  local d
  if [ ! -d "$STAGE/rpmdb" ]; then
    for d in /usr/lib/sysimage/rpm /var/lib/rpm; do [ -d "$d" ] && [ ! -L "$d" ] && cp -r "$d" "$STAGE/rpmdb" && break; done
  fi
  rpm --dbpath "$STAGE/rpmdb" "$@"
}

journal() {
  journalctl --no-pager -q -o json --since "-${DAYS} days" \
    --output-fields=MESSAGE,_PID,_COMM,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,PRIORITY,_UID | tail -c 60000000 | redact_log
}

export -f redact redact_log is_secret note_unread grab homes roots walk authorized_keys ssh_dirs private_keys \
  processes mapped_libraries hidden_processes watched watched_hashes web_scan shadow_status rpm_query journal

case "$MODE" in redact) redact; exit ;; redactlog) redact_log; exit ;; esac

# --------------------------------------------------------------------------
# Step runner
# --------------------------------------------------------------------------
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
say() { [ "$MODE" = collect ] && printf '%s\n' "$*" >&2; return 0; }

step() { # step ID OUTPUT WHY COMMAND
  local id=$1 out=$2 why=$3 cmd=$4 t0 t1 rc bytes err
  if [ "$MODE" = explain ]; then
    printf '### %s\n\n%s\n\nOutput: `%s`\n\n```bash\n%s\n```\n\n' "$id" "$why" "$out" "$cmd"; return
  fi
  t0=$(now); err="$STAGE/err"
  if [ "$out" = "rootfs/" ]; then
    timeout -k 5 "$LIMIT" bash -O nullglob -O dotglob -c "$cmd" >/dev/null 2>"$err"; rc=$?; bytes="-"
  else
    mkdir -p "$STAGE/data/$(dirname "$out")"
    timeout -k 5 "$LIMIT" bash -O nullglob -O dotglob -c "$cmd" >"$STAGE/data/$out" 2>"$err"; rc=$?
    bytes=$(stat -c %s "$STAGE/data/$out")
  fi
  t1=$(now)
  [ "$rc" = 124 ] || [ "$rc" = 137 ] && note_unread "$id" "step stopped after ${LIMIT}s, output is partial"
  if [ -s "$err" ]; then
    grep -a 'Permission denied' "$err" | head -n 500 | tr '\t' ' ' | sed 's/^/permission denied\t/' >> "$STAGE/unreadable.tsv"
    grep -av 'Permission denied' "$err" | head -n 20 | tr '\t' ' ' | sed "s/^/$id: message from command\t/" >> "$STAGE/unreadable.tsv"
  fi
  printf '%s\t%s\t%s\texit=%s\tbytes=%s\t%s\n' "$t0" "$t1" "$id" "$rc" "$bytes" "${cmd//$'\n'/ }" >> "$STAGE/collection.log"
  say "  $id"
}

all_steps() {
step os            system/os-release   "Which distribution and release this is." 'cat /etc/os-release'
step kernel        system/kernel       "Kernel version, build and boot options." 'cat /proc/version /proc/cmdline'
step modules       system/modules      "Loaded kernel modules, to spot ones missing from the clean snapshot. A kernel rootkit can hide from this list." 'cat /proc/modules'
step taint         system/tainted      "Kernel taint flags: non-zero can mean an unsigned or out-of-tree module." 'cat /proc/sys/kernel/tainted'
step hosts         rootfs/             "Name overrides that could redirect updates or logging." 'grab cat 262144 /etc/hosts /etc/resolv.conf'

step passwd        users/passwd        "Accounts. A hash found in the password field is replaced before it is written." 'awk -F: '"'"'BEGIN{OFS=":"} {if($2!="x"&&$2!="*"&&$2!="!"&&$2!="")$2="[REDACTED-HASH]"; print}'"'"' /etc/passwd'
step group         users/group         "Group membership, for example who is in sudo or docker." 'cat /etc/group'
step shadow_status users/shadow_status "Whether each account has a password and the day it last changed. Hashes stay inside awk and are never written." 'shadow_status'
step auth_keys     users/authorized_keys "Public keys allowed to log in: fingerprint, comment, options and file times." 'authorized_keys'
step ssh_dirs      users/ssh_dirs.meta "Names, owners and times of files in each .ssh directory." 'ssh_dirs'
step private_keys  users/private_keys  "Names of private key files. The keys themselves are not copied or hashed." 'private_keys'
step sshd_config   rootfs/             "SSH server settings, such as root login and password login." 'grab cat 262144 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*'
step sudoers       rootfs/             "Who may run what as root." 'grab cat 262144 /etc/sudoers /etc/sudoers.d/*'
step pam           rootfs/             "Login rules. A changed PAM file can accept a second password." 'grab cat 262144 /etc/pam.d/*'

step cron          rootfs/             "Scheduled jobs for the system and each user, with likely secrets removed." 'grab redact 262144 /etc/crontab /etc/anacrontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/* /var/spool/cron/crontabs/*'
step units         rootfs/             "Service and timer files added on this machine, for the system and each user." 'grab redact 262144 /etc/systemd/system/* /etc/systemd/system/*.d/* /run/systemd/system/* /usr/local/lib/systemd/system/* /etc/systemd/user/* /etc/rc.local; homes | while IFS= read -r h; do grab redact 262144 "$h"/.config/systemd/user/*; done'
step unit_state    services/units      "Services, timers and sockets as systemd sees them. Empty when systemd is not running." '[ -d /run/systemd/system ] && systemctl list-units --all --type=service,timer,socket --no-pager --plain --no-legend || true'
step unit_files    services/unit_files "Which units start at boot." '[ -d /run/systemd/system ] && systemctl list-unit-files --no-pager --plain --no-legend || true'
step timers        services/timers     "When each timer last ran and will next run." '[ -d /run/systemd/system ] && systemctl list-timers --all --no-pager --plain --no-legend || true'

step shell_rc      rootfs/             "Scripts that run at every login, with likely secrets removed." 'grab redact 262144 /etc/profile /etc/bash.bashrc /etc/environment /etc/profile.d/*; homes | while IFS= read -r h; do grab redact 262144 "$h"/.bashrc "$h"/.profile "$h"/.bash_profile "$h"/.bash_login "$h"/.bash_logout "$h"/.zshrc; done'
step history       rootfs/             "Commands users typed, with likely secrets removed." 'homes | while IFS= read -r h; do grab redact 1048576 "$h"/.bash_history "$h"/.zsh_history "$h"/.sh_history "$h"/.ash_history; done'
step ld_config     rootfs/             "Libraries forced into every program (ld.so.preload) and extra library paths." 'grab cat 262144 /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d/*'

step processes     proc/processes      "Every process with parent, start time, program path, folder and command line. Only LD_ variables are read from the environment. Deleted programs and programs in temporary folders are hashed." 'processes'
step mapped_libs   proc/mapped_libraries "Code mapped into processes from unusual places or from deleted files." 'mapped_libraries'
step hidden_procs  proc/hidden         "Processes that exist but are missing from the directory listing." 'hidden_processes'
step net_tcp       net/tcp             "TCP connections straight from the kernel, not from a tool that may be replaced." 'cat /proc/net/tcp'
step net_tcp6      net/tcp6            "The same for IPv6." 'cat /proc/net/tcp6 || true'
step net_udp       net/udp             "UDP sockets." 'cat /proc/net/udp'
step net_udp6      net/udp6            "The same for IPv6." 'cat /proc/net/udp6 || true'
step net_owners    net/socket_owners   "Which process holds each socket." 'find /proc/[0-9]*/fd -maxdepth 1 -lname "socket:*" -printf "%p\t%l\n" 2>/dev/null || true'

step watched       files/watched.meta  "Owner, mode, size and times of files in places attackers use: configuration, temporary, home, web and local program folders." 'watched -printf "$META" | head -z -n 200000'
step watched_hash  files/watched.sha256 "SHA-256 of those files up to 20 MB, leaving out keys and password files." 'watched_hashes'
step suid          files/suid.meta     "Programs that run with their owner's rights (SUID or SGID)." 'walk -type f -perm /6000 -printf "$META"'
step suid_hash     files/suid.sha256   "SHA-256 of those programs." 'walk -type f -perm /6000 -print0 | xargs -0 -r sha256sum -z'
step capabilities  files/capabilities  "Programs with extra kernel rights, another way to keep root." 'command -v getcap >/dev/null && getcap -r /usr /opt /home /root /tmp /var/tmp /dev/shm 2>/dev/null || true'
step recent        files/recent.meta   "Files changed in the last \$DAYS days on any local filesystem (default 14)." 'walk -type f \( -mtime "-$DAYS" -o -ctime "-$DAYS" \) -printf "$META" | head -z -n 200000'
step web_scan      files/web_scan      "Lines in web scripts that run commands or unpack hidden code." 'web_scan'

step utmp          login/utmp          "Who is logged in now (binary record)." 'cat /run/utmp /var/run/utmp 2>/dev/null | head -c 384000'
step wtmp          login/wtmp          "Login and logout history (binary record)." 'cat /var/log/wtmp 2>/dev/null | tail -c 38400000'
step btmp_size     login/btmp_size     "Only the size of the failed-login record, because mistyped passwords end up in it as usernames." 'stat -c "%s	%Y" /var/log/btmp 2>/dev/null || true'
step auth_logs     rootfs/             "Login, sudo and account-change logs." 'grab redact_log 52428800 /var/log/auth.log* /var/log/secure*'
step system_logs   rootfs/             "System and cron logs." 'grab redact_log 20971520 /var/log/syslog* /var/log/messages* /var/log/cron*'
step web_logs      rootfs/             "Web server access and error logs." 'grab redact_log 52428800 /var/log/apache2/*log* /var/log/nginx/*log* /var/log/httpd/*log*'
step journal       logs/journal.json   "The systemd journal for the last \$DAYS days, when there is one." 'command -v journalctl >/dev/null && [ -d /run/systemd/system ] && journal || true'
step audit         logs/audit.log      "Kernel audit records, when auditd is installed. Keystroke records are dropped because they can hold passwords." '[ -r /var/log/audit/audit.log ] && cat /var/log/audit/audit.log | grep -avE "type=(TTY|USER_TTY)" | tail -c 52428800 | redact_log || true'
step log_files     logs/log_files.meta "Size and times of every log file, to spot emptied or missing ones." 'find /var/log -printf "$META"'

step packages      packages/installed  "Installed packages and versions." 'if command -v dpkg-query >/dev/null; then dpkg-query -W -f "\${Package}\t\${Version}\n"; elif command -v rpm >/dev/null; then rpm_query -qa --qf "%{NAME}\t%{VERSION}-%{RELEASE}\n"; fi'
step pkg_owned     packages/owned      "Which package each file belongs to, so that anything else stands out." 'if [ -d /var/lib/dpkg/info ]; then cd /var/lib/dpkg/info && awk "{p=FILENAME; sub(/(:[a-z0-9]+)?[.]list\$/, \"\", p); print p \"\t\" \$0}" *.list; elif command -v rpm >/dev/null; then rpm_query -qa --qf "[%{=NAME}\t%{FILENAMES}\n]"; fi'
step pkg_verify    packages/verify     "Compares installed files with the checksums the package manager recorded. An attacker with root can change those too." 'if command -v dpkg >/dev/null; then dpkg --verify; elif command -v rpm >/dev/null; then rpm_query -Va --nomtime; fi || true'
step pkg_logs      rootfs/             "When packages were installed, upgraded or removed." 'grab redact_log 20971520 /var/log/dpkg.log* /var/log/apt/history.log* /var/log/dnf.rpm.log*'
}

if [ "$MODE" = explain ]; then
  STAGE='$STAGE'; all_steps
  printf '## Helper functions used above\n\n```bash\n'
  declare -f redact redact_log is_secret note_unread grab homes roots walk watched watched_hashes shadow_status authorized_keys ssh_dirs private_keys processes mapped_libraries hidden_processes web_scan rpm_query journal
  printf '```\n'; exit 0
fi

# --------------------------------------------------------------------------
# Collection
# --------------------------------------------------------------------------
if [ "$OUT" != "-" ] && { [ ! -d "$OUT" ] || [ ! -w "$OUT" ]; }; then echo "output directory is missing or not writable: $OUT" >&2; exit 2; fi
if [ -d /dev/shm ] && [ -w /dev/shm ]; then BASE=/dev/shm
elif [ "$OUT" != "-" ]; then BASE=$OUT
else echo "/dev/shm is not writable, so -o - cannot stage in memory; use -o DIR" >&2; exit 2; fi
STAGE=$(mktemp -d "$BASE/hosttrace.XXXXXXXX") || exit 1
export STAGE
trap 'rm -rf -- "$STAGE"' EXIT
trap 'exit 130' INT TERM
mkdir "$STAGE/data"; : > "$STAGE/unreadable.tsv"; : > "$STAGE/collection.log"

HOST=$(cat /proc/sys/kernel/hostname); START=$(now)
ZONE=$(readlink -f /etc/localtime 2>/dev/null | sed -n 's#.*/zoneinfo/##p'); [ -n "$ZONE" ] || ZONE=$(cat /etc/timezone 2>/dev/null)
say "hosttrace-collect $VERSION on $HOST"
[ "$(id -u)" = 0 ] || { say "warning: not running as root, so much of the evidence will be unreadable"; note_unread "whole collection" "run without root: expect missing evidence"; }
all_steps
rm -rf -- "$STAGE/err" "$STAGE/rpmdb"

{
  printf 'format=1\ncollector_version=%s\ncollector_sha256=%s\n' "$VERSION" "$([ -f "$0" ] && sha256sum < "$0" | cut -d' ' -f1)"
  printf 'hostname=%s\nstarted_utc=%s\nfinished_utc=%s\n' "$HOST" "$START" "$(now)"
  printf 'timezone=%s\nutc_offset=%s\nuid=%s\ncollector_pid=%s\n' "${ZONE:-unknown}" "$(TZ=${ZONE:-UTC} date +%z)" "$(id -u)" "$$"
  printf 'boot_time=%s\nrecent_days=%s\n' "$(awk '$1=="btime"{print $2}' /proc/stat)" "$DAYS"
  printf 'systemd=%s\n' "$([ -d /run/systemd/system ] && echo yes || echo no)"
  printf 'container=%s\n' "$({ [ -e /.dockerenv ] || [ -e /run/.containerenv ]; } && echo yes || echo no)"
  printf 'collector_ld_preload=%s\n' "$ORIGINAL_LD_PRELOAD"
} > "$STAGE/meta.txt"

( cd "$STAGE" && find . -type f ! -name manifest.sha256 -print0 | sort -z | xargs -0 sha256sum > manifest.sha256 )
NAME="hosttrace-$(printf '%s' "$HOST" | tr -c 'A-Za-z0-9.-' '_')-$(date -u +%Y%m%dT%H%M%SZ)"
if [ "$OUT" = "-" ]; then
  tar -C "$STAGE" --sort=name --numeric-owner --owner=0 --group=0 -cf - . | gzip -n | tee >(sha256sum | sed "s/-\$/$NAME.tar.gz/" >&2)
  wait
else
  tar -C "$STAGE" --sort=name --numeric-owner --owner=0 --group=0 -cf - . | gzip -n > "$OUT/$NAME.tar.gz" || exit 1
  ( cd "$OUT" && sha256sum "$NAME.tar.gz" | tee "$NAME.tar.gz.sha256" >&2 )
  say "unread or withheld items: $(wc -l < "$STAGE/unreadable.tsv") (listed in unreadable.tsv)"
  printf '%s\n' "$OUT/$NAME.tar.gz"
fi

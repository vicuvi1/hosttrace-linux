# shellcheck shell=bash
# Sourced first by every script that changes a machine. Two independent checks
# must pass, otherwise nothing runs:
#   1. the marker file that only the lab images contain
#   2. proof of being inside a container, or inside the lab VM, whose virtual
#      hardware is named "hosttrace-lab" by the runner
_lab_marker=$(cat /etc/hosttrace-lab 2>/dev/null || true)
_lab_where=none
if [ -e /.dockerenv ]; then _lab_where=container
elif [ "$(cat /sys/class/dmi/id/product_name 2>/dev/null)" = hosttrace-lab ]; then _lab_where=vm; fi
if [ "$_lab_marker" != 'throwaway hosttrace lab machine' ] || [ "$_lab_where" = none ]; then
  echo "REFUSED: this script only runs inside the hosttrace lab (marker: ${_lab_marker:-missing}, location: $_lab_where)." >&2
  exit 97
fi

# Ground truth: what the script really did and when. The analyser never sees it.
truth() { printf 'TRUTH\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10)

# session SOURCE_IP [ssh options] user@host  < commands
# A real interactive login, so the shell writes its history like a person's
# would. Each line is typed only when the prompt is back, because sudo throws
# away input that arrives early. With SSHPASS set, sshpass answers the password.
session() {
  local src=$1 line rc=0 pid; shift
  local -a via=(); [ -n "${SSHPASS:-}" ] && via=(sshpass -e)
  coproc BOX { exec timeout 300 "${via[@]}" ssh -tt -b "$src" "${SSH_OPTS[@]}" "$@" 2>&1; }
  pid=$BOX_PID; local in=${BOX[0]} out=${BOX[1]}
  while IFS= read -r line; do
    _prompt "$in" || break
    { printf '%s\n' "$line" >&"$out"; } 2>/dev/null || break
  done
  while IFS= read -r -t 60 -u "$in" _; do :; done 2>/dev/null
  wait "$pid" || rc=$?
  # The shell passes on the status of its last command. Only a failed or stuck login matters.
  case "$rc" in 5|124|255) echo "session to ${*: -1} failed ($rc): ${_seen: -300}" >&2; return 1 ;; esac
}
_seen=""
_prompt() { # wait until the output pauses at "$ " or "# "
  local ch quiet=0; _seen=""
  while [ "$quiet" -lt 240 ]; do
    if IFS= read -r -d '' -n 1 -t 0.25 -u "$1" ch; then _seen+=$ch; quiet=0
    else
      [ $? -gt 128 ] || return 1   # not a pause: the connection is gone
      [[ $_seen =~ [\$\#]\ $ ]] && return 0
      quiet=$((quiet + 1))
    fi
  done
  return 1
}

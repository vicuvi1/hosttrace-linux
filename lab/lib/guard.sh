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
# would. Lines are typed one by one: sudo throws away input that arrives early.
# With SSHPASS set, sshpass answers the password prompt.
session() {
  local src=$1 line rc=0; shift
  local -a via=(); [ -n "${SSHPASS:-}" ] && via=(sshpass -e)
  { sleep 1; while IFS= read -r line; do printf '%s\n' "$line"; sleep 0.4; done; sleep 2; } \
    | timeout 90 "${via[@]}" ssh -tt -b "$src" "${SSH_OPTS[@]}" "$@" >/dev/null || rc=$?
  # The shell passes on the status of its last command. Only a failed or stuck login matters.
  case "$rc" in 5|124|255) echo "session to ${*: -1} failed ($rc)" >&2; return 1 ;; esac
}

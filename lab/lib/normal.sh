#!/bin/bash
# Ordinary administrator work from the usual workstation, before and after the
# clean snapshot, so that no scenario contains only attack traces.
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
A=("$ADMIN_IP" -i "${LAB_HOME:-/root}/.ssh/id_ed25519" "ana@$TARGET_IP")
case "$1" in
  before)
    session "${A[@]}" <<'CMDS'
uptime
df -h
sudo tail -n 5 /var/log/syslog
exit
CMDS
    ;;
  after)
    # one honest typo, then a normal session
    sshpass -p 'wrong-password' ssh -b "$ADMIN_IP" "${SSH_OPTS[@]}" -o PubkeyAuthentication=no "ana@$TARGET_IP" true 2>/dev/null || true
    session "${A[@]}" <<'CMDS'
free -m
sudo ls /etc/cron.d
exit
CMDS
    ;;
esac

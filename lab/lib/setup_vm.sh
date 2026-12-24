#!/bin/bash
# Prepares the lab VM: two network namespaces that play the attacker and the
# administrator, audit rules, and then the same accounts as in the containers.
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
box() { # box NAME SERVER_IP FIRST_IP SECOND_IP
  ip netns add "$1"
  ip link add "$1-srv" type veth peer name eth0 netns "$1"
  ip addr add "$2/28" dev "$1-srv"; ip link set "$1-srv" up
  ip netns exec "$1" sh -c "ip addr add $3/28 dev eth0; ip addr add $4/28 dev eth0; ip link set eth0 up; ip link set lo up"
  mkdir -p "/run/hosttrace-lab/$1/.ssh"; chmod -R go-rwx "/run/hosttrace-lab/$1"
}
net() { echo "${1%.*}.$(( ${1##*.} - 8 ))"; }   # the server has the .2 of each block, the first guest the .10
box admin "$(net "$ADMIN_IP")" "$ADMIN_IP" "$ADMIN_IP2"
box attacker "$(net "$ATTACKER_IP")" "$ATTACKER_IP" "$ATTACKER_IP2"
ssh-keygen -q -t ed25519 -N '' -C ana@workstation -f /run/hosttrace-lab/admin/.ssh/id_ed25519
ssh-keygen -q -t ed25519 -N '' -C backup@workstation -f /run/hosttrace-lab/attacker/.ssh/stolen_key
cp /run/hosttrace-lab/admin/.ssh/id_ed25519.pub /lab/admin.pub
cp /run/hosttrace-lab/attacker/.ssh/stolen_key.pub /lab/stolen.pub
# Record what logged-in people run, except the account that drives the lab (1999).
cat > /etc/audit/rules.d/50-users.rules <<'RULES'
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=1999 -F auid!=unset -k user-commands
-w /etc/systemd/system -p wa -k units
RULES
augenrules --load >/dev/null
bash /lab/lib/setup_common.sh

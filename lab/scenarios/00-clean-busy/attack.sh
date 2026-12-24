#!/bin/bash
# Not an attack that works: the background noise every public server gets.
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
for user in root admin ubuntu test oracle postgres git ftpuser; do
  for pw in 123456 admin; do sshpass -p "$pw" ssh -b "$ATTACKER_IP" "${SSH_OPTS[@]}" -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 "$user@$TARGET_IP" true 2>/dev/null & done
  wait || true
done
truth "16 password guesses from $ATTACKER_IP, none of them right"
for p in wp-login.php xmlrpc.php .env .git/config phpmyadmin/ actuator/health cgi-bin/luci vendor/phpunit; do curl -s -o /dev/null --interface "$ATTACKER_IP" -A 'zgrab/0.x' "http://$TARGET_IP/$p"; done
truth "website scan from $ATTACKER_IP, nothing found"

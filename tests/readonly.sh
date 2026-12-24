#!/bin/bash
# Two promises, checked on a real system in a container:
#   1. the collector changes nothing on disk
#   2. no password hash, private key or planted secret ends up in the archive
# usage: tests/readonly.sh [image]     (default: the lab server image)
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${1:-hosttrace-lab-target}; BOX=hosttrace-readonly-$$; TMP=$(mktemp -d)
trap 'docker rm -f "$BOX" >/dev/null 2>&1; rm -rf "$TMP"' EXIT
docker run -d --name "$BOX" --network none --shm-size 128m --entrypoint sleep "$IMAGE" 600 >/dev/null
docker exec -i "$BOX" bash -s <<'BAIT'
set -e
useradd -m baituser && echo 'baituser:Bait-Password-1' | chpasswd
useradd -m baitlink
mkdir -p /root/.ssh /home/baituser/.ssh /etc/cron.d
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nBAITKEYBAITKEY\n-----END OPENSSH PRIVATE KEY-----\n' > /root/.ssh/id_ed25519
printf 'DB_PASSWORD=Bait-Password-2\nmysql -pBait-Password-3 shop\n' > /home/baituser/.bash_history
ln -s /etc/shadow /home/baitlink/.bash_history            # an attacker's trick: make the tool copy the hashes
ln /etc/shadow /home/baitlink/.zsh_history 2>/dev/null || cp -l /etc/shadow /home/baitlink/.zsh_history
ln -s /root/.ssh/id_ed25519 /etc/cron.d/sneaky
cp /root/.ssh/id_ed25519 /etc/cron.d/key-in-the-wrong-place
echo '* * * * * root PGPASSWORD=Bait-Password-4 pg_dump shop' > /etc/cron.d/dump
BAIT
state() { docker exec "$BOX" find / -xdev \( -path /proc -o -path /sys -o -path /dev \) -prune -o -printf '%p|%y|%m|%U|%G|%s|%T@|%C@|%l\n' | sort; }
state > "$TMP/before"
docker exec -i "$BOX" bash -s -- -o - < collector/hosttrace-collect.sh > "$TMP/a.tar.gz" 2> "$TMP/log"
state > "$TMP/after"
if ! diff "$TMP/before" "$TMP/after" > "$TMP/diff"; then echo "FAIL: the collector changed files on disk"; head "$TMP/diff"; exit 1; fi
echo "ok: $(wc -l < "$TMP/before") files and folders have the same content time, metadata time, size, owner and mode as before"
[ -z "$(docker exec "$BOX" ls -A /dev/shm)" ] || { echo "FAIL: staging folder left behind"; exit 1; }
echo "ok: staging area is empty again"
HASHES=$(docker exec "$BOX" awk -F: 'length($2)>10{print $2}' /etc/shadow)
mkdir "$TMP/x" && tar -xzf "$TMP/a.tar.gz" -C "$TMP/x"
printf '%s\n' "$HASHES" BAITKEYBAITKEY Bait-Password- > "$TMP/secrets"
if grep -raFf "$TMP/secrets" "$TMP/x"; then echo "FAIL: a secret reached the archive"; exit 1; fi
grep -q baituser "$TMP/x/data/users/shadow_status"
echo "ok: no hash, private key or planted password in the archive"
python3 -m hosttrace verify "$TMP/a.tar.gz"

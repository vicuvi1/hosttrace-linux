#!/bin/bash
# A working day of the administrator. Nothing here is an attack.
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
KEY=(-i /root/.ssh/id_ed25519)
visit() { for path in / /css/site.css /index.php /favicon.ico /robots.txt; do curl -s -o /dev/null --interface "$ADMIN_IP" -A 'Mozilla/5.0 (visitor)' "http://$TARGET_IP$path" || true; done; }
visit
if [ "$1" = before ]; then exec bash /lab/lib/normal.sh before; fi

# Three mistyped passwords, then the right one.
for i in 1 2 3; do sshpass -p "typo-$i" ssh -b "$ADMIN_IP" "${SSH_OPTS[@]}" -o PubkeyAuthentication=no "ana@$TARGET_IP" true 2>/dev/null || true; done
SSHPASS='Lab-Only-Long-Passphrase-41' session "$ADMIN_IP" -o PubkeyAuthentication=no "ana@$TARGET_IP" <<'CMDS'
sudo tail -n 20 /var/log/auth.log
exit
CMDS

# Packages, a release, a colleague, a job, a sudo rule, a stricter SSH setting.
ssh-keygen -q -t ed25519 -N '' -C 'mihai@laptop' -f /tmp/mihai; PUB=$(cat /tmp/mihai.pub)
mkdir -p /tmp/release/css && cd /tmp/release
printf '<?php\n$rev = trim(shell_exec("cat REVISION"));\necho "Build " . htmlspecialchars($rev);\n' > version.php
echo '2.4.0' > REVISION; echo 'body { font-family: serif }' > css/site.css; touch -d '9 days ago' version.php REVISION css/site.css
tar czf /tmp/shop-2.4.0.tar.gz . && cd /
scp -q -o BindAddress="$ADMIN_IP" "${SSH_OPTS[@]}" "${KEY[@]}" /tmp/shop-2.4.0.tar.gz "ana@$TARGET_IP:/tmp/"
session "$ADMIN_IP" "${KEY[@]}" "ana@$TARGET_IP" <<CMDS
sudo dpkg -i /srv/packages/*.deb
sudo tar xzf /tmp/shop-2.4.0.tar.gz -C /var/www/html
sudo useradd -m -s /bin/bash mihai
sudo mkdir -m 700 /home/mihai/.ssh
echo '$PUB' | sudo tee -a /home/mihai/.ssh/authorized_keys
sudo chown -R mihai:mihai /home/mihai/.ssh
printf '#!/bin/sh\ntar czf /var/backups/shop.tar.gz /var/www/html\n' | sudo tee /usr/local/bin/shop-backup
sudo chmod 755 /usr/local/bin/shop-backup
echo '15 3 * * * root /usr/local/bin/shop-backup' | sudo tee /etc/cron.d/shop-backup
echo 'mihai ALL=(root) /usr/sbin/apache2ctl graceful' | sudo tee /etc/sudoers.d/mihai
echo 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/10-no-passwords.conf
echo "alias ll='ls -la'" >> ~/.bashrc
sudo apache2ctl graceful
exit
CMDS
ssh -b "$ADMIN_IP" "${SSH_OPTS[@]}" -i /tmp/mihai "mihai@$TARGET_IP" uptime >/dev/null

# Later that day, from home: an address the server has not seen before.
session "$ADMIN_IP2" "${KEY[@]}" "ana@$TARGET_IP" <<'CMDS'
printf '#!/bin/sh\nls -l /var/backups\n' > /tmp/check-backup.sh
chmod +x /tmp/check-backup.sh
/tmp/check-backup.sh
echo '0 8 * * 1 df -h > /home/ana/disk-report.txt' | crontab -
sudo logrotate -f /etc/logrotate.conf
sudo pkill -HUP rsyslogd
exit
CMDS
visit

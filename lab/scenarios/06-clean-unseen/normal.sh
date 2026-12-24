#!/bin/bash
# Ordinary work on an application server. Nothing here is an attack.
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
if [ "$1" = before ]; then exec bash /lab/lib/normal.sh before; fi
KEY="$LAB_HOME/.ssh/id_ed25519"; rm -f "$LAB_HOME/new_key" "$LAB_HOME/new_key.pub"
ssh-keygen -q -t ed25519 -N '' -C 'ana@new-workstation' -f "$LAB_HOME/new_key"; PUB=$(cat "$LAB_HOME/new_key.pub")
session "$ADMIN_IP" -i "$KEY" "ana@$TARGET_IP" <<CMDS
sudo useradd --system --home-dir /opt/status --shell /usr/sbin/nologin status
sudo mkdir -p /opt/status/www
echo 'ok' | sudo tee /opt/status/www/index.html
sudo chown -R status:status /opt/status
printf '[Unit]\nDescription=Status page\nAfter=network.target\n[Service]\nUser=status\nExecStart=/usr/bin/python3 -m http.server 8080 --directory /opt/status/www\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n' | sudo tee /etc/systemd/system/status-page.service
printf '#!/bin/sh\ndate > /opt/status/www/updated.txt\n' | sudo tee /usr/local/bin/status-refresh
sudo chmod 755 /usr/local/bin/status-refresh
printf '[Unit]\nDescription=Refresh the status page\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/status-refresh\n' | sudo tee /etc/systemd/system/status-refresh.service
printf '[Unit]\nDescription=Refresh the status page every hour\n[Timer]\nOnCalendar=hourly\n[Install]\nWantedBy=timers.target\n' | sudo tee /etc/systemd/system/status-refresh.timer
sudo systemctl daemon-reload
sudo systemctl enable --now status-page.service status-refresh.timer
curl -s http://127.0.0.1:8080/
echo 'net.core.somaxconn = 1024' | sudo tee /etc/sysctl.d/60-status.conf
sudo sysctl -q --system
sudo sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 4/' /etc/ssh/sshd_config
sudo systemctl reload ssh
echo '$PUB' > ~/.ssh/authorized_keys
exit
CMDS
session "$ADMIN_IP" -i "$LAB_HOME/new_key" "ana@$TARGET_IP" <<'CMDS'
sudo usermod -aG systemd-journal joao
journalctl -u status-page --no-pager | tail -n 3
exit
CMDS
# A colleague's first login on this server, with a password, from the office network.
SSHPASS='Lab-Only-Long-Passphrase-52' session "$ADMIN_IP2" -o PubkeyAuthentication=no "joao@$TARGET_IP" <<'CMDS'
systemctl status status-page --no-pager | head -n 5
mkdir -p ~/bin
printf '#!/bin/sh\ncurl -s http://127.0.0.1:8080/updated.txt\n' > ~/bin/status
chmod +x ~/bin/status
~/bin/status
exit
CMDS

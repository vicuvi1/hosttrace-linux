#!/bin/bash
# The weak spots: a service account that may log in, and a sudo rule that lets it write any file as root.
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
useradd -m -s /bin/bash svc-backup
install -d -m 700 -o svc-backup -g svc-backup /home/svc-backup/.ssh
install -m 600 -o svc-backup -g svc-backup /lab/stolen.pub /home/svc-backup/.ssh/authorized_keys
echo 'svc-backup ALL=(root) NOPASSWD: /usr/bin/tar, /usr/bin/tee' > /etc/sudoers.d/backup && chmod 440 /etc/sudoers.d/backup
# Old-style log times ("Dec 24 07:12:01"), still the default on many servers.
sed -i '1i $ActionFileDefaultTemplate RSYSLOG_TraditionalFileFormat' /etc/rsyslog.conf
rm -f /var/log/auth.log /var/log/syslog

#!/bin/bash
# Turns a fresh lab server into an ordinary one: two accounts, one admin key,
# one legitimate scheduled job. Runs before the clean snapshot is taken.
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
ln -sf "/usr/share/zoneinfo/$LAB_TZ" /etc/localtime; echo "$LAB_TZ" > /etc/timezone
useradd -m -s /bin/bash -G sudo ana
useradd -m -s /bin/bash -G sudo deploy
# Lab-only passwords. The machine lives for about a minute on a network with no way out.
echo 'ana:Lab-Only-Long-Passphrase-41' | chpasswd
echo "deploy:$LAB_WEAK_PASSWORD" | chpasswd
echo 'ana ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ana && chmod 440 /etc/sudoers.d/ana
install -d -m 700 -o ana -g ana /home/ana/.ssh
install -m 600 -o ana -g ana /lab/admin.pub /home/ana/.ssh/authorized_keys
echo "export HISTTIMEFORMAT='%F %T '" > /etc/profile.d/10-history.sh
sed -i "1i HISTTIMEFORMAT='%F %T '" /etc/bash.bashrc
printf '#!/bin/sh\nlogger -t healthcheck "load $(cut -d" " -f1 /proc/loadavg)"\n' > /usr/local/bin/healthcheck && chmod 755 /usr/local/bin/healthcheck
echo '* * * * * root /usr/local/bin/healthcheck' > /etc/cron.d/healthcheck
if [ -f /lab/scenario/setup.sh ]; then bash /lab/scenario/setup.sh; fi
# Restart logging and cron so they pick up the time zone set above.
if [ -d /run/systemd/system ]; then systemctl restart rsyslog cron; else pkill rsyslogd || true; pkill -x cron || true; sleep 0.5; rsyslogd; cron; fi

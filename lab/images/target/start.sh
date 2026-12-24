#!/bin/bash
# Starts the few services the lab server needs. Containers have no systemd.
touch /run/utmp && chgrp utmp /run/utmp && chmod 664 /run/utmp
rsyslogd
cron
/usr/sbin/sshd
[ -x /usr/sbin/apache2ctl ] && apache2ctl start
exec sleep infinity

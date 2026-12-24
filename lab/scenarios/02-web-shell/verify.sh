#!/bin/bash
set -eu
f=/var/www/html/uploads/avatar.php
[ "$(stat -c %U $f)" = www-data ]
[ "$(stat -c %Y $f)" = "$(stat -c %Y /var/www/html/index.php)" ]
grep -q 'POST /upload.php' /var/log/apache2/access.log
pgrep -u www-data -f sess-gc >/dev/null
crontab -l -u www-data | grep -q attacker.invalid

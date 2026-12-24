#!/bin/bash
set -eu
sshd -T | grep -q 'authorizedkeysfile.*keys.d'
test -s /etc/ssh/keys.d/root
apt-config dump | grep -q apt-cache-refresh
test -x /home/lena/.local/bin/sudo
grep -q '.local/bin' /home/lena/.bashrc
getent passwd games | grep -q '/bin/bash$'
passwd -S games | grep -q ' P '
test -s /var/tmp/.fonts.tgz

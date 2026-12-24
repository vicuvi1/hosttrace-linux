#!/bin/bash
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
bash /lab/lib/website.sh
useradd -m -s /bin/bash lena
install -d -m 700 -o lena -g lena /home/lena/.ssh
install -m 600 -o lena -g lena /lab/stolen.pub /home/lena/.ssh/authorized_keys
echo 'lena ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/lena && chmod 440 /etc/sudoers.d/lena

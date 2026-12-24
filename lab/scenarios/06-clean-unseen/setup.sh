#!/bin/bash
set -eu
. /lab/lib/guard.sh 2>/dev/null || { echo "REFUSED: runs only inside the hosttrace lab" >&2; exit 97; }
useradd -m -s /bin/bash -G adm joao
echo 'joao:Lab-Only-Long-Passphrase-52' | chpasswd

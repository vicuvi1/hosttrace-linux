#!/bin/bash
# Confirms with plain commands that the attack left its traces. Independent of the tool.
set -eu
grep -q support@localhost /home/deploy/.ssh/authorized_keys
grep -q support@localhost /root/.ssh/authorized_keys
pid=$(pgrep -x kworkerd); [[ $(readlink "/proc/$pid/exe") == *"(deleted)" ]]
[ "$(grep -c 'Failed password' /var/log/auth.log)" -ge 20 ]

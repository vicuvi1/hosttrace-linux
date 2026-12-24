#!/bin/bash
set -eu
systemctl is-active --quiet systemd-netcheck.service
systemctl is-enabled --quiet systemd-netcheck.timer
id -nG sysbackup | grep -qw sudo
! grep -q 'Accepted password for deploy' /var/log/auth.log
journalctl -q --no-pager | grep -q 'Accepted password for deploy'

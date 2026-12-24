#!/bin/bash
set -eu
systemctl is-active --quiet status-page.service status-refresh.timer
id -nG joao | grep -qw systemd-journal

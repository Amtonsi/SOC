#!/usr/bin/env bash
set -euo pipefail
test "$(hostname)" = soc60
test -z "$(docker ps -aq --filter name=soc-qa-gateway --filter name=soc-qa-xp)"
test ! -e /root/usb-qa/xp && test ! -e /root/usb-qa/io
echo "Disposable emulator absent"
k=$(systemctl is-active kdump.service || true)
echo "kdump.service $k"
systemctl is-active sshd
systemctl --failed --no-legend || :
sync
echo 'Requesting clean shutdown'
systemctl --no-block poweroff

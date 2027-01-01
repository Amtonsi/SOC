#!/bin/bash
set -euo pipefail
test "$(hostname)" = soc-console
test "$(getenforce)" = Enforcing
test -z "$(ip -4 route show default)"
test "$(systemd-detect-virt)" = vmware
m='run-vmblock\x2dfuse.mount'
test "$(systemctl show -p Where --value "$m")" = /run/vmblock-fuse
test "$(systemctl show -p What --value "$m")" = vmware-vmblock-fuse
if findmnt -rn --mountpoint /run/vmblock-fuse;then echo "Mounted, stop and check for activity";exit 1;fi
systemctl is-enabled vmtoolsd
systemctl is-active vmtoolsd
if systemctl is-enabled --quiet "$m";then systemctl disable "$m";fi
test "$(systemctl is-enabled "$m" || :)" = disabled
echo "VMware drag-and-drop mount disabled in this client"
date -u

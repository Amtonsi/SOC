#!/bin/bash
set -euo pipefail
test "$(hostname)" = soc-console
test "$(getenforce)" = Enforcing
test -z "$(ip -4 r show default)"
test "$(firewall-cmd --get-zone-of-interface=ens160)" = public
firewall-cmd --zone=public --permanent --query-rich-rule='rule family="ipv4" source address="10.77.40.1/32" service name="ssh" accept'
if systemctl is-active --quiet cockpit.service; then echo "Cockpit in use";exit 1;fi
if systemctl is-enabled --quiet cockpit.socket;then systemctl disable --now cockpit.socket;fi
test -z "$(ss -H -lnt 'sport = :9090')"
ss -lnt
systemctl is-enabled vmtoolsd gdm firewalld sshd
vmware-toolbox-cmd timesync status
hwclock --show --utc
date -u
cat /proc/sys/kernel/random/boot_id

#!/usr/bin/env bash
set -euo pipefail
set -euo pipefail
test "$(hostname)" = soc53
test "$(getenforce)" = Enforcing
test -z "$(ip -4 route show default;ip -6 route show default)"
cd /run/qa-rpm-016
test "$(readlink -f .)" = /run/qa-rpm-016
test "$(stat -c '%u:%a' client.keys)" = 0:600
test ! -e /var/ossec
umask 077
date -u -Iseconds
bash install.sh >/run/qa-rpm.log 2>&1 || { tail -12 /run/qa-rpm.log|grep -viE 'credential|secret|password|token|private|client.key|[0-9a-f]{57}' || :;exit 1; }
grep -E 'Agent connected|digests signatures|active|ossec.conf: OK|install.sh: OK' /run/qa-rpm.log|tail -7
rpm -q wazuh-agent
systemctl is-enabled wazuh-agent
systemctl is-active wazuh-agent
test "$(stat -c '%U:%G:%a' /var/ossec/etc/client.keys)" = root:wazuh:640
echo "Agent ID $(cut -d' ' -f1 /var/ossec/etc/client.keys)"
grep '4102.*Connected to the server' /var/ossec/logs/ossec.log|tail -1
test "$(sha256sum ossec.conf|cut -d' ' -f1)" = "$(sha256sum /var/ossec/etc/ossec.conf|cut -d' ' -f1)"
rc=0; bash install.sh >/run/qa-rpm-repeat.log 2>&1 || rc=$?
test "$rc" = 3
echo 'Second installation refused, configuration retained'
date -u -Iseconds

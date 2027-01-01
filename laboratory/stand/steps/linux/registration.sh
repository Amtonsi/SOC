#!/usr/bin/env bash
set -euo pipefail
test "$(getenforce)" = Enforcing
test -z "$(ip -4 route show default;ip -6 route show default)"
systemctl is-enabled wazuh-agent
systemctl is-active wazuh-agent
test ! -e /run/soc-native16
test ! -s /var/ossec/etc/authd.pass
rpm -q wazuh-agent
awk 'NF==4 {print "Agent ID",$1,$2}' /var/ossec/etc/client.keys
grep 'Connected to the server' /var/ossec/logs/ossec.log|tail -1
echo "Verified"

#!/usr/bin/env bash
set -euo pipefail
test "$(hostname)" = soc53
test -z "$(ip -4 route show default;ip -6 route show default)"
test "$(getenforce)" = Enforcing
test "$(stat -c '%U:%G:%a' /var/ossec/etc/client.keys)" = root:wazuh:640
test "$(cut -d' ' -f2 /var/ossec/etc/client.keys)" = 'SOC-RPM-QA'
date -u -Iseconds
systemctl is-active wazuh-agent
grep -iE 'wazuh-agentd:.*(shared|restart|merged|agent.conf|configuration updated)|wazuh-syscheckd:.*(SIGNAL|6012)' /var/ossec/logs/ossec.log|tail -10
stable=$(pgrep -xo wazuh-syscheckd)
test "$(ps -o etimes= -p "$stable")" -gt 70
echo "Stable before $stable" 
folder=/etc/soc-monitored
test "$(readlink -f "$folder")" = "$folder"
test "$(stat -c '%U:%G:%a' "$folder")" = root:wazuh:750
test ! -e "$folder/soc016-after-sync.conf"
for i in {1..60};do
 if grep -qE 'Monitoring directory.*/etc/soc-monitored|File integrity monitoring scan ended' /var/ossec/logs/ossec.log;then break; fi
 sleep 2
done
grep -E 'Monitoring directory.*/etc/soc-monitored|File integrity monitoring scan ended' /var/ossec/logs/ossec.log | cut -c1-130|tail -2
f="$folder/soc016-after-sync.conf"
umask 027
set -C
printf '%s\n' 'local_qa=initial' > "$f"
stat -c '%n %s %a' "$f"
sha256sum "$f"
sleep 12
date -u -Iseconds
printf '%s\n' 'lab_profile=confirmed' >> "$f"
sha256sum "$f"
sleep 12
test "$(wc -l < "$f")" = 2
test "$(stat -c '%U:%a' "$f")" = root:640
grep -Fqx 'lab_profile=confirmed' "$f"
unlink "$f"
test ! -e "$f"
test "$(pgrep -xo wazuh-syscheckd)" = "$stable"
echo "Stable after $stable"
echo 'Test file retired'
date -u -Iseconds

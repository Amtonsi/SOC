#!/bin/bash
set -euo pipefail
test "$(hostname)" = soc-console
test -z "$(ip -4 r show default)"
test -z "$(ip -6 r show default)"
test "$(getenforce)" = Enforcing
systemctl is-active firewalld vmtoolsd
zone=$(firewall-cmd --get-zone-of-interface=ens160)
echo "zone $zone"
ip -o -4 addr show dev ens160 |grep -q ' 10.77.40.33/24 '
ss -tn 'sport = :22'|grep -Fq '10.77.40.1:'
[[ "$zone" = 'public' ]]
rule='rule family="ipv4" source address="10.77.40.1/32" service name="ssh" accept'
firewall-cmd --zone="$zone" --permanent --add-rich-rule="$rule"
firewall-cmd --zone="$zone" --add-rich-rule="$rule"
firewall-cmd --zone="$zone" --query-rich-rule="$rule"
firewall-cmd --zone="$zone" --permanent --query-rich-rule="$rule"
for service in ssh cockpit;do
 if firewall-cmd --zone="$zone" --permanent --query-service="$service" >/dev/null;then firewall-cmd --zone="$zone" --permanent --remove-service="$service";fi
 if firewall-cmd --zone="$zone" --query-service="$service" >/dev/null;then firewall-cmd --zone="$zone" --remove-service="$service";fi
done
firewall-cmd --zone="$zone" --list-services
firewall-cmd --zone="$zone" --list-rich-rules
sshd -T | grep '^passwordauthentication'
ss -lnt |head
date -u

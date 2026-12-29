#!/bin/bash
# Only on a new managed endpoint, from an administrator-owned directory.
set -euo pipefail
umask 077
[[ "$EUID" == 0 ]] || { echo "Run as root." >&2; exit 2; }
cd -- "$(dirname -- "$0")"
[[ -s client.keys && ! -L client.keys && ! -L ossec.conf && -s ossec.conf ]]
if [[ -e /var/ossec ]] || rpm -q wazuh-agent >/dev/null; then
    echo "An installation already exists. No files changed." >&2
    exit 3
fi
sha256sum -c SHA256SUMS
media=$PWD
rpmfile=$media/wazuh-agent-4.14.12-1.x86_64.rpm
echo "a378ca8dfa6b72122df288f64a0cde54f1cbfa3db9b43e6865cb73def35b5b17  $media/GPG-KEY-WAZUH" | sha256sum -c -
echo "e88574965576621ea5040526090f4d54a8f62d67dcbc6ec19097363787777f30  $rpmfile" | sha256sum -c -
rpmkeys --import "$media/GPG-KEY-WAZUH"
rpmkeys -K "$rpmfile"
rpm -i "$rpmfile"
cd /var/ossec
install -m 0640 -o root -g wazuh etc/ossec.conf etc/ossec.conf.vendor
install -m 0640 -o root -g wazuh "$media/client.keys" etc/client.keys
install -m 0640 -o root -g wazuh "$media/ossec.conf" etc/ossec.conf
install -d -m 0750 -o root -g wazuh /etc/soc-monitored
bin/wazuh-agentd -t
bin/wazuh-logcollector -t
bin/wazuh-syscheckd -t
systemctl daemon-reload
systemctl enable --now wazuh-agent
systemctl is-active wazuh-agent
for wait_step in {1..65}; do
    if [[ -s etc/client.keys ]] && grep -q '4102.*Connected to the server' logs/ossec.log; then
        systemctl is-active --quiet wazuh-agent || exit 6
        echo 'Agent connected. Confirm the agent ID and securely retire the private package.'
        exit 0
    fi
    sleep 2
done
echo 'No confirmed connection within 130 seconds. Review the agent log.' >&2
exit 5

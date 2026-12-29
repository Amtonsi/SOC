#!/bin/bash
# Install the pinned, signed agent on a NEW rpm-based Linux endpoint.
set -euo pipefail
umask 077
if [[ $# != 5 || "$EUID" != 0 ]]; then
    echo 'Usage: sudo ./install-agent.sh MEDIA_DIR MANAGER_IPV4 NODE_ID CA_PEM ENROLLMENT_FILE' >&2
    exit 2
fi
media=$(realpath "$1")
manager=$2
node=$3
ca=$(realpath "$4")
token=$(realpath "$5")
agent_port=$(printenv SOC_AGENT_PORT || echo 1514)
enroll_port=$(printenv SOC_ENROLL_PORT || echo 1515)
[[ "$node" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$ ]]
python3 - "$manager" "$agent_port" "$enroll_port" <<'PY'
import ipaddress,sys
ipaddress.IPv4Address(sys.argv[1])
for port in sys.argv[2:]:
    if not (port.isdecimal() and 0<int(port)<65536):raise SystemExit('invalid port')
PY
[[ -f "$token" && ! -L "$token" && -s "$token" && -f "$ca" ]]
if [[ -e /var/ossec ]] || rpm -q wazuh-agent >/dev/null; then
    echo 'Existing installation. Review and merge separately.' >&2
    exit 3
fi
openssl x509 -in "$ca" -checkend 86400 -noout
rpmfile=$media/wazuh-agent-4.14.12-1.x86_64.rpm
echo "a378ca8dfa6b72122df288f64a0cde54f1cbfa3db9b43e6865cb73def35b5b17  $media/GPG-KEY-WAZUH" | sha256sum -c -
echo "e88574965576621ea5040526090f4d54a8f62d67dcbc6ec19097363787777f30  $rpmfile" | sha256sum -c -
rpmkeys --import "$media/GPG-KEY-WAZUH"
rpmkeys -K "$rpmfile"
rpm -i "$rpmfile"
cd /var/ossec
install -m 0640 -o root -g wazuh "$token" etc/authd.pass
install -m 0640 -o root -g wazuh "$ca" etc/soc-ca.pem
install -m 0640 -o root -g wazuh etc/ossec.conf etc/ossec.conf.vendor
install -d -m 0750 -o root -g wazuh /etc/soc-monitored
cat >etc/ossec.conf <<EOF
<ossec_config>
  <client>
    <server><address>$manager</address><port>$agent_port</port><protocol>tcp</protocol></server>
    <notify_time>30</notify_time><time-reconnect>60</time-reconnect>
    <enrollment>
      <enabled>yes</enabled><manager_address>$manager</manager_address><port>$enroll_port</port>
      <agent_name>$node</agent_name><server_ca_path>etc/soc-ca.pem</server_ca_path>
      <authorization_pass_path>etc/authd.pass</authorization_pass_path>
    </enrollment>
  </client>
  <client_buffer><disabled>no</disabled><queue_size>5000</queue_size><events_per_second>100</events_per_second></client_buffer>
  <localfile><location>journald</location><log_format>journald</log_format>
    <filter field="_SYSTEMD_UNIT">^(sshd|systemd-logind|auditd|crond|firewalld|soc-relay)\.service$</filter>
  </localfile>
  <!-- Read auth and authpriv directly from the same journal, never a second rsyslog copy. -->
  <localfile><location>journald</location><log_format>journald</log_format>
    <filter field="SYSLOG_FACILITY">^(4|10)$</filter>
  </localfile>
  <syscheck>
    <disabled>no</disabled><frequency>43200</frequency><scan_on_start>yes</scan_on_start>
    <directories check_all="yes" realtime="yes">/etc/soc-monitored,/etc/ssh/sshd_config.d,/etc/systemd/system</directories>
    <directories check_all="yes">/etc/passwd,/etc/group,/etc/ssh/sshd_config,/etc/sudoers</directories>
  </syscheck>
  <wodle name="syscollector"><disabled>no</disabled><interval>1h</interval><scan_on_start>yes</scan_on_start>
    <hardware>yes</hardware><os>yes</os><network>yes</network><packages>yes</packages>
    <ports all="no">no</ports><processes>no</processes>
  </wodle>
  <active-response><disabled>yes</disabled></active-response>
</ossec_config>
EOF
chown root:wazuh etc/ossec.conf
chmod 640 etc/ossec.conf
bin/wazuh-agentd -t
bin/wazuh-logcollector -t
bin/wazuh-syscheckd -t
systemctl daemon-reload
systemctl enable --now wazuh-agent
systemctl is-active wazuh-agent
for wait_step in {1..65}; do
    if [[ -s etc/client.keys ]] && grep -q '4102.*Connected to the server' logs/ossec.log; then
        systemctl is-active --quiet wazuh-agent || exit 6
        unlink etc/authd.pass
        echo 'Agent connected. Confirm the agent ID and retire the deployment file.'
        exit 0
    fi
    sleep 2
done
echo 'No confirmed connection within 130 seconds. Review the agent log.' >&2
exit 5

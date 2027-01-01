#!/usr/bin/env bash
set -euo pipefail
set -eu
cd /opt/soc-015
sha256sum --quiet -c SHA256SUMS
install -d -m755 /opt/soc-relay
install -m644 soc/spool.py /opt/soc-relay/spool.py
install -m644 agents/relay/soc-relay.service /etc/systemd/system/
install -m644 /root/edge-ca.pem /etc/soc-root.pem
openssl x509 -in /etc/soc-root.pem -noout -subject -enddate
python3 - <<'PY'
import json,pathlib
s=json.loads(pathlib.Path("agents/relay/relay.example.json").read_text())
s.update(bind='10.77.40.20',device='10.77.40.30',upstream='10.77.40.49',server_name='10.77.40.49')
pathlib.Path('/etc/soc-relay.json').write_text(json.dumps(s,indent=2)+'\n')
print(s)
PY
chmod 0644 /etc/soc-relay.json
restorecon -RF /etc/soc-relay.json /etc/soc-root.pem /etc/systemd/system/soc-relay.service /opt/soc-relay
systemctl daemon-reload
systemctl enable --now soc-relay
sleep 2
systemctl is-active soc-relay firewalld
ss -lun | grep '10.77.40.20:514'
cat /var/lib/soc-relay/relay.json;echo
getenforce
firewall-cmd --list-rich-rules
timeout 7 openssl s_client -brief -verify_ip 10.77.40.49 -CAfile /etc/soc-root.pem -verify_return_error -connect 10.77.40.49:6514 </dev/null 2>&1|grep -E 'Verification: OK|Protocol version:'
python3 - <<'PY'
import json
s=json.load(open('/var/lib/soc-relay/relay.json'))
assert s['udp_socket_drops']==0 and s['dropped']==0 and s['udp_buffer_bytes']>=4194304 and s['udp_unread_bytes']==0
PY

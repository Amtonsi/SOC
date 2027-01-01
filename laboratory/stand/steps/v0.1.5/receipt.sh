#!/usr/bin/env bash
set -euo pipefail
set -eu
date -u
systemctl is-active soc-relay
firewall-cmd --state
getenforce
python3 - <<'PY'
import json,subprocess as s
d=json.loads(s.check_output(['nft','-j','list','table','inet','soc_measure']))
chains=[q['chain'] for q in d['nftables'] if 'chain' in q]
rules=[q['rule'] for q in d['nftables'] if 'rule' in q]
assert len(chains)==len(rules)==1 and chains[0]['name']=='input' and chains[0]['policy']=='accept'
assert [k['match']['right'] for k in rules[0]['expr'] if 'match' in k]==['10.77.40.30','10.77.40.20',514]
print('Measurements complete:',rules[0]['expr'][-1])
PY
nft delete table inet soc_measure
if nft list table inet soc_measure >/dev/null 2>&1;then exit 1;fi
echo 'Temporary measurement counter removed'
test "$(sha256sum /root/count49.py|cut -d' ' -f1)" = '43ecf85bde48ec6927a9bcabb5ce25c2833786aa7f078e3accac51aca8eb1fd8'
rm -- /root/count49.py
cat /var/lib/soc-relay/relay.json; echo
ss -ulmn|grep -A1 '10.77.40.20:514'
date -u

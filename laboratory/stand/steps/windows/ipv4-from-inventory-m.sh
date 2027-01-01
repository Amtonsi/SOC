#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }

dc exec -T worker python -B - <<'PY'
from soc import wazuh,agent_ip
from soc.db import connect
import json
with connect() as db:
 r=db.execute("""select a.id,host(a.address) as ip,a.agent,a.site,a.zone, p.created as issued, p.confirmed_at as confirmed
 from asset a join package_request p on a.id=p.asset where a.id='arm-004' and a.agent='004'""").fetchone()
 b=db.execute("""select c.action,c.origin,c.moment,c.diff,
 array(select value->>'path' from jsonb_array_elements(c.diff)) as fields
 from device_change c where c.asset='arm-004' and c.action like 'wazuh.%' order by c.seq""").fetchall()
with wazuh.api() as c:
 response=c.get('/agents',params={'agents_list':r['agent'],'limit':1,'select':wazuh.SELECT_FIELDS})
 response.raise_for_status()
 a,=response.json()['data']['affected_items']
 v=agent_ip.choose(c,r,a)
 assert v and v[0]==r['ip']
 address,=[x for x in b if x["action"]=="wazuh.address"]
 assert address['diff']==[{"path":"/asset/address","before":None,"after":r["ip"]}]
 results=dict(asset=r['id'],address_diff=True,status=a['status'],manager=a['ip'],inventory=v[0],source=v[1],address_match=True,
  changes=[dict(action=x["action"],fields=x["fields"],source=x['origin'] if x["action"]=="wazuh.address" else "Wazuh",seconds=round((x["moment"]-r["confirmed"]).total_seconds(),4))for x in b])
 print(json.dumps(results,ensure_ascii=False))
PY

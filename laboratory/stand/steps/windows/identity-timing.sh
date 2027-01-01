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
from soc.db import connect
import json
with connect() as db:
    rows=db.execute("""select p.asset,
    round(extract(epoch from p.confirmed_at-p.created)::numeric,3) as created_to_confirm,
    round(extract(epoch from link.moment-issued.moment)::numeric,3) as issued_to_confirm,
    round(extract(epoch from n.first-link.moment)::numeric,3) as confirmed_to_name,
    n.n as names
    from package_request p
    join device_change issued on issued.asset=p.asset and issued.action='package.create'
    join device_change link on link.asset=p.asset and link.action='wazuh.connect'
    join (select asset,min(moment) as first,count(*) n from device_change where action='wazuh.netbios' group by asset) n on n.asset=p.asset
    where p.asset in ('arm-003','arm-004','arm-005') order by p.asset""").fetchall()
    assert len(rows)==3 and len(set(x['asset']for x in rows))==3
    assert all(x['created_to_confirm']>=x['issued_to_confirm']>0 and x['confirmed_to_name']>=0 and x['names']==1 for x in rows)
    print(json.dumps(dict(windows=rows),default=str))
PY

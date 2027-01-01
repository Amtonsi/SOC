#!/usr/bin/env bash
set -euo pipefail
dc exec -T worker python -B - <<'PY'
from soc.wazuh import api
from soc.db import connect
with connect()as db:
    x=db.execute("SELECT agent FROM asset WHERE id='arm-003' AND name='SOC-XP-QA'").fetchone()
    assert x["agent"]=="003"
with api()as c:
    items=c.get('/agents',params={'agents_list':'003'}).json()['data']['affected_items']
    a,=items
    print({k:a.get(k)for k in ('id','version','group','group_config_status','status','mergedSum','configSum')})
PY

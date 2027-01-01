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
import json
from pathlib import Path
from soc.db import connect,canonical,sha
with connect()as db:
    db.execute('SET TRANSACTION READ ONLY')
    for line in Path('/logs/archives/archives.json').open('rb'):
        if b'soc016-after-sync.conf' not in line:continue
        o=json.loads(line)
        if o.get('agent',{}).get('id')!='001':continue
        fields=o.get('syscheck',{})
        d=sha(canonical(o))
        matches=db.execute("select e.id,kind,synthetic,source,asset,quality,e.ts,subject from event e join raw_event r on r.event_id=e.id where r.digest=%s",(d,)).fetchall()
        print(json.dumps(dict(id=o['id'],at=o['timestamp'],digest=d,rule=o.get('rule',{}).get('id'),event=fields.get('event'),size=fields.get('size_after'),prev=fields.get('size_before'),file_sha256=fields.get('sha256_after'),pre_sha256=fields.get('sha256_before'),indexed_records=matches),default=str))
PY
sq <<'SQL'
SELECT kind,quality,source,synthetic,ts,received,indexed FROM event WHERE asset='arm-001' AND (kind like 'file.%' or subject like '%soc016-after-sync%') order by ts;
SQL
date -u -Iseconds

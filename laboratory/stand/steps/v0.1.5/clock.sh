#!/usr/bin/env bash
set -euo pipefail
set -eu
date -u +%FT%TZ
python3 - <<'PY'
import json
c=json.load(open('/etc/soc/config/site.json'))
d,=[r for r in c['syslog_routes'] if r.get('relay')=='10.77.40.30']
assert d.get('clock_correction_seconds',0)==0
print('clock_correction_seconds',d.get('clock_correction_seconds',0))
PY
dc exec -T db psql -U pgmaint -d soc -At -v ON_ERROR_STOP=1 <<'SQL'
select quality,count(*),count(indexed),min(ts),max(ts),min(received),max(received),max(abs(extract(epoch from received-ts))) from event where source='cisco' and not synthetic group by quality;
select count(*) filter(where transport='syslog-tls' and sender='10.77.40.30') over() batch,e.id,e.ts,e.received,e.quality,e.data->>'code' code from event e join raw_event r on r.event_id=e.id where e.source='cisco' and not e.synthetic order by e.received desc limit 3;
SQL

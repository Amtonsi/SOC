#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }

test "$(hostname)" = soc52
cd /root/soc-qa-016
python3 -I -B - <<'PY'
import json,sys,subprocess,uuid,hashlib,datetime as dt
from pathlib import Path
a,b=(json.loads(Path(k+'.json').read_bytes()) for k in ('pre-backup','restored'))
recorded=dt.datetime.fromtimestamp(Path('pre-backup.json').stat().st_mtime,dt.timezone.utc).isoformat()
assert dt.datetime.fromisoformat(recorded).timestamp()<=Path('restored.json').stat().st_mtime
print("Previous snapshot saved at",recorded)
diff=set(b['event'])-set(a['event'])
assert a["event"] and set(a['event'])<=set(b['event'])
assert all(set(a[idx])<=set(b[idx]) for idx in ('raw_event','idx_events'))
assert diff==set(b['raw_event'])-set(a['raw_event'])==set(b['idx_events'])-set(a['idx_events'])
print('Initial IDs retained, additional raw and indexed IDs identical',len(diff))
print('Additional ID SHA256',hashlib.sha256(('\n'.join(sorted(diff))).encode()).hexdigest())
if not diff:sys.exit(0)
ids=','.join("'"+str(uuid.UUID(k))+"'" for k in sorted(diff))
query=f"""BEGIN READ ONLY;SET LOCAL TIME ZONE 'UTC';
WITH joined AS (SELECT r.event_id,r.transport,r.digest,e.ts,e.source,e.asset,e.received,e.id IN ({ids}) AS fresh FROM raw_event r join event e on e.id=r.event_id)
SELECT source,transport,asset,CASE WHEN received<'{recorded}' THEN 'early' ELSE 'newer' END AS period,count(*),count(distinct digest),count(*) FILTER(WHERE EXISTS(SELECT 1 FROM joined y WHERE NOT y.fresh AND x.digest=y.digest AND x.asset=y.asset AND x.source=y.source)),count(*) FILTER(WHERE EXISTS(SELECT 1 FROM joined y WHERE NOT y.fresh AND x.digest=y.digest AND x.asset=y.asset AND x.source=y.source AND x.ts=y.ts)) FROM joined x WHERE fresh GROUP BY 1,2,3,4 ORDER BY 1,2,3,4;
ROLLBACK;"""
subprocess.run(["docker","compose","--env-file","/etc/soc/compose.env","-f","compose.yaml","-f","/etc/soc/networks.json","exec","-T","db","psql","-v","ON_ERROR_STOP=1","-U","pgmaint","-d","soc","-X","-At"],cwd='/opt/soc',input=query.encode(),check=True)
PY

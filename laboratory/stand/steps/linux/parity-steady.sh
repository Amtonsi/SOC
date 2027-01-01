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
import json,collections,re
from pathlib import Path
from soc.db import connect,canonical,sha
messages=[]
for line in Path('/logs/archives/archives.json').open('rb'):
    if b'Accepted publickey for qa ' not in line:continue
    row=json.loads(line)
    if row.get('agent',{}).get('id')!='001' or str(row.get("rule",{}).get('id'))!='5715': continue
    messages.append(row)
with connect() as db:
    a=db.execute("select * from asset where id='arm-001'").fetchone()
    assert a["name"]=="SOC-RPM-QA" and a["agent"]=='001'
    login=db.execute("""SELECT e.id, e.indexed IS NOT NULL AS indexed,r.digest FROM event e JOIN raw_event r ON r.event_id=e.id
        WHERE asset='arm-001' AND kind='auth.success' AND NOT synthetic AND payload#>>'{rule,id}'='5715'""").fetchall()
    fim=db.execute("""SELECT e.id, e.data->>'event' AS action,e.data->>'mode' AS mode, e.data->>'sha256_after' AS digest,e.indexed IS NOT NULL AS indexed
      FROM event e WHERE asset='arm-001' AND kind='file.integrity' AND NOT synthetic AND subject='/etc/soc-monitored/soc016-after-sync.conf' ORDER BY ts""").fetchall()
    groups=db.execute("""SELECT count(*) AS groups, coalesce(sum(n),0)::int AS members FROM (
         SELECT payload->>'id' AS mid, count(*) AS n FROM raw_event r JOIN event e ON e.id=r.event_id
         WHERE e.asset='arm-001' AND e.source='linux' AND NOT e.synthetic
         GROUP BY 1 HAVING count(distinct digest)>1
      ) sub""").fetchone()
print('Indexed login events',len(login),'distinct SSH journal entries',len(messages))
print(json.dumps(dict(logins=login,fim=fim,common_ids=groups),default=str))
assert len(messages)>=2 and all(x["location"]=="journald" for x in messages)
assert len({x["full_log"] for x in messages})==len(messages)
assert sorted(sha(canonical(x))for x in messages)==sorted(x['digest']for x in login)
assert all(x['indexed'] for x in login+fim)
assert [x['action']for x in fim]==['added','modified','deleted']
assert [x['digest']for x in fim[:2]]==["bf5fa0850907724ced7d8e09a900c545d5e8123d8fda27c37333aa2f6eb6f13e","c3db01bc59253cc49bf1658356aa5414e92ced7a0fc3711a8d3aebdc2ca18955"]
print('PASS journal parity and integrity')
PY

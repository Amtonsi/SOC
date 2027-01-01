#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }

: "${SOC_SAMPLE_JSON:?Set SOC_SAMPLE_JSON to a compact JSON list of event, asset and kind objects recorded before the change}"
: "${SOC_EXPECTED_NAMES:?Set SOC_EXPECTED_NAMES to 1 before the rename, 2 after, 3 after the return}"
dc exec -T -e SOC_SAMPLE_JSON="$SOC_SAMPLE_JSON" -e SOC_EXPECTED_NAMES="$SOC_EXPECTED_NAMES" worker python -B - <<'PY'
from soc.db import connect
from soc.indexer import client,expect
import hashlib,json,os,uuid
aid="arm-005"
rows=json.loads(os.environ['SOC_SAMPLE_JSON'])
assert len(rows)>=8 and all(x["asset"]==aid for x in rows)
ids={str(uuid.UUID(x["event"])):x["kind"]for x in rows}
assert len(ids)==len(rows)
names=int(os.environ['SOC_EXPECTED_NAMES'])
assert names in (1,2,3)
with connect() as db:
    stamp=db.execute("""select count(*) as n,min(moment) as earliest,max(moment) as latest,now() as checkpoint
        from device_change where action='wazuh.netbios' and asset=%s""",(aid,)).fetchone()
    assert stamp['n']==names and (names==1 or stamp['earliest']<stamp['latest'])
    bound=db.execute("""select agent,zabbix from asset where id=%s and enabled""",(aid,)).fetchone()
    assert bound['agent']=="005" and bound['zabbix']
    saved=db.execute("""select e.id,e.kind,r.digest from event e join raw_event r on r.event_id=e.id
        where e.asset=%s and e.id=any(%s::uuid[]) and not e.synthetic and e.indexed is not null
        and e.received<%s order by e.id""",(aid,list(ids),stamp['latest'] if names>1 else stamp['checkpoint'])).fetchall()
    assert len(saved)==len(ids) and all(x['digest']and ids[str(x['id'])]==x['kind']for x in saved)
    critical=hashlib.sha256(json.dumps([(str(x['id']),x['kind'],str(x['digest']))for x in saved]).encode()).hexdigest()
with client()as c:
    q={'query':{'ids':{'values':list(ids)}},'size':len(ids)+1,'_source':['kind','asset','synthetic']}
    hits=expect(c.post('/soc-events-*/_search',json=q))['hits']['hits']
    assert len(hits)==len(ids) and all(not x['_source']['synthetic'] and x['_source']['asset']==aid for x in hits)
    assert {x['_id']:x['_source']['kind']for x in hits}==ids
print(json.dumps(dict(asset=aid,agent=bound['agent'],zabbix=bound['zabbix'],names=names,indexed=len(hits),originals=len(saved),sha256=critical,changes_at=stamp['latest'].isoformat(),verified_at=stamp['checkpoint'].isoformat())))
PY

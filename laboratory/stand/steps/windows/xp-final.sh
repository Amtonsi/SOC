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
from soc.wazuh import api,decode
from soc.db import connect,sha,canonical
from soc.indexer import client,expect
from pathlib import Path
import datetime as dt,json,re
aid='arm-003'
with connect() as db:
    a=db.execute("SELECT name,agent,os,zabbix FROM asset WHERE id=%s AND enabled",(aid,)).fetchone()
    assert a['name']=='SOC-XP-QA' and aid=='arm-'+a['agent'] and a['zabbix']
    with api()as c:
        info,=c.get('/agents',params={'agents_list':a["agent"]}).json()['data']['affected_items']
    meta={k:info.get(k) for k in ('id','version','group_config_status','status')}
    assert meta['id']==a['agent'] and meta['status']=='active' and meta['version']=='Wazuh v4.13.1',meta
    snapshot=db.execute("select quality,data from state where asset=%s and source='password' and subject='snapshot' and not synthetic",(aid,)).fetchone()
    s=snapshot['data']
    h=s['summary']
    report={'quality':snapshot['quality'],'account_count':len(s['users']),'summary':{k:h.get(k)for k in ['enumeration_complete','identity_complete','expected_user_count','emitted_user_count','policy_max_age_seconds','policy_read_status','policy_max_age_unlimited','collection_status','threshold_days']}}
    print(json.dumps(report))
    assert snapshot['quality']=='ok' and not s['faults']
    assert h['enumeration_complete'] and h['identity_complete'] and h['expected_user_count']==h['emitted_user_count']==len(s['users'])>0
    assert h['collection_status']=='ok' and h['policy_read_status']=='ok' and len({x['sid']for x in s['users'] if x.get('sid')})==len(s['users'])
    rows=db.execute("""SELECT e.id,e.source,kind,quality,indexed,data,r.digest,subject FROM event e JOIN raw_event r ON r.event_id=e.id
    WHERE asset=%s AND NOT synthetic AND (kind in ('password.summary','password.user','service.changed','usb.collector_ready','agent.active','agent.inventory','file.integrity','zabbix.sample') OR (kind='windows.event' AND data->>'event_id'<>'170' AND data->>'channel' in ('System','Application'))) ORDER BY e.received DESC""",(aid,)).fetchall()
    marker=db.execute("select count(*) as n from event where asset=%s and source='windows' and synthetic and data->>'event_id'='170' and indexed is not null",(aid,)).fetchone()
    assert marker['n']>=1
    by_kind={}
    for row in rows:
        if row['kind']=='file.integrity' and (row['data']['event']!='modified' or not row['subject'].endswith('probe.txt')):continue
        if row['kind'].startswith('password.') and row['data'].get('run_id')!=h['run_id']: continue
        by_kind.setdefault(row['kind'], row)
    expecteds=['agent.active','windows.event','password.user','password.summary','usb.collector_ready','file.integrity','agent.inventory','zabbix.sample']
    if 'service.changed' in by_kind:expecteds.append('service.changed')
    assert all(k in by_kind for k in expecteds),list(by_kind)
    fim=by_kind['file.integrity']['data']
    assert int(fim['size_after'])==60 and re.fullmatch('[a-f0-9]{64}',fim['sha256_after'])
    facts={'asset':aid,'test_marker_isolated':True,'name':a['name'],'os':a['os'],'monitor':a['zabbix'],'service':meta,'policy':report,'integrity':{'size':int(fim['size_after']),'digest':fim['sha256_after'],'mode':fim['mode']},'events':[]}
    for k in expecteds:
        r=by_kind[k]
        assert r['indexed'] and r['quality']=='ok',(k,r['quality'])
        facts['events'].append(dict(event=str(r['id']),asset=aid,kind=k))
    if aid=='arm-003':
        assert h['policy_max_age_seconds']==3710851
        xp={x['peer']for x in db.execute("SELECT peer FROM device_binding WHERE family='wazuh' AND platform='xp'")}
        assert a['agent']in xp
        count=0
        for raw in Path('/logs/archives/archives.json').open('rb'):
            if b'SOC-XP-QA' not in raw or b'WinEvtLog' not in raw:continue
            try:raw.decode("utf-8")
            except UnicodeDecodeError:
                obj=decode(raw,xp)
                if obj['agent']['id']!=a['agent'] or not re.search('[а-яА-Я]',obj['full_log']):continue
                original=db.execute("SELECT 1 FROM raw_event r JOIN event e ON e.id=r.event_id WHERE e.asset=%s AND r.digest=%s AND e.indexed IS NOT NULL",(aid,sha(canonical(obj)))).fetchone()
                if original:count+=1
        facts['cyrillic']=count
        assert count>0
        flagged=db.execute("""select e.id from event e join raw_event r on e.id=r.event_id
        where e.asset='arm-003' and e.source='windows' and e.synthetic and e.quality='ok' and e.indexed is not null
        and e.data->>'event_id'='170' and r.payload->>'location'='WinEvtLog'
        and position('SOC 016 проверка кириллицы' in (r.payload->>'full_log'))>0""").fetchall()
        assert len(flagged)==1
        facts["exact_test_cyrillic"]=str(flagged[0]["id"])
ids={x['event']:x['kind']for x in facts['events']}
with client() as c:
    q={'query':{'ids':{'values':list(ids)}},'size':len(ids),'_source':['kind','asset','synthetic']}
    hits=expect(c.post('/soc-events-*/_search',json=q))['hits']['hits']
    assert all(not x['_source']['synthetic'] and x['_source']['asset']==aid for x in hits)
    assert {x['_id']:x['_source']['kind']for x in hits}==ids
facts['direct']=len(hits)
print(json.dumps(facts,sort_keys=True,ensure_ascii=False))
print("Observation match",aid,len(ids),meta['group_config_status'])
PY

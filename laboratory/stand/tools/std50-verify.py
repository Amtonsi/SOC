import sys,os,time,shlex,hashlib,json,statistics,datetime
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from soc50portal import connect,p,credentials,url
from tests.live import Lab
assert url=='https://10.77.40.50'
out=p/'acceptance'
def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()
def save(name,r):
    (out/(name+'.json')).write_text(json.dumps(r,ensure_ascii=False,indent=2)+'\n',encoding='utf-8',newline='\n')
def job(c,cmd):
    return c.exec_command("sudo -n bash -euc "+shlex.quote("cd /opt/soc\n"+cmd),timeout=420)
def fetch(j):
    _,o,e=j
    v=o.read()
    rc=o.channel.recv_exit_status()
    if rc!=0:raise RuntimeError('QA command failed',rc,e.read()[-320:])
    return v.decode('utf8')
def clock(c):
    probes=[]
    for i in range(4):
        start=time.time()
        v=float(fetch(job(c,"date +%s.%N")))
        end=time.time()
        probes.append([round(end-start,5),round(v-(end+start)/2,5)])
    print('shortest clock probe',min(probes),flush=True)
    assert abs(min(probes)[1])<0.5
    return probes
with connect() as c:
    assert fetch(job(c,"hostname")).strip()=='soc50'
    r=dict(start=now(),before=clock(c),series=[],duration=335)
    mon=job(c,'python3 tests/measure.py 335')
    time.sleep(2)
    for i in range(5):
        one=Lab(url,p/'testca.pem',credentials,out)
        t0=time.monotonic()
        one.run(['load'])
        content=json.loads((out/('live-'+one.tag+'.json')).read_bytes())
        assert len(content)==4 and content[-1]['test']=='logout'
        assert [x['test'] for x in content]==['access','load','load-export','logout']
        assert content[1]['total']==content[2]['rows']==1200
        r['series'].append(dict(tag=one.tag,subject=content[1]['subject'],duration=round(time.monotonic()-t0,4),completed=now()))
        save('std-run',r)
        print(i+1,content[1]['total'],one.tag,flush=True)
    measurement=json.loads(fetch(mon))
    save('std-stats',measurement)
    assert measurement['profile']=='standard' and len(measurement['samples'])==335
    assert measurement['vcpu']==6 and measurement['ram_total_mib']>=11500
    print('CPU',measurement['cpu_mean_pct'],'mem peak',measurement['containers_peak_mib'],flush=True)
    subs=[s['subject'] for s in r['series']]
    cmd="""docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json run --rm --no-deps -T -v "$PWD/tests:/app/tests:ro,z" setup python - <<'PY'
import json
from tests.lag import measure
print(json.dumps([measure(s) for s in """+repr(subs)+"""]))
PY"""
    lags=json.loads(fetch(job(c,cmd)))
    assert len(lags)==5 and all(a['received']==a['found']==1200 for a in lags)
    save('std-index',lags)
    print('Indexed',sum(s['found'] for s in lags),flush=True)
    r.update(after=clock(c),end=now())
    save('std-run',r)
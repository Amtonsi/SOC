"""Controlled real unit lifecycle on the isolated Linux client. Forward two records without the journal payload."""
from qahelpers16 import *
import time,uuid
from soc52portal import client,login
assert len(sys.argv)==2 and re.fullmatch('[a-z0-9-]+',sys.argv[1])
tag='soc-accept-'+uuid.uuid4().hex[:10]
unit=tag+'.service'
out=here/(sys.argv[1]+'.json')
assert not out.exists()
aid='net-10.77.40.57'
def read(c,path,**args):
    response=c.get('/api/'+path,params=args)
    response.raise_for_status()
    return response.json()
def dashboard(c):
    return read(c,'dashboard',section='network',asset=aid,source='syslog',synthetic=False,q=tag,clock="receipt",hours=6)['events']
def runjob(c):
    assert c.get("/api/assets/"+aid).status_code==404
    start=now()
    with qa("53")as f:
        limit(f,'soc53')
        code="""import hashlib,json,subprocess,sys,socket,datetime
unit=sys.argv[1]
subprocess.run(["systemd-run","--unit="+unit,"--quiet","--wait","--collect","/usr/bin/true"],check=True)
subprocess.run(["journalctl","--sync"],check=True)
lines=subprocess.check_output(["journalctl","-b","-u",unit,"--no-pager","-o","json","-q"]).splitlines()
valid=[json.loads(line) for line in lines]
records=[r for r in valid if r.get('SYSLOG_IDENTIFIER')=='systemd' and r.get('_PID')=='1' and unit in r['MESSAGE'] and r['MESSAGE'].isprintable() and len(r['MESSAGE'])<256]
assert len(records)>=2
sent=[]
for mode,r in zip(('udp','tcp'),[records[0],records[-1]]):
    at=datetime.datetime.fromtimestamp(int(r["__REALTIME_TIMESTAMP"])/1e6,datetime.timezone.utc).isoformat(timespec="microseconds")
    packet=f"<{int(r.get('SYSLOG_FACILITY','3'))*8+int(r['PRIORITY'])}>1 {at} {socket.gethostname()} systemd 1 - - {r['MESSAGE']}"
    payload=packet.encode('utf8')
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if mode=='udp' else socket.SOCK_STREAM) as sock:
        sock.settimeout(4)
        sock.bind(('10.77.40.57',0))
        sock.connect(('10.77.40.52',514))
        sock.sendall(payload+(b'\\n' if mode=='tcp' else b''))
    sent.append(dict(at=at,mode=mode,sha256=hashlib.sha256(payload).hexdigest()))
print(json.dumps(sent))
"""
        sent=plain(execute(f,'python3 -s -B - '+unit,code.encode(),root=True,debug=True))
    stop=time.monotonic()+60
    while True:
        events=dashboard(c)
        if len(events)==2 and all(e['indexed'] for e in events):break
        if time.monotonic()>stop:raise RuntimeError("Journal delivery "+str(len(events)))
        time.sleep(1)
    actual={}
    for row in events:
        raw=read(c,'events/'+row['id'])
        assert raw['asset']==aid and raw['kind']=='network.syslog' and not raw['synthetic']
        value=raw['original']
        assert value['transport'] in ('syslog-tcp','syslog-udp')
        digest=sha(value['payload'].encode('utf8'))
        actual[value['transport'].split('-')[-1]]=dict(event=row["id"],sha256=digest)
    assert all(actual[p['mode']]['sha256']==p['sha256'] for p in sent)
    info=read(c,'devices/'+aid+'/configuration')
    assert info['asset']['site']=='main' and info['asset']['zone']=='IT' and info['asset']['address']=='10.77.40.57'
    assert info['binding']['adapter']=='syslog' and info['binding']['reported']=='soc53'
    records=read(c,'changes',asset=aid)
    new,=[x for x in records['items'] if x["action"]=='syslog.create']
    assert all(x['before'] is None for x in new['diff'])
    return dict(start=start,at=now(),version='0.1.6',asset=aid,real=True,controlled=True,unit=unit,
        sent=sent,received=actual,paths=[x['path'] for x in new['diff']],created=1)
with client()as c:
    login(c)
    try:data=runjob(c)
    finally:
        c.post('/api/logout').raise_for_status()
        assert c.get('/api/me').status_code==401
report(out,data)
print("Matched actual systemd messages from",aid,data["received"])

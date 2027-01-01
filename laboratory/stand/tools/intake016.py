from pathlib import Path
import importlib, sys, hashlib, json, datetime, re
node,label=sys.argv[1:3]
assert node in ('49','58','59','52') and re.fullmatch('[a-z0-9-]{2,31}',label)
web=importlib.import_module("soc"+node+"portal")
host="10.77.40."+node
assert web.url=="https://"+host
path=web.p/'acceptance'/label
path.mkdir(exist_ok=False,parents=True)
def expect(r):
    r.raise_for_status()
    assert r.headers.get('cache-control','').lower().find("no-store")>=0
    return r.json()
def slim(c):
    assert expect(c.get('/api/me'))['version']=='0.1.6'
    before=expect(c.get('/api/changes/pulse'))['totals']
    cfg=expect(c.get('/api/onboarding'))
    dump=expect(c.get('/api/onboarding/configuration'))
    assert cfg["host"]==dump["host"]==host
    assert cfg["policy"]==dump["policy"] and all(cfg["policy"][k] is True for k in ("agents","syslog","port_514"))
    assert cfg["manual"]==len(dump["manual"])==4
    assert cfg["media"]==dict.fromkeys(["modern","win7","xp","linux"],True)
    assert cfg["ports"]["syslog_udp"]==cfg["ports"]["syslog_tcp"]==5514 and cfg["ports"]["syslog_tls"]==6514
    assert len(cfg["policy"]["profiles"])==(1 if node=="49"else 5)
    if node=="49":
        assert dump["manual"]==web.cfg['syslog_routes']
        assert cfg["allowed"]==web.cfg["source_networks"]
    gen={}
    for model,check in {
        'generic':f"[syslog]\nserver={host}\ntransport=udp\nport=514\n",
        'ios':f"logging on\nlogging host {host} transport udp port 514\n",
        'asa':f"logging enable\nlogging host inside {host} udp/514\n",
    }.items():
        r=c.post('/api/onboarding/network',json={"model":model,"initial":False})
        r.raise_for_status()
        assert r.content==check.encode() and 'no-store' in r.headers.get("cache-control","")
        assert 'SOC-'+model+'.cfg' in r.headers["content-disposition"]
        out=path/("SOC-"+model+".cfg")
        out.write_bytes(r.content)
        gen[out.name]=hashlib.sha256(r.content).hexdigest()
    log=expect(c.get('/api/changes',params={'limit':100}))
    after=expect(c.get('/api/changes/pulse'))['totals']
    assert before==after
    rows=[row for row in log['items']if row['action']=='intake.update']
    if node!="52":
        update,=rows
        assert update["actor"]=="config" and update["origin"]=="site.json"
        expected={"/site.json/sources/syslog":True}
        for key,val in cfg["policy"].items():
            if key!="profiles":expected["/site.json/onboarding/"+key]=val
            else:
                for profile in val:
                    prefix="/site.json/onboarding/profiles/"+profile["network"].replace("/","~1")+"/"
                    for k,v in profile.items():
                        if k!="network":expected[prefix+k]=v
        delta={f["path"]:f["after"] for f in update["diff"]}
        assert delta==expected and all(x['before'] is None for x in update['diff'])
        assert len(delta)==len(update['diff'])
        fields=update['diff']
    else:fields=[]
    return dict(at=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),version="0.1.6",host=host,
        manual=cfg["manual"],media=cfg['media'],policy=cfg['policy'],templates=gen,before=before,after=after,
        dynamic=len(dump["dynamic"]),intake=fields)
with web.client() as c:
    web.login(c)
    try:work=slim(c)
    finally:
        c.post('/api/logout').raise_for_status()
        assert c.get('/api/me').status_code==401
work['after_logout']=401
with (path/'api.json').open('x',encoding='utf8') as f:json.dump(work,f,indent=2,ensure_ascii=False)
print(node,len(work['templates']),"templates",len(work["intake"]),"fields",work["manual"],"routes",work["dynamic"],"dynamic",work["media"])
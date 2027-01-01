import datetime as dt, json, time, re, subprocess as sp
label=LABEL
def utc():return dt.datetime.now(dt.timezone.utc).isoformat()
def counter():
    result=json.loads(sp.check_output(['nft','-j','list','chain','inet','soc016_asa','gate']))
    counters=[x['counter']for t in result['nftables']if 'rule' in t for x in t['rule']['expr'] if 'counter'in x]
    assert len(counters)==2
    return counters[0]
def state():
    return sp.check_output(['docker','inspect','--format','{{.State.Running}}','soc-receiver-1'],text=True).strip()
d={'phase':label,'running':state(),'peer':'10.77.40.30','destination':'10.77.40.20','port':'514/udp'}
assert d['running']==('false' if label=='loss' else 'true')
d['start']=utc()
d['before']=counter()
time.sleep(35)
d['after']=counter()
d['end']=utc()
assert d['running']==state()
d['packets']=d['after']['packets']-d['before']['packets']
d['bytes']=d['after']['bytes']-d['before']['bytes']
print(json.dumps(d,sort_keys=True))
assert d["bytes"]>d["packets"]>0

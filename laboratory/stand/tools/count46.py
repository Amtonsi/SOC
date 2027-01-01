import sys,subprocess as sp,json,collections,time,datetime,pathlib,re
label=sys.argv[1]
assert re.fullmatch('soc-asa-[a-z0-9-]{1,32}',label)
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def current():
    p=pathlib.Path('/var/lib/soc-relay/relay.json')
    return json.loads(p.read_bytes()) if p.exists() else {}
def counter():
    data=json.loads(sp.check_output(['nft','-j','list','chain','inet','soc_measure','input']))
    (cnt,)= [x['counter'] for r in data['nftables'] if 'rule' in r for x in r['rule']['expr'] if 'counter' in x]
    return cnt
start=time.monotonic()
a={'label':label,'start':utc(),'before':current(),'service':sp.getoutput('systemctl is-active soc-relay')}
a['source']='10.77.40.30'
a['destination']='10.77.40.20'
a['port']='514/udp'
a['input_start']=counter()
time.sleep(float(sys.argv[2]))
a['input_stop']=counter()
a['capture_end']=utc()
time.sleep(2.35)
a['after']=current()
a['elapsed']=round(time.monotonic()-start,2)
a['datagrams']=a['input_stop']['packets']-a['input_start']['packets']
for k in ['accepted','dropped','sent']:
    a[k+'_delta']=a['after'].get(k,0)-a['before'].get(k,0)
pathlib.Path('/root/'+label+'.json').write_text(json.dumps(a))
print(json.dumps(a))
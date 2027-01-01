import sys, subprocess as sp,json,collections,re,time,signal,datetime,pathlib
label=sys.argv[1]
duration=float(sys.argv[2])
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def current():
    p=pathlib.Path('/var/lib/amtonsi-relay/relay.json')
    return json.loads(p.read_bytes()) if p.exists() else {}
a={'label':label,'start':utc(),'before':current(),'service':sp.getoutput('systemctl is-active amtonsi-relay')}
proc=sp.Popen(['tcpdump','-i','ens192','-nn','-tt','-A','-l','src host 10.77.40.30 and dst host 10.77.40.20 and udp dst port 514'],stdout=sp.PIPE,stderr=sp.PIPE)
try:out,err=proc.communicate(timeout=duration)
except sp.TimeoutExpired:
    proc.send_signal(signal.SIGINT)
    out,err=proc.communicate(timeout=5)
a['capture_end']=utc()
time.sleep(1.25)
a['after']=current()
a['messages']=collections.Counter(x.decode() for x in re.findall(rb'%ASA-(\d-\d{6})',out))
a['datagrams']=len(re.findall(rb'10\.77\.40\.30\.\d+ > 10\.77\.40\.20\.514:',out))
a['tcpdump']=err.decode().splitlines()[-3:]
a['accepted_delta']=a['after'].get('accepted',0)-a['before'].get('accepted',0)
print(json.dumps(a))
pathlib.Path('/root/'+label+'.json').write_text(json.dumps(a))

from pathlib import Path
import sys,os,time,shlex,json,threading,datetime,shutil,ctypes
sys.path.insert(0,str(Path.cwd()))
from soc50portal import connect,p,credentials,url
from fieldkit.endurance import exercise

def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
assert url=='https://10.77.40.50'
assert sys.argv[1].isalnum()
out=p/('duration-'+sys.argv[1])
minutes=int(sys.argv[2])
out.mkdir(mode=0o700)
print(out.name,now(),flush=True)
def save(name,obj):
    (out/name).write_text(json.dumps(obj,indent=2)+'\n',encoding='utf8',newline='\n')
def shell(c,cmd):
    _,o,e=c.exec_command("sudo -n bash -ec "+shlex.quote("cd /opt/soc\n"+cmd),timeout=60)
    data=o.read()
    if o.channel.recv_exit_status():raise RuntimeError('QA guard failed')
    return data.decode().strip()
def probe(c):
    items=[]
    for _ in range(3):
        t=time.time()
        guest=float(shell(c,'date +%s.%N'))
        after=time.time()
        items.append([round(after-t,4),round(guest-(t+after)/2,4)])
    return min(items)
def winfree():
    # MEMORYSTATUSEX starts with two DWORDs, followed by seven 64-bit values.
    a=(ctypes.c_ulonglong*8)()
    a[0]=64
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(a)):raise RuntimeError('Host memory')
    return int(a[2]/1048576)
with connect() as c:
    c.get_transport().set_keepalive(20)
    assert shell(c,'hostname')=='soc50'
    assert shell(c,'cat VERSION')=='0.1.5'
    assert not shell(c,'ip -4 route show default;ip -6 route show default')
    assert shell(c,'docker compose --env-file /etc/soc/compose.env -f compose.yaml ps -q --status running|wc -l')=='11'
    cfg=json.loads(shell(c,"python3 -c "+shlex.quote("""import json;c=json.load(open('/etc/soc/config/site.json'));print(json.dumps({k:c[k] for k in ('profile','expected_eps','admin_ip','raw_days','retention_days')}))""")))
    assert cfg['admin_ip']=='10.77.40.50' and cfg['profile']=='standard' and cfg['expected_eps']==20
    record=dict(begin=now(),version='0.1.5',sha256='ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f',
                clock=probe(c),minutes=minutes,synthetic=True,site=cfg,host_start_free_mib=winfree(),state='RUNNING')
    assert abs(record['clock'][1])<2
    print('Preflight OK',record['clock'],winfree(),flush=True)
    save('run.json',record)
    src=Path('fieldkit/observe.py').read_text('utf8')
    ch=c.get_transport().open_session()
    ch.exec_command("sudo -n bash -ec "+shlex.quote("cd /opt/soc\nexec python3 -B -u -c "+shlex.quote(src)+" "+str(60*minutes+720)+" --stop-on-input"))
    issues=[]
    def read():
        try:
            with ch.makefile('rb') as f,(out/'resources.jsonl').open('x',encoding='utf8',newline='\n') as log:
                for line in f:
                    r=json.loads(line)
                    r['win_free_mib']=winfree()
                    r['win_disk_free_mib']=shutil.disk_usage("C:/").free//1048576
                    log.write(json.dumps(r)+'\n');log.flush()
                    if r['MemAvailable']<1024 or r['win_free_mib']<1350 or r['win_disk_free_mib']<15000 or r.get('disk_free_mib',120000)<25000:
                        issues.append('Resource stop')
        except Exception as exc:issues.append(type(exc).__name__)
    t=threading.Thread(target=read,daemon=True);t.start()
    def guard():
        if issues or not t.is_alive() or (out/'STOP').exists():raise RuntimeError('Stop condition: '+str(issues[:2]))
    try:
        time.sleep(5.7)
        guard()
        rows=exercise(url,p/'testca.pem',credentials,out,minutes,guard=guard)
        assert len(rows)==minutes
        record['completed']=now()
        record['state']='INPUT_COMPLETE'
        record['clock_end']=probe(c)
    except BaseException as exc:
        record['error']=type(exc).__name__
        record['state']='INTERRUPTED'
        raise
    finally:
        if not ch.closed:ch.shutdown_write()
        t.join(15)
        record['observer']=ch.recv_exit_status() if ch.exit_status_ready() else None
        record['issues']=issues[:3]
        record['end']=now()
        save('run.json',record)
    print('Input ended',record['end'],flush=True)
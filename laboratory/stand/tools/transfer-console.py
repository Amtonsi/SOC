import sys,os,hashlib,stat,tarfile,time,json,datetime,re,shlex
from pathlib import Path
from importlib.util import module_from_spec,spec_from_file_location
lab=Path(sys.argv[1]);sys.path.insert(0,str(lab))
p=lab/'private/socconsole'
home=Path(os.environ['LOCALAPPDATA'])/'SOC/Console-0.1.5'
assert home.parent.is_dir() and home.parent.resolve()==home.parent
home.mkdir(exist_ok=True)
assert home.resolve()==home
bundle=home/'CentOS-10-console.tar'
def H(f):
 with f.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def check(c,cmd):
 _,o,e=c.exec_command(cmd,timeout=100)
 raw=o.read()
 assert not o.channel.recv_exit_status(),e.read()[:220]
 return raw.decode('utf8').strip()
def download():
 spec=spec_from_file_location('client',lab/'browserqa-connect.py')
 m=module_from_spec(spec);spec.loader.exec_module(m)
 with m.connect() as c:
    assert check(c,'hostname')=='soc-browserqa'
    path='/home/qa/soc-console-cache.tar'
    sha=check(c,'sha256sum '+path).split()[0]
    with c.open_sftp() as s:
        a=s.lstat(path)
        assert stat.S_ISREG(a.st_mode) and 100*2**20 < a.st_size < 1500*2**20
        if not bundle.exists() or H(bundle)!=sha:
            start=time.monotonic()
            s.get(path,str(bundle),max_concurrent_prefetch_requests=32)
            print(a.st_size,'bytes',round(time.monotonic()-start,2),'s',flush=True)
    assert H(bundle)==sha
    with tarfile.open(bundle,'r') as t:
        names=set()
        for item in t:
            assert (item.isfile() or item.isdir()) and item.name not in names
            assert re.fullmatch(r'(?:\./)?[\w.+~-]+\.rpm|repodata(?:/[\w.+-]+)?|SHA256SUMS',item.name),item.name
            names.add(item.name)
        (home/'SHA256SUMS').write_bytes(t.extractfile('SHA256SUMS').read())
    assert H(home/'SHA256SUMS')==check(c,'sha256sum /home/qa/soc-console-cache/SHA256SUMS').split()[0]
    n=sum(1 for a in names if a.endswith('.rpm'))
    (home/'CentOS-10-console.tar.sha256').write_text(sha+'  '+bundle.name+'\n',encoding='ascii',newline='\n')
    record=dict(at=now(),sha256=sha,files=H(home/'SHA256SUMS'),rpm=n,size=bundle.stat().st_size)
    print(record)
    (p/'payload.json').write_text(json.dumps(record,indent=2),encoding='utf8')
def upload():
 from socconsoleguest import connect
 record=json.loads((p/'payload.json').read_bytes())
 assert H(bundle)==record['sha256']
 caroot=Path(r'D:\SOC\access-0.1.5\soc-root.pem')
 assert H(caroot)=='08915b8451ac3a736348b1aa5ffe3c44442f34991fbfe74d697f847c441cc9c9'
 with connect() as c:
    assert check(c,'hostname')=='soc-console'
    with c.open_sftp() as s:
        s.put(str(bundle),'/home/qa/console.tar')
        s.put(str(caroot),'/home/qa/soc-root.pem')
    assert check(c,'sha256sum /home/qa/console.tar').split()[0]==record['sha256']
    print('Offline media and public certificate delivered')
if sys.argv[2]=='download':download()
elif sys.argv[2]=='upload':upload()
else:raise ValueError('No such transfer')
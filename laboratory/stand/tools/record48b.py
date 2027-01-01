import sys,pathlib,contextlib,datetime,json,hashlib,io
sys.path.insert(0,sys.argv[1])
import importlib
d=importlib.import_module('browserqa-connect')
connect,run=d.connect,d.run
cmd=sys.stdin.read()
folder=pathlib.Path(sys.argv[2])
fp=folder/(sys.argv[3]+'.log')
if fp.is_file():
    fp.rename(folder/(sys.argv[3]+'-'+str(round(fp.stat().st_mtime))+'.log'))
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
a=utc()
with fp.open('w',encoding='utf8',newline='\n') as f,contextlib.redirect_stdout(f),connect() as c:
    print('start',a)
    rc=run(c,cmd)
    print('end',utc(),'exit',rc)
text=fp.read_text(encoding='utf8')
print('Proof',fp.name,hashlib.sha256(fp.read_bytes()).hexdigest())
print('\n'.join(text.splitlines()[-14:]))
sys.exit(rc)

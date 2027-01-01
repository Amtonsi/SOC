import json, os, sys, datetime, hashlib
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0,str(Path.cwd()))
from soc49portal import credentials
from fieldkit.rehearsal import session,run_test,wait_console,HOST,GUEST
vm=Path(os.environ['LOCALAPPDATA'])/'SOC-QA-015/recovery'
private=Path(__file__).parent/'private'
keys=private/'soc51'
args=SimpleNamespace(ip=HOST,hostname=GUEST,host_keys=keys/'known_hosts',identity=keys/'qa_rsa')
box=Path('D:/SOC/backup-0.1.5/soc-20261229T024002Z-5119c6.socbox')
pin='f2f9f03390c28245d93a07c3e3c38f78bca7dcba320ff9a323e5c5b461a8ac8c'
iso='9fcb9296-3f96-4645-8ff1-b6d99690b151'
start=datetime.datetime.now(datetime.UTC).isoformat()
with session(args) as c:
    boot=run_test(c,vm,"recovery",box,pin,credentials['login'],iso,read_password=lambda _:credentials["password"])
print('integrated start',start,boot,flush=True)
with (private/'ops015'/('51-recovery-'+boot+'.json')).open('x',encoding='utf8',newline='\n') as f:
    files={n:hashlib.sha256((Path("fieldkit")/n).read_bytes()).hexdigest() for n in ['isolate.sh','verify_restore.sh','check_client.py','rehearsal.py','safebox.py']}
    f.write(json.dumps(dict(boot=boot,kind="recovery",at=start,files=files))+'\n')
wait_console(vm,boot,"recovery")

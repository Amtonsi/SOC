import hashlib,importlib,sys,os,datetime,io,pathlib,shlex,contextlib,re
from pathlib import Path
lab=Path(__file__).parent
out=lab/'private/ops016'
out.mkdir(exist_ok=True)
assert out.resolve()==out
assert 'SOC_IP' not in os.environ
nodes={'60':('soc60guest','soc60','soc60'),'59':('soc59guest','soc59','soc59'),'58':('soc58guest','soc58','soc58'),'52':('soc52guest','soc52','soc52'),'53':('soc53guest','soc53','soc53'),'console':('socconsoleguest','soc-console','socconsole'),'49':('soc49guest','soc49','soc49'),'50':('soc50guest','soc50','soc50'),'relay':('relay49guest','soc-relay','relay49'),'51':('soc51guest','soc51','soc51')}
node,label=sys.argv[1:3]
module,expected,private=nodes[node]
assert re.fullmatch('[a-z0-9-]{2,52}',label)
assert (lab/'private'/private/'known_hosts').is_file()
src=importlib.import_module(module)
cmd="set -euo pipefail\nexport LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1\n[[ $(hostname) == "+expected+" ]]\nhostname\ndate -u\n"+sys.stdin.read()
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
dest=out/(node+'-'+label+'.log')
log=io.StringIO()
with src.connect() as c,contextlib.redirect_stdout(log):
    print('start',now())
    code=src.run(c,cmd)
    print('end',now(),'exit',code)
raw=log.getvalue()
assert not re.search(r'BEGIN (?:[A-Z]+ )?PRIVATE KEY|ssh-rsa AAA|ssh-ed25519 AAA|Bearer [A-Za-z0-9_-]{10}|(?:password|secret|api_key)=[^ ]{5,}',raw,re.I)
with dest.open('x',encoding='utf8',newline='\n') as fp:fp.write(raw)
print(dest.name,hashlib.sha256(dest.read_bytes()).hexdigest(),flush=True)
print('\n'.join(raw.splitlines()[-22:]))
raise SystemExit(code)
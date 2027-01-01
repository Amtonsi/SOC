import time,shlex,pathlib,datetime,sys,json,re
from socconsoleguest import connect,lab
from soc49portal import credentials,url
assert credentials['login']=='operator-soc' and url=='https://10.77.40.49'
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
case=sys.argv[1]
assert re.fullmatch('[a-z0-9-]{2,32}',case)
path=lab/'private/socconsole/acceptance'/(case+'.log')
cmd=(lab/'console-ff.sh').read_text('utf8')
with connect() as c,path.open('x',encoding='utf8',newline='\n') as out:
 def record(msg):
    s=msg.replace(credentials['password'],'[redacted]').replace(credentials['login'],'[account]')
    print(s,file=out,flush=True)
    print(s,flush=True)
 record('start '+now())
 ch=c.get_transport().open_session()
 ch.settimeout(148)
 ch.set_combine_stderr(True)
 ch.exec_command("sudo -n bash -o pipefail -c "+shlex.quote(cmd))
 ch.sendall((json.dumps(credentials,ensure_ascii=True)+'\n').encode())
 ch.shutdown_write()
 with ch.makefile('rb') as f:
    for line in f:
        record(line.decode('utf8','replace').rstrip()[:204])
 status=ch.recv_exit_status()
 record('end '+now()+' exit '+str(status))
 raise SystemExit(status)
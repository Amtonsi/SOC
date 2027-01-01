"""One bounded acceptance job on a designated QA VM."""
import argparse, hashlib, io, os, sys, shlex, re, json, importlib, time, zipfile
from pathlib import Path
from datetime import datetime, timezone
lab=Path(__file__).absolute().parent
args=argparse.ArgumentParser()
args.add_argument("node",choices=("52","58","59"))
args.add_argument("phase")
args.add_argument('work',nargs='+')
args.add_argument('--baseline',action="store_true")
options=args.parse_args()
node=options.node
assert not os.getenv('SOC_IP')
assert re.fullmatch("[a-z0-9][a-z0-9-]{0,39}",options.phase)
if options.baseline:
    assert node in ("58","59")
    here=lab/"private/old015-suite"
    version="0.1.5"
else:
    here=Path.cwd()
    version="0.1.6"
assert (here/"VERSION").read_text().strip()==version
sys.path.insert(0,str(here))
from tests.live import Lab,status,need
from tests.syslog_qa import SyslogLab
from tests.observations import Observations,LAB,VIEWS
guest=importlib.import_module("soc"+node+"guest")
web=importlib.import_module("soc"+node+"portal")
base=web.p/"acceptance"/options.phase
t0=datetime.now(timezone.utc).isoformat()
assert web.url=="https://10.77.40."+node
def run(c,cmd,body=b"",sudo=False,timeout=210):
    if sudo:cmd="sudo -n bash -euo pipefail -c "+shlex.quote(cmd)
    ch=c.get_transport().open_session()
    ch.settimeout(timeout)
    ch.exec_command(cmd)
    if body:ch.sendall(body)
    ch.shutdown_write()
    with ch.makefile('rb')as f:out=f.read()
    err=ch.makefile_stderr("rb").read()
    rc=ch.recv_exit_status()
    if rc:raise RuntimeError("Guest operation exit %d, stderr %d bytes"%(rc,len(err)))
    return out
cmd=('cd /opt/soc; test "$(hostname)" = soc'+node+'; test "$(cat VERSION)" = '+version+'; test "$(getenforce)" = Enforcing; test -z "$(ip -4 route show default; ip -6 route show default)"; ')
with guest.connect() as g:
    assert run(g,cmd+'cat VERSION',sudo=True).strip().decode()==version
def save(name,body):
    with (base/name).open("x",encoding="utf8",newline="\n")as f:json.dump(body,f,indent=2,ensure_ascii=False)
def assemble(mode,subjects):
    tag=subjects[0]
    assert re.fullmatch("[0-9a-f]{10}",tag)
    archive=json.loads((base/("live-"+tag+".json")).read_bytes())
    assert archive[-1]["test"]=="logout"
    if mode=="syslog-check":
        import uuid
        row=next(x for x in archive if x["test"]=="syslog")
        digest=row["malformed_sha256"]
        assert re.fullmatch("[0-9a-f]{64}",digest)
        ids=[str(uuid.UUID(x)) for x in row["event_ids"]]
        assert len(ids)==len(set(ids))==6
        sql="""select json_build_object(
            'accepted',count(*),
            'indexed',count(indexed),
            'quarantined',(select count(*) from quarantine where digest='%s'),
            'body',(select count(sample) from quarantine where digest='%s'),
            'digest','%s'
        ) from event where synthetic and source='cisco' and asset='qa-fw'
          and id in ('%s');"""%(digest,digest,digest,"','".join(ids))
        dc="docker compose --env-file /etc/soc/compose.env -f compose.yaml "+("-f /etc/soc/networks.json " if not options.baseline else "")
        with guest.connect() as g:
            for attempt in range(20):
                raw=run(g,cmd+dc+"exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At",sql.encode(),True)
                obj=json.loads(raw)
                if obj["indexed"]==6 and obj["quarantined"]==1:break
                time.sleep(1)
        save(mode+"-"+tag+".json",{"at":datetime.now(timezone.utc).isoformat(),"version":version,"tag":tag,"result":obj})
        assert obj["quarantined"]==1 and obj["body"]==0 and obj["indexed"]==obj["accepted"]==6
        print(mode,tag,json.dumps(obj))
        return
    if mode in ("verify-index","replay-index"):
        assert any(row.get("test")=="sources" for row in archive)
        tool="verify_index"
        body=json.dumps(archive,ensure_ascii=False).encode()
    else:
        label=next(row["subject"] for row in archive if row["test"]=="load")
        assert re.fullmatch(r"[a-zA-Z0-9_-]{5,120}",label)
        tool="lag "+label
        body=b""
    dc="docker compose --env-file /etc/soc/compose.env -f compose.yaml "+("-f /etc/soc/networks.json " if not options.baseline else "")
    with guest.connect() as g:
        raw=run(g,cmd+dc+'run --rm --no-deps -T -v "$PWD/tests:/app/tests:ro,z" setup python -B -m tests.'+tool,body,True)
    obj=json.loads(raw)
    save(mode+"-"+tag+".json",{"at":datetime.now(timezone.utc).isoformat(),"version":version,"tag":tag,"result":obj})
    print(mode,tag,json.dumps(obj)[:520])
def emit(plan,address,protocol,text):
    assert plan["host"]=="10.77.40.52" and address in ("10.77.40.54","10.77.40.55")
    blob=json.dumps([plan,address,protocol,text],ensure_ascii=False).encode()
    out=run(sender,"cd /home/qa/soc016 && python3 -s -B -c "+shlex.quote('from device_qa import send;import json,sys;send(*json.load(sys.stdin));print("sent")'),blob)
    assert out.strip()==b"sent"
class Devices(Lab):
    def check(self,c):
        from tests.device_qa import run_qa
        run_qa(self,c,"10.77.40.54","10.77.40.55",emit=emit)
def add_allowed(c,a):
    assert node=="52"
    config=status(c.get("/api/devices/"+a+"/configuration")).json()
    row=config["asset"]
    b=config["binding"]
    need(b and not b.get("synthetic") and row["id"]==a,"Expected live binding")
    if b["family"]=="wazuh":
        need(re.fullmatch(r"arm-[0-9]{3,8}",a) and row["name"] in {"SOC-RPM-QA","SOC-XP-QA","SOC-W7-QA","SOC-W10-QA","SOC-W11-QA","SOC-NATIVE-QA"},"Isolated endpoints only")
    else:
        need(a in ("net-10.77.40.30","net-10.77.40.57") and b["family"]=="syslog" and a=="net-"+row["address"],"Isolated network only")
    LAB.add(a)
    VIEWS["syslog"]="network"
a=options.work
kw=(web.url,web.p/"testca.pem",web.credentials,base)
if a[0] in ("verify-index","replay-index","syslog-check","lag"):
    assemble(a[0],a[1:])
else:
    base.mkdir(parents=True,exist_ok=False)
    if a==["devices"]:
        import soc53guest
        assert node=="52"
        with soc53guest.connect()as sender:
            src=here/"tests/device_qa.py"
            with sender.open_sftp() as tr:
                tr.chdir("/home/qa")
                if "soc016" not in tr.listdir(): tr.mkdir("soc016",0o700)
                tr.chdir("soc016")
                tr.put(str(src),"device_qa.py")
            result=run(sender,'set -eu; test "$(hostname)" = "soc53"; test -z "$(ip route show default)"; cd /home/qa/soc016; sha256sum device_qa.py')
            assert result.decode().split()[0]==hashlib.sha256(src.read_bytes()).hexdigest()
            job=Devices(*kw)
            job.run(["check"])
    elif a==["syslog"]:
        job=SyslogLab(*kw)
        job.config=web.cfg
        job.run(a)
    elif a[0]=="observe":
        assert len(a)>1
        job=Observations(*kw)
        from uuid import UUID
        job.events=[str(UUID(v))for v in a[1:]]
        with job.client() as c:
            job.enter(c)
            try:
                assets={status(c.get("/api/events/"+v)).json()["asset"]for v in job.events}
                for asset in assets-LAB:add_allowed(c,asset)
            finally:status(c.post("/api/logout"))
        job.run(["confirm"])
    else:
        assert all(x in ("rights","sources","load")for x in a)
        job=Lab(*kw)
        job.run(a)
    assert job.version==version
    print("COMPLETE",node,version,options.phase,job.tag,len(job.log))
    save("final.json",dict(start=t0,end=datetime.now(timezone.utc).isoformat(),version=version,tag=job.tag,phase=options.phase,steps=len(job.log)))

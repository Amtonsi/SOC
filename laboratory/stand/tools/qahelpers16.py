import json,sys,hashlib,re,datetime,io,os,stat,shlex,importlib,zipfile
from importlib.util import spec_from_file_location, module_from_spec
from pathlib import Path
lab=Path(__file__).resolve().parent
priv=lab/"private"
evidence=priv/"ops016"
repo=Path.cwd()
here=lab/"private"/"soc52"/"acceptance"
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds')
def report(p,obj):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("x",encoding="utf8",newline="\n") as f:json.dump(obj,f,indent=2,ensure_ascii=False)
def sha(data):return hashlib.sha256(data).hexdigest()
def browser():
    assert not os.getenv("SOC_IP") and (priv/"browserqa"/"known_hosts").is_file()
    spec=spec_from_file_location("manual",lab/"browserqa-connect.py")
    m=module_from_spec(spec);spec.loader.exec_module(m)
    return m.connect()
def qa(n):
    assert not os.getenv("SOC_IP") and n in ("52","53","58","59","49","50","60")
    assert (priv/("soc"+n)/"known_hosts").is_file()
    return importlib.import_module("soc"+n+"guest").connect()
def execute(c,cmd,body=b'',root=False,timeout=270,allow=(),debug=False):
    if root:cmd="sudo -n bash -euo pipefail -c "+shlex.quote(cmd)
    ch=c.get_transport().open_session()
    ch.settimeout(timeout)
    ch.set_combine_stderr(True)
    ch.exec_command(cmd)
    if body:ch.sendall(body)
    ch.shutdown_write()
    with ch.makefile("rb")as f:data=f.read()
    rc=ch.recv_exit_status()
    if rc and rc not in allow:
        if debug:
            for line in data.decode('utf8','replace').splitlines()[-12:]:
                if safe(line):print(line[:152])
        raise RuntimeError("Lab command exit %s (%s bytes)"%(rc,len(data)))
    return data
def safe(line):
    return not re.search(r'(?i)(?:auth(?:orization)?[:=]|passw|cookie|[a-f0-9]{56,}|BEGIN .*KEY|\bsecret|api.key|sessionid|bearer|token|(client|lab)\.keys|:.*://.+:.+@)',line)
def limit(c,host):
    cmd='set -e;test "$(hostname)" = '+host+';test -z "$(ip -4 route show default; ip -6 route show default)";test "$(getenforce)" = Enforcing;date +%s'
    stamp=execute(c,cmd)
    assert abs(int(stamp)-datetime.datetime.now(datetime.timezone.utc).timestamp())<4
def plain(blob):
    return json.loads(blob.decode("utf-8-sig"))
def browsekit(c):
    path="/home/qa/soc016-private/SOC-RPM-QA.zip"
    with c.open_sftp()as s:
        folder=s.lstat(path.rsplit("/",1)[0]);file=s.lstat(path)
        assert stat.S_ISDIR(folder.st_mode) and folder.st_mode&0o077==0
        assert stat.S_ISREG(file.st_mode) and 8*1024**2<file.st_size<20*1024**2
        blob=io.BytesIO()
        s.getfo(path,blob)
        data=blob.getvalue()
    return data
def inspect_kit(data,linux=True):
    with zipfile.ZipFile(io.BytesIO(data))as z:
        files=z.infolist()
        names=[v.filename for v in files]
        assert len(names)==len(set(names))<=40 and sum(v.file_size for v in files)<24*1024**2
        assert all(Path(n).name==n and '/' not in n and '\\' not in n and ':' not in n and n not in ('','.','..') for n in names)
        assert {"SHA256SUMS","client.keys","ossec.conf"}<=set(names) and not set(names)&{"enrollment.sec","authd.pass"}
        assert z.testzip() is None
        assert b"10.77.40.52" in z.read("ossec.conf") and b"<enabled>no</enabled>" in z.read("ossec.conf")
        for line in z.read("SHA256SUMS").decode("ascii").splitlines():
            digest,name=line.split("  ",1);assert sha(z.read(name))==digest
        agent,display,addr,_=z.read("client.keys").decode("ascii").strip().split(" ")
        assert re.fullmatch(r"[0-9]{3,8}",agent) and int(agent)>0 and addr in ("any","10.77.40.53")
        if linux:
            assert display=="SOC-RPM-QA" and "install.sh" in names
            assert z.read("install.sh")== (repo/"agents/linux/personal.sh").read_bytes()
            assert sha(z.read("wazuh-agent-4.14.12-1.x86_64.rpm"))=="e88574965576621ea5040526090f4d54a8f62d67dcbc6ec19097363787777f30"
        else:assert "agent.msi" in names and "enroll.cmd" in names
    return dict(agent=agent,asset="arm-"+agent,files=len(names),stamp=now(),sha256=sha(data),size=len(data),unique=True,shared_secret=False)

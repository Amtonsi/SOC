"""QA 0.1.5 media delivery only. Pin local lists and the release before staging."""
import sys,hashlib,tarfile,datetime,shlex,time
from pathlib import Path
from soc58guest import connect,lab

release=Path('D:/SOC/releases/0.1.5')
tools=Path('D:/SOC/VMware-0.1.5')
app=release/'SOC-0.1.5.tar.gz'
zones=[(release/'offline','offline','53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7',182),
       (tools,'vmtools','345aa62e6ddbb1d46c5794991821d43f554a07725d2ef35b731a3623b033e88e',9)]
def check(path,sha):
    assert path.is_file() and path.resolve()==path
    with path.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=sha:raise ValueError(path.name)
def sendable(item):
    if not item.isfile():raise ValueError("file type")
    item.mode=0o600
    item.uid=item.gid=0
    item.uname=item.gname="root"
    return item
check(app,'ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f')
staged=[(app,app.name)]
for base,prefix,sha,num in zones:
    doc=base/'SHA256SUMS'
    check(doc,sha)
    listing=doc.read_text().splitlines()
    assert len(listing)==num
    for row in listing:
        digest,name=row.split('  ')
        p=base/name
        assert p.is_relative_to(base) and '..' not in name and '\\' not in name and p.resolve()==p and p.is_file()
        staged.append((p,prefix+'/'+name))
    staged.append((doc,prefix+'/'+doc.name))
cmd="""set -euo pipefail
test "$(hostname)" = soc58
test "$(getenforce)" = Enforcing
test ! -e /etc/soc && test ! -e /var/lib/soc
test -z "$(ip -4 route show default; ip -6 route show default)"
test ! -e /opt/soc; test ! -e /opt/offline; test ! -e /opt/vmtools
test ! -e /opt/SOC-0.1.5.tar.gz
cd /opt
umask 077
mkdir -m700 offline vmtools
tar --no-same-owner -xf -
echo 'ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f  SOC-0.1.5.tar.gz'|sha256sum -c -
echo '53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7  offline/SHA256SUMS'|sha256sum -c -
echo '345aa62e6ddbb1d46c5794991821d43f554a07725d2ef35b731a3623b033e88e  vmtools/SHA256SUMS'|sha256sum -c -
(cd offline; sha256sum --quiet -c SHA256SUMS)
(cd vmtools; sha256sum --quiet -c SHA256SUMS)
umask 027
mkdir -m750 soc
tar -xf SOC-0.1.5.tar.gz --strip-components=1 --no-same-owner -C soc
cd /opt/soc
test "$(cat VERSION)" = 0.1.5
test -x ./restore.sh
python3 -Es -B -m ops.bundle verify /opt/offline
"""
def utc():return datetime.datetime.now(datetime.UTC).isoformat()
log=lab/'private/ops016/58-media-015.log'
with connect() as c,log.open('x',encoding='utf8',newline='\n') as fp:
    def say(*msg):print(*msg,file=fp,flush=True);print(*msg,flush=True)
    say('start',utc(),'number',len(staged),'bytes',sum(p.stat().st_size for p,n in staged))
    ch=c.get_transport().open_session(window_size=1<<24,max_packet_size=1<<16)
    ch.settimeout(240)
    ch.exec_command("sudo -n bash -ec "+shlex.quote(cmd))
    ts=time.monotonic()
    with ch.makefile('wb') as stream,tarfile.open(fileobj=stream,mode='w|',bufsize=1<<20) as tar:
        for path,name in staged:tar.add(path,arcname=name,filter=sendable,recursive=False)
    ch.shutdown_write()
    out=ch.makefile('rb').read()
    rc=ch.recv_exit_status()
    if rc:print(ch.recv_stderr(600).decode('utf8','replace'))
    say(out.decode('utf8','replace')[-400:])
    say('end',utc(),'elapsed',round(time.monotonic()-ts,2),'exit',rc)
    sys.exit(rc)
import sys,hashlib,os,shutil,tarfile,time,importlib
from pathlib import Path
lab=Path(__file__).parent
sys.path.insert(0,str(Path.cwd()))
from ops.bundle import seal,verify
base=Path(r'D:\SOC\releases\0.1.5\offline')
if not base.exists():
    base.mkdir(parents=True)
    (base/'agents').mkdir()
    os.link(lab/'distribution/images.tar.zst',base/'images.tar.zst')
    for p in ['wazuh-agent-4.13.1-1.msi','wazuh-agent-4.14.12-1.msi','GPG-KEY-WAZUH','wazuh-agent-4.14.12-1.x86_64.rpm']:
        shutil.copyfile(lab/'media'/p,base/'agents'/p)
    shutil.copytree(lab/'distribution/host',base/'host')
    shutil.copytree(lab/'wheels',base/'wheels')
if not (base/'SHA256SUMS').exists():seal(base)
code=sys.argv[1]
assert code in ('44','45','46','47','48','49')
m=importlib.import_module('soc'+code+'guest')
with m.connect() as c:
    for part in ('packages','images'):
        r=c.get_transport().open_session(window_size=1<<24,max_packet_size=1<<16)
        r.exec_command("sudo -n bash -ec 'install -d -m700 /opt/offline;cd /opt/offline;tar --no-same-owner -xf -'")
        ts=time.monotonic()
        with r.makefile('wb') as fp,tarfile.open(fileobj=fp,mode='w|',bufsize=1<<20) as arch:
            for item in (['host','agents','wheels','SHA256SUMS'] if part=='packages' else ['images.tar.zst']):
                arch.add(base/item,arcname=item)
        r.shutdown_write()
        print(part,round(time.monotonic()-ts,2),r.recv_exit_status(),r.recv_stderr(900),flush=True)

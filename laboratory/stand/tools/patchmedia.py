from pathlib import Path
import sys
lab=Path(__file__).parent
src=(lab/'offline-get.py').read_text()
src=src[:src.index('with connect() as c:')].replace("'/root/offline/host.tar'","'/root/offline/host3.tar'")
exec(compile(src,'transfer','exec'))
base=Path(r'D:\SOC\releases\0.1.0-rc.1\offline')
assert base.is_dir() and (base/'host').is_dir() and not (base/'host').is_symlink() and (base/'host').resolve()==base/'host'
with connect() as c:
    fetch(c,'/root/offline/host3.tar',out/'host3.tar')
with tarfile.open(out/'host3.tar') as a:
    assert all(x.name.startswith('host/') or x.name=='host' for x in a.getmembers())
    if not (out/'host2').exists():(base/'host').rename(out/'host2')
    a.extractall(base,filter='data')
sys.path.insert(0,str(Path.cwd()))
from ops.bundle import seal
seal(base)
import soc44guest as guest44
with guest44.connect() as c:
    assert guest44.run(c,'set -e;cd /opt/offline; test -e /root/host2 || mv host /root/host2; chmod go-w /opt/offline')==0
    ch=c.get_transport().open_session()
    ch.exec_command("sudo -n bash -ec 'cd /opt/offline;umask 022;tar --no-same-owner --no-same-permissions -xf -'")
    with ch.makefile('wb') as fp,tarfile.open(fileobj=fp,mode='w|',bufsize=1<<20) as arch:
        for item in ['host','SHA256SUMS']:
            arch.add(base/item,arcname=item)
    ch.shutdown_write()
    print(ch.recv_exit_status(),ch.recv_stderr(120))

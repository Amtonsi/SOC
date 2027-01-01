from guest import *
import hashlib,re,tarfile
out=lab/'distribution'
out.mkdir(exist_ok=True)
def fetch(c,filepath,dest):
    assert filepath in ('/root/offline/images.tar.zst','/root/offline/host.tar','/root/offline/linux-wheels.tar')
    _,o,e=c.exec_command('sudo -n sha256sum '+filepath)
    expected=o.read().decode().split()[0]
    if not re.fullmatch('[0-9a-f]{64}',expected):raise ValueError('Digest')
    if dest.exists():
        with dest.open('rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()==expected:return
        raise ValueError('Unexpected local file')
    ch=c.get_transport().open_session(window_size=1<<24,max_packet_size=1<<16)
    ch.exec_command('sudo -n cat '+filepath)
    tmp=dest.with_suffix(dest.suffix+'.part')
    size=0
    start=time.monotonic()
    h=hashlib.sha256()
    with tmp.open('wb') as f:
        while chunk:=ch.recv(1<<20):
            h.update(chunk)
            f.write(chunk)
            if (size+len(chunk))//(256<<20)>size//(256<<20):print(size>>20,'MiB',round(size/(time.monotonic()-start)/2**20,1),'MiB/s',flush=True)
            size+=len(chunk)
    assert not ch.recv_exit_status() and h.hexdigest()==expected
    tmp.rename(dest)
    print(dest.name,size,expected,flush=True)
with connect() as c:
    if run(c,'cd /root/offline && tar -cf host.tar host'):raise ValueError('host')
    fetch(c,'/root/offline/host.tar',out/'host.tar')
    with tarfile.open(out/'host.tar') as a:a.extractall(out,filter='data')
    fetch(c,'/root/offline/images.tar.zst',out/'images.tar.zst')

"""Copy pinned test images between isolated QA hosts, verify lab media for a separate Docker installation."""
from qahelpers16 import *
import tarfile, time
folder=priv/'usb016'
folder.mkdir(exist_ok=True)
assert folder.resolve()==folder and not folder.is_symlink()
disk=folder/'images.tar'
image_list='soc-test/disk-qa:qa soc-test/usb-emulator:qa'
def hashfile(p):
    with p.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def progress(prefix):
    start=time.time()
    next_tick=start+15
    def update(done,total):
        nonlocal next_tick
        stamp=time.time()
        if stamp<next_tick and done<total:return
        speed=done/max(0.01,stamp-start)
        print(prefix,round(done/total*100,1),'%',round(speed/2**20,1),'MiB/s, ETA',int((total-done)/max(1,speed)),'s',flush=True)
        next_tick=stamp+15
    return update
if sys.argv[1:] == ['images']:
    from guest import connect,run
    assert not os.getenv("SOC_IP")
    assert not disk.exists() and (priv/'known_hosts').is_file()
    with connect()as c:
        assert c.get_transport().getpeername()[0]=='10.77.40.43'
        cmd="""set -eu
cd /home/qa
test ! -e /home/qa/soc016qaimages
test "$(df --output=avail -k /home/qa|tail -1)" -gt 2600000
umask 077
mkdir -m 700 soc016qaimages
cd soc016qaimages
docker image inspect --format '{{.Id}} {{.Size}}' CMDS > info
docker image save CMDS > images.tar
sha256sum images.tar > SUMS
chown -R qa:qa .
cat info SUMS""".replace('CMDS',image_list)
        assert run(c,cmd)==0
        with c.open_sftp()as s:
            s.chdir('/home/qa/soc016qaimages')
            assert 0<s.stat("images.tar").st_size<2*1024**3
            s.get("images.tar",str(disk),callback=progress('QA images'))
            for item in ['info','SUMS']:s.get(item,str(folder/item))
            assert (folder/'SUMS').read_text().strip()==hashfile(disk)+'  images.tar'
            assert all(re.fullmatch(r'sha256:[a-f0-9]{64} [0-9]+',x)for x in (folder/'info').read_text().splitlines())
            for k in ('images.tar','SUMS','info'):s.remove(k)
            s.rmdir('/home/qa/soc016qaimages')
        print('QA media exported and verified')
elif sys.argv[1:] == ['host']:
    media=Path("D:/SOC/releases/staging-016/offline")
    assert hashfile(media/'SHA256SUMS')=='53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7'
    source=priv/'candidate016m/SOC-0.1.6.tar.gz'
    assert hashfile(source)=='945f5f8c38e6a202594c9094596bfda257d28dc872ed8e8c2c739fed3a01aa32'
    assert hashfile(disk)+'  images.tar'==(folder/'SUMS').read_text().strip()
    dest=folder/'host.tar'
    if not dest.exists():
        with tarfile.open(dest,'x')as z:
            for sub in ["host","SHA256SUMS"]:z.add(media/sub,arcname=sub)
    files=[(disk,'images.tar'),(dest,'host.tar'),(source,'soc.tar.gz'),(folder/'info','info')]
    with qa('60')as c:
        limit(c,'soc60')
        execute(c,'test ! -e /root/usb-qa && ! command -v docker',root=True)
        with c.open_sftp()as s:
            s.mkdir("stage-usb016",0o700)
            s.chdir("stage-usb016")
            manifest=[]
            for p,name in files:
                manifest.append(hashfile(p)+'  '+name)
                s.put(str(p),name,callback=progress(name))
                s.chmod(name,0o600)
            with s.open("SUMS","w")as f:f.write('\n'.join(manifest)+'\n')
        out=execute(c,'cd /home/qa/stage-usb016 && sha256sum -c SUMS && cat SUMS',root=True,timeout=150)
        assert all(x in out.decode('ascii')for x in manifest)
        print(out.decode('ascii'))
        report(evidence/'60-qa-media.json',dict(at=now(),checks=manifest,images=(folder/'info').read_text().splitlines()))
else:raise ValueError('stage')

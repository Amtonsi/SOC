from guest import connect,run,lab
import hashlib,sys,time,re
from pathlib import Path
root=lab/'xp'
if sys.argv[1:]==['final']:root=lab/'final-clones/xp'
assert not list(root.glob('*.lck')) and not list(root.glob('*.vmss')) and not list(root.glob('*.vmem'))
descriptor=root/'system.vmdk'
parts=re.findall(r'RW\s+\d+\s+SPARSE\s+"(system-s\d{3}\.vmdk)"',descriptor.read_text(encoding='cp1251'))
assert len(parts)>1 and len(parts)==len(list(root.glob('system-s*.vmdk')))
total=sum(p.stat().st_size for p in root.glob('system*.vmdk'))
start=time.time()
with connect() as c:
    with c.open_sftp() as f:
        f.mkdir('usbdisks',0o700)
        f.chdir('usbdisks')
        checks=[]
        done=0
        for n in parts+['system.vmdk']:
            p=root/n
            assert not p.is_symlink() and p.resolve().parent==root.resolve()
            f.put(str(p),n)
            f.chmod(n,0o600)
            with p.open('rb') as file:digest=hashlib.file_digest(file,'sha256').hexdigest()
            checks.append(digest+'  '+n)
            done+=p.stat().st_size
            if p.stat().st_size>2**23:
                speed=done/(time.time()-start)
                print(round(done/total*100,1),'%',round(speed/2**20,1),'MiB/s ETA',int((total-done)/speed),'s',flush=True)
        with f.open('SUMS','w') as file:file.write('\n'.join(checks)+'\n')
    assert run(c,"set -eu;cd /home/qa/usbdisks; sha256sum -c --quiet SUMS; test ! -e /root/usb-qa/xp; cd /root/usb-qa; mv /home/qa/usbdisks ./xp; chown -R 11000:11000 ./xp; du -sh xp")==0
print('Disk copy verified')

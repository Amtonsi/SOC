from soc60guest import connect,run,lab
from qahelpers16 import limit,execute
import hashlib,sys,time,re
from pathlib import Path
import os
root=Path('F:/SOC-QA-016/windows/xp')
assert not sys.argv[1:]
assert not list(root.glob('*.lck')) and not list(root.glob('*.vmss')) and not list(root.glob('*.vmem'))
descriptor=root/'system.vmdk'
assert list(root.glob('*.vmdk'))==[descriptor]
with descriptor.open('rb') as disk:header=disk.read(8192)
assert header[:4]==b'KDMV' and b'createType="monolithicSparse"' in header and b'RW 83886080 SPARSE "system.vmdk"' in header
assert b'parentFileNameHint' not in header
parts=[]
total=sum(p.stat().st_size for p in root.glob('system*.vmdk'))
start=time.time()
with connect() as c:
    limit(c,'soc60')
    execute(c,'test -d /root/usb-qa && test ! -e /root/usb-qa/xp',root=True)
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

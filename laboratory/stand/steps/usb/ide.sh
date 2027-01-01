#!/usr/bin/env bash
set -euo pipefail
set -eu
cd /root/usb-qa
docker run --rm -i --network none --cap-drop ALL --security-opt no-new-privileges --read-only -v "$PWD/xp:/xp:ro,z" -v "$PWD/io:/io:z" -w /io soc-test/disk-qa:qa bash -seu <<'IDETEST'
umask 077
/usr/bin/python3 - <<'PY'
import hivex
d=hivex.Hivex('Hardware',write=True)
def node(k):
 h=d.root()
 for i in k.split('/'):h=d.node_get_child(h,i)
 return h
cfg=d.value_dword(d.node_get_value(node('Select'),'Current'))
assert d.value_dword(d.node_get_value(node('Select'),'Default'))==cfg
cd=node('ControlSet%03d/Control/CriticalDeviceDatabase'%cfg)
old=d.node_get_child(cd,'pci#ven_8086&dev_7111')
assert d.value_string(d.node_get_value(old,'Service'))=='intelide'
assert not d.node_get_child(cd,'pci#ven_8086&dev_7010')
dest=d.node_add_child(cd,'pci#ven_8086&dev_7010')
for k in ('Service','ClassGUID'):
    v=d.node_get_value(old,k)
    t,data=d.value_value(v)
    d.node_set_value(dest,{'key':k,'t':t,'value':data})
d.commit('HardwareTmp')
print('IDE controller associated with installed intelide in temporary hardware profile')
PY
ntfscp bootpart.raw HardwareTmp /WINDOWS/system32/config/system
ntfscat bootpart.raw /WINDOWS/system32/config/system |cmp - HardwareTmp
python3 - <<'PY'
import os,struct,errno
def sparse(src,dst,offset,base,size):
    stop=offset+size
    while offset<stop:
        try:start=os.lseek(src.fileno(),offset,os.SEEK_DATA)
        except OSError as e:
            if e.errno==errno.ENXIO:return
            raise
        if start>=stop:return
        end=min(stop,os.lseek(src.fileno(),start,os.SEEK_HOLE))
        pos=start
        while pos<end:
            step=os.copy_file_range(src.fileno(),dst.fileno(),min(end-pos,2**24),pos,pos+base)
            if not step:raise IOError()
            pos+=step
        offset=end
with open('idelab.raw','rb') as src:
    h=src.read(512)
    part_type=h[450]
    lba,n=struct.unpack('<II',h[454:462])
    print('partition',part_type,lba,n)
    assert h[-2:]==b'\x55\xaa' and part_type==7 and n>100
    off=lba*512;size=n*512
    with open('bootpart.raw','rb') as part,open('newvm.raw','xb') as dst:
        dst.truncate(os.fstat(src.fileno()).st_size)
        dst.seek(0);src.seek(0);dst.write(src.read(off));dst.flush()
        sparse(part,dst,0,off,size)
PY
du -h newvm.raw
IDETEST

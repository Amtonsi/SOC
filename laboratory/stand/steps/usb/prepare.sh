#!/usr/bin/env bash
set -euo pipefail
set -eu
date -u
cd /root/usb-qa
test ! -e io 
test -s xp/system.vmdk
(cd xp; sha256sum -c SUMS;cat SUMS)
install -d -m 700 -o 11000 -g 11000 io
set -eu
cd /root/usb-qa
docker run --rm -i --network none --cap-drop ALL --security-opt no-new-privileges --read-only -v "$PWD/xp:/xp:ro,z" -v "$PWD/io:/io:z" -w /io soc-test/disk-qa:qa bash -seu <<'IDETEST'
umask 077
test ! -e idelab.raw
qemu-img info /xp/system.vmdk|head -6
qemu-img convert -O raw /xp/system.vmdk idelab.raw
du -h idelab.raw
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
    with open("bootpart.raw","xb") as dst:
        dst.truncate(size)
        sparse(src,dst,off,-off,size)
PY
ntfscat bootpart.raw /WINDOWS/system32/config/system > Hardware
ls -lh Hardware

IDETEST
date -u

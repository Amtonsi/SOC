from pathlib import Path
import sys,os,hashlib,time,shutil,datetime,json
lab=Path(__file__).resolve().parent
sys.path.insert(0,str(lab/'qtools'))
from dissect.hypervisor.disk.qcow2 import QCow2
img=lab/'CentOS-Stream-GenericCloud-10-20261215.0.x86_64.qcow2'
box=Path(r'F:\SOC-QA-016\base')
assert box.is_dir() and box.resolve()==box and not any(box.iterdir())
assert shutil.disk_usage(box).free>80*2**30
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
start=now()
print(start,box,flush=True)
with img.open('rb')as fd:
    h=hashlib.sha256()
    while data:=fd.read(1048576):
        h.update(data)
        time.sleep(.021)
    assert h.hexdigest()=='85f792e7758a40b5d14736c423e8f4a23a6f261ae718b2d7e512dfa87cd6eb77'
    print('Cloud image verified',now(),flush=True)
    fd.seek(0)
    q=QCow2(fd)
    assert q.size==10*2**30
    raw=hashlib.sha256()
    with q.open()as src, (box/'raw-flat.vmdk').open('xb') as dst:
        while data:=src.read(2<<20):
            assert dst.write(data)==len(data)
            raw.update(data)
            time.sleep(.10)
            if dst.tell()%(2**30)==0: print('Expanded',dst.tell()//(2**20),'MiB',now(),flush=True)
        assert dst.tell()==q.size
        dst.flush()
        os.fsync(dst.fileno())
desc=f"""# Disk DescriptorFile
version=1
CID=ead832ab
parentCID=ffffffff
createType="monolithicFlat"

RW {q.size//512} FLAT "raw-flat.vmdk" 0

# The Disk Data Base
#DDB
ddb.adapterType = "lsilogic"
ddb.geometry.cylinders = "{q.size//512//255//63}"
ddb.geometry.heads = "255"
ddb.geometry.sectors = "63"
ddb.virtualHWVersion = "14"
"""
with (box/'raw.vmdk').open("xb") as f:
    f.write(desc.encode('ascii'))
checked=hashlib.sha256()
with (box/'raw-flat.vmdk').open('rb') as src:
    while data:=src.read(4<<20):
        checked.update(data)
        time.sleep(.058)
assert checked.digest()==raw.digest()
proof=lab/'private/ops016/centos-cloud.json'
receipt=dict(start=start,at=now(),name=img.name,release="CentOS Stream 10 x86_64",cloud_sha256=h.hexdigest(),expanded_sha256=checked.hexdigest(),descriptor_sha256=hashlib.sha256(desc.encode('ascii')).hexdigest(),total=q.size,verified=True)
with proof.open("x",encoding="ascii")as s:json.dump(receipt,s,indent=2)
print('Verified',receipt,flush=True)

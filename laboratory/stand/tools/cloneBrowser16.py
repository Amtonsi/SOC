from pathlib import Path
import os,sys,re,json,time,hashlib
from datetime import datetime,timezone
src=Path(__file__).resolve().parent/'browserqa'
dst=Path(r'F:\SOC-QA-016\browser')
assert src.is_dir() and dst.is_dir() and not any(dst.iterdir()) and not any(src.glob("*.lck"))
def stamp():return datetime.now(timezone.utc).isoformat()
def plain(p):return not p.is_symlink() and not p.is_junction() and p.resolve()==p
def fresh():
 if any(src.glob("*.lck")):raise RuntimeError('Source VM is in use')
assert all(plain(f)for f in (src,dst))
vmx=src/'soc.vmx'
assert plain(vmx)
cfg=vmx.read_bytes().decode('ascii')
assert 'ethernet1.connectionType = "hostonly"' in cfg and 'ethernet0.connectionType = "nat"' in cfg and 'checkpoint.vmState = ""' in cfg
assert 'sata0:0.fileName = "soc.vmdk"' in cfg
vol=(src/'soc.vmdk').read_text("ascii")
assert 'parentCID=ffffffff' in vol and 'parentFileNameHint' not in vol
slices=re.findall(r'^RW \d+ SPARSE "(soc-s\d{3}\.vmdk)"\s*$',vol,re.M)
assert len(slices)==8 and len(slices)==len(set(slices))==len(re.findall(r'^RW ',vol,re.M))
cfg=re.sub('^ethernet0\\..*\\n','',cfg,flags=re.M)
cfg=re.sub('^(?:uuid\\.(?:bios|location)|vmci0.id|vm\\.genid\\w*|migrate\\..*?) = .*\\n','',cfg,flags=re.M)
cfg=re.sub('^displayName = .+$','displayName = "SOC Browser QA 0.1.6"',cfg,flags=re.M)
cfg+='\nethernet0.present = "FALSE"\n'
assert "nat" not in cfg.lower() and "bridged" not in cfg.lower() and "Amtonsi" not in cfg and "snapshot" not in cfg.lower()
before={};seen={}
started=stamp()
for name in [*slices,'soc.vmdk','soc.nvram','seed.iso']:
 a,b=src/name,dst/name
 assert plain(a) and a.is_file()
 before[a]=(a.stat().st_size,a.stat().st_mtime_ns)
 h=hashlib.sha256()
 with a.open('rb')as s,b.open('xb') as t:
    while data:=s.read(2097152):
       t.write(data)
       h.update(data)
       time.sleep(.14)
       fresh()
    t.flush()
    os.fsync(t.fileno())
 assert b.stat().st_size==before[a][0]
 seen[name]=h.hexdigest()
 print(name,b.stat().st_size,flush=True)
for name,d in seen.items():
 with (dst/name).open('rb') as f:
    h=hashlib.sha256()
    while part:=f.read(4194304):
        h.update(part)
        time.sleep(.045)
    assert h.hexdigest()==d
assert all(before[a]==(a.stat().st_size,a.stat().st_mtime_ns) for a in before)
fresh()
(dst/'soc.vmx').write_bytes(cfg.encode('ascii'))
out=dict(start=started,end=stamp(),bytes=sum(d[0]for d in before.values()),files=len(seen),equal=True,interface="hostonly",nat=False,vmx=hashlib.sha256(cfg.encode('ascii')).hexdigest())
(src.parent/"private/ops016/33-browser-copy.json").write_text(json.dumps(out,indent=2),"utf8")
print(out)

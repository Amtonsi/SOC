from pathlib import Path
import datetime,hashlib,sys,re,shutil,time,os,json
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
started=now()
root=Path(r'D:\SOC\releases')
assert root.resolve()==root and not root.is_junction()
base=root/'0.1.5'/'offline'
dest=root/'staging-016'/'offline'
assert not dest.parent.exists() and not (root/'0.1.6').exists()
assert shutil.disk_usage(root).free>9*2**30
f=base/'SHA256SUMS'
pin="53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7"
assert hashlib.sha256(f.read_bytes()).hexdigest()==pin
refs={path:d for d,path in [r.split('  ',1)for r in f.read_text("ascii").splitlines()]}
assert len(refs)==182
refs[f.name]=pin
files={p.relative_to(base).as_posix()for p in base.rglob('*') if p.is_file()}
assert files==set(refs)
total=0
for name,digest in sorted(refs.items()):
    a=base/name;b=dest/name
    assert not a.is_symlink() and a.resolve()==a and a.is_relative_to(base) and b.is_relative_to(dest)
    b.parent.mkdir(parents=True,exist_ok=True)
    assert b.resolve()==b
    h=hashlib.sha256()
    with a.open("rb")as src,b.open("xb")as target:
        while chunk:=src.read(2<<20):
            h.update(chunk);target.write(chunk);total+=len(chunk)
            time.sleep(.125)
        target.flush();os.fsync(target.fileno())
    assert h.hexdigest()==digest and not b.samefile(a),name
    if a.stat().st_size>32*2**20:print(now(),total//1048576,"MiB",flush=True)
verified=0
for name,digest in sorted(refs.items()):
    h=hashlib.sha256()
    with (dest/name).open("rb") as src:
        while chunk:=src.read(4<<20):
            h.update(chunk)
            time.sleep(.06)
    assert h.hexdigest()==digest
    verified+=1
assert verified==183
result=dict(begin=started,at=now(),files=182,verified=True,independent=True,bytes=total,sha256sums=pin)
with (Path(__file__).parent/'private/ops016/release-offline.json').open("x")as out:json.dump(result,out,indent=2)
print(result)
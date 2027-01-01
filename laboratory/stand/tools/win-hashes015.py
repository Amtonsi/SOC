from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import importlib.metadata as md
import hashlib,sys,zipfile, json, urllib.request, re
from email.parser import BytesParser
root=Path(sys.argv[1])/'private'
source=root/'windows015'
names=['paramiko','bcrypt','cryptography','httpx','pynacl','cffi','pycparser','invoke','h11','anyio','httpcore','certifi','idna','typing-extensions','pypdf']
expected={n:md.version(n) for n in names}
def check(p):
    if not p.is_file() or p.resolve()!=p or p.suffix!='.whl': raise ValueError('Regular wheel only')
    with zipfile.ZipFile(p) as zf:
        metadata,=[f for f in zf.namelist() if f.endswith('.dist-info/METADATA')]
        hdr=BytesParser().parsebytes(zf.read(metadata),headersonly=True)
        name=str(hdr['Name']).lower().replace('_','-')
        ver=str(hdr['Version'])
        assert name in expected and ver==expected[name]
        assert zf.testzip() is None
    url=f'https://pypi.org/pypi/{name}/{ver}/json'
    with urllib.request.urlopen(url,timeout=30) as response:
        info=json.load(response)
    selected,=[row for row in info['urls'] if row['filename']==p.name]
    digest=hashlib.sha256(p.read_bytes()).hexdigest()
    if selected['digests']['sha256']!=digest or selected['yanked'] or selected['size']!=p.stat().st_size:
        raise ValueError('Bad wheel '+name)
    return dict(name=name,version=ver,filename=p.name,bytes=p.stat().st_size,sha256=digest,url=url,yanked=False)
with ThreadPoolExecutor(max_workers=4) as pool:
    rows=list(pool.map(check,sorted(source.iterdir())))
assert sorted(expected)==sorted(r['name'] for r in rows)
pins=''.join(f"{r['name']}=={r['version']} --hash=sha256:{r['sha256']}\n" for r in rows)
proof=dict(at=dt.datetime.now(dt.UTC).isoformat(),target="CPython 3.12 x64 on Windows",wheels=rows)
(root/'ops015/win-wheels.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n',encoding='utf8',newline='\n')
lock=Path('fieldkit/windows.lock')
if lock.exists():assert lock.read_text('ascii')==pins
else:lock.write_text(pins,encoding='ascii',newline='\n')
print('PyPI digests and metadata matched',len(rows),sum(r['bytes'] for r in rows),'lock',hashlib.sha256(lock.read_bytes()).hexdigest())

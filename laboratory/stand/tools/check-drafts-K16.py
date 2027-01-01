"""Investigate release candidates by metadata, hashes and locations only."""
from pathlib import Path
import os, sys, tarfile, hashlib, re, json
folder=Path(__file__).resolve().parent/'private/audit-public'
base=Path('D:/SOC/releases')
def sha(v):return hashlib.sha256(v).hexdigest()
def sources(q):
    with tarfile.open(q,mode="r:gz") as tar:
        data={}
        for t in tar:
            name=t.name.partition('/')[2]
            if t.isdir():continue
            assert t.isfile() and not t.issym() and not t.islnk() and t.size<16*1024*1024
            assert name and name not in data and '..' not in name and not name.startswith('/') and re.fullmatch('[a-zA-Z0-9._/-]+',name)
            data[name]=tar.extractfile(t).read()
    return data
def group(f,z):
    with (f/'SHA256SUMS').open('w',encoding='ascii',newline='\n')as out:
        for k,v in sorted(z.items()):out.write(sha(v)+'  '+k+'\n')
if __name__=="__main__":
    root=folder/'check-drafts-3'
    root.mkdir()
    meta={}
    for i in 'abcdefghij':
        v='0.1.6-'+i
        path=folder.parent/('candidate016'+i)/'SOC-0.1.6.tar.gz'
        digest=sha(path.read_bytes())
        assert path.with_suffix('.gz.sha256').read_text().split()[0]==digest
        data=sources(path)
        mismatches=[]
        for line in data['SHA256SUMS'].decode().splitlines():
            if not line:continue
            val,name=line.split('  ',1)
            if name not in data or sha(data[name])!=val:mismatches.append(name)
        assert not mismatches
        flagged=[]
        for k,b in sorted(data.items()):
            dest=root/v/k
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(b)
            if re.search(rb'(?i)(?:\blabuser\b|192\.168\.(?:179|152)\.|[CD]:[\\/]+Users[\\/]+|-----BEGIN .*?PRIVATE KEY-----|(?<![A-Z])ssh-rsa AAA|https?://\S+:[^@\s]+@)',b):flagged.append(k)
        print(v,len(data),digest[:12],"review",len(flagged),flagged[:14])
        meta[v]={"sha256":digest,"count":len(data),"flagged":flagged}
    (root/'metadata.json').write_text(json.dumps(meta,indent=2))
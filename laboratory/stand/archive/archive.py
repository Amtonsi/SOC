"""Local-only lossless Zstandard storage of powered-off, obsolete QA copies. Python 3.14."""
import hashlib, struct, mmap, re, os, subprocess, sys, json, shutil
from datetime import datetime,timezone
from pathlib import Path
from compression import zstd
root=Path("F:/SOC-QA-016")
home=root/"storage"
V=Path("C:/Program Files/VMware/VMware Workstation/vmrun.exe")
bundle=home/"laboratory.zst"
toc=home/"laboratory.idx"
paths=home/"files.jsonl"
allowed={"standard-n":33,"server-n":25,"endpoint-n":7,"registered-n":7,"standard-m":33,"standard-k":33,"server-k":25,"endpoint-k":7,"registered-k":7,"server-f":25,"server-e":25,"server-g":25,"migration":25,"standard":33,"endpoint-e":7,"endpoint-f":7,"endpoint-g":7,"registered-f":7,"registered-g":7,"endpoint-h":7,"server-h":25,"server-j":25,"registered-j":7,"endpoint-j":7,"server-i":25,"registered-i":7,"endpoint-i":7}
unit=8192
HEADER=struct.Struct("<32sH")
MAP=struct.Struct("<QH")
def now():
    return datetime.now(timezone.utc).isoformat()
def same(p):
    assert p.resolve()==p and not p.is_symlink() and not p.is_junction(),str(p)
    return p
def guard(n,vm=True):
    assert __debug__ and n in allowed
    for d in (root,home,root/n):
        assert same(d).is_dir()
    d=root/n
    for f in d.iterdir():
        assert same(f).is_file() and f.suffix.lower() not in (".lck",".vmss",".vmem")
    if vm:
        out=subprocess.run([str(V),"-T","ws","list"],capture_output=True,check=True)
        assert os.fsencode(str(d/"soc.vmx")).lower() not in out.stdout.lower()
    s=(d/"soc.vmx").read_text("utf8")
    assert 'displayName = "SOC QA '+n.split("-")[0]+' 0.1.6"' in s and 'sata0:0.fileName = "soc.vmdk"' in s
    assert 'ethernet0.connectionType = "hostonly"' in s and "parentFileNameHint" not in s
    descriptor=(d/"soc.vmdk").read_text("utf8")
    assert "parentFileNameHint" not in descriptor
    names=re.findall(r'^RW \d+ SPARSE "(soc-s\d{3}\.vmdk)"',descriptor,re.M)
    assert len(names)==allowed[n]==len(set(names))
    return [d/name for name in names]
def filehash(p):
    with same(p).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def fsync(f):
    f.flush();os.fsync(f.fileno())
def maps():
    return {(r["n"],r["file"]):r for r in (json.loads(s) for s in paths.read_text("utf8").splitlines())} if paths.exists() else {}
def save(r):
    with paths.open("a",encoding="utf8")as f:
        f.write(json.dumps(r)+"\n")
        fsync(f)
def recordfile(n,filename):
    assert n in allowed and re.fullmatch(r"soc-s\d{3}\.vmdk",filename)
    return same(home/(n+"-"+filename+".map"))
def readback(r,out=None):
    p=recordfile(r["n"],r["file"])
    assert filehash(p)==r["index"]
    h=hashlib.sha256()
    count=0
    with bundle.open("rb")as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)as data:
        for at,size in MAP.iter_unpack(p.read_bytes()):
            assert 0<size<=unit+64 and at+size<=len(data)
            b=zstd.decompress(data[at:at+size])
            assert 0<len(b)<=unit
            if out is not None: out.write(b)
            h.update(b); count+=len(b)
    assert count==r["size"] and h.hexdigest()==r["sha256"], r["file"]
def budget():
    return shutil.disk_usage(home).free/2**30
def chunks():
    index={}
    offset=0
    if toc.exists():
        with toc.open("rb")as f:
            while part:=f.read(HEADER.size*20000):
                for key,size in HEADER.iter_unpack(part):
                    index[key]=(offset<<16)+size
                    offset+=size
    assert (not bundle.exists() and not offset) or bundle.stat().st_size==offset
    return index
def pack(n,index):
    originals=guard(n)
    rows=maps()
    for p in originals:
        if (n,p.name) in rows:
            readback(rows[(n,p.name)])
            continue
        st=p.stat()
        assert same(p).is_file() and st.st_nlink==1 and st.st_size>0 and budget()>st.st_size/2**30+4
        proof=recordfile(n,p.name)
        h=hashlib.sha256()
        with p.open("rb")as data,proof.open("xb")as m,bundle.open("ab")as z,toc.open("ab")as t:
            while b:=data.read(unit):
                h.update(b)
                key=hashlib.sha256(b).digest()
                loc=index.get(key)
                if loc is None:
                    v=zstd.compress(b,level=3)
                    length=len(v)
                    index[key]=loc=(z.tell()<<16)+length
                    z.write(v);t.write(HEADER.pack(key,length))
                m.write(MAP.pack(loc>>16,loc&65535))
            fsync(z);fsync(t);fsync(m)
        assert p.stat().st_mtime_ns==st.st_mtime_ns
        r=dict(n=n,file=p.name,sha256=h.hexdigest(),size=st.st_size,mtime=st.st_mtime_ns,index=filehash(proof),at=now())
        readback(r)
        save(r)
        if st.st_size>500000000:print('Checked',n,p.name,round(budget(),2),'GiB free',flush=True)
    rows=maps()
    assert all((n,p.name) in rows for p in originals)
    print("Archived and verified",n,len(originals),round(bundle.stat().st_size/2**30,3),"GiB total,",round(budget(),3),"GiB free",flush=True)
def replace_with_archive(n):
    originals=guard(n)
    rows=maps()
    ready=[]
    for p in originals:
        r=rows[(n,p.name)]
        assert r["n"]==n and r["file"]==p.name
        readback(r)
        if p.exists():
            assert same(p).is_file() and p.stat().st_nlink==1 and p.stat().st_mtime_ns==r["mtime"] and filehash(p)==r["sha256"]
            ready.append((p,r,p.stat().st_ino))
    assert guard(n)==originals
    marker=root/n/"QA-COLD-STORAGE.txt"
    if not marker.exists():
        with marker.open("x",encoding="utf8")as f:
            f.write("QA 0.1.6. Verified lossless Zstandard archive for temporary lab copies, kept on F:. Do not start until restored.\n"
            "py -3.14 -B F:\\SOC-QA-016\\storage\\archive.py restore "+n+"\n")
            fsync(f)
    for p,r,inode in ready:
        assert p in guard(n,False) and same(p).parent==root/n and p.name==r["file"]
        st=p.stat()
        assert st.st_ino==inode and st.st_size==r["size"] and st.st_mtime_ns==r["mtime"] and st.st_nlink==1
        p.unlink()
    print("Cold copy",n,len(ready),"checked extents,",round(budget(),2),"GiB free",flush=True)
def restore(n):
    originals=guard(n)
    rows=maps()
    need=sum(rows[(n,p.name)]["size"] for p in originals if not p.exists())
    assert budget()>need/2**30+3
    for p in originals:
        r=rows[(n,p.name)]
        assert r["n"]==n and r["file"]==p.name
        if not p.exists():
            assert same(p).parent==root/n
            tmp=same(p.with_suffix(".tmp-restore"))
            with tmp.open("xb")as out:
                readback(r,out)
                fsync(out)
            assert filehash(tmp)==r["sha256"] and not p.exists()
            os.utime(tmp,ns=(r["mtime"],r["mtime"]))
            tmp.rename(p)
        assert filehash(p)==r["sha256"]
    print("Restored",n,len(originals),"verified files. The QA-COLD-STORAGE marker may be retained as history.")
def verify(n):
    rows=maps()
    for p in guard(n):
        r=rows[(n,p.name)]
        readback(r)
        if p.exists():assert filehash(p)==r["sha256"]
    print("Verified archive",n,flush=True)
if __name__=="__main__":
    assert __debug__ and sys.version_info>=(3,14)
    assert same(Path(__file__).resolve())==home/"archive.py"
    mode,*names=sys.argv[1:]
    assert names and all(n in allowed for n in names)
    for p in (home,root,bundle,toc,paths):same(p)
    assert not (home/"archive.lock").exists()
    with (home/"archive.lock").open("xb")as f:
        try:
            if mode=="pack":
                index=chunks()
                for n in names:pack(n,index)
            else:
                for n in names:{"cold":replace_with_archive,"restore":restore,"check":verify}[mode](n)
        finally:
            f.close()
            (home/"archive.lock").unlink()

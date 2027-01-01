"""Lossless storage for generated private powered-off SOC QA clones only."""
import hashlib, sys, json, shutil, os, subprocess, datetime
from pathlib import Path
from compression import zstd
root=Path('F:/SOC-QA-016')
home=Path(os.environ['LOCALAPPDATA'])/'SOC-QA-016-cold'
win=root/'windows'
assert __debug__ and Path(__file__).resolve()==home/'cold-lab.py'
vmrun=r'C:\Program Files\VMware\VMware Workstation\vmrun.exe'
def physical(x):
    assert x.resolve()==x and not x.is_junction() and not x.is_symlink()
    return x
def guard(alias):
    assert alias in ('xp-f','xp-h','w7clone-j')
    dest=win/alias
    for d in root,home,win,dest:assert physical(d).is_dir()
    for f in dest.iterdir():
        assert physical(f).is_file() and f.suffix.lower() not in ('.vmem','.lck','.vmss')
    cfg=(dest/'soc.vmx').read_text('utf8')
    assert 'displayName = "SOC 0.1.6 '+alias.split('-')[0]+'"' in cfg and 'ethernet0.connectionType = "hostonly"' in cfg
    assert '.fileName = "system.vmdk"' in cfg and not 'D:\\VM' in cfg
    live=subprocess.check_output([vmrun,'-T','ws','list'])
    assert os.fsencode(str(dest/'soc.vmx')).lower() not in live.lower()
    return physical(dest/'system.vmdk'),physical(home/(alias+'.vmdk.zst')),physical(home/(alias+'.json'))
def digest(p):
    with physical(p).open('rb') as r: return hashlib.file_digest(r,'sha256').hexdigest()
def stream(inf,out=None):
    h,n=hashlib.sha256(),0
    while b:=inf.read(2**22):
        h.update(b)
        n+=len(b)
        if out is not None:out.write(b)
    return h.hexdigest(),n
def work(mode,alias):
    src,z,info=guard(alias)
    if mode=='pack' and not info.exists():
        st=src.stat()
        assert st.st_nlink==1 and st.st_size>1<<30 and shutil.disk_usage(home).free>st.st_size+10*(1<<30)
        with src.open('rb') as f, zstd.open(z,'xb',level=3)as out:
            h,n=stream(f,out)
        assert n==st.st_size and st.st_mtime_ns==src.stat().st_mtime_ns
        with z.open('ab')as f:f.flush();os.fsync(f.fileno())
        with zstd.open(z,'rb')as r:assert stream(r)==(h,n)
        with info.open('x',encoding='utf8')as f:
            json.dump(dict(vm=alias,src=src.name,sha=h,n=n,zsha=digest(z),stamp=st.st_mtime_ns,created=datetime.datetime.now(datetime.timezone.utc).isoformat()),f)
            f.flush();os.fsync(f.fileno())
    m=json.loads(info.read_bytes())
    assert m['vm']==alias and m['src']==src.name and digest(z)==m['zsha']
    if mode=='restore' and not src.exists():
        assert shutil.disk_usage(win).free>m['n']+4*(1<<30)
        tmp=physical(src.with_suffix('.qa-restore'))
        with tmp.open('xb')as out,zstd.open(z,'rb')as f:
            assert stream(f,out)==(m['sha'],m['n'])
            out.flush();os.fsync(out.fileno())
        assert digest(tmp)==m['sha']
        os.utime(tmp,ns=(m['stamp'],m['stamp']))
        tmp.rename(src)
    elif mode=='check':
        with zstd.open(z,'rb')as r:assert stream(r)==(m['sha'],m['n'])
    if src.exists():
        st=src.stat()
        assert st.st_nlink==1 and st.st_mtime_ns==m['stamp'] and st.st_size==m['n'] and digest(src)==m['sha']
        if mode=='pack':
            # All operations scoped to the generated monolithic QA copy with its own checked archive.
            with zstd.open(z,'rb')as r:assert stream(r)==(m['sha'],m['n'])
            assert (src,z,info)==guard(alias) and src.parent==win/alias and src.name=='system.vmdk'
            assert src.stat().st_ino==st.st_ino and src.stat().st_mtime_ns==st.st_mtime_ns and src.stat().st_nlink==1
            marker=physical(src.parent/'QA-COLD-STORAGE.txt')
            if not marker.exists():
                with marker.open('x')as f:f.write('Verified archived SOC QA disk. Restore before use with py -3.14 -B "%LOCALAPPDATA%\\SOC-QA-016-cold\\cold-lab.py" restore '+alias+'\n')
            src.unlink()
    print(alias,mode,'verified',round(m['n']/2**30,2),round(z.stat().st_size/2**30,2),'free',round(shutil.disk_usage(win).free/2**30,2),flush=True)
if __name__=='__main__':
    mode,*names=sys.argv[1:]
    assert names and mode in ('pack','check','restore')
    for alias in names:work(mode,alias)

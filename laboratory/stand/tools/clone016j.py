import sys,os,pathlib,shutil,subprocess as sp,datetime,json
from pathlib import Path
lab=Path(__file__).parent
b=Path("F:/SOC-QA-016/windows")
assert b.exists() and b.resolve()==b and not b.is_symlink()

assert sys.argv[1:] in (['xp','w7clone'],['w10'])
import re
if sys.argv[1]=='xp':
    assert not any((b/n).exists() for n in ('xp','w7clone','w10','clones.json','clones-g.json'))
    evidence=[]
else:
    assert not (b/'w10').exists() and not (b/'clones-g.json').exists()
    evidence=json.loads((b/'clones.json').read_bytes())
    assert [r['alias']for r in evidence]==['xp','w7clone']
L=Path(r'C:\Program Files\VMware\VMware Workstation')
src=Path(r'D:\VM')
running=sp.check_output([L/'vmrun.exe','list'])
for name,dir in [('xp','Windows XP Professional test'),('w7clone','Windows 7'),('w10','Windows 10 x64 test')]:
    if name not in sys.argv[1:]:continue
    assert not str(src/dir).encode() in running
    assert not (b/name).exists() and not (b/'private'/name).exists() and (b/name).resolve()==b/name
    orig=src/dir/(dir+('-0' if name=='xp' else '')+'.vmdk')
    assert orig.is_file() and not list(orig.parent.glob('*.lck'))
    old=json.loads((b/'clones-g.json-i').read_bytes())
    previous=next(r['output_bytes']for r in old if r['alias']==name)
    assert previous>=1<<30
    assert orig.resolve()==orig and not orig.is_symlink()
    initial=[(f.name,f.stat().st_size,f.stat().st_mtime_ns) for f in sorted(orig.parent.glob('*.vmss'))]
    assert len(initial)<=1
    assert shutil.disk_usage(b).free>previous+14*(1<<30),round(shutil.disk_usage(b).free/2**30,2)
    before=[(f.name,f.stat().st_size,f.stat().st_mtime_ns) for f in sorted(orig.parent.glob('*.vmdk'))]
    (b/name).mkdir()
    path=b/name/'system.vmdk'
    p=sp.run([L/'vmware-vdiskmanager.exe','-r',orig,'-t','0',path],capture_output=True)
    if p.returncode:print((p.stdout+p.stderr)[-500:])
    p.check_returncode()
    assert path.is_file() and path.resolve()==path and abs(path.stat().st_size-previous)<2**22 and not list(orig.parent.glob('*.lck'))
    sp.run([sys.executable,b/'makeclone.py',name],check=True)
    assert before==[(f.name,f.stat().st_size,f.stat().st_mtime_ns) for f in sorted(orig.parent.glob('*.vmdk'))]
    assert initial==[(f.name,f.stat().st_size,f.stat().st_mtime_ns) for f in sorted(orig.parent.glob('*.vmss'))]
    cfg=(b/name/'soc.vmx').read_text()
    assert 'ethernet0.connectionType = "hostonly"' in cfg and 'system.vmdk' in cfg and 'ethernet1.present' not in cfg
    assert 'usb.generic.autoconnect = "FALSE"' in cfg and "D:\\VM" not in cfg
    evidence.append(dict(alias=name,completed=datetime.datetime.now(datetime.timezone.utc).isoformat(),source_size_mtime_unchanged=True,output_bytes=path.stat().st_size,hostonly=True,independent=True))
    print(evidence[-1],flush=True)
    (b/'clones.json').write_text(json.dumps(evidence,indent=2))
if len(evidence)==3:
    assert [r['alias']for r in evidence]==['xp','w7clone','w10']
    with (b/'clones-g.json').open('xb')as out:out.write((b/'clones.json').read_bytes())
print("Free",round(shutil.disk_usage(b).free/2**30,2),"GiB")

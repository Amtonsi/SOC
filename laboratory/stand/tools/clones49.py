import sys,os,pathlib,shutil,subprocess as sp,datetime,json
from pathlib import Path
lab=Path(__file__).parent
b=Path(os.environ['LOCALAPPDATA'])/'SOC-QA-015'
assert not b.exists()
b.mkdir()
sp.run(['icacls',str(b),'/inheritance:r','/grant:r',os.environ['USERDOMAIN']+'\\'+os.environ['USERNAME']+':(OI)(CI)F','*S-1-5-18:(OI)(CI)F'],check=True)
(b/'private').mkdir()
for name in ['makeclone','winlab','vix']:
    s=(Path(os.environ['LOCALAPPDATA'])/'SOC-QA'/f'{name}.py').read_text(encoding='utf8')
    (b/f'{name}.py').write_text(s.replace('SOC 011 {name}', 'SOC 0.1.5 {name}'),encoding='utf8')
L=Path(r'C:\Program Files\VMware\VMware Workstation')
src=Path(r'D:\VM')
running=sp.check_output([L/'vmrun.exe','list'])
evidence=[]
for name,dir in [('xp','Windows XP Professional test'),('w7clone','Windows 7'),('w10','Windows 10 x64 test')]:
    assert not str(src/dir).encode() in running
    orig=src/dir/(dir+('-0' if name=='xp' else '')+'.vmdk')
    assert orig.is_file() and not list(orig.parent.glob('*.lck'))
    assert shutil.disk_usage(b).free>80*(1<<30)
    before=[(f.name,f.stat().st_size,f.stat().st_mtime_ns) for f in sorted(orig.parent.glob('*.vmdk'))]
    (b/name).mkdir()
    path=b/name/'system.vmdk'
    p=sp.run([L/'vmware-vdiskmanager.exe','-r',orig,'-t','0',path],capture_output=True)
    if p.returncode:print((p.stdout+p.stderr)[-500:])
    p.check_returncode()
    assert path.is_file()
    sp.run([sys.executable,b/'makeclone.py',name],check=True)
    assert before==[(f.name,f.stat().st_size,f.stat().st_mtime_ns) for f in sorted(orig.parent.glob('*.vmdk'))]
    evidence.append(dict(alias=name,completed=datetime.datetime.now(datetime.timezone.utc).isoformat(),source_size_mtime_unchanged=True,output_bytes=path.stat().st_size,hostonly=True,independent=True))
    print(evidence[-1],flush=True)
    (b/'clones.json').write_text(json.dumps(evidence,indent=2))
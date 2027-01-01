import sys,os,pathlib,shutil,subprocess as sp,datetime,json
from pathlib import Path
lab=Path(__file__).parent
b=Path("F:/SOC-QA-016/windows")
assert b.exists() and b.resolve()==b and not b.is_symlink()
w=Path(os.environ['LOCALAPPDATA'])/'SOC-QA-015'
assert (w/'private/labdir.vbs').is_file()
if sys.argv[1:]==['--prepare']:
    assert not any(b.iterdir())
    (b/'private').mkdir()
    for name in ['makeclone','winlab','vix']:
        code=(w/f'{name}.py').read_text(encoding='utf-8-sig')
        code=code.replace('SOC 0.1.5 {name}', 'SOC 0.1.6 {name}')
        if name=='winlab':
            # Lab-specific VIX transfer of an individually generated kit. No shell deletion of guest files.
            code=code[:code.index("elif mode=='retire':")]+'''elif mode=='retire':
    cmd('if not exist "C:\\\\SIEM-Audit\\\\Baseline\\\\probe.txt" exit /b 41')
    commands.append("retire-test-key")
    cmd('if exist "C:\\\\SocQA\\\\client.keys" exit /b 42')
''' +code[code.index("elif mode=='details':"):]
            code=code.replace("if f.name!='lab.cmd':put(f.name)", "if f.name.isascii() and f.is_file() and not f.is_symlink():put(f.name)")
        if name=='vix':
            code=code.replace("            if line.startswith('put:'):",'''            if line=='retire-test-key':
                assert name in ('w7clone','xp','w10')
                wait(v.VixVM_DeleteFileInGuest(guest,b'C:\\\\SocQA\\\\client.keys',None,None))
            elif line.startswith('put:'):''')
        compile(code,name+'.py','exec')
        (b/f'{name}.py').write_text(code,encoding='utf8',newline='\n')
    shutil.copyfile(w/'private/labdir.vbs',b/'private/labdir.vbs')
    print('Folder and VIX helpers checked, no guest started')
    raise SystemExit()
assert sys.argv[1:]==['--clone']
assert not (b/'xp').exists() and (b/'xp-f').is_dir()
L=Path(r'C:\Program Files\VMware\VMware Workstation')
src=Path(r'D:\VM')
running=sp.check_output([L/'vmrun.exe','list'])
evidence=[item for item in json.loads((b/'clones.json').read_bytes()) if item['alias'] in ('w7clone','w10')]
assert len(evidence)==2
assert not (b/'clones-g.json').exists()
for name,dir in [('xp','Windows XP Professional test')]:
    assert not str(src/dir).encode() in running
    orig=src/dir/(dir+('-0' if name=='xp' else '')+'.vmdk')
    assert orig.is_file() and not list(orig.parent.glob('*.lck'))
    assert shutil.disk_usage(b).free>12*(1<<30)
    before=[(f.name,f.stat().st_size,f.stat().st_mtime_ns) for f in sorted(orig.parent.glob('*.vmdk'))]
    (b/name).mkdir()
    path=b/name/'system.vmdk'
    p=sp.run([L/'vmware-vdiskmanager.exe','-r',orig,'-t','0',path],capture_output=True)
    if p.returncode:print((p.stdout+p.stderr)[-500:])
    p.check_returncode()
    assert path.is_file() and not list(orig.parent.glob('*.lck'))
    sp.run([sys.executable,b/'makeclone.py',name],check=True)
    assert before==[(f.name,f.stat().st_size,f.stat().st_mtime_ns) for f in sorted(orig.parent.glob('*.vmdk'))]
    cfg=(b/name/'soc.vmx').read_text()
    assert 'ethernet0.connectionType = "hostonly"' in cfg and 'system.vmdk' in cfg and 'ethernet1.present' not in cfg
    assert 'usb.generic.autoconnect = "FALSE"' in cfg and "D:\\VM" not in cfg
    evidence.append(dict(alias=name,completed=datetime.datetime.now(datetime.timezone.utc).isoformat(),source_size_mtime_unchanged=True,output_bytes=path.stat().st_size,hostonly=True,independent=True))
    print(evidence[-1],flush=True)
    (b/'clones-g.json').write_text(json.dumps(evidence,indent=2))
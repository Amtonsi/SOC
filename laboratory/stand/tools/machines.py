import logging,re
from pathlib import Path
from dissect.target import Target
logging.disable(logging.CRITICAL)
root=Path('D:/VM')
for f in ['EVE-NG-LAB','Windows XP Professional test','Windows 10 x64 test','Windows 7','Windows 7 x64 test']:
    try:
        print(f,flush=True)
        text=next((root/f).glob('*.vmx')).read_text(encoding='cp1251',errors='replace')
        disks=[i for i in re.findall(r'^\S+?\.fileName = "([^"]+\.vmdk)"',text,re.M)]
        for n in disks:
            disk=root/f/n
            t=Target.open(disk)
            path=t.fs.path
            def entries(d):return [x.name for x in path(d).iterdir()] if path(d).is_dir() else []
            if f.startswith('EVE'):
                print('EVE',entries('/opt/unetlab/addons/qemu'),entries('/opt/unetlab/labs')[:15])
                for a in path('/opt/unetlab/labs').rglob('*.unl'):
                    print('topology',a.name,re.findall(r'(?:image|template|type)="([^"]+)"',a.read_text())[:32])
            else:
                print('disk',disk.name, [(str(v.name),v.size//(2**20)) for v in t.volumes])
                print('OS',t.version)
                print('tools',[(d,[x for x in entries(d) if re.search('wazuh|ossec|vmware|kaspersky|zabbix',x,re.I)]) for d in ('sysvol/Program Files (x86)','sysvol/Program Files')])
                print('SIEM',entries('sysvol/SIEM-Audit')[:10])
    except Exception as e:print('error',type(e).__name__,str(e)[:64])

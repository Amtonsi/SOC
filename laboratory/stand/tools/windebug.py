from windisk import t
from dissect.eventlog.evtx import Evtx
import re
p=t.fs.path
for k in t.registry.key('HKLM\\SYSTEM\\MountedDevices').values():
 if 'DosDevices' in k.name:print(k.name,str(k.value.decode('utf-16le','replace') if len(k.value)>16 else len(k.value))[:55])
for n in ('Windows PowerShell','Application','Microsoft-Windows-PowerShell%4Operational','Setup','System'):
 path=p('sysvol/Windows/System32/winevt/Logs/'+n+'.evtx')
 if path.exists():
    with path.open('rb') as f:
        ev=[(event.get('EventID'), ' '.join(str(v) for k,v in event.items() if k not in ('Keywords','Binary') and re.search('powershell|SOC lab|Validate.ps1|firstlogon|commandline|[A-Z]:.enroll',str(v),re.I))) for event in Evtx(f)]
        print(n,len(ev),[(k,v[:260]) for k,v in ev if v and not re.search('pass|token|secret|pwd',v,re.I)][-3:])
print([x.name for x in p('sysvol/Windows/Prefetch').iterdir() if re.search('power|cmd|msiexec|cscript',x.name,re.I)])

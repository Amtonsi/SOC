from pathlib import Path
import sys,logging,re
from dissect.target import Target
logging.disable(logging.WARNING)
lab=Path(__file__).parent
t=Target.open(lab/sys.argv[1]/'system.vmdk')
p=t.fs.path
def path(f):return p('sysvol/'+f)
def entries(d):return [x.name for x in path(d).iterdir()] if path(d).is_dir() else []
print(t.version)
print('tools',[(d,[x for x in entries(d) if re.search('wazuh|ossec|vmware|kaspersky|zabbix',x,re.I)]) for d in ('Program Files (x86)','Program Files')])
print('SIEM',entries('SIEM-Audit')[:10])
print('TEMP files',[x[:45] for x in entries('Windows/Temp') if 'vm' in x.lower()][:5])
print('socqa','socqa' in entries('Users'))
for f in ['VMTools.log','Windows/Panther/setuperr.log','Windows/Panther/UnattendGC/setuperr.log','Windows/Panther/UnattendGC/setupact.log','Windows/Panther/setupact.log']:
    if path(f).exists():
        b=path(f).read_bytes()
        print(f,len(b))
        s=b.decode('utf16' if b.startswith(b'\xff\xfe') else 'utf8','ignore')
        for row in [ln[:180] for ln in s.splitlines() if re.search('error |return value 3|failure|completed|firstlogon|setup64|oobe.*end',ln,re.I) and not re.search(r'pass|user.?name|productkey|secret|token|autologon',ln,re.I)][-3:]:
            print(row)

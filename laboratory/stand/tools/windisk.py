import sys,logging,re
from pathlib import Path
from dissect.target import Target
logging.disable(logging.WARNING)
t=Target.open(Path(__file__).parent/sys.argv[1]/'system.vmdk')
for f in ['soc-lab.txt','deployment.txt','Program Files (x86)/ossec-agent/ossec.log','Program Files/ossec-agent/ossec.log',*sys.argv[2:]]:
 p=t.fs.path('sysvol/'+f)
 if not p.exists(): continue
 b=p.read_bytes()
 print(f,len(b))
 s=b.decode('utf16' if b.startswith(b'\xff\xfe') else 'utf8','ignore')
 for row in [ln[:200] for ln in s.splitlines() if not re.search(r'pass|user.?name|productkey|secret|token|autologon|enroll|client.keys|pwd|commandline',ln,re.I)][-14:]:print(row)

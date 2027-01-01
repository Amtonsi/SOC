"""Exercise the XP code page path with an explicit Application test event."""
from pathlib import Path
import sys
root=Path("F:/SOC-QA-016/windows")
assert root.resolve()==root and sys.argv[1:]==["xp","cyrillic"] and __debug__
vmx=(root/"xp/soc.vmx").read_text(encoding='utf8',errors='replace')
assert 'displayName = "SOC 0.1.6 xp"' in vmx and 'ethernet0.connectionType = "hostonly"' in vmx
assert 'ethernet1.present = "TRUE"' not in vmx and 'system.vmdk' in vmx
sys.path.insert(0,str(root))
from vix import session
sys.argv=["vix.py","xp",
          r'cmd:findstr /l /c:"SOC 0.1.6 agent 4.13.1" "C:\SIEM-Audit\Baseline\collector-version.txt" >nul',
          r'cmd:eventcreate.exe /T INFORMATION /ID 170 /L APPLICATION /SO SOC-QA /D "SOC 016 проверка кириллицы"']
session("xp")

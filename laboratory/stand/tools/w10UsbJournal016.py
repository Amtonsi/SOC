"""Capture only time, action and source of local collector entries on the test VM."""
from pathlib import Path
import sys
root=Path("F:/SOC-QA-016/windows")
assert root.resolve()==root and sys.argv[1:]==["w10","readusb"] and __debug__
vmx=(root/"w10/soc.vmx").read_text(encoding='utf8',errors='replace')
assert 'displayName = "SOC 0.1.6 w10"' in vmx and 'ethernet0.connectionType = "hostonly"'in vmx
assert 'ethernet1.present = "TRUE"' not in vmx and 'system.vmdk' in vmx
sys.path.insert(0,str(root))
from vix import session
out=root/"private/w10/usb-summary.txt"
assert not out.exists()
sys.argv=["vix.py","w10",
          r'cmd:findstr /l /c:"SOC 0.1.6 agent 4.14.12" "C:\SIEM-Audit\Baseline\collector-version.txt" >nul',
          r'''cmd:powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop';Get-Content -Path 'C:\SIEM-Audit\USB\logs\usb-storage-*.jsonl' -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_.usb_storage | Select-Object observed_at,action,source | ConvertTo-Json -Compress } | Set-Content -Encoding ascii -LiteralPath 'C:\SocQA\usb-summary.txt'"''',
          r'get:C:\SocQA\usb-summary.txt|'+str(out),
          r'cmd:powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File C:\SIEM-Audit\USB\usb-storage.ps1 -Once']
session("w10")

"""Optional live rename round trip, only on the standalone disposable Windows 10 copy."""

import json
import sys
from pathlib import Path

from vix import base, session

vm, mode = sys.argv[1:]
assert __debug__ and vm == "w10" and mode in ("labname", "oldname", "checklab", "checkold")
assert base == Path("F:/SOC-QA-016/windows") and base.resolve() == base
root = base / vm
private = base / "private" / vm
config = root / "soc.vmx"
disk = root / "system.vmdk"
assert all(f.resolve() == f and not f.is_junction() for f in (root, private, config, disk))
assert disk.is_file() and disk.stat().st_nlink == 1
(clone,) = [q for q in json.loads((base / "clones-g.json").read_bytes()) if q["alias"] == vm]
assert clone["independent"] and clone["hostonly"] and clone["source_size_mtime_unchanged"]
assert (private / "identity.txt").is_file() and (private / "before.txt").is_file()
cfg = config.read_text(encoding="utf8")
for word in (
    'displayName = "SOC 0.1.6 w10"',
    'ethernet0.connectionType = "hostonly"',
    'nvme0:0.fileName = "system.vmdk"',
):
    assert word in cfg
assert 'ethernet1.present = "TRUE"' not in cfg and cfg.count('.vmdk"') == 1
head = r"""
$ErrorActionPreference='Stop'
$c=Get-CimInstance -ClassName Win32_ComputerSystem
if($c.PartOfDomain -or $c.Model -notlike '*VMware*'){throw 'Only a workgroup VMware test copy is allowed'}
if((Get-CimInstance -ClassName Win32_OperatingSystem).Caption -notlike '*Windows 10*'){throw 'Edition'}
$gate=Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True'
if(@($gate).Count -ne 1 -or $gate.DefaultIPGateway -or !($gate.IPAddress -match '^10\.77\.40\.[0-9]+$')){throw 'Network'}
if((Get-Service -Name WazuhSvc).Status -ne 'Running'){throw 'Agent'}
$dir=Get-Item -LiteralPath 'C:\SocQA'
if($dir.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Directory'}
$root='HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName'
$active=(Get-ItemProperty -LiteralPath ($root+'\ActiveComputerName')).ComputerName.ToUpperInvariant()
$pending=(Get-ItemProperty -LiteralPath ($root+'\ComputerName')).ComputerName.ToUpperInvariant()
if($active -ne $env:COMPUTERNAME -or $active -ne $pending -or $active -ne $c.Name){throw 'Pending restart'}
$file='C:\SocQA\qa-original.txt'
$labname='SOC-QA-NB-10'
"""
if mode == "labname":
    body = r"""
if(Test-Path -LiteralPath $file){throw 'History exists'}
if($active -eq $labname -or $active -notmatch '^[A-Z0-9_-]{1,15}$'){throw 'Initial name'}
[IO.File]::WriteAllText($file,$active)
if([IO.File]::ReadAllText($file) -cne $active){throw 'Backup'}
$next=$labname
"""
else:
    body = r"""
if((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'File'}
$original=[IO.File]::ReadAllText($file)
if($original -eq $labname -or $original -notmatch '^[A-Z0-9_-]{1,15}$'){throw 'Original'}
"""
    if mode == "oldname":
        body += r"""
if($active -ne $labname){throw 'Unexpected current name'}
$next=$original
"""
commands = []
if mode in ("labname", "oldname"):
    tail = r"""
$result=Rename-Computer -NewName $next -Confirm:$false -PassThru
if(!$result.HasSucceeded){throw 'Rename failed'}
if((Get-ItemProperty -LiteralPath ($root+'\ComputerName')).ComputerName -ne $next){throw 'Not staged'}
"""
else:
    name = "qa-" + mode + ".txt"
    expect = "$labname" if mode == "checklab" else "$original"
    dest = "C:\\SocQA\\" + name
    tail = f"""if($active -ne {expect}){{throw 'Restart verification'}}
[IO.File]::WriteAllText('{dest}',$active)
"""
    commands.append("get:" + dest + "|" + str(private / name))
command = ";".join(line.strip() for line in (head + "\n" + body + "\n" + tail).splitlines() if line.strip())
assert '"' not in command and len(command) < 7000
sys.argv = [
    "vix.py",
    vm,
    'cmd:powershell.exe -NoProfile -NonInteractive -Command "' + command + '"',
    *commands,
]
session(vm)

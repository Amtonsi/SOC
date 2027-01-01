from vix import base,session
from pathlib import Path
import sys
vm=sys.argv[1]
mode=sys.argv[2]
assert vm in ('xp','w7c','w10','w7clone','w11')
kit=base/'private'/((vm if vm in ('xp','w10') else 'w7e')+'kit')
dest='C:\\SocQA'
out=base/'private'/vm
out.mkdir(exist_ok=True)
commands=[]
def put(file):commands.append('put:'+str(kit/file)+'|'+dest+'\\'+file)
def cmd(line):commands.append('cmd:'+line)
def get(src,dst):commands.append('get:'+src+'|'+str(out/dst))
def report(line,name):
    cmd('('+line+' & ver) >"'+dest+'\\'+name+'" 2>&1')
    get(dest+'\\'+name,name)
if mode=='probe':
    cmd('if not exist '+dest+' mkdir '+dest)
    report('ver & ipconfig & sc query schedule','version.txt')
elif mode=='secure':
    if vm=='xp':
        commands.append('put:'+str(base/'private/labdir.vbs')+'|'+dest+'\\labdir.vbs')
        cmd(r'cscript.exe //NoLogo C:\SocQA\labdir.vbs >C:\SocQA\acl.txt 2>&1')
    else:
        cmd(r'icacls.exe C:\SocQA /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"')
        cmd(r'icacls.exe C:\SocQA >C:\SocQA\acl.txt 2>&1')
    get(dest+'\\acl.txt','acl.txt')
elif mode=='fixclock' and vm in ('xp','w7clone'):
    from datetime import datetime,timedelta,timezone
    d=datetime.now(timezone.utc)+timedelta(minutes=180)
    cmd('date '+d.strftime('%d.%m.%Y')+' <nul')
    commands.append('xpclock')
    report('date /t & time /t & wmic.exe os get CurrentTimeZone,LocalDateTime /value','clock-ready.txt')
elif mode=='detail':
    report(r'reg.exe query HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName /v ComputerName & echo SOC_ACTIVE_NAME=%COMPUTERNAME%','identity.txt')
    report(r'wmic.exe os get Version,ServicePackMajorVersion,CurrentTimeZone,LocalDateTime /value & sc query WazuhSvc & type C:\SIEM-Audit\Baseline\collector-version.txt & schtasks.exe /Query /TN SocUsb & schtasks.exe /Query /TN WazuhPasswordAudit','detail.txt')
elif mode=='xpongoing' and vm=='xp':
    cmd(r'C:\SIEM-Audit\Password\SOC-ReadPolicy.exe >C:\SocQA\native.txt')
    get(dest+'\\native.txt','native.txt')
elif mode=='agepolicy' and vm=='xp':
    commands.append('xpclock')
    put('age-policy.vbs')
    report(r'cscript.exe //NoLogo C:\SocQA\age-policy.vbs & net accounts','agepolicy.txt')
elif mode=='readpolicy' and vm=='xp':
    put('SOC-ReadPolicy.exe')
    report(r'C:\SocQA\SOC-ReadPolicy.exe & net accounts','native.txt')
elif mode=='xpreview' and vm=='xp':
    put('policy-check.vbs')
    cmd(r'if not exist "C:\SIEM-Audit\Password\SOC-ReadPolicy.exe" copy /y "C:\SocQA\SOC-ReadPolicy.exe" "C:\SIEM-Audit\Password\SOC-ReadPolicy.exe"')
    report(r'cscript.exe //NoLogo C:\SocQA\policy-check.vbs /selftest & cscript.exe //NoLogo C:\SocQA\policy-check.vbs & sc query WazuhSvc','policy-run.txt')
elif mode=='xpusb' and vm=='xp':
    put('usb-storage.vbs')
    cmd(r'cscript.exe //NoLogo "C:\SocQA\usb-storage.vbs" /once')
    cmd(r'if not exist "C:\SIEM-Audit\USB\usb-storage.vbs" exit /b 40')
    cmd(r'copy /y "C:\SocQA\usb-storage.vbs" "C:\SIEM-Audit\USB\usb-storage.vbs"')
    cmd(r'copy /y "C:\SocQA\policy-check.vbs" "C:\SIEM-Audit\Password\collect-password-audit-xp.vbs"')
    report(r'schtasks.exe /query /fo list | find /i "usb" & sc query WazuhSvc','usbcheck.txt')
elif mode=='syncstate' and vm=='xp':
    report(r'cd /d "C:\Program Files\ossec-agent" & dir /a /-c shared\ar.* & dir /a /-c shared\merged.mg & dir /a /-c shared\agent.conf & attrib shared\ar.* & findstr /i "remote_conf" internal_options.conf local_internal_options.conf & sc query WazuhSvc','sync.txt')
elif mode=='prear' and vm=='xp':
    cmd(r'if not exist "C:\SIEM-Audit\Baseline\probe.txt" exit /b 84')
    cmd(r'findstr /l /c:"SOC 0.1.6 agent 4.13.1" "C:\SIEM-Audit\Baseline\collector-version.txt" >nul')
    cmd(r'if not exist "C:\Program Files\ossec-agent\shared\ar.conf" type nul >"C:\Program Files\ossec-agent\shared\ar.conf"')
    report(r'dir /a /-c "C:\Program Files\ossec-agent\shared\ar.conf" & sc query WazuhSvc','prear.txt')
elif mode=='localstate' and vm=='xp':
    report(r'cd /d "C:\Program Files\ossec-agent" & dir /-c local_internal_options.conf & findstr /b /i "agent.remote_conf" local_internal_options.conf & findstr /i "active-response disabled" ossec.conf & sc query WazuhSvc','local-state.txt')
    get(r'C:\Program Files\ossec-agent\local_internal_options.conf','local-internal-original.conf')
elif mode=='xpoptions' and vm=='xp':
    cmd(r'findstr /l /c:"SOC 0.1.6 agent 4.13.1" "C:\SIEM-Audit\Baseline\collector-version.txt" >nul')
    cmd(r'if not exist "C:\SIEM-Audit\Baseline\probe.txt" exit /b 84')
    cmd(r'if exist "C:\SocQA\xp_original.conf" exit /b 85')
    cmd(r'copy /b "C:\Program Files\ossec-agent\local_internal_options.conf" "C:\SocQA\xp_original.conf" >nul')
    cmd(r'echo.>>"C:\Program Files\ossec-agent\local_internal_options.conf"')
    cmd(r'>>"C:\Program Files\ossec-agent\local_internal_options.conf" echo agent.remote_conf=0')
    cmd(r'findstr /x /l /c:"agent.remote_conf=0" "C:\Program Files\ossec-agent\local_internal_options.conf" >nul')
    cmd(r'net stop WazuhSvc')
    cmd(r'net start WazuhSvc')
    report(r'sc query WazuhSvc & findstr /x /l /c:"agent.remote_conf=0" "C:\Program Files\ossec-agent\local_internal_options.conf"','xp-remote.txt')
elif mode=='restoreoptions' and vm=='xp':
    cmd(r'findstr /l /c:"SOC 0.1.6 agent 4.13.1" "C:\SIEM-Audit\Baseline\collector-version.txt" >nul')
    cmd(r'if not exist "C:\SocQA\xp_original.conf" exit /b 85')
    cmd(r'copy /y /b "C:\SocQA\xp_original.conf" "C:\Program Files\ossec-agent\local_internal_options.conf" >nul')
    cmd(r'net stop WazuhSvc')
    cmd(r'net start WazuhSvc')
    get(r'C:\Program Files\ossec-agent\local_internal_options.conf','local-internal-restored.conf')
elif mode=='xpbase' and vm=='xp':
    report(r'cd /d "C:\Program Files\ossec-agent" & dir /a /-c shared & sc query WazuhSvc','xpgroup.txt')
    get(r'C:\Program Files\ossec-agent\shared\merged.mg','native-group.mg')
elif mode in ('xpstock','xpstockverify') and vm=='xp':
    cmd(r'findstr /l /c:"SOC 0.1.6 agent 4.13.1" "C:\SIEM-Audit\Baseline\collector-version.txt" >nul')
    cmd(r'if not exist "C:\SIEM-Audit\Baseline\probe.txt" exit /b 84')
    folder=base/'private'/'stockcheck'
    share=r'C:\Program Files\ossec-agent\shared'
    members=sorted(folder.glob("group-*"))
    assert len(members)==24
    if mode=='xpstock':
        cmd(r'if exist C:\SocQA\stock-before exit /b 70')
        cmd(r'if exist "C:\Program Files\ossec-agent\shared\agent.conf" exit /b 71')
        cmd(r'mkdir C:\SocQA\stock-before')
        cmd(r'copy /y "C:\Program Files\ossec-agent\shared\*" "C:\SocQA\stock-before\" >nul')
        for p in members+[folder/'copy-stock.cmd']:
            assert p.is_file() and not p.is_symlink() and p.parent==folder
            commands.append('put:'+str(p)+'|'+dest+'\\'+p.name)
        cmd(r'net stop WazuhSvc')
        cmd(r'call C:\SocQA\copy-stock.cmd')
        cmd(r'net start WazuhSvc')
    check=out/'installed-default'
    check.mkdir(exist_ok=True)
    for file in members:
        name=file.name.removeprefix("group-")
        get(share+'\\'+name,'installed-default/'+name)
    report(r'sc query WazuhSvc','xp-stock.txt')
elif mode=='xpide' and vm=='xp':
    commands.append('xpclock')
    report(r'wmic path Win32_IDEController get name,deviceid & reg query HKLM\SYSTEM\CurrentControlSet\Services\intelide /v Start & reg query HKLM\SYSTEM\CurrentControlSet\Services\atapi /v Start & reg query HKLM\SYSTEM\CurrentControlSet\Services\pciide /v Start & reg query "HKLM\SYSTEM\CurrentControlSet\Control\CriticalDeviceDatabase\pci#ven_8086&dev_7010" & reg query "HKLM\SYSTEM\CurrentControlSet\Control\CriticalDeviceDatabase\pci#ven_8086&dev_7111" & dir /b C:\Windows\system32\drivers\*ide*','ide.txt')
elif mode=='retire':
    cmd('if not exist "C:\\SIEM-Audit\\Baseline\\probe.txt" exit /b 41')
    commands.append("retire-test-key")
    cmd('if exist "C:\\SocQA\\client.keys" exit /b 42')
elif mode=='details':
    report(r'sc qc WazuhSvc & echo %PROCESSOR_ARCHITECTURE% & echo %PROCESSOR_ARCHITEW6432% & dir /b C:\SIEM-Audit\Password\logs & dir /b C:\SIEM-Audit\USB\logs & wmic os get LocalDateTime,OSArchitecture /value','details.txt')
elif mode=='restart' and vm=='xp':
    cmd('net stop WazuhSvc')
    commands.append('xpclock')
    cmd('net start WazuhSvc')
elif mode=='net' and vm=='w7clone':
    report('wmic nicconfig where IPEnabled=True get Index,IPAddress,DHCPEnabled,InterfaceIndex,MACAddress,SettingID /value & wmic.exe os get CurrentTimeZone,LocalDateTime /value','interfaces.txt')
elif mode=='labdhcp' and vm=='w7clone':
    cmd('netsh interface ipv4 set address name=11 source=dhcp')
    cmd('netsh interface ipv4 set dnsservers name=11 source=dhcp')
    commands.append('xpclock')
    report('ipconfig /renew & ipconfig & wmic.exe os get CurrentTimeZone,LocalDateTime /value','netafter.txt')
elif mode=='enroll':
    for f in sorted(kit.iterdir()):
        if f.name.isascii() and f.is_file() and not f.is_symlink():put(f.name)
    cmd(dest+'\\enroll.cmd >'+dest+'\\install.txt 2>&1')
elif mode=='diagnose':
    get(dest+'\\install.txt','install.txt')
    report(r'sc query WazuhSvc & dir /b C:\SIEM-Audit & dir /b C:\SIEM-Audit\Password\logs & dir /b C:\SIEM-Audit\USB\logs & dir /b C:\SocQA','service.txt')
elif mode=='verify':
    report('sc query WazuhSvc & dir /b C:\\SIEM-Audit\\Password\\logs & dir /b C:\\SIEM-Audit\\USB\\logs','service.txt')
    get(dest+'\\install.txt','install.txt')
    folder='C:\\Program Files\\ossec-agent' if vm=='xp' else 'C:\\Program Files (x86)\\ossec-agent'
    get(folder+'\\ossec.log','ossec.log')
elif mode=='config':
    get(dest+'\\install.txt','install.txt')
elif mode=='log':
    folder='C:\\Program Files\\ossec-agent' if vm=='xp' else 'C:\\Program Files (x86)\\ossec-agent'
    get(folder+'\\ossec.log','ossec.log')
elif mode=='check':
    report('sc query WazuhSvc & dir /b C:\\SIEM-Audit\\Password\\logs & dir /b C:\\SIEM-Audit\\USB\\logs','service.txt')
elif mode=='xpclock' and vm=='xp':
    commands.append('xpclock')
    report('time /t & date /t & wmic.exe os get CurrentTimeZone,LocalDateTime /value','clock-after.txt')
    cmd(r'cscript.exe //NoLogo C:\SIEM-Audit\Password\collect-password-audit-xp.vbs /threshold:60')
    cmd(r'cscript.exe //NoLogo C:\SIEM-Audit\USB\usb-storage.vbs /once')
elif mode=='clock':
    report('time /t & date /t & wmic.exe os get CurrentTimeZone,LocalDateTime /value','clock.txt')
elif mode=='sample':
    if vm=='xp':
        cmd(r'cscript.exe //NoLogo C:\SIEM-Audit\Password\collect-password-audit-xp.vbs /threshold:60')
        cmd(r'cscript.exe //NoLogo C:\SIEM-Audit\USB\usb-storage.vbs /once')
    else:
        cmd(r'schtasks.exe /Run /TN WazuhPasswordAudit')
        if vm=='w10':
            cmd(r'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File C:\SIEM-Audit\USB\usb-storage.ps1 -Once')
        else:
            cmd(r'cscript.exe //NoLogo C:\SIEM-Audit\USB\usb-storage.vbs /once')
    cmd(r'echo SOC-LAB-APPROVED-%TIME%>>C:\SIEM-Audit\Baseline\probe.txt')
    cmd(r'eventcreate.exe /T INFORMATION /ID 170 /L APPLICATION /SO SOC-QA /D "SOC authorised delivery check"')
elif mode=='audit':
    if vm=='xp':cmd(r'cscript.exe //NoLogo C:\SIEM-Audit\Password\collect-password-audit-xp.vbs')
    else:cmd(r'schtasks.exe /Run /TN WazuhPasswordAudit')
    cmd('schtasks.exe /Run /TN SocUsb')
elif mode=='fim':
    cmd(r'echo SOC-LAB-APPROVED-%TIME%>>C:\SIEM-Audit\Baseline\probe.txt')
elif mode=='kit':
    put('enroll.cmd')
    cmd(dest+'\\enroll.cmd >'+dest+'\\install.txt 2>&1')
elif mode=='start':
    cmd("net start WazuhSvc")
else:raise ValueError(mode)
sys.argv=['vix.py',vm,*commands]
session(vm)

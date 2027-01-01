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
elif mode=='xpide' and vm=='xp':
    commands.append('xpclock')
    report(r'wmic path Win32_IDEController get name,deviceid & reg query HKLM\SYSTEM\CurrentControlSet\Services\intelide /v Start & reg query HKLM\SYSTEM\CurrentControlSet\Services\atapi /v Start & reg query HKLM\SYSTEM\CurrentControlSet\Services\pciide /v Start & reg query "HKLM\SYSTEM\CurrentControlSet\Control\CriticalDeviceDatabase\pci#ven_8086&dev_7010" & reg query "HKLM\SYSTEM\CurrentControlSet\Control\CriticalDeviceDatabase\pci#ven_8086&dev_7111" & dir /b C:\Windows\system32\drivers\*ide*','ide.txt')
elif mode=='retire':
    assert vm in ('xp','w10','w7clone')
    baseagent='C:\\Program Files\\ossec-agent' if vm=='xp' else 'C:\\Program Files (x86)\\ossec-agent'
    cmd('if not exist "'+baseagent+'\\client.keys" exit /b 40')
    cmd('if not exist C:\\SIEM-Audit\\Baseline\\probe.txt exit /b 41')
    # This temporary package was staged by the lab on a newly cloned, isolated endpoint.
    for src in (baseagent+'\\authd.pass',dest+'\\enrollment.sec'):
        cmd('if exist "'+src+'" del /q "'+src+'"')
        cmd('if exist "'+src+'" exit /b 42')
    report(r'sc query WazuhSvc & dir /b C:\SIEM-Audit\Password\logs & dir /b C:\SIEM-Audit\USB\logs','service.txt')
    get(baseagent+'\\ossec.log','ossec.log')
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
        if f.name!='lab.cmd':put(f.name)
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

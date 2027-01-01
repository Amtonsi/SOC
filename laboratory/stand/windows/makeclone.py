import sys,pycdlib,io,subprocess as sp,secrets
from pathlib import Path
from xml.etree.ElementTree import fromstring
B=Path(__file__).parent
L=Path(r'C:\Program Files\VMware\VMware Workstation')
P=B/'private'
def create(name):
    assert name in ('xp','w10','w7d','w7clone')
    vm=B/name
    vm.mkdir(exist_ok=True)
    f=vm/'soc.vmx'
    if f.exists():raise ValueError('exists')
    if name=='w7d':
        assert not (vm/'system.vmdk').exists()
        sp.run([L/'vmware-vdiskmanager.exe','-c','-s','40GB','-a','lsilogic','-t','0',vm/'system.vmdk'],check=True)
    assert (vm/'system.vmdk').exists()
    osid,ram,fw,disk={'w7clone':('windows7',2048,'bios','scsi0:0'),'xp':('winxppro',768,'bios','ide0:0'),'w10':('windows9-64',2048,'efi','nvme0:0'),'w7d':('windows7-64',1664,'bios','sata0:0')}[name]
    t=f'''.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "22"
displayName = "SOC 0.1.6 {name}"
guestOS = "{osid}"
numvcpus = "2"
cpuid.coresPerSocket = "2"
memsize = "{ram}"
firmware = "{fw}"
nvram = "soc.nvram"
pciBridge0.present = "TRUE"
'''
    for n in range(4,8):
        t+=f'pciBridge{n}.present = "TRUE"\npciBridge{n}.virtualDev = "pcieRootPort"\npciBridge{n}.functions = "8"\n'
    t+='''hpet0.present = "TRUE"
vmci0.present = "TRUE"
ethernet0.present = "TRUE"
ethernet0.connectionType = "hostonly"
ethernet0.addressType = "generated"
tools.syncTime = "TRUE"
uuid.action = "create"
msg.autoAnswer = "TRUE"
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
isolation.tools.hgfs.disable = "TRUE"
floppy0.present = "FALSE"
usb.present = "TRUE"
usb.generic.autoconnect = "FALSE"
mks.enable3d = "FALSE"
sound.present = "FALSE"
'''
    if name!='xp':t+='ethernet0.virtualDev = "e1000e"\nsata0.present = "TRUE"\n'
    if name=='w7clone':
        t=t.replace("e1000e","e1000")+'scsi0.present = "TRUE"\nscsi0.virtualDev = "lsisas1068"\n'
    if name=='w10':t+='nvme0.present = "TRUE"\n'
    t+=f'{disk}.present = "TRUE"\n{disk}.fileName = "system.vmdk"\n'
    if name=='w7d':
        disk_setup()
        for n,file in enumerate([Path(r'F:\USB-PILOT-WIN7\Win7_Pro_SP1_Russian_x64.iso'),P/'w7danswer.iso',Path(r'C:\Program Files (x86)\VMware\VMware Workstation\windows.iso')],1):
            assert file.exists()
            t+=f'sata0:{n}.present = "TRUE"\nsata0:{n}.deviceType = "cdrom-image"\nsata0:{n}.fileName = "{file}"\n'
        t+='bios.bootOrder = "hdd,cdrom"\n'
    f.write_text(t,encoding='utf8')
    print(f)
def disk_setup():
    pw=secrets.token_hex(16)+'!8Qa'
    (P/'os-w7d').write_text(pw)
    def comp(n,content):
        return f'<component name="Microsoft-Windows-{n}" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">{content}</component>'
    locale='<InputLocale>0409:00000409</InputLocale><SystemLocale>ru-RU</SystemLocale><UILanguage>ru-RU</UILanguage><UserLocale>ru-RU</UserLocale>'
    xml='<?xml version="1.0" encoding="utf-8"?><unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"><settings pass="windowsPE">'
    xml+=comp('International-Core-WinPE','<SetupUILanguage><UILanguage>ru-RU</UILanguage></SetupUILanguage>'+locale)
    xml+=comp('Setup','''<DiskConfiguration><Disk wcm:action="add"><DiskID>0</DiskID><WillWipeDisk>false</WillWipeDisk><CreatePartitions><CreatePartition wcm:action="add"><Order>1</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition></CreatePartitions>
<ModifyPartitions><ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Active>true</Active><Format>NTFS</Format><Label>QA</Label><Letter>C</Letter></ModifyPartition></ModifyPartitions></Disk><WillShowUI>OnError</WillShowUI></DiskConfiguration>
<ImageInstall><OSImage><InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>3</Value></MetaData></InstallFrom><InstallTo><DiskID>0</DiskID><PartitionID>1</PartitionID></InstallTo><WillShowUI>OnError</WillShowUI></OSImage></ImageInstall><UserData><AcceptEula>true</AcceptEula><FullName>QA</FullName><Organization>LAB</Organization><ProductKey><WillShowUI>OnError</WillShowUI></ProductKey></UserData>''')
    xml+='</settings><settings pass="specialize">'+comp('Shell-Setup','<ComputerName>SOC-W7</ComputerName><TimeZone>North Asia East Standard Time</TimeZone>')+comp('Security-SPP-UX','<SkipAutoActivation>true</SkipAutoActivation>')
    xml+='</settings><settings pass="oobeSystem">'+comp('International-Core',locale)+comp('Shell-Setup',f'''<OOBE><HideEULAPage>true</HideEULAPage><SkipMachineOOBE>true</SkipMachineOOBE><SkipUserOOBE>true</SkipUserOOBE><NetworkLocation>Other</NetworkLocation><ProtectYourPC>3</ProtectYourPC></OOBE>
<UserAccounts><LocalAccounts><LocalAccount wcm:action="add"><Name>socqa</Name><Group>Administrators</Group><Password><Value>{pw}</Value><PlainText>true</PlainText></Password></LocalAccount></LocalAccounts></UserAccounts>
<AutoLogon><Enabled>true</Enabled><LogonCount>1</LogonCount><Username>socqa</Username><Password><Value>{pw}</Value><PlainText>true</PlainText></Password></AutoLogon>
<FirstLogonCommands><SynchronousCommand wcm:action="add"><Order>1</Order><CommandLine>powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File E:\\Validate.ps1</CommandLine><Description>SOC laboratory acceptance</Description></SynchronousCommand></FirstLogonCommands>''')+'</settings></unattend>'
    fromstring(xml)
    b=xml.encode()
    iso=pycdlib.PyCdlib()
    iso.new(interchange_level=3,joliet=3,vol_ident='AUTOQA')
    iso.add_fp(io.BytesIO(b),len(b),iso_path='/AUTOUNATTEND.XML;1',joliet_path='/Autounattend.xml')
    work=P/'w7dkit'
    for i,p in enumerate(sorted(work.iterdir())):
        iso.add_file(str(p),iso_path='/SOURCE'+str(i)+'.DAT;1',joliet_path='/'+p.name)
    iso.write(str(P/'w7danswer.iso'))
    iso.close()
for name in sys.argv[1:]:create(name)

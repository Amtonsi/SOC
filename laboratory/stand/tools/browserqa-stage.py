import sys,os,hashlib,pathlib,subprocess,io,shutil,os
from pathlib import Path
lab=Path(__file__).parent
sys.path.insert(0,str(lab/'qtools'))
import paramiko,pycdlib
from dissect.hypervisor.disk.qcow2 import QCow2
img=next(lab.glob('*.qcow2'))
box=lab/'browserqa'
box.mkdir(exist_ok=True)
os.chdir(box)
vdm=r'C:\Program Files\VMware\VMware Workstation\vmware-vdiskmanager.exe'
if not Path('soc.vmdk').exists():
    with img.open('rb') as fd:
        assert hashlib.file_digest(fd,'sha256').hexdigest() in img.with_suffix('.qcow2.SHA256SUM').read_text()
        fd.seek(0)
        q=QCow2(fd)
        with q.open() as src, open('raw-flat.vmdk','wb') as dst:
            shutil.copyfileobj(src,dst,4<<20)
            assert dst.tell()==q.size
    Path('raw.vmdk').write_text(f'''# Disk DescriptorFile
version=1
CID=ead832ab
parentCID=ffffffff
createType="monolithicFlat"

RW {q.size//512} FLAT "raw-flat.vmdk" 0

# The Disk Data Base
#DDB
ddb.adapterType = "lsilogic"
ddb.geometry.cylinders = "{q.size//512//255//63}"
ddb.geometry.heads = "255"
ddb.geometry.sectors = "63"
ddb.virtualHWVersion = "14"
''')
    for args in [['-r','raw.vmdk','-t','1','soc.vmdk'],['-x','27GB','soc.vmdk']]:
        x=subprocess.run([vdm,*args],capture_output=True)
        print(x.stdout[-260:],x.stderr[-260:])
        x.check_returncode()
    for tmp in ('raw.vmdk','raw-flat.vmdk'): (box/tmp).unlink()
priv=lab/'private'/'browserqa'
if not priv.exists():
    priv.mkdir()
    subprocess.run(['icacls',str(priv),'/inheritance:r','/grant:r',os.environ['USERDOMAIN']+'\\'+os.environ['USERNAME']+':(OI)(CI)F','*S-1-5-18:(OI)(CI)F'],check=True)
kp=priv/'qa_rsa'
if not kp.exists():
    key=paramiko.RSAKey.generate(3072)
    key.write_private_key_file(str(kp))
else:key=paramiko.RSAKey.from_private_key_file(str(kp))
files={
'meta-data': 'instance-id: soc-browserqa-01\nlocal-hostname: soc-browserqa\n',
'user-data':f'''#cloud-config
ssh_pwauth: false
disable_root: true
users:
  - name: qa
    groups: [wheel]
    lock_passwd: true
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - ssh-rsa {key.get_base64()} qa
growpart:
  mode: auto
  devices: ['/']
resize_rootfs: true
runcmd:
  - [ sh, -c, "cat /etc/ssh/ssh_host_ed25519_key.pub >/dev/ttyS0" ]
  - [ sh, -c, "ip -br a >/dev/ttyS0" ]
  - [ sh, -c, "df -h / >/dev/ttyS0" ]
''',
'network-config':'''version: 2
ethernets:
  nat:
    match:
      macaddress: "00:50:56:30:42:31"
    dhcp4: true
    dhcp6: false
  isolated:
    match:
      macaddress: "00:50:56:30:42:32"
    addresses: [10.77.40.33/24]
    dhcp4: false
    dhcp6: false
'''}
iso=pycdlib.PyCdlib()
iso.new(vol_ident='cidata',interchange_level=3,joliet=3,rock_ridge='1.09')
for n,s in files.items():
    b=s.encode()
    iso.add_fp(io.BytesIO(b),len(b),iso_path='/'+n.replace('-','_').upper()+';1',rr_name=n,joliet_path='/'+n)
iso.write('seed.iso')
iso.close()
Path('soc.vmx').write_text(r'''.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "Amtonsi SOC Browser QA"
guestOS = "centos9-64"
numvcpus = "2"
cpuid.coresPerSocket = "2"
memsize = "2560"
firmware = "efi"
nvram = "soc.nvram"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
pciBridge6.present = "TRUE"
pciBridge6.virtualDev = "pcieRootPort"
pciBridge6.functions = "8"
pciBridge7.present = "TRUE"
pciBridge7.virtualDev = "pcieRootPort"
pciBridge7.functions = "8"
hpet0.present = "TRUE"
vmci0.present = "TRUE"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.fileName = "soc.vmdk"
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "seed.iso"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.virtualDev = "vmxnet3"
ethernet0.addressType = "static"
ethernet0.address = "00:50:56:30:42:31"
ethernet1.present = "TRUE"
ethernet1.connectionType = "hostonly"
ethernet1.virtualDev = "vmxnet3"
ethernet1.addressType = "static"
ethernet1.address = "00:50:56:30:42:32"
serial0.present = "TRUE"
serial0.fileType = "file"
serial0.fileName = "serial.txt"
serial0.yieldOnMsrRead = "TRUE"
serial0.tryNoRxLoss = "FALSE"
tools.syncTime = "TRUE"
uuid.action = "create"
msg.autoAnswer = "TRUE"
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
''',encoding='utf8')

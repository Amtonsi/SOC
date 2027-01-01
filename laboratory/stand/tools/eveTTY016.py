from pathlib import Path
import paramiko,getpass,sys,io,os,base64
host='10.77.50.133'
pub=Path(__file__).parent/'private'/'eve_host'
client=paramiko.SSHClient()
assert pub.is_file() and pub.resolve() == pub
client.load_host_keys(str(pub))
assert client.get_host_keys().lookup(host)
assert sys.stdin.isatty()
print('EVE-NG login >',flush=True)
pw=getpass.getpass('')
try:
    client.connect(host,username='root',password=pw,look_for_keys=False,allow_agent=False,timeout=10)
    del pw
    client.get_transport().set_keepalive(20)
    def cmd(s):
        stdin,stdout,stderr=client.exec_command(s,timeout=100)
        stdin.channel.shutdown_write()
        print(stdout.read().decode('utf8','replace')[:4800])
        e=stderr.read().decode('utf8','replace')
        if e:print(e[:400])
        print('DONE',stdout.channel.recv_exit_status(),flush=True)
    cmd("""hostname; ip -br a | head -20; test -e /dev/kvm && echo kvm-ready
python3 - <<'PY'
from xml.etree import ElementTree as e
root=e.parse('/opt/unetlab/labs/Cisco-ASA-Wazuh-Lab.unl')
for n in root.iter('node'):
 print({k:n.get(k) for k in ('id','name','template','image','console','ram')},[(i.get('name'),i.get('network_id')) for i in n.iter('interface')])
for n in root.iter('network'):print(n.get('id'),n.get('type'),n.get('name'))
PY
ls -1 /opt/unetlab/addons/qemu/asav-9.13.1; ps -C qemu-system-x86_64 -C vpcs -o pid,comm; ss -lntH|awk '{print $4}'|grep -E ':32[0-9]{3}$'""")
    while True:
        try:line=input('EVE QA > ')
        except EOFError:break
        if line=='exit':break
        if line:cmd(base64.b64decode(line).decode())
finally:
    client.close()

from guest import connect
import shlex,getpass,sys
cmd="""import socket,json,sys,time
s=socket.socket(socket.AF_UNIX)
s.settimeout(7)
s.connect('/root/usb-qa/io/qmp')
f=s.makefile('rwb')
assert 'QMP' in json.loads(f.readline())
def call(cmd,args={}):
 f.write((json.dumps({'execute':cmd,'arguments':args})+'\\n').encode())
 f.flush()
 while True:
  data=json.loads(f.readline())
  if 'event' not in data:break
 assert 'error' not in data
call('qmp_capabilities')
seq=sys.stdin.read().strip()
assert seq.isdigit()
for k in [*seq,'ret']:
 call('send-key',{'keys':[{'type':'qcode','data':k}],'hold-time':90})
 time.sleep(.2)
"""
with connect() as c:
    raw=getpass.getpass('Guest > ')
    assert raw.isdigit()
    i,o,e=c.exec_command('sudo -n /usr/bin/python3 -c '+shlex.quote(cmd))
    i.write(raw+'\n')
    i.flush()
    i.channel.shutdown_write()
    del raw
    sys.exit(o.channel.recv_exit_status())

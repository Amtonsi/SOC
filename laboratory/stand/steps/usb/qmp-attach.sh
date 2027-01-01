#!/usr/bin/env bash
set -euo pipefail
set -eu
date -u
cd /root/usb-qa
python3 - <<'PY'
import json,socket,datetime,time
s=socket.socket(socket.AF_UNIX)
s.settimeout(7)
s.connect('io/qmp')
f=s.makefile('rwb')
print('QEMU',json.loads(f.readline())['QMP']['version']['qemu'])
def call(c,args={}):
 print('QMP',datetime.datetime.now(datetime.timezone.utc).isoformat(),c, args)
 if c=='hold':time.sleep(args['seconds']);return
 f.write((json.dumps(dict(execute=c,arguments=args))+'\n').encode())
 f.flush()
 while True:
    d=json.loads(f.readline())
    if 'event' in d:continue
    assert 'return' in d,d
    print(str(d['return'])[:450])
    break
call('qmp_capabilities')
for spec in json.loads(r'''[["blockdev-add",{"node-name":"usb481","driver":"raw","file":{"driver":"file","filename":"/io/removable.img","read-only":true},"read-only":true}],["device_add",{"driver":"usb-storage","id":"SOCQA481b","bus":"usb.0","drive":"usb481","serial":"SOCQA481","removable":true}],["hold",{"seconds":1}],["human-monitor-command",{"command-line":"info usb"}]]'''):call(*spec)
PY
date -u

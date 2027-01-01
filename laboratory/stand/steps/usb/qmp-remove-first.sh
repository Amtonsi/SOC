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
for spec in json.loads(r'''[["human-monitor-command",{"command-line":"info usb"}],["device_del",{"id":"SOCQA481p"}],["hold",{"seconds":2}],["human-monitor-command",{"command-line":"info usb"}],["human-monitor-command",{"command-line":"info block"}]]'''):call(*spec)
PY
date -u

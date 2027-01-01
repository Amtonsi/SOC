from qahelpers16 import *
import time
deadline=time.monotonic()+155
while time.monotonic()<deadline:
 try:
  c=browser()
  if execute(c,'hostname').strip()!=b'soc-browserqa':
   c.close()
   raise SystemExit("Unexpected VM hostname")
  break
 except (TimeoutError,OSError):
  time.sleep(3)
 except Exception as exc:
  if type(exc).__name__ in ('BadHostKeyException','AuthenticationException'):raise
  time.sleep(3)
else:raise SystemExit('Browser VM unavailable')
with c:
 raw=execute(c,'set -eu;hostname; ip -br -4 a;date -u;getenforce;test -z "$(ip -4 route show default;ip -6 route show default)"')
 print(raw.decode())
 assert b'10.77.40.33/24' in raw and b'Enforcing' in raw
 def diff():
  stamps=[]
  for i in range(3):
   a=time.time();b=float(execute(c,'date +%s.%N'));z=time.time()
   stamps.append((z-a,b-(z+a)/2))
  return min(stamps)[1]
 before=diff()
 # Leave a margin below the 450 ms acceptance bound for SSH jitter.
 if abs(before)>=0.35:
  execute(c,'set -eu;test "$(hostname)" = soc-browserqa;date -u -s @%.5f >/dev/null;hwclock --systohc --utc'%(time.time()+0.015),root=True)
 after=diff()
 assert abs(after)<.45
 limit(c,'soc-browserqa')
 print('Clock',round(before,3),round(after,3))
 print(execute(c,'test -x client/bin/python;client/bin/python -V;free -m|head -2').decode())
 data=dict(at=now(),version='0.1.6',machine='soc-browserqa',before_s=before,after_s=after,isolated=True)
 rec=evidence/'33-clock-test-n.json'
 if not rec.exists():report(rec,data)

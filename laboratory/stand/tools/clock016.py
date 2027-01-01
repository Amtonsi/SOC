"""Correct RTC only on the freshly instantiated isolated SOC QA guests."""
from qahelpers16 import *
import time
n=sys.argv[1]
assert n in ("58","59","52","53","60")
label=sys.argv[2]
assert re.fullmatch(r"[a-z0-9-]+",label)
output=evidence/(n+"-clock-"+label+".json")
assert not output.exists()
with qa(n)as c:
    host="soc"+n
    execute(c,'test "$(hostname)" = '+host+' && test -z "$(ip -4 route show default;ip -6 route show default)" && test "$(getenforce)" = Enforcing')
    def drift():
        results=[]
        for _ in range(3):
            start=time.time()
            value=float(execute(c,"date +%s.%N").strip())
            stop=time.time()
            results.append((stop-start,value-(start+stop)/2))
        dt,shift=min(results)
        return round(shift,5)
    before=drift()
    corrected=False
    if abs(before)>0.2:
        if abs(before)>30:
            execute(c,"test ! -e /etc/soc/installed.json && test ! -e /etc/soc/certs/edge-ca.pem")
        execute(c,"date -u -s @%.5f >/dev/null; hwclock --systohc --utc" % (time.time()+0.01),root=True,debug=True)
        corrected=True
    after=drift()
    report(output,dict(version="0.1.5" if n in ("58","59") and label=="start" else "0.1.6",host=host,at=now(),before_s=before,after_s=after,updated=corrected))
    print(host,"guest vs client seconds",before,after)
    assert abs(after)<0.25

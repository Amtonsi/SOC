import sys
sys.path.insert(0,str(__import__("pathlib").Path(__file__).parent/"private/soc59/bench"))
from soc59portal import client,login
import hashlib, json
from datetime import datetime,timezone
from pathlib import Path
from fieldkit.endurance import count_export
from fieldkit.metrics import build
path=Path(__file__).parent/"private/soc59/duration-standard2h"
def write_one(name,data):
 p=path/name
 if p.exists():
    assert json.loads(p.read_bytes())==data or name=="repeat-exports.json"
    if name=="repeat-exports.json": raise FileExistsError("Report exists")
 else:
    with p.open("x",encoding="ascii",newline="\n") as f:json.dump(data,f,indent=2)
def now():return datetime.now(timezone.utc).isoformat(timespec='seconds')
def checked(response):
 response.raise_for_status()
 return response
def scan():
 m=build(path)
 print(m["status"],m["http_ms"],m["index_ack_ms"],m["counts"]["accepted"],flush=True)
 write_one("metrics.json",m)
 s=[json.loads(line) for line in (path/"minutes.jsonl").read_text("utf8").splitlines()]
 assert len(s)==120
 n=0
 digests=set()
 rows=[]
 start=now()
 with client() as c:
  login(c)
  try:
   for i,t in enumerate(s,1):
    name=t["subject"]
    q=dict(asset="qa-out",section="reports",source="json",q=name,synthetic=True,hours=24)
    total=checked(c.get("/api/dashboard",params=q)).json()["counts"]["events"]
    blob=checked(c.get("/api/export/event/csv",params=q)).content
    h=hashlib.sha256(blob).hexdigest()
    nCSV=count_export(blob,name)
    match=h==t["export_sha256"]
    assert total==nCSV==t["exported"]==1200 and h not in digests
    n+=total
    digests.add(h)
    rows.append(dict(minute=t["minute"],events=total,exported=nCSV,sha256=h,identical=match))
    if i%20==0:print("Verified",i,n,"files equal",sum(x["identical"] for x in rows),flush=True)
  finally:
   checked(c.post("/api/logout"))
  assert c.get("/api/me").status_code==401
 assert n==144000
 eq=sum(x["identical"] for x in rows)
 out=dict(status=("PASS" if eq==len(s) else "FAIL"),start=start,end=now(),synthetic=True,release=m["release"],events=n,identical=eq,after_logout=401,series=rows)
 write_one("repeat-exports.json",out)
 print(out['status'],n,eq)
if __name__=="__main__":scan()

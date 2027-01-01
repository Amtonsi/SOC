from tools.windows import xp_files
from pathlib import Path
import sys,hashlib,json,datetime
folder=Path(sys.argv[1])/'private/soc52/acceptance/enrollment'
root=Path('F:/SOC-QA-016/windows/private/xp')
src=folder/'default.mg'
files=xp_files(src.read_bytes())
assert len(files)==24
actual=root/'installed-default'
checks={}
for n,b in files.items():
    observed=(actual/n).read_bytes()
    assert observed==b,n
    checks[n]=hashlib.sha256(observed).hexdigest()
print("Verified",len(checks),"files including manager bundle,",sum(map(len,files.values())),"bytes")
print("Service state", "4  RUNNING" in (root/"xp-stock.txt").read_bytes().replace(b'\x00',b'').decode("cp866",errors="replace"))
with (folder/"xp-check-group.json").open("x",encoding="utf8")as out:
    json.dump(dict(at=datetime.datetime.now(datetime.timezone.utc).isoformat(),sha256=hashlib.sha256(src.read_bytes()).hexdigest(),group=checks),out,indent=2)

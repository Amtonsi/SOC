from pathlib import Path
import sys,datetime,json
import hashlib
lab=Path(__file__).parent
qa=lab/'private/soc59'
sys.path.insert(0,str(qa/'bench'))
sys.path.insert(1,str(Path.cwd()))
from fieldkit import standard as std
from soc59portal import connect,p,url
def h(path):return hashlib.sha256(path.read_bytes()).hexdigest()
folder=qa/'duration-standard2h'
assert p.resolve()==qa.resolve()
assert h(folder/'result-final.json')=='34a8c63ef1f3ef60939379cee6eee8060f9093603174e1cebaa2951d949059dd'
assert h(folder/'minutes.jsonl')=='aeb1f7fc15b0bfa2cb93262ebab0783d933993d5e8d1e708ff671daec3810d84'
assert h(folder/'index-final.json')=='e364299b8f5308b50ad1f14127498450ae43d056cd5217b1bc919a85ffd80728'
with connect()as c:
    c.get_transport().set_keepalive(20)
    try:std.verify(c,"soc59",url,folder,"after-reboot")
    except RuntimeError as err:assert str(err)=="End-to-end check failed"
    else:raise ValueError('Expected stored generator failure')
def doc(n):return json.loads((folder/n).read_bytes())
assert doc("result-after-reboot.json")==doc("result-final.json")
a,b=(doc("index-"+k+".json")for k in ("final","after-reboot"))
assert a['status']==b['status']=='PASS' and not a['outside_scope'] and not b['outside_scope']
assert a['series']==b['series'] and a['total']==b['total']
print("Prior run remains FAIL. All 120 ID sets confirmed after reboot,",b['total']['received'],"records")

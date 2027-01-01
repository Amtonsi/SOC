import sys,os,json,datetime
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from fieldkit import standard as std
from soc50portal import connect,p,credentials,url

if __name__=="__main__":
    name=sys.argv[1]
    assert name in ('standard2h','std-repeat','standard-hour','longer','stress-b','qualify')
    mins=int(sys.argv[2])
    assert mins in (1,60,120,180,240,360)
    disk=Path(os.environ['LOCALAPPDATA'])/'SOC-QA-015/standard'
    assert (disk/'soc.vmx').is_file()
    assert url=='https://10.77.40.50'
    out=p/("duration-"+name)
    assert not out.exists()
    with connect() as c:
        c.get_transport().set_keepalive(20)
        print("Start controlled QA",std.utc(),mins,flush=True)
        std.run(c,"soc50",url,p/"testca.pem",credentials,out,mins,disk)
        # A bounded wait for the final batch's refresh. Measurement ends before this.
        std.time.sleep(6)
        std.verify(c,"soc50",url,out)

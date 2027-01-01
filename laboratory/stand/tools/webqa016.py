from qahelpers16 import *
from soc52portal import credentials, url, p
assert url=="https://10.77.40.52"
cmd=sys.argv[1]
assert cmd in ("console_qa","device_browser","native_qa")
params=sys.argv[2:]
assert (cmd=="native_qa" and not params) or (cmd=="console_qa" and len(params)==1 and re.fullmatch(r'qa-fixture-[a-f0-9]{10}',params[0])) or (cmd=="device_browser" and params in (["--switch","10.77.40.54"],["--switch","10.77.40.54","--new-linux-private-dir","/home/qa/soc016-private"]))
marker=now().split('T')[1].replace(':','').split('.')[0]
tag=cmd+"-"+marker
out=here/"ui"/tag
out.mkdir(parents=True,exist_ok=False)
start=now()
with browser() as c:
    limit(c,"soc-browserqa")
    with c.open_sftp() as s:
        s.chdir("/home/qa")
        if "--new-linux-private-dir" in params:s.mkdir("soc016-private",0o700)
        if "tests" not in s.listdir():s.mkdir("tests",0o700)
        s.chdir("tests")
        if "soc016" not in s.listdir():s.mkdir("soc016",0o700)
        s.chdir("soc016")
        s.mkdir(tag,0o700)
        s.chdir(tag)
        s.mkdir("out",0o700)
        fingerprints={}
        for f in ["browser.py",cmd+".py"]:
            script=repo/"tests"/f
            s.put(str(script),f)
            fingerprints[f]=sha(script.read_bytes())
            assert sha(s.open(f).read())==fingerprints[f]
        s.put(str(p/"testca.pem"),"testca.pem")
        run="""import json,os,sys,runpy
url,credentials=json.loads(sys.stdin.readline())
os.environ.update(SOC_TEST_URL=url,SOC_TEST_CA="testca.pem",SOC_TEST_OUTPUT="out")
import browser
browser.input=lambda *args: credentials['login']
browser.getpass=lambda *args: credentials['password']
sys.argv=sys.argv[1:]
runpy.run_path(sys.argv[0],run_name="__main__")"""
        remote="cd tests/soc016/"+tag+" && umask 077 && ../../../client/bin/python -s -u -B -c "+shlex.quote(run)+" "+shlex.join([cmd+".py",*params])
        ch=c.get_transport().open_session()
        ch.settimeout(410)
        ch.set_combine_stderr(True)
        ch.exec_command(remote)
        ch.sendall((json.dumps([url,credentials])+"\n").encode())
        ch.shutdown_write()
        with ch.makefile('rb')as readings:
            for msg in readings:
                line=msg.decode("utf8","replace").rstrip()
                for v in credentials.values():line=line.replace(v,"***")
                if safe(line) and len(line)<250: print(line,flush=True)
        rc=ch.recv_exit_status()
        results={}
        for f in s.listdir_attr("out"):
            n=f.filename
            if n.endswith((".png",".json",".pdf")) and Path(n).name==n and stat.S_ISREG(f.st_mode):
                s.get("out/"+n,str(out/n))
                results[n]=sha((out/n).read_bytes())
        record=dict(start=start,end=now(),server=url,runner="10.77.40.33",input=fingerprints,output=results,status="PASS" if rc==0 else "FAIL")
        report(out/"execution.json",record)
        print("UI",record["status"],tag,len(results),flush=True)
        if rc: sys.exit(rc)
        if "--new-linux-private-dir" in params:
            meta=inspect_kit(browsekit(c))
            assert meta["asset"]==plain((out/"devices-browser.json").read_bytes())["arm"]
            report(out/"rpm-issue.json",meta)
            print("ZIP verified",meta["asset"],meta["files"],meta["size"])

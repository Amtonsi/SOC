"""Copy current test and app source into an ephemeral SELinux staging tree on pinned qa host."""
import io,tarfile,posixpath,sys,re,uuid,shlex
from pathlib import Path
import soc52guest as guest
import base64,json
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
here=Path(__file__).parent
out=here/'private'/'ui16namen'
out.mkdir(exist_ok=True)

def preview(c,cmd):
    ch=c.get_transport().open_session()
    ch.settimeout(45)
    ch.set_combine_stderr(True)
    ch.exec_command("sudo -n bash -o pipefail -c "+shlex.quote(cmd))
    f=ch.makefile('rb')
    def waitfor(marker):
        while True:
            raw=f.readline()
            if not raw: raise RuntimeError("unexpected tunnel end")
            line=raw.decode("utf-8",'replace').strip()
            if marker in line:return line.split(marker,1)[1]
            print(line[:180],flush=True)
    def handle(route):
        req=route.request
        u=urlsplit(req.url)
        if u.netloc!="192.0.2.10":return route.abort()
        doc=dict(url=u.path+("?"+u.query if u.query else ""),method=req.method,
                 data=base64.b64encode(req.post_data_buffer or b"").decode(),csrf=req.headers.get("x-csrf-token",""))
        ch.sendall((json.dumps(doc)+"\n").encode())
        r=json.loads(waitfor("HTTP-JSON:"))
        if r["status"]>=400:print(req.method,u.path,r["status"],flush=True)
        r["body"]=base64.b64decode(r["body"])
        route.fulfill(**r)
    try:
        waitfor("READY-PREVIEW")
        with sync_playwright() as pw:
            b=pw.chromium.launch(channel="chrome",headless=True)
            try:
                ctx=b.new_context(color_scheme='light',viewport={"width":1366,"height":850},accept_downloads=True,locale="ru-RU")
                # Every origin is intercepted. No external request leaves this preview.
                ctx.route("**/*",handle)
                t=ctx.new_page()
                t.set_default_timeout(10000)
                errors=[]
                t.on("pageerror",lambda err:errors.append(err.message[:120]))
                t.on("console",lambda msg:print(msg.type,msg.text[:120]) if msg.type=='error' else None)
                t.goto("https://192.0.2.10/#section=assets")
                import types,sys
                bs=types.ModuleType("browser")
                bs.url="https://192.0.2.10"
                bs.p=out
                bs.page_for=lambda *args:t
                bs.authed=lambda t: t.wait_for_selector('#shell:visible')
                bs.goto=lambda t,k: (t.locator('.navlink[data-value="'+k+'"]').first.click(),bs.ready(t))
                bs.ready=lambda t:t.wait_for_selector("#content:not([aria-busy]) > *:not(.skeleton)")
                bs.launch,bs.sync_playwright=None,sync_playwright
                sys.modules['browser']=bs
                sys.path.insert(0,str(Path.cwd()))
                from tests.device_browser import inspect_pending
                try:
                    def observe():
                        assert t.evaluate("()=>fetch('/qa/observe').then(r=>r.status)")==200
                    inspect_pending(t,observe,out)
                    assert not errors
                    print("Verified delayed first name in open card, title, list and label",flush=True)
                except Exception:
                    t.screenshot(path=out/"error.png")
                    raise
            finally:
                b.close()
    finally:
        if not ch.closed:
            ch.sendall(b'null\n')
            ch.shutdown_write()
        for line in f:print(line.decode('utf8','replace')[:180].rstrip())
    return ch.recv_exit_status()


def main():
    sys.argv[1:]=["tests.webpreview"]
    if any(not re.fullmatch(r"tests\.\w+(\.\w+)*",k) for k in sys.argv[1:]):
        raise ValueError("test names")
    root=Path.cwd()
    assert (root/'soc/schema.sql').is_file()
    file=io.BytesIO()
    with tarfile.open(fileobj=file,mode="w:gz",compresslevel=1) as tar:
        for top in "adapters soc tests tools ops agents config dashboards decoders rules manifests VERSION compose.yaml Dockerfile requirements.lock".split():
            p=root/top
            for f in sorted(p.rglob('*')) if p.is_dir() else [p]:
                if f.is_symlink() or not f.is_file() or '__pycache__' in f.parts or f.suffix in ('.pyc','.pyo'):
                    continue
                info=tar.gettarinfo(str(f),f.relative_to(root).as_posix())
                assert info.isreg()
                info.uid=info.gid=0
                info.mode=0o755 if f.suffix==".sh" else 0o644
                with f.open('rb') as source:
                    tar.addfile(info,source)
        source=("\"\"\"Interactive preview against a disposable database over SSH stdin. Never listens on a network.\"\"\"\nfrom tests.portal import Portal\nfrom tests.test_onboarding import IOS, ASA, Automatic\nfrom soc.receiver import deliver,prepare,route\nfrom soc.settings import site\nfrom soc import wazuh\nimport json,io,sys,base64,httpx,secrets\nfrom unittest.mock import patch\n\nclass Preview(Portal):\n    def test_ui(self):\n        c=site()\n        SYS=Automatic.syslog_message(self)\n        c[\"onboarding\"][\"profiles\"]=[dict(network=\"192.0.2.0/24\",site=\"main\",zone=\"OT\",segment=\"Промышленная сеть\",synthetic=True)]\n        c[\"syslog_routes\"]=[dict(asset=\"qa-fw\",network=\"192.0.2.1/32\",transport=\"udp\",source=\"cisco\")]\n        from soc import packages\n        packages.bundled=lambda platform:True\n        for addr,body in [(\"192.0.2.44\",SYS),(\"192.0.2.44\",IOS),(\"192.0.2.45\",ASA)]:\n            item=prepare(body.encode(),route(addr,\"udp\"),addr,\"udp\")\n            deliver([(1,item)])\n        from soc.db import connect\n        from soc.devices import enrolled_agent\n        from soc.netbios import assign\n        from soc.settings import utc\n        c['onboarding']['profiles'].append(dict(network=\"192.0.2.128/25\",site=\"main\",zone=\"IT\",segment=\"Рабочие станции\"))\n        with connect() as db:\n            aid=enrolled_agent(db,dict(id=\"701\",name=\"Post-07\",os=dict(name=\"Microsoft Windows 10\",platform=\"windows\"),status=\"active\",ip=\"192.0.2.187\"))\n            assert aid==\"arm-701\"\n        def fake(login,secret):\n            def reply(req):\n                body=json.loads(req.content)\n                name=body[\"name\"]\n                line=\"6600 \"+name+\" \"+body[\"ip\"]+\" \"+secrets.token_hex(32)\n                return httpx.Response(200,json=dict(error=0,data=dict(id=\"6600\",key=base64.b64encode(line.encode()).decode())))\n            return httpx.Client(transport=httpx.MockTransport(reply),base_url=\"https://example.test\")\n        with patch.object(wazuh,'api',fake):\n            print(\"READY-PREVIEW\",flush=True)\n            for line in sys.stdin:\n                q=json.loads(line)\n                if q is None:break\n                if q['url']=='/qa/observe':\n                    with connect() as db:\n                        assert assign(db,aid,\"701\",\"ARM-KIP-07\",utc().isoformat())\n                    q['url']='/api/me'\n                kwargs={}\n                if q.get('data'):\n                    kwargs[\"content\"]=base64.b64decode(q[\"data\"])\n                    kwargs[\"headers\"]={\"Content-Type\":\"application/json\",\"X-CSRF-Token\":q[\"csrf\"]}\n                r=self.c.request(q[\"method\"],q[\"url\"],**kwargs)\n                headers={k:v for k,v in r.headers.items() if k in (\"content-type\",\"content-security-policy\",\"content-disposition\",\"cache-control\") or k.startswith(\"x-soc-\")}\n                print(\"HTTP-JSON:\"+json.dumps(dict(status=r.status_code,headers=headers,body=base64.b64encode(r.content).decode())),flush=True)\n").encode('utf8')
        info=tarfile.TarInfo("tests/webpreview.py")
        info.size=len(source)
        tar.addfile(info,io.BytesIO(source))
    file.seek(0)
    uid=uuid.uuid4().hex
    with guest.connect() as c:
        with c.open_sftp() as s:
            place=posixpath.join(s.normalize('.'),'check-'+uid+'.tgz')
            s.putfo(file,place)
            try:
                return preview(c,"""set -euo pipefail
test $(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) -gt 1450000
test "$(hostname -s)" = soc52
box=$(mktemp -d /var/tmp/devcheck.XXXXXXXXXX)
trap 'cd /; if [[ "$box" = /var/tmp/devcheck.?????????? && -d "$box" && ! -L "$box" ]];then rm -rf -- "$box";fi' EXIT
cd "$box"
tar xzf """+shlex.quote(place)+"""
export SOC_TEST_IMAGE=soc/platform:0.1.6-767e436822380bf4
sed -i 's/docker run --pull=never --rm --network/docker run -i --pull=never --rm --network/' tests/check.sh
bash tests/check.sh """+shlex.join(sys.argv[1:]))
            finally:
                s.remove(place)
if __name__=="__main__":
    sys.exit(main())

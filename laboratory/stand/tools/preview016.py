"""Copy current test and app source into an ephemeral SELinux staging tree on pinned qa host."""
import io,tarfile,posixpath,sys,re,uuid,shlex
from pathlib import Path
import soc49guest as guest
import base64,json
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
here=Path(__file__).parent
out=here/'private'/'ui16'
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
        if u.netloc!="soc.example.test":return route.abort()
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
                t.goto("https://soc.example.test/#section=assets")
                act=lambda action,root="":t.locator(f'{root} [data-action="{action}"]').first
                def shot(label):
                    t.screenshot(path=out/(label+".png"),animations="disabled")
                    print(label,t.evaluate("()=>[document.body.scrollWidth,innerWidth,document.querySelector('dialog[open]')?.scrollWidth,document.querySelector('dialog[open]')?.clientWidth]"),flush=True)
                    assert t.evaluate("()=>document.body.scrollWidth<=innerWidth+1 && [...document.querySelectorAll('dialog[open]')].every(d=>d.scrollWidth<=d.clientWidth+1)"),"overflow"
                try:
                    act("connect-device").wait_for()
                    shot("assets")
                    act("device-changes","#content").click()
                    t.locator('#device-history .diff').first.wait_for()
                    shot("changes")
                    act("device-seen","#drawer").click()
                    t.locator('#device-history .device-log.seen').first.wait_for()
                    act("review-filter","#drawer").click()
                    t.locator('#drawer [data-action=review-filter]').filter(has_text="Показать все").wait_for()
                    act("asset","#device-history").click()
                    act("device-config","#drawer").wait_for()
                    shot("device")
                    with t.expect_download() as event:act("device-config","#drawer").click()
                    assert json.loads(event.value.path().read_bytes())["binding"]["family"]=="syslog"
                    act("toggle-device","#drawer").click()
                    act("confirm-toggle","#modal").click()
                    t.locator('#drawer [data-action=toggle-device]').filter(has_text="Возобновить").wait_for()
                    act("toggle-device","#drawer").click()
                    act("confirm-toggle","#modal").click()
                    t.locator('#drawer [data-action=toggle-device]').filter(has_text="Отключить").wait_for()
                    act("close","#drawer").click()
                    act("connect-device").click()
                    t.locator('#network-file select').select_option("asa")
                    shot("new")
                    with t.expect_download() as event:t.click('#network-file button[type=submit]')
                    assert b"logging host inside 192.0.2.10 udp/514" in event.value.path().read_bytes()
                    t.set_viewport_size({"width":390,"height":844})
                    shot("new-phone")
                    t.locator('#arm-file input[name=name]').fill('QA-LAB')
                    with t.expect_download() as event:t.click('#arm-file button[type=submit]')
                    import zipfile
                    with zipfile.ZipFile(event.value.path()) as archive:
                        assert 'client.keys' in archive.namelist() and 'enrollment.sec' not in archive.namelist()
                    t.wait_for_selector('.device-digest')
                    shot("issued-phone")
                    act('device-changes','#drawer').click()
                    t.wait_for_selector('#device-history .diff')
                    shot("changes-phone")
                    act("close","#drawer").click()
                    act('theme').click()
                    shot("registry-phone")
                    act('device-changes','#content').click()
                    t.wait_for_selector('#device-history .diff')
                    shot("changes-dark-phone")
                    t.set_viewport_size({"width":1366,"height":850})
                    shot("changes-dark")
                    assert not errors,errors
                    print("PASS preview",flush=True)
                except Exception:
                    t.screenshot(path=out/"error.png")
                    print("errors",errors,"status",t.locator('#drawer .error,#issue,.error').all_inner_texts()[:4],flush=True)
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
        source=("\"\"\"Interactive preview against a disposable database over SSH stdin. Never listens on a network.\"\"\"\nfrom tests.portal import Portal\nfrom tests.test_onboarding import IOS, ASA\nfrom soc.receiver import deliver,prepare,route\nfrom soc.settings import site\nfrom soc import wazuh\nimport json,io,sys,base64,httpx,secrets\nfrom unittest.mock import patch\n\nclass Preview(Portal):\n    def test_ui(self):\n        c=site()\n        c[\"onboarding\"][\"profiles\"]=[dict(network=\"192.0.2.0/24\",site=\"main\",zone=\"OT\",segment=\"Промышленная сеть\")]\n        for addr,body in [(\"192.0.2.44\",IOS),(\"192.0.2.45\",ASA)]:\n            item=prepare(body.encode(),route(addr,\"udp\"),addr,\"udp\")\n            deliver([(1,item)])\n        def fake(login,secret):\n            def reply(req):\n                body=json.loads(req.content)\n                name=body[\"name\"]\n                line=\"6600 \"+name+\" \"+body[\"ip\"]+\" \"+secrets.token_hex(32)\n                return httpx.Response(200,json=dict(error=0,data=dict(id=\"6600\",key=base64.b64encode(line.encode()).decode())))\n            return httpx.Client(transport=httpx.MockTransport(reply),base_url=\"https://example.test\")\n        with patch.object(wazuh,'api',fake):\n            print(\"READY-PREVIEW\",flush=True)\n            for line in sys.stdin:\n                q=json.loads(line)\n                if q is None:break\n                kwargs={}\n                if q.get('data'):\n                    kwargs[\"content\"]=base64.b64decode(q[\"data\"])\n                    kwargs[\"headers\"]={\"Content-Type\":\"application/json\",\"X-CSRF-Token\":q[\"csrf\"]}\n                r=self.c.request(q[\"method\"],q[\"url\"],**kwargs)\n                headers={k:v for k,v in r.headers.items() if k in (\"content-type\",\"content-security-policy\",\"content-disposition\",\"cache-control\") or k.startswith(\"x-soc-\")}\n                print(\"HTTP-JSON:\"+json.dumps(dict(status=r.status_code,headers=headers,body=base64.b64encode(r.content).decode())),flush=True)\n").encode('utf8')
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
test "$(hostname -s)" = soc49
box=$(mktemp -d /var/tmp/devcheck.XXXXXXXXXX)
trap 'cd /; if [[ "$box" = /var/tmp/devcheck.?????????? && -d "$box" && ! -L "$box" ]];then rm -rf -- "$box";fi' EXIT
cd "$box"
tar xzf """+shlex.quote(place)+"""
export SOC_TEST_IMAGE=soc/platform:0.1.5-59f2626614243757
sed -i 's/docker run --pull=never --rm --network/docker run -i --pull=never --rm --network/' tests/check.sh
bash tests/check.sh """+shlex.join(sys.argv[1:]))
            finally:
                s.remove(place)
if __name__=="__main__":
    sys.exit(main())

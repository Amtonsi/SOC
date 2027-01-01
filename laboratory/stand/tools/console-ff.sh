set -euo pipefail
umask 077
exec 3<&0
exec </dev/null
test "$(hostname)" = soc-console
test "$(getenforce)" = "Enforcing"
test -z "$(ip route show default)"
user=socdesk
uid=$(id -u $user)
desk(){ runuser -u "$user" -- env XDG_RUNTIME_DIR=/run/user/"$uid" DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/"$uid"/bus "$@"; }

h=/home/socdesk
src="$h/.mozilla/firefox/soc"
test -d "$src"
test ! -e "$src/cert_override.txt"
tmp=$(desk mktemp -d "$h/.cache/soc-shot.XXXXXXXX")
desk certutil -L -n 'SOC Lab TLS' -d "sql:$src" -r > /run/soc-console-pub.der
echo "da4da521bb815b293364e34e3f205ca0b30d1227623f4ba330bdf956cc08961e  /run/soc-console-pub.der"|sha256sum -c -
install -o socdesk -g socdesk -m600 "$src/user.js" "$tmp/user.js"
desk certutil -N --empty-password -d "sql:$tmp"
desk certutil -A -d "sql:$tmp" -n 'SOC Lab TLS' -t 'C,,' -i /opt/soc-console/soc-root.pem
restorecon -RF "$tmp"
trap 'case "$tmp" in /home/socdesk/.cache/soc-shot.????????) desk rm -r -- "$tmp";; esac' EXIT
desk env LANG=ru_RU.UTF-8 MOZ_ENABLE_WAYLAND=1 WAYLAND_DISPLAY=wayland-0 timeout 125 python3 -c 'import base64, os, pathlib, socket, subprocess, json, time, sys, hashlib
assert os.geteuid()!=0
path=pathlib.Path(sys.argv[1]).resolve()
assert path.parent==pathlib.Path.home()/'"'"'.cache'"'"' and path.name.startswith('"'"'soc-shot.'"'"')
with socket.socket() as f:
 f.bind(('"'"'127.0.0.1'"'"',0))
 port=f.getsockname()[1]
with (path/'"'"'user.js'"'"').open('"'"'a'"'"') as f:
 f.write('"'"'\nuser_pref("marionette.port", %d);\n'"'"'%port)
process=subprocess.Popen(['"'"'/usr/bin/firefox'"'"','"'"'--marionette'"'"','"'"'--no-remote'"'"','"'"'--profile'"'"',str(path),'"'"'--private-window'"'"','"'"'https://10.77.40.49/'"'"'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def quit_ff():
 try:
    if process.poll() is None:
        process.terminate()
    process.wait(10)
 except subprocess.TimeoutExpired:
    process.kill()
    process.wait()
try:
 for i in range(100):
    try:
        sock=socket.create_connection(('"'"'127.0.0.1'"'"',port),timeout=1)
        break
    except OSError:
        assert process.poll() is None,process.poll()
        time.sleep(0.12)
 else:raise RuntimeError('"'"'Firefox driver not available'"'"')
 with sock:
    lines=subprocess.check_output(['"'"'ss'"'"','"'"'-4'"'"','"'"'-lntH'"'"','"'"'sport = :%d'"'"'%port],text=True).splitlines()
    assert len(lines)==1 and lines[0].split()[3]=='"'"'127.0.0.1:%d'"'"'%port
    sock.settimeout(40)
    stream=sock.makefile('"'"'rb'"'"')
    def read():
        hdr=b'"'"''"'"'
        while True:
            c=stream.read(1)
            if c==b'"'"':'"'"':break
            if not c.isdigit() or len(hdr)>9:raise RuntimeError('"'"'invalid framing'"'"')
            hdr+=c
        assert 2<=int(hdr)<16000000
        return json.loads(stream.read(int(hdr)))
    assert read()['"'"'marionetteProtocol'"'"']==3
    seq=0
    def wd(method,params={}):
        global seq
        seq+=1
        d=json.dumps([0,seq,'"'"'WebDriver:'"'"'+method,params]).encode()
        sock.sendall(str(len(d)).encode()+b'"'"':'"'"'+d)
        type_,rid,problem,body=read()
        assert type_==1 and rid==seq
        if problem:
            raise RuntimeError(method+'"'"' '"'"'+problem.get('"'"'error'"'"','"'"'error'"'"'))
        return body
    caps=wd('"'"'NewSession'"'"',{'"'"'capabilities'"'"':{'"'"'alwaysMatch'"'"':{'"'"'acceptInsecureCerts'"'"':False}}})['"'"'capabilities'"'"']
    print('"'"'Firefox'"'"',caps['"'"'browserVersion'"'"'],'"'"'headless'"'"',caps.get('"'"'moz:headless'"'"'),'"'"'TLS exceptions permitted'"'"',caps['"'"'acceptInsecureCerts'"'"'],flush=True)
    assert not caps['"'"'acceptInsecureCerts'"'"'] and not caps.get('"'"'moz:headless'"'"')
    def get():
        return wd('"'"'GetCurrentURL'"'"')['"'"'value'"'"']
    handles=wd('"'"'GetWindowHandles'"'"')
    if type(handles)==dict:handles=handles['"'"'value'"'"']
    print('"'"'Browser windows'"'"',len(handles))
    for handle in handles:
        wd('"'"'SwitchToWindow'"'"',{'"'"'handle'"'"':handle})
        if get()=='"'"'https://10.77.40.49/'"'"':break
    if get()!='"'"'https://10.77.40.49/'"'"':
        wd('"'"'Navigate'"'"',{'"'"'url'"'"':'"'"'https://10.77.40.49/'"'"'})
    assert get()=='"'"'https://10.77.40.49/'"'"'
    def displayed(css):
        res=wd('"'"'FindElement'"'"',{'"'"'using'"'"':'"'"'css selector'"'"','"'"'value'"'"':css})['"'"'value'"'"']
        ident=res['"'"'element-6066-11e4-a52e-4f735466cecf'"'"']
        return wd('"'"'IsElementDisplayed'"'"',{'"'"'id'"'"':ident})['"'"'value'"'"']
    for _ in range(40):
        if displayed('"'"'#auth'"'"'):break
        time.sleep(.2)
    assert displayed('"'"'#auth'"'"') and displayed('"'"'#auth input[name=login]'"'"') and displayed('"'"'#auth input[type=password]'"'"') and displayed('"'"'#auth button[type=submit]'"'"') and not displayed('"'"'#shell'"'"')
    print('"'"'Login form, two inputs, submit visible. Dashboard hidden.'"'"',flush=True)
    print('"'"'Window'"'"',wd('"'"'GetWindowRect'"'"'))
    print('"'"'Title'"'"',wd('"'"'GetTitle'"'"')['"'"'value'"'"'],flush=True)
    def many(css):
        result=wd('"'"'FindElements'"'"',{'"'"'using'"'"':'"'"'css selector'"'"','"'"'value'"'"':css})
        if isinstance(result,dict):result=result['"'"'value'"'"']
        return [v['"'"'element-6066-11e4-a52e-4f735466cecf'"'"'] for v in result]
    def until(fn,why,timeout=24):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            result=fn()
            if result:return result
            time.sleep(.25)
        raise AssertionError('"'"'Not observed: '"'"'+why)
    def only(css):
        items=many(css)
        assert len(items)==1,css
        return items[0]
    def click(css):
        wd('"'"'ElementClick'"'"',{'"'"'id'"'"':only(css)})
    def goto(url):
        wd('"'"'Navigate'"'"',{'"'"'url'"'"':url})
    site='"'"'https://10.77.40.49/'"'"'
    assert get()==site and len(handles)==1
    data=json.loads(sys.stdin.buffer.readline())
    assert data['"'"'login'"'"']=='"'"'operator-soc'"'"'
    for field in ('"'"'login'"'"','"'"'password'"'"'):
        wd('"'"'ElementSendKeys'"'"',{'"'"'id'"'"':only('"'"'#auth input[name='"'"'+field+'"'"']'"'"'),'"'"'text'"'"':data.pop(field)})
    del data
    click('"'"'#auth button[type=submit]'"'"')
    until(lambda:displayed('"'"'#shell'"'"') and len(many('"'"'#rail a.navlink'"'"'))==13 and many('"'"'#content > *'"'"'),'"'"'13 sections'"'"')
    print('"'"'Portal login OK, 13 sections, content loaded'"'"',flush=True)
    click('"'"'#rail a.navlink[data-value=zabbix]'"'"')
    until(lambda:'"'"'section=zabbix'"'"' in get() and not many('"'"'#content[aria-busy=true]'"'"') and many('"'"'#content > *'"'"'),'"'"'Zabbix overview'"'"')
    print('"'"'SOC monitoring page open'"'"',flush=True)
    assert get().startswith(site)
    initial=wd('"'"'GetWindowHandle'"'"')['"'"'value'"'"']
    click('"'"'#rail .native a[href="/zabbix/index_http.php"]'"'"')
    def newwin():
        handles=wd('"'"'GetWindowHandles'"'"')
        if type(handles)==dict:handles=handles['"'"'value'"'"']
        if len(handles)==2:return next(h for h in handles if h!=initial)
    z=until(newwin,'"'"'Zabbix tab'"'"')
    wd('"'"'SwitchToWindow'"'"',{'"'"'handle'"'"':z})
    def dashboard():
        title=wd('"'"'GetTitle'"'"')['"'"'value'"'"']
        return get().startswith(site+'"'"'zabbix/'"'"') and ('"'"'Dashboard'"'"' in title or '"'"'Панель'"'"' in title) and len(many('"'"'input[type=password]'"'"'))==0 and many('"'"'main'"'"')
    until(dashboard,'"'"'Vendor dashboard'"'"')
    print('"'"'Zabbix Web SSO confirmed, native dashboard, no second login'"'"',flush=True)
    wd('"'"'CloseWindow'"'"')
    wd('"'"'SwitchToWindow'"'"',{'"'"'handle'"'"':initial})
    assert get().startswith(site)
    click('"'"'#rail a[data-wazuh]'"'"')
    w=until(newwin,'"'"'Wazuh tab'"'"')
    wd('"'"'SwitchToWindow'"'"',{'"'"'handle'"'"':w})
    def native():
        if not get().startswith(site+'"'"'wazuh/'"'"') or '"'"'soc-zabbix'"'"' not in get() or not wd('"'"'GetTitle'"'"')['"'"'value'"'"'].startswith('"'"'SOC 11 · '"'"'):return False
        panels=many('"'"'[data-test-subj=dashboardPanel]'"'"')
        if len(panels)!=8 or len(many('"'"'[data-test-subj=dashboardPanel] a'"'"'))<14:return False
        metric=wd('"'"'GetElementText'"'"',{'"'"'id'"'"':panels[1]})['"'"'value'"'"']
        return any(c.isdigit() for c in metric)
    until(native,'"'"'Wazuh saved dashboard'"'"',65)
    assert not many('"'"'input[type=password]'"'"')
    print('"'"'Wazuh Dashboard SSO confirmed, SOC 11, 8 panels with links and KPI'"'"',flush=True)
    wd('"'"'CloseWindow'"'"')
    wd('"'"'SwitchToWindow'"'"',{'"'"'handle'"'"':initial})
    assert get().startswith(site)
    click('"'"'#rail [data-action=account]'"'"')
    until(lambda:many('"'"'[data-action=logout]'"'"'),'"'"'logout'"'"')
    click('"'"'[data-action=logout]'"'"')
    until(lambda:displayed('"'"'#auth'"'"') and not displayed('"'"'#shell'"'"'),'"'"'login restored'"'"')
    wd('"'"'Refresh'"'"')
    until(lambda:displayed('"'"'#auth'"'"') and not displayed('"'"'#shell'"'"'),'"'"'login after reload'"'"')
    print('"'"'Logout OK after reload'"'"',flush=True)
    goto(site+'"'"'zabbix/index_http.php'"'"')
    title=wd('"'"'GetTitle'"'"')['"'"'value'"'"']
    assert not dashboard() and not many('"'"'input[type=password]'"'"')
    body=wd('"'"'GetElementText'"'"',{'"'"'id'"'"':only('"'"'body'"'"')})['"'"'value'"'"']
    assert any(m in title+'"'"' '"'"'+body for m in ('"'"'401'"'"','"'"'403'"'"','"'"'Unauthorized'"'"','"'"'Forbidden'"'"','"'"'Not authenticated'"'"')), (len(body),len(title))
    print('"'"'Zabbix Web access denied after logout'"'"',flush=True)
    goto(site+'"'"'wazuh/app/dashboards'"'"')
    title=wd('"'"'GetTitle'"'"')['"'"'value'"'"']
    body=wd('"'"'GetElementText'"'"',{'"'"'id'"'"':only('"'"'body'"'"')})['"'"'value'"'"']
    assert not many('"'"'[data-test-subj=dashboardPanel]'"'"') and any(m in title+'"'"' '"'"'+body for m in ('"'"'401'"'"','"'"'403'"'"','"'"'Unauthorized'"'"','"'"'Forbidden'"'"','"'"'Not authenticated'"'"')), (len(body),len(title))
    print('"'"'Wazuh Dashboard access denied after logout'"'"',flush=True)
    goto(site)
    until(lambda:displayed('"'"'#auth'"'"') and not displayed('"'"'#shell'"'"'),'"'"'clean login at end'"'"')
    assert wd('"'"'GetElementProperty'"'"',{'"'"'id'"'"':only('"'"'#auth input[type=password]'"'"'),'"'"'name'"'"':'"'"'value'"'"'})['"'"'value'"'"']=='"'"''"'"'
    print('"'"'No password in the final form'"'"',flush=True)
    time.sleep(.75)
    img=base64.b64decode(wd('"'"'TakeScreenshot'"'"',{'"'"'full'"'"':False})['"'"'value'"'"'],validate=True)
    assert img.startswith(b'"'"'\x89PNG'"'"') and len(img)>14500
    print('"'"'Screenshot'"'"',len(img),hashlib.sha256(img).hexdigest())
    (path/'"'"'login.png'"'"').write_bytes(img)
    wd('"'"'DeleteSession'"'"')
finally:
 quit_ff()
assert not (path/'"'"'cert_override.txt'"'"').exists()
print('"'"'Temporary Firefox closed'"'"')' "$tmp" <&3
test ! -e "$tmp/cert_override.txt"
date -u

"""Interactive-presentation smoke check. No certificate exceptions. No real registration or acknowledgements."""
from soc49portal import p, credentials, url
from playwright.sync_api import sync_playwright
import datetime,json,sys,hashlib,re
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
assert url=='https://10.77.40.49'
assert re.fullmatch('[a-z0-9-]{2,32}',sys.argv[1])
out=p/"acceptance"/sys.argv[1]
out.mkdir(exist_ok=False)
errors=[]
result={'version':'0.1.6','start':now(),'views':{},'errors':errors}
config=json.loads((p/'acceptance/config-check/api.json').read_bytes())
def read_page(t):
    t.wait_for_selector('#content:not([aria-busy]) > *:not(.skeleton)')
    t.evaluate("() => document.fonts.ready")
    assert not t.locator("#issue:visible").count()
def test(browser):
    result['browser']=browser.version
    context=browser.new_context(viewport={'width':1600,'height':1100},locale='ru-RU',timezone_id='Asia/Irkutsk')
    t=context.new_page()
    t.set_default_timeout(21000)
    t.on('pageerror',lambda e:errors.append(type(e).__name__))
    t.on('response',lambda e:errors.append('HTTP '+str(e.status)) if e.status>=500 else None)
    base=t.goto(url+'/#section=assets',wait_until='domcontentloaded')
    assert base.ok and t.url.split('#')[0]==url+'/'
    result['page']=base.status
    info=base.security_details() or {}
    result['protocol']=info.get('protocol')
    result['secure']=t.evaluate("() => window.isSecureContext")
    assert result['secure']
    t.fill('#auth input[name=login]',credentials['login'])
    t.fill('#auth input[name=password]',credentials['password'])
    with t.expect_response(lambda r: r.url.endswith('/api/login'))as logged:
        t.click('#auth button')
    assert logged.value.status==200
    result['login']=logged.value.status
    def act(mode,area='#drawer'):
        return t.locator(area+' [data-action="'+mode+'"]').first
    def capture(label,node):
        t.wait_for_timeout(350)
        assert t.evaluate('document.documentElement.scrollWidth<=innerWidth')
        name=label+'.png'
        root=t.locator(node)
        root.scroll_into_view_if_needed()
        root.screenshot(path=out/name,animations='disabled')
        result["views"][name]=hashlib.sha256((out/name).read_bytes()).hexdigest()
    try:
        t.locator('#shell:visible').wait_for()
        read_page(t)
        assert t.locator('.navlink[data-value=assets][aria-current]').count()
        result["shortcut"]=True
        with t.expect_response(lambda r:r.url.endswith('/api/onboarding'))as settings:
            act('connect-device','#content').click()
        assert settings.value.ok and settings.value.json()['host']==config['host']
        assert settings.value.json()['media']==config['media']
        t.locator('#device-live[data-seq]').wait_for()
        assert config['host'] in t.locator('.syslog-host').inner_text()
        assert '514' in t.locator('.syslog-host').inner_text()
        capture('connect','#drawer')
        hashes={}
        for name in ('ios','asa','generic'):
            t.select_option('#network-file select[name=model]',name)
            with t.expect_download()as transfer:
                t.click('#network-file button[type=submit]')
            d=transfer.value
            data=d.path().read_bytes()
            d.delete()
            hashes['SOC-'+name+'.cfg']=hashlib.sha256(data).hexdigest()
        assert hashes==config['templates']
        result['templates']=hashes
        t.select_option('#arm-file select[name=platform]','linux')
        assert 'входят' in t.locator('#media-status').inner_text()
        act('device-changes').click()
        row=t.locator('#device-history .device-log').filter(has_text="Правила подключения изменены").first
        row.wait_for()
        if row.locator('details').get_attribute("open") is None:
            row.locator('summary').click()
        diffs=row.locator('.diff code').all_text_contents()
        assert set(diffs)=={r['path']for r in config['intake']}
        result['fields']=diffs
        assert row.locator('[data-action=device-seen]').count()==1
        result['review_left_unseen']=True
        capture('history','#drawer')
        t.set_viewport_size({'width':390,'height':844})
        capture('mobile-history','#drawer')
        act('close').click()
        t.set_viewport_size({'width':1600,'height':1100})
        t.click('#rail [data-action=account]')
        t.click('[data-action=logout]')
        t.locator('#login:visible').wait_for()
        result['logout']=t.evaluate("() => fetch('/api/me').then(r => r.status)")
        assert result['logout']==401 and not errors
    finally:
        if 'logout' not in result:
            try:t.evaluate("""async () => {
                const m=await fetch('/api/me')
                if(!m.ok)return
                const me=await m.json()
                return (await fetch('/api/logout',{method:'POST',headers:{'X-CSRF-Token':me.csrf}})).status
            }""")
            except Exception:pass
        context.close()
with sync_playwright()as pw:
    br=pw.chromium.launch(channel='chrome',headless=True,args=['--disable-background-networking'])
    try:test(br)
    finally:br.close()
result["at"]=now()
(out/"trusted.json").write_text(json.dumps(result,indent=2),encoding='utf8')
print("Verified Chrome",result["browser"],result['protocol'],result['page'],result['login'],result['logout'],len(result['fields']),len(result["templates"]))
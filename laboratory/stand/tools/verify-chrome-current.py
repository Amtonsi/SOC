import sys,os,datetime,traceback,hashlib,re,ssl,json,socket,pathlib,time
from urllib.parse import urlsplit
from pathlib import Path
from playwright.sync_api import sync_playwright,TimeoutError as PwTimeout,Error as PwError
lab=Path(__file__).parent
zone=lab/'private/soc49/acceptance'
assert re.fullmatch(r'win-after-[a-z0-9-]+',sys.argv[1])
base=zone/sys.argv[1]
target=base.with_suffix('.json')
assert not target.exists()
def when():return datetime.datetime.now(datetime.timezone.utc).isoformat()
addr='10.77.40.49'
url='https://'+addr
leafsha='a63ae7df4acc9e93a91a2e4ab8bf148fe0220c5f0d24cb4082e5a8344ac19f08'
rootsha='da4da521bb815b293364e34e3f205ca0b30d1227623f4ba330bdf956cc08961e'
record={'start':when(),'version':'0.1.5','sha256':'ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f','url':url+'/', 'browser':'Chrome','environment':'Windows 11, separate temporary test profile','root_der':rootsha,'status':'FAIL','sent_credentials':False,'step':'check CA'}
def update(step):
 record['step']=step
 print(step,flush=True)
def h(b):return hashlib.sha256(b).hexdigest()
def auth(p):
 from soc49portal import credentials
 assert credentials['login']=='operator-soc'
 assert p.url==url+'/' and p.title()=='SOC · Центр мониторинга'
 assert p.locator('#auth').get_attribute('action') in (None,'','/')
 p.locator('#auth input[name=login]').fill(credentials['login'])
 p.locator('#auth input[type=password]').fill(credentials['password'])
 record['sent_credentials']=True
 with p.expect_response(lambda r:r.url==url+'/api/login' and r.request.method=='POST',timeout=15000) as login:
    p.locator('#auth button[type=submit]').click()
 record['login_status']=login.value.status
 assert record['login_status']==200
def check():
 assert os.environ['USERNAME'].lower()=='labuser'
 der=Path(r'D:\SOC\access-0.1.5\soc-root.cer').read_bytes()
 assert h(der)==rootsha and any(h(c)==rootsha for c,typ,trusted in ssl.enum_certificates('ROOT') if typ=='x509_asn')
 pinned=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
 pinned.load_verify_locations(cadata=der)
 with socket.create_connection((addr,443),timeout=6) as s,pinned.wrap_socket(s,server_hostname=addr) as tcp:
    record['tls']=tcp.version()
    record['leaf_der']=h(tcp.getpeercert(True))
    assert record['leaf_der']==leafsha
    assert ('IP Address',addr) in tcp.getpeercert()['subjectAltName']
 update('Chrome launch')
 with sync_playwright() as p:
    browser=p.chromium.launch(channel='chrome',headless=True)
    record['browser_version']=browser.version
    record['headless']=True
    ctx=browser.new_context(locale='ru-RU',viewport={'width':1440,'height':900},ignore_https_errors=False,accept_downloads=False)
    try:
        page=ctx.new_page()
        page.set_default_timeout(20000)
        update('GET login')
        res=page.goto(url+'/',wait_until='domcontentloaded',timeout=26000)
        assert res
        record['http']=res.status
        details=res.security_details() or {}
        record['browser_tls']=details.get('protocol')
        record['original_issuer_visible']='SOC Private CA' in str(details.get('issuer',''))
        if res.status!=200:
            msg=page.locator('body').inner_text(timeout=4000).lower()
            record['blocked_by_product']='kaspersky' in msg or 'антивирус' in msg
            record['certificate_notice']='сертификат' in msg or 'certificate' in msg
            record['status']='BLOCKED'
            return
        assert page.url==url+'/'
        page.locator('#auth').wait_for(state='visible')
        assert not page.locator('#shell').is_visible()
        record['login_visible']=True
        page.evaluate("document.fonts.ready.then(()=>true)")
        png=page.screenshot(path=str(base.with_suffix('.png')))
        record['login_png']=h(png)
        update('SOC login')
        auth(page)
        page.locator('#rail .navlink').first.wait_for()
        page.locator('#content > *').first.wait_for()
        record['sections']=page.locator('#rail a.navlink').count()
        assert record['sections']==13
        page.locator('#rail a.navlink[data-value=zabbix]').click()
        page.wait_for_url(re.compile(r"^https://10\.77\.40\.49/#.*section=zabbix(?:&|$)"))
        page.wait_for_function("()=>!document.querySelector('#content[aria-busy=true]') && document.querySelector('#content > *')!==null")
        update('Zabbix SSO')
        with ctx.expect_page() as popup:
            page.locator('#rail a[href="/zabbix/index_http.php"]').click()
        tab=popup.value
        tab.wait_for_function("()=>document.title.includes('Dashboard') || document.title.includes('Панель')",timeout=45000)
        tab.locator('main').first.wait_for()
        assert tab.url.startswith(url+'/zabbix/') and tab.locator('input[type=password]').count()==0
        record['zabbix_sso']=True
        tab.close()
        update('Wazuh SSO')
        with ctx.expect_page() as popup:
            page.locator('#rail a[data-wazuh]').click()
        tab=popup.value
        tab.wait_for_function("()=>document.title.startsWith('SOC 11 · ')",timeout=60000)
        assert tab.url.startswith(url+'/wazuh/') and 'soc-zabbix' in tab.url
        tab.wait_for_function(r"""()=>{let panels=document.querySelectorAll('[data-test-subj=dashboardPanel]');return panels.length===8 && panels[0].querySelectorAll('a').length>=14 && /\d/.test(panels[1].innerText)}""",timeout=45000)
        assert tab.locator('input[type=password]').count()==0
        record['wazuh_sso']=True
        record['wazuh_panels']=tab.locator('[data-test-subj=dashboardPanel]').count()
        tab.close()
        update('Sign out')
        page.locator('#rail [data-action=account]').click()
        page.locator('[data-action=logout]').click()
        page.locator('#auth').wait_for()
        page.reload()
        page.locator('#auth').wait_for()
        assert page.locator('#auth input[type=password]').input_value()==''
        record['after_logout']={}
        for key,path in [('portal','/api/me'),('monitor','/zabbix/index_http.php'),('index','/wazuh/app/dashboards')]:
            r=page.goto(url+path,wait_until='domcontentloaded')
            record['after_logout'][key]=r.status
            assert r.status in [401,403]
        record['status']='PASS'
        update('Complete')
    finally:
        if record['sent_credentials'] and record['status']!='PASS':
            try:
                r=ctx.request.get(url+'/api/me',timeout=6000)
                if r.status==200:record['cleanup_status']=ctx.request.post(url+'/api/logout',headers={'X-CSRF-Token':r.json()['csrf']},timeout=7000).status
            except Exception:pass
        ctx.close()
        browser.close()
try:
 check()
except Exception as e:
 record['error']=e.__class__.__name__
 record['line']=traceback.extract_tb(e.__traceback__)[-1].lineno
 terms=re.findall(r'net::ERR_[A-Z_]+',str(e))
 if terms and not record['sent_credentials']:
    record['network']=terms[0]
    record['status']='BLOCKED'
finally:
 record['end']=when()
 target.write_text(json.dumps(record,ensure_ascii=False,indent=2)+'\n',encoding='utf8',newline='\n')
 print(json.dumps(record,ensure_ascii=False))
sys.exit(0 if record['status']=='PASS' else 3 if record['status']=='BLOCKED' else 1)
import datetime, json, re
from browser import authed, goto, launch, p, page_for, ready, snap, sync_playwright, url
from urllib.parse import urlsplit
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def run(br):
    t=page_for(br,1620,1090)
    t.on("pageerror",lambda e: failures.append(type(e).__name__))
    failures=[]
    t.add_init_script("""window.__events=[];
     document.addEventListener("securitypolicyviolation",e=>{window.__events.push([e.effectiveDirective,e.blockedURI,e.lineNumber])})""")
    authed(t)
    proof=dict(start=utc(),browser=br.version)
    goto(t,'health')
    t.wait_for_selector('dl.counts')
    labels=t.locator('dl.counts').evaluate("""node=> Object.fromEntries([...node.querySelectorAll('dt')].map(x=>[x.innerText,x.nextElementSibling.innerText]))""")
    for k in ['Потери UDP до очереди','Буфер UDP, байт','В буфере UDP, байт','Сокет UDP открыт','Потери в очереди']:
        assert labels[k] and labels[k]!='—',k
    assert labels['Потери UDP до очереди']=='0' and labels['Потери в очереди']=='0'
    assert re.sub(r'\D','',labels['Буфер UDP, байт'])=='8388608'
    proof['health']=labels
    snap(t,'actual-health')
    assert not t.evaluate("window.__events")
    goto(t,'zabbix')
    t.wait_for_timeout(800)
    assert 'Zabbix' in t.locator('#content').inner_text()
    snap(t,'actual-zabbix')
    assert not t.evaluate('window.__events')
    proof.update(portal_csp_violations=0)
    t.goto(url+'/wazuh/app/dashboards#/view/soc-overview?_g=(time:(from:now-24h,to:now))',wait_until='domcontentloaded',timeout=60000)
    t.wait_for_function("document.title.startsWith('SOC 01')",timeout=60000)
    t.wait_for_load_state('networkidle',timeout=60000)
    proof.update(vendor_csp=t.evaluate('window.__events'))
    proof['inline_scripts']=t.evaluate(r"""async()=> Promise.all([...document.scripts].filter(s=>!s.src && s.textContent.trim()).map(async s=>{let b=new TextEncoder().encode(s.textContent);
     return {length:b.length,sha256:btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256",b)))),csp_marker:/__osdCspNotEnforced__|__kbnCspNotEnforced__|CspNotEnforced|csp.*not.*enforced|csp.*check|csp.*support/i.test(s.textContent)}}))""")
    t.goto(url,wait_until='domcontentloaded')
    t.wait_for_selector('#shell:visible')
    ready(t)
    t.locator('#rail [data-action=account]').click()
    t.locator('[data-action=logout]').click()
    t.wait_for_selector('#login:visible')
    proof.update(logout=True,errors=failures,end=utc())
    assert not failures
    (p/'actual-status.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2)+'\n')
    print('Actual counters',len(labels),'errors',failures,'Wazuh CSP',proof['vendor_csp'],proof['inline_scripts'])
if __name__=='__main__':
    with sync_playwright() as pw:
        browser=launch(pw)
        try:run(browser)
        finally:browser.close()

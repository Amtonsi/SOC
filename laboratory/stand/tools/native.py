from browser import *
import re
with sync_playwright() as pw:
    br=launch(pw)
    t=page_for(br)
    authed(t)
    cache=[]
    def record(r):
        if r.status>=400:cache.append([r.status,urlsplit(r.url).path[:170]])
    t.on('response',record)
    for k in sys.argv[1:] or ('overview','network','zabbix-web'):
        link='/wazuh/app/dashboards#/view/soc-'+k if k!='zabbix-web' else '/zabbix/index_http.php'
        t.goto(url+link,wait_until='domcontentloaded',timeout=60000)
        try:
            t.wait_for_function("()=>/Детализация|Error|Unable to|No results|Dashboard|No data|Problem|Хост|Monitoring/.test(document.body.innerText)",timeout=38000)
            t.wait_for_load_state('networkidle',timeout=24000)
        except Exception:print('wait timeout')
        t.wait_for_timeout(2200)
        print(k,urlsplit(t.url).path,t.title()[:90],t.locator('input[type=password]').count(),len(cache))
        content=t.locator('body').inner_text()
        print(len(content),content.replace('\n',' ')[:510])
        print('Errors',re.findall(r'.{0,45}(?:[Ee]rror|missing|failed|Unable to|Invalid).{0,60}',content)[:4])
        snap(t,'native-'+k)
        print('Panels',t.locator('[data-test-subj=dashboardPanel]').count(),t.locator('svg').count(),cache[-5:])
    br.close()

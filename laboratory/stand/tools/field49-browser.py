import sys,json,re,datetime,hashlib
import soc49portal
sys.modules['portal']=soc49portal
from browser import launch,authed,goto,snap,ready,page_for,url,p,sync_playwright
assert url=='https://10.77.40.49'
proof=p/'acceptance'
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def test(br):
    errors=[]
    r=dict(start=utc(),browser=br.version,pages={},errors=errors)
    t=page_for(br,1610,1260)
    t.on('pageerror',lambda e:errors.append(type(e).__name__))
    t.on('response',lambda e:errors.append('HTTP '+str(e.status)) if e.status>=500 else None)
    authed(t)
    try:
        for section in ('network','usb','zabbix','protection'):
            with t.expect_response(lambda resp:'/api/dashboard?' in resp.url and 'section='+section in resp.url) as info:
                goto(t,section)
            d=info.value.json()
            assert info.value.ok and not d['filters']['synthetic'] and d['filters']['section']==section
            assert not any(v['synthetic'] for v in d['events'])
            t.wait_for_timeout(425)
            body=t.locator('#content').inner_text()
            assert not t.locator('#issue:visible').count() and t.evaluate('document.documentElement.scrollWidth<=innerWidth')
            c=d['counts']['events']
            q=dict(count=c,synthetic=d['filters']['synthetic'],rendered=len(body),at=utc(),events=[z['id'] for z in d['events']])
            if section=='network':
                assert c==336 and '106023' in body and 'qa-in' in body and '172.31.60.10:22' in body
                assert all(v['source']=='cisco' and v['indexed'] for v in d['events'])
                q['codes']=sorted(set(re.findall(r'\b[0-9]{6}\b',body)))
            elif section=='usb':
                records=[s for s in d['sessions'] if 'SOCQA481' in s['device']]
                assert [(v['origin'],v['status'],v['seconds']) for v in records]==[('connected','detached',16),('present_on_start','detached',None)]
                assert all(s in body for s in ['При запуске','Подключение','Отключение','QEMU','Сеансы устройств'])
                q['sessions']=[{'id':v['start_id'],'seconds':v['seconds'],'origin':v['origin']} for v in records]
            elif section=='zabbix':
                assert c>0 and 'Сервер SIEM' in body and 'Zabbix' in body
                assert any(x['source']=='zabbix' and x['indexed'] for x in d['events'])
            else:
                assert c==0 and 'Статус защиты по этой выборке не установлен' in body
            snap(t,'field-'+section)
            f=p/('field-'+section+'.png')
            q['sha256']=hashlib.sha256(f.read_bytes()).hexdigest()
            r['pages'][section]=q
            print(section,c,len(q['events']),flush=True)
    finally:
        t.locator('#rail [data-action=account]').click()
        t.locator('[data-action=logout]').click()
        t.wait_for_selector('#login:visible')
    assert not errors
    r.update(logout=True,end=utc())
    (proof/'field-browser.json').write_text(json.dumps(r,ensure_ascii=False,indent=2),encoding='utf8')
with sync_playwright() as pw:
    br=launch(pw)
    try:test(br)
    finally:br.close()
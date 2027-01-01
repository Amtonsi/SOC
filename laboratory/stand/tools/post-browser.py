import json,os,re,sys,hashlib,datetime,collections
from pathlib import Path
from urllib.parse import urlsplit,unquote
from playwright.sync_api import sync_playwright
lab=Path(__file__).parent
v=lab/'private/socconsole'
src=v/'preview' if sys.argv[1]=='preview' else Path(r'D:\SOC\checks-0.1.5')
assert src.is_dir()
def h(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def raw(p):return json.loads(p.read_bytes())
m=src/'SHA256SUMS'
refs={f:d for d,f in (v.split('  ',1) for v in m.read_text('ascii').splitlines())}
assert {p.relative_to(src).as_posix() for p in src.rglob('*') if p.is_file() and p!=m}==set(refs)
assert all((src/f).resolve()==src/f and h(src/f)==d for f,d in refs.items())
j=raw(src/'supplement.json')
assert sum(j['effective_summary'].values())==269
for test in j['checks']:
 assert test['sha256']==j['sha256']
 assert all(k in refs for k in test['proof'])
cd=raw(src/'console/checks.json')
assert all(refs['console/'+x['proof']]==x['proof_sha256'] for x in cd['checks'])
assert all(any(y['id']==x and y['status']=='PASS' for y in cd['checks']) for x in cd['resolved_by'].values())
qc=dict(at=datetime.datetime.now(datetime.timezone.utc).isoformat(),mode=sys.argv[1],sha256=h(m),viewports=[])
html=src/'index.html'
if sys.argv[1]=='preview':
    tmp=src/'inspect-local.html'
    assert not tmp.exists()
    tmp.write_text(html.read_text('utf8').replace('../releases/0.1.5/',Path(r'D:\SOC\releases\0.1.5').as_uri()+'/'),encoding='utf8')
    html=tmp
try:
 with sync_playwright() as p:
    b=p.chromium.launch(channel='chrome',headless=True)
    qc['Chrome']=b.version
    page=b.new_page(locale='ru-RU',viewport={'width':1440,'height':900})
    msgs=[]
    page.on('pageerror',lambda v:msgs.append(str(v)[:100]))
    page.on('requestfailed',lambda r:msgs.append(r.url[-55:]))
    page.goto(html.as_uri(),wait_until='load')
    for w,mode in [(1440,'light'),(1024,'dark'),(768,'light'),(390,'dark'),(320,'light'),(1920,'light')]:
        page.emulate_media(color_scheme=mode)
        page.set_viewport_size(dict(width=w,height=900))
        page.locator('img').last.scroll_into_view_if_needed()
        page.wait_for_function("()=>[...document.images].every(i=>i.complete && i.naturalWidth>0)",timeout=5000)
        page.evaluate("window.scrollTo(0,0)")
        result=page.evaluate("""() => ({
          width:document.documentElement.scrollWidth,
          status:[...document.querySelectorAll('.stats b')].map(e=>Number(e.innerText)),
          rows:document.querySelectorAll('.row').length,
          links:[...document.querySelectorAll('a[href],img[src]')].map(e=>e.href||e.src),
          errors:[...document.querySelectorAll('figure,img,section,.box,article,.stats,.row,header')].filter(e=>e.scrollWidth>e.offsetWidth+1).map(e=>e.tagName)
        })""")
        assert result['width']==w and not result['errors'],(w,result['width'],result['errors'])
        assert result['rows']==j['effective_summary']['BLOCKED']+4
        assert result['status']==[j['effective_summary'][k] for k in ['PASS','FAIL','BLOCKED','NOT TESTED']]
        for link in result['links']:
            link=urlsplit(link)
            if link.scheme=='https':
                assert link.netloc=='10.77.40.49'
            else:
                assert link.scheme=='file' and Path(unquote(link.path.removeprefix('/'))).is_file(),str(link)
        qc['viewports'].append([w,mode,result['rows'],len(result['links'])])
        if w in [1440,390]:page.screenshot(path=str(v/(sys.argv[1]+'-report-'+str(w)+'.png')))
    b.close()
    assert not msgs,msgs
 print(qc)
 (v/(sys.argv[1]+'-report.json')).write_text(json.dumps(qc,indent=2),encoding='utf8')
finally:
 if sys.argv[1]=='preview' and tmp.resolve()==src/'inspect-local.html':tmp.unlink()
from pathlib import Path
import hashlib,json,sys
from playwright.sync_api import sync_playwright
from urllib.parse import unquote,urlsplit
p=Path(sys.argv[1]).resolve()
t=Path(__file__).parent/"private"/"screenops015"
t.mkdir(exist_ok=True)
h=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
f=p/'SHA256SUMS'
files={a:b for b,a in [line.split("  ",1) for line in f.read_text("ascii").splitlines()]}
assert files=={x.relative_to(p).as_posix():h(x) for x in p.rglob("*") if x.is_file() and x!=f}
j=json.loads((p/"journal.json").read_bytes())
assert all(r["sha256"]==j["sha256"] and set(r["proof"]).issubset(files.keys()) for r in j['checks'])
screens=[]
with sync_playwright() as pw:
 b=pw.chromium.launch(channel="chrome",headless=True)
 page=b.new_page()
 errors=[]
 page.on("pageerror",lambda ex:errors.append(type(ex).__name__))
 page.on("requestfailed",lambda ex:errors.append("request"))
 page.goto((p/"index.html").as_uri())
 for w,mode in [(1440,'light'),(1200,'dark'),(992,'light'),(768,'dark'),(548,'light'),(390,'dark'),(320,'light')]:
    page.emulate_media(color_scheme=mode)
    page.set_viewport_size(dict(width=w,height=900))
    page.evaluate("()=>document.querySelectorAll('details').forEach(elem=>elem.open=true)")
    data=page.evaluate("""()=>({width:document.documentElement.scrollWidth,links:[...document.links].map(a=>a.href),rows:document.querySelectorAll('article').length,over:[...document.querySelectorAll('header,section,article,div,p,a,h1,h2,h3,code')].filter(e=>e.clientWidth&&e.scrollWidth>e.clientWidth+1).map(e=>e.tagName+':'+e.textContent.slice(0,32))})""")
    assert w==data["width"] and not data["over"],(w,data["width"],data["over"][:5])
    assert data['rows']==len(j['checks'])
    for link in data['links']:
        u=urlsplit(link)
        assert u.scheme=='file' and Path(unquote(u.path.removeprefix('/'))).is_file()
        if u.fragment: assert page.locator('#'+u.fragment).count()==1
    screens.append((w,mode,data["rows"],len(data["links"])))
    if w in (1440,390) or w==1200:page.screenshot(path=str(t/(str(w)+".png")))
 page.emulate_media(media="print")
 page.pdf(path=str(t/"check.pdf"),format='A4')
 b.close()
 assert not errors,errors
(t/"check.json").write_text(json.dumps(dict(digest=h(f),files=len(files),views=screens,errors=errors),indent=2),"utf-8")
print("OK",p.name,h(f),len(files),len(screens),screens[0][2:])

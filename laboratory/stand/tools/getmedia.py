from pathlib import Path
import httpx,concurrent.futures,re,hashlib
from bs4 import BeautifulSoup
lab=Path(__file__).parent
media=lab/'media'
media.mkdir(exist_ok=True)
def page(ver):
    url='https://www.microsoft.com/en-us/evalcenter/download-windows-'+ver+'-enterprise'
    req=httpx.get(url,follow_redirects=True,timeout=60)
    print(ver,req.status_code,len(req.content))
    (media/(ver+'.html')).write_bytes(req.content)
    doc=BeautifulSoup(req.text,'html.parser')
    for tr in doc.find_all('tr'):
        if re.search('Russian|English \\(United States\\)',tr.get_text(strip=True),re.I):
            print(ver,tr.get_text(' ',strip=True)[:115], [a.get('href') for a in tr.select('a[href]')][:5])
    for a in doc.find_all('a'):
        if 'Hash' in a.get_text():print(ver,a.get('href'))
def agent(ver):
    p='wazuh-agent-'+ver+'-1.msi'
    url='https://packages.wazuh.com/4.x/windows/'+p
    a=httpx.get('https://packages.wazuh.com/4.x/checksums/wazuh/'+ver+'/'+p+'.sha512',follow_redirects=True,timeout=25)
    print(p,'sha512',a.status_code,a.text[:24])
    if not a.is_success:return
    r=httpx.get(url,follow_redirects=True,timeout=120)
    r.raise_for_status()
    assert hashlib.sha512(r.content).hexdigest() in a.text
    print(p,len(r.content),hashlib.sha256(r.content).hexdigest())
    (media/p).write_bytes(r.content)
    (media/(p+'.sha512')).write_bytes(a.content)
with concurrent.futures.ThreadPoolExecutor(4) as ex:
    tasks=[ex.submit(agent,v) for v in ('4.13.1','4.14.12','4.14.9')]
    for f in tasks:
        if f.exception():print(type(f.exception()).__name__,str(f.exception())[:80])

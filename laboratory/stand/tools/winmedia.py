from pathlib import Path
import hashlib,concurrent.futures as cf,time,subprocess,os
from threading import Lock
import httpx
base=Path(__file__).parent/'media'
target=base/'Win11-Enterprise-LTSC-2024-Eval-en-us.iso'
url='https://go.microsoft.com/fwlink/?linkid=2289029&clcid=0x409&culture=en-us&country=us'
req=httpx.head(url,follow_redirects=True,timeout=45)
req.raise_for_status()
assert req.url.host.endswith('.microsoft.com')
size=int(req.headers['content-length'])
assert size==5112850432
file=target.with_suffix('.partial')
if not file.exists():
    with file.open('wb') as f:f.truncate(size)
end=base/'downloaded.chunks'
chunk=12*2**20
seen=set(int(i) for i in end.read_text().splitlines()) if end.exists() else set()
lock=Lock()
total=(size+chunk-1)//chunk
def fetch(i):
    if i in seen:return
    a=i*chunk;b=min(size-1,a+chunk-1)
    for attempt in range(8):
        try:
            r=httpx.get(req.url,headers={'Range':f'bytes={a}-{b}'},timeout=100)
            r.raise_for_status()
            assert r.status_code==206 and len(r.content)==b-a+1 and r.headers['content-range'].startswith('bytes '+str(a)+'-')
            with lock:
                with file.open('r+b') as f:
                    f.seek(a)
                    f.write(r.content)
                with end.open('a') as f:f.write(str(i)+'\n')
                seen.add(i)
                if len(seen)%32==0:print(len(seen),total,flush=True)
            return
        except Exception as e:
            if attempt==7:raise
            time.sleep(2*(1+attempt))
with cf.ThreadPoolExecutor(4) as ex:list(ex.map(fetch,range(total)))
assert len(seen)==total
with file.open('rb') as f:print(hashlib.file_digest(f,'sha256').hexdigest())
file.replace(target)

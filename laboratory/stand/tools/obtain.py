import urllib.request as u,sys, json, hashlib, concurrent.futures, re
from pathlib import Path
base=Path(__file__).parent
def get(url,headers={}):
    return u.urlopen(u.Request(url,headers=headers),timeout=45).read()
def resolve(t):
    name,tags=t.split('=')
    try:
        token=json.loads(get('https://auth.docker.io/token?service=registry.docker.io&scope=repository:'+name+':pull'))['token']
        hdr={'Authorization':'Bearer '+token,'Accept':'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json'}
        path='https://registry-1.docker.io/v2/'+name+'/'
        if '*' in tags:
            avail=json.loads(get(path+'tags/list',hdr))['tags']
            tags=sorted([i for i in avail if re.fullmatch(tags,i)],key=lambda x:list(map(int,re.findall(r'\d+',x))))[-1]
        raw=get(path+'manifests/'+tags,hdr)
        data=json.loads(raw)
        top='sha256:'+hashlib.sha256(raw).hexdigest()
        ref=next((m['digest'] for m in data.get('manifests',[]) if m['platform'].get('architecture')=='amd64' and m['platform'].get('os')=='linux'),top)
        if ref!=top:
            raw=get(path+'manifests/'+ref,hdr)
            assert ref=='sha256:'+hashlib.sha256(raw).hexdigest()
            data=json.loads(raw)
        assert 'layers' in data
        result={'image':name,'version':tags,'index':top,'digest':ref,'config':data['config']['digest'],'bytes':sum(m['size'] for m in data['layers'])}
        (base/(name.split('/')[-1]+'.json')).write_text(json.dumps(result,indent=2))
        print(name,tags,ref,result['bytes'],flush=True)
    except Exception as exc: print(name,str(exc),flush=True)
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    list(pool.map(resolve,sys.argv[1:]))

import sys,pathlib,hashlib,urllib.request as web,json
from pathlib import Path
base='https://packages.wazuh.com/4.x/'
name='wazuh-agent-4.14.12-1.x86_64.rpm'
out=Path(__file__).parent/'media'
def download(url,name):
    p=out/name
    if not p.exists():
        with web.urlopen(url,timeout=100) as c:
            p.write_bytes(c.read())
    return p.read_bytes()
s=download(base+'checksums/wazuh/4.14.12/'+name+'.sha512',name+'.sha512').decode().split()[0]
data=download(base+'yum/'+name,name)
assert hashlib.sha512(data).hexdigest()==s
gpg=download('https://packages.wazuh.com/key/GPG-KEY-WAZUH','GPG-KEY-WAZUH')
manifest={'name':name,'url':base+'yum/'+name,'sha512':s,'sha256':hashlib.sha256(data).hexdigest(),'key_sha256':hashlib.sha256(gpg).hexdigest()}
print(manifest)
Path('manifests/linux-agents.json').write_text(json.dumps([manifest],indent=2)+'\n',newline='\n')

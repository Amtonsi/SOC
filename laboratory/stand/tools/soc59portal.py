import sys,json,ssl,httpx,re
from soc59guest import connect,lab
from pathlib import Path
p=lab/'private'/'soc59'
with connect() as conn:
 def remote(path):
    _,out,err=conn.exec_command('sudo -n cat '+path)
    return json.loads(out.read())
 cfg=remote('/etc/soc/config/site.json')
 assert cfg['admin_ip']=='10.77.40.59'
 _,output,_=conn.exec_command('sudo -n cat /etc/soc/certs/edge-ca.pem')
 chain=output.read()
 if not chain.startswith(b'-----BEGIN CERTIFICATE-----'):raise ValueError('CA not initialized')
 (p/'testca.pem').write_bytes(chain)
 data=remote('/root/lab.keys')
 credentials=dict(login=cfg['admin'],password=data['portal'])
 del data
url='https://'+cfg['admin_ip']+(':'+str(cfg['ports']['https']) if cfg['ports']['https']!=443 else '')
ca=ssl.create_default_context(cafile=str(p/'testca.pem'))
def client():
 return httpx.Client(base_url=url,verify=ca,timeout=30,trust_env=False,follow_redirects=False)
def login(c,creds=credentials):
    res=c.post('/api/login',json=creds)
    res.raise_for_status()
    c.headers['X-CSRF-Token']=res.json()['csrf']
    return res.json()['role']
if __name__=='__main__':
 with client() as c:
    print('anonymous',[(r,c.get(r).status_code) for r in ['/ready','/api/me','/internal/authorize','/wazuh/api/status','/zabbix/index_http.php']])
    print('login',login(c))
    for route in ['/api/options','/api/dashboard','/api/dashboard?section=accounts','/api/dashboard?section=health','/wazuh/api/status','/zabbix/index_http.php','/zabbix/zabbix.php?action=dashboard.view']:
        r=c.get(route)
        print(route,r.status_code,len(r.content),r.headers.get('location','').split('?')[0][:85],re.findall(r'<title>([^<]+)',r.text)[:1], (r.json().get('counts') if route=='/api/dashboard' and r.is_success else ''))
    print('logout',c.post('/api/logout').status_code)

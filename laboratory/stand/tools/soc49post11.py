from soc49portal import client,login,p,json
from pathlib import Path
import datetime,uuid
now=datetime.datetime.now(datetime.timezone.utc)
folder=sorted(p.glob('w11-*/logs'))[-1]
with client() as c:
    login(c)
    for src,pattern in [('password','password*jsonl'),('usb','usb*jsonl')]:
        batch=[json.loads(line) for f in folder.glob(pattern) for line in f.read_bytes().splitlines()]
        label='qa11-'+uuid.uuid4().hex[:10]
        response=c.post('/api/admin/feeds',json={'asset':'qa-11','source':src,'days':1,'label':label})
        response.raise_for_status()
        with client() as sender:
            headers={'Authorization':'Bearer '+response.json()['token']}
            r=sender.post('/api/v1/events',json={'records':batch},headers=headers)
            print(src,'POST',r.status_code,len(batch))
            if r.status_code==200:
                results=r.json()['results']
                print('status',[(v['status'],v.get('quality','')) for v in results])
        print('revoke',c.delete('/api/admin/feeds/'+label).status_code)
    for v in ['accounts','usb']:
        r=c.get('/api/dashboard',params={'section':v,'asset':'qa-11'})
        print(v,r.status_code)
        if r.is_success:
            a=r.json()
            print('received',a['counts']['events'],[(x['quality'],len(x['data'].get('users',[])),x['data'].get('faults')) for x in a['states']])
    c.post('/api/logout')

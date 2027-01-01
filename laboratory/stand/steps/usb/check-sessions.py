from soc52portal import *
import json
from datetime import datetime,timezone
with client() as c:
 login(c)
 d=c.get('/api/dashboard',params={'section':'usb','asset':'arm-003','source':'usb','hours':6}).json()
 ss=[s for s in d['sessions'] if 'SOCQA481' in s['device']]
 print([(v['origin'],v['status'],v['seconds'],v['started']) for v in ss])
 c.post('/api/logout')
 assert len(ss)==2 and ss[1]['origin']=='present_on_start' and ss[1]['seconds'] is None and ss[0]['origin']=='connected' and ss[0]['seconds']>0
 assert ss[0]['device']==ss[1]['device'] and all(v['status']=='detached' for v in ss)
 base=p/'acceptance'
 assert not any((base/name).exists() for name in ('usb-sessions.json','usb-ids.json'))
 t=datetime.now(timezone.utc).isoformat()
 (p/'acceptance'/'usb-sessions.json').write_text(json.dumps({'at':t,'device':'QEMU read-only FAT','sessions':ss},indent=2),encoding='utf8')
 events=[dict(id=v[k]) for v in ss for k in ('start_id','end_id')]
 (p/'acceptance'/'usb-ids.json').write_text(json.dumps({'at':t,'rows':events},indent=2),encoding='utf8')

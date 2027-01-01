from soc52portal import *
from datetime import datetime,timezone
import json
with client() as c:
 login(c)
 d=c.get('/api/dashboard',params={'section':'usb','asset':'arm-003','source':'usb','hours':2}).json()
 ss=[x for x in d["sessions"] if "SOCQA481" in x['device']]
 assert len(ss)==1 and ss[0]['origin']=='present_on_start' and ss[0]['status']=='detached' and ss[0]['seconds'] is None
 st,=[x for x in d["states"] if "SOCQA481" in x['subject']]
 assert st['subject']=='device:'+ss[0]['device'] and st['event_id']==ss[0]['end_id'] and st['data']['model']=='QEMU QEMU HARDDISK USB Device' and st['data']['drives'] in (['D:'],[])
 assert st['data']['action']=='disconnected'
 c.post('/api/logout')
 dest=p/'acceptance/usb-metadata.json'
 with dest.open('x',encoding='utf8') as f:
    json.dump({'at':datetime.now(timezone.utc).isoformat(),'state':st,'initial':ss[0]},f,indent=2)
 print('ID, state, model, startup, no duration verified')

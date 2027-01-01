from readlab import *
import json,re,collections
loc=collections.Counter()
kinds=collections.Counter()
fields=set()
with path('/var/ossec/logs/archives/archives.json').open('rb') as f:
    for line in f.read(70000000).splitlines():
        try:row=json.loads(line.decode('utf8','replace'))
        except: continue
        where=row.get('location','')
        d=row.get('data',{})
        ag=row.get('agent',{}).get('id')
        log=row.get('full_log','')
        for category in ('password_audit_v2','usb_storage'):
            if category in d:
                kinds[(category,d[category].get('action',d[category].get('kind','')))] +=1
                fields.add((category,tuple(sorted(d[category]))))
                break
        if 'WinEvtLog' in where or log.startswith('WinEvtLog:'):
            loc['WinEvtLog']+=1
            if loc['WinEvtLog']<=1:print('legacy-fields',list(d.keys())[:14],re.sub('[^A-Za-z0-9():_ ]','?',log[:48]))
        if '%ASA-' in log:
            code=re.search('%ASA-([0-7]-[0-9]{6})',log)
            if code:loc['ASA-'+code[1]]+=1
        if 'win' in d:
            loc['EventChannel']+=1
            if loc['EventChannel']==1: print(list(d['win']['system'].keys()))
print('kinds',kinds.most_common(10))
print('loc',loc.most_common(15))
print('fields', {k:sorted(set(a for c,keys in fields if c==k for a in keys)) for k in ('password_audit_v2','usb_storage')})

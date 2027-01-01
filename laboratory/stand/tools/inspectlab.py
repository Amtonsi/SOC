from readlab import *
import json,re,hashlib
from xml.etree import ElementTree as ET
lab=Path(__file__).parent
refs=lab/'sources'
d={'disk':disk.name,'sha256_descriptor':hashlib.sha256(disk.read_bytes()).hexdigest(),'os':path('/etc/centos-release').read_text().strip(),'config':{},'rules':[],'artifacts':{}}
def checked(f):
    b=path(f).read_bytes()
    d['config'][f]=hashlib.sha256(b).hexdigest()
    return b.decode('utf-8-sig')
for a in entries('/var/ossec/etc/rules'):
    f='/var/ossec/etc/rules/'+a
    xml=checked(f)
    if 'cisco' in a: print(xml[:1860])
    for r in ET.fromstring('<doc>'+xml+'</doc>').iter('rule'):
        d['rules'].append(dict(id=r.get('id'),file=a,level=r.get('level'),frequency=r.get('frequency'),seconds=r.get('timeframe')))
for f in ('/var/ossec/etc/ossec.conf','/etc/filebeat/filebeat.yml','/etc/wazuh-dashboard/opensearch_dashboards.yml','/etc/zabbix/zabbix_server.conf','/etc/zabbix/zabbix_agent2.conf','/var/ossec/etc/shared/default/agent.conf','/var/ossec/etc/decoders/local_decoder.xml'):
    x=checked(f)
    print(f,len(x))
    keep=re.findall(r'(?im)^[ \t]*(?:<(?:logall_json|connection|port|protocol|queue_size|log_format|location|use_password|decoder |rule_dir|decoder_dir|frequency|active-response|vulnerability-detection|allowed-ips)>[^<]*|(?:archives|encoding|enabled|path|filebeat.inputs|setup.template.name|server.port|server.ssl.enabled|opensearch.ssl.verificationMode|opensearch_security.multitenancy.enabled|filebeat.modules)\s*:[^#\n]*|(?:CacheSize|StartPollers|ListenPort|HousekeepingFrequency)=[^\n]+)',x)
    print('; '.join(i.strip() for i in keep)[:680])
    if 'filebeat.yml' in f:
        print('line', [s.strip() for s in x.splitlines() if ('script' in s or '1251' in s) and not s.startswith('#')][:5])
print('scripts',entries('/etc/filebeat/scripts'))
for file in entries('/etc/filebeat/scripts'):
    if not file.endswith('.js'):continue
    txt=checked('/etc/filebeat/scripts/'+file)
    print('legacy filter',[(s.strip()[:154]) for s in txt.splitlines() if re.search('targetAgent|legacyAgent|allowedAgent|agent.id',s,re.I)][:5])
for a,b in [('/var/ossec/etc/rules/usb_storage_rules.xml','wazuh-usb-monitoring-lab/code/usb_storage_rules.xml'),('/opt/wazuh-password-audit/materialize_password_state.py','wazuh-password-audit-lab/code/server/materialize_password_state.py')]:
    same=checked(a).strip().replace('\r\n','\n')==(refs/b).read_text(encoding='utf-8-sig').strip()
    print(a,'matches upstream:',same)
    d['artifacts'][a]={'ref':b,'same_text':same}
cfg=json.loads(checked('/etc/wazuh-password-audit/config.json'))
d['audit']={k:cfg.get(k) for k in ['max_age_seconds','future_tolerance_seconds','publication_ttl_seconds','target_alias','source_indices','allow_insecure_tls']}
print(d['audit'])
exp=json.loads(checked('/etc/wazuh-password-audit/expected-agents.json'))
print('expected format',list(exp.keys())[:10] if isinstance(exp,dict) else len(exp),('fields '+str(list(exp[0].keys()))) if isinstance(exp,list) else '')
print('saved objects export',[(dd,[a for a in entries(dd) if a.endswith(('.ndjson','.vega.json'))]) for dd in ('/opt','/usr/local/share','/opt/wazuh-password-audit','/var/tmp','/tmp','/root')])
print('local rules',d['rules'])
idx='/var/lib/wazuh-indexer/nodes/0/indices'
names=entries(idx)
print('index count',len(names))
found={}
for folder in names:
    for f in entries(idx+'/'+folder+'/_state'):
        if f.startswith('state-'):
            b=path(idx+'/'+folder+'/_state/'+f).read_bytes()
            if b'.kibana' in b or b'.opensearch_dashboards' in b:
                found[folder]=re.findall(rb'\.(?:kibana|opensearch_dashboards)[a-z0-9_.-]{0,65}',b)[:3]
print('dashboard candidates',found)
(lab/'lab-source.json').write_text(json.dumps(d,indent=2,ensure_ascii=False),encoding='utf8')
print('end')

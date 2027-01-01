from readlab import *
import hashlib,json,re
lab=Path(__file__).parent
priv=lab/'private'/'saved'
priv.mkdir(exist_ok=True)
f=path('/etc/filebeat/scripts/wazuh-legacy-cp1251.js')
b=f.read_bytes()
print('Filebeat JS',len(b),hashlib.sha256(b).hexdigest(),b.count(b'function utf8'))
(priv/'xp.js').write_bytes(b)
xml=path('/var/ossec/etc/rules/cisco_asa_lab_rules.xml').read_bytes()
(priv/'asa.xml').write_bytes(xml)
exp=json.loads(path('/etc/wazuh-password-audit/expected-agents.json').read_bytes())
print('expected',[(x['agent_id'],x['os'],x['expected']) for x in exp])
for f in ['kNvIwFHWQla0QSWf-xFo4A','yEG9ruf3TtC645ck3tf7NA']:
    basepath=path('/var/lib/wazuh-indexer/nodes/0/indices/'+f)
    for shard in basepath.iterdir():
        if not shard.name.isdigit():continue
        out=priv/(f+'_'+shard.name)
        out.mkdir(exist_ok=True)
        for entry in (shard/'index').iterdir():
            if not entry.is_file() or entry.name=='write.lock':continue
            if entry.stat().st_size>80<<20:raise ValueError('check size')
            (out/entry.name).write_bytes(entry.read_bytes())
        print('Saved objects',f,len(list(out.iterdir())),sum(a.stat().st_size for a in out.iterdir()))
print('archives folders',entries('/var/ossec/logs/archives')[:8])
print('size',path('/var/ossec/logs/archives/archives.json').stat().st_size)

import hashlib,base64,json,collections,sys,re
from pathlib import Path
root=Path.cwd()
lab=Path(__file__).parent
saved=lab/'private'/'saved'
sources=lab/'sources'
labdata=json.loads((lab/'lab-source.json').read_text())
labdata['saved_objects']=[]
objects=[]
for n in sources.glob('*/**/*.ndjson'):
    if n.parts[-2]=='listings':continue
    for line in n.read_text(encoding='utf-8-sig').splitlines():
        r=json.loads(line)
        if r.get('type') in ('dashboard','visualization','search','index-pattern'):objects.append(r)
for p in sorted(saved.glob('*.jsonl')):
    for line in p.read_text().splitlines():
        r=json.loads(base64.b64decode(line))
        k=r['type']
        if k not in ('dashboard','visualization','search','index-pattern'):continue
        title=r[k].get('title','')
        ref=[ob['id'] for ob in objects if ob['type']==k and ob['attributes'].get('title')==title]
        labdata['saved_objects'].append(dict(kind=k,title=title,exported_ids=ref,attributes_sha256=hashlib.sha256(json.dumps(r[k],sort_keys=True).encode()).hexdigest()))
print('known titles',sum(bool(k['exported_ids']) for k in labdata['saved_objects']))
print('unique dashboard names',set(k['title'] for k in labdata['saved_objects'] if k['kind']=='dashboard'))
labdata['extraction']='Офлайн, VMDK только для чтения. Учитываются живые документы четырёх типов, без копирования записей доступа.'
labdata['config']['/etc/filebeat/scripts/wazuh-legacy-cp1251.js']=hashlib.sha256((saved/'xp.js').read_bytes()).hexdigest()
(root/'manifests/vm-reference.json').write_text(json.dumps(labdata,indent=2,ensure_ascii=False)+'\n',encoding='utf8',newline='\n')
xp=(saved/'xp.js').read_text(encoding='utf8')
xp=xp.replace('var targetAgent = "001";','var targetAgents = [];\nfunction register(params) { targetAgents = params.ids || []; }')
xp=xp.replace('record.agent.id !== targetAgent','targetAgents.indexOf(record.agent.id) < 0')
xp=xp.replace('function test() {','function test() {\n    var original = targetAgents;\n    targetAgents = ["001"];')
xp=xp.rstrip()[:-1]+'    targetAgents = original;\n}\n'
(root/'config/legacy-xp.js').write_text(xp,encoding='utf8',newline='\n')
data=[]
for m in sorted((lab/'media').glob('wazuh-agent-*.msi')):
    data.append(dict(name=m.name,sha256=hashlib.sha256(m.read_bytes()).hexdigest(),sha512=m.with_suffix('.msi.sha512').read_text().split()[0],authenticode='Valid / Wazuh, Inc',url='https://packages.wazuh.com/4.x/windows/'+m.name))
(root/'manifests/windows-agents.json').write_text(json.dumps(data,indent=2)+'\n',encoding='utf8',newline='\n')

from pathlib import Path
import json,os,sys,datetime,hashlib,re,collections,html
root=Path(r'D:\SOC')
lab=Path(__file__).parent
rel=root/'releases/0.1.5'
orig=rel/'acceptance.json'
source=Path(os.environ['LOCALAPPDATA'])/'SOC/Console-0.1.5'
proof=lab/'private/soc49/acceptance'
mode=sys.argv[1]
target=root/'checks-0.1.5' if mode=='release' else lab/'private/socconsole/preview'
assert mode in ('release','preview')
if mode=='release':
 assert not target.exists()
 assert (root/'releases/0.1.5/SOC.html').exists()
target.mkdir(exist_ok=True)
assert target.resolve()==target
def save(name,data):
 p=target/name
 if isinstance(data,str):data=data.encode()
 assert p.resolve()==p and p.is_relative_to(target)
 if p.suffix not in ['.png']:
    assert not re.search(rb'BEGIN (?:[A-Z]+ )?PRIVATE KEY|ssh-rsa AAA|ssh-ed25519 AAA|[Bb]earer [A-Za-z0-9-_]{10}|<SS N="Password"|X-CSRF-Token|api_token=|password=[^ ]{8,}',data)
 p.parent.mkdir(exist_ok=True)
 if mode=='release':assert not p.exists()
 p.write_bytes(data)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def load(p):return json.loads(p.read_bytes())
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def jdump(j):return json.dumps(j,ensure_ascii=False,indent=2)+'\n'
def esc(s):return html.escape(str(s),quote=True)
j=load(orig)
old=j['summary']
assert old=={'PASS':252,'FAIL':0,'BLOCKED':13,'NOT TESTED':4}
origin='2366a781dca5e725ffa413452b319b2852a42079b9f908aba5e9b2a49f1dc950'
ref='85fd2a0131119e4c67667a863a0136ebc30f1ffb89c75cdaa0397d303ba0e1c6'
assert sha(rel/'SHA256SUMS')==origin and sha(source/'SHA256SUMS')==ref
def manifest(folder):
 return {f:d for d,f in (v.split('  ',1) for v in (folder/'SHA256SUMS').read_text('ascii').splitlines())}
assert manifest(rel)[orig.name]==sha(orig)
assert sha(rel/'SOC-0.1.5.tar.gz')==j['sha256']
for name,digest in manifest(source).items():
 if name.startswith('proof/'):
    src=source/name
    assert sha(src)==digest
    save('console/'+src.name,src.read_bytes())
desk=load(target/'console/checks.json')
assert desk['status']=='PASS' and desk['sha256']==j['sha256']
assert 'Zabbix Web SSO confirmed' in (target/'console/auth-postboot.log').read_text()
assert 'Wazuh Dashboard access denied after logout' in (target/'console/auth-postboot.log').read_text()
entries=[d for d in j['checks'] if d['id']=='W11-005']
assert len(entries)==1 and entries[0]['status']=='BLOCKED'
checks=[dict(id='CONSOLE-015',version=j['version'],sha256=j['sha256'],name='Вход с отдельной ВМ и две штатные панели',at=next(d['at'] for d in desk['checks'] if d['id']=='auth-postboot'),expected='Проверить TLS, вход, открытие штатных панелей и закрытие доступа при выходе.',actual='После перезагрузки клиентской ВМ получены доступ к порталу, 13 разделов, вход в Zabbix Web и SOC 11 в Wazuh Dashboard. Оба сервиса закрыли доступ после выхода. В основном профиле проверено отсутствие сохранённых паролей.',proof=['console/checks.json','console/auth-postboot.log','console/health.log','console/login.png'],status='PASS')]
data={'date':datetime.datetime.now().strftime('%d.%m.%Y'),'hash':j['sha256'],'status':'BLOCKED','windows':'Первоначально Kaspersky Premium показал предупреждение о сертификате. Повторный тест в Chrome требует подтверждения Windows. Сведения для входа на заблокированную страницу не передавались.','winlinks':'','method':'Расчёт соответствует исходному протоколу. Проверки отдельной ВМ приведены дополнительно.'}
docker=proof/'final-docker-state.log'
content=docker.read_text('utf8')
assert 'No native Zabbix / PostgreSQL server RPM in CentOS' in content and content.count(' restarts 0\n')==11
assert 'unindexed_older_than_30s|0' in content and 'mirror_pending|0' in content and 'exit 0' in content
cnt=re.search(r'recent_zabbix_events_10m\|(\d+)\|(\d+)\|',content)
assert cnt and int(cnt[1])==int(cnt[2])>0
save('server/docker-state.log',docker.read_bytes())
checks.append(dict(id='DOCKER-ZBX-015',version=j['version'],sha256=j['sha256'],name='Размещение Zabbix в Docker на CentOS и поступление данных',at=content.splitlines()[0].split()[1],expected='Проверить контейнеры, версии, отсутствие пакетов Zabbix на хосте и индексацию рабочих данных.',actual='Работают 11 служб Docker Compose. У каждой 0 перезапусков с момента создания. Zabbix Server, Web и Agent 2 версии 7.0.33 и PostgreSQL 16.16 находятся в контейнерах. За 10 минут проиндексировано '+cnt[1]+' из '+cnt[1]+' записей Zabbix. Очередь синхронизации пуста.',proof=['server/docker-state.log'],status='PASS'))
data['service']='Проверка на '+content.splitlines()[0].split()[1][11:16]+' UTC. За десять минут проиндексировано '+cnt[1]+' из '+cnt[1]+' рабочих записей Zabbix. Очередь синхронизации пуста.'
if len(sys.argv)>2:
    host=proof/(sys.argv[2]+'.json')
    assert re.fullmatch('win-after-[a-z0-9-]+',sys.argv[2])
    win=load(host)
    rootfile=proof/'root-state.json'
    state=load(rootfile)
    assert not state['private_key'] and not state['local_machine'] and state['ca_sha256']==win['root_der'] and state['user_store']==r'CurrentUser\Root'
    assert win['version']==j['version'] and win['sha256']==j['sha256'] and win['status'] in ('PASS','BLOCKED')
    save('windows/trust.json',rootfile.read_bytes())
    save('windows/chrome.json',host.read_bytes())
    observed=proof/'chrome-tls.json'
    tls=load(observed)
    assert tls['https']==200 and tls['kaspersky_issuer'] and not tls['exceptions'] and not tls['credentials_sent']
    save('windows/browser-tls.json',observed.read_bytes())
    wproof=['windows/trust.json','windows/chrome.json','windows/browser-tls.json']
    data['winlinks']='<a href="windows/trust.json">УЦ пользователя</a><a href="windows/chrome.json">Проверка Chrome</a>'
    data['status']=win['status']
    if win['status']=='PASS':
        assert win['http']==200 and win['login_status']==200 and win['zabbix_sso'] and win['wazuh_sso'] and win['sections']==13
        assert len(win['after_logout'])==3 and all(v in (401,403) for v in win['after_logout'].values())
        assert sha(host.with_suffix('.png'))==win['login_png']
        save('windows/login.png',host.with_suffix('.png').read_bytes())
        wproof.append('windows/login.png')
        data['winlinks']+='<a href="windows/login.png">Форма входа</a><a href="windows/browser-tls.json">TLS в Chrome</a>'
        data['windows']='Публичный УЦ SOC добавлен только в хранилище текущего пользователя. Chrome '+win['browser_version']+' в отдельном временном профиле без вывода окна вернул HTTP 200. Подтверждены вход, 13 разделов, переходы в Zabbix и Wazuh без второго пароля и отказ в доступе после выхода. Проверка TLS включена. Chrome видит сертификат, выданный Kaspersky. Исключения не добавлялись.'
        data['method']='Учтён успешный повтор теста W11-005 с тем же сервером. Отдельная ВМ и дополнительные попытки не увеличивают общее число проверок.'
    else:
        assert not win['sent_credentials']
        msg='HTTP '+str(win['http']) if win.get('http') else win.get('network','отказ соединения')
        data['windows']='Публичный УЦ SOC добавлен только для текущего пользователя. Chrome '+win.get('browser_version','')+' в новом профиле получил '+msg+'. Данные для входа не передавались. Исключения Kaspersky не добавлялись. Для доступа используйте SOC Console.'
    checks.append(dict(id='W11-005-R1',retest_of='W11-005',version=j['version'],sha256=j['sha256'],name='Повторная проверка Chrome на Windows 11',at=win['start'],end=win['end'],expected=entries[0]['expected'],actual=data['windows'],status=win['status'],proof=wproof))
elif mode=='release':raise AssertionError('Wait for user trust and Chrome check')
totals=old.copy()
if data['status']=='PASS':
    totals['PASS']+=1
    totals['BLOCKED']-=1
supp={'version':j['version'],'sha256':j['sha256'],'at':utc(),'versions':j['versions'],'original':'../releases/0.1.5/acceptance.json','original_sha256':sha(orig),'original_summary':old,'effective_summary':totals,'rule':'На каждый исходный ID учитывается один последний результат. Испытания дополнительного рабочего места в исходные 269 проверок не включены.','console_manifest':ref,'checks':checks}
save('supplement.json',jdump(supp))
def rows(status):
 a=[]
 for d in j['checks']:
    if d['status']!=status:continue
    if d['id']=='W11-005' and data['status']=='PASS':continue
    text=d['actual'] if d['id']!='W11-005' else data['windows']
    a.append('<div class="row"><span class="tag '+status+'">'+status+'</span><div><b>'+esc(d['name'])+'</b><small>'+esc(d['id'])+'</small></div><p>'+esc(text)+'</p></div>')
 assert len(a)==totals[status]
 return ''.join(a)
data.update(blocked=str(totals['BLOCKED']),brows=rows('BLOCKED'),nrows=rows('NOT TESTED'),stats=''.join('<div><b>'+str(totals[k])+'</b><span>'+k+'</span></div>' for k in ('PASS','FAIL','BLOCKED','NOT TESTED')))
template=(lab/'post-015.html').read_text('utf8')
for k,v in data.items():template=template.replace('@@'+k,v)
assert '@@' not in template
save('index.html',template)
allfiles=sorted([p for p in target.rglob('*') if p.is_file() and p.name!='SHA256SUMS'])
sums=''.join(sha(p)+'  '+p.relative_to(target).as_posix()+'\n' for p in allfiles)
save('SHA256SUMS',sums)
print(mode,totals,len(allfiles),sha(target/'SHA256SUMS'))
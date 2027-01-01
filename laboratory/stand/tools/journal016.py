"""Assemble a local QA journal from checked files for this EXACT archive. No live secrets."""
import sys,os,json,re,collections,hashlib,shutil,datetime as dt,ast
from pathlib import Path
lab=Path(__file__).resolve().parent
priv=lab/'private'
logs=priv/'ops016'
output=Path(sys.argv[1]).resolve()
archive=output/'SOC-0.1.6.tar.gz'
if output.parent==priv:
    suffix=output.name.removeprefix('candidate016')
    assert re.fullmatch("[a-z]{1,3}",suffix)
    proof=priv/('draft-proof016'+suffix)
else:
    assert output==Path(r'D:\SOC\releases\0.1.6')
    suffix=sys.argv[2]
    proof=output/'proof'
    assert proof.is_dir() and proof.resolve()==proof
repo=Path.cwd()
assert (repo/'VERSION').read_text().strip()=='0.1.6'
proof.mkdir(exist_ok=True)
assert not proof.is_symlink() and not proof.is_junction()
def get(p):return json.loads(p.read_bytes())
def read(p):return p.read_text(encoding='utf-8-sig')
def h(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def utc(v):return dt.datetime.fromisoformat(v).astimezone(dt.timezone.utc).isoformat(timespec="seconds")
def stamp(p):return dt.datetime.fromtimestamp(p.stat().st_mtime,dt.timezone.utc).isoformat(timespec='seconds')
def when():return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')
sha=h(archive)
assert sha==h(priv/('candidate016'+suffix)/archive.name) and read(archive.with_suffix('.gz.sha256')).strip()==sha+'  '+archive.name
offline="53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7"
synthetic="Автотесты · изолированные данные"
real="Сервер · CentOS и Docker"
network="Сеть · лабораторные устройства"
machine="АРМ · лабораторная ОС"
ui="Браузер · стенд"
sim="Сервис · синтетические данные"
ops="Эксплуатация · сохранность данных"
limit="Границы проверки"
records=[]
versions={"SOC":"0.1.6"}
known={}
def given(name,data,at=None):
    assert re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]+",name) and ".." not in name
    assert name not in known,name
    safe=data if isinstance(data,bytes) else (json.dumps(data,ensure_ascii=False,indent=2)+'\n').encode('utf8')
    if name.endswith((".txt",".md",".log",".json",".csv")):
        txt=safe.decode("utf-8-sig")
        if re.search(r'(?i)-----BEGIN (?:[A-Z]+ )?PRIVATE KEY|[\w-]{27,}\.[\w-]{21,}\.[\w-]{20,}|(?:passw(?:or)?d|token|secret|api.key|authorization|bearer|cookie|credential)\b[\" \t]*[:=][ \t\"\x27]*[a-z0-9+/_.-]{4,}|[:/]//\S+:\S+@|\b[a-z0-9+/=]{98,}\b|[A-Z]:[\\/]Users[\\/]|Amtonsi',txt):
            raise ValueError("Review private content "+name)
    assert 0<len(safe)<=32*1024**2
    path=proof/name
    if path.exists():
        assert not path.is_symlink() and not path.is_junction() and path.read_bytes()==safe, name
    else:
        with path.open('xb') as f:f.write(safe)
    known[name]=at or stamp(path)
    return name
def attach(p,name=None,at=None):
    title = name or p.name
    if title.endswith('.jsonl'):
        title += '.log'
    return given(title,p.read_bytes(),at or stamp(p))
def logged(node,label,check=(),status=0):
    path=logs/(node+'-'+label+'.log')
    lines=read(path)
    match=re.search(r'^end ([\dT:+Z.-]+)(?: elapsed [0-9.]+)? exit (-?\d+)\s*$',lines)
    if not match:match=re.search(r'(?m)^end ([\dT:+Z.-]+)(?: elapsed [0-9.]+)? exit (-?\d+)\s*\Z',lines)
    assert match and int(match[2])==status,(path.name,status)
    assert all(k in lines for k in check),path.name
    return attach(path,at=match[1])
def add(id,typ,name,want,got,files,status="PASS",at=None):
    if isinstance(files,str):files=files.split()
    assert files and all(f in known for f in files) and len(files)==len(set(files)),(id,files)
    assert not any(item['id']==id for item in records),id
    assert all(f not in name+want+got for f in ("Amtonsi","labuser"))
    records.append(dict(id=id,at=utc(at or known[files[0]]),name=name,expected=want,actual=got,proof=['proof/'+x for x in files],version="0.1.6",sha256=sha,status=status,**{'class':typ}))
def unit():
    # Reuse the names and criteria of repeated test methods only. Verify this execution independently.
    old=get(Path(r'D:\SOC\releases\0.1.5\acceptance.json'))
    captions={re.search(r' Строка test_(\w+)\.$',x['actual'])[1]:(x["name"],x["expected"]) for x in old["checks"] if x["id"].startswith("TEST-")}
    new=get(lab/'new16-captions.json')
    path=logged("49",suffix+"-suite",("\nOK\n",))
    lines=read(proof/path)
    items=re.findall(r'^test_(\w+) \(([\w.]+)\) \.\.\. (.*?)(?=^test_|^-------)',lines,flags=re.M|re.S)
    assert len(items)==len(set(x[0] for x in items))==int(re.search(r'Ran (\d+) tests',lines)[1])
    assert len(set(x[0]for x in items))==len(captions)+len(new)
    for i,(key,location,trail) in enumerate(items,1):
        assert trail.strip().endswith("ok") and location.endswith(".test_"+key)
        if key in captions:
            title,want=captions[key]
            detail="Проверки сценария выполнены в изолированной среде. "
        else:
            title,want,detail=new[key]
            detail+=" "
        add("TEST-%03d"%i,synthetic,title,want,detail+"Строка test_"+key+".",path)
    src=logs/("49-preview-"+sha[:12]+".log")
    assert sha[:12] in read(src)
    image=re.search(r"soc/platform:0\.1\.6-[a-f0-9]{16}",read(src))[0]
    versions["Образ приложения"]=image
    assert image in lines
    f=logged("49",suffix+"-build-preview",(image,'Ran 4 tests','uid 11000','modern 11','linux 6','xp 34','XP factory defaults 2b3a4ea671f5708e57c5a858c6ea686764f6477bbfa75cf4812952e5c3bb77ef','win7 11'))
    add("PKG-001",real,"Сборка без внешней сети","Собрать приложение из проверенного архива. Подготовить четыре комплекта с локального носителя.","Получен образ "+image+". Приложение запущено с UID 11000. Включены установщики Windows 10/11, 7, XP и Linux RPM. Пройдены четыре проверки локального кэша.",[f,attach(src)])
    f=logged("49",suffix+"-manager",(image,"Wazuh Manager 4.14.12","4 unique agents","duplicate rejected","private keys absent from export","OK"))
    add("AUTO-001","Живой Wazuh Manager · тестовые регистрации","Регистрация через отдельную роль Wazuh","Создать четыре удостоверения без пересоздания существующего агента. Проверить запрет повторного запроса.","Менеджер 4.14.12 подтвердил четыре разных ID. Повтор отвергнут. В выгрузке отсутствуют ключи.",f)
    f=logged("49",suffix+"-monitor",(image,"Zabbix 7.0.33","one host","one binding","stream=1","\nOK\n"))
    seconds=re.search(r'stream=1 · seconds (\d+)',read(proof/f))[1]
    add("AUTO-002","Живой Zabbix · тестовый поток","Автоматический узел Zabbix","Проверить LLD, наличие единственной привязки и получение данных через внутренний Agent 2.","Zabbix 7.0.33 создал один узел. Связь проверена, индикатор потока равен 1. Время ожидания "+seconds+" с.",f)
    path=priv/("guide016"+suffix)/"guide-qa.json"
    q=get(path)
    doc=priv/("candidate016"+suffix)/"SOC.html"
    assert h(doc)==q["guide"] and q["structure"]["bytesOK"] and not q["errors"] and not q["structure"]["missing"]
    assert len(q["sizes"])>=7 and all(x==y==z for x,y,z in q["sizes"]) and q["night"] and q["search"] and q["menu"]
    f=attach(path,at=q["at"])
    add("DOC-001",ui,"Руководство в составе архива","Открыть локальную версию в Chrome. Проверить ссылки, поиск и вид на нескольких ширинах.","Проверены 18 глав, 14 профилей, три схемы, листинг и семь размеров окна. Ссылки ведут к нужным разделам, горизонтального переполнения нет.",f)
    versions["Chrome · руководство"]=q["browser"]
    f=attach(logs/(suffix+'-field-tests.log'))
    data=read(proof/f)
    assert "\nOK" in data
    assert 'Ran 40 tests' in data and 'OK (skipped=1)' in data and 'Linux file descriptors' in data
    add("PKG-002","Windows · автономные инструменты","Служебные утилиты Windows","Проверить комплект эксплуатационных инструментов в Windows, отдельно учесть тесты Linux.","Выполнено 39 из 40 проверок. Проверка чтения через файловый дескриптор Linux пропущена в Windows и проверяется на CentOS в рамках FIM-004.",f)

def session_job(node,phase,release="0.1.6"):
    root=priv/("soc"+node)/"acceptance"/phase
    meta=get(root/"final.json")
    assert meta["version"]==release and meta["phase"]==phase and re.fullmatch(r"[a-f0-9]{10}",meta["tag"])
    path=root/("live-"+meta["tag"]+".json")
    trace=get(path)
    assert len(trace)==meta["steps"] and all(x["version"]==release and x["test"]!="error" for x in trace)
    assert trace[-1]["test"]=="logout" and trace[-1]["after"]==401
    exported=[]
    for check in trace:
        copy=dict(check)
        if "cookie" in copy:
            assert check["test"]=="access" and check["cookie"] is True
            copy["cookie_flags_checked"]=copy.pop("cookie")
        exported.append(copy)
    f=given(path.name,exported,meta["end"])
    return root,trace,f,meta["tag"]
def keyed(trace):
    out={x['test']:x for x in trace}
    assert len(out)==len(trace)
    return out
def extra_job(root,mode,tag,release="0.1.6"):
    file=root/(mode+"-"+tag+".json")
    body=get(file)
    assert body["version"]==release and body["tag"]==tag
    return body["result"],attach(file,at=body["at"])
def syslog_proof(node,phase,release="0.1.6"):
    root,trace,f,tag=session_job(node,phase,release)
    u=keyed(trace)["syslog"]
    check,ix=extra_job(root,"syslog-check",tag,release)
    assert u["transport"]=={"syslog-tls":3,"syslog-tcp":2,"syslog-udp":1}
    assert u["tls"] in ("TLSv1.3","TLSv1.2") and len(set(u["event_ids"]))==6 and u["synthetic"]
    assert check==dict(accepted=6,indexed=6,quarantined=1,body=0,digest=u["malformed_sha256"])
    assert u["udp"]["udp_socket_drops"]==u["udp"]["dropped"]==0 and u["udp"]["udp_buffer_bytes"]>=4194304
    return u,[ix,f]

def confirm_intake(node,label="config-check"):
    directory=priv/("soc"+node)/"acceptance"/label
    cfg=get(directory/"api.json")
    assert cfg["version"]=="0.1.6" and cfg["host"]=="10.77.40."+node
    assert cfg["manual"]==4 and cfg["before"]==cfg["after"] and cfg["after_logout"]==401
    assert cfg["media"]==dict.fromkeys(["modern","win7","xp","linux"],True)
    assert set(cfg["templates"])=={"SOC-generic.cfg","SOC-ios.cfg","SOC-asa.cfg"}
    f=attach(directory/"api.json",node+"-"+label+".json",cfg["at"])
    files=[f]
    for name,sha in cfg['templates'].items():
        src=directory/name
        assert h(src)==sha and cfg['host'] in read(src) and '514' in read(src)
        files.append(attach(src,node+"-"+name+".txt"))
    return cfg,files
def prior_guard(node,label):
    data=logged(node,label,("OK","identical True"))
    body=read(proof/data)
    assert "identical False" not in body
    matches=re.findall(r'(?m)^(\w+) current (\d+) verified (\d+) identical True ([a-f0-9]{64})$',body)
    assert len(matches)>=8
    rows={k:int(n) for k,t,n,h in matches}
    assert rows['idx_events']==rows['event']>0 and rows['idx_incidents']==rows['incident']>0 and rows['ca']==1
    return rows,data

def installation(node,old):
    prev='0.1.5' if old else '0.1.6'
    digest="ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f" if old else sha
    when=logs/(node+"-clock-start.json")
    clock=get(when)
    assert clock['host']=="soc"+node and abs(clock["after_s"])<0.25
    delay="Отклонение до сверки %g с, после сверки %g с."%(clock['before_s'],clock['after_s'])
    media=logged(node,'media-'+('015' if old else '016'),('SOC-'+prev+'.tar.gz: OK','offline/SHA256SUMS: OK','Комплект проверен 182'))
    host=logged(node,'bootstrap',("docker-ce-29.10.2","docker-compose-plugin-5.8.1","name=selinux","Enforcing"))
    preview=logged(node,'preview',("SOC "+prev,"Preview no changes",digest,"manual routes 4 initial inventory 4"))
    install=logged(node,'fresh-install',('Install elapsed','Enforcing','/etc/soc/certs/edge-ca.pem'))
    seconds=int(re.search(r'Install elapsed (\d+) seconds',read(proof/install))[1])
    if old:
        add('UPG-001',ops,'Исходная версия для обновления','Установить 0.1.5 из предыдущего выпуска на чистую ВМ .59 стандартного профиля без внешнего шлюза.','Проверены '+digest+' и 182 файла комплекта. Предварительный просмотр сохранил исходное состояние. Установлены 11 служб за '+str(seconds)+' с. '+delay,[install,preview,media,host,attach(when)])
        versions["Исходная версия для обновления"]="0.1.5"
    else:
        add('BOOT-001',real,'Время сервера','Проверить часы до создания сертификатов и первого рабочего события.',delay,attach(when,at=clock["at"]))
        add('BOOT-002',real,'Автономный носитель','Проверить архив, VMware Tools и комплект с повторной сверкой на гостевой ОС.','Проверены 182 файла и контрольные суммы двух ведомостей. Проверка комплекта из каталога /opt/offline выполнена на новой ВМ .52.',media)
        add('BOOT-003',real,'Подготовка Docker','Установить Docker и Compose штатным установщиком на чистую CentOS Stream 10. Проверить файрвол и SELinux.','Docker CE 29.10.2 и Compose 5.8.1 установлены из локального комплекта. Проверены активные firewalld, kdump и VMware Tools, действуют seccomp и SELinux Enforcing.',host)
        add('BOOT-004',real,'Предварительный просмотр','Применить два профиля площадок и пять сетевых профилей на этапе расчёта. Не создавать рабочее состояние.','Проверены настройки, доступное место и контрольная сумма сборки. После просмотра рабочий каталог конфигурации и контейнеры отсутствовали.',preview)
        add('BOOT-005',real,'Установка с заданными учётными записями','Применить предварительно проверенную конфигурацию с учётными записями оператора SOC и Zabbix.','Первый запуск и штатные проверки завершились за %d с. Установлены 11 контейнеров. Использован защищённый файл локальных реквизитов.'%seconds,install)
        versions.update({"ОС сервера":"CentOS Stream 10 x86_64","Docker CE":"29.10.2","Docker Compose":"5.8.1"})
def boot_result(node,group,title,label='restart'):
    files=[]
    boots=set()
    for part in ('before','reboot','after'):
        f=logged(node,label+'-'+part,() if part=="reboot" else ('Enforcing','0.1.6','11 компонентов','PostgreSQL 16.16','7.0.33','v4.14.12',versions["Образ приложения"]))
        files.append(f)
        if part!='reboot':
            boot,=re.findall(r'(?m)^[a-f0-9-]{36}$',read(proof/f))
            boots.add(boot)
    assert len(boots)==2
    add(group,ops,title,'Выполнить штатную перезагрузку CentOS, проверить ID загрузки, запуск служб, сетевые ограничения, TLS и состояние приложений.','ID загрузки изменился. Все 11 контейнеров запущены, проверены версии, сертификат и права. Сохранились режим Enforcing и работа предписанных служб.',list(reversed(files)))
    versions.update({"PostgreSQL":"16.16","Wazuh":"4.14.12","Zabbix":"7.0.33"})
def verified_items(name):
    body=read(proof/name)
    rows=re.findall(r'(?m)^(\w+) current \d+ verified (\d+) identical True ([a-f0-9]{64})$',body)
    mapped={k:(int(n),digest) for k,n,digest in rows}
    assert set(mapped)==set("event raw_event incident evidence idx_events idx_incidents asset audit ca cisco_live enabled_agents saved_view timeline".split()) and len(rows)==len(mapped)
    return mapped

def update_report(node,n):
    f=logged(node,suffix+'-install-preview',('Aliases 514 UDP and TCP','No changes in CA','0.1.5 → 0.1.6'))
    first,stamp=prior_guard(node,'old-state')
    verified,proof_after=prior_guard(node,'after')
    assert first==verified
    assert verified_items(stamp)==verified_items(proof_after)
    run=logged(node,'upgrade',('Upgrade took','Active '+versions["Образ приложения"],'Verified agent media','.tar.gz: OK'))
    secs=int(re.search(r'Upgrade took (\d+) seconds',read(proof/run))[1])
    cfg,templates=confirm_intake(node)
    delta=cfg["intake"]
    assert len(delta)>=8 and all(d["before"] is None for d in delta)
    assert all(d['path'].startswith("/site.json/onboarding/") or d["path"]=="/site.json/sources/syslog" for d in delta)
    place="сервер ."+node
    add("UPG-%03d"%n,ops,"Переход с 0.1.5 на 0.1.6 · "+place,"Сверить настройки с расчётом, сохранить старый каталог, проверить резервную копию и 11 служб.","Обновление заняло %d с. Старый код сохранён. Проверены SHA-256 архива, конфигурация, образ, права закрытых файлов и сохранность сертификата УЦ."%secs,[run,f,proof_after])
    add("UPG-%03d"%(n+1),ops,"Сохранность истории · "+place,"Сопоставить идентификаторы, контрольные суммы событий и исходных сообщений, ссылки на инциденты, доказательства и поиск в Wazuh Indexer.","Данные до и после обновления совпали. События — %(event)d, исходные сообщения — %(raw_event)d, инциденты — %(incident)d, строки хронологии — %(timeline)d, карточки — %(asset)d, привязки доказательств — %(evidence)d. Все исходные идентификаторы найдены в индексах."%first,[proof_after,stamp])
    add("UPG-%03d"%(n+2),real,"Журнал применённых изменений · "+place,"Сверить запись об изменениях с фактически применёнными параметрами. Проверить три файла устройства и пакеты АРМ.","Доступна единая запись с %d изменениями полей в /site.json/onboarding и /site.json/sources/syslog. Остались четыре ручных маршрута. Выгружены шаблоны IOS, ASA и параметры Syslog. Доступны четыре комплекта АРМ."%len(delta),templates)

def history():
    fail=logged("58","d-actual-version",("observed 61 different ['VERSION']","version file 0.1.6 container 0.1.5"))
    assert read(proof/fail).count("version file 0.1.6 container 0.1.5")==3
    p=priv/'soc58/acceptance/renewed-syslog/live-e4762bf056.json'
    s=get(p)
    old="8541df50319ec08b285029fd9ed19532c92f64c9b1101520746c4d17c5f277ca"
    assert h(priv/"candidate016d"/archive.name)==old!=sha
    assert [x['test'] for x in s]==['access','syslog','logout'] and all(x['version']=='0.1.5' for x in s)
    case=given("early-candidate-failure.json",dict(version="0.1.6",sha256=old,status="FAIL",test="Версия API после обновления на .58",at=s[0]['at'],
        expected="API и три службы сообщают 0.1.6.",actual="На диске 0.1.6, в кэшированном слое образа остался VERSION от 0.1.5. Отклонено до установки на основной сервер.",
        client_trace_sha256=h(p),actual_version=s[0]['version'],report=fail),s[0]['at'])
    corrected=logged("58","e-stale-test",("Rejected cached image","Rejected active stack","/app/VERSION","Files 61","Version 0.1.6 verified in rebuilt and cached image"))
    assert read(proof/corrected).count("Проверены файлы образа SOC 61")==2
    add("FIX-001",ops,"Контроль состава образа при обновлении","Выявить прежний файл VERSION в кэше и в работающих службах. Заново собрать образ и проверить все файлы приложения.","Предварительная сборка "+old[:12]+" отклонена. Проверка отвергла старый образ и действующий стек. В заново собранном образе и при повторном использовании кэша совпал весь набор из 61 файла, включая VERSION.",[corrected,case,fail])
    prev=logs/'candidate-e'
    old=h(priv/'candidate016e'/archive.name)
    assert old=='a19ee09a18cb626838049cfda2b9ff2bfa548593832cc67ed42ed142c44c509f' and old!=sha
    for fname,markers in [('52-dual-auth-e.log',['paired|2|1|2','auth.success|journald','auth.success|/var/log/secure']),('52-archive-parity-e.log',['Actual distinct archived SSH logins 5', "Replay 1 [('accepted', 2), ('duplicate', 3)]","Replay 2 [('duplicate', 5)]","Verification transaction rolled back"]),('53-dual-auth-change.log',['Merge journald log configurations','active'])]:
        content=read(prev/fname)
        assert all(k in content for k in markers) and content.strip().endswith("exit 0")
    er=read(prev/"52-rotation.log")
    assert er.strip().endswith("exit 1")
    def oldcase(fname,case,expected,actual):
        file=prev/fname
        return dict(version="0.1.6",sha256=old,status="FAIL",test=case,at=stamp(file),expected=expected,actual=actual,trace_sha256=h(file))
    given("superseded-linux-trials.json",[
        oldcase('52-dual-auth-e.log','Один вход по SSH','Одно сообщение об успешной аутентификации.','Два источника передали одинаковую запись в течение 52 мс. Изменены оба шаблона RPM.'),
        oldcase('52-archive-parity-e.log','Разные сообщения архива с общим ID','Обработать все пять разных входов.','Прежний ключ учитывал только три из пяти сообщений. Исправленный обработчик в диагностической транзакции принял две пропущенные строки и затем отклонил все пять повторов. Транзакция отменена.'),
        oldcase('52-rotation.log','Первая подготовка сценария ротации','Передать параметры пакетного режима.','В сценарии испытаний пропущен параметр Zabbix. Вызов остановился до применения. В изменённом сценарии параметр передаётся с закрытого файла.')
    ],stamp(prev/'52-archive-parity-e.log'))
    for i in ('TEST-',):
        checks=[r for r in records if r['id'].startswith(i) and ('test_single_journal_for_overlapping_auth_sources.' in r['actual'] or 'test_wazuh_shared_id_preserves_distinct_rows_and_rejects_replay.' in r['actual'])]
    assert len(checks)==2
    add('FIX-002',synthetic,'Разделение разных записей архива','Повторить два регрессионных теста после отказа от предыдущего кандидата. Сравнить поведение при совпадении идентификатора и отличии содержимого.','Проверены оба шаблона и совпадения ID в одной миллисекунде. Уникальные события сохранены. Повторы с изменённым порядком полей не добавлены. Исторические отказы относятся к кандидату '+old[:12]+'.',[checks[0]['proof'][0].split('/')[-1],'superseded-linux-trials.json'])
def xp_regression():
    prior=logs/'candidate-f'
    old=h(priv/"candidate016f"/archive.name)
    assert old=="78f42a1efd4b30e7e0863560ddd4de787b56663059816f397467b3aabbd165c6" and old!=sha
    win=Path(r"F:\SOC-QA-016\windows\private\xp-f")
    stock=priv/'soc52-f/acceptance/enrollment'
    story=read(win/'ossec.log')
    errors=re.findall('^([0-9/: ]+) wazuh-agent: ERROR: Could not move .*ar.conf.*1176',story,flags=re.M)
    assert len(errors)>=4 and 'not synced' in read(prior/'52-xp-result.log')
    before=read(prior/'52-xp-restored.log')
    assert h(win/'local-internal-original.conf')==h(win/'local-internal-restored.conf')
    assert 'synced' in before and "'configSum': None" in before
    after=read(prior/'52-xp-stock.log')
    assert "'configSum': None" not in after and "'group_config_status': 'synced'" in after
    sent=list(map(int,re.findall(r"bytes_sent:(\d+)",after)))
    assert len(sent)==2 and 0<sent[1]-sent[0]<5000
    kit=get(stock/'xp-check-group.json')
    assert kit['sha256']==h(stock/'default.mg')=="2b3a4ea671f5708e57c5a858c6ea686764f6477bbfa75cf4812952e5c3bb77ef"
    assert len(kit['group'])==24 and all(h(win/'installed-default'/n)==digest for n,digest in kit['group'].items())
    assert kit['group']['merged.mg']==h(win/'native-group.mg')
    d=given("superseded-xp-trial.json",dict(version='0.1.6',sha256=old,status='FAIL',at=stamp(prior/'52-xp-result.log'),
        expected='После первого подключения XP файлы группы размещены, повторная передача не требуется.',
        actual='Получен merged.mg, но операция ReplaceFile завершалась с кодом 1176. После перезапуска отметка synced появилась без agent.conf. Подтверждена необходимость проверки на станции.',
        times_guest=errors[:4],total=len(errors),ossec_log_sha256=h(win/'ossec.log'),manager_before_sha256=h(prior/'52-xp-result.log'),
        option_restored=True,comparison_after_restart_sha256=h(prior/'52-xp-restored.log'),prototype=dict(stage='Отдельная проверка размещения файлов в защищённой тестовой копии',files=len(kit['group']),bytes_delta=sent[1]-sent[0],trace=h(prior/'52-xp-stock.log'),group=h(stock/'xp-check-group.json'))),kit['at'])
    u=attach(logs/'g-xp-green.log')
    assert 'Ran 5 tests' in read(proof/u) and 'OK' in read(proof/u)
    tests=[r for r in records if r['id'].startswith('TEST-') and "test_xp_uses_only_pinned_default_and_leaves_other_profiles_alone." in r['actual']]
    assert len(tests)==1
    add('FIX-003',synthetic,'Контроль первой синхронизации XP','Ограничить состав эталонной группы и включить её только в пакет XP. Защитить выдачу от изменения исходных данных.','После отклонения сборки '+old[:12]+' пройдены пять проверок эталона и проверка выдачи через портал. Статус на менеджере дополняется сверкой файлов на реальной станции в отдельном испытании.',[tests[0]['proof'][0].split('/')[-1],u,d])
def install():
    installation('52',False)
    activation=read(logs/'52-fresh-install.log')
    assert 'Dashboard soc.ndjson 120 objects imported and dashboard titles verified' in activation
    dataset=Path('dashboards/soc.ndjson')
    assert h(dataset)=='76bf58a3fb832a7353ed810f367a83a2ddd863bb190630bbba191fa019155c2c'
    counts=collections.Counter(json.loads(x)["type"] for x in dataset.read_text(encoding="utf8").splitlines() if x.strip())
    assert counts=={"dashboard":13,"visualization":91,"search":13,"index-pattern":3}
    add("DASH-002",real,"Импорт 120 объектов Wazuh Dashboard","Сверить число объектов по типам, ответ импорта при чистой установке и заголовки сохранённых панелей.","При установке импортированы 120 объектов. В файле 13 панелей, 91 визуализация, 13 сохранённых поисков и 3 шаблона индексов. Подтверждены заголовки панелей.",'52-fresh-install.log')
    text1=read(logs/'52-bootstrap.log')
    assert offline in text1 and 'Local-only DNF metadata refresh verified. Timer active.' in text1
    add('BOOT-006',real,'Подготовка локального кэша вместе с Docker','При штатной автономной установке установить локальный источник метаданных. Сохранить проверку подписей и расписание.','На автономной ВМ проверены 152 файла локального источника. DNF обновил метаданные без внешнего шлюза. Таймер работает.','52-bootstrap.log')
def api52():
    c,files=confirm_intake("52")
    assert not c["intake"]
    add("AUTO-003",real,"Шаблоны на чистой установке","Скачать с сервера три файла с адресом стенда, сверить порты и убедиться в отсутствии побочных регистраций.","Получены настройки IOS / IOS XE, ASA и общие параметры Syslog. Проверены IP сервера, UDP и порт 514. Счётчики журнала не изменились. Сервер подтвердил наличие четырёх комплектов для рабочих станций.",files)

def portal():
    from pypdf import PdfReader
    acc,trace,f,tag=session_job("52","portal")
    j=keyed(trace)
    r=j['access']
    assert (r['anonymous'],r['internal'],r['origin'],r['csrf'],r['cookie'],r['sections'])==(401,404,403,403,True,13)
    add('AUTH-001',real,'Сессия и защита запросов','Проверить гостевой доступ, внутренний маршрут, запрос с чужого адреса Origin, отсутствие CSRF, cookie, вход и выход.','HTTP 401, 404, 403 и 403 соответственно. Авторизованному администратору доступны 13 разделов. После выхода запрос прежним сеансом отклонён.',f,at=j['logout']['at'])
    for role,title in [('admin','Администратор площадки'),('analyst','Аналитик'),('auditor','Аудитор'),('ot','Специалист АСУ ТП'),('operator','Оператор мониторинга')]:
        r=j['role-'+role]
        assert [r[k] for k in ('offsite','admin_users','native','disabled')]==[404,403,403,401]
        add('ROLE-'+role.upper(),real,title,'Проверить разрешённые операции, изоляцию площадки и отключение учётной записи.','Для роли '+role+' чужой объект вернул 404, управление глобальными пользователями и прямые консоли вернули 403. После деактивации сеанс отклонён с кодом 401.',f,at=r['at'])
    r=j['password-rotation']
    assert (r['old'],r['new'],r['second_session'])==(401,200,401)
    add('AUTH-002',real,'Замена пароля через портал','Принять новый пароль и отозвать сетевые сеансы, запретить прежний пароль.','Новый пароль принят с HTTP 200, прежний пароль и ранее выданная вторая сессия вернули HTTP 401.',f,at=r['at'])
    r=j['incident']
    assert r['synthetic'] and r['timeline']>=3 and r['old_revision']==409 and r['empty_close']==422
    add('CASE-001',sim,'Расследование аналитика','Привязать доказательство, отразить ход расследования, отклонить конфликт изменений и закрытие без обоснования.','Получена хронология из %d действий. Сервер отклонил устаревшую редакцию с HTTP 409 и попытку закрытия без обоснования с HTTP 422. Инцидент закрыт с обоснованием.'%r['timeline'],f,at=r['at'])
    files=[f]
    for ext,digest in r['report_sha256'].items():
        path=acc/(f.replace('live-','report-').replace('json',ext))
        data=path.read_bytes()
        assert hashlib.sha256(data).hexdigest()==digest
        if ext=='pdf':
            s=' '.join(a.extract_text() for a in PdfReader(path).pages)
            assert r['case'] in s and 'СИНТЕТИЧЕСКИЕ ДАННЫЕ' in s and 'Закрыт' in s
            files.append(given(path.name,data))
        else:
            text=data.decode('utf-8-sig')
            assert '\ufffd' not in text and r['case'] in text
            files.append(given(path.name+('.txt' if ext=='html' else ''),data))
    add('RPT-001',sim,'Отчёты по инциденту','Сопоставить CSV, HTML и PDF с закрытым инцидентом, сверить суммы и читаемость кириллицы.','Для CSV, HTML и PDF отдельно сверены SHA-256. Во всех трёх форматах найдены ID события и причина закрытия учебного инцидента. В PDF проверены отметка синтетических данных и статус закрытия. HTML сохранён как текст.',files,at=r['at'])
    s=j['sources']
    assert s['indexed']==29 and s['duplicate']==s['quarantine']==1 and len(s['sources'])==11
    add('SRC-001',sim,'Дедупликация и браковка','Не создать второе событие из дубликата и не передать в индекс строку с закрытым полем.','Один повтор учтён как дубликат, одна запись помещена в карантин. В отчёте отражены 29 принятых документов по 11 адаптерам.',f,at=s['at'])
    m,ix=extra_job(acc,"verify-index",tag)
    assert m['events']['total']==29 and m['incidents']['total']==9 and m['events']['object_bound']==28 and m['incidents']['object_bound']==9
    add('INDEX-001',sim,'Прямая сверка с OpenSearch','Сопоставить ID событий и инцидентов, отметки происхождения и объект для проверяемого актива.','Найдены 29 событий и девять инцидентов. С тестовым активом связаны 28 событий и все девять инцидентов. Запись о сетевом интерфейсе относится к отдельному узлу qa-fw.',[ix,f],at=known[ix])
    titles={'kaspersky':'Kaspersky','cisco':'Cisco ASA и Catalyst','integrity':'Целостность и уязвимости','windows':'Windows','linux':'Linux','password':'Парольный аудит','usb':'СНИ','zabbix':'Zabbix','policy':'PasswordPolicy Universal','json':'Произвольный JSON','ot':'Пассивный источник АСУ ТП'}
    for key,kinds in s['sources'].items():
        n=m['events']['counts'][key]
        assert n==len(kinds)+(key=='json')
        add('ADP-'+key.upper(),sim,'Адаптер '+titles[key],'Распознать контрольные строки, сохранить источник и класс синтетических данных до индекса.','Документов в индексе — '+str(n)+'. Классы событий — '+', '.join(sorted(set(kinds)))+'. Действующий внешний источник в этом тесте не использован.',[ix,f],at=known[ix])
    for rule,case in s['rules'].items():
        assert m['incidents']['counts'][rule]==1
        add('COR-'+rule.upper(),sim,'Правило '+rule,'Привязать срабатывание к заданному активу, сформировать и проиндексировать инцидент.','Совпали правило, актив, объект и ID '+case+'.',[ix,f],at=known[ix])
    pair=logged('52','evidence-links',(),0)
    mapping,=[json.loads(row) for row in read(proof/pair).splitlines() if row.startswith('{"checks":')]
    from laboratory.verification import check_links
    check_links.validate(s)
    assert mapping==dict(incidents=9,events=15,links=17,reused=[5,15],checks=check_links.EXPECTED)
    assert set(s['rules'])==set(mapping["checks"]) and len(set(s['event_ids']))==29
    assert len(set(s['rules'].values()))==9
    add("COR-LINKS",sim,"Точные связи учебных инцидентов с событиями","Для девяти правил сопоставить пары UUID в таблице evidence с исходным набором, проверить актив, площадку, сегмент, зону, класс, индексацию и режим данных.","Сверены 17 связей девяти инцидентов с 15 событиями. Две записи участвуют каждая в двух правилах. К ot-alert привязана именно тревога Modbus/TCP.",[pair,ix,f])
    u,files=syslog_proof("52","transport")
    add('LOG-001',sim,'Прямые маршруты Syslog','Доставить через TCP, UDP и TLS кириллицу, записи с разделителем и префиксом длины. Изолировать повреждённую строку.','Приняты и проиндексированы три записи '+u["tls"]+', две TCP и одна UDP. По контрольной сумме повреждённой записи найдена одна строка карантина. Исходное содержимое не сохранено.',files)
    stats=u['udp']
    add('LOG-002',sim,'Показатели прямого приёмника','Сверить переданные в веб-интерфейс сведения о свежести, потерях и размере буфера.',f"Сокет открыт {stats['udp_started']}. Потери ядра 0, счётчик очереди 0, буфер {stats['udp_buffer_bytes']} байт.",files,at=stats['at'])

def fresh():
    r=logged("52","fresh-suite",(versions["Образ приложения"],"Ran 135 tests","\nOK\n"))
    first=read(logs/("49-"+suffix+"-suite.log"))
    names=lambda s:set(re.findall(r"^test_\w+ \([\w.]+\)",s,re.M))
    assert names(first)==names(read(proof/r)) and len(names(first))==135
    add("QA-001",synthetic,"Повторение автоматических проверок","Запустить весь набор на отдельной чистой установке той же версии. Сопоставить названия тестов.","Повторно пройдены все 135 тестов. Наборы тестов на двух ВМ совпали.",r)
    v=logged('52','fresh-volume',('test_storm','Elapsed per 200 ACL records','OK'))
    elapsed=json.loads(re.search(r'Elapsed per 200 ACL records (\[.+?\])',read(proof/v))[1])
    assert len(elapsed)==4 and all(x>0 for x in elapsed)
    add('QA-002',sim,'Серия отказов ACL','Проверить пороговое правило в четырёх последовательных группах по 200 записей.','Обработка групп заняла '+', '.join(str(n)for n in elapsed)+' с. Проверены результаты правила.',v)
    x=logs/'52-ldap-test.json'
    y=logs/'ldap-fixture.json'
    assert get(x)['id']==get(y)['id'] and get(x)['verified'] and get(y)['verified']
    v=logged('52','fresh-directory',('OpenLDAP TLSv1.3','test_local_admin_maps_directory_account_to_site_and_rejects_wrong_secret','OK'))
    add("QA-003","Сервер · лабораторный OpenLDAP","Вход из каталога","Подключить изолированный OpenLDAP, проверить TLS, сопоставление учётной записи с площадкой и отказ для неверного пароля.","Проверен сертификат, использован TLS 1.3, ограничения доступа применены. Домен Windows в этом сценарии не участвовал.",[v,attach(x),attach(y)])
    versions["OpenLDAP · стенд"]=get(y)['image'].split(':')[-1]
    v=logged('52','index-retention-f',('net.core.rmem_max = 4194304',))
    a=json.loads(next(x for x in read(proof/v).splitlines() if x.startswith("{")))
    assert a['fresh_preserved'] and a['synthetic'] and a['after_status']==404 and a['deleted']==1
    add("QA-004",sim,"Удаление тестового индекса по сроку","Проверить сохранение данных до заданной границы и удаление по истечении срока только для тестового индекса.","Временный индекс сохранился в пределах проверяемой даты. При сдвиге расчётной границы удалён один индекс. После удаления получен HTTP 404.",[v])
def load52():
    root,trace,f,tag=session_job("52","load")
    records=keyed(trace)
    d=records["load"]
    export=records["load-export"]
    lag,lagfile=extra_job(root,"lag",tag)
    assert d["total"]==export["rows"]==lag["received"]==lag["found"]==1200
    assert d['synthetic'] and export['synthetic'] and lag["subject"]==d['subject']
    j=logs/'52-clock-load.json'
    assert abs(get(j)['after_s'])<0.25
    k=logged("52","load-cpu")
    stats=json.loads(next(x for x in read(proof/k).splitlines() if x.startswith('{')))
    assert len(stats["samples"])==90 and stats["profile"]=="minimal"
    assert utc(stats["start"])<=utc(d["first"])<=utc(d["submitted"])<=utc(stats["end"])
    ev=[f,lagfile,k,attach(j)]
    pts=lag["ack_ms"]
    add("LOAD-001",sim,"Поток в минимальном профиле","Принять 60 пакетов по 20 событий, проверить число событий в портале и CSV.","Приняты 1200 записей со скоростью %g EPS. Медиана HTTP %g мс, максимум %g мс. Сверены счётчик событий, выгрузка и права источника."%(d["accepted_eps"],d["median_http_ms"],d["worst_http_ms"]),ev,at=export["at"])
    add("LOAD-002",sim,"Подтверждение индексирования","Опросить индекс по метке серии и измерить интервал между получением каждого события и подтверждением записи.","В индексе 1200 из 1200. От первого приёма до последнего подтверждения прошло %g с. Медиана %g мс, p95 %g мс, p99 %g мс, максимум %g мс."%(lag["seconds"],pts['p50'],pts['p95'],pts['p99'],pts['max']),ev,at=known[lagfile])
    add("LOAD-003",sim,"Нагрузка на ресурсы","На том же сервере зафиксировать загрузку процессоров, свободную память и изменение объёма данных во время серии.","90 наблюдений. CPU в среднем %g %%, пик %g %%. Пиковая рабочая память контейнеров %d МиБ, минимум доступной RAM %d МиБ. Рост данных %d МиБ. Это короткая серия."%(stats['cpu_mean_pct'],stats['cpu_peak_pct'],stats['containers_peak_mib'],stats['min_available_mib'],stats['after']['data_mib']-stats['before']['data_mib']),ev,at=stats['end'])

def netfix():
    prior="bc250b748a7a06789c75da2c1e47db0ff917389bddeadeabfbd69bd98d8f1432"
    assert h(priv/"candidate016h"/archive.name)==prior!=sha
    old=logs/'candidate-h'
    x=old/'52-xp-selector.log'
    old_ui=logs/'h-netbios-preview.log'
    trial=old/'52-xp-new-os.log'
    failed=logs/'i-identity-windows-red.log'
    passed=logs/'i-identity-windows-green.log'
    assert "Original combined selector: 400" in read(x) and "hostname,os.name,scan.time 200 valid name" in read(x)
    assert "Locator expected to have text 'ARM-KIP-07'" in read(old_ui) and "exit 1" in read(old_ui)
    assert "Single pass {'checked': 1, 'changed': 1" in read(trial) and "Second pass {'checked': 1, 'changed': 0" in read(trial)
    assert "AssertionError: 'hostname,os.platform,os.name,scan.time'" in read(failed) and "FAILED (failures=1)" in read(failed)
    assert "Ran 16 tests" in read(passed)and "\nOK" in read(passed)
    actual=get(old/'52-xp-identity.json')
    assert actual["names_match"] and actual["db"] and actual["index"] and actual["first_only"]
    sel=given("history-inventory-selector.json",dict(version="0.1.6",sha256=prior,status="FAIL",at=stamp(x),
        expected="Передать в карточку первое наблюдаемое имя Windows через Wazuh.",
        actual="Имя уже присутствовало в инвентаризации XP SP2. При запросе os.platform API Syscollector Windows вернул 400, карточка осталась в ожидании.",
        correction="Проверка платформы перенесена в запрос к списку агентов. При выборке hostname, os.name и scan.time получен HTTP 200. Отладочный запуск модуля учитывается отдельно от приёмки релиза.",
        traces={p.name:h(p) for p in [x,trial,failed,passed,old/'52-xp-identity.json']}),stamp(x))
    uirow=given('history-identity-ui.json',dict(version="0.1.6",sha256=prior,status="FAIL",at=stamp(old_ui),
        expected="После прихода первого снимка имя автоматически меняется в карточке и в списке.",
        actual="Карточка обновилась, но строка с фокусом сохраняла старый текст после закрытия.",
        synthetic=True,trace_sha256=h(old_ui)),stamp(old_ui))
    checks=[r for r in records if r['id'].startswith("TEST-") and "test_netbios_at_first_connection_is_separate_from_the_package_alias." in r['actual']]
    assert len(checks)==1
    add("FIX-004",synthetic,"Поля Windows в API инвентаризации","Повторить запрос при ограниченном наборе полей Syscollector Windows. Сверить с испытаниями на XP, Windows 7 и 10.",
        "Автотест принимает только hostname, os.name и scan.time. Проверка платформы берётся из /agents. Исходный отказ API зафиксирован отдельно. Результаты на реальных ВМ приведены в разделе АРМ.",[checks[0]['proof'][0].split('/')[-1],sel])
    end=logs/(suffix+'-netbios-result.log')
    assert "Verified delayed first name in open card, title, list and label" in read(end) and "exit 0" in read(end) and "Ran 21 tests" in read(end) and "\nOK\n" in read(end) and read(end).count("\ntest_")==20
    shot=priv/'ui16namen/netbios.png'
    assert h(shot)==h(repo/'assets/screens/netbios.png')
    add("FIX-005",synthetic,"Обновление имени в открытой карточке","Открыть карточку до получения имени Windows. Подать снимок, проверить строку и фильтр сразу после закрытия и фокус клавиатуры на следующем обновлении.",
        "В карточке, строке и фильтре появилось ARM-KIP-07. Название Post-07 и ID arm-701 сохранены. Фокус остался на исходной кнопке после очередного ответа сервера. Использованы тестовые данные.",[attach(end),attach(shot,'ui-identity-sample.png'),uirow])
def netintro():
    root,trace,file,tag=session_job("52","devices")
    t=keyed(trace)['automatic-syslog']
    assert t['synthetic'] and t['scope']=='lab' and t['tcp_port']==t['udp_port']==514 and t['sent']==6 and t['disabled']==1 and len(set(t['indexed']))==5
    assert t["assets"]==["net-10.77.40.54","net-10.77.40.55"]
    ch=t['changes']
    assert [x['action'] for x in ch]==['syslog.identify','syslog.create','syslog.create'] and '/binding/adapter'in ch[0]['paths']
    add('AUTO-010',sim,'Первый пакет от коммутатора','После первого Syslog по UDP создать новый источник. По сообщению Cisco IOS того же адреса через TCP уточнить тип.','В сети 10.77.40.54/31 появился net-10.77.40.54. Для первого пакета созданы карточка и привязка. Следующее сообщение изменило тип на «Коммутатор» и адаптер на cisco. Второго актива не возникло.',file,at=t['at'])
    add('AUTO-011',sim,'Первый пакет от межсетевого экрана','Распознать ASA по первой строке и выделить самостоятельную привязку.','На 514/UDP создан net-10.77.40.55 с типом «Межсетевой экран» и отдельной записью журнала. Оба тестовых адреса исключены из рабочих показателей.',file,at=t['at'])
    add('AUTO-012',sim,'Извещение и просмотр изменений','Получить уведомление о регистрации, проверить отдельное поле до и после изменения и личную отметку просмотра.','Уведомление совпало с номером записи. Смена /binding/adapter с syslog на cisco отражена в просмотренной записи. Обе привязки присутствуют в выгрузке.',file,at=t['at'])
    add('AUTO-013',sim,'Остановка и возврат приёма одного адреса','Приостановить регистрацию событий одного устройства, проверить второе и возобновить приём.','По двум адресам отправлено 6 сообщений, из них одно в период отключения. Получены и проиндексированы 5, сверено исходное содержимое. Значение /asset/enabled менялось дважды. Остановки других источников и повторной регистрации нет.',file,at=t['at'])
    q=priv/'soc52/acceptance/journal-live.json'
    j=get(q)
    assert j["real"] and j["controlled"] and j['asset']=='net-10.77.40.57' and j['created']==1
    assert all(j['received'][r['mode']]['sha256']==r['sha256']for r in j['sent']) and set(j['received'])=={'udp','tcp'}
    f=attach(q,at=j['at'])
    add('AUTO-014',network,'Регистрация по событиям systemd','Передать с тестового CentOS две реальные записи жизненного цикла временной службы. Сверить карточку и хеши.','Два сообщения журнала с адреса .57 в формате RFC 5424 переданы через UDP и TCP на порт 514. Совпали обе суммы SHA-256, создана одна привязка. Это контролируемый тест Linux без физического коммутатора.',f)

def input_rows(name,asset,kinds):
    path=priv/'soc52/acceptance'/('expect-path-'+name+'.json')
    data=get(path)
    assert data['release']==sha and data['test']=='path-'+name
    rows=data['expected']
    assert all(x['asset']==asset for x in rows) and sorted(x['kind'] for x in rows)==sorted(kinds)
    assert len({x["event"] for x in rows})==len(rows)
    return rows

def journey(label,prefix,category,descr,expected):
    import uuid
    root,trace,file,tag=session_job("52",label)
    steps=[x for x in trace if x["test"]=="observation"]
    assert len(steps)==len(expected)>0 and len({x['incident'] for x in steps})==len(steps)
    assert len({x['event']for x in steps})==len(steps)
    names={'systems':'Windows и Linux','health':'Состояние SIEM','accounts':'Учётные записи','network':'Cisco и сети','usb':'СНИ и USB','integrity':'Целостность и уязвимости','zabbix':'Zabbix'}
    for i,(s,p) in enumerate(zip(steps,expected,strict=True),1):
        assert s['classification']=='manual' and s['status']=='closed'
        assert all(re.fullmatch('[a-f0-9]{64}',s[k]) for k in ('digest','report_sha256'))
        assert all(str(uuid.UUID(s[k]))==s[k] for k in ('event','incident'))
        assert all(s[k]==value for k,value in p.items()),(label,i,s['asset'],s['kind'],p)
        name=names[s['section']]
        add(prefix+'-%03d'%i,category,descr+' · '+s["kind"]+' · '+s['transport'],'Проверить исходное сообщение, его SHA-256, индекс и переход в раздел «'+name+'». Открыть и закрыть контрольный инцидент, сверить доказательства, три записи истории и отчёт.',
           'Источник '+s['asset']+'. Событие '+s['event']+' найдено, качество '+s['quality']+'. В отчёте подтверждены ID события и контрольная сумма. Инцидент '+s['incident']+' создан вручную и закрыт. Этот шаг не оценивает автоматические правила.',file,at=s['at'])
    return steps,file
def syspath():
    t=get(priv/'soc52/acceptance/journal-live.json')
    journey('path-syslog','FLOW-SYS',network,'Журнал службы CentOS',[dict(asset=t['asset'],event=t['received'][k]['event'],section='network',transport='syslog-'+k,kind='network.syslog') for k in ('udp','tcp')])
def stream_result(tag,alias,msg,aid='current'):
    file=priv/'soc52/acceptance'/(tag+'.json')
    data=get(file)
    elapsed=(dt.datetime.fromisoformat(data["at"])-dt.datetime.fromisoformat(data["start"])).total_seconds()
    assert data['alias']==alias and data["version"]=="0.1.6" and data["enabled"] and data["status"]==aid
    assert data["monitor"]=={"pending":"ожидание","current":"данные поступают","gap":"перерыв"}[aid]
    assert data['interface']==dict(host='SOC.Stream.'+data['id'],flags='4',interface=['1','0','agent'])
    assert data["actions"].count('zabbix.link')==1 and ['/asset/zabbix'] in data['paths']
    assert data["zabbix"].isdigit()
    f=attach(file,at=data['at'])
    add(msg,real,'Zabbix · '+alias+' · '+data['monitor'],'Проверить карточку источника, хост LLD, используемый интерфейс и индикатор потока.',"Хост "+data['interface']['host']+" связан один раз. Agent 2 опрашивается внутри сети контейнеров. Статус «"+data['monitor']+"». От начала контрольного запроса до подтверждения %.1f с."%elapsed,f)
    return data,f
def stream_helpers():
    data,f=stream_result('journal-stream','net-10.77.40.57','AUTO-015')
    assert data['actions'].count('syslog.create')==1 and data['ip']=='10.77.40.57'
def host_edit():
    f=logged('52','host-rules')
    t=read(proof/f)
    assert 'Rejected with all IDs preserved' in t and 'Rule added, validated and retired' in t and t.count('Recreated wazuh.manager')==2
    add('HOST-006',ops,'Неверная директива Wazuh','Отклонить неизвестный параметр правила до перезапуска.','analysisd отклонил правило 189901. Идентификаторы работающих контейнеров не изменились.',f)
    add('HOST-007',ops,'Жизненный цикл правила с диска хоста','Применить корректное правило Wazuh, проверить, затем вывести его из работы. Перезапустить только менеджер.','Две проверки состояния подтвердили замену только wazuh.manager, добавление и удаление контрольного правила.',f)
    f=logged('52','host-tls')
    t=read(proof/f)
    assert 'Mismatched TLS key refused' in t and t.count('trusted chain verified, unrelated chain refused')==2 and 'Five leaf key pairs renewed, internal CA preserved' in t
    add('TLS-001',ops,'Проверка пары сертификата и ключа','Отклонить несовпадающие параметры TLS до изменения действующей установки.','Отклонены без замены сертификатов на диске и пересоздания контейнеров.',f)
    add('TLS-002',ops,'Собственный внешний УЦ','Импортировать цепочку выпускающего УЦ, проверить доверие и отказ с посторонним УЦ.','Внешняя тестовая цепочка проверена по IP. Посторонняя цепочка отклонена. Заменены worker, receiver и edge.',f)
    add('TLS-003',ops,'Возврат к внутреннему УЦ','Перевыпустить конечные ключи, сохранить внутренний корень.','Обновлены пять пар ключей. Проверены доверие к рабочей цепочке и отказ с посторонним УЦ.',f)


def operationA():
    a,b=prior_guard('52','before-reinstall')
    trail=[]
    def compare(name):
        state,file=prior_guard('52',name)
        assert state==a and state['device_change']>0 and state['device_binding']>0
        return [file,b]
    r=logged('52','repeat-install',('Установка уже выполнена','All 11 IDs preserved'))
    keep=' Исходные данные сохранены. События — %(event)d, инциденты — %(incident)d, карточки — %(asset)d, автоматические привязки — %(device_binding)d, записи журнала подключения — %(device_change)d. Идентификаторы документов в индексе совпадают.'%a
    add('OPS-001',ops,'Повтор установки','Повторить установку с теми же данными. Сверить работающие службы, историю, УЦ и привязки устройств.','Сохранились идентификаторы всех 11 контейнеров.'+keep,[*compare('after-reinstall'),r])
    r=logged('52','rotation-g',('Отклонено прежних служебных паролей','Новый секрет регистрации применён','Ротация проверена'))
    n=int(re.search(r'Отклонено прежних служебных паролей (\d+)',read(proof/r))[1])
    assert n==12
    add('OPS-002',ops,'Ротация служебных реквизитов','Заменить пароли PostgreSQL, Wazuh, Indexer и Zabbix. Включить отдельную роль регистратора. Проверить отказ с прежними значениями и приём новых.','Отклонены %d старых паролей. Секрет регистрации обновлён. Все службы прошли проверку.'%n+keep,[*compare('after-rotation'),r])
    f=logged('52','config-rule',('Invalid threshold rejected without revision, all IDs preserved','threshold 8',"Recreated ['receiver', 'soc', 'worker']"))
    add('OPS-003',ops,'Изменение порога на сервере','Отклонить ноль без пересоздания служб и публикации. Изменить порог правила asa-deny с 10 на 8.','Неверный файл отклонён, сохранены контейнеры. После исправления опубликована одна новая редакция и заменены receiver, soc и worker.',f)
    boot_result('52','OPS-004','Перезагрузка узла после настройки')
    g=logged('52','reset-rule',('Verified threshold 8 after reboot, IDs and file hashes preserved','Original bytes and policy restored','threshold 10'))
    add('OPS-005',ops,'Проверка файлов после перезапуска','Сверить пять файлов, идентификаторы и сохранение порога. Вернуть исходный файл.','Подтверждена сохранность параметров после загрузки. Восстановлены исходные байты и порог 10.'+keep,[*compare('after-reset'),g,f])

def netports():
    path=priv/'soc52/acceptance/ports.json'
    p=get(path)
    assert p['version']=='0.1.6' and p['denied_bindings']==0 and p["target"]=="10.77.40.52"
    assert len(p['published'])==8 and all(x>=k for x,k in zip(p['delta'],[2,10,4],strict=True))
    assert p['source']['443']==p['denied']['443']=='timeout' and p['admin']['https']['anonymous']==401
    for k in ('514','1514','1515','5514','6514'):
        assert p['source'][k]=='connected' and p['denied'][k]==p['admin'][k]=='timeout'
    f=attach(path,at=p['end'])
    add('NET-001',network,'Разрешённые адреса источников','Проверить фактическую публикацию портов Docker и доступ с адреса .53 в роли источника.','Установлены TCP-соединения на 514, 1514, 1515, 5514 и 6514. HTTPS на 443 недоступен. PostgreSQL и Indexer отсутствуют среди восьми публикаций.',f)
    add('NET-002',network,'Веб-клиент и запрещённый адрес','С .33 открыть защищённую страницу и проверить изоляцию от приёмников. Проверить запреты для .56.','Клиент .33 проверил TLS и получил HTTP 401 без входа. Оба клиента не смогли подключиться к приёмникам, для .56 закрыт и HTTPS. Входящие пакеты отброшены до DNAT. Прирост счётчиков для HTTPS, TCP и UDP составил %d, %d и %d. Нежелательных карточек нет.'%tuple(p['delta']),f)

def ui_run(test):
    root=priv/'soc52/acceptance/ui'
    runs=[x for x in root.glob(test+'-*/execution.json') if get(x)['status']=='PASS']
    path,=runs
    x=get(path)
    assert x['server']=='https://10.77.40.52' and x['runner']=='10.77.40.33'
    assert set(x['input'])=={'browser.py',test+'.py'}
    assert all(h(repo/'tests'/k)==v for k,v in x['input'].items())
    assert all(h(path.parent/k)==v for k,v in x['output'].items())
    return path.parent,attach(path,test+'-execution.json',x['end'])
def console_checks():
    work,stamp=ui_run("console_qa")
    data=get(work/'console-qa.json')
    assert not data['browser_errors'] and len(data['sections'])==13
    x=given('console-qa.json',data)
    shots=[]
    for name in ['qa-overview','qa-mobile','qa-network','qa-accounts','qa-usb','qa-incidents','qa-protection','dark-overview']:
        shots.append(given(name+'.png',(work/(name+'.png')).read_bytes()))
    assert all(data[k] for k in ('navigation','exports','saved-view','search-and-drilldown','kpi-incident-evidence','chart-and-history','responsive-and-theme','logout'))
    add('WEB-001',ui,'Навигация портала','Открыть все 13 разделов, проверить сохранение выбора площадки, объекта, сегмента, зоны и актива.','Все 13 разделов доступны. На синтетической выборке проверены переходы, фильтры и сохранённое представление.',[x,stamp]+shots,at=data['at'])
    add('WEB-002',ui,'Переходы к доказательствам','Проверить глобальный поиск, показатели, хронологию и детализацию диаграмм, выгрузки и выход.','На учебной выборке проверены поиск, переходы через KPI к инциденту и исходному событию, переход из графика и возврат к выборке. Экспорт и завершение сеанса подтверждены.',[x,shots[5]],at=data['at'])
    assert len(data['widths'])==8
    add('WEB-003',ui,'Тёмная и светлая темы','Проверить компоновку на восьми ширинах окна браузера и переключение темы.','Проверенные ширины в пикселях — '+', '.join(map(str,data['widths']))+'. Необработанных ошибок браузера нет.',[x,shots[0],shots[1],shots[-1]],at=data['at'])

def saved_objects():
    work,stamp=ui_run("native_qa")
    q=get(work/'native-qa.json')
    assert q['zabbix'] and q['logout'] and not q['errors'] and len(q['sections'])==13
    assert all(s['panels']==8 and s['navigation']==14 for s in q['sections'].values())
    imgs=[given('native-'+n+'.png',(work/('native-'+n+'.png')).read_bytes()) for n in ('overview','network')]
    f=given('native-qa.json',q)
    add('DASH-001','Браузер · штатные объекты','Штатные страницы Wazuh Dashboard','Через портал открыть 13 сохранённых страниц с восемью панелями и 14 ссылками меню на каждой.','Chromium '+q['browser']+'. Подтверждены 104 панели и 14 ссылок на каждой странице. Количество записей зависит от активных источников. Ошибок загрузки панелей нет.',[f,stamp]+imgs,at=q['end'])
    add('SSO-001',ui,'Вход в штатные консоли и завершение сессии','Открыть обе консоли от имени глобального администратора без повторного входа, проверить отзыв после выхода.','Открыты Wazuh Dashboard и штатная панель Zabbix. После завершения сессии оба маршрута через прокси вернули отказ в доступе.',f,at=q['end'])
def formats_m():
    path=priv/'soc52/acceptance/formats-n-first.json'
    report=get(path)
    assert report['release']==sha and report['version']=='0.1.6' and report['synthetic'] is True
    assert report['status']=='PASS' and report['checked']==15 and report['empty']==report['failed']==0 and report['logout']==401
    assert report['script']==h(repo/'laboratory/verification/check_formats.py')
    cases={'event':('События Cisco',13),'incident':('Реестр инцидентов',1),'asset':('Активы',1),'state':('Состояние USB',1),'session':('Сеансы USB',1)}
    assert set(report['reports'])==set(cases)
    proofname=attach(path)
    hashes=set()
    for i,(key,(caption,count))in enumerate(cases.items(),2):
        items=report['reports'][key]
        assert set(items)=={'csv','html','pdf'}
        for fmt,result in items.items():
            assert result['status']=='PASS' and result['http']==200 and result['bytes']>0 and result['empty'] is False and result['rows']==count
            assert re.fullmatch('[a-f0-9]{64}',result['sha256'])and result['sha256'] not in hashes
            hashes.add(result['sha256'])
            if fmt=='pdf':assert result['pages']>=1
        add('RPT-%03d'%i,synthetic,caption+' · CSV, HTML и PDF','Получить три выгрузки при одинаковых условиях отбора. Проверить тип ответа, заголовки, строки, порядок идентификаторов и завершение сеанса.',
            f'Каждая выгрузка получена по HTTPS с кодом 200. Число строк в каждой — {count}. В CSV и HTML совпали ячейки с учётом защиты полей. В PDF сверены число строк в заголовке и порядок идентификаторов. После выхода получен HTTP 401. Проверена учебная выборка.'+(' Физическое подключение СНИ этим отчётом не подтверждается.' if key in ('state','session') else ''),
            [proofname],at=report['at'])
def webui():
    timing=logs/'33-clock-test-n.json'
    tm=get(timing)
    assert tm['version']=='0.1.6' and tm['machine']=='soc-browserqa' and tm['isolated'] is True
    assert .45 <= abs(tm['before_s']) <= .50 and abs(tm['after_s']) < .45
    assert h(lab/'checkBrowser33.py')=='b48ed9932511c3c331aa03e4cceac266278a2759b607a415faf0e40b8f46b392'
    cf=attach(timing,at=tm['at'])
    pre,post=[str(round(abs(tm[k])*1000,1)).replace('.',',')for k in ('before_s','after_s')]
    add('LAB-TIME',ui,'Подготовка отдельной клиентской ВМ','До испытания портала проверить изоляцию клиента и абсолютное расхождение его часов с хостом менее 450 мс.',
        f'Первый запуск подготовки прерван до проверки интерфейса. В сценарии стенда порог коррекции 500 мс превышал допуск 450 мс. После снижения порога коррекции до 350 мс повторный замер показал {pre} мс до синхронизации и {post} мс после. Допуск не менялся.',cf)
    formats_m()
    console_checks()
    saved_objects()
    q,stamp=ui_run('device_browser')
    v=get(q/'devices-browser.json')
    assert v['logout']==401 and not v['errors'] and v['synthetic'] and v['live_refresh']
    assert v['asset']=='net-10.77.40.54' and v['routes']>=3 and v['reviewed']!=v['second_tab']
    assert len(v['screens'])==9 and all(h(q/name)==z['sha256'] for name,z in v['screens'].items())
    assert {z['width'] for z in v['screens'].values()}=={390,1440}
    assert set(v['templates'])=={'asa','ios','generic'}
    f=attach(q/'devices-browser.json',at=v['end'])
    images=[attach(q/name)for name in v['screens']]
    ticket=get(q/'rpm-issue.json')
    assert ticket['shared_secret']==False and ticket['unique'] and ticket['asset']==v['arm']
    ticket['global_key_excluded']=not ticket.pop('shared_secret')
    p=given('rpm-issue.json',ticket,v['end'])
    versions['Chromium · подключение']=v['browser']
    add('WEB-004',ui,'Форма подключения','Открыть форму из реестра и сети, сверить выпадающие списки, параметры и три загружаемых файла. Проверить ширину 390 и 1440 пикселей.','Проверены общие параметры, команды для IOS и ASA, сетевые адреса и настройки для АРМ. Сняты девять представлений интерфейса с учебной карточкой Syslog. Ошибки браузера отсутствуют.',[f,stamp,*images])
    add('WEB-005',ui,'Изменения в соседней вкладке','Проверить отметку просмотра во второй вкладке, обновление счётчика, сохранность открытого элемента и переключение фильтра.','В одной сессии с учебной карточкой Syslog проверены записи %d и %d. Счётчик обновился без перезагрузки. Раскрытая запись осталась на экране, переключение по уведомлению и оба фильтра работают.'%(v['reviewed'],v['second_tab']),[f,'devices-history.png','devices-mobile-history.png'])
    add('WEB-006',ui,'Загрузка индивидуального комплекта из портала','Создать карточку, получить пакет RPM через форму, сверить хеш в интерфейсе и состав. Не раскрывать данные ключа в отчёте.','Для '+v['arm']+' получен архив из семи файлов. Сверены SHA-256 с интерфейсом, наличие персонального файла, формат ID агента и отсутствие общего секрета. Проверка подключения агента выполнена отдельно. История открылась из вкладки подключения. После выхода получен HTTP 401.',[p,f,'devices-issued.png','devices-issued-history.png'])

def physical():
    folder,=[p for p in (priv/'soc52').glob('w11-*') if (p/'verification.json').is_file()]
    log=read(folder/'check.txt')
    assert all(key in log for key in ['Windows 11 26H2 26300.9974','Collector self-test OK','Collector snapshot OK','USB metadata OK','Read System 5','Read Application 5','Security separate authorized sample only','Windows metadata 10 without message or user','Agent PID and state unchanged','exit 0'])
    r=get(folder/'verification.json')
    at=r['at']
    assert r['version']=='0.1.6' and r['logout']==401 and r['live'] and r['direct_opensearch']==22
    file=given('windows11-check.log',log.encode('utf8'),at)
    report=given('windows11-transport.json',r,at)
    versions["Windows 11"]="26H2, 26300.9974"
    add('W11-001',machine,'Физический ноутбук · контроль изменений','Собрать локальный снимок без изменения службы Wazuh и отправить разрешённые поля по HTTPS.','Windows 11 26H2. Самопроверка коллектора прошла. Прочитаны только метаданные журналов без сообщений и имён пользователей. PID, состояние и режим старта действующей службы сохранились. Агент не перерегистрировали.',[file,report])
    ids=set()
    for n,(src,title,count,expected) in enumerate([('password','Локальные учётные записи',11,'Снимок метаданных локальных учётных записей и итог. Содержимое паролей не запрашивается.'),('usb','Запуск коллектора USB',1,'В однократном режиме получить сигнал готовности сборщика USB. Подключение накопителя не выполняется.'),('windows','System и Application',10,'Получить по пять записей из двух журналов. Совпадающие записи при повторах не должны дублироваться.')],2):
        v=r['sources'][src]
        assert v['input']==v['indexed_dashboard']==v['duplicate']==len(v['events'])==count
        assert v['accepted']+v['already_accepted']==count and v['metadata_only']==(src=='windows')
        assert v['revoked']==403 and v['scope_rejected']==2
        ids.update(v['events'])
        add(f'W11-{n:03}',machine,'Windows 11 · '+title,expected,('Сборщик передал usb.collector_ready. Физический носитель не подключали. ' if src=='usb' else '')+f'Получено и найдено на панели {count}. Новых записей {v["accepted"]}, ранее принятых {v["already_accepted"]}. При повторе распознано {v["duplicate"]} дублей. Отклонены чужой актив и подмена типа данных. После отзыва доступа получен HTTP 403.',[report,file])
    assert len(ids)==22
    add('W11-005',machine,'Windows 11 · проверка непосредственно в OpenSearch','Сверить уникальные ID и источники на панели и в индексе.','Совпали 22 из 22 записей с меткой synthetic=false для qa-11. В выборку вошли 11 записей об учётных записях, один сигнал готовности сборщика USB и 10 заголовков System и Application. Заголовки Security сверены отдельно.',report)
    detail=folder.parent/"security-headers"
    spec=get(detail/"check.json")
    assert spec['count']==5 and spec['channel']=='Security' and spec['same_pid_and_state'] and spec['exit']==0
    assert set(spec['fields'])=={'channel','eventID','eventRecordID','providerName','systemTime'}
    assert spec["sha256"]==h(detail/'events.jsonl')
    headers=[json.loads(s)for s in read(detail/'events.jsonl').splitlines()]
    assert len(headers)==5 and all(x['metadata_only'] and set(x)=={'metadata_only','win'} and set(x['win'])=={'system'}and set(x['win']['system'])==set(spec['fields'])and x['win']['system']['channel']=='Security'for x in headers)
    transport=get(detail/"verification.json")
    check=transport["sources"]["windows"]
    assert set(transport["sources"])=={"windows"} and transport['logout']==401 and transport['live'] and transport['version']=='0.1.6'
    assert transport['direct_opensearch']==check['input']==check['duplicate']==check['indexed_dashboard']==len(set(check["events"]))==5
    assert check["accepted"]+check["already_accepted"]==5 and check["metadata_only"] and not ids.intersection(check["events"])
    assert check["scope_rejected"]==2 and check["revoked"]==403
    files=[attach(detail/'verification.json','w11-security-delivery.json',transport['at']),given('w11-security-scope.json',spec,spec['at']),file]
    add('W11-006',machine,'Windows 11 · заголовки Security на физическом стенде','Повторно передать пять ранее полученных с разрешения владельца заголовков Security без текста и персональных полей. Сверить доставку, повтор, границы токена и индекс.','Во время предыдущего испытания обычному процессу отказано в доступе. На финальной сборке повторно переданы пять ранее полученных заголовков Security с проверкой SHA-256. Для однократного чтения кода, источника, времени и номера записи владелец подтвердил UAC. На панели и в OpenSearch 5 из 5. Все повторы распознаны, после отзыва HTTP 403. PID и состояние агента прежние. Политику аудита и группы не меняли.',files)
    secured,_=journey('path-security','FLOW-SEC',machine,'Журнал Security · Windows 11',[dict(asset='qa-11',kind='windows.event',transport='api')])
    assert secured[0]['event']in check['events']
    rows,_=journey('path-w11','FLOW-W11',machine,'Windows 11 · HTTPS',input_rows('w11','qa-11',["usb.collector_ready","password.user","password.summary","windows.event","windows.event"]))
    assert all(row['event']in ids for row in rows)
def rpminit():
    hq=priv/'soc52/acceptance'
    kit=hq/'enrollment'
    source,=list((hq/'ui').glob('device_browser-*/rpm-issue.json'))
    ticket=get(source)
    files=[]
    for name in ('rpm-sealed','rpm-transfer'):
        row=get(kit/(name+'.json'))
        assert all(row[k]==ticket[k] for k in ('asset','agent','size','sha256','files'))
        assert row['unique'] and not row['shared_secret']
        if name=='rpm-sealed':
            assert row['dpapi'] and row['browser_copy_removed']
        else:
            assert row['verified'] and row['tmpfs'] and row['mode']=='0600'
        export=dict(row)
        export['shared_value_included']=export.pop('shared_secret')
        files.append(given(name+'.json',export,at=row['at']))
    assert ticket['asset']=='arm-001'
    p,fp=stream_result('pending-linux','SOC-RPM-QA','RPM-001','pending')
    assert p['first'] is None and len(p['actions'])==2 and 'package.create' in p['actions'] and p['id']==ticket['asset']
    add('RPM-002',real,'Перенос пакета с компьютера оператора','Сверить SHA-256 из портала перед передачей и на целевой станции. Закрыть доступ к временному файлу.','Совпали хеши всех копий. Между поочерёдными включениями ВМ данные защищены DPAPI профиля Windows. Копия браузера убрана. На целевой ВМ использованы SSH и tmpfs с правами root 0600.',files)
    f=logged('53','linux-install',('digests signatures OK','Agent ID 001','wazuh-agent-4.14.12-1.x86_64','4102','Connected to the server','Second installation refused, configuration retained'))
    add('RPM-003',real,'Установка RPM из персонального архива','На новой Linux-станции проверить подпись RPM, применить конфигурацию и подтвердить соединение. Повторный запуск не должен заменять работающий агент.','Wazuh Agent 4.14.12 установлен на CentOS Stream 10, ID 001 совпал с карточкой. Включён автозапуск. Подтверждены TCP-соединение, защита ключа и сохранность подготовленного файла. Установщик отклонил повтор.',[f,files[-1]])
def inventory_report(n,tag,asset):
    f=logged(n,tag,('"complete": true','"quality": "ok"','"indexed": true'))
    r,=[json.loads(s)for s in read(logs/f).splitlines()if s.startswith('{"asset"')]
    assert r["asset"]==asset and r['packages']==r['total']>0
    return r,f
def rpmcheck():
    a,fa=stream_result("linux-stream","SOC-RPM-QA","RPM-004")
    assert a["id"]=="arm-001" and a["actions"].count("package.create")==a["actions"].count("wazuh.connect")==1
    assert a["os"]=="CentOS Stream 10" and a["ip"]=="10.77.40.53" and a["first"]
    changes=list(zip(a["actions"],a["paths"],strict=True))
    initial,=[p for op,p in changes if op=="wazuh.connect"]
    separate=[p for op,p in changes if op=="wazuh.address"]
    assert (initial,separate) in [
        (["/asset/address","/asset/os","/binding/confirmed_at"],[]),
        (["/asset/os","/binding/confirmed_at"],[["/asset/address"]])]
    receipt="в отдельном изменении после регистрации" if separate else "при первом подтверждении связи"
    add("RPM-005",machine,'Первое подключение Linux-станции','Сопоставить адрес, ОС и время первого соединения с изменениями карточки, созданной при выдаче пакета.',f'Одна карточка arm-001. Сервер определил CentOS Stream 10 и сохранил время первого подключения. Адрес добавлен {receipt}. В истории одна выдача, одно подключение и одна связь с Zabbix.',fa)
    files=[logged("53","login-session-"+str(i),("checked",))for i in range(1,4)]
    fi=logged("53","linux-file-steady",("Test file retired","Stable before","Stable after"))
    fp=logged("52","linux-parity-steady",("PASS journal parity and integrity",))
    data,=[json.loads(s)for s in read(logs/fp).splitlines()if s.startswith('{"logins"')]
    m=len(data['logins'])
    assert m>=5 and len({e['digest']for e in data['logins']})==m and all(e['indexed']for e in data['logins'])
    assert f"Indexed login events {m} distinct SSH journal entries {m}" in read(logs/fp)
    z=data["common_ids"]
    assert z["groups"]>0 and z["members"]>=z["groups"]*2
    add("RPM-006",machine,'Сверка входов SSH с архивом Wazuh','Сравнить SHA-256 канонических записей правила 5715 из журнала Linux с исходными данными SOC. Подтвердить отсутствие повторной записи через другой файл журнала.',f'Успешных входов по ключу {m}. Найдены {m} разных сообщений journald, {m} исходных записей SOC и {m} событий в индексе. Списки SHA-256 совпали. Среди всех сообщений Linux сохранено {z["members"]} записей в {z["groups"]} группах с совпадающим ID менеджера и различным содержимым.',[fp]+files)
    assert [e['action']for e in data['fim']]==['added','modified','deleted'] and all(e['mode']=='realtime'and e['indexed'] for e in data['fim'])
    assert all(e['digest']in read(logs/fi)for e in data['fim'][:2])
    add("RPM-007",machine,'Изменения файлов на Linux после первой синхронизации','Создать, изменить и удалить контрольный файл, сверить две версии по SHA-256.','После завершения синхронизации при одном и том же процессе контроля файлов подтверждены added, modified и deleted в режиме realtime. В индекс попали все три операции. Контрольные суммы при создании и правке совпали с результатами на станции.',[fp,fi])
    r,f=inventory_report('52','linux-inventory',a["id"])
    add('RPM-008',machine,'Инвентарь Linux-станции','Получить полный перечень пакетов через Wazuh и сверить количество с итогом источника.',f'Получено {r["packages"]} из {r["total"]} пакетов. Снимок имеет признак полноты, качество ok. Подтверждена индексация.',f)
def reload():
    old="0df754dd75cbc9ece555a1e01706a8b8e2109871cde837d5ffe6872509f2e86e"
    assert sha!=old==h(priv/'candidate016g'/archive.name)
    prior=logs/'candidate-g'
    traces={}
    def archived(name,*criteria):
        f=prior/(name+'.log')
        s=read(f)
        assert all(x in s for x in criteria)
        traces[name]=h(f)
        return s
    op=archived("53-linux-file","Test file retired","09:39:23","09:39:47")
    early=archived("52-linux-parity","Indexed login events 5 distinct SSH journal entries 5","AssertionError","exit 1")
    log=archived("53-fim-sampler","SIGNAL [(15)-(Terminated)] Received.","Real-time file integrity monitoring started.")
    first=archived("53-linux-file-steady","Agent is reloading due to shared configuration changes.")
    assert re.search(r"09:39:34 .*SIGNAL",first) and re.search(r"09:39:36 .*6012",first)
    snap=archived("52-linux-path-inspect",'"event": "added"','"event": "deleted"').splitlines()
    events=[json.loads(s)for s in snap if s.startswith('{"id"') and json.loads(s).get('event')]
    assert [r["event"] for r in events]==['added','deleted'] and all(len(r['indexed_records'])==1 for r in events)
    assert all(r['file_sha256'] in op for r in events)
    assert int(events[0]['size'])==17 and int(events[1]['size'])==39
    history=given('linux-fim-first-sync.json',dict(version='0.1.6',sha256=old,status="FAIL",test="Изменение во время первой синхронизации группы Wazuh",
        at=stamp(prior/"52-linux-parity.log"),trace_sha256=traces,expected=['added','modified','deleted'],actual=['added','deleted'],sizes=[17,39],
        reason="В архиве самого агента нет отдельного изменения при перезапуске службы. Время остановки 09:39:34–09:39:36 UTC. Событие удаления содержит новую контрольную сумму."),stamp(prior/"52-linux-parity.log"))
    pre=logged("53","agent-stable",('"ready": true','Preflight result 0'))
    agent="53-linux-file-steady.log"
    assert re.search(r"Stable before (\d+).*Stable after \1",read(proof/agent),re.S)
    add("FIM-001",machine,"Проверка готовности после первичной синхронизации","Перед изменением контрольного файла дождаться связи, первичного сканирования и 70 секунд работы одного процесса FIM.","Проверка готовности прошла. У кандидата "+old[:12]+" в отдельной проверке во время перезапуска был пропуск одной операции из трёх. Сохранён протокол FAIL прежней сборки. Между остановкой и запуском агента полнота регистрации изменений не гарантируется.",[pre,agent,history])
    after=logged("52","linux-steady-records",('"event": "added"','"event": "modified"','"event": "deleted"'))
    newer=[json.loads(s) for s in read(proof/after).splitlines() if s.startswith('{"id"') and json.loads(s).get('event')]
    assert len(newer)==3 and all(len(x["indexed_records"])==1 for x in newer)
    assert newer[0]['file_sha256']==events[0]['file_sha256']==newer[1]['pre_sha256'] and newer[1]['file_sha256']==events[1]['file_sha256']
    add("FIM-002",machine,"Повтор после стабилизации агента","После синхронизации с тем же интервалом повторить три изменения, сверить исходный архив с индексом.","По второму файлу все три операции найдены уже на входе и однозначно сопоставлены с событиями SOC. Хеши двух версий совпали с первым опытом. Во время проверки PID модуля FIM не менялся. При первичной настройке сначала проверяем готовность контроля, затем выполняем изменения.",[after,agent,"52-linux-parity-steady.log",history])
    off=logged("53","linux-gap",("agent-stopped",))
    b=logged('53','agent-ready-when-off',('"ready": false','Preflight result 1'))
    add("FIM-003",machine,"Готовность FIM при остановленной службе","Во время контролируемого перерыва локальная проверка должна вернуть ненулевой код.","Не обнаружен процесс мониторинга. Получены ready=false и код 1. Проверка работает локально и не меняет конфигурацию.",[b,off])
def rpmreturn():
    before=get(priv/'soc52/acceptance/linux-stream.json')
    f1="53-linux-gap.log"
    assert f1 in known and "agent-stopped" in read(proof/f1)
    f2=logged("53","linux-return",("active",))
    b,fb=stream_result("linux-gap","SOC-RPM-QA","RPM-009","gap")
    c,fc=stream_result("linux-return","SOC-RPM-QA","RPM-010")
    assert b["streams"][0]["status"]=="disconnected" and c["streams"][0]["status"]=="ok"
    assert all(before[key]==b[key]==c[key]for key in ('id','zabbix','ip','first','actions','paths'))
    assert before['at']<b['at']<c['at']
    add("RPM-011",machine,'Перерыв и восстановление без повторной регистрации','Остановить Wazuh Agent на станции, дождаться подтверждения в SOC и Zabbix, запустить службу и проверить историю.','Получены disconnected и ok. Адрес, время первого подключения и ID в обеих системах сохранились. После возврата число записей конфигурации не изменилось.',[fc,f1,fb,f2])
    rows,_=journey('path-linux','FLOW-LNX',machine,'Linux · агент',input_rows('linux','arm-001',["auth.success","file.integrity","file.integrity","file.integrity","agent.inventory","agent.active","zabbix.sample","agent.disconnected"]))
    assert b['streams'][0]['event_id']==rows[-1]['event']
def native():
    n,fn=stream_result("native-stream","SOC-NATIVE-QA","NATIVE-001")
    reg=priv/'soc52/acceptance/enrollment/native-report.json'
    a=get(reg)
    assert a["asset"]==n["id"]=="arm-002" and a["agent"]=="002" and a["ip"]==n["ip"] and n["os"]==a["platform"]=="CentOS Stream 10"
    assert a["version"]=='0.1.6' and not a["portal_registration"] and not a["temporary_files"] and a["isolation"]
    assert n["actions"]==["zabbix.link","wazuh.create"] and '/asset/network' in n['paths'][1] and '/binding/profile' in n['paths'][1]
    fr=attach(reg,at=a['at'])
    cl=logged("60","native-connection",("wazuh-agent-4.14.12-1.x86_64","Agent ID 002 SOC-NATIVE-QA","Connected to the server","Verified"))
    add("NATIVE-002",machine,"Штатная регистрация вне портала","Присоединить второй Linux-агент по штатному каналу Wazuh из разрешённой DHCP-подсети. Не заводить карточку через портал.","Установщик из архива подключил CentOS Stream 10 без предварительного добавления в SOC. Подтверждены ID 002, автозапуск и связь с менеджером. После регистрации временного файла подключения на станции нет.",[cl,fr])
    add("NATIVE-003",machine,"Создание карточки по факту связи","Найти в журнале одно создание АРМ и привязку к Zabbix. Сверить ОС, адрес и ID с результатом регистрации.","Автоматически создан arm-002. Появились запись о новой станции с полями подсети и профиля и отдельная запись о связи с Zabbix. Подтверждена активность. Лишних пакетов и карточек нет.",[fn,fr])
    r,f=inventory_report("52","native-inventory",n["id"])
    add('NATIVE-004',machine,'Инвентарь АРМ после штатной регистрации','Проверить результат Syscollector на новом АРМ.',f'Получено и проиндексировано описание {r["total"]} пакетов, выборка полная.',f)
    journey('path-native','FLOW-NAT',machine,'Linux · штатная регистрация',input_rows('native','arm-002',["agent.active","auth.success","agent.inventory","zabbix.sample"]))
def ready():
    module=logged("52","agent-ready-module",("Ran 7 tests","OK"))
    for fn in ("agent_ready.py","test_agent_ready.py"):
        assert h(repo/'fieldkit'/fn)in read(proof/module)
    add("FIM-004",synthetic,"Проверка готовности АРМ · модульные тесты","Проверить выбор процесса, чтение состояния и обработку неполного журнала Linux.","На CentOS Stream 10 прошли 7 из 7 проверок. Включены смена PID, несколько процессов, отсутствующее состояние, короткая история и разрыв соединения. Приведены контрольные суммы утилиты и тестов. Это дополнительная утилита из fieldkit.",module)
    keep=[]
    for node,label in [('53','agent-ready-on-return'),('60','agent-ready-native')]:
        name=logged(node,label,('"ready": true','Preflight result 0'))
        row,=[json.loads(s)for s in read(proof/name).splitlines()if s.startswith('{"connected"')]
        assert row['process_age_seconds']>=70 and all(row[k]for k in ('connected','fim_started','process_unchanged','ready','settled'))
        keep.append(name)
    add("FIM-005",machine,"Готовность контроля после регистрации и возобновления работы","Дождаться действующего соединения, подтверждения завершённого сканирования и непрерывной работы процесса не менее 70 с.","На обеих станциях подтверждены соединение и запуск контроля в реальном времени в журнале текущего процесса. Проверка только читает локальные данные. Будущий перезапуск и гарантированную доставку изменений она не предсказывает.",keep)
    f=logged("52","linux-netbios",('"both_excluded": true',))
    val,=[json.loads(s)for s in read(proof/f).splitlines() if s.startswith('{"rows"')]
    assert val["both_excluded"] and [v["id"]for v in val["rows"]]==["arm-001","arm-002"]
    assert all(v["empty"] and v["os"]=="CentOS Stream 10" and v["family"]=="wazuh"for v in val["rows"])
    add('NB-LINUX',machine,'Имена Linux и отбор станций Windows','Сверить данные двух Linux-станций и убедиться, что сервер не выдаёт псевдоним агента за имя NetBIOS.','В обеих карточках CentOS поле пустое. Ни одна из станций не попала в очередь получения имени Windows.',f)
def win_support():
    pass
def windows_vm(vm,n,short,label,version,sp,platform):
    win=Path('F:/SOC-QA-016/windows')
    clones=get(win/'clones-g.json')
    assert {x['alias']for x in clones}=={'xp','w7clone','w10'} and len(clones)==3
    assert all(x['hostonly'] and x['independent'] and x['source_size_mtime_unchanged'] for x in clones)
    cloneinfo,=[x for x in clones if x['alias']==vm]
    clone=given(short+'-clone.json',cloneinfo,at=cloneinfo['completed'])
    base=win/'private'
    folder=base/vm
    guest=[json.loads(s)for s in read(base/'guest-tests.jsonl').splitlines() if s.strip()]
    guest=[x for x in guest if x["vm"]==vm and x['start']>=cloneinfo['completed']]
    account="SOC-"+short+"-QA"
    asset="arm-%03d"%n
    code="%03d"%n
    agent="4.13.1" if vm=="xp" else "4.14.12"
    root=priv/'soc52/acceptance/enrollment'
    ticket=get(root/(vm+"-issue.json"))
    receipt=get(root/(vm+"-retired.json"))
    assert ticket['unconnected'] and ticket['unique'] and not ticket['shared_secret'] and ticket['media'] and not ticket['cache']
    assert ticket['asset']==receipt['asset']==asset and ticket['agent']==receipt['agent']==code
    assert ticket['name']==account and ticket['platform']==platform
    assert ticket['files']==receipt['files']==3+receipt['checked']
    assert all(receipt[k] for k in ('verified','private_acl','host_retired','guest_staging_retired'))
    assert not (base/(('w7e' if vm=='w7clone' else vm)+'kit')).exists()
    ticket['shared_value_included']=ticket.pop('shared_secret')
    ft=given(vm+'-media.json',ticket,at=ticket['at'])
    fr=given(vm+'-retired.json',receipt,at=receipt['at'])
    def local(name):
        return (folder/name).read_bytes().replace(b'\xff\xfe',b'').replace(b'\x00',b'').decode("cp866",errors='replace')
    before=local('before.txt')
    detail=local('detail.txt')
    for s in [detail,before]:
        assert version in s and 'ServicePackMajorVersion='+str(sp) in s,(short,'version')
    assert "1060" in before and "SOC 0.1." not in before
    status=local("service.txt")
    install=local("install.txt")
    assert 'SOC 0.1.6 agent '+agent in detail and '4  RUNNING' in status and 'WazuhSvc' in status
    assert 'SocUsb' in install and 'WazuhPasswordAudit' in install and 'Verify manager' in install
    assert 'password-audit-' in status and 'usb-storage-' in status
    required={'secure','probe','detail','enroll','sample','verify','fim','log','retire'}
    if vm=='xp':required.update({'xpongoing','xpstockverify','cyrillic'})
    completed=[e for e in guest if e['mode'] in required and e['rc']==0 and e['authorized'] and e['commands']>=1 and all(x==0 for x in e['guestResults'])]
    assert {x['mode'] for x in completed}==required
    assert len([x for x in completed if x['mode']=='detail'])>=2
    assert next(x for x in completed if x["mode"]=="enroll")["copies_in"]==ticket['files']-1
    assert next(x for x in completed if x["mode"]=="retire")["commands"]>=2
    control=['before.txt','detail.txt','service.txt','acl.txt','install.txt','ossec.log']
    lines=local('ossec.log').splitlines()
    observed=[s.strip() for s in lines if any(i in s for i in ('(4102): Connected','(6012): Real-time','(6009): File integrity monitoring scan ended'))]
    assert any('10.77.40.52'in line for line in observed)
    facts=dict(guest=vm,os=label,build=version,sp=sp,agent=agent,service='WazuhSvc 4 RUNNING',before_registration=1060,observed=observed,tasks=['SocUsb','WazuhPasswordAudit'],vix=completed,private_sha256={k:h(folder/k)for k in control})
    g=given(vm+'-guest.json',facts,at=completed[-1]['at'])
    a,fa=stream_result(vm+'-stream',account,short+'-001')
    assert a["id"]==asset and a["first"] and a["ip"] and a["os"]
    assert a['actions'].count('package.create')==a['actions'].count('wazuh.connect')==1
    if ['/asset/address','/asset/os','/binding/confirmed_at'] in a['paths']:
        assert 'wazuh.address' not in a['actions']
    else:
        assert ['/asset/os','/binding/confirmed_at'] in a['paths']
        assert a['actions'].count('wazuh.address')==1 and ['/asset/address'] in a['paths']
        assert a['actions'].index('wazuh.address')!=a['actions'].index('wazuh.connect')
    log=logged('52',vm+('-result-r1'if vm=='xp'else '-result'),('Observation match '+asset,'"test_marker_isolated": true'))
    r,=[json.loads(k)for k in read(logs/log).splitlines()if k.startswith('{"asset"')]
    m=r['service']
    assert r['asset']==asset and r['name']==account and r['monitor']==a['zabbix']
    assert m['status']=='active' and m['id']==code and m['version']=='Wazuh v'+agent
    assert r['test_marker_isolated'] and len(r['events'])==r['direct']>=8
    add(short+'-002',machine,label+' · подготовка комплекта','Создать персональный архив для нового узла, проверить адрес, профиль и журнал выдачи.','Получен архив на %d байт с %d файлами. Отмечена одна выдача для %s. На этот момент в карточке ещё нет подключения. Совпала контрольная сумма ответа. В архиве только индивидуальные данные регистрации и установочные материалы.'%(ticket['size'],ticket['files'],asset),[ft,fa])
    add(short+'-003',machine,label+' · установка на отдельной ВМ','Подключить изолированную копию без установленного агента. Проверить службу, сборщики и автоматическое заполнение карточки.',f'Система {version}, SP{sp}. ID {code}, Wazuh Agent {agent}. Служба и оба задания запущены. Адрес, ОС и время первой связи появились в той же карточке. Ручной правки на сервере не потребовалось.',[g,clone,fa,log])
    add(short+'-004',machine,label+' · временные данные регистрации','Проверить ограничения доступа и удалить использованные при переносе копии ключа установки.','На АРМ проверено удаление исходного ключа из временного каталога. На хосте сверены права и контрольные суммы %d файлов по манифесту, временный комплект удалён. Рабочий ключ остаётся у агента.'%receipt['checked'],[fr,g])
    inv,fi=inventory_report("52",vm+'-inventory',asset)
    add(short+'-005',machine,label+' · инвентаризация ПО','Сверить количество пакетов с общим числом записей Syscollector.','Доступны %d из %d записей, признак полноты установлен. Событие есть в индексе.'%(inv['packages'],inv['total']),fi)
    report=r['policy']
    k=report['summary']
    assert report['quality']=='ok' and k['identity_complete'] and k['enumeration_complete'] and k['emitted_user_count']==k['expected_user_count']==report['account_count']>0
    assert k['collection_status']==k['policy_read_status']=='ok'
    age='без ограничения' if k['policy_max_age_unlimited'] else str(k['policy_max_age_seconds'])+' с'
    add(short+'-006',machine,label+' · локальные учётные записи','Сверить полноту перечня, уникальность SID и фактический срок действия пароля по локальной политике.','Снимок полный. Ожидалось %d, получено %d, все SID заполнены и различны. Максимальный срок %s. В отчёте нет значений паролей.'%(k['expected_user_count'],k['emitted_user_count'],age),log)
    assert r['integrity']['size']==60 and re.fullmatch('[a-f0-9]{64}',r['integrity']['digest'])
    add(short+'-007',machine,label+' · изменение файла','Дважды записать строку в контрольный файл и подтвердить изменение по размеру и наличию SHA-256.','Зарегистрирована операция modified для probe.txt. После второй записи размер 60 байт. Режим %s. Индекс и исходная запись доступны.'%r['integrity']['mode'],[log,g])
    add(short+'-008',machine,label+' · разные потоки','Проверить индексацию по идентификаторам реальных событий и отдельное выделение тестовой записи Windows.','Прямой запрос к индексу подтвердил %d событий. Совпали идентификаторы, типы, актив и признак реальных данных. Служебный маркер Application с кодом 170 попал в тестовый поток.'%r['direct'],log)
    value=logs/('52-'+vm+'-identity.json')
    nb=get(value)
    assert nb['asset']==asset and nb['version']=='0.1.6' and nb['alias']==account
    assert nb['identity_sha256']==h(folder/'identity.txt')
    assert nb["diff_path"]=='/asset/netbios'
    assert nb['seconds']>=0 and abs((dt.datetime.fromisoformat(nb['netbios_received'])-dt.datetime.fromisoformat(nb['connected'])).total_seconds()-nb['seconds'])<.001
    assert all(nb[k]for k in ('environment_agrees_with_registry','names_match','distinct_from_alias','portal_api','query','first_only','export','configuration_export','csv_export','export_address_match','export_binding_match','inventory','db','index','exact_search'))
    proof_nb=attach(value,at=nb["at"])
    add('NB-'+short,machine,label+' · получение имени NetBIOS при первом подключении','Сравнить активное имя из реестра Windows и переменную COMPUTERNAME с инвентаризацией ОС Wazuh, карточкой, журналом, выгрузками конфигурации и CSV, фильтром и полем индекса.',f"Все источники подтвердили одно имя. Имя отличается от псевдонима регистрации, ID {asset} сохранён. В журнале ровно одно добавление /asset/netbios. От подтверждения канала до записи имени сервером прошло {nb['seconds']:.3f} с. Имя, адрес и агент совпали в карточке, конфигурации и CSV. Имя найдено в портале и прямым запросом по полю индекса.",proof_nb)
    journey('path-'+vm,'FLOW-'+short,machine,label,r['events'])
    versions[label]=version+', Wazuh Agent '+agent
    return r,log,lines
def xp():
    r,log,lines=windows_vm("xp",3,"XP","Windows XP Professional SP2","5.1.2600",2,"xp")
    assert r['service']['group_config_status']=='synced'
    assert r['cyrillic']>0 and r['policy']['summary']['policy_max_age_seconds']==3710851
    assert re.fullmatch('[a-f0-9-]{36}',r["exact_test_cyrillic"])
    add('XP-009',sim,'XP · кириллица WinEvtLog','Получить через реальный агент русскую тестовую строку в CP1251, проверить точное совпадение после декодирования, отпечаток и изоляцию тестовых данных.','На тестовой копии сформирована отдельная запись Application 170 с кириллицей. Подтверждены точное совпадение русского текста, SHA-256 исходного события и наличие в индексе. ID '+r["exact_test_cyrillic"]+'. Событие отмечено как тестовое.',[log,'xp-guest.json'])
    kit=priv/'soc52/acceptance/enrollment'
    stock=get(kit/'xp-check-group.json')
    master=logged('52','xp-reference',('Manager media pair matched',))
    digest=stock['sha256']
    assert digest==h(kit/'default.mg')=='2b3a4ea671f5708e57c5a858c6ea686764f6477bbfa75cf4812952e5c3bb77ef'
    assert read(proof/master).count(digest)==2
    root=Path("F:/SOC-QA-016/windows/private/xp")
    assert len(stock['group'])==24 and all(h(root/'installed-default'/n)==v for n,v in stock['group'].items())
    st=attach(kit/'xp-check-group.json',at=stock["at"])
    add('XP-010',machine,'XP · штатная группа Wazuh','На чистой машине сравнить доставленные файлы с данными группы default менеджера и оригиналом, из которого сформирован архив.','Равны все 24 файла, включая merged.mg с переводами строк Windows. На сервере совпали два источника по 899402 байта. Проверка относится к штатной группе default.',[st,master])
    meter=logged('52','xp-stock',('bytes_sent:','bytes_received:'))
    t=read(proof/meter)
    vals=list(map(int,re.findall(r'bytes_sent:(\d+)',t)))
    times=re.findall(r'^\d{4}-\d{2}-\d{2}T[\d:]+\+00:00$',t,re.MULTILINE)
    assert len(times)==len(vals)==2 and 0<vals[1]-vals[0]<5000
    dt_sec=(dt.datetime.fromisoformat(times[1])-dt.datetime.fromisoformat(times[0])).total_seconds()
    assert dt_sec>=75 and t.count("'group_config_status': 'synced'")==2 and "'configSum': None" not in t
    assert not any('Could not move' in s and ('1176'in s or 'ar.conf'in s) for s in lines)
    add('XP-011',machine,'XP · проверка устранения повторной передачи','Наблюдать за счётчиком байтов действующего TCP-соединения более двух интервалов прежнего сбоя, затем сверить журнал агента.','В начале и конце наблюдения статус synced и заполненная сумма конфигурации. За %d с отправлено %d байт. Прежней ошибки 1176 и повторной передачи полного файла размером около 900 КБ за это время нет.'%(dt_sec,vals[1]-vals[0]),[meter,'xp-guest.json',master])
    cli=logs/'xp-reference-n.json'
    assert h(cli)=='205e252f3c349537449564a7bc02d9e066408257cb4fd6a9683f9e5f607dbcae'
    ref=get(cli)
    assert ref['stock_sha256']==digest and ref['group']==stock['group'] and ref['bytes']==1825540
    assert len(ref['code'])==3 and all(h(repo/k)==v for k,v in ref['code'].items())
    assert [j['version'] for j in ref['runs']]==['Python 3.12.16','Python 3.14.0']
    assert all(j['tests']==9 and j['passed']==8 and j['symlink_skipped']==1 and j['prepared']==j['export_matching']==24 and j['changed_byte_rejected'] is True for j in ref['runs'])
    cli_guest=logged('52','xp-reference-cli',('Ran 9 tests','\nOK\n','XP prepare PASS files=24','XP check PASS files=24','CentOS reference checks complete',*ref['code'].values()))
    add('XP-012',machine,'XP · повторяемая сверка группы default','На Windows сопоставить эталон и копию 24 файлов с XP, проверить отказ после изменения байта в отдельной копии. На CentOS проверить подготовку эталона и чтение его копии.',
        'На Windows в Python 3.12 и 3.14 совпали 24 файла общим объёмом 1 825 540 байт. Изменённая копия отклонена. В каждой версии 8 из 9 тестов прошли, создание символьной ссылки пропущено из-за прав. На CentOS пройдены все 9 тестов и обе команды на штатной группе. Утилита использует тот же разбор merged.mg, что и сборщик пакета.',[attach(cli,at=ref['at']),cli_guest,st])

def seven():
    r,log,lines=windows_vm("w7clone",4,"W7","Windows 7 Ultimate SP1","6.1.7601",1,"win7")
    iptrace=logged('52','ip-any-n',('"manager": "any"','"status": "active"','"source": "Wazuh Syscollector"'))
    t,=[json.loads(s)for s in read(proof/iptrace).splitlines()if s.startswith('{"asset"')]
    assert t['asset']=='arm-004'and t['address_match'] and t['inventory']==get(priv/'soc52/acceptance/w7clone-stream.json')['ip']
    c,*rest=t["changes"]
    assert c["action"]=="wazuh.connect" and "/binding/confirmed_at" in c["fields"] and "/asset/address" not in c["fields"]
    assert len(rest)==2 and {e["action"]for e in rest}=={"wazuh.netbios","wazuh.address"}
    n,=[x for x in rest if x["action"]=="wazuh.netbios"]
    v,=[x for x in rest if x["action"]=="wazuh.address"]
    assert n["fields"]==["/asset/netbios"] and v["fields"]==["/asset/address"]
    assert v["source"]=="Wazuh Syscollector № 004" and t["address_diff"] and t["manager"]=="any"
    assert 0<=c["seconds"]<=min(n["seconds"],v["seconds"])
    assert abs(n["seconds"]-c["seconds"]-get(logs/"52-w7clone-identity.json")["seconds"])<.001
    backup=Path('F:/SOC-QA-016/windows/private/w7clone/netafter.txt')
    assert t['inventory'].encode() in backup.read_bytes().replace(b'\x00',b'')
    summary=given('w7-guest-ip.json',dict(at=stamp(backup),guest='arm-004',observed_ipv4=t['inventory'],original_sha256=h(backup),same_as_inventory=True),at=stamp(backup))
    add('W7-009',machine,"Windows 7 · автоматический выбор адреса при значении any","Сравнить адрес внутри Windows с результатом штатной инвентаризации. При наличии одного разрешённого IPv4 сохранить только его, отдельно зафиксировать получение имени.",f'У активного агента менеджер вернул any. В карточке указан тот же адрес, что и в Windows. Источник адреса — Wazuh Syscollector. От подтверждения связи до записи имени прошло {n["seconds"]:.4f} с, до записи адреса {v["seconds"]:.4f} с. В журнале одно изменение /asset/address.',[iptrace,summary,'w7clone-stream.json'])
    pending=logged('52','w7clone-partial',('"quality": "partial"','"account_count": 4','"emitted_user_count": null','AssertionError'),status=1)
    complete=logged('52','w7clone-two-reports',('"reports": [',))
    assert h(proof/pending)=='9e27c3c307d100c0f6e3a7fb9065efde996f16c1cfd5661cc5bf9e310710f8c8'
    assert h(proof/complete)=='651bf849e4edc8ad8d3e1b27252b1135920bd4c22b7f458fa1c36f5ea961a623'
    batches,=[json.loads(x)['reports'] for x in read(proof/complete).splitlines() if x.startswith('{"reports"')]
    assert len(batches)==2 and all(row['details']==row['total']==5 and row['summary']==1 and row['ok']==row['indexed']==6 for row in batches)
    assert r['policy']['account_count']==5 and r['policy']['quality']=='ok'
    t0=dt.datetime.fromisoformat(read(proof/pending).splitlines()[0].split()[1])
    t1=dt.datetime.fromisoformat(read(proof/pending).splitlines()[-1].split()[1])
    assert t0<dt.datetime.fromisoformat(batches[-1]['first'])<dt.datetime.fromisoformat(batches[-1]['last'])<t1<dt.datetime.fromisoformat(batches[-1]['last_index'])
    add('W7-010',machine,'Windows 7 · проверка полноты во время передачи','Сопоставить промежуточное состояние с итогами двух циклов сбора. До получения сводки не принимать список за полный.',
        'Первую попытку сверки прервала проверка полноты. В момент передачи второго отчёта SOC показывал partial и 4 записи без сводки. После окончания передачи повторная проверка дала ok и 5 из 5. В каждом из двух циклов проиндексированы 5 записей и сводка. Сохранены оба протокола, повторная установка агента не потребовалась.',[log,pending,complete])
    confirm=logged('52','w7clone-pair-index',('"verified": true',))
    no_rows=logged('52','w7clone-pair-empty',('"verified": false','No reports rejected','Invalid ID rejected'))
    result,=[json.loads(x) for x in read(proof/confirm).splitlines() if x.startswith('{"reports"')]
    assert result['verified'] is True and len(result['reports'])==2
    for row,raw in zip(result['reports'],batches[::-1],strict=True):
        assert row['first']==raw['first'] and row['last']==raw['last'] and row['last_index']==raw['last_index']
        assert row['has_run'] and row['details']==row['identities']==row['expected']==row['emitted']==5
        assert row['summaries']==row['complete']==1 and row['indexed']==row['ok']==6
    last=logged('52','w7clone-cycles-good',('"verified": true',))
    empty=logged('52','w7clone-cycles-empty',('"verified": false','No reports rejected','Invalid ID rejected'))
    assert h(proof/last)=='8c7e032b432240c94cc214ee5bf554887f0480d6349f137ae04063cccd7ded55'
    assert result==next(json.loads(x) for x in read(proof/last).splitlines() if x.startswith('{"reports"'))
    add('W7-011',machine,'Windows 7 · сверка двух циклов сбора','Проверить на сервере число различных SID, итоги и индексацию по идентификаторам запуска. Исключить успешную проверку при пустой выборке и неверном ID.',
        'Сценарий account-cycles.sh подтвердил обе сводки. В каждой 5 разных SID, 5 ожидаемых и 5 полученных записей. Проиндексированы все 12 строк двух циклов. Без отчётов получен код 1, при неверном формате идентификатора код 2.',[last,empty,confirm,no_rows])
    examples=logged('52','w7clone-cycles-fixtures',('Verified synthetic reports 13 rejected 12',))
    add('W7-012',sim,'Полнота отчёта · контрольные примеры','Проверить логику сверки пары отчётов на учебных данных в запросе только для чтения.',
        'Полный набор принят. Все 12 неполных или некорректных наборов отклонены. В числе проверок пустой или повторный SID, пробелы вместо ID запуска, ошибочная политика, отсутствие индексации и замена сводки учебными данными. Записей в таблицы не добавляли.',examples)
def ten():
    r,log,lines=windows_vm("w10",5,"W10","Windows 10 Education","10.0.19045",0,"modern")
def name_swap():
    initial=get(logs/'52-w10-identity.json')
    fields=("registry_matches","same_alias","same_connection","unique","active_search","old_search_absent","exact_diff","index")
    stamp1=initial['os_scan']
    docs=[]
    for j,mode in enumerate(("checklab","checkold"),2):
        p=logs/('52-w10-'+mode+'.json')
        fact=get(p)
        assert fact['stage']==mode and fact['changes']==j and fact['agent']=='005' and fact['asset']=='arm-005'
        assert all(fact[k] is True for k in fields) and fact['original_connection']==initial['first_binding']
        assert fact['audit_path']=='/asset/netbios'
        assert dt.datetime.fromisoformat(fact['scan_at'])>dt.datetime.fromisoformat(stamp1)
        docs.append(attach(p,at=fact["at"]))
        stamp1=fact['scan_at']
    add('NB-REN',machine,'Windows 10 · смена имени и возврат','На отдельной копии АРМ в рабочей группе сменить имя, перезагрузить и дождаться нового снимка ОС. Повторить с исходным именем.','Сверены три последовательных значения имени с реестром и Wazuh, история поля /asset/netbios, поиск, карточка и индекс. Для одного arm-005 сохранились номер агента, исходное время подключения, название в SOC и единственная привязка Zabbix. Имя возвращено.',docs[::-1])
    first=get(priv/'soc52/acceptance/w10-stream.json')
    facts=[]
    for j in (1,2,3):
        f=logged("52","w10-retained-"+str(j),('"asset": "arm-005"','"agent": "005"'))
        a,=[json.loads(x)for x in read(proof/f).splitlines()if x.startswith('{"asset"')]
        assert a['names']==j and a['zabbix']==first["zabbix"] and a['originals']==a['indexed']>=8
        facts.append(a)
        docs.append(f)
    assert facts[0]['changes_at']<facts[0]['verified_at']<facts[1]['changes_at']<facts[1]['verified_at']<facts[2]['changes_at']<facts[2]['verified_at'] and len(set(x['sha256'] for x in facts))==1
    assert a['indexed']==len([r for r in records if r['id'].startswith('FLOW-W10-')])
    add("NB-EVT",machine,"История событий после смены имени Windows 10","До переименования выбрать проверенные события. После каждого перезапуска сверить их ID, виды, хеши оригиналов, актив и привязку к Zabbix. Выполнить отдельный запрос в индекс.",f'У одного актива после переименования и после возврата имени найдены все исходные события выборки, {a["indexed"]} из {a["indexed"]}. Совпали контрольные суммы исходных записей. Каждому событию соответствует один документ в индексе. Связь с Zabbix сохранилась.',docs[::-1]+['52-w10-result.log'])
def netbrowser():
    root=priv/'soc52/acceptance/ui'
    run,=[p for p in root.glob("identity_browser-*/execution.json") if get(p)['status']=='PASS']
    meta=get(run)
    data=run.parent/'netbios.json'
    assert meta["runner"]=="10.77.40.33" and meta["server"]=="https://10.77.40.52"
    assert meta["input"]=={"browser.py":h(repo/'tests/browser.py'),"identity_browser.py":h(lab/'identity_browser.py')}
    assert meta['output']=={'netbios.json':h(data)}
    nb=get(data)
    assert nb['logout']==401 and len(nb['observations'])==6
    assert {(x['asset'],x['width']) for x in nb['observations']}=={('arm-%03d'%a,w)for a in (3,4,5) for w in (390,1440)}
    assert all(x[k] for x in nb['observations']for k in ('card','list','title','alias'))
    f=[attach(run,'netbios-execution.json',meta['end']),attach(data,at=nb['at'])]
    add("NB-UI",ui,"Реестр и карточки АРМ в браузере","Открыть карточки трёх реальных ВМ Windows при ширине 390 и 1440 пикселей. Сравнить имя в списке, заголовке и поле с ответом сервера.","Подтверждены шесть отображений NetBIOS. Название в SOC осталось доступно. На каждой ширине имя помещается на экране. После выхода API вернул 401.",f)
def fix_j():
    old=logs/'candidate-i'
    prior=h(priv/'candidate016i'/archive.name)
    assert prior=='9c4f547f8c1f6c56cfaebb97d4189fadb0cea188437b7c7716b625b1212366fc' and sha!=prior
    reg=old/'52-identity-address-v4.log'
    change=old/'52-ipv4-fix-proof.log'
    diag=read(reg)
    assert "'ip': None" in diag and '"ip": "any"' in diag and 'netaddr 200' in diag
    verify=read(change)
    assert all(v in verify for v in ('live active any','Wazuh Syscollector','wazuh.address','/asset/address','exit 0'))
    failed=old/'52-w10-result.log'
    again=old/'52-w10-result-r1.log'
    end=read(failed).split('AssertionError: ')[1]
    assert "'windows.event'" in end and "usb.collector_ready" not in end and 'exit 1' in end
    assert 'Observation match arm-005 8 synced' in read(again) and 'usb.collector_ready' in read(again)
    src=Path('F:/SOC-QA-016/windows/private/w10-i')
    buf=(src/'usb-summary.txt').read_bytes().replace(b'\x00',b'')
    assert b'11:51:46' in buf and b'11:52:12' in buf and buf.count(b'collector_ready')==2
    log=(src/'ossec.log').read_bytes()
    assert any(b'19:52:22' in s and b'(1950)' in s and b'usb-storage-' in s for s in log.splitlines())
    for name in ('address','usb'):
        assert "FAILED (" in read(logs/('j-identity-'+name+'-red.log'))
    assert "Ran 21 tests" in read(logs/'j-identity-usb-green.log')
    f=given("history-windows-ip.json",dict(version="0.1.6",sha256=prior,status="FAIL",at=stamp(reg),
        expected="Определить адрес Windows 7, если инвентаризация допускает однозначный выбор.",
        actual="Подключение подтверждено, Wazuh показал any. Адрес не заполнен. Отдельный прогон исправления на той же ВМ подтвердил изменение одного поля.",
        trace_sha256=h(reg),retry_sha256=h(change)),stamp(reg))
    bad=given("history-windows-reader.json",dict(version="0.1.6",sha256=prior,status="FAIL",at=stamp(failed),
        expected="Доставить первые штатные наблюдения за СНИ в Windows 10.",
        actual="Две записи готовности сделаны до открытия файла агентом. Событие в индексе отсутствовало. Повтор после открытия файла прошёл.",
        trace_sha256=h(failed),retry_sha256=h(again),summary_sha256=h(src/'usb-summary.txt'),agent_sha256=h(src/'ossec.log')),stamp(failed))
    unit=next(r['proof'][0].split('/')[-1]for r in records if 'test_manager_any_recovers_one_address_once_after_confirmed_connection.' in r['actual'])
    streams=[]
    guests=[]
    for alias in ('xp','w7clone','w10'):
        label=alias+'-stream.json'
        p=priv/'soc52/acceptance'/label
        v=get(p)
        assert v['ip'] and v['first'] and v['ip'].startswith('10.77.40.')
        assert v['actions'].count('wazuh.address') in (0,1)
        assert label in known
        streams.append(label)
        guest=alias+'-guest.json'
        assert guest in known
        guests.append(guest)
        assert len([b for b in (Path('F:/SOC-QA-016/windows/private')/alias/'ossec.log').read_bytes().splitlines() if b'(1950)' in b and b'usb-storage-' in b])>=2
        t='52-'+alias+('-result-r1' if alias=='xp'else '-result')+'.log'
        assert t in known and 'usb.collector_ready' in read(proof/t)
        guests.append(t)
    add("FIX-006",machine,"Определение адресов АРМ при регистрации без IP","Сопоставить три свежие регистрации и повторить автотесты для ответов any, ручного решения, резерва и неполных данных.",
        "Для трёх ВМ заполнены адреса. При наличии единственного разрешённого адреса Syscollector повторный опрос сохраняет одну запись об уточнении. Отдельно зафиксирована исходная ошибка Windows 7.",streams+[f,unit])
    add("FIX-007",machine,"Первое событие готовности наблюдения за СНИ","На трёх свежих копиях проверить подготовку журналов и получение готовности без повторного запуска сборщика оператором.",
        "На XP, 7 и 10 агент распознал файлы на двое суток. На всех трёх в индексе есть usb.collector_ready. Прежний пропуск на Windows 10 и контрольный повтор выделены в истории.",guests+[bad,unit])
    t=logged("52","nb-timing",('"names": 1',))
    details,=[json.loads(s)['windows'] for s in read(proof/t).splitlines() if s.startswith('{"windows"')]
    assert len(details)==3
    ids=[]
    results=[]
    for vm,name,u in zip(['xp','w7clone','w10'],['Windows XP SP2','Windows 7 SP1','Windows 10'],details,strict=True):
        identity='52-'+vm+'-identity.json'
        assert identity in known
        actual=get(proof/identity)
        assert u['asset']==actual['asset'] and u['names']==1 and float(u['confirmed_to_name'])==actual['seconds']
        ids.append(identity)
        results.append(name+' — '+u['issued_to_confirm'].replace('.',',')+' с и '+u['confirmed_to_name'].replace('.',',')+' с')
    add('NB-TIME',machine,'Время от выдачи пакета до подключения и получения имени','Раздельно измерить два интервала по записям журнала SOC от выдачи пакета до подтверждения канала и от подтверждения канала до записи NetBIOS.', '. '.join(results)+'. Первый интервал включает передачу пакета, установку и ожидание состояния active. Второй включает ожидание доступного снимка ОС и его обработку. В каждой системе одна первичная запись имени. Результаты относятся к стенду.',[t]+ids)
    raw=Path('F:/SOC-QA-016/windows/private')
    completed=[json.loads(line) for line in read(raw/'guest-tests.jsonl').splitlines() if line.strip()]
    starts={r['alias']:r['completed'] for r in get(raw.parent/'clones-g.json')}
    observations=[]
    for vm,label,name,mode,entry in zip(('xp','w7clone','w10'),('XP SP2','7 SP1','10'),('clock-ready.txt','netafter.txt','clock.txt'),('fixclock','labdhcp','clock'),ids,strict=True):
        root=raw/vm
        control=get(proof/entry)
        times=[]
        for path,phase in [(root/name,mode),(root/'detail.txt','detail')]:
            mark,=re.findall(rb'LocalDateTime=(\d{14}\.\d{6})([+-]\d{3})',(path.read_bytes().replace(b'\0',b'')))
            zone=dt.timezone(dt.timedelta(minutes=int(mark[1])))
            instant=dt.datetime.strptime(mark[0].decode(),'%Y%m%d%H%M%S.%f').replace(tzinfo=zone).astimezone(dt.timezone.utc)
            run,=[j for j in completed if j['vm']==vm and j['mode']==phase and j['rc']==0 and j['authorized'] and j['start']>=starts[vm] and dt.datetime.fromisoformat(j['start'])<=instant<=dt.datetime.fromisoformat(j['at'])]
            assert 0<=(dt.datetime.fromisoformat(run['at'])-instant).total_seconds()<4
            times.append(dict(offset=int(mark[1]),observed=instant.isoformat(),from_utc=run['start'],until_utc=run['at'],sha256=h(path)))
        assert times[0]['offset']==times[1]['offset']
        log_path=root/'ossec.log'
        notices=re.findall(rb'(?m)^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)[^\r\n]*\(4102\): Connected to the server',log_path.read_bytes())
        assert notices
        start=dt.datetime.strptime(notices[0].decode(),'%Y/%m/%d %H:%M:%S').replace(tzinfo=zone).astimezone(dt.timezone.utc)
        assert dt.datetime.fromisoformat(times[0]['observed'])<=start<=dt.datetime.fromisoformat(times[1]['observed'])
        saved=dt.datetime.fromisoformat(control['netbios_received'])
        assert start<saved and dt.datetime.fromisoformat(control['connected'])<=saved
        observations.append(dict(asset=control['asset'],first_4102=start.isoformat(),at=saved.isoformat(),seconds_approx=round((saved-start).total_seconds()),agent_log_sha256=h(log_path),clock_samples=times))
    evidence=given('netbios-first-connection.json',dict(observations=observations,source_precision_seconds=1,approximate=True),at=max(j['at'] for j in observations))
    a,b,c=[row['seconds_approx'] for row in observations]
    add('NB-4102',machine,'Первое соединение агента и запись имени на сервере','Привести первую отметку 4102 из журнала агента к UTC по часовому поясу гостевой ОС. Сопоставить с записью wazuh.netbios, проверив часы до и после соединения.',
        f'От первой отметки 4102 до записи имени на XP SP2 прошло около {a} с, на Windows 7 SP1 около {b} с, на Windows 10 около {c} с. Использованы часы разных машин. Точность журнала агента одна секунда. Обновление страницы и возможные повторные соединения отдельно не хронометрировали. Интервалы включают ожидание подтверждения связи от Wazuh.',[evidence]+ids)
def asa():
    acceptance=priv/'soc52/acceptance'
    state=get(acceptance/'eve-state.json')
    assert state['version'].strip().endswith('9.13(1)') and len(state['clients'])==2
    assert all(len(x)==2 for x in state['clients'])
    clean=('before','after')
    assert not any('vpcs' in x or 'qemu-system' in x for t in clean for x in state['states'][t]['lines'])
    hashes=[re.search(r'lab-sha256 ([0-9a-f]{64})',' '.join(state['states'][s]['lines']))[1] for s in ['before','running','after']]
    assert set(hashes)=={'0754c2cc0bc8e4c2734e8965f02f1f376c06d85969700fbd81279a44ca1dccd8'}
    running='\n'.join(state["states"]["running"]["lines"])
    assert running.count('vpcs')==2 and running.count('qemu-system')==1
    warm=get(acceptance/'asa-warmup.json')
    assert sum('icmp_seq=' in v and "bytes from" in v for v in warm['vpcs'])==2
    w=given('asa-warmup.json',warm,at=warm["at"])
    e=given('eve-state.json',state,at=state['at'])
    b=logged("52","eve-alias-deploy-n",('restricted to one known sender','No asset mapping added.'))
    wrong=logged("52","eve-alias-deploy",("soc52",),status=1)
    assert h(proof/wrong)=='9cfbf2f16019f5e698fe7a3693cc6e7486c8d7a983775ba354a21d65491dd847'
    recheck=logged("52","alias-readback-n",('Host and isolated lab preconditions OK',sha+'  ../SOC-0.1.6.tar.gz','No temporary listener, all local files checked'))
    assert h(proof/recheck)=='44d2f9a9e30f94072385320017c4b376b149040708de48ad388b61a5e74fcc9f'
    add("LAB-BUILD",network,'Проверка сборки перед подключением ASAv','Прервать подготовку при несовпадении контрольной суммы. До повторного запуска сверить установочный архив, файлы и отсутствие временного приёмника.',
        'В первом вызове осталась сумма предыдущей редакции. Подготовка завершилась с кодом 1 до создания временного приёмника. Сверены установленный архив и ведомость файлов. Повторный запуск с проверкой контрольной суммы текущей сборки разрешил приём только с адреса ASAv.',[b,wrong,recheck])
    c=logged("52","eve-alias-remove",('Temporary lab listener removed.',))
    versions['Cisco ASAv']='9.13(1), EVE-NG'
    add("ASA-001",network,'Cisco ASAv и две рабочие станции EVE-NG','Проверить запуск копии лаборатории и версию устройства. Сопоставить контрольную сумму схемы до запуска, в работе и после остановки.','ASAv 9.13(1). Подтверждены две станции VPCS и одна виртуальная машина ASAv, два ответа ICMP, неизменная схема. Устройство отправляло сообщения по UDP на прежний адрес. Для этого адреса временно подключён второй слушатель SOC. Фильтр принимал сообщения только с адреса ASAv.',[e,w,b])
    add("ASA-002",network,'Завершение сетевого испытания','Остановить узлы, снять временный адрес и фильтр и подтвердить конфигурацию сервера.','Узлы остановлены, дополнительный адрес удалён. Файл площадки, идентификаторы десяти остальных контейнеров и основной слушатель проверены.',[c,e,b])
    info=get(acceptance/'asa-control.json')
    card=info['card']
    ip="10.77.40.30"
    aid="net-"+ip
    monitor,zm=stream_result("asa-stream",aid,"ASA-003")
    assert card["id"]==aid and card["ip"]==ip and card["enabled"] and not card["synthetic"]
    assert monitor["zabbix"]==card["zabbix"] and monitor["actions"].count("syslog.create")==1
    assert card["kind"]=='Межсетевой экран' and card["family"]=='syslog' and card["adapter"]=='cisco' and card['model']=='Cisco ASA' and card['first_transport']=='udp'
    ctrl=attach(acceptance/'asa-control.json',at=info['at'])
    add("ASA-004",network,'Обнаружение межсетевого экрана по первому сообщению','По прямому Syslog создать актив ASAv из разрешённой сети, распознать тип и связать с Zabbix без ручной правки реестра.',f'Создан {aid}. В карточке указан тип «{card["kind"]}». Модель {card["model"]}, адаптер {card["adapter"]}. В журнале ровно одно добавление источника и одна привязка к хосту Zabbix.',[ctrl,zm,b])
    stop=logged("52","asa-stop",("Receiver running false",))
    start=logged("52","asa-start",("Receiver running true",))
    modes=['online','loss','restored']
    titles=['Прямой Syslog от ASAv','Остановка приёмника Syslog','Приём после запуска']
    allrows={}
    denied=set()
    for n,(mode,title) in enumerate(zip(modes,titles),5):
        labname='asa-'+mode
        measure=logged('52',labname)
        rec,=[json.loads(s) for s in read(proof/measure).splitlines() if s.startswith('{"after"')]
        traffic=get(acceptance/(labname+'.json'))
        sql=get(acceptance/('asa-direct-'+mode+'.json'))
        t1=given(labname+'.json',traffic,at=traffic['end'])
        d1=given('asa-direct-'+mode+'.json',sql,at=sql['at'])
        on=mode!='loss'
        assert traffic["phase"]==rec["phase"]==sql["phase"]==mode and traffic['receiver']==on
        assert rec['running']==str(on).lower() and rec['peer']==ip and rec['port']=='514/udp'
        assert rec['start']==sql['start'] and rec['end']==sql["end"]
        assert rec['start']<=traffic['start']<=traffic['end']<=rec['end']
        assert sum('bytes from' in v and 'icmp_seq=' in v for v in traffic['vpcs'])==4
        assert sum('tcp_seq=' in v for v in traffic['vpcs'])==12
        packets=rec['after']['packets']-rec['before']['packets']
        assert packets==sql['packets']==rec['packets'] and packets>0
        rows=sql['rows']
        assert len(rows)==(packets if on else 0)
        assert all(v['asset']==aid and v['indexed'] and v['quality']=='ok' and v['transport']=='syslog-udp' and v['sender']==ip for v in rows)
        assert len({v["event"]for v in rows})==len(rows)
        assert not set(allrows).intersection(v['event']for v in rows)
        allrows.update((v["event"],v) for v in rows)
        denials=[v['event']for v in rows if str(v["code"])=='106023' and v['kind']=='network.deny']
        assert len(denials)==(12 if on else 0)
        denied.update(denials)
        if on:assert any(str(v["code"])=='106100' and v['kind']=='network.allow' for v in rows)
        tests=[measure,t1,d1]+([] if mode=='online' else [stop,start])
        note='Зафиксированы разрешения 106100 с действием permitted и 12 отказов 106023.' if on else 'Сообщения UDP в это время потеряны. При прямом подключении на сервере нет очереди перед отключённым приёмником.'
        add("ASA-%03d"%n,network,title,'Сопоставить ответы на разрешённые ICMP, 12 обращений к одному закрытому ACL сервису, число UDP-датаграмм до обработки и поступление событий в индекс.',f'Ответы ICMP 4 из 4. На сетевом интерфейсе учтено {packets} датаграмм, в базе и индексе {len(rows)}. '+note,tests)
    assert len(denied)==24
    incidents=info['incidents']
    assert incidents and all(x['asset']==aid and x['indexed'] for x in incidents)
    matching={k for i in incidents for k in i["evidence"] if k in denied}
    assert matching==denied
    add("ASA-008",network,"Автоматическая корреляция сообщений об отказе","Сопоставить ID реальных событий отказа с доказательствами автоматически созданных инцидентов.",f'Связаны {len(matching)} из 24 отказов. Уникальных инцидентов с этими событиями {len({x["incident"]for x in incidents if denied.intersection(x["evidence"])})}. Проверены актив и индексация.',[ctrl,'asa-direct-online.json','asa-direct-restored.json'])
    fullfiles=[]
    other=[]
    windows=[]
    for phase in modes:
        name="asa-db-"+phase+".json"
        combined=get(acceptance/name)
        original=get(acceptance/("asa-direct-"+phase+".json"))
        assert all(original[k]==combined[k]for k in ('start','end','packets','phase'))
        expected=[r for r in combined['rows'] if r['transport']=='syslog-udp' and r['sender']==ip]
        assert {r["event"]:r for r in expected}=={r["event"]:r for r in original['rows']}
        assert len(set(x['event'] for x in combined['rows']))==len(combined['rows'])
        additional=[r for r in combined['rows'] if r not in expected]
        other.extend([(phase,r) for r in additional])
        windows.append((len(combined['rows']),len(expected),len(additional)))
        fullfiles.extend([given(name,combined,at=combined["at"]),"asa-direct-"+phase+".json"])
    assert all(r['transport']=='zabbix-api' and r['kind']=='zabbix.sample' and r['asset']==aid and r['indexed'] for _,r in other)
    actual="Сверены все записи актива, принятые сообщения Syslog и показатели Zabbix по трём интервалам. "
    actual+=". ".join(f"{title} — {total}, {received} и {samples}"for title,(total,received,samples) in zip(("До остановки","При остановке","После запуска"),windows,strict=True))+". "
    actual+=f"Для всех {len(allrows)} принятых сообщений совпали идентификаторы и хеши обеих выборок. Отдельно учтены измерения Zabbix по API ({len(other)})."
    add("ASA-009",network,"Раздельный учёт Syslog и метрик Zabbix","Сопоставить все записи актива и только датаграммы с адреса ASAv за те же интервалы, сверить ID и исходные хеши.",actual,fullfiles)
    observations=input_rows('asa','net-10.77.40.30',["network.allow","network.allow","network.config","network.config","network.config","network.deny","network.end"])
    for r in observations:assert r["event"] in allrows or r['event'] in {v['event']for v in info["sample"]}
    journey('path-asa','FLOW-ASA',network,'Cisco ASAv',observations)
def distribution():
    path=logs/"43-local-export-n.json"
    d=get(path)
    original=h(repo/'distribution/offline.SHA256SUMS')
    assert d['template']==h(repo/'distribution/prepare.py') and d['original']==original=='53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7'
    assert d['start']<d['at'] and d["cleanup"] and "CentOS Stream release 10" in d["host"][0]
    v=d["result"]
    assert v['release']==sha and v['verified']==182 and v['exact']==177 and v['metadata']==4 and v['images']==1
    assert re.fullmatch('[a-f0-9]{64}',v['digest'])and 2*1024**3<v['bytes']<5*1024**3 and d["images_verified"]==9
    evidence=attach(path,at=d['at'])
    add("DIST-001",ops,"Повторная сборка автономного носителя из локального зеркала","Выполнить prepare.py --mirror с --export на CentOS Stream 10, сверить выходной каталог через ops.bundle и sha256sum. Сравнить все фиксированные файлы с исходным комплектом.",f'Получено {v["verified"]} файлов объёмом {v["bytes"]} байт. Контрольные суммы 177 исходных файлов совпали. Проверено образов Docker по digest — {d["images_verified"]}. Сформированы новый архив образов и четыре файла метаданных репозитория. SHA-256 новой ведомости {v["digest"]}. Временная копия удалена. Установка сервера проверена на исходном носителе. Загрузка из внешних репозиториев в испытание не входит.',evidence)
    clock=logs/"43-clock-build-n.json"
    t=get(clock)
    assert t["version"]=="0.1.6"and t["role"]=="media preparation" and t["release"]==sha
    assert abs(t["after_s"])<.5 and -86400<t["before_s"]<60 and t["changed"]==(abs(t["before_s"])>0.2)
    assert d['start']<=t["start"]<=t["at"]<=d["at"]
    assert t['unchanged_containers']==11
    detail='Часы гостевой системы сверены с хостом до формирования метаданных.' if t['changed'] else 'Корректировка часов не понадобилась.'
    add("DIST-002",ops,"Часы машины подготовки после возобновления","Проверить отклонение времени от системы оператора перед формированием метаданных DNF. Повторить измерение после сверки.",f'Отклонение времени на ВМ сборки от часов клиента до проверки {t["before_s"]:+.3f} с. {detail} Повторное отклонение {abs(t["after_s"]):.3f} с. Настройки служб времени не меняли. После сборки совпали ID всех 11 ранее запущенных контейнеров машины подготовки.',[attach(clock,at=t["at"]), evidence],at=d["at"])
def hotplug():
    names=['xp-qa-copy','xp-qa-ide','xp-qa-boot','usb-initial','usb-net','usb-online','usb-remove-n','usb-attach','usb-detach','usb-poweroff','usb-stop']
    acc=priv/'soc52/acceptance'
    logs={k:logged('60',k) for k in names}
    media=priv/'ops016/60-qa-media.json'
    m=get(media)
    assert len(m['images'])==2 and sha in str(m["checks"])
    p=attach(media,at=m["at"])
    boot=logged('60','usb-runtime')
    assert 'Verified active gateway' in read(proof/logs['usb-online'])
    assert 'exited 0 false' in read(proof/logs['usb-stop']) and 'Disposable guest disks removed' in read(proof/logs['usb-stop'])
    assert '10.77.40.52' in read(proof/logs['usb-online'])
    values=get(acc/'usb-events.json')
    report=get(acc/'usb-sessions.json')
    u=given('usb-events.json',values)
    s=given('usb-sessions.json',report)
    a,b=report['sessions']
    assert b['origin']=='present_on_start' and b['seconds'] is None and a['origin']=='connected' and a['seconds']>0 and b['device']==a['device'] and not b['serial'] and not a['serial']
    assert all(r['indexed'] and not r['synthetic'] and r['quality']==('gap' if r['kind']=='usb.collector_gap' else 'ok') for r in values['rows'])
    gaps=[r for r in values['rows'] if r['kind']=='usb.collector_gap']
    parse=dt.datetime.fromisoformat
    rows=[r for r in values['rows'] if r['kind'] not in {'usb.collector_gap','usb.collector_heartbeat'}]
    assert len(gaps)<=1
    if gaps:
        gap=gaps[0]
        assert gap['reason']=='disk_query' and parse(gap['ts'])<parse(rows[0]['ts']) and parse(gap['received'])<parse(rows[1]['received'])
    sample=rows
    metadata=[x for x in rows if x['kind']=='usb.metadata']
    rows=[x for x in rows if x['kind']!='usb.metadata']
    assert len(rows)==5
    assert [r['kind'] for r in rows]==['usb.collector_ready','usb.present_on_start','usb.disconnected','usb.connected','usb.disconnected']
    assert len(set(x["id"] for x in sample))==len(sample)
    assert all(x['device']==a['device'] and not x['serial'] for x in sample[1:])
    assert rows[1]['drives']==['D:'] and rows[3]['drives']==['D:']
    assert all(x['drives']in (None,[],['D:']) for x in sample[1:])
    actual=get(acc/'usb-metadata.json')
    before=given('usb-metadata.json',actual,at=actual['at'])
    assert actual['initial']==b and b['model']==rows[1]['model'] and a['model']==rows[3]['model']
    state=actual['state']
    model=state['data']['model']
    assert model=="QEMU QEMU HARDDISK USB Device" and state['data']['drives'] in (['D:'],[])
    assert state['subject']=='device:'+b['device'] and state['event_id']==b['end_id'] and state['data']['action']=='disconnected'
    assert all(x['model']==model or x['model'] is None and x['kind'] in ('usb.present_on_start','usb.connected') for x in sample[1:])
    assert all(x['model']==model for x in (rows[2], rows[4]))
    updates=[]
    for first, end, title in [(rows[1],rows[2],"При запуске"), (rows[3],rows[4],"При повторном подключении")]:
        inside=sample[sample.index(first)+1:sample.index(end)]
        assert all(x in metadata for x in inside)
        if not first['model']:
            enriched=next(x for x in inside if x['model']==model)
            delay=(parse(enriched['ts'])-parse(first['ts'])).total_seconds()
            assert 0<=delay<=30
            updates.append(title+f" модель получена через {delay:g} с.")
        else:
            updates.append(title+" модель получена при первом опросе.")
        for row in inside:
            delta=(parse(end['ts'])-parse(row['ts'])).total_seconds()
            assert 0<=delta and parse(row['ts'])>=parse(first['ts'])
            if row['drives']==[]:
                updates.append(f"За {delta:g} с до события отключения агент передал пустой список томов.")
    assert sum(sample.index(hi)-sample.index(lo)-1 for lo,hi in [(rows[1],rows[2]),(rows[3],rows[4])])==len(metadata)
    startup=(parse(rows[1]['ts'])-parse(rows[0]['ts'])).total_seconds()
    assert 0<=startup<=120
    def qmp(name,cmd):
        t,=re.findall('QMP ([^ ]+) '+cmd+' ',read(proof/logs[name]))
        return parse(t)
    duration=(qmp('usb-detach','device_del')-qmp('usb-attach','device_add')).total_seconds()
    assert 0<duration<100 and abs(a['seconds']-duration)<=18
    assert (parse(rows[4]['ts'])-parse(rows[3]['ts'])).total_seconds()==a['seconds']
    assert [r['kind'] for r in rows]==['usb.collector_ready','usb.present_on_start','usb.disconnected','usb.connected','usb.disconnected']
    add('USB-001','Windows XP SP2 · QEMU','Устройство обнаружено при запуске','Загрузить независимую копию XP с виртуальным накопителем, не создавать событие нового физического подключения.',f'В одноразовой копии для QEMU 7.2.22 указан совместимый IDE-контроллер. Накопитель обнаружен через {startup:g} с после запуска опроса. Портал показал present_on_start и не присвоил длительность.',[s,u,p,boot]+[logs[n] for n in names[:7]],at=values['at'])
    add('USB-002','Windows XP SP2 · QEMU','Повторное подключение и отключение','После стартового интервала добавить то же устройство в режиме чтения, получить подключение, метаданные и отключение.',f"Устройство SOCQA481 идентифицировано по PnP ID. Буква диска D получена при первом обнаружении. Модель устройства по данным гостевой ОС — {model}. Отдельный серийный номер не получен. Интервал команд QEMU {duration:.2f} с. Длительность по меткам двух дискретных опросов гостевой ОС {a['seconds']} с. Доказательство операций копирования не формировалось.",[s,u,logs['usb-attach'],logs['usb-detach']],at=report['at'])
    add('USB-003','Windows XP SP2 · QEMU','Завершение проверки USB','Выключить гостевую ОС, исключить одновременную работу двух копий с одним ID агента. Удалить временные диски эмулятора.','Выключение по ACPI, код 0. Одноразовые образы и транспорт удалены. Исходная VMware-машина не использовалась для эмуляции.',[logs['usb-stop'],logs['usb-poweroff']])

    aux=logged("60","usb-host-halt",("Disposable emulator absent","kdump.service ","Requesting clean shutdown"))
    health=re.search(r'(?m)^kdump.service (active|failed|inactive)$',read(proof/aux))[1]
    failed_boot=logged("60","native-boot-services",("kdump.service loaded failed failed","MemTotalMiB: 1708"))
    zero=logged("60","kdump-cause",("Crash reservation bytes\n0\n","crashkernel=2G-64G:256M","No memory reserved for crash kernel"))
    now=logged("60","services-ready-n",("kdump.service\nResult=success ExecMainStatus=0 LoadState=loaded ActiveState=active","wazuh-agent.service\nResult=success ExecMainStatus=0 LoadState=loaded ActiveState=active","MemTotalMiB: 2205"))
    reserve=logged("60","reserve-usb",("Crash reservation bytes\n268435456\n","crashkernel=2G-64G:256M","active\nactive"))
    assert health=='active'
    add('LAB-KDUMP',machine,'Резерв аварийной памяти на вспомогательной CentOS','Проверить состояние kdump и агента до и после изменения объёма памяти и при выключении.','При 1 792 МиБ резерв отсутствовал, kdump завершилась ошибкой. После увеличения ОЗУ ВМ до 2 560 МиБ ядро зарезервировало 256 МиБ. Службы kdump и Wazuh активны. Аварийное завершение ядра не вызывали.',[failed_boot,zero,now,reserve,aux])
    retry=[logged("60",k,("qmp_capabilities","TimeoutError"),status=1) for k in ('usb-remove-first','usb-state-n')]
    assert all("device_del" not in read(proof/f) for f in retry)
    usage=logged("60","usb-diag-fast-n",("1.122GiB / 1.125GiB","running 7192 false"))
    pressure=logged("60","usb-runstate-n",("max 432968","oom_kill 0","pgscan 61078246","memory.pressure: No such file"),status=1)
    more=logged("60","usb-resize-n",("1409286144 false","1.312GiB"))
    after=logged("60","usb-state-after-n",("query-status","'running': True","SOCQA481p"))
    assert 'device_del' in read(proof/logs['usb-remove-n'])
    add('LAB-USB',machine,'Повтор управления эмулятором USB','Убедиться в отсутствии отправленной команды извлечения после тайм-аута. Повторить при достаточном лимите памяти.','При лимите 1 152 МиБ два запроса управления QEMU остановились при согласовании протокола. OOM не зарегистрирован. После увеличения лимита до 1 344 МиБ тот же носитель оставался подключён. Первую команду извлечения выполнили один раз. Из-за отставания гостевых часов абсолютную задержку доставки по ним не оценивали.',retry+[usage,pressure,more,after,logs['usb-remove-n']])
    add("USB-006","Windows XP SP2 · QEMU","Завершение работы вспомогательного узла","Проверить отсутствие контейнеров эмулятора и его временных дисков, запросить штатное выключение Linux.",f"На вспомогательном узле эмуляции с 2 560 МиБ ОЗУ запрошено штатное выключение через systemctl poweroff. Состояние службы аварийного дампа kdump на этом узле — {health}. Состояние сервера SOC проверено отдельно.",[aux,logs['usb-stop']])
    if gaps:
        add('USB-004','Windows XP SP2 · QEMU','Разрыв опроса дисков','Обозначить пропуск опроса и исключить ложное подключение при возобновлении.','По времени предыдущего сеанса зарегистрирована ошибка disk_query, качество gap. После возобновления поступили collector_ready и present_on_start. Ошибка не образовала отдельный сеанс.',[s,u],at=values['at'])


    assert all(row['status']=='detached' for row in (a,b))
    assert {row['id'] for row in rows[1:]}=={row[k]for row in (a,b) for k in ('start_id','end_id')}
    assert not {x["id"]for x in metadata}.intersection({row[k]for row in (a,b)for k in ('start_id','end_id')})
    note=' '.join(updates)+f' Уточнений usb.metadata — {len(metadata)}. На портале два закрытых сеанса одного устройства. Каждая из четырёх границ ссылается на соответствующее событие подключения, обнаружения при старте или отключения.'
    add('USB-005','Windows XP SP2 · QEMU','Состав сведений о носителе в сеансе','Сверить момент получения модели, сохранность исходных идентификаторов и отсутствие ложного переподключения при уточнении сведений.',note,[s,u,before],at=report['at'])
    events=[dict(asset='arm-003',kind=x['kind'],event=x['id']) for x in sample]
    journey('path-usb','FLOW-USB',machine,'Windows XP SP2 · виртуальный накопитель',events)
def operationB():
    for code,step,name in [('OPS-006','restart-syslog','после перезапуска'),('OPS-010','restored-syslog','после восстановления')]:
        t,ff=syslog_proof('52',step)
        add(code,sim,'Приём сообщений '+name,'Проверить сохранение настроек UDP, передачу по трём транспортам и индексацию.','Найдены шесть контрольных сообщений, повреждённая запись изолирована. UDP-буфер %d байт, потерь не зарегистрировано.'%t['udp']['udp_buffer_bytes'],ff)
    f=logged('52','backup',('Резервная копия','.tar.gz: OK'))
    r=logged('52','restore',('Проверьте SHA-256 резервной копии','Live marker present after wrong digest','Post-backup marker absent','Проверено восстановление'))
    d=re.search(r'Резервная копия .*? SHA-256 ([0-9a-f]{64})',read(proof/f))[1]
    assert d in read(proof/r) and read(proof/f).count(' 600 ')>=2
    size=int(re.search(r'soc-[^ ]+\.tar\.gz 600 (\d+) root',read(proof/f))[1])
    add('OPS-007',ops,'Холодная резервная копия','Остановить службы, сохранить архив, защитить копию и вернуть все службы в работу.','Размер %d байт. У архива и суммы права 0600, владелец root. SHA-256 '%size+d+'.',f)
    add('OPS-008',ops,'Отклонение неверной суммы','Отказать при заведомо неверной сумме архива.','Восстановление отклонено. Контрольная запись, внесённая после создания копии, сохранилась.',[r,f])
    prev,old=prior_guard('52','pre-backup')
    after,new=prior_guard('52','restored')
    assert prev==after and prev.get('asset_netbios',0)==3 and prev['device_change']>0 and prev['device_binding']>0
    path=priv/'soc52/acceptance/restored-config/api.json'
    c=get(path)
    assert c['version']=='0.1.6' and c['manual']==4 and c['after_logout']==401
    assert c['templates']==get(priv/'soc52/acceptance/config-check/api.json')['templates']
    add('OPS-009',ops,'Восстановление сервера с журналом устройств','Восстановить проверенную копию и сравнить состояние до резервирования.','После восстановления более поздняя запись отсутствует. Данные на момент создания копии совпали. События — %(event)d, инциденты — %(incident)d, привязки — %(device_binding)d, заявки на комплект — %(package_request)d, записи журнала — %(device_change)d. Сверены записи NetBIOS всех трёх Windows-станций и три шаблона настройки. Доступность проверена через HTTPS.'%prev,[new,r,f,old,attach(path,'52-restored-config.json')])
    origin=logged("52","restore-additions",("Initial IDs retained, additional raw and indexed IDs identical ",))
    cross=logged("52","restore-crosscheck",("Initial IDs retained, additional raw and indexed IDs identical ",))
    total,prior=[int(v)for v in re.search(r'(?m)^event current (\d+) verified (\d+) identical True ',read(proof/new)).groups()]
    assert total>=prior==prev['event']
    extra=total-prior
    def recorded(x):
        raw=read(proof/x)
        count=int(re.search(r'Initial IDs retained, additional raw and indexed IDs identical (\d+)',raw)[1])
        assert count==extra
        return (re.search(r'Additional ID SHA256 ([a-f0-9]{64})',raw)[1],re.search(r'Previous snapshot saved at ([\dT:+.-]+)',raw)[1])
    assert recorded(origin)==recorded(cross)
    series=[line.split('|') for line in read(proof/origin).splitlines() if line.count('|')==6]
    detail=[line.split('|') for line in read(proof/cross).splitlines() if line.count('|')==7]
    assert sum(int(v[3])for v in series)==extra and all(v[2]=='f' and v[3]==v[4] for v in series)
    assert sum(int(v[4])for v in detail)==extra and all(v[4]==v[5] and v[-2:]==['0','0'] for v in detail)
    counts=collections.Counter()
    for src,transport,asset,period,qty,*rest in detail:
        assert period in ('early','newer') and int(qty)>0
        assert transport in ('wazuh','wazuh-api','zabbix-api'),(transport,src)
        counts[transport,period]+=int(qty)
    early=sum(n for (src,period),n in counts.items() if period=='early')
    actual=f"Сверены {prior} событий из исходной выборки. Всего в повторной сверке {total} записей. Дополнительных событий {extra}."
    if extra:
        channels=collections.Counter()
        for (src,period),quantity in counts.items():channels[src]+=quantity
        actual+=f" У {early} время приёма предшествует сохранению исходной выборки. После её сохранения принято {extra-early}. "+"По каналам "+", ".join(f'{src} — {n}' for src,n in sorted(channels.items()))+". ID совпали в исходных данных и индексе. Повторов SHA-256 исходного сообщения для той же пары актива и источника нет."
    add("OPS-011",ops,"Дополнительные события при повторном запуске","Сопоставить разницу наборов идентификаторов по источнику, времени, исходным записям и индексу. Исключить повтор исходного сообщения для той же пары актива и источника.",actual,[cross,origin,new,old])

def migration():
    installation("59",True)
    update_report("59",2)
    root,trace,f,tag=session_job("59","legacy-complete","0.1.5")
    before,ix1=extra_job(root,"verify-index",tag,"0.1.5")
    after,ix2=extra_job(root,"replay-index",tag)
    assert before==after and before['events']['total']==29 and before['incidents']['total']==9
    bad=priv/'soc58/acceptance'/'legacy'/'live-e66b0231fb.json'
    err=get(bad)[-1]
    assert err["test"]=='error' and err["result"]=='FAIL' and err["version"]=='0.1.5' and err["error"]=='ModuleNotFoundError'
    log=priv/'soc58/acceptance'/'legacy-rights-gtt4mxz.log'
    assert "No module named 'tools'" in read(log)
    retry=given("migration-client-initial.json",dict(at=err["at"],version="0.1.5",sha256="ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f",
        test="Подготовка исходных событий на стенде обновления",status="FAIL",
        expected="Загрузить комплект тестов и передать данные предыдущей версии.",
        actual="В копию клиента испытаний не был включён tools.policy. Запуск остановился перед загрузкой контрольной выборки.",
        error=err['error'],detail="No module named 'tools'",initial_report_sha256=h(bad),retry=f,repeat_result=ix1),err["at"])
    u,syslog=syslog_proof("59","older-syslog","0.1.5")
    add("UPG-005",sim,"Поиск после миграции","Повторно запросить исходные документы по спискам идентификаторов версии 0.1.5. Учесть отдельную проверку транспортов Syslog.","Состав 29 документов по 11 адаптерам и девяти инцидентов в индексах совпал. До обновления дополнительно передано шесть сообщений Syslog по разным транспортам. Первичный сбой подготовки старого клиента отражён отдельно. Повтор прошёл с модулем из архива 0.1.5.",[ix2,ix1,f,retry,*syslog])
    boot_result("59","UPG-006","Загрузка обновлённого сервера")
    count,replay=prior_guard("59","post-reboot")
    assert verified_items(replay)==verified_items("59-old-state.log")
    add("UPG-007",ops,"Повторная сверка после перезагрузки","На обновлённом узле после загрузки повторить проверку объектов исходной версии.","Восстановлена доступность всех %d исходных событий и %d инцидентов в индексе. Изменения проверяемых записей не обнаружены."%(count["event"],count["incident"]),replay)

    u,files=syslog_proof('59','renewed-syslog')
    cfg=priv/'soc59/acceptance/config-boot/api.json'
    assert get(cfg)['version']=='0.1.6' and get(cfg)['host']=='10.77.40.59'
    assert get(cfg)['intake']==get(priv/'soc59/acceptance/config-check/api.json')['intake']
    add("UPG-008",sim,"Новые события после обновления","Сверить версию приложения после загрузки, передачу тестовых данных тремя транспортами и сохранность изменений.","API сообщает 0.1.6. Все шесть новых сообщений есть в индексе. Неразобранное сообщение в карантине. Изменения политики при повторном чтении совпали.",[*files,attach(cfg,'59-config-boot.json')])
    note=logged("59","cache",(offline,"Local payload OK 152 files","Local-only DNF metadata refresh verified. Timer active.","Result=success","ExecMainStatus=0"))
    add("UPG-009",ops,"Локальный кэш DNF","Проверить состав установочного каталога, обновить метаданные без выхода в Интернет и проверить таймер сервиса.","Успешно сверены 152 локальных файла, манифест соответствует выпуску. Обновление метаданных завершилось с кодом 0. Таймер активен.",note)
def previous_log(node,label,check=(),status=0):
    path=priv/'previous-016k/ops016'/(node+'-'+label+'.log')
    lines=read(path)
    match=re.search(r'(?m)^end ([\dT:+Z.-]+)(?: elapsed [0-9.]+)? exit (-?\d+)\s*\Z',lines)
    assert match and int(match[2])==status,(path.name,status)
    assert all(k in lines for k in check),path.name
    return attach(path,'history-k-'+path.name,at=match[1])

def fix_k():
    old='eae8520d649e30068c8543263c5c0506d39d1094b9b5d466fc3cc689afd90d83'
    assert h(priv/'candidate016j'/archive.name)==old!=sha
    failure=previous_log("59","upgrade",("Upgrade failed after 408 seconds","Preserved code /opt/soc-prior-0.1.5-"+old[:12]),1)
    diag=previous_log("59","old-health-j",("Reproduced: Не готовы компоненты netbios","Prior state and deployment retained soc/platform:0.1.5-","11"))
    back=previous_log("59","prior-return",("SOC 0.1.5 · 11 компонентов · проверки завершены",))
    prior=previous_log("59","upgrade-k",("Upgrade took 116 seconds",))
    success="59-upgrade.log"
    assert success in known
    elapsed,=re.findall(r'(?m)^Upgrade took (\d+) seconds$',read(proof/success))
    assert 1<=int(elapsed)<3600
    assert h(priv/'candidate016k'/archive.name)=='5510aeb4247d20c2387731776e6d0c75d1917c3df09b683c812cea6d618b75a2'
    data=given("previous-backup-check.json",dict(
        version="0.1.6",sha256=old,at=utc(known[failure]),test="Обновление 0.1.5 до запуска нового обработчика",status="FAIL",
        expected="Сделать резервную копию и проверить работающий экземпляр предыдущей версии перед заменой контейнеров.",
        actual="Предварительная сборка запросила результат задачи NetBIOS у версии 0.1.5. Обновление прервалось до смены версии данных. Возвращён исходный каталог. Проверки 0.1.5 повторно пройдены.",
        observations=[failure,diag,back]),known[failure])
    add("FIX-008",ops,"Резервирование при обновлении с 0.1.5","Различить обязательные проверки старого и нового обработчиков. Сверить успешное обновление, сохранение истории и результат проверки резервной копии.",
        "Прежняя сборка "+old[:12]+" отклонена. После исправления обновление с 0.1.5 на промежуточную сборку заняло 116 с. При независимом повторе на чистом стенде до текущей сборки прошло "+elapsed+" с. Копия до миграции проверена по SHA-256. После обновления задача NetBIOS обязательна.",[success,prior,data,diag,back,failure])
    gate=previous_log("59","k-install-preview",("Версия 0.1.5 → 0.1.6",),1)
    mark=previous_log("59","isolated-cache-k",("Could not resolve host: mirrors.centos.org","Local payload OK 152 files","Timer active","Result=success","ExecMainStatus=0"))
    preview=previous_log("59","k-verified-preview",("Версия 0.1.5 → 0.1.6",))
    assert preview in known and "Plan " in read(proof/gate)
    plans=[re.search(r"(?m)^Plan ([a-f0-9]{64})$",read(proof/k))[1] for k in (gate,preview)]
    assert plans[0]==plans[1]
    assert "59-cache.log" in known and "59-n-install-preview.log" in known
    add("ENV-001",ops,"Проверка автономной среды перед обновлением","Разобрать отказ штатного задания DNF на изолированном предшественнике. Повторить предварительную проверку с тем же планом после подключения локального носителя.",
        "На промежуточной сборке 5510aeb4247d после расчёта плана обнаружен отказ dnf-makecache при обращении к внешнему зеркалу. Сверены 152 локальных файла. Таймер сохранён, обновление метаданных выполнено успешно. SHA-256 плана при повторе совпал. На новом стенде перед установкой текущей сборки проверка локального кэша также пройдена.",["59-n-install-preview.log","59-cache.log",preview,gate,mark])

def fix_m():
    import tarfile
    k='5510aeb4247d20c2387731776e6d0c75d1917c3df09b683c812cea6d618b75a2'
    l='e6c68d278cba06d18d5833623e1241fda5dd0fa0e5650fcd9a61a0a1d183c9f5'
    m='945f5f8c38e6a202594c9094596bfda257d28dc872ed8e8c2c739fed3a01aa32'
    assert sha=='a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3'
    def listing(label,pin):
        p=priv/('candidate016'+label)/archive.name
        assert h(p)==pin
        names={}
        with tarfile.open(p,'r:gz')as t:
            for member in t:
                if member.isdir():continue
                name=member.name.split('/',1)[1]
                assert member.isfile() and name not in names
                names[name]=(hashlib.sha256(t.extractfile(member).read()).hexdigest(),member.mode)
        assert len(names)==(236 if label=="n" else 235)
        return names
    a,b,c,d=[listing(*v)for v in [('k',k),('l',l),('m',m),('n',sha)]]
    changed={'CONTENTS.json','SHA256SUMS','docs/SOC.html','tests/test_backup_readiness.py','tests/test_onboarding.py'}
    assert a.keys()==b.keys()==c.keys()
    assert {n for n in a if a[n]!=c[n]}==changed
    assert {n for n in b if b[n]!=c[n]}==changed-{'tests/test_backup_readiness.py'}
    rawk=logged("49","k-suite",("Ran 129 tests","FAILED (errors=5)","IndexError: list index out of range"),1)
    assert h(proof/rawk)=='69fc72c9919d4dbc761b5f32eee7569a4aaa8ee21fcbde9ba7417472fe622e4e'
    assert read(proof/rawk).count('ValueError: Недостаточно места для резервирования')==4
    diag=logged('49','k-fixtures',('Test volume 67108864 required 268435584','first packet 0/1/1','Ran 2 tests','Temporary suite removed, platform unchanged'))
    rawl=logged("49","l-suite",("Ran 131 tests","FAILED (failures=1)","FAIL: test_late_syslog_keeps_distinct_event_and_receipt_windows","['network.link', 'network.syslog'] != []"),1)
    assert h(proof/rawl)=='8fc3b88b110eb4e7a302eaf54cf148ca2ebc994bde5243d2d8dc02cd4997a582'
    rawm='49-m-suite.log'
    if rawm not in known:logged('49','m-suite',('Ran 131 tests','\nOK\n'))
    assert h(proof/rawm)=='97ec0579cd2d30d95a11db2c4e4988bb2e8b3fe0e81fa7b1f9e6bcaf530404ac'
    old_image="soc/platform:0.1.6-8051b321e46a036b"
    assert all(old_image in read(proof/v)for v in [rawk,rawl,rawm])
    assert versions["Образ приложения"]=="soc/platform:0.1.6-767e436822380bf4"
    rawn="49-n-suite.log"
    if rawn not in known:logged("49","n-suite",("Ran 135 tests","\nOK\n"))
    assert h(proof/rawn)=="7f881d638191500d9c6cd0426305bbead01053664eb8624df817e7b26bec0444"
    assert versions["Образ приложения"] in read(proof/rawn)
    assert "Ran 135 tests" in read(proof/rawn)
    cases=[]
    for label in ['forward','reverse']:
        f=logged('49','n-fixture-'+label,('Ran 7 tests','\nOK\n','test_one_byte_short_of_the_reserve_does_not_stop_services','test_late_syslog_keeps_distinct_event_and_receipt_windows'))
        cases.append(f)
    x,y=[re.findall(r'(?m)^test_([a-z0-9_]+) \(',read(proof/f)) for f in cases]
    assert len(x)==len(y)==len(set(x))==7 and x[:5]==y[:5]and x[5:]==y[5:][::-1]
    for prev,digest,test,desc in [
        (rawk,k,'Повтор на другой дате и с небольшим временным томом','Четыре проверки резервирования зависели от объёма временного тома. Ещё одна проверка искала старое сообщение за последние 24 часа. Всего пять ошибок при 129 тестах.'),
        (rawl,l,'Изоляция двух сценариев Syslog','Новый тест использовал уже созданное сетевое устройство. Поэтому выборка содержала записи предыдущего примера. Один отказ при 131 тесте.')]:
        log=given('earlier-fixtures-'+digest[:12]+'.json',dict(sha256=digest,version='0.1.6',at=utc(known[prev]),status='FAIL',test=test,expected='Все проверки на отдельной тестовой базе должны завершиться успешно.',actual=desc,report_sha256=h(proof/prev)),known[prev])
        cases.append(log)
    for v in cases[:2]:assert versions['Образ приложения'] in read(proof/v)
    n_changes={'CONTENTS.json','SHA256SUMS','docs/SOC.html','README.md','tools/guide.py','docs/chapters/adapters.html','docs/chapters/deploy.html','soc/wazuh.py'}
    assert set(d)-set(c)=={'tests/test_z_windows_marker.py'} and not set(c)-set(d)
    assert {n for n in c if c[n]!=d[n]}==n_changes
    assert sum(c[n]==d[n] for n in c)==227 and sum(a[n]==d[n] for n in a)==225
    compare=given('fixture-files.json',dict(previous=[k,l,m],current=sha,identical_k_m=230,identical_m_n=227,identical_k_n=225,all=236,different_k_m=sorted(changed),different_m_n=sorted(n_changes),added_m_n=sorted(set(d)-set(c)),image=versions["Образ приложения"]),known[rawn])
    add("FIX-009",synthetic,"Граница свободного места в проверках резервирования","Проверить точный резерв и нехватку одного байта. Исключить зависимость теста от размера временного тома.",
        "В промежуточной сборке "+k[:12]+" том на 64 МиБ не вмещал резерв в 268 435 584 байта. Теперь тест управляет показанием свободного места. На границе копирование разрешено. При нехватке одного байта службы продолжают работать, файл не создаётся. Код резервирования не изменён.",[rawn,rawm,diag,rawk,compare,*cases[:3]])
    add("FIX-010",synthetic,"Независимость тестов Syslog от даты и порядка","Различить время сообщения и время приёма. Исключить смешение карточек при запуске двух сценариев в другом порядке.",
        "На промежуточной сборке "+l[:12]+" обнаружено повторное использование источника. Раздельные источники и относительные отметки времени проверены в обоих порядках. В каждой серии пройдено семь тестов, в текущем полном наборе 135.",[rawn,rawm,rawk,rawl,diag,compare,*cases])
    failed=priv/"previous-016m/ops016/52-m-qa-marker.log"
    assert h(failed)=="4e7261620a9be868244fbb0263bf061c1a4dae2073392c59a654dfcd352420b8"
    oldtext=read(failed)
    assert old_image in oldtext and "Ran 10 tests" in oldtext and "FAILED (failures=7)" in oldtext
    badnames=re.findall(r"(?m)^FAIL: (test_[a-z_]+)",oldtext)
    assert len(badnames)==7 and len(set(badnames))==3 and oldtext.count('AssertionError: True is not False')==7
    at=re.search(r'(?m)^end ([\dT:+Z.-]+) exit 1\s*\Z',oldtext)[1]
    original=attach(failed,"history-m-marker.log",at)
    hist=given("earlier-marker-m.json",dict(version="0.1.6",sha256=m,at=utc(at),status="FAIL",test="Проверка заголовков Windows",expected="Только контрольный источник SOC-QA в Application с кодом 170.",actual="Семь ложных меток в трёх методах дополнительной серии из десяти тестов.",report_sha256=h(failed)),at)
    trace=[logged("59","bench-n-qa-marker",(versions["Образ приложения"],"Ran 10 tests","\nOK\n"))]
    if "52-fresh-suite.log" in known:
        trace.insert(0,logged("52","n-qa-marker",(versions["Образ приложения"],"Ran 10 tests","\nOK\n")))
    for v in trace:
        positive=read(proof/v)
        assert positive.count(' ... ok')==10 and all(k in positive for k in badnames)
        pattern=r'(?m)^(test_[a-z0-9_]+) \(__main__'
        assert re.findall(pattern,oldtext)==re.findall(pattern,positive) and len(re.findall(pattern,positive))==10
    source=repo/'laboratory/verification/test_xp_encoding.py'
    testfile=given("marker-source.json",dict(path="laboratory/verification/test_xp_encoding.py",bytes=source.stat().st_size,sha256=h(source)),known[trace[0]])
    add("FIX-011",synthetic,"Упоминание SOC-QA в тексте события Windows","Проверить заголовок WinEvtLog и структурированные поля EventChannel. Обычная запись с похожим текстом должна остаться в рабочем потоке.",
        "На редакции M зафиксированы семь ложных меток в трёх методах. В редакции N сверяются журнал Application, источник SOC-QA и код 170. В действующем контейнере обработки прошли все 10 дополнительных тестов на подготовленных записях. В основной набор добавлены четыре проверки.",[*trace,rawn,hist,original,compare,testfile])
    here=priv/'soc59/advisor-delivery-n1.json'
    prior=priv/'previous-016k/soc59/advisor-fresh-r1-1.json'
    assert h(here)=='068eb8b27259e64b3ab5155599ad6a654b9f4e3b7abb12a721941cd8256dde19'
    old=priv/'previous-016m/soc59/advisor-delivery-m1.json'
    assert h(old)=='322dc582383e1546d204920331d59f98dfebf847cc2d03a3a67d9a8ac4560de4'
    assert h(prior)=='a19669f54ad156f35bca47ed7b34736bb975c510bef076439032c8aacf340f44'
    q,r=get(here),get(prior)
    prev=get(old)
    assert prev['release']==m and prev['hashes'].keys()==q['hashes'].keys()
    assert [name for name in q['hashes'] if q['hashes'][name]!=prev['hashes'][name]]==['compatibility.py']
    assert h(repo/'laboratory/advisor/compatibility.py')==q['hashes']['compatibility.py']
    assert h(repo/'laboratory/verification/compatibility_m.py')==prev['hashes']['compatibility.py']
    assert get(repo/'laboratory/verification/advisor-delivery-m.json')==prev and get(repo/'laboratory/verification/advisor-delivery.json')==q
    assert q['release']==sha and q['version']=='0.1.6' and q['assistant']=='0.1.0'
    assert q['kit']=='559fdc1d97d32e8ed7ee7b2d4e6c27ff76eb8f0a772cbac2ca637745028800f9'
    assert set(r['hashes'].items())<=set(q['hashes'].items())
    assert len(q['hashes'])==18 and 'compatibility.py' in q['hashes']
    for key in ['status','running_unchanged','absent_before_load','recreate','imageId','image_sha256','model_sha256','tag']:assert q[key]==r[key]
    assert q['status']=='PASS' and q['running_unchanged']==11 and q['absent_before_load'] and q['recreate']
    assert q['image_sha256']=='f5b95599d48be47e2fab76820de43be42d80c3b895744250274fc906016d7713'
    assert q['model_sha256']=='0ad885ffd4bb022fc4f0d33a3308fa108ef8613159d3b3a67e23abca056b7a6c'
    assert q['imageId']=='sha256:7448dd1d178f6307007f52b45997142b2740355f9a36f16bb4f188bbf4139fa6'
    versions["Помощник SOC"]="0.1.0 · Qwen3.5-0.8B Q8_0"
    add('AI-001',sim,'Развёртывание локального помощника из готового комплекта','В изолированной системе загрузить отсутствующий образ, проверить примеры SOC и два запуска Compose. Сравнить контейнеры SOC.',
        'Сверены 18 файлов передачи, модель и ID образа. После загрузки и повторного создания помощник отвечал через локальное гнездо. Все 11 идентификаторов контейнеров SOC сохранены. Матрица из 224 вопросов относится к отдельному исследованию помощника на более ранней сборке.',[attach(here,at=q['end']),attach(old,at=prev['end']),attach(prior,at=r['end']),compare])

def publication():
    f=logs/'public-build-n.json'
    info=get(f)
    assert info['commit']=='0df0d8f15b760c20fbe81b74364b946108271f59' and info['tree']=='5991aaa16717b4b47c6dc1e4d218cdab5021b1fc'
    assert info['git_fsck'] and info['sha256']==sha and info['version']=='0.1.6'
    assert info['autocrlf']==[False,True] and info['archives']==2 and info['tracked']==374 and info['installer_tests']==18
    assert info['source_files']==233 and info['install_files']==236 and info['executable_scripts']==27
    assert info['license']=='MIT' and h(repo/'LICENSE')==info['license_sha256'] and info['third_party_notices']
    assert info['dependencies_checked'] and h(repo/'fieldkit/windows.lock')==info['client_dependency_list']
    assert info['benchmark_tests']==15 and len(info['benchmark_files'])==11
    assert h(f)=='78fea1a7b8e7b7b8047c692bce2aa490027a76f54bcced1860c3b31d6940ac49'
    assert info['benchmark_files']=={v.name:h(v)for v in (priv/'soc59/bench/fieldkit').glob('*.py')}
    p=attach(f,at=info["at"])
    add("PUB-001",ops,"Сборка из открытого репозитория","Получить открытый коммит без входа на GitHub и повторить сборку с двумя настройками окончаний строк Git.",
        "Ревизия "+info["commit"]+". Проверены 374 файла, включая 27 исполняемых сценариев. Для 233 входных файлов и обоих значений core.autocrlf получены одинаковые байты архива. В каждой копии пройдены 18 проверок установщика, образа и метки Windows.",p)
    add("PUB-002",ops,"Лицензия и уведомления в архиве","Сопоставить LICENSE, NOTICE.md, ведомость происхождения, лицензию шаблонов Wazuh и условия гарнитуры с коммитом.",
        "Пять файлов совпадают с репозиторием. Лицензия авторских материалов SOC — MIT. Обозначение в манифесте совпало.",p)
    add("PUB-003",synthetic,"Повторение измерений · проверка клиента","Развернуть чистое окружение Windows из локального набора пакетов по хешам. Запустить тесты программы измерений с модулями tests из открытого репозитория.",
        "Проверены 15 зависимостей по хешам. В отдельном окружении пройдены 15 тестов клиента. При первом запуске без каталога tests две проверки завершились с ошибкой импорта. Для повтора подключены исходники из проверенной ревизии. Проверка измерителя учитывается отдельно от испытания под нагрузкой.",p)
    qa_code=repo/"laboratory/verification"
    expected=[h(qa_code/name)+"  "+name for name in ("delivery.py","test_delivery.py")]
    trace=logged("52","delivery12-q",[*expected,"Python 3.12.16","Ran 12 tests","OK","CentOS delivery checks complete"])
    assert read(proof/trace).count(" ... ok")==12
    add("PUB-004",synthetic,"Проверка утилиты сверки выпуска на CentOS","Проверить совпадение исходников по SHA-256 и выполнить двенадцать модульных проверок на CentOS Stream 10 с Python 3.12.16.","Все двенадцать проверок прошли. Для испытаний использованы временные файлы. Подтверждены отказы при подмене файла того же размера, изменении ведомости, ссылке, несовпадении эталона модели и несогласованной строке контрольной суммы установщика. Все файлы прочитаны по одному разу. Сверка файлов выпуска выполняется отдельно.",trace)

def pacing():
    root=priv/'soc59'
    history=priv/'previous-016k/soc59'
    status=priv/'pending-benchk-acceptance-016k.json'
    assert h(status)=='695aec9d7b000abc3d087d4c4b714c2b6f88784f68bee2e33ccfdd8eef1ee759'
    prior=get(status)
    assert prior['sha256']=='5510aeb4247d20c2387731776e6d0c75d1917c3df09b683c812cea6d618b75a2'!=sha
    assert len(prior['checks'])==23
    assert {x['id']:x['status']for x in prior['checks'] if x['status']!='PASS'}=={'BENCH-000':'BLOCKED','BENCH-CLOCK':'FAIL'}
    report=logs/'n-scheduler-unit-r1.log'
    tests=read(report)
    assert 'Ran 15 tests' in tests and tests.strip().endswith('OK') and tests.count(' ... ok')==15
    assert all(x in tests for x in ['test_early_wake_rechecks_deadline','test_late_wake_is_measured_not_clipped','test_one_minute_may_finish_after_the_next_starts'])
    oldlog=logs/'k-scheduler-unit.log'
    changes=json.loads(read(oldlog).splitlines()[0])
    assert changes['earlier']==h(history/'bench-clock-k2/endurance.py')
    assert changes['current']==h(root/'bench/fieldkit/endurance.py')==h(history/'bench/fieldkit/endurance.py')
    assert changes['tests']==h(root/'bench/fieldkit/test_pacing.py')
    assert len(changes['fixed_controls'])==5 and changes['clocks']['monotonic']['resolution']==0.015625
    pilot=root/'duration-qualify'
    files=[attach(report),attach(oldlog,'history-k-pacing.log')]
    for key in 'start.json run.json client.json minutes.jsonl resources.jsonl result-final.json index-final.json'.split():
        files.append(attach(pilot/key,'pilot-'+key))
    attempt=get(pilot/'result-final.json')
    assert get(pilot/'run.json')['release_sha256']==sha and attempt['status']=='PASS'
    assert len(attempt["counts"])==9 and set(attempt["counts"].values())=={3600}
    extra=[json.loads(x)for x in (pilot/'minutes.jsonl').read_bytes().splitlines()]
    assert len(extra)==3 and all(len(v['jitter_ms'])==60 and min(v['jitter_ms'])>=0 and max(v['jitter_ms'])<3000 for v in extra)
    delay=[v for x in extra for v in x['jitter_ms']]
    assert len(delay)==180
    add("FIX-CLOCK",sim,"Проверка времени отправки на клиенте Windows","Воспроизвести раннее пробуждение и задержку выгрузки предыдущей минуты в автоматических тестах. Провести короткую серию с реальными запросами.",
        "Сверен исправленный клиент. Пройдены 15 тестов, включая контроль раннего пробуждения и задержки выгрузки. За три минуты переданы 3 600 синтетических записей. Для 180 отправок отклонения составили от %g до %g мс. Девять счётчиков совпали. Предыдущий отказ измерителя относится к сборке 5510aeb4247d."%(min(delay),max(delay)),files,at=get(pilot/'run.json')['end'])

def endurance():
    folder=priv/'soc59/duration-standard10m'
    pkg=folder.parent/'bench'
    sys.path.insert(0,str(pkg))
    from fieldkit import metrics
    assert Path(metrics.__file__).resolve().is_relative_to(pkg)
    result=metrics.build(folder)
    assert result==get(folder/'metrics.json')
    assert result['status']=='PASS' and result['release']==sha and result['test_guest']=='10.77.40.59'
    assert result['minutes']==10 and result['frames']==600 and result['synthetic']
    assert all(n==12000 for n in result['counts'].values()) and len(result['counts'])==9
    assert result['identical_after_boot'] and result['before']!=result['after']
    q=get(folder/'repeat-exports.json')
    assert q['status']=='PASS' and q['events']==12000 and q['identical']==10 and q['release']==sha
    assert q['after_logout']==401 and all(x['identical']for x in q['series'])
    run=get(folder/'run.json')
    assert run['version']=='0.1.6' and run['site']['profile']=='standard'
    unit="n-scheduler-unit-r1.log"
    assert unit in known and "Ran 15 tests" in read(proof/unit) and "OK" in read(proof/unit)
    allnames=set()
    previous=priv/'previous-016k/soc59'
    for root,name,n in [(previous,"duration-standard2h-clock-k2",120),(previous,"duration-qualify",3),(previous,"duration-standard2h-interrupted-k1",22),(previous,"duration-standard2h",120),(priv/'previous-016m/soc59',"duration-qualify",3),(priv/'previous-016m/soc59',"duration-standard2h",120),(folder.parent,"duration-qualify",3),(folder.parent,"duration-standard2h",64),(folder.parent,"duration-standard10m",10)]:
        subjects={json.loads(v)["subject"] for v in (root/name/"minutes.jsonl").read_bytes().splitlines()}
        assert len(subjects)==n and allnames.isdisjoint(subjects)
        allnames.update(subjects)
    assert get(previous/'duration-standard2h-interrupted-k1/interrupted.json')['subject'] not in allnames
    old_folder=folder.parent/'duration-standard2h'
    old_run=get(old_folder/'run.json')
    assert old_run['release_sha256']==sha and old_run['minutes']==120 and old_run['state']=='INTERRUPTED'
    assert old_run['observer']==0 and old_run['issues']==[] and (old_folder/'STOP').is_file()
    assert not (old_folder/'result-final.json').exists() and utc(old_run['end'])<utc(run['begin'])
    interruption=[json.loads(row)for row in (old_folder/'minutes.jsonl').read_bytes().splitlines()]
    assert len(interruption)==64 and all(row['minute']==i and all(row[k]==1200 for k in ['sent','accepted','dashboard','exported'])for i,row in enumerate(interruption,1))
    previous_proof=[attach(old_folder/key,"stopped-"+key)for key in ('start.json','run.json','minutes.jsonl','resources.jsonl')]
    add("BENCH-000",sim,"Остановленная серия при смене длительности","Пройти 120 минут при 20 событиях в секунду и сверить индекс после перезагрузки.","Серию на 120 минут остановили через STOP при переходе на десятиминутные прогоны. Состояние INTERRUPTED. Записаны 64 полные минуты и 76 800 событий с совпадающими счётчиками клиента, приёма, панели и CSV. Полной сверки индекса для этой попытки нет. Её результаты исключены из BENCH-001–006.",previous_proof,status="BLOCKED",at=old_run["end"])
    files={}
    for name in ['start.json','run.json','client.json','metrics.json','minutes.jsonl','resources.jsonl','index-final.json','index-after-reboot.json','result-final.json','result-after-reboot.json','boots.json','repeat-exports.json']:
        files[name]=attach(folder/name,"long-"+name)
    def examples(keys):return [files[x] for x in keys.split()]
    f=examples('metrics.json start.json run.json client.json minutes.jsonl')
    add("BENCH-001",sim,"Десять минут работы при 20 EPS","Передавать синтетические данные через HTTPS 10 минут на отдельный сервер стандартного профиля. Считать принятые события, отчёты и выгрузки.","Переданы 600 пакетов и 12 000 событий. Наблюдаемая скорость %(measured_eps)g EPS, длительность %(seconds)g с. Поиск и первичные выгрузки совпали по числу событий. Частота задана для всего потока. Метки этого повтора не пересекаются с предыдущими попытками и контрольной серией. Для диска F хоста VMware в сценарии задан защитный резерв 9 500 МиБ."%result,[*f,unit],at=result["end"])
    h1=result['http_ms']
    v=result['index_ack_ms']
    add("BENCH-002",sim,"Задержка подтверждения","Отдельно измерить ответы HTTP и время от приёма события до подтверждения записи в индексе.","HTTP p50 %g мс, p95 %g мс, максимум %g мс. Запись в индекс p50 %g мс, p95 %g мс, p99 %g мс, максимум %g мс."%(h1['p50'],h1['p95'],h1['max'],v['p50'],v['p95'],v['p99'],v['max']),examples('index-final.json metrics.json minutes.jsonl'))
    stats=result['resource']
    assert stats["containers_min"]==stats["containers_max"]==11 and stats['data_initial_mib']>0
    add("BENCH-003",sim,"Ресурсы стандартной установки","Вести измерения на сервере с 6 vCPU и 12 ГиБ памяти в течение всей серии.","Измерений %(samples)d. CPU в среднем %(cpu_average)g %%, p95 %(cpu_p95)g %%, пик %(cpu_peak)g %%. Пиковая рабочая память контейнеров %(containers_peak_mib)d МиБ. Свободно не менее %(ram_floor_mib)d МиБ RAM. Прирост данных %(data_delta_mib)d МиБ."%stats,examples('metrics.json resources.jsonl run.json'))
    boot_result("59","BENCH-004","Перезагрузка после длительной нагрузки","bench")
    add("BENCH-005",sim,"Поиск всей серии при повторном запуске","Вновь получить все идентификаторы из индекса. Сравнить с исходным набором и с записями PostgreSQL.","Совпали идентификаторы 12 000 уникальных событий. Подтверждены все сообщения источника и исходные записи. SHA-256 перечня ID "+result['id_sha256']+".",examples("result-after-reboot.json index-after-reboot.json index-final.json result-final.json boots.json metrics.json"))
    add("BENCH-006",sim,"Повторная выгрузка минутных выборок","Сверить полный CSV каждой минуты после загрузки с исходной выгрузкой по SHA-256 и числу строк.","Совпали все 10 выгрузок по 1 200 событий. Подтверждён код 401 после выхода.",examples("repeat-exports.json minutes.jsonl"),at=q["end"])
def live():
    update_report("49",10)
    cfg=get(priv/"soc49/acceptance/config-check/api.json")
    files=["49-config-check.json","49-SOC-ios.cfg.txt","49-SOC-asa.cfg.txt","49-SOC-generic.cfg.txt"]
    root=priv/'soc49/acceptance/trusted'
    src=root/'trusted.json'
    c=get(src)
    assert c['version']=='0.1.6' and c['secure'] and c['login']==c['page']==200 and c['logout']==401
    assert c['shortcut'] and not c['errors'] and c['review_left_unseen']
    assert c['templates']==cfg["templates"] and set(c['fields'])=={r["path"] for r in cfg['intake']}
    assert set(c["views"])=={"connect.png","history.png","mobile-history.png"}
    own=[attach(src,'49-chrome.json',at=c['at'])]
    for name,digest in c['views'].items():
        assert h(root/name)==digest
        own.append(attach(root/name,'49-chrome-'+name))
    versions["Chrome · Windows 11"]=c["browser"]
    add("LIVE-001",real,"Вход с Windows 11 после обновления","Проверить Chrome с доверенным в профиле УЦ, вход, переход к подключению оборудования, выгрузку файлов и выход.",f'Chrome {c["browser"]}. Защищённый контекст, вход 200. Подтверждены три файла Syslog, переход из раздела сетей, {len(c["fields"])} полей журнала на экранах двух размеров. После выхода получен код 401. Ошибок интерфейса нет.',own+files)
    pinned=logs/'49-pinned-windows.json'
    test=get(pinned)
    assert test["source"]=="Windows 11" and test["tls"]=="TLSv1.3" and test["ca"]=="da4da521bb815b293364e34e3f205ca0b30d1227623f4ba330bdf956cc08961e"
    assert [(item["path"],item["status"]) for item in test['checks']]==[('/',200),('/api/me',401),('/wazuh/api/status',401),('/zabbix/index_http.php',401)]
    assert len(set(item['cert'] for item in test['checks']))==1 and re.fullmatch('[a-f0-9]{64}',test['checks'][0]['cert'])
    cold=logged('49','n-cold-check',('Portal admin and three PostgreSQL roles verified','Wazuh agent creation role verified','Zabbix, Indexer, Dashboard access and role boundaries verified','SOC 0.1.6 · 11 компонентов · проверки завершены'))
    add("LIVE-002",real,"Проверка TLS и ограничений доступа после перезапуска","Сверить УЦ и ответы четырёх точек входа без авторизации после холодного запуска обновлённой ВМ.","Проверены 11 компонентов. На Windows 11 клиент Python доверял только сохранённому УЦ SOC и проверял адрес сервера. По TLS 1.3 стартовая страница вернула 200, API портала, Wazuh и Zabbix вернули 401. Для всех запросов совпал сертификат. Дополнительную ВМ консоли не запускали из-за ограничений памяти.",[cold,attach(pinned,at=test["at"])])
    snapshot=logged("49","backup-final",("Резервная копия",".tar.gz: OK"))
    z=logs/'49-backup-check.json'
    v=get(z)
    q=v['check']
    assert v['separate_disk'] and v['size']>0 and q['verified'] and q['snapshot']['version']=='0.1.6'
    assert v['name'] in read(proof/snapshot) and q['source_sha256'] in read(proof/snapshot)
    assert re.fullmatch('[a-f0-9]{64}',q['sealed_sha256'])
    add("LIVE-003",ops,"Защищённая копия после обновления","Вывести копию на другой физический диск. Проверить расшифрование и исходный SHA-256 с помощью профиля владельца.",f'Архив 0.1.6 сохранён в зашифрованном контейнере размером {v["size"]} байт. Проверены обе суммы и версия снимка. SHA-256 контейнера {q["sealed_sha256"]}. Для чтения нужен профиль владельца.',[attach(z,at=v['at']),snapshot])


def limitations():
    rows=[]
    for short,product in [('KSC','Kaspersky Security Center'),('KES','KES'),('KICSN','KICS for Nodes'),('KICSNET','KICS for Networks')]:
        rows.append((short+'-LIVE',product,'Проверить реальный экспорт, действие, идентификатор устройства и свежесть защиты до инцидента.','Владелец подтвердил отсутствие отдельного стенда. Нужен разрешённый экспорт с версией продукта и известным временем контрольного события либо подключение экземпляра. Синтетический разбор не подтверждает живой тракт.','BLOCKED'))
    for number,name,want,fact in [
        ('XP3','Windows XP SP3','Повторить проверку агента 4.13.1, событий, снимка SID и USB.','Доступна XP SP2. Нужна отдельная тестовая машина SP3.'),
        ('WS','Windows Server','Проверить установку и журналы в выбранной версии Windows Server.','Требуется разрешённый стенд серверной редакции.'),
        ('CAT','Cisco Catalyst','Принять сообщения реального устройства, проверить код и идентификатор порта.','Нужен согласованный коммутатор или его обезличенный экспорт. Проверка ASAv охватывает другой источник.'),
        ('OT','Пассивный источник АСУ ТП','Сверить наблюдение одобренного датчика с приёмом и нормализацией.','Нет согласованного датчика или экспорта. Обращений в технологическую сеть не выполнялось.'),
        ('AD','Active Directory','Проверить сопоставление и отказ в доступе с реальным доменным каталогом.','Нужны тестовый домен и выделенная учётная запись. Проверка OpenLDAP отражена отдельно.'),
        ('USBP','Физический носитель и аудит доступа','Проверить реальное устройство и файловые события при настроенных аудите и SACL.','Нужны согласованный носитель, тестовая машина и разрешённые параметры аудита. Виртуальное подключение описано отдельно.'),
        ('CVE','Внешний источник уязвимостей','Сопоставить обнаружение и устранение с подтверждённым бюллетенем.','В изоляции нет согласованной актуальной базы и контрольного экспорта с устранением.')]:
        rows.append((number+'-LIVE',name,want,fact,'BLOCKED'))
    for number,name,want,fact in [
        ('ASA-EXTRA','ASAv VPN и административный вход','Получить реальные события VPN и изменения конфигурации при согласованном действии.','Отдельная проверка сетевых потоков ASAv не охватывает этот сценарий. Приняты сообщения класса network.config. Для подтверждения изменения с известным автором нужны отдельный сценарий и тестовая запись администратора. Для установки туннеля нужен профиль VPN.'),
        ('PP-ACTIVE','Изменение парольной политики на АРМ','Проверить фактическое применение и возврат отдельным администратором.','SOC принимает фактический отчёт и не меняет политику. Для этого сценария нужна отдельная согласованная операция администратора с протоколом до и после.'),
        ('SCALE-EXP','Профиль expanded','Измерить длительную нагрузку и заполнение диска.','Для expanded предусмотрены минимум 10 vCPU, 23500 МиБ памяти и 250 ГиБ свободного места. Для отдельного длительного теста требуются ресурсы и согласованный профиль потока.'),
        ('SOAK-LONG','Непрерывное испытание','Измерить поведение за полный период хранения.','На minimal выполнена короткая серия, на standard проведено десятиминутное испытание при 20 событиях в секунду. Для вывода об устойчивой нагрузке и заполнении хранилища необходим длительный прогон на целевом оборудовании.')]:
        rows.append((number,name,want,fact,'NOT TESTED'))
    approval=logs/('limits-'+suffix+'.json')
    if approval.exists():
        declared=get(approval)['assessment_utc']
    else:
        declared=dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')
    d=dict(assessment_utc=declared,scope='Границы проверки на доступном стенде. Для недоступных источников указаны условия испытаний. Дата отражает оценку доступности.',items=[dict(id=n,source=t,objective=w,reason=x,status=s) for n,t,w,x,s in rows])
    if approval.exists():assert get(approval)==d
    else:
        with approval.open('x',encoding='utf8',newline='\n')as f:json.dump(d,f,ensure_ascii=False,indent=2)
    proofname=given("limits.json",d,at=declared)
    for n,t,w,x,s in rows:add(n,'Границы приёмки',t,w,x,proofname,status=s,at=declared)

def finish():
    from tools.evidence import validate,proof_files
    draft=dict(version="0.1.6",sha256=sha,offline_sha256=offline,versions=versions,checks=records)
    all_files=proof_files(proof.parent) if proof.name=='proof' else {'proof/'+k:h(proof/k) for k in known}
    realnames={p.name for p in proof.iterdir()}
    assert set(known)==realnames,realnames-set(known)
    assert all(Path(item).suffix in ('.txt','.json','.log','.csv','.png','.md','.pdf') for item in realnames),[n for n in realnames if Path(n).suffix not in ('.txt','.json','.log','.csv','.png','.md','.pdf')]
    result=validate(draft,sha,all_files,offline)
    (priv/('acceptance-016'+suffix+'.json')).write_text(json.dumps(draft,ensure_ascii=False,indent=2)+"\n",encoding='utf8',newline="\n")
    print("Verified",sha,len(records),result["summary"],len(all_files),"proof files")
if __name__=="__main__":
    unit()
    history()
    xp_regression()
    install()
    api52()
    portal()
    fresh()
    load52()
    netfix()
    netintro()
    syspath()
    stream_helpers()
    host_edit()
    operationA()
    netports()
    webui()
    physical()
    rpminit()
    rpmcheck()
    reload()
    rpmreturn()
    native()
    ready()
    win_support()
    xp()
    seven()
    ten()
    name_swap()
    netbrowser()
    fix_j()
    asa()
    distribution()
    hotplug()
    operationB()
    migration()
    fix_k()
    fix_m()
    publication()
    pacing()
    endurance()
    live()
    limitations()
    finish()

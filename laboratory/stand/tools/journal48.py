import sys,os,datetime,pathlib,hashlib,shutil,json,re,subprocess as sp
from collections import Counter
from pathlib import Path
utc=datetime.timezone.utc
lab=Path(__file__).parent
private=lab/'private'
work=private/'soc48'
acc=work/'acceptance'
old=private/'soc45'/'acceptance'
prior=private/'soc47'/'acceptance'
directory=private/'soc43'/'acceptance'
win=Path(os.environ['LOCALAPPDATA'])/'SOC-QA'
root=Path(r'D:\SOC\releases\0.1.4')
proof=root/'proof'
draft=work/'journal.json'
proof.mkdir(exist_ok=True)
sha='11003c7fbdbb21eb079d3d2fff307ab740523b1c55d0d0be1d15bf43dafa59d3'
offline='53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7'
ver='0.1.4'
assert hashlib.sha256((root/'SOC-0.1.4.tar.gz').read_bytes()).hexdigest()==sha
assert hashlib.sha256((root/'offline/SHA256SUMS').read_bytes()).hexdigest()==offline
checks=[]
def read(path):return Path(path).read_text(encoding='utf-8-sig')
def obj(path):return json.loads(read(path))
def when(path):return datetime.datetime.fromtimestamp(Path(path).stat().st_mtime,utc).isoformat()
def startlog(path):
    t=read(path)
    assert t.startswith('start ') and 'exit 0' in t.splitlines()[-1], path
    return t.splitlines()[-1].split()[1]
def clean(text):
    text=re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', text)
    text=text.replace('D:\\VM\\SOC-qa','<QA>').replace(str(win),'<WindowsTest>').replace(str(Path.home()),'<Profile>')
    text=re.sub(r'(?im)^[^\r\n]*(?:PRIVATE KEY|/run/keys/.+=|Authorization:\s*(?:Bearer|Basic)|[?&](?:token|key|password)=|://[^/\s:]+:[^@/\s]+@)[^\r\n]*$', '[закрытые параметры исключены]',text)
    assert re.search(r'(?i)amtonsi|[a-z]:\\users\\|[\ufffd]',text) is None,'private path or invalid text'
    return text
def give(path,data):
    assert re.fullmatch(r'[a-z][a-z0-9_.-]+',path)
    dst=proof/path
    if isinstance(data,bytes):dst.write_bytes(data)
    else:
        if not isinstance(data,str):data=json.dumps(data,ensure_ascii=False,indent=2)+'\n'
        dst.write_text(clean(data),encoding='utf8',newline='\n')
    return path
def log(name,base=acc,alias=None):
    p=base/(name+'.log')
    startlog(p)
    return give((alias or name)+'.log',read(p))
def add(id,kind,name,expected,actual,files,status="PASS",at=None):
    if isinstance(files,str):files=files.split()
    assert files and all((proof/f).is_file() for f in files), (id,files)
    if at is None:at=startlog(proof/files[0])
    at=datetime.datetime.fromisoformat(at).astimezone(utc).isoformat(timespec='seconds')
    assert id not in {q['id'] for q in checks}
    checks.append(dict(id=id,at=at,name=name,expected=expected,actual=actual,proof=['proof/'+x for x in files],version=ver,sha256=sha,status=status,**{'class':kind}))
host='Живой стенд · сервер'
agent='Живой стенд · ОС и агент'
synthetic='Синтетические данные · автотест'
gui='Браузер · синтетические данные'
network='Живой стенд · сеть'
proc='Проверка комплекта'
def auto():
    f=log('suite')
    lines=read(proof/f)
    names=re.findall(r'^test_(\w+) \(',lines,re.M)
    captions=read(lab/'unit-captions.txt').splitlines()
    asserts=read(old/'commit-suite.log')
    spec=dict(zip(re.findall(r'^test_(\w+) \(',asserts,re.M),captions,strict=True))
    spec.update({
        'sca_remediation_is_not_a_linux_policy_change':'Различение SCA и изменений ОС|Не учитывать рекомендацию Wazuh как действие администратора. Отдельно распознать изменение sudoers.|Проверка отнесена к SCA без инцидента. Контрольная запись ОС вызвала одно срабатывание.',
        'sca_summary_and_internal_messages_do_not_invent_os_activity':'Итоговая оценка SCA|Сохранить дробную оценку и исключить внутренние сообщения из корреляции действий ОС.|Сводка доступна в разделе целостности. Сообщения rootcheck и monitord не создали сигнал о полномочиях.',
        'excess_permission_still_fails_closed':'Запрет избыточных прав Wazuh|Отклонить доступ службы чтения к настройкам|Проверка остановлена при фактическом расширении прав.',
        'new_reader_reauthenticates_after_grant_without_replaying_the_write':'Обновление сеанса после назначения роли|После HTTP 401 запросить новый токен без повторного изменения роли|Выполнен повторный вход. Все проверки доступа прошли, назначение отправлено один раз.',
        'repeated_authentication_error_does_not_publish_the_service':'Устойчивый отказ Wazuh|После четырёх отказов прекратить настройку|Проверены четыре входа, три интервала ожидания и одна операция с ролью.'})
    assert len(names)==63 and set(names)==set(spec) and 'Ran 63 tests' in lines and '\nOK\n' in lines
    for n,k in enumerate(names,1):
        fields=spec[k]
        title,want,got=fields.split('|')
        add('TEST-%03d'%n,synthetic,title,want,got+' Строка test_'+k+'.',f)


def initial():
    f=log("source")
    assert sha in read(proof/f)
    add("PKG-001",proc,"Повторная сборка на CentOS Stream 10","Получить байт-в-байт тот же архив, что и в Windows, проверить внутренние суммы и синтаксис shell.","Проверены 199 внутренних сумм. Контрольная сумма пересобранного архива совпала, скрипты прошли проверку синтаксиса.",f)
    f=log("offline-media")
    assert "182 SHA256SUMS" in read(proof/f)
    add("PKG-002",proc,"Автономные зависимости","Сверить контрольную сумму списка с выпуском и проверить каждый файл носителя.","Проверены все 182 файла. Объём каталога на гостевой ОС составил 3 230 599 608 байт с метаданными.",f)
    f=log("initial")
    add("HOST-001",host,"Чистая машина CentOS","Исключить прежние данные, Docker и установленные серверные пакеты. Подтвердить изоляцию.","VMware, нет шлюза IPv4 и IPv6 и каталогов предыдущего развёртывания. SELinux Enforcing.",f)
    f=log("bootstrap")
    add("HOST-002",host,"Подготовка хоста без сети поставщика","Установить зафиксированную версию Docker с SELinux и сохранить работу firewalld.","Docker 29.10.2, Compose 5.8.1, включены seccomp и SELinux. Обе службы активны.",f)
    f=log("preview")
    add("HOST-003",host,"Предпросмотр со своими реквизитами","Вывести план с двумя сетями управления, скрыть значения и не развернуть БД.","Порог 60 и 90 дней на двух площадках, 4 исходных актива. Сверка с закрытым файлом не нашла секретов. Данные установки отсутствовали.",f)
    f=log('source-014',prior,'upgrade-source')
    u=log('upgrade',prior)
    assert sha in read(proof/f) and read(proof/u).count('Lost or modified')==2 and read(proof/u).count(': 0\n')>=2
    numbers=[int(x) for x in re.findall(r'(\d+) /root/proof-upgrade-(?:before|after)-(?:events|cases)',read(proof/u))]
    assert numbers[:2]==[225,12] and len(numbers)==4
    add('UPD-001','Живой стенд · обновление','Обновление 0.1.3 → 0.1.4 с автономного носителя','Сохранить существующие события, ID инцидентов, параметры и сертификат. Допускать новые наблюдения.',f'Полное сравнение 225 событий без служебного времени индексации и 12 ID инцидентов. Утрачено или изменено 0. После операции {numbers[2]} событий и {numbers[3]} инцидентов. Суммы site.json, rules.json и edge.pem совпали.',[u,f])
    f=log('post-upgrade-health',prior)
    add('UPD-002',host,'Контроль обновлённого узла','Повторить диагностику и входы в службы.','Проверки 11 контейнеров и служебных полномочий завершены успешно, подтверждён TLS 1.3.',f)
    a=obj(prior/'post-upgrade.json')
    assert len(a['cycles'])==7 and all(row['version']==ver and row['status']==[200,200,200,401] for row in a['cycles'])
    add('UPD-003',host,'Последовательные входы при диагностике','Немедленно после входа получить профиль и дашборд. После выхода отклонить прежнюю сессию.','Семь из семи циклов дали HTTP 200, 200, 200 и 401. Проверка служб выполнялась в ходе серии.',[give('post-upgrade.json',a),f],at=a['end'])
    g=obj(work/'guide'/'guide-qa.json')
    p=g['structure']
    assert g['menu'] and g['night'] and g['search'] and not g['errors'] and not p['missing'] and p['bytesOK']
    files=[give("guide-qa.json",g)]
    for n in ['guide-1440.png','guide-390.png']:
        files.append(give(n,(work/'guide'/n).read_bytes()))
    add("DOC-001",proc,"Автономное руководство внутри архива","Проверить внутренние ссылки, навигацию, светлую и тёмную темы, поиск, листинг и компоновку в Chrome.","17 глав, 197 файлов в листинге, три схемы и 13 профилей. Семь ширин 320–1920 px, ошибок и потерянных внутренних ссылок нет.",files,at=g['at'])
    f=log('relay-base')
    add('RLY-001',network,'Подготовка отдельного ретранслятора','Перепроверить выпуск и зависимости, сохранить SELinux и ограничить 514/UDP источником ASA.','Повторная сборка совпала. SELinux Enforcing, правило firewalld для 10.77.40.30/32.',f)



def history():
    logs=[]
    def collect(name,version,bucket,t):
        source=bucket/name
        dst='history-'+version.replace('.','')+'-'+t+'.log'
        logs.append(give(dst,read(source)))
        return dst
    h=[]
    def record(v,digest,file,desc,before,after,verification,status='FAIL'):
        h.append(dict(version=v,sha256=digest,at=read(proof/file).splitlines()[-1].split()[1],status=status,test=desc,expected=before,actual=after,proof=file,subsequent_verification=verification))
    a='bb775df460426c13e35699cc9268f6edf8655684dd81ac489ee25fb9be9e2bac'
    b='34512e113143942c6e04e11d992b33a52bba5ce32f84a53669c9615964e26df5'
    c='156f74927bf16ad50ca972cc266ec23b2a9ea68c37939bdddb17d270d1d738bd'
    f=collect('source-1798478512.log','0.1.0',old,'source')
    assert 'Build differs' in read(proof/f)
    collect('compression-diff.log','0.1.0',old,'gzip')
    record('0.1.0',a,f,'Одинаковый GZIP на двух системах','Получить совпадающие двоичные архивы на Windows и CentOS.','Контрольные суммы TAR совпали, сжатие отличалось с 12-го байта.','С 0.1.1 используется детерминированный GZIP. Результат текущей сборки в PKG-001.')
    f=collect('commit-red.log','0.1.1',old,'commit')
    assert '(200, 200) != (409, 409)' in read(proof/f)
    record('0.1.1',b,f,'Откат PostgreSQL после формирования ответа','При отложенном нарушении ограничения вернуть 409, не выдавать сеанс.','Воспроизведено два ложных ответа HTTP 200. Тест добавлен к изолированной копии 0.1.1.','С 0.1.2 транзакция завершается до отправки заголовков. Контрольный тест присутствует в текущем выпуске.')
    f=collect('auth-trace.log','0.1.2',(private/'soc46/acceptance'),'reader')
    assert 'GET /agents 401' in read(proof/f)
    collect('auth-red.log','0.1.2',(private/'soc46/acceptance'),'reader-test')
    record('0.1.2',c,f,'Вход после назначения роли Wazuh','Подтвердить чтение списка агентов с новым токеном.','Вход в API прошёл с HTTP 200, первый запрос списка агентов получил 401. Входной прокси не был запущен. Последующая проверка тех же полномочий прошла.','С 0.1.3 предусмотрено повторное получение токена с ограничением попыток. Проверяются права чтения и отказы, без повторной выдачи роли.')
    f=collect('resume.log','0.1.2',(private/'soc46/acceptance'),'resume')
    assert 'edge.pem: OK' in read(proof/f)
    record('0.1.2',c,f,'Продолжение незавершённой установки','Сохранить конфигурацию и сертификат и завершить проверку служб.','Установка продолжена с сохранёнными параметрами. Подтверждены 11 работающих служб и суммы двух файлов.','На этом сервере затем отдельно проверено обновление до 0.1.3.',status='PASS')
    f=collect('sca-red.log','0.1.3',prior,'sca-red')
    assert "'linux', 'admin.policy'" in read(proof/f)
    collect('sca-readonly.log','0.1.3',prior,'sca-replay')
    record('0.1.3','6ea17f94d27abaa5e7d48313d1f91a8d7463b26f4de9de1c82547f0f85b971d1',f,'Рекомендация SCA и политика Linux','Отделить сведения об эталоне от реального изменения файлов.','На 0.1.3 две строки контрольного перечня ошибочно дали admin.policy. На этой версии проблемная ветвь воспроизведена синтетическими примерами.','0.1.4 различает проверки и сводки. На 158 живых строках архива изолированный повтор выявил 151 проверку, 5 сводок и 2 служебные записи, без ложного изменения привилегий.')
    f=give('history.json',dict(note='Этапы разработки до выпуска. Оценки относятся только к указанным сборкам и не входят в итоговые счётчики.',checks=h))
    return [f]+logs
def directory_tests():
    src=log('source',directory,'directory-source')
    assert sha in read(proof/src)
    f=log('directory-volume',directory)
    data=read(proof/f)
    assert 'OpenLDAP TLSv1.3' in data and 'Ran 8 tests' in data and 'Ran 1 test' in data and data.count('\nOK\n')==2
    add('LDAP-001','Живой сервис · тестовые записи','Связь с OpenLDAP','Проверить назначение площадки локальным администратором и отказ с неверным паролем.','OpenLDAP по TLS 1.3. Сопоставление учётной записи, запрет неверного пароля и 7 дополнительных проверок настроек прошли. Для AD результаты отдельно не подтверждены.',[f,src])
    groups=re.search(r'Elapsed per 200 ACL records \[(.+?)\]',data).group(1)
    add('LOAD-001',synthetic,'Повторяющиеся отказы ACL','Принять 4 пакета по 200 записей, сгруппировать в один инцидент, сохранить все 800 доказательств.','Все 800 приняты. Один инцидент, 800 связей с событиями. Время четырёх пакетов в секундах '+groups+'. Это отдельная временная БД без сетевого приёмника.',[f,src])


def first_server():
    f=log('install')
    b=log('baseline')
    t=read(proof/f)
    assert t.count(' running\n')==11 and '120 objects imported' in t and '0.1.4' in t
    assert 'Enforcing' in read(proof/b) and 'TLS TLSv1.3' in read(proof/b)
    add('HOST-004',host,'Установка minimal на чистую ВМ','Загрузить автономный комплект и запустить все 11 служб. Восстановить работоспособность после устранения дефектов предыдущих сборок.','Чистая установка 0.1.4 на отдельную машину завершена. Проверены роли PostgreSQL, Zabbix, Wazuh и OpenSearch, импортировано 120 объектов. История до 0.1.4 вынесена в history.json.',[f,b]+history())
    add('HOST-005',host,'Защита и зависимости на рабочем узле','Проверить ядро и версии ПО, активность защитных служб, синтаксис конфигурации, действительные полномочия и TLS.','CentOS Stream 10, 4 vCPU, 5662 МиБ доступны ОС. SELinux Enforcing, firewalld и фильтр SOC запущены. Диагностика nginx, Wazuh и проверка учётных записей завершились успешно. TLS 1.3.',b)
def host_edit():
    f=log('host-rules')
    t=read(proof/f)
    assert 'Rejected with all IDs preserved' in t and 'Rule added, validated and retired' in t and t.count('Recreated wazuh.manager')==2
    add('HOST-006',host,'Неверная директива Wazuh','Отклонить неизвестный параметр правила до перезапуска.','analysisd отклонил правило 189901. Идентификаторы работающих контейнеров не изменились.',f)
    add('HOST-007',host,'Жизненный цикл правила с диска хоста','Применить корректное правило Wazuh, проверить, затем вывести его из работы. Перезапустить только менеджер.','Две проверки состояния подтвердили замену только wazuh.manager, добавление и удаление контрольного правила.',f)
    f=log('host-tls')
    t=read(proof/f)
    assert 'Mismatched TLS key refused' in t and t.count('trusted chain verified, unrelated chain refused')==2 and 'Five leaf key pairs renewed, internal CA preserved' in t
    add('TLS-001',host,'Проверка пары сертификата и ключа','Отклонить несовпадающие параметры TLS до изменения действующей установки.','Отклонены без замены сертификатов на диске и пересоздания контейнеров.',f)
    add('TLS-002',host,'Собственный внешний УЦ','Импортировать цепочку выпускающего УЦ, проверить доверие и отказ с посторонним УЦ.','Внешняя тестовая цепочка проверена по IP. Посторонняя цепочка отклонена. Заменены worker, receiver и edge.',f)
    add('TLS-003',host,'Возврат к внутреннему УЦ','Перевыпустить конечные ключи, сохранить внутренний корень.','Обновлены пять пар ключей. Проверены доверие к рабочей цепочке и отказ с посторонним УЦ.',f)


def ldata(test):
    hits=[]
    for path in sorted(acc.glob('live-*.json')):
        info=obj(path)
        if not isinstance(info,list):continue
        entry={row['test']:row for row in info}
        if test not in entry or 'error' in entry or 'logout' not in entry: continue
        assert all(row['version']==ver for row in info) and entry['logout']['after']==401
        hits.append((entry,give(path.name,info)))
    assert len(hits)==1,len(hits)
    return hits[0]
def networking():
    f=log('retention')
    m=json.loads(next(x for x in read(proof/f).splitlines() if x.startswith('{')))
    assert m['fresh_preserved'] and m['deleted']==1 and m['after_status']==404
    add('RET-001',synthetic,'Срок хранения в работающем Indexer','Оставить индекс со свежей записью и удалить при имитации истёкшего срока.','Временный индекс soc-events-2001.11.01 сохранён при первом проходе. После смещения контрольного времени удалён один индекс. Повторное чтение вернуло HTTP 404.',f)
    z,w,a,b=[log(k) for k in ('ports-from-relay','ports-from-web','nft-before','nft-after')]
    for f,admin in [(z,False),(w,True)]:
        packet=json.loads(next(x for x in read(proof/f).splitlines() if x.startswith('{')))
        assert len(packet)==5 and all(('connected' if (k=='443')==admin else 'timeout')==v for k,v in packet.items())
    def counters(f):return [int(x) for x in re.findall(r'counter packets (\d+)',read(proof/f))]
    inc=[end-start for start,end in zip(counters(a),counters(b),strict=True)]
    assert len(inc)==3 and min(inc)>0 and 'Enforcing' in read(proof/a)
    add('NET-001',network,'Подключение с адреса источника','Проверить доступ к опубликованным TCP-портам приёма и запрет доступа к веб-интерфейсу.','С 10.77.40.20 открыты порты 1514, 1515, 5514 и 6514. TCP/443 недоступен. Счётчик отбрасывания на 443 вырос на '+str(inc[0])+'.',[z,a,b])
    add('NET-002',network,'Подключение с адреса администратора','Разрешить TCP/443, блокировать клиенту соединения на порты приёма, включая UDP.','С 10.77.40.33 доступен 443. На 1514, 1515, 5514, 6514 истекло время ожидания. Счётчики отбрасывания выросли на %d пакетов TCP и %d UDP. БД и Indexer не опубликованы на хосте.'%tuple(inc[1:]),[w,a,b])
    f=log('relay-service')
    assert 'Verification: OK' in read(proof/f) and 'TLSv1.3' in read(proof/f)
    add('RLY-002',network,'Установка ретранслятора на отдельный узел','Подтвердить службу, сокет, допустимый адрес, лимит очереди и цепочку TLS сервера.','Служба на .20 активна. Доступ с .30 по 514/UDP, переход на 6514/TLS 1.3 к .48 проверен. Лимит 50 000 записей и 128 МиБ.',f)
    rec,f=ldata('syslog')
    u=rec['syslog']
    assert u['transport']=={'syslog-tls':3,'syslog-tcp':2,'syslog-udp':1} and len(u['event_ids'])==6 and u['quarantined']==1 and rec['syslog-quarantine']['valid']==6
    add('LOG-001',synthetic,'Сетевой Syslog','Доставить через TCP, UDP и TLS кириллицу, записи с разделителем и префиксом длины. Изолировать повреждённую строку.','Приняты и проиндексированы три записи TLS 1.3, две TCP и одна UDP. По контрольной сумме повреждённой записи найдена одна запись в карантине.',f,at=rec['syslog-quarantine']['at'])


def exercise():
    from pypdf import PdfReader
    j,f=ldata('sources')
    r=j['access']
    assert (r['anonymous'],r['internal'],r['origin'],r['csrf'],r['cookie'],r['sections'])==(401,404,403,403,True,13)
    add('AUTH-001',host,'Сессия и защита запросов','Проверить гостевой доступ, внутренний маршрут, запрос с чужого адреса Origin, отсутствие CSRF, cookie, вход и выход.','HTTP 401, 404, 403 и 403 соответственно. Авторизованному администратору доступны 13 разделов. После выхода запрос прежним сеансом отклонён.',f,at=j['logout']['at'])
    for role,title in [('admin','Администратор площадки'),('analyst','Аналитик'),('auditor','Аудитор'),('ot','Специалист АСУ ТП'),('operator','Оператор мониторинга')]:
        r=j['role-'+role]
        assert [r[k] for k in ('offsite','admin_users','native','disabled')]==[404,403,403,401]
        add('ROLE-'+role.upper(),host,title,'Проверить разрешённые операции, изоляцию площадки и отключение учётной записи.','Для роли '+role+' чужой объект вернул 404, управление глобальными пользователями и прямые консоли вернули 403. После деактивации сеанс отклонён с кодом 401.',f,at=r['at'])
    r=j['password-rotation']
    assert (r['old'],r['new'],r['second_session'])==(401,200,401)
    add('AUTH-002',host,'Замена пароля через портал','Принять новый пароль и отозвать сетевые сеансы, запретить прежний пароль.','Новый пароль принят с HTTP 200, прежний пароль и ранее выданная вторая сессия вернули HTTP 401.',f,at=r['at'])
    r=j['incident']
    assert r['synthetic'] and r['timeline']>=3 and r['old_revision']==409 and r['empty_close']==422
    add('CASE-001',synthetic,'Расследование аналитика','Привязать доказательство, отразить ход расследования, отклонить конфликт изменений и закрытие без обоснования.','Получена хронология из %d действий. Сервер отклонил устаревшую редакцию с HTTP 409 и попытку закрытия без обоснования с HTTP 422. Инцидент закрыт с обоснованием.'%r['timeline'],f,at=r['at'])
    files=[f]
    for ext,digest in r['report_sha256'].items():
        path=acc/(f.replace('live-','report-').replace('json',ext))
        data=path.read_bytes()
        assert hashlib.sha256(data).hexdigest()==digest
        if ext=='pdf':
            s=' '.join(a.extract_text() for a in PdfReader(path).pages)
            assert r['case'] in s and 'СИНТЕТИЧЕСКИЕ ДАННЫЕ' in s and 'Закрыт' in s
            files.append(give(path.name,data))
        else:
            text=data.decode('utf-8-sig')
            assert clean(text)==text and r['case'] in text
            files.append(give(path.name+('.txt' if ext=='html' else ''),data))
    add('RPT-001',synthetic,'Отчёты по инциденту','Сопоставить CSV, HTML и PDF с закрытым инцидентом, сверить суммы и читаемость кириллицы.','Три суммы совпали. В тексте PDF распознаны ID, отметка синтетических данных и статус закрытия. HTML приложен как текст без исполнения.',files,at=r['at'])
    s=j['sources']
    assert s['indexed']==29 and s['duplicate']==s['quarantine']==1 and len(s['sources'])==11
    add('SRC-001',synthetic,'Дедупликация и браковка','Не создать второе событие из дубликата и не передать в индекс строку с закрытым полем.','Один повтор учтён как дубликат, одна запись помещена в карантин. В отчёте отражены 29 принятых документов по 11 адаптерам.',f,at=s['at'])
    a=acc/'index-proof.log'
    m=json.loads(next(line for line in read(a).splitlines() if line.startswith('{')))
    assert m['events']['total']==29 and m['incidents']['total']==9 and m['events']['object_bound']==28 and m['incidents']['object_bound']==9
    ix=give('index-proof.json',m)
    add('INDEX-001',synthetic,'Прямая сверка с OpenSearch','Сопоставить ID событий и инцидентов, отметки происхождения и объект для проверяемого актива.','Найдены 29 событий и девять инцидентов. С тестовым активом связаны 28 событий и все девять инцидентов. Запись о сетевом интерфейсе относится к отдельному узлу qa-fw.',[ix,f],at=when(a))
    titles={'kaspersky':'Kaspersky','cisco':'Cisco ASA и Catalyst','integrity':'Целостность и уязвимости','windows':'Windows','linux':'Linux','password':'Парольный аудит','usb':'СНИ','zabbix':'Zabbix','policy':'PasswordPolicy Universal','json':'Произвольный JSON','ot':'Пассивный источник АСУ ТП'}
    for key,kinds in s['sources'].items():
        n=m['events']['counts'][key]
        assert n==len(kinds)+(key=='json')
        add('ADP-'+key.upper(),synthetic,'Адаптер '+titles[key],'Распознать контрольные строки, сохранить источник и класс синтетических данных до индекса.','Документов в индексе — '+str(n)+'. Классы событий — '+', '.join(sorted(set(kinds)))+'. Действующий внешний источник в этом тесте не использован.',[ix,f],at=when(a))
    for rule,case in s['rules'].items():
        assert m['incidents']['counts'][rule]==1
        add('COR-'+rule.upper(),synthetic,'Правило '+rule,'Привязать срабатывание к заданному активу, сформировать и проиндексировать инцидент.','Совпали правило, актив, объект и ID '+case+'.',[ix,f],at=when(a))
def console_checks():
    data=obj(work/'console-qa.json')
    assert not data['browser_errors'] and len(data['sections'])==13
    x=give('console-qa.json',data)
    shots=[]
    for name in ['qa-overview','qa-mobile','qa-network','qa-accounts','qa-usb','qa-incidents','qa-protection','dark-overview']:
        shots.append(give(name+'.png',(work/(name+'.png')).read_bytes()))
    assert all(data[k] for k in ('navigation','exports','saved-view','search-and-drilldown','kpi-incident-evidence','chart-and-history','responsive-and-theme','logout'))
    add('WEB-001',gui,'Навигация портала','Открыть все 13 разделов, проверить сохранение выбора площадки, объекта, сегмента, зоны и актива.','Все 13 разделов доступны. Проверены переходы, фильтры и сохранённое представление.',[x]+shots,at=data['at'])
    add('WEB-002',gui,'Переходы к доказательствам','Проверить глобальный поиск, показатели, хронологию и детализацию диаграмм, выгрузки и выход.','Пройдены маршруты поиска, KPI, инцидента и исходного события, переход из графика и возврат к выборке. Экспорт и завершение сеанса подтверждены.',[x,shots[5]],at=data['at'])
    assert len(data['widths'])==8
    add('WEB-003',gui,'Тёмная и светлая темы','Проверить компоновку на восьми ширинах окна браузера и переключение темы.','Проверенные ширины в пикселях — '+', '.join(map(str,data['widths']))+'. Необработанных ошибок браузера нет.',[x,shots[0],shots[1],shots[-1]],at=data['at'])


def saved_objects():
    q=obj(work/'native-qa.json')
    assert q['zabbix'] and q['logout'] and not q['errors'] and len(q['sections'])==13
    assert all(s['panels']==8 and s['navigation']==14 for s in q['sections'].values())
    imgs=[give('native-'+n+'.png',(work/('native-'+n+'.png')).read_bytes()) for n in ('overview','network')]
    f=give('native-qa.json',q)
    add('DASH-001','Браузер · штатные объекты','Штатные страницы Wazuh Dashboard','Через портал открыть 13 сохранённых страниц с восемью панелями и 14 ссылками меню на каждой.','Chromium '+q['browser']+'. Подтверждены 104 панели и 14 ссылок на каждой странице. Количество записей зависит от активных источников. Ошибок загрузки панелей нет. Браузер вывел предупреждение CSP о блокировке встроенного скрипта.',[f]+imgs,at=q['end'])
    add('SSO-001',host,'Вход в штатные консоли и завершение сессии','Открыть обе консоли от имени глобального администратора без повторного входа, проверить отзыв после выхода.','Открыты Wazuh Dashboard и штатная панель Zabbix. После завершения сессии оба маршрута через прокси вернули отказ в доступе.',f,at=q['end'])
def load_tests():
    first=acc/'live-59f861c8c3.json'
    record=obj(first)
    assert record[-1]['result']=='FAIL'
    replay=obj(acc/'first-load-check.json')
    c=log("clock-sync")
    assert replay['window_count']==1160 and replay['after']==replay['csv_rows']==replay['lag']['found']==1200
    ev=[give(first.name,record),give('first-load-check.json',replay),give('system-59f861c8c3.json',obj(acc/'system-59f861c8c3.json')),c]
    add('LOAD-002',synthetic,'Первый прогон без синхронизации времени','Увидеть 1200 строк сразу после передачи последней порции.','Сбой мгновенной выборки. Исходное число строк не протоколировалось. ВМ отставала на 2,188 с. Повтор с реконструированной временной границей дал 1160 строк. Позже доступны все 1200. Повторный тест после синхронизации указан отдельно.',ev,status='FAIL',at=record[-1]['at'])
    add('LOAD-003',synthetic,'Сохранность данных первого прогона','Проверить, остались ли события за пределами окна времени и есть ли потери в хранилищах.','В PostgreSQL и OpenSearch присутствуют все 1200 записей. По той же метке на странице отчётов и в CSV доступны 1200 строк. Смещение гостевой ОС уменьшено до 0,006 с.',ev,at=replay['at'])
    proofset,f=ldata('load-export')
    data=proofset['load']
    export=proofset['load-export']
    lag=obj(acc/('latency-'+data['subject'].split('-')[1]+'.json'))
    stats=obj(acc/('system-'+data['subject'].split('-')[1]+'.json'))
    assert data['total']==export['rows']==lag['received']==lag['found']==1200
    assert len(stats['samples'])==80 and stats['profile']=='minimal'
    elapsed=lag['seconds']
    cpu=stats['cpu_mean_pct']
    pts=lag['ack_ms']
    ev=[f,give('latency.json',lag),give('system.json',stats),c]
    add('LOAD-004',synthetic,'Нагрузка после сверки времени','Повторить исходное испытание без изменения кода, 60 порций по 20 событий. Проверить выборку сразу после ответа API.','Подтверждены все 1200 событий, выборка и выгрузка CSV. Скорость с учётом шага отправки %g EPS, медиана ответа %g мс, максимум %g мс.'%(data['accepted_eps'],data['median_http_ms'],data['worst_http_ms']),ev,at=export['at'])
    add('LOAD-005',synthetic,'Подтверждение индексирования','Найти все 1200 документов в Wazuh Indexer. Измерить задержку от приёма до отметки об обработке индекса.','Получено 1200 из 1200 за %g с между первым приёмом и последним подтверждением. Медиана %g мс, p95 %g мс, p99 %g мс, максимум %g мс. Задержка до сетевого приёма исключена.'%(elapsed,pts['p50'],pts['p95'],pts['p99'],pts['max']),ev,at=when(acc/('latency-'+data['subject'].split('-')[1]+'.json')))
    add('LOAD-006',synthetic,'Ресурсы минимального профиля','Снять 80 секундных отсчётов CPU, RAM и диска на том же узле.','CPU в среднем %g %%, пик %g %%. Пиковая рабочая память контейнеров %d МиБ, минимум доступной RAM %d МиБ. Рост данных %d МиБ. Короткая серия не определяет предельную производительность.'%(cpu,stats['cpu_peak_pct'],stats['containers_peak_mib'],stats['min_available_mib'],stats['after']['data_mib']-stats['before']['data_mib']),ev,at=stats['end'])


def preserved(files,tag):
    t='\n'.join(read(proof/f) for f in files)
    vals=re.findall(r'(\d+) /root/proof-'+tag+r'-(?:before|after)-(?:events|cases)',t)
    assert len(vals)==4 and 'Lost or modified events: 0' in t and 'Lost or modified cases: 0' in t
    return 'Сохранены '+vals[0]+' исходных событий и '+vals[1]+' ID инцидентов. После проверки доступны '+vals[2]+' событий и '+vals[3]+' инцидентов.'
def server_actions():
    f=log('repeat-install')
    assert '11 IDs retained' in read(proof/f)
    add('OPS-001',host,'Повтор установки','Повторно вызвать установщик без изменения параметров и входных паролей. Проверить состав данных, авторизацию и контейнеры.',preserved([f],'reinstall')+' Все 11 контейнеров сохранили свои ID. Служебные входы успешны.',f)
    f=log('rotation')
    assert 'Отклонено прежних служебных паролей 11' in read(proof/f) and 'Новый секрет регистрации применён' in read(proof/f)
    add('OPS-002',host,'Ротация служебных реквизитов','Заменить реквизиты PostgreSQL, Wazuh API, Indexer и Zabbix и секрет регистрации агентов. Проверить отказы с прежними паролями и вход с новыми.','Отклонены все 11 прежних служебных паролей. Проверены применение нового секрета регистрации и доступ к службам. '+preserved([f],'rotation'),f)
    f=log('config-rule')
    t=read(proof/f)
    assert 'Setup failed: ValueError' in t and 'Rule revisions 2' in t and "Recreated ['receiver', 'soc', 'worker']" in t
    add('OPS-003',host,'Изменение порога через файл на сервере','Отклонить нулевой порог без смены контейнеров. Изменить 10 на 8, записать ревизию и заменить только задействованные компоненты.','После отказа сохранены ID контейнеров. Корректное изменение затронуло receiver, soc и worker. В истории две ревизии.',f)
    f=log('reboot')
    t=read(proof/f)
    assert len(set(re.findall(r'(?:Before|New boot confirmed) ([a-f0-9-]{36})',t)))==2 and t.count(': OK')>=4 and 'Container identities unchanged' in t
    r=give('threshold-reset.log',read(acc/'threshold-reset.log'))
    assert 'Verified threshold 8 after reboot' in read(proof/r)
    add('OPS-004',host,'Перезагрузка CentOS','Подтвердить смену идентификатора загрузки, перезапуск служб, целостность параметров, дашбордов, правил и сертификата.','Загрузка сменилась, все 11 компонентов работоспособны. Четыре контрольные суммы и идентификаторы контейнеров совпали. Значение 8 сохранилось.',[f,r])
    assert 'differ: byte 6' in read(proof/r) and 'exit 1' in read(proof/r)
    add('OPS-005',host,'Первое сравнение после возврата настройки','Получить побайтово тот же файл правил при возврате порога 10.','При записи посредством вспомогательного сценария ключи JSON были отсортированы, сравнение не прошло с шестого байта. Значения остались равными. Проверка исходной сериализации приведена отдельно.',[r],status='FAIL',at=read(proof/r).splitlines()[-1].split()[1])
    f=log('threshold-order')
    assert 'Original bytes and prior events verified' in read(proof/f)
    add('OPS-006',host,'Возврат исходного файла правил','Сравнить логику правил и исходные байты после повторного применения первоначального файла.','Сравнение объектов JSON подтвердило равенство. Затем восстановлена первоначальная последовательность ключей и проверены исходные байты. '+preserved([r,f],'reset'),[f,r])


def recovered():
    f=log("backup")
    r=log("restore")
    d=re.search(r'Резервная копия .*? SHA-256 ([0-9a-f]{64})',read(proof/f)).group(1)
    assert d in read(proof/r) and 'Проверьте SHA-256 резервной копии' in read(proof/r)
    assert 'post-backup marker absent' in read(proof/r) and read(proof/f).count(' 600 ')>=2
    add("OPS-007",host,"Холодная копия","Остановить службы, скопировать конфигурации и данные, обеспечить закрытый доступ и вернуться в рабочее состояние.","Копия 67 342 399 байт и файл суммы имеют права 0600 и владельца root. Подтверждены проверка суммы и восстановление служб.",f)
    add("OPS-008",host,"Неверная контрольная сумма","При несовпадении SHA-256 отказаться от восстановления и не повредить действующие данные.","Проверка отклонила заведомо неверную контрольную сумму. Контрольная запись в БД осталась на месте.",[r,f])
    add("OPS-009",host,"Восстановление на узле 0.1.4","Проверить возврат состояния, смену каталогов, удаление метки, добавленной после копии, проверку служб и целостность данных.","Метка отсутствует. "+preserved([f,r],"restore")+' Прежние каталоги изолированы на машине для отката. Контрольные суммы настроек и сертификата сохранены.',[r,f])
def physical():
    f=log('win11')
    q=obj(acc/'w11-api.json')
    assert q['direct_opensearch']==22
    assert all(s['accepted']==s['input']==s['duplicate']==s['indexed_dashboard'] and s['revoked']==403 for s in q['sources'].values())
    w=give('w11-api.json',q)
    ev=[f,w]
    assert 'Agent PID and state unchanged' in read(proof/f)
    add('W11-001','Физический ноутбук · Windows 11','Локальный сбор без смены менеджера','Проверить сборщики, не менять конфигурацию работающего агента. Передать записи по HTTPS с проверкой сертификата.','Windows 11 26H2 26300.9974. PID и состояние действующего WazuhSvc сохранились. Проиндексированы 11 записей аудита, одна запись о готовности USB и 10 записей метаданных ОС.',ev,at=q['at'])
    add('W11-002','Физический ноутбук · Windows 11','Ограничение ключа источника','Отказаться от отправки при несовпадении актива или режима данных. Проверить повторную отправку и отзыв ключей.','Ключи выданы отдельно для трёх потоков. Перепривязка не прошла, повторные 22 записи опознаны как дубликаты. После удаления каждый ключ дал HTTP 403.',ev,at=q['at'])
    assert q['sources']['windows']['quality']=={'partial':10}
    add('W11-003','Физический ноутбук · Windows 11','Метаданные Windows Event Log','Получить по пять записей Application и System и явно указать неполноту.','Все 10 записей имеют качество partial. Подтверждены ID на странице событий и в OpenSearch. Текст журналов и значения полей входа в этой процедуре исключены.',ev,at=q['at'])
    assert 'Security metadata unavailable UnauthorizedAccessException' in read(proof/f)
    add('W11-004','Физический ноутбук · Windows 11','Чтение Security на физической машине','Прочитать метаданные с текущими полномочиями.','ОС отказала в доступе. Для проверки нужен разрешённый доступ на чтение Security или экспорт. Права, аудит и работающий агент на ноутбуке не менялись.',f,status='BLOCKED')
def replay():
    a=log('replay-plan')
    b=log('replay-verified')
    assert 'Confirmed 69' in read(proof/a) and "'accepted': 32, 'duplicate': 35, 'rejected': 2" in read(proof/b)
    add('LOG-002',agent,'Архив до привязки агентов','Сохранить защитное поведение при отсутствии актива и явной кодировки XP, проверить привязку строк перед ручной обработкой.','67 ранних строк до привязки и 2 строки до назначения ID XP. Для всех 69 совпали SHA-256 строки, имя и ID зарегистрированного агента. Для обеих строк XP проверен тип WinEvtLog.',a)
    add('LOG-003',agent,'Контролируемый повтор из архива','Повторить обработку только подтверждённых строк через обработчик архива. Сохранить фильтры и историю карантина.','Приняты 32 записи. Для 35 повторов документы не созданы повторно. Две строки Linux отклонены проверкой закрытых полей или NUL. Автоматический повтор из карантина не заявляется.',[b,a])


def local_windows():
    clones=obj(win/'clones.json')
    assert len(clones)==3 and all(x['hostonly'] and x['independent'] and x['source_size_mtime_unchanged'] for x in clones)
    clone=give('windows-clones.json',clones)
    active=log('inventory')
    endpoints=obj(acc/'endpoint-sample.json')
    inv=give('endpoint-sample.json',endpoints)
    rows={(x['asset'],x['kind']):x for x in endpoints['rows']}
    agents={j['name']:j for j in json.loads(next(s for s in read(proof/active).splitlines() if s.startswith('[{')))}
    assert len(agents)==5 and all(x['status']=='active' for x in agents.values())
    assert read(proof/active).count("'registered': 5, 'expected': 5, 'total': 5")==2
    add('AGENT-001',agent,'Состояние и инвентаризация агентов','Проверить регистрацию, активность и доступ к Syscollector для всех четырёх подключённых ОС и сервера.','Получены 5 из 5 зарегистрированных объектов Wazuh. Сведения об ОС, версии и состоянии подтверждены через API.',[active,clone,inv])
    base=win/'private'
    events=[json.loads(s) for s in read(base/'guest-tests.jsonl').splitlines() if s.strip()]
    for vm,asset,short,label,version,sp,n in [('xp','qa-xp','XP','Windows XP Professional SP2','5.1.2600',2,5),('w7clone','qa-7','W7','Windows 7 Ultimate SP1','6.1.7601',1,28),('w10','qa-10','W10','Windows 10 Education','10.0.19045',0,14)]:
        agent_ver='4.13.1' if vm=='xp' else '4.14.12'
        kit=obj(acc/('kit-'+asset+'.json'))
        mapping=obj(acc/('mapping-'+asset+'.json'))
        facts={'guest':vm,'os':label,'build':version,'release':ver,'agent':agent_ver}
        def load_win(name):
            return (base/vm/name).read_bytes().replace(b'\xff\xfe',b'').replace(b'\0',b'').decode('cp866',errors='replace')
        detail=load_win('detail.txt')
        status=load_win('service.txt')
        installed=load_win('install.txt')
        assert version in detail and 'ServicePackMajorVersion='+str(sp) in detail
        assert 'SOC 0.1.4 agent '+agent_ver in detail and '4  RUNNING' in status and 'WazuhSvc' in status
        assert 'SocUsb' in installed and 'WazuhPasswordAudit' in installed and 'Verify manager' in installed
        assert 'password-audit-' in status and 'usb-storage-' in status
        assert agents[asset]['version']=='Wazuh v'+agent_ver and agents[asset]['id']==mapping['payload']['agent']
        assert kit['source']==ver and kit['asset']==asset
        folder=base/(('w7e' if vm=='w7clone' else vm)+'kit')
        assert not (folder/'enrollment.sec').exists()
        for fname,digest in kit['files'].items():
            assert hashlib.sha256((folder/fname).read_bytes()).hexdigest()==digest
        used=[e for e in events if e['vm']==vm and e['mode'] in ('clock','enroll','verify','detail','xpongoing','sample','retire','fim')]
        assert all(e['exit']==0 and e['authorized'] and all(x==0 for x in e['results']) for e in used)
        assert all(any(e['mode']==k for e in used) for k in ('enroll','verify','detail','sample','retire','fim'))
        assert any(e['mode']=='retire' and len(e['results'])>=7 for e in used)
        checks=[]
        for file in ('service.txt','detail.txt','install.txt','ossec.log'):
            digest=hashlib.sha256((base/vm/file).read_bytes()).hexdigest()
            checks.append([file,digest])
        lines=[s.strip() for s in load_win('ossec.log').splitlines() if any(i in s for i in ('(4102): Connected','(6012): Real-time','(6009): File integrity monitoring scan ended'))]
        assert any('10.77.40.48' in x for x in lines)
        facts.update(vix=used,wmic=[s for s in detail.splitlines() if re.match('^(CurrentTimeZone|ServicePackMajorVersion|Version|LocalDateTime)=',s)],service='WazuhSvc 4 RUNNING',tasks=['SocUsb','WazuhPasswordAudit'],configuration='SOC '+ver,observed=lines,installer_retired=True,private_log_sha256=checks)
        g=give('guest-'+asset+'.json',facts)
        k=give('kit-'+asset+'.json',kit)
        m=give('mapping-'+asset+'.json',mapping)
        add(short+'-001',agent,label+' · установка','Установить агент на независимую ВМ, зарегистрировать на новом сервере, запустить сборщики и убрать файлы регистрации.','Версия ОС '+version+'. Агент '+agent_ver+' подключён с ID '+agents[asset]['id']+'. Задачи и служба проверены. Временные файлы регистрации удалены.',[active,clone,g,k,m],at=next(e['at'] for e in used if e['mode']=='retire'))
        i=rows[asset,'agent.inventory']
        assert i['details']==dict(total=n,complete=True)
        add(short+'-002',agent,label+' · инвентаризация','Подтвердить полный ответ Syscollector, получение и индексирование сведений.','Получено записей ПО — '+str(n)+'. Полнота подтверждена относительно счётчика API, время регистрации и версия агента сверены.',[active,inv,g],at=endpoints['at'])
        q=rows[asset,'file.integrity']['details']
        assert q['path'].endswith('probe.txt') and q['size']=='60' and re.fullmatch('[0-9a-f]{64}',q['sha256'])
        add(short+'-003',agent,label+' · событие FIM','После начала мониторинга изменить контрольный файл и получить событие с хешем.','Операция modified, размер 60 байт и SHA-256 подтверждены для probe.txt. Это контроль изменения, не доказательство копирования.',[inv,g],at=endpoints['at'])
    native=read(base/'xp'/'native.txt').strip()
    assert native=='1 3710851 0 0 0'
    xpfile=give('xp-policy.txt',native+'\n')
    f=log('xp-map')
    assert "XP exception on ID ['001']" in read(proof/f)
    data=obj(acc/'password-state.json')
    s=give('password-state.json',data)
    assert data['assets']['qa-xp']['policy']['policy_max_age_seconds']==3710851
    add('XP-004',agent,'Фактическая политика Windows XP','Сопоставить значение NetUserModalsGet и сводку по XP. Ограничить поддержку кодировки агента его ID.','Значение 3 710 851 с при прямом чтении и в портале совпало. Исключение для WinEvtLog применено к 001. Контроль повторного подключения после перезапуска приведён в журнале агента.',[f,xpfile,s,active,'guest-qa-xp.json'],at=data['at'])
    for key,title,expected,threshold in [('qa-xp','XP',5,60),('qa-7','W7',5,60),('qa-10','W10',6,60),('qa-11','W11',10,90)]:
        v=data['assets'][key]
        assert v['quality']=='ok' and v['unique_sid_count']==expected and v['threshold_days']==threshold and v['policy']['policy_max_age_unlimited']==(key=='qa-10')
        add(title+'-PWD',agent if key!='qa-11' else 'Физический ноутбук · Windows 11','Учётные записи '+title,'Проверить уникальность SID внутри актива, полноту, порог площадки и фактическую политику.',f'Уникальных SID в снимке — {expected}, качество ok, порог {threshold} дней. '+('Срок политики не ограничен.' if key=='qa-10' else 'Срок политики в секундах — '+str(v['policy']['policy_max_age_seconds'])+'.')+(' Одна запись исключена из оценки.' if key=='qa-11' else ''),s,at=data['at'])
    lin=log('agent-linux')
    lf=log('linux-fim')
    m=give('mapping-qa-relay.json',obj(acc/'mapping-qa-relay.json'))
    assert 'digests signatures OK' in read(proof/lin) and 'Enrollment files retired' in read(proof/lin)
    assert rows['qa-relay','file.integrity']['details']['sha256'] in read(proof/lf)
    assert rows['qa-relay','agent.inventory']['details']=={'total':523,'complete':True}
    add('LIN-001',agent,'Агент CentOS Stream 10','Проверить подпись RPM, регистрацию, назначение и инвентарь.','Подключён 4.14.12, ID 002. В списке 523 пакета из 523 по API. В изолированной сети установщик RPM сообщил об отсутствии resolv.conf. Соединение по IP работает.',[lin,m,active,inv],at=endpoints['at'])
    add('LIN-002',agent,'Изменение файла на CentOS','Сопоставить хеш файла на диске с событием Wazuh.','Совпал SHA-256 /etc/soc-monitored/qa-probe после изменения, размер 44 байта. Подтверждены работа служб и режим SELinux Enforcing.',[lf,inv],at=endpoints['at'])
    z=rows['soc-server','zabbix.sample']['details']
    assert z['metrics']==21 and z['interfaces']==1 and z['available']
    add('ZBX-001',host,'Сведения инфраструктуры из Zabbix','Получить измеренные показатели узла и состояние интерфейса через API.','Последний проверенный штатный снимок содержит 21 показатель и один интерфейс. Отдельное событие zabbix.problem содержит активное предупреждение. Доступность узла в обоих сообщениях подтверждена.',inv,at=endpoints['at'])


def hotplug():
    names=['xp-qa-copy','xp-qa-ide','xp-qa-boot','usb-initial','usb-net','usb-remove-first','usb-attach','usb-detach','usb-poweroff','usb-stop']
    logs={k:log(k,directory) for k in names}
    assert 'exited 0 false' in read(proof/logs['usb-stop']) and 'Disposable guest disks removed' in read(proof/logs['usb-stop'])
    assert '10.77.40.48' in read(proof/logs['usb-net'])
    values=obj(acc/'usb-events.json')
    report=obj(acc/'usb-sessions.json')
    u=give('usb-events.json',values)
    s=give('usb-sessions.json',report)
    a,b=report['sessions']
    assert b['origin']=='present_on_start' and b['seconds'] is None and a['origin']=='connected' and a['seconds']==17 and b['device']==a['device'] and not b['serial'] and not a['serial']
    assert all(r['indexed'] and not r['synthetic'] and r['quality']=='ok' for r in values['rows'])
    assert [r['kind'] for r in values['rows']]==['usb.collector_ready','usb.present_on_start','usb.disconnected','usb.connected','usb.metadata','usb.disconnected']
    add('USB-001','Windows XP SP2 · QEMU','Устройство обнаружено при запуске','Загрузить независимую копию XP с виртуальным накопителем, не создавать событие нового физического подключения.','В одноразовой копии для QEMU 7.2.22 указан совместимый IDE-контроллер. Накопитель обнаружен через 56 с после запуска опроса. Портал показал present_on_start и не присвоил длительность.',[s,u]+[logs[n] for n in names[:6]],at=values['at'])
    add('USB-002','Windows XP SP2 · QEMU','Повторное подключение и отключение','После стартового интервала добавить то же устройство в режиме чтения, получить подключение, метаданные и отключение.','Устройство SOCQA481 идентифицировано по PnP ID. Отдельный серийный номер не получен. Интервал команд QEMU 13,92 с. Длительность по меткам двух дискретных опросов гостевой ОС 17 с. Доказательство операций копирования не формировалось.',[s,u,logs['usb-attach'],logs['usb-detach']],at=report['at'])
    add('USB-003','Windows XP SP2 · QEMU','Завершение проверки USB','Выключить гостевую ОС, исключить одновременную работу двух копий с одним ID агента. Удалить временные диски эмулятора.','Выключение по ACPI, код 0. Одноразовые образы и транспорт удалены. Исходная VMware-машина не использовалась для эмуляции.',[logs['usb-stop'],logs['usb-poweroff']])


def asav():
    state=obj(acc/'eve-state.json')
    e=give('eve-state.json',state)
    assert state['version'].endswith('9.13(1)') and len(state['clients'])==2
    assert all(len(x)==2 for x in state['clients'])
    assert not any('vpcs' in x or 'qemu-system' in x for t in ('before','after') for x in state['states'][t]['lines'])
    a=log('relay-counter')
    burst=log('relay-burst')
    f=log('asa-time')
    add('ASA-001',network,'Cisco ASAv в EVE-NG','Подтвердить образ и версию, конечные станции и отсутствие работающих узлов до и после прогона.','ASAv 9.13(1), PC-IN 172.31.50.10 и PC-OUT 172.31.60.10. Хеш файла лаборатории при запуске и после остановки узлов совпал.',[e,a],at=state['at'])
    assert 'packets 252' in read(proof/burst) and '"accepted": 116' in read(proof/burst) and 'd136)' in read(proof/burst)
    add('ASA-002',network,'Первый стартовый всплеск сообщений','Сверить сервер, UDP-сокет и дисковую очередь. Доставить все входящие датаграммы.','Включая два пробных ICMP, до сетевого фильтра дошли 252 датаграммы. Приняты 116, сокет потерял 136. Счётчик потерь внутри SQLite был нулевым. Дефект наблюдаемости и настройка буфера проверяются в следующей сборке.',[burst,a],status='FAIL')
    add('ASA-003',network,'Проверка временной метки до основной серии','В рабочей части испытания учитывать UTC устройства без ранее применявшейся поправки времени.','Старая поправка –28 800 с давала признак delayed в стартовой серии. Сопоставлены исходная и серверная метки. Для следующих серий явно установлен ноль, первоначальные записи сохранены.',f)
    data=obj(acc/'asa-direct.json')
    m=give('asa-direct.json',data)
    assert len(data['events'])==120 and len(data['index'])==120
    assert {x['id'] for x in data['events']}==set(data['index'])==set(data['wazuh']['archives'])
    assert all(x['quality']=='ok' and x['indexed'] and not x['synthetic'] and x['transport']=='syslog-tls' for x in data['events'])
    assert len(data['incidents'])==36 and len({i['id'] for i in data['incidents']})==1
    assert len(data['wazuh']['alerts'])==36
    titles=['Штатная доставка','Остановлен приёмник SOC','Остановлен ретранслятор UDP','Возобновление доставки']
    for idx,n in enumerate(['online','receiver-off','relay-off','return']):
        name='soc-asa-'+n
        r=obj(acc/(name+'.json'))
        counter=log(name+'-counter')
        files=[give(name+'.json',r),counter,m]
        assert sum('bytes from' in x and 'icmp_seq=' in x for x in r['vpcs'])==4
        assert sum('tcp_seq=' in x for x in r['vpcs'])==12
        rows=[x for x in data['events'] if x['phase']==n]
        assert len(rows)==r['accepted_delta']==(0 if idx==2 else 40)
        assert sum(x['kind']=='network.deny' and x['code']=='106023' for x in rows)==(0 if idx==2 else 12)
        details=''
        if idx==1:
            files.extend(log(k) for k in ('receiver-off','receiver-on','relay-drain'))
            assert r['after']['depth']==40 and r['delivered_delta']==0
            details='На диске остались 40 сообщений. После запуска сервера все 40 приняты, задолженность нулевая.'
        elif idx==2:
            files.append(log('relay-on'))
            assert r['service']=='inactive' and r['datagrams']>0
            details='При остановленной службе ни одна датаграмма не принята в очередь. Потеря измерена.'
        else:
            assert r['delivered_delta']==40 and r['after']['depth']==0
            details='На TCP/22 зафиксированы 12 отказов 106023, разрешённые ICMP отражены в 106100.'
        add('ASA-00'+str(idx+4),network,titles[idx],'Проверить четыре разрешённых ICMP и 12 обращений к одному запрещённому сервису. Сопоставить доставку с доступностью сети и состоянием службы.',f"Ответов ICMP 4 из 4. Входящих UDP-пакетов — {r['datagrams']}, принято в очередь — {r['accepted_delta']}, в индекс попало {len(rows)}. "+details,files,at=r['capture_end'])
    rules=Counter(j[0] for j in data['wazuh']['alerts'].values())
    assert set(rules)=={'100200','100201'}
    add('ASA-008',network,'Зеркалирование и корреляция Wazuh','Связать сообщения по идентификатору транспорта и сверить события в PostgreSQL, Indexer и архиве Wazuh.',f"Найдены 120 из 120. Правило 100200 сработало {rules['100200']} раз, правило 100201 — {rules['100201']}. В SOC один инцидент по qa-in, к нему привязаны все 36 отказов.",m,at=data['at'])
def paths():
    direct=obj(acc/'live-index.json')
    ix=give('live-index.json',direct)
    for report in direct['inputs']:
        raw=obj(acc/report)
        f=give(report,raw)
        assert raw[-1]['test']=='logout' and raw[-1]['after']==401
        for row in raw:
            if row['test']!='observation':continue
            n=sum(1 for c in checks if c['id'].startswith('PATH-'))+1
            assert row['status']=='closed' and row['classification']=='manual' and len(row['digest'])==64 and len(row['report_sha256'])==64
            assert direct['events']['documents'][row['event']]==[row['asset'],row['source'],row['kind']]
            assert direct['cases']['documents'][row['incident']]==[row['asset'],'manual','closed']
            actual='Совпали хеш исходной записи, ID в разделе '+row['section']+', индексах и отчёте. Ручное дело '+row['incident']+' прошло расследование и закрытие. Качество записи '+row['quality']+'.'
            add('PATH-%03d'%n,'Живой стенд · ручное расследование',row['asset']+' · '+row['kind'],'Проверить исходную запись через '+row['transport']+', дашборд, индекс, ручное дело, историю и отчёт. Исключить подмену автоматического срабатывания.',actual,[f,ix],at=row['at'])
    assert all(direct[k]['all_live'] for k in ['events','cases'])
    assert len(direct['cases']['documents'])==len(direct['events']['documents'])>=40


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
        ('ASA-EXTRA','ASAv VPN и административный вход','Получить реальные события VPN и изменения конфигурации при согласованном действии.','Выполнена проверка сетевых потоков. Для отдельного испытания нужны профиль VPN, тестовая учётная запись и согласованный сценарий изменения.'),
        ('PP-ACTIVE','Изменение парольной политики на АРМ','Проверить фактическое применение и возврат отдельным администратором.','Граница наблюдения SOC. Нужна согласованная операция администратора с протоколом до и после.'),
        ('SCALE-STD','Профиль standard','Измерить устойчивые EPS и задержки на целевых ресурсах.','Испытана машина minimal. Требуются ресурсы профиля standard и профиль нагрузки.'),
        ('SCALE-EXP','Профиль expanded','Измерить длительную нагрузку и заполнение диска.','Требуются ресурсы expanded, согласованный поток и продолжительность.'),
        ('SOAK-LONG','Непрерывное испытание','Измерить поведение за полный период хранения.','Доступны короткие замеры, необходим длительный прогон на целевом оборудовании.')]:
        rows.append((number,name,want,fact,'NOT TESTED'))
    declared=datetime.datetime.now(utc).isoformat(timespec='seconds')
    f=give('limits.json',dict(assessment_utc=declared,scope='Границы доступного стенда. Указана дата оценки доступности, операции на недоступных источниках не выполнялись.',items=[dict(id=n,source=t,objective=w,reason=x,status=s) for n,t,w,x,s in rows]))
    for n,t,w,x,s in rows:add(n,'Границы приёмки',t,w,x,f,status=s,at=declared)
def finish():
    manifest=obj('manifests/release.json')
    assert manifest['version']==ver
    versions={k:manifest[k] for k in ['system','engine','compose','containerd','buildx','wazuh','zabbix','postgres','nginx','app_python']}
    versions.update(manifest['installation_test_base'] | {})
    versions={k:v for k,v in versions.items() if isinstance(v,str)}
    versions.update({'Wazuh Agent XP':'4.13.1','Wazuh Agent Windows 7/10 и Linux':'4.14.12','Windows XP':'Professional 5.1.2600 SP2','Windows 7':'Ultimate 6.1.7601 SP1','Windows 10':'Education 10.0.19045','Windows 11':'физический ноутбук 26300.9974','Cisco ASAv':'9.13(1) в EVE-NG'})
    assert not re.search(r'(?i)amtonsi|[a-z]:\\users\\|[\ufffd]',json.dumps(checks,ensure_ascii=False))
    draft.write_text(json.dumps(dict(version=ver,sha256=sha,offline_sha256=offline,versions=versions,checks=checks),ensure_ascii=False,indent=2),encoding='utf8')
    print('proofs:',len(list(proof.iterdir())),'unlinked:',set(p.name for p in proof.iterdir())-{Path(x).name for c in checks for x in c['proof']})


initial()
directory_tests()
first_server()
auto()
host_edit()
networking()
exercise()
console_checks()
saved_objects()
load_tests()
server_actions()
recovered()
physical()
replay()
local_windows()
hotplug()
asav()
paths()
limitations()
finish()
print(len(checks),Counter(x["status"] for x in checks))

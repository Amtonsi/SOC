import sys,os,datetime,pathlib,hashlib,shutil,json,re,subprocess as sp
from collections import Counter
from pathlib import Path
utc=datetime.timezone.utc
lab=Path(__file__).parent
private=lab/'private'
work=private/'soc49'
acc=work/'acceptance'
old=private/'soc45'/'acceptance'
prior=private/'soc48'/'acceptance'
directory=private/'soc43'/'acceptance'
win=Path(os.environ['LOCALAPPDATA'])/'SOC-QA-015'
root=Path(r'D:\SOC\releases\0.1.5')
proof=root/'proof'
draft=work/'journal.json'
proof.mkdir(exist_ok=True)
sha='ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f'
offline='53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7'
ver='0.1.5'
assert hashlib.sha256((root/'SOC-0.1.5.tar.gz').read_bytes()).hexdigest()==sha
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
    spec.update({
        'only_bound_socket_losses_are_reported_separately_from_the_queue':'Потери конкретного UDP-сокета|Отправить 64 локальные датаграммы, принудительно ограничить буфер. Сверить фактический приём с потерями.|Сумма принятых и отброшенных датаграмм равна 64. Счётчики соседнего сокета и очереди не изменились.',
        'missing_udp_statistics_are_unknown_and_do_not_stop_reception':'Недоступность сведений ядра|Проверить отказ чтения /proc/net/udp при открытом сокете.|Потери и непрочитанные байты отмечены неизвестными. После снятия ограничения счётчик доступен.',
        'udp_limit_is_raised_only_on_small_defaults_and_preserves_manual_policy':'Сохранение ручных настроек при установке|На подставных параметрах ядра проверить повышение малого предела, сохранение большого значения и конфликт файлов.|Единственная запись 4 МиБ для малого предела. Значения от 4 МиБ оставлены без изменения. При ручной настройке запись отклонена.'})
    assert len(names)==66 and set(names)==set(spec) and 'Ran 66 tests' in lines and '\nOK\n' in lines
    for n,k in enumerate(names,1):
        fields=spec[k]
        title,want,got=fields.split('|')
        add('TEST-%03d'%n,synthetic,title,want,got+' Строка test_'+k+'.',f)


def initial():
    f=log("source")
    assert sha in read(proof/f)
    add("PKG-001",proc,"Повторная сборка на CentOS Stream 10","Получить байт-в-байт тот же архив, что и в Windows, проверить внутренние суммы и синтаксис shell.","Проверены 200 внутренних сумм. Контрольная сумма пересобранного архива совпала, скрипты прошли проверку синтаксиса.",f)
    c=log('source-replay')
    src=read(proof/c)
    assert sha in src and 'Files in the five sources 228' in src and 'Adapted or imported files verified 12' in src and src.count(' clean ')==5
    assert 'Checkout 3ea451a7d3d8c5b528b8e32744fe1a9618d09ef1' in src
    add('PKG-003',proc,'Повторное получение файлов из исходных ревизий','Проверить чистое состояние дерева проекта, пять исходных ревизий и повторяемость преобразования в отдельном каталоге.','Учтены 228 файлов. Списки Git и SHA-256 каждого объекта сверены повторно. Все 12 перенесённых файлов совпали побайтово. Матрица охватывает 26 функций, границы интеграций приведены отдельно.',c)
    f=log("offline-media")
    assert "182 SHA256SUMS" in read(proof/f)
    add("PKG-002",proc,"Автономные зависимости","Сверить контрольную сумму списка с выпуском и проверить каждый файл носителя.","Проверены все 182 файла. Объём каталога на гостевой ОС составил 3 230 599 608 байт с метаданными.",f)
    f=log("initial")
    add("HOST-001",host,"Чистая машина CentOS","Исключить прежние данные, Docker и установленные серверные пакеты. Подтвердить изоляцию.","VMware, нет шлюза IPv4 и IPv6 и каталогов предыдущего развёртывания. SELinux Enforcing.",f)
    f=log("bootstrap")
    add("HOST-002",host,"Подготовка хоста без сети поставщика","Установить зафиксированную версию Docker с SELinux и сохранить работу firewalld.","Docker 29.10.2, Compose 5.8.1, включены seccomp и SELinux. Обе службы активны.",f)
    f=log("preview")
    add("HOST-003",host,"Предпросмотр со своими реквизитами","Вывести план с двумя сетями управления, скрыть значения и не развернуть БД.","Порог 60 и 90 дней на двух площадках, 4 исходных актива. Сверка с закрытым файлом не нашла секретов. Данные установки отсутствовали.",f)
    f=log('source-015',prior,'upgrade-source')
    u=log('upgrade',prior)
    assert sha in read(proof/f) and read(proof/u).count('Lost or modified')==2 and read(proof/u).count(': 0\n')>=2
    numbers=[int(x) for x in re.findall(r'(\d+) /root/proof-upgrade-(?:before|after)-(?:events|cases)',read(proof/u))]
    assert len(numbers)==4 and numbers[0]>=1200 and numbers[1]>=40
    add('UPD-001','Живой стенд · обновление','Обновление 0.1.4 → 0.1.5 с автономного носителя','Сохранить существующие события, ID инцидентов, параметры и сертификат. Допускать новые наблюдения.',f'Полное сравнение {numbers[0]} событий без служебного времени индексации и {numbers[1]} ID инцидентов. Утрачено или изменено 0. После операции {numbers[2]} событий и {numbers[3]} инцидентов. Суммы site.json, rules.json и edge.pem совпали.',[u,f])
    f=log('post-upgrade-health',prior)
    add('UPD-002',host,'Контроль обновлённого узла','Повторить диагностику и входы в службы.','Проверки 11 контейнеров и служебных полномочий завершены успешно, подтверждён TLS 1.3.',f)
    a=obj(prior/'post-upgrade.json')
    assert len(a['cycles'])==7 and all(row['version']==ver and row['status']==[200,200,200,401] for row in a['cycles'])
    add('UPD-003',host,'Последовательные входы после диагностики','Немедленно после входа получить профиль и дашборд. После выхода отклонить прежнюю сессию.','Семь из семи циклов дали HTTP 200, 200, 200 и 401.',[give('post-upgrade.json',a),f],at=a['end'])
    backup=log('post-snapshot',prior)
    assert 'Latest snapshot after initiating upgrade' in read(proof/backup)
    assert '"udp_socket_drops": 0' in read(proof/backup) and '"udp_buffer_bytes": 8388608' in read(proof/backup)
    add('UPD-004',host,'Контроль автоматической копии при обновлении','Проверить время создания архива, контрольную сумму и фактические параметры приёмника.','Архив создан после начала операции. Сумма совпала. В обновлённом контейнере буфер 8388608 байт, потери сокета и очереди равны нулю.',backup)
    g=obj(work/'guide'/'guide-qa.json')
    p=g['structure']
    assert g['menu'] and g['night'] and g['search'] and not g['errors'] and not p['missing'] and p['bytesOK']
    assert p['files']==198 and p['chapters']==17 and p['diagrams']==3 and p['profiles']==13 and len(g['sizes'])==7
    assert g['guide']==hashlib.sha256(Path('docs/SOC.html').read_bytes()).hexdigest()
    files=[give("guide-qa.json",g)]
    for n in ['guide-1440.png','guide-390.png']:
        files.append(give(n,(work/'guide'/n).read_bytes()))
    add("DOC-001",proc,"Автономное руководство внутри архива","Проверить внутренние ссылки, навигацию, светлую и тёмную темы, поиск, листинг и компоновку в Chrome.","17 глав, 198 файлов в листинге, три схемы и 13 профилей. Семь ширин 320–1920 px, ошибок и потерянных внутренних ссылок нет.",files,at=g['at'])
    rx=log('clock-relay')
    assert abs(float(re.findall(r'guest vs client seconds ([0-9.-]+)',read(proof/rx))[-1]))<0.25
    f=log('relay-base')
    add('RLY-001',network,'Подготовка отдельного ретранслятора','Перепроверить выпуск и зависимости, сохранить SELinux и ограничить 514/UDP источником ASA.','Повторная сборка совпала. SELinux Enforcing, правило firewalld для 10.77.40.30/32. Сверены часы, установлен предел 4194304 байт при сохранении значения по умолчанию.',[f,rx])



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
    f=collect('sca-red.log','0.1.3',private/'soc47'/'acceptance','sca-red')
    assert "'linux', 'admin.policy'" in read(proof/f)
    collect('sca-readonly.log','0.1.3',private/'soc47'/'acceptance','sca-replay')
    record('0.1.3','6ea17f94d27abaa5e7d48313d1f91a8d7463b26f4de9de1c82547f0f85b971d1',f,'Рекомендация SCA и политика Linux','Отделить сведения об эталоне от реального изменения файлов.','На 0.1.3 две строки контрольного перечня ошибочно дали admin.policy. На этой версии проблемная ветвь воспроизведена синтетическими примерами.','0.1.4 различает проверки и сводки. На 158 живых строках архива изолированный повтор выявил 151 проверку, 5 сводок и 2 служебные записи, без ложного изменения привилегий.')
    previous=root.parent/'0.1.4'
    old_journal=obj(previous/'acceptance.json')
    assert old_journal['sha256']=='11003c7fbdbb21eb079d3d2fff307ab740523b1c55d0d0be1d15bf43dafa59d3'
    followup={'ASA-002':'Контроль буфера и потери UDP на отдельном узле. См. ASA-002 текущего выпуска.',
      'OPS-005':'Повторно применены исходные байты файла правил. См. OPS-005.',
      'LOAD-002':'Измерено расхождение времени до и после синхронизации. Повтор выполнен на новой системе. См. LOAD-004.'}
    for item in old_journal['checks']:
        if item['status']!='FAIL':continue
        attachments=[]
        for origin in item['proof']:
            b=(previous/origin).read_bytes()
            assert hashlib.sha256(b).hexdigest()==old_journal['proof_sha256'][origin]
            name=give('history-014-'+Path(origin).name,b)
            attachments.append(name)
            if name not in logs:logs.append(name)
        h.append(dict(version='0.1.4',sha256=old_journal['sha256'],at=item['at'],status='FAIL',test=item['name'],expected=item['expected'],actual=item['actual'],proof=attachments,subsequent_verification=followup[item['id']]))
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
    assert t.count(' running\n')==11 and '120 objects imported' in t and '0.1.5' in t
    assert 'Enforcing' in read(proof/b) and 'TLS TLSv1.3' in read(proof/b)
    add('HOST-004',host,'Установка minimal на чистую ВМ','Загрузить автономный комплект и запустить все 11 служб. Восстановить работоспособность после устранения дефектов предыдущих сборок.','Чистая установка 0.1.5 на отдельную машину завершена. Проверены роли PostgreSQL, Zabbix, Wazuh и OpenSearch, импортировано 120 объектов. История до 0.1.5 вынесена в history.json.',[f,b]+history())
    add('HOST-005',host,'Защита и зависимости на рабочем узле','Проверить ядро и версии ПО, активность защитных служб, синтаксис конфигурации, действительные полномочия и TLS.','CentOS Stream 10, 4 vCPU, 5662 МиБ доступны ОС. SELinux Enforcing, firewalld и фильтр SOC запущены. Диагностика nginx, Wazuh и проверка учётных записей завершились успешно. TLS 1.3.',b)
    livehost=log('docker-host')
    text=read(proof/livehost)
    assert 'CentOS Stream release 10' in text and 'Operating system=CentOS Stream 10' in text and 'Running in Compose: 11' in text and 'linux/amd64' in text
    add('HOST-008',host,'Размещение сервера и Docker','Подтвердить ОС виртуального сервера и работающего демона Docker, все серверные компоненты на одном узле.','ВМ soc49 · 10.77.40.49. ОС сервера CentOS Stream 10, ядро 6.12.0-295.el10.x86_64, Docker Engine 29.10.2 linux/amd64, Compose v5.8.1. Запущены 11 контейнеров на этом сервере.',livehost)
    z=log('docker-zabbix')
    out=read(proof/z)
    for ref in ['zabbix/zabbix-agent2:alpine-7.0.33','zabbix/zabbix-server-pgsql:alpine-7.0.33','zabbix/zabbix-web-nginx-pgsql:alpine-7.0.33','postgres:16.16-alpine']:
        assert ref+' running' in out
    assert 'zabbix_server (Zabbix) 7.0.33' in out and 'History sample last UTC: ' in out and 'Monitored node: Zabbix server' in out
    add('ZBX-002',host,'Zabbix в Docker на CentOS','Сверить образы и процессы Zabbix, веб-интерфейса, агента и PostgreSQL в проекте Compose. Подтвердить запись метрик в БД.','Все четыре контейнера запущены. Zabbix Server 7.0.33, веб-интерфейс 7.0.33 и Agent 2 7.0.33, PostgreSQL 16.16. В истории есть измерения контролируемого узла Zabbix server.',z)
    times=log('clock-first')
    readings=re.findall(r'guest vs client seconds ([0-9.-]+)',read(proof/times))
    assert len(readings)==2 and abs(float(readings[-1]))<0.25
    add('TIME-001',host,'Синхронизация при первом запуске','Сверить UTC сервера с часами испытательного клиента до инициализации TLS.',f'Измеренная разница в секундах до коррекции {readings[0]}, после коррекции {readings[1]}. Внешний NTP в изоляции не использовался.',times)
    assert 'net.core.rmem_max = 4194304' in read(proof/b) and 'net.core.rmem_default = 212992' in read(proof/b)
    assert '"udp_buffer_bytes": 8388608' in read(proof/b) and '"udp_socket_drops": 0' in read(proof/b)
    add('UDP-001',host,'Лимит приёмного буфера','Подтвердить изменение лимита с 212992 без изменения системного значения по умолчанию. Проверить фактический сокет в контейнере.','Предел вырос до 4194304 байт. Системное значение по умолчанию 212992 сохранено. Сокет сообщает 8388608 байт и ноль потерь.',[b,'initial.log'])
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
    add('RLY-002',network,'Установка ретранслятора на отдельный узел','Подтвердить службу, сокет, допустимый адрес, лимит очереди и цепочку TLS сервера.','Служба на .20 активна. Доступ с .30 по 514/UDP, переход на 6514/TLS 1.3 к .49 проверен. Лимит 50 000 записей и 128 МиБ.',f)
    rec,f=ldata('syslog')
    u=rec['syslog']
    assert u['transport']=={'syslog-tls':3,'syslog-tcp':2,'syslog-udp':1} and len(u['event_ids'])==6 and u['quarantined']==1 and rec['syslog-quarantine']['valid']==6
    add('LOG-001',synthetic,'Сетевой Syslog','Доставить через TCP, UDP и TLS кириллицу, записи с разделителем и префиксом длины. Изолировать повреждённую строку.','Приняты и проиндексированы три записи TLS 1.3, две TCP и одна UDP. По контрольной сумме повреждённой записи найдена одна запись в карантине.',f,at=rec['syslog-quarantine']['at'])
    stats=u['udp']
    assert stats['udp_socket_drops']==stats['dropped']==0 and stats['udp_buffer_bytes']==8388608
    add('UDP-002',synthetic,'Показатели прямого приёмника','Сверить переданные в веб-интерфейс сведения о свежести, потерях и размере буфера.',f"Сокет открыт {stats['udp_started']}. Потери ядра 0, счётчик очереди 0, буфер {stats['udp_buffer_bytes']} байт. Данные с прямого приёмника внутри контейнера.",f,at=stats['at'])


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
    stats=obj(work/'actual-status.json')
    s=give('actual-status.json',stats)
    cz=give('actual-zabbix.png',(work/'actual-zabbix.png').read_bytes())
    ch=give('actual-health.png',(work/'actual-health.png').read_bytes())
    assert not stats['errors'] and stats['logout'] and not stats['portal_csp_violations']
    assert stats['health']['Потери UDP до очереди']=='0' and stats['health']['Потери в очереди']=='0'
    assert re.sub(r'\D','',stats['health']['Буфер UDP, байт'])=='8388608'
    add('WEB-004',host,'Фактические показатели приёмника','Открыть состояние SIEM в браузере и сверить новые счётчики и отличия источника с нулевыми потерями от неизвестного.','Показан буфер 8388608 байт, ноль потерь ядра и очереди, время открытия сокета. Видно отдельное отклонение формата при тесте Syslog. Сведения об уязвимостях отмечены отсутствующими.',[s,ch,'baseline.log'],at=stats['start'])
    add('ZBX-003',host,'Раздел Zabbix портала SOC','Проверить доступность сервера и число метрик на странице с рабочими данными.','Отображены узел «Сервер SIEM», 21 показатель, доступность и время снимка. На момент снимка у узла нет текущих проблем. Инциденты сохраняются отдельно от текущего состояния.',[s,cz,'docker-zabbix.log'],at=stats['start'])
    marker=obj(acc/'wazuh-csp.json')
    assert marker['status']==200 and marker['sha256_base64'].startswith('75XtnrpDA0UH') and '__osdCspNotEnforced__' in marker['markers']
    assert ['script-src-elem','inline',marker['line']] in stats['vendor_csp']
    add('WEB-005',host,'Предупреждение Content Security Policy','Проверить происхождение блокировки в консоли браузера и сохранение защиты при загрузке страниц.','Строка 655 ответа Wazuh с признаком __osdCspNotEnforced__ вызвала блокировку встроенного скрипта. Хеш совпал с диагностикой браузера. Политика не ослаблялась. В собственном интерфейсе при повторной проверке нарушений не зафиксировано.',[s,give('wazuh-csp.json',marker),f],at=marker['at'])
def load_tests():
    c=log("clock-sync")
    readings=re.findall(r'guest vs client seconds ([0-9.-]+)',read(proof/c))
    assert abs(float(readings[-1]))<0.25
    add('TIME-002',host,'Сверка часов перед нагрузкой','Проверить расхождение гостевой ОС и клиента до испытания на 1200 записей.',f'До сверки {readings[0]} с, после {readings[1]} с. Окно выборки оставлено без изменения.',c)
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
    add('LOAD-004',synthetic,'Нагрузка после сверки времени','Передать 60 порций по 20 событий. Проверить выборку сразу после ответа API.','Подтверждены все 1200 событий, выборка и выгрузка CSV. Скорость с учётом шага отправки %g EPS, медиана ответа %g мс, максимум %g мс.'%(data['accepted_eps'],data['median_http_ms'],data['worst_http_ms']),ev,at=export['at'])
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
    assert 'exit 0' in read(proof/r) and 'Original bytes and prior events verified' in read(proof/r)
    add('OPS-005',host,'Возврат исходного файла правил','Сопоставить логику правил и исходные байты после повторного применения первоначального файла.','Логика правил совпала. Сравнение исходных байтов после возврата порога 10 прошло успешно. '+preserved([r],'reset'),r)
    f=log('udp-reboot')
    assert 'net.core.rmem_max = 4194304' in read(proof/f) and '"udp_buffer_bytes": 8388608' in read(proof/f)
    add('UDP-003',host,'Приёмный буфер после перезагрузки','Подтвердить сохранение настроек хоста и фактический размер нового буфера в контейнере.','Предел 4194304 байт. Значение по умолчанию сохранилось. Сокет сообщает 8388608 байт, потери равны нулю.',f)


def recovered():
    f=log("backup")
    r=log("restore")
    d=re.search(r'Резервная копия .*? SHA-256 ([0-9a-f]{64})',read(proof/f)).group(1)
    assert d in read(proof/r) and 'Проверьте SHA-256 резервной копии' in read(proof/r)
    assert 'post-backup marker absent' in read(proof/r) and read(proof/f).count(' 600 ')>=2
    size=int(re.search(r'soc-[^ ]+\.tar\.gz 600 (\d+) root',read(proof/f)).group(1))
    add("OPS-007",host,"Холодная копия","Остановить службы, скопировать конфигурации и данные, обеспечить закрытый доступ и вернуться в рабочее состояние.",f"Копия {size:,} байт и файл суммы имеют права 0600 и владельца root. Подтверждены проверка суммы и восстановление служб.",f)
    add("OPS-008",host,"Неверная контрольная сумма","При несовпадении SHA-256 отказаться от восстановления и не повредить действующие данные.","Проверка отклонила заведомо неверную контрольную сумму. Контрольная запись в БД осталась на месте.",[r,f])
    add("OPS-009",host,"Восстановление на узле 0.1.5","Проверить возврат состояния, смену каталогов, удаление метки, добавленной после копии, проверку служб и целостность данных.","Метка отсутствует. "+preserved([f,r],"restore")+' Прежние каталоги изолированы на машине для отката. Контрольные суммы настроек и сертификата сохранены.',[r,f])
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
    def fingerprint(file):
        t=read(proof/file)
        return (int(re.search(r'Confirmed (\d+)',t).group(1)),int(re.search(r'XP undecoded (\d+)',t).group(1)),re.search('Digest of sorted target digests ([0-9a-f]{64})',t).group(1))
    n,x,d=fingerprint(a)
    assert (n,x,d)==fingerprint(b) and n>0
    stats=json.loads(re.search(r'Archive import ({.*})',read(proof/b)).group(1))
    assert sum(stats.values())==n and 'Prior quarantine history retained' in read(proof/b)
    add('LOG-002',agent,'Архив до привязки агентов','Сохранить защитное поведение при отсутствии актива и явной кодировки XP, проверить привязку строк перед ручной обработкой.',f'До сопоставления актива — {n-x}. Не разобрано до назначения кодировки XP — {x}. Для всех {n} совпали SHA-256 строки, имя и ID зарегистрированного агента. Для записей без ID в карантине подтверждены агент 001 и источник WinEvtLog.',a)
    add('LOG-003',agent,'Контролируемый повтор из архива','Повторить обработку только подтверждённых строк через обработчик архива. Сохранить фильтры и историю карантина.',f"Принято {stats['accepted']}. Распознано дубликатов {stats['duplicate']}. Отклонено при проверке содержимого {stats['rejected']}. Отпечаток списка строк проверен до импорта. Повтор выполнялся вручную.",[b,a])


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
        enrollment=log('enrolled-'+asset)
        assert 'Name: '+asset+',' in read(proof/enrollment) and 'Active' in read(proof/enrollment)
        facts={'guest':vm,'os':label,'build':version,'release':ver,'agent':agent_ver}
        def load_win(name):
            return (base/vm/name).read_bytes().replace(b'\xff\xfe',b'').replace(b'\0',b'').decode('cp866',errors='replace')
        detail=load_win('detail.txt')
        status=load_win('service.txt')
        installed=load_win('install.txt')
        assert version in detail and 'ServicePackMajorVersion='+str(sp) in detail
        assert 'SOC 0.1.5 agent '+agent_ver in detail and '4  RUNNING' in status and 'WazuhSvc' in status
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
        assert any('10.77.40.49' in x for x in lines)
        facts.update(vix=used,wmic=[s for s in detail.splitlines() if re.match('^(CurrentTimeZone|ServicePackMajorVersion|Version|LocalDateTime)=',s)],service='WazuhSvc 4 RUNNING',tasks=['SocUsb','WazuhPasswordAudit'],configuration='SOC '+ver,observed=lines,installer_retired=True,private_log_sha256=checks)
        g=give('guest-'+asset+'.json',facts)
        k=give('kit-'+asset+'.json',kit)
        m=give('mapping-'+asset+'.json',mapping)
        add(short+'-001',agent,label+' · установка','Установить агент на независимую ВМ, зарегистрировать на новом сервере, запустить сборщики и убрать файлы регистрации.','Версия ОС '+version+'. Агент '+agent_ver+' подключён с ID '+agents[asset]['id']+'. Задачи и служба проверены. Временные файлы регистрации удалены.',[active,clone,g,k,m,enrollment],at=next(e['at'] for e in used if e['mode']=='retire'))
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
    e=log('enrolled-qa-relay')
    assert 'Name: qa-relay,' in read(proof/e) and 'Active' in read(proof/e)
    lf=log('linux-fim')
    m=give('mapping-qa-relay.json',obj(acc/'mapping-qa-relay.json'))
    assert 'digests signatures OK' in read(proof/lin) and 'Enrollment files retired' in read(proof/lin)
    assert rows['qa-relay','file.integrity']['details']['sha256'] in read(proof/lf)
    assert rows['qa-relay','agent.inventory']['details']=={'total':523,'complete':True}
    add('LIN-001',agent,'Агент CentOS Stream 10','Проверить подпись RPM, регистрацию, назначение и инвентарь.','Подключён 4.14.12, ID 002. В списке 523 пакета из 523 по API. В изолированной сети установщик RPM сообщил об отсутствии resolv.conf. Соединение по IP работает.',[lin,m,active,inv,e],at=endpoints['at'])
    add('LIN-002',agent,'Изменение файла на CentOS','Сопоставить хеш файла на диске с событием Wazuh.','Совпал SHA-256 /etc/soc-monitored/qa-probe после изменения, размер 44 байта. Подтверждены работа служб и режим SELinux Enforcing.',[lf,inv],at=endpoints['at'])
    z=rows['soc-server','zabbix.sample']['details']
    assert z['metrics']==21 and z['interfaces']==1 and z['available']
    add('ZBX-001',host,'Сведения инфраструктуры из Zabbix','Получить измеренные показатели узла и состояние интерфейса через API.','Последний проверенный штатный снимок содержит 21 показатель и один интерфейс. Отдельное событие zabbix.problem содержит активное предупреждение. Доступность узла в обоих сообщениях подтверждена.',inv,at=endpoints['at'])


def linked_alerts():
    values=obj(acc/'real-alerts.json')
    ix=obj(acc/'real-alert-index.json')
    files=[give('real-alerts.json',values),give('real-alert-index.json',ix)]
    assert len(ix['events']['documents'])==6 and len(ix['cases']['documents'])==3 and all(ix[k]['all_live'] for k in ('events','cases'))
    assert set(row['asset'] for row in values['rows'])=={'qa-xp','qa-10','soc-server'}
    for row in values['rows']:
        assert not row['synthetic'] and row['quality']=='ok' and len(row['digest'])==64
        assert row['indexed'] and row['case_indexed'] and row['resumed_indexed']
        assert row['resumed_at']>row['received']
        assert ix['cases']['documents'][row['incident']]==[row['asset'],row['rule'],row['status']]
        for f,k in [('id','kind'),('resumed','resumed_kind')]:
            assert ix['events']['documents'][row[f]]==[row['asset'],row['source'],row[k]]
        detail=f"По активу {row['asset']} запись {row['kind']} через {row['transport']} вошла в инцидент {row['incident']} по правилу {row['rule']}. Следующая штатная запись {row['resumed_kind']} проверена через дашборд. Сверены хеш в карточке и ID в обоих индексах. Статус дела {row['status']}."
        if row['source']=='zabbix':
            assert row['rule']=='availability' and 'restarted' in row['problem']
            add('ZBX-004',host,'Перезагрузка CentOS и автоматический инцидент','Увидеть предупреждение Zabbix о перезапуске, автоматическую корреляцию по серверу и возврат показателей без предупреждения.',detail,files,at=ix['at'])
        else:
            assert row['rule']=='agent-down'
            add('LOSS-'+row['asset'].split('-')[-1].upper(),agent,'Статус агента и корреляция на '+row['asset'],'Сопоставить отсутствие подключения в Wazuh и последующую связь. Проверить привязку автоматического инцидента к правильному активу.',detail,files,at=ix['at'])


def hotplug():
    names=['xp-qa-copy','xp-qa-ide','xp-qa-boot','usb-initial','usb-net','usb-online','usb-remove-first','usb-attach','usb-detach','usb-poweroff','usb-stop']
    logs={k:log(k,directory) for k in names}
    assert 'exited 0 false' in read(proof/logs['usb-stop']) and 'Disposable guest disks removed' in read(proof/logs['usb-stop'])
    assert '10.77.40.49' in read(proof/logs['usb-online'])
    values=obj(acc/'usb-events.json')
    report=obj(acc/'usb-sessions.json')
    u=give('usb-events.json',values)
    s=give('usb-sessions.json',report)
    a,b=report['sessions']
    assert b['origin']=='present_on_start' and b['seconds'] is None and a['origin']=='connected' and a['seconds']>0 and b['device']==a['device'] and not b['serial'] and not a['serial']
    assert all(r['indexed'] and not r['synthetic'] and r['quality']==('gap' if r['kind']=='usb.collector_gap' else 'ok') for r in values['rows'])
    gap,=[r for r in values['rows'] if r['kind']=='usb.collector_gap']
    parse=datetime.datetime.fromisoformat
    rows=[r for r in values['rows'] if r['kind'] not in {'usb.collector_gap','usb.collector_heartbeat'}]
    assert gap['reason']=='disk_query' and parse(gap['ts'])<parse(rows[0]['ts']) and parse(gap['received'])<parse(rows[1]['received'])
    startup=(parse(rows[1]['ts'])-parse(rows[0]['ts'])).total_seconds()
    assert 0<=startup<=120
    def qmp(name,cmd):
        t,=re.findall('QMP ([^ ]+) '+cmd+' ',read(proof/logs[name]))
        return parse(t)
    duration=(qmp('usb-detach','device_del')-qmp('usb-attach','device_add')).total_seconds()
    assert 0<duration<100 and abs(a['seconds']-duration)<=18
    assert (parse(rows[4]['ts'])-parse(rows[3]['ts'])).total_seconds()==a['seconds']
    assert [r['kind'] for r in rows]==['usb.collector_ready','usb.present_on_start','usb.disconnected','usb.connected','usb.disconnected']
    assert all(x['drives']==['D:'] and x['model']==a['model'] and x['device']==a['device'] and not x['serial'] for x in rows[1:])
    add('USB-001','Windows XP SP2 · QEMU','Устройство обнаружено при запуске','Загрузить независимую копию XP с виртуальным накопителем, не создавать событие нового физического подключения.',f'В одноразовой копии для QEMU 7.2.22 указан совместимый IDE-контроллер. Накопитель обнаружен через {startup:g} с после запуска опроса. Портал показал present_on_start и не присвоил длительность.',[s,u]+[logs[n] for n in names[:7]],at=values['at'])
    add('USB-002','Windows XP SP2 · QEMU','Повторное подключение и отключение','После стартового интервала добавить то же устройство в режиме чтения, получить подключение, метаданные и отключение.',f"Устройство SOCQA481 идентифицировано по PnP ID. Модель и буква D: поступили при первом опросе устройства и оставались неизменными, отдельного уточнения метаданных не потребовалось. Отдельный серийный номер не получен. Интервал команд QEMU {duration:.2f} с. Длительность по меткам двух дискретных опросов гостевой ОС {a['seconds']} с. Доказательство операций копирования не формировалось.",[s,u,logs['usb-attach'],logs['usb-detach']],at=report['at'])
    add('USB-003','Windows XP SP2 · QEMU','Завершение проверки USB','Выключить гостевую ОС, исключить одновременную работу двух копий с одним ID агента. Удалить временные диски эмулятора.','Выключение по ACPI, код 0. Одноразовые образы и транспорт удалены. Исходная VMware-машина не использовалась для эмуляции.',[logs['usb-stop'],logs['usb-poweroff']])

    add('USB-004','Windows XP SP2 · QEMU','Разрыв опроса дисков','Обозначить пропуск опроса и исключить ложное подключение при возобновлении.','По времени предыдущего сеанса зарегистрирована ошибка disk_query, качество gap. После возобновления поступили collector_ready и present_on_start. Ошибка не образовала отдельный сеанс.',[s,u],at=values['at'])


def asav():
    state=obj(acc/'eve-state.json')
    e=give('eve-state.json',state)
    assert state['version'].endswith('9.13(1)') and len(state['clients'])==2
    assert all(len(x)==2 for x in state['clients'])
    assert not any('vpcs' in x or 'qemu-system' in x for t in ('before','after') for x in state['states'][t]['lines'])
    hashes=[re.search(r'lab-sha256 ([0-9a-f]{64})', ' '.join(state['states'][s]['lines']))[1] for s in ['before','running','after']]
    assert len(set(hashes))==1
    warm=obj(acc/'asa-warmup.json')
    assert sum('icmp_seq=' in v for v in warm['vpcs'])==2
    w=give('asa-warmup.json',warm)
    a=log('relay-counter')
    burst=log('relay-burst')
    f=log('asa-time')
    add('ASA-001',network,'Cisco ASAv в EVE-NG','Подтвердить образ и версию, конечные станции и отсутствие работающих узлов до и после прогона.','ASAv 9.13(1), PC-IN 172.31.50.10 и PC-OUT 172.31.60.10. Хеш файла лаборатории при запуске и после остановки узлов совпал. Перед основной серией разрешённый трафик проверен двумя пробными ICMP.',[e,a,w],at=state['at'])
    def burst_values(f):
        txt=read(proof/f)
        stats,=[json.loads(line) for line in txt.splitlines() if line.startswith('{"bytes"')]
        packets,=set(re.findall(r'counter packets (\d+) bytes',txt))
        assert 'rb8388608' in txt and 'd0)' in txt and 'NRestarts=0' in txt
        assert stats['udp_buffer_bytes']==8388608 and stats['udp_socket_drops']==stats['dropped']==stats['depth']==0
        assert int(packets)==stats['accepted']==stats['delivered']
        return stats
    b0,b1=map(burst_values,[a,burst])
    n=b1['accepted']
    assert b1['udp_started']==b0['udp_started'] and b0['accepted']==0 and n>=100
    times=read(proof/f)
    assert 'clock_correction_seconds 0' in times
    row,=[line.split('|') for line in times.splitlines() if line.startswith('ok|')]
    assert int(row[1])==int(row[2])==n and float(row[-1])<300
    assert times.count('\n'+str(n)+'|')==3
    add('ASA-002',network,'Первый стартовый всплеск сообщений','Сверить данные входящего трафика, UDP-сокет, локальную очередь и индекс при старте ASAv.',f'Входящий счётчик показал {n} датаграмм. Ретранслятор принял и доставил {n}. Сервер зарегистрировал и проиндексировал все {n}. Буфер 8 МиБ, потерь до очереди и внутри неё нет, служба не перезапускалась. Значение относится только к измеренной серии.',[burst,a,f])
    add('ASA-003',network,'Проверка временной метки до основной серии','Использовать UTC устройства без смещения и убедиться в правильном разборе времени.',f'Поправка 0 с. Качество всех {n} записей ok. Максимальная абсолютная разница между метками события и приёма {float(row[-1]):.3f} с.',f)
    cfg=obj(acc/'asa-config.json')
    assert {r['code'] for r in cfg['rows']}=={'111008','111009','111010'}
    assert all(r['indexed'] and r['kind']=='network.config' and not r['synthetic'] and r['quality']=='ok' and r['asset']=='qa-fw' for r in cfg['rows'])
    add('ASA-009',network,'Сообщения о командах ASAv','Принять Syslog самого устройства при инициализации и чтении версии, сохранить привязку к межсетевому экрану.','Коды 111008, 111009 и 111010 отнесены к network.config актива qa-fw. Проверены три карточки. Сам факт такой записи не подтверждает изменение конфигурации администратором.',give('asa-config.json',cfg),at=cfg['at'])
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
        if idx!=2:
            assert r['datagrams']==r['accepted_delta'] and r['socket_drops_delta']==r['dropped_delta']==0
        else:
            assert r['accepted_delta']==r['delivered_delta']==0 and r['socket_drops_delta'] is None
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
    total=obj(acc/'asa-final.json')
    end=log('relay-finish')
    complete=read(proof/end)
    assert "'packets': 352" in complete and 'Temporary measurement counter removed' in complete
    assert '"depth": 0' in complete and '"delivered": 336' in complete and '"accepted": 336' in complete
    assert all(r['n']==r['indexed']==r['good'] for r in total['rows']) and sum(r['n'] for r in total['rows'])==336
    assert obj(acc/'soc-asa-relay-off.json')['datagrams']==16
    add('ASA-010',network,'Итоговая сверка сообщений устройства','Сопоставить все входящие пакеты, включая старт, пробу, отключения и восстановление. Удалить временный счётчик, проверить ретранслятор.','Зафиксировано 352 датаграммы. При выключенном UDP-ретрансляторе потеряны 16. Остальные 336 приняты и проиндексированы с качеством ok. Из них в трёх доставленных контрольных сериях 120 сообщений. Очередь пуста. Служба активна, временный счётчик снят.',[end,give('asa-final.json',total),'soc-asa-relay-off.json'],at=total['at'])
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
    assert len(direct['cases']['documents'])==len(direct['events']['documents'])==44


def field_tests():
    f=log('field-backup')
    s=read(proof/f)
    assert s.count(' 600 ')==2 and s.count(' root\n')>=2 and 'gzip verified' in s and 'missing incident 0' in s and 'missing event 0' in s
    assert len(re.findall(r'^[a-z0-9.-]+ running',s,re.M))==11 and 'Завершённые архивы сверх срока 0' in s
    digest=re.search(r'Резервная копия [^\n]+ SHA-256 ([a-f0-9]{64})',s)[1]
    for name in ['event','incident']:
        assert int(re.search('after '+name+' ([0-9]+)',s)[1])>=int(re.search('before '+name+' ([0-9]+)',s)[1])
    assert 'before event 2626' in s and 'before incident 63' in s
    add('OPS-015',host,'Копия после испытаний конечных узлов и ASAv','Создать холодную копию, проверить доступ, целостность архива, сохранность существующих событий и дел. Предварительно оценить очистку без удаления.',f'Копия root 0600. SHA-256 {digest}. Проверены архив и файл суммы. Сохранены все 2626 идентификаторов событий и 63 идентификатора дел. После старта работают 11 служб. Архивов сверх срока нет. Восстановление проверялось на более ранней копии этого же выпуска.',f)
std=private/'soc50'/'acceptance'
def standard_install():
    sf={n:log(n,std,'standard-'+n) for n in ['initial','clock','source','bootstrap','config','preview','install']}
    def check(name,*tokens):
        s=read(proof/sf[name])
        for tok in tokens:assert tok in s,(name,tok)
        return s
    check('initial','CentOS Stream release 10','Enforcing','No default route','No previous SOC data','Clean installation target')
    clock=check('clock','guest vs client seconds')
    ticks=re.findall(r'guest vs client seconds ([-0-9.]+)',clock)
    assert abs(float(ticks[-1]))<0.25
    check('source',sha,'200 source file checks','182 offline files')
    check('bootstrap','Docker Compose version v5.8.1','Enforcing')
    check('config','Profile standard host 10.77.40.50 EPS 20','Enforcing')
    check('preview','CPU/RAM MiB (6, 11698)','No database after preview','Hidden inputs 2')
    s=check('install','0.1.5','zabbix running','zabbix-web running','agent running')
    assert len(re.findall(r'^[a-z0-9.-]+ running',s,re.M))==11
    add('STD-001',host,'Профиль standard · отдельная CentOS','Подготовить чистую ВМ с 6 vCPU, 12 ГиБ памяти и динамическим диском. Проверить комплект без маршрута в интернет.',f'Гостевая ОС видит 11698 МиБ, объём виртуальной файловой системы 144 ГиБ. Тонкий диск используется только для короткого прогона. Проверены 200 файлов сборки и 182 внешних файла. Разница часов с клиентом до синхронизации {ticks[0]} с, затем {ticks[-1]} с.',[sf[k] for k in ['source','initial','clock']])
    add('STD-002',host,'Профиль standard · установка без сети поставщика','Развернуть комплект на отдельном узле и проверить запуск 11 сервисов при целевом потоке 20 EPS.','Предварительная проверка выполнена до создания БД. SELinux Enforcing и firewalld активен. Установлены Docker Engine 29.10.2 и Compose 5.8.1. Запущено 11 сервисов на CentOS Stream 10, включая три контейнера Zabbix.',[sf[k] for k in ['install','bootstrap','config','preview']])


def standard_load():
    run=obj(std/'std-run.json')
    stats=obj(std/'std-stats.json')
    lags=obj(std/'std-index.json')
    sequence=run['series']
    assert len(sequence)==len(lags)==5 and len({k['tag'] for k in sequence})==5
    assert len(stats['samples'])==run['duration']==335 and stats['ram_total_mib']>=11500 and stats['vcpu']==6 and stats['profile']=='standard'
    assert abs(min(run['before'])[1])<.5 and abs(min(run['after'])[1])<.5
    f=give('standard-run.json',run)
    m=give('standard-resources.json',stats)
    d=give('standard-latency.json',lags)
    for idx,(q,lag) in enumerate(zip(sequence,lags),1):
        rows=obj(std/('live-'+q['tag']+'.json'))
        assert [x['test'] for x in rows]==['access','load','load-export','logout'] and all(x['version']==ver for x in rows)
        assert rows[0]['sections']==13 and rows[0]['cookie'] and rows[-1]['after']==401
        data=rows[1]
        export=rows[2]
        assert data['synthetic'] and export['synthetic'] and data['subject']==lag['subject']==q['subject']
        assert lag['received']==data['total']==export['rows']==lag['found']==1200 and len(export['sha256'])==64
        assert data['target_eps']==20 and data['accepted_eps']>0 and 0<=data['median_http_ms']<=data['worst_http_ms']
        assert stats['start']<=data['first']<data['submitted']<=stats['end']
        pts=lag['ack_ms']
        assert 0<=pts['p50']<=pts['p95']<=pts['p99']<=pts['max']
        title='Профиль standard · серия '+str(idx)+' из 5'
        want='Подать через HTTPS 60 порций по 20 записей. Проверить количество на дашборде, в выгрузке CSV и в индексе. Сверить прекращение сессии.'
        result='Принято и подтверждено 1200 из 1200. Темп %g EPS. Медиана ответа API %g мс, максимум %g мс. От приёма до подтверждения индекса в мс — медиана %g, p95 %g, p99 %g, максимум %g. После выхода код 401.'%(data['accepted_eps'],data['median_http_ms'],data['worst_http_ms'],pts['p50'],pts['p95'],pts['p99'],pts['max'])
        add('STD-%03d'%(idx+2),synthetic,title,want,result,[give('standard-series-'+str(idx)+'.json',rows),f,d],at=rows[-1]['at'])
    result='За 335 секунд наблюдения получено 5 серий по 1200 событий. Загрузка CPU в среднем %g %%, максимум %g %%. Пик рабочей памяти контейнеров %g МиБ. Минимум доступной памяти %g МиБ. Пик подкачки %g МиБ. Изменение объёма каталога данных %+g МиБ. Расчёт ёмкости для долгосрочного хранения требует отдельного испытания.'%(stats['cpu_mean_pct'],stats['cpu_peak_pct'],stats['containers_peak_mib'],stats['min_available_mib'],stats['swap_peak_mib'],stats['after']['data_mib']-stats['before']['data_mib'])
    add('STD-008',synthetic,'Профиль standard · загрузка второго сервера','Измерить потребление на гостевой системе VMware при ограниченном потоке. Отдельно отметить объём выборки и границы проверки.',result,[f,m,d],at=stats['end'])

    t=log('separation',std,'standard-queries')
    sql=read(proof/t)
    assert '6000|6000|6000|6000|6000|5' in sql and len(re.findall('^0$',sql,re.M))==4
    add('STD-009',synthetic,'Профиль standard · разделение данных и отзыв временного доступа','Сверить ID и признаки уникальности каждой записи. Исключить смешение с рабочим потоком и посторонние инциденты. Проверить ключи и сессии.','В пяти сериях 6000 разных ID и 6000 уникальных отпечатков. Все 6000 получили качество ok и подтверждение индекса. В рабочем потоке JSON по qa-out записей нет. По окончании нет активных ключей для этого потока, сессий и синтетических инцидентов по активу.',[t,f,d])


def field_screens():
    verify=log('field-end')
    live=read(proof/verify)
    assert 'SELinux: Enforcing' in live and '11' in live and '0.1.5' in live
    assert all(re.search(r'^'+k+r' running',live,re.M) for k in ['zabbix','zabbix-web','agent','db','soc','edge','worker','receiver','wazuh.manager','wazuh.indexer','wazuh.dashboard'])
    assert 'cisco|336|336' in live and 'zabbix|' in live
    add('HOST-009',host,'Завершение приёмки на целевой ВМ','Подтвердить состояние развёрнутой версии после возврата из VMware Suspend, работу Zabbix с БД в Compose, доступ по HTTPS и сохранность событий.','CentOS Stream 10. Службы Docker и firewalld работают, SELinux Enforcing. Проверены все 11 контейнеров. Сохранены 336 записей ASAv. Пройден контроль состояния SOC.',verify)
    browser=obj(acc/'field-browser.json')
    assert not browser['errors'] and browser['logout'] and set(browser['pages'])=={'usb','network','zabbix','protection'}
    manifest=give('field-browser.json',browser)
    for section,number,title,want,result in [
        ('network','WEB-006','Cisco и сети','Показать полученный трафик без включения тестовых данных.','На экране 336 записей Cisco. Проверены код отказа 106023, адрес назначения и актив qa-in. В подписи счётчика при одном источнике используется форма множественного числа.'),
        ('usb','WEB-007','Сеансы СНИ в браузере','Различать присутствие при запуске и новое подключение.','Проверены две строки QEMU на XP. Длительность при запуске не назначена, после горячего подключения показано 16 с.'),
        ('zabbix','WEB-008','Показания Zabbix после перезапуска','Получить реальные метрики и строки журнала Zabbix для актива SOC.','Открыта страница сервера. Через ответ дашборда сверены имя актива, источник и факт индексации.'),
        ('protection','WEB-009','Kaspersky без подключённого источника','Показать нехватку сведений при пустой выборке без тестовых записей.','Выведено явное предупреждение о неопределённом статусе защиты. Проверялось отображение отсутствия данных. Живой экспорт не подтверждён.')]:
        r=browser['pages'][section]
        assert not r['synthetic']
        img='field-'+section+'.png'
        data=(work/img).read_bytes()
        assert hashlib.sha256(data).hexdigest()==r['sha256']
        if section=='network':assert r['count']==336 and '106023' in r['codes']
        if section=='usb':assert [s['seconds'] for s in r['sessions']]==[16,None]
        if section=='protection':assert r['count']==0
        else:assert r['count']>0
        add(number,'Браузер · рабочие данные стенда',title,want,result,[give(img,data),manifest],at=r['at'])


def vmclock():
    time=log('resume-clock')
    offsets=[float(s) for s in re.findall(r'guest vs client seconds ([-0-9.]+)',read(proof/time))]
    assert offsets[0]<-500 and abs(offsets[-1])<0.25
    events=obj(acc/'suspend-vms.json')
    control=give('suspend-vms.json',events)
    for i,name,hostlabel in [(1,'relay','Ретранслятор'),(2,'server','Сервер SOC')]:
        ident='tools-'+name
        f=log(ident)
        data=read(proof/f)
        assert 'open-vm-tools-13.1.0-1.el10' in data and 'Install  9 Packages' in data
        assert '345aa62e6ddbb1d46c5794991821d43f554a07725d2ef35b731a3623b033e88e' in data
        assert re.search('9 +Header V4 RSA/SHA256 Signature, key ID 8483c65d: OK',data) and 'Enforcing' in data
        rpms=give('vmware-sha256sums.txt',read(Path(r'D:\SOC\VMware-0.1.5\SHA256SUMS')))
        assert hashlib.sha256((proof/rpms).read_bytes()).hexdigest() in data
        proofset=[f,rpms,control]
        if i==1:proofset.append(log('relay-end'))
        else:proofset.extend([time,log('tools-end')])
        interval=events[name]
        unpowered=(datetime.datetime.fromisoformat(interval['start']['start'].replace('Z','+00:00'))-datetime.datetime.fromisoformat(interval['suspend']['end'].replace('Z','+00:00'))).total_seconds()
        assert unpowered>10
        checks1=[]
        for tag in ['before','after','verified']:
            p='rtc-'+name+'-'+tag+'.json'
            q=obj(acc/p)
            assert q['daemon']=='active' and q['sync']=='Enabled' and len(q['probes'])==5
            checks1.append(q)
            proofset.append(give(p,q))
        assert len(set(q['boot'] for q in checks1))==1 and max(abs(q['offset']) for q in checks1)<.5
        msg='Проверены подписи 9 дополнительных RPM CentOS и установлен open-vm-tools 13.1.0. Длительность между остановкой и запуском ВМ %.1f с. Загрузка ядра осталась прежней. Смещение после возврата %+.4f с, при повторной проверке %+.4f с. В этой серии команда изменения времени не применялась.'%(unpowered,checks1[1]['offset'],checks1[2]['offset'])
        if i==2:msg='До установки дополнений VMware при паузе без NTP отмечалось отставание %.3f с, выполнена ручная сверка. '%abs(offsets[0])+msg
        add('VM-00'+str(i),host,hostlabel+' · часы после паузы VMware','Сверить UTC с ноутбуком, приостановить и возобновить ВМ. Подтвердить расхождение менее 0,5 с без ручной перестановки часов, сохранить службы.',msg,proofset,at=checks1[-1]['at'])

    full=obj(work/'panels-qa.json')
    assert full['zabbix'] and full['logout'] and not full['errors'] and len(full['sections'])==13
    count={k:v['total'] for k,v in full['sections'].items()}
    assert count['network']==336 and count['usb']==12 and count['protection']==0 and count['zabbix']>=43
    assert sum(v>0 for v in count.values())==12
    assert all(s['panels']==8 and s['navigation']==14 and (s['total']==0 or s['drawn']['rects']>1) for s in full['sections'].values())
    images=[give('panels-'+k+'.png',(work/('panels-'+k+'.png')).read_bytes()) for k in ('overview','network')]
    add('DASH-002','Браузер · штатные объекты','Контроль отрисовки после возобновления VMware','Открыть все сохранённые объекты, дождаться выполнения запросов и отрисовки временных графиков. Сопоставить ключевые числа с поступившими записями и повторить проверку SSO.','Проверены 104 панели и ссылки между 13 страницами. На 12 страницах с данными подтверждена отрисовка SVG. В разделе сети 336 событий, по СНИ 12 записей. В разделе Kaspersky ноль событий, живой источник отсутствует. Вход в Zabbix и отзыв доступа после выхода работают.',[give('panels-qa.json',full)]+images,at=full['end'])

    bundle=obj(acc/'offline-git.json')
    assert bundle['reproduced']==sha and bundle['commits']==5 and bundle['tracked']==199 and bundle['bundle_verified'] and bundle['fsck']
    assert bundle['commit']=='3ea451a7d3d8c5b528b8e32744fe1a9618d09ef1' and bundle['ref']=='refs/tags/v0.1.5'
    assert hashlib.sha256(Path(r'D:\SOC\git\SOC-0.1.5.bundle').read_bytes()).hexdigest()==bundle['sha256']
    add('PKG-004',proc,'Автономный перенос репозитория Git','Проверить историю и тег, клонировать локальный bundle без сети и собрать выпуск из клона.','Пять ревизий Git, 199 файлов в дереве тега v0.1.5. Выполнены git bundle verify, клонирование и проверка git fsck. Архив из клона совпал побайтово. SHA-256 комплекта Git '+bundle['sha256']+'.',give('offline-git.json',bundle),at=bundle['at'])


def endpoint_browser():
    initial=obj(acc/'host-browser.json')
    assert initial['checked_https']==200 and initial['form'] and initial['http']==499 and initial['certificate_message'] and not initial['sent_credentials']
    f=give('host-browser.json',initial)
    add('W11-005','Физический ноутбук · Windows 11','Chrome и локальный УЦ стенда','Открыть форму в профиле браузера с действующими правилами защиты и без исключений.','Chrome '+initial['version']+' получил страницу Kaspersky Premium с HTTP 499 о недоверенном сертификате. Реквизиты через заблокированную страницу не передавались. В том же окружении HTTPS с явной проверкой корневого сертификата и имени сервера дал 200 и форму входа. Для обычного Chrome нужен выданный доверенным УЦ сертификат либо согласованное доверие к УЦ стенда. Браузерная приёмка на отдельной CentOS приведена отдельно.',f,status='BLOCKED',at=initial['at'])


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
        ('ASA-EXTRA','ASAv VPN и административный вход','Получить реальные события VPN и изменения конфигурации при согласованном действии.','Проверены сетевые потоки, запуск ASAv и сообщения о выполнении команд. Для входа администратора и изменения конфигурации нужны отдельный сценарий и тестовые реквизиты. Для установки туннеля нужен профиль VPN.'),
        ('PP-ACTIVE','Изменение парольной политики на АРМ','Проверить фактическое применение и возврат отдельным администратором.','Граница наблюдения SOC. Нужна согласованная операция администратора с протоколом до и после.'),
        ('SCALE-EXP','Профиль expanded','Измерить длительную нагрузку и заполнение диска.','Для expanded предусмотрены минимум 10 vCPU, 23500 МиБ памяти и 250 ГиБ свободного места. Для отдельного длительного теста требуются ресурсы и согласованный профиль потока.'),
        ('SOAK-LONG','Непрерывное испытание','Измерить поведение за полный период хранения.','На minimal и standard пройдены короткие испытания. Для вывода об устойчивой нагрузке и заполнении хранилища необходим длительный прогон на целевом оборудовании.')]:
        rows.append((number,name,want,fact,'NOT TESTED'))
    declared=datetime.datetime.now(utc).isoformat(timespec='seconds')
    f=give('limits.json',dict(assessment_utc=declared,scope='Границы доступного стенда. Указана дата оценки доступности, операции на недоступных источниках не выполнялись.',items=[dict(id=n,source=t,objective=w,reason=x,status=s) for n,t,w,x,s in rows]))
    for n,t,w,x,s in rows:add(n,'Границы приёмки',t,w,x,f,status=s,at=declared)
def finish():
    manifest=obj('manifests/release.json')
    assert manifest['version']==ver
    versions={k:manifest[k] for k in ['system','engine','compose','containerd','buildx','wazuh','zabbix','postgres','nginx','app_python']}
    v=manifest['installation_test_base']
    versions.update({'Ядро':v['kernel'],'Образ CentOS':v['image'],'SHA-256 образа ОС':v['sha256'],'Основная ВМ':'minimal, 4 vCPU, 6144 МиБ, 96 ГиБ','Дополнительная ВМ':'standard, 6 vCPU, 12288 МиБ, 144 ГиБ виртуального диска'})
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
linked_alerts()
hotplug()
asav()
paths()
field_tests()
standard_install()
standard_load()
field_screens()
vmclock()
endpoint_browser()
limitations()
finish()
print(len(checks),Counter(x["status"] for x in checks))

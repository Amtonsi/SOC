import sys,os,datetime,pathlib,hashlib,shutil,json,re,subprocess as sp
from collections import Counter
from pathlib import Path
utc=datetime.timezone.utc
lab=Path(__file__).parent
private=lab/'private'
work=private/'soc47'
acc=work/'acceptance'
old=private/'soc45'/'acceptance'
prior=private/'soc46'/'acceptance'
directory=private/'soc43'/'acceptance'
win=Path(os.environ['LOCALAPPDATA'])/'SOC-QA'
root=Path(r'D:\SOC\releases\0.1.3')
proof=root/'proof'
draft=work/'journal.json'
proof.mkdir(exist_ok=True)
sha='6ea17f94d27abaa5e7d48313d1f91a8d7463b26f4de9de1c82547f0f85b971d1'
offline='53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7'
ver='0.1.3'
assert hashlib.sha256((root/'SOC-0.1.3.tar.gz').read_bytes()).hexdigest()==sha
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
        'excess_permission_still_fails_closed':'Запрет избыточных прав Wazuh|Отклонить доступ службы чтения к настройкам|Проверка остановлена при фактическом расширении прав.',
        'new_reader_reauthenticates_after_grant_without_replaying_the_write':'Обновление сеанса после назначения роли|После HTTP 401 запросить новый токен без повторного изменения роли|Выполнен повторный вход. Все проверки доступа прошли, назначение отправлено один раз.',
        'repeated_authentication_error_does_not_publish_the_service':'Устойчивый отказ Wazuh|После четырёх отказов прекратить настройку|Проверены четыре входа, три интервала ожидания и одна операция с ролью.'})
    assert len(names)==61 and set(names)==set(spec) and 'Ran 61 tests' in lines and '\nOK\n' in lines
    for n,k in enumerate(names,1):
        fields=spec[k]
        title,want,got=fields.split('|')
        add('TEST-%03d'%n,synthetic,title,want,got+' Строка test_'+k+'.',f)

def initial():
    f=log("source")
    assert sha in read(proof/f)
    add("PKG-001",proc,"Повторная сборка на CentOS Stream 10","Получить байт-в-байт тот же архив, что и в Windows, проверить внутренние суммы и синтаксис shell.","Проверены 198 внутренних сумм. Контрольная сумма пересобранного архива совпала, скрипты прошли проверку синтаксиса.",f)
    f=log("offline-media")
    assert "182 SHA256SUMS" in read(proof/f)
    add("PKG-002",proc,"Автономные зависимости","Сверить контрольную сумму списка с выпуском и проверить каждый файл носителя.","Проверены все 182 файла. Объём каталога на гостевой ОС составил 3 230 599 608 байт с метаданными.",f)
    f=log("initial")
    add("HOST-001",host,"Чистая машина CentOS","Исключить прежние данные, Docker и установленные серверные пакеты. Подтвердить изоляцию.","VMware, нет шлюза IPv4 и IPv6 и каталогов предыдущего развёртывания. SELinux Enforcing.",f)
    f=log("bootstrap")
    add("HOST-002",host,"Подготовка хоста без сети поставщика","Установить зафиксированную версию Docker с SELinux и сохранить работу firewalld.","Docker 29.10.2, Compose 5.8.1, включены seccomp и SELinux. Обе службы активны.",f)
    f=log("preview")
    add("HOST-003",host,"Предпросмотр со своими реквизитами","Вывести план с двумя сетями управления, скрыть значения и не развернуть БД.","Порог 60 и 90 дней на двух площадках, 4 исходных актива. Сверка с закрытым файлом не нашла секретов. Данные установки отсутствовали.",f)
    f=log('source-013',prior,'upgrade-source')
    u=log('upgrade',prior)
    assert sha in read(proof/f) and read(proof/u).count('Lost or modified')==2 and read(proof/u).count(': 0\n')>=2
    add('UPD-001','Живой стенд · обновление','Обновление 0.1.2 → 0.1.3 с автономного носителя','Сохранить существующие события, ID инцидентов, параметры и сертификат. Допускать новые наблюдения.','Полное сравнение 212 событий без служебного времени индексации и 11 ID инцидентов. Утрачено или изменено 0. После операции 229 событий и 12 инцидентов. Суммы site.json, rules.json и edge.pem совпали.',[u,f])
    f=log('post-upgrade-health',prior)
    add('UPD-002',host,'Контроль обновлённого узла через семь часов','Повторить диагностику и входы в службы.','Проверки 11 контейнеров и служебных полномочий завершены успешно, подтверждён TLS 1.3.',f)
    a=obj(prior/'post-upgrade.json')
    assert len(a['cycles'])==7 and all(row['version']==ver and row['status']==[200,200,200,401] for row in a['cycles'])
    add('UPD-003',host,'Последовательные входы при диагностике','Немедленно после входа получить профиль и дашборд. После выхода отклонить прежнюю сессию.','Семь из семи циклов дали HTTP 200, 200, 200 и 401. Проверка служб выполнялась в ходе серии.',[give('post-upgrade.json',a),f],at=a['end'])
    g=obj(work/'guide'/'guide-qa.json')
    p=g['structure']
    assert g['menu'] and g['night'] and g['search'] and not g['errors'] and not p['missing'] and p['bytesOK']
    files=[give("guide-qa.json",g)]
    for n in ['guide-1440.png','guide-390.png']:
        files.append(give(n,(work/'guide'/n).read_bytes()))
    add("DOC-001",proc,"Автономное руководство внутри архива","Проверить внутренние ссылки, навигацию, светлую и тёмную темы, поиск, листинг и компоновку в Chrome.","17 глав, 196 файлов в листинге, три схемы и 13 профилей. Семь ширин 320–1920 px, ошибок и потерянных внутренних ссылок нет.",files,at=g['at'])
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
    f=collect('auth-trace.log','0.1.2',prior,'reader')
    assert 'GET /agents 401' in read(proof/f)
    collect('auth-red.log','0.1.2',prior,'reader-test')
    record('0.1.2',c,f,'Вход после назначения роли Wazuh','Подтвердить чтение списка агентов с новым токеном.','Вход в API прошёл с HTTP 200, первый запрос списка агентов получил 401. Входной прокси не был запущен. Последующая проверка тех же полномочий прошла.','С 0.1.3 предусмотрено повторное получение токена с ограничением попыток. Проверяются права чтения и отказы, без повторной выдачи роли.')
    f=collect('resume.log','0.1.2',prior,'resume')
    assert 'edge.pem: OK' in read(proof/f)
    record('0.1.2',c,f,'Продолжение незавершённой установки','Сохранить конфигурацию и сертификат и завершить проверку служб.','Установка продолжена с сохранёнными параметрами. Подтверждены 11 работающих служб и суммы двух файлов.','На этом сервере затем отдельно проверено обновление до 0.1.3.',status='PASS')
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

initial()
directory_tests()
print(history())
print(len(checks),Counter(x['status'] for x in checks))

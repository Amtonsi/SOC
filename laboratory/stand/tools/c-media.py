import os,sys,pathlib,hashlib,shutil,tarfile,json,datetime,re,subprocess,stat,shlex
from pathlib import Path
from socconsoleguest import lab,connect
home=Path(os.getenv('LOCALAPPDATA'))/'SOC/Console-0.1.5'
priv=lab/'private/socconsole'
files=priv/'media-src'
meta=json.loads((priv/'payload.json').read_bytes())
proof=home/'proof'
archive=home/'CentOS-10-console.tar'
pub=Path(r'D:\SOC\access-0.1.5\soc-root.pem')
def h(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def rawh(b):return hashlib.sha256(b).hexdigest()
def store(p,b):
 assert p.parent in (home,proof) and not p.is_symlink() and p.resolve()==p
 if p.exists():assert p.read_bytes()==b,p.name
 else:
    with p.open('xb') as f:f.write(b)
def no_secret(data):
 assert not re.search(rb'BEGIN (?:[A-Z]+ )?PRIVATE KEY|ssh-rsa AAA|ssh-ed25519 AAA|[Bb]earer [A-Za-z0-9-_]{10}|<SS N="Password"|-----END OPENSSH|X-CSRF-Token|api_token=|password=[^ ]{8,}',data), 'unexpected value'
assert home.is_dir() and home.resolve()==home and priv.resolve()==priv
assert h(archive)=='a3fec0d65e3bf05984442f44a09411ef0979f1c9caf01cb738bb7e0b583fcac0'==meta['sha256']
assert h(pub)=='08915b8451ac3a736348b1aa5ffe3c44442f34991fbfe74d697f847c441cc9c9'
with tarfile.open(archive,'r') as tf:
    sums=tf.extractfile('SHA256SUMS').read()
    assert rawh(sums)==meta['files']
    items={}
    for line in sums.decode('ascii').splitlines():
        sha,name=line.split('  ',1)
        assert name not in items and re.fullmatch(r'[0-9a-f]{64}',sha)
        items[name]=sha
    rpms=0
    covered=set()
    for m in tf.getmembers():
        if m.name=='SHA256SUMS' or m.name=='repodata' and m.isdir():continue
        assert m.isfile()
        name=m.name.removeprefix('./')
        assert name not in covered and name in items and re.fullmatch(r'[\w.+~-]+\.rpm|repodata/[\w.+-]+',name),name
        covered.add(name)
        if name.endswith('.rpm'):rpms+=1
        with tf.extractfile(m) as f:assert hashlib.file_digest(f,'sha256').hexdigest()==items[name],name
    assert covered==set(items) and rpms==467
print('Media',rpms,'signatures checked in VM, files hashed',len(covered))
assert not proof.exists() or proof.resolve()==proof
proof.mkdir(exist_ok=True)
if not (home/'rpm-sha256.txt').exists():
    assert (home/'SHA256SUMS').read_bytes()==sums
    (home/'SHA256SUMS').rename(home/'rpm-sha256.txt')
assert (home/'rpm-sha256.txt').read_bytes()==sums
store(home/pub.name,pub.read_bytes())
with connect() as c:
    for s in sorted(files.glob('*.sh')):
        data=s.read_bytes()
        no_secret(data)
        assert data.startswith(b'#!/bin/bash\nset -euo pipefail\n') and b'\r' not in data
        ch=c.get_transport().open_session()
        ch.exec_command('bash -n')
        ch.sendall(data);ch.shutdown_write()
        assert ch.recv_exit_status()==0,(s.name,ch.recv_stderr(220))
        store(home/s.name,data)
        print(s.name,'bash -n OK')
    assert h(home/'health.sh')=='b4500cd2fc40e47126d93e36bc718e04fbb0b72336ecdad440bdb74476d8b4bb'
store(home/'README.txt',(files/'README.txt').read_bytes())
p=priv/'wayland-test.png'
assert h(p)=='247de83b52559d8c625ca94e4ece265aa3f808149114d0de70eabea20f8ac452'
store(proof/'login.png',p.read_bytes())
expected={
 'packages':('PASS','Установить ПО автономно и проверить подпись каждого RPM.','467 подписей CentOS, 274 установленных пакета.'),
 'firewall':('PASS','Разрешить SSH только с адреса Windows на VMnet1.','Временные и постоянные правила совпали.'),
 'desktop':('PASS','Создать профиль с указанным УЦ, открыть интерфейс через TLS.','УЦ сверен по DER, профиль ограничен рабочим местом.'),
 'wayland-test':('PASS','Отобразить форму входа по HTTPS.','Форма отображена в отдельном процессе графического Firefox, исключений TLS нет.'),
 'auth-a':('PASS','Войти администратором, открыть мониторинг и штатный Zabbix Web, завершить сеанс.','13 разделов, однократный вход и закрытие доступа после выхода подтверждены.'),
 'before-reboot':('PASS','Закрыть неиспользуемый сокет Cockpit.','Единственный слушающий TCP-порт в гостевой системе — SSH.'),
 'reboot':('FAIL','Загрузиться без ошибок служб.','Модуль vmblock-fuse для запрещённого в ВМ переноса файлов не смог смонтировать файловую систему. Повторная проверка после изменения автозапуска приведена в reboot-ok.'),
 'vmblock':('PASS','Согласовать автозапуск монтирования с политикой ВМ.','Из автозапуска исключено только монтирование для перетаскивания файлов. Служба VMware Tools продолжает работать.'),
 'reboot-ok':('PASS','Повторить загрузку, проверить сеанс и сеть.','Идентификатор загрузки изменился. Ошибок systemd нет, вход на сайт требует авторизации.'),
 'auth-reboot':('FAIL','Проверить контекстный переход в Wazuh Dashboard после перезагрузки.','Ошибка сценария проверки. Ожидался раздел 01, хотя из мониторинга открывается раздел 11. Повторное испытание зафиксировано в auth-postboot.'),
 'auth-postboot':('PASS','Проверить две штатные панели и запрет повторного доступа после выхода.','Открылись Zabbix Web и связанное представление SOC 11 в Wazuh Dashboard с восемью панелями. Доступ к обоим ресурсам закрыт после выхода.'),
 'health':('PASS','Проверить работу узла и отсутствие сохранённых паролей в основном профиле.','Сертификат совпадает, сеанс активен, сохранённых паролей нет. Запрос без сессии возвращает 401.')}
j={'version':'0.1.5','sha256':'ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f','client_payload':meta['sha256'],'area':'Дополнительный клиент SOC Console. История отдельных прогонов после выпуска.','versions':{'OS':'CentOS Stream 10','Firefox':'153.9.0-1.el10','open-vm-tools-desktop':'13.1.0-1.el10','GDM':'47.0-37.el10','Zabbix':'7.0.33','Wazuh':'4.14.12'},'checks':[]}
for name,(status,expect,actual) in expected.items():
    p=priv/'acceptance'/(name+'.log')
    b=p.read_bytes();no_secret(b)
    lines=b.decode().splitlines()
    assert lines[0].startswith('start ') and lines[-1].startswith('end ')
    rc=int(lines[-1].split()[-1])
    assert (status=='PASS')==(rc==0),name
    store(proof/p.name,b)
    j['checks'].append({'id':name,'status':status,'at':lines[0].split()[1],'end':lines[-1].split()[1],'expected':expect,'actual':actual,'proof':p.name,'proof_sha256':rawh(b),'class':'live'})
j['resolved_by']={'reboot':'reboot-ok','auth-reboot':'auth-postboot'}
j['status']='PASS'
store(proof/'checks.json',(json.dumps(j,ensure_ascii=False,indent=2)+'\n').encode())
files=sorted((p for p in home.rglob('*') if p.is_file() and p!=home/'SHA256SUMS'),key=lambda p:p.relative_to(home).as_posix())
assert all(p.resolve()==p and not p.is_symlink() for p in files)
assert len(files)==5+6+len(expected)+2,len(files)
out=''.join(h(f)+'  '+f.relative_to(home).as_posix()+'\n' for f in files)
store(home/'SHA256SUMS',out.encode('ascii'))
print(len(files),'workstation files, reference SHA256SUMS',h(home/'SHA256SUMS'))
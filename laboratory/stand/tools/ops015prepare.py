"""Build supplemental evidence locally without changing the sealed release."""
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path
import fnmatch, hashlib, json, os, re, shutil, sys, uuid
root = Path(__file__).resolve().parent / "private"
base = root/"draft-ops015"
proof = root/"ops015"
load = root/"soc50"
rel = "ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f"
rev = "3961c46dd87b68eb4eb207024b8e561976a32ea4"
live=("--final" in sys.argv)
dest = root/("release-ops015" if live else "review-ops015-" + uuid.uuid4().hex[:7])
def h(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def raw(path):
    return json.loads(path.read_bytes())
def put(path, value):
    path.write_bytes((json.dumps(value,ensure_ascii=False,indent=2)+"\n").encode("utf-8"))
def last(name,pattern):
    data=(proof/name).read_text("utf-8-sig")
    results=re.findall(pattern,data,re.MULTILINE)
    if not results:
        raise ValueError(name+" missing "+pattern)
    return results[-1]
def text(name,*parts):
    content=(proof/name).read_text("utf-8-sig")
    assert all(v in content for v in parts),name
    return content
def capture(name):
    return last(name,r"^end ([0-9:.T+Z-]+) exit 0")
def clean_time(v):
    return datetime.fromisoformat(v).astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")
def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")
stamp=now()
assert not dest.exists()
assert h(Path(r"D:\SOC\releases\0.1.5\SOC-0.1.5.tar.gz"))==rel
assert len(list((base/"wheels").glob("*.whl")))==15
assert not any(p.is_symlink() or p.is_junction() or p.suffix in (".pyc",".pem",".xml",".pfx") for p in base.rglob("*"))
shutil.copytree(base,dest)
(dest/"proof").mkdir()
def proofsafe(p):
    assert p.is_file() and p.suffix in (".log",".json",".jsonl") and not p.is_symlink()
    content=p.read_text("utf-8-sig")
    if re.search(r'(?i)-----BEGIN |[\w-]{24,}\.[\w-]{24,}\.[\w-]{16,}|(?:passw(?:or)?d|token|secret|api.key|authorization|bearer|cookie|credential)\b[\" \t]*[:=][ \t\"\x27]*[a-z0-9+/_.-]{4,}|[:/]//\S+:\S+@|\b[a-z0-9+/=]{95,}\b',content):
        raise ValueError("Check evidence "+p.name)
def copyitem(p,name):
    proofsafe(p)
    out=dest/name
    out.parent.mkdir(parents=True,exist_ok=True)
    assert not out.exists()
    shutil.copyfile(p,out)
    return name
for p in sorted(proof.iterdir()):
    if p.suffix in (".log",".json"):
        copyitem(p,"proof/"+p.name)
for p in sorted((load/"duration-std2h").iterdir()):
    if p.name in ("run.json","minutes.jsonl","resources.jsonl","index-partial.json","index-probe.json"):
        copyitem(p,"interrupted/"+p.name)
index0=raw(dest/"interrupted/index-partial.json")["total"]
assert {index0[k] for k in ("raw","received","indexed","uids")}=={18900}
assert raw(dest/"interrupted/run.json")["state"]=="INTERRUPTED"
if live:
    for name in ("start.json","run.json","client.json","minutes.jsonl","resources.jsonl","index-final.json","index-after-reboot.json","result-final.json","result-after-reboot.json","boots.json","metrics.json","repeat-exports.json"):
        copyitem(load/"duration-standard2h"/name,"standard/"+name)
records=[]
def add(id, area, title, expected, actual, refs, status="PASS", at=None, test="live", replaces=()):
    paths=[]
    for ref in refs.split():
        pat = ref if "/" in ref else "proof/"+ref
        hits = [p.relative_to(dest).as_posix() for p in sorted(dest.glob(pat)) if p.is_file()]
        if not hits:raise ValueError("No files "+pat)
        paths+=hits
    if not at:
        at=capture(Path(paths[-1]).name)
    records.append(dict(id=id,version="0.1.5",sha256=rel,at=clean_time(at),area=area,name=title,expected=expected,actual=actual,status=status,proof=paths,**{"class":test},replaces=list(replaces)))
assert sum(1 for x in (proof/"windows-runtime-tests.log").read_text("utf-8-sig").splitlines() if x.endswith(" ... ok"))==30
add("OP-01","Комплект","Установка Python без сети","Установить зависимости по зафиксированным хешам в чистую среду. Повторить проверку эксплуатационных модулей.","Windows x64, CPython 3.12. Установлены 15 локальных пакетов. Два прогона по 30 тестов пройдены.","win-wheels.json windows-field-tests.log windows-runtime-tests.log",at=datetime.fromtimestamp((proof/"windows-runtime-tests.log").stat().st_mtime,timezone.utc).isoformat(),test="unit")
v=raw(proof/"49-verify.json")
assert v["verified"] and v["source_bytes"]==71749796 and v["source_sha256"]=="a896a089fef8f1111bd41afebcc989206776b73ffc8682aaabbfa3ca145f0d4e"
assert v["sealed_sha256"]=="f2f9f03390c28245d93a07c3e3c38f78bca7dcba320ff9a323e5c5b461a8ac8c"
assert raw(proof/"49-compare.json")["identical"]
add("OP-02","Резервирование","Копия на отдельном диске","Сверить исходный архив на .49 и зашифрованную копию на D. Проверить расшифрование в профиле владельца.","Восстановлены исходные 71 749 796 байт. Обе суммы SHA-256 совпали. Доступ к файлу ограничен владельцем и SYSTEM.","49-source-copy.log 49-fetch.json 49-compare.json 49-verify.json",at=v["utc"])
add("OP-03","Восстановление","Изолированная чистая ВМ","Отключить внешние интерфейсы перед восстановлением. Убедиться в сбросе временного диска при выключении.","После пробного запуска на .51 нет маркера, настройки и контейнеры отсутствуют. Контур изолирован.","51-blank.log 51-media.log 51-bootstrap.log 51-local-cache.log 51-isolation-*.json 51-isolation-*.log 51-discard-check.log")
for n,u in enumerate(("e9c5da0f","279328dc","3453d6e0","1be3d8f2"),1):
    rec=next(proof.glob("51-recovery-"+u+"*.log"))
    secs=last(rec.name,r"restore=verified seconds=(\d+)")
    if n<3:
        text(rec.name,"FAIL stage=browser-api")
        add("REC-0"+str(n),"Восстановление","Попытка "+str(n)+" · клиент проверки","После восстановления выполнить независимую проверку портала с клиентского адреса.",f"Восстановление завершено за {secs} с. Контрольный клиент не прошёл этап browser-api. Полный результат не подтверждён. Разбор запрета SELinux сохранён.",rec.stem+".* 51-client-cause.log","FAIL",at=last(rec.name,r"^end ([0-9:.T+Z-]+) exit 1"),test="recovery")
    else:
        result=text(rec.name,"health=ok selinux=enforcing firewall=active","events=2626 raw=2626 cases=63 synthetic=1241 cisco-live=336","index-ids=2626 correct=2626","tls=ok reports=available sections=13 wazuh=green zabbix=dashboard","logout=401x3 sessions=0","PASS stage=final-isolation","residual REDO files 0")
        for key in ("events","cases","evbody","rawbody"):
            assert last("49-reference.log","^"+key+r" ([a-f0-9]{64})") in result
        add("REC-0"+str(n),"Восстановление",("Проверка после исправления" if n==3 else "Повтор штатным модулем fieldkit"),"Сверить хеши событий, исходных записей и инцидентов. Проверить индексы, три веб-сервиса, выход и удаление временного состояния.",f"Восстановление за {secs} с. Совпали 2 626 событий и исходных записей, 63 инцидента и 2 626 ID в Indexer. В составе снимка 336 реальных событий Cisco и 1 241 тестовое. Открыты 13 разделов, Wazuh и Zabbix. После выхода три ответа 401. После выключения временных дисков нет.","49-reference.log 49-during-restore.log 51-client-isolation.log "+rec.stem+".*",test="recovery",replaces=("REC-01","REC-02") if n==3 else ())
add("OP-04","Обслуживание","Возврат настроек DNF","Проверить штатное задание после отмены локального режима. Повторно применить локальный кэш.","На .50 штатная команда с параметром --timer вернулась. После повторного применения доступен локальный кэш.","50-local-cache.log 50-cache-rollback.log")
for i,(host,label) in enumerate([("49","сервер"),("50","сервер испытаний"),("relay","приёмник"),("console","консоль")],1):
    timer=host+"-timer-confirm.log"
    if not (proof/timer).exists() and not live:continue
    text(timer,"Result=success","ExecMainStatus=0","dnf-makecache.timer")
    add("DNF-0"+str(i),"Обслуживание","Обновление метаданных · "+label,"Выполнить задание таймера без внешних зеркал и ослабления проверки подписей.","Таймер активен, последнее выполнение завершено с кодом 0. Источник пакетов локальный, без шлюза по умолчанию.",host+"-local-cache.log "+timer)
text("relay-after-ram.log","Kdump is operational",'"accepted": 336','"dropped": 0','"delivered": 336',"status='connected'")
add("OP-05","Обслуживание","Память приёмника и kdump","Восстановить работоспособность kdump без потери состояния приёмника.","Память ВМ увеличена до 2 560 МиБ. Служба готова, Wazuh подключён, принято и доставлено 336 сообщений. Потерь в очереди нет. Аварийное завершение ядра не выполнялось.","relay-before-ram.log relay-after-ram.log")
text("49-firewall-before.log","counter packets 0 bytes 0 drop")
text("49-firewall-after.log","counter packets 3 bytes 180 drop")
text("relay-https-denied.log","DENIED: no connection established")
text("console-https-allowed.log","/ 200/0","/api/me 401/0")
add("OP-06","Разграничение","Доступ к HTTPS после запуска Docker","Проверить разрешённый и запрещённый адреса на разных ВМ. Сверить счётчик отбрасываний.","С .33 главная страница вернула 200, закрытые ресурсы без входа вернули 401. С .20 соединение не установлено. Счётчик вырос с 0 до 3. Сообщение NAME_CONFLICT при старте сохранено. Действует одна политика docker-forwarding.","49-firewall-before.log relay-https-denied.log 49-firewall-after.log console-https-allowed.log")
add("STD-01","Нагрузка","Первый запуск · прерван","Поддержать заданный темп в течение двух часов без прерываний.","Защита по времени остановила отправителя. Подтверждено 18 900 тестовых записей в PostgreSQL и Indexer. Этот фрагмент исключён из повторного измерения.","interrupted/* 50-concurrent-load.log","FAIL",at=raw(dest/"interrupted/run.json")["end"],test="synthetic")

def val(n,units=""):
    return ("—" if n is None else format(n,",").replace(",","\u202f").replace(".",",")+units)
def pretty(n):
    return val(n," МиБ")
def fmt(d):
    return (d[:10][8:10]+"."+d[5:7]+"."+d[:4]+" "+d[11:19])
def latency(out,key):
    return ", ".join(p+" "+val(out[key][p]," мс") for p in ("p50","p95","p99","max"))
if live:
    m=raw(dest/"standard/metrics.json")
    rep=raw(dest/"standard/repeat-exports.json")
    assert m["status"]=="PASS" and m["release"]==rel and m["identical_after_boot"] and m["synthetic"]
    assert set(m["counts"].values())=={144000} and len(m["counts"])==9 and m["minutes"]==120 and m["frames"]==7200
    r=m["resource"]
    assert rep["release"]==rel and rep["events"]==m["counts"]["accepted"] and rep["synthetic"]
    add("STD-02","Нагрузка","Повтор · профиль standard","Два часа по 20 событий/с. Для каждой минуты сопоставить отправку, подтверждение, панель и экспорт.","Принято 144 000 событий. Всего 7 200 пакетов по 20 записей. Темп "+val(m["measured_eps"]," EPS")+". Задержка HTTP · "+latency(m,"http_ms")+".","50-preflight-2h.log 50-time-source.log standard/start.json standard/run.json standard/client.json standard/minutes.jsonl standard/result-final.json",at=m["end"],test="synthetic",replaces=("STD-01",))
    add("STD-03","Нагрузка","PostgreSQL и Wazuh Indexer","Сопоставить девять контрольных счётчиков и точные множества идентификаторов. Измерить задержку индексации.","Каждый счётчик равен 144 000. Идентификаторы совпали. Подтверждение индексации · "+latency(m,"index_ack_ms")+".","standard/index-final.json standard/result-final.json standard/metrics.json",at=raw(dest/"standard/index-final.json")["finished"],test="synthetic")
    add("STD-04","Нагрузка","Ресурсы при тестовой нагрузке","Проверить непрерывность наблюдения и запас памяти и диска. Зафиксировать ЦП и ввод-вывод.",f'{val(r["samples"])} замеров. ЦП в среднем {val(r["cpu_average"]," %")}, пик {val(r["cpu_peak"]," %")}. Минимум доступной памяти гостя {pretty(r["ram_floor_mib"])}. Пик памяти контейнеров {pretty(r["containers_peak_mib"])}. Прирост данных {pretty(r["data_delta_mib"])}. Максимум iowait {val(r["io_wait_peak"]," %")}.',"standard/resources.jsonl standard/metrics.json",at=m["end"],test="synthetic")
    add("STD-05","Нагрузка","Проверка после перезагрузки","Перезагрузить ВМ .50 и повторить контроль по идентификаторам и всем точкам учёта.","ID загрузки изменился. Все 144 000 событий доступны, множества идентификаторов и девять счётчиков совпали.","50-after-reboot-2h.log standard/boots.json standard/index-after-reboot.json standard/result-after-reboot.json standard/metrics.json",at=raw(dest/"standard/index-after-reboot.json")["finished"],test="synthetic")
    add("STD-06","Нагрузка","Повторная выгрузка после перезагрузки","Скачать заново по одному CSV на минуту, проверить метки, количество строк, SHA-256 и счётчики портала.",f'Повторно проверены {val(rep["events"])} записей. Побайтово совпали {rep["identical"]} из 120 файлов. После выхода получен код 401.',"standard/repeat-exports.json standard/minutes.jsonl",rep["status"],at=rep["end"],test="synthetic")
add("LIMIT-01","Границы","Длительная нагрузка","Отработать несколько суток с переходом через границы хранения.","Двухчасовое окно не подтверждает поведение в течение нескольких суток. Нужен отдельный длительный прогон.","fieldkit/README.md","NOT TESTED",at=stamp,test="synthetic")
add("LIMIT-02","Границы","Проверка vmcore","Подтвердить запись аварийного дампа при отказе ядра.","Состояние службы проверено. Принудительная авария ядра не выполнялась.","relay-after-ram.log","NOT TESTED",at=stamp)
states=["PASS","FAIL","BLOCKED","NOT TESTED"]
def counts(items):
    stat=Counter(x["status"] for x in items)
    assert set(stat).issubset(set(states))
    return {k:stat[k] for k in states}
replaced={rid for rec in records if rec["status"]=="PASS" for rid in rec["replaces"]}
active=[x for x in records if x["id"] not in replaced]
assert len(set(r['id'] for r in records))==len(records)
out=dict(version="0.1.5",sha256=rel,commit=rev,at=stamp,final=live,scope="Дополнительные проверки эксплуатации. Отдельный журнал без изменения исходной приёмки.",summary=counts(records),repeated=sorted(replaced),current=counts(active),checks=records)
put(dest/"journal.json",out)
def link(url,caption,more=""):
    return '<a href="'+escape(url,quote=True)+'"'+more+'>'+escape(caption)+'</a>'
def num_tile(title,value,note):
    return '<div class="tile"><span>'+escape(title)+'</span><strong>'+escape(value)+'</strong><small>'+escape(note)+'</small></div>'
def row(text,value):
    return '<div class="data"><span>'+escape(text)+'</span><b>'+escape(value)+'</b></div>'
def digest(text,value):
    return '<p class="key">'+escape(text)+'<code>'+escape(value)+'</code></p>'
def refs(paths):
    return "".join(link(p,Path(p).name) for p in paths)
body="""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none';form-action 'none'">
<title>SOC 0.1.5 · Эксплуатационные проверки</title>
<style>
@page{size:A4;margin:14mm}
:root{font:16px/1.55 "Segoe UI",Arial,sans-serif;background:#f3f6f9;color:#17283d;--sheet:#fff;--tone:#566c7f;--line:#d6e0e9;--deep:#102a41;--sea:#08716c;--warn:#a74729;--tint:#e9f6f3;--pale:#edf3f8;--bad:#fdf0eb;--blue:#175e96}
*{box-sizing:border-box;min-width:0}
body,h1,h2,h3,p{margin:0}body{overflow-wrap:anywhere}main,header div,footer{max-width:1130px;margin:auto;padding:0 26px}
header{background:var(--deep);color:white;border-top:5px solid #2cb5a1}
header div{padding-block:37px 30px}
nav,header p{display:flex;align-items:center;gap:10px 19px;flex-wrap:wrap}
nav{margin-top:18px}
header p{color:#c1d4df;font-size:.91rem}
header strong{font-size:1.16rem;letter-spacing:.18em;color:#8de4ce}
h1{font-size:clamp(1.72rem,4vw,2.45rem);letter-spacing:-.02em;line-height:1.18;margin:18px 0 9px}
h2{font-size:1.43rem;line-height:1.3;margin:0 0 14px}
h3{font-size:1.06rem;margin:0;line-height:1.4}
a{color:var(--blue);text-underline-offset:.19em;text-decoration-thickness:1px}nav a{color:#f0f8ff;font-weight:500}
a:hover{text-decoration-thickness:2px}a:focus-visible,summary:focus-visible{outline:3px solid #349589;outline-offset:4px}
section{margin:30px 0}section>p+p,.sheet>p+p{margin-top:11px}
.sub,small,footer,.tile span,label{color:var(--tone);font-size:.91rem}
.grid,.pair{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.pair{grid-template-columns:1fr 1fr}
.tile,.sheet,article{background:var(--sheet);border:1px solid var(--line);border-radius:11px;padding:20px}
.tile strong,.tile small{display:block}.tile strong{font-size:clamp(1.43rem,2vw,1.79rem);color:var(--sea);letter-spacing:-.02em;line-height:1.15;margin:10px 0;font-variant-numeric:tabular-nums}
.data{display:flex;align-items:baseline;justify-content:space-between;flex-wrap:wrap;gap:3px 12px;padding:9px 0;border-bottom:1px solid var(--line);font-variant-numeric:tabular-nums}
.data:last-child{border:0}
code,.code{font: .87rem/1.45 Consolas,monospace;overflow-wrap:anywhere}
.key{font-size:.85rem;color:var(--tone)}
.key code{background:var(--pale);padding:6px 10px;border-radius:5px;display:block;margin-top:4px;color:var(--blue)}
.badge{font-weight:700;border-radius:4px;font-size:.78rem;padding:3px 8px;color:var(--tone);background:var(--pale)}
.ok{background:var(--tint);color:var(--sea)}.fail{background:var(--bad);color:var(--warn)}
article{margin:10px 0;break-inside:avoid}
article h3{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
article p{margin:10px 0 0}article small{display:block;margin-top:5px}
article .code{color:var(--tone)}details{margin-top:11px}summary{cursor:pointer;color:var(--blue);font-weight:600;display:list-item;width:fit-content}
.files{display:grid;gap:6px;font-size:.92rem;padding:8px 0}
section>h3{color:var(--sea);margin:24px 0 10px}footer{padding-bottom:33px}
@media(max-width:890px){.grid{grid-template-columns:1fr 1fr}}
@media(max-width:660px){main,header div,footer{padding-inline:14px}.pair{grid-template-columns:1fr}.tile,.sheet,article{padding:14px}.grid{gap:8px}section{margin:23px 0}header div{padding-block:23px 19px}.tile small{font-size:.82rem}article h3{align-items:flex-start}}
@media(max-width:365px){.grid{grid-template-columns:1fr}}
@media screen and (prefers-color-scheme:dark){:root{color:#e7edf5;background:#0c1723;--sheet:#142333;--tone:#b2c2d2;--line:#314355;--deep:#112439;--sea:#86e2d0;--tint:#173d3b;--warn:#ffb499;--pale:#22364a;--bad:#482e29;--blue:#9ccfff}}
@media print{:root{background:white;font-size:10pt}header{border-top:3pt solid #078c79;background:white}header,header p,header strong{color:#142a40}main,header div,footer{padding:8px 0}nav,details{display:none}.grid{grid-template-columns:repeat(4,1fr)}.pair{grid-template-columns:1fr 1fr}section{margin:14px 0}.sheet,.tile,article{padding:10px;break-inside:avoid}h2,h3{break-after:avoid}.tile strong{font-size:14pt}}
</style></head><body>"""
body+=f"""<header><div><p><strong>SOC</strong> 0.1.5 · CentOS Stream 10 · Docker</p>
<h1>Эксплуатационные проверки</h1><p>{fmt(stamp)} UTC · Дополнение к исходной приёмке · VMware Workstation</p>
<nav>{link("#recovery","Восстановление")}{link("#load","Нагрузка")}{link("#audit","Журнал")}{link("#kit","Повтор проверки")}</nav></div></header><main>"""
if not live:body+='<section class="sheet">Промежуточная сверка макета. Испытание продолжается.</section>'
body+='<section class="grid">'+num_tile("Восстановление","144 с","Повтор на чистой ВМ")+num_tile("События","2 626","Все ID найдены в Indexer")+num_tile("Инциденты","63","Совпали хеши списков")
if live:body+=num_tile("Нагрузка",val(m["measured_eps"]," EPS"),"144 000 тестовых событий")
else:body+=num_tile("Контур","VMware","Изолированная сеть")
body+='</section>'
body+='<section id="recovery" class="pair"><div class="sheet"><h2>Копия сервера</h2>'
body+='<p>Снимок SOC от 29 декабря 2026 года, 02:40 UTC. Исходный файл остался на сервере. Закрытая копия размещена на другом физическом диске.</p><p>При утрате профиля Windows или доступа к его ключам DPAPI файл на D может оказаться недоступен. Для аварии всего ноутбука нужна отдельная защищённая копия с независимым способом восстановления.</p>'
body+=digest("SHA-256 исходного архива",v["source_sha256"])+digest("SHA-256 зашифрованной копии",v["sealed_sha256"])+'</div><div class="sheet"><h2>Проверка восстановления</h2><p>Четыре запуска в изолированном контуре. В первых двух клиент проверок получил отказы SELinux. Для повторов клиент запускался в отдельном сетевом пространстве через systemd. SELinux оставался в режиме Enforcing.</p>'
body+=row("Успешные полные прогоны","2 из 4")+row("Контейнеры","11")+row("Исходные записи и события","2 626 пар")+row("События Cisco с оборудования стенда","336")+row("Тестовые записи в снимке","1 241")+row("Разделы портала","13")+row("Ответы после выхода","3 × HTTP 401")+'</div></section>'
body+='<section id="load"><h2>Нагрузка · отдельная ВМ</h2><p>Профиль standard. Гостевая ОС получила 6 виртуальных процессоров и 12 ГиБ ОЗУ. Источник передавал явно помеченные синтетические события. В первом запуске отправитель остановился после 18 900 событий из-за нарушения темпа. Данные этой попытки сохранены отдельно.</p>'

if live:
    body+='<p>Во втором запуске обработано 7 200 пакетов по 20 записей. Значения времени приведены в миллисекундах. Показатели относятся только к этой ВМ и двухчасовому окну. Многосуточную устойчивость они не подтверждают.</p><br><div class="pair"><div class="sheet"><h3>Получение и индексация</h3>'
    for name,key in (("Длительность","seconds"),("Скорость","measured_eps")):
        body+=row(name,val(m[key]," с" if key=="seconds" else " EPS"))
    for title,key in (("Ответ HTTP","http_ms"),("Индексация","index_ack_ms")):
        for pct in ("p50","p95","p99","max"):
            body+=row(title+" · "+pct,val(m[key][pct]," мс"))
    body+='</div><div class="sheet"><h3>Ресурсы гостевой ОС</h3>'
    for txt,key,suffix in (("ЦП · среднее","cpu_average"," %"),("ЦП · p95","cpu_p95"," %"),("ЦП · пик","cpu_peak"," %"),("Ожидание диска · пик","io_wait_peak"," %"),("Память контейнеров · пик","containers_peak_mib"," МиБ"),("Доступная ОЗУ · минимум","ram_floor_mib"," МиБ"),("Доступно на диске · минимум","disk_free_floor_mib"," МиБ"),("Прирост данных","data_delta_mib"," МиБ"),("Чтение","disk_read_mib"," МиБ"),("Запись","disk_written_mib"," МиБ")):
        body+=row(txt,val(r[key],suffix))
    body+='</div></div><br><div class="sheet"><h3>После перезагрузки</h3>'
    body+=row("Подтверждено по девяти счётчикам",val(m["counts"]["received"]))+row("Побайтовое совпадение выгрузок",str(rep["identical"])+" из 120")
    body+=digest("SHA-256 множества идентификаторов",m["id_sha256"])
    body+='<p class="sub">Время ожидания ввода-вывода взято из статистики процессоров. При отсутствии счётчика PSI в гостевой ОС его значение в журнале остаётся пустым.</p></div>'
body+='</section><section id="audit"><h2>Журнал проверок</h2>'
body+='<p>В журнале сохранены исходные ошибки и следующие за ними повторы. В сводке ниже учтён последний результат для исправленных сценариев. Итоги исходного выпуска не пересчитаны. '+link("journal.json","Открыть полный журнал JSON")+'</p><br>'
body+='<div class="grid">'+''.join(num_tile(k,str(out["current"][k]),"В истории · "+str(out["summary"][k])) for k in states)+'</div>'
for area in dict.fromkeys(rec["area"] for rec in records):
    body+='<h3>'+escape(area)+'</h3>'
    for rec in records:
        if rec['area']!=area:continue
        state=rec["status"]
        css={"PASS":"ok","FAIL":"fail"}.get(state,"")
        typ={"unit":"Модульная проверка","synthetic":"Синтетический поток","live":"Работа на стенде","recovery":"Копия данных стенда"}[rec["class"]]
        if rec["id"] in replaced:typ+=" · есть успешный повтор"
        if rec["replaces"]:typ+=" · повтор "+" и ".join(rec["replaces"])
        body+=f'<article id="{rec["id"]}"><h3><span class="code">{rec["id"]}</span> <span class="badge {css}">{state}</span> {escape(rec["name"])}</h3><small>{fmt(rec["at"])} UTC · {typ}</small>'
        body+='<p class="sub">Критерий · '+escape(rec["expected"])+'</p><p>'+escape(rec["actual"])+'</p><details><summary>Материалы проверки · '+str(len(rec["proof"]))+'</summary><div class="files">'+refs(rec["proof"])+'</div></details></article>'
body+='</section><section id="kit" class="sheet"><h2>Как повторить проверку</h2>'
body+='<p>В профиле владельца запустите <code>D:\\SOC\\access-0.1.5\\verify-operations.cmd</code>. Проверка сверяет состав каталога, хеши, права доступа и закрытый архив в памяти. Извлечение данных в файл не требуется.</p><p>'+link("fieldkit/README.md","Инструкция для администратора")+' · '+link("SHA256SUMS","Контрольные суммы файлов")+' · '+link("fieldkit/windows.lock","Зависимости Python")+'</p>'
body+=digest("SHA-256 архива SOC 0.1.5",rel)+digest("Ревизия эксплуатационных инструментов в Git",rev)+'</section></main><footer>Время приведено в UTC. Файлы доказательств не содержат закрытой копии или ключей доступа к стенду.</footer></body></html>'
(dest/"index.html").write_bytes(body.encode("utf8"))
files={p.relative_to(dest).as_posix():h(p) for p in sorted(dest.rglob("*")) if p.is_file()}
assert all(re.fullmatch(r"[\w.@+~-]+(?:/[\w.@+~-]+)*",f,flags=re.ASCII) for f in files)
(dest/"SHA256SUMS").write_bytes(''.join(d+"  "+f+"\n" for f,d in sorted(files.items())).encode("ascii"))
print(json.dumps({"path":str(dest),"count":len(files),"digest":h(dest/"SHA256SUMS"),"checks":len(records),"current":out["current"],"verifier":files["fieldkit/verify-set.ps1"]}))


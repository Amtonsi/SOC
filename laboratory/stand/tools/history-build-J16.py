from pathlib import Path
import os,sys,json,hashlib,io,zipfile
repo=Path.cwd()
lab=Path(__file__).resolve().parent
priv=lab/"private"
pool=priv/"audit-public"
stage=Path("D:/SOC/GitHub/v0.1.6")
assert repo.name=="SOC" and repo.resolve()==repo and (repo/"VERSION").read_text().strip()=="0.1.6"
assert stage.resolve()==stage and not stage.is_junction()
stage.mkdir(exist_ok=True)
sys.path.insert(0,str(repo))
def sha(s):return hashlib.sha256(s).hexdigest()
def j(d):return (json.dumps(d,ensure_ascii=False,indent=2)+"\n").encode("utf8")
def output(file,data):
    assert file.resolve()==file and not file.is_symlink()
    if file.exists():assert file.read_bytes()==data
    else:
        file.parent.mkdir(parents=True,exist_ok=True)
        with file.open("xb")as out:out.write(data)
def zipfiles(data,sums=False):
    items=dict(data)
    if sums:
        assert 'SHA256SUMS' not in items
        items["SHA256SUMS"]="".join(sha(v)+"  "+n+"\n" for n,v in sorted(items.items())).encode("utf8")
    result=io.BytesIO()
    with zipfile.ZipFile(result,mode='w',compression=zipfile.ZIP_DEFLATED,compresslevel=9)as z:
        for name,b in sorted(items.items()):
            assert name and '\\' not in name and not name.startswith('/') and '..' not in name.split('/') and ':' not in name
            info=zipfile.ZipInfo(name,(2026,12,29,0,0,0));info.create_system=3
            info.external_attr=((0o100755 if name.endswith('.sh') else 0o100644)<<16)
            z.writestr(info,b,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    with zipfile.ZipFile(result) as z:
        assert z.testzip() is None and sorted(z.namelist())==sorted(items)
        for n,v in items.items():assert z.read(n)==v
    return result.getvalue()

from laboratory.verification import history
catalog=[]
files={}
for folder,kind in [('check-archives-0','previous'),('check-drafts-2','development')]:
    meta=json.loads((pool/folder/'metadata.json').read_bytes())
    for label,r in sorted(meta.items()):
        version=label.partition('-')[0]
        filename='SOC-'+version+'.tar.gz'
        path=kind+'/'+label+'/'+filename
        src=(Path("D:/SOC/releases")/version if kind=='previous' else priv/('candidate016'+label[-1]))/filename
        assert src.resolve()==src
        b=src.read_bytes()
        assert sha(b)==r['sha256'] and sha(b)==src.with_suffix('.gz.sha256').read_text().split()[0]
        assert sorted(r['flagged'])==['docs/SOC.html','tests/directory/Dockerfile','tests/test_settings.py']
        assert r["count"]==history.examine(b,version)
        assert sha(b)!='eae8520d649e30068c8543263c5c0506d39d1094b9b5d466fc3cc689afd90d83'
        catalog.append(dict(revision=label,version=version,category=kind,path=path,sha256=sha(b),files=r["count"],bytes=len(b)))
        files[path]=b
assert len(catalog)==15 and len({r['sha256']for r in catalog})==15
files["history.json"]=j(dict(current="0.1.6",current_sha256="eae8520d649e30068c8543263c5c0506d39d1094b9b5d466fc3cc689afd90d83",archives=catalog))
files["README.md"]="""# История разработки SOC

Здесь собраны исходные архивы для сравнения версий. Для установки берём [проверенный выпуск 0.1.6](https://github.com/Amtonsi/SOC/releases/tag/v0.1.6). В промежуточных сборках остались обнаруженные в ходе приёмки ошибки.

- В каталоге `previous` хранятся версии от 0.1.0 до 0.1.5.
- В каталоге `development` собраны девять промежуточных сборок 0.1.6. Буква обозначает порядок испытаний. Внутренние номера версий совпадают, поэтому сверяем SHA-256.
- Файл `history.json` содержит размер каждого архива, число файлов и контрольную сумму. Суммы сверяем с каталогом в основном репозитории.
- Сценарий `python3 -B laboratory/verification/history.py /путь/SOC-history.zip` запускаем из корня репозитория. Он проверяет комплект без запуска содержимого.
""".encode("utf8")
payload=zipfiles(files,True)
assert payload==zipfiles(files,True)
output(history.CATALOG,files['history.json'])
output(stage/'SOC-history.zip',payload)
history.check(stage/'SOC-history.zip')
print(len(payload),sha(payload))

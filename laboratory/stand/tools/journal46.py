import sys,os,datetime,pathlib,hashlib,shutil,json,re,subprocess as sp
from collections import Counter
from pathlib import Path
utc=datetime.timezone.utc
lab=Path(__file__).parent
private=lab/'private'
work=private/'soc46'
acc=work/'acceptance'
old=private/'soc45'/'acceptance'
win=Path(os.environ['LOCALAPPDATA'])/'SOC-QA'
root=Path(r'D:\SOC\releases\0.1.2')
proof=root/'proof'
draft=work/'journal.json'
proof.mkdir(exist_ok=True)
sha='156f74927bf16ad50ca972cc266ec23b2a9ea68c37939bdddb17d270d1d738bd'
offline='53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7'
ver='0.1.2'
assert hashlib.sha256((root/'SOC-0.1.2.tar.gz').read_bytes()).hexdigest()==sha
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
    assert names==re.findall(r'^test_(\w+) \(',asserts,re.M)
    assert len(names)==len(captions)==58 and 'Ran 58 tests' in lines and '\nOK\n' in lines
    for n,(k,fields) in enumerate(zip(names,captions),1):
        title,want,got=fields.split('|')
        add('TEST-%03d'%n,synthetic,title,want,got+' Строка test_'+k+'.',f)

from soc44portal import url,credentials,p,lab,sys,json
from importlib.util import module_from_spec,spec_from_file_location
import shlex,os,pathlib
spec=spec_from_file_location('client',lab/'browserqa-connect.py')
m=module_from_spec(spec);spec.loader.exec_module(m)
with m.connect() as c:
 with c.open_sftp() as s:
    root='/home/qa'
    s.chdir(root)
    if 'tests' not in s.listdir():s.mkdir('tests',0o700)
    s.chdir('tests')
    if 'soc44' not in s.listdir():s.mkdir('soc44',0o700)
    s.chdir('soc44')
    if 'out' not in s.listdir():s.mkdir('out',0o700)
    s.put(str(p/'testca.pem'),'testca.pem')
    tpl=(lab/'browser.py').read_text()
    tpl=tpl.replace("channel='chrome',","").replace("from portal import url,credentials,ca,client,p",'''import sys,json,ssl,httpx
from pathlib import Path
url,credentials=json.loads(sys.stdin.readline())
ca=ssl.create_default_context(cafile="testca.pem")
p=Path('out')
def client():return httpx.Client(base_url=url,verify=ca,timeout=30,trust_env=False)''')
    with s.open('browser.py','w') as h:h.write(tpl.encode())
    if len(sys.argv)>1 and sys.argv[1]!='browser':
        cmd=sys.argv[1]
        assert cmd.isidentifier()
        src=lab/(cmd+'.py')
        if not src.exists():src=pathlib.Path.cwd()/'tests'/(cmd+'.py')
        s.put(str(src),cmd+'.py')
    else:cmd='browser'
    files0={f.filename:(f.st_size,f.st_mtime) for f in s.listdir_attr('out')}
    ch=c.get_transport().open_session()
    ch.set_combine_stderr(True)
    ch.exec_command('cd tests/soc44 && umask 077 && ../../client/bin/python -u '+shlex.join([cmd+'.py',*sys.argv[2:]]))
    ch.sendall((json.dumps([url,credentials])+'\n').encode())
    ch.shutdown_write()
    with ch.makefile('rb') as f:
        for line in f:
            row=line.decode('utf8','replace')
            for v in credentials.values():row=row.replace(v,'<redacted>')
            print(row,end='',flush=True)
    rc=ch.recv_exit_status()
    for f in s.listdir_attr('out'):
        k=f.filename
        if k.endswith(('.png','.json','.pdf')) and pathlib.Path(k).name==k and files0.get(k)!=(f.st_size,f.st_mtime):
            s.get('out/'+k,str(p/k))
    sys.exit(rc)

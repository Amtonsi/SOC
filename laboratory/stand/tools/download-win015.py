import sys,os,subprocess,pathlib,ensurepip,importlib.metadata as m
from pathlib import Path
dest=Path(sys.argv[1])/'private/windows015'
dest.mkdir(exist_ok=True)
pkgs=['paramiko','bcrypt','cryptography','httpx','pynacl','cffi','pycparser','invoke','h11','anyio','httpcore','certifi','idna','typing-extensions','pypdf']
versions=[name+'=='+m.version(name) for name in pkgs]
print('Requested',len(versions),flush=True)
wheel=next(Path(ensurepip.__file__).parent.glob('_bundled/pip-*.whl'))
cmd=[sys.executable,'-B','-c','import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_module("pip",run_name="__main__")',str(wheel),'--isolated','--disable-pip-version-check','download','--index-url','https://pypi.org/simple','--no-cache-dir','--only-binary=:all:','--retries','1','--timeout','15','--dest',str(dest),*versions]
process=subprocess.run(cmd,capture_output=True,text=True,errors='replace')
if process.returncode:
    print('download failed',process.returncode)
    import re
    for line in process.stderr.splitlines()[-4:]:
        print(re.sub(r'https?://\S+','<url>',line[:190]))
    raise SystemExit(1)
print('Downloaded',len(list(dest.glob('*.whl'))),'wheels',sum(p.stat().st_size for p in dest.glob('*.whl')))

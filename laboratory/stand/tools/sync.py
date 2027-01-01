import os,sys,io,pathlib,tarfile,hashlib,shlex
from guest import connect,run,lab,Path
def sync(remote='/opt/amtonsi-soc',wheels=False,only=()):
    root=Path.cwd()
    archive=lab/'transfer.tar'
    with tarfile.open(archive,'w') as t:
        for name in (only or sorted(root.iterdir())):
            p=root/name
            if p.name in ('.git','.venv','dist','build','output','.pytest_cache','.ruff_cache','.playwright-cli'): continue
            t.add(p,arcname=p.relative_to(root).as_posix(),filter=lambda f:None if '__pycache__' in f.name else f)
        if wheels: t.add(lab/'wheels',arcname='build/wheels')
    with connect() as c:
        with c.open_sftp() as s:
            s.put(str(archive),'/home/qa/transfer.tar')
        h=hashlib.sha256(archive.read_bytes()).hexdigest()
        if run(c,f"echo '{h}  /home/qa/transfer.tar' | sha256sum -c - && install -d {remote} && umask 022 && tar --no-same-owner --no-same-permissions -xf /home/qa/transfer.tar -C {remote} && cd {remote} && chmod +x ./*.sh 2>/dev/null || test ! -e '{remote}/install.sh'"):
            raise ValueError('Sync failed')
if __name__=='__main__':
    sync(wheels='--wheels' in sys.argv,only=[p for p in sys.argv[1:] if p!='--wheels'])

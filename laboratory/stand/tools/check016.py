"""Copy current test and app source into an ephemeral SELinux staging tree on pinned qa host."""
import io,tarfile,posixpath,sys,re,uuid,shlex
from pathlib import Path
import soc49guest as guest
def main():
    if any(not re.fullmatch(r"tests\.\w+(\.\w+)*",k) for k in sys.argv[1:]):
        raise ValueError("test names")
    root=Path.cwd()
    assert (root/'soc/schema.sql').is_file()
    file=io.BytesIO()
    with tarfile.open(fileobj=file,mode="w:gz",compresslevel=1) as tar:
        for top in "adapters soc tests tools ops agents config dashboards decoders rules manifests VERSION compose.yaml Dockerfile requirements.lock".split():
            p=root/top
            for f in sorted(p.rglob('*')) if p.is_dir() else [p]:
                if f.is_symlink() or not f.is_file() or '__pycache__' in f.parts or f.suffix in ('.pyc','.pyo'):
                    continue
                info=tar.gettarinfo(str(f),f.relative_to(root).as_posix())
                assert info.isreg()
                info.uid=info.gid=0
                info.mode=0o755 if f.suffix==".sh" else 0o644
                with f.open('rb') as source:
                    tar.addfile(info,source)
    file.seek(0)
    uid=uuid.uuid4().hex
    with guest.connect() as c:
        with c.open_sftp() as s:
            place=posixpath.join(s.normalize('.'),'check-'+uid+'.tgz')
            s.putfo(file,place)
            try:
                return guest.run(c,"""set -euo pipefail
test $(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) -gt 1450000
test "$(hostname -s)" = soc49
box=$(mktemp -d /var/tmp/devcheck.XXXXXXXXXX)
trap 'cd /; if [[ "$box" = /var/tmp/devcheck.?????????? && -d "$box" && ! -L "$box" ]];then rm -rf -- "$box";fi' EXIT
cd "$box"
tar xzf """+shlex.quote(place)+"""
export SOC_TEST_MEDIA=/opt/offline
export SOC_TEST_IMAGE=soc/platform:0.1.5-59f2626614243757
bash tests/check.sh """+shlex.join(sys.argv[1:]))
            finally:
                s.remove(place)
if __name__=="__main__":
    sys.exit(main())

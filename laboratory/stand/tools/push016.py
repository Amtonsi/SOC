"""Extract the exact verified archive into a new, root-only parent. Never replace a live directory."""
from pathlib import Path
import datetime,hashlib,importlib,re,sys,shlex
name,folder,digest,mode=sys.argv[1:5]
assert name in ("49","52","58","59") and re.fullmatch(r"[a-f0-9]{64}",digest)
assert mode in ("preview","install")
guest=importlib.import_module("soc"+name+"guest")
archive=Path(folder)/"SOC-0.1.6.tar.gz"
raw=archive.read_bytes()
assert hashlib.sha256(raw).hexdigest()==digest
where=("/var/tmp/soc-qa-" if mode=="preview" else "/opt/soc-")+"016-"+digest[:12]
cmd=f"""set -euo pipefail
test "$(hostname)" = soc{name}
test "$(getenforce)" = Enforcing
test -z "$(ip -4 route show default; ip -6 route show default)"
test ! -e "{where}" && test ! -L "{where}"
umask 077
mkdir -m700 -- {where}
cd {where}
cat > SOC-0.1.6.tar.gz
echo '{digest}  SOC-0.1.6.tar.gz'|sha256sum -c -
umask 022
tar --no-same-owner -xzf SOC-0.1.6.tar.gz
cd SOC-0.1.6
test -f VERSION && test "$(cat VERSION)" = 0.1.6
sha256sum --quiet -c SHA256SUMS
test -x ./install.sh && test -x ./update.sh
find . -type f -name '*.sh' -exec bash -n {{}} \\;
PYTHONDONTWRITEBYTECODE=1 python3 -E -s -B -c "import pathlib,ast; data=list(pathlib.Path('.').rglob('*.py'));[ast.parse(x.read_bytes()) for x in data];print('Python files',len(data));from ops.common import release_image; print(release_image())"
date -u -Iseconds; pwd
"""
with guest.connect() as c:
 ch=c.get_transport().open_session()
 ch.set_combine_stderr(True)
 ch.exec_command("sudo -n bash -o pipefail -c "+shlex.quote(cmd))
 ch.sendall(raw)
 ch.shutdown_write()
 out=ch.makefile("rb").read().decode("utf8","replace")
 rc=ch.recv_exit_status()
 print(out[-790:])
 if not rc:
  p=guest.lab/"private/ops016"/(name+"-"+mode+"-"+digest[:12]+".log")
  p.write_text(out,encoding="utf8",newline="\n")
 sys.exit(rc)

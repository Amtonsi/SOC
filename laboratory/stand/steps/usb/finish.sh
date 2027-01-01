#!/usr/bin/env bash
set -euo pipefail
set -eu
cd /root/usb-qa
test "$(pwd -P)" = /root/usb-qa
test "$(docker inspect soc-qa-xp --format '{{.State.Running}}')" = false
docker inspect soc-qa-xp --format '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}'
test "$(docker inspect soc-qa-xp --format '{{.State.ExitCode}} {{.State.OOMKilled}}')" = "0 false"
docker rm soc-qa-xp
docker stop -t 5 soc-qa-gateway
docker rm soc-qa-gateway
python3 - <<'PY'
from pathlib import Path
import stat,shutil
here=Path('/root/usb-qa')
assert Path.cwd()==here
for d in (here/'xp',here/'io'):
 assert d.resolve()==d and d.is_dir() and not d.is_mount()
 assert all(stat.S_ISREG(f.lstat().st_mode) or stat.S_ISSOCK(f.lstat().st_mode) for f in d.iterdir())
for d in (here/'io',here/'xp'):
 shutil.rmtree(d)
p=Path('/home/qa/qemu-screen.png')
if p.is_file() and not p.is_symlink():p.unlink()
print('Disposable guest disks removed')
PY
df -h /root|tail -1

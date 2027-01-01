#!/usr/bin/env bash
set -euo pipefail
set -eu
export PYTHONDONTWRITEBYTECODE=1
test $(awk '/MemAvailable:/ {print $2}' /proc/meminfo) -gt 1450000
echo '53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7  /opt/offline/SHA256SUMS' | sha256sum -c -
(cd /opt/offline; grep -E '  wheels/|  agents/' SHA256SUMS | sha256sum -c --quiet -)
mkdir -p build/wheels
cp /opt/offline/wheels/*.whl build/wheels/
python3 -Es -B -c "from ops.common import build;print(build(True))" >../build.log 2>&1 || { tail -14 ../build.log;exit 1; }
tag=$(tail -1 ../build.log)
test "$tag" = "$(python3 -Es -B -c 'from ops.common import release_image; print(release_image())')"
echo "$tag"
docker image inspect --format '{{.Id}} {{.Size}}' "$tag"
install -d -m0755 ../test-media
python3 -Es -B - <<'PY'
import os,json
from pathlib import Path
from ops import provision
c=json.loads(Path('/etc/soc/config/site.json').read_bytes())
assert c['admin_ip']=='10.77.40.49' and c['data']=='/var/lib/soc'
base=Path('..').resolve()/'xp-trial'
assert base.parent.name.startswith('soc-qa-016-')
(base/'agent-media').mkdir(parents=True,exist_ok=True)
provision.HOME=base
assert provision.xp_group(c)
os.replace(base/'agent-media'/provision.XP_GROUP,Path('../test-media')/provision.XP_GROUP)
print("XP factory defaults",provision.XP_GROUP_SHA256)
PY
cp /opt/offline/agents/{*.msi,*.rpm,GPG-KEY-WAZUH} ../test-media/
chmod 0444 ../test-media/*
docker run -i --pull=never --rm --network none --read-only --tmpfs /tmp:size=64m,mode=1777,noexec,nosuid --cap-drop ALL --security-opt no-new-privileges -v "$(realpath ../test-media):/agent-media:ro,z" "$tag" python -B - <<'PY'
import os,sys,json,pathlib,tempfile
from unittest.mock import patch
from soc.api import app
from soc import packages
assert os.getuid()==11000
print('uid',os.getuid(),'routes',len(app.routes))
c=dict(source_ip='192.0.2.10',ports=dict(agent=1514,enroll=1515),sites={'main':dict(password_days=60)})
with patch.object(packages,'site',lambda:c):
 for osname in ['modern','win7','xp','linux']:
  with tempfile.TemporaryDirectory() as p:
   d=pathlib.Path(p)/'kit'
   pkg=packages.Package(name='ARM-QA',site='main',platform=osname)
   assert packages.public_files(d,pkg)
   if osname=='xp':
    assert len(list(d.glob('group-*')))==24
    assert b'group-merged.mg' in (d/'enroll.cmd').read_bytes()
   else:assert not list(d.glob('group-*'))
   print(osname,len(list(d.iterdir())),sum(f.stat().st_size for f in d.iterdir()))
PY
python3 -B -m unittest fieldkit.test_cache
./update.sh --preview --media /opt/offline >../preview.log 2>&1 || { tail -5 ../preview.log;exit 1; }
grep -E 'SOC 0.|параметры|Изменён|onboarding|port_514|Версия' ../preview.log|cut -c1-188|tail -8
date -u

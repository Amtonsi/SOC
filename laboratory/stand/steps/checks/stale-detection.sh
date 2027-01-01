#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc; test "$(cat VERSION)" = "0.1.6"
python3 -I -B - <<'PY'
from pathlib import Path
import subprocess as sp,json,hashlib
names=['VERSION','requirements.lock','tools/__init__.py','tools/windows.py','manifests/windows-agents.json','manifests/linux-agents.json']
for base in ('soc','agents/windows','agents/linux'):
 names += [str(p) for p in Path(base).rglob('*') if p.is_file() and '__pycache__' not in p.parts]
want={k:hashlib.sha256(Path(k).read_bytes()).hexdigest() for k in names}
code="""import json,hashlib
from pathlib import Path
print(json.dumps({str(p.relative_to('/app')):hashlib.sha256(p.read_bytes()).hexdigest() for p in Path('/app').rglob('*') if p.is_file()}))"""
for name in ('soc-soc-1','soc-receiver-1','soc-worker-1'):
 actual=json.loads(sp.check_output(['docker','exec',name,'python','-IB','-c',code]))
 delta=sorted(k for k in actual.keys()|want.keys() if want.get(k)!=actual.get(k))
 print(name,'manifest',len(want),'observed',len(actual),'different',delta)
 print('version file',Path('VERSION').read_text().strip(),'container',sp.check_output(['docker','exec',name,'cat','/app/VERSION']).decode().strip())
PY
stat --format="%s %y %n" VERSION ../soc-prior-0.1.5-8541df50319e/VERSION
date -u

#!/usr/bin/env bash
# Run on the dedicated QA node from the release root. Never connect to the deployment database.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
image="${SOC_TEST_IMAGE:-$(python3 -c 'from ops.common import release_image; print(release_image())')}"
docker image inspect "$image" >/dev/null
docker image inspect postgres:16.16-alpine >/dev/null
box="$(mktemp -d /var/tmp/soc-check.XXXXXXXXXX)"
name="soc-check-${box##*.}"
name="${name,,}"
dbid=''
directory_id=''
zagent_id=''
zserver_id=''
zweb_id=''
manager_id=''
net=''
cleanup() {
  for cid in "$manager_id" "$zweb_id" "$zagent_id" "$zserver_id"; do
    if [[ -n "$cid" ]]; then docker stop -t 15 "$cid" >/dev/null || true; fi
  done
  if [[ -n "$directory_id" ]]; then docker stop -t 10 "$directory_id" >/dev/null || true; fi
  if [[ -n "$dbid" ]]; then docker stop -t 12 "$dbid" >/dev/null || true; fi
  if [[ -n "$net" ]]; then docker network rm "$net" >/dev/null || true; fi
  if [[ "$box" == /var/tmp/soc-check.?????????? && -d "$box" && ! -L "$box" ]]; then rm -rf -- "$box"; fi
}
trap cleanup EXIT
mkdir -m 755 "$box/keys" "$box/config"
cp config/{assets,rules}.json "$box/config/"
python3 - "$box" <<'PY'
import json,secrets,sys
from pathlib import Path
out=Path(sys.argv[1])
for name in ('portal','pg'):
    (out/'keys'/name).write_text('Aa!9'+secrets.token_hex(20))
conf=json.loads(Path('config/site.example.json').read_bytes())
conf['sites']['west']={'label':'Вторая площадка','password_days':90}
(out/'config/site.json').write_text(json.dumps(conf))
local=out/'config/rules.json'
rules=json.loads(local.read_bytes())
rules['networks']=[{'site':'main','zone':zone,'cidr':net} for zone,net in (
    ('IT','198.19.10.0/24'),('OT','198.19.20.0/24'))]
rules['matrix']=[{'site':'main','from':'IT','to':'OT','protocol':'tcp','ports':[8443]}]
rules['baseline']=[{'asset':'qa-baseline','path':'/qa/test.conf','sha256':'a'*64}]
rules['trusted_usb']=['TRUSTED-01']
rules['approved_changes']=['APPROVED-TEST']
local.write_text(json.dumps(rules))
PY
# Short-lived loopback credential for the local webhook fixture only.
openssl req -nodes -x509 -newkey rsa:2048 -days 1 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$box/keys/qa.key" -out "$box/keys/qa.crt" 2>/dev/null
chmod 444 "$box"/{keys,config}/*
net=$(docker network create --internal "$name")
pg_limits=(--tmpfs /var/lib/postgresql/data:size=256m --memory 384m)
if [[ " $* " == *' tests.monitor.qa '* ]]; then
  pg_limits=(--tmpfs /var/lib/postgresql/data:size=640m --memory 960m)
fi
dbid=$(docker run --pull=never --rm -d --name "$name-db" --network "$name" --network-alias test-pg \
  "${pg_limits[@]}" -e POSTGRES_DB=soc_test -e POSTGRES_USER=qa \
  -v "$box/keys/pg:/pg.secret:ro,z" -e POSTGRES_PASSWORD_FILE=/pg.secret postgres:16.16-alpine -c shared_buffers=32MB)
for i in {1..40}; do
  if docker exec "$dbid" pg_isready -h 127.0.0.1 -U qa -d soc_test >/dev/null; then break; fi
  sleep 1
done
docker exec "$dbid" pg_isready -h 127.0.0.1 -U qa -d soc_test
binds=()
if [[ " $* " == *' tests.directory.qa '* ]]; then source tests/directory/launch.sh; fi
if [[ " $* " == *' tests.monitor.qa '* ]]; then source tests/monitor/launch.sh; fi
if [[ " $* " == *' tests.manager.qa '* ]]; then source tests/manager/launch.sh; fi
# The Linux readiness check runs separately on a workstation. Expose only the three files for its isolated test.
if [[ " $* " == *' fieldkit.test_agent_ready '* ]]; then
  for file in __init__.py agent_ready.py test_agent_ready.py; do
    test -f "$PWD/fieldkit/$file"
    binds+=(-v "$PWD/fieldkit/$file:/app/fieldkit/$file:ro,z")
  done
fi
for part in adapters soc tests tools ops agents config dashboards decoders rules manifests VERSION compose.yaml Dockerfile requirements.lock; do
  binds+=(-v "$PWD/$part:/app/$part:ro,z")
done
docker run --pull=never --rm --network "$name" --memory 640m --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:size=64m,mode=1777 --user 11000:11000 \
  -v "$box/config:/config:ro,z" -v "$box/keys:/run/keys:ro,z" "${binds[@]}" \
  -e SOC_TEST_PRIVATE=1 "$image" python -m tests.check "$@"

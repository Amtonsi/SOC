#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }
umask 077
test "$(hostname)" = soc52
test "$(ip -4 -o addr show dev ens160 | awk '{print $4}')" = '10.77.40.52/24'
test -f /root/lab.json && test -f /root/lab.keys
test -n "$(grep -F '10.77.40.52' /root/lab.json)"
test "$(dc ps --status running -q | wc -l)" = 11
test "$(sha256sum ../SOC-0.1.6.tar.gz|awk '{print $1}')" = a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3
sha256sum -c --quiet SHA256SUMS
dir=/root/soc-qa-016
install -d -m0700 "$dir"
ids(){ dc ps --format '{{.Service}} {{.ID}}'|sort; }
test ! -e "$dir/rotate-batch.log"
test ! -d /var/backups/soc
test ! -e "$dir/rotate.log"
test ! -e "$dir/rotation-input.json"
echo 'Initial batch rotation. No previous operation on the fresh VM'
python3 -Es -B - <<'PY'
import json
from pathlib import Path
from ops.provision import gen,validate_secrets
p=Path('/root/soc-qa-016/rotation-input.json')
secret=dict(zadmin=gen())
validate_secrets(secret)
with p.open('x')as f:json.dump(secret,f)
assert p.stat().st_mode & 0o777 == 0o600
PY
./rotate.sh --scope all --secrets-file "$dir/rotation-input.json" --yes </dev/null > "$dir/rotate-batch.log" 2>&1 || { grep -E '(ValueError|RuntimeError|Error|отклон|не удалось)' "$dir/rotate-batch.log" |grep -Eiv 'pass|secret|credential|token|ключ|парол'|tail -4 || :;exit 1; }
grep -E 'Ротация проверена|Отклонено прежних служебных паролей|Новый секрет регистрации применён|Резервная копия' "$dir/rotate-batch.log"
python3 -Es -B - <<'PY'
from pathlib import Path
import json
from ops.common import KEYS,save,dump
stored=Path('/root/lab.keys')
new=Path('/root/soc-qa-016/rotation-input.json')
s=json.loads(stored.read_bytes())
k=json.loads(new.read_bytes())['zadmin']
assert (KEYS/'zadmin').read_text().strip()==k and s['zadmin']!=k
s['zadmin']=k
save(stored,dump(s),0o600)
new.unlink()
print('Batch file retired, lab access updated')
PY
./healthcheck.sh --wait 180|tail -4

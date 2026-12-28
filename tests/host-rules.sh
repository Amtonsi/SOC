#!/usr/bin/env bash
# Integration check for a disposable SOC acceptance host. Creates a single uniquely named rule.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[[ "$EUID" == 0 && "$#" == 1 && "$1" == --isolated-lab ]] || exit 64
python3 - <<'PY'
from ops.common import obj,CFG,HOME
from pathlib import Path
a={v['id'] for v in obj(CFG/'assets.json')}
if HOME!=Path('/etc/soc') or not {'qa-fw','qa-in','qa-out','qa-11'}<=a or any('189901' in p.read_text() for p in (HOME/'rules').glob('*.xml')):
    raise SystemExit('Dedicated QA layout required')
PY
log="$(mktemp -d /var/tmp/soc-tests.XXXXXXXX)"
name="$(mktemp /etc/soc/rules/qa_XXXXXXXX.xml)"
base="$(basename "$name")"
trap 'if [[ -f "$name" ]]; then rm -- "$name"; fi' EXIT
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml "$@"; }
ids(){ dc ps --format '{{.Service}} {{.ID}}' | sort; }
check_delta(){
    python3 - "$1" "$2" <<'PY'
from pathlib import Path
import sys
def items(p):return dict(x.split() for x in Path(p).read_text().splitlines())
a,b=map(items,sys.argv[1:])
assert len(a)==len(b)==11 and set(a)==set(b)
changed=[k for k in a if a[k]!=b[k]]
assert changed==['wazuh.manager'],changed
print('Recreated',changed[0])
PY
}
run_change(){
    ./configure.sh --apply --yes >"$log/$1.log" 2>&1 || { tail -12 "$log/$1.log";exit 1; }
    ids >"$log/$1.ids"
}
date -u '+%FT%TZ'
ids >"$log/original"
echo '<group name="soc_qa,"><rule id="189901" level="3"><soc_unknown_option>1</soc_unknown_option><description>Validation fixture</description></rule></group>' > "$name"
chmod 644 "$name"
if ./configure.sh --apply --yes >"$log/invalid.log" 2>&1; then echo 'Invalid rule accepted';exit 1;fi
grep 'soc_unknown_option' "$log/invalid.log"
ids >"$log/invalid"
cmp "$log/original" "$log/invalid"
echo 'Rejected with all IDs preserved'
echo '<group name="soc_qa,"><rule id="189901" level="3"><match>SOC_QA_UNUSED_RULE_189901</match><description>Validation fixture</description></rule></group>' > "$name"
run_change add
check_delta "$log/original" "$log/add.ids"
dc exec -T wazuh.manager test -s "/var/ossec/etc/rules/$base"
dc exec -T wazuh.manager /var/ossec/bin/wazuh-analysisd -t
rm -- "$name"
run_change retire
check_delta "$log/add.ids" "$log/retire.ids"
dc exec -T wazuh.manager test ! -e "/var/ossec/etc/rules/$base"
dc exec -T wazuh.manager /var/ossec/bin/wazuh-analysisd -t
echo 'Rule added, validated and retired'
date -u '+%FT%TZ'
